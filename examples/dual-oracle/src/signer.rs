//! Synthetic dual-oracle signers for local regtest and offline tests.
//!
//! Neither signer exposes an independent DLC signing command. Classical DLC
//! Schnorr attestations are derived strictly after a DHC decision is verified
//! and recorded under a single-decision guard, preventing conflicting outcomes
//! and Schnorr nonce reuse.

use crate::http::LoopbackDhcClient;
use crate::{
    DualAnnouncement, DualKeys, DualOutcome, EventId, OutcomeMenu, commitments_digest,
    verify_dual_announcement, verify_dual_outcome,
};
use anyhow::{Context, Result, bail, ensure};
use ddk::ddk_messages::oracle_msgs::{
    EnumEventDescriptor, EventDescriptor, OracleAnnouncement, OracleAttestation, OracleEvent,
    tagged_announcement_msg, tagged_attestation_msg,
};
use ddk_dlc::secp_utils;
use ddk_dlc::secp256k1_zkp::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use hdk::contract::events::Receipt;
use hdk::oracle::{self, Announcement as DhcAnnouncement, Digest};
use hdk::signing::{Key as DhcKey, StatelessKey};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

type HmacSha256 = Hmac<Sha256>;

const DOMAIN_DHC_SHRINCS_SEED: &[u8] = b"dual-oracle/regtest/dhc-shrincs-seed/v1";
const DOMAIN_DHC_HMAC_KEY: &[u8] = b"dual-oracle/regtest/dhc-hmac-key/v1";
const DOMAIN_DLC_ORACLE_SK: &[u8] = b"dual-oracle/regtest/dlc-oracle-sk/v1";
const DOMAIN_DLC_NONCE_ROOT: &[u8] = b"dual-oracle/regtest/dlc-nonce-root/v1";
const DOMAIN_DLC_EVENT_NONCE: &[u8] = b"dual-oracle/regtest/dlc-event-nonce/v1";

fn hmac_bytes(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn derive_secp_secret(key: &[u8], parts: &[&[u8]]) -> Result<SecretKey> {
    for counter in 0u32..1024 {
        let ctr = counter.to_be_bytes();
        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
        for part in parts {
            mac.update(part);
        }
        mac.update(&ctr);
        let candidate: [u8; 32] = mac.finalize().into_bytes().into();
        if let Ok(sk) = SecretKey::from_slice(&candidate) {
            return Ok(sk);
        }
    }
    bail!("failed to derive a valid secp256k1 secret scalar")
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).context("failed to read OS randomness")?;
    Ok(buf)
}

fn derive_event_nonce(
    nonce_root: &[u8; 32],
    event_id: EventId,
    menu_commitments_sha256: &Digest,
    maturity_epoch: u32,
) -> Result<SecretKey> {
    let maturity_be = maturity_epoch.to_be_bytes();
    derive_secp_secret(
        nonce_root,
        &[
            DOMAIN_DLC_EVENT_NONCE,
            event_id.as_bytes(),
            menu_commitments_sha256,
            &maturity_be,
        ],
    )
}

fn build_dlc_announcement(
    dlc_oracle_sk: &SecretKey,
    nonce_sk: &SecretKey,
    event_id: EventId,
    menu: &OutcomeMenu,
    maturity_epoch: u32,
) -> OracleAnnouncement {
    let secp = Secp256k1::new();
    let oracle_kp = Keypair::from_secret_key(&secp, dlc_oracle_sk);
    let nonce_kp = Keypair::from_secret_key(&secp, nonce_sk);
    let oracle_event = OracleEvent {
        oracle_nonces: vec![XOnlyPublicKey::from_keypair(&nonce_kp).0],
        event_maturity_epoch: maturity_epoch,
        event_descriptor: EventDescriptor::EnumEvent(EnumEventDescriptor {
            outcomes: menu.labels().to_vec(),
        }),
        event_id: event_id.to_hex(),
    };
    let announcement_signature =
        secp.sign_schnorr_no_aux_rand(&tagged_announcement_msg(&oracle_event), &oracle_kp);
    OracleAnnouncement {
        announcement_signature,
        oracle_public_key: XOnlyPublicKey::from_keypair(&oracle_kp).0,
        oracle_event,
    }
}

fn build_dlc_attestation(
    dlc_oracle_sk: &SecretKey,
    nonce_sk: &SecretKey,
    event_id: EventId,
    label: &str,
) -> OracleAttestation {
    let secp = Secp256k1::new();
    let oracle_kp = Keypair::from_secret_key(&secp, dlc_oracle_sk);
    let sig = secp_utils::schnorrsig_sign_with_nonce(
        &secp,
        &tagged_attestation_msg(label),
        &oracle_kp,
        &nonce_sk.secret_bytes(),
    );
    OracleAttestation {
        event_id: event_id.to_hex(),
        oracle_public_key: XOnlyPublicKey::from_keypair(&oracle_kp).0,
        signatures: vec![sig],
        outcomes: vec![label.to_owned()],
    }
}

struct AnnouncedRecord {
    menu: OutcomeMenu,
    maturity_epoch: u32,
    announcement: DualAnnouncement,
    dlc_nonce_sk: SecretKey,
}

/// Single-session local dual-oracle holding synthetic DHC and DLC test keys.
///
/// Enforces the single-decision boundary by persisting the DHC choice first
/// through `hdk::oracle::decide` in a disposable local `decision_dir`, and only
/// then deriving the classical DLC Schnorr attestation for that exact label.
/// There is no independent DLC signing method.
pub struct LocalDualOracle {
    dhc_signer: StatelessKey,
    dhc_hmac_key: Digest,
    dlc_oracle_sk: SecretKey,
    dlc_nonce_root: [u8; 32],
    decision_dir: PathBuf,
    announced: BTreeMap<EventId, AnnouncedRecord>,
    decided: BTreeMap<EventId, DualOutcome>,
}

impl fmt::Debug for LocalDualOracle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalDualOracle")
            .field("keys", &self.keys())
            .field("decision_dir", &self.decision_dir)
            .field("announced_events", &self.announced.len())
            .field("decided_events", &self.decided.len())
            .finish_non_exhaustive()
    }
}

impl LocalDualOracle {
    /// Create a fresh ephemeral dual-oracle session using OS randomness.
    ///
    /// `decision_dir` should be a disposable temporary directory owned by the
    /// test or synthetic regtest session.
    pub fn new_ephemeral(decision_dir: PathBuf) -> Result<Self> {
        let dhc_signer = StatelessKey::fresh()?;
        let dhc_hmac_key = random_bytes::<32>()?;
        let dlc_seed = random_bytes::<32>()?;
        let dlc_oracle_sk = derive_secp_secret(&dlc_seed, &[DOMAIN_DLC_ORACLE_SK])?;
        let dlc_nonce_root = random_bytes::<32>()?;
        Ok(Self {
            dhc_signer,
            dhc_hmac_key,
            dlc_oracle_sk,
            dlc_nonce_root,
            decision_dir,
            announced: BTreeMap::new(),
            decided: BTreeMap::new(),
        })
    }

    /// Create a deterministic dual-oracle session from a synthetic 32-byte test
    /// seed for reproducible offline demonstrations and tests only.
    pub fn from_synthetic_seed(seed: [u8; 32], decision_dir: PathBuf) -> Result<Self> {
        let shrincs_lo = hmac_bytes(&seed, &[DOMAIN_DHC_SHRINCS_SEED, b"\x00"]);
        let shrincs_hi = hmac_bytes(&seed, &[DOMAIN_DHC_SHRINCS_SEED, b"\x01"]);
        let mut shrincs_seed = [0u8; 48];
        shrincs_seed[..32].copy_from_slice(&shrincs_lo);
        shrincs_seed[32..48].copy_from_slice(&shrincs_hi[..16]);

        let dhc_signer = StatelessKey::from_seed(&shrincs_seed)?;
        let dhc_hmac_key = hmac_bytes(&seed, &[DOMAIN_DHC_HMAC_KEY]);
        let dlc_oracle_sk = derive_secp_secret(&seed, &[DOMAIN_DLC_ORACLE_SK])?;
        let dlc_nonce_root = hmac_bytes(&seed, &[DOMAIN_DLC_NONCE_ROOT]);

        Ok(Self {
            dhc_signer,
            dhc_hmac_key,
            dlc_oracle_sk,
            dlc_nonce_root,
            decision_dir,
            announced: BTreeMap::new(),
            decided: BTreeMap::new(),
        })
    }

    /// Public verification keys for both oracle protocols.
    pub fn keys(&self) -> DualKeys {
        let secp = Secp256k1::new();
        let dlc_public_key =
            XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&secp, &self.dlc_oracle_sk)).0;
        DualKeys {
            dhc_key: self.dhc_signer.public_key(),
            dlc_public_key,
        }
    }

    /// Announce an enumerated event on both DHC and classical DLC.
    ///
    /// Idempotent when called again with the exact same `event_id`, canonical
    /// `menu`, and `maturity_epoch`. Fails closed on any conflicting menu or
    /// maturity for an already-announced `event_id`.
    pub fn announce(
        &mut self,
        event_id: EventId,
        menu: &OutcomeMenu,
        maturity_epoch: u32,
    ) -> Result<DualAnnouncement> {
        if let Some(existing) = self.announced.get(&event_id) {
            ensure!(
                existing.menu == *menu && existing.maturity_epoch == maturity_epoch,
                "conflicting announcement for event {event_id}"
            );
            return Ok(existing.announcement.clone());
        }

        let dhc = oracle::announce(
            &self.dhc_hmac_key,
            &self.dhc_signer,
            event_id.as_bytes(),
            menu.labels().iter(),
        )?;
        let menu_digest = commitments_digest(&dhc.commitments)?;
        let dlc_nonce_sk =
            derive_event_nonce(&self.dlc_nonce_root, event_id, &menu_digest, maturity_epoch)?;
        let dlc = build_dlc_announcement(
            &self.dlc_oracle_sk,
            &dlc_nonce_sk,
            event_id,
            menu,
            maturity_epoch,
        );

        let announcement = DualAnnouncement { event_id, dhc, dlc };
        let keys = self.keys();
        verify_dual_announcement(keys.dhc_key, keys.dlc_public_key, event_id, &announcement)?;

        self.announced.insert(
            event_id,
            AnnouncedRecord {
                menu: menu.clone(),
                maturity_epoch,
                announcement: announcement.clone(),
                dlc_nonce_sk,
            },
        );
        Ok(announcement)
    }

    /// Record one enumerated decision in DHC first, then derive the matching
    /// classical DLC attestation for that exact recorded label.
    ///
    /// - Rejects unannounced events and unannounced labels without consuming
    ///   the event.
    /// - Persists the DHC choice durably via `hdk::oracle::decide` before any
    ///   classical DLC Schnorr signing occurs.
    /// - Idempotent when retried with the exact same label; fails closed on any
    ///   conflicting label without ever reusing the Schnorr nonce.
    pub fn decide(&mut self, event_id: EventId, label: &str) -> Result<DualOutcome> {
        let record = self
            .announced
            .get(&event_id)
            .with_context(|| format!("event {event_id} has not been announced in this session"))?;
        ensure!(
            record.menu.contains(label),
            "outcome {label:?} is not in the announced menu for event {event_id}"
        );

        // Step 1: Durably record and verify the DHC decision FIRST.
        // Any conflict against an already-recorded decision on disk fails closed
        // here before the DLC signer or nonce is ever touched.
        let opening = oracle::decide(
            &self.decision_dir,
            &self.dhc_hmac_key,
            event_id.as_bytes(),
            label,
            &record.announcement.dhc.commitments,
        )?;
        let dhc_receipt = Receipt::Event {
            label: label.to_owned(),
            opening,
        };

        // Step 2: Enforce the in-memory single-decision guard before signing.
        if let Some(previous) = self.decided.get(&event_id) {
            ensure!(
                previous.label == label && previous.dhc_receipt == dhc_receipt,
                "conflicting decision for event {event_id}: already attested {:?}",
                previous.label
            );
            return Ok(previous.clone());
        }

        // Step 3: Derive the single classical DLC attestation from the verified DHC label.
        let dlc_attestation =
            build_dlc_attestation(&self.dlc_oracle_sk, &record.dlc_nonce_sk, event_id, label);

        let outcome = DualOutcome {
            event_id,
            label: label.to_owned(),
            dhc_receipt,
            dlc_attestation,
        };
        let keys = self.keys();
        verify_dual_outcome(
            keys.dhc_key,
            keys.dlc_public_key,
            event_id,
            &record.announcement,
            &outcome,
        )?;

        self.decided.insert(event_id, outcome.clone());
        Ok(outcome)
    }
}

/// Read-only DHC consumer paired with a synthetic classical DLC attester.
///
/// Verifies every upstream DHC announcement against an independently pinned
/// [`DhcKey`], verifies every upstream DHC `Receipt::Event` opening against the
/// signed announcement, and derives at most one classical DLC attestation for
/// that event under a single-decision guard (in memory and optionally in a
/// disposable local `state_dir`).
///
/// This type holds no DHC secrets, never reads admin tokens, and never mutates
/// an upstream DHC service.
pub struct CompanionDlcOracle {
    pinned_dhc_key: DhcKey,
    dlc_oracle_sk: SecretKey,
    dlc_nonce_root: [u8; 32],
    state_dir: Option<PathBuf>,
    pinned_events: BTreeMap<EventId, AnnouncedRecord>,
    decided: BTreeMap<EventId, DualOutcome>,
}

impl fmt::Debug for CompanionDlcOracle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompanionDlcOracle")
            .field("keys", &self.keys())
            .field("state_dir", &self.state_dir)
            .field("pinned_events", &self.pinned_events.len())
            .field("decided_events", &self.decided.len())
            .finish_non_exhaustive()
    }
}

impl CompanionDlcOracle {
    /// Create an ephemeral companion DLC attester pinned to an independently
    /// authenticated `pinned_dhc_key`.
    pub fn new_ephemeral(pinned_dhc_key: DhcKey, state_dir: Option<PathBuf>) -> Result<Self> {
        let dlc_seed = random_bytes::<32>()?;
        let dlc_oracle_sk = derive_secp_secret(&dlc_seed, &[DOMAIN_DLC_ORACLE_SK])?;
        let dlc_nonce_root = random_bytes::<32>()?;
        Ok(Self {
            pinned_dhc_key,
            dlc_oracle_sk,
            dlc_nonce_root,
            state_dir,
            pinned_events: BTreeMap::new(),
            decided: BTreeMap::new(),
        })
    }

    /// Create a deterministic companion DLC attester from a synthetic 32-byte
    /// test seed for reproducible regtest testing only.
    pub fn from_synthetic_seed(
        seed: [u8; 32],
        pinned_dhc_key: DhcKey,
        state_dir: Option<PathBuf>,
    ) -> Result<Self> {
        let dlc_oracle_sk = derive_secp_secret(&seed, &[DOMAIN_DLC_ORACLE_SK])?;
        let dlc_nonce_root = hmac_bytes(&seed, &[DOMAIN_DLC_NONCE_ROOT]);
        Ok(Self {
            pinned_dhc_key,
            dlc_oracle_sk,
            dlc_nonce_root,
            state_dir,
            pinned_events: BTreeMap::new(),
            decided: BTreeMap::new(),
        })
    }

    /// Public verification keys (pinned DHC key + companion DLC x-only key).
    pub fn keys(&self) -> DualKeys {
        let secp = Secp256k1::new();
        let dlc_public_key =
            XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&secp, &self.dlc_oracle_sk)).0;
        DualKeys {
            dhc_key: self.pinned_dhc_key,
            dlc_public_key,
        }
    }

    /// Verify a DHC announcement against the pinned independent key and derive
    /// the matching classical DLC announcement.
    ///
    /// Idempotent when called again with the exact same verified announcement
    /// and `maturity_epoch`; fails closed on any conflicting announcement.
    pub fn pin_announcement(
        &mut self,
        event_id: EventId,
        dhc_announcement: DhcAnnouncement,
        maturity_epoch: u32,
    ) -> Result<DualAnnouncement> {
        dhc_announcement
            .verify(self.pinned_dhc_key, event_id.as_bytes())
            .context("upstream DHC announcement failed verification against pinned key")?;
        let menu = OutcomeMenu::from_dhc_commitments(&dhc_announcement.commitments)?;

        if let Some(existing) = self.pinned_events.get(&event_id) {
            ensure!(
                existing.announcement.dhc == dhc_announcement
                    && existing.maturity_epoch == maturity_epoch,
                "conflicting upstream DHC announcement or maturity for event {event_id}"
            );
            return Ok(existing.announcement.clone());
        }

        let menu_digest = commitments_digest(&dhc_announcement.commitments)?;
        let dlc_nonce_sk =
            derive_event_nonce(&self.dlc_nonce_root, event_id, &menu_digest, maturity_epoch)?;
        let dlc = build_dlc_announcement(
            &self.dlc_oracle_sk,
            &dlc_nonce_sk,
            event_id,
            &menu,
            maturity_epoch,
        );

        let announcement = DualAnnouncement {
            event_id,
            dhc: dhc_announcement,
            dlc,
        };
        let keys = self.keys();
        verify_dual_announcement(keys.dhc_key, keys.dlc_public_key, event_id, &announcement)?;

        self.pinned_events.insert(
            event_id,
            AnnouncedRecord {
                menu,
                maturity_epoch,
                announcement: announcement.clone(),
                dlc_nonce_sk,
            },
        );
        Ok(announcement)
    }

    /// Fetch `/v1/key` and `/v1/events/{event_id}/announcement` over local
    /// loopback HTTP, assert the server key matches the pinned independent key,
    /// verify the SHRINCS signature, and derive the matching DLC announcement.
    pub fn fetch_and_pin_announcement(
        &mut self,
        client: &LoopbackDhcClient,
        event_id: EventId,
        maturity_epoch: u32,
    ) -> Result<DualAnnouncement> {
        let advertised_key = client
            .get_key()
            .context("failed to fetch /v1/key from local DHC service")?;
        ensure!(
            advertised_key == self.pinned_dhc_key,
            "local DHC service key does not match pinned independent DHC key"
        );
        let dhc_announcement = client.get_announcement(event_id).with_context(|| {
            format!("failed to fetch /v1/events/{event_id}/announcement from local DHC service")
        })?;
        self.pin_announcement(event_id, dhc_announcement, maturity_epoch)
    }

    /// Verify a DHC `Receipt::Event` against the pinned signed announcement and
    /// derive the classical DLC attestation at most once for this event.
    ///
    /// Even if a compromised upstream oracle produces valid SHA-256 preimages
    /// for two different labels of the same event, the single-decision guard
    /// refuses the second label without ever reusing the Schnorr nonce.
    pub fn attest_verified_receipt(
        &mut self,
        event_id: EventId,
        dhc_receipt: Receipt,
    ) -> Result<DualOutcome> {
        let record = self
            .pinned_events
            .get(&event_id)
            .with_context(|| format!("event {event_id} has not been pinned"))?;

        // Re-verify the pinned DHC announcement against the pinned independent key.
        record
            .announcement
            .dhc
            .verify(self.pinned_dhc_key, event_id.as_bytes())
            .context("pinned DHC announcement failed verification")?;

        // Verify the enumerated DHC opening preimage against the signed commitment.
        let (label, opening) = match &dhc_receipt {
            Receipt::Event { label, opening } => (label.clone(), *opening),
            other => bail!("expected enumerated DHC Receipt::Event, got {other:?}"),
        };
        let expected_commitment = record
            .announcement
            .dhc
            .commitments
            .get(&label)
            .with_context(|| {
                format!("receipt label {label:?} is not in pinned DHC announcement")
            })?;
        ensure!(
            oracle::commitment(&opening) == *expected_commitment,
            "DHC opening SHA-256 preimage does not match signed commitment for {label:?}"
        );

        // Enforce in-memory single-decision guard before any DLC signing.
        if let Some(previous) = self.decided.get(&event_id) {
            ensure!(
                previous.label == label && previous.dhc_receipt == dhc_receipt,
                "conflicting upstream DHC opening for event {event_id}: already attested {:?}, refusing to reuse DLC nonce for {:?}",
                previous.label,
                label
            );
            return Ok(previous.clone());
        }

        // Enforce optional durable single-decision guard across restarts (stores
        // only public decision metadata, never any secret keys).
        if let Some(state_dir) = &self.state_dir {
            let menu_digest = commitments_digest(&record.announcement.dhc.commitments)?;
            record_companion_decision(
                state_dir,
                event_id,
                self.keys(),
                menu_digest,
                &label,
                opening,
            )?;
        }

        let dlc_attestation =
            build_dlc_attestation(&self.dlc_oracle_sk, &record.dlc_nonce_sk, event_id, &label);
        let outcome = DualOutcome {
            event_id,
            label,
            dhc_receipt,
            dlc_attestation,
        };
        let keys = self.keys();
        verify_dual_outcome(
            keys.dhc_key,
            keys.dlc_public_key,
            event_id,
            &record.announcement,
            &outcome,
        )?;

        self.decided.insert(event_id, outcome.clone());
        Ok(outcome)
    }

    /// Fetch `/v1/events/{event_id}/receipt` over local loopback HTTP, verify
    /// the opening against the pinned announcement, and derive the classical
    /// DLC attestation once.
    pub fn fetch_and_attest(
        &mut self,
        client: &LoopbackDhcClient,
        event_id: EventId,
    ) -> Result<DualOutcome> {
        let dhc_receipt = client.get_receipt(event_id).with_context(|| {
            format!("failed to fetch /v1/events/{event_id}/receipt from local DHC service")
        })?;
        self.attest_verified_receipt(event_id, dhc_receipt)
    }
}

/// Atomically persist the companion's public single-decision record so a
/// restarted process with the same deterministic test seed and `state_dir`
/// still refuses to reuse a Schnorr nonce on a conflicting upstream opening.
fn record_companion_decision(
    state_dir: &Path,
    event_id: EventId,
    keys: DualKeys,
    menu_sha256: Digest,
    label: &str,
    opening: Digest,
) -> Result<()> {
    let payload = serde_json::to_vec(&serde_json::json!({
        "dhc_key": keys.dhc_key,
        "dlc_public_key": keys.dlc_public_key.to_string(),
        "menu_sha256": hex::encode(menu_sha256),
        "label": label,
        "opening": hex::encode(opening),
    }))?;

    fs::create_dir_all(state_dir)?;
    let dir = File::open(state_dir)?;
    dir.lock()?;
    let path = state_dir.join(format!("companion-decision-{event_id}.json"));
    match fs::read(&path) {
        Ok(previous) => ensure!(
            previous == payload,
            "conflicting persisted companion decision for event {event_id}; refusing to reuse DLC nonce"
        ),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let temp = path.with_extension("tmp");
            let mut file = File::create(&temp)?;
            file.write_all(&payload)?;
            file.sync_all()?;
            fs::rename(temp, &path)?;
        }
        Err(err) => return Err(err.into()),
    }
    dir.sync_all()?;
    Ok(())
}
