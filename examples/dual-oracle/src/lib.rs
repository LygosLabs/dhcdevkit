//! Standalone synthetic-regtest dual-oracle example pairing DDK 2.0.0-rc.11
//! classical DLC oracle artifacts with local HDK (DHC) oracle artifacts for the
//! same recorded enumerated decision.
//!
//! # Scope and Safe Boundary
//!
//! - **Synthetic regtest only:** For local synthetic fixtures and regtest
//!   experimentation. Never use with deployed keys, mainnet funds, or real
//!   financial obligations.
//! - **Single synthetic process/session test signer boundary:**
//!   - [`LocalDualOracle`] holds ephemeral (or explicit synthetic test seed)
//!     signing keys for one local session, persists the DHC decision first via
//!     `hdk::oracle::decide`, and only then derives the single classical DLC
//!     Schnorr attestation for that exact recorded label. It exposes no
//!     independent DLC signing method that could attest a conflicting outcome or
//!     reuse a Schnorr nonce.
//!   - [`CompanionDlcOracle`] is a read-only consumer of an upstream DHC oracle
//!     (including over local loopback HTTP via [`LoopbackDhcClient`]). It
//!     verifies announcements against an independently pinned DHC verification
//!     key, verifies the DHC opening preimage against the signed announcement,
//!     and derives at most one classical DLC attestation for the event under a
//!     single-decision guard. It never reads admin tokens, never sends `POST`
//!     requests, and never contacts non-loopback addresses.
//! - **No DLC-to-DHC cryptographic bridge:** An existing classical DLC Schnorr
//!   signature cannot be converted into a valid DHC SHA-256 preimage opening.
//!   Derivation flows strictly one way: from a recorded, verified DHC decision
//!   and opening to a classical DLC attestation for the same enumerated label.
//! - **No production bridging guarantees or business logic:** Events are opaque
//!   32-byte identifiers with generic enumerated string labels. There is no
//!   loan, collateral, pricing, or contract state logic here.

#![forbid(unsafe_code)]

pub mod http;
pub mod signer;

use anyhow::{Context, Result, bail, ensure};
use ddk::ddk_messages::oracle_msgs::{
    EventDescriptor, OracleAnnouncement, OracleAttestation, tagged_attestation_msg,
};
use ddk::ddk_messages::ser_impls::TlvRecord;
use ddk_dlc::secp256k1_zkp::{Secp256k1, SecretKey, XOnlyPublicKey};
use ddk_dlc::{OracleInfo as DlcOracleInfo, get_adaptor_point_from_oracle_info, secp_utils};
use hdk::contract::events::Receipt;
use hdk::oracle::{Announcement as DhcAnnouncement, Digest, commitment};
use hdk::signing::Key as DhcKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub use http::{HttpError, LoopbackDhcClient};
pub use signer::{CompanionDlcOracle, LocalDualOracle};

/// Canonical 32-byte opaque event identifier (64 lowercase hex characters).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventId(#[serde(with = "hex::serde")] Digest);

impl EventId {
    /// Wrap a 32-byte digest as an [`EventId`].
    pub const fn from_bytes(bytes: Digest) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying 32-byte digest.
    pub const fn as_bytes(&self) -> &Digest {
        &self.0
    }

    /// Parse a strictly canonical 64-character lowercase hex event identifier.
    pub fn from_lowercase_hex(input: &str) -> Result<Self> {
        ensure!(
            input.len() == 64,
            "event id must be exactly 64 lowercase hex characters, got length {}",
            input.len()
        );
        ensure!(
            input
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "event id must contain only lowercase hexadecimal characters (0-9, a-f)"
        );
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(input, &mut bytes).context("invalid event id hex")?;
        Ok(Self(bytes))
    }

    /// Encode as 64 lowercase hexadecimal characters.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EventId({})", self.to_hex())
    }
}

/// Validated, canonically sorted menu of at least two unique non-empty outcome labels.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OutcomeMenu {
    labels: Vec<String>,
}

impl OutcomeMenu {
    /// Validate and canonicalize an enumerated label list (sorted by UTF-8 bytes).
    pub fn new<I, S>(labels: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut set = BTreeSet::new();
        for raw in labels {
            let label = raw.into();
            ensure!(!label.is_empty(), "outcome label must not be empty");
            ensure!(
                set.insert(label.clone()),
                "duplicate outcome label {label:?}"
            );
        }
        ensure!(
            set.len() >= 2,
            "enumerated event requires at least two unique outcome labels"
        );
        Ok(Self {
            labels: set.into_iter().collect(),
        })
    }

    /// Extract and validate the canonical menu from a DHC announcement's commitments.
    pub fn from_dhc_commitments(commitments: &BTreeMap<String, Digest>) -> Result<Self> {
        let menu = Self::new(commitments.keys().cloned())?;
        let empty_hash: Digest = Sha256::digest([]).into();
        let mut seen_hashes = BTreeSet::new();
        for (label, hash) in commitments {
            ensure!(
                *hash != empty_hash,
                "DHC commitment for {label:?} must not commit to an empty opening"
            );
            ensure!(
                seen_hashes.insert(*hash),
                "duplicate DHC commitment hash for {label:?}"
            );
        }
        Ok(menu)
    }

    /// Canonical sorted labels.
    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    /// Check whether `label` is a member of this menu.
    pub fn contains(&self, label: &str) -> bool {
        self.labels
            .binary_search_by(|s| s.as_str().cmp(label))
            .is_ok()
    }
}

/// Public verification keys for both oracle protocols.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualKeys {
    /// Independently pinned DHC (SHRINCS) verification key.
    pub dhc_key: DhcKey,
    /// Classical DLC (secp256k1 x-only) verification key.
    pub dlc_public_key: XOnlyPublicKey,
}

/// Paired DHC and classical DLC announcements for one enumerated event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualAnnouncement {
    /// Canonical 32-byte event identifier shared by both announcements.
    pub event_id: EventId,
    /// HDK signed commitment menu.
    pub dhc: DhcAnnouncement,
    /// DDK classical Schnorr oracle announcement.
    pub dlc: OracleAnnouncement,
}

impl DualAnnouncement {
    /// Standalone DLC TLV hex encoding of the classical [`OracleAnnouncement`].
    pub fn dlc_tlv_hex(&self) -> String {
        self.dlc.to_tlv_hex()
    }
}

/// Paired DHC receipt and classical DLC attestation for one recorded enumerated decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualOutcome {
    /// Canonical 32-byte event identifier.
    pub event_id: EventId,
    /// The single recorded outcome label attested by both protocols.
    pub label: String,
    /// Verified HDK enumerated receipt (`Receipt::Event`).
    pub dhc_receipt: Receipt,
    /// Derived DDK classical Schnorr attestation for the same `label`.
    pub dlc_attestation: OracleAttestation,
}

impl DualOutcome {
    /// Standalone DLC TLV hex encoding of the classical [`OracleAttestation`].
    pub fn dlc_tlv_hex(&self) -> String {
        self.dlc_attestation.to_tlv_hex()
    }
}

/// Verify a [`DualAnnouncement`] against independently pinned DHC and DLC keys.
///
/// Checks both cryptographic signatures using genuine HDK and DDK primitives,
/// ensures both protocols bind the exact same `event_id` and canonical
/// enumerated outcome menu, and verifies standalone DLC TLV round-tripping.
pub fn verify_dual_announcement(
    pinned_dhc_key: DhcKey,
    pinned_dlc_key: XOnlyPublicKey,
    event_id: EventId,
    announcement: &DualAnnouncement,
) -> Result<OutcomeMenu> {
    ensure!(
        announcement.event_id == event_id,
        "dual announcement event_id mismatch: expected {}, got {}",
        event_id,
        announcement.event_id
    );

    // 1. Verify DHC announcement signature and commitment invariants.
    announcement
        .dhc
        .verify(pinned_dhc_key, event_id.as_bytes())
        .context("DHC announcement signature verification failed")?;
    let menu = OutcomeMenu::from_dhc_commitments(&announcement.dhc.commitments)?;

    // 2. Verify classical DLC announcement signature, structure, and TLV round-trip.
    let secp = Secp256k1::verification_only();
    announcement
        .dlc
        .validate(&secp)
        .map_err(|e| anyhow::anyhow!("DLC announcement validation failed: {e}"))?;
    ensure!(
        announcement.dlc.oracle_public_key == pinned_dlc_key,
        "DLC announcement public key does not match pinned DLC key"
    );
    let expected_event_hex = event_id.to_hex();
    ensure!(
        announcement.dlc.oracle_event.event_id == expected_event_hex,
        "DLC announcement event_id mismatch: expected {}, got {}",
        expected_event_hex,
        announcement.dlc.oracle_event.event_id
    );
    ensure!(
        announcement.dlc.oracle_event.oracle_nonces.len() == 1,
        "enumerated DLC announcement must carry exactly one nonce"
    );

    let dlc_outcomes = match &announcement.dlc.oracle_event.event_descriptor {
        EventDescriptor::EnumEvent(desc) => &desc.outcomes,
        EventDescriptor::DigitDecompositionEvent(_) => {
            bail!("expected enumerated DLC event descriptor, got digit decomposition")
        }
    };
    ensure!(
        dlc_outcomes == menu.labels(),
        "DLC announcement outcomes do not match DHC announcement menu"
    );

    let tlv = announcement.dlc.to_tlv_bytes();
    let round_tripped = OracleAnnouncement::from_tlv_bytes(&tlv)
        .map_err(|e| anyhow::anyhow!("DLC announcement TLV round-trip failed: {e}"))?;
    ensure!(
        round_tripped == announcement.dlc,
        "DLC announcement TLV round-trip mismatch"
    );

    Ok(menu)
}

/// Verify a [`DualOutcome`] against independently pinned keys and a [`DualAnnouncement`].
///
/// Proves that:
/// 1. Both announcements are valid under their pinned independent keys and bind the same event/menu.
/// 2. The DHC receipt is an enumerated `Receipt::Event` whose SHA-256 opening matches the signed DHC commitment.
/// 3. The classical DLC attestation passes `OracleAttestation::validate`, matches the pinned DLC key,
///    event ID, single announced nonce, and exact same outcome label as the DHC receipt.
/// 4. The classical DLC attestation signature scalar matches the DDK adaptor signature point
///    derived via `ddk_dlc::get_adaptor_point_from_oracle_info`.
/// 5. The classical DLC attestation round-trips cleanly through standalone DLC TLV encoding.
pub fn verify_dual_outcome(
    pinned_dhc_key: DhcKey,
    pinned_dlc_key: XOnlyPublicKey,
    event_id: EventId,
    announcement: &DualAnnouncement,
    outcome: &DualOutcome,
) -> Result<()> {
    let menu = verify_dual_announcement(pinned_dhc_key, pinned_dlc_key, event_id, announcement)?;

    ensure!(
        outcome.event_id == event_id,
        "dual outcome event_id mismatch: expected {}, got {}",
        event_id,
        outcome.event_id
    );

    // 1. Verify DHC enumerated receipt against signed DHC announcement.
    let (dhc_label, opening) = match &outcome.dhc_receipt {
        Receipt::Event { label, opening } => (label.as_str(), *opening),
        other => bail!("expected enumerated DHC Receipt::Event, got {other:?}"),
    };
    ensure!(
        dhc_label == outcome.label,
        "dual outcome label {:?} does not match DHC receipt label {:?}",
        outcome.label,
        dhc_label
    );
    ensure!(
        menu.contains(dhc_label),
        "DHC receipt label {dhc_label:?} is not in announced menu"
    );
    let expected_commitment = announcement
        .dhc
        .commitments
        .get(dhc_label)
        .context("DHC receipt label missing from announcement commitments")?;
    ensure!(
        commitment(&opening) == *expected_commitment,
        "DHC opening SHA-256 preimage does not match signed commitment for {dhc_label:?}"
    );

    // 2. Verify classical DLC attestation against announcement and pinned key.
    let secp = Secp256k1::new();
    let att = &outcome.dlc_attestation;
    ensure!(
        att.event_id == event_id.to_hex(),
        "DLC attestation event_id mismatch: expected {}, got {}",
        event_id,
        att.event_id
    );
    ensure!(
        att.oracle_public_key == pinned_dlc_key,
        "DLC attestation public key does not match pinned DLC key"
    );
    ensure!(
        att.outcomes.len() == 1 && att.signatures.len() == 1,
        "enumerated DLC attestation must carry exactly one outcome and one signature"
    );
    ensure!(
        att.outcomes[0] == dhc_label,
        "conflicting outcomes: DHC receipt attested {:?} while DLC attestation attested {:?}",
        dhc_label,
        att.outcomes[0]
    );
    att.validate(&secp, &announcement.dlc)
        .map_err(|e| anyhow::anyhow!("DLC attestation validation failed: {e}"))?;

    // 3. Verify DDK adaptor point consistency: s * G == R + H(R || P || m) * P.
    let oracle_info = DlcOracleInfo::from(&announcement.dlc);
    let msg = tagged_attestation_msg(dhc_label);
    let expected_adaptor_point =
        get_adaptor_point_from_oracle_info(&secp, &[oracle_info], &[vec![msg]])
            .map_err(|e| anyhow::anyhow!("failed to compute DDK adaptor point: {e}"))?;
    let (sig_nonce, sig_scalar_bytes) = secp_utils::schnorrsig_decompose(&att.signatures[0])
        .map_err(|e| anyhow::anyhow!("failed to decompose DLC Schnorr signature: {e}"))?;
    ensure!(
        sig_nonce == announcement.dlc.oracle_event.oracle_nonces[0],
        "DLC attestation nonce does not match announced nonce"
    );
    let sig_scalar = SecretKey::from_slice(sig_scalar_bytes)
        .context("DLC attestation signature scalar is not a valid secp256k1 scalar")?;
    ensure!(
        sig_scalar.public_key(&secp) == expected_adaptor_point,
        "DLC attestation signature scalar does not match DDK adaptor point"
    );

    // 4. Verify standalone DLC TLV round-trip.
    let tlv = att.to_tlv_bytes();
    let round_tripped = OracleAttestation::from_tlv_bytes(&tlv)
        .map_err(|e| anyhow::anyhow!("DLC attestation TLV round-trip failed: {e}"))?;
    ensure!(
        round_tripped == *att,
        "DLC attestation TLV round-trip mismatch"
    );

    Ok(())
}

/// Deterministic SHA-256 digest of a canonical DHC commitment map.
pub(crate) fn commitments_digest(commitments: &BTreeMap<String, Digest>) -> Result<Digest> {
    let encoded = serde_json::to_vec(commitments)?;
    Ok(Sha256::digest(encoded).into())
}
