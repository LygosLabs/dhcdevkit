//! Read-only loaders for shared public HDK fixtures and deterministic synthetic test loans.
//!
//! All paths are relative to `CARGO_MANIFEST_DIR`; upstream fixtures are never modified.

use anyhow::{Context, Result};
use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid, hashes::Hash};
use hdk::{
    contract::{
        Archive, Offer, PartyKeys, Terms, Timeout, VerifiedContract,
        events::{Policy, Receipt},
        verify_signed_contract,
    },
    oracle::{self, Announcement, Digest},
    p2mr::{self, Profile},
    replay,
    signing::{Key, StatelessKey},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeMap, fs, path::PathBuf};

/// Public oracle bulletin entry: event label -> SHA-256 commitment per oracle index.
#[derive(Clone, Debug)]
pub struct BulletinEvent {
    pub name: String,
    pub event_id: Digest,
    pub threshold: usize,
    /// Per-oracle commitment maps in policy order.
    pub oracles: Vec<BTreeMap<String, Digest>>,
}

/// Real shared fixture loaded from `hdk/fixtures/wire-archive.json` and `wire-receipt.json`.
pub struct SharedWireFixture {
    pub archive: Archive,
    pub offer_id: Digest,
    pub verified: VerifiedContract,
    pub receipt: Receipt,
}

/// Summary of one mined transaction audited from `hdk/fixtures/mined-transactions.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MinedTxAudit {
    pub case: String,
    pub txid: String,
    pub vbytes: usize,
    pub input_count: usize,
    pub output_count: usize,
    pub input0_witness_items: usize,
    pub input0_p2mr_depth: Option<usize>,
    pub input0_has_drop32_tag: bool,
    pub input0_has_sha256_hashlock: bool,
    pub input0_sig_indices: Vec<Option<(usize, u64)>>,
    pub input0_sigs_same_index: bool,
    pub output_values_sats: Vec<u64>,
    pub funding_parent_in_fixture: Option<String>,
}

/// Deterministic specification for a synthetic loan evaluated across schemes M0..M3.
#[derive(Clone, Debug)]
pub struct LoanScenario {
    pub name: String,
    pub profile: Profile,
    pub event_id: Digest,
    pub source: OutPoint,
    pub locked_sats: u64,
    pub exit_fee_sats: u64,
    pub outcomes: BTreeMap<String, Vec<TxOut>>,
    pub timeout: Option<Timeout>,
    pub oracle_keys: Vec<Key>,
    pub announcements: Vec<Announcement>,
    pub threshold: u8,
    /// Target outcome label to settle on unilateral oracle exit.
    pub target_label: String,
    /// Oracle openings for `target_label` as `(oracle_index, opening)`.
    pub target_votes: Vec<(usize, Digest)>,
    /// Target outcome label handed to a single-recipient claim holder (distinct from `target_label`).
    pub claim_label: String,
    /// Exact outputs used for cooperative close (held constant to `target_label` payouts).
    pub close_outputs: Vec<TxOut>,
    /// Exact fee for cooperative close.
    pub close_fee_sats: u64,
    /// Borrower's exit seed (48B), lender's exit seed (48B), joint seeds (48B each), and salt nonces.
    pub borrower_exit_seed: [u8; 48],
    pub lender_exit_seed: [u8; 48],
    pub borrower_joint_seed: [u8; 48],
    pub lender_joint_seed: [u8; 48],
    pub nonce_borrower: Digest,
    pub nonce_lender: Digest,
    /// Whether `outcomes` reuse the same borrower payout script across exits.
    pub distinct_payout_scripts: bool,
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../hdk/fixtures")
}

/// Derive a deterministic 32-byte digest from a domain tag and index.
pub fn det32(tag: &[u8], idx: u32) -> [u8; 32] {
    Sha256::new()
        .chain_update(tag)
        .chain_update(idx.to_be_bytes())
        .finalize()
        .into()
}

/// Derive a deterministic 48-byte SHRINCS seed from a domain tag and index.
pub fn det48(tag: &[u8], idx: u32) -> [u8; 48] {
    let a = det32(tag, idx.wrapping_mul(2));
    let b = det32(tag, idx.wrapping_mul(2).wrapping_add(1));
    let mut out = [0u8; 48];
    out[..32].copy_from_slice(&a);
    out[32..].copy_from_slice(&b[..16]);
    out
}

/// Derive a synthetic P2MR payout script (two-leaf wallet) deterministically.
pub fn det_payout_script(profile: Profile, tag: &[u8], idx: u32) -> Result<ScriptBuf> {
    let primary = StatelessKey::from_seed(&det48(tag, idx * 2))?.public_key();
    let backup = StatelessKey::from_seed(&det48(tag, idx * 2 + 1))?.public_key();
    p2mr::payout(profile, primary, backup)
}

/// Load and verify the real shared `wire-archive.json` and `wire-receipt.json` fixtures.
pub fn load_shared_wire_fixture() -> Result<SharedWireFixture> {
    let dir = fixtures_dir();
    let arch_text = fs::read_to_string(dir.join("wire-archive.json"))
        .context("read hdk/fixtures/wire-archive.json")?;
    let receipt_text = fs::read_to_string(dir.join("wire-receipt.json"))
        .context("read hdk/fixtures/wire-receipt.json")?;
    let archive: Archive = serde_json::from_str(&arch_text).context("parse wire-archive.json")?;
    let receipt: Receipt = serde_json::from_str(&receipt_text).context("parse wire-receipt.json")?;
    let offer_id = archive.offer.id()?;
    let verified = verify_signed_contract(archive.clone(), offer_id)?;
    Ok(SharedWireFixture {
        archive,
        offer_id,
        verified,
        receipt,
    })
}

/// Extract `(depth, leaf_index)` from a SHRINCS 0.2 stateful signature (with trailing sighash byte).
pub fn parse_shrincs_stateful_index(sig_with_sighash: &[u8]) -> Option<(usize, u64)> {
    if sig_with_sighash.len() < 19 {
        return None;
    }
    let sig = &sig_with_sighash[..sig_with_sighash.len() - 1];
    let height = sig[0];
    if height == 255 {
        return None; // Stateless
    }
    let depth = usize::from(255u8.checked_sub(height)?);
    if depth == 0 || depth > 64 {
        return None;
    }
    let idx_bytes = depth.div_ceil(8);
    if 17 + idx_bytes > sig.len() {
        return None;
    }
    let mut val = 0u64;
    for &b in &sig[17..17 + idx_bytes] {
        val = (val << 8) | u64::from(b);
    }
    Some((depth, val))
}

/// Load, cryptographically replay, and audit all 8 real transactions in `mined-transactions.json`.
pub fn audit_mined_fixtures() -> Result<Vec<MinedTxAudit>> {
    let text = fs::read_to_string(fixtures_dir().join("mined-transactions.json"))
        .context("read hdk/fixtures/mined-transactions.json")?;
    let records = replay::replay(&text).context("replay mined-transactions.json")?;
    let txid_to_case: BTreeMap<Txid, String> =
        records.iter().map(|r| (r.txid, r.case.clone())).collect();

    let mut audits = Vec::with_capacity(records.len());
    for rec in &records {
        let inp0 = &rec.tx.input[0];
        let items: Vec<&[u8]> = inp0.witness.iter().collect();
        let (depth, has_drop32, has_sha256, sig_indices) = if items.len() >= 2 {
            let ctrl = items[items.len() - 1];
            let script = items[items.len() - 2];
            let d = (ctrl.len().saturating_sub(1)) / 32;
            let drop32 = script.len() >= 34 && script[0] == 32 && script[33] == 0x75;
            let sha = script.contains(&0xa8);
            let sig_count = items.len().saturating_sub(2).min(2);
            let mut idxs = Vec::with_capacity(sig_count);
            for item in items.iter().take(sig_count) {
                idxs.push(parse_shrincs_stateful_index(item));
            }
            (Some(d), drop32, sha, idxs)
        } else {
            (None, false, false, Vec::new())
        };
        let same_idx = sig_indices.len() == 2
            && sig_indices[0].is_some()
            && sig_indices[0] == sig_indices[1];
        let parent = txid_to_case.get(&inp0.previous_output.txid).cloned();

        audits.push(MinedTxAudit {
            case: rec.case.clone(),
            txid: rec.txid.to_string(),
            vbytes: rec.vbytes,
            input_count: rec.tx.input.len(),
            output_count: rec.tx.output.len(),
            input0_witness_items: items.len(),
            input0_p2mr_depth: depth,
            input0_has_drop32_tag: has_drop32,
            input0_has_sha256_hashlock: has_sha256,
            input0_sig_indices: sig_indices,
            input0_sigs_same_index: same_idx,
            output_values_sats: rec.tx.output.iter().map(|o| o.value.to_sat()).collect(),
            funding_parent_in_fixture: parent,
        });
    }
    Ok(audits)
}

/// Build a scenario matching the exact `wire-archive.json` terms/announcement, with fresh deterministic keys
/// so all schemes M0..M3 (including cooperative close) can be run on the identical contract terms.
pub fn scenario_from_wire_fixture(
    name: &str,
    profile: Profile,
    distinct_payout_scripts: bool,
) -> Result<LoanScenario> {
    let shared = load_shared_wire_fixture()?;
    let base_terms = &shared.archive.offer.terms;

    let mut outcomes = BTreeMap::new();
    let mut out_idx = 100u32;
    for (label, outs) in &base_terms.outcomes {
        if distinct_payout_scripts {
            let mut fresh_outs = Vec::with_capacity(outs.len());
            for o in outs {
                fresh_outs.push(TxOut {
                    value: o.value,
                    script_pubkey: det_payout_script(profile, b"wire-fresh-out", out_idx)?,
                });
                out_idx += 1;
            }
            outcomes.insert(label.clone(), fresh_outs);
        } else {
            outcomes.insert(label.clone(), outs.clone());
        }
    }
    let timeout = base_terms.timeout.as_ref().map(|t| {
        if distinct_payout_scripts {
            Timeout {
                height: t.height,
                outputs: t
                    .outputs
                    .iter()
                    .enumerate()
                    .map(|(j, o)| TxOut {
                        value: o.value,
                        script_pubkey: det_payout_script(
                            profile,
                            b"wire-fresh-timeout",
                            j as u32 + 1,
                        )
                        .expect("payout script"),
                    })
                    .collect(),
            }
        } else {
            t.clone()
        }
    });

    let opening = match shared.receipt {
        Receipt::Event { opening, .. } => opening,
        _ => anyhow::bail!("expected event receipt"),
    };
    let target_label = "repay".to_owned();
    let close_outputs = outcomes[&target_label].clone();

    let tag = format!("scen-{name}-{profile:?}");
    Ok(LoanScenario {
        name: name.to_owned(),
        profile,
        event_id: base_terms.event_id,
        source: base_terms.source,
        locked_sats: base_terms.locked_sats,
        exit_fee_sats: base_terms.exit_fee_sats,
        outcomes,
        timeout,
        oracle_keys: vec![base_terms.oracle],
        announcements: vec![shared.archive.offer.announcement],
        threshold: 1,
        target_label,
        target_votes: vec![(0, opening)],
        claim_label: "liquidate-07".to_owned(),
        close_outputs,
        close_fee_sats: base_terms.exit_fee_sats,
        borrower_exit_seed: det48(tag.as_bytes(), 1),
        lender_exit_seed: det48(tag.as_bytes(), 2),
        borrower_joint_seed: det48(tag.as_bytes(), 3),
        lender_joint_seed: det48(tag.as_bytes(), 4),
        nonce_borrower: det32(tag.as_bytes(), 5),
        nonce_lender: det32(tag.as_bytes(), 6),
        distinct_payout_scripts,
    })
}

/// Build a synthetic 52-outcome + timeout + joint (54-leaf, `d_sig=6`) loan matching standard partial-liquidation menus.
pub fn scenario_lots_52(name: &str, profile: Profile) -> Result<LoanScenario> {
    let locked_sats = 10_000_000u64;
    let exit_fee_sats = 10_000u64;
    let net = locked_sats - exit_fee_sats;

    let borrower_spk = det_payout_script(profile, b"lots52-borrower", 0)?;
    let mut outcomes = BTreeMap::new();
    outcomes.insert(
        "cancel".to_owned(),
        vec![TxOut {
            value: Amount::from_sat(net),
            script_pubkey: borrower_spk.clone(),
        }],
    );
    outcomes.insert(
        "repay".to_owned(),
        vec![TxOut {
            value: Amount::from_sat(net),
            script_pubkey: borrower_spk.clone(),
        }],
    );

    // 10 recipients × 5 partial liquidation percentages (50%, 60%, 70%, 85%, 100%) = 50 outcomes.
    let pcts = [50u64, 60, 70, 85, 100];
    for r in 1..=10u32 {
        let recip_spk = det_payout_script(profile, b"lots52-recip", r)?;
        for &pct in &pcts {
            let label = format!("liquidate-{r:02}-{pct:03}");
            let recip_sats = (net * pct) / 100;
            let change_sats = net - recip_sats;
            let mut outs = vec![TxOut {
                value: Amount::from_sat(recip_sats),
                script_pubkey: recip_spk.clone(),
            }];
            if change_sats > 0 {
                outs.push(TxOut {
                    value: Amount::from_sat(change_sats),
                    script_pubkey: borrower_spk.clone(),
                });
            }
            outcomes.insert(label, outs);
        }
    }

    let timeout = Some(Timeout {
        height: 500,
        outputs: vec![TxOut {
            value: Amount::from_sat(net),
            script_pubkey: borrower_spk,
        }],
    });

    let tag = format!("scen-{name}-{profile:?}");
    let event_id = det32(tag.as_bytes(), 10);
    let oracle_hmac = det32(tag.as_bytes(), 11);
    let oracle_signer = StatelessKey::from_seed(&det48(tag.as_bytes(), 12))?;
    let announcement = oracle::announce(&oracle_hmac, &oracle_signer, &event_id, outcomes.keys())?;

    let target_label = "liquidate-07-085".to_owned();
    let opening = oracle::opening(&oracle_hmac, &event_id, &target_label);
    let close_outputs = outcomes[&target_label].clone();
    let source = OutPoint::new(Txid::from_byte_array(det32(tag.as_bytes(), 13)), 0);

    Ok(LoanScenario {
        name: name.to_owned(),
        profile,
        event_id,
        source,
        locked_sats,
        exit_fee_sats,
        outcomes,
        timeout,
        oracle_keys: vec![oracle_signer.public_key()],
        announcements: vec![announcement],
        threshold: 1,
        target_label,
        target_votes: vec![(0, opening)],
        claim_label: "liquidate-03-070".to_owned(),
        close_outputs,
        close_fee_sats: exit_fee_sats,
        borrower_exit_seed: det48(tag.as_bytes(), 1),
        lender_exit_seed: det48(tag.as_bytes(), 2),
        borrower_joint_seed: det48(tag.as_bytes(), 3),
        lender_joint_seed: det48(tag.as_bytes(), 4),
        nonce_borrower: det32(tag.as_bytes(), 5),
        nonce_lender: det32(tag.as_bytes(), 6),
        distinct_payout_scripts: false,
    })
}

/// Build a synthetic 2-of-3 quorum 4-band + timeout + joint (6-leaf, `d_sig=3`) loan.
pub fn scenario_bands_2of3(name: &str, profile: Profile) -> Result<LoanScenario> {
    let locked_sats = 10_000_000u64;
    let exit_fee_sats = 10_000u64;
    let net = locked_sats - exit_fee_sats;

    let borrower_spk = det_payout_script(profile, b"bands-borrower", 0)?;
    let liq_spk = det_payout_script(profile, b"bands-liq", 1)?;

    let bands = [
        ("hdk-band-v1/16/0-19999", 90u64),
        ("hdk-band-v1/16/20000-24999", 70u64),
        ("hdk-band-v1/16/25000-30000", 40u64),
        ("hdk-band-v1/16/30001-65535", 0u64),
    ];
    let mut outcomes = BTreeMap::new();
    for (label, pct) in bands {
        let mut outs = Vec::new();
        if pct > 0 {
            let liq_sats = (net * pct) / 100;
            outs.push(TxOut {
                value: Amount::from_sat(liq_sats),
                script_pubkey: liq_spk.clone(),
            });
            outs.push(TxOut {
                value: Amount::from_sat(net - liq_sats),
                script_pubkey: borrower_spk.clone(),
            });
        } else {
            outs.push(TxOut {
                value: Amount::from_sat(net),
                script_pubkey: borrower_spk.clone(),
            });
        }
        outcomes.insert(label.to_owned(), outs);
    }

    let timeout = Some(Timeout {
        height: 500,
        outputs: vec![TxOut {
            value: Amount::from_sat(net),
            script_pubkey: borrower_spk,
        }],
    });

    let tag = format!("scen-{name}-{profile:?}");
    let event_id = det32(tag.as_bytes(), 20);
    let mut oracle_keys = Vec::new();
    let mut announcements = Vec::new();
    let mut hmac_keys = Vec::new();
    for k in 0..3u32 {
        let hmac_k = det32(tag.as_bytes(), 30 + k);
        let signer = StatelessKey::from_seed(&det48(tag.as_bytes(), 40 + k))?;
        let ann = oracle::announce(&hmac_k, &signer, &event_id, outcomes.keys())?;
        oracle_keys.push(signer.public_key());
        announcements.push(ann);
        hmac_keys.push(hmac_k);
    }

    let target_label = "hdk-band-v1/16/20000-24999".to_owned();
    let votes = vec![
        (0usize, oracle::opening(&hmac_keys[0], &event_id, &target_label)),
        (2usize, oracle::opening(&hmac_keys[2], &event_id, &target_label)),
    ];
    let close_outputs = outcomes[&target_label].clone();
    let source = OutPoint::new(Txid::from_byte_array(det32(tag.as_bytes(), 25)), 0);

    Ok(LoanScenario {
        name: name.to_owned(),
        profile,
        event_id,
        source,
        locked_sats,
        exit_fee_sats,
        outcomes,
        timeout,
        oracle_keys,
        announcements,
        threshold: 2,
        target_label,
        target_votes: votes,
        claim_label: "hdk-band-v1/16/0-19999".to_owned(),
        close_outputs,
        close_fee_sats: exit_fee_sats,
        borrower_exit_seed: det48(tag.as_bytes(), 1),
        lender_exit_seed: det48(tag.as_bytes(), 2),
        borrower_joint_seed: det48(tag.as_bytes(), 3),
        lender_joint_seed: det48(tag.as_bytes(), 4),
        nonce_borrower: det32(tag.as_bytes(), 5),
        nonce_lender: det32(tag.as_bytes(), 6),
        distinct_payout_scripts: false,
    })
}

impl LoanScenario {
    /// Convert into an upstream HDK v1 `Offer` for given `PartyKeys`.
    pub fn to_v1_offer(&self, borrower: PartyKeys, lender: PartyKeys) -> Result<Offer> {
        let terms = Terms {
            profile: self.profile,
            event_id: self.event_id,
            oracle: self.oracle_keys[0],
            source: self.source,
            reserve: None,
            locked_sats: self.locked_sats,
            exit_fee_sats: self.exit_fee_sats,
            outcomes: self.outcomes.clone(),
            timeout: self.timeout.clone(),
        };
        let policy = if self.oracle_keys.len() > 1 {
            Some(Policy {
                threshold: self.threshold,
                additional: self.oracle_keys[1..]
                    .iter()
                    .copied()
                    .zip(self.announcements[1..].iter().cloned())
                    .collect(),
                bits: None,
            })
        } else {
            None
        };
        let offer = Offer {
            terms,
            borrower,
            lender,
            announcement: self.announcements[0].clone(),
            policy,
            funding: None,
            timestamps: None,
            dlc: None,
            parent: None,
        };
        offer.validate()?;
        Ok(offer)
    }

    /// Build a public bulletin containing this scenario's real announcement plus `decoy_count`
    /// unrelated decoy announcements using the exact same label set and oracle count.
    pub fn public_bulletin(&self, decoy_count: usize) -> Vec<BulletinEvent> {
        let mut events = Vec::with_capacity(decoy_count + 1);
        events.push(BulletinEvent {
            name: self.name.clone(),
            event_id: self.event_id,
            threshold: usize::from(self.threshold),
            oracles: self
                .announcements
                .iter()
                .map(|a| a.commitments.clone())
                .collect(),
        });
        for d in 0..decoy_count {
            let decoy_event = det32(b"bulletin-decoy-event", d as u32 + 1);
            let mut oracles = Vec::with_capacity(self.announcements.len());
            for o_idx in 0..self.announcements.len() {
                let hmac_k = det32(b"bulletin-decoy-hmac", (d as u32 + 1) * 100 + o_idx as u32);
                let map = self
                    .outcomes
                    .keys()
                    .map(|lbl| {
                        let s = oracle::opening(&hmac_k, &decoy_event, lbl);
                        (lbl.clone(), oracle::commitment(&s))
                    })
                    .collect();
                oracles.push(map);
            }
            events.push(BulletinEvent {
                name: format!("decoy-{d:02}"),
                event_id: decoy_event,
                threshold: usize::from(self.threshold),
                oracles,
            });
        }
        events
    }
}
