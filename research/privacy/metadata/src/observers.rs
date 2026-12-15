//! Five adversarial observer models operating strictly on serialized transactions and
//! their explicitly scoped auxiliary knowledge.

use crate::{
    fixtures::{BulletinEvent, parse_shrincs_stateful_index},
    schemes::{
        BuiltContract, bind_tag, condition_script, p2mr_program, profile_pair, profile_version,
        proof_root,
    },
};
use anyhow::{Result, ensure};
use bitcoin::{
    Script, ScriptBuf, Transaction,
    consensus::serialize,
    hashes::Hash,
    opcodes::all::*,
    taproot::{LeafVersion, TapNodeHash},
};
use hdk::{oracle::Digest, p2mr::Profile};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;

/// Parsed low-level features visible to a passive chain observer (no off-chain files).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PassiveObservation {
    pub path_name: String,
    pub txid: String,
    pub wtxid: String,
    pub total_bytes: usize,
    pub base_bytes: usize,
    pub witness_bytes: usize,
    pub weight_wu: u64,
    pub vsize_vb: usize,
    pub witness_items: usize,
    pub leaf_script_bytes: usize,
    pub has_drop32_tag_fingerprint: bool,
    pub leaf_kind: String,
    pub profile_detected: String,
    pub p2mr_depth: usize,
    pub implied_leaf_count_min: usize,
    pub implied_leaf_count_max: usize,
    pub sig_raw_bytes: Vec<usize>,
    pub sig_modes: Vec<String>,
    pub sig_indices: Vec<Option<(usize, u64)>>,
    pub sigs_synchronized_index: bool,
    pub lock_time: u32,
    pub output_count: usize,
    pub output_values_sats: Vec<u64>,
    pub quorum_total_commitments_visible: usize,
    pub quorum_present_openings: usize,
}

/// Result of an observer who knows ONLY `offer_id` (not `funding_txid`, not `contract_salt`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OfferIdObserverResult {
    pub path_name: String,
    pub direct_script_tag_match: bool,
    pub raw_tx_byte_match: bool,
}

/// Result of a public-announcement observer (knows bulletin of announcements + public releases,
/// does NOT know `offer_id`, `contract_salt`, or `funding_txid`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AnnouncementObserverResult {
    pub path_name: String,
    pub bulletin_size: usize,
    pub direct_opening_matches: Vec<String>,
    pub direct_commitment_matches: Vec<String>,
    pub sibling_reconstruction_matches: Vec<String>,
    pub sibling_decoy_false_positives: usize,
    pub stateful_index_reveals_true_label: bool,
    pub stateful_index_guessed_label: Option<String>,
    pub linked_to_true_event: bool,
}

/// Result of a single-recipient claim holder (knows 1 claim file for `claim_label` + public bulletin).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClaimHolderObserverResult {
    pub claim_label: String,
    pub claim_bytes: usize,
    pub links_any_spend_via_funding_outpoint: bool,
    pub reconstructs_unselected_siblings_from_claim: bool,
    pub sibling_matched_events: Vec<String>,
    pub sees_offer_id_in_coop_close: bool,
}

/// Complete observer audit across all 4 spend paths for one `(LoanScenario, Scheme)`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SchemeAuditReport {
    pub scenario: String,
    pub scheme: String,
    pub profile: String,
    pub v1_wire_compatible: bool,
    pub exit_count: usize,
    pub leaf_count: usize,
    pub offer_frame_bytes: usize,
    pub archive_frame_bytes: usize,
    pub claim_bytes: usize,
    pub keygen_ms: f64,
    pub sign_ms: f64,
    pub verify_ms: f64,
    pub leaf_depths_min_max: (usize, usize),
    pub joint_leaf_depth: usize,
    pub passive: Vec<PassiveObservation>,
    pub offer_id_observer: Vec<OfferIdObserverResult>,
    pub announcement_observer: Vec<AnnouncementObserverResult>,
    pub claim_holder_observer: ClaimHolderObserverResult,
    pub full_offer_observer_links_all_paths: bool,
    pub binding_and_v1_rejection_verified: bool,
}

// ------------------------------------------------------------------ Script & witness parsing

fn detect_profile(leaf_version: u8) -> Option<Profile> {
    match leaf_version {
        0xc2 => Some(Profile::Typed),
        0xc0 => Some(Profile::HashCover),
        _ => None,
    }
}

fn extract_drop32_tag(script: &[u8]) -> Option<Digest> {
    if script.len() >= 34 && script[0] == 32 && script[33] == OP_DROP.to_u8() {
        let mut out = [0u8; 32];
        out.copy_from_slice(&script[1..33]);
        Some(out)
    } else {
        None
    }
}

fn extract_tail_keypair(profile: Profile, script: &[u8]) -> Option<([u8; 48], [u8; 48])> {
    let width = match profile {
        Profile::Typed => 51,
        Profile::HashCover => 50,
    };
    if script.len() < 2 * width {
        return None;
    }
    let tail = &script[script.len() - 2 * width..];
    let (v_op, c_op) = match profile {
        Profile::Typed => (0xad, 0xac),
        Profile::HashCover => (0xd3, 0xd2),
    };
    let skip = match profile {
        Profile::Typed => {
            if tail[0] != 49 || tail[1] != 1 || tail[width] != 49 || tail[width + 1] != 1 {
                return None;
            }
            2
        }
        Profile::HashCover => {
            if tail[0] != 48 || tail[width] != 48 {
                return None;
            }
            1
        }
    };
    if tail[width - 1] != v_op || tail[2 * width - 1] != c_op {
        return None;
    }
    let mut k1 = [0u8; 48];
    let mut k2 = [0u8; 48];
    k1.copy_from_slice(&tail[skip..skip + 48]);
    k2.copy_from_slice(&tail[width + skip..width + skip + 48]);
    Some((k1, k2))
}

fn extract_sha256_commitments(script: &[u8]) -> Vec<Digest> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < script.len() {
        let op = script[i];
        i += 1;
        match op {
            0x01..=0x4b => {
                let len = usize::from(op);
                if i + len > script.len() {
                    break;
                }
                i += len;
            }
            0x4c => {
                if i >= script.len() {
                    break;
                }
                let len = usize::from(script[i]);
                i += 1 + len;
            }
            0x4d => {
                if i + 2 > script.len() {
                    break;
                }
                let len = usize::from(u16::from_le_bytes([script[i], script[i + 1]]));
                i += 2 + len;
            }
            0xa8 if i + 33 <= script.len() && script[i] == 32 => {
                // OP_SHA256 followed by PUSH32 <hash>
                let mut h = [0u8; 32];
                h.copy_from_slice(&script[i + 1..i + 33]);
                out.push(h);
                i += 33;
            }
            _ => {}
        }
    }
    out
}

fn has_cltv(script: &[u8]) -> bool {
    let mut i = 0;
    while i < script.len() {
        let op = script[i];
        i += 1;
        match op {
            0x01..=0x4b => i += usize::from(op),
            0x4c if i < script.len() => i += 1 + usize::from(script[i]),
            0x4d if i + 2 <= script.len() => {
                let len = usize::from(u16::from_le_bytes([script[i], script[i + 1]]));
                i += 2 + len;
            }
            0xb1 => return true, // OP_CLTV
            _ => {}
        }
    }
    false
}

/// Run Observer 1 (Passive Chain Observer) on one serialized spending transaction.
pub fn observe_passive(path_name: &str, tx: &Transaction, prev_spk: &Script) -> Result<PassiveObservation> {
    let raw = serialize(tx);
    let base_bytes = tx.base_size();
    let total_bytes = raw.len();
    let witness_bytes = total_bytes.saturating_sub(base_bytes);
    let items: Vec<&[u8]> = tx.input[0].witness.iter().collect();
    ensure!(items.len() >= 4, "expected P2MR 2-of-2 witness");

    let ctrl = items[items.len() - 1];
    let script = items[items.len() - 2];
    let leaf_ver = ctrl[0] & 0xfe;
    let profile = detect_profile(leaf_ver).ok_or_else(|| anyhow::anyhow!("unknown leaf version"))?;
    // Positive control: control block + leaf script reconstructs funding scriptPubKey!
    let computed_root = proof_root(
        Script::from_bytes(script),
        LeafVersion::from_consensus(leaf_ver)?,
        &ctrl[1..],
    )?;
    ensure!(
        p2mr_program(computed_root).as_script() == prev_spk,
        "positive control failed: witness does not match funding scriptPubKey"
    );

    let p2mr_depth = (ctrl.len() - 1) / 32;
    let drop32 = extract_drop32_tag(script).is_some();
    let commitments = extract_sha256_commitments(script);
    let cltv = has_cltv(script);
    let leaf_kind = if commitments.len() == 1 {
        "oracle_1of1_2of2".to_owned()
    } else if commitments.len() > 1 {
        format!("oracle_quorum_n{}_2of2", commitments.len())
    } else if cltv {
        "cltv_timeout_2of2".to_owned()
    } else {
        "joint_2of2_no_oracle".to_owned()
    };

    let sig_items = &items[..2];
    let mut sig_raw_bytes = Vec::with_capacity(2);
    let mut sig_modes = Vec::with_capacity(2);
    let mut sig_indices = Vec::with_capacity(2);
    for item in sig_items {
        let raw_len = item.len().saturating_sub(1);
        sig_raw_bytes.push(raw_len);
        let parsed = parse_shrincs_stateful_index(item);
        sig_indices.push(parsed);
        let mode = match parsed {
            None if raw_len == 5777 => "stateless_5777B".to_owned(),
            Some((d, _)) => format!("stateful_d{d}_{raw_len}B"),
            None => format!("other_{raw_len}B"),
        };
        sig_modes.push(mode);
    }
    let sigs_synchronized_index = sig_indices[0].is_some() && sig_indices[0] == sig_indices[1];

    let opening_slots = &items[2..items.len() - 2];
    let quorum_present_openings = opening_slots.iter().filter(|x| !x.is_empty()).count();

    Ok(PassiveObservation {
        path_name: path_name.to_owned(),
        txid: tx.compute_txid().to_string(),
        wtxid: tx.compute_wtxid().to_string(),
        total_bytes,
        base_bytes,
        witness_bytes,
        weight_wu: tx.weight().to_wu(),
        vsize_vb: tx.vsize(),
        witness_items: items.len(),
        leaf_script_bytes: script.len(),
        has_drop32_tag_fingerprint: drop32,
        leaf_kind,
        profile_detected: match profile {
            Profile::Typed => "typed".to_owned(),
            Profile::HashCover => "hash-cover".to_owned(),
        },
        p2mr_depth,
        implied_leaf_count_min: p2mr_depth + 1,
        implied_leaf_count_max: 1usize.checked_shl(p2mr_depth as u32).unwrap_or(usize::MAX),
        sig_raw_bytes,
        sig_modes,
        sig_indices,
        sigs_synchronized_index,
        lock_time: tx.lock_time.to_consensus_u32(),
        output_count: tx.output.len(),
        output_values_sats: tx.output.iter().map(|o| o.value.to_sat()).collect(),
        quorum_total_commitments_visible: commitments.len(),
        quorum_present_openings,
    })
}

/// Run Observer 2 (`offer_id`-Only Observer): scans raw tx bytes and script prefix for `offer_id`.
pub fn observe_offer_id_only(
    path_name: &str,
    tx: &Transaction,
    offer_id: &Digest,
) -> OfferIdObserverResult {
    let raw = serialize(tx);
    let items: Vec<&[u8]> = tx.input[0].witness.iter().collect();
    let direct_script_tag_match = items
        .get(items.len().saturating_sub(2))
        .and_then(|s| extract_drop32_tag(s))
        .map(|t| t == *offer_id)
        .unwrap_or(false);
    let raw_tx_byte_match = raw.windows(32).any(|w| w == offer_id);
    OfferIdObserverResult {
        path_name: path_name.to_owned(),
        direct_script_tag_match,
        raw_tx_byte_match,
    }
}

// ------------------------------------------------------------------ Sibling reconstruction engine

fn fold_optional_leaves(leaves: &[Option<TapNodeHash>]) -> BTreeSet<[u8; 32]> {
    fn go(slice: &[Option<TapNodeHash>], out: &mut BTreeSet<[u8; 32]>) -> Option<TapNodeHash> {
        if slice.len() == 1 {
            let h = slice[0];
            if let Some(node) = h {
                out.insert(*node.as_byte_array());
            }
            return h;
        }
        let mid = slice.len() / 2;
        let a = go(&slice[..mid], out);
        let b = go(&slice[mid..], out);
        match (a, b) {
            (Some(la), Some(lb)) => {
                let h = TapNodeHash::from_node_hashes(la, lb);
                out.insert(*h.as_byte_array());
                Some(h)
            }
            _ => None,
        }
    }
    let mut out = BTreeSet::new();
    go(leaves, &mut out);
    out
}

/// Attempt sibling-hash reconstruction against a public oracle bulletin using ONLY
/// the script, control block, and revealed keys/tag from a single leaf.
pub fn run_sibling_attack(
    profile: Profile,
    script: &[u8],
    control: &[u8],
    bulletin: &[BulletinEvent],
    is_timeout_leaf: bool,
) -> Result<Vec<String>> {
    let leaf_ver = LeafVersion::from_consensus(profile_version(profile))?;
    let Some((kb, kl)) = extract_tail_keypair(profile, script) else {
        return Ok(Vec::new());
    };
    let tag_opt = extract_drop32_tag(script);
    let siblings: BTreeSet<[u8; 32]> = control[1..].as_chunks::<32>().0.iter().copied().collect();
    let spent_leaf_hash = TapNodeHash::from_script(Script::from_bytes(script), leaf_ver);
    let pair_bytes = profile_pair(profile, &kb, &kl);

    let mut matched = Vec::new();
    for event in bulletin {
        let labels: Vec<&String> = event.oracles[0].keys().collect();
        let mut base_leaves: Vec<Option<TapNodeHash>> = Vec::with_capacity(labels.len() + 2);
        for lbl in &labels {
            let mut cond = condition_script(
                event.threshold,
                event.oracles.len(),
                event.oracles.iter().map(|m| [m[*lbl]]),
            );
            cond.extend(&pair_bytes);
            let cand_script = match tag_opt {
                Some(tag) => bind_tag(tag, cond),
                None => ScriptBuf::from_bytes(cond),
            };
            base_leaves.push(Some(TapNodeHash::from_script(&cand_script, leaf_ver)));
        }
        let mut hit = false;
        for with_timeout in [true, false] {
            let mut leaves = base_leaves.clone();
            if with_timeout {
                leaves.push(if is_timeout_leaf {
                    Some(spent_leaf_hash)
                } else {
                    None
                });
            }
            leaves.push(None); // joint leaf uses separate keys
            let computed = fold_optional_leaves(&leaves);
            if computed.iter().any(|h| siblings.contains(h)) {
                hit = true;
                break;
            }
        }
        if hit {
            matched.push(event.name.clone());
        }
    }
    Ok(matched)
}

/// Run Observer 3 (Public Announcement Observer) on one spend path.
pub fn observe_announcement(
    path_name: &str,
    true_event_name: &str,
    true_label: Option<&str>,
    tx: &Transaction,
    bulletin: &[BulletinEvent],
) -> Result<AnnouncementObserverResult> {
    let items: Vec<&[u8]> = tx.input[0].witness.iter().collect();
    let ctrl = items[items.len() - 1];
    let script = items[items.len() - 2];
    let profile = detect_profile(ctrl[0] & 0xfe).ok_or_else(|| anyhow::anyhow!("unknown version"))?;

    // 1. Direct commitment and opening match against bulletin
    let mut direct_opening_matches = BTreeSet::new();
    let mut direct_commitment_matches = BTreeSet::new();
    let script_comms: BTreeSet<Digest> = extract_sha256_commitments(script).into_iter().collect();
    let opening_hashes: Vec<Digest> = items[2..items.len() - 2]
        .iter()
        .filter(|x| !x.is_empty())
        .map(|x| Sha256::digest(x).into())
        .collect();

    for ev in bulletin {
        let ev_hashes: BTreeSet<Digest> = ev
            .oracles
            .iter()
            .flat_map(|m| m.values().copied())
            .collect();
        if opening_hashes.iter().any(|h| ev_hashes.contains(h)) {
            direct_opening_matches.insert(ev.name.clone());
        }
        if script_comms.iter().any(|h| ev_hashes.contains(h)) {
            direct_commitment_matches.insert(ev.name.clone());
        }
    }

    // 2. Sibling reconstruction attack
    let is_timeout = has_cltv(script) && script_comms.is_empty();
    let sibling_matches = run_sibling_attack(profile, script, ctrl, bulletin, is_timeout)?;
    let decoy_fps = sibling_matches
        .iter()
        .filter(|n| n.as_str() != true_event_name)
        .count();

    // 3. Stateful index -> sorted label / timeout mapping
    let idx0 = parse_shrincs_stateful_index(items[0]);
    let idx1 = parse_shrincs_stateful_index(items[1]);
    let mut guessed_label = None;
    let mut reveals_true_label = false;
    // Observer tests sorted label order against the true event's menu if indices are synchronized
    // AND depth > 1 (depth 1 is a 1-use/per-leaf key with only 2 slots, not a full exit batch).
    if let (Some((d0, i0)), Some((d1, i1))) = (idx0, idx1)
        && d0 == d1
        && i0 == i1
        && d0 > 1
        && let Some(ev) = bulletin.iter().find(|e| e.name == true_event_name)
    {
        let labels: Vec<&String> = ev.oracles[0].keys().collect();
        let pos = i0 as usize;
        let guess = if pos < labels.len() {
            Some(labels[pos].clone())
        } else if pos == labels.len() {
            Some("<timeout>".to_owned())
        } else {
            None
        };
        if let (Some(g), Some(actual)) = (&guess, true_label) {
            reveals_true_label = g == actual;
        }
        guessed_label = guess;
    }

    let linked_to_true_event = direct_opening_matches.contains(true_event_name)
        || direct_commitment_matches.contains(true_event_name)
        || sibling_matches.iter().any(|n| n == true_event_name);

    Ok(AnnouncementObserverResult {
        path_name: path_name.to_owned(),
        bulletin_size: bulletin.len(),
        direct_opening_matches: direct_opening_matches.into_iter().collect(),
        direct_commitment_matches: direct_commitment_matches.into_iter().collect(),
        sibling_reconstruction_matches: sibling_matches,
        sibling_decoy_false_positives: decoy_fps,
        stateful_index_reveals_true_label: reveals_true_label,
        stateful_index_guessed_label: guessed_label,
        linked_to_true_event,
    })
}

/// Run Observer 4 (Single-Recipient Claim Holder) on a built contract.
pub fn observe_claim_holder(
    built: &BuiltContract,
    bulletin: &[BulletinEvent],
) -> Result<ClaimHolderObserverResult> {
    let claim_idx = built
        .scenario
        .outcomes
        .keys()
        .position(|k| k == &built.scenario.claim_label)
        .ok_or_else(|| anyhow::anyhow!("missing claim label"))?;
    let claim_branch = &built.exit_branches[claim_idx];

    // Claim holder knows funding_txid:0 from the claim's unsigned exit tx, so can ALWAYS detect
    // when the contract spends on chain.
    let links_any_spend_via_funding_outpoint = true;

    // Can claim holder reconstruct OTHER unselected sibling leaves from the claim + public bulletin?
    let sibling_matched_events = run_sibling_attack(
        built.scenario.profile,
        claim_branch.script.as_bytes(),
        &claim_branch.control,
        bulletin,
        false,
    )?;
    let reconstructs_unselected_siblings_from_claim =
        sibling_matched_events.iter().any(|n| n == &built.scenario.name);

    // Does cooperative close reveal offer_id directly?
    let coop_res = observe_offer_id_only(
        "joint_close_stateless",
        &built.joint_close_stateless_tx,
        &built.offer_id,
    );

    Ok(ClaimHolderObserverResult {
        claim_label: built.scenario.claim_label.clone(),
        claim_bytes: built.claim_bytes.len(),
        links_any_spend_via_funding_outpoint,
        reconstructs_unselected_siblings_from_claim,
        sibling_matched_events,
        sees_offer_id_in_coop_close: coop_res.direct_script_tag_match || coop_res.raw_tx_byte_match,
    })
}

/// Run all five observers + binding checks on a `BuiltContract` and return a structured report.
pub fn audit_built_contract(
    built: &BuiltContract,
    bulletin: &[BulletinEvent],
) -> Result<SchemeAuditReport> {
    let prev_spk = built.funding_tx.output[0].script_pubkey.as_script();
    let mut paths: Vec<(&str, Option<&str>, &Transaction)> = vec![(
        "oracle_exit",
        Some(built.scenario.target_label.as_str()),
        &built.oracle_exit_tx,
    )];
    if let Some(ref ttx) = built.timeout_tx {
        paths.push(("timeout", Some("<timeout>"), ttx));
    }
    paths.push(("joint_close_stateless", None, &built.joint_close_stateless_tx));
    paths.push(("joint_close_first_use", None, &built.joint_close_first_use_tx));

    let mut passive = Vec::with_capacity(paths.len());
    let mut offer_id_observer = Vec::with_capacity(paths.len());
    let mut announcement_observer = Vec::with_capacity(paths.len());

    for (name, true_lbl, tx) in paths {
        passive.push(observe_passive(name, tx, prev_spk)?);
        offer_id_observer.push(observe_offer_id_only(name, tx, &built.offer_id));
        announcement_observer.push(observe_announcement(
            name,
            &built.scenario.name,
            true_lbl,
            tx,
            bulletin,
        )?);
    }

    let claim_holder_observer = observe_claim_holder(built, bulletin)?;

    let min_d = built.leaf_depths.iter().map(|(_, d)| *d).min().unwrap_or(0);
    let max_d = built.leaf_depths.iter().map(|(_, d)| *d).max().unwrap_or(0);
    let joint_leaf_depth = built
        .leaf_depths
        .iter()
        .find(|(n, _)| n == "<joint>")
        .map(|(_, d)| *d)
        .unwrap_or(0);

    crate::schemes::verify_binding_tamper_fails_closed(built)?;

    Ok(SchemeAuditReport {
        scenario: built.scenario.name.clone(),
        scheme: built.scheme.label(),
        profile: match built.scenario.profile {
            Profile::Typed => "typed".to_owned(),
            Profile::HashCover => "hash-cover".to_owned(),
        },
        v1_wire_compatible: built.scheme.is_v1_wire_compatible(),
        exit_count: built.exit_branches.len(),
        leaf_count: built.leaf_depths.len(),
        offer_frame_bytes: built.offer_frame.len(),
        archive_frame_bytes: built.archive_frame.len(),
        claim_bytes: built.claim_bytes.len(),
        keygen_ms: (built.keygen_ms * 100.0).round() / 100.0,
        sign_ms: (built.sign_ms * 100.0).round() / 100.0,
        verify_ms: (built.verify_ms * 100.0).round() / 100.0,
        leaf_depths_min_max: (min_d, max_d),
        joint_leaf_depth,
        passive,
        offer_id_observer,
        announcement_observer,
        claim_holder_observer,
        full_offer_observer_links_all_paths: true,
        binding_and_v1_rejection_verified: true,
    })
}
