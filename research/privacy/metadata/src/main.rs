//! CLI runner for the DHC metadata privacy research prototype.
//!
//! Runs completely offline against shared public HDK fixtures and deterministic synthetic loans,
//! writing machine-readable JSON results to `results/summary.json` (or `--out <path>`).

use anyhow::Result;
use dhc_metadata_privacy::{
    fixtures::{
        MinedTxAudit, audit_mined_fixtures, det32, load_shared_wire_fixture, scenario_bands_2of3,
        scenario_from_wire_fixture, scenario_lots_52,
    },
    observers::{
        AnnouncementObserverResult, OfferIdObserverResult, PassiveObservation, SchemeAuditReport,
        audit_built_contract, observe_announcement, observe_offer_id_only, observe_passive,
    },
    schemes::{Scheme, TreeTopology, build_contract, sample_stateful_indices},
};
use hdk::p2mr::Profile;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, env, fs, path::PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SharedFixtureAudit {
    offer_id_hex: String,
    exit_count: usize,
    distinct_borrower_payout_scripts: usize,
    repay_passive: PassiveObservation,
    repay_offer_id: OfferIdObserverResult,
    repay_announcement: AnnouncementObserverResult,
    timeout_passive: PassiveObservation,
    timeout_offer_id: OfferIdObserverResult,
    timeout_announcement: AnnouncementObserverResult,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct IndexShuffleMonteCarlo {
    trials: usize,
    d_sig: u8,
    exit_count: usize,
    expected_sync_rate: f64,
    observed_sync_rate: f64,
    expected_identity_hit_rate: f64,
    observed_borrower_identity_hit_rate: f64,
    observed_lender_identity_hit_rate: f64,
    max_index_observed: u64,
    tree_capacity: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FullSummary {
    shared_wire_fixture: SharedFixtureAudit,
    mined_fixtures: Vec<MinedTxAudit>,
    index_shuffle_monte_carlo: IndexShuffleMonteCarlo,
    scheme_comparisons: Vec<SchemeAuditReport>,
}

fn audit_shared_wire_fixture() -> Result<SharedFixtureAudit> {
    let shared = load_shared_wire_fixture()?;
    let scenario = scenario_from_wire_fixture("shared_wire_archive", Profile::Typed, false)?;
    let bulletin = scenario.public_bulletin(15);

    let repay_tx = shared.receipt.settle(&shared.verified)?;
    let timeout_tx = shared.verified.timeout()?;
    let prev_spk = shared.verified.collateral().script_pubkey.as_script();

    // Count distinct payout scripts across all borrower-receiving outputs in wire-archive.json.
    let mut borrower_spks = BTreeSet::new();
    for (lbl, outs) in &shared.archive.offer.terms.outcomes {
        if lbl == "repay" || lbl == "cancel" {
            borrower_spks.insert(outs[0].script_pubkey.clone());
        } else if outs.len() >= 2 {
            borrower_spks.insert(outs[1].script_pubkey.clone());
        }
    }
    if let Some(ref t) = shared.archive.offer.terms.timeout {
        borrower_spks.insert(t.outputs[0].script_pubkey.clone());
    }

    Ok(SharedFixtureAudit {
        offer_id_hex: hex::encode(shared.offer_id),
        exit_count: shared.archive.offer.terms.exit_count(),
        distinct_borrower_payout_scripts: borrower_spks.len(),
        repay_passive: observe_passive("repay_exit", &repay_tx, prev_spk)?,
        repay_offer_id: observe_offer_id_only("repay_exit", &repay_tx, &shared.offer_id),
        repay_announcement: observe_announcement(
            "repay_exit",
            "shared_wire_archive",
            Some("repay"),
            &repay_tx,
            &bulletin,
        )?,
        timeout_passive: observe_passive("timeout_exit", &timeout_tx, prev_spk)?,
        timeout_offer_id: observe_offer_id_only("timeout_exit", &timeout_tx, &shared.offer_id),
        timeout_announcement: observe_announcement(
            "timeout_exit",
            "shared_wire_archive",
            Some("<timeout>"),
            &timeout_tx,
            &bulletin,
        )?,
    })
}

fn run_index_shuffle_monte_carlo() -> IndexShuffleMonteCarlo {
    let trials = 1_000usize;
    let d_sig = 6u8;
    let exit_count = 53usize;
    let capacity = 1u64 << d_sig;
    let mut sync_hits = 0usize;
    let mut b_id_hits = 0usize;
    let mut l_id_hits = 0usize;
    let mut total_exits = 0usize;
    let mut max_idx = 0u64;

    for t in 0..trials as u32 {
        let b_pos = sample_stateful_indices(d_sig, exit_count, &det32(b"mc-borrower", t));
        let l_pos = sample_stateful_indices(d_sig, exit_count, &det32(b"mc-lender", t));
        for i in 0..exit_count {
            total_exits += 1;
            if b_pos[i] == l_pos[i] {
                sync_hits += 1;
            }
            if b_pos[i] == i as u64 {
                b_id_hits += 1;
            }
            if l_pos[i] == i as u64 {
                l_id_hits += 1;
            }
            max_idx = max_idx.max(b_pos[i]).max(l_pos[i]);
        }
    }

    IndexShuffleMonteCarlo {
        trials,
        d_sig,
        exit_count,
        expected_sync_rate: 1.0 / (capacity as f64),
        observed_sync_rate: (sync_hits as f64) / (total_exits as f64),
        expected_identity_hit_rate: 1.0 / (capacity as f64),
        observed_borrower_identity_hit_rate: (b_id_hits as f64) / (total_exits as f64),
        observed_lender_identity_hit_rate: (l_id_hits as f64) / (total_exits as f64),
        max_index_observed: max_idx,
        tree_capacity: capacity,
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    let out_path = args
        .windows(2)
        .find(|w| w[0] == "--out")
        .map(|w| PathBuf::from(&w[1]));

    let shared_wire_fixture = audit_shared_wire_fixture()?;
    let mined_fixtures = audit_mined_fixtures()?;
    let index_shuffle_monte_carlo = run_index_shuffle_monte_carlo();

    let scenarios = vec![
        scenario_from_wire_fixture("wire_13_typed", Profile::Typed, false)?,
        scenario_lots_52("lots_52_typed", Profile::Typed)?,
        scenario_lots_52("lots_52_hashcover", Profile::HashCover)?,
        scenario_bands_2of3("bands_2of3_typed", Profile::Typed)?,
    ];

    let schemes = [
        Scheme::M0BaselineV1,
        Scheme::M1V1CompatIndexShuffle,
        Scheme::M2V2LeafHygiene(TreeTopology::PermutedBalanced),
        Scheme::M2V2LeafHygiene(TreeTopology::PermutedPadded),
        Scheme::M2V2LeafHygiene(TreeTopology::HotJointPermuted),
        Scheme::M3V2PerLeafKeys(TreeTopology::PermutedBalanced),
        Scheme::M3V2PerLeafKeys(TreeTopology::HotJointPermuted),
    ];

    let mut scheme_comparisons = Vec::new();
    for scen in &scenarios {
        let bulletin = scen.public_bulletin(15);
        for &scheme in &schemes {
            let built = build_contract(scen, scheme)?;
            let report = audit_built_contract(&built, &bulletin)?;
            println!(
                "{:<18} | {:<38} | exit={:>3}vB timeout={:>3}vB close(S/FU)={:>4}/{:>3}vB | to_sib={} idx_lbl={} coop_oid={} drop32(e/j)={}/{} | kg={:>6.1}ms arch={:>7}B",
                report.scenario,
                report.scheme,
                report.passive[0].vsize_vb,
                report.passive[1].vsize_vb,
                report.passive[2].vsize_vb,
                report.passive[3].vsize_vb,
                report.announcement_observer[1].linked_to_true_event,
                report.announcement_observer[1].stateful_index_reveals_true_label,
                report.offer_id_observer[2].raw_tx_byte_match,
                report.passive[0].has_drop32_tag_fingerprint,
                report.passive[2].has_drop32_tag_fingerprint,
                report.keygen_ms,
                report.archive_frame_bytes,
            );
            scheme_comparisons.push(report);
        }
    }

    let summary = FullSummary {
        shared_wire_fixture,
        mined_fixtures,
        index_shuffle_monte_carlo,
        scheme_comparisons,
    };

    if let Some(path) = out_path {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, serde_json::to_string_pretty(&summary)?)?;
        eprintln!("Wrote summary JSON to {}", path.display());
    }
    Ok(())
}
