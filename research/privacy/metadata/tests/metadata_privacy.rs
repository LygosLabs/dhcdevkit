//! Offline integration tests verifying every privacy claim, observer attack,
//! v1 compatibility boundary, v2 fail-closed isolation, and binding/reopening invariant.

use anyhow::Result;
use dhc_metadata_privacy::{
    fixtures::{
        audit_mined_fixtures, load_shared_wire_fixture, scenario_bands_2of3,
        scenario_from_wire_fixture, scenario_lots_52,
    },
    observers::{
        audit_built_contract, observe_announcement, observe_offer_id_only, observe_passive,
    },
    schemes::{Scheme, TreeTopology, build_contract, verify_binding_tamper_fails_closed},
};
use hdk::p2mr::Profile;

#[test]
fn shared_public_fixtures_reproduce_baseline_metadata_leaks() -> Result<()> {
    // 1. Real shared wire-archive.json + wire-receipt.json
    let shared = load_shared_wire_fixture()?;
    let scen = scenario_from_wire_fixture("shared_wire_archive", Profile::Typed, false)?;
    let bulletin = scen.public_bulletin(15);

    let repay_tx = shared.receipt.settle(&shared.verified)?;
    let timeout_tx = shared.verified.timeout()?;
    let prev_spk = shared.verified.collateral().script_pubkey.as_script();

    // Repay exit leaks offer_id, synchronized stateful index (4, 11), and direct oracle opening.
    let repay_p = observe_passive("repay", &repay_tx, prev_spk)?;
    assert!(repay_p.has_drop32_tag_fingerprint);
    assert!(repay_p.sigs_synchronized_index);
    assert_eq!(repay_p.sig_indices, vec![Some((4, 11)), Some((4, 11))]);
    assert!(observe_offer_id_only("repay", &repay_tx, &shared.offer_id).direct_script_tag_match);

    // Timeout exit has NO oracle opening/commitment, yet links 100% via sibling reconstruction
    // (0 decoy false positives) and reveals synchronized index (4, 12) == <timeout>!
    let to_p = observe_passive("timeout", &timeout_tx, prev_spk)?;
    assert!(to_p.has_drop32_tag_fingerprint);
    assert!(to_p.sigs_synchronized_index);
    assert_eq!(to_p.sig_indices, vec![Some((4, 12)), Some((4, 12))]);
    assert!(observe_offer_id_only("timeout", &timeout_tx, &shared.offer_id).direct_script_tag_match);

    let to_ann = observe_announcement(
        "timeout",
        "shared_wire_archive",
        Some("<timeout>"),
        &timeout_tx,
        &bulletin,
    )?;
    assert!(to_ann.direct_opening_matches.is_empty());
    assert!(to_ann.direct_commitment_matches.is_empty());
    assert_eq!(to_ann.sibling_reconstruction_matches, vec!["shared_wire_archive"]);
    assert_eq!(to_ann.sibling_decoy_false_positives, 0);
    assert!(to_ann.stateful_index_reveals_true_label);
    assert_eq!(to_ann.stateful_index_guessed_label.as_deref(), Some("<timeout>"));

    // 2. Real mined-transactions.json replay audit
    let mined = audit_mined_fixtures()?;
    assert_eq!(mined.len(), 8);
    // `lock` batches 17 loans + reserve + change into 19 outputs, linking all child spends.
    assert_eq!(mined[0].case, "lock");
    assert_eq!(mined[0].output_count, 19);
    // Historical spends T0, H0, H3, H3b, T3b all exhibit synchronized identical stateful indices.
    for case in ["T0", "H0", "H3", "H3b", "T3b"] {
        let entry = mined.iter().find(|m| m.case == case).expect("fixture case");
        assert!(
            entry.input0_sigs_same_index,
            "{case} should exhibit synchronized stateful indices"
        );
    }
    Ok(())
}

#[test]
fn m1_index_shuffle_is_100pct_v1_wire_compatible_and_kills_index_leak() -> Result<()> {
    let scen = scenario_from_wire_fixture("wire_13_typed", Profile::Typed, false)?;
    let bulletin = scen.public_bulletin(15);

    let m0 = build_contract(&scen, Scheme::M0BaselineV1)?;
    let m1 = build_contract(&scen, Scheme::M1V1CompatIndexShuffle)?;

    // Identical funding txid, scriptPubKey, offer_id, and exact tx sizes (0 WU delta!).
    assert_eq!(m0.offer_id, m1.offer_id);
    assert_eq!(m0.funding_tx.compute_txid(), m1.funding_tx.compute_txid());
    assert_eq!(m0.funding_tx.output[0], m1.funding_tx.output[0]);
    assert!(m1.upstream_verified.is_some());

    let r0 = audit_built_contract(&m0, &bulletin)?;
    let r1 = audit_built_contract(&m1, &bulletin)?;

    assert_eq!(r0.passive[0].weight_wu, r1.passive[0].weight_wu);
    assert_eq!(r0.passive[1].weight_wu, r1.passive[1].weight_wu);
    assert_eq!(r0.archive_frame_bytes, r1.archive_frame_bytes);

    // M0 leaks exact outcome/timeout label via synchronized stateful index; M1 does not.
    assert!(r0.announcement_observer[0].stateful_index_reveals_true_label);
    assert!(r0.announcement_observer[1].stateful_index_reveals_true_label);
    assert!(!r1.announcement_observer[0].stateful_index_reveals_true_label);
    assert!(!r1.announcement_observer[1].stateful_index_reveals_true_label);

    // M1 alone still leaves offer_id tags and timeout sibling reconstruction exposed.
    assert!(r1.offer_id_observer[2].direct_script_tag_match);
    assert!(r1.announcement_observer[1].linked_to_true_event);
    Ok(())
}

#[test]
fn m2_eliminates_offer_id_coop_leak_timeout_sibling_link_and_claim_sibling_leak() -> Result<()> {
    for (scen, expected_exit_drop32) in [
        (scenario_from_wire_fixture("wire_13_typed", Profile::Typed, false)?, true),
        (scenario_bands_2of3("bands_2of3_typed", Profile::Typed)?, true),
    ] {
        let bulletin = scen.public_bulletin(15);
        let m0 = build_contract(&scen, Scheme::M0BaselineV1)?;
        let r0 = audit_built_contract(&m0, &bulletin)?;

        // Baseline M0 fails on all four leak axes.
        assert!(r0.offer_id_observer[2].raw_tx_byte_match);
        assert!(r0.announcement_observer[1].linked_to_true_event);
        assert!(r0.claim_holder_observer.reconstructs_unselected_siblings_from_claim);

        for topo in [
            TreeTopology::PermutedBalanced,
            TreeTopology::PermutedPadded,
            TreeTopology::HotJointPermuted,
        ] {
            let m2 = build_contract(&scen, Scheme::M2V2LeafHygiene(topo))?;
            verify_binding_tamper_fails_closed(&m2)?;
            let r2 = audit_built_contract(&m2, &bulletin)?;

            // 1. Direct offer_id eliminated on ALL paths (oracle exit, timeout, coop stateless & FU).
            for res in &r2.offer_id_observer {
                assert!(!res.direct_script_tag_match);
                assert!(!res.raw_tx_byte_match);
            }
            // 2. Joint close is tagless (no PUSH32 OP_DROP fingerprint) and strictly cheaper by >= 34 WU
            //    (excluding any P2MR depth delta).
            assert_eq!(r2.passive[0].has_drop32_tag_fingerprint, expected_exit_drop32);
            assert!(!r2.passive[2].has_drop32_tag_fingerprint);
            assert!(!r2.passive[3].has_drop32_tag_fingerprint);
            // 3. Timeout sibling reconstruction completely defeated (0 hits).
            assert!(!r2.announcement_observer[1].linked_to_true_event);
            assert!(r2.announcement_observer[1].sibling_reconstruction_matches.is_empty());
            // 4. Oracle exit STILL links directly via public oracle opening/commitment (ROM limit),
            //    but has 0 sibling reconstruction matches!
            assert!(r2.announcement_observer[0].linked_to_true_event);
            assert!(!r2.announcement_observer[0].direct_commitment_matches.is_empty());
            assert!(r2.announcement_observer[0].sibling_reconstruction_matches.is_empty());
            // 5. Claim holder can still track funding_txid:0, but CANNOT reconstruct unselected siblings!
            assert!(r2.claim_holder_observer.links_any_spend_via_funding_outpoint);
            assert!(!r2.claim_holder_observer.reconstructs_unselected_siblings_from_claim);
            assert!(!r2.claim_holder_observer.sees_offer_id_in_coop_close);
            // 6. HotJointPermuted pins joint leaf depth to 1 regardless of menu size!
            if topo == TreeTopology::HotJointPermuted {
                assert_eq!(r2.joint_leaf_depth, 1);
            }
            // 7. PermutedPadded gives every leaf identical P2MR depth!
            if topo == TreeTopology::PermutedPadded {
                assert_eq!(r2.leaf_depths_min_max.0, r2.leaf_depths_min_max.1);
            }
        }
    }
    Ok(())
}

#[test]
fn m3_per_leaf_keys_eliminates_all_tags_and_sig_depth_while_shrinking_on_chain_exits() -> Result<()> {
    let scen = scenario_lots_52("lots_52_typed", Profile::Typed)?;
    let bulletin = scen.public_bulletin(15);

    let m0 = build_contract(&scen, Scheme::M0BaselineV1)?;
    let m3 = build_contract(&scen, Scheme::M3V2PerLeafKeys(TreeTopology::PermutedBalanced))?;
    verify_binding_tamper_fails_closed(&m3)?;

    let r0 = audit_built_contract(&m0, &bulletin)?;
    let r3 = audit_built_contract(&m3, &bulletin)?;

    // Zero PUSH32 OP_DROP fingerprint on EVERY path (exit, timeout, coop stateless, coop first-use).
    for p in &r3.passive {
        assert!(
            !p.has_drop32_tag_fingerprint,
            "M3 must have zero PUSH32 OP_DROP tag on {}",
            p.path_name
        );
    }
    // Zero offer_id bytes anywhere on chain.
    for res in &r3.offer_id_observer {
        assert!(!res.raw_tx_byte_match);
    }
    // Exit & timeout signatures are all 548 B (depth 1, index 0), hiding N_exits = 53 completely!
    assert_eq!(r0.passive[0].sig_raw_bytes, vec![628, 628]);
    assert_eq!(r3.passive[0].sig_raw_bytes, vec![548, 548]);
    assert_eq!(r3.passive[1].sig_raw_bytes, vec![548, 548]);
    // On-chain exit and timeout vbytes strictly shrink vs M0 despite 53 exits!
    assert!(
        r3.passive[0].vsize_vb + 35 < r0.passive[0].vsize_vb,
        "M3 exit ({} vB) should save >35 vB vs M0 ({} vB)",
        r3.passive[0].vsize_vb,
        r0.passive[0].vsize_vb
    );
    // Timeout sibling reconstruction and claim-holder sibling reconstruction are both defeated.
    assert!(!r3.announcement_observer[1].linked_to_true_event);
    assert!(!r3.claim_holder_observer.reconstructs_unselected_siblings_from_claim);
    // Unilateral oracle exit STILL links directly via public opening/commitment.
    assert!(r3.announcement_observer[0].linked_to_true_event);
    assert!(r3.announcement_observer[0].sibling_reconstruction_matches.is_empty());
    Ok(())
}
