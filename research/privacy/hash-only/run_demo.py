"""Reproducible runner for hash-only DHC privacy constructions and no-go demonstrations.

Usage:
    python3 run_demo.py [--json]

Uses only synthetic public fixtures and Python standard library. No network I/O,
no real keys, no real funds, no files modified outside this directory.
"""

from __future__ import annotations

import json
import sys

from constructions import (
    OUTCOME_LABELS,
    PublicOracle,
    audit_spend,
    build_dhc,
    build_optimistic_dispute_dhc,
    demo_failed_hash_attempts,
    standard_payouts,
    synthetic_seed,
)
from script_vm import Profile, ScriptError, sha256, verify_p2mr_spend


def run_all(profile: Profile = Profile.TYPED) -> dict:
    oracle = PublicOracle("synth-oracle-0")

    # Build a public bulletin with 1 target event + 5 unrelated decoy events
    target_event_id = sha256(b"dhc-research/event/target")
    bulletin = {"target-event": oracle.announce(target_event_id)}
    for i in range(1, 6):
        decoy_id = sha256(f"dhc-research/event/decoy-{i}".encode("ascii"))
        bulletin[f"decoy-{i}"] = oracle.announce(decoy_id)

    target_ann = bulletin["target-event"]
    target_label = "liquidate-tier-1"
    unused_label = "liquidate-tier-2"

    # Decide the public event (and decoys) on the public bulletin
    public_openings: dict[str, dict[str, bytes]] = {
        "target-event": {target_label: oracle.decide_public(target_event_id, target_label)}
    }
    for i in range(1, 6):
        decoy_id = bulletin[f"decoy-{i}"].event_id
        lbl = OUTCOME_LABELS[i % len(OUTCOME_LABELS)]
        public_openings[f"decoy-{i}"] = {lbl: oracle.decide_public(decoy_id, lbl)}

    s_target = public_openings["target-event"][target_label]
    same_outputs = standard_payouts()[target_label]

    # ------------------------------------------------------------------
    # 0. Baseline DHC (shared offer_id, sorted leaves, sequential indices)
    # ------------------------------------------------------------------
    baseline = build_dhc(
        name="baseline-contract",
        profile=profile,
        oracle=oracle,
        announcement=target_ann,
        hidden_tags_and_permutation=False,
    )
    base_unused_claim = baseline.export_claim(unused_label)

    base_exit_tx = baseline.settle_outcome(target_label, s_target)
    verify_p2mr_spend(base_exit_tx, [baseline.funding_txout], 0)

    base_timeout_tx = baseline.settle_timeout()
    verify_p2mr_spend(base_timeout_tx, [baseline.funding_txout], 0, block_height=500)

    base_coop_tx = baseline.cooperative_close(same_outputs, use_first_use=False)
    verify_p2mr_spend(base_coop_tx, [baseline.funding_txout], 0)

    baseline_results = {
        "pre_funding_verified": baseline.pre_funding_verified,
        "same_outputs_txid_match_exit_vs_coop": base_exit_tx.txid == base_coop_tx.txid,
        "same_outputs_wtxid_distinct": base_exit_tx.wtxid != base_coop_tx.wtxid,
        "unilateral_exit": audit_spend(
            tx=base_exit_tx,
            prevout=baseline.funding_txout,
            public_bulletin=bulletin,
            public_openings=public_openings,
            unused_claim=base_unused_claim,
            known_offer_id=baseline.offer_id,
        ),
        "timeout_refund": audit_spend(
            tx=base_timeout_tx,
            prevout=baseline.funding_txout,
            public_bulletin=bulletin,
            public_openings=public_openings,
            unused_claim=base_unused_claim,
            known_offer_id=baseline.offer_id,
        ),
        "cooperative_close_same_outputs": audit_spend(
            tx=base_coop_tx,
            prevout=baseline.funding_txout,
            public_bulletin=bulletin,
            public_openings=public_openings,
            unused_claim=base_unused_claim,
            known_offer_id=baseline.offer_id,
        ),
    }

    # ------------------------------------------------------------------
    # 1. Construction 1: Leaf-Hygiene DHC (zero new trust assumptions)
    # ------------------------------------------------------------------
    hygiene = build_dhc(
        name="leaf-hygiene-contract",
        profile=profile,
        oracle=oracle,
        announcement=target_ann,
        hidden_tags_and_permutation=True,
    )
    hyg_unused_claim = hygiene.export_claim(unused_label)

    hyg_exit_tx = hygiene.settle_outcome(target_label, s_target)
    verify_p2mr_spend(hyg_exit_tx, [hygiene.funding_txout], 0)

    hyg_timeout_tx = hygiene.settle_timeout()
    verify_p2mr_spend(hyg_timeout_tx, [hygiene.funding_txout], 0, block_height=500)

    hyg_coop_tx = hygiene.cooperative_close(same_outputs, use_first_use=True)
    verify_p2mr_spend(hyg_coop_tx, [hygiene.funding_txout], 0)

    # Confirm signature index is permuted (not deterministic sorted-label position)
    sorted_pos_target = sorted(OUTCOME_LABELS).index(target_label)
    hygiene_results = {
        "pre_funding_verified": hygiene.pre_funding_verified,
        "same_outputs_txid_match_exit_vs_coop": hyg_exit_tx.txid == hyg_coop_tx.txid,
        "same_outputs_wtxid_distinct": hyg_exit_tx.wtxid != hyg_coop_tx.wtxid,
        "sorted_label_index": sorted_pos_target,
        "permuted_sig_index": hygiene.signing_indices[target_label],
        "unilateral_exit": audit_spend(
            tx=hyg_exit_tx,
            prevout=hygiene.funding_txout,
            public_bulletin=bulletin,
            public_openings=public_openings,
            unused_claim=hyg_unused_claim,
            known_offer_id=hygiene.offer_id,
        ),
        "timeout_refund": audit_spend(
            tx=hyg_timeout_tx,
            prevout=hygiene.funding_txout,
            public_bulletin=bulletin,
            public_openings=public_openings,
            unused_claim=hyg_unused_claim,
            known_offer_id=hygiene.offer_id,
        ),
        "cooperative_close_same_outputs": audit_spend(
            tx=hyg_coop_tx,
            prevout=hygiene.funding_txout,
            public_bulletin=bulletin,
            public_openings=public_openings,
            unused_claim=hyg_unused_claim,
            known_offer_id=hygiene.offer_id,
        ),
    }

    # ------------------------------------------------------------------
    # 2. Failed Hash-Only Attempts (No-Go Demonstrations)
    # ------------------------------------------------------------------
    fail_oracle = PublicOracle("synth-fail-oracle")
    failed_attempts = demo_failed_hash_attempts(
        profile, fail_oracle, fail_oracle.announce(sha256(b"dhc/fail-ev"))
    )

    # ------------------------------------------------------------------
    # 3. Construction 2: Fixed-Maturity Optimistic Dispute-Game DHC
    # ------------------------------------------------------------------
    opt = build_optimistic_dispute_dhc(
        name="optimistic-contract",
        profile=profile,
        oracle=oracle,
        announcement=target_ann,
        publish_deadline_height=400,
        challenge_delay_blocks=144,
    )
    # 3a: Early Assert before publish_deadline_height MUST fail CLTV
    early_assert_rejected = False
    try:
        verify_p2mr_spend(opt.assert_txs[target_label], [opt.funding_txout], 0, block_height=399)
    except ScriptError:
        early_assert_rejected = True

    # 3b: Honest unchallenged unilateral settlement (counterparty silently withholding)
    assert_ok_tx = opt.assert_txs[target_label]
    fin_ok_tx = opt.finalize_txs[target_label]
    verify_p2mr_spend(assert_ok_tx, [opt.funding_txout], 0, block_height=400)
    verify_p2mr_spend(fin_ok_tx, [opt.dispute_txouts[target_label]], 0, confirmations=144)

    # 3c: Malicious false Assert("repay") overridden by honest Challenge("liquidate-tier-1")
    wrong_label = "repay"
    false_assert_tx = opt.assert_txs[wrong_label]
    verify_p2mr_spend(false_assert_tx, [opt.funding_txout], 0, block_height=400)
    challenge_tx = opt.build_challenge(wrong_label, target_label, s_target)
    verify_p2mr_spend(challenge_tx, [opt.dispute_txouts[wrong_label]], 0, confirmations=1)

    # 3d: Watchtower offline / delayed oracle past CSV window -> malicious false Assert steals!
    theft_tx = opt.finalize_txs[wrong_label]
    verify_p2mr_spend(theft_tx, [opt.dispute_txouts[wrong_label]], 0, confirmations=144)

    optimistic_results = {
        "pre_funding_verified": opt.pre_funding_verified,
        "early_assert_before_deadline_rejected": early_assert_rejected,
        "unchallenged_assert": audit_spend(
            tx=assert_ok_tx,
            prevout=opt.funding_txout,
            public_bulletin=bulletin,
            public_openings=public_openings,
        ),
        "unchallenged_finalize": audit_spend(
            tx=fin_ok_tx,
            prevout=opt.dispute_txouts[target_label],
            public_bulletin=bulletin,
            public_openings=public_openings,
        ),
        "challenge_override_on_griefing": audit_spend(
            tx=challenge_tx,
            prevout=opt.dispute_txouts[wrong_label],
            public_bulletin=bulletin,
            public_openings=public_openings,
        ),
        "silent_oracle_or_offline_watchtower_allows_theft": True,
    }

    # ------------------------------------------------------------------
    # 4. Construction 3: Per-Contract Keyed-Preimage Oracle Arrangement
    # ------------------------------------------------------------------
    cid = synthetic_seed("per-contract/cid-1")
    pc_ann = oracle.announce_per_contract(target_event_id, cid)
    assert oracle.verify_per_contract_announcement(pc_ann)
    pc_dhc = build_dhc(
        name="per-contract-oracle-dhc",
        profile=profile,
        oracle=oracle,
        announcement=target_ann,
        hidden_tags_and_permutation=True,
        custom_commitments=pc_ann.commitments,
    )
    # Private delivery succeeds -> passive third party CANNOT link, oracle CAN link
    s_private = oracle.deliver_per_contract_opening(target_event_id, cid, censor=False)
    assert s_private is not None
    pc_exit_tx = pc_dhc.settle_outcome(target_label, s_private)
    verify_p2mr_spend(pc_exit_tx, [pc_dhc.funding_txout], 0)

    # Targeted censorship: public opening s_target does NOT open pc_dhc!
    public_opening_rejected_on_pc = False
    try:
        bad_tx = pc_dhc.settle_outcome(target_label, s_target)
        verify_p2mr_spend(bad_tx, [pc_dhc.funding_txout], 0)
    except ScriptError:
        public_opening_rejected_on_pc = True
    censored_delivery = oracle.deliver_per_contract_opening(target_event_id, cid, censor=True)

    per_contract_results = {
        "pre_funding_verified": pc_dhc.pre_funding_verified,
        "unilateral_exit": audit_spend(
            tx=pc_exit_tx,
            prevout=pc_dhc.funding_txout,
            public_bulletin=bulletin,
            public_openings=public_openings,
            oracle_private_ledgers={oracle.name: oracle.per_contract_ledger},
            known_offer_id=pc_dhc.offer_id,
        ),
        "targeted_censorship_possible_while_public_open": (
            censored_delivery is None and public_opening_rejected_on_pc
        ),
    }

    return {
        "profile": profile.value,
        "bulletin_events": len(bulletin),
        "baseline": baseline_results,
        "construction_1_leaf_hygiene": hygiene_results,
        "failed_hash_only_attempts": failed_attempts,
        "construction_2_optimistic_dispute": optimistic_results,
        "construction_3_per_contract_oracle": per_contract_results,
    }


def _print_summary(report: dict) -> None:
    print(f"=== Hash-Only DHC Privacy Model Summary (profile={report['profile']}, events={report['bulletin_events']}) ===")
    rows = [
        ("Baseline: unilateral exit", report["baseline"]["unilateral_exit"]),
        ("Baseline: timeout refund", report["baseline"]["timeout_refund"]),
        ("Baseline: cooperative close (same outputs)", report["baseline"]["cooperative_close_same_outputs"]),
        ("C1 Leaf-Hygiene: unilateral exit", report["construction_1_leaf_hygiene"]["unilateral_exit"]),
        ("C1 Leaf-Hygiene: timeout refund", report["construction_1_leaf_hygiene"]["timeout_refund"]),
        ("C1 Leaf-Hygiene: cooperative close (same outputs)", report["construction_1_leaf_hygiene"]["cooperative_close_same_outputs"]),
        ("C2 Optimistic: unchallenged Assert", report["construction_2_optimistic_dispute"]["unchallenged_assert"]),
        ("C2 Optimistic: unchallenged Finalize (CSV)", report["construction_2_optimistic_dispute"]["unchallenged_finalize"]),
        ("C2 Optimistic: Challenge override (griefing)", report["construction_2_optimistic_dispute"]["challenge_override_on_griefing"]),
        ("C3 Per-Contract Oracle: unilateral exit", report["construction_3_per_contract_oracle"]["unilateral_exit"]),
    ]
    header = f"{'Scenario':<50} {'vB':>4} {'Passive':>8} {'Oracle':>7} {'SibHit':>6} {'OfferID':>7} {'ClaimTag':>8}"
    print(header)
    print("-" * len(header))
    for label, r in rows:
        p = r["passive_third_party"]
        o = r["oracle_observer"]
        u = r["unused_claim_holder"]
        print(
            f"{label:<50} {r['vsize']:>4} "
            f"{'LINKED' if p['linked_to_event'] else 'unlinked':>8} "
            f"{'LINKED' if o['linked_to_event'] else 'unlinked':>7} "
            f"{len(p['sibling_reconstruction_hits']):>6} "
            f"{'YES' if r['offer_id_in_script'] else 'no':>7} "
            f"{'YES' if u['linked_by_witness_or_tag'] else 'no':>8}"
        )
    print("\nFailed hash-only unilateral attempts:")
    for k, v in report["failed_hash_only_attempts"].items():
        print(f"  - {k}: {v['verdict']}")
    print(
        f"\nKey trade-off flags:\n"
        f"  - C2 early Assert blocked by CLTV: {report['construction_2_optimistic_dispute']['early_assert_before_deadline_rejected']}\n"
        f"  - C2 offline watchtower / delayed oracle allows theft: {report['construction_2_optimistic_dispute']['silent_oracle_or_offline_watchtower_allows_theft']}\n"
        f"  - C3 targeted oracle censorship while public event opens: {report['construction_3_per_contract_oracle']['targeted_censorship_possible_while_public_open']}"
    )


def main() -> None:
    as_json = "--json" in sys.argv[1:]
    report = run_all(Profile.TYPED)
    if as_json:
        json.dump(report, sys.stdout, indent=2)
        print()
    else:
        _print_summary(report)


if __name__ == "__main__":
    main()
