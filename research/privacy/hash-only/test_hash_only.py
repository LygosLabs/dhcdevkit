"""Automated tests for hash-only DHC privacy constructions and no-go models.

Run with:
    python3 -m unittest discover -v
"""

from __future__ import annotations

import unittest

from constructions import (
    OUTCOME_LABELS,
    PublicOracle,
    build_dhc,
    build_optimistic_dispute_dhc,
    demo_failed_hash_attempts,
    demo_merkle_puzzle_wall,
    standard_payouts,
    synthetic_seed,
)
from run_demo import run_all
from script_vm import Profile, ScriptError, sha256, verify_p2mr_spend


class TestHashOnlyDHCPrivacy(unittest.TestCase):
    def test_both_profiles_end_to_end(self) -> None:
        for profile in (Profile.TYPED, Profile.HASH_COVER):
            with self.subTest(profile=profile.value):
                r = run_all(profile)

                # --- Baseline leaks ---
                b = r["baseline"]
                self.assertTrue(b["pre_funding_verified"])
                self.assertTrue(b["same_outputs_txid_match_exit_vs_coop"])
                self.assertTrue(b["same_outputs_wtxid_distinct"])

                # Baseline unilateral exit links directly + by siblings + leaks offer_id + leaks sig index
                self.assertTrue(b["unilateral_exit"]["passive_third_party"]["linked_to_event"])
                self.assertEqual(
                    b["unilateral_exit"]["passive_third_party"]["direct_opening_hits"],
                    [("target-event", "liquidate-tier-1")],
                )
                self.assertIn(
                    "target-event",
                    b["unilateral_exit"]["passive_third_party"]["sibling_reconstruction_hits"],
                )
                self.assertEqual(
                    b["unilateral_exit"]["passive_third_party"]["stateful_sig_index_visible"], 1
                )
                self.assertTrue(b["unilateral_exit"]["offer_id_in_script"])
                self.assertTrue(
                    b["unilateral_exit"]["unused_claim_holder"]["linked_by_witness_or_tag"]
                )

                # Baseline timeout refund links SOLELY via sibling reconstruction (no opening!)
                t_base = b["timeout_refund"]
                self.assertEqual(t_base["passive_third_party"]["direct_opening_hits"], [])
                self.assertEqual(t_base["passive_third_party"]["direct_commitment_hits"], [])
                self.assertIn(
                    "target-event",
                    t_base["passive_third_party"]["sibling_reconstruction_hits"],
                )
                self.assertTrue(t_base["passive_third_party"]["linked_to_event"])
                self.assertTrue(t_base["offer_id_in_script"])

                # Baseline cooperative close hides oracle link, BUT still leaks offer_id to claim holders
                c_base = b["cooperative_close_same_outputs"]
                self.assertFalse(c_base["passive_third_party"]["linked_to_event"])
                self.assertTrue(c_base["offer_id_in_script"])
                self.assertTrue(c_base["unused_claim_holder"]["linked_by_witness_or_tag"])
                self.assertTrue(
                    c_base["unused_claim_holder"]["knows_funding_outpoint_by_design"]
                )

                # --- Construction 1: Leaf-Hygiene DHC (zero new trust assumptions) ---
                h = r["construction_1_leaf_hygiene"]
                self.assertTrue(h["pre_funding_verified"])
                self.assertTrue(h["same_outputs_txid_match_exit_vs_coop"])
                self.assertTrue(h["same_outputs_wtxid_distinct"])

                # Timeout refund is now completely unlinked against passive AND oracle observers!
                t_hyg = h["timeout_refund"]
                self.assertFalse(t_hyg["passive_third_party"]["linked_to_event"])
                self.assertFalse(t_hyg["oracle_observer"]["linked_to_event"])
                self.assertEqual(
                    t_hyg["passive_third_party"]["sibling_reconstruction_hits"], []
                )
                self.assertFalse(t_hyg["offer_id_in_script"])
                self.assertFalse(t_hyg["unused_claim_holder"]["linked_by_witness_or_tag"])

                # Cooperative close hides oracle link AND offer_id AND unused claim witness tag!
                c_hyg = h["cooperative_close_same_outputs"]
                self.assertFalse(c_hyg["passive_third_party"]["linked_to_event"])
                self.assertFalse(c_hyg["oracle_observer"]["linked_to_event"])
                self.assertFalse(c_hyg["offer_id_in_script"])
                self.assertFalse(c_hyg["unused_claim_holder"]["linked_by_witness_or_tag"])

                # Unilateral exit STILL links via direct opening & commitment (no-go holds!)
                u_hyg = h["unilateral_exit"]
                self.assertTrue(u_hyg["passive_third_party"]["linked_to_event"])
                self.assertEqual(
                    u_hyg["passive_third_party"]["direct_opening_hits"],
                    [("target-event", "liquidate-tier-1")],
                )
                self.assertEqual(
                    u_hyg["passive_third_party"]["sibling_reconstruction_hits"], []
                )
                self.assertFalse(u_hyg["offer_id_in_script"])

                # Zero script-byte overhead; any vsize delta is solely 8 vB per Merkle-depth change
                # when shuffling a non-power-of-two (6-leaf) P2MR tree.
                for path in ("unilateral_exit", "timeout_refund"):
                    self.assertEqual(b[path]["script_bytes"], h[path]["script_bytes"])
                    depth_delta = h[path]["merkle_depth"] - b[path]["merkle_depth"]
                    self.assertEqual(
                        h[path]["vsize"] - b[path]["vsize"], 8 * depth_delta
                    )

                # --- Construction 2: Fixed-Maturity Optimistic Dispute Game ---
                o = r["construction_2_optimistic_dispute"]
                self.assertTrue(o["pre_funding_verified"])
                self.assertTrue(o["early_assert_before_deadline_rejected"])
                self.assertFalse(o["unchallenged_assert"]["passive_third_party"]["linked_to_event"])
                self.assertFalse(o["unchallenged_assert"]["oracle_observer"]["linked_to_event"])
                self.assertFalse(
                    o["unchallenged_finalize"]["passive_third_party"]["linked_to_event"]
                )
                self.assertFalse(o["unchallenged_finalize"]["oracle_observer"]["linked_to_event"])
                # Active griefing forces Challenge override -> public witness link!
                self.assertTrue(
                    o["challenge_override_on_griefing"]["passive_third_party"]["linked_to_event"]
                )
                self.assertTrue(o["silent_oracle_or_offline_watchtower_allows_theft"])

                # --- Construction 3: Per-Contract Keyed-Preimage Oracle ---
                p = r["construction_3_per_contract_oracle"]
                self.assertTrue(p["pre_funding_verified"])
                # Passive third party CANNOT link, Oracle CAN link!
                self.assertFalse(p["unilateral_exit"]["passive_third_party"]["linked_to_event"])
                self.assertTrue(p["unilateral_exit"]["oracle_observer"]["linked_to_event"])
                self.assertTrue(p["targeted_censorship_possible_while_public_open"])

    def test_cross_profile_script_delta_is_exact_two_bytes(self) -> None:
        r_typed = run_all(Profile.TYPED)
        r_hc = run_all(Profile.HASH_COVER)
        for path in ("unilateral_exit", "timeout_refund", "cooperative_close_same_outputs"):
            self.assertEqual(
                r_typed["construction_1_leaf_hygiene"][path]["script_bytes"]
                - r_hc["construction_1_leaf_hygiene"][path]["script_bytes"],
                2,
            )

    def test_negative_vm_rejections(self) -> None:
        oracle = PublicOracle("neg-oracle")
        ev = sha256(b"neg-event")
        ann = oracle.announce(ev)
        dhc = build_dhc(
            name="neg-contract",
            profile=Profile.HASH_COVER,
            oracle=oracle,
            announcement=ann,
            hidden_tags_and_permutation=True,
        )
        # 1. Wrong preimage fails OP_EQUALVERIFY
        bad_opening = sha256(b"not-the-opening")
        bad_tx = dhc.settle_outcome("repay", bad_opening)
        with self.assertRaises(ScriptError):
            verify_p2mr_spend(bad_tx, [dhc.funding_txout], 0)

        # 2. Pre-maturity timeout fails OP_CLTV
        t_tx = dhc.settle_timeout()
        with self.assertRaises(ScriptError):
            verify_p2mr_spend(t_tx, [dhc.funding_txout], 0, block_height=499)
        verify_p2mr_spend(t_tx, [dhc.funding_txout], 0, block_height=500)

        # 3. Tampered signature fails SHRINCS check
        real_s = oracle.decide_public(ev, "repay")
        good_tx = dhc.settle_outcome("repay", real_s)
        sig0 = bytearray(good_tx.inputs[0].witness[0])
        sig0[25] ^= 0xFF
        good_tx.inputs[0].witness[0] = bytes(sig0)
        with self.assertRaises(ScriptError):
            verify_p2mr_spend(good_tx, [dhc.funding_txout], 0)

        # 4. Optimistic finalize before CSV confirmations fails OP_CSV
        opt = build_optimistic_dispute_dhc(
            name="neg-opt",
            profile=Profile.TYPED,
            oracle=oracle,
            announcement=ann,
            publish_deadline_height=400,
            challenge_delay_blocks=144,
        )
        with self.assertRaises(ScriptError):
            verify_p2mr_spend(
                opt.finalize_txs["repay"],
                [opt.dispute_txouts["repay"]],
                0,
                confirmations=143,
            )

    def test_failed_hash_only_attempts(self) -> None:
        oracle = PublicOracle("fail-test-oracle")
        ann = oracle.announce(sha256(b"fail-test-event"))
        res = demo_failed_hash_attempts(Profile.TYPED, oracle, ann)
        self.assertTrue(res["attempt_1_post_hash"]["pre_release_spend_succeeded"])
        self.assertTrue(res["attempt_2_chained_hash"]["case_d_le_r_pre_release_spend"])
        self.assertTrue(res["attempt_2_chained_hash"]["case_d_gt_r_pre_release_rejected"])
        self.assertEqual(res["attempt_2_chained_hash"]["case_d_gt_r_observer_orbit_hit_at_step"], [1])
        self.assertTrue(res["attempt_3_oracle_ots_key"]["oracle_pk_directly_in_script"])
        self.assertTrue(
            res["attempt_4_merkle_puzzle_rom"]["eve_recovered_gate_secret_before_release"]
        )

    def test_merkle_puzzle_quadratic_scaling(self) -> None:
        m = demo_merkle_puzzle_wall(num_puzzles=64, puzzle_bits=6)
        self.assertTrue(m["eve_recovered_gate_secret_before_release"])
        # Illustrative puzzle encoding uses 2^32 * 64B = 256 GiB per outcome
        self.assertEqual(
            m["asymptotic_scaling_barak_mahmoody"]["64_bit_security"]["announcement_gib_per_outcome"],
            256.0,
        )


if __name__ == "__main__":
    unittest.main()
