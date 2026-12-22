"""Isolated stock SHRINCSnet regtest suite for CPFP fee sponsorship, rising targets,
parent txid immutability, recovery, and mempool policy limits on chains of pre-signed
DHC split transactions (Typed and HashCover profiles).
"""

import json
import os
import subprocess
from decimal import Decimal
from pathlib import Path

from test_framework.authproxy import JSONRPCException
from test_framework.messages import CTransaction, from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet
from node_rules import PROFILES, LEGACY, activation_args, check_node

MIN_RELAY_KVB = 5_123
MIN_RELAY_BTC_KVB = "0.00005123"
SAT = Decimal(100_000_000)


def btc_to_sats(val):
    return int((Decimal(str(val)) * SAT).to_integral_exact())


def cluster_stats(node, txid):
    """Return (tx_count, total_vsize, total_weight, total_fee_sats, chunk_count) from getmempoolcluster."""
    info = node.getmempoolcluster(txid)
    tx_count = info["txcount"]
    total_weight = info["clusterweight"]
    total_fee = sum(btc_to_sats(ch["chunkfee"]) for ch in info["chunks"])
    total_vsize = sum(
        node.getmempoolentry(tid)["vsize"]
        for ch in info["chunks"]
        for tid in ch["txs"]
    )
    return tx_count, total_vsize, total_weight, total_fee, len(info["chunks"])


class SplitChainFeeTests(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument(
            "--binary",
            default=os.environ.get("CHAIN_FEES_BIN", ""),
            help="Path to the compiled dhc-chain-fees binary",
        )
        parser.add_argument(
            "--summary-out",
            default="",
            help="Optional path to write deterministic measurement summary JSON",
        )

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-acceptnonstdtxn=0",
                *activation_args(),
                f"-minrelaytxfee={MIN_RELAY_BTC_KVB}",
            ]
        ]

    def drive(self, *args):
        with subprocess.Popen(
            [self.binary, "--node", *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as proc:
            line = proc.stdout.readline()
            assert line, proc.stderr.read()
            prompt = json.loads(line)
            funding_ops = []
            for req in prompt["funding"]:
                coin = self.wallet.send_to(
                    from_node=self.node,
                    scriptPubKey=bytes.fromhex(req["script"]),
                    amount=req["amount"],
                    fee=5_000,
                )
                funding_ops.append(f"{coin['txid']}:{coin['sent_vout']}")
            sponsor_ops = []
            for req in prompt["sponsors"]:
                # Mine periodically if batching many sponsor outputs so mempool stays small.
                if len(sponsor_ops) > 0 and len(sponsor_ops) % 10 == 0:
                    self.generate(self.wallet, 1)
                coin = self.wallet.send_to(
                    from_node=self.node,
                    scriptPubKey=bytes.fromhex(req["script"]),
                    amount=req["amount"],
                    fee=5_000,
                )
                sponsor_ops.append(f"{coin['txid']}:{coin['sent_vout']}")
            self.generate(self.wallet, 1)
            reply = {"funding": funding_ops, "sponsors": sponsor_ops}
            out, err = proc.communicate(json.dumps(reply) + "\n", timeout=240)
            assert proc.returncode == 0, f"driver failed: {err}\n{out}"
        return json.loads(out)

    def assert_mempool_entry_matches(self, pkg_report):
        p_txid = pkg_report["parent"]["txid"]
        c_txid = pkg_report["child"]["txid"]
        m = pkg_report["metrics"]
        pe = self.node.getmempoolentry(p_txid)
        ce = self.node.getmempoolentry(c_txid)
        assert pe["vsize"] == m["parent_vsize"], (pe, m)
        assert ce["vsize"] == m["child_vsize"], (ce, m)
        assert btc_to_sats(pe["fees"]["base"]) == m["parent_fee_sats"], (pe, m)
        assert btc_to_sats(ce["fees"]["base"]) == m["child_fee_sats"], (ce, m)
        return pe, ce

    def run_chain_rising(self, profile, sponsor_kind):
        data = self.drive("chain-rising", profile, "--sponsor", sponsor_kind)
        p1_base = data["p1_base"]
        p1_short = data["p1_short"]
        p1_bad_rbf = data["p1_bad_rbf"]
        p1_15k = data["p1_15k"]
        p1_30k = data["p1_30k"]
        p2_base = data["p2_base"]
        p2_short = data["p2_short"]
        p2_15k = data["p2_15k"]
        p2_30k = data["p2_30k"]

        s1_hex = p1_base["parent"]["hex"]
        s2_hex = p2_base["parent"]["hex"]
        s1_txid = p1_base["parent"]["txid"]
        s2_txid = p2_base["parent"]["txid"]

        # Pre-signed parent txids remain invariant across all child fee targets.
        assert s1_txid == p1_15k["parent"]["txid"] == p1_30k["parent"]["txid"]
        assert s2_txid == p2_15k["parent"]["txid"] == p2_30k["parent"]["txid"]
        assert p1_base["metrics"]["excess_fee_sats"] == 0
        assert p2_base["metrics"]["excess_fee_sats"] == 0

        # 1. Standalone rejections for 0-fee S1 and unconfirmed-input S2.
        [r_s1] = self.node.testmempoolaccept([s1_hex])
        assert not r_s1["allowed"] and "min relay fee not met" in str(r_s1), r_s1
        [r_s2] = self.node.testmempoolaccept([s2_hex])
        assert not r_s2["allowed"] and "missing-inputs" in str(r_s2), r_s2

        # 2. Multi-hop package [S1, S2, C2] rejected by submitpackage (IsChildWithParentsTree).
        try:
            res = self.node.submitpackage([s1_hex, s2_hex, p2_base["child"]["hex"]])
            raise AssertionError(f"expected topology rejection, got {res}")
        except JSONRPCException as exc:
            multi_hop_err = str(exc)
            assert "package topology disallowed" in multi_hop_err, multi_hop_err

        # 3. Joint-anchor package [S1, S2, C_joint] ALSO rejected because S2 depends on S1.
        try:
            res = self.node.submitpackage(
                [s1_hex, s2_hex, data["joint_anchor_child"]["hex"]]
            )
            raise AssertionError(f"expected dependent-parents rejection, got {res}")
        except JSONRPCException as exc:
            joint_parent_err = str(exc)
            assert "package topology disallowed" in joint_parent_err, joint_parent_err

        # 4. Exact 1-sat boundary on S1.
        short1 = self.node.submitpackage([s1_hex, p1_short["child"]["hex"]])
        assert short1["package_msg"] != "success", short1
        assert "min relay fee not met" in json.dumps(short1), short1
        assert self.node.getrawmempool() == []

        ok1 = self.node.submitpackage([s1_hex, p1_base["child"]["hex"]])
        assert ok1["package_msg"] == "success", ok1
        _, ce1 = self.assert_mempool_entry_matches(p1_base)
        assert ce1["ancestorsize"] == p1_base["metrics"]["package_vsize"]
        assert btc_to_sats(ce1["fees"]["ancestor"]) == p1_base["metrics"]["package_fee_sats"]

        # 5. Exact 1-sat boundary on continuing pre-signed successor S2 while S1 is unconfirmed.
        short2 = self.node.submitpackage([s2_hex, p2_short["child"]["hex"]])
        assert short2["package_msg"] != "success", short2
        assert "min relay fee not met" in json.dumps(short2), short2

        ok2 = self.node.submitpackage([s2_hex, p2_base["child"]["hex"]])
        assert ok2["package_msg"] == "success", ok2
        self.assert_mempool_entry_matches(p2_base)
        cnt, cl_vsize, cl_weight, cl_fee, _ = cluster_stats(self.node, s1_txid)
        assert cnt == 4, (cnt, cl_vsize, cl_weight, cl_fee)
        assert (
            cl_vsize
            == p1_base["metrics"]["package_vsize"] + p2_base["metrics"]["package_vsize"]
        )
        assert (
            cl_fee
            == p1_base["metrics"]["package_fee_sats"]
            + p2_base["metrics"]["package_fee_sats"]
        )

        # 6. Insufficient child RBF control (+1 sat rejected).
        try:
            self.node.sendrawtransaction(p1_bad_rbf["child"]["hex"])
            raise AssertionError("expected +1 sat child RBF to be rejected")
        except JSONRPCException as exc:
            bad_rbf_err = str(exc)
            assert (
                "insufficient fee" in bad_rbf_err
                or "replacement-failed" in bad_rbf_err
            ), bad_rbf_err

        # 7. Rising target child RBF: 5.123 -> 15 -> 30 sat/vB with parent txids FIXED.
        assert self.node.sendrawtransaction(p1_15k["child"]["hex"]) == p1_15k["child"]["txid"]
        assert self.node.sendrawtransaction(p2_15k["child"]["hex"]) == p2_15k["child"]["txid"]
        assert set(self.node.getrawmempool()) == {
            s1_txid,
            p1_15k["child"]["txid"],
            s2_txid,
            p2_15k["child"]["txid"],
        }
        assert self.node.sendrawtransaction(p1_30k["child"]["hex"]) == p1_30k["child"]["txid"]
        assert self.node.sendrawtransaction(p2_30k["child"]["hex"]) == p2_30k["child"]["txid"]
        assert set(self.node.getrawmempool()) == {
            s1_txid,
            p1_30k["child"]["txid"],
            s2_txid,
            p2_30k["child"]["txid"],
        }
        cnt30, vsize30, weight30, fee30, _ = cluster_stats(self.node, s1_txid)
        assert cnt30 == 4
        assert weight30 == cl_weight
        assert (
            fee30
            == p1_30k["metrics"]["package_fee_sats"]
            + p2_30k["metrics"]["package_fee_sats"]
        )

        # 8. Mine all 4 txs in ONE block and verify all payouts and spent anchors.
        self.generate(self.wallet, 1)
        block = self.node.getblock(self.node.getbestblockhash())
        for txid in [
            s1_txid,
            p1_30k["child"]["txid"],
            s2_txid,
            p2_30k["child"]["txid"],
        ]:
            assert txid in block["tx"], (txid, block["tx"])
        assert self.node.gettxout(s1_txid, 0) is None  # spent by S2
        assert btc_to_sats(self.node.gettxout(s1_txid, 1)["value"]) == data["s1_expected_sold_sats"]
        assert self.node.gettxout(s1_txid, 2) is None  # anchor spent by C1_30k
        assert btc_to_sats(self.node.gettxout(s2_txid, 0)["value"]) == data["s2_expected_remainder_sats"]
        assert btc_to_sats(self.node.gettxout(s2_txid, 1)["value"]) == data["s2_expected_sold_sats"]
        assert self.node.gettxout(s2_txid, 2) is None  # anchor spent by C2_30k
        assert btc_to_sats(self.node.gettxout(p1_30k["child"]["txid"], 0)["value"]) == p1_30k["change_sats"]
        assert btc_to_sats(self.node.gettxout(p2_30k["child"]["txid"], 0)["value"]) == p2_30k["change_sats"]

        self.log.info(
            "chain-rising (%s, %s): S1=%dvB(%dWU) S2=%dvB(%dWU) C=%dvB(%dWU) base=%d 15k=%d 30k=%d sat",
            profile,
            sponsor_kind,
            p1_base["metrics"]["parent_vsize"],
            p1_base["metrics"]["parent_weight"],
            p2_base["metrics"]["parent_vsize"],
            p2_base["metrics"]["parent_weight"],
            p1_base["metrics"]["child_vsize"],
            p1_base["metrics"]["child_weight"],
            cl_fee,
            p1_15k["metrics"]["package_fee_sats"] + p2_15k["metrics"]["package_fee_sats"],
            fee30,
        )
        return {
            "sponsor": sponsor_kind,
            "s1_vsize": p1_base["metrics"]["parent_vsize"],
            "s1_weight": p1_base["metrics"]["parent_weight"],
            "s2_vsize": p2_base["metrics"]["parent_vsize"],
            "s2_weight": p2_base["metrics"]["parent_weight"],
            "child_vsize": p1_base["metrics"]["child_vsize"],
            "child_weight": p1_base["metrics"]["child_weight"],
            "step1_base_fee_sats": p1_base["metrics"]["package_fee_sats"],
            "step2_base_fee_sats": p2_base["metrics"]["package_fee_sats"],
            "step1_15k_fee_sats": p1_15k["metrics"]["package_fee_sats"],
            "step2_15k_fee_sats": p2_15k["metrics"]["package_fee_sats"],
            "step1_30k_fee_sats": p1_30k["metrics"]["package_fee_sats"],
            "step2_30k_fee_sats": p2_30k["metrics"]["package_fee_sats"],
            "cluster_txcount": cnt30,
            "cluster_vsize": vsize30,
            "cluster_30k_fee_sats": fee30,
            "rejections": {
                "standalone_s1": "min relay fee not met",
                "standalone_s2": "missing-inputs",
                "multihop_package": "package topology disallowed",
                "dependent_parents_joint_child": "package topology disallowed",
                "short_by_1_sat": "min relay fee not met",
                "insufficient_child_rbf": "insufficient fee",
            },
        }

    def run_tip_cpfp(self, profile, sponsor_kind):
        data = self.drive("tip-cpfp", profile, "--sponsor", sponsor_kind)
        s1 = data["s1"]
        tip15 = data["tip_15k"]
        tip30 = data["tip_30k"]
        s2_hex = tip15["package"]["parent"]["hex"]
        s2_txid = tip15["package"]["parent"]["txid"]

        # S1 enters mempool alone at low baseline fee (3,000 sats > 5.123 sat/vB).
        assert self.node.sendrawtransaction(s1["hex"]) == s1["txid"]
        # 0-fee S2 alone rejected.
        [r_s2] = self.node.testmempoolaccept([s2_hex])
        assert not r_s2["allowed"] and "min relay fee not met" in str(r_s2), r_s2

        # Single child C2_15k lifts {S1, S2, C2_15k} to exact 15 sat/vB.
        ok = self.node.submitpackage([s2_hex, tip15["package"]["child"]["hex"]])
        assert ok["package_msg"] == "success", ok
        c15_txid = tip15["package"]["child"]["txid"]
        e15 = self.node.getmempoolentry(c15_txid)
        assert e15["ancestorcount"] == 3
        assert e15["ancestorsize"] == tip15["chain_vsize"]
        assert btc_to_sats(e15["fees"]["ancestor"]) == tip15["chain_fee_sats"]

        # Rising target: RBF-bump C2_15k -> C2_30k covering all 3 txs at exact 30 sat/vB.
        c30_txid = tip30["package"]["child"]["txid"]
        assert self.node.sendrawtransaction(tip30["package"]["child"]["hex"]) == c30_txid
        assert set(self.node.getrawmempool()) == {s1["txid"], s2_txid, c30_txid}
        e30 = self.node.getmempoolentry(c30_txid)
        assert e30["ancestorcount"] == 3
        assert e30["ancestorsize"] == tip30["chain_vsize"]
        assert btc_to_sats(e30["fees"]["ancestor"]) == tip30["chain_fee_sats"]

        # Mine all 3 txs in ONE block.
        self.generate(self.wallet, 1)
        block = self.node.getblock(self.node.getbestblockhash())
        for txid in [s1["txid"], s2_txid, c30_txid]:
            assert txid in block["tx"]
        assert btc_to_sats(self.node.gettxout(s1["txid"], 1)["value"]) == data["s1_expected_sold_sats"]
        assert btc_to_sats(self.node.gettxout(s2_txid, 0)["value"]) == data["s2_expected_remainder_sats"]
        assert btc_to_sats(self.node.gettxout(s2_txid, 1)["value"]) == data["s2_expected_sold_sats"]

        self.log.info(
            "tip-cpfp (%s, %s): 3-tx chain %d vB, 15k=%d sat -> 30k=%d sat (single child %d vB)",
            profile,
            sponsor_kind,
            tip30["chain_vsize"],
            tip15["chain_fee_sats"],
            tip30["chain_fee_sats"],
            tip30["package"]["metrics"]["child_vsize"],
        )
        return {
            "sponsor": sponsor_kind,
            "s1_vsize": s1["vsize"],
            "s1_fee_sats": data["s1_fee_sats"],
            "s2_vsize": tip15["package"]["metrics"]["parent_vsize"],
            "child_vsize": tip15["package"]["metrics"]["child_vsize"],
            "chain_vsize": tip30["chain_vsize"],
            "chain_15k_fee_sats": tip15["chain_fee_sats"],
            "chain_30k_fee_sats": tip30["chain_fee_sats"],
        }

    def run_parent_replace(self, profile):
        data = self.drive("parent-replace", profile)
        p1 = data["p1_15k"]
        p2 = data["p2_15k"]
        s1_alt = data["s1_alt"]
        s2_rewritten = data["s2_rewritten"]
        s2_recovered = data["s2_recovered"]
        assert data["s1_alt_same_continuing_output"] is True
        assert s1_alt["txid"] != p1["parent"]["txid"]

        # 1. Fixed parent txid path: S1 + C1 + S2 + C2 all enter mempool cleanly.
        assert self.node.submitpackage([p1["parent"]["hex"], p1["child"]["hex"]])["package_msg"] == "success"
        assert self.node.submitpackage([p2["parent"]["hex"], p2["child"]["hex"]])["package_msg"] == "success"
        assert len(self.node.getrawmempool()) == 4

        # 2. Changed parent RBF: S1_alt evicts S1, C1, S2, AND C2 from mempool!
        assert self.node.sendrawtransaction(s1_alt["hex"]) == s1_alt["txid"]
        assert self.node.getrawmempool() == [s1_alt["txid"]]

        # 3. Pre-signed S2 is now broken (missing-inputs) even though S1_alt:0 has identical script & value.
        [r_orig] = self.node.testmempoolaccept([p2["parent"]["hex"]])
        assert not r_orig["allowed"] and "missing-inputs" in str(r_orig), r_orig

        # 4. Rewriting S2's input outpoint to S1_alt:0 without re-signing fails SHRINCS SIGHASH_ALL check!
        [r_mut] = self.node.testmempoolaccept([s2_rewritten["hex"]])
        assert not r_mut["allowed"] and "script" in str(r_mut).lower(), r_mut

        # 5. Confirm S1_alt; pre-signed S2 and rewritten S2 remain permanently rejected.
        self.generate(self.wallet, 1)
        [r_orig_post] = self.node.testmempoolaccept([p2["parent"]["hex"]])
        assert not r_orig_post["allowed"] and "missing-inputs" in str(r_orig_post), r_orig_post
        [r_mut_post] = self.node.testmempoolaccept([s2_rewritten["hex"]])
        assert not r_mut_post["allowed"] and "script" in str(r_mut_post).lower(), r_mut_post

        # 6. Cooperative recovery: both parties online sign S2_recovered spending S1_alt:0.
        assert self.node.sendrawtransaction(s2_recovered["hex"]) == s2_recovered["txid"]
        self.generate(self.wallet, 1)
        block = self.node.getblock(self.node.getbestblockhash())
        assert s2_recovered["txid"] in block["tx"]
        assert btc_to_sats(self.node.gettxout(s2_recovered["txid"], 0)["value"]) == data["s2_recovered_remainder_sats"]
        assert btc_to_sats(self.node.gettxout(s2_recovered["txid"], 1)["value"]) == data["s2_recovered_sold_sats"]

        self.log.info(
            "parent-replace (%s): S1_alt evicted 4 txs; orig S2 rejected (%s), rewritten S2 rejected (%s); cooperative recovery mined (%d vB)",
            profile,
            r_orig["reject-reason"],
            r_mut["reject-reason"],
            s2_recovered["vsize"],
        )
        return {
            "evicted_mempool_txs": 4,
            "s1_alt_vsize": s1_alt["vsize"],
            "s1_alt_same_continuing_output": True,
            "presigned_s2_reject": r_orig["reject-reason"],
            "rewritten_s2_reject": r_mut["reject-reason"],
            "cooperative_recovery_vsize": s2_recovered["vsize"],
        }

    def run_keyed_anchor(self, profile):
        data = self.drive("keyed-anchor", profile)
        p1_base = data["p1_base"]
        p1_short = data["p1_short"]
        p2_base = data["p2_base"]
        p2_short = data["p2_short"]

        # Exact 1-sat boundary on both keyed-anchor steps.
        assert self.node.submitpackage([p1_base["parent"]["hex"], p1_short["child"]["hex"]])["package_msg"] != "success"
        assert self.node.submitpackage([p1_base["parent"]["hex"], p1_base["child"]["hex"]])["package_msg"] == "success"
        assert self.node.submitpackage([p2_base["parent"]["hex"], p2_short["child"]["hex"]])["package_msg"] != "success"
        assert self.node.submitpackage([p2_base["parent"]["hex"], p2_base["child"]["hex"]])["package_msg"] == "success"

        self.assert_mempool_entry_matches(p1_base)
        self.assert_mempool_entry_matches(p2_base)
        cnt, cl_vsize, _cl_weight, cl_fee, _ = cluster_stats(self.node, p1_base["parent"]["txid"])
        assert cnt == 4

        self.generate(self.wallet, 1)
        block = self.node.getblock(self.node.getbestblockhash())
        for txid in [
            p1_base["parent"]["txid"],
            p1_base["child"]["txid"],
            p2_base["parent"]["txid"],
            p2_base["child"]["txid"],
        ]:
            assert txid in block["tx"]

        self.log.info(
            "keyed-anchor (%s): S1=%dvB C1=%dvB(%dWU) S2=%dvB C2=%dvB(%dWU) cluster=%dvB fee=%d sat",
            profile,
            p1_base["metrics"]["parent_vsize"],
            p1_base["metrics"]["child_vsize"],
            p1_base["metrics"]["child_weight"],
            p2_base["metrics"]["parent_vsize"],
            p2_base["metrics"]["child_vsize"],
            p2_base["metrics"]["child_weight"],
            cl_vsize,
            cl_fee,
        )
        return {
            "s1_vsize": p1_base["metrics"]["parent_vsize"],
            "s2_vsize": p2_base["metrics"]["parent_vsize"],
            "child_vsize": p1_base["metrics"]["child_vsize"],
            "child_weight": p1_base["metrics"]["child_weight"],
            "step1_base_fee_sats": p1_base["metrics"]["package_fee_sats"],
            "step2_base_fee_sats": p2_base["metrics"]["package_fee_sats"],
            "cluster_vsize": cl_vsize,
            "cluster_fee_sats": cl_fee,
        }

    def run_ephemeral_dust(self, profile):
        data = self.drive("ephemeral-dust", profile)
        p1 = data["p1"]
        p2 = data["p2"]

        # 1. Negative control: 1-sat P2A + non-zero fee (500 sats) rejected as dust.
        [r_bad] = self.node.testmempoolaccept([data["bad_nonzero_dust_s1"]["hex"]])
        assert not r_bad["allowed"] and "dust" in str(r_bad), r_bad

        # 2. 0-fee [S1, C1] with 1-sat ephemeral dust anchor accepted into mempool.
        ok1 = self.node.submitpackage([p1["parent"]["hex"], p1["child"]["hex"]])
        assert ok1["package_msg"] == "success", ok1

        # 3. CRITICAL LIMIT: continuing pre-signed successor [S2, C2] spending unconfirmed S1:0
        # is REJECTED with missing-ephemeral-spends because S2 does not itself spend S1's dust anchor!
        blocked = self.node.submitpackage([p2["parent"]["hex"], p2["child"]["hex"]])
        assert blocked["package_msg"] != "success", blocked
        blocked_dump = json.dumps(blocked)
        assert "missing-ephemeral-spends" in blocked_dump, blocked

        # 4. Mine 1 block confirming [S1, C1]; NOW [S2, C2] succeeds and mines.
        self.generate(self.wallet, 1)
        ok2 = self.node.submitpackage([p2["parent"]["hex"], p2["child"]["hex"]])
        assert ok2["package_msg"] == "success", ok2
        self.generate(self.wallet, 1)
        block = self.node.getblock(self.node.getbestblockhash())
        assert p2["parent"]["txid"] in block["tx"]
        assert p2["child"]["txid"] in block["tx"]

        self.log.info(
            "ephemeral-dust (%s): nonzero-dust rejected (%s); unconfirmed successor rejected (missing-ephemeral-spends); accepted after 1 block",
            profile,
            r_bad["reject-reason"],
        )
        return {
            "nonzero_dust_reject": r_bad["reject-reason"],
            "unconfirmed_successor_reject": "missing-ephemeral-spends",
            "accepted_after_confirmation": True,
        }

    def run_truc_v3(self, profile):
        data = self.drive("truc-v3", profile)
        z = data["zero_chain"]
        p = data["paid_chain"]

        # 1. Stateless P2MR child (~1,603 vB > 1,000 vB TRUC_CHILD_MAX_VSIZE) rejected!
        oversized = self.node.submitpackage([z["s1"]["hex"], z["c1_p2mr_oversized"]["hex"]])
        assert oversized["package_msg"] != "success", oversized
        assert "TRUC-violation" in json.dumps(oversized), oversized

        # 2. Compact P2TR child (~153 vB <= 1,000 vB) on v3 S1 succeeds!
        ok1 = self.node.submitpackage([z["s1"]["hex"], z["c1_p2tr"]["hex"]])
        assert ok1["package_msg"] == "success", ok1

        # 3. Continuing successor [S2_v3, C2_v3] while [S1_v3, C1_v3] unconfirmed is REJECTED (TRUC descendant limit 2)!
        blocked_desc = self.node.submitpackage([z["s2"]["hex"], z["c2_p2tr"]["hex"]])
        assert blocked_desc["package_msg"] != "success", blocked_desc
        assert "TRUC-violation" in json.dumps(blocked_desc), blocked_desc

        # Confirm [S1_v3, C1_v3]; then [S2_v3, C2_v3] succeeds and mines.
        self.generate(self.wallet, 1)
        assert self.node.submitpackage([z["s2"]["hex"], z["c2_p2tr"]["hex"]])["package_msg"] == "success"
        self.generate(self.wallet, 1)

        # 4. Self-paying v3 S1 in mempool -> [S2_v3, C2_v3] REJECTED (TRUC ancestor limit 2)!
        assert self.node.sendrawtransaction(p["s1"]["hex"]) == p["s1"]["txid"]
        blocked_anc = self.node.submitpackage([p["s2"]["hex"], p["c2_p2tr"]["hex"]])
        assert blocked_anc["package_msg"] != "success", blocked_anc
        assert "TRUC-violation" in json.dumps(blocked_anc), blocked_anc

        # Confirm S1_v3; then [S2_v3, C2_v3] succeeds and mines.
        self.generate(self.wallet, 1)
        assert self.node.submitpackage([p["s2"]["hex"], p["c2_p2tr"]["hex"]])["package_msg"] == "success"
        self.generate(self.wallet, 1)

        self.log.info(
            "truc-v3 (%s): P2MR child (%d vB) rejected; unconfirmed successor rejected on both sponsored and self-paying v3 chains",
            profile,
            z["c1_p2mr_oversized"]["vsize"],
        )
        return {
            "p2mr_child_vsize": z["c1_p2mr_oversized"]["vsize"],
            "p2mr_child_reject": "TRUC-violation",
            "sponsored_chain_successor_reject": "TRUC-violation",
            "self_paying_chain_successor_reject": "TRUC-violation",
            "accepted_after_confirmation": True,
        }

    def run_cluster_limit(self, profile, steps, sponsor_kind, anchor_arg):
        data = self.drive(
            "cluster-limit",
            profile,
            "--steps",
            str(steps),
            "--sponsor",
            sponsor_kind,
            "--anchor",
            anchor_arg,
        )
        pkgs = data["packages"]
        first_txid = pkgs[0]["parent"]["txid"]
        accepted_steps = 0
        rejected_step = None
        reject_reason = None

        for idx, pkg in enumerate(pkgs):
            res = self.node.submitpackage([pkg["parent"]["hex"], pkg["child"]["hex"]])
            if res["package_msg"] == "success":
                accepted_steps += 1
            else:
                rejected_step = idx + 1
                reject_reason = res["package_msg"]
                assert "too-large-cluster" in json.dumps(res), res
                break

        assert rejected_step is not None, f"expected too-large-cluster within {steps} steps"
        max_txcount, max_vsize, max_weight, max_fee, _ = cluster_stats(
            self.node, first_txid
        )
        assert max_txcount == accepted_steps * 2

        # Confirm the entire accepted cluster in ONE block, resetting cluster depth to 0.
        self.generate(self.wallet, 1)
        block = self.node.getblock(self.node.getbestblockhash())
        assert len(block["tx"]) == 1 + max_txcount

        # Previously rejected step now succeeds immediately and mines!
        next_pkg = pkgs[rejected_step - 1]
        ok_after = self.node.submitpackage(
            [next_pkg["parent"]["hex"], next_pkg["child"]["hex"]]
        )
        assert ok_after["package_msg"] == "success", ok_after
        self.generate(self.wallet, 1)
        block2 = self.node.getblock(self.node.getbestblockhash())
        assert next_pkg["parent"]["txid"] in block2["tx"]
        assert next_pkg["child"]["txid"] in block2["tx"]

        self.log.info(
            "cluster-limit (%s, %s, %s): accepted %d steps (%d txs, %d vB); step %d rejected (%s); resumed after 1 block",
            profile,
            sponsor_kind,
            anchor_arg,
            accepted_steps,
            max_txcount,
            max_vsize,
            rejected_step,
            reject_reason,
        )
        return {
            "sponsor": sponsor_kind,
            "anchor": anchor_arg,
            "split_vsize": pkgs[0]["metrics"]["parent_vsize"],
            "child_vsize": pkgs[0]["metrics"]["child_vsize"],
            "accepted_steps": accepted_steps,
            "max_cluster_txcount": max_txcount,
            "max_cluster_vsize": max_vsize,
            "max_cluster_weight": max_weight,
            "max_cluster_fee_sats": max_fee,
            "rejected_step": rejected_step,
            "reject_reason": "too-large-cluster",
            "resumed_after_block": True,
        }

    def run_test(self):
        assert self.options.binary, "Set --binary or CHAIN_FEES_BIN"
        self.binary = self.options.binary
        self.node = self.nodes[0]
        assert self.node.getblockchaininfo()["chain"] == "regtest"
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, 150)
        check_node(self.node)

        summary = {
            "min_relay_sat_per_kvb": MIN_RELAY_KVB,
            "profiles": {},
        }

        for profile in PROFILES:
            self.log.info("=== Profile: %s ===", profile)
            p_res = {}
            p_res["chain_rising_p2tr"] = self.run_chain_rising(profile, "p2tr")
            p_res["chain_rising_p2mr"] = self.run_chain_rising(profile, "p2mr")
            p_res["tip_cpfp_p2tr"] = self.run_tip_cpfp(profile, "p2tr")
            p_res["tip_cpfp_p2mr"] = self.run_tip_cpfp(profile, "p2mr")
            p_res["parent_replace"] = self.run_parent_replace(profile)
            p_res["keyed_anchor"] = self.run_keyed_anchor(profile)
            p_res["ephemeral_dust"] = self.run_ephemeral_dust(profile)
            p_res["truc_v3"] = self.run_truc_v3(profile)
            # Hit stock DEFAULT_CLUSTER_LIMIT (64 txs) with 33 steps of P2A + P2TR.
            p_res["cluster_count_limit"] = self.run_cluster_limit(
                profile, 33, "p2tr", "p2a"
            )
            # Hit stock DEFAULT_CLUSTER_SIZE_LIMIT_KVB (101 kvB) with 29 steps of keyed P2MR + P2MR.
            p_res["cluster_size_limit"] = self.run_cluster_limit(
                profile, 29, "p2mr", "keyed"
            )
            summary["profiles"][profile] = p_res

        if LEGACY:
            # Verify exact Typed vs HashCover witness weight relationship across both profiles.
            t_p2mr = summary["profiles"]["typed"]["chain_rising_p2mr"]
            h_p2mr = summary["profiles"]["hash-cover"]["chain_rising_p2mr"]
            assert t_p2mr["child_weight"] == h_p2mr["child_weight"] + 1, (t_p2mr, h_p2mr)
            assert t_p2mr["s1_weight"] == h_p2mr["s1_weight"] + 2, (t_p2mr, h_p2mr)

        if self.options.summary_out:
            out_path = Path(self.options.summary_out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")

        self.log.info("All fee experiments passed for %s", ", ".join(PROFILES))


if __name__ == "__main__":
    SplitChainFeeTests(__file__).main()
