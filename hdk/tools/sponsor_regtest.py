"""Mine CPFP fee-sponsored HDK exits on a disposable SHRINCSnet regtest only."""

import json
import subprocess
from decimal import Decimal
from pathlib import Path

from test_framework.authproxy import JSONRPCException
from test_framework.messages import CTransaction, from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet

MIN_RELAY_KVB = 5_123  # 5.123 sat/vB -> tests exact integer ceil() rounding
MIN_RELAY_BTC_KVB = "0.00005123"
SAT = Decimal(100_000_000)


def cargo(*args):
    return subprocess.check_output(["cargo", *args], text=True)


def btc_to_sats(val):
    return int((Decimal(str(val)) * SAT).to_integral_exact())


class SponsorTests(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-acceptnonstdtxn=0",
                "-testactivationheight=p2mr@1",
                "-testactivationheight=hashcover@1",
                f"-minrelaytxfee={MIN_RELAY_BTC_KVB}",
            ]
        ]

    def run_test(self):
        cargo(
            "build",
            "--locked",
            "--offline",
            "--no-default-features",
            "--example",
            "sponsor",
        )
        target = json.loads(
            cargo("metadata", "--no-deps", "--format-version=1", "--offline")
        )["target_directory"]
        self.example = Path(target) / "debug/examples/sponsor"
        self.node = self.nodes[0]
        assert self.node.getblockchaininfo()["chain"] == "regtest"
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, 110)

        results = []

        # 1. Typed profile, 0-fee parent, non-dust 240-sat P2A, P2MR (Typed) sponsor.
        r_typed_p2mr = self.run_package_case(
            name="typed-p2mr-0fee",
            extra_args=[
                "--sponsor-kind",
                "p2mr",
                "--exit-fee",
                "0",
                "--anchor-sats",
                "240",
                "--target-kvb",
                str(MIN_RELAY_KVB),
            ],
            expect_exact_zero_excess=True,
            expect_parent_rejected_alone=True,
        )
        results.append(r_typed_p2mr)

        # 2. HashCover profile, 0-fee parent, non-dust 240-sat P2A, P2MR (HashCover) sponsor.
        r_hc_p2mr = self.run_package_case(
            name="hashcover-p2mr-0fee",
            extra_args=[
                "--hashcover",
                "--sponsor-kind",
                "p2mr",
                "--exit-fee",
                "0",
                "--anchor-sats",
                "240",
                "--target-kvb",
                str(MIN_RELAY_KVB),
            ],
            expect_exact_zero_excess=True,
            expect_parent_rejected_alone=True,
        )
        results.append(r_hc_p2mr)
        # Verify exact 1-WU difference between Typed (51B leaf) and HashCover (50B leaf).
        assert (
            r_typed_p2mr["metrics"]["child_weight"]
            == r_hc_p2mr["metrics"]["child_weight"] + 1
        ), (r_typed_p2mr["metrics"], r_hc_p2mr["metrics"])

        # 3. Typed profile, low-fee parent (500 sats < minrelaytxfee), 240-sat P2A, Taproot sponsor.
        r_typed_p2tr = self.run_package_case(
            name="typed-p2tr-lowfee",
            extra_args=[
                "--sponsor-kind",
                "p2tr",
                "--exit-fee",
                "500",
                "--anchor-sats",
                "240",
                "--target-kvb",
                str(MIN_RELAY_KVB),
            ],
            expect_exact_zero_excess=True,
            expect_parent_rejected_alone=True,
        )
        results.append(r_typed_p2tr)

        # 4. HashCover profile, 0-fee parent, 1-sat ephemeral-dust P2A, P2WPKH sponsor.
        r_hc_ephemeral = self.run_package_case(
            name="hashcover-p2wpkh-ephemeral",
            extra_args=[
                "--hashcover",
                "--sponsor-kind",
                "p2wpkh",
                "--exit-fee",
                "0",
                "--anchor-sats",
                "1",
                "--target-kvb",
                str(MIN_RELAY_KVB),
            ],
            expect_exact_zero_excess=False,
            expect_parent_rejected_alone=True,
        )
        results.append(r_hc_ephemeral)

        # 5. Negative check: 1-sat P2A with non-zero parent fee (500 sats) rejected by node as dust.
        self.run_invalid_dust_nonzero_case()

        # 6. Already-in-mempool parent + CPFP child (15 sat/vB) + child RBF bump (30 sat/vB).
        r_rbf = self.run_mempool_cpfp_and_rbf_case()
        results.append(r_rbf)

        # 7. HashCover keyed P2MR anchor (330 sats) + P2MR sponsor + height-locked timeout exit.
        r_timeout = self.run_timeout_keyed_anchor_case()
        results.append(r_timeout)

        # 8. Typed stateless parent (~3075 vB) + P2TR sponsor + exact DropDustToFee OP_RETURN sweep.
        r_sweep = self.run_package_case(
            name="typed-stateless-p2tr-sweep",
            extra_args=[
                "--sponsor-kind",
                "p2tr",
                "--stateless-exit",
                "--drop-dust",
                "--exit-fee",
                "0",
                "--anchor-sats",
                "240",
                "--target-kvb",
                str(MIN_RELAY_KVB),
            ],
            expect_exact_zero_excess=True,
            expect_parent_rejected_alone=True,
            expect_op_return=True,
        )
        results.append(r_sweep)

        self.log.info("SUMMARY_JSON=%s", json.dumps(results, sort_keys=True))

    def drive_example(self, extra_args):
        with subprocess.Popen(
            [self.example, "--node", *extra_args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        ) as proc:
            prompt = json.loads(proc.stdout.readline())
            f_coin = self.wallet.send_to(
                from_node=self.node,
                scriptPubKey=bytes.fromhex(prompt["funding_script"]),
                amount=prompt["funding_amount"],
                fee=5_000,
            )
            s_coin = self.wallet.send_to(
                from_node=self.node,
                scriptPubKey=bytes.fromhex(prompt["sponsor_script"]),
                amount=prompt["sponsor_amount"],
                fee=5_000,
            )
            self.generate(self.wallet, 1)
            reply = {
                "funding_outpoint": f"{f_coin['txid']}:{f_coin['sent_vout']}",
                "sponsor_outpoint": f"{s_coin['txid']}:{s_coin['sent_vout']}",
            }
            out, _ = proc.communicate(json.dumps(reply) + "\n", timeout=120)
            assert proc.returncode == 0, out
        return json.loads(out)

    def mine_single(self, raw_hex):
        tx = from_hex(CTransaction(), raw_hex)
        [check] = self.node.testmempoolaccept([raw_hex])
        assert check["allowed"], check
        assert self.node.sendrawtransaction(raw_hex) == tx.txid_hex
        self.generate(self.wallet, 1)
        block = self.node.getblock(self.node.getbestblockhash())
        assert tx.txid_hex in block["tx"]
        return tx

    def assert_bad_packages_rejected(
        self, parent_hex, wrong_parent_hex, child_hex, underfunded_hex
    ):
        # Missing parent: child alone fails with missing-inputs.
        [missing] = self.node.testmempoolaccept([child_hex])
        assert not missing["allowed"] and "missing-inputs" in str(missing), missing

        # Wrong parent (different valid exit from same contract): rejected by submitpackage.
        try:
            res = self.node.submitpackage([wrong_parent_hex, child_hex])
            assert res["package_msg"] != "success", res
        except JSONRPCException as exc:
            assert "not child-with-parents" in str(exc) or "topology" in str(exc), exc

        # Reversed topological order [child, parent]: rejected by submitpackage.
        try:
            res = self.node.submitpackage([child_hex, parent_hex])
            assert res["package_msg"] != "success", res
        except JSONRPCException as exc:
            assert (
                "not child-with-parents" in str(exc)
                or "topology" in str(exc)
                or "sorted" in str(exc)
            ), exc

        # Exact integer boundary: 1 satoshi short of minrelaytxfee must be rejected!
        if underfunded_hex is not None:
            short = self.node.submitpackage([parent_hex, underfunded_hex])
            assert short["package_msg"] != "success", short
            assert "min relay fee not met" in json.dumps(short), short
            assert self.node.getrawmempool() == []

    def assert_mempool_and_mine_package(
        self,
        parent_tx,
        child_tx,
        metrics,
        anchor_vout,
        expected_beneficiary_sats,
        expected_change_sats,
        expect_op_return=False,
    ):
        p_entry = self.node.getmempoolentry(parent_tx.txid_hex)
        c_entry = self.node.getmempoolentry(child_tx.txid_hex)
        assert p_entry["vsize"] == metrics["parent_vsize"], (p_entry, metrics)
        assert c_entry["vsize"] == metrics["child_vsize"], (c_entry, metrics)
        assert c_entry["ancestorsize"] == metrics["package_vsize"], (c_entry, metrics)
        assert btc_to_sats(p_entry["fees"]["base"]) == metrics["parent_fee_sats"]
        assert btc_to_sats(c_entry["fees"]["base"]) == metrics["child_fee_sats"]
        assert btc_to_sats(c_entry["fees"]["ancestor"]) == metrics["package_fee_sats"]

        self.generate(self.wallet, 1)
        block = self.node.getblock(self.node.getbestblockhash())
        assert parent_tx.txid_hex in block["tx"]
        assert child_tx.txid_hex in block["tx"]

        # All beneficiary payouts preserved on chain; anchor spent by child.
        for i, expected in enumerate(expected_beneficiary_sats):
            utxo = self.node.gettxout(parent_tx.txid_hex, i)
            assert utxo is not None and btc_to_sats(utxo["value"]) == expected, (
                i,
                utxo,
                expected,
            )
        assert self.node.gettxout(parent_tx.txid_hex, anchor_vout) is None

        if expect_op_return:
            assert child_tx.vout[0].nValue == 0
            assert self.node.gettxout(child_tx.txid_hex, 0) is None
        else:
            change_utxo = self.node.gettxout(child_tx.txid_hex, 0)
            assert change_utxo is not None
            assert btc_to_sats(change_utxo["value"]) == expected_change_sats

    def run_package_case(
        self,
        name,
        extra_args,
        expect_exact_zero_excess,
        expect_parent_rejected_alone,
        expect_op_return=False,
    ):
        data = self.drive_example(extra_args)
        self.mine_single(data["funding_hex"])

        parent_hex = data["parent_hex"]
        child_hex = data["child_hex"]
        parent_tx = from_hex(CTransaction(), parent_hex)
        child_tx = from_hex(CTransaction(), child_hex)
        assert parent_tx.txid_hex == data["parent_unsigned_txid"]
        assert child_tx.txid_hex == data["child_unsigned_txid"]

        metrics = data["metrics"]
        if expect_exact_zero_excess:
            assert metrics["excess_fee_sats"] == 0, metrics

        if expect_parent_rejected_alone:
            [alone] = self.node.testmempoolaccept([parent_hex])
            assert not alone["allowed"] and "min relay fee not met" in str(alone), alone
            # testmempoolaccept([parent, child]) enforces individual feerates in Core v32.
            test_pkg = self.node.testmempoolaccept([parent_hex, child_hex])
            assert not test_pkg[0]["allowed"] and "min relay fee not met" in str(
                test_pkg[0]
            ), test_pkg

        self.assert_bad_packages_rejected(
            parent_hex,
            data["wrong_parent_hex"],
            child_hex,
            data["underfunded_child_hex"],
        )

        res = self.node.submitpackage([parent_hex, child_hex])
        assert res["package_msg"] == "success", res
        self.assert_mempool_and_mine_package(
            parent_tx,
            child_tx,
            metrics,
            data["anchor_vout"],
            data["expected_beneficiary_sats"],
            data["expected_change_sats"],
            expect_op_return=expect_op_return,
        )
        self.log.info(
            "%s: parent %d vB (%d sat) + child %d vB (%d sat, %d WU) = %d vB, pkg fee %d sat (excess %d)",
            name,
            metrics["parent_vsize"],
            metrics["parent_fee_sats"],
            metrics["child_vsize"],
            metrics["child_fee_sats"],
            metrics["child_weight"],
            metrics["package_vsize"],
            metrics["package_fee_sats"],
            metrics["excess_fee_sats"],
        )
        return {"name": name, "metrics": metrics}

    def run_invalid_dust_nonzero_case(self):
        data = self.drive_example(
            [
                "--hashcover",
                "--invalid-dust-nonzero",
                "--exit-fee",
                "500",
                "--anchor-sats",
                "1",
            ]
        )
        self.mine_single(data["funding_hex"])
        [reject] = self.node.testmempoolaccept([data["parent_hex"]])
        assert not reject["allowed"] and "dust" in str(reject), reject
        self.log.info(
            "invalid-dust-nonzero: node rejected 1-sat P2A + 500-sat parent fee (%s)",
            reject["reject-reason"],
        )

    def run_mempool_cpfp_and_rbf_case(self):
        # Parent pays 3,000 sats (~6.26 sat/vB > 5.123 sat/vB) so it enters mempool alone.
        data = self.drive_example(
            [
                "--sponsor-kind",
                "p2tr",
                "--exit-fee",
                "3000",
                "--anchor-sats",
                "240",
                "--target-kvb",
                "15000",
                "--bump-kvb",
                "30000",
            ]
        )
        self.mine_single(data["funding_hex"])
        parent_hex = data["parent_hex"]
        child1_hex = data["child_hex"]
        child2_hex = data["bump_child_hex"]
        parent_tx = from_hex(CTransaction(), parent_hex)
        child1_tx = from_hex(CTransaction(), child1_hex)
        child2_tx = from_hex(CTransaction(), child2_hex)
        assert parent_tx.txid_hex == data["parent_unsigned_txid"]
        assert child1_tx.txid_hex != child2_tx.txid_hex

        # 1. Parent enters mempool alone at low baseline fee.
        assert self.node.sendrawtransaction(parent_hex) == parent_tx.txid_hex
        assert self.node.getrawmempool() == [parent_tx.txid_hex]

        # 2. Submit [parent, child1] via submitpackage (parent deduplicated); verify 15 sat/vB.
        res = self.node.submitpackage([parent_hex, child1_hex])
        assert res["package_msg"] == "success", res
        c1_entry = self.node.getmempoolentry(child1_tx.txid_hex)
        assert c1_entry["ancestorsize"] == data["metrics"]["package_vsize"]
        assert (
            btc_to_sats(c1_entry["fees"]["ancestor"])
            == data["metrics"]["package_fee_sats"]
        )

        # 3. Replace child1 with child2 via child RBF (parent untouched!) targeting 30 sat/vB.
        assert self.node.sendrawtransaction(child2_hex) == child2_tx.txid_hex
        mempool = set(self.node.getrawmempool())
        assert mempool == {parent_tx.txid_hex, child2_tx.txid_hex}, mempool
        bump_change = child2_tx.vout[0].nValue
        self.assert_mempool_and_mine_package(
            parent_tx,
            child2_tx,
            data["bump_metrics"],
            data["anchor_vout"],
            data["expected_beneficiary_sats"],
            bump_change,
        )
        self.log.info(
            "typed-mempool-cpfp-rbf: parent %d vB (%d sat) bumped child %d -> %d sat (pkg %d sat @ 30 sat/vB)",
            data["bump_metrics"]["parent_vsize"],
            data["bump_metrics"]["parent_fee_sats"],
            data["metrics"]["child_fee_sats"],
            data["bump_metrics"]["child_fee_sats"],
            data["bump_metrics"]["package_fee_sats"],
        )
        return {
            "name": "typed-mempool-cpfp-rbf",
            "metrics": data["metrics"],
            "bump_metrics": data["bump_metrics"],
        }

    def run_timeout_keyed_anchor_case(self):
        deadline = self.node.getblockcount() + 4
        data = self.drive_example(
            [
                "--hashcover",
                "--keyed-anchor",
                "--sponsor-kind",
                "p2mr",
                "--exit-fee",
                "0",
                "--anchor-sats",
                "330",
                "--timeout",
                str(deadline),
                "--target-kvb",
                str(MIN_RELAY_KVB),
            ]
        )
        self.mine_single(data["funding_hex"])
        parent_hex = data["parent_hex"]
        child_hex = data["child_hex"]
        parent_tx = from_hex(CTransaction(), parent_hex)
        child_tx = from_hex(CTransaction(), child_hex)

        # Early timeout package must be rejected as non-final before deadline height.
        early = self.node.submitpackage([parent_hex, child_hex])
        assert early["package_msg"] != "success" and "non-final" in json.dumps(early), (
            early
        )

        # Advance chain to timeout height, then verify 1-sat-short & wrong-parent rejections and mine.
        self.generate(self.wallet, deadline - self.node.getblockcount())
        self.assert_bad_packages_rejected(
            parent_hex,
            data["wrong_parent_hex"],
            child_hex,
            data["underfunded_child_hex"],
        )
        res = self.node.submitpackage([parent_hex, child_hex])
        assert res["package_msg"] == "success", res
        self.assert_mempool_and_mine_package(
            parent_tx,
            child_tx,
            data["metrics"],
            data["anchor_vout"],
            data["expected_beneficiary_sats"],
            data["expected_change_sats"],
        )
        self.log.info(
            "hashcover-keyed-timeout: early non-final rejected; matured parent %d vB + child %d vB = %d vB, pkg fee %d sat",
            data["metrics"]["parent_vsize"],
            data["metrics"]["child_vsize"],
            data["metrics"]["package_vsize"],
            data["metrics"]["package_fee_sats"],
        )
        return {"name": "hashcover-keyed-timeout", "metrics": data["metrics"]}


if __name__ == "__main__":
    SponsorTests(__file__).main()
