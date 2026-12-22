"""Compare four joint witnesses per exact transaction on a disposable node."""

import csv
import json
import os
from decimal import Decimal
from pathlib import Path
from subprocess import PIPE, Popen, run
from tempfile import TemporaryDirectory

from node_rules import LEGACY, PROFILES, check_node
from regtest import LoanTests
from test_framework.messages import CTransaction, from_hex
from test_framework.wallet import MiniWallet

HERE = Path(__file__).resolve().parent
BINARY = Path(os.environ["CARGO_TARGET_DIR"]) / "release/hdk-joint-lab"
MODES = ["short-short", "long-short", "short-long", "long-long", "changed-long-long"]
SAT = Decimal(100_000_000)
MIN_RELAY_KVB = 5_123
MIN_RELAY_BTC_KVB = "0.00005123"
BUMP_RATE_KVB = 15_000
SPONSORED_SCHEMA_VERSION = "sponsored-v1"
P2A_SCRIPT = bytes.fromhex("51024e73")
SPONSORED_PARENT_MODES = ("short-short", "stateless-stateless")
SPONSORED_CHILD_MODES = ("first-use", "stateless", "first-use-rbf-stateless")


def btc_to_sats(val):
    return int((Decimal(str(val)) * SAT).to_integral_exact())


class JointTests(LoanTests):
    def set_test_params(self):
        super().set_test_params()
        if self.options.sponsored:
            self.extra_args[0].append(f"-minrelaytxfee={MIN_RELAY_BTC_KVB}")

    def add_options(self, parser):
        parser.add_argument("--report", type=Path, required=True)
        parser.add_argument(
            "--sponsored",
            action="store_true",
            help="run sponsored one-input anchored rollover comparisons at 5123 sat/kvB",
        )

    def run_test(self):
        self.node = self.nodes[0]
        assert self.node.getblockchaininfo()["chain"] == "regtest"
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, 110)
        check_node(self.node)
        self.ids = set()
        if self.options.sponsored:
            self.run_sponsored()
            return
        with self.options.report.open("x", newline="") as file:
            table = csv.writer(file, lineterminator="\n")
            table.writerow(
                [
                    "profile",
                    "action",
                    "mined",
                    "lock_mode",
                    "lock_short_vb",
                    "lock_long_vb",
                    "both_short_vb",
                    "borrower_long_vb",
                    "lender_long_vb",
                    "both_long_vb",
                    "changed_close_vb",
                    "lock_txid",
                    "selected_txid",
                    "selected_wtxid",
                    "payout_txid",
                ]
            )
            for profile in PROFILES:
                for action in ("renewal", "add", "add-long-wallet", "close"):
                    sizes = set()
                    for choice, label in enumerate(MODES):
                        with TemporaryDirectory() as root:
                            vb, txids = self.trial(profile, action, choice, root)
                        table.writerow(
                            [
                                profile,
                                action,
                                label,
                                "short" if choice % 2 == 0 else "long",
                                *vb,
                                *txids,
                            ]
                        )
                        file.flush()
                        sizes.add(tuple(vb))
                    assert len(sizes) == 1
                    self.log.info(
                        "%s %s mined all choices on fresh loans, vB %s",
                        profile,
                        action,
                        list(sizes.pop()),
                    )
        assert len(self.ids) == 52 * len(PROFILES)
        self.log.info(
            "Per profile: 20 locks, 20 joint spends and 12 repayments confirmed, 100 joint candidates verified."
        )

    def confirm(self, data):
        tx = from_hex(CTransaction(), data["raw"])
        assert tx.txid_hex not in self.ids
        [test] = self.node.testmempoolaccept([data["raw"]])
        assert test["allowed"] and test["fees"]["base"] * Decimal(100_000_000) == 10_000
        self.mine(tx)
        self.ids.add(tx.txid_hex)
        block = self.node.getbestblockhash()
        raw = self.node.getrawtransaction(tx.txid_hex, False, block)
        assert raw == data["raw"]
        decoded = self.node.decoderawtransaction(raw)
        assert (decoded["weight"], decoded["vsize"]) == (data["weight"], data["vbytes"])
        return decoded

    def trial(self, profile, action, choice, root):
        long_wallet = action == "add-long-wallet"
        if long_wallet:
            action = "add"
        with Popen(
            [BINARY, profile, action], cwd=root, stdin=PIPE, stdout=PIPE, text=True
        ) as app:
            primary, extra, script = map(
                bytes.fromhex, json.loads(app.stdout.readline())
            )
            assert len({primary, extra, script}) == 3
            for address in [primary, extra, script]:
                assert len(address) == 34 and address[:2] == bytes.fromhex("5220")
            sources = []
            for value in [10_500_000, 3_000_000] if action == "add" else [10_500_000]:
                coin = self.wallet.send_to(
                    from_node=self.node,
                    scriptPubKey=extra if sources else primary,
                    amount=value,
                )
                sources.append(f"{coin['txid']}:{coin['sent_vout']}")
            self.generate(self.wallet, 1)
            line, _ = app.communicate(json.dumps(sources) + "\n", timeout=120)
            assert app.returncode == 0
            data = json.loads(line)
        locks = [data["short_lock"], data["lock"]]
        validated = []
        for candidate in locks:
            [result] = self.node.testmempoolaccept([candidate["raw"]])
            assert result["allowed"] and result["vsize"] == candidate["vbytes"]
            validated.append(result)
        assert validated[0]["txid"] == validated[1]["txid"]
        assert validated[0]["wtxid"] != validated[1]["wtxid"]
        assert locks[1]["weight"] - locks[0]["weight"] == 5777 - 548
        lock = self.confirm(locks[choice % 2])
        assert lock["hash"] == validated[choice % 2]["wtxid"]
        assert [
            v.nValue for v in from_hex(CTransaction(), data["lock"]["raw"]).vout
        ] == [10_000_000, 490_000]
        items = [
            *(data["long_wallet"] if long_wallet else data["cases"]),
            data["changed"],
        ]
        assert len(items) == 5
        body_ids = []
        checks = []
        for i, item in enumerate(items):
            raw = item["raw"]
            [accept] = self.node.testmempoolaccept([raw])
            assert accept["allowed"] and accept["vsize"] == item["vbytes"], accept
            assert accept["fees"]["base"] * Decimal(100_000_000) == 10_000
            decoded = self.node.decoderawtransaction(raw)
            assert accept["wtxid"] == decoded["hash"]
            assert item["weight"] == decoded["weight"]
            body_ids.append(decoded["txid"])
            if action == "add" and i < 4:
                [alt] = self.node.testmempoolaccept(
                    [data["cases" if long_wallet else "long_wallet"][i]["raw"]]
                )
                assert (
                    alt["allowed"]
                    and alt["txid"] == decoded["txid"]
                    and alt["wtxid"] != decoded["hash"]
                )
                assert (
                    data["long_wallet"][i]["weight"] - data["cases"][i]["weight"]
                    == 5777 - 548
                )
                assert len(bytes.fromhex(decoded["vin"][1]["txinwitness"][0])) == (
                    5778 if long_wallet else 549
                )
            tx = from_hex(CTransaction(), raw)
            assert (
                decoded["vin"][0]["txid"] == lock["txid"]
                and decoded["vin"][0]["vout"] == 0
            )
            lender, borrower, _, _ = map(
                bytes.fromhex, decoded["vin"][0]["txinwitness"]
            )
            assert (len(borrower), len(lender)) == [
                (549, 549),
                (5778, 549),
                (549, 5778),
                (5778, 5778),
                (5778, 5778),
            ][i]
            assert borrower[-1] == lender[-1] == 1
            expected = (
                [7_000_000, 2_990_000]
                if i == 4
                else {
                    "close": [6_000_000, 3_990_000],
                    "add": [12_000_000, 990_000],
                    "renewal": [9_990_000],
                }[action]
            )
            assert [v.nValue for v in tx.vout] == expected
            close = None
            if action == "close" or i == 4:
                assert tx.vout[0].scriptPubKey == script
                close = {
                    "feeSats": "10000",
                    "outputs": [
                        {
                            "valueSats": str(out.nValue),
                            "scriptPubkeyHex": out.scriptPubKey.hex(),
                        }
                        for out in tx.vout
                    ],
                }
            checks.append({"raw": raw, "wtxid": decoded["hash"], "close": close})
        assert len(set(body_ids[:4])) == 1 and body_ids[4] != body_ids[0]
        assert len({v["wtxid"] for v in checks}) == 5
        assert items[3]["weight"] - items[0]["weight"] == 2 * (5777 - 548)
        check = {
            "old": data["old"],
            "lock": self.node.getrawtransaction(
                lock["txid"], False, self.node.getbestblockhash()
            ),
            "next": data["next"] and data["next"]["id"],
            "cases": checks,
        }
        run(
            ["node", HERE / "verify.mjs"],
            input=json.dumps(check),
            cwd=root,
            text=True,
            check=True,
            timeout=120,
        )
        mined = self.confirm(items[choice])
        assert mined["hash"] == checks[choice]["wtxid"]
        payout = ""
        if action != "close" and choice != 4:
            raw = data["next"]["repay"]
            paid = self.confirm(raw)
            assert paid["vin"][0]["txid"] == mined["txid"]
            [out] = from_hex(CTransaction(), raw["raw"]).vout
            assert out.scriptPubKey == script and out.nValue == (
                11_990_000 if action == "add" else 9_980_000
            )
            payout = paid["txid"]
        return [case["vbytes"] for case in locks + items], [
            lock["txid"],
            mined["txid"],
            mined["hash"],
            payout,
        ]

    def run_sponsored(self):
        assert self.node.getmempoolinfo()["minrelaytxfee"] == Decimal(MIN_RELAY_BTC_KVB)
        records = {}
        with self.options.report.open("x", newline="") as file:
            table = csv.writer(file, lineterminator="\n")
            table.writerow(
                [
                    "schema_version",
                    "profile",
                    "parent_mode",
                    "child_mode",
                    "initial_rate_kvb",
                    "final_rate_kvb",
                    "parent_fee_sats",
                    "anchor_sats",
                    "parent_rejected_alone",
                    "parent_est_unsigned_wu",
                    "parent_est_after_lender_wu",
                    "parent_est_approved_wu",
                    "parent_actual_wu",
                    "parent_actual_vb",
                    "planned_child_wu",
                    "actual_child_wu",
                    "planned_child_vb",
                    "actual_child_vb",
                    "planned_pkg_vb",
                    "actual_pkg_vb",
                    "node_ancestorsize_vb",
                    "planned_child_fee_sats",
                    "actual_child_fee_sats",
                    "planned_pkg_fee_sats",
                    "actual_pkg_fee_sats",
                    "node_ancestor_fee_sats",
                    "excess_fee_sats",
                    "preflight_exact_match",
                    "rbf_replaced",
                    "rbf_initial_child_vb",
                    "rbf_initial_pkg_vb",
                    "rbf_initial_pkg_fee_sats",
                    "successor_repay_sats",
                    "lock_txid",
                    "parent_txid",
                    "parent_wtxid",
                    "initial_child_txid",
                    "mined_child_txid",
                    "repay_txid",
                ]
            )
            for profile in PROFILES:
                for parent_mode in SPONSORED_PARENT_MODES:
                    for child_mode in SPONSORED_CHILD_MODES:
                        with TemporaryDirectory() as root:
                            row, summary = self.sponsored_trial(
                                profile, parent_mode, child_mode, root
                            )
                        table.writerow(row)
                        file.flush()
                        records[(profile, parent_mode, child_mode)] = summary
        for profile in PROFILES:
            ss_fu = records[(profile, "short-short", "first-use")]
            ss_st = records[(profile, "short-short", "stateless")]
            ll_fu = records[(profile, "stateless-stateless", "first-use")]
            ll_st = records[(profile, "stateless-stateless", "stateless")]
            assert ll_fu["parent_wu"] - ss_fu["parent_wu"] == 2 * (5777 - 548)
            assert ll_st["parent_wu"] - ss_st["parent_wu"] == 2 * (5777 - 548)
            assert ss_st["child_wu"] - ss_fu["child_wu"] == 5777 - 548
            assert ll_st["child_wu"] - ll_fu["child_wu"] == 5777 - 548
        if LEGACY:
            for parent_mode in SPONSORED_PARENT_MODES:
                for child_mode in ("first-use", "stateless"):
                    t_rec = records[("typed", parent_mode, child_mode)]
                    h_rec = records[("hash-cover", parent_mode, child_mode)]
                    assert t_rec["child_wu"] == h_rec["child_wu"] + 1
        assert len(self.ids) == 24 * len(PROFILES)
        self.log.info(
            "Per profile: 6 sponsored rollovers confirmed (24 transactions, 2 child-only RBFs, 6 repayments)."
        )

    def sponsored_trial(self, profile, parent_mode, child_mode, root):
        with Popen(
            [
                BINARY,
                profile,
                "sponsored",
                parent_mode,
                child_mode,
                str(MIN_RELAY_KVB),
                str(BUMP_RATE_KVB),
            ],
            cwd=root,
            stdin=PIPE,
            stdout=PIPE,
            text=True,
        ) as app:
            source_spk, sponsor_spk, wallet_spk = map(
                bytes.fromhex, json.loads(app.stdout.readline())
            )
            assert len({source_spk, sponsor_spk, wallet_spk}) == 3
            for script in (source_spk, sponsor_spk, wallet_spk):
                assert len(script) == 34 and script[:2] == bytes.fromhex("5220")
            f_coin = self.wallet.send_to(
                from_node=self.node,
                scriptPubKey=source_spk,
                amount=10_500_000,
                fee=5_000,
            )
            s_coin = self.wallet.send_to(
                from_node=self.node,
                scriptPubKey=sponsor_spk,
                amount=500_000,
                fee=5_000,
            )
            self.generate(self.wallet, 1)
            coins = [
                f"{f_coin['txid']}:{f_coin['sent_vout']}",
                f"{s_coin['txid']}:{s_coin['sent_vout']}",
            ]
            line, _ = app.communicate(json.dumps(coins) + "\n", timeout=120)
            assert app.returncode == 0, line
            data = json.loads(line)

        lock = self.confirm(data["lock"])

        parent_data = data["parent"]
        parent_raw = parent_data["raw"]
        parent_tx = from_hex(CTransaction(), parent_raw)
        decoded_parent = self.node.decoderawtransaction(parent_raw)
        assert decoded_parent["weight"] == parent_data["weight"]
        assert decoded_parent["vsize"] == parent_data["vbytes"]
        assert len(parent_tx.vin) == 1 and len(parent_tx.vout) == 2
        assert (
            decoded_parent["vin"][0]["txid"] == lock["txid"]
            and decoded_parent["vin"][0]["vout"] == 0
        )
        assert parent_tx.vout[0].nValue == data["next"]["locked_sats"] == 9_999_759
        assert parent_tx.vout[1].nValue == 240
        assert parent_tx.vout[1].scriptPubKey == P2A_SCRIPT
        lender, borrower, _, _ = map(
            bytes.fromhex, decoded_parent["vin"][0]["txinwitness"]
        )
        expected_sig_len = 549 if parent_mode == "short-short" else 5778
        assert (len(borrower), len(lender)) == (expected_sig_len, expected_sig_len)
        assert borrower[-1] == lender[-1] == 1

        preflight = data["parent_preflight"]
        assert preflight["approved_weight"] == decoded_parent["weight"]
        assert preflight["approved_vbytes"] == decoded_parent["vsize"]

        # Verify parent rollover with portable WebAssembly verifier.
        run(
            ["node", HERE / "verify.mjs"],
            input=json.dumps(
                {
                    "old": data["old"],
                    "lock": self.node.getrawtransaction(
                        lock["txid"], False, self.node.getbestblockhash()
                    ),
                    "next": data["next"]["id"],
                    "cases": [
                        {
                            "raw": parent_raw,
                            "wtxid": decoded_parent["hash"],
                            "close": None,
                        }
                    ],
                }
            ),
            cwd=root,
            text=True,
            check=True,
            timeout=120,
        )

        initial_child_data = data["child"]
        initial_child_raw = initial_child_data["raw"]
        initial_child_tx = from_hex(CTransaction(), initial_child_raw)
        decoded_initial_child = self.node.decoderawtransaction(initial_child_raw)
        assert decoded_initial_child["vin"][0].get("txinwitness", []) == []
        initial_sig = bytes.fromhex(decoded_initial_child["vin"][1]["txinwitness"][0])
        assert len(initial_sig) == (5778 if child_mode == "stateless" else 549)
        assert initial_sig[-1] == 1

        initial_planned = data["planned_metrics"]
        initial_actual = data["actual_metrics"]
        assert initial_planned == initial_actual and initial_actual["excess_fee_sats"] == 0

        # Parent must be rejected alone below minrelaytxfee (5123 sat/kvB).
        [alone] = self.node.testmempoolaccept([parent_raw])
        assert not alone["allowed"] and "min relay fee not met" in str(alone), alone
        test_pkg = self.node.testmempoolaccept([parent_raw, initial_child_raw])
        assert not test_pkg[0]["allowed"] and "min relay fee not met" in str(
            test_pkg[0]
        ), test_pkg
        [missing] = self.node.testmempoolaccept([initial_child_raw])
        assert not missing["allowed"] and "missing-inputs" in str(missing), missing

        if data["underfunded_child"] is not None:
            short_res = self.node.submitpackage(
                [parent_raw, data["underfunded_child"]["raw"]]
            )
            assert short_res["package_msg"] != "success", short_res
            assert "min relay fee not met" in json.dumps(short_res), short_res
            assert self.node.getrawmempool() == []

        pkg_res = self.node.submitpackage([parent_raw, initial_child_raw])
        assert pkg_res["package_msg"] == "success", pkg_res
        p_entry = self.node.getmempoolentry(parent_tx.txid_hex)
        c_entry = self.node.getmempoolentry(initial_child_tx.txid_hex)
        assert p_entry["vsize"] == initial_actual["parent_vsize"]
        assert c_entry["vsize"] == initial_actual["child_vsize"]
        assert c_entry["ancestorsize"] == initial_actual["package_vsize"]
        assert btc_to_sats(p_entry["fees"]["base"]) == initial_actual["parent_fee_sats"] == 1
        assert btc_to_sats(c_entry["fees"]["base"]) == initial_actual["child_fee_sats"]
        assert btc_to_sats(c_entry["fees"]["ancestor"]) == initial_actual["package_fee_sats"]

        rbf_replaced = False
        final_planned = initial_planned
        final_actual = initial_actual
        final_child_data = initial_child_data
        final_child_tx = initial_child_tx
        expected_change_sats = data["expected_change_sats"]
        final_rate_kvb = MIN_RELAY_KVB

        if child_mode == "first-use-rbf-stateless":
            bump = data["bump"]
            assert bump is not None
            bump_planned = bump["planned_metrics"]
            bump_actual = bump["actual_metrics"]
            assert bump_planned == bump_actual and bump_actual["excess_fee_sats"] == 0
            bump_child_raw = bump["child"]["raw"]
            bump_child_tx = from_hex(CTransaction(), bump_child_raw)
            decoded_bump = self.node.decoderawtransaction(bump_child_raw)
            assert decoded_bump["vin"][0].get("txinwitness", []) == []
            bump_sig = bytes.fromhex(decoded_bump["vin"][1]["txinwitness"][0])
            assert len(bump_sig) == 5778 and bump_sig[-1] == 1
            assert bump_child_tx.txid_hex != initial_child_tx.txid_hex

            # Child-only RBF with restored stateless sponsor; parent stays untouched in mempool.
            assert self.node.sendrawtransaction(bump_child_raw) == bump_child_tx.txid_hex
            assert set(self.node.getrawmempool()) == {
                parent_tx.txid_hex,
                bump_child_tx.txid_hex,
            }
            c_entry = self.node.getmempoolentry(bump_child_tx.txid_hex)
            assert c_entry["vsize"] == bump_actual["child_vsize"]
            assert c_entry["ancestorsize"] == bump_actual["package_vsize"]
            assert btc_to_sats(c_entry["fees"]["base"]) == bump_actual["child_fee_sats"]
            assert btc_to_sats(c_entry["fees"]["ancestor"]) == bump_actual["package_fee_sats"]

            rbf_replaced = True
            final_planned = bump_planned
            final_actual = bump_actual
            final_child_data = bump["child"]
            final_child_tx = bump_child_tx
            expected_change_sats = bump["expected_change_sats"]
            final_rate_kvb = BUMP_RATE_KVB

        node_ancestorsize_vb = c_entry["ancestorsize"]
        node_ancestor_fee_sats = btc_to_sats(c_entry["fees"]["ancestor"])

        # Mine [parent, final_child] and verify confirmed bytes, weights, and UTXOs.
        self.generate(self.wallet, 1)
        block_hash = self.node.getbestblockhash()
        block = self.node.getblock(block_hash)
        assert parent_tx.txid_hex in block["tx"]
        assert final_child_tx.txid_hex in block["tx"]
        if rbf_replaced:
            assert initial_child_tx.txid_hex not in block["tx"]
        assert parent_tx.txid_hex not in self.ids
        assert final_child_tx.txid_hex not in self.ids
        self.ids.add(parent_tx.txid_hex)
        self.ids.add(final_child_tx.txid_hex)

        mined_parent_raw = self.node.getrawtransaction(parent_tx.txid_hex, False, block_hash)
        mined_child_raw = self.node.getrawtransaction(
            final_child_tx.txid_hex, False, block_hash
        )
        assert mined_parent_raw == parent_raw
        assert mined_child_raw == final_child_data["raw"]
        mined_parent = self.node.decoderawtransaction(mined_parent_raw)
        mined_child = self.node.decoderawtransaction(mined_child_raw)
        assert (mined_parent["weight"], mined_parent["vsize"]) == (
            final_actual["parent_weight"],
            final_actual["parent_vsize"],
        )
        assert (mined_child["weight"], mined_child["vsize"]) == (
            final_actual["child_weight"],
            final_actual["child_vsize"],
        )

        # Successor collateral live, anchor spent, sponsor change exact.
        collateral_utxo = self.node.gettxout(parent_tx.txid_hex, 0)
        assert collateral_utxo is not None
        assert btc_to_sats(collateral_utxo["value"]) == data["next"]["locked_sats"]
        assert self.node.gettxout(parent_tx.txid_hex, 1) is None
        change_utxo = self.node.gettxout(final_child_tx.txid_hex, 0)
        assert change_utxo is not None
        assert btc_to_sats(change_utxo["value"]) == expected_change_sats
        assert change_utxo["scriptPubKey"]["hex"] == sponsor_spk.hex()

        # Successor still settles to exact preapproved output.
        repay = self.confirm(data["next"]["repay"])
        assert (
            repay["vin"][0]["txid"] == parent_tx.txid_hex
            and repay["vin"][0]["vout"] == 0
        )
        [repay_out] = from_hex(CTransaction(), data["next"]["repay"]["raw"]).vout
        assert (
            repay_out.scriptPubKey == wallet_spk
            and repay_out.nValue == data["next"]["repay_sats"] == 9_989_759
        )

        preflight_exact = (
            preflight["approved_weight"] == mined_parent["weight"]
            and final_planned == final_actual
            and node_ancestorsize_vb == final_actual["package_vsize"]
            and node_ancestor_fee_sats == final_actual["package_fee_sats"]
        )
        assert preflight_exact

        self.log.info(
            "sponsored %s %s %s: parent %d vB (%d WU, 1 sat) + child %d vB (%d WU, %d sat) = %d vB, pkg fee %d sat @ %d sat/kvB%s, repay %d sat",
            profile,
            parent_mode,
            child_mode,
            final_actual["parent_vsize"],
            final_actual["parent_weight"],
            final_actual["child_vsize"],
            final_actual["child_weight"],
            final_actual["child_fee_sats"],
            final_actual["package_vsize"],
            final_actual["package_fee_sats"],
            final_rate_kvb,
            f" (RBF from {initial_actual['child_vsize']} vB / {initial_actual['package_fee_sats']} sat @ {MIN_RELAY_KVB})"
            if rbf_replaced
            else "",
            repay_out.nValue,
        )

        row = [
            SPONSORED_SCHEMA_VERSION,
            profile,
            parent_mode,
            child_mode,
            MIN_RELAY_KVB,
            final_rate_kvb,
            final_actual["parent_fee_sats"],
            240,
            "true",
            preflight["unsigned_weight"],
            preflight["after_lender_weight"],
            preflight["approved_weight"],
            mined_parent["weight"],
            mined_parent["vsize"],
            final_planned["child_weight"],
            mined_child["weight"],
            final_planned["child_vsize"],
            mined_child["vsize"],
            final_planned["package_vsize"],
            final_actual["package_vsize"],
            node_ancestorsize_vb,
            final_planned["child_fee_sats"],
            final_actual["child_fee_sats"],
            final_planned["package_fee_sats"],
            final_actual["package_fee_sats"],
            node_ancestor_fee_sats,
            final_actual["excess_fee_sats"],
            "true",
            "true" if rbf_replaced else "false",
            initial_actual["child_vsize"] if rbf_replaced else "",
            initial_actual["package_vsize"] if rbf_replaced else "",
            initial_actual["package_fee_sats"] if rbf_replaced else "",
            repay_out.nValue,
            lock["txid"],
            parent_tx.txid_hex,
            mined_parent["hash"],
            initial_child_tx.txid_hex,
            final_child_tx.txid_hex,
            repay["txid"],
        ]
        summary = {
            "parent_wu": mined_parent["weight"],
            "parent_vb": mined_parent["vsize"],
            "child_wu": mined_child["weight"],
            "child_vb": mined_child["vsize"],
            "pkg_vb": final_actual["package_vsize"],
            "pkg_fee": final_actual["package_fee_sats"],
        }
        return row, summary


if __name__ == "__main__":
    JointTests(__file__).main()
