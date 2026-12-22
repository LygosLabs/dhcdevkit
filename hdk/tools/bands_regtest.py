"""Confirm hdk::bands + one-outcome Claim payouts on disposable regtest."""

import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from node_rules import CLI_PROFILES, LEGACY, activation_args, check_node
from price_sweep import (
    btc_to_sats,
    build_independent_band_lookup,
    cargo,
    verify_tx_outputs,
)
from test_framework.messages import CTransaction, from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet

MINED_PLAN = (
    ("sell", "0+1"),
    ("margin_70_30", "1+2"),
    ("margin_30_70", "0+2"),
    ("repay", "0+1+2"),
)


class BandsRegtest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-networkactive=0",
                "-acceptnonstdtxn=0",
                *activation_args(),
                "-persistmempool=0",
            ]
        ]

    def add_options(self, parser):
        parser.add_argument(
            "--out-dir",
            type=Path,
            help="optional directory for summary.csv evidence",
        )
        parser.add_argument(
            "--skip-build",
            action="store_true",
            help="use an existing release bands example binary without rebuilding",
        )

    def run_test(self):
        assert sys.platform.startswith("linux"), f"Linux only, got {sys.platform}"
        if not self.options.skip_build:
            cargo(
                "build",
                "--release",
                "--locked",
                "--offline",
                "--no-default-features",
                "--example",
                "bands",
            )
        target = json.loads(
            cargo("metadata", "--no-deps", "--format-version=1", "--offline")
        )["target_directory"]
        self.example = Path(target) / "release/examples/bands"
        assert self.example.is_file(), f"missing binary {self.example}"

        # Run preserved offline comparison example first.
        offline = subprocess.run(
            [self.example], capture_output=True, text=True, check=True, timeout=120
        )
        assert "numeric=Unreachable, bands=Ready" in offline.stdout, offline.stdout
        assert "numeric=Unreachable, bands=Unreachable" in offline.stdout, offline.stdout
        self.log.info("offline examples/bands passed (%d lines)", len(offline.stdout.splitlines()))

        self.node = self.nodes[0]
        assert self.node.getblockchaininfo()["chain"] == "regtest"
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, 110)
        check_node(self.node)

        all_rows = []
        profile_weights = {}
        profile_summaries = []
        for profile in CLI_PROFILES:
            rows, weights, summary = self.run_profile_case(profile)
            all_rows.extend(rows)
            profile_weights[profile] = weights
            profile_summaries.append(summary)

        if LEGACY:
            # Cross-profile invariant: Typed leaf scripts add exact +2 WU over HashCover.
            assert set(profile_weights["typed"]) == set(profile_weights["hashcover"])
            for key, typed_wu in profile_weights["typed"].items():
                hc_wu = profile_weights["hashcover"][key]
                assert typed_wu == hc_wu + 2, (key, typed_wu, hc_wu)
            self.log.info(
                "cross-profile check: all %d (band, subset) rows match exact +2 WU Typed vs HashCover delta",
                len(profile_weights["typed"]),
            )

        if self.options.out_dir is not None:
            self.write_summary_csv(self.options.out_dir, all_rows)

        self.log.info("SUMMARY_JSON=%s", json.dumps(profile_summaries, sort_keys=True))

    def drive_profile(self, profile):
        with subprocess.Popen(
            [self.example, "--node", "--profile", profile],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        ) as proc:
            prompt = json.loads(proc.stdout.readline())
            coin = self.wallet.send_to(
                from_node=self.node,
                scriptPubKey=bytes.fromhex(prompt["funding_script"]),
                amount=prompt["funding_amount"],
                fee=5_000,
            )
            self.generate(self.wallet, 1)
            reply = {"funding_outpoint": f"{coin['txid']}:{coin['sent_vout']}"}
            out, _ = proc.communicate(json.dumps(reply) + "\n", timeout=300)
            assert proc.returncode == 0, out
        return json.loads(out)

    def redeem_claim(
        self,
        claim_hex,
        claim_sha256,
        funding_outpoint,
        collateral_sats,
        collateral_script_hex,
        receipt,
        *,
        expect_error=False,
    ):
        """Run clean recipient-only Claim::open + Claim::settle (payer, lender, archive absent)."""
        payload = {
            "claim_hex": claim_hex,
            "claim_sha256": claim_sha256,
            "funding_outpoint": funding_outpoint,
            "collateral_sats": collateral_sats,
            "collateral_script_hex": collateral_script_hex,
            "receipt": receipt,
        }
        proc = subprocess.run(
            [self.example, "--redeem-claim"],
            check=False,
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=60,
        )
        if expect_error:
            assert proc.returncode != 0 and not proc.stdout, (proc.returncode, proc.stdout)
            return None
        assert proc.returncode == 0, proc.stderr
        return json.loads(proc.stdout)

    def verify_mined_via_hdk(self, report, raw_hex):
        payload = {
            "archive_hdk_hex": report["archive_hdk_hex"],
            "offer_id": report["offer_id"],
            "external_event": report["external_event"],
            "funding_outpoint": f"{report['funding_txid']}:0",
            "collateral_sats": report["locked_sats"],
            "collateral_script_hex": report["collateral_script_hex"],
            "mined_tx_hex": raw_hex,
        }
        proc = subprocess.run(
            [self.example, "--verify-mined"],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
        return json.loads(proc.stdout)

    def mine_single(self, raw_hex):
        tx = from_hex(CTransaction(), raw_hex)
        [check] = self.node.testmempoolaccept([raw_hex])
        assert check["allowed"], check
        assert self.node.sendrawtransaction(raw_hex) == tx.txid_hex
        self.generate(self.wallet, 1)
        block_hash = self.node.getbestblockhash()
        block = self.node.getblock(block_hash)
        assert tx.txid_hex in block["tx"]
        return tx, block_hash

    def run_profile_case(self, profile):
        report = self.drive_profile(profile)
        assert report["profile"] == profile
        assert report["bits"] == 16
        assert report["threshold"] == 2
        assert report["oracle_count"] == 3
        assert report["bands_exits"] == 4 and report["numeric_exits"] == 34
        assert report["archive_bytes"] == report["estimated_archive_bytes"]
        assert report["archive_bytes"] < report["numeric_archive_bytes"]
        assert report["boundary_tiebreak_oracles"] == [1, 2]
        assert report["changed_schedule_replay_rejected"] is True

        cmp_by_id = {c["case_id"]: c for c in report["comparisons"]}
        assert cmp_by_id["equal_prices"]["numeric_status"] == "ready"
        assert cmp_by_id["equal_prices"]["bands_status"] == "ready"
        assert cmp_by_id["equal_prices"]["outputs_match"] is True
        assert cmp_by_id["same_band_diff_prefix"]["prices"] == [16383, 16384, 18432]
        assert cmp_by_id["same_band_diff_prefix"]["numeric_status"] == "unreachable"
        assert cmp_by_id["same_band_diff_prefix"]["bands_status"] == "ready"
        assert cmp_by_id["same_band_diff_prefix"]["bands_oracles"] == [0, 1]
        assert cmp_by_id["three_way_split"]["numeric_status"] == "unreachable"
        assert cmp_by_id["three_way_split"]["bands_status"] == "unreachable"

        lookup_band = build_independent_band_lookup(
            report["bands"], report["locked_sats"], report["exit_fee_sats"]
        )

        # 1. Mine funding lock tx and read the observed collateral coin from bitcoind.
        funding_tx, _ = self.mine_single(report["funding_hex"])
        assert funding_tx.txid_hex == report["funding_txid"]
        assert funding_tx.vout[0].nValue == report["locked_sats"]
        assert funding_tx.vout[0].scriptPubKey.hex() == report["collateral_script_hex"]
        locked_utxo = self.node.gettxout(funding_tx.txid_hex, 0)
        assert locked_utxo is not None
        observed_sats = btc_to_sats(locked_utxo["value"])
        observed_script = locked_utxo["scriptPubKey"]["hex"]
        assert observed_sats == report["locked_sats"]
        assert observed_script == report["collateral_script_hex"]
        funding_outpoint = f"{funding_tx.txid_hex}:0"

        # 2. For every band & every oracle subset (3 pairs + 3-of-3):
        #    redeem using ONLY standalone Claim::open + Claim::settle (payer & lender absent),
        #    verify byte-for-byte parity with Ready, verify outputs & testmempoolaccept.
        bands_by_name = {b["name"]: b for b in report["bands"]}
        claim_tx_by_key = {}
        weights_by_key = {}
        row_by_key = {}

        for band_idx, band in enumerate(report["bands"]):
            claim_raw = bytes.fromhex(band["claim_hex"])
            assert claim_raw.startswith(b"HDKC\x01\x01")
            assert len(claim_raw) == band["claim_bytes"]
            assert hashlib.sha256(claim_raw).hexdigest() == band["claim_sha256"]
            assert lookup_band(band["start"])["name"] == band["name"]
            assert lookup_band(band["through"])["name"] == band["name"]

            # 5 negative Claim checks in clean recipient process (payer & lender absent).
            first_receipt = band["subsets"][0]["receipt"]
            bad_pin = f"{int(band['claim_sha256'], 16) ^ 1:064x}"
            self.redeem_claim(
                band["claim_hex"], bad_pin, funding_outpoint, observed_sats, observed_script,
                first_receipt, expect_error=True,
            )
            self.redeem_claim(
                band["claim_hex"], band["claim_sha256"], funding_outpoint, observed_sats + 1,
                observed_script, first_receipt, expect_error=True,
            )
            tampered = bytearray(claim_raw)
            tampered[-1] ^= 0x01
            tampered_hex = tampered.hex()
            self.redeem_claim(
                tampered_hex, hashlib.sha256(tampered).hexdigest(), funding_outpoint,
                observed_sats, observed_script, first_receipt, expect_error=True,
            )
            self.redeem_claim(
                band["claim_hex"], band["claim_sha256"], funding_outpoint, observed_sats,
                observed_script, band["insufficient_receipt"], expect_error=True,
            )
            other_band = report["bands"][(band_idx + 1) % len(report["bands"])]
            self.redeem_claim(
                band["claim_hex"], band["claim_sha256"], funding_outpoint, observed_sats,
                observed_script, other_band["subsets"][0]["receipt"], expect_error=True,
            )

            seen_wtxids = set()
            subset_map = {}
            for sub in band["subsets"]:
                claim_res = self.redeem_claim(
                    band["claim_hex"],
                    band["claim_sha256"],
                    funding_outpoint,
                    observed_sats,
                    observed_script,
                    sub["receipt"],
                )
                # Byte-for-byte parity between standalone Claim and full Ready settlement.
                assert claim_res["tx_hex"] == sub["ready_tx_hex"], (
                    profile, band["name"], sub["oracles_label"]
                )
                assert claim_res["offer_id"] == report["offer_id"]
                assert claim_res["event_id"] == report["event_id"]
                assert claim_res["label"] == band["label"]
                assert claim_res["threshold"] == 2
                assert claim_res["fee_sats"] == report["exit_fee_sats"]
                assert claim_res["outputs"] == band["outputs"]

                raw_hex = claim_res["tx_hex"]
                raw_bytes = bytes.fromhex(raw_hex)
                tx = from_hex(CTransaction(), raw_hex)
                verify_tx_outputs(tx, band["outputs"], f"{profile}:{band['name']}:{sub['oracles_label']}")
                assert len(tx.vin) == 1
                assert f"{tx.vin[0].prevout.hash:064x}:{tx.vin[0].prevout.n}" == funding_outpoint
                assert tx.txid_hex == sub["txid"] == claim_res["txid"]
                assert tx.wtxid_hex == sub["wtxid"] == claim_res["wtxid"]
                assert hashlib.sha256(raw_bytes).hexdigest() == sub["signed_sha256"]

                [acc] = self.node.testmempoolaccept([raw_hex])
                assert acc["allowed"], (profile, band["name"], sub["oracles_label"], acc)
                assert acc["txid"] == sub["txid"]
                assert acc["wtxid"] == sub["wtxid"]
                assert acc["vsize"] == sub["vsize"] == sub["estimate_vbytes"] == claim_res["vsize"]
                assert btc_to_sats(acc["fees"]["base"]) == report["exit_fee_sats"]

                key = (band["name"], sub["oracles_label"])
                claim_tx_by_key[key] = raw_hex
                weights_by_key[key] = sub["weight"]
                subset_map[sub["oracles_label"]] = sub
                seen_wtxids.add(sub["wtxid"])

                checks = [
                    "claim_eq_ready",
                    "outputs_ok",
                    "est_ok",
                    "mempool_ok",
                    "claim_neg5_ok",
                ]
                if band["name"] == "sell":
                    checks.append("inband_2of3_vs_num_unreach")
                elif band["name"] == "margin_70_30":
                    checks.append("boundary_tiebreak_ok")
                elif band["name"] == "repay":
                    checks.append("equal_both_ready")
                    checks.append("split3_both_unreach")

                row_by_key[key] = {
                    "profile": profile,
                    "band": band["name"],
                    "label": band["label"],
                    "prices": "|".join(str(p) for p in band["prices"]),
                    "oracles": sub["oracles_label"],
                    "votes": sub["vote_count"],
                    "claim_bytes": band["claim_bytes"],
                    "archive_bytes": report["archive_bytes"],
                    "vbytes": sub["vsize"],
                    "weight": sub["weight"],
                    "txid": sub["txid"],
                    "wtxid": sub["wtxid"],
                    "claim_sha256": band["claim_sha256"],
                    "mined": "false",
                    "checks": checks,
                }

            # Same-band oracle subsets share one txid, 4 distinct wtxids, +32 WU (+8 vB) for 3-of-3.
            base = subset_map["0+1"]
            assert len(seen_wtxids) == 4
            for pair in ("0+2", "1+2"):
                assert subset_map[pair]["txid"] == base["txid"]
                assert subset_map[pair]["weight"] == base["weight"]
            assert subset_map["0+1+2"]["txid"] == base["txid"]
            assert subset_map["0+1+2"]["weight"] == base["weight"] + 32
            assert subset_map["0+1+2"]["vsize"] == base["vsize"] + 8

        # 3. Negative raw witness transactions must be rejected by bitcoind script validation.
        for neg in report["negative_txs"]:
            assert neg["sdk_rejected"] is True
            [rej] = self.node.testmempoolaccept([neg["tx_hex"]])
            assert not rej["allowed"] and rej.get("reject-reason"), (profile, neg["case_id"], rej)

        # 4. Mine and verify from bitcoind for sell, split (margin_70_30 & margin_30_70), and repay.
        mined_summary = []
        for idx, (band_name, oracles_label) in enumerate(MINED_PLAN):
            band = bands_by_name[band_name]
            sub = next(s for s in band["subsets"] if s["oracles_label"] == oracles_label)
            raw_hex = claim_tx_by_key[(band_name, oracles_label)]

            mined_tx, block_hash = self.mine_single(raw_hex)
            assert mined_tx.txid_hex == sub["txid"]
            assert mined_tx.wtxid_hex == sub["wtxid"]
            assert self.node.gettxout(funding_tx.txid_hex, 0) is None

            # Confirm every payout UTXO on chain via gettxout.
            for vout_idx, exp in enumerate(band["outputs"]):
                utxo = self.node.gettxout(mined_tx.txid_hex, vout_idx)
                assert utxo is not None, (profile, band_name, vout_idx)
                assert btc_to_sats(utxo["value"]) == exp["sats"]
                assert utxo["scriptPubKey"]["hex"] == exp["script_hex"]

            # Post-mine exclusivity: competing band -> missing-inputs; same-band alt pair -> rejected.
            other_band_name = MINED_PLAN[(idx + 1) % len(MINED_PLAN)][0]
            [post_diff] = self.node.testmempoolaccept([claim_tx_by_key[(other_band_name, "0+1")]])
            assert not post_diff["allowed"] and "missing-inputs" in str(post_diff), post_diff

            alt_oracles = "0+2" if oracles_label != "0+2" else "0+1"
            [post_same] = self.node.testmempoolaccept([claim_tx_by_key[(band_name, alt_oracles)]])
            assert not post_same["allowed"], post_same
            assert post_same.get("reject-reason") in ("txn-already-known", "missing-inputs"), post_same

            # Fetch confirmed raw tx from node and verify via Ready::restore_pinned + identify_spend.
            confirmed_hex = self.node.getrawtransaction(mined_tx.txid_hex, False, block_hash)
            assert confirmed_hex == raw_hex == sub["ready_tx_hex"]
            verify_tx_outputs(
                from_hex(CTransaction(), confirmed_hex),
                band["outputs"],
                f"{profile}:{band_name}:confirmed",
            )
            identified = self.verify_mined_via_hdk(report, confirmed_hex)
            assert identified == {
                "label": band["label"],
                "first": band["start"],
                "last": band["through"],
                "oracles": sub["oracles"],
                "txid": sub["txid"],
                "wtxid": sub["wtxid"],
                "vsize": sub["vsize"],
                "weight": sub["weight"],
                "signed_sha256": sub["signed_sha256"],
                "outputs": band["outputs"],
            }, identified

            row = row_by_key[(band_name, oracles_label)]
            row["mined"] = "true"
            row["checks"].extend(["mined_utxo_ok", "excl_ok", "node_id_ok"])
            mined_summary.append(
                {
                    "band": band_name,
                    "oracles": oracles_label,
                    "vbytes": sub["vsize"],
                    "txid": sub["txid"],
                    "wtxid": sub["wtxid"],
                }
            )

            # Rewind the spend cleanly to mine the next band on the same funded contract.
            if idx < len(MINED_PLAN) - 1:
                self.node.invalidateblock(block_hash)
                self.restart_node(0, extra_args=self.extra_args[0])
                assert self.node.getrawmempool() == []
                assert self.node.gettxout(funding_tx.txid_hex, 0) is not None
            else:
                self.generate(self.wallet, 1)

        rows = []
        for band in report["bands"]:
            for sub in band["subsets"]:
                row = row_by_key[(band["name"], sub["oracles_label"])]
                row["checks"] = ";".join(row["checks"])
                rows.append(row)

        summary = {
            "profile": profile,
            "archive_bytes": report["archive_bytes"],
            "numeric_archive_bytes": report["numeric_archive_bytes"],
            "claim_bytes_range": [
                min(b["claim_bytes"] for b in report["bands"]),
                max(b["claim_bytes"] for b in report["bands"]),
            ],
            "vbytes_range": [
                min(r["vbytes"] for r in rows),
                max(r["vbytes"] for r in rows),
            ],
            "funding_txid": report["funding_txid"],
            "funding_vsize": report["funding_vsize"],
            "subsets_verified": len(rows),
            "node_script_negatives": len(report["negative_txs"]),
            "claim_negatives": 5 * len(report["bands"]),
            "mined": mined_summary,
        }
        self.log.info(
            "%s: archive=%d B (numeric=%d B), claim=%d..=%d B, %d bandxsubset Claim==Ready witnesses accepted (%d..=%d vB), %d mined & node-verified (sell, margin_70_30, margin_30_70, repay)",
            profile,
            report["archive_bytes"],
            report["numeric_archive_bytes"],
            summary["claim_bytes_range"][0],
            summary["claim_bytes_range"][1],
            len(rows),
            summary["vbytes_range"][0],
            summary["vbytes_range"][1],
            len(mined_summary),
        )
        return rows, weights_by_key, summary

    def write_summary_csv(self, out_dir: Path, rows):
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / "summary.csv"
        with path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()), lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
        self.log.info("wrote %s (%d rows)", path, len(rows))


if __name__ == "__main__":
    BandsRegtest(__file__).main()
