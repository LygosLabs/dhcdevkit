#!/usr/bin/env python3
"""Exhaustive 16-bit numeric price contract sweep on an isolated regtest."""

import csv
import hashlib
import json
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

from node_rules import CLI_PROFILES, LEGACY, activation_args, check_node
from test_framework.messages import CTransaction, from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet

SAT = Decimal(100_000_000)
PRICE_COUNT = 65_536


def cargo(*args):
    return subprocess.check_output(["cargo", *args], text=True)


def btc_to_sats(val):
    return int((Decimal(str(val)) * SAT).to_integral_exact())


def verify_tx_outputs(tx, expected_outputs, label):
    """Independently verify deserialized transaction outputs before spend interpretation."""
    assert len(tx.vout) == len(expected_outputs), (label, len(tx.vout), expected_outputs)
    for idx, (out, exp) in enumerate(zip(tx.vout, expected_outputs)):
        assert out.nValue == exp["sats"], (label, idx, out.nValue, exp["sats"])
        assert out.scriptPubKey.hex() == exp["script_hex"], (
            label,
            idx,
            out.scriptPubKey.hex(),
            exp["script_hex"],
        )


def build_independent_band_lookup(bands, locked_sats, exit_fee_sats):
    """Validate total contiguous coverage of 0..=65535 and return a lookup closure."""
    cursor = 0
    for band in bands:
        assert band["start"] == cursor, (band, cursor)
        assert band["through"] >= band["start"], band
        assert len(band["outputs"]) > 0, band
        total = sum(o["sats"] for o in band["outputs"])
        assert all(o["sats"] > 0 and len(o["script_hex"]) > 0 for o in band["outputs"])
        assert total + exit_fee_sats == locked_sats, (band, total, exit_fee_sats, locked_sats)
        cursor = band["through"] + 1
    assert cursor == PRICE_COUNT, cursor

    def lookup(price):
        assert 0 <= price < PRICE_COUNT, price
        for band in bands:
            if band["start"] <= price <= band["through"]:
                return band
        raise AssertionError(f"price {price} uncovered")

    return lookup


class PriceSweepTests(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-networkactive=0",
                "-acceptnonstdtxn=0",
                *activation_args(),
            ]
        ]

    def add_options(self, parser):
        parser.add_argument(
            "--out-dir",
            type=Path,
            help="optional directory for concise CSV evidence (variants.csv, samples.csv, summary.csv)",
        )
        parser.add_argument(
            "--skip-build",
            action="store_true",
            help="use an existing release price_sweep binary without rebuilding",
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
                "price_sweep",
            )
        target = json.loads(
            cargo("metadata", "--no-deps", "--format-version=1", "--offline")
        )["target_directory"]
        self.example = Path(target) / "release/examples/price_sweep"
        assert self.example.is_file(), f"missing binary {self.example}"

        self.node = self.nodes[0]
        assert self.node.getblockchaininfo()["chain"] == "regtest"
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, 110)
        check_node(self.node)

        all_variant_rows = []
        all_sample_rows = []
        all_summary_rows = []
        profile_reports = {}

        for profile in CLI_PROFILES:
            report, variant_rows, sample_rows, summary_row = self.run_profile_case(profile)
            profile_reports[profile] = report
            all_variant_rows.extend(variant_rows)
            all_sample_rows.extend(sample_rows)
            all_summary_rows.append(summary_row)

        if LEGACY:
            # Cross-profile invariant: Typed leaf scripts add 2 WU (2 x 1-byte key tag) over HashCover.
            typed_by_key = {
                (v["prefix"], v["oracles_label"]): v for v in profile_reports["typed"]["variants"]
            }
            hc_by_key = {
                (v["prefix"], v["oracles_label"]): v for v in profile_reports["hashcover"]["variants"]
            }
            assert set(typed_by_key.keys()) == set(hc_by_key.keys())
            for key, tv in typed_by_key.items():
                hv = hc_by_key[key]
                assert tv["weight"] == hv["weight"] + 2, (key, tv["weight"], hv["weight"])
            self.log.info(
                "cross-profile check: all %d (prefix, subset) variants match exact +2 WU Typed vs HashCover delta",
                len(typed_by_key),
            )

        if self.options.out_dir is not None:
            self.write_csvs(
                self.options.out_dir,
                all_variant_rows,
                all_sample_rows,
                all_summary_rows,
            )

        self.log.info(
            "SUMMARY_JSON=%s",
            json.dumps(all_summary_rows, sort_keys=True),
        )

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

    def verify_mined_via_hdk(self, report, raw_hex):
        payload = {
            "archive_hdk_hex": report["archive_hdk_hex"],
            "offer_id": report["offer_id"],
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
        assert report["prices_verified"] == PRICE_COUNT
        assert report["settlements_verified"] == PRICE_COUNT * 4
        assert report["archive_bytes"] == report["estimated_archive_bytes"]

        lookup_band = build_independent_band_lookup(
            report["bands"], report["locked_sats"], report["exit_fee_sats"]
        )

        # 1. Verify and mine the funding lock transaction.
        funding_tx, _ = self.mine_single(report["funding_hex"])
        assert funding_tx.txid_hex == report["funding_txid"]
        assert funding_tx.vout[0].nValue == report["locked_sats"]
        assert funding_tx.vout[0].scriptPubKey.hex() == report["collateral_script_hex"]
        locked_utxo = self.node.gettxout(funding_tx.txid_hex, 0)
        assert locked_utxo is not None
        assert btc_to_sats(locked_utxo["value"]) == report["locked_sats"]
        assert locked_utxo["scriptPubKey"]["hex"] == report["collateral_script_hex"]

        # 2. Independently verify outputs and testmempoolaccept every distinct witness one-by-one.
        subset_coverage = {}
        variant_rows = []
        for v in report["variants"]:
            raw_hex = v["tx_hex"]
            raw_bytes = bytes.fromhex(raw_hex)
            tx = from_hex(CTransaction(), raw_hex)

            # Verify independent intended outputs BEFORE interpreting txid/spend or mempool result.
            band_first = lookup_band(v["first"])
            band_last = lookup_band(v["last"])
            assert band_first["name"] == band_last["name"] == v["band"], (v, band_first, band_last)
            assert v["expected_outputs"] == band_first["outputs"], (v, band_first)
            verify_tx_outputs(tx, band_first["outputs"], f"{profile}:{v['prefix']}:{v['oracles_label']}")

            # Verify input outpoint and cryptographic hashes.
            assert len(tx.vin) == 1
            assert f"{tx.vin[0].prevout.hash:064x}:{tx.vin[0].prevout.n}" == f"{funding_tx.txid_hex}:0"
            assert tx.txid_hex == v["txid"]
            assert tx.wtxid_hex == v["wtxid"]
            assert hashlib.sha256(raw_bytes).hexdigest() == v["signed_sha256"]

            # Test each distinct witness one-by-one against the selected bitcoind.
            [res] = self.node.testmempoolaccept([raw_hex])
            assert res["allowed"], (profile, v["prefix"], v["oracles_label"], res)
            assert res["txid"] == v["txid"]
            assert res["wtxid"] == v["wtxid"]
            assert res["vsize"] == v["vsize"] == v["estimate_vbytes"], (v, res)
            node_fee = btc_to_sats(res["fees"]["base"])
            assert node_fee == report["exit_fee_sats"], (node_fee, report["exit_fee_sats"])

            subset_coverage[v["oracles_label"]] = (
                subset_coverage.get(v["oracles_label"], 0) + v["price_count"]
            )
            variant_rows.append(
                {
                    "profile": profile,
                    "prefix": v["prefix"],
                    "prefix_bits": v["prefix_bits"],
                    "band": v["band"],
                    "first": v["first"],
                    "last": v["last"],
                    "price_count": v["price_count"],
                    "oracles": v["oracles_label"],
                    "vote_count": v["vote_count"],
                    "estimate_vbytes": v["estimate_vbytes"],
                    "vsize": v["vsize"],
                    "weight": v["weight"],
                    "witness_items": v["witness_items"],
                    "node_vsize": res["vsize"],
                    "node_fee_sats": node_fee,
                    "outputs_verified": "true",
                    "mempool_allowed": "true",
                    "txid": v["txid"],
                    "wtxid": v["wtxid"],
                    "signed_sha256": v["signed_sha256"],
                }
            )

        assert subset_coverage == {
            "0+1": PRICE_COUNT,
            "0+2": PRICE_COUNT,
            "1+2": PRICE_COUNT,
            "0+1+2": PRICE_COUNT,
        }, subset_coverage

        # 3. Verify negative witnesses are rejected by bitcoind script validation one-by-one.
        sample_rows = [
            {"profile": profile, **s} for s in report["samples"]
        ]
        for neg in report["negative_txs"]:
            assert neg["sdk_rejected"] is True
            [res] = self.node.testmempoolaccept([neg["tx_hex"]])
            assert not res["allowed"], (profile, neg["case_id"], res)
            reason = res.get("reject-reason", "")
            assert reason, res
            sample_rows.append(
                {
                    "profile": profile,
                    "category": "node_script_negative",
                    "case_id": neg["case_id"],
                    "prices": "19999" if "boundary" not in neg["case_id"] else "19999|20000",
                    "oracles": neg["prefix"],
                    "expected_outcome": "node_rejected",
                    "observed_outcome": reason,
                    "detail": neg["description"],
                }
            )

        # 4. Mine the ONE chosen settlement for this profile after independent output verification.
        mined = report["mined_choice"]
        mined_band = lookup_band(mined["price"])
        assert mined_band["name"] == mined["band"]
        assert mined["expected_outputs"] == mined_band["outputs"]
        mined_tx_pre = from_hex(CTransaction(), mined["tx_hex"])
        verify_tx_outputs(mined_tx_pre, mined_band["outputs"], f"{profile}:mined_pre")

        mined_tx, block_hash = self.mine_single(mined["tx_hex"])
        assert mined_tx.txid_hex == mined["txid"]
        assert mined_tx.wtxid_hex == mined["wtxid"]
        assert self.node.gettxout(funding_tx.txid_hex, 0) is None

        # Verify every confirmed payout UTXO on chain via gettxout.
        for idx, exp in enumerate(mined_band["outputs"]):
            utxo = self.node.gettxout(mined_tx.txid_hex, idx)
            assert utxo is not None, (profile, idx)
            assert btc_to_sats(utxo["value"]) == exp["sats"], (profile, idx, utxo, exp)
            assert utxo["scriptPubKey"]["hex"] == exp["script_hex"], (profile, idx, utxo, exp)

        # Confirm competing witness variants are now rejected on-chain:
        # (a) different band (different txid) -> missing-inputs
        competing_diff_band = next(
            v for v in report["variants"] if v["band"] != mined["band"]
        )
        [post_diff] = self.node.testmempoolaccept([competing_diff_band["tx_hex"]])
        assert not post_diff["allowed"] and "missing-inputs" in str(post_diff), post_diff
        sample_rows.append(
            {
                "profile": profile,
                "category": "post_mine_exclusivity",
                "case_id": "competing_diff_band_after_mine",
                "prices": f"mined:{mined['price']},alt:{competing_diff_band['first']}",
                "oracles": competing_diff_band["oracles_label"],
                "expected_outcome": "missing-inputs",
                "observed_outcome": post_diff.get("reject-reason", ""),
                "detail": "alternate-band valid witness rejected once chosen exit confirmed on chain",
            }
        )

        # (b) same band, different prefix (identical txid, distinct wtxid) -> txn-already-known / missing-inputs
        competing_same_band = next(
            v
            for v in report["variants"]
            if v["band"] == mined["band"] and v["prefix"] != mined["prefix"]
        )
        assert competing_same_band["txid"] == mined["txid"]
        assert competing_same_band["wtxid"] != mined["wtxid"]
        [post_same] = self.node.testmempoolaccept([competing_same_band["tx_hex"]])
        assert not post_same["allowed"], post_same
        same_reason = post_same.get("reject-reason", "")
        assert same_reason in ("txn-already-known", "missing-inputs"), post_same
        sample_rows.append(
            {
                "profile": profile,
                "category": "post_mine_exclusivity",
                "case_id": "competing_same_band_diff_prefix_after_mine",
                "prices": f"mined:{mined['price']},alt:{competing_same_band['first']}",
                "oracles": competing_same_band["oracles_label"],
                "expected_outcome": "txn-already-known|missing-inputs",
                "observed_outcome": same_reason,
                "detail": "same-band alternate prefix shares identical txid (distinct wtxid) and is rejected after confirmation",
            }
        )

        # 5. Fetch confirmed raw transaction back from bitcoind and run Ready::restore_pinned + identify_spend.
        confirmed_raw_hex = self.node.getrawtransaction(mined_tx.txid_hex, False, block_hash)
        confirmed_tx = from_hex(CTransaction(), confirmed_raw_hex)
        verify_tx_outputs(confirmed_tx, mined_band["outputs"], f"{profile}:confirmed_node_tx")
        identified = self.verify_mined_via_hdk(report, confirmed_raw_hex)
        assert identified["txid"] == mined["txid"]
        assert identified["wtxid"] == mined["wtxid"]
        assert identified["signed_sha256"] == mined["signed_sha256"]
        assert identified["outputs"] == mined_band["outputs"]
        assert identified["spend"] == {
            "kind": "numeric",
            "prefix": mined["prefix"],
            "first": mined["first"],
            "last": mined["last"],
            "oracles": mined["oracles"],
        }, identified

        min_vb = min(v["vsize"] for v in report["variants"])
        max_vb = max(v["vsize"] for v in report["variants"])
        summary_row = {
            "profile": profile,
            "bits": report["bits"],
            "threshold": report["threshold"],
            "oracle_count": report["oracle_count"],
            "bands": report["band_count"],
            "prefixes": report["prefix_count"],
            "distinct_witnesses": report["distinct_witness_count"],
            "prices_verified": report["prices_verified"],
            "settlements_verified": report["settlements_verified"],
            "min_exit_vsize": min_vb,
            "max_exit_vsize": max_vb,
            "archive_bytes": report["archive_bytes"],
            "funding_vsize": report["funding_vsize"],
            "funding_txid": report["funding_txid"],
            "mined_price": mined["price"],
            "mined_band": mined["band"],
            "mined_prefix": mined["prefix"],
            "mined_oracles": mined["oracles_label"],
            "mined_vsize": mined["vsize"],
            "mined_txid": mined["txid"],
            "mined_wtxid": mined["wtxid"],
            "mined_confirmed_identified": "true",
            "negative_node_rejections": len(report["negative_txs"]),
            "setup_ms": report["setup_ms"],
            "sweep_ms": report["sweep_ms"],
            "samples_ms": report["samples_ms"],
        }

        self.log.info(
            "%s: lock %s (%d vB) mined; %d prices x 4 subsets = %d settlements -> %d distinct witnesses (%d..=%d vB) all allowed by testmempoolaccept; %d negative witnesses rejected; mined price=%d band=%s prefix=%s oracles=%s (%d vB) confirmed & restored+identified",
            profile,
            report["funding_txid"][:12],
            report["funding_vsize"],
            report["prices_verified"],
            report["settlements_verified"],
            report["distinct_witness_count"],
            min_vb,
            max_vb,
            len(report["negative_txs"]),
            mined["price"],
            mined["band"],
            mined["prefix"],
            mined["oracles_label"],
            mined["vsize"],
        )
        return report, variant_rows, sample_rows, summary_row

    def write_csvs(self, out_dir: Path, variant_rows, sample_rows, summary_rows):
        out_dir.mkdir(parents=True, exist_ok=True)
        for filename, rows in [
            ("variants.csv", variant_rows),
            ("samples.csv", sample_rows),
            ("summary.csv", summary_rows),
        ]:
            path = out_dir / filename
            with path.open("w", newline="", encoding="utf-8") as fh:
                writer = csv.DictWriter(
                    fh, fieldnames=list(rows[0].keys()), lineterminator="\n"
                )
                writer.writeheader()
                writer.writerows(rows)
            self.log.info("wrote %s (%d rows)", path, len(rows))


if __name__ == "__main__":
    PriceSweepTests(__file__).main()
