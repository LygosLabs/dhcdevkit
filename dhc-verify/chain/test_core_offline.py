#!/usr/bin/env python3
"""Offline test suite for chain_check.py using an in-memory read-only node stub
and the real standalone ../dist/dhc-verify.mjs CLI on local fixtures.
"""

from __future__ import annotations

import base64
import copy
import http.server
import io
import json
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory

import chain_check as cc

VERIFY_DIR = Path(__file__).resolve().parent.parent
FIXTURES_DIR = VERIFY_DIR / "test" / "fixtures"
BASE_BLOCK_TIME = 1_700_000_000


def sats_to_btc(sats: str | int) -> Decimal:
    return Decimal(str(sats)) / cc.SATS_PER_BTC


def make_tx(
    txid: str,
    vins: list[tuple[str, int]],
    vouts: list[tuple[str | int, str]],
    *,
    locktime: int = 0,
    wtxid: str | None = None,
    raw_hex: str | None = None,
) -> dict:
    tx: dict = {
        "txid": txid,
        "hash": wtxid or txid,
        "locktime": locktime,
        "vin": [{"txid": pt, "vout": pv} for pt, pv in vins],
        "vout": [
            {
                "n": idx,
                "value": sats_to_btc(sats),
                "scriptPubKey": {"hex": script},
            }
            for idx, (sats, script) in enumerate(vouts)
        ],
    }
    if raw_hex is not None:
        tx["hex"] = raw_hex
    return tx


class FakeReadOnlyNode:
    """In-memory deterministic Bitcoin Core / SHRINCSnet read-only RPC stub."""

    def __init__(
        self,
        *,
        chain: str = "regtest",
        txindex: bool = True,
        pruned: bool = False,
        prune_height: int = 0,
        start_height: int = 100,
        omit_info_times: bool = False,
    ):
        self.chain = chain
        self.txindex = txindex
        self.pruned = pruned
        self.prune_height = prune_height
        self.omit_info_times = omit_info_times
        self.blocks: list[dict] = []
        self.mempool: dict[str, dict] = {}
        self.confirmed_utxos: dict[tuple[str, int], tuple[int, dict]] = {}
        self.confirmed_txs: dict[str, tuple[int, str, dict]] = {}
        self.stale_txs: dict[str, tuple[str, dict]] = {}
        self.tip_change_after_calls: int | None = None
        self._info_calls = 0

        for _ in range(start_height + 1):
            self._append_block([])

    def _append_block(self, txs: list[dict], *, salt: int = 0) -> str:
        height = len(self.blocks)
        bhash = f"{(height + salt * 100_000):064x}"
        btime = BASE_BLOCK_TIME + height * 600
        self.blocks.append(
            {"height": height, "hash": bhash, "time": btime, "tx": list(txs)}
        )
        for tx in txs:
            txid = tx["txid"]
            self.mempool.pop(txid, None)
            for vin in tx["vin"]:
                self.confirmed_utxos.pop((vin["txid"], vin["vout"]), None)
            for out in tx["vout"]:
                self.confirmed_utxos[(txid, out["n"])] = (height, out)
            self.confirmed_txs[txid] = (height, bhash, tx)
        return bhash

    @property
    def tip_height(self) -> int:
        return len(self.blocks) - 1

    @property
    def tip_hash(self) -> str:
        return self.blocks[-1]["hash"]

    def _median_time(self, height: int) -> int:
        window = sorted(
            b["time"] for b in self.blocks[max(0, height - 10) : height + 1]
        )
        return window[len(window) // 2]

    def add_mempool(self, tx: dict) -> None:
        self.mempool[tx["txid"]] = tx

    def mine(self, txs: list[dict], *, salt: int = 0) -> str:
        return self._append_block(txs, salt=salt)

    def rollback_one(self, *, return_to_mempool: bool = True) -> None:
        popped = self.blocks.pop()
        for tx in popped["tx"]:
            self.stale_txs[tx["txid"]] = (popped["hash"], tx)
        self.confirmed_utxos.clear()
        self.confirmed_txs.clear()
        for blk in self.blocks:
            for tx in blk["tx"]:
                txid = tx["txid"]
                self.stale_txs.pop(txid, None)
                for vin in tx["vin"]:
                    self.confirmed_utxos.pop((vin["txid"], vin["vout"]), None)
                for out in tx["vout"]:
                    self.confirmed_utxos[(txid, out["n"])] = (blk["height"], out)
                self.confirmed_txs[txid] = (blk["height"], blk["hash"], tx)
        if return_to_mempool:
            for tx in popped["tx"]:
                self.mempool[tx["txid"]] = tx

    # --- Read-only Bitcoin Core RPC methods ---

    def getblockchaininfo(self) -> dict:
        self._info_calls += 1
        if (
            self.tip_change_after_calls is not None
            and self._info_calls > self.tip_change_after_calls
        ):
            self._append_block([], salt=7)
            self.tip_change_after_calls = None
        info: dict = {
            "chain": self.chain,
            "blocks": self.tip_height,
            "bestblockhash": self.tip_hash,
            "pruned": self.pruned,
        }
        if not self.omit_info_times:
            info["time"] = self.blocks[-1]["time"]
            info["mediantime"] = self._median_time(self.tip_height)
        return info

    def getblockheader(self, blockhash: str) -> dict:
        for blk in self.blocks:
            if blk["hash"] == blockhash:
                return {
                    "hash": blk["hash"],
                    "height": blk["height"],
                    "time": blk["time"],
                    "mediantime": self._median_time(blk["height"]),
                }
        raise cc.RpcError(-5, "Block not found")

    def getindexinfo(self, index_name: str | None = None) -> dict:
        if not self.txindex:
            return {}
        entry = {"synced": True, "best_block_height": self.tip_height}
        return {"txindex": entry} if index_name in (None, "txindex") else {}

    def getblockhash(self, height: int) -> str:
        if not (0 <= height < len(self.blocks)):
            raise cc.RpcError(-8, "Block height out of range")
        return self.blocks[height]["hash"]

    def getblock(self, blockhash: str, verbosity: int = 1) -> dict:
        for blk in self.blocks:
            if blk["hash"] == blockhash:
                if self.pruned and blk["height"] < self.prune_height:
                    raise cc.RpcError(-1, "Block not available (pruned data)")
                if verbosity == 2:
                    return {
                        "hash": blk["hash"],
                        "height": blk["height"],
                        "time": blk["time"],
                        "tx": copy.deepcopy(blk["tx"]),
                    }
                return {
                    "hash": blk["hash"],
                    "height": blk["height"],
                    "time": blk["time"],
                    "tx": [tx["txid"] for tx in blk["tx"]],
                }
        raise cc.RpcError(-5, "Block not found")

    def getrawmempool(self, verbose: bool = False) -> list[str]:
        assert not verbose
        return sorted(self.mempool.keys())

    def gettxout(self, txid: str, n: int, include_mempool: bool = True) -> dict | None:
        if include_mempool:
            for mtx in self.mempool.values():
                for vin in mtx["vin"]:
                    if vin["txid"] == txid and vin["vout"] == n:
                        return None
            if txid in self.mempool:
                mtx = self.mempool[txid]
                if 0 <= n < len(mtx["vout"]):
                    out = mtx["vout"][n]
                    return {
                        "bestblock": self.tip_hash,
                        "confirmations": 0,
                        "value": out["value"],
                        "scriptPubKey": copy.deepcopy(out["scriptPubKey"]),
                    }
                return None

        entry = self.confirmed_utxos.get((txid, n))
        if entry is None:
            return None
        height, out = entry
        return {
            "bestblock": self.tip_hash,
            "confirmations": self.tip_height - height + 1,
            "value": out["value"],
            "scriptPubKey": copy.deepcopy(out["scriptPubKey"]),
        }

    def getrawtransaction(
        self, txid: str, verbose: bool = False, blockhash: str | None = None
    ) -> dict:
        assert verbose is True
        if blockhash is None and txid in self.mempool:
            return copy.deepcopy(self.mempool[txid])
        hit = self.confirmed_txs.get(txid)
        if hit is not None:
            height, bhash, tx = hit
            if blockhash is not None:
                if blockhash == bhash:
                    if self.pruned and height < self.prune_height:
                        raise cc.RpcError(-1, "Block not available (pruned data)")
                    res = copy.deepcopy(tx)
                    res["blockhash"] = bhash
                    res["confirmations"] = self.tip_height - height + 1
                    res["in_active_chain"] = True
                    return res
                raise cc.RpcError(-5, "No such transaction found in the provided block")
            if self.txindex:
                res = copy.deepcopy(tx)
                res["blockhash"] = bhash
                res["confirmations"] = self.tip_height - height + 1
                res["in_active_chain"] = True
                return res
        if blockhash is None and self.txindex and txid in self.stale_txs:
            # Mirrors Bitcoin Core -txindex behavior on reorged-out blocks.
            stale_hash, stx = self.stale_txs[txid]
            res = copy.deepcopy(stx)
            res["blockhash"] = stale_hash
            res["confirmations"] = 0
            res["in_active_chain"] = False
            return res
        raise cc.RpcError(
            -5,
            "No such mempool transaction. Use -txindex or provide a block hash.",
        )


def make_sample_verifier_report(
    *,
    verdict: str = "match",
    compact_first_input: bool = False,
    with_second_input: bool = False,
    shared_exit_txid: bool = True,
) -> dict:
    in0_txid, in1_txid, col_txid = "11" * 32, "22" * 32, "33" * 32
    exit_repay_txid = "44" * 32
    exit_cancel_txid = exit_repay_txid if shared_exit_txid else "55" * 32
    exit_liq_txid = "66" * 32

    in0_script, in1_script = "5220" + "aa" * 32, "5220" + "bb" * 32
    col_script = "5220" + "cc" * 32
    refund_script, lender_script = "5220" + "dd" * 32, "5220" + "ee" * 32

    inputs = [
        {
            "outpoint": f"{in0_txid}:0",
            "sats": None if compact_first_input else "10500000",
            "script": None if compact_first_input else in0_script,
        }
    ]
    if with_second_input:
        inputs.append(
            {"outpoint": f"{in1_txid}:1", "sats": "2000000", "script": in1_script}
        )

    return {
        "verdict": verdict,
        "signatures": {
            "oracle": True,
            "lender": True,
            "borrower": verdict != "incomplete",
        },
        "checked": [
            "oracleKeys",
            "threshold",
            "eventId",
            "lockedSats",
            "exitFeeSats",
            "offerId",
        ],
        "mismatches": ["oracleKeys"] if verdict == "mismatch" else [],
        "missing": ["offerId"] if verdict == "incomplete" else [],
        "expected": {},
        "actual": {
            "oracleKeys": ["ab" * 48],
            "threshold": 1,
            "eventId": "77" * 32,
            "lockedSats": "10000000",
            "exitFeeSats": "10000",
            "offerId": "88" * 32,
            "profile": "typed",
            "bits": None,
            "parties": {},
            "funding": {
                "inputs": inputs,
                "change": [],
                "feeSats": None if compact_first_input else "10000",
            },
            "exits": [
                {
                    "kind": "outcome",
                    "label": "cancel",
                    "lockTime": 0,
                    "outputs": [{"sats": "9990000", "script": refund_script}],
                },
                {
                    "kind": "outcome",
                    "label": "liquidate",
                    "lockTime": 0,
                    "outputs": [
                        {"sats": "8491500", "script": lender_script},
                        {"sats": "1498500", "script": refund_script},
                    ],
                },
                {
                    "kind": "outcome",
                    "label": "repay",
                    "lockTime": 0,
                    "outputs": [{"sats": "9990000", "script": refund_script}],
                },
            ],
        },
        "stage": "Archive" if verdict != "incomplete" else "Offer + Accept",
        "collateralOutpoint": f"{col_txid}:0",
        "collateralScript": col_script,
        "exitTxids": [exit_cancel_txid, exit_liq_txid, exit_repay_txid],
        "limits": "test",
    }


def _serve_fake_rpc(node: FakeReadOnlyNode, expected_cookie: str):
    expected_auth = (
        "Basic " + base64.b64encode(expected_cookie.encode("utf-8")).decode("ascii")
    )

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_POST(self):
            if self.headers.get("Authorization") != expected_auth:
                self.send_response(401)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            try:
                result = getattr(node, req["method"])(*req.get("params", []))
                body = json.dumps(
                    {"result": result, "error": None, "id": req.get("id")},
                    default=lambda x: float(x) if isinstance(x, Decimal) else x,
                ).encode("utf-8")
                self.send_response(200)
            except cc.RpcError as exc:
                body = json.dumps(
                    {"result": None, "error": exc.error, "id": req.get("id")}
                ).encode("utf-8")
                self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class TestChainCheckCore(unittest.TestCase):
    def test_rejects_non_regtest_chains(self):
        report = make_sample_verifier_report()
        for chain in ("main", "test", "testnet4", "signet"):
            node = FakeReadOnlyNode(chain=chain)
            with self.assertRaises(cc.ChainCheckError):
                cc.inspect_contract_chain(node, report)

    def test_rejects_invalid_verifier_reports_and_floats(self):
        node = FakeReadOnlyNode()
        with self.assertRaises(cc.ChainCheckError):
            cc.inspect_contract_chain(node, {"verdict": "error", "message": "bad"})
        bad = make_sample_verifier_report()
        bad["actual"]["lockedSats"] = 10_000_000
        with self.assertRaises(cc.ChainCheckError):
            cc.inspect_contract_chain(node, bad)
        bad_compact = make_sample_verifier_report()
        bad_compact["actual"]["funding"]["inputs"][0]["sats"] = None
        with self.assertRaises(cc.ChainCheckError):
            cc.inspect_contract_chain(node, bad_compact)
        bad_exits = make_sample_verifier_report()
        bad_exits["exitTxids"].pop()
        with self.assertRaises(cc.ChainCheckError):
            cc.inspect_contract_chain(node, bad_exits)
        with self.assertRaises(cc.ChainCheckError):
            cc.btc_to_sats(0.1)
        with self.assertRaises(cc.ChainCheckError):
            cc.parse_strict_json('{"a": 1, "a": 2}')
        with self.assertRaises(cc.ChainCheckError):
            cc.parse_strict_json('{"a": 1.5}')

    def test_tip_timestamps_and_header_fallback(self):
        vrep = make_sample_verifier_report()
        for omit_info_times in (False, True):
            node = FakeReadOnlyNode(omit_info_times=omit_info_times)
            res = cc.inspect_contract_chain(node, vrep)
            prov = res["provenance"]
            self.assertEqual(prov["tipHeight"], 100)
            self.assertEqual(prov["tipHash"], node.tip_hash)
            self.assertEqual(prov["tipTime"], BASE_BLOCK_TIME + 100 * 600)
            self.assertEqual(prov["tipMedianTime"], BASE_BLOCK_TIME + 95 * 600)

    def test_matching_verifier_never_equated_with_onchain_evidence(self):
        node = FakeReadOnlyNode(txindex=True)
        vrep = make_sample_verifier_report(verdict="match")
        src_tx = make_tx(
            "11" * 32, [("00" * 32, 0)], [("10500000", "5220" + "aa" * 32)]
        )
        node.mine([src_tx])

        res = cc.inspect_contract_chain(node, vrep)
        self.assertEqual(res["schema"], cc.SCHEMA_VERSION)
        self.assertTrue(res["assessment"]["verifierMatched"])
        self.assertFalse(res["assessment"]["onChainEvidence"])
        self.assertEqual(res["assessment"]["chainState"], "unseen")
        self.assertEqual(res["collateral"]["status"], "unseen")
        self.assertTrue(res["assessment"]["fundingInputsReady"])
        self.assertEqual(res["fundingInputs"][0]["state"], "unspent_confirmed")
        self.assertTrue(res["fundingInputs"][0]["amountMatches"])
        self.assertTrue(res["fundingInputs"][0]["scriptMatches"])
        self.assertTrue(cc.meets_requirement(res, "inputs"))
        self.assertFalse(cc.meets_requirement(res, "locked"))
        self.assertTrue(
            any(
                "no on-chain or mempool evidence" in n
                for n in res["assessment"]["notes"]
            )
        )
        self.assertEqual(
            cc.format_report(res),
            cc.format_report(cc.inspect_contract_chain(node, vrep)),
        )

    def test_verifier_mismatch_or_incomplete_kept_distinct_from_chain_evidence(self):
        for verdict in ("incomplete", "mismatch"):
            node = FakeReadOnlyNode(txindex=True)
            vrep = make_sample_verifier_report(verdict=verdict)
            src_tx = make_tx(
                "11" * 32, [("00" * 32, 0)], [("10500000", "5220" + "aa" * 32)]
            )
            fund_tx = make_tx(
                "33" * 32, [("11" * 32, 0)], [("10000000", "5220" + "cc" * 32)]
            )
            node.mine([src_tx])
            node.mine([fund_tx])

            res = cc.inspect_contract_chain(node, vrep)
            self.assertFalse(res["assessment"]["verifierMatched"])
            self.assertEqual(res["verifier"]["verdict"], verdict)
            self.assertTrue(res["assessment"]["onChainEvidence"])
            self.assertEqual(res["assessment"]["chainState"], "funded_confirmed")
            self.assertFalse(cc.meets_requirement(res, "locked"))
            self.assertTrue(any("not 'match'" in n for n in res["assessment"]["notes"]))

    def test_compact_vs_full_funding_inputs_and_mismatches(self):
        node = FakeReadOnlyNode(txindex=True)
        vrep = make_sample_verifier_report(
            compact_first_input=True, with_second_input=True
        )
        src0 = make_tx("11" * 32, [("00" * 32, 0)], [("10500000", "5220" + "aa" * 32)])
        src1 = make_tx(
            "22" * 32,
            [("00" * 32, 1)],
            [("5000", "5220" + "ff" * 32), ("1999999", "5220" + "bb" * 32)],
        )
        node.mine([src0, src1])

        res = cc.inspect_contract_chain(node, vrep)
        in0, in1 = res["fundingInputs"]
        self.assertTrue(in0["compactInput"])
        self.assertIsNone(in0["expectedSats"])
        self.assertIsNone(in0["expectedScript"])
        self.assertEqual(in0["observedSats"], "10500000")
        self.assertEqual(in0["observedScript"], "5220" + "aa" * 32)
        self.assertIsNone(in0["amountMatches"])
        self.assertIsNone(in0["scriptMatches"])

        self.assertFalse(in1["compactInput"])
        self.assertEqual(in1["expectedSats"], "2000000")
        self.assertEqual(in1["observedSats"], "1999999")
        self.assertFalse(in1["amountMatches"])
        self.assertTrue(in1["scriptMatches"])
        self.assertTrue(res["assessment"]["compactInputsPresent"])
        self.assertTrue(res["assessment"]["fundingInputMismatches"])
        self.assertFalse(res["assessment"]["fundingInputsReady"])
        self.assertFalse(cc.meets_requirement(res, "inputs"))

    def test_full_lifecycle_pending_confirmed_spent_and_rollback(self):
        for txindex in (True, False):
            node = FakeReadOnlyNode(txindex=txindex)
            vrep = make_sample_verifier_report(shared_exit_txid=True)
            src_tx = make_tx(
                "11" * 32, [("00" * 32, 0)], [("10500000", "5220" + "aa" * 32)]
            )
            fund_tx = make_tx(
                "33" * 32, [("11" * 32, 0)], [("10000000", "5220" + "cc" * 32)]
            )
            exit_tx = make_tx(
                "44" * 32, [("33" * 32, 0)], [("9990000", "5220" + "dd" * 32)]
            )
            node.mine([src_tx])

            r0 = cc.inspect_contract_chain(node, vrep)
            self.assertEqual(r0["collateral"]["status"], "unseen")
            self.assertTrue(r0["assessment"]["fundingInputsReady"])

            node.add_mempool(fund_tx)
            r1 = cc.inspect_contract_chain(node, vrep)
            self.assertEqual(r1["collateral"]["status"], "unconfirmed")
            self.assertEqual(r1["collateral"]["confirmations"], 0)
            self.assertTrue(r1["collateral"]["valueMatches"])
            self.assertTrue(r1["collateral"]["scriptMatches"])
            self.assertEqual(r1["fundingInputs"][0]["state"], "spent_mempool")
            self.assertEqual(r1["fundingInputs"][0]["spentBy"], "33" * 32)
            self.assertTrue(r1["fundingInputs"][0]["spentByVerifiedFunding"])
            self.assertFalse(r1["fundingInputs"][0]["conflict"])

            node.mine([fund_tx])
            r2 = cc.inspect_contract_chain(node, vrep)
            self.assertEqual(r2["collateral"]["status"], "confirmed")
            self.assertEqual(r2["collateral"]["confirmations"], 1)
            self.assertEqual(r2["fundingInputs"][0]["state"], "spent_confirmed")
            self.assertEqual(r2["fundingInputs"][0]["spentBy"], "33" * 32)
            self.assertTrue(r2["fundingInputs"][0]["spentByVerifiedFunding"])

            node.add_mempool(exit_tx)
            r3 = cc.inspect_contract_chain(node, vrep)
            self.assertEqual(r3["collateral"]["status"], "spent_unconfirmed")
            self.assertEqual(r3["spend"]["status"], "unconfirmed")
            self.assertEqual(r3["spend"]["txid"], "44" * 32)
            self.assertEqual(r3["spend"]["kind"], "exit_candidate")
            self.assertTrue(r3["spend"]["ambiguousTxid"])
            self.assertEqual(
                [m["label"] for m in r3["spend"]["matchedExits"]], ["cancel", "repay"]
            )
            self.assertTrue(r3["spend"]["outputsMatch"])

            node.mine([exit_tx])
            r4 = cc.inspect_contract_chain(node, vrep)
            self.assertEqual(r4["collateral"]["status"], "spent_confirmed")
            self.assertEqual(r4["spend"]["status"], "confirmed")
            self.assertEqual(r4["spend"]["confirmations"], 1)
            self.assertEqual(r4["spend"]["kind"], "exit_candidate")
            self.assertTrue(r4["spend"]["ambiguousTxid"])
            self.assertTrue(r4["spend"]["outputsMatch"])
            self.assertFalse(cc.meets_requirement(r4, "settled"))
            if txindex:
                self.assertEqual(r4["collateral"]["confirmations"], 2)
                self.assertTrue(r4["collateral"]["valueMatches"])
            else:
                self.assertEqual(
                    r4["collateral"]["unavailableReason"], "txindex_unavailable"
                )

            node.rollback_one(return_to_mempool=True)
            r5 = cc.inspect_contract_chain(node, vrep)
            self.assertEqual(r5["collateral"]["status"], "spent_unconfirmed")
            self.assertEqual(r5["spend"]["status"], "unconfirmed")
            self.assertEqual(r5["spend"]["confirmations"], 0)

            node.mempool.clear()
            node.rollback_one(return_to_mempool=False)
            competing = make_tx(
                "99" * 32, [("11" * 32, 0)], [("10490000", "5220" + "ff" * 32)]
            )
            node.mine([competing], salt=1)
            r6 = cc.inspect_contract_chain(
                node, vrep, max_block_scan=4 if not txindex else 0
            )
            self.assertEqual(r6["collateral"]["status"], "unseen")
            self.assertFalse(r6["assessment"]["onChainEvidence"])
            self.assertTrue(r6["assessment"]["fundingInputConflicts"])
            self.assertEqual(r6["fundingInputs"][0]["state"], "spent_confirmed")
            self.assertFalse(r6["fundingInputs"][0]["spentByVerifiedFunding"])
            self.assertTrue(r6["fundingInputs"][0]["conflict"])

    def test_chained_unconfirmed_funding_and_exit_in_mempool(self):
        node = FakeReadOnlyNode(txindex=False)
        vrep = make_sample_verifier_report(shared_exit_txid=False)
        src_tx = make_tx(
            "11" * 32, [("00" * 32, 0)], [("10500000", "5220" + "aa" * 32)]
        )
        fund_tx = make_tx(
            "33" * 32, [("11" * 32, 0)], [("10000000", "5220" + "cc" * 32)]
        )
        liq_tx = make_tx(
            "66" * 32,
            [("33" * 32, 0)],
            [("8491500", "5220" + "ee" * 32), ("1498500", "5220" + "dd" * 32)],
        )
        node.mine([src_tx])
        node.add_mempool(fund_tx)
        node.add_mempool(liq_tx)

        res = cc.inspect_contract_chain(node, vrep)
        self.assertEqual(res["collateral"]["status"], "unconfirmed_spent_unconfirmed")
        self.assertEqual(res["assessment"]["chainState"], "unconfirmed_spending")
        self.assertEqual(res["spend"]["status"], "unconfirmed")
        self.assertEqual(res["spend"]["txid"], "66" * 32)
        self.assertFalse(res["spend"]["ambiguousTxid"])
        self.assertEqual(
            [m["label"] for m in res["spend"]["matchedExits"]], ["liquidate"]
        )

    def test_other_spend_txindex_off_and_pruned_history(self):
        node = FakeReadOnlyNode(txindex=False)
        vrep = make_sample_verifier_report()
        src_tx = make_tx(
            "11" * 32, [("00" * 32, 0)], [("10500000", "5220" + "aa" * 32)]
        )
        fund_tx = make_tx(
            "33" * 32, [("11" * 32, 0)], [("10000000", "5220" + "cc" * 32)]
        )
        mutual_close = make_tx(
            "f0" * 32,
            [("33" * 32, 0)],
            [("6000000", "5220" + "dd" * 32), ("3990000", "5220" + "ee" * 32)],
        )
        node.mine([src_tx])
        node.mine([fund_tx])
        node.mine([mutual_close])

        r_noscan = cc.inspect_contract_chain(node, vrep, max_block_scan=0)
        self.assertEqual(r_noscan["collateral"]["status"], "unseen_or_spent")
        self.assertFalse(r_noscan["assessment"]["onChainEvidence"])

        r_scan = cc.inspect_contract_chain(node, vrep, max_block_scan=4)
        self.assertEqual(r_scan["collateral"]["status"], "spent_confirmed")
        self.assertEqual(r_scan["spend"]["status"], "confirmed")
        self.assertEqual(r_scan["spend"]["kind"], "other_spend")
        self.assertEqual(r_scan["spend"]["txid"], "f0" * 32)
        self.assertGreater(r_scan["provenance"]["blocksScanned"], 0)

        # Pruned node whose funding and spend blocks are below prune_height:
        # bounded block scan stops cleanly instead of crashing on RPC -1.
        pruned_node = FakeReadOnlyNode(
            txindex=False, pruned=True, prune_height=105
        )
        pruned_node.mine([src_tx])  # height 101
        pruned_node.mine([fund_tx])  # height 102
        pruned_node.mine([mutual_close])  # height 103
        pruned_node.mine([])  # height 104
        pruned_node.mine([])  # height 105 (unpruned tip)
        r_pruned = cc.inspect_contract_chain(pruned_node, vrep, max_block_scan=6)
        self.assertTrue(r_pruned["provenance"]["pruned"])
        self.assertEqual(r_pruned["provenance"]["blocksScanned"], 1)
        self.assertEqual(r_pruned["collateral"]["status"], "unseen_or_spent")
        self.assertEqual(
            r_pruned["collateral"]["unavailableReason"], "not_in_utxo_set_and_pruned"
        )
        self.assertTrue(
            any("pruned block" in n for n in r_pruned["assessment"]["notes"])
        )

    def test_collateral_value_or_script_mismatch_detected(self):
        node = FakeReadOnlyNode(txindex=True)
        vrep = make_sample_verifier_report()
        src_tx = make_tx(
            "11" * 32, [("00" * 32, 0)], [("10500000", "5220" + "aa" * 32)]
        )
        bad_fund = make_tx(
            "33" * 32, [("11" * 32, 0)], [("9999999", "5220" + "cc" * 32)]
        )
        node.mine([src_tx])
        node.mine([bad_fund])

        res = cc.inspect_contract_chain(node, vrep)
        self.assertFalse(res["collateral"]["valueMatches"])
        self.assertTrue(res["collateral"]["scriptMatches"])
        self.assertFalse(res["assessment"]["collateralMatchesExpected"])
        self.assertEqual(res["assessment"]["chainState"], "collateral_mismatch")
        self.assertFalse(cc.meets_requirement(res, "locked"))

    def test_tip_change_mid_inspection_raises(self):
        node = FakeReadOnlyNode(txindex=True)
        node.tip_change_after_calls = 1
        vrep = make_sample_verifier_report()
        with self.assertRaises(cc.TipChangedError):
            cc.inspect_contract_chain(node, vrep)

    def test_read_only_rpc_security_and_no_credentials_in_url_or_args(self):
        for url in [
            "https://example.invalid:1234",
            "http://127.0.0.1",
            "http://localhost:18443/path",
            "http://user:pass@127.0.0.1:18443",
            "http://127.0.0.1:18443?foo=bar",
        ]:
            with self.assertRaises(cc.ChainCheckError):
                cc.ReadOnlyRpc(url)
        for value in ("NaN", "Infinity", "-Infinity"):
            with self.assertRaises(cc.ChainCheckError):
                cc.parse_strict_json(value, allow_decimal_floats=True)

        rpc = cc.ReadOnlyRpc("http://127.0.0.1:18443")
        for forbidden in (
            "sendrawtransaction",
            "generatetoaddress",
            "invalidateblock",
            "stop",
        ):
            with self.assertRaises(PermissionError):
                getattr(rpc, forbidden)()

        with TemporaryDirectory() as tmp:
            cookie = Path(tmp) / ".cookie"
            cookie.write_text("__cookie__:supersecretvalue", encoding="utf-8")
            authed = cc.ReadOnlyRpc("http://127.0.0.1:18443", cookie_path=cookie)
            self.assertNotIn("supersecretvalue", repr(authed))

        # CLI must not accept credentials via --rpc-password or --rpc-user.
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                cc.main(
                    [
                        "--rpc-url",
                        "http://127.0.0.1:18443",
                        "--rpc-password",
                        "secret",
                        str(VERIFY_DIR / "example.hdk"),
                    ]
                )
            self.assertEqual(cm.exception.code, 2)

    def test_hashstone_requires_compatible_contract_and_node(self):
        folder = VERIFY_DIR / "walkthrough"
        with self.assertRaises(cc.ChainCheckError):
            cc.run_local_verifier(
                [],
                target="hashstone",
                exchange=folder / "restart" / "complete.hdkx",
                pins=folder / "restart" / "complete.pins.json",
            )

        class DeploymentNode(FakeReadOnlyNode):
            def getdeploymentinfo(self, tip):
                assert tip == self.getblockchaininfo()["bestblockhash"]
                return {"deployments": self.deployments}

        node = DeploymentNode()
        node.deployments = {"p2mr": {"active": True}}
        paths = [folder / "initial" / "archive.hdk"]
        report = cc.inspect_local_contract(node, paths, target="hashstone")
        self.assertEqual(report["provenance"]["target"], "hashstone")
        for deployments in (
            {"p2mr": {"active": False}},
            {"p2mr": {"active": True}, "hashcover": {"active": True}},
        ):
            node.deployments = deployments
            with self.assertRaisesRegex(cc.ChainCheckError, "deployment"):
                cc.inspect_local_contract(node, paths, target="hashstone")

    def test_saved_exchange_and_strict_coverage(self):
        folder = VERIFY_DIR / "walkthrough" / "restart"
        opts = {
            "policy_path": folder / "approved.json",
            "require_terms": True,
            "require_backups": True,
        }
        raw = cc.run_local_verifier([folder / "Lender.hdk"], **opts)
        self.assertEqual(raw["verdict"], "incomplete")
        self.assertTrue(raw["evidence"]["backups"]["required"])
        recovered = cc.run_local_verifier(
            [],
            exchange=folder / "complete.hdkx",
            pins=folder / "complete.pins.json",
            **opts,
        )
        self.assertEqual(recovered["verdict"], "match")
        self.assertEqual(recovered["exchange"]["stage"]["kind"], "backed-up")
        self.assertEqual(len(recovered["checked"]), 11)
        self.assertEqual(
            raw["evidence"]["archiveSha256"], recovered["evidence"]["archiveSha256"]
        )
        with self.assertRaises(cc.ChainCheckError):
            cc.run_local_verifier(
                [],
                exchange=folder / "signed.hdkx",
                pins=folder / "complete.pins.json",
                **opts,
            )
        sparse = cc.run_local_verifier(
            [VERIFY_DIR / "example.hdk"],
            policy_path=VERIFY_DIR / "example-policy.json",
            require_terms=True,
        )
        self.assertEqual(sparse["verdict"], "incomplete")
        self.assertEqual(
            sparse["missing"], ["profile", "bits", "parties", "funding", "exits"]
        )

    def test_local_verifier_cli_integration_on_real_fixtures(self):
        ex_report = cc.run_local_verifier(
            [VERIFY_DIR / "example.hdk"],
            policy_path=VERIFY_DIR / "example-policy.json",
        )
        node = FakeReadOnlyNode(txindex=True)
        chain_rep = cc.inspect_contract_chain(
            node, ex_report, verifier_source="local_cli"
        )
        self.assertTrue(chain_rep["assessment"]["verifierMatched"])
        self.assertFalse(chain_rep["assessment"]["onChainEvidence"])
        self.assertTrue(chain_rep["assessment"]["compactInputsPresent"])
        self.assertTrue(chain_rep["fundingInputs"][0]["compactInput"])
        self.assertEqual(chain_rep["provenance"]["verifierSource"], "local_cli")

        topup_report = cc.run_local_verifier(
            [FIXTURES_DIR / "hashcover-topup-repay" / "archive.hdk"]
        )
        topup_chain = cc.inspect_contract_chain(
            node, topup_report, verifier_source="local_cli"
        )
        self.assertFalse(topup_chain["assessment"]["verifierMatched"])
        self.assertEqual(len(topup_chain["fundingInputs"]), 2)
        self.assertTrue(topup_chain["fundingInputs"][0]["compactInput"])
        self.assertFalse(topup_chain["fundingInputs"][1]["compactInput"])
        self.assertEqual(topup_chain["fundingInputs"][1]["expectedSats"], "2000000")

        full_report = cc.run_local_verifier(
            [FIXTURES_DIR / "typed-quorum-2of3" / "archive.hdk"]
        )
        full_chain = cc.inspect_contract_chain(
            node, full_report, verifier_source="local_cli"
        )
        self.assertFalse(full_chain["assessment"]["compactInputsPresent"])
        self.assertFalse(full_chain["fundingInputs"][0]["compactInput"])
        self.assertEqual(full_chain["fundingInputs"][0]["expectedSats"], "12000000")

    def test_witness_classification_and_cli_exit_codes_on_identical_txid_fixture(self):
        # Walkthrough comparison has cancel, repay (exit.hex), and cooperative close (joint.hex)
        # sharing the exact same unsigned txid; only witness verification distinguishes them.
        comp = VERIFY_DIR / "walkthrough" / "comparison"
        archive = comp / "archive.hdk"
        policy = comp / "reference.json"
        close_path = comp / "close.json"
        funding_hex = (comp / "funding.hex").read_text(encoding="utf-8").strip()
        exit_hex = (comp / "exit.hex").read_text(encoding="utf-8").strip()
        joint_hex = (comp / "joint.hex").read_text(encoding="utf-8").strip()

        exit_v = cc.run_local_verifier(
            [archive], policy_path=policy, observed=comp / "funding.hex", spend=comp / "exit.hex"
        )
        joint_v = cc.run_local_verifier(
            [archive],
            policy_path=policy,
            observed=comp / "funding.hex",
            spend=comp / "joint.hex",
            close=close_path,
        )
        col_txid, col_vout = cc.parse_outpoint(exit_v["collateralOutpoint"])
        in0 = exit_v["actual"]["funding"]["inputs"][0]
        in0_txid, in0_vout = cc.parse_outpoint(in0["outpoint"])
        col_outs = [(exit_v["actual"]["lockedSats"], exit_v["collateralScript"])]
        for ch in exit_v["actual"]["funding"]["change"]:
            col_outs.append((ch["sats"], ch["script"]))
        src_tx = make_tx(
            in0_txid,
            [("00" * 32, 0)],
            [("1000", "5220" + "00" * 32)] * in0_vout + [(in0["sats"], in0["script"])],
        )
        fund_tx = make_tx(
            col_txid,
            [(in0_txid, in0_vout)],
            col_outs,
            wtxid=exit_v["evidence"]["funding"]["wtxid"],
            raw_hex=funding_hex,
        )
        spend_outs = [
            (o["sats"], o["script"]) for o in exit_v["evidence"]["settlement"]["outputs"]
        ]
        exit_tx = make_tx(
            exit_v["evidence"]["settlement"]["txid"],
            [(col_txid, col_vout)],
            spend_outs,
            wtxid=exit_v["evidence"]["settlement"]["wtxid"],
            raw_hex=exit_hex,
        )
        joint_tx = make_tx(
            joint_v["evidence"]["settlement"]["txid"],
            [(col_txid, col_vout)],
            spend_outs,
            wtxid=joint_v["evidence"]["settlement"]["wtxid"],
            raw_hex=joint_hex,
        )
        self.assertEqual(exit_tx["txid"], joint_tx["txid"])
        self.assertNotEqual(exit_tx["hash"], joint_tx["hash"])

        # Case 1: Oracle exit witness -> verified_exit (repay), satisfies settled.
        node_exit = FakeReadOnlyNode(txindex=True)
        node_exit.mine([src_tx])
        node_exit.mine([fund_tx])
        node_exit.mine([exit_tx])
        rep_exit = cc.inspect_local_contract(
            node_exit, [archive], policy_path=policy, require_terms=True
        )
        self.assertEqual(rep_exit["spend"]["kind"], "verified_exit")
        self.assertTrue(rep_exit["spend"]["ambiguousTxid"])
        self.assertEqual(rep_exit["spend"]["witness"]["label"], "repay")
        self.assertEqual(rep_exit["spend"]["witness"]["oracleIndices"], [0])
        self.assertTrue(cc.meets_requirement(rep_exit, "settled", 1))
        self.assertFalse(cc.meets_requirement(rep_exit, "settled", 2))

        # Case 2: Cooperative close with identical txid -> unclassified without --close,
        # verified_close with --close.
        node_joint = FakeReadOnlyNode(txindex=True)
        node_joint.mine([src_tx])
        node_joint.mine([fund_tx])
        node_joint.mine([joint_tx])
        rep_no_close = cc.inspect_local_contract(
            node_joint, [archive], policy_path=policy, require_terms=True
        )
        self.assertEqual(rep_no_close["spend"]["kind"], "unclassified_spend")
        self.assertIsNone(rep_no_close["spend"]["witness"])
        self.assertFalse(cc.meets_requirement(rep_no_close, "settled"))

        rep_close = cc.inspect_local_contract(
            node_joint,
            [archive],
            policy_path=policy,
            require_terms=True,
            close=close_path,
        )
        self.assertEqual(rep_close["spend"]["kind"], "verified_close")
        self.assertEqual(rep_close["spend"]["witness"]["kind"], "cooperative")
        self.assertEqual(rep_close["spend"]["witness"]["oracleIndices"], [])
        self.assertTrue(cc.meets_requirement(rep_close, "settled"))

        # Case 3: End-to-end CLI main() over loopback HTTP with .cookie file.
        cookie_val = "__cookie__:test-token-value"
        server = _serve_fake_rpc(node_exit, cookie_val)
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}"
            with TemporaryDirectory() as tmp:
                cookie_file = Path(tmp) / ".cookie"
                cookie_file.write_text(cookie_val, encoding="utf-8")

                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc_ok = cc.main(
                        [
                            "--rpc-url",
                            url,
                            "--rpc-cookie",
                            str(cookie_file),
                            "--policy",
                            str(policy),
                            "--require-terms",
                            "--require",
                            "settled",
                            "--depth",
                            "1",
                            str(archive),
                        ]
                    )
                self.assertEqual(rc_ok, 0, err.getvalue())
                cli_rep = cc.parse_strict_json(out.getvalue())
                self.assertTrue(cli_rep["requirement"]["satisfied"])
                self.assertEqual(cli_rep["spend"]["witness"]["label"], "repay")

                out2, err2 = io.StringIO(), io.StringIO()
                with redirect_stdout(out2), redirect_stderr(err2):
                    rc_wait = cc.main(
                        [
                            "--rpc-url",
                            url,
                            "--rpc-cookie",
                            str(cookie_file),
                            "--policy",
                            str(policy),
                            "--require-terms",
                            "--require",
                            "settled",
                            "--depth",
                            "2",
                            str(archive),
                        ]
                    )
                self.assertEqual(rc_wait, 2, err2.getvalue())
                cli_rep2 = cc.parse_strict_json(out2.getvalue())
                self.assertFalse(cli_rep2["requirement"]["satisfied"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
