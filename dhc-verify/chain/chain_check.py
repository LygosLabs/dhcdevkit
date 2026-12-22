#!/usr/bin/env python3
"""Read-only Bitcoin node companion for standalone DHC Verify (regtest only).

Invokes the local dhc-verify CLI freshly and compares its verified contract data
against a trusted local SHRINCSnet regtest node via read-only RPCs. Never signs,
broadcasts, mutates chain state, accepts peer-supplied reports, or performs
servicing decisions.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from decimal import Decimal, InvalidOperation
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from urllib.parse import urlsplit

SCHEMA_VERSION = "dhc-chain-report/v1"
SATS_PER_BTC = Decimal(100_000_000)
DEFAULT_VERIFIER_CLI = Path(__file__).resolve().parent.parent / "dist" / "dhc-verify.mjs"
DEFAULT_MAX_MEMPOOL_TXS = 10_000
MAX_UINT32 = 0xFFFFFFFF
MAX_COOKIE_BYTES = 4096

REPORT_LIMITS = (
    "Experimental SHRINCSnet regtest only. Read-only node observation at a single "
    "chain tip. Reorgs can reverse this observation. This check does not verify "
    "funding witnesses, wallet ownership, oracle truth or servicing terms. "
    "Only a verified spend witness identifies a specific exit. Use a local verifier."
)

READ_ONLY_RPC_METHODS = frozenset(
    {
        "getblockchaininfo",
        "getdeploymentinfo",
        "getblockheader",
        "getblockhash",
        "getblock",
        "getindexinfo",
        "getmempoolentry",
        "getrawmempool",
        "getrawtransaction",
        "gettxout",
    }
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX_EVEN_RE = re.compile(r"^(?:[0-9a-f]{2})+$")
_DEC_UINT_RE = re.compile(r"^(0|[1-9][0-9]*)$")
_OUTPOINT_RE = re.compile(r"^([0-9a-f]{64}):(0|[1-9][0-9]{0,9})$")

_VALID_VERDICTS = frozenset({"match", "incomplete", "mismatch"})
_VALID_STAGES = frozenset(
    {"Offer", "Offer + Accept", "Offer + Accept + Sign", "Archive"}
)
_VALID_PROFILES = frozenset({"typed", "hash-cover"})
_VERDICT_EXIT_CODES = {"match": 0, "incomplete": 2, "mismatch": 1}


class ChainCheckError(ValueError):
    """Raised when verifier input, node network, or RPC response is invalid."""


class TipChangedError(RuntimeError):
    """Raised when the node's active chain tip changes mid-inspection."""


class RpcError(RuntimeError):
    """JSON-RPC error returned by a Bitcoin node."""

    def __init__(self, code: int | None, message: str):
        super().__init__(f"RPC error {code}: {message}")
        self.code = code
        self.message = message
        self.error = {"code": code, "message": message}


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ChainCheckError(f"Duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _reject_float(raw: str) -> Any:
    raise ChainCheckError(f"Floating-point JSON number is not permitted: {raw}")


def parse_strict_json(raw: str | bytes, *, allow_decimal_floats: bool = False) -> Any:
    """Parse JSON rejecting duplicate keys and (by default) floating-point numbers."""
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_object_pairs,
            parse_float=Decimal if allow_decimal_floats else _reject_float,
            parse_constant=_reject_float,
        )
    except ChainCheckError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, InvalidOperation) as exc:
        raise ChainCheckError(f"Invalid JSON: {exc}") from exc


def parse_outpoint(value: Any, label: str = "outpoint") -> tuple[str, int]:
    """Validate and split a canonical '<txid>:<vout>' outpoint string."""
    if not isinstance(value, str):
        raise ChainCheckError(f"{label} must be a string")
    match = _OUTPOINT_RE.fullmatch(value)
    if not match:
        raise ChainCheckError(f"Invalid {label}: {value!r}")
    vout = int(match.group(2))
    if vout > MAX_UINT32:
        raise ChainCheckError(f"Output index out of u32 range in {label}: {value!r}")
    return match.group(1), vout


def _require_hex64(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
        raise ChainCheckError(f"{label} must be 64 lowercase hex characters")
    return value


def _require_hex_bytes(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _HEX_EVEN_RE.fullmatch(value):
        raise ChainCheckError(f"{label} must be non-empty even-length lowercase hex")
    return value


def _require_sats_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _DEC_UINT_RE.fullmatch(value):
        raise ChainCheckError(f"{label} must be an exact decimal string in sats")
    return value


def _require_nonneg_int(value: Any, label: str, *, upper: int | None = None) -> int:
    if type(value) is not int or value < 0 or (upper is not None and value > upper):
        raise ChainCheckError(f"{label} must be a valid non-negative integer")
    return value


def btc_to_sats(value: Any) -> str:
    """Convert a Bitcoin RPC BTC amount (Decimal, int, or decimal string) to exact sats."""
    if isinstance(value, (bool, float)):
        raise ChainCheckError(
            f"BTC amount must be Decimal, int, or decimal string, never {type(value).__name__}"
        )
    if isinstance(value, Decimal):
        dec = value
    elif isinstance(value, (int, str)):
        try:
            dec = Decimal(str(value))
        except InvalidOperation as exc:
            raise ChainCheckError(f"Invalid BTC amount: {value!r}") from exc
    else:
        raise ChainCheckError(f"Unsupported BTC amount type: {type(value).__name__}")
    if not dec.is_finite() or dec < 0:
        raise ChainCheckError(f"Invalid BTC amount: {value!r}")
    sats = dec * SATS_PER_BTC
    if sats != sats.to_integral_value():
        raise ChainCheckError(f"Sub-satoshi BTC amount: {value!r}")
    return str(int(sats))


def validate_verifier_report(report: Any) -> dict[str, Any]:
    """Validate the subset of standalone dhc-verify JSON consumed by chain checks."""
    if not isinstance(report, dict):
        raise ChainCheckError("Verifier report must be a JSON object")

    verdict = report.get("verdict")
    if verdict not in _VALID_VERDICTS:
        raise ChainCheckError(
            f"Verifier verdict must be one of {sorted(_VALID_VERDICTS)}, got {verdict!r}"
        )
    stage = report.get("stage")
    if stage not in _VALID_STAGES:
        raise ChainCheckError(f"Invalid verifier stage: {stage!r}")

    sigs = report.get("signatures")
    if not isinstance(sigs, dict) or any(
        type(sigs.get(role)) is not bool for role in ("oracle", "lender", "borrower")
    ):
        raise ChainCheckError("Verifier report has invalid signatures object")

    for field in ("mismatches", "missing", "checked"):
        val = report.get(field)
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise ChainCheckError(f"{field} must be a list of strings")

    actual = report.get("actual")
    if not isinstance(actual, dict):
        raise ChainCheckError("Verifier report missing actual object")

    offer_id = _require_hex64(actual.get("offerId"), "actual.offerId")
    event_id = _require_hex64(actual.get("eventId"), "actual.eventId")
    profile = actual.get("profile")
    if profile not in _VALID_PROFILES:
        raise ChainCheckError(f"Invalid actual.profile: {profile!r}")
    locked_sats = _require_sats_str(actual.get("lockedSats"), "actual.lockedSats")
    _require_sats_str(actual.get("exitFeeSats"), "actual.exitFeeSats")

    funding = actual.get("funding")
    raw_inputs = funding.get("inputs") if isinstance(funding, dict) else None
    if not isinstance(raw_inputs, list) or not raw_inputs:
        raise ChainCheckError("actual.funding.inputs must be a non-empty list")

    parsed_inputs: list[dict[str, Any]] = []
    seen_outpoints: set[tuple[str, int]] = set()
    for idx, item in enumerate(raw_inputs):
        if not isinstance(item, dict):
            raise ChainCheckError(f"actual.funding.inputs[{idx}] must be an object")
        txid, vout = parse_outpoint(
            item.get("outpoint"), f"actual.funding.inputs[{idx}].outpoint"
        )
        if (txid, vout) in seen_outpoints:
            raise ChainCheckError(f"Duplicate funding input outpoint: {txid}:{vout}")
        seen_outpoints.add((txid, vout))
        sats, script = item.get("sats"), item.get("script")
        if sats is None and script is None:
            compact = True
        elif sats is not None and script is not None:
            compact = False
            sats = _require_sats_str(sats, f"actual.funding.inputs[{idx}].sats")
            script = _require_hex_bytes(script, f"actual.funding.inputs[{idx}].script")
        else:
            raise ChainCheckError(
                f"actual.funding.inputs[{idx}] must have both sats and script set or both null"
            )
        parsed_inputs.append(
            {
                "index": idx,
                "outpoint": f"{txid}:{vout}",
                "txid": txid,
                "vout": vout,
                "compact": compact,
                "sats": sats,
                "script": script,
            }
        )

    col_txid, col_vout = parse_outpoint(
        report.get("collateralOutpoint"), "collateralOutpoint"
    )
    col_script = _require_hex_bytes(report.get("collateralScript"), "collateralScript")

    raw_exits = actual.get("exits")
    raw_exit_txids = report.get("exitTxids")
    if not isinstance(raw_exits, list) or not raw_exits:
        raise ChainCheckError("actual.exits must be a non-empty list")
    if not isinstance(raw_exit_txids, list) or len(raw_exit_txids) != len(raw_exits):
        raise ChainCheckError("exitTxids must be a list matching actual.exits length")

    parsed_exits: list[dict[str, Any]] = []
    for idx, (entry, etxid) in enumerate(zip(raw_exits, raw_exit_txids, strict=True)):
        if not isinstance(entry, dict):
            raise ChainCheckError(f"actual.exits[{idx}] must be an object")
        kind = entry.get("kind")
        if kind not in ("outcome", "timeout"):
            raise ChainCheckError(f"Invalid actual.exits[{idx}].kind: {kind!r}")
        label = entry.get("label")
        if label is not None and not isinstance(label, str):
            raise ChainCheckError(f"actual.exits[{idx}].label must be string or null")
        lock_time = _require_nonneg_int(
            entry.get("lockTime"), f"actual.exits[{idx}].lockTime", upper=MAX_UINT32
        )
        raw_outputs = entry.get("outputs")
        if not isinstance(raw_outputs, list) or not raw_outputs:
            raise ChainCheckError(f"actual.exits[{idx}].outputs must be non-empty list")
        outputs = []
        for oidx, out in enumerate(raw_outputs):
            if not isinstance(out, dict):
                raise ChainCheckError(
                    f"actual.exits[{idx}].outputs[{oidx}] must be an object"
                )
            outputs.append(
                {
                    "sats": _require_sats_str(
                        out.get("sats"), f"actual.exits[{idx}].outputs[{oidx}].sats"
                    ),
                    "script": _require_hex_bytes(
                        out.get("script"), f"actual.exits[{idx}].outputs[{oidx}].script"
                    ),
                }
            )
        parsed_exits.append(
            {
                "index": idx,
                "txid": _require_hex64(etxid, f"exitTxids[{idx}]"),
                "kind": kind,
                "label": label,
                "lockTime": lock_time,
                "outputs": outputs,
            }
        )

    return {
        "verdict": verdict,
        "stage": stage,
        "signatures": {k: sigs[k] for k in ("oracle", "lender", "borrower")},
        "mismatches": list(report["mismatches"]),
        "missing": list(report["missing"]),
        "offerId": offer_id,
        "eventId": event_id,
        "profile": profile,
        "lockedSats": locked_sats,
        "collateralTxid": col_txid,
        "collateralVout": col_vout,
        "collateralOutpoint": f"{col_txid}:{col_vout}",
        "collateralScript": col_script,
        "inputs": parsed_inputs,
        "exits": parsed_exits,
    }


def _rpc_error_code(exc: Exception) -> int | None:
    err = getattr(exc, "error", None)
    if isinstance(err, dict) and isinstance(err.get("code"), int):
        return err["code"]
    code = getattr(exc, "code", None)
    return code if isinstance(code, int) else None


def _try_getrawtransaction(
    rpc: Any, txid: str, blockhash: str | None = None, *, pruned: bool = False
) -> dict[str, Any] | None:
    try:
        if blockhash is None:
            return rpc.getrawtransaction(txid, True)
        return rpc.getrawtransaction(txid, True, blockhash)
    except Exception as exc:
        code = _rpc_error_code(exc)
        if code == -5 or (pruned and blockhash is not None and code == -1):
            return None
        raise


def _detect_txindex(rpc: Any) -> bool:
    if not hasattr(rpc, "getindexinfo"):
        return False
    try:
        info = rpc.getindexinfo("txindex")
    except Exception as exc:
        if _rpc_error_code(exc) in (-32601, -8):
            return False
        raise
    entry = info.get("txindex") if isinstance(info, dict) else None
    return isinstance(entry, dict) and entry.get("synced") is True


def _tx_vins(tx: dict[str, Any]) -> list[tuple[str, int]]:
    vins: list[tuple[str, int]] = []
    for vin in tx.get("vin", []):
        ptxid, pvout = vin.get("txid"), vin.get("vout")
        if isinstance(ptxid, str) and type(pvout) is int:
            vins.append((ptxid.lower(), pvout))
    return vins


def _utxo_out(utxo: dict[str, Any]) -> tuple[str, str]:
    return btc_to_sats(utxo["value"]), str(utxo["scriptPubKey"]["hex"]).lower()


def _history_reason(pruned: bool, *, missing_utxo: bool = False) -> str:
    if missing_utxo:
        return "not_in_utxo_set_and_pruned" if pruned else "not_in_utxo_set_and_txindex_unavailable"
    return "pruned_block_unavailable" if pruned else "txindex_unavailable"


def _extract_tx_outputs(tx: dict[str, Any]) -> list[dict[str, str]]:
    vouts = tx.get("vout")
    if not isinstance(vouts, list):
        raise ChainCheckError("Malformed transaction vout from RPC")
    return [
        {
            "sats": btc_to_sats(out["value"]),
            "script": str(out.get("scriptPubKey", {})["hex"]).lower(),
        }
        for out in vouts
    ]


def _tx_confirmations(tx: dict[str, Any]) -> int:
    confs = tx.get("confirmations")
    return 0 if confs is None else int(confs)


def _is_active_confirmed_tx(tx: dict[str, Any] | None) -> bool:
    """True iff verbose getrawtransaction is confirmed on the active chain.

    With -txindex=1, Bitcoin Core returns transactions from reorged-out (stale)
    blocks with `blockhash` present and `confirmations == 0`. Reject those.
    """
    return tx is not None and bool(tx.get("blockhash")) and _tx_confirmations(tx) >= 1


def _is_mempool_tx(tx: dict[str, Any] | None) -> bool:
    return tx is not None and not tx.get("blockhash")


def _block_height_from_confirmations(tip_height: int, confirmations: int) -> int | None:
    if confirmations <= 0:
        return None
    height = tip_height - confirmations + 1
    return height if height >= 0 else None


def _tip_timestamps(
    rpc: Any, chain_info: dict[str, Any], tip_hash: str
) -> tuple[int | None, int | None]:
    tip_time = chain_info.get("time")
    tip_mtp = chain_info.get("mediantime")
    if (tip_time is None or tip_mtp is None) and hasattr(rpc, "getblockheader"):
        header = rpc.getblockheader(tip_hash)
        if isinstance(header, dict):
            if tip_time is None:
                tip_time = header.get("time")
            if tip_mtp is None:
                tip_mtp = header.get("mediantime")
    return (
        _require_nonneg_int(tip_time, "tipTime") if tip_time is not None else None,
        _require_nonneg_int(tip_mtp, "tipMedianTime") if tip_mtp is not None else None,
    )


def _build_spend_record(
    *,
    status: str,
    spend_tx: dict[str, Any] | None,
    tip_height: int,
    exit_map: dict[str, list[dict[str, Any]]],
    confirmations: int | None = None,
    block_height: int | None = None,
    block_hash: str | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    if spend_tx is None:
        return {
            "status": status,
            "txid": None,
            "wtxid": None,
            "witness": None,
            "confirmations": None,
            "blockHeight": None,
            "blockHash": None,
            "kind": "unknown",
            "matchedExits": [],
            "ambiguousTxid": False,
            "outputsMatch": None,
            "note": note,
        }

    stxid = str(spend_tx["txid"]).lower()
    if confirmations is None:
        confirmations = 0 if status == "unconfirmed" else _tx_confirmations(spend_tx)
    if status == "unconfirmed":
        block_hash, block_height = None, None
    else:
        raw_bhash = block_hash or spend_tx.get("blockhash")
        block_hash = str(raw_bhash).lower() if raw_bhash else None
        if block_height is None:
            block_height = _block_height_from_confirmations(tip_height, confirmations)

    matches = exit_map.get(stxid, [])
    if matches:
        kind = "exit_candidate"
        matched_exits = [
            {
                "index": m["index"],
                "kind": m["kind"],
                "label": m["label"],
                "lockTime": m["lockTime"],
            }
            for m in matches
        ]
        ambiguous = len(matched_exits) > 1
        obs_outs = _extract_tx_outputs(spend_tx)
        obs_locktime = spend_tx.get("locktime")
        outputs_match: bool | None = all(
            obs_outs == m["outputs"] and obs_locktime == m["lockTime"] for m in matches
        )
        note = (
            note
            or "Only the transaction body matches. A cooperative close can have the same txid."
        )
    else:
        kind = "other_spend"
        matched_exits = []
        ambiguous = False
        outputs_match = None
        note = note or (
            "Spending txid is not in verified exitTxids (could be a cooperative close, "
            "splice/update, or another spend of the collateral)."
        )

    return {
        "status": status,
        "txid": stxid,
        "wtxid": spend_tx.get("hash"),
        "witness": None,
        "confirmations": confirmations,
        "blockHeight": block_height,
        "blockHash": block_hash,
        "kind": kind,
        "matchedExits": matched_exits,
        "ambiguousTxid": ambiguous,
        "outputsMatch": outputs_match,
        "note": note,
    }


class _NodeView:
    """Point-in-time read-only helper caching mempool and bounded block scans."""

    def __init__(
        self, rpc: Any, max_block_scan: int, max_mempool_txs: int
    ) -> None:
        self.rpc = rpc
        self.max_block_scan = max_block_scan
        self.max_mempool_txs = max_mempool_txs

        chain_info = rpc.getblockchaininfo()
        if not isinstance(chain_info, dict):
            raise ChainCheckError("getblockchaininfo returned non-object")
        self.chain_name = chain_info.get("chain")
        if self.chain_name != "regtest":
            raise ChainCheckError(
                f"Unsupported chain {self.chain_name!r}: this companion is regtest only"
            )
        self.tip_height = _require_nonneg_int(chain_info.get("blocks"), "blocks")
        self.tip_hash = _require_hex64(chain_info.get("bestblockhash"), "bestblockhash")
        self.tip_time, self.tip_median_time = _tip_timestamps(
            rpc, chain_info, self.tip_hash
        )
        self.pruned = bool(chain_info.get("pruned", False))
        self.txindex = _detect_txindex(rpc)

        raw_mempool = rpc.getrawmempool(False)
        if not isinstance(raw_mempool, list):
            raise ChainCheckError("getrawmempool returned non-list")
        self.mempool_tx_count = len(raw_mempool)
        self.mempool_scan_complete = self.mempool_tx_count <= max_mempool_txs
        self.mempool_txs: dict[str, dict[str, Any]] = {}
        self.mempool_spenders: dict[tuple[str, int], list[str]] = {}
        for mtxid in sorted(str(t).lower() for t in raw_mempool)[:max_mempool_txs]:
            mtx = _try_getrawtransaction(rpc, mtxid)
            if not _is_mempool_tx(mtx):
                continue
            assert mtx is not None
            self.mempool_txs[mtxid] = mtx
            for outpoint in _tx_vins(mtx):
                self.mempool_spenders.setdefault(outpoint, []).append(mtxid)

        self.blocks_scanned = 0
        self.scan_truncated_by_pruning = False
        self._did_scan = False
        self.scanned_txs: dict[str, tuple[dict[str, Any], int, str]] = {}
        self.scanned_spenders: dict[tuple[str, int], tuple[dict[str, Any], int, str]] = {}

    def gettxout(self, txid: str, vout: int, include_mempool: bool) -> dict[str, Any] | None:
        utxo = self.rpc.gettxout(txid, vout, include_mempool)
        if utxo is not None and "bestblock" in utxo and utxo["bestblock"] != self.tip_hash:
            raise TipChangedError(
                f"Chain tip changed during inspection: expected {self.tip_hash}, got {utxo['bestblock']}"
            )
        return utxo

    def getrawtx(self, txid: str, blockhash: str | None = None) -> dict[str, Any] | None:
        return _try_getrawtransaction(self.rpc, txid, blockhash, pruned=self.pruned)

    def ensure_block_scan(self) -> None:
        if self._did_scan or self.max_block_scan == 0 or self.tip_height <= 0:
            return
        self._did_scan = True
        lowest = max(1, self.tip_height - self.max_block_scan + 1)
        for height in range(self.tip_height, lowest - 1, -1):
            bhash = str(self.rpc.getblockhash(height)).lower()
            try:
                block = self.rpc.getblock(bhash, 2)
            except Exception as exc:
                if self.pruned and _rpc_error_code(exc) == -1:
                    self.scan_truncated_by_pruning = True
                    break
                raise
            self.blocks_scanned += 1
            for btx in block.get("tx", []):
                btxid = str(btx["txid"]).lower()
                self.scanned_txs[btxid] = (btx, height, bhash)
                for outpoint in _tx_vins(btx):
                    self.scanned_spenders[outpoint] = (btx, height, bhash)

    def verify_tip_unchanged(self) -> None:
        end_info = self.rpc.getblockchaininfo()
        if (
            str(end_info.get("bestblockhash")).lower() != self.tip_hash
            or int(end_info["blocks"]) != self.tip_height
        ):
            raise TipChangedError(
                f"Chain tip changed during inspection: started at {self.tip_height}:{self.tip_hash}, "
                f"ended at {end_info.get('blocks')}:{end_info.get('bestblockhash')}"
            )


def _find_exit_via_utxo_set(
    view: _NodeView,
    exit_map: dict[str, list[dict[str, Any]]],
    col_outpoint: tuple[str, int],
) -> tuple[dict[str, Any], int, str, int] | None:
    for etxid in sorted(exit_map):
        max_vouts = max(len(e["outputs"]) for e in exit_map[etxid])
        for ov in range(max_vouts):
            eutxo = view.gettxout(etxid, ov, False)
            if eutxo is None:
                continue
            econfs = int(eutxo["confirmations"])
            eheight = _block_height_from_confirmations(view.tip_height, econfs)
            if eheight is None:
                continue
            ebhash = str(view.rpc.getblockhash(eheight)).lower()
            etx = view.getrawtx(etxid, ebhash)
            if etx is not None and col_outpoint in _tx_vins(etx):
                return (etx, econfs, ebhash, eheight)
    return None


def _inspect_collateral(
    view: _NodeView,
    parsed: dict[str, Any],
    exit_map: dict[str, list[dict[str, Any]]],
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]:
    col_txid, col_vout = parsed["collateralTxid"], parsed["collateralVout"]
    col_outpoint = (col_txid, col_vout)
    col_conf_utxo = view.gettxout(col_txid, col_vout, False)
    col_mem_utxo = view.gettxout(col_txid, col_vout, True)
    col_mem_spenders = view.mempool_spenders.get(col_outpoint, [])

    col_tx: dict[str, Any] | None = None
    col_height: int | None = None
    col_bhash: str | None = None
    col_confs: int | None = None
    obs_sats: str | None = None
    obs_script: str | None = None
    status = "unseen"
    unavail: str | None = None
    spend_record: dict[str, Any] | None = None

    if col_conf_utxo is not None:
        col_confs = int(col_conf_utxo["confirmations"])
        obs_sats, obs_script = _utxo_out(col_conf_utxo)
        col_height = _block_height_from_confirmations(view.tip_height, col_confs)
        if col_height is not None:
            col_bhash = str(view.rpc.getblockhash(col_height)).lower()
            col_tx = view.getrawtx(col_txid, col_bhash)
        if col_mem_utxo is not None:
            status = "confirmed"
        else:
            status = "spent_unconfirmed"
            stx = view.mempool_txs.get(col_mem_spenders[0]) if col_mem_spenders else None
            spend_record = _build_spend_record(
                status="unconfirmed",
                spend_tx=stx,
                tip_height=view.tip_height,
                exit_map=exit_map,
                note=(
                    None
                    if stx is not None
                    else "Collateral UTXO is spent in mempool, but the spending tx was not observed within mempool scan limits."
                ),
            )
    elif col_mem_utxo is not None:
        status = "unconfirmed"
        col_confs = 0
        obs_sats, obs_script = _utxo_out(col_mem_utxo)
        col_tx = view.mempool_txs.get(col_txid) or view.getrawtx(col_txid)
    else:
        mem_col_tx = view.mempool_txs.get(col_txid)
        if mem_col_tx is None:
            raw_lookup = view.getrawtx(col_txid)
            if _is_active_confirmed_tx(raw_lookup):
                col_tx = raw_lookup
            elif _is_mempool_tx(raw_lookup):
                mem_col_tx = raw_lookup

        if mem_col_tx is not None:
            col_tx = mem_col_tx
            col_confs = 0
            outs = _extract_tx_outputs(mem_col_tx)
            if col_vout >= len(outs):
                status = "missing_vout"
            else:
                obs_sats, obs_script = outs[col_vout]["sats"], outs[col_vout]["script"]
                if col_mem_spenders:
                    status = "unconfirmed_spent_unconfirmed"
                    spend_record = _build_spend_record(
                        status="unconfirmed",
                        spend_tx=view.mempool_txs.get(col_mem_spenders[0]),
                        tip_height=view.tip_height,
                        exit_map=exit_map,
                    )
                else:
                    status = "unconfirmed"
        elif _is_active_confirmed_tx(col_tx):
            assert col_tx is not None
            col_confs = _tx_confirmations(col_tx)
            col_bhash = str(col_tx["blockhash"]).lower()
            col_height = _block_height_from_confirmations(view.tip_height, col_confs)
            outs = _extract_tx_outputs(col_tx)
            if col_vout >= len(outs):
                status = "missing_vout"
            else:
                status = "spent_confirmed"
                obs_sats, obs_script = outs[col_vout]["sats"], outs[col_vout]["script"]
                found_spend: tuple[dict[str, Any], int, str, int | None] | None = None
                for etxid in sorted(exit_map):
                    etx = view.getrawtx(etxid)
                    if _is_active_confirmed_tx(etx) and col_outpoint in _tx_vins(etx):
                        assert etx is not None
                        econfs = _tx_confirmations(etx)
                        found_spend = (
                            etx,
                            econfs,
                            str(etx["blockhash"]).lower(),
                            _block_height_from_confirmations(view.tip_height, econfs),
                        )
                        break
                if found_spend is None and view.max_block_scan > 0:
                    view.ensure_block_scan()
                    hit = view.scanned_spenders.get(col_outpoint)
                    if hit is not None:
                        stx, sh, sb = hit
                        found_spend = (stx, view.tip_height - sh + 1, sb, sh)
                if found_spend is not None:
                    stx, sconfs, sbhash, sheight = found_spend
                    spend_record = _build_spend_record(
                        status="confirmed",
                        spend_tx=stx,
                        tip_height=view.tip_height,
                        exit_map=exit_map,
                        confirmations=sconfs,
                        block_height=sheight,
                        block_hash=sbhash,
                    )
                else:
                    spend_record = _build_spend_record(
                        status="unknown_confirmed",
                        spend_tx=None,
                        tip_height=view.tip_height,
                        exit_map=exit_map,
                        note=(
                            "Collateral UTXO is confirmed spent; no verified exit txid "
                            "matched on chain and no spending tx was found within block scan limits."
                        ),
                    )
        else:
            found_exit = _find_exit_via_utxo_set(view, exit_map, col_outpoint)
            if found_exit is not None:
                stx, sconfs, sbhash, sheight = found_exit
                status = "spent_confirmed"
                spend_record = _build_spend_record(
                    status="confirmed",
                    spend_tx=stx,
                    tip_height=view.tip_height,
                    exit_map=exit_map,
                    confirmations=sconfs,
                    block_height=sheight,
                    block_hash=sbhash,
                )
                if view.max_block_scan > 0:
                    view.ensure_block_scan()
                    col_hit = view.scanned_txs.get(col_txid)
                    if col_hit is not None:
                        col_tx, col_height, col_bhash = col_hit
                        col_confs = view.tip_height - col_height + 1
                        outs = _extract_tx_outputs(col_tx)
                        if col_vout < len(outs):
                            obs_sats, obs_script = (
                                outs[col_vout]["sats"],
                                outs[col_vout]["script"],
                            )
                if obs_sats is None:
                    unavail = _history_reason(view.pruned)
            elif view.max_block_scan > 0:
                view.ensure_block_scan()
                col_hit = view.scanned_txs.get(col_txid)
                spend_hit = view.scanned_spenders.get(col_outpoint)
                if col_hit is not None:
                    col_tx, col_height, col_bhash = col_hit
                    col_confs = view.tip_height - col_height + 1
                    outs = _extract_tx_outputs(col_tx)
                    if col_vout >= len(outs):
                        status = "missing_vout"
                    else:
                        obs_sats, obs_script = (
                            outs[col_vout]["sats"],
                            outs[col_vout]["script"],
                        )
                        status = "spent_confirmed"
                if spend_hit is not None:
                    stx, sh, sb = spend_hit
                    status = "spent_confirmed"
                    spend_record = _build_spend_record(
                        status="confirmed",
                        spend_tx=stx,
                        tip_height=view.tip_height,
                        exit_map=exit_map,
                        confirmations=view.tip_height - sh + 1,
                        block_height=sh,
                        block_hash=sb,
                    )
                    if obs_sats is None:
                        unavail = _history_reason(view.pruned)
                elif status == "spent_confirmed":
                    spend_record = _build_spend_record(
                        status="unknown_confirmed",
                        spend_tx=None,
                        tip_height=view.tip_height,
                        exit_map=exit_map,
                        note="Collateral tx found in scanned blocks and UTXO is spent, but spend tx was not in scan window.",
                    )

    return (
        {
            "outpoint": parsed["collateralOutpoint"],
            "expectedSats": parsed["lockedSats"],
            "expectedScript": parsed["collateralScript"],
            "status": status,
            "confirmations": col_confs,
            "blockHeight": col_height,
            "blockHash": col_bhash,
            "observedSats": obs_sats,
            "observedScript": obs_script,
            "unavailableReason": unavail,
        },
        col_tx,
        spend_record,
    )


def _inspect_funding_inputs(
    view: _NodeView,
    parsed: dict[str, Any],
    col_status: str,
    col_tx: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], bool]:
    col_txid = parsed["collateralTxid"]
    col_tx_confirmed = col_status in ("confirmed", "spent_unconfirmed", "spent_confirmed")
    col_tx_vins = set(_tx_vins(col_tx)) if col_tx is not None else set()

    reports: list[dict[str, Any]] = []
    any_proves_col_unconfirmed = False

    for inp in parsed["inputs"]:
        in_txid, in_vout = inp["txid"], inp["vout"]
        outpoint = (in_txid, in_vout)
        compact, exp_sats, exp_script = inp["compact"], inp["sats"], inp["script"]

        conf_utxo = view.gettxout(in_txid, in_vout, False)
        mem_utxo = view.gettxout(in_txid, in_vout, True)
        in_mem_spenders = view.mempool_spenders.get(outpoint, [])

        confs: int | None = None
        obs_sats: str | None = None
        obs_script: str | None = None
        spent_by: str | None = None
        spent_by_funding: bool | None = None
        conflict = False
        unavail: str | None = None

        if conf_utxo is not None and mem_utxo is not None:
            state = "unspent_confirmed"
            confs = int(conf_utxo["confirmations"])
            obs_sats, obs_script = _utxo_out(conf_utxo)
            any_proves_col_unconfirmed = True
        elif conf_utxo is not None and mem_utxo is None:
            state = "spent_mempool"
            confs = int(conf_utxo["confirmations"])
            obs_sats, obs_script = _utxo_out(conf_utxo)
            any_proves_col_unconfirmed = True
            if in_mem_spenders:
                spent_by = in_mem_spenders[0]
                spent_by_funding = spent_by == col_txid
                conflict = not spent_by_funding
            else:
                unavail = "mempool_spender_not_observed"
        elif conf_utxo is None and mem_utxo is not None:
            state = "unspent_mempool"
            confs = 0
            obs_sats, obs_script = _utxo_out(mem_utxo)
            any_proves_col_unconfirmed = True
        else:
            raw_in_tx = view.mempool_txs.get(in_txid) or view.getrawtx(in_txid)
            if _is_mempool_tx(raw_in_tx):
                assert raw_in_tx is not None
                confs = 0
                outs = _extract_tx_outputs(raw_in_tx)
                if in_vout >= len(outs):
                    state = "missing_vout"
                else:
                    obs_sats, obs_script = outs[in_vout]["sats"], outs[in_vout]["script"]
                    any_proves_col_unconfirmed = True
                    if in_mem_spenders:
                        state = "spent_mempool"
                        spent_by = in_mem_spenders[0]
                        spent_by_funding = spent_by == col_txid
                        conflict = not spent_by_funding
                    else:
                        state = "unavailable_or_spent"
                        unavail = "mempool_state_unavailable"
            elif _is_active_confirmed_tx(raw_in_tx):
                assert raw_in_tx is not None
                confs = _tx_confirmations(raw_in_tx)
                outs = _extract_tx_outputs(raw_in_tx)
                if in_vout >= len(outs):
                    state = "missing_vout"
                else:
                    state = "spent_confirmed"
                    obs_sats, obs_script = outs[in_vout]["sats"], outs[in_vout]["script"]
                    if col_tx_confirmed and outpoint in col_tx_vins:
                        spent_by, spent_by_funding = col_txid, True
                    else:
                        if view.max_block_scan > 0:
                            view.ensure_block_scan()
                        scan_hit = view.scanned_spenders.get(outpoint)
                        if scan_hit is not None:
                            spent_by = str(scan_hit[0]["txid"]).lower()
                            spent_by_funding = spent_by == col_txid
                            conflict = not spent_by_funding
                            if conflict:
                                any_proves_col_unconfirmed = True
                        elif not col_tx_confirmed:
                            spent_by_funding = False
                            conflict = True
                            any_proves_col_unconfirmed = True
            else:
                if view.max_block_scan > 0:
                    view.ensure_block_scan()
                tx_hit = view.scanned_txs.get(in_txid)
                if tx_hit is not None:
                    itx, ih, _ = tx_hit
                    confs = view.tip_height - ih + 1
                    outs = _extract_tx_outputs(itx)
                    if in_vout < len(outs):
                        obs_sats, obs_script = (
                            outs[in_vout]["sats"],
                            outs[in_vout]["script"],
                        )

                if col_tx_confirmed and outpoint in col_tx_vins:
                    state = "spent_confirmed"
                    spent_by, spent_by_funding = col_txid, True
                    if obs_sats is None:
                        unavail = _history_reason(view.pruned)
                else:
                    scan_hit = view.scanned_spenders.get(outpoint)
                    if scan_hit is not None:
                        state = "spent_confirmed"
                        spent_by = str(scan_hit[0]["txid"]).lower()
                        spent_by_funding = spent_by == col_txid
                        conflict = not spent_by_funding
                        if conflict:
                            any_proves_col_unconfirmed = True
                        if obs_sats is None:
                            unavail = _history_reason(view.pruned)
                    elif view.txindex:
                        state = "unseen"
                        any_proves_col_unconfirmed = True
                    else:
                        state = "unavailable_or_spent"
                        unavail = _history_reason(view.pruned, missing_utxo=True)

        amount_matches = (
            None if compact or obs_sats is None else obs_sats == exp_sats
        )
        script_matches = (
            None if compact or obs_script is None else obs_script == exp_script
        )
        reports.append(
            {
                "index": inp["index"],
                "outpoint": inp["outpoint"],
                "compactInput": compact,
                "expectedSats": exp_sats,
                "expectedScript": exp_script,
                "state": state,
                "confirmations": confs,
                "observedSats": obs_sats,
                "observedScript": obs_script,
                "amountMatches": amount_matches,
                "scriptMatches": script_matches,
                "spentBy": spent_by,
                "spentByVerifiedFunding": spent_by_funding,
                "conflict": conflict,
                "unavailableReason": unavail,
            }
        )

    return reports, any_proves_col_unconfirmed


def _build_assessment(
    view: _NodeView,
    parsed: dict[str, Any],
    collateral: dict[str, Any],
    funding_inputs: list[dict[str, Any]],
    spend_record: dict[str, Any] | None,
) -> dict[str, Any]:
    col_status = collateral["status"]
    if col_status == "missing_vout":
        val_ok: bool | None = False
        spk_ok: bool | None = False
        col_ok: bool | None = False
    elif (
        collateral["observedSats"] is not None
        and collateral["observedScript"] is not None
    ):
        val_ok = collateral["observedSats"] == collateral["expectedSats"]
        spk_ok = collateral["observedScript"] == collateral["expectedScript"]
        col_ok = val_ok and spk_ok
    else:
        val_ok = spk_ok = col_ok = None

    collateral["valueMatches"] = val_ok
    collateral["scriptMatches"] = spk_ok

    verifier_matched = parsed["verdict"] == "match"
    compact_present = any(i["compactInput"] for i in funding_inputs)
    conflicts = any(i["conflict"] for i in funding_inputs)
    mismatches = any(
        i["amountMatches"] is False
        or i["scriptMatches"] is False
        or i["state"] == "missing_vout"
        for i in funding_inputs
    )

    state_map = {
        "unseen": "unseen",
        "unseen_or_spent": "unseen_or_spent",
        "unconfirmed": "funded_unconfirmed",
        "confirmed": "funded_confirmed",
        "unconfirmed_spent_unconfirmed": "unconfirmed_spending",
        "spent_unconfirmed": "spending_unconfirmed",
        "spent_confirmed": "spent_confirmed",
    }
    chain_state = (
        "collateral_mismatch" if col_ok is False else state_map.get(col_status, col_status)
    )
    on_chain = chain_state not in ("unseen", "unseen_or_spent")
    inputs_ready = (
        col_status == "unseen"
        and not conflicts
        and not mismatches
        and all(
            i["state"] in ("unspent_confirmed", "unspent_mempool")
            for i in funding_inputs
        )
    )

    notes: list[str] = []
    if not verifier_matched:
        notes.append(
            f"Offline verifier verdict is {parsed['verdict']!r} (not 'match'); "
            "chain observations do not substitute for full independent contract verification."
        )
    elif not on_chain:
        notes.append(
            "Offline verifier matched, but no on-chain or mempool evidence of the "
            "collateral transaction was observed."
        )
    if compact_present:
        notes.append(
            "At least one funding input is a compact offer input (expected sats and "
            "script are unavailable in the verifier report and could not be checked "
            "against offer terms)."
        )
    if col_status == "unseen_or_spent":
        notes.append(
            "Node lacks txindex and no funding input remains unspent; cannot distinguish "
            "an unfunded contract whose inputs were spent elsewhere from a funded "
            "contract whose collateral was already spent by a non-exit or spent-exit tx."
        )
    if view.scan_truncated_by_pruning:
        notes.append(
            "Bounded block scan stopped at a pruned block; older history is unavailable on this node."
        )
    if col_ok is False:
        notes.append(
            "Observed collateral output does not match the verified value or scriptPubKey."
        )
    if conflicts:
        notes.append(
            "At least one funding input is spent by a transaction other than the verified funding txid."
        )
    if mismatches:
        notes.append(
            "At least one non-compact funding input has an observed amount or script mismatch."
        )
    if not view.mempool_scan_complete:
        notes.append(
            f"Mempool had {view.mempool_tx_count} transactions, exceeding max_mempool_txs={view.max_mempool_txs}; "
            "mempool spend detection may be incomplete."
        )
    if spend_record is not None and spend_record.get("ambiguousTxid"):
        notes.append(
            "Multiple exits share this transaction ID. Only the witness identifies the path."
        )

    return {
        "verifierMatched": verifier_matched,
        "chainState": chain_state,
        "onChainEvidence": on_chain,
        "fundingInputsReady": inputs_ready,
        "fundingInputConflicts": conflicts,
        "fundingInputMismatches": mismatches,
        "compactInputsPresent": compact_present,
        "collateralMatchesExpected": col_ok,
        "notes": notes,
    }


def inspect_contract_chain(
    rpc: Any,
    verifier_report: dict[str, Any],
    *,
    max_block_scan: int = 0,
    max_mempool_txs: int = DEFAULT_MAX_MEMPOOL_TXS,
    verifier_source: str = "caller_supplied",
) -> dict[str, Any]:
    """Inspect a locally verified DHC contract against a read-only regtest node.

    Pass only a report produced by a freshly invoked local dhc-verify CLI; never
    pass a report received from a peer. For exact witness classification, use
    `inspect_local_contract`.
    """
    _require_nonneg_int(max_block_scan, "max_block_scan")
    _require_nonneg_int(max_mempool_txs, "max_mempool_txs")
    parsed = validate_verifier_report(verifier_report)
    view = _NodeView(rpc, max_block_scan, max_mempool_txs)

    exit_map: dict[str, list[dict[str, Any]]] = {}
    for ex in parsed["exits"]:
        exit_map.setdefault(ex["txid"], []).append(ex)

    collateral, col_tx, spend_record = _inspect_collateral(view, parsed, exit_map)
    funding_inputs, proves_unconfirmed = _inspect_funding_inputs(
        view, parsed, collateral["status"], col_tx
    )

    if collateral["status"] == "unseen" and not view.txindex and not proves_unconfirmed:
        collateral["status"] = "unseen_or_spent"
        collateral["unavailableReason"] = _history_reason(
            view.pruned, missing_utxo=True
        )

    view.verify_tip_unchanged()
    assessment = _build_assessment(
        view, parsed, collateral, funding_inputs, spend_record
    )

    return {
        "schema": SCHEMA_VERSION,
        "network": "regtest",
        "provenance": {
            "chain": view.chain_name,
            "tipHeight": view.tip_height,
            "tipHash": view.tip_hash,
            "tipTime": view.tip_time,
            "tipMedianTime": view.tip_median_time,
            "txindex": view.txindex,
            "pruned": view.pruned,
            "maxBlockScan": max_block_scan,
            "blocksScanned": view.blocks_scanned,
            "mempoolTxCount": view.mempool_tx_count,
            "mempoolScanComplete": view.mempool_scan_complete,
            "verifierSource": verifier_source,
        },
        "verifier": {
            "verdict": parsed["verdict"],
            "stage": parsed["stage"],
            "offerId": parsed["offerId"],
            "eventId": parsed["eventId"],
            "profile": parsed["profile"],
            "signatures": parsed["signatures"],
            "mismatches": parsed["mismatches"],
            "missing": parsed["missing"],
            "checked": list(verifier_report["checked"]),
            "unreferenced": verifier_report.get("unreferenced"),
            "backups": verifier_report.get("evidence", {}).get("backups"),
            "exchange": verifier_report.get("exchange"),
        },
        "fundingInputs": funding_inputs,
        "collateral": collateral,
        "spend": spend_record,
        "assessment": assessment,
        "limits": REPORT_LIMITS,
    }


def format_report(report: dict[str, Any]) -> str:
    """Serialize a chain report deterministically without floats."""
    return json.dumps(report, indent=2, ensure_ascii=False)


def run_local_verifier(
    frame_paths: list[Path | str],
    *,
    policy_path: Path | str | None = None,
    target: str | None = None,
    require_terms: bool = False,
    require_backups: bool = False,
    exchange: Path | None = None,
    pins: Path | None = None,
    verifier_cli: Path | str = DEFAULT_VERIFIER_CLI,
    node_bin: str = "node",
    timeout: int = 60,
    observed: Path | None = None,
    spend: Path | None = None,
    close: Path | None = None,
) -> dict[str, Any]:
    """Invoke the local standalone dhc-verify CLI freshly and return its parsed JSON."""
    if exchange is not None or pins is not None:
        if frame_paths or exchange is None or pins is None:
            raise ChainCheckError(
                "Use either message files or an exchange with separate pins"
            )
    elif not frame_paths or len(frame_paths) > 5:
        raise ChainCheckError(
            "Provide an archive or messages with up to two acknowledgments"
        )
    cli = Path(verifier_cli).resolve(strict=True)
    cmd = [node_bin, str(cli)]
    if target is not None:
        if target != "hashstone":
            raise ChainCheckError("Unknown verifier target")
        cmd.extend(["--target", target])
    if require_terms:
        cmd.append("--require-terms")
    if require_backups:
        cmd.append("--require-backups")
    for flag, path in [
        ("--policy", Path(policy_path) if policy_path is not None else None),
        ("--exchange", exchange),
        ("--pins", pins),
        ("--observed", observed),
        ("--spend", spend),
        ("--close", close),
    ]:
        if path is not None:
            cmd.extend([flag, str(path.resolve(strict=True))])
    cmd.extend(str(Path(fp).resolve(strict=True)) for fp in frame_paths)

    proc = subprocess.run(
        cmd, check=False, capture_output=True, text=True, timeout=timeout
    )
    output = proc.stdout.strip() or proc.stderr.strip()
    if not output:
        raise ChainCheckError(
            f"Local verifier CLI exited {proc.returncode} with empty output"
        )
    parsed = parse_strict_json(output)
    if not isinstance(parsed, dict):
        raise ChainCheckError("Local verifier CLI did not return a JSON object")
    if parsed.get("verdict") == "error":
        raise ChainCheckError(
            f"Local verifier rejected contract: {parsed.get('message', 'unknown error')}"
        )
    validate_verifier_report(parsed)
    if target == "hashstone" and parsed["actual"].get("profile") != "hash-cover":
        raise ChainCheckError("Hashstone requires a HashCover contract")
    if proc.returncode != _VERDICT_EXIT_CODES[parsed["verdict"]]:
        raise ChainCheckError("Unexpected verifier exit code")
    return parsed


def inspect_local_contract(
    rpc: Any,
    frame_paths: list[Path | str],
    *,
    policy_path: Path | str | None = None,
    target: str | None = None,
    require_terms: bool = False,
    require_backups: bool = False,
    exchange: Path | None = None,
    pins: Path | None = None,
    verifier_cli: Path | str = DEFAULT_VERIFIER_CLI,
    max_block_scan: int = 0,
    close: Path | None = None,
) -> dict[str, Any]:
    """Run dhc-verify freshly and verify any observed spending witness against the node.

    An unsigned txid match never receives an exit classification. A cooperative
    close requires the caller's independent close proposal (`close`).
    """

    def verify(**evidence: Path | None) -> dict[str, Any]:
        return run_local_verifier(
            frame_paths,
            policy_path=policy_path,
            verifier_cli=verifier_cli,
            target=target,
            require_terms=require_terms,
            require_backups=require_backups,
            exchange=exchange,
            pins=pins,
            **evidence,
        )

    initial = verify()
    report = inspect_contract_chain(
        rpc, initial, max_block_scan=max_block_scan, verifier_source="local_cli"
    )
    if target == "hashstone":
        tip = report["provenance"]["tipHash"]
        deployments = rpc.getdeploymentinfo(tip)["deployments"]
        if not deployments.get("p2mr", {}).get("active") or "hashcover" in deployments:
            raise ChainCheckError("Expected active P2MR and Hashstone deployment layout")
        if rpc.getblockchaininfo()["bestblockhash"] != tip:
            raise TipChangedError("Chain tip changed during target review. Retry.")
        report["provenance"]["target"] = target
    spend = report["spend"]
    if not (spend and spend["txid"] and initial["signatures"]["borrower"]):
        if close is not None:
            raise ChainCheckError(
                "Cannot verify a close without a signed archive and observed spend"
            )
        return report
    if close is None and spend["kind"] != "exit_candidate":
        return report

    collateral = report["collateral"]
    pruned = report["provenance"]["pruned"]
    funding_id, _ = parse_outpoint(collateral["outpoint"])
    funding = _try_getrawtransaction(
        rpc, funding_id, collateral["blockHash"], pruned=pruned
    )
    tx = _try_getrawtransaction(rpc, spend["txid"], spend["blockHash"], pruned=pruned)
    if funding is None or tx is None:
        if close is not None:
            raise ChainCheckError(
                "Need both funding and close transactions to check a close"
            )
        spend["note"] = (
            "Witness verification needs both transactions; node history is pruned or lacks txindex."
            if pruned
            else "Witness verification needs both transactions. Try a bounded block scan."
        )
    else:
        col_confirmed = collateral["status"] in (
            "confirmed",
            "spent_unconfirmed",
            "spent_confirmed",
        )
        if (
            funding.get("txid") != funding_id
            or tx.get("txid") != spend["txid"]
            or tx.get("hash") != spend["wtxid"]
            or tx.get("in_active_chain") is False
            or funding.get("in_active_chain") is False
            or (spend["status"] == "unconfirmed" and tx.get("blockhash"))
            or (spend["status"] == "confirmed" and not _is_active_confirmed_tx(tx))
            or (col_confirmed and not _is_active_confirmed_tx(funding))
            or (not col_confirmed and funding.get("blockhash"))
        ):
            raise TipChangedError(
                "Observed transactions changed during verification. Retry."
            )
        with TemporaryDirectory() as scratch:
            prev_path = Path(scratch) / "funding.hex"
            prev_path.write_text(
                _require_hex_bytes(funding.get("hex"), "funding transaction"),
                encoding="utf-8",
            )
            spend_path = Path(scratch) / "spend.hex"
            spend_path.write_text(
                _require_hex_bytes(tx.get("hex"), "spending transaction"),
                encoding="utf-8",
            )
            try:
                checked = verify(observed=prev_path, spend=spend_path, close=close)
            except ChainCheckError as error:
                if close is not None:
                    raise
                spend["kind"] = "unclassified_spend"
                spend["note"] = (
                    "Could not verify an archived exit from this witness. "
                    f"For a cooperative close use the agreed proposal. {error}"
                )
            else:
                witness = checked.get("evidence", {}).get("settlement")
                if (
                    not isinstance(witness, dict)
                    or checked["verdict"] != initial["verdict"]
                    or witness.get("txid") != spend["txid"]
                    or witness.get("wtxid") != spend["wtxid"]
                    or witness.get("source") != "witness"
                    or not witness.get("exactTransactionChecked")
                    or initial["evidence"]["archiveSha256"]
                    != checked["evidence"]["archiveSha256"]
                    or initial["expected"] != checked["expected"]
                    or initial["exchange"] != checked["exchange"]
                    or initial["evidence"]["backups"] != checked["evidence"]["backups"]
                ):
                    raise ChainCheckError(
                        "Contract, reference or observed witness changed during review"
                    )
                spend["kind"] = "verified_close" if close else "verified_exit"
                spend["witness"] = witness
                spend["note"] = None

    end_info = rpc.getblockchaininfo()
    if (
        str(end_info.get("bestblockhash")).lower() != report["provenance"]["tipHash"]
        or int(end_info["blocks"]) != report["provenance"]["tipHeight"]
    ):
        raise TipChangedError("Chain tip changed during witness verification. Retry.")
    return report


def meets_requirement(report: dict[str, Any], requirement: str, depth: int = 1) -> bool:
    """Evaluate a caller-selected confirmation requirement without servicing policy."""
    if type(depth) is not int or depth < 1:
        raise ChainCheckError("Confirmation depth must be a positive integer")
    if requirement not in ("inputs", "locked", "settled"):
        raise ChainCheckError("Choose inputs, locked or settled")
    a = report["assessment"]
    if (
        not a["verifierMatched"]
        or a["fundingInputMismatches"]
        or a["fundingInputConflicts"]
    ):
        return False
    if requirement == "inputs":
        return (
            a["fundingInputsReady"]
            and not a["compactInputsPresent"]
            and report["provenance"]["mempoolScanComplete"]
            and all(
                i["state"] == "unspent_confirmed"
                and i["amountMatches"] is True
                and i["scriptMatches"] is True
                and (i["confirmations"] or 0) >= depth
                for i in report["fundingInputs"]
            )
        )
    if a["collateralMatchesExpected"] is not True:
        return False
    if requirement == "locked":
        return (
            a["chainState"] == "funded_confirmed"
            and report["provenance"]["mempoolScanComplete"]
            and (report["collateral"]["confirmations"] or 0) >= depth
        )
    spend = report["spend"]
    return (
        a["chainState"] == "spent_confirmed"
        and spend is not None
        and spend["kind"] in ("verified_exit", "verified_close")
        and spend.get("witness") is not None
        and (spend["confirmations"] or 0) >= depth
    )


class _LocalOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ChainCheckError("Unexpected RPC redirect")


class ReadOnlyRpc:
    """Minimal stdlib read-only JSON-RPC client for a local regtest bitcoind."""

    def __init__(
        self,
        url: str,
        *,
        cookie_path: Path | str | None = None,
        timeout: int = 30,
    ):
        parsed = urlsplit(url)
        if (
            parsed.scheme != "http"
            or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}
            or parsed.port is None
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise ChainCheckError(
                "Use a loopback http://<host>:<port> RPC URL with no credentials or path"
            )
        self._client = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _LocalOnly()
        )
        self.url = url
        self.timeout = timeout
        self._auth_header: str | None = None
        if cookie_path is not None:
            path = Path(cookie_path)
            if not path.is_file() or path.stat().st_size > MAX_COOKIE_BYTES:
                raise ChainCheckError("Invalid RPC cookie file")
            raw = path.read_text(encoding="utf-8").strip()
            if ":" not in raw or "\n" in raw or "\r" in raw:
                raise ChainCheckError("Malformed RPC cookie file")
            token = base64.b64encode(raw.encode("utf-8")).decode("ascii")
            self._auth_header = f"Basic {token}"
        self._id = 0

    def __repr__(self) -> str:
        return f"ReadOnlyRpc({self.url!r})"

    def call(self, method: str, *params: Any) -> Any:
        if method not in READ_ONLY_RPC_METHODS:
            raise PermissionError(
                f"RPC method {method!r} is not permitted on a read-only client"
            )
        self._id += 1
        body = json.dumps(
            {"jsonrpc": "1.0", "id": self._id, "method": method, "params": list(params)}
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self._auth_header is not None:
            headers["Authorization"] = self._auth_header
        req = urllib.request.Request(
            self.url, data=body, headers=headers, method="POST"
        )
        try:
            with self._client.open(req, timeout=self.timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                payload = parse_strict_json(raw, allow_decimal_floats=True)
            except ChainCheckError:
                raise RpcError(exc.code, str(exc.reason)) from None
            err = payload.get("error") if isinstance(payload, dict) else None
            if isinstance(err, dict):
                raise RpcError(err.get("code"), str(err.get("message", ""))) from None
            raise RpcError(exc.code, str(exc.reason)) from None
        payload = parse_strict_json(raw, allow_decimal_floats=True)
        if not isinstance(payload, dict):
            raise ChainCheckError("Non-object JSON-RPC response")
        if payload.get("error") is not None:
            err = payload["error"]
            raise RpcError(err.get("code"), str(err.get("message", "")))
        return payload.get("result")

    def __getattr__(self, name: str):
        if name not in READ_ONLY_RPC_METHODS:
            raise PermissionError(
                f"RPC method {name!r} is not permitted on a read-only client"
            )

        def _invoke(*params: Any) -> Any:
            return self.call(name, *params)

        return _invoke


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Run standalone dhc-verify freshly and inspect the contract on a "
            "local read-only SHRINCSnet regtest node."
        )
    )
    parser.add_argument(
        "--rpc-url",
        required=True,
        help="Local loopback regtest RPC URL (http://127.0.0.1:<port>, no credentials)",
    )
    parser.add_argument(
        "--rpc-cookie",
        type=Path,
        help="Path to local bitcoind .cookie file (keep private; never pass credentials in args)",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        help="Independent local policy JSON passed to dhc-verify.mjs",
    )
    parser.add_argument(
        "--verifier-cli",
        type=Path,
        default=DEFAULT_VERIFIER_CLI,
        help="Path to standalone dhc-verify.mjs (default: ../dist/dhc-verify.mjs)",
    )
    parser.add_argument(
        "--max-block-scan",
        type=int,
        default=0,
        help="Optional bounded recent block scan when txindex is unavailable (default: 0)",
    )
    parser.add_argument(
        "--target",
        choices=("hashstone",),
        help="Require HashCover and check the node deployment layout at the observed tip",
    )
    parser.add_argument(
        "--require-terms",
        action="store_true",
        help="Require all eleven independent policy fields",
    )
    parser.add_argument(
        "--require-backups",
        action="store_true",
        help="Require both signed backup acknowledgments",
    )
    parser.add_argument(
        "--exchange", type=Path, help="Saved HDKX transcript instead of message files"
    )
    parser.add_argument(
        "--pins", type=Path, help="Separately trusted local pins for --exchange"
    )
    parser.add_argument(
        "--close",
        type=Path,
        help="Verify a cooperative close witness against an independent close proposal JSON",
    )
    parser.add_argument(
        "--require",
        choices=["inputs", "locked", "settled"],
        help="Require a matching policy and confirmed node observation",
    )
    parser.add_argument(
        "--depth", type=int, help="Minimum confirmations with --require (default: 1)"
    )
    parser.add_argument(
        "frames",
        nargs="*",
        type=Path,
        help="Archive or peer messages and optional backup acknowledgments",
    )
    args = parser.parse_args(argv)
    if args.depth is not None and (args.depth < 1 or args.require is None):
        parser.error("--depth requires --require and must be positive")
    try:
        rpc = ReadOnlyRpc(args.rpc_url, cookie_path=args.rpc_cookie)
        report = inspect_local_contract(
            rpc,
            args.frames,
            policy_path=args.policy,
            target=args.target,
            require_terms=args.require_terms,
            require_backups=args.require_backups,
            exchange=args.exchange,
            pins=args.pins,
            verifier_cli=args.verifier_cli,
            max_block_scan=args.max_block_scan,
            close=args.close,
        )
        code = _VERDICT_EXIT_CODES[report["verifier"]["verdict"]]
        if args.require is not None:
            depth = args.depth or 1
            satisfied = meets_requirement(report, args.require, depth)
            report["requirement"] = {
                "kind": args.require,
                "minimumConfirmations": depth,
                "satisfied": satisfied,
            }
            if not satisfied and code == 0:
                code = 2
        print(format_report(report))
        return code
    except (
        ValueError,
        RuntimeError,
        OSError,
        subprocess.SubprocessError,
        KeyError,
        TypeError,
    ) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
