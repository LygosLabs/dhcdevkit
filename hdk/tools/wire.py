#!/usr/bin/env python3
"""HDK v1 regtest reference codec. Standard library only, no signature checks."""

import argparse
import json
import re
import struct
import sys
from hashlib import sha256
from pathlib import Path

__all__ = ["check_opening", "decode", "encode", "load", "offer_id"]

HEADER = struct.Struct(">3sBBBI32s")
MAX_FRAME = 4 * 1024 * 1024
KINDS = {"offer": 1, "accept": 2, "sign": 3, "archive": 4, "ack": 5}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def load(data):
    """Read UTF-8 JSON, rejecting repeated keys at every level."""
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


# Rebuild each record in schema order, regardless of the input dict order.
def record(optional=(), **fields):
    def parse(obj):
        require(isinstance(obj, dict), "expected object")
        require(obj.keys() <= fields.keys(), "unknown field")
        require(fields.keys() - obj.keys() <= set(optional), "missing field")
        return {k: check(obj[k]) for k, check in fields.items() if k in obj}

    return parse


def array(check):
    def parse(items):
        require(isinstance(items, list), "expected array")
        return [check(item) for item in items]

    return parse


def menu(check):
    def parse(items):
        require(isinstance(items, dict), "expected label map")
        require(all(isinstance(k, str) for k in items), "invalid label")
        return {k: check(items[k]) for k in sorted(items)}

    return parse


def uint(bits):
    def parse(n):
        require(type(n) is int and 0 <= n < 1 << bits, f"expected u{bits}")
        return n

    return parse


def digest(value):
    require(isinstance(value, list) and len(value) == 32, "expected digest")
    return array(uint(8))(value)


def binary(value, size=None):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]*", value), "invalid hex")
    require(len(value) % 2 == 0, "odd hex length")
    require(size is None or len(value) == 2 * size, "wrong byte count")
    return value


def key(value):
    return binary(value, 48)


def outpoint(value):
    require(isinstance(value, str), "expected outpoint string")
    txid, _, index = value.partition(":")
    binary(txid, 32)
    require(re.fullmatch("0|[1-9][0-9]{0,9}", index), "invalid output index")
    uint(32)(int(index))
    return value


def profile(value):
    require(value in ("typed", "hash-cover"), "unknown profile")
    return value


def role(value):
    require(value in ("borrower", "lender"), "unexpected participant role")
    return value


output = record(value=uint(64), script_pubkey=binary)
reserve = record(outpoint=outpoint, output=output)
timeout = record(height=uint(32), outputs=array(output))
party = record(exits=key, joint=key)
announcement = record(commitments=menu(digest), signature=binary)


def additional_oracle(entry):
    require(isinstance(entry, list) and len(entry) == 2, "invalid oracle pair")
    return [key(entry[0]), announcement(entry[1])]


policy = record(
    threshold=uint(8),
    additional=array(additional_oracle),
    bits=lambda bits: None if bits is None else uint(8)(bits),
)
funding = record(inputs=array(reserve), change=array(output), fee_sats=uint(64))
terms = record(
    optional=("reserve",),
    profile=profile,
    event_id=digest,
    oracle=key,
    source=outpoint,
    reserve=reserve,
    locked_sats=uint(64),
    exit_fee_sats=uint(64),
    outcomes=menu(array(output)),
    timeout=lambda t: None if t is None else timeout(t),
)


def dlc_keys(items):
    keys = array(lambda x: binary(x, 33))(items)
    require(
        len(keys) == 2
        and keys[0] < keys[1]
        and all(k.startswith(("02", "03")) for k in keys),
        "invalid DLC keys",
    )
    return keys


offer = record(
    optional=("policy", "funding", "timestamps", "dlc"),
    terms=terms,
    borrower=party,
    lender=party,
    announcement=announcement,
    policy=policy,
    funding=funding,
    timestamps=record(
        outcome_time=uint(32), refund_time=uint(32), refund_outputs=array(output)
    ),
    dlc=record(contract_id=lambda x: binary(x, 32), keys=dlc_keys),
)
accept = record(offer_id=digest, lender=array(binary))
sign = record(offer_id=digest, borrower=array(binary))
archive = record(offer=offer, accept=accept, sign=sign)
ack = record(offer_id=digest, role=role, archive_sha256=digest, signature=binary)
SCHEMAS = {
    "offer": offer,
    "accept": accept,
    "sign": sign,
    "archive": archive,
    "ack": ack,
}


def offer_id(proposal):
    """Compute the raw 32-byte contract ID, including the domain separator."""
    return sha256(b"hdk/regtest/offer/v1\0" + compact(offer(proposal))).digest()


def encode(kind, message):
    """Validate a JSON object and build a single canonical binary frame."""
    require(kind in KINDS, "unknown kind")
    obj = SCHEMAS[kind](message)
    if kind == "archive":
        ref = offer_id(obj["offer"])
        for reply in ("accept", "sign"):
            require(bytes(obj[reply]["offer_id"]) == ref, "inconsistent archive ID")
    elif kind == "offer":
        ref = offer_id(obj)
    else:
        ref = bytes(obj["offer_id"])
    data = compact(obj)
    require(len(data) + HEADER.size <= MAX_FRAME, "oversize frame")
    return HEADER.pack(b"HDK", 1, 1, KINDS[kind], len(data), ref) + data


def decode(kind, frame, approved=None):
    """Check one typed frame. Only a new offer may omit a locally approved ID."""
    require(HEADER.size <= len(frame) <= MAX_FRAME, "invalid frame size")
    magic, version, network, tag, length, ref = HEADER.unpack_from(frame)
    require((magic, version, network) == (b"HDK", 1, 1), "wrong HDK prefix")
    require(KINDS.get(kind) == tag, "wrong kind")
    require(length == len(frame) - HEADER.size, "wrong length")
    if approved is not None or kind != "offer":
        require(ref == approved, "expected the locally approved offer ID")
    obj = load(frame[HEADER.size :])
    require(encode(kind, obj) == frame, "noncanonical frame or wrong ID")
    return obj


def check_opening(proposal, receipt):
    """Check a demo event receipt against the announced SHA-256 commitment."""
    require(
        isinstance(receipt, dict) and receipt.keys() == {"kind", "label", "opening"},
        "invalid event receipt",
    )
    require(receipt["kind"] == "event", "expected event receipt")
    label = receipt["label"]
    commitments = proposal["announcement"]["commitments"]
    require(isinstance(label, str) and label in commitments, "unknown outcome")
    opening = bytes.fromhex(binary(receipt["opening"], 32))
    require(sha256(opening).digest() == bytes(commitments[label]), "wrong opening")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("encode", "decode"):
        command = commands.add_parser(name)
        command.add_argument("kind", choices=KINDS)
        command.add_argument(
            "file", nargs="?", type=argparse.FileType("rb"), default=sys.stdin.buffer
        )
        if name == "decode":
            command.add_argument(
                "--id",
                help="approved 32-byte ID in lowercase hex",
                type=lambda s: bytes.fromhex(binary(s, 32)),
            )
            command.add_argument("--receipt", type=Path, help="demo event receipt")
    args = parser.parse_args()
    try:
        data = args.file.read(MAX_FRAME + 1)
        require(len(data) <= MAX_FRAME, "oversize input")
        if args.command == "encode":
            result = encode(args.kind, load(data))
        else:
            obj = decode(args.kind, data, args.id)
            if args.receipt:
                require(args.kind in ("offer", "archive"), "receipt needs an offer")
                proposal = obj["offer"] if args.kind == "archive" else obj
                check_opening(proposal, load(args.receipt.read_bytes()))
            result = compact(obj)
        sys.stdout.buffer.write(result)
    except (ValueError, OSError, RecursionError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
