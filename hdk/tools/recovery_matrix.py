#!/usr/bin/env python3
"""Generate a fresh synthetic loan per case and recover its exact exit in a new process."""

import argparse
import csv
import hashlib
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import wire

FIELDS = (
    "round",
    "profile",
    "mode",
    "exits",
    "outcome",
    "demo_us",
    "recover_us",
    "frame_bytes",
    "exit_vbytes",
    "offer_id",
    "exit_sha256",
)


def run(binary, *args, cwd):
    started = time.perf_counter_ns()
    result = subprocess.check_output([binary, *args], cwd=cwd)
    return result.strip(), (time.perf_counter_ns() - started) // 1000


def menu(lots):
    labels = ["repay", "cancel"]
    labels += [
        f"liquidate-{n:02}{suffix}"
        for n in range(1, 11)
        for suffix in (["-55", "-70", "-85", "-95", "-100"] if lots else [""])
    ]
    if not lots:
        labels.append("timeout")
    return labels


def check_quote(quote, loan, parsed, archive, mode, label, size):
    offer_frame = wire.encode("offer", parsed["offer"])
    (loan / "proposal.hdk").write_bytes(offer_frame)
    args = ["quote", "proposal.hdk"]
    if mode != "stateful":
        args.extend(["--borrower", "stateless"])
    if mode == "stateless":
        args.extend(["--lender", "stateless"])
    response, _ = run(quote, *args, cwd=loan)
    forecast = json.loads(response)
    if not forecast["fits_wire"]:
        raise ValueError("quote incorrectly refused a valid archive")
    for kind, frame in [
        ("offer", offer_frame),
        ("accept", wire.encode("accept", parsed["accept"])),
        ("sign", wire.encode("sign", parsed["sign"])),
        ("archive", archive),
    ]:
        if len(frame) != forecast[kind + "_bytes"]:
            raise ValueError(f"{kind} size differs from the pre-signing estimate")
    expected = None if label == "timeout" else label
    (case,) = [x for x in forecast["exits"] if x["label"] == expected]
    if not size == case["all_vbytes"] == case["threshold_vbytes"]:
        raise ValueError("signed size differs from pre-signing estimate")


def verify_portable(client, approved_id, expected_tx, root):
    """Match a settlement using the three-file offline browser/Node input."""
    result, _ = run("node", client.resolve(strict=True), approved_id.hex(), cwd=root)
    if bytes.fromhex(result.decode()) != expected_tx:
        raise ValueError("portable settlement differs from native Rust")


def check(
    binary,
    recover,
    quote,
    root,
    profile,
    mode,
    lots,
    label,
    *,
    chain=None,
    client=None,
    workers=1,
):
    loan = root / "demo"
    args = ["demo", loan, "--profile", profile, "--outcome", label, "--mode", mode]
    if chain:
        args.extend(chain.matrix_source())
    if workers != 1:
        args.extend(["--workers", str(workers)])
    if lots:
        args.append("--lots")
    info, demo = run(binary, *args, cwd=root)
    expected_tx = bytes.fromhex((loan / "exit.hex").read_text())
    archive = (loan / "archive.hdk").read_bytes()
    local = wire.load((loan / "archive.json").read_bytes())
    parsed = wire.decode("archive", archive, wire.offer_id(local["offer"]))
    offer = parsed["offer"]
    if archive != wire.encode("archive", local):
        raise ValueError("CLI frame and independent Python encoding differ")
    terms = offer["terms"]
    if len(parsed["accept"]["lender"]) != len(menu(lots)) or len(
        parsed["sign"]["borrower"]
    ) != len(menu(lots)):
        raise ValueError("wrong batch size")
    receipt = wire.load((loan / "receipt.json").read_bytes())
    if label != "timeout":
        wire.check_opening(offer, receipt)
        if label != receipt["label"]:
            raise ValueError("wrong event selected")
        outputs = terms["outcomes"][label]
    else:
        if receipt != {"kind": "timeout"}:
            raise ValueError("timeout used the wrong receipt")
        outputs = terms["timeout"]["outputs"]
    amounts = [o["value"] for o in outputs]
    net = 9_990_000
    if label.startswith("liquidate"):
        percentage = int(label.split("-")[-1]) if lots else 85
        sold = net * percentage // 100
        expected = [sold] + ([net - sold] if sold < net else [])
    else:
        expected = [net]
    if amounts != expected:
        raise ValueError("unapproved payout")
    size = int(
        next(line for line in info.splitlines() if line.endswith(b" vB")).split()[-2]
    )
    if quote:
        check_quote(quote, loan, parsed, archive, mode, label, size)
    for name in ("archive.hdk", "funding.hex", "receipt.json"):
        (loan / name).rename(root / name)
    shutil.rmtree(loan)
    if chain:
        chain.matrix_fund(root)
    recovered, settle = run(
        recover, "settle", "archive.hdk", "funding.hex", "receipt.json", cwd=root
    )
    if bytes.fromhex(recovered.decode()) != expected_tx:
        raise ValueError("restored transaction differs")
    if client:
        verify_portable(client, wire.offer_id(offer), expected_tx, root)
    if chain:
        chain.matrix_spend(root, recovered.decode(), outputs, label, size)
    return [
        demo,
        settle,
        len(archive),
        size,
        wire.offer_id(offer).hex(),
        hashlib.sha256(expected_tx).hexdigest(),
    ]


def schedule(rounds, quick=False, profiles=("typed", "hashcover")):
    modes = ["stateful", "mixed", "stateless"]
    cases = [
        (lots, label)
        for lots in [True, False]
        for label in menu(lots)[: 1 if quick else None]
    ]
    for trial in range(1, rounds + 1):
        for idx, (lots, label) in enumerate(cases if trial % 2 else reversed(cases)):
            for profile in profiles if idx % 2 else reversed(profiles):
                for mode in modes if trial % 2 else reversed(modes):
                    yield trial, profile, mode, len(menu(lots)), label


def validated_rows(path, rounds, quick=False, profiles=("typed", "hashcover")):
    """Validate the ordering, uniqueness and completeness of every saved row."""
    with path.open(newline="") as source:
        rows = csv.DictReader(source, strict=True)
        if tuple(rows.fieldnames or ()) != FIELDS:
            raise ValueError("wrong recovery CSV header")
        expected = iter(schedule(rounds, quick, profiles))
        seen = set()
        for row in rows:
            case = next(expected, None)
            if (
                not case
                or None in row
                or [row[k] for k in FIELDS[:5]] != list(map(str, case))
            ):
                raise ValueError("results do not match the requested schedule")
            if (
                any(int(row[k]) <= 0 for k in FIELDS[5:9])
                or int(row["frame_bytes"]) > wire.MAX_FRAME
            ):
                raise ValueError("incomplete or invalid measurements")
            if any(
                len(row[k]) != 64 or len(bytes.fromhex(row[k])) != 32
                for k in FIELDS[-2:]
            ):
                raise ValueError("incomplete case fingerprint")
            if row["offer_id"] in seen:
                raise ValueError("duplicate offer")
            seen.add(row["offer_id"])
            yield row
    if not path.read_bytes().endswith(b"\n"):
        raise ValueError("truncated CSV, preserve a backup before repairing it")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument(
        "--recover-with", type=Path, help="use a different version for recovery"
    )
    parser.add_argument(
        "--quote-with",
        type=Path,
        help="cross-check the four frame sizes and signed exit vbytes",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="continue a saved CSV prefix with the same binaries and flags",
    )
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument(
        "--quick", action="store_true", help="exercise one label from each menu"
    )
    parser.add_argument(
        "--portable", type=Path, help="optional hdk-wasm/scripts/settle.mjs"
    )
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("rounds must be positive")
    binary = args.binary.resolve(strict=True)
    recover = (args.recover_with or binary).resolve(strict=True)
    quote = args.quote_with.resolve(strict=True) if args.quote_with else None
    run_matrix(
        binary,
        args.out,
        recover,
        quote,
        args.rounds,
        args.quick,
        args.resume,
        client=args.portable,
    )


def run_matrix(
    binary,
    out,
    recover,
    quote,
    rounds,
    quick,
    resume,
    *,
    chain=None,
    client=None,
    workers=1,
):
    if client:
        client = client.resolve(strict=True)
    profiles = ("typed", "hashcover")
    if chain:
        from node_rules import CLI_PROFILES

        profiles = CLI_PROFILES
    started = time.monotonic()
    fingerprints = set()
    if resume:
        fingerprints = {row["offer_id"] for row in validated_rows(out, rounds, quick, profiles)}
    finished = len(fingerprints)
    with out.open("a" if resume else "x", newline="") as output:
        csv_out = csv.writer(output, lineterminator="\n")
        if not resume:
            csv_out.writerow(FIELDS)
        for i, case in enumerate(schedule(rounds, quick, profiles)):
            if i < finished:
                continue
            trial, profile, mode, count, label = case
            with tempfile.TemporaryDirectory() as tmp:
                result = check(
                    binary,
                    recover,
                    quote,
                    Path(tmp),
                    profile,
                    mode,
                    count == len(menu(True)),
                    label,
                    chain=chain,
                    client=client,
                    workers=workers,
                )
            if result[-2] in fingerprints:
                raise ValueError("duplicate offer")
            fingerprints.add(result[-2])
            csv_out.writerow([*case, *result])
            output.flush()
            if len(fingerprints) % 6 == 0:
                print(
                    f"round {trial}, {len(fingerprints)} complete, elapsed {time.monotonic() - started:.1f}s",
                    flush=True,
                )


if __name__ == "__main__":
    main()
