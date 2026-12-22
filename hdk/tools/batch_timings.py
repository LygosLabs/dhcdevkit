#!/usr/bin/env python3
"""Check one-use positions, actual sizes and recovery as batch parallelism changes."""

import argparse
import csv
import tempfile
from pathlib import Path

import wire
from recovery_matrix import check_quote, run

# Five selected payouts per destination, plus repay and cancel. Small loans
# also exercise an uneven batch and a timeout with no oracle preimage.
CAPACITY = {"stateful": 204, "mixed": 62, "stateless": 35}


def positions(batch, stateful):
    count = len(batch)
    depth = (count - 1).bit_length()
    width = (depth + 7) // 8
    for i, encoded in enumerate(batch):
        raw = bytes.fromhex(encoded)
        if stateful:
            if (
                raw[0] != 255 - depth
                or int.from_bytes(raw[17 : 17 + width], "big") != i
            ):
                raise ValueError("wrong stateful leaf position")
        elif raw[0] != 255:
            raise ValueError("unexpected stateful signature")


def measure(binary, folder, mode, recipients, lots, workers):
    label = f"liquidate-{recipients:02}" + ("-85" if lots else "")
    args = [
        "demo",
        "loan",
        "--profile",
        "typed",
        "--recipients",
        str(recipients),
        "--mode",
        mode,
        "--outcome",
        label,
        "--workers",
        str(workers),
    ]
    if lots:
        args.append("--lots")
    info, demo = run(binary, *args, cwd=folder)
    size = int(
        next(line for line in info.splitlines() if line.endswith(b" vB")).split()[-2]
    )
    loan = folder / "loan"
    archive = (loan / "archive.hdk").read_bytes()
    offer = wire.decode("offer", (loan / "offer.hdk").read_bytes())
    approved = wire.offer_id(offer)
    data = wire.decode("archive", archive, approved)
    count = 5 * recipients + 2 if lots else recipients + 3
    if not len(data["accept"]["lender"]) == len(data["sign"]["borrower"]) == count:
        raise ValueError("incomplete signature batches")
    positions(data["accept"]["lender"], mode != "stateless")
    positions(data["sign"]["borrower"], mode == "stateful")
    check_quote(binary, loan, data, archive, mode, label, size)
    recovered, recover = run(
        binary, "settle", "archive.hdk", "funding.hex", "receipt.json", cwd=loan
    )
    if recovered != (loan / "exit.hex").read_bytes():
        raise ValueError("recovery differs from signed settlement")
    return [
        mode,
        recipients,
        count,
        workers,
        demo,
        recover,
        len(archive),
        size,
        approved.hex(),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument(
        "--large",
        action="store_true",
        help="also exercise the largest five-amount menus fitting each mode",
    )
    args = parser.parse_args()
    if args.rounds < 1 or args.workers < 2:
        parser.error("require positive rounds and at least two requested workers")
    binary = args.binary.resolve(strict=True)
    seen = set()
    with args.out.open("x", newline="") as out:
        rows = csv.writer(out, lineterminator="\n")
        rows.writerow(
            [
                "round",
                "mode",
                "recipients",
                "exits",
                "worker_limit",
                "demo_us",
                "recover_us",
                "frame_bytes",
                "exit_vbytes",
                "offer_id",
            ]
        )
        for trial in range(1, args.rounds + 1):
            for mode, maximum in CAPACITY.items():
                cases = [(10, False), (10, True)]
                if args.large:
                    cases.append((maximum, True))
                for i, (recipients, lots) in enumerate(cases):
                    limits = [1, args.workers]
                    for n in limits if (i + trial) % 2 else reversed(limits):
                        with tempfile.TemporaryDirectory() as tmp:
                            result = measure(
                                binary, Path(tmp), mode, recipients, lots, n
                            )
                        if result[-1] in seen:
                            raise ValueError("duplicate offer")
                        seen.add(result[-1])
                        rows.writerow([trial, *result])
                        out.flush()
                        print(f"{len(seen)} trials complete", flush=True)


if __name__ == "__main__":
    main()
