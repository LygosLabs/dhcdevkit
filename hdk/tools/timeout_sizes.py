#!/usr/bin/env python3
"""Measure the minimal script-number width change in the timeout fixture."""

import argparse
import csv
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory

from recovery_matrix import run
from test_framework.messages import CTransaction, from_hex


def measure(binary, out):
    with out.open("x", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(
            [
                "profile",
                "mode",
                "deadline",
                "script_bytes",
                "weight",
                "vbytes",
                "exit_sha256",
            ]
        )
        for profile in ["typed", "hashcover"]:
            for mode in ["stateful", "mixed", "stateless"]:
                for height in [120, 128]:
                    with TemporaryDirectory() as tmp:
                        root = Path(tmp)
                        run(
                            binary,
                            "demo",
                            "test",
                            "--profile",
                            profile,
                            "--mode",
                            mode,
                            "--workers",
                            "4",
                            "--outcome",
                            "timeout",
                            "--height",
                            str(height),
                            cwd=root,
                        )
                        raw = (root / "test" / "exit.hex").read_text().strip()
                        tx = from_hex(CTransaction(), raw)
                        script = tx.wit.vtxinwit[0].scriptWitness.stack[-2]
                        # The 32-byte offer commitment and OP_DROP precede CLTV's operand.
                        operand = (
                            bytes.fromhex("0178b1")
                            if height == 120
                            else bytes.fromhex("028000b1")
                        )
                        if tx.nLockTime != height or not script[34:].startswith(
                            operand
                        ):
                            raise ValueError("unexpected timeout encoding")
                        writer.writerow(
                            [
                                profile,
                                mode,
                                height,
                                len(script),
                                tx.get_weight(),
                                tx.get_vsize(),
                                hashlib.sha256(bytes.fromhex(raw)).hexdigest(),
                            ]
                        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    measure(args.binary.resolve(strict=True), args.out)
