#!/usr/bin/env python3
"""Drive a real disposable decision store, two offline peers and DHC Verify."""

import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from feed import LocalOracle, announce, event_id, publish

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "hdk/tools"), str(ROOT / "dhc-verify/tools")]
import wire
from participants import check
from walkthrough import IndependentRecordsLab, coin, export


class ServiceExchange(IndependentRecordsLab):
    def start_oracle(self):
        self.client = LocalOracle()
        # The operator keeps write access. Signers and reviewers inherit no database or HTTP credentials.
        os.environ.pop("DHC_ADMIN_TOKEN")
        os.environ.pop("DHC_TEST_DATABASE_URL", None)
        os.environ.pop("DHC_DATABASE_URL", None)
        return self.client.key

    def announce(self, event):
        return wire.load(
            self.client.event(
                event, "announcement", {"labels": json.loads(self.labels.read_bytes())}
            )
        )

    def decide(self, position, label):
        receipt = self.client.event(position.event, "receipt", {"label": label})
        check(
            receipt == self.client.event(position.event, "receipt"),
            "receipt changed on read",
        )
        return receipt


def run_price():
    oracle = LocalOracle()
    start = 1_800_000_000
    event = event_id(start)
    initial = announce(oracle, start, start - 1)
    data = b"[[1800000000,89400,89500,89420,89485.13,0.25]]"
    check(
        json.loads(oracle.event(event, "announcement")) == initial,
        "different announcement",
    )
    receipt = publish(oracle, start, data, lambda: start + 61)
    check(
        receipt == publish(LocalOracle(), start, data, lambda: start + 62),
        "numeric retry changed",
    )
    vote = receipt["votes"][0][1]
    check(
        vote["value"] == 8_948_513 and len(vote["openings"]) == 32,
        "unexpected observation",
    )
    try:
        publish(oracle, start, data.replace(b".13", b".14"), lambda: start + 63)
    except RuntimeError as error:
        if "HTTP 409" not in str(error):
            raise
    else:
        raise ValueError("conflicting quote accepted")
    check(
        json.loads(oracle.event(event, "receipt")) == receipt,
        "conflict displaced first decision",
    )
    print(
        "Recorded BTC-USD sample · 8,948,513 cents · 32 digits · changed close refused"
    )


def run_contract(work):
    lab = ServiceExchange(ROOT / "hdk/target/release", work, "hash-cover")
    inputs = [coin(os.urandom(32).hex() + ":0", 10_040_000, lab.script)]
    pos = lab.prepare("initial", inputs, 10_000_000, 30_000, checks=True)
    public = work / "review"
    public.mkdir()
    export(public, lab, pos, inputs, 10_000_000, 30_000)
    files = public / "initial"
    (files / "signed.json").write_bytes(lab.client.event(pos.event, "announcement"))
    clean = {k: v for k, v in os.environ.items() if not k.startswith("DHC_")}
    # One fixed, public lab seed per isolated run. The companion has no POST rights.
    companion = [
        ROOT / "examples/dual-oracle/target/debug/dual-oracle-example",
        "consume",
        "--base-url",
        os.environ["DHC_URL"],
        "--dhc-key",
        lab.identity,
        "--event",
        pos.event,
        "--seed-hex",
        "42" * 32,
        "--state-dir",
        work / "attestations",
    ]

    def consume(*args):
        return json.loads(
            subprocess.check_output([*companion, *args], cwd=files, env=clean)
        )

    announced = consume("--announcement-only")
    receipt = lab.decide(pos, "liquidate")
    (files / "receipt.json").write_bytes(receipt)
    signed = consume()
    check(
        signed["verified"]
        and signed["announcement"] == announced["announcement"]
        and signed["outcome"]["dhc_receipt"] == json.loads(receipt)
        and signed["outcome"]["label"] == "liquidate"
        and signed["dlc_attestation_tlv_hex"]
        and consume() == signed,
        "dual decision changed",
    )
    print("DDK and DHC · identical event and label across three companion processes")
    (files / "exit.hex").write_bytes(lab.settle(pos, pos.lender, "liquidate"))
    command = [
        "node",
        ROOT / "dhc-verify/dist/dhc-verify.mjs",
        "--policy",
        "reference.json",
        "--require-terms",
        "--require-backups",
        "offer.hdk",
        "accept.hdk",
        "sign.hdk",
        "borrower.ack",
        "lender.ack",
        "--funding",
        "funding.hex",
        "--receipt",
        "receipt.json",
        "--exit",
        "exit.hex",
    ]
    reports = []
    for flag, value, kind in [
        ("--announcement", "signed.json", "files"),
        ("--oracle-url", os.environ["DHC_URL"], "loopback"),
    ]:
        r = json.loads(
            subprocess.check_output([*command, flag, value], cwd=files, env=clean)
        )
        e = r["evidence"]
        check(
            r["verdict"] == "match" and e["announcements"].pop("source") == kind,
            "oracle review",
        )
        check(
            e["announcements"]["matched"] == 1 and e["funding"]["witnessesVerified"],
            "funding review",
        )
        check(
            e["settlement"]["exactTransactionChecked"]
            and len(e["settlement"]["outputs"]) == 2,
            "settlement review",
        )
        reports.append(r)
    check(reports[0] == reports[1], "file and HTTP reviews disagree")
    print(
        "Three signed messages · two backup acknowledgments · funding and split exit verified by both paths"
    )


if __name__ == "__main__":
    run_price()
    with TemporaryDirectory() as directory:
        run_contract(Path(directory))
