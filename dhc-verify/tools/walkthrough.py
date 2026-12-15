#!/usr/bin/env python3
"""Generate a disposable peer exchange and export just its public test artifacts."""

import argparse
from contextlib import contextmanager
import json
import os
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parents[1]
HDK = HERE.parent / "hdk"
sys.dont_write_bytecode = True
sys.path.insert(0, str(HDK / "tools"))
from participants import Lab, coin, invoke


class IndependentRecordsLab(Lab):
    """Record public keys as both local signers start, before offer construction."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.parties = {}

    @contextmanager
    def signer(self, directory, role, *args, **kwargs):
        with super().signer(directory, role, *args, **kwargs) as (keys, process):
            self.parties.setdefault(directory.parent, {})[role] = keys
            yield keys, process


def inspect_funding(position):
    script = """
    import { inspectFundingTx } from '../hdk-wasm/dist/node.js';
    import { readFileSync } from 'node:fs';
    const result = await inspectFundingTx(readFileSync(0,'utf8').trim());
    console.log(JSON.stringify([result.collateralOutpoint.outpoint,
      Number(result.collateralOutput.valueSats), result.collateralOutput.scriptPubkeyHex]));
    """
    return coin(
        *json.loads(
            subprocess.check_output(
                ["node", "--input-type=module", "-e", script],
                cwd=HERE,
                input=position.funding.read_bytes(),
            )
        )
    )


def output(o):
    return {"sats": str(o["value"]), "script": o["script_pubkey"]}


def export(out, lab, pos, inputs, locked, change, *, prior=False):
    folder = out / pos.root.name
    folder.mkdir()
    # The lab creates these approvals, payout scripts and terms locally before
    # it sends the offer. The verifier never generates its own trusted policy.
    assert pos.approved.read_bytes() == (pos.root / "lender.id").read_bytes()
    policy = {
        "oracleKeys": [lab.identity],
        "threshold": 1,
        "eventId": pos.event,
        "lockedSats": str(locked),
        "exitFeeSats": "10000",
        "offerId": pos.approved.read_text().strip(),
        "profile": lab.profile,
        "bits": None,
        "parties": lab.parties[pos.root],
        "funding": {
            "inputs": [
                {"outpoint": i["outpoint"], **output(i["output"])} for i in inputs
            ],
            "change": [{"sats": str(change), "script": lab.script}],
            "feeSats": "10000",
        },
        "exits": [
            {
                "kind": "outcome",
                "label": label,
                "lockTime": 0,
                "outputs": [output(o) for o in outputs],
            }
            for label, outputs in sorted(pos.payouts.items())
        ],
    }
    (folder / "reference.json").write_text(json.dumps(policy, indent=2) + "\n")
    (folder / "approved.id").write_bytes(pos.approved.read_bytes())
    for name in [
        "offer.hdk",
        "archive.hdk",
        "borrower.ack",
        "lender.ack",
        "funding.hex",
    ]:
        (folder / name).write_bytes((pos.root / name).read_bytes())
    for name, role in [("accept", pos.lender), ("sign", pos.borrower)]:
        (folder / f"{name}.hdk").write_bytes(invoke(lab.peer, "resend", role))
    if prior:
        (folder / "lender.psbt").write_bytes((pos.root / "lender.psbt").read_bytes())
        label = "liquidate-07"
        (folder / "receipt.json").write_bytes(lab.decide(pos, label))
        (folder / "exit.hex").write_bytes(lab.settle(pos, pos.lender, label))


def same_txid(out, lab):
    """Two alternative spends of one test coin, only one can confirm."""
    inputs = [coin(os.urandom(32).hex() + ":1", 10_040_000, lab.script)]
    pos = lab.prepare("comparison", inputs, 10_000_000, 30_000, checks=True)
    export(out, lab, pos, inputs, 10_000_000, 30_000)
    folder = out / pos.root.name
    proposal = folder / "close.json"
    proposal.write_text(
        json.dumps({"outputs": pos.payouts["repay"], "fee_sats": 10_000})
    )
    signatures = []
    for role in [pos.borrower, pos.lender]:
        draft = invoke(lab.peer, "close-draft", role, proposal)
        # The peer returns a witness-free draft for the agreed repayment.

        txid = (
            sha256(sha256(bytes.fromhex(draft.decode())).digest()).digest()[::-1].hex()
        )
        signature = pos.root / (role.name + ".sig")
        signature.write_bytes(
            invoke(lab.peer, "close-sign", role, proposal, "--approved", txid)
        )
        signatures.append(signature)
    (folder / "joint.hex").write_bytes(
        invoke(lab.peer, "close-finalize", pos.borrower, proposal, *signatures)
    )
    (folder / "receipt.json").write_bytes(lab.decide(pos, "repay"))
    (folder / "exit.hex").write_bytes(lab.settle(pos, pos.borrower, "repay"))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("destination", type=Path)
    p.add_argument(
        "--comparison",
        action="store_true",
        help="create just the shared txid example in an existing output directory",
    )
    p.add_argument("--profile", choices=["typed", "hash-cover"], default="hash-cover")
    p.add_argument("--bins", type=Path, default=HDK / "target/release")
    opts = p.parse_args()
    opts.destination.mkdir(exist_ok=opts.comparison)
    with TemporaryDirectory() as root:
        lab = IndependentRecordsLab(
            opts.bins.resolve(), Path(root), opts.profile, recipients=10
        )
        if opts.comparison:
            same_txid(opts.destination, lab)
            return
        initial_inputs = [coin(os.urandom(32).hex() + ":0", 10_040_000, lab.script)]
        initial = lab.prepare(
            "initial", initial_inputs, 10_000_000, 30_000, checks=True
        )
        export(opts.destination, lab, initial, initial_inputs, 10_000_000, 30_000)
        topup_inputs = [
            inspect_funding(initial),
            coin(os.urandom(32).hex() + ":1", 2_500_000, lab.script),
        ]
        topup = lab.prepare(
            "topup",
            topup_inputs,
            12_000_000,
            490_000,
            checks=True,
            prior=initial,
            mixed=True,
        )
        export(
            opts.destination, lab, topup, topup_inputs, 12_000_000, 490_000, prior=True
        )


if __name__ == "__main__":
    main()
