"""Check each hypothetical witness against the same confirmed, synthetic loan."""

import csv
import hashlib
import json
import os
import subprocess
import time
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory

import wire
from batch_timings import CAPACITY, positions
from node_rules import CLI_PROFILES, check_node
from recovery_matrix import run, verify_portable
from regtest import LoanTests
from test_framework.messages import CTransaction, from_hex
from test_framework.wallet import MiniWallet

PERCENT = (55, 70, 85, 95, 100)
NET = 9_990_000


def expected_outputs(terms, recipients):
    # Independently rebuild the intended satoshi amounts and output order.
    borrower = terms["outcomes"]["repay"][0]["script_pubkey"]
    results = {k: [(NET, borrower)] for k in ("repay", "cancel")}
    seen = {borrower}
    for i in range(1, recipients + 1):
        prefix = f"liquidate-{i:02}-"
        destination = terms["outcomes"][prefix + "100"][0]["script_pubkey"]
        assert destination not in seen
        seen.add(destination)
        for fraction in PERCENT:
            amount = NET * fraction // 100
            outputs = [(amount, destination)]
            if amount < NET:
                outputs.append((NET - amount, borrower))
            results[prefix + str(fraction)] = outputs
    assert set(terms["outcomes"]) == set(results)
    return results


def redeem(hdk, root, approved, label, receipt, expected_tx, client):
    """Deliver just one named payment to a clean recipient process."""
    # This is binary. Do not strip a final whitespace byte from a hash.
    started = time.perf_counter_ns()
    claim = subprocess.check_output(
        [
            hdk,
            "claim",
            "archive.hdk",
            "funding.hex",
            label,
            "--approved",
            "approved.id",
        ],
        cwd=root,
    )
    issue_us = (time.perf_counter_ns() - started) // 1000
    assert claim.startswith(b"HDKC\x01\x01")
    assert (root / "approved.id").read_text().strip() == approved.hex()
    pin = hashlib.sha256(claim).hexdigest()
    with TemporaryDirectory(prefix="hdk-recipient-") as tmp:
        recipient = Path(tmp)
        (recipient / "claim.hdkc").write_bytes(claim)
        (recipient / "funding.hex").write_bytes((root / "funding.hex").read_bytes())
        (recipient / "receipt.json").write_bytes(receipt)
        native, native_us = run(
            hdk,
            "redeem",
            "claim.hdkc",
            "funding.hex",
            "--sha256",
            pin,
            "--receipt",
            "receipt.json",
            cwd=recipient,
        )
        assert native == expected_tx
        portable_us = None
        if client:
            result, portable_us = run(
                "node", client.resolve(strict=True), pin, cwd=recipient
            )
            assert result == expected_tx
    return [len(claim), pin, issue_us, native_us, portable_us]


class MenuSweep(LoanTests):
    def set_test_params(self):
        super().set_test_params()
        # Discard the old branch's spend across a clean restart, so a different
        # witness with the very same txid can be observed on the new branch.
        self.extra_args[0].append("-persistmempool=0")

    def add_options(self, parser):
        parser.add_argument("--report", type=Path, required=True)
        parser.add_argument("--profile", choices=CLI_PROFILES)
        parser.add_argument("--mode", choices=CAPACITY)
        parser.add_argument(
            "--portable", type=Path, help="run a fresh Node client for every outcome"
        )
        parser.add_argument(
            "--small",
            action="store_true",
            help="exercise two destinations instead of the maximum",
        )
        parser.add_argument("--workers", type=int, default=6)
        parser.add_argument(
            "--claims",
            action="store_true",
            help="recover each exit separately from an HDKC file",
        )
        parser.add_argument(
            "--claim-client",
            type=Path,
            help="optional hdk-wasm/scripts/claim.mjs, implies --claims",
        )

    def run_test(self):
        self.node = self.nodes[0]
        assert self.node.getblockchaininfo()["chain"] == "regtest"
        self.hdk = Path(os.environ["HDK_BIN_DIR"]).resolve(strict=True) / "hdk"
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, 110)
        check_node(self.node)
        claims = self.options.claims or self.options.claim_client is not None
        self.total = 0
        with self.options.report.open("x", newline="") as f:
            self.table = csv.writer(f, lineterminator="\n")
            self.table.writerow(
                [
                    "profile",
                    "mode",
                    "recipients",
                    "offer_id",
                    "archive_bytes",
                    "label",
                    "vbytes",
                    "txid",
                    "wtxid",
                    "native_us",
                    "portable_us",
                    *(
                        [
                            "claim_bytes",
                            "claim_sha256",
                            "issue_us",
                            "redeem_us",
                            "claim_client_us",
                        ]
                        if claims
                        else []
                    ),
                ]
            )
            for mode, limit in CAPACITY.items():
                if self.options.mode and mode != self.options.mode:
                    continue
                for profile in CLI_PROFILES:
                    if self.options.profile and profile != self.options.profile:
                        continue
                    with TemporaryDirectory(prefix="hdk-sweep-") as tmp:
                        self.exercise_menu(
                            Path(tmp) / "loan",
                            profile,
                            mode,
                            2 if self.options.small else limit,
                        )
                    f.flush()
        self.log.info(
            "All %d alternatives passed independent node admission checks", self.total
        )

    def exercise_menu(self, root, profile, mode, recipients):
        start = time.monotonic()
        self.command(
            "demo",
            root,
            "--profile",
            profile,
            "--mode",
            mode,
            "--lots",
            "--simulate-all",
            "--recipients",
            str(recipients),
            "--workers",
            str(self.options.workers),
            *self.matrix_source(),
        )
        offer = wire.decode("offer", (root / "offer.hdk").read_bytes())
        approved = wire.offer_id(offer)
        frame = (root / "archive.hdk").read_bytes()
        archive = wire.decode("archive", frame, approved)
        assert offer == archive["offer"] and not (root / "oracle").exists()
        positions(archive["sign"]["borrower"], mode == "stateful")
        positions(archive["accept"]["lender"], mode != "stateless")
        expected = expected_outputs(offer["terms"], recipients)
        args = ["quote", "offer.hdk"]
        if mode != "stateful":
            args += ["--borrower", "stateless"]
        if mode == "stateless":
            args += ["--lender", "stateless"]
        quote = json.loads(run(self.hdk, *args, cwd=root)[0])
        assert len(frame) == quote["archive_bytes"] and quote["fits_wire"]
        sizes = {item["label"]: item["threshold_vbytes"] for item in quote["exits"]}
        assert sizes.keys() == expected.keys()
        self.matrix_fund(root)
        receipts = (root / "simulation.jsonl").read_bytes().splitlines()
        assert len(receipts) == len(expected) == 5 * recipients + 2
        seen = set()
        witnesses = set()
        txids = set()
        branches = {}
        for i, raw_receipt in enumerate(receipts, 1):
            r = wire.load(raw_receipt)
            wire.check_opening(offer, r)
            label = r["label"]
            assert label not in seen
            seen.add(label)
            (root / "receipt.json").write_bytes(raw_receipt)
            raw, native = run(
                self.hdk,
                "settle",
                "archive.hdk",
                "funding.hex",
                "receipt.json",
                cwd=root,
            )
            portable = None
            if self.options.portable:
                began = time.perf_counter_ns()
                verify_portable(
                    self.options.portable, approved, bytes.fromhex(raw.decode()), root
                )
                portable = (time.perf_counter_ns() - began) // 1000
            delivery = []
            if self.options.claims or self.options.claim_client:
                delivery = redeem(
                    self.hdk,
                    root,
                    approved,
                    label,
                    raw_receipt,
                    raw,
                    self.options.claim_client,
                )
            tx = from_hex(CTransaction(), raw.decode())
            assert (
                len(tx.vin) == 1
                and tx.vin[0].prevout.hash == self.current.txid_int
                and tx.vin[0].prevout.n == 0
            )
            assert [(x.nValue, x.scriptPubKey.hex()) for x in tx.vout] == expected[
                label
            ]
            [checked] = self.node.testmempoolaccept([raw.decode()])
            assert checked["allowed"], checked
            assert checked["fees"]["base"] * Decimal(100_000_000) == 10000
            assert checked["vsize"] == sizes[label] == tx.get_vsize()
            assert checked["txid"] == tx.txid_hex and checked["wtxid"] not in witnesses
            witnesses.add(checked["wtxid"])
            txids.add(tx.txid_hex)
            if label in ("repay", "cancel"):
                branches[label] = tx
            self.table.writerow(
                [
                    profile,
                    mode,
                    recipients,
                    approved.hex(),
                    len(frame),
                    label,
                    sizes[label],
                    tx.txid_hex,
                    checked["wtxid"],
                    native,
                    portable,
                    *delivery,
                ]
            )
            self.total += 1
            if i in (1, 10) or i % 50 == 0:
                self.log.info(
                    "%s %s %d/%d witnesses, %.1fs",
                    profile,
                    mode,
                    i,
                    len(expected),
                    time.monotonic() - start,
                )
        assert seen == set(expected) and len(txids) == len(witnesses) - 1
        assert branches["repay"].txid_hex == branches["cancel"].txid_hex
        assert branches["repay"].serialize() != branches["cancel"].serialize()
        # Confirm repayment, disconnect, replace with the same-body cancellation.
        for label in ("repay", "cancel"):
            tx = branches[label]
            self.mine(tx)
            observed = self.identify(root / "archive.hdk", root / "funding.hex", tx)
            assert observed == {"kind": "outcome", "label": label, "oracles": [0]}
            assert (root / "observed-spend.hex").read_text() == tx.serialize().hex()
            if label == "repay":
                removed = self.node.getbestblockhash()
                self.node.invalidateblock(removed)
                self.restart_node(0, extra_args=self.extra_args[0])
                assert self.node.getrawmempool() == []
                assert self.node.gettxout(self.current.txid_hex, 0)
        self.generate(self.wallet, 1)
        self.node.reconsiderblock(removed)
        assert self.node.getblockheader(removed)["confirmations"] == -1
        self.log.info(
            "%s %s %d witnesses accepted, repay changed to cancel at txid %s across reorg, %.1fs",
            profile,
            mode,
            len(seen),
            tx.txid_hex,
            time.monotonic() - start,
        )


if __name__ == "__main__":
    MenuSweep(__file__).main()
