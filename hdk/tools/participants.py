#!/usr/bin/env python3
"""Offline handoff between real HDK processes. Use disposable synthetic data only."""

import argparse
import contextlib
import json
import os
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from subprocess import PIPE, Popen, run
from tempfile import TemporaryDirectory

import wire


def check(ok, why):
    if not ok:
        raise ValueError(why)


def invoke(program, *args, data=b"", reject=False):
    result = run(
        [program, *args], check=False, input=data, capture_output=True, timeout=120
    )
    if reject:
        check(
            result.returncode != 0 and not result.stdout,
            "unexpected successful response",
        )
    else:
        check(
            result.returncode == 0,
            f"{program.name} {args[0]}: {result.stderr.decode()}",
        )
    return result.stdout


def observer(watcher, snapshot, contracts):
    """Return a function that restarts the observer for every tracker operation."""

    def watch(kind, *, reject=False, **fields):
        body = {"contracts": contracts, "update": {"kind": kind, **fields}}
        answer = invoke(
            watcher, snapshot, data=json.dumps(body).encode(), reject=reject
        )
        if not reject:
            return json.loads(answer)

    return watch


def save(path, data):
    with path.open("xb") as output:
        output.write(data)
    return path


def output(value, script):
    return {"value": value, "script_pubkey": script}


def coin(point, value, script):
    return {"outpoint": point, "output": output(value, script)}


@dataclass
class Position:
    root: Path
    approved: Path
    archive: Path
    acks: list
    borrower: Path
    lender: Path
    funding: Path
    event: str
    payouts: dict

    def handoff(self):
        return [
            "--approved",
            self.approved,
            "--archive",
            self.archive,
            "--acks",
            *self.acks,
        ]


class Lab:
    """The driver emulates an application's local approvals and a message courier.

    Each subprocess owns its own test signing material. Only public messages pass
    through this driver. All processes run under the same OS user on a trusted host.
    """

    def __init__(self, binaries, root, profile, *, recipients=0):
        self.root = root
        self.peer = binaries / "hdk-peer"
        self.oracle = binaries / "hdk-oracle"
        self.cli = binaries / "hdk"
        self.profile = wire.profile(profile)
        self.rules = ["--hashcover" if self.profile == "hash-cover" else "--typed"]
        self.service = root / "oracle"
        self.identity = self.start_oracle()
        self.wallet = root / "wallet"
        self.script = invoke(
            self.peer, "wallet-init", self.wallet, *self.rules
        ).decode()
        self.refund = invoke(
            self.peer, "wallet-init", root / "refund", *self.rules
        ).decode()
        self.recipients = {
            f"liquidate-{i:02}": invoke(
                self.peer, "wallet-init", root / f"recipient-{i}", *self.rules
            ).decode()
            for i in range(1, recipients + 1)
        }
        labels = ["repay", "liquidate", "cancel", *self.recipients]
        self.labels = save(root / "labels.json", json.dumps(labels).encode())

    @contextlib.contextmanager
    def signer(self, directory, role, approval, stateless=False, count=3):
        args = [
            self.peer,
            "participate",
            directory,
            role,
            str(count),
            "--approved",
            approval,
        ]
        if stateless:
            args.append("--stateless")
        with Popen(args, stdin=PIPE, stdout=PIPE, stderr=PIPE) as child:
            try:
                line = child.stdout.readline()
                check(bool(line), "signer initialization failed")
                yield wire.load(line), child
            finally:
                if child.poll() is None:
                    child.stdin.close()
                    child.wait(timeout=20)

    @staticmethod
    def exchange(child, request):
        reply, error = child.communicate(request, timeout=120)
        check(child.returncode == 0, "signer process failed: " + error.decode())
        return reply

    def start_oracle(self):
        return wire.load(invoke(self.oracle, "init", self.service))

    def announce(self, event):
        return wire.load(
            invoke(
                self.oracle, "announce", self.service, event, "--labels", self.labels
            )
        )

    def prepare(
        self,
        name,
        inputs,
        locked,
        change,
        *,
        prior=None,
        mixed=False,
        stateless=False,
        checks=False,
        sponsored=False,
        defer=False,
    ):
        root = self.root / name
        root.mkdir()
        event = os.urandom(32).hex()
        announcement = self.announce(event)
        new_lender = invoke(
            self.peer, "wallet-init", root / "destination", *self.rules
        ).decode()
        net = locked - 10_000
        sold = net * 85 // 100
        outputs = {
            "repay": [output(net, self.refund)],
            "cancel": [output(net, self.refund)],
            "liquidate": [output(sold, new_lender), output(net - sold, self.refund)],
        }
        check(not (mixed and stateless), "conflicting signer modes")
        for label, spk in self.recipients.items():
            outputs[label] = [output(sold, spk), output(net - sold, self.refund)]
        terms = {
            "profile": self.profile,
            "event_id": list(bytes.fromhex(event)),
            "oracle": self.identity,
            "source": inputs[0]["outpoint"],
            "locked_sats": locked,
            "exit_fee_sats": 10_000,
            "outcomes": outputs,
            "timeout": None,
        }
        plan = {
            "inputs": inputs,
            "change": [output(change, self.script)] if change else [],
            "fee_sats": 10_000,
        }
        if sponsored:
            check(
                prior and not change,
                "sponsored roll needs a predecessor without wallet change",
            )
            plan["change"] = [output(240, "51024e73")]
            plan["fee_sats"] = 1
        borrower, lender = root / "borrower", root / "lender"
        local_b, local_l = root / "borrower.id", root / "lender.id"
        with (
            self.signer(
                borrower, "borrower", local_b, mixed or stateless, len(outputs)
            ) as (bkeys, b),
            self.signer(lender, "lender", local_l, stateless, len(outputs)) as (
                lkeys,
                l,
            ),
        ):
            proposal = {
                "terms": terms,
                "borrower": bkeys,
                "lender": lkeys,
                "announcement": announcement,
                "funding": plan,
            }
            # Independent applications approve their local terms and keys here.
            # In this simulation both roles have the same trusted local inputs.
            approved = wire.offer_id(proposal)
            for local in [local_b, local_l]:
                save(local, approved.hex().encode())
            offer = wire.encode("offer", proposal)
            frame = save(root / "offer.hdk", offer)
            options = ["--borrower", "stateless"] if mixed or stateless else []
            if stateless:
                options.extend(["--lender", "stateless"])
            quote = json.loads(invoke(self.cli, "quote", frame, *options))
            check(quote["fits_wire"], "backup too large for exchange")
            accepted = self.exchange(l, offer)
            accept = wire.decode("accept", accepted, approved)
            signed = self.exchange(b, offer + accepted)
            sign = wire.decode("sign", signed, approved)
        for directory, expected in [(lender, accepted), (borrower, signed)]:
            check(
                invoke(self.peer, "resend", directory) == expected,
                "restart changed a signed reply",
            )
        archive = wire.encode(
            "archive", {"offer": proposal, "accept": accept, "sign": sign}
        )
        for kind, data in [
            ("offer", offer),
            ("accept", accepted),
            ("sign", signed),
            ("archive", archive),
        ]:
            check(quote[kind + "_bytes"] == len(data), "unexpected " + kind + " size")
        archive_path = save(root / "archive.hdk", archive)
        acks = []
        for directory in [borrower, lender]:
            raw = invoke(self.peer, "backup", directory, data=archive)
            ack = wire.decode("ack", raw, approved)
            check(
                ack["role"] == directory.name
                and bytes(ack["archive_sha256"]) == sha256(archive).digest(),
                "wrong archive acknowledgment",
            )
            check(
                invoke(self.peer, "confirm", directory) == raw,
                "acknowledgment changed on restart",
            )
            acks.append(save(root / (directory.name + ".ack"), raw))
        position = Position(
            root,
            local_b,
            archive_path,
            acks,
            borrower,
            lender,
            root / "funding.hex",
            event,
            outputs,
        )
        request = position.handoff()
        unsigned = invoke(self.peer, "request", *request)
        check(unsigned.startswith(b"psbt\xff"), "missing unsigned PSBT")
        if checks:
            invoke(self.peer, "request", *request[:-1], acks[0], reject=True)
            # Replay delivery after the initial reply was lost.
            check(
                invoke(self.peer, "backup", borrower, data=archive)
                == acks[0].read_bytes(),
                "replayed backup changed",
            )
            wrong = save(root / "other.id", bytes(32).hex().encode())
            invoke(
                self.peer,
                "wallet-sign",
                self.wallet,
                "0",
                "--approved",
                wrong,
                *request[2:],
                reject=True,
            )
        if prior:
            approval = invoke(self.peer, "splice", prior.lender, *request)
            save(position.root / "lender.psbt", approval)
        if defer:
            check(prior is not None, "deferred funding requires a preapproved splice")
            return position
        return self.finish(position, prior, checks=checks)

    def finish(self, position, prior, *, checks=False):
        """Use public handoff files, the borrower's local keys and a wallet.
        This phase never opens the lender's private directory.
        """
        root = position.root
        request = position.handoff()
        offer = wire.decode(
            "archive",
            position.archive.read_bytes(),
            bytes.fromhex(position.approved.read_text()),
        )["offer"]
        inputs = offer["funding"]["inputs"]
        args = []
        if prior:
            psbt = invoke(self.peer, "splice", prior.borrower, *request)
            borrower = save(root / "borrower.psbt", psbt)
            args.extend(
                [
                    "--previous",
                    prior.archive,
                    "--partial",
                    root / "lender.psbt",
                    "--partial",
                    borrower,
                ]
            )
        for index, c in enumerate(inputs):
            if c["output"]["script_pubkey"] == self.script:
                psbt = invoke(
                    self.peer, "wallet-sign", self.wallet, str(index), *request
                )
                path = save(root / f"wallet-{index}.psbt", psbt)
                args.extend(["--partial", path])
        if checks and prior:
            invoke(self.peer, "finalize", *request, *args[:-2], reject=True)
        funding = invoke(self.peer, "finalize", *request, *args)
        save(position.funding, funding)
        invoke(self.cli, "verify", position.archive, position.funding)
        return position

    def check_restarts(self, position):
        # Losing the original signer after key publication burns the session.
        retired = self.root / "retired"
        with self.signer(retired, "lender", position.approved) as (_, signer):
            signer.kill()
            signer.wait(timeout=10)
        invoke(self.peer, "resend", retired, reject=True)
        for directory in [retired, position.lender, position.borrower]:
            invoke(
                self.peer,
                "participate",
                directory,
                "lender",
                "3",
                "--approved",
                position.approved,
                reject=True,
            )
        # Public recovery works after removing both stateless joint keys.
        # The test uses a disposable loan that will never be amended.
        for directory in [position.lender, position.borrower]:
            reply = invoke(self.peer, "resend", directory)
            ack = invoke(self.peer, "confirm", directory)
            (directory / "stateless.seed").unlink()
            check(invoke(self.peer, "resend", directory) == reply, "resend needed key")
            check(invoke(self.peer, "confirm", directory) == ack, "confirm needed key")
            invoke(
                self.peer,
                "backup",
                directory,
                data=position.archive.read_bytes()[:-1],
                reject=True,
            )
            check(
                invoke(self.peer, "confirm", directory) == ack,
                "bad retry damaged backup",
            )
        # A damaged cached reply cannot be silently re-signed. The separate
        # verified archive still suffices for the agreed exit.
        cached = position.lender / "accept.hdk"
        cached.write_bytes(cached.read_bytes()[:-1])
        invoke(self.peer, "resend", position.lender, reject=True)
        invoke(self.peer, "confirm", position.lender, reject=True)
        missing = position.borrower / "archive.hdk"
        saved = missing.read_bytes()
        missing.unlink()
        invoke(self.peer, "confirm", position.borrower, reject=True)
        invoke(self.peer, "backup", position.borrower, data=saved)
        check(missing.read_bytes() == saved, "lost backup not restored")

    def decide(self, position, label):
        receipt = invoke(
            self.oracle, "decide", self.service, position.event, "--label", label
        )
        check(
            receipt
            == invoke(
                self.oracle, "decide", self.service, position.event, "--label", label
            ),
            "changed oracle retry",
        )
        other = "cancel" if label != "cancel" else "repay"
        invoke(
            self.oracle,
            "decide",
            self.service,
            position.event,
            "--label",
            other,
            reject=True,
        )
        wire.check_opening(
            wire.decode(
                "archive",
                position.archive.read_bytes(),
                bytes.fromhex(position.approved.read_text()),
            )["offer"],
            wire.load(receipt),
        )
        return receipt

    def settle(self, position, which, label, confirmed=None):
        receipt = self.decide(position, label)
        # Give the disconnected claimant only its own archive, the chain tx and the receipt.
        with TemporaryDirectory() as temp:
            root = Path(temp)
            return invoke(
                self.cli,
                "settle",
                save(root / "archive.hdk", (which / "archive.hdk").read_bytes()),
                save(
                    root / "funding.hex",
                    confirmed
                    if confirmed is not None
                    else position.funding.read_bytes(),
                ),
                save(root / "receipt.json", receipt),
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path)
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument(
        "--hashcover",
        dest="profile",
        action="store_const",
        const="hash-cover",
        help="use HashCover (default)",
    )
    profiles.add_argument(
        "--typed",
        dest="profile",
        action="store_const",
        const="typed",
        help="use Typed for legacy SHRINCSnet tests only",
    )
    parser.set_defaults(profile="hash-cover")
    parser.add_argument("--mixed", action="store_true")
    parser.add_argument("--liquidate", action="store_true")
    parser.add_argument(
        "--check-restarts",
        action="store_true",
        help="interrupt a signer and retire both amendment keys in the disposable demo",
    )
    args = parser.parse_args()
    with TemporaryDirectory() as root:
        lab = Lab(args.binaries.resolve(), Path(root), args.profile)
        source = coin(os.urandom(32).hex() + ":1", 10_500_000, lab.script)
        loan = lab.prepare(
            "loan", [source], 10_000_000, 490_000, mixed=args.mixed, checks=True
        )
        if args.check_restarts:
            lab.check_restarts(loan)
        side = loan.lender if args.liquidate else loan.borrower
        label = "liquidate" if args.liquidate else "repay"
        raw = lab.settle(loan, side, label)
        print(
            json.dumps(
                {
                    "profile": lab.profile,
                    "outcome": label,
                    "archive_bytes": loan.archive.stat().st_size,
                    "raw_exit_bytes": len(bytes.fromhex(raw.decode())),
                    "payouts_sats": [o["value"] for o in loan.payouts[label]],
                }
            )
        )


if __name__ == "__main__":
    main()
