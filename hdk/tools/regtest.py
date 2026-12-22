"""Mine new Rust HDK transactions on a disposable regtest only."""

import json
import os
import subprocess
import tempfile
from decimal import Decimal
from pathlib import Path

import branches
import wire
from node_rules import CLI_PROFILES, PROFILES, activation_args, check_node
from participants import Lab, coin, invoke, output, save
from test_framework.messages import CTransaction, from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet


def cargo(*args):
    return subprocess.check_output(["cargo", *args], text=True)


class LoanTests(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-networkactive=0",
                "-acceptnonstdtxn=0",
                *activation_args(),
            ]
        ]

    def add_options(self, parser):
        parser.add_argument(
            "--p521-payout", action="store_true",
            help="also spend a repayment via the Hashstone node's P-521 test wallet",
        )
        parser.add_argument(
            "--branches",
            action="store_true",
            help="replay two competing preapproved updates and settlements",
        )
        parser.add_argument(
            "--review-splice",
            type=Path,
            help="review both offline choices in hdk-wasm/scripts/preapproval.mjs",
        )
        parser.add_argument(
            "--matrix",
            action="store_true",
            help="mine an entire recovery matrix on a private chain",
        )
        parser.add_argument(
            "--sample", action="store_true", help="one case per matrix configuration"
        )
        parser.add_argument(
            "--portable", type=Path, help="also settle via hdk-wasm/scripts/settle.mjs"
        )
        parser.add_argument(
            "--workers", type=int, default=1, help="matrix exit signer worker limit"
        )
        parser.add_argument(
            "--resume",
            action="store_true",
            help="continue the matrix CSV on a fresh chain",
        )
        parser.add_argument(
            "--recovery-drill",
            action="store_true",
            help="verify full and fragmented backups for each --renewals generation",
        )
        parser.add_argument(
            "--renewals",
            type=int,
            help="run repeated loan updates instead of the scenario suite",
        )
        parser.add_argument(
            "--report", type=Path, help="CSV file for repeated loans or recovery matrix"
        )
        parser.add_argument(
            "--repetitions",
            type=int,
            default=1,
            help="rounds of six repeated-loan scenarios",
        )

    def run_test(self):
        if self.options.recovery_drill and (
            self.options.renewals is None
            or self.options.matrix
            or self.options.branches
        ):
            raise ValueError("use --recovery-drill only with --renewals")
        if "HDK_BIN_DIR" in os.environ:
            binaries = Path(os.environ["HDK_BIN_DIR"]).resolve(strict=True)
        else:
            cargo(
                "build",
                "--locked",
                "--offline",
                "--bins",
                "--example",
                "splice",
                "--example",
                "watch",
            )
            target = json.loads(
                cargo("metadata", "--no-deps", "--format-version=1", "--offline")
            )["target_directory"]
            binaries = Path(target) / "debug"
        self.hdk = binaries / "hdk"
        self.node = self.nodes[0]
        assert self.node.getblockchaininfo()["chain"] == "regtest"
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, 110)
        check_node(self.node)
        if self.options.p521_payout:
            import p521_payout

            with tempfile.TemporaryDirectory() as scratch:
                p521_payout.exercise(self, Path(scratch))
        if self.options.branches:
            assert not self.options.matrix and self.options.renewals is None
            for profile in PROFILES:
                with tempfile.TemporaryDirectory() as scratch:
                    self.offline_choices(Path(scratch), profile)
            return
        if self.options.matrix:
            import recovery_matrix

            assert self.options.report and self.options.renewals is None
            assert self.options.repetitions >= 1 and self.options.workers >= 1
            recovery_matrix.run_matrix(
                self.hdk,
                self.options.report,
                self.hdk,
                self.hdk,
                self.options.repetitions,
                self.options.sample,
                self.options.resume,
                chain=self,
                client=self.options.portable,
                workers=self.options.workers,
            )
            return
        if self.options.renewals is not None:
            import renewals

            renewals.exercise(self)
            return
        for profile in CLI_PROFILES:
            for event in ["enum", "numeric"]:
                self.market(binaries / "examples/splice", profile, event)
        for profile in PROFILES:
            with tempfile.TemporaryDirectory() as scratch:
                self.offline_choices(Path(scratch), profile)
            with tempfile.TemporaryDirectory() as scratch:
                self.mutual_close(Path(scratch), profile)
            for top_up in (False, True):
                with tempfile.TemporaryDirectory() as scratch:
                    self.sponsored_rollover(Path(scratch), profile, top_up)
            for label in ["repay", "liquidate"]:
                with tempfile.TemporaryDirectory() as scratch:
                    self.independent_parties(Path(scratch), profile, label)
        cases = [
            (CLI_PROFILES[0], "stateful", "repay", []),
            ("hashcover", "stateful", "liquidate-10", []),
            (CLI_PROFILES[0], "mixed", "liquidate-02", ["--rollover"]),
            ("hashcover", "stateful", "liquidate-07-85", ["--lots", "--rollover"]),
            (CLI_PROFILES[0], "stateful", "liquidate-09-100", ["--lots"]),
            ("hashcover", "stateless", "cancel", []),
            (CLI_PROFILES[0], "stateful", "timeout", []),
            ("hashcover", "stateful", "repay", ["--top-up"]),
        ]
        if os.getenv("HDK_SCALE") == "1":
            for recipients, mode in [
                (204, "stateful"),
                (62, "mixed"),
                (35, "stateless"),
            ]:
                for profile in CLI_PROFILES:
                    cases.append(
                        (
                            profile,
                            mode,
                            f"liquidate-{recipients}-85",
                            ["--lots", "--recipients", str(recipients)],
                        )
                    )
                # The next whole recipient adds five exits. Require preflight
                # to catch either the tree depth or transport size limit.
                with tempfile.TemporaryDirectory() as tmp:
                    directory = Path(tmp) / "oversized"
                    trial = subprocess.run(
                        [
                            self.hdk,
                            "demo",
                            directory,
                            "--lots",
                            "--mode",
                            mode,
                            "--recipients",
                            str(recipients + 1),
                        ],
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=180,
                    )
                    reason = (
                        "too many exits"
                        if mode == "stateful"
                        else "exceeds the HDK v1 frame limit"
                    )
                    assert (
                        trial.returncode != 0
                        and reason in trial.stderr
                        and not directory.exists()
                    ), trial.stderr
                    self.log.info(
                        "Rejected %d recipients (%s) before signing: %s",
                        recipients + 1,
                        mode,
                        trial.stderr.strip(),
                    )
        for profile, mode, outcome, extra in cases:
            with tempfile.TemporaryDirectory() as root:
                self.exercise(Path(root), profile, mode, outcome, extra)
        self.log.info(
            "Mined %d demo scenarios and %d profile suites (markets, splices, sponsored updates and mutual closes).",
            len(cases),
            len(PROFILES),
        )

    def identify(self, archive, funding, spend, successor=None):
        observed = funding.parent / "observed-spend.hex"
        observed.write_text(
            self.node.getrawtransaction(
                spend.txid_hex, False, self.node.getbestblockhash()
            )
        )
        rest = ["--successor", successor] if successor else []
        return json.loads(self.command("identify", archive, funding, observed, *rest))

    def review_handoff(self, opened, p, observed, inputs):
        approved = p.approved.read_text().strip()
        request = {
            "previousArchive": opened.archive.read_bytes().hex(),
            "previousId": opened.approved.read_text().strip(),
            "previousFunding": observed,
            "nextArchive": p.archive.read_bytes().hex(),
            "nextId": approved,
            "backupAcks": [ack.read_bytes().hex() for ack in p.acks],
            "psbt": (p.root / "lender.psbt").read_bytes().hex(),
        }
        review = json.loads(
            subprocess.check_output(
                ["node", self.options.review_splice],
                input=json.dumps(request).encode(),
                timeout=60,
            )
        )
        assert review["approvedOfferId"] == approved
        for actual, expected in zip(review["inputs"], inputs, strict=True):
            assert actual["outpoint"]["outpoint"] == expected["outpoint"]
            assert actual["scriptPubkeyHex"] == expected["output"]["script_pubkey"]
            assert int(actual["valueSats"]) == expected["output"]["value"]
        return review

    def offline_choices(self, root, profile):
        lab = Lab(self.hdk.parent, root, profile)

        def source(sats):
            created = self.wallet.send_to(
                from_node=self.node, scriptPubKey=bytes.fromhex(lab.script), amount=sats
            )
            return coin(f"{created['txid']}:{created['sent_vout']}", sats, lab.script)

        first, reserve = source(10_010_000), source(2_500_000)
        self.generate(self.wallet, 1)
        opened = lab.prepare("open", [first], 10_000_000, 0)
        lock = from_hex(CTransaction(), opened.funding.read_text())
        self.mine(lock)
        current = coin(
            f"{lock.txid_hex}:0", 10_000_000, lock.vout[0].scriptPubKey.hex()
        )

        # The lender prepares two different successor loans on the same two
        # inputs. Each has its own signed exits, backups and old lender approval.
        offers = [
            lab.prepare(
                f"option-{amount}",
                [current, reserve],
                10_000_000 + amount,
                2_490_000 - amount,
                prior=opened,
                defer=True,
            )
            for amount in [1_000_000, 2_000_000]
        ]
        assert len({p.event for p in [opened, *offers]}) == 3
        for p in [opened, *offers]:
            p.lender.rename(p.root / "unavailable")
        for p in offers:
            assert not p.funding.exists()
            assert not (p.root / "borrower.psbt").exists()
            assert not (p.root / "wallet-1.psbt").exists()
        reviews = {}
        if self.options.review_splice:
            # Supply only public handoff data, the local approvals and the coin
            # observed on the node. The verifier receives no wallet directories.
            observed = self.node.getrawtransaction(
                lock.txid_hex, False, self.node.getbestblockhash()
            )
            for p, delta in zip(offers, [1_000_000, 2_000_000], strict=True):
                review = self.review_handoff(opened, p, observed, [current, reserve])
                assert review["predecessorInput"] == 0
                assert int(review["collateralDeltaSats"]) == delta
                assert int(review["feeSats"]) == 10_000
                assert len(review["change"]) == 1
                change = review["change"][0]
                assert int(change["valueSats"]) == 2_490_000 - delta
                assert change["scriptPubkeyHex"] == lab.script
                reviews[p.root] = review
        chosen, alternate = offers if profile == "typed" else offers[::-1]
        lab.finish(chosen, opened, checks=True)
        # Substitute only the approval for the other amount, keeping both
        # otherwise valid borrower and external wallet signatures present.
        invoke(
            lab.peer,
            "finalize",
            *chosen.handoff(),
            "--previous",
            opened.archive,
            "--partial",
            alternate.root / "lender.psbt",
            "--partial",
            chosen.root / "borrower.psbt",
            "--partial",
            chosen.root / "wallet-1.psbt",
            reject=True,
        )
        spend = from_hex(CTransaction(), chosen.funding.read_text())
        assert spend.vin[0].prevout.hash == lock.txid_int
        locked = 11_000_000 if profile == "typed" else 12_000_000
        assert [o.nValue for o in spend.vout] == [locked, 12_490_000 - locked]
        self.mine(spend)
        assert (
            self.identify(opened.archive, opened.funding, spend, chosen.archive)["kind"]
            == "splice"
        )
        block = self.node.getbestblockhash()
        observed = self.node.getrawtransaction(spend.txid_hex, False, block).encode()
        # Only in the lab, assemble the other option after confirming the
        # selected one, to prove both preapprovals compete for the same coin.
        lab.finish(alternate, opened)
        if reviews:
            for p in offers:
                tx = from_hex(CTransaction(), p.funding.read_text())
                review = reviews[p.root]
                assert review["fundingTxid"] == tx.txid_hex
                assert (
                    tx.get_weight() <= review["estimatedWeight"] <= tx.get_weight() + 1
                )
                assert review["estimatedVbytes"] == (review["estimatedWeight"] + 3) // 4
            self.log.info(
                "%s portable handoff: both lender approvals verified before borrower signing. Both txids and weight bounds matched.",
                profile,
            )
        [stale] = self.node.testmempoolaccept([alternate.funding.read_text()])
        assert not stale["allowed"] and "missing" in stale["reject-reason"], stale
        payoff = from_hex(
            CTransaction(),
            lab.settle(chosen, chosen.borrower, "repay", observed).decode(),
        )
        self.mine(payoff)
        assert (
            payoff.vout[0].nValue == locked - 10_000
            and payoff.vout[0].scriptPubKey.hex() == lab.refund
        )
        self.log.info(
            "%s lender offline: chose %d sats from two preapproved successors, %d vB, alternative rejected, repaid %d sats",
            profile,
            locked,
            spend.get_vsize(),
            payoff.vout[0].nValue,
        )

        if self.options.branches:
            branches.check_fork(self, lab, opened, chosen, alternate, payoff)

    def mutual_close(self, root, profile):
        lab = Lab(self.hdk.parent, root, profile)
        source = self.wallet.send_to(
            from_node=self.node,
            scriptPubKey=bytes.fromhex(lab.script),
            amount=10_010_000,
        )
        first = coin(f"{source['txid']}:{source['sent_vout']}", 10_010_000, lab.script)
        self.generate(self.wallet, 1)
        loan = lab.prepare("initial", [first], 10_000_000, 0)
        lock = from_hex(CTransaction(), loan.funding.read_text())
        self.mine(lock)
        # Both participants agree on a split outside the original oracle menu.
        lender = loan.payouts["liquidate"][0]["script_pubkey"]
        outputs = [output(6_000_000, lab.refund), output(3_990_000, lender)]
        assert outputs not in loan.payouts.values()

        def proposed(filename, payments, fee):
            return save(
                root / filename,
                json.dumps({"outputs": payments, "fee_sats": fee}).encode(),
            )

        terms = proposed("payout.json", outputs, 10_000)
        wrong = proposed("fee.json", outputs, 10_001)
        switched = proposed("changed.json", outputs[::-1], 10_000)
        invoke(lab.peer, "close-draft", loan.borrower, wrong, reject=True)
        replies = []
        for party in [loan.borrower, loan.lender]:
            raw = invoke(lab.peer, "close-draft", party, terms)
            unsigned = from_hex(CTransaction(), raw.decode())
            assert (
                len(unsigned.vin) == 1
                and unsigned.vin[0].prevout.hash == lock.txid_int
                and unsigned.vin[0].prevout.n == 0
            )
            assert [
                output(o.nValue, o.scriptPubKey.hex()) for o in unsigned.vout
            ] == outputs
            approval = ["--approved", unsigned.txid_hex]
            invoke(lab.peer, "close-sign", party, switched, *approval, reject=True)
            reply = invoke(lab.peer, "close-sign", party, terms, *approval)
            replies.append(save(root / f"{party.name}.sig", reply))
        args = [lab.peer, "close-finalize", loan.borrower, terms]
        invoke(*args, replies[0], replies[0], reject=True)
        invoke(*args, *replies[::-1], reject=True)
        signed = from_hex(CTransaction(), invoke(*args, *replies).decode())
        assert signed.txid_hex == unsigned.txid_hex
        assert len(signed.wit.vtxinwit[0].scriptWitness.stack) == 4
        self.mine(signed)
        assert self.node.gettxout(lock.txid_hex, 0) is None
        assert not list((lab.service / "decisions").glob("*.json"))
        branches.check_unknown_spend(self, lab, loan, signed, self.node.getblockcount())
        self.log.info(
            "%s mutual close: %d vB, 6000000 / 3990000 sats, no oracle decision",
            profile,
            signed.get_vsize(),
        )

    def sponsored_rollover(self, root, profile, top_up):
        lab = Lab(self.hdk.parent, root, profile)
        sponsor = root / "sponsor"
        script = invoke(lab.peer, "wallet-init", sponsor, *lab.rules).decode()
        assert script != lab.script

        def source(spk, sats):
            tx = self.wallet.send_to(
                from_node=self.node, scriptPubKey=bytes.fromhex(spk), amount=sats
            )
            return coin(f"{tx['txid']}:{tx['sent_vout']}", sats, spk)

        # Exercise two distinct source transactions and two outputs of one
        # transaction. In the latter case only one --previous is necessary.
        same_source = top_up and profile == "hash-cover"
        amount = 2_000_241 if top_up else 0
        initial_change = amount if same_source else 0
        wallet = source(lab.script, 10_010_000 + initial_change)
        extra = source(script, 200_000)
        reserve = source(lab.script, amount) if top_up and not same_source else None
        self.generate(self.wallet, 1)
        wallet_block = self.node.getbestblockhash()
        current = lab.prepare("initial", [wallet], 10_000_000, initial_change)
        lock = from_hex(CTransaction(), current.funding.read_text())
        self.mine(lock)
        previous = self.node.getrawtransaction(
            lock.txid_hex, False, self.node.getbestblockhash()
        )
        locked = coin(f"{lock.txid_hex}:0", 10_000_000, lock.vout[0].scriptPubKey.hex())
        sources = [save(sponsor / "confirmed.hex", previous.encode())]
        inputs = [locked]
        if same_source:
            inputs.insert(0, coin(f"{lock.txid_hex}:1", amount, lab.script))
        elif reserve:
            inputs.append(reserve)
            reserve_raw = self.node.getrawtransaction(
                reserve["outpoint"].split(":")[0], False, wallet_block
            )
            sources.insert(0, save(sponsor / "reserve.hex", reserve_raw.encode()))
        renewed = 9_999_759 + amount
        replacement = lab.prepare(
            "renewal",
            inputs,
            renewed,
            0,
            prior=current,
            sponsored=True,
            checks=True,
            defer=True,
        )
        for state in [current, replacement]:
            state.lender.rename(state.root / "unavailable")
        if self.options.review_splice:
            review = self.review_handoff(current, replacement, previous, inputs)
            assert int(review["feeSats"]) == 1
            assert int(review["collateralDeltaSats"]) == renewed - 10_000_000
            assert review["change"] == [
                {"index": 1, "valueSats": "240", "scriptPubkeyHex": "51024e73"}
            ]
        lab.finish(replacement, current, checks=True)
        raw = replacement.funding.read_text()
        parent = from_hex(CTransaction(), raw)
        if self.options.review_splice:
            assert review["fundingTxid"] == parent.txid_hex
            assert (
                parent.get_weight()
                <= review["estimatedWeight"]
                <= parent.get_weight() + 1
            )
        assert [o.nValue for o in parent.vout] == [renewed, 240]
        assert parent.vout[1].scriptPubKey.hex() == "51024e73"
        [alone] = self.node.testmempoolaccept([raw])
        assert not alone["allowed"] and "fee" in alone["reject-reason"], alone
        # Public-only handoff from the parties to a fee sponsor. Require its own
        # local approval of the witnessed parent and an explicit budget.
        args = [
            sponsor,
            *(arg for path in sources for arg in ("--previous", path)),
            "--parent",
            save(sponsor / "roll.hex", raw.encode()),
            "--coin",
            save(sponsor / "coin.json", json.dumps(extra).encode()),
            "--sat-per-kvb",
            "5000",
            "--approved",
            self.node.decoderawtransaction(raw)["hash"],
        ]
        # The sponsor requires the exact set of source transactions.
        unused = self.node.getrawtransaction(
            extra["outpoint"].split(":")[0], False, wallet_block
        )
        unrelated = save(sponsor / "unused.hex", unused.encode())
        for additional in (sources[0], unrelated):
            invoke(
                lab.peer,
                "sponsor",
                *args,
                "--previous",
                additional,
                "--cap",
                "40000",
                reject=True,
            )
        if len(sources) > 1:
            invoke(
                lab.peer, "sponsor", sponsor, *args[3:], "--cap", "40000", reject=True
            )
        invoke(lab.peer, "sponsor", *args, "--cap", "1", reject=True)
        invoke(
            lab.peer, "sponsor", *args[:-1], "00" * 32, "--cap", "40000", reject=True
        )
        sponsored = json.loads(invoke(lab.peer, "sponsor", *args, "--cap", "40000"))
        child = from_hex(CTransaction(), sponsored["child_hex"])
        metrics = sponsored["metrics"]
        assert (
            child.vin[0].prevout.hash == parent.txid_int and child.vin[0].prevout.n == 1
        )
        assert len(child.vout) == 1 and child.vout[0].scriptPubKey.hex() == script
        fee = 200_000 + 240 - child.vout[0].nValue
        total = parent.get_vsize() + child.get_vsize()
        assert fee == metrics["child_fee_sats"] and fee + 1 == 5 * total
        result = self.node.submitpackage([raw, sponsored["child_hex"]])
        assert result["package_msg"] == "success", result
        self.generate(self.wallet, 1)
        block = self.node.getbestblockhash()
        assert {parent.txid_hex, child.txid_hex}.issubset(
            self.node.getblock(block)["tx"]
        )
        assert self.node.gettxout(parent.txid_hex, 1) is None
        assert (
            self.node.gettxout(parent.txid_hex, 0)["value"] * Decimal(100_000_000)
            == renewed
        )
        assert (
            self.identify(
                current.archive, current.funding, parent, replacement.archive
            )["kind"]
            == "splice"
        )
        confirmed = self.node.getrawtransaction(parent.txid_hex, False, block)
        assert confirmed == raw
        exit_tx = from_hex(
            CTransaction(),
            lab.settle(
                replacement, replacement.borrower, "repay", confirmed.encode()
            ).decode(),
        )
        assert [o.nValue for o in exit_tx.vout] == [renewed - 10_000]
        self.mine(exit_tx)
        assert (
            self.identify(replacement.archive, replacement.funding, exit_tx)["label"]
            == "repay"
        )
        self.log.info(
            "%s no-change %s with lender offline: %d vB parent (1 sat) rejected alone, %d vB child (%d sat), mined together at 5 sat/vB, recovered repayment %d sats",
            profile,
            "top-up" if top_up else "renewal",
            parent.get_vsize(),
            child.get_vsize(),
            fee,
            exit_tx.vout[0].nValue,
        )

    def independent_parties(self, root, profile, label):
        lab = Lab(self.hdk.parent, root, profile)

        def source(sats):
            c = self.wallet.send_to(
                from_node=self.node, scriptPubKey=bytes.fromhex(lab.script), amount=sats
            )
            return coin(f"{c['txid']}:{c['sent_vout']}", sats, lab.script)

        first = source(10_500_000)
        topup = source(2_500_000)
        self.generate(self.wallet, 1)
        current = lab.prepare("initial", [first], 10_000_000, 490_000, checks=True)
        original = from_hex(CTransaction(), current.funding.read_text())
        self.mine(original)
        locked = coin(
            f"{original.txid_hex}:0", 10_000_000, original.vout[0].scriptPubKey.hex()
        )
        next_loan = lab.prepare(
            "successor",
            [locked, topup],
            12_000_000,
            490_000,
            prior=current,
            mixed=label == "liquidate",
            checks=True,
        )
        assert (
            current.payouts["liquidate"][0]["script_pubkey"]
            != next_loan.payouts["liquidate"][0]["script_pubkey"]
        )
        successor = from_hex(CTransaction(), next_loan.funding.read_text())
        assert successor.vin[0].prevout.hash == original.txid_int
        assert [o.nValue for o in successor.vout] == [12_000_000, 490_000]
        self.mine(successor)
        splice = self.identify(
            current.archive, current.funding, successor, next_loan.archive
        )
        assert splice["kind"] == "splice" and splice["input"] == 0
        assert (
            bytes(splice["successor"]).hex() == next_loan.approved.read_text().strip()
        )
        assert self.node.gettxout(original.txid_hex, 0) is None
        observed = self.node.getrawtransaction(
            successor.txid_hex, False, self.node.getbestblockhash()
        )
        claimant = next_loan.borrower if label == "repay" else next_loan.lender
        raw = lab.settle(next_loan, claimant, label, observed.encode())
        exit_tx = from_hex(CTransaction(), raw.decode())
        assert exit_tx.vin[0].prevout.hash == successor.txid_int
        assert [
            {"value": o.nValue, "script_pubkey": o.scriptPubKey.hex()}
            for o in exit_tx.vout
        ] == next_loan.payouts[label]
        self.mine(exit_tx)
        assert self.identify(next_loan.archive, next_loan.funding, exit_tx) == {
            "kind": "outcome",
            "label": label,
            "oracles": [0],
        }
        assert self.node.gettxout(successor.txid_hex, 0) is None
        self.log.info(
            "%s %s: independent signers and oracle, both archives acknowledged, rotated lender, mined lock/top-up/exit %s vB, payouts %s",
            profile,
            label,
            [tx.get_vsize() for tx in (original, successor, exit_tx)],
            [o.nValue for o in exit_tx.vout],
        )

    def market(self, example, profile, event):
        with tempfile.TemporaryDirectory() as root:
            self.market_session(example, profile, event, Path(root) / "loan")

    def market_session(self, example, profile, event, folder):
        args = [example, "--node", "--save", folder]
        args.append(f"--{profile}")
        if event == "enum":
            args.append("--enum")
        with subprocess.Popen(
            args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        ) as process:
            script = bytes.fromhex(process.stdout.readline().strip())
            assert len(script) == 34 and script[:2] == bytes([0x52, 32])
            coins = []
            for amount in (10_500_000, 3_000_000):
                c = self.wallet.send_to(
                    from_node=self.node, scriptPubKey=script, amount=amount
                )
                coins.append(f"{c['txid']}:{c['sent_vout']}")
            self.generate(self.wallet, 1)
            raw, _ = process.communicate(json.dumps(coins) + "\n", timeout=120)
            assert process.returncode == 0
        lock, add, withdraw, exit_tx = [
            from_hex(CTransaction(), s) for s in json.loads(raw)
        ]
        assert add.vin[1].prevout.hash == lock.txid_int
        assert withdraw.vin[0].prevout.hash == add.txid_int
        assert exit_tx.vin[0].prevout.hash == withdraw.txid_int
        for tx, amounts in [
            (lock, [10_000_000, 490_000]),
            (add, [12_000_000, 990_000]),
            (withdraw, [10_490_000, 1_500_000]),
        ]:
            assert [o.nValue for o in tx.vout] == amounts
            assert tx.vout[1].scriptPubKey == script
            self.mine(tx)
        confirmed = self.node.getrawtransaction(
            withdraw.txid_hex, False, self.node.getbestblockhash()
        )
        (folder / "confirmed.hex").write_text(confirmed)
        restored = self.command(
            "settle",
            folder / "archive.hdk",
            folder / "confirmed.hex",
            folder / "receipt.json",
        )
        assert restored == exit_tx.serialize().hex()
        assert exit_tx.vout[0].nValue == 10_480_000
        assert (exit_tx.vout[0].scriptPubKey == script) == (event == "enum")
        # Remove one required digit from a counted vote. One full vote remains.
        partial = from_hex(CTransaction(), exit_tx.serialize().hex())
        stack = partial.wit.vtxinwit[0].scriptWitness.stack
        assert len(stack[2]) == 32
        stack[2] = b""
        [reject] = self.node.testmempoolaccept([partial.serialize().hex()])
        assert not reject["allowed"] and "VERIFY" in str(reject), reject
        self.mine(exit_tx)
        result = self.identify(
            folder / "archive.hdk", folder / "confirmed.hex", exit_tx
        )
        assert result["oracles"] == [0, 2]
        if event == "numeric":
            assert result["kind"] == "numeric"
            assert result["first"] == 19_968 and result["last"] == 19_999
        else:
            assert result["kind"] == "outcome" and result["label"] == "repay"
        self.log.info(
            "%s %s 2-of-3: incomplete vote rejected, mined lock/add/withdraw/exit %s vB",
            profile,
            event,
            [tx.get_vsize() for tx in (lock, add, withdraw, exit_tx)],
        )

    def command(self, *args):
        return subprocess.check_output([self.hdk, *args], text=True).strip()

    def mine(self, tx):
        raw = tx.serialize().hex()
        [result] = self.node.testmempoolaccept([raw])
        assert result["allowed"], result
        assert self.node.sendrawtransaction(raw) == tx.txid_hex
        self.generate(self.wallet, 1)
        block = self.node.getblock(self.node.getbestblockhash())
        assert tx.txid_hex in block["tx"]
        for i, expected in enumerate(tx.vout):
            confirmed = self.node.gettxout(tx.txid_hex, i)
            assert confirmed["value"] * Decimal(100_000_000) == expected.nValue
            assert confirmed["scriptPubKey"]["hex"] == expected.scriptPubKey.hex()

    def matrix_source(self):
        first = self.wallet.send_to(
            from_node=self.node,
            scriptPubKey=self.wallet.get_output_script(),
            amount=10_010_000,
        )
        self.generate(self.wallet, 1)
        self.deadline = self.node.getblockcount() + 4
        return [
            "--height",
            str(self.deadline),
            "--source",
            f"{first['txid']}:{first['sent_vout']}",
        ]

    def matrix_fund(self, root):
        path = root / "funding.hex"
        lock = from_hex(CTransaction(), path.read_text())
        unsigned = lock.txid_hex
        self.wallet.sign_tx(lock)
        assert lock.txid_hex == unsigned
        self.mine(lock)
        observed = self.node.getrawtransaction(
            lock.txid_hex, False, self.node.getbestblockhash()
        )
        assert observed == lock.serialize().hex()
        path.write_text(observed)
        self.current = lock

    def matrix_spend(self, root, raw, outputs, label, vbytes):
        tx = from_hex(CTransaction(), raw)
        assert tx.get_vsize() == vbytes and len(tx.vin) == 1
        assert (
            tx.vin[0].prevout.hash == self.current.txid_int and tx.vin[0].prevout.n == 0
        )
        assert [output(o.nValue, o.scriptPubKey.hex()) for o in tx.vout] == outputs
        if label == "timeout":
            self.mature_timeout(raw, self.deadline)
        self.mine(tx)
        assert self.node.gettxout(self.current.txid_hex, 0) is None
        observed = self.identify(root / "archive.hdk", root / "funding.hex", tx)
        if label == "timeout":
            assert observed == {"kind": "timeout", "height": self.deadline}
        else:
            assert observed == {"kind": "outcome", "label": label, "oracles": [0]}
        assert (root / "observed-spend.hex").read_text() == raw
        self.log.info(
            "Confirmed %s -> %s, %s (%d vB)",
            self.current.txid_hex,
            tx.txid_hex,
            label,
            vbytes,
        )

    def mature_timeout(self, raw, deadline):
        [early] = self.node.testmempoolaccept([raw])
        assert not early["allowed"] and early["reject-reason"] == "non-final"
        self.generate(self.wallet, deadline - self.node.getblockcount())

    def exercise(self, root, profile, mode, outcome, extra):
        coin = self.wallet.send_to(
            from_node=self.node,
            scriptPubKey=self.wallet.get_output_script(),
            amount=10_010_000,
        )
        topup = "--top-up" in extra
        if topup:
            reserve = self.wallet.send_to(
                from_node=self.node,
                scriptPubKey=self.wallet.get_output_script(),
                amount=2_000_000,
            )
            extra = [
                *extra,
                "--reserve",
                f"{reserve['txid']}:{reserve['sent_vout']}",
                "--reserve-script",
                self.wallet.get_output_script().hex(),
            ]
        self.generate(self.wallet, 1)
        deadline = self.node.getblockcount() + 4
        folder = root / "loan"
        self.command(
            "demo",
            folder,
            "--profile",
            profile,
            "--mode",
            mode,
            "--outcome",
            outcome,
            "--height",
            str(deadline),
            "--source",
            f"{coin['txid']}:{coin['sent_vout']}",
            *extra,
        )
        if "--recipients" in extra:
            recipients = int(extra[extra.index("--recipients") + 1])
            archive_bytes = (folder / "archive.hdk").read_bytes()
            offer_frame = (folder / "offer.hdk").read_bytes()
            offer = wire.decode("offer", offer_frame, offer_frame[10:42])
            agreement = wire.decode("archive", archive_bytes, wire.offer_id(offer))
            assert agreement["offer"] == offer
            assert (
                len(agreement["sign"]["borrower"])
                == len(agreement["accept"]["lender"])
                == 5 * recipients + 2
            )
            scripts = set()
            for i in range(1, recipients + 1):
                choices = [
                    offer["terms"]["outcomes"][f"liquidate-{i:02}-{p}"]
                    for p in (55, 70, 85, 95, 100)
                ]
                assert len({option[0]["script_pubkey"] for option in choices}) == 1
                scripts.add(choices[0][0]["script_pubkey"])
            assert len(scripts) == recipients
            args = ["quote", folder / "offer.hdk"]
            if mode != "stateful":
                args.extend(["--borrower", "stateless"])
            if mode == "stateless":
                args.extend(["--lender", "stateless"])
            forecast = json.loads(self.command(*args))
            assert forecast["fits_wire"] and forecast["archive_bytes"] == len(
                archive_bytes
            )
            self.log.info(
                "%s %s: %d recipients, %d signed exits, %d archive bytes",
                profile,
                mode,
                recipients,
                5 * recipients + 2,
                len(archive_bytes),
            )
        roll = "--rollover" in extra or topup
        initial = folder / ("initial.hex" if roll else "funding.hex")
        lock = from_hex(CTransaction(), initial.read_text())
        unsigned_id = lock.txid_hex
        self.wallet.sign_tx(lock)
        assert lock.txid_hex == unsigned_id
        # An indented JSON export can exceed the input limit even when the
        # canonical frame fits. Verify the same bounded backup peers exchange.
        first = folder / ("initial.hdk" if roll else "archive.hdk")
        first_id = folder / ("initial.id" if roll else "approved.id")
        self.command("verify", first, initial, "--approved", first_id)
        self.mine(lock)
        current = lock
        if roll:
            current = from_hex(CTransaction(), (folder / "funding.hex").read_text())
            assert current.vin[0].prevout.hash == lock.txid_int
            if topup:
                # Only add the wallet witness, after the lender has gone offline.
                assert len(current.vin) == 2 and current.vout[0].nValue == 11_990_000
                assert current.vin[1].prevout.hash == int(reserve["txid"], 16)
                assert not current.wit.vtxinwit[1].scriptWitness.stack
                copy = from_hex(CTransaction(), current.serialize().hex())
                self.wallet.sign_tx(copy)
                current.wit.vtxinwit[1] = copy.wit.vtxinwit[1]
            self.mine(current)
            assert self.node.gettxout(lock.txid_hex, 0) is None
        # Start a separate process with only the public package, a funding
        # transaction obtained from the node, and the selected oracle opening.
        confirmed = self.node.getrawtransaction(
            current.txid_hex, False, self.node.getbestblockhash()
        )
        chain_tx = root / "confirmed.hex"
        chain_tx.write_text(confirmed)
        raw = self.command(
            "settle",
            folder / "archive.hdk",
            chain_tx,
            folder / "receipt.json",
            "--approved",
            folder / "approved.id",
        )
        assert raw == (folder / "exit.hex").read_text()
        if self.options.portable:
            from recovery_matrix import verify_portable

            # Only the public archive, the selected receipt and the observed
            # funding body are available to this fresh client. Approve the ID
            # from the local offer, independently of the archive under review.
            data = (folder / "offer.hdk").read_bytes()
            approved = wire.offer_id(wire.decode("offer", data, data[10:42]))
            handoff = root / "restore"
            handoff.mkdir()
            for name in ("archive.hdk", "receipt.json"):
                (handoff / name).write_bytes((folder / name).read_bytes())
            (handoff / "funding.hex").write_text(confirmed)
            verify_portable(
                self.options.portable, approved, bytes.fromhex(raw), handoff
            )
            self.log.info(
                "Portable settlement matched %s %s %s (%d archive bytes)",
                profile,
                mode,
                outcome,
                (handoff / "archive.hdk").stat().st_size,
            )
        exit_tx = from_hex(CTransaction(), raw)
        assert exit_tx.vin[0].prevout.hash == current.txid_int
        if "--recipients" in extra:
            size = next(case for case in forecast["exits"] if case["label"] == outcome)
            assert size["threshold_vbytes"] == exit_tx.get_vsize()
            assert (
                exit_tx.vout[0].scriptPubKey.hex()
                == offer["terms"]["outcomes"][outcome][0]["script_pubkey"]
            )
        if outcome == "timeout":
            self.mature_timeout(raw, deadline)
        net = current.vout[0].nValue - 10_000
        amounts = [net]
        if outcome.startswith("liquidate") and not outcome.endswith("-100"):
            sold = net * 85 // 100
            amounts = [sold, net - sold]
        assert [o.nValue for o in exit_tx.vout] == amounts
        self.mine(exit_tx)
        observed = self.identify(folder / "archive.hdk", chain_tx, exit_tx)
        if outcome == "timeout":
            assert observed == {"kind": "timeout", "height": deadline}
        else:
            assert observed == {"kind": "outcome", "label": outcome, "oracles": [0]}
        assert self.node.gettxout(current.txid_hex, 0) is None
        self.log.info(
            "%s %s %s %s: %d vB, outputs %s",
            profile,
            mode,
            outcome,
            extra,
            exit_tx.get_vsize(),
            amounts,
        )


if __name__ == "__main__":
    LoanTests(__file__).main()
