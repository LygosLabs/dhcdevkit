"""One previous DLC outpoint, one direct move, independent observation of both branches."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

import wire
from node_rules import LEGACY, PROFILES, activation_args, check_node
from test_framework.messages import COIN, CTxOut, tx_from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet

ROOT = Path(__file__).resolve().parent
BIN = ROOT / "target/debug/examples/upgrade"
VERIFIER = os.environ["VERIFIER"]


class Migration(BitcoinTestFramework):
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

    def run_test(self):
        node = self.nodes[0]
        assert node.getblockchaininfo()["chain"] == "regtest"
        assert not node.getnetworkinfo()["networkactive"]
        wallet = MiniWallet(node)
        node.setmocktime(1799997000)
        self.generate(wallet, 111)
        check_node(node)
        script = bytes.fromhex(subprocess.check_output([BIN, "script"], text=True))
        rows = []
        for branch in (
            "repaid",
            "liquidated",
            "default",
            "timeout",
            "dlc-cet",
            "dlc-refund",
            "dlc-after-release",
        ):
            for profile in PROFILES:
                for mode in ("single", "extra"):
                    with tempfile.TemporaryDirectory() as tmp:
                        row = self.scenario(
                            node, wallet, script, Path(tmp), profile, mode, branch
                        )
                        self.log.info(
                            "%s %s %s  %d vB  %s",
                            profile,
                            mode,
                            branch,
                            row["vbytes"],
                            row["txid"],
                        )
                        rows.append(row)
        assert len(rows) == 14 * len(PROFILES)
        (ROOT / "target/upgrade-results.json").write_text(
            json.dumps(rows, indent=2) + "\n"
        )

    def scenario(self, node, wallet, script, work, profile, mode, branch):
        # A fresh future schedule per contract. Advance chain MTP and check
        # strict finality at equality, independently of wall-clock time.
        epoch = node.getblockchaininfo()["mediantime"] + 3600
        (work / "epoch.txt").write_text(str(epoch))
        refund = epoch + 86400

        def advance_to(t):
            for i in range(-5, 6):
                node.setmocktime(t + i)
                self.generate(wallet, 1)
            assert node.getblockchaininfo()["mediantime"] == t

        def rust(*args):
            return subprocess.check_output([BIN, *args], text=True, cwd=work).strip()

        def check(raw, allowed, reason=None):
            (result,) = node.testmempoolaccept([raw])
            assert result.get("allowed") == allowed, result
            if reason:
                assert reason in result.get("reject-reason", ""), result
            return result

        def mine(raw):
            check(raw, True)
            txid = node.sendrawtransaction(raw)
            (block,) = self.generate(wallet, 1)
            assert node.getrawtransaction(txid, False, block) == raw
            return txid, block

        def read(name):
            return (work / name).read_text()

        def verify(*args, expected=0, policy="policy.json", backups=True):
            proc = subprocess.run(
                [
                    "node",
                    VERIFIER,
                    *([] if LEGACY else ["--target", "hashstone"]),
                    "--policy",
                    policy,
                    *args,
                    "borrower.hdk",
                    *(["borrower.ack", "lender.ack"] if backups else []),
                ],
                cwd=work,
                capture_output=True,
                check=False,
                text=True,
            )
            assert proc.returncode == expected, (proc.stdout[:300], proc.stderr[:300])
            if expected == 0:
                report = json.loads(proc.stdout)
                assert report["verdict"] == "match"
                evidence = report["evidence"]["funding"]
                assert evidence["witnessesVerified"] == ("--funding" in args)
                if "--dlc-funding" in args:
                    assert (
                        report["evidence"]["dlcFunding"]["outpoint"]
                        == f"{dlc}:{prev_vout}"
                    )
                if "--funding" in args:
                    assert evidence["inputs"][0]["kind"] == "dlc"
                assert "dlc" in report["checked"]
                assert [x["lockTime"] for x in report["actual"]["exits"]] == [
                    epoch,
                    epoch,
                    epoch,
                    refund,
                ]
            elif expected == 2:
                assert json.loads(proc.stdout)["verdict"] == "incomplete"
            elif policy != "policy.json":
                assert json.loads(proc.stdout)["verdict"] == "mismatch"

        # Make native SegWit coins on a real disposable chain, input vout zero for the DDK fixture.
        source = wallet.create_self_transfer(fee_rate=0)["tx"]
        values = [150000] + ([1162] if mode == "extra" else [])
        source.vout[0].nValue -= sum(values) + 1000
        source.vout = [CTxOut(v, script) for v in values] + source.vout
        wallet.sign_tx(source)
        src, block = mine(source.serialize().hex())
        (work / "source.hex").write_text(node.getrawtransaction(src, False, block))
        prev_vout = int(rust("old", mode))
        dlc, block = mine(read("dlc.hex"))
        observed = node.getrawtransaction(dlc, False, block)
        (work / "observed-dlc.hex").write_text(observed)
        prev_coin = node.gettxout(dlc, prev_vout)
        assert (
            prev_coin["confirmations"] >= 1
            and prev_coin["scriptPubKey"]["type"] == "witness_v0_scripthash"
        )
        # Exclude the counterfactual CETs and refund from the upgrade process.
        with tempfile.TemporaryDirectory() as isolated:
            directory = Path(isolated)
            for name in (
                "dlc-messages.json",
                "dlc.id",
                "observed-dlc.hex",
                "source.hex",
            ):
                (directory / name).write_bytes((work / name).read_bytes())
            row = json.loads(
                subprocess.check_output(
                    [BIN, "migrate", profile, mode], text=True, cwd=directory
                )
            )
            for name in (
                "borrower.hdk",
                "lender.hdk",
                "borrower.ack",
                "lender.ack",
                "approved.id",
                "policy.json",
                "migration.hex",
            ):
                (work / name).write_bytes((directory / name).read_bytes())
        row.update(profile=profile, mode=mode, branch=branch, old_txid=dlc)
        assert row["old_sats"] == int(prev_coin["value"] * COIN)
        assert row["funding_vout"] == prev_vout
        frame = (work / "borrower.hdk").read_bytes()
        approved = (work / "approved.id").read_bytes()
        archive = wire.decode("archive", frame, approved)
        assert wire.encode("archive", archive) == frame
        migration = read("migration.hex")
        body = tx_from_hex(migration)
        assert len(body.vout) == 1 and body.vout[0].scriptPubKey[:2] == bytes.fromhex(
            "5220"
        )
        assert body.vout[0].nValue == row["new_sats"]
        assert (
            body.vin[0].prevout.hash == int(dlc, 16)
            and body.vin[0].prevout.n == prev_vout
        )
        assert len(body.vin) == 1 + int(mode == "extra")
        if mode == "extra":
            assert (
                body.vin[1].prevout.hash == int(src, 16) and body.vin[1].prevout.n == 1
            )
        for i in (1, 2):
            incomplete = tx_from_hex(migration)
            incomplete.wit.vtxinwit[0].scriptWitness.stack[i] = b""
            check(incomplete.serialize().hex(), False)
            (work / "incomplete.hex").write_text(incomplete.serialize().hex())
            verify("--funding", "incomplete.hex", expected=1)
        changed = tx_from_hex(migration)
        changed.vout[0].nValue -= 1
        check(changed.serialize().hex(), False)
        quote = check(migration, True)
        assert quote["vsize"] == row["vbytes"]
        assert int(quote["fees"]["base"] * COIN) == row["migration_fee_sats"]
        late = branch.startswith("dlc-")
        if late:
            # Adverse ordinary double-spend test after all old paths mature.
            advance_to(refund + 1)
        for label in ("repaid", "liquidated", "default", "timeout"):
            check(read(f"old-{label}.hex"), late, None if late else "non-final")
        verify("--dlc-funding", "observed-dlc.hex", "--funding", "migration.hex")
        verify("--dlc-funding", "source.hex", "--funding", "migration.hex", expected=1)
        if branch == "repaid":
            verify("--funding", "migration.hex", expected=2, backups=False)
            for field in ("dlc", "parties", "exits", "funding"):
                policy = json.loads(read("policy.json"))
                del policy[field]
                (work / "other.json").write_text(json.dumps(policy))
                verify("--funding", "migration.hex", expected=2, policy="other.json")
            for field in ("dlc", "outcome", "refund", "payout"):
                policy = json.loads(read("policy.json"))
                if field == "dlc":
                    policy["dlc"]["contract_id"] = "00" * 32
                elif field == "payout":
                    policy["exits"][0]["outputs"][0]["sats"] = "1"
                else:
                    policy["exits"][0 if field == "outcome" else -1]["lockTime"] += 1
                (work / "other.json").write_text(json.dumps(policy))
                verify("--funding", "migration.hex", expected=1, policy="other.json")
        verify("--observed", "migration.hex")
        migration_id, migration_block = mine(migration)
        assert migration_id == row["txid"]
        assert not node.gettxout(dlc, prev_vout)
        assert node.gettxout(migration_id, 0)["value"] * COIN == row["new_sats"]
        self.generate(wallet, 1)
        assert node.gettxout(migration_id, 0)["confirmations"] == 2
        (work / "observed-migration.hex").write_text(
            node.getrawtransaction(migration_id, False, migration_block)
        )
        if late:
            for label in ("repaid", "liquidated", "default", "timeout"):
                check(read(f"old-{label}.hex"), False, "missing-inputs")
            released = branch == "dlc-after-release"
            if released:
                # Same outcome on both contracts. Even a mined successor exit can disconnect.
                rust("recover", "liquidated")
                verify(
                    "--observed",
                    "observed-migration.hex",
                    "--receipt",
                    "receipt.json",
                    "--exit",
                    "exit.hex",
                )
                exit_id, _ = mine(read("exit.hex"))
                assert node.gettxout(exit_id, 0)["confirmations"] == 1
                row.update(disconnected_exit=exit_id)
            # The stronger chain spends the original collateral first.
            node.invalidateblock(migration_block)
            assert node.gettxout(dlc, prev_vout, False)
            winner = read(
                "old-timeout.hex" if branch == "dlc-refund" else "old-liquidated.hex"
            )
            fork = self.generateblock(node, wallet.get_address(), [winner])["hash"]
            self.generate(wallet, 3 if released else 2)
            node.reconsiderblock(migration_block)
            assert node.getblockheader(migration_block)["confirmations"] == -1
            winner_id = tx_from_hex(winner).txid_hex
            assert node.getrawtransaction(winner_id, False, fork) == winner
            assert node.gettxout(winner_id, 0)["confirmations"] == (
                4 if released else 3
            )
            if released:
                assert not node.gettxout(exit_id, 0)
                check(read("exit.hex"), False, "missing-inputs")
                for tx in (read("exit.hex"), winner):
                    legs = sorted(
                        (out.nValue, out.scriptPubKey) for out in tx_from_hex(tx).vout
                    )
                    assert [x[0] for x in legs] == [40000, 60000]
                # Both contracts still verify offline. Only the chain can decide which one won.
                verify(
                    "--observed",
                    "observed-migration.hex",
                    "--receipt",
                    "receipt.json",
                    "--exit",
                    "exit.hex",
                )
            assert not node.gettxout(migration_id, 0) and not node.gettxout(
                dlc, prev_vout
            )
            check(migration, False, "missing-inputs")
            if mode == "extra":
                assert node.gettxout(src, 1)["value"] * COIN == 1162
            row.update(
                winner="DLC", winner_txid=winner_id, dropped_depth=3 if released else 2
            )
        else:
            rust("recover", branch)
            subprocess.run(["node", ROOT / "upgrade-check.mjs"], cwd=work, check=True)
            exit_hex = read("exit.hex")
            verify(
                "--observed",
                "observed-migration.hex",
                "--receipt",
                "receipt.json",
                "--exit",
                "exit.hex",
            )
            lock = refund if branch == "timeout" else epoch
            assert tx_from_hex(exit_hex).nLockTime == lock
            check(exit_hex, False, "non-final")
            advance_to(lock)
            check(exit_hex, False, "non-final")
            node.setmocktime(lock + 6)
            self.generate(wallet, 1)
            assert node.getblockchaininfo()["mediantime"] == lock + 1
            row.update(lock_time=lock, first_final_mtp=lock + 1)
            verify("--observed", "observed-migration.hex", "--spend", "exit.hex")
            winner_id, _ = mine(exit_hex)
            assert not node.gettxout(migration_id, 0)
            outputs = tx_from_hex(exit_hex).vout
            assert sum(out.nValue for out in outputs) == 100000
            for index, out in enumerate(outputs):
                coin = node.gettxout(winner_id, index)
                assert coin["value"] * COIN == out.nValue
                assert coin["scriptPubKey"]["hex"] == out.scriptPubKey.hex()
            row.update(
                winner="DHC",
                winner_txid=winner_id,
                exit_vbytes=node.decoderawtransaction(exit_hex)["vsize"],
                payouts=[o.nValue for o in outputs],
            )
        return row


if __name__ == "__main__":
    Migration(__file__).main()
