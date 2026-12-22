"""Real regtest Bitcoin spends, synthetic event choices."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet
from node_rules import CLI_PROFILES, activation_args, check_node

BIN = Path(os.environ["CARGO_TARGET_DIR"]) / "release"

SCENARIOS = [
    "replaced",
    "window",
    "child",
    "reorg",
    "normal",
    "release-a",
    "release-window",
    "release-after",
    "old-only",
    "new-only",
    "dual",
]
A, D, FEE = 100_000_000, 20_000_000, 10_000
B = A + D


def outputs(tx):
    return [
        (o["scriptPubKey"]["hex"], int(o["value"] * 100_000_000)) for o in tx["vout"]
    ]


class Window(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-acceptnonstdtxn=0",
                "-networkactive=0",
                "-persistmempool=0",
                *activation_args(),
            ]
        ]

    def run_test(self):
        self.node = self.nodes[0]
        assert self.node.getblockchaininfo()["chain"] == "regtest"
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, 110)
        check_node(self.node)
        assert not self.node.getnetworkinfo()["networkactive"]
        rows = []
        for profile in CLI_PROFILES:
            for case in SCENARIOS:
                result = self.play(profile, case)
                self.log.info("%s %s %s", profile, case, result["outputs"])
                rows.append(result)

        self.log.info("Verified %d cases", len(rows))

    def mine(self, hexes):
        ids = [self.node.sendrawtransaction(raw) for raw in hexes]
        block = self.generate(self.wallet, 1)[0]
        for txid, raw in zip(ids, hexes):
            assert self.node.getrawtransaction(txid, False, block) == raw
        return block

    def play(self, profile, case):
        n = 3
        with (
            tempfile.TemporaryDirectory() as d,
            subprocess.Popen(
                [str(BIN / "examples/disjoint"), profile, case, str(n), d],
                text=True,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            ) as proc,
        ):
            spec = json.loads(proc.stdout.readline())
            assert spec["amounts"] == [A + 2 * FEE, D + FEE]
            coins = [
                self.wallet.send_to(
                    from_node=self.node,
                    scriptPubKey=bytes.fromhex(spec["wallet"]),
                    amount=sats,
                    fee=5000,
                )
                for sats in spec["amounts"]
            ]
            self.generate(self.wallet, 1)
            outpoints = [f"{c['txid']}:{c['sent_vout']}" for c in coins]
            generated, _ = proc.communicate(json.dumps(outpoints) + "\n", timeout=60)
            assert proc.returncode == 0
        raw = json.loads(generated)
        assert raw["rows"] == 2 * n + 2
        tx = {
            k: self.node.decoderawtransaction(s)
            for k, s in raw.items()
            if isinstance(s, str)
        }
        buyer, borrower = spec["liquidator"], spec["back"]
        assert buyer != borrower
        assert len(tx["lock"]["vout"]) == len(tx["splice"]["vout"]) == 1
        assert (
            outputs(tx["lock"])[0][1] == A + FEE
            and outputs(tx["splice"])[0][1] == B + FEE
        )
        assert tx["splice"]["vin"][0]["txid"] == tx["lock"]["txid"]
        for k, expected in {
            "old_a": [(borrower if case.startswith("release") else buyer, A)],
            "old_b": [(borrower, B)]
            if case.startswith("release")
            else [(buyer, A), (borrower, D)],
            "new_b": [(borrower if case.startswith("release") else buyer, B)],
        }.items():
            if k in tx:
                assert outputs(tx[k]) == expected
                assert (
                    tx[k]["vin"][0]["txid"]
                    == tx["lock" if k == "old_a" else "splice"]["txid"]
                )
                assert tx[k]["vin"][0]["vout"] == 0
        # The negotiating process and its oracle state have both gone away.
        # Compare the producer with an isolated CLI recipient
        # and supplied exactly one branch, one receipt and the observed Bitcoin tx.

        checked = {}

        def redeem(k, funding, block=None):
            utxo = self.node.gettxout(tx[funding]["txid"], 0)
            assert utxo is not None
            observed = (
                self.node.getrawtransaction(tx[funding]["txid"], False, block)
                if block
                else self.node.getrawtransaction(tx[funding]["txid"])
            )
            assert observed == raw[funding]
            ticket = raw["tickets"][k]
            receipt = raw["receipts"][k[:3]]
            if k in checked:
                return
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                claim = bytes.fromhex(ticket["bytes"])
                (root / "claim.hdkc").write_bytes(claim)
                (root / "funding.hex").write_text(observed)
                (root / "receipt.json").write_text(json.dumps(receipt))
                cli = [
                    str(BIN / "hdk"),
                    "redeem",
                    "claim.hdkc",
                    "funding.hex",
                    "--sha256",
                    ticket["pin"],
                ]
                review = json.loads(subprocess.check_output(cli, cwd=tmp))
                assert (
                    review["event_id"] == ticket["event"]
                    and review["label"] == receipt["label"]
                )
                assert review["txid"] == tx[k]["txid"]

                def run(args):
                    return subprocess.check_output(args, cwd=tmp, text=True).strip()

                assert run(cli + ["--receipt", "receipt.json"]) == raw[k]

                assert (
                    subprocess.run(
                        cli[:-1] + ["00" * 32],
                        cwd=tmp,
                        check=False,
                        capture_output=True,
                    ).returncode
                    != 0
                )
                if case == "dual" and funding == "splice":
                    (root / "receipt.json").write_text(
                        json.dumps(raw["receipts"]["new" if k == "old_b" else "old"])
                    )
                    assert (
                        subprocess.run(
                            cli + ["--receipt", "receipt.json"],
                            cwd=tmp,
                            check=False,
                            capture_output=True,
                        ).returncode
                        != 0
                    )
                checked[k] = len(claim)

        lock_block = self.mine([raw["lock"]])

        def accepts(k):
            outcome = self.node.testmempoolaccept([raw[k]])[0]
            assert outcome["allowed"], (k, outcome)

        if "old_a" in tx:
            accepts("old_a")
            redeem("old_a", "lock", lock_block)
        if "old_b" in tx:
            assert (
                tx["old_a"]["vin"][0]["txinwitness"][2]
                == tx["old_b"]["vin"][0]["txinwitness"][2]
            )
        choice = "old_b"
        dual = None
        if case == "release-a":
            choice = "old_a"
        elif case in ("replaced", "reorg"):
            if case == "reorg":
                block = self.mine([raw["splice"]])
                accepts("old_b")
                redeem("old_b", "splice", block)
                self.node.invalidateblock(block)
            else:
                self.node.sendrawtransaction(raw["splice"])
            assert tx["splice"]["txid"] in self.node.getrawmempool()
            self.mine([raw["other"]])
            assert tx["splice"]["txid"] not in self.node.getrawmempool()
            assert not self.node.testmempoolaccept([raw["old_b"]])[0]["allowed"]
            choice = "old_a"
        elif case == "child":
            self.node.sendrawtransaction(raw["splice"])
            accepts("old_b")
            redeem("old_b", "splice")
        else:
            block = self.mine([raw["splice"]])
            for k in ["old_b", "new_b"]:
                if k in tx:
                    redeem(k, "splice", block)
            if "old_a" in tx:
                assert not self.node.testmempoolaccept([raw["old_a"]])[0]["allowed"]
            if case in ("normal", "new-only", "release-after"):
                choice = "new_b"
            if case == "dual":
                # Both markers were released on purpose. Independently test each,
                # then select the old-amount split. Consensus cannot arbitrate between them.
                accepts("old_b")
                accepts("new_b")
                assert tx["new_b"]["txid"] != tx["old_b"]["txid"]
                assert (
                    tx["new_b"]["vin"][0]["txinwitness"][2]
                    != tx["old_b"]["vin"][0]["txinwitness"][2]
                )
                dual = {
                    "both_accepted_individually": True,
                    "alternative_sats_to_liquidator": B,
                }
        assert choice in checked
        accepts(choice)
        block = self.mine([raw[choice]])
        if case == "child":
            assert (
                self.node.getrawtransaction(tx["splice"]["txid"], False, block)
                == raw["splice"]
            )
        if choice == "old_a":
            assert not self.node.testmempoolaccept([raw["splice"]])[0]["allowed"]
        if case == "dual":
            assert not self.node.testmempoolaccept([raw["new_b"]])[0]["allowed"]
        exits = {}
        for j, (script, amt) in enumerate(outputs(tx[choice])):
            coin = self.node.gettxout(tx[choice]["txid"], j)
            assert coin["scriptPubKey"]["hex"] == script and coin["confirmations"] == 1
            assert int(coin["value"] * 100_000_000) == amt
            exits["liquidator" if script == buyer else "borrower"] = amt
        return {
            "profile": profile,
            "case": case,
            "settled": choice,
            "outputs": exits,
            "liquidators_per_event": n,
            "successor_paths": raw["rows"],
            "archive_bytes": raw["archive_bytes"],
            "exit_vbytes": tx[choice]["vsize"],
            "dual_control": dual,
            "claim_bytes": checked,
        }


if __name__ == "__main__":
    Window(__file__).main()
