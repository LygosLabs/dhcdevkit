"""Check signed wallet transactions on the selected disposable regtest chain."""

import os
import subprocess

from node_rules import LEGACY, activation_args, check_node
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet


class WalletRoundTrip(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-networkactive=0", "-acceptnonstdtxn=0", *activation_args()]]

    def run_test(self):
        node = self.nodes[0]
        faucet = MiniWallet(node)
        self.generate(faucet, 110)
        check_node(node)
        assert not node.getnetworkinfo()["networkactive"]
        with subprocess.Popen(
            [os.environ["HDK_WALLET_BIN"], "--regtest"],
            text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        ) as wallet:
            script = wallet.stdout.readline().strip()
            assert script
            source = faucet.send_to(
                from_node=node, scriptPubKey=bytes.fromhex(script), amount=110_000
            )
            block, = self.generate(faucet, 1)
            parent = node.getrawtransaction(source["txid"], False, block)
            lines, _ = wallet.communicate(parent + "\n", timeout=120)
            assert wallet.returncode == 0

        bad, funding, exit_tx, sweep = lines.splitlines()
        rejected, = node.testmempoolaccept([bad])
        assert not rejected["allowed"], rejected
        assert "Invalid SHRINCS signature" in rejected["reject-reason"], rejected
        self.log.info("Changed signature rejected (%s)", rejected["reject-reason"])

        previous = (source["txid"], source["sent_vout"])
        spends = [
            ("funding", funding, 100_000),
            ("paid", exit_tx, 90_000),
            ("sweep", sweep, 89_000),
        ]
        leaves = {}
        for name, raw, sats in spends:
            result, = node.testmempoolaccept([raw])
            assert result["allowed"], result
            txid = node.sendrawtransaction(raw)
            block, = self.generate(faucet, 1)
            mined = node.getrawtransaction(txid, True, block)
            assert mined["hex"] == raw
            txin, = mined["vin"]
            assert (txin["txid"], txin["vout"]) == previous
            assert node.gettxout(*previous) is None
            leaf, proof = txin["txinwitness"][-2:]
            assert proof.startswith("c3" if LEGACY else "c1")
            leaves[name] = leaf
            coin = node.gettxout(txid, 0)
            assert coin["value"] * 100_000_000 == sats
            if name != "funding":
                assert coin["scriptPubKey"]["hex"] == script
            previous = (txid, 0)
            self.log.info("Mined exact %s bytes %s (%d sats)", name, txid, sats)
        if not LEGACY:
            assert leaves["funding"] != leaves["sweep"]


if __name__ == "__main__":
    WalletRoundTrip(__file__).main()
