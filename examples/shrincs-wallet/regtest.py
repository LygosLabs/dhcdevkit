"""Test the wallet's signed bytes on a fresh SHRINCSnet chain."""

import subprocess

from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet


class WalletRoundTrip(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            "-acceptnonstdtxn=0",
            "-testactivationheight=p2mr@1",
            "-testactivationheight=hashcover@1",
        ]]

    def run_test(self):
        node = self.nodes[0]
        assert node.getblockchaininfo()["chain"] == "regtest"
        faucet = MiniWallet(node)
        self.generate(faucet, 110)
        with subprocess.Popen(
            ["cargo", "run", "--release", "--locked", "--offline", "--", "--regtest"],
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
        for name, raw in [("funding", funding), ("paid", exit_tx), ("sweep", sweep)]:
            result, = node.testmempoolaccept([raw])
            assert result["allowed"], result
            txid = node.sendrawtransaction(raw)
            block, = self.generate(faucet, 1)
            assert node.getrawtransaction(txid, False, block) == raw
            self.log.info("Mined exact %s bytes %s", name, txid)
        coin = node.gettxout(txid, 0)
        assert coin["scriptPubKey"]["hex"] == script
        assert coin["value"] * 100_000_000 == 89_000


if __name__ == "__main__":
    WalletRoundTrip(__file__).main()
