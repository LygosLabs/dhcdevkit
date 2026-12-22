"""Mine one competing spend per fresh test coin and compare all signed bytes."""

import os
import subprocess

from node_rules import PROFILES, activation_args, check_node
from test_framework.messages import CTransaction, from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet


class TaggedLeaves(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            "-networkactive=0",
            "-acceptnonstdtxn=0",
            *activation_args(),
        ]]

    def run_test(self):
        node = self.nodes[0]
        assert node.getblockchaininfo()["chain"] == "regtest"
        wallet = MiniWallet(node)
        self.generate(wallet, 111)
        check_node(node)

        def mine(raw):
            result, = node.testmempoolaccept([raw])
            assert result["allowed"], result
            txid = node.sendrawtransaction(raw)
            block, = self.generate(wallet, 1)
            assert node.getrawtransaction(txid, False, block) == raw
            return txid

        for profile in PROFILES:
            for index, path in enumerate(["joint", "timeout", "unilateral"]):
                coin = wallet.send_to(
                    from_node=node, scriptPubKey=wallet.get_output_script(), amount=110_000
                )
                self.generate(wallet, 1)
                source = f"{coin['txid']}:{coin['sent_vout']}"
                unsigned, *exits = subprocess.check_output(
                    [os.environ["LEAF_TAGS"], profile, source], text=True
                ).splitlines()
                funding = from_hex(CTransaction(), unsigned)
                wallet.sign_tx(funding)
                mine(funding.serialize().hex())
                txid = mine(exits[index])
                assert node.gettxout(txid, 0)["value"] * 100_000_000 == 90_000
                self.log.info("%s %s mined %s", profile, path, txid)


if __name__ == "__main__":
    TaggedLeaves(__file__).main()
