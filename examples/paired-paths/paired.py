"""Functional test for two equivalent spending paths on one Hashstone output."""

import json
import subprocess
from pathlib import Path

from feature_p2mr import Tree
from node_rules import activation_args, check_node
from test_framework.key import compute_xonly_pubkey, generate_privkey
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    tx_from_hex,
)
from test_framework.script import (
    OP_1,
    OP_CHECKSHRINCS,
    OP_CHECKSHRINCSVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_EQUALVERIFY,
    OP_SHA256,
    SIGHASH_ALL,
    CScript,
    TaprootSignatureHash,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet

ROOT = Path(__file__).resolve().parent
LABELS = ("repay", "liquidate")
VALUE = 1_000_000
PAYOUT = 990_000


def put(proc, obj):
    proc.stdin.write(json.dumps(obj) + "\n")
    proc.stdin.flush()


def take(proc):
    data = proc.stdout.readline()
    assert data, proc.poll()
    return json.loads(data)


def paths(announcement):
    a, b = map(bytes.fromhex, announcement["secp"])
    x, y = map(bytes.fromhex, announcement["shrincs"])
    tag = bytes.fromhex(announcement["tag"])
    scripts = [("secp", CScript([a, OP_CHECKSIGVERIFY, b, OP_CHECKSIG]))]
    for name in LABELS:
        commitment = bytes.fromhex(announcement["commitments"][name])
        scripts.append(
            (
                name,
                CScript(
                    [
                        tag,
                        OP_DROP,
                        OP_SHA256,
                        commitment,
                        OP_EQUALVERIFY,
                        x,
                        OP_CHECKSHRINCSVERIFY,
                        y,
                        OP_CHECKSHRINCS,
                    ]
                ),
            )
        )
    return Tree(scripts)


def digest(tx, prev, tree, leaf):
    version, script, _ = tree.leaves[leaf]
    return TaprootSignatureHash(
        tx,
        prev,
        SIGHASH_ALL,
        0,
        scriptpath=True,
        leaf_script=script,
        leaf_ver=version,
        codeseparator_pos=0xFFFFFFFF,
        key_version=0 if leaf == "secp" else 3,
    ).hex()


def witness(tx, path, tree, label, proof):
    leaf = "secp" if path == "secp" else label
    spend = CTransaction(tx)
    spend.wit.vtxinwit = [CTxInWitness()]
    stack = [bytes.fromhex(sig) + bytes([SIGHASH_ALL]) for sig in reversed(proof[path])]
    if path == "dhc":
        stack.append(bytes.fromhex(proof["opening"]))
    stack += [bytes(tree.leaves[leaf][1]), tree.control(leaf)]
    spend.wit.vtxinwit[0].scriptWitness.stack = stack
    return spend


def check_report(report):
    """Decode the saved transactions with the same checks used on a fresh run."""
    assert report["regtest"] and "p2mr" in report["active"]
    for label in LABELS:
        case = report[label]
        funding = tx_from_hex(case["funding_hex"])
        assert tuple(case["funding"]) == (funding.txid_hex, 1)
        assert funding.vout[1].nValue == VALUE
        for path, weight in (("secp", 614), ("dhc", 1752)):
            tx = tx_from_hex(case["settlement_hex"][path])
            assert len(tx.vin) == len(tx.vout) == 1
            prevout = tx.vin[0].prevout
            assert (prevout.hash, prevout.n) == (funding.txid_int, 1)
            assert tx.vout[0].nValue == case["payout_sats"] == PAYOUT
            assert tx.txid_hex == case["txid"]
            assert tx.get_weight() == weight
            assert case["paths"][path] == {
                "vsize": tx.get_vsize(),
                "weight": weight,
                "wtxid": tx.wtxid_hex,
            }
        assert case["paths"]["secp"]["wtxid"] != case["paths"]["dhc"]["wtxid"]


class Paired(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            ["-networkactive=0", "-acceptnonstdtxn=0", *activation_args()]
        ]

    def run_test(self):
        self.node = self.nodes[0]
        assert self.node.getblockchaininfo()["chain"] == "regtest"
        assert not self.node.getnetworkinfo()["networkactive"]
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, 110)
        rules = self.node.getdeploymentinfo()["deployments"]
        check_node(self.node)
        output = {
            "regtest": True,
            "active": [k for k, v in rules.items() if v.get("active")],
        }
        for filename in ("hashstone.json", "plus521.json"):
            check_report(json.loads((ROOT / "fixtures" / filename).read_text()))
        for label, first in zip(LABELS, ("secp", "dhc"), strict=True):
            with subprocess.Popen(
                [ROOT / "target/debug/paired-paths"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            ) as signer:
                output[label] = self.exercise(label, first, signer)
        check_report(output)
        (ROOT / "target/results.json").write_text(json.dumps(output, indent=2) + "\n")

    def exercise(self, choice, first, signer):
        node, wallet = self.node, self.wallet
        ann = take(signer)
        tree = paths(ann)
        # Build both payout transactions and presign both paths before broadcasting.
        fund = wallet.create_self_transfer(fee_rate=0)["tx"]
        fund.vout[0].nValue -= VALUE + 1000
        assert fund.vout[0].nValue > 0
        fund.vout.append(CTxOut(VALUE, tree.spk))
        coin = (fund.txid_hex, 1)
        prev = [fund.vout[1]]
        bodies = {}
        req = {}
        for label in LABELS:
            body = CTransaction()
            body.vin = [CTxIn(COutPoint(int(coin[0], 16), 1))]
            payee = CScript([OP_1, compute_xonly_pubkey(generate_privkey())[0]])
            body.vout = [CTxOut(PAYOUT, payee)]
            bodies[label] = body
            req[label] = {
                "secp": digest(body, prev, tree, "secp"),
                "dhc": digest(body, prev, tree, label),
            }
        put(signer, req)
        assert take(signer) == {"presigned": 2, "parties": 2}
        assert (
            wallet.sendrawtransaction(from_node=node, tx_hex=fund.serialize().hex())
            == coin[0]
        )
        self.generate(wallet, 1)
        assert node.gettxout(*coin)["confirmations"] == 1
        put(signer, choice)
        proof = take(signer)
        assert signer.wait(timeout=15) == 0
        other = next(label for label in LABELS if label != choice)
        txs = {
            path: witness(bodies[choice], path, tree, choice, proof)
            for path in ("secp", "dhc")
        }
        txid = txs["secp"].txid_hex
        assert (
            txs["dhc"].serialize_without_witness()
            == txs["secp"].serialize_without_witness()
        )
        raw = {p: t.serialize().hex() for p, t in txs.items()}
        assert proof["opening"] in raw["dhc"] and proof["opening"] not in raw["secp"]
        # Test each witness in isolation before either is in the mempool.
        bad = {}
        for p, t in txs.items():
            result = node.testmempoolaccept([raw[p]])[0]
            assert result["allowed"] and result["vsize"] == t.get_vsize(), result
            bad[p + "_wrong_recipient"] = witness(bodies[other], p, tree, choice, proof)
            fewer = CTransaction(t)
            fewer.wit.vtxinwit[0].scriptWitness.stack[0] = b""
            bad[p + "_one_signature"] = fewer
        bad["wrong_opening"] = witness(
            bodies[choice], "dhc", tree, choice, {**proof, "opening": "00" * 32}
        )
        refused = {}
        for test, t in bad.items():
            result = node.testmempoolaccept([t.serialize().hex()])[0]
            assert not result["allowed"], test
            refused[test] = result["reject-reason"]
        second = "secp" if first == "dhc" else "dhc"
        assert node.sendrawtransaction(raw[first]) == txid
        competing = node.testmempoolaccept([raw[second]])[0]
        assert not competing["allowed"]
        assert competing["reject-reason"] == "txn-same-nonwitness-data-in-mempool"
        # Confirm both witnesses on alternate branches of this disposable chain.
        b1 = self.generate(wallet, 1)[0]
        assert node.getrawtransaction(txid, False, b1) == raw[first]
        assert node.gettxout(*coin, False) is None
        node.invalidateblock(b1)
        assert node.gettxout(*coin, False) is not None
        b2 = self.generateblock(node, wallet.get_address(), [raw[second]])["hash"]
        assert node.getrawtransaction(txid, False, b2) == raw[second]
        self.generate(wallet, 1)
        node.reconsiderblock(b1)
        assert node.getblockheader(b1)["confirmations"] == -1
        assert node.getblockheader(b2)["confirmations"] == 2
        assert node.gettxout(*coin, False) is None
        assert (
            node.gettxout(txid, 0, False)["scriptPubKey"]["hex"]
            == bytes(bodies[choice].vout[0].scriptPubKey).hex()
        )
        stats = {
            p: {"vsize": t.get_vsize(), "weight": t.get_weight(), "wtxid": t.wtxid_hex}
            for p, t in txs.items()
        }
        self.log.info(
            "%s: %s -> %s after test reorg, %d and %d vB, same txid, %d negatives",
            choice,
            first,
            second,
            stats["secp"]["vsize"],
            stats["dhc"]["vsize"],
            len(refused),
        )
        return {
            "funding": coin,
            "funding_hex": fund.serialize().hex(),
            "txid": txid,
            "settlement_hex": raw,
            "payout_sats": PAYOUT,
            "paths": stats,
            "first_path": first,
            "first_block_disconnected": b1,
            "winning_path": second,
            "winning_block": b2,
            "competing_witness": competing["reject-reason"],
            "refused": refused,
        }


if __name__ == "__main__":
    Paired(__file__).main()
