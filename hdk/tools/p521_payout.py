"""Optional recipient check on the pinned Hashstone P-521 test branch only."""

import os

from participants import Lab, coin
from test_framework import p521
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    from_hex,
)
from test_framework.script import (
    OP_2,
    OP_CHECKSIG,
    SIGHASH_ALL,
    CScript,
    TaprootSignatureHash,
    taproot_tree_helper,
)


def exercise(test, root):
    """Pay a separate P-521 wallet after a normal HashCover repayment."""
    node = test.node
    assert node.getdeploymentinfo()["deployments"]["p521"]["active"]
    # Use the node's test signer only for the final recipient spend. Both
    # counterparties still sign every contract branch with SHRINCS.
    key = b"\x00\x00" + os.urandom(64)
    pub = p521.pubkey_gen(key)
    leaf = CScript([pub, OP_CHECKSIG])
    _, merkle_root = taproot_tree_helper([("recipient", leaf)])
    payout = CScript([OP_2, merkle_root])
    lab = Lab(test.hdk.parent, root, "hash-cover")
    lab.refund = payout.hex()
    utxo = test.wallet.send_to(
        from_node=node, scriptPubKey=bytes.fromhex(lab.script), amount=110_000
    )
    test.generate(test.wallet, 1)
    source = coin(f"{utxo['txid']}:{utxo['sent_vout']}", 110_000, lab.script)
    loan = lab.prepare("p521", [source], 100_000, 0)
    lock = from_hex(CTransaction(), loan.funding.read_text())
    test.mine(lock)
    confirmed = node.getrawtransaction(lock.txid_hex, False, node.getbestblockhash())
    settled = lab.settle(loan, loan.borrower, "repay", confirmed.encode())
    repay = from_hex(CTransaction(), settled.decode())
    assert len(repay.vout) == 1
    assert repay.vout[0].nValue == 90_000 and repay.vout[0].scriptPubKey == payout
    test.mine(repay)

    sweep = CTransaction()
    sweep.vin = [CTxIn(COutPoint(repay.txid_int, 0))]
    sweep.vout = [CTxOut(89_000, test.wallet.get_output_script())]
    msg = TaprootSignatureHash(
        sweep, repay.vout, SIGHASH_ALL, 0, scriptpath=True, leaf_script=leaf,
        key_version=4, codeseparator_pos=0xFFFFFFFF,
    )
    sig = p521.sign(msg, key)
    assert len(pub) == 66 and len(sig) == 132 and p521.verify(msg, pub, sig)
    sweep.wit.vtxinwit = [CTxInWitness()]
    sweep.wit.vtxinwit[0].scriptWitness.stack = [
        sig + bytes([SIGHASH_ALL]), bytes(leaf), b"\xc1",
    ]
    changed = CTransaction(sweep)
    changed.vout[0].nValue -= 1
    [refusal] = node.testmempoolaccept([changed.serialize().hex()])
    assert not refusal["allowed"] and "Invalid P-521 signature" in refusal["reject-reason"], refusal
    test.mine(sweep)
    assert node.gettxout(repay.txid_hex, 0) is None
    assert node.getrawtransaction(sweep.txid_hex, False, node.getbestblockhash()) == sweep.serialize().hex()
    test.log.info("HashCover repayment to P-521 confirmed, changed sweep refused, signed sweep mined (%d vB)", sweep.get_vsize())
