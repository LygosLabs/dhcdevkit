"""Restart a Rust observer between every change of a real local fork.

A two-option preapproval test can create both signatures in the lab. The
second option is exercised here only to demonstrate rollback and recovery.
"""

from participants import observer
from test_framework.messages import CTransaction, from_hex


def registration(loan):
    return {"archive": str(loan.archive), "approved": loan.approved.read_text().strip()}


def check_unknown_spend(test, lab, opened, spending_tx, height, successor=None):
    """Replay a mined joint spend using only the predecessor's archive."""
    node = test.node
    watcher = test.hdk.parent / "examples" / "watch"
    snapshot = lab.root / "predecessor-only.json"
    contract = registration(opened)
    before = contract["approved"]
    watch = observer(watcher, snapshot, [contract])
    watch(
        "start",
        anchor={"height": height - 2, "hash": node.getblockhash(height - 2)},
    )

    def connect(h):
        return watch("connect", height=h, block=node.getblock(node.getblockhash(h), 0))

    funded = connect(height - 1)
    assert funded["contracts"][before]["observation"] is None
    pending = watch("pending", tx=spending_tx.serialize().hex())
    assert pending["position"]["confirmed"] == funded["position"]["confirmed"]
    assert pending["position"]["projected"]["state"] == "spent"
    assert pending == watch("read")
    mined = connect(height)
    assert mined["position"]["confirmed"]["state"] == "spent"
    assert mined["balance_sats"] == 0
    for view, status in [(pending, "unconfirmed"), (mined, "confirmed")]:
        row = view["contracts"][before]
        assert row["spend"] is None
        observed = row["observation"]
        assert observed["info"]["status"]["state"] == status
        assert observed["info"]["txid"] == spending_tx.txid_hex
        assert observed["wtxid"] == spending_tx.wtxid_hex
        assert observed["classification"]["status"] == "unclassified"
        assert "transaction" not in observed
    sealed = watch("checkpoint", height=height)
    assert sealed["retained"] == 0 and sealed["contracts"] == mined["contracts"]
    assert sealed == watch("read")
    saved = snapshot.read_bytes()
    raw = watch("recover", approved=before, wtxid=spending_tx.wtxid_hex)
    assert raw["tx"] == node.getrawtransaction(
        spending_tx.txid_hex, False, node.getblockhash(height)
    )
    assert raw["info"] == sealed["contracts"][before]["observation"]["info"]
    watch("recover", approved=before, wtxid=spending_tx.txid_hex, reject=True)
    assert snapshot.read_bytes() == saved
    if successor is not None:
        # The stored transaction alone suffices to identify an approved
        # successor later. No block is sent to the restarted reader here.
        after = registration(successor)
        recovered = observer(watcher, snapshot, [contract, after])
        replay = recovered("read")
        row = replay["contracts"][before]
        assert row["observation"]["classification"] == {
            "status": "canonical",
            "spend": row["spend"],
        }
        assert row["observation"]["wtxid"] == spending_tx.wtxid_hex
        assert row["spend"]["kind"] == "splice"
        assert bytes(row["spend"]["successor"]).hex() == after["approved"]
        assert replay["position"]["confirmed"]["contract_id"] == after["approved"]
        assert replay["balance_sats"] == spending_tx.vout[0].nValue
        assert recovered("checkpoint", height=height) == replay == recovered("read")
    test.log.info(
        "%s observer retained joint spend across restart and checkpoint, %s",
        lab.profile,
        "recovered splice from late archive" if successor else "no inferred payout",
    )


def check_fork(test, lab, opened, chosen, alternate, payoff):
    node = test.node
    watcher = test.hdk.parent / "examples" / "watch"
    snapshot = lab.root / "view.json"
    contracts = [registration(p) for p in [opened, chosen, alternate]]
    before, first, second = [entry["approved"] for entry in contracts]

    watch = observer(watcher, snapshot, contracts)

    def reference(height):
        return {"height": height, "hash": node.getblockhash(height)}

    def raw_block(height):
        return node.getblock(node.getblockhash(height), 0)

    def connect(height):
        return watch("connect", height=height, block=raw_block(height))

    def verify(view, expected, retired, sats):
        entries = view["contracts"]
        active = entries[before]["spend"]
        assert active["kind"] == "splice"
        assert bytes(active["successor"]).hex() == expected
        assert entries[retired]["status"] == "unseen"
        assert view["balance_sats"] == sats

    height = node.getblockcount() - 2
    anchor = reference(height - 1)
    tip = reference(height)
    watch("start", anchor=anchor)
    funded = connect(height)
    assert funded["balance_sats"] == 10_000_000
    active = funded["position"]["confirmed"]
    assert active["state"] == "locked" and active["contract_id"] == before
    assert active["event_id"] == opened.event
    assert active == funded["position"]["projected"]
    sealed = watch("checkpoint", height=height)
    assert sealed["retained"] == 0 and sealed["floor"] == tip

    original = from_hex(CTransaction(), chosen.funding.read_text())
    check_unknown_spend(test, lab, opened, original, height + 1, chosen)
    # Simulate a feed missing the witness locally, without sending it to
    # the node. The txid by itself must never activate a known successor.
    incomplete = watch("pending", tx=original.serialize_without_witness().hex())
    assert incomplete["position"] is None
    row = incomplete["contracts"][before]
    assert row["spend"] is None
    assert row["observation"]["classification"]["status"] == "unclassified"
    assert row["observation"]["info"]["txid"] == original.txid_hex
    assert row["observation"]["wtxid"] != original.wtxid_hex
    assert incomplete == watch("read")

    # Replay the observed pending transactions before applying their blocks.
    pending = watch("pending", tx=chosen.funding.read_text())
    assert pending["contracts"][before]["observation"]["wtxid"] == original.wtxid_hex
    watch("recover", approved=before, wtxid=row["observation"]["wtxid"], reject=True)
    verify(pending, first, second, original.vout[0].nValue)
    assert pending["contracts"][first]["status"] == "unconfirmed"
    assert pending["position"]["confirmed"] == active
    candidate = pending["position"]["projected"]
    assert candidate["contract_id"] == first and candidate["event_id"] == chosen.event
    assert candidate["confirmations"] == 0 and candidate["state"] == "locked"
    updated = connect(height + 1)
    verify(updated, first, second, original.vout[0].nValue)
    assert updated["position"]["confirmed"] == {**candidate, "confirmations": 1}
    assert updated["position"]["confirmed"] == updated["position"]["projected"]
    branch = connect(height + 2)
    verify(branch, first, second, 0)
    assert branch["contracts"][first]["spend"]["label"] == "repay"
    assert branch["position"]["confirmed"] == {
        "state": "spent",
        "contract_id": first,
        "txid": payoff.txid_hex,
        "confirmations": 1,
    }
    assert branch == watch("read")

    # On this disposable node invalidate the first top-up block, then explicitly
    # mine the other preapproved option and grow its branch by an extra block.
    original_block = node.getblockhash(height + 1)
    node.invalidateblock(original_block)
    assert node.getbestblockhash() == tip["hash"]
    alternative = from_hex(CTransaction(), alternate.funding.read_text())
    test.generateblock(node, test.wallet.get_address(), [alternate.funding.read_text()])
    assert alternative.txid_hex in node.getblock(node.getbestblockhash())["tx"]
    assert node.gettxout(original.txid_hex, 0) is None
    assert node.gettxout(payoff.txid_hex, 0) is None
    confirmed = node.getrawtransaction(
        alternative.txid_hex, False, node.getbestblockhash()
    ).encode()
    amount = alternative.vout[0].nValue
    assert amount != original.vout[0].nValue
    alternate_claim = from_hex(
        CTransaction(),
        lab.settle(alternate, alternate.borrower, "repay", confirmed).decode(),
    )
    test.mine(alternate_claim)
    assert alternate_claim.vout[0].nValue == amount - 10_000
    assert alternate_claim.vout[0].scriptPubKey.hex() == lab.refund
    test.generate(test.wallet, 1)
    new_tip = reference(height + 3)
    node.reconsiderblock(original_block)
    assert node.getbestblockhash() == new_tip["hash"]
    blocks = [raw_block(h) for h in range(height + 1, height + 4)]

    # Neither a deep reorg nor an incomplete replacement may overwrite the
    # last good snapshot. Check its contents on disk before opening it again.
    saved = snapshot.read_bytes()
    watch("reorg", ancestor=anchor, blocks=[], reject=True)
    watch("reorg", ancestor=tip, blocks=[blocks[0], blocks[2]], reject=True)
    assert snapshot.read_bytes() == saved
    assert watch("read") == branch

    # Stop on the competing loan before replaying its payoff. A restart must
    # pick up this branch's event and never the old opening or the old tip.
    flipped = watch("reorg", ancestor=tip, blocks=blocks[:1])
    assert flipped["position"]["confirmed"] == {
        "state": "locked",
        "contract_id": second,
        "event_id": alternate.event,
        "collateral_sats": amount,
        "confirmations": 1,
    }
    assert flipped == watch("read")
    # Rewind to the saved snapshot, then replay the entire fork atomically.
    snapshot.write_bytes(saved)
    replaced = watch("reorg", ancestor=tip, blocks=blocks)
    verify(replaced, second, first, 0)
    assert replaced["tip"] == new_tip
    assert replaced["position"]["confirmed"] == {
        "state": "spent",
        "contract_id": second,
        "txid": alternate_claim.txid_hex,
        "confirmations": 2,
    }
    assert replaced["contracts"][second]["spend"]["label"] == "repay"
    assert replaced["contracts"][second]["confirmations"] == 3
    assert watch("read") == replaced
    watch("recover", approved=first, wtxid=payoff.wtxid_hex, reject=True)
    restored = watch("recover", approved=second, wtxid=alternate_claim.wtxid_hex)
    assert restored["tx"] == alternate_claim.serialize().hex()
    compact = watch("checkpoint", height=new_tip["height"])
    assert compact["retained"] == 0
    assert compact["contracts"] == replaced["contracts"]
    assert compact["position"] == replaced["position"]
    assert watch("read") == compact
    test.log.info(
        "%s fork replay: %d to %d sats, replaced two blocks with three, correct payout %d sats, "
        "confirmed and pending events tracked independently, stale option unseen, no double count, checkpoint retained all witnessed decisions",
        lab.profile,
        original.vout[0].nValue,
        amount,
        alternate_claim.vout[0].nValue,
    )
