"""A rolling loan exercised with fresh applications, keys and chain data at each step.

Use through tools/regtest.sh --renewals N --report NEW.csv. Everything except
the aggregate CSV is discarded. Each row is a fresh loan on a private chain.
"""

import csv
import hashlib
import tempfile
import time
from pathlib import Path

from backup_drill import Drill
from node_rules import PROFILES
from participants import Lab, coin, invoke, save
from test_framework.messages import CTransaction, from_hex


def outpoint(tx, index):
    return coin(
        f"{tx.txid_hex}:{index}",
        tx.vout[index].nValue,
        tx.vout[index].scriptPubKey.hex(),
    )


def observe(test, tx):
    raw = test.node.getrawtransaction(tx.txid_hex, False, test.node.getbestblockhash())
    assert raw == tx.serialize().hex()
    return raw.encode()


def run_loan(test, root, profile, mode, updates, outcome):
    start = time.monotonic()
    lab = Lab(test.hdk.parent, root, profile, recipients=10)
    assert len(set(lab.recipients.values())) == 10
    amount = 13_010_000
    source = test.wallet.send_to(
        from_node=test.node, scriptPubKey=bytes.fromhex(lab.script), amount=amount
    )
    test.generate(test.wallet, 1)
    first = coin(f"{source['txid']}:{source['sent_vout']}", amount, lab.script)
    party_mode = {"mixed": mode == "mixed", "stateless": mode == "stateless"}
    position = lab.prepare(
        "open", [first], 10_000_000, 3_000_000, checks=True, **party_mode
    )
    current = from_hex(CTransaction(), position.funding.read_text())
    test.mine(current)
    observed = observe(test, current)
    history = hashlib.sha256()
    drill = Drill() if test.options.recovery_drill else None
    ids = set()
    recipients = set()

    def record(position, tx):
        approved = position.approved.read_text().strip()
        lender = position.payouts["liquidate"][0]["script_pubkey"]
        assert approved not in ids and lender not in recipients
        ids.add(approved)
        recipients.add(lender)
        history.update(bytes.fromhex(approved))
        history.update(bytes.fromhex(tx.txid_hex))
        assert tx.vout[1].scriptPubKey.hex() == lab.script
        assert len(tx.vout) == 2

    record(position, current)
    sizes = []
    increases = decreases = disconnects = 0
    initial_height = test.node.getblockcount()
    for seq in range(1, updates + 1):
        # Recycle the wallet change. Only output zero is collateral. Alternate
        # the predecessor's position to catch accidental input-zero assumptions.
        delta = (150_000, 0, -150_000, 0)[(seq - 1) % 4]
        increases += int(delta > 0)
        decreases += int(delta < 0)
        locked = current.vout[0].nValue + delta
        change = current.vout[1].nValue - delta - 10_000
        inputs = [outpoint(current, 0), outpoint(current, 1)]
        if seq % 2:
            inputs.reverse()
        successor = lab.prepare(
            f"update-{seq}",
            inputs,
            locked,
            change,
            prior=position,
            checks=seq == 1 or seq % 13 == 0,
            **party_mode,
        )
        tx = from_hex(CTransaction(), successor.funding.read_text())
        assert [v.nValue for v in tx.vout] == [locked, change]
        assert locked + change == amount - 10_000 * (seq + 1)
        record(successor, tx)
        sizes.append(tx.get_vsize())
        test.mine(tx)
        confirmed = observe(test, tx)
        interpreted = test.identify(
            position.archive, position.funding, tx, successor.archive
        )
        assert interpreted["input"] == seq % 2 and interpreted["kind"] == "splice"
        assert (
            bytes(interpreted["successor"]).hex()
            == successor.approved.read_text().strip()
        )
        # Exercise a real tip disconnect and reconnection. Exclude mempool
        # reservations when checking the confirmed chain during the rollback.
        if seq % 13 == 0 or seq == updates:
            block = test.node.getbestblockhash()
            test.node.invalidateblock(block)
            assert test.node.gettxout(current.txid_hex, 0, False) is not None
            assert test.node.gettxout(tx.txid_hex, 0, False) is None
            test.node.reconsiderblock(block)
            assert test.node.getbestblockhash() == block
            assert observe(test, tx) == confirmed
            disconnects += 1
        assert test.node.gettxout(current.txid_hex, 0, False) is None
        assert test.node.gettxout(tx.txid_hex, 0, False) is not None
        # Simulate an old oracle publishing a late decision. A valid recovery
        # for that superseded loan must neither spend nor open the new loan.
        older = lab.settle(position, position.borrower, "repay", observed)
        [result] = test.node.testmempoolaccept([older.decode().strip()])
        assert not result["allowed"] and "missing-inputs" in result["reject-reason"], (
            result
        )
        late = save(position.root / "late.json", lab.decide(position, "repay"))
        invoke(
            lab.cli, "settle", successor.archive, successor.funding, late, reject=True
        )
        if drill:
            drill.rehearse(
                lab,
                position,
                position.borrower,
                observed,
                late.read_bytes(),
                older,
                successor,
            )
            if seq % 25 == 0:
                test.log.info("%s %s verified %d backups", profile, mode, seq)
        position, current, observed = successor, tx, confirmed
    assert test.node.getblockcount() == initial_height + updates
    # A fresh process only receives its own archive, a newly observed funding
    # transaction and the matching opening. No signing key is needed now.
    side = position.lender if outcome.startswith("liquidate") else position.borrower
    for directory in [position.lender, position.borrower]:
        (directory / "stateless.seed").unlink()
    raw_exit = lab.settle(position, side, outcome, observed)
    if drill:
        drill.rehearse(
            lab, position, side, observed, lab.decide(position, outcome), raw_exit
        )
    exit_tx = from_hex(CTransaction(), raw_exit.decode())
    expected = position.payouts[outcome]
    assert [(v.nValue, v.scriptPubKey.hex()) for v in exit_tx.vout] == [
        (v["value"], v["script_pubkey"]) for v in expected
    ]
    assert sum(v.nValue for v in exit_tx.vout) == current.vout[0].nValue - 10_000
    test.mine(exit_tx)
    assert test.identify(position.archive, position.funding, exit_tx) == {
        "kind": "outcome",
        "label": outcome,
        "oracles": [0],
    }
    assert test.node.gettxout(current.txid_hex, 0) is None
    assert test.node.gettxout(current.txid_hex, 1) is not None
    assert len(ids) == updates + 1 and len(recipients) == updates + 1
    history.update(bytes.fromhex(exit_tx.txid_hex))
    return {
        "profile": profile,
        "mode": mode,
        "outcome": outcome,
        "updates": updates,
        "increased": increases,
        "decreased": decreases,
        "renewed": updates - increases - decreases,
        "old_exits_rejected": updates,
        "old_receipts_rejected": updates,
        "disconnects": disconnects,
        "min_splice_vb": min(sizes),
        "max_splice_vb": max(sizes),
        "exit_vb": exit_tx.get_vsize(),
        "final_collateral_sats": current.vout[0].nValue,
        "final_change_sats": current.vout[1].nValue,
        "paid_sats": sum(v.nValue for v in exit_tx.vout),
        "final_archive_bytes": position.archive.stat().st_size,
        "elapsed_ms": int((time.monotonic() - start) * 1000),
        "history_sha256": history.hexdigest(),
        **(drill.report() if drill else {}),
    }


def exercise(test):
    options = test.options
    if not (
        1 <= options.renewals <= 260 and options.repetitions >= 1 and options.report
    ):
        raise ValueError(
            "provide --renewals 1..260, positive --repetitions and --report NEW.csv"
        )
    outcomes = [
        "repay",
        "liquidate",
        "cancel",
        *[f"liquidate-{i:02}" for i in range(1, 11)],
    ]
    count = 0
    writer = None
    with options.report.open("x", newline="") as report:
        for trial in range(options.repetitions):
            for mode in ("stateful", "mixed", "stateless"):
                for profile in PROFILES:
                    with tempfile.TemporaryDirectory() as tmp:
                        row = run_loan(
                            test,
                            Path(tmp),
                            profile,
                            mode,
                            options.renewals,
                            outcomes[count % len(outcomes)],
                        )
                    row = {"trial": trial + 1, **row}
                    if writer is None:
                        writer = csv.DictWriter(
                            report, fieldnames=row.keys(), lineterminator="\n"
                        )
                        writer.writeheader()
                    writer.writerow(row)
                    report.flush()
                    count += 1
                    test.log.info(
                        "Completed loan %d/%d, %s %s, %d renewals, %s, %d ms",
                        count,
                        3 * len(PROFILES) * options.repetitions,
                        profile,
                        mode,
                        options.renewals,
                        row["outcome"],
                        row["elapsed_ms"],
                    )
    test.log.info(
        "Verified %d loan lifecycles with %d splices and %d distinct contract transactions.",
        count,
        count * options.renewals,
        count * (options.renewals + 2),
    )
