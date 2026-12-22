"""Exercise the same numeric loan before and after a cooperative top-up."""

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

from node_rules import CLI_PROFILES, LEGACY, activation_args, check_node
from participants import observer
from test_framework.key import TaggedHash
from test_framework.messages import COIN, CTransaction, ser_string, tx_from_hex
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet

PREFIX = "01001110001"
WIDTH = len(PREFIX)
WALLET_AMOUNTS = [10_500_000, 3_000_000]
FEE = 10_000
BAD_SIG = "Invalid SHRINCS signature"
BAD_PATH = "Witness program hash mismatch"
BAD_QUORUM = "Script failed an OP_VERIFY operation"


def stack(tx, index=0):
    return tx.wit.vtxinwit[index].scriptWitness.stack


def proof(tx, index, profile):
    """Recompute the spent P2MR program using the published branch in the witness."""
    script, control = stack(tx, index)[-2:]
    assert control[0] == {"typed": 0xC3, "hashcover": 0xC1}[profile]
    assert len(control) >= 33 and len(control) % 32 == 1
    root = TaggedHash("TapLeaf", bytes([control[0] & 0xFE]) + ser_string(script))
    for offset in range(1, len(control), 32):
        sibling = control[offset : offset + 32]
        root = TaggedHash("TapBranch", b"".join(sorted([root, sibling])))
    return "5220" + root.hex()


def flip(tx, index, slot):
    """Flip one bit in a signature or the last authentication sibling."""
    changed = CTransaction(tx)
    witness = stack(changed, index)
    item = bytearray(witness[slot])
    item[-2] ^= 1
    witness[slot] = bytes(item)
    assert changed.txid == tx.txid and changed.wtxid != tx.wtxid
    return changed


def masked(unanimous, omit):
    """Keep real, position-correct committed openings. Empty only the omitted slots."""
    test = CTransaction(unanimous)
    witness = stack(test)
    assert len(witness) == 4 + WIDTH * 3
    pushes = [d for d in CScript(witness[-2]) if isinstance(d, bytes) and len(d) == 32]
    # First push binds the offer. The next 33 commit to row-major prefix openings.
    assert len(pushes) == 1 + WIDTH * 3
    counts = [0] * 3
    columns = [0] * WIDTH
    for i, digest in enumerate(pushes[1:]):
        row, bit = divmod(i, WIDTH)
        opening = witness[-3 - i]
        assert len(opening) == 32 and hashlib.sha256(opening).digest() == digest
        if omit(row, bit):
            witness[-3 - i] = b""
        else:
            counts[row] += 1
            columns[bit] += 1
    assert test.txid == unanimous.txid
    return test, counts, columns


def check_exit_view(view, loan, tx, *, partial, block=None, depth=0):
    """Compare the complete observer row with this independently mined or relayed tx."""
    numeric = {
        "kind": "numeric",
        "prefix": PREFIX,
        "first": 20_000,
        "last": 20_031,
        "oracles": [0, 2],
    }
    status = {"state": "unconfirmed"}
    if block is not None:
        status = {"state": "confirmed", "block": block, "confirmations": depth}
    classification = {"status": "canonical", "spend": numeric}
    if partial:
        classification.update(status="noncanonical", partial_oracles=[1])
    assert view["balance_sats"] == (0 if depth else 12_000_000)
    assert view["contracts"][loan] == {
        "status": "spent" if depth else "spending",
        "confirmations": 2 + depth,
        "spend": None if partial else numeric,
        "observation": {
            "info": {"txid": tx.txid_hex, "input_index": 0, "status": status},
            "wtxid": tx.wtxid_hex,
            "classification": classification,
        },
    }
    assert view["position"]["projected"] == {
        "state": "spent",
        "contract_id": loan,
        "txid": tx.txid_hex,
        "confirmations": depth,
    }
    if depth:
        assert view["position"]["confirmed"] == view["position"]["projected"]
    else:
        assert view["position"]["confirmed"]["state"] == "locked"
        assert view["position"]["confirmed"]["confirmations"] == 2


def check_recovery(watch, loan, active, other, view):
    """The txid is ambiguous. Only the current witness may be exported."""
    assert active.txid == other.txid and active.wtxid != other.wtxid
    evidence = watch("recover", approved=loan, wtxid=active.wtxid_hex)
    assert evidence == {
        "tip": view["tip"],
        "info": view["contracts"][loan]["observation"]["info"],
        "wtxid": active.wtxid_hex,
        "tx": active.serialize().hex(),
    }
    watch("recover", approved=loan, wtxid=other.wtxid_hex, reject=True)
    assert watch("read") == view


def summarize(view, old_id, new_id):
    """Collect the same public fields at each restart, excluding per-run identifiers."""
    lock, topup = (view["contracts"][i] for i in (old_id, new_id))
    stage = {
        "balance_sats": view["balance_sats"],
        "retained": view["retained"],
        "lock_status": lock["status"],
        "lock_confirmations": lock["confirmations"],
        "topup_status": topup["status"],
        "topup_confirmations": topup["confirmations"],
        "confirmed": view["position"]["confirmed"]["state"],
        "projected": view["position"]["projected"]["state"],
    }
    if observation := topup["observation"]:
        classification = observation["classification"]
        stage.update(
            classification=classification["status"],
            complete_voters=classification["spend"]["oracles"],
            partial_oracles=classification.get("partial_oracles", []),
            spend_confirmations=observation["info"]["status"].get("confirmations", 0),
            strict_match=topup["spend"] is not None,
        )
    return stage


class Replay(BitcoinTestFramework):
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

    def check_coin(self, point, sats, script):
        txid, vout = point
        coin = self.node.gettxout(txid, vout, False)
        assert coin and coin["confirmations"] >= 1 and coin["value"] * COIN == sats
        assert coin["scriptPubKey"]["hex"] == script

    def check_tx(self, tx, inputs, outputs):
        assert [(f"{v.prevout.hash:064x}", v.prevout.n) for v in tx.vin] == inputs
        assert [(v.nValue, v.scriptPubKey.hex()) for v in tx.vout] == outputs
        for i, point in enumerate(inputs):
            program = self.node.gettxout(*point, False)["scriptPubKey"]["hex"]
            assert proof(tx, i, self.profile) == program

    def accept(self, tx):
        [result] = self.node.testmempoolaccept([tx.serialize().hex()])
        assert result["allowed"], result
        assert result["txid"] == tx.txid_hex and result["wtxid"] == tx.wtxid_hex
        assert (
            result["fees"]["base"] * COIN == FEE and result["vsize"] == tx.get_vsize()
        )

    def reject(self, case, tx, reason):
        raw = tx.serialize().hex()
        [result] = self.node.testmempoolaccept([raw])
        assert not result["allowed"], (case, result)
        if reason in (BAD_SIG, BAD_PATH, BAD_QUORUM):
            reason = f"mempool-script-verify-flag-failed ({reason})"
        assert result["reject-reason"] == reason, (case, result)
        self.rejections[case] = result["reject-reason"]
        return raw

    def mine(self, tx, inputs, outputs):
        self.check_tx(tx, inputs, outputs)
        self.accept(tx)
        raw = tx.serialize().hex()
        assert self.node.sendrawtransaction(raw) == tx.txid_hex
        [block] = self.generate(self.wallet, 1)
        mined = self.node.getrawtransaction(tx.txid_hex, False, block)
        assert mined == raw and tx_from_hex(mined).wtxid == tx.wtxid
        for point in inputs:
            assert self.node.gettxout(*point, False) is None
        for i, (sats, script) in enumerate(outputs):
            self.check_coin((tx.txid_hex, i), sats, script)
        return mined

    def ref(self, height):
        return {"height": height, "hash": self.node.getblockhash(height)}

    def raw_block(self, height):
        return self.node.getblock(self.node.getblockhash(height), 0)

    def check_rejected(self, tx, reason):
        [result] = self.node.testmempoolaccept([tx.serialize().hex()])
        assert not result["allowed"], result
        assert result["reject-reason"] == reason, result

    def exercise(self, sdk):
        scripts = json.loads(sdk.stdout.readline())
        assert len(set(scripts.values())) == 3
        wallet, lender, borrower = (
            scripts[k] for k in ("wallet", "lender", "borrower")
        )
        coins = []
        for amount in WALLET_AMOUNTS:
            sent = self.wallet.send_to(
                from_node=self.node,
                scriptPubKey=bytes.fromhex(wallet),
                amount=amount,
                fee=5_000,
            )
            coins.append((sent["txid"], sent["sent_vout"]))
        self.generate(self.wallet, 1)
        for point, amount in zip(coins, WALLET_AMOUNTS):
            self.check_coin(point, amount, wallet)
        h_anchor = self.node.getblockcount()
        anchor = self.ref(h_anchor)
        deadline = h_anchor + 3
        sdk.stdin.write(json.dumps([[f"{t}:{i}" for t, i in coins], deadline]) + "\n")
        sdk.stdin.flush()
        msg = json.loads(sdk.stdout.readline())
        archives = msg.pop("archives")
        assert len(archives) == 2
        txs = {k: tx_from_hex(v) for k, v in msg.items()}
        lock, prior, topup, exit_tx, timeout, full = (
            txs[name]
            for name in ("lock", "prior", "topup", "exit", "timeout", "unanimous")
        )
        old, new = (lock.txid_hex, 0), (topup.txid_hex, 0)
        # The two collateral scripts must match the actual successor/spending proofs.
        lock_outputs = [(10_000_000, proof(topup, 1, self.profile)), (490_000, wallet)]
        topup_outputs = [
            (12_000_000, proof(exit_tx, 0, self.profile)),
            (990_000, wallet),
        ]
        assert lock_outputs[0][1] != topup_outputs[0][1]
        payouts = [(4_000_000, lender), (7_990_000, borrower)]

        work_dir = Path(self.options.tmpdir) / f"observer-{self.profile}"
        work_dir.mkdir(parents=True, exist_ok=True)
        contracts = []
        for label, entry in zip(("lock", "topup"), archives):
            archive_path = work_dir / f"{label}.archive"
            archive_path.write_bytes(bytes.fromhex(entry["wire"]))
            contracts.append(
                {"archive": str(archive_path), "approved": entry["approved"]}
            )
        old_id, new_id = (entry["approved"] for entry in contracts)
        watcher = Path("target/release/examples/watch")
        snap = work_dir / "tracker.json"
        watch = observer(watcher, snap, contracts)

        started = watch("start", anchor=anchor)
        assert started["tip"] == anchor and started["floor"] == anchor
        assert started["retained"] == 0 and started["balance_sats"] == 0
        assert started["contracts"][old_id]["status"] == "unseen"
        assert started["contracts"][new_id]["status"] == "unseen"
        assert started["position"] == {
            "confirmed": {"state": "unseen"},
            "projected": {"state": "unseen"},
        }

        mined = {"lock": self.mine(lock, [coins[0]], lock_outputs)}
        h_lock = self.node.getblockcount()
        assert h_lock == h_anchor + 1
        after_lock = watch("connect", height=h_lock, block=self.raw_block(h_lock))
        assert after_lock["balance_sats"] == 10_000_000
        assert after_lock["retained"] == 1
        assert after_lock["contracts"][old_id] == {
            "status": "confirmed",
            "confirmations": 1,
            "spend": None,
            "observation": None,
        }
        assert after_lock["contracts"][new_id]["status"] == "unseen"
        assert after_lock["position"]["confirmed"]["state"] == "locked"
        assert after_lock["position"]["confirmed"]["contract_id"] == old_id
        assert after_lock["position"]["confirmed"]["confirmations"] == 1
        assert (
            after_lock["position"]["projected"] == after_lock["position"]["confirmed"]
        )

        self.check_tx(prior, [old], [(9_990_000, lender)])
        self.accept(prior)

        bad_topups = []
        for name, index, slot, reason in [
            ("wallet_signature", 0, 0, BAD_SIG),
            ("lender_approval", 1, 0, BAD_SIG),
            ("borrower_approval", 1, 1, BAD_SIG),
            ("joint_path", 1, -1, BAD_PATH),
        ]:
            bad_topups.append(self.reject(name, flip(topup, index, slot), reason))
        moved = CTransaction(topup)
        moved.vout[0].nValue -= 1
        moved.vout[1].nValue += 1
        bad_topups.append(self.reject("one_sat_to_change", moved, BAD_SIG))
        mined["topup"] = self.mine(topup, [coins[1], old], topup_outputs)
        h_topup = self.node.getblockcount()
        assert h_topup == h_anchor + 2
        self.reject("predecessor_after_topup", prior, "missing-inputs")

        after_topup = watch("connect", height=h_topup, block=self.raw_block(h_topup))
        assert after_topup["balance_sats"] == 12_000_000
        assert after_topup["retained"] == 2
        old_after_topup = after_topup["contracts"][old_id]
        assert old_after_topup["status"] == "spent"
        assert old_after_topup["confirmations"] == 2
        assert old_after_topup["spend"]["kind"] == "splice"
        assert old_after_topup["spend"]["input"] == 1
        assert bytes(old_after_topup["spend"]["successor"]).hex() == new_id
        assert old_after_topup["observation"] == {
            "info": {
                "txid": topup.txid_hex,
                "input_index": 1,
                "status": {
                    "state": "confirmed",
                    "block": self.ref(h_topup),
                    "confirmations": 1,
                },
            },
            "wtxid": topup.wtxid_hex,
            "classification": {
                "status": "canonical",
                "spend": old_after_topup["spend"],
            },
        }
        assert after_topup["contracts"][new_id] == {
            "status": "confirmed",
            "confirmations": 1,
            "spend": None,
            "observation": None,
        }
        assert after_topup["position"]["confirmed"]["state"] == "locked"
        assert after_topup["position"]["confirmed"]["contract_id"] == new_id
        assert after_topup["position"]["confirmed"]["confirmations"] == 1

        assert (
            self.node.getblockcount() == deadline - 1 and timeout.nLockTime == deadline
        )
        self.check_tx(timeout, [new], [(11_990_000, borrower)])
        self.reject("timeout_early", timeout, "non-final")
        self.generate(self.wallet, 1)
        h_mature = self.node.getblockcount()
        assert h_mature == deadline
        self.accept(timeout)

        pre_exit_ref = self.ref(h_mature)
        pre_exit = watch("connect", height=h_mature, block=self.raw_block(h_mature))
        assert pre_exit["balance_sats"] == 12_000_000
        assert pre_exit["contracts"][old_id]["confirmations"] == 3
        assert pre_exit["contracts"][new_id]["confirmations"] == 2
        pre_exit_cp = watch("checkpoint", height=h_mature)
        assert pre_exit_cp["retained"] == 0
        assert (
            pre_exit_cp["floor"] == pre_exit_ref and pre_exit_cp["tip"] == pre_exit_ref
        )
        assert pre_exit_cp["contracts"] == pre_exit["contracts"]
        assert pre_exit_cp["position"] == pre_exit["position"]
        assert watch("read") == pre_exit_cp

        self.check_tx(full, [new], payouts)
        self.accept(full)
        variants = {full.wtxid}
        for absent in range(3):
            pair, rows, columns = masked(
                full, lambda row, bit, absent=absent: row == absent
            )
            assert rows.count(WIDTH) == 2 and columns == [2] * WIDTH
            self.accept(pair)
            variants.add(pair.wtxid)
            if absent == 1:
                assert pair.serialize() == exit_tx.serialize()
        assert len(variants) == 4

        bad_exits = [self.reject("numeric_path", flip(exit_tx, 0, -1), BAD_PATH)]
        matrix = {}
        for complete in (0, 1):
            # Omit one opening per column, rotating among three or just two rows.
            partial_bad, counts, columns = masked(
                full,
                lambda row, bit, complete=complete: (
                    row == complete + bit % (3 - complete)
                ),
            )
            assert columns == [2] * WIDTH and counts.count(WIDTH) == complete
            case = f"complete_rows_{complete}"
            bad_exits.append(self.reject(case, partial_bad, BAD_QUORUM))
            matrix[case] = counts

        # With two valid rows, Script ignores a partial third. The SDK strict
        # reader requires each row to be either empty or complete. Confirm this
        # noncanonical witness on-chain, observe it via the restarting tracker,
        # checkpoint, then reorg to the canonical witness with the same txid.
        partial, counts, columns = masked(full, lambda row, bit: row == 1 and bit > 0)
        assert counts == [WIDTH, 1, WIDTH] and min(columns) == 2
        self.accept(partial)
        assert partial.txid == exit_tx.txid and partial.wtxid != exit_tx.wtxid
        # The pending feed is simulated. The subsequent blocks come from the node.
        pending_partial = watch("pending", tx=partial.serialize().hex())
        check_exit_view(pending_partial, new_id, partial, partial=True)
        check_recovery(watch, new_id, partial, exit_tx, pending_partial)
        pending_canonical = watch("pending", tx=exit_tx.serialize().hex())
        check_exit_view(pending_canonical, new_id, exit_tx, partial=False)
        check_recovery(watch, new_id, exit_tx, partial, pending_canonical)

        mined_partial_hex = self.mine(partial, [new], payouts)
        assert mined_partial_hex == partial.serialize().hex()
        h_exit = self.node.getblockcount()
        assert h_exit == h_mature + 1
        partial_block_ref = self.ref(h_exit)
        self.check_rejected(timeout, "missing-inputs")

        partial_block = self.raw_block(h_exit)
        confirmed_partial = watch("connect", height=h_exit, block=partial_block)
        assert confirmed_partial["tip"] == partial_block_ref
        assert confirmed_partial["retained"] == 1
        assert confirmed_partial["balance_sats"] == 0
        assert confirmed_partial["contracts"][old_id]["confirmations"] == 4
        check_exit_view(
            confirmed_partial,
            new_id,
            partial,
            partial=True,
            block=partial_block_ref,
            depth=1,
        )
        check_recovery(watch, new_id, partial, exit_tx, confirmed_partial)

        # Checkpoint a copy of the saved snapshot at the partial spend height to
        # verify compacted history retains the noncanonical witness and wtxid.
        partial_cp_snap = work_dir / "partial-checkpoint.json"
        shutil.copyfile(snap, partial_cp_snap)
        watch_partial_cp = observer(watcher, partial_cp_snap, contracts)
        partial_cp = watch_partial_cp("checkpoint", height=h_exit)
        assert partial_cp["retained"] == 0
        assert partial_cp["floor"] == partial_block_ref
        assert partial_cp["tip"] == partial_block_ref
        assert partial_cp["balance_sats"] == 0
        assert partial_cp["contracts"] == confirmed_partial["contracts"]
        assert partial_cp["position"] == confirmed_partial["position"]
        check_recovery(watch_partial_cp, new_id, partial, exit_tx, partial_cp)

        # Disconnect the partial-exit block on this disposable node and confirm
        # the canonical two-oracle exit (same txid, different wtxid) on a longer
        # branch so chainwork selects it after reconsiderblock.
        self.node.invalidateblock(partial_block_ref["hash"])
        assert self.node.getbestblockhash() == pre_exit_ref["hash"]
        self.check_coin(new, 12_000_000, topup_outputs[0][1])
        self.check_tx(exit_tx, [new], payouts)
        canonical_gen = self.generateblock(
            self.node, self.wallet.get_address(), [exit_tx.serialize().hex()]
        )
        canonical_block_hash = canonical_gen["hash"]
        assert canonical_block_hash != partial_block_ref["hash"]
        assert self.node.getblockcount() == h_exit
        canonical_block_ref = self.ref(h_exit)
        assert canonical_block_ref["hash"] == canonical_block_hash
        mined_exit = self.node.getrawtransaction(
            exit_tx.txid_hex, False, canonical_block_hash
        )
        assert mined_exit == exit_tx.serialize().hex()
        assert tx_from_hex(mined_exit).wtxid == exit_tx.wtxid
        assert self.node.gettxout(*new, False) is None
        for i, (sats, script) in enumerate(payouts):
            self.check_coin((exit_tx.txid_hex, i), sats, script)
        self.generate(self.wallet, 1)
        h_reorg_tip = self.node.getblockcount()
        assert h_reorg_tip == h_exit + 1
        reorg_tip_ref = self.ref(h_reorg_tip)
        self.node.reconsiderblock(partial_block_ref["hash"])
        assert self.node.getbestblockhash() == reorg_tip_ref["hash"]
        assert self.node.getrawmempool() == []
        mined["exit"] = mined_exit
        self.reject("timeout_after_exit", timeout, "missing-inputs")

        canonical_blocks = [self.raw_block(h_exit), self.raw_block(h_reorg_tip)]
        saved_partial_bytes = snap.read_bytes()
        watch("reorg", ancestor=anchor, blocks=[], reject=True)
        watch("reorg", ancestor=pre_exit_ref, blocks=[canonical_blocks[1]], reject=True)
        assert snap.read_bytes() == saved_partial_bytes
        assert watch("read") == confirmed_partial

        # Verify clean disconnect to the checkpoint floor returns the loan to locked.
        disconnected = watch("reorg", ancestor=pre_exit_ref, blocks=[])
        assert disconnected["tip"] == pre_exit_ref
        assert disconnected["retained"] == 0
        assert disconnected["balance_sats"] == 12_000_000
        assert disconnected["contracts"][new_id] == {
            "status": "confirmed",
            "confirmations": 2,
            "spend": None,
            "observation": None,
        }
        assert disconnected["position"]["confirmed"]["state"] == "locked"
        assert disconnected["position"]["confirmed"]["contract_id"] == new_id
        assert disconnected["position"]["confirmed"]["confirmations"] == 2
        watch("recover", approved=new_id, wtxid=partial.wtxid_hex, reject=True)
        assert watch("read") == disconnected

        # Restore the confirmed-partial snapshot and reorg atomically to the
        # canonical branch with the same txid and a different active wtxid.
        snap.write_bytes(saved_partial_bytes)
        reorged = watch("reorg", ancestor=pre_exit_ref, blocks=canonical_blocks)
        assert reorged["tip"] == reorg_tip_ref
        assert reorged["retained"] == 2
        assert reorged["balance_sats"] == 0
        assert reorged["contracts"][old_id]["confirmations"] == 5
        check_exit_view(
            reorged, new_id, exit_tx, partial=False, block=canonical_block_ref, depth=2
        )
        check_recovery(watch, new_id, exit_tx, partial, reorged)

        final_cp = watch("checkpoint", height=h_reorg_tip)
        assert final_cp["retained"] == 0
        assert final_cp["floor"] == reorg_tip_ref and final_cp["tip"] == reorg_tip_ref
        assert final_cp["balance_sats"] == 0
        assert final_cp["contracts"] == reorged["contracts"]
        assert final_cp["position"] == reorged["position"]

        # A second consumer can replay the actual blocks after the node exits.
        # Export public test data only and never overwrite an existing record.
        if export_dir := os.getenv("HDK_NODE_EXPORT"):
            record = {
                "anchor": anchor,
                "archives": archives,
                "common": [self.raw_block(h) for h in range(h_lock, h_exit)],
                "first": partial_block,
                "replacement": canonical_blocks,
            }
            with (Path(export_dir) / f"{self.profile}.json").open("x") as output:
                json.dump(record, output)
        check_recovery(watch, new_id, exit_tx, partial, final_cp)

        payload = dict(
            mined,
            bad_topups=bad_topups,
            bad_exits=bad_exits,
            partial=mined_partial_hex,
            snapshots={
                "partial": str(partial_cp_snap),
                "canonical": str(snap),
            },
        )
        output, _ = sdk.communicate(json.dumps(payload) + "\n", timeout=60)
        assert sdk.returncode == 0
        decoded = json.loads(output)
        for name, first in [("prior", 19_968), ("mined", 20_000)]:
            assert decoded[name] == {
                "kind": "numeric",
                "prefix": f"{first:016b}"[:WIDTH],
                "first": first,
                "last": first + 31,
                "oracles": [0, 2],
            }, decoded
        assert decoded["mined"]["prefix"] == PREFIX
        checks = {
            "rejections": self.rejections,
            "openings_per_row_with_two_matches_per_bit": matrix,
            "canonical_witnesses_accepted": len(variants),
            "partial_third_row": {"testmempoolaccept": True, "identify_spend": False},
            "restored_exit": decoded["mined"],
            "restored_splice_input": 1,
            "restored_funding_verified": list(mined)[:2],
            "mature_timeout_accepted": True,
            "prior_exit_accepted_before_topup": True,
            "confirmed_payout_sats": [v.nValue for v in exit_tx.vout],
        }
        sizes = {
            k: {"weight": txs[k].get_weight(), "vbytes": txs[k].get_vsize()}
            for k in mined
        }
        stages = {
            "after_lock": after_lock,
            "after_topup": after_topup,
            "pre_exit_checkpoint": pre_exit_cp,
            "pending_partial": pending_partial,
            "pending_canonical_same_txid": pending_canonical,
            "confirmed_partial": confirmed_partial,
            "partial_checkpoint": partial_cp,
            "disconnected_partial": disconnected,
            "reorged_canonical": reorged,
            "final_checkpoint": final_cp,
        }
        observer_report = {
            "partial_openings_per_row": counts,
            "same_txid_distinct_wtxid": partial.txid == exit_tx.txid
            and partial.wtxid != exit_tx.wtxid,
            "partial_confirmed_on_node": mined_partial_hex == partial.serialize().hex(),
            "partial_confirmed_payout_sats": [v.nValue for v in partial.vout],
            "rust_tracker_api": decoded["tracker"],
            "watch_stages": {
                name: summarize(view, old_id, new_id) for name, view in stages.items()
            },
            "recovery": {
                "exact_active_witness_exported": True,
                "other_witness_same_txid_refused": True,
                "disconnected_spend_refused": True,
                "guard_rejections_preserved_snapshot": True,
            },
        }
        partial_size = {
            "weight": partial.get_weight(),
            "vbytes": partial.get_vsize(),
        }
        return checks, sizes, observer_report, partial_size

    def run_test(self):
        self.node = self.nodes[0]
        assert self.node.getblockchaininfo()["chain"] == "regtest"
        assert not self.node.getnetworkinfo()["networkactive"]
        assert self.node.getconnectioncount() == 0
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, 110)
        check_node(self.node)
        reports, sizes, observer_reports, partial_sizes = {}, {}, {}, {}
        for profile in CLI_PROFILES:
            self.profile = profile
            self.rejections = {}
            with subprocess.Popen(
                ["target/release/hdk-node-replay", profile],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            ) as sdk:
                (
                    reports[profile],
                    sizes[profile],
                    observer_reports[profile],
                    partial_sizes[profile],
                ) = self.exercise(sdk)
            self.log.info(
                "%s confirmed lock, top-up, noncanonical [11,1,11] exit and canonical reorg",
                profile,
            )
        if LEGACY:
            assert reports["typed"] == reports["hashcover"]
            assert observer_reports["typed"] == observer_reports["hashcover"]
        summary = {"mined": sizes, "checked_in_each_profile": reports["hashcover"]}
        observer_summary = {
            "partial_exit": partial_sizes,
            "checked_in_each_profile": observer_reports["hashcover"],
        }
        for filename, result, key in (("summary.json", summary, "mined"), ("observer.json", observer_summary, "partial_exit")):
            expected = json.loads(Path(filename).read_text())
            if not LEGACY:
                del expected[key]["typed"]
            assert result == expected, (filename, result, expected)
        Path("target/latest.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n"
        )
        Path("target/observer.json").write_text(
            json.dumps(observer_summary, indent=2, sort_keys=True) + "\n"
        )


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions must be enabled")
    Replay(__file__).main()
