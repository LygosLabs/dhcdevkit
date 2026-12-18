"""Self-contained disconnected SHRINCSnet regtest for fixed-step HDK ladders."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

from test_framework.key import TaggedHash
from test_framework.messages import COIN, CTransaction, ser_string, tx_from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet
from node_rules import CLI_PROFILES, LEGACY, activation_args, check_node

ROOT = Path(__file__).resolve().parent
BIN = ROOT / "target/release/hdk-ladder-test"

BAD_SIG = "mempool-script-verify-flag-failed (Invalid SHRINCS signature)"
BAD_PATH = "mempool-script-verify-flag-failed (Witness program hash mismatch)"
BAD_OPENING = "mempool-script-verify-flag-failed (Script failed an OP_EQUALVERIFY operation)"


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


def clone_tx(tx):
    return tx_from_hex(tx.serialize().hex())


def flip_witness(tx, slot):
    """Flip one bit in a signature or control block without changing txid."""
    changed = clone_tx(tx)
    wit = stack(changed)
    item = bytearray(wit[slot])
    item[-2] ^= 1
    wit[slot] = bytes(item)
    assert changed.txid == tx.txid and changed.wtxid != tx.wtxid
    return changed


def replace_opening(tx, new_opening_hex):
    """Replace the 32-byte oracle opening at witness[-3]."""
    changed = clone_tx(tx)
    wit = stack(changed)
    assert len(wit[-3]) == 32
    new_bytes = bytes.fromhex(new_opening_hex)
    assert len(new_bytes) == 32 and new_bytes != wit[-3]
    wit[-3] = new_bytes
    assert changed.txid == tx.txid and changed.wtxid != tx.wtxid
    return changed


def replace_output_script(tx, vout, new_script_hex):
    changed = clone_tx(tx)
    new_script = bytes.fromhex(new_script_hex)
    assert changed.vout[vout].scriptPubKey != new_script
    changed.vout[vout].scriptPubKey = new_script
    return changed


def decrement_output_value(tx, vout, delta=1):
    changed = clone_tx(tx)
    changed.vout[vout].nValue -= delta
    return changed


def replace_signature(tx, slot, new_sig_bytes):
    changed = clone_tx(tx)
    wit = stack(changed)
    assert wit[slot] != new_sig_bytes
    wit[slot] = new_sig_bytes
    return changed


def portable_review(mode, bundle, funding_hex, vout, confirmed):
    """Check independently supplied funding and actual block witnesses in the offline client."""
    verifier = os.environ.get("DHC_VERIFY")
    if not verifier:
        return
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "archive.json").write_text(bundle["archive"])
        (root / "policy.json").write_text(json.dumps(bundle["policy"]))
        (root / "funding.hex").write_text(funding_hex)
        args = [
            "node", verifier, "--ladder", "archive.json", "--policy", "policy.json",
            "--observed", "funding.hex", "--vout", str(vout),
        ]
        for name, raw in confirmed.items():
            (root / name).write_text(raw)
            args.extend(["--spend", name])
        result = json.loads(subprocess.check_output(args, cwd=root))
        assert result["verdict"] == "match" and result["delivery"]["mode"] == mode
        assert result["remainingSats"] == "0" and result["uncollected"] == []
        assert [h["wtxid"] for h in result["history"]] == [
            tx_from_hex(raw).wtxid_hex for raw in confirmed.values()
        ]
        assert {h["spend"]["step"]: h["spend"]["buyer"] for h in result["history"]
                if h["spend"]["kind"] == "delivery"} == {
            0: "buyer-01", 1: "buyer-02", 2: "buyer-01"
        }
        # A different witness with the same txid cannot replace the winner's proof.
        bad = flip_witness(tx_from_hex(confirmed["collect_0"]), 0)
        (root / "collect_0").write_text(bad.serialize().hex())
        failed = subprocess.run(args, cwd=root, capture_output=True)
        assert failed.returncode == 1 and json.loads(failed.stderr)["verdict"] == "error"


class LadderRegtest(BitcoinTestFramework):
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

    def check_coin(self, txid, vout, sats, script_hex, min_conf=1):
        coin = self.node.gettxout(txid, vout, False)
        assert coin is not None, f"missing utxo {txid}:{vout}"
        assert coin["confirmations"] >= min_conf, coin
        assert int(coin["value"] * COIN) == sats, (coin, sats)
        assert coin["scriptPubKey"]["hex"] == script_hex, (coin, script_hex)
        return coin

    def check_accept(self, tx, expected_fee_sat):
        raw = tx.serialize().hex()
        [res] = self.node.testmempoolaccept([raw])
        assert res["allowed"], res
        assert res["txid"] == tx.txid_hex and res["wtxid"] == tx.wtxid_hex
        assert res["vsize"] == tx.get_vsize(), (res, tx.get_vsize())
        decoded = self.node.decoderawtransaction(raw)
        assert decoded["vsize"] == tx.get_vsize()
        assert decoded["weight"] == tx.get_weight()
        fee_sat = int(res["fees"]["base"] * COIN)
        assert fee_sat == expected_fee_sat, (fee_sat, expected_fee_sat)
        return {
            "vbytes": tx.get_vsize(),
            "weight": tx.get_weight(),
            "fee_sat": fee_sat,
        }

    def check_reject(
        self,
        rejections,
        bad_txs,
        name,
        tx,
        expected_reason,
        record_bad=True,
        expected_detail=None,
    ):
        raw = tx.serialize().hex()
        [res] = self.node.testmempoolaccept([raw])
        assert not res["allowed"], (name, res)
        assert res["reject-reason"] == expected_reason, (name, res, expected_reason)
        if expected_detail is not None:
            assert expected_detail in res.get("reject-details", ""), (
                name,
                res,
                expected_detail,
            )
        rejections[name] = res["reject-reason"]
        if record_bad:
            bad_txs.append(raw)

    def run_scenario(self, profile, mode):
        rejections = {}
        bad_txs = []

        with subprocess.Popen(
            [str(BIN), profile, mode],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        ) as sdk:
            try:
                setup = json.loads(sdk.stdout.readline())
                funding_script = setup["funding_script"]
                funding_sats = setup["funding_sats"]
                repay_script = setup["repay_script"]
                assert funding_sats == 100_000_000
                assert len(bytes.fromhex(funding_script)) == 34
                assert funding_script.startswith("5220")
                assert len(bytes.fromhex(repay_script)) == 34
                assert repay_script.startswith("5220")

                # Fund 1 BTC into the ladder root output on the isolated regtest chain.
                sent = self.wallet.send_to(
                    from_node=self.node,
                    scriptPubKey=bytes.fromhex(funding_script),
                    amount=funding_sats,
                    fee=5_000,
                )
                funding_txid = sent["txid"]
                funding_vout = sent["sent_vout"]
                [funding_block] = self.generate(self.wallet, 1)
                funding_hex = self.node.getrawtransaction(funding_txid, False, funding_block)
                self.check_coin(funding_txid, funding_vout, funding_sats, funding_script)

                sdk.stdin.write(
                    json.dumps({"funding_outpoint": f"{funding_txid}:{funding_vout}"}) + "\n"
                )
                sdk.stdin.flush()

                bundle = json.loads(sdk.stdout.readline())
                sold_sat = bundle["sold_sat"]
                split_fee = bundle["split_fee_sat"]
                repay_fee = bundle["repay_fee_sat"]
                collect_fee = bundle["collect_fee_sat"]
                collect_scripts = bundle["collect_scripts"]
                wrong_script = bundle["wrong_recipient_script"]
                openings = bundle["openings"]
                txs = {k: tx_from_hex(v) for k, v in bundle["txs"].items()}

                split_0 = txs["split_0"]
                split_1 = txs["split_1"]
                split_2 = txs["split_2"]
                repay_0_alt = txs["repay_0_alt"]
                repay_3 = txs["repay_3"]
                split_3_alt = txs["split_3_alt"]
                collect_0 = txs["collect_0"]
                collect_1 = txs["collect_1"]
                collect_2 = txs["collect_2"]
                alt_step0_wrong_buyer = txs["alt_step0_wrong_buyer"]
                alt_step1_wrong_buyer = txs["alt_step1_wrong_buyer"]

                # Structural checks: outpoints, amounts, and P2MR proofs across all steps.
                assert (f"{split_0.vin[0].prevout.hash:064x}", split_0.vin[0].prevout.n) == (
                    funding_txid,
                    funding_vout,
                )
                assert [o.nValue for o in split_0.vout] == [sold_sat, 90_000_000]
                assert proof(split_0, 0, profile) == funding_script
                assert proof(repay_0_alt, 0, profile) == funding_script
                assert [o.nValue for o in repay_0_alt.vout] == [100_000_000 - repay_fee]
                assert repay_0_alt.vout[0].scriptPubKey.hex() == repay_script

                assert (f"{split_1.vin[0].prevout.hash:064x}", split_1.vin[0].prevout.n) == (
                    split_0.txid_hex,
                    1,
                )
                assert [o.nValue for o in split_1.vout] == [sold_sat, 80_000_000]
                assert proof(split_1, 0, profile) == split_0.vout[1].scriptPubKey.hex()

                assert (f"{split_2.vin[0].prevout.hash:064x}", split_2.vin[0].prevout.n) == (
                    split_1.txid_hex,
                    1,
                )
                assert [o.nValue for o in split_2.vout] == [sold_sat, 70_000_000]
                assert proof(split_2, 0, profile) == split_1.vout[1].scriptPubKey.hex()

                assert (f"{repay_3.vin[0].prevout.hash:064x}", repay_3.vin[0].prevout.n) == (
                    split_2.txid_hex,
                    1,
                )
                assert [o.nValue for o in repay_3.vout] == [70_000_000 - repay_fee]
                assert repay_3.vout[0].scriptPubKey.hex() == repay_script
                assert proof(repay_3, 0, profile) == split_2.vout[1].scriptPubKey.hex()
                assert proof(split_3_alt, 0, profile) == split_2.vout[1].scriptPubKey.hex()

                for idx, (collect_tx, parent_split, exp_script) in enumerate(
                    [
                        (collect_0, split_0, collect_scripts[0]),
                        (collect_1, split_1, collect_scripts[1]),
                        (collect_2, split_2, collect_scripts[2]),
                    ]
                ):
                    assert (
                        f"{collect_tx.vin[0].prevout.hash:064x}",
                        collect_tx.vin[0].prevout.n,
                    ) == (parent_split.txid_hex, 0), idx
                    assert [o.nValue for o in collect_tx.vout] == [sold_sat - collect_fee]
                    assert collect_tx.vout[0].scriptPubKey.hex() == exp_script
                    assert proof(collect_tx, 0, profile) == parent_split.vout[0].scriptPubKey.hex()

                # Pre-split admission checks on the confirmed 1 BTC funding output.
                metrics = {}
                metrics["repay_0_alt"] = self.check_accept(repay_0_alt, repay_fee)
                metrics["split_0"] = self.check_accept(split_0, split_fee)

                self.check_reject(
                    rejections,
                    bad_txs,
                    "split0_wrong_decision_opening",
                    replace_opening(split_0, openings["repay_0_alt"]),
                    BAD_OPENING,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "split0_cross_step_opening",
                    replace_opening(split_0, openings["sale_1"]),
                    BAD_OPENING,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "split0_bogus_opening",
                    replace_opening(split_0, openings["bogus"]),
                    BAD_OPENING,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "split0_wrong_sold_script",
                    replace_output_script(split_0, 0, wrong_script),
                    BAD_SIG,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "split0_tampered_successor_value",
                    decrement_output_value(split_0, 1, 1),
                    BAD_SIG,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "split0_bad_lender_sig",
                    flip_witness(split_0, 0),
                    BAD_SIG,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "split0_bad_borrower_sig",
                    flip_witness(split_0, 1),
                    BAD_SIG,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "split0_bad_control_block",
                    flip_witness(split_0, -1),
                    BAD_PATH,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "repay0_wrong_recipient",
                    replace_output_script(repay_0_alt, 0, wrong_script),
                    BAD_SIG,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "repay0_wrong_opening",
                    replace_opening(repay_0_alt, openings["sale_0"]),
                    BAD_OPENING,
                )

                # Exercise an unconfirmed mempool chain BEFORE mining a single block:
                # split_0 -> split_1 -> split_2 -> repay_3, plus collect_2 off split_2:0,
                # while step 0 and step 1 buyers have NOT yet collected.
                assert self.node.sendrawtransaction(split_0.serialize().hex()) == split_0.txid_hex
                self.check_reject(
                    rejections,
                    bad_txs,
                    "repay0_conflicts_with_mempool_split0",
                    repay_0_alt,
                    "insufficient fee",
                    record_bad=False,
                    expected_detail="rejecting replacement",
                )

                metrics["split_1"] = self.check_accept(split_1, split_fee)
                assert self.node.sendrawtransaction(split_1.serialize().hex()) == split_1.txid_hex

                metrics["split_2"] = self.check_accept(split_2, split_fee)
                assert self.node.sendrawtransaction(split_2.serialize().hex()) == split_2.txid_hex

                # Verify invalid repay_3 attempts against unconfirmed split_2:1 before accepting repay_3.
                self.check_reject(
                    rejections,
                    bad_txs,
                    "repay3_wrong_recipient",
                    replace_output_script(repay_3, 0, wrong_script),
                    BAD_SIG,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "repay3_tampered_value",
                    decrement_output_value(repay_3, 0, 1),
                    BAD_SIG,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "repay3_wrong_opening",
                    replace_opening(repay_3, openings["sale_3_alt"]),
                    BAD_OPENING,
                )

                metrics["collect_2"] = self.check_accept(collect_2, collect_fee)
                assert (
                    self.node.sendrawtransaction(collect_2.serialize().hex()) == collect_2.txid_hex
                )

                metrics["repay_3"] = self.check_accept(repay_3, repay_fee)
                assert self.node.sendrawtransaction(repay_3.serialize().hex()) == repay_3.txid_hex

                mempool = set(self.node.getrawmempool())
                expected_mempool = {
                    split_0.txid_hex,
                    split_1.txid_hex,
                    split_2.txid_hex,
                    collect_2.txid_hex,
                    repay_3.txid_hex,
                }
                assert mempool == expected_mempool, (mempool, expected_mempool)

                repay3_entry = self.node.getmempoolentry(repay_3.txid_hex)
                collect2_entry = self.node.getmempoolentry(collect_2.txid_hex)
                split0_entry = self.node.getmempoolentry(split_0.txid_hex)
                assert repay3_entry["ancestorcount"] == 4, repay3_entry
                assert collect2_entry["ancestorcount"] == 4, collect2_entry
                assert split0_entry["descendantcount"] == 5, split0_entry

                self.check_reject(
                    rejections,
                    bad_txs,
                    "split3_conflicts_with_mempool_repay3",
                    split_3_alt,
                    "insufficient fee",
                    record_bad=False,
                    expected_detail="rejecting replacement",
                )

                # Confirm the entire 5-tx unconfirmed chain in one block.
                [chain_block] = self.generate(self.wallet, 1)
                assert self.node.getrawmempool() == []
                block_txs = set(self.node.getblock(chain_block)["tx"])
                assert expected_mempool.issubset(block_txs)

                confirmed_raw = {}
                for name, tx in [
                    ("split_0", split_0),
                    ("split_1", split_1),
                    ("split_2", split_2),
                    ("collect_2", collect_2),
                    ("repay_3", repay_3),
                ]:
                    raw = self.node.getrawtransaction(tx.txid_hex, False, chain_block)
                    assert raw == tx.serialize().hex()
                    confirmed_raw[name] = raw

                # Spent outputs must be gone; repaid remainder and step 2 payout confirmed;
                # step 0 and step 1 sold outputs remain unspent!
                for spent_point in [
                    (funding_txid, funding_vout),
                    (split_0.txid_hex, 1),
                    (split_1.txid_hex, 1),
                    (split_2.txid_hex, 0),
                    (split_2.txid_hex, 1),
                ]:
                    assert self.node.gettxout(*spent_point, False) is None, spent_point

                self.check_coin(
                    repay_3.txid_hex, 0, 70_000_000 - repay_fee, repay_script, min_conf=1
                )
                self.check_coin(
                    collect_2.txid_hex, 0, sold_sat - collect_fee, collect_scripts[2], min_conf=1
                )
                self.check_coin(
                    split_0.txid_hex,
                    0,
                    sold_sat,
                    split_0.vout[0].scriptPubKey.hex(),
                    min_conf=1,
                )
                self.check_coin(
                    split_1.txid_hex,
                    0,
                    sold_sat,
                    split_1.vout[0].scriptPubKey.hex(),
                    min_conf=1,
                )

                self.check_reject(
                    rejections,
                    bad_txs,
                    "repay0_after_confirmed_split0",
                    repay_0_alt,
                    "missing-inputs",
                    record_bad=False,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "split3_after_confirmed_repay3",
                    split_3_alt,
                    "missing-inputs",
                    record_bad=False,
                )

                # Advance 3 empty blocks to simulate delayed collection after repayment.
                self.generate(self.wallet, 3)
                assert self.node.gettxout(split_0.txid_hex, 0, False)["confirmations"] == 4
                assert self.node.gettxout(split_1.txid_hex, 0, False)["confirmations"] == 4
                assert self.node.gettxout(repay_3.txid_hex, 0, False)["confirmations"] == 4

                # Wrong recipient, wrong opening, cross-step replay, and wrong signer checks
                # against the confirmed uncollected sold lots.
                self.check_reject(
                    rejections,
                    bad_txs,
                    "collect0_wrong_recipient",
                    replace_output_script(collect_0, 0, wrong_script),
                    BAD_SIG,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "collect0_tampered_value",
                    decrement_output_value(collect_0, 0, 1),
                    BAD_SIG,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "collect0_wrong_buyer_opening",
                    replace_opening(collect_0, openings["step0_buyer02"]),
                    BAD_OPENING,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "collect0_cross_step_same_buyer_opening",
                    replace_opening(collect_0, openings["winner_2"]),
                    BAD_OPENING,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "collect0_main_opening",
                    replace_opening(collect_0, openings["sale_0"]),
                    BAD_OPENING,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "collect0_other_buyer_with_winner0_opening",
                    replace_opening(alt_step0_wrong_buyer, openings["winner_0"]),
                    BAD_OPENING,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "collect0_bad_sig",
                    flip_witness(collect_0, 0),
                    BAD_SIG,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "collect0_bad_control_block",
                    flip_witness(collect_0, -1),
                    BAD_PATH,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "collect1_other_buyer_with_winner1_opening",
                    replace_opening(alt_step1_wrong_buyer, openings["winner_1"]),
                    BAD_OPENING,
                )
                self.check_reject(
                    rejections,
                    bad_txs,
                    "collect1_other_buyer_replays_step0_opening",
                    replace_opening(alt_step1_wrong_buyer, openings["winner_0"]),
                    BAD_OPENING,
                )
                if mode == "registered":
                    self.check_reject(
                        rejections,
                        bad_txs,
                        "collect1_wrong_buyer_signature",
                        replace_signature(collect_1, 0, stack(collect_0)[0]),
                        BAD_SIG,
                    )
                else:
                    self.check_reject(
                        rejections,
                        bad_txs,
                        "collect0_bad_borrower_sig",
                        flip_witness(collect_0, 1),
                        BAD_SIG,
                    )

                # Delayed claim #1: buyer-02 collects step 1 lot after repayment + delay.
                metrics["collect_1"] = self.check_accept(collect_1, collect_fee)
                assert (
                    self.node.sendrawtransaction(collect_1.serialize().hex()) == collect_1.txid_hex
                )
                [claim1_block] = self.generate(self.wallet, 1)
                confirmed_raw["collect_1"] = self.node.getrawtransaction(
                    collect_1.txid_hex, False, claim1_block
                )
                assert confirmed_raw["collect_1"] == collect_1.serialize().hex()
                assert self.node.gettxout(split_1.txid_hex, 0, False) is None
                self.check_coin(
                    collect_1.txid_hex, 0, sold_sat - collect_fee, collect_scripts[1], min_conf=1
                )
                # Step 0 lot is still unspent after step 1 is collected.
                assert self.node.gettxout(split_0.txid_hex, 0, False)["confirmations"] == 5

                # Delayed claim #2: buyer-01 collects step 0 lot even later (and out of order
                # relative to its own step 2 collection).
                self.generate(self.wallet, 1)
                assert self.node.gettxout(split_0.txid_hex, 0, False)["confirmations"] == 6
                metrics["collect_0"] = self.check_accept(collect_0, collect_fee)
                assert (
                    self.node.sendrawtransaction(collect_0.serialize().hex()) == collect_0.txid_hex
                )
                [claim0_block] = self.generate(self.wallet, 1)
                confirmed_raw["collect_0"] = self.node.getrawtransaction(
                    collect_0.txid_hex, False, claim0_block
                )
                assert confirmed_raw["collect_0"] == collect_0.serialize().hex()
                assert self.node.gettxout(split_0.txid_hex, 0, False) is None
                self.check_coin(
                    collect_0.txid_hex, 0, sold_sat - collect_fee, collect_scripts[0], min_conf=1
                )

                # Send confirmed raw txs and tampered bad txs back to the SDK driver for
                # independent VerifiedLadder::identify verification.
                sdk.stdin.write(
                    json.dumps({"confirmed": confirmed_raw, "bad_txs": bad_txs}) + "\n"
                )
                sdk.stdin.flush()
                done = json.loads(sdk.stdout.readline())
                assert done["identified"] == 7, done
                assert done["rejected_identify"] == len(bad_txs), done
                assert sdk.wait(timeout=30) == 0
                portable_review(mode, bundle, funding_hex, funding_vout, confirmed_raw)
            finally:
                if sdk.poll() is None:
                    sdk.kill()
                    sdk.wait(timeout=5)

        self.log.info(
            "%s %s: sigs/party=%d, mempool chain=5 txs (depth 4), split=%d vB, repay=%d vB, collect=%d vB, rejected=%d",
            profile,
            mode,
            setup["signatures_per_party"],
            metrics["split_0"]["vbytes"],
            metrics["repay_3"]["vbytes"],
            metrics["collect_0"]["vbytes"],
            len(rejections),
        )
        return {
            "signatures_per_party": setup["signatures_per_party"],
            "archive_bytes": bundle["archive_bytes"],
            "mempool_chain": {
                "tx_count": 5,
                "repay3_ancestor_count": 4,
                "collect2_ancestor_count": 4,
                "split0_descendant_count": 5,
            },
            "delayed_claims_confirmations": {
                "step_1_parent_conf_before_claim": 4,
                "step_0_parent_conf_before_claim": 6,
            },
            "txs": metrics,
            "rejections": rejections,
        }

    def run_test(self):
        self.node = self.nodes[0]
        assert self.node.getblockchaininfo()["chain"] == "regtest"
        assert not self.node.getnetworkinfo()["networkactive"]
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, 120)
        check_node(self.node)

        results = {}
        for profile in CLI_PROFILES:
            results[profile] = {}
            for mode in ("fixed", "registered"):
                results[profile][mode] = self.run_scenario(profile, mode)

        # Verify exact deterministic weights, vbytes, and fees across all 4 matrix cases.
        expected_sizes = {
            ("typed", "fixed"): {
                "split": (2052, 513, 10_000),
                "repay": (1880, 470, 10_000),
                "collect": (1944, 486, 10_000),
            },
            ("hashcover", "fixed"): {
                "split": (2050, 513, 10_000),
                "repay": (1878, 470, 10_000),
                "collect": (1942, 486, 10_000),
            },
            ("typed", "registered"): {
                "split": (1988, 497, 10_000),
                "repay": (1816, 454, 10_000),
                "collect": (6378, 1595, 20_000),
            },
            ("hashcover", "registered"): {
                "split": (1986, 497, 10_000),
                "repay": (1814, 454, 10_000),
                "collect": (6377, 1595, 20_000),
            },
        }
        for (profile, mode), kinds in expected_sizes.items():
            if profile not in CLI_PROFILES:
                continue
            txs = results[profile][mode]["txs"]
            for name in ("split_0", "split_1", "split_2"):
                w, vb, fee = kinds["split"]
                assert (txs[name]["weight"], txs[name]["vbytes"], txs[name]["fee_sat"]) == (
                    w,
                    vb,
                    fee,
                ), (profile, mode, name, txs[name])
            for name in ("repay_0_alt", "repay_3"):
                w, vb, fee = kinds["repay"]
                assert (txs[name]["weight"], txs[name]["vbytes"], txs[name]["fee_sat"]) == (
                    w,
                    vb,
                    fee,
                ), (profile, mode, name, txs[name])
            for name in ("collect_0", "collect_1", "collect_2"):
                w, vb, fee = kinds["collect"]
                assert (txs[name]["weight"], txs[name]["vbytes"], txs[name]["fee_sat"]) == (
                    w,
                    vb,
                    fee,
                ), (profile, mode, name, txs[name])

        if LEGACY:
            # Cross-profile size assertions: HashCover omits the Typed key-version byte.
            for mode in ("fixed", "registered"):
                assert results["hashcover"][mode]["signatures_per_party"] == (
                    results["typed"][mode]["signatures_per_party"]
                )
                for tx_name in ("split_0", "repay_3", "collect_0"):
                    assert (
                        results["hashcover"][mode]["txs"][tx_name]["weight"]
                        < results["typed"][mode]["txs"][tx_name]["weight"]
                    )
        for profile in CLI_PROFILES:
            assert (
                results[profile]["registered"]["signatures_per_party"]
                < results[profile]["fixed"]["signatures_per_party"]
            )

        out_path = ROOT / "target/latest.json"
        out_path.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")
        self.log.info("All %d ladder scenarios passed. Report written to target/latest.json", 2 * len(results))


if __name__ == "__main__":
    LadderRegtest(__file__).main()
