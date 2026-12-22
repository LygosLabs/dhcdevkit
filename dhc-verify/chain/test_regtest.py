#!/usr/bin/env python3
"""Disposable isolated regtest suite for chain_check.py.

Uses the current hdk/target/release binaries and standalone ../dist/dhc-verify.mjs
against fresh isolated regtest nodes with synthetic keys and test coins only.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

CHAIN_DIR = Path(__file__).resolve().parent
VERIFY_DIR = CHAIN_DIR.parent
REPO_ROOT = CHAIN_DIR.parents[1]
HDK_ROOT = REPO_ROOT / "hdk"
HDK_TOOLS = HDK_ROOT / "tools"
HDK_BIN_DIR = HDK_ROOT / "target" / "release"
VERIFIER_CLI = VERIFY_DIR / "dist" / "dhc-verify.mjs"

sys.path.insert(0, str(CHAIN_DIR))
sys.path.insert(0, str(HDK_TOOLS))

import chain_check as cc
import wire
from node_rules import CLI_PROFILES, LEGACY, PROFILES, activation_args, check_node
from participants import Lab, coin, invoke, output, save
from test_framework.messages import CTransaction, from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import rpc_port
from test_framework.wallet import MiniWallet


def write_json(path: Path, data: dict) -> Path:
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def policy_from_lab_position(lab: Lab, pos, locked_sats: int) -> dict:
    return {
        "oracleKeys": [lab.identity],
        "threshold": 1,
        "eventId": pos.event,
        "lockedSats": str(locked_sats),
        "exitFeeSats": "10000",
        "offerId": pos.approved.read_text(encoding="utf-8").strip(),
    }


def policy_from_offer_frame(offer_path: Path) -> dict:
    raw = offer_path.read_bytes()
    offer = wire.decode("offer", raw, raw[10:42])
    terms = offer["terms"]
    oracle_keys = [terms["oracle"]]
    threshold = 1
    if "policy" in offer:
        threshold = offer["policy"]["threshold"]
        for key, _ann in offer["policy"]["additional"]:
            oracle_keys.append(key)
    return {
        "oracleKeys": oracle_keys,
        "threshold": threshold,
        "eventId": bytes(terms["event_id"]).hex(),
        "lockedSats": str(terms["locked_sats"]),
        "exitFeeSats": str(terms["exit_fee_sats"]),
        "offerId": wire.offer_id(offer).hex(),
    }


class ChainCompanionRegtest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        base_args = [
            "-acceptnonstdtxn=0",
            *activation_args(),
        ]
        # Node 0 has -txindex=1; Node 1 has -txindex=0 to exercise both node configs.
        self.extra_args = [
            ["-txindex=1", *base_args],
            ["-txindex=0", *base_args],
        ]

    def run_test(self):
        self.hdk = HDK_BIN_DIR / "hdk"
        assert self.hdk.is_file(), f"Missing release binary: {self.hdk}"
        assert VERIFIER_CLI.is_file(), f"Missing verifier CLI: {VERIFIER_CLI}"

        self.node_idx = self.nodes[0]
        self.node_noidx = self.nodes[1]
        for node in (self.node_idx, self.node_noidx):
            assert node.getblockchaininfo()["chain"] == "regtest"

        self.wallet = MiniWallet(self.node_idx)
        self.generate(self.wallet, 110)
        self.sync_blocks()
        for node in self.nodes:
            check_node(node)

        # 1. Full funding + settlement + rollback under both profiles.
        for profile, label, expect_ambiguous in (
            (PROFILES[0], "liquidate", False),
            ("hash-cover", "repay", True),
        ):
            with tempfile.TemporaryDirectory() as scratch:
                self.exercise_full_lifecycle_and_rollback(
                    Path(scratch), profile, label, expect_ambiguous
                )

        # 2. Compact top-up offer (input 0 compact/null, input 1 explicit) under both profiles.
        for profile in CLI_PROFILES:
            with tempfile.TemporaryDirectory() as scratch:
                self.exercise_compact_topup(Path(scratch), profile)

        # 3. Cooperative / mutual close classification (distinct outputs and identical body).
        with tempfile.TemporaryDirectory() as scratch:
            self.exercise_mutual_close(Path(scratch), PROFILES[0], same_body=False)

        with tempfile.TemporaryDirectory() as scratch:
            self.exercise_mutual_close(Path(scratch), "hash-cover", same_body=True)

        self.log.info(
            "All regtest chain companion checks passed across selected profiles, "
            "compact and full offers, pending/confirmed/rollback states, witness checks, "
            "and txindex on/off."
        )

    def _run_cli_against_node0(
        self,
        policy_path: Path,
        frame_path: Path,
        *extra_args: str,
        expect_code: int = 0,
    ) -> dict:
        cookie = self.node_idx.datadir_path / "regtest" / ".cookie"
        url = f"http://127.0.0.1:{rpc_port(self.node_idx.index)}"
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(CHAIN_DIR / "chain_check.py"),
                *([] if LEGACY else ["--target", "hashstone"]),
                "--rpc-url",
                url,
                "--rpc-cookie",
                str(cookie),
                "--policy",
                str(policy_path),
                "--verifier-cli",
                str(VERIFIER_CLI),
                *extra_args,
                str(frame_path),
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert proc.returncode == expect_code, (
            f"CLI exited {proc.returncode} (expected {expect_code}): {proc.stderr}"
        )
        return cc.parse_strict_json(proc.stdout)

    def exercise_full_lifecycle_and_rollback(
        self, root: Path, profile: str, label: str, expect_ambiguous: bool
    ):
        lab = Lab(HDK_BIN_DIR, root, profile)
        created = self.wallet.send_to(
            from_node=self.node_idx,
            scriptPubKey=bytes.fromhex(lab.script),
            amount=10_500_000,
        )
        source = coin(
            f"{created['txid']}:{created['sent_vout']}", 10_500_000, lab.script
        )
        self.generate(self.wallet, 1)
        self.sync_blocks()

        loan = lab.prepare("loan", [source], 10_000_000, 490_000)
        competing = lab.prepare("competing", [source], 9_900_000, 590_000)
        policy_path = write_json(
            root / "policy.json", policy_from_lab_position(lab, loan, 10_000_000)
        )

        vrep = cc.run_local_verifier(
            [loan.archive], policy_path=policy_path, verifier_cli=VERIFIER_CLI
        )
        assert vrep["verdict"] == "match", vrep
        assert vrep["actual"]["profile"] == profile

        offer_vrep = cc.run_local_verifier(
            [loan.root / "offer.hdk"],
            policy_path=policy_path,
            verifier_cli=VERIFIER_CLI,
        )
        assert offer_vrep["verdict"] == "incomplete"

        funding_raw = loan.funding.read_text(encoding="utf-8").strip()
        funding_tx = from_hex(CTransaction(), funding_raw)
        assert vrep["collateralOutpoint"] == f"{funding_tx.txid_hex}:0"

        # --- Stage 1: Pre-funding (matching verifier != on-chain evidence) ---
        info0 = self.node_idx.getblockchaininfo()
        for node in (self.node_idx, self.node_noidx):
            pre = cc.inspect_contract_chain(node, vrep, verifier_source="local_cli")
            assert pre["provenance"]["tipHeight"] == info0["blocks"]
            assert pre["provenance"]["tipHash"] == info0["bestblockhash"]
            assert pre["provenance"]["tipTime"] == info0["time"]
            assert pre["provenance"]["tipMedianTime"] == info0["mediantime"]
            assert pre["assessment"]["verifierMatched"] is True
            assert pre["assessment"]["onChainEvidence"] is False
            assert pre["assessment"]["chainState"] == "unseen"
            assert pre["assessment"]["fundingInputsReady"] is True
            assert cc.meets_requirement(pre, "inputs")
            assert not cc.meets_requirement(pre, "locked")
            assert pre["collateral"]["status"] == "unseen"
            assert pre["collateral"]["confirmations"] is None
            in0 = pre["fundingInputs"][0]
            assert in0["compactInput"] is False
            assert in0["state"] == "unspent_confirmed"
            assert in0["observedSats"] == "10500000"
            assert in0["observedScript"] == lab.script
            assert in0["amountMatches"] is True
            assert in0["scriptMatches"] is True

        # --- Stage 2: Pending / mempool funding ---
        assert self.node_idx.sendrawtransaction(funding_raw) == funding_tx.txid_hex
        self.sync_mempools()

        for node in (self.node_idx, self.node_noidx):
            mem = cc.inspect_contract_chain(node, vrep, verifier_source="local_cli")
            assert mem["assessment"]["onChainEvidence"] is True
            assert mem["assessment"]["chainState"] == "funded_unconfirmed"
            assert mem["collateral"]["status"] == "unconfirmed"
            assert mem["collateral"]["confirmations"] == 0
            assert mem["collateral"]["observedSats"] == "10000000"
            assert mem["collateral"]["valueMatches"] is True
            assert mem["collateral"]["scriptMatches"] is True
            assert mem["spend"] is None
            in0 = mem["fundingInputs"][0]
            assert in0["state"] == "spent_mempool"
            assert in0["spentBy"] == funding_tx.txid_hex
            assert in0["spentByVerifiedFunding"] is True
            assert in0["conflict"] is False

        # --- Stage 3: Confirmed funding ---
        self.generate(self.wallet, 1)
        self.sync_blocks()
        funding_block = self.node_idx.getbestblockhash()

        for node, has_txindex in ((self.node_idx, True), (self.node_noidx, False)):
            conf = cc.inspect_contract_chain(node, vrep, verifier_source="local_cli")
            assert conf["provenance"]["txindex"] is has_txindex
            assert conf["assessment"]["chainState"] == "funded_confirmed"
            assert conf["collateral"]["status"] == "confirmed"
            assert conf["collateral"]["confirmations"] == 1
            assert conf["collateral"]["blockHash"] == funding_block
            assert conf["collateral"]["valueMatches"] is True
            assert conf["collateral"]["scriptMatches"] is True
            assert conf["spend"] is None
            in0 = conf["fundingInputs"][0]
            assert in0["state"] == "spent_confirmed"
            assert in0["spentBy"] == funding_tx.txid_hex
            assert in0["spentByVerifiedFunding"] is True
            assert in0["conflict"] is False
            if has_txindex:
                assert in0["amountMatches"] is True
                assert in0["scriptMatches"] is True
            else:
                assert in0["unavailableReason"] == "txindex_unavailable"

        # Incomplete verifier stays visibly non-matched even when collateral is confirmed.
        inc_conf = cc.inspect_contract_chain(
            self.node_idx, offer_vrep, verifier_source="local_cli"
        )
        assert inc_conf["assessment"]["verifierMatched"] is False
        assert inc_conf["assessment"]["chainState"] == "funded_confirmed"

        # CLI wrapper + ReadOnlyRpc matches direct Python core byte-for-byte.
        cli_rep = self._run_cli_against_node0(policy_path, loan.archive)
        py_rep = cc.inspect_local_contract(
            self.node_idx, [loan.archive], policy_path=policy_path,
            target=None if LEGACY else "hashstone",
        )
        if not LEGACY:
            assert py_rep["provenance"]["target"] == "hashstone"
        assert cc.format_report(cli_rep) == cc.format_report(py_rep)

        without_acks = cc.inspect_local_contract(
            self.node_idx, [loan.archive], policy_path=policy_path, require_backups=True
        )
        assert without_acks["verifier"]["verdict"] == "incomplete"
        assert not cc.meets_requirement(without_acks, "locked")
        sparse = cc.inspect_local_contract(
            self.node_idx,
            [loan.archive, *loan.acks],
            policy_path=policy_path,
            require_terms=True,
            require_backups=True,
        )
        assert sparse["verifier"]["backups"] == {
            "borrower": True,
            "lender": True,
            "required": True,
        }
        assert "exits" in sparse["verifier"]["missing"]
        assert not cc.meets_requirement(sparse, "locked")

        # Mine 1 extra block and confirm depth advances to 2.
        self.generate(self.wallet, 1)
        self.sync_blocks()
        conf2 = cc.inspect_contract_chain(
            self.node_idx, vrep, verifier_source="local_cli"
        )
        assert conf2["collateral"]["confirmations"] == 2
        assert cc.meets_requirement(conf2, "locked", 2)
        assert not cc.meets_requirement(conf2, "locked", 3)
        assert not cc.meets_requirement(conf2, "settled")

        # --- Stage 4: Pending / mempool settlement ---
        observed_funding = self.node_idx.getrawtransaction(
            funding_tx.txid_hex, False, funding_block
        ).encode()
        claimant = loan.lender if label == "liquidate" else loan.borrower
        exit_raw = lab.settle(loan, claimant, label, observed_funding).decode().strip()
        exit_tx = from_hex(CTransaction(), exit_raw)
        assert self.node_idx.sendrawtransaction(exit_raw) == exit_tx.txid_hex
        self.sync_mempools()

        for node in (self.node_idx, self.node_noidx):
            pend_exit = cc.inspect_contract_chain(
                node, vrep, verifier_source="local_cli"
            )
            assert pend_exit["assessment"]["chainState"] == "spending_unconfirmed"
            assert pend_exit["collateral"]["status"] == "spent_unconfirmed"
            assert pend_exit["collateral"]["confirmations"] == 2
            sp = pend_exit["spend"]
            assert sp is not None
            assert sp["status"] == "unconfirmed"
            assert sp["txid"] == exit_tx.txid_hex
            assert sp["confirmations"] == 0
            assert sp["kind"] == "exit_candidate"
            assert sp["ambiguousTxid"] is expect_ambiguous
            assert sp["outputsMatch"] is True
            checked = cc.inspect_local_contract(
                node, [loan.archive], policy_path=policy_path
            )
            assert checked["spend"]["kind"] == "verified_exit", checked["spend"]
            assert checked["spend"]["witness"]["label"] == label
            assert checked["spend"]["witness"]["oracleIndices"] == [0]
            matched_labels = [m["label"] for m in sp["matchedExits"]]
            assert label in matched_labels
            if expect_ambiguous:
                assert set(matched_labels) == {"cancel", "repay"}
            else:
                assert matched_labels == [label]

        # --- Stage 5: Confirmed settlement ---
        self.generate(self.wallet, 1)
        self.sync_blocks()
        settlement_block = self.node_idx.getbestblockhash()

        for node, has_txindex in ((self.node_idx, True), (self.node_noidx, False)):
            settled = cc.inspect_contract_chain(node, vrep, verifier_source="local_cli")
            assert settled["assessment"]["chainState"] == "spent_confirmed"
            assert settled["collateral"]["status"] == "spent_confirmed"
            sp = settled["spend"]
            assert sp["status"] == "confirmed"
            assert sp["txid"] == exit_tx.txid_hex
            assert sp["confirmations"] == 1
            assert sp["blockHash"] == settlement_block
            assert sp["kind"] == "exit_candidate"
            assert sp["ambiguousTxid"] is expect_ambiguous
            assert sp["outputsMatch"] is True
            checked = cc.inspect_local_contract(
                node,
                [loan.archive, *loan.acks],
                policy_path=policy_path,
                max_block_scan=0 if has_txindex else 8,
            )
            assert checked["spend"]["kind"] == "verified_exit", checked["spend"]
            assert checked["spend"]["witness"]["label"] == label
            assert checked["spend"]["ambiguousTxid"] is expect_ambiguous
            assert cc.meets_requirement(checked, "settled")
            assert not cc.meets_requirement(checked, "settled", 2)
            assert not cc.meets_requirement(settled, "settled")
            assert not cc.meets_requirement(checked, "locked")
            assert checked["spend"]["witness"]["wtxid"] == sp["wtxid"]
            if has_txindex:
                cli_ok = self._run_cli_against_node0(
                    policy_path,
                    loan.archive,
                    "--require",
                    "settled",
                    "--depth",
                    "1",
                    expect_code=0,
                )
                assert cli_ok["requirement"]["satisfied"] is True
                assert cli_ok["spend"]["witness"] == checked["spend"]["witness"]
                cli_wait = self._run_cli_against_node0(
                    policy_path,
                    loan.archive,
                    "--require",
                    "settled",
                    "--depth",
                    "2",
                    expect_code=2,
                )
                assert cli_wait["requirement"]["satisfied"] is False
                assert settled["collateral"]["confirmations"] == 3
                assert settled["collateral"]["valueMatches"] is True
                assert settled["collateral"]["scriptMatches"] is True
            else:
                assert (
                    settled["collateral"]["unavailableReason"] == "txindex_unavailable"
                )
                settled_scan = cc.inspect_contract_chain(
                    node, vrep, max_block_scan=8, verifier_source="local_cli"
                )
                assert settled_scan["collateral"]["confirmations"] == 3
                assert settled_scan["collateral"]["valueMatches"] is True

        # --- Stage 6: Rollback (settlement block invalidated, then funding block reorged) ---
        self.disconnect_nodes(0, 1)
        self.node_idx.invalidateblock(settlement_block)
        rb_settle = cc.inspect_contract_chain(
            self.node_idx, vrep, verifier_source="local_cli"
        )
        assert rb_settle["collateral"]["status"] == "spent_unconfirmed"
        assert rb_settle["collateral"]["confirmations"] == 2
        assert rb_settle["spend"]["status"] == "unconfirmed"
        assert rb_settle["spend"]["confirmations"] == 0
        assert rb_settle["spend"]["txid"] == exit_tx.txid_hex

        self.node_idx.invalidateblock(funding_block)
        competing_raw = competing.funding.read_text(encoding="utf-8").strip()
        competing_tx = from_hex(CTransaction(), competing_raw)
        self.generateblock(
            self.node_idx,
            self.wallet.get_address(),
            [competing_raw],
            sync_fun=self.no_op,
        )
        self.generatetoaddress(
            self.node_idx, 3, self.wallet.get_address(), sync_fun=self.no_op
        )
        self.node_idx.reconsiderblock(funding_block)
        self.node_idx.reconsiderblock(settlement_block)

        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert self.node_idx.getbestblockhash() == self.node_noidx.getbestblockhash()

        rb_idx = cc.inspect_contract_chain(
            self.node_idx, vrep, max_block_scan=8, verifier_source="local_cli"
        )
        assert rb_idx["assessment"]["verifierMatched"] is True
        assert rb_idx["assessment"]["onChainEvidence"] is False
        assert rb_idx["assessment"]["chainState"] == "unseen"
        assert rb_idx["collateral"]["status"] == "unseen"
        assert rb_idx["spend"] is None
        assert rb_idx["assessment"]["fundingInputConflicts"] is True
        assert rb_idx["fundingInputs"][0]["state"] == "spent_confirmed"
        assert rb_idx["fundingInputs"][0]["spentBy"] == competing_tx.txid_hex
        assert rb_idx["fundingInputs"][0]["spentByVerifiedFunding"] is False
        assert rb_idx["fundingInputs"][0]["conflict"] is True

        rb_noidx_scan = cc.inspect_contract_chain(
            self.node_noidx, vrep, max_block_scan=8, verifier_source="local_cli"
        )
        assert rb_noidx_scan["collateral"]["status"] == "unseen"
        assert rb_noidx_scan["fundingInputs"][0]["spentBy"] == competing_tx.txid_hex
        assert rb_noidx_scan["fundingInputs"][0]["conflict"] is True

        rb_noidx_noscan = cc.inspect_contract_chain(
            self.node_noidx, vrep, max_block_scan=0, verifier_source="local_cli"
        )
        assert rb_noidx_noscan["collateral"]["status"] == "unseen_or_spent"
        assert rb_noidx_noscan["fundingInputs"][0]["state"] == "unavailable_or_spent"

        self.log.info(
            "Verified %s full lifecycle + rollback (exit=%s, ambiguous=%s)",
            profile,
            label,
            expect_ambiguous,
        )

    def exercise_compact_topup(self, root: Path, profile: str):
        coin0 = self.wallet.send_to(
            from_node=self.node_idx,
            scriptPubKey=self.wallet.get_output_script(),
            amount=10_010_000,
        )
        reserve = self.wallet.send_to(
            from_node=self.node_idx,
            scriptPubKey=self.wallet.get_output_script(),
            amount=2_000_000,
        )
        self.generate(self.wallet, 1)
        self.sync_blocks()

        deadline = self.node_idx.getblockcount() + 10
        folder = root / "loan"
        subprocess.check_output(
            [
                str(self.hdk),
                "demo",
                str(folder),
                "--profile",
                profile,
                "--mode",
                "stateful",
                "--outcome",
                "repay",
                "--height",
                str(deadline),
                "--source",
                f"{coin0['txid']}:{coin0['sent_vout']}",
                "--top-up",
                "--reserve",
                f"{reserve['txid']}:{reserve['sent_vout']}",
                "--reserve-script",
                self.wallet.get_output_script().hex(),
            ],
            text=True,
        )

        initial_tx = from_hex(
            CTransaction(), (folder / "initial.hex").read_text(encoding="utf-8")
        )
        self.wallet.sign_tx(initial_tx)
        self.node_idx.sendrawtransaction(initial_tx.serialize().hex())
        self.generate(self.wallet, 1)
        self.sync_blocks()

        policy_path = write_json(
            root / "topup-policy.json", policy_from_offer_frame(folder / "offer.hdk")
        )
        vrep = cc.run_local_verifier(
            [folder / "archive.hdk"], policy_path=policy_path, verifier_cli=VERIFIER_CLI
        )
        assert vrep["verdict"] == "match"

        pre = cc.inspect_contract_chain(
            self.node_idx, vrep, verifier_source="local_cli"
        )
        assert pre["assessment"]["compactInputsPresent"] is True
        assert pre["assessment"]["fundingInputsReady"] is True
        assert not cc.meets_requirement(pre, "inputs")
        assert pre["collateral"]["status"] == "unseen"
        in0, in1 = pre["fundingInputs"]
        assert in0["compactInput"] is True
        assert in0["expectedSats"] is None and in0["expectedScript"] is None
        assert in0["observedSats"] == "10000000"
        assert in0["amountMatches"] is None and in0["scriptMatches"] is None
        assert in1["compactInput"] is False
        assert in1["expectedSats"] == "2000000"
        assert in1["observedSats"] == "2000000"
        assert in1["amountMatches"] is True and in1["scriptMatches"] is True

        topup_tx = from_hex(
            CTransaction(), (folder / "funding.hex").read_text(encoding="utf-8")
        )
        copy_tx = from_hex(CTransaction(), topup_tx.serialize().hex())
        self.wallet.sign_tx(copy_tx)
        topup_tx.wit.vtxinwit[1] = copy_tx.wit.vtxinwit[1]
        assert (
            self.node_idx.sendrawtransaction(topup_tx.serialize().hex())
            == topup_tx.txid_hex
        )
        self.generate(self.wallet, 1)
        self.sync_blocks()

        funded = cc.inspect_contract_chain(
            self.node_idx, vrep, verifier_source="local_cli"
        )
        assert funded["collateral"]["status"] == "confirmed"
        assert funded["collateral"]["observedSats"] == "11990000"
        assert funded["collateral"]["valueMatches"] is True
        assert funded["collateral"]["scriptMatches"] is True

        exit_raw = (folder / "exit.hex").read_text(encoding="utf-8").strip()
        exit_tx = from_hex(CTransaction(), exit_raw)
        assert self.node_idx.sendrawtransaction(exit_raw) == exit_tx.txid_hex
        self.generate(self.wallet, 1)
        self.sync_blocks()

        settled = cc.inspect_contract_chain(
            self.node_noidx, vrep, verifier_source="local_cli"
        )
        assert settled["collateral"]["status"] == "spent_confirmed"
        assert settled["spend"]["status"] == "confirmed"
        assert settled["spend"]["txid"] == exit_tx.txid_hex
        assert settled["spend"]["kind"] == "exit_candidate"
        assert settled["spend"]["outputsMatch"] is True

        # Exact witness classification also works for compact offers via --observed + --spend.
        verified = cc.inspect_local_contract(
            self.node_idx,
            [folder / "archive.hdk"],
            policy_path=policy_path,
            verifier_cli=VERIFIER_CLI,
        )
        assert verified["spend"]["kind"] == "verified_exit"
        assert verified["spend"]["witness"]["label"] == "repay"
        assert cc.meets_requirement(verified, "settled")

        self.log.info("Verified %s compact top-up offer lifecycle", profile)

    def exercise_mutual_close(self, root: Path, profile: str, *, same_body: bool = False):
        lab = Lab(HDK_BIN_DIR, root, profile)
        created = self.wallet.send_to(
            from_node=self.node_idx,
            scriptPubKey=bytes.fromhex(lab.script),
            amount=10_010_000,
        )
        source = coin(
            f"{created['txid']}:{created['sent_vout']}", 10_010_000, lab.script
        )
        self.generate(self.wallet, 1)
        self.sync_blocks()

        loan = lab.prepare("mutual", [source], 10_000_000, 0)
        policy_path = write_json(
            root / "policy.json", policy_from_lab_position(lab, loan, 10_000_000)
        )
        vrep = cc.run_local_verifier(
            [loan.archive], policy_path=policy_path, verifier_cli=VERIFIER_CLI
        )
        assert vrep["verdict"] == "match"

        lock_raw = loan.funding.read_text(encoding="utf-8").strip()
        self.node_idx.sendrawtransaction(lock_raw)
        self.generate(self.wallet, 1)
        self.sync_blocks()

        lender_spk = loan.payouts["liquidate"][0]["script_pubkey"]
        outputs = (
            loan.payouts["repay"]
            if same_body
            else [output(6_000_000, lab.refund), output(3_990_000, lender_spk)]
        )
        terms_path = save(
            root / "payout.json",
            json.dumps({"outputs": outputs, "fee_sats": 10_000}).encode(),
        )
        replies = []
        for party in (loan.borrower, loan.lender):
            draft = invoke(lab.peer, "close-draft", party, terms_path)
            unsigned = from_hex(CTransaction(), draft.decode())
            sig = invoke(
                lab.peer,
                "close-sign",
                party,
                terms_path,
                "--approved",
                unsigned.txid_hex,
            )
            replies.append(save(root / f"{party.name}.sig", sig))
        close_raw = (
            invoke(lab.peer, "close-finalize", loan.borrower, terms_path, *replies)
            .decode()
            .strip()
        )
        close_tx = from_hex(CTransaction(), close_raw)

        assert self.node_idx.sendrawtransaction(close_raw) == close_tx.txid_hex
        self.sync_mempools()
        mem = cc.inspect_contract_chain(
            self.node_idx, vrep, verifier_source="local_cli"
        )
        assert mem["collateral"]["status"] == "spent_unconfirmed"
        assert mem["spend"]["status"] == "unconfirmed"
        assert mem["spend"]["txid"] == close_tx.txid_hex
        if same_body:
            assert (
                mem["spend"]["kind"] == "exit_candidate"
                and mem["spend"]["ambiguousTxid"]
            )
            no_proposal = cc.inspect_local_contract(
                self.node_idx,
                [loan.archive],
                policy_path=policy_path,
                verifier_cli=VERIFIER_CLI,
            )
            assert no_proposal["spend"]["kind"] == "unclassified_spend"
            assert no_proposal["spend"]["witness"] is None
        else:
            assert mem["spend"]["kind"] == "other_spend"

        self.generate(self.wallet, 1)
        self.sync_blocks()
        for node in (self.node_idx, self.node_noidx):
            confirmed = cc.inspect_local_contract(
                node,
                [loan.archive],
                policy_path=policy_path,
                verifier_cli=VERIFIER_CLI,
                max_block_scan=5,
                close=terms_path,
            )
            assert confirmed["spend"]["kind"] == "verified_close"
            assert cc.meets_requirement(confirmed, "settled")
            assert confirmed["spend"]["witness"]["kind"] == "cooperative"
            assert confirmed["spend"]["witness"]["oracleIndices"] == []
            assert confirmed["spend"]["ambiguousTxid"] is same_body
        if same_body:
            self.log.info(
                "Confirmed cooperative close shares repayment/cancellation txid; only the joint witness verified."
            )
            return

        conf_noscan = cc.inspect_contract_chain(
            self.node_idx, vrep, max_block_scan=0, verifier_source="local_cli"
        )
        assert conf_noscan["collateral"]["status"] == "spent_confirmed"
        assert conf_noscan["spend"]["status"] == "unknown_confirmed"
        assert conf_noscan["spend"]["kind"] == "unknown"

        conf_scan = cc.inspect_contract_chain(
            self.node_noidx, vrep, max_block_scan=4, verifier_source="local_cli"
        )
        assert conf_scan["collateral"]["status"] == "spent_confirmed"
        assert conf_scan["spend"]["status"] == "confirmed"
        assert conf_scan["spend"]["kind"] == "other_spend"
        assert conf_scan["spend"]["txid"] == close_tx.txid_hex

        conf_noidx_noscan = cc.inspect_contract_chain(
            self.node_noidx, vrep, max_block_scan=0, verifier_source="local_cli"
        )
        assert conf_noidx_noscan["collateral"]["status"] == "unseen_or_spent"

        self.log.info("Verified non-exit mutual close spend detection")


if __name__ == "__main__":
    ChainCompanionRegtest(__file__).main()
