"""Executable hash-only DHC privacy constructions, failed attempts, and observer audits.

RESEARCH MODEL ONLY — SYNTHETIC PUBLIC EXAMPLES, NO REAL FUNDS OR PRODUCTION CRYPTO.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import struct
from dataclasses import dataclass, field
from typing import Sequence

from script_vm import (
    OP_CLTV,
    OP_CSV,
    OP_DROP,
    OP_EQUALVERIFY,
    OP_SHA256,
    SIGHASH_ALL,
    Branch,
    HashSigner,
    OutPoint,
    Profile,
    ScriptError,
    Transaction,
    TxIn,
    TxOut,
    branch_hash,
    build_p2mr_tree,
    leaf_hash,
    p2mr_sighash,
    parse_stateful_index,
    push_bytes,
    push_int,
    root_from_control,
    sha256,
    verify_hash_sig,
    verify_p2mr_spend,
)

OUTCOME_LABELS = (
    "cancel",
    "liquidate-tier-1",
    "liquidate-tier-2",
    "repay",
)


def synthetic_seed(tag: str) -> bytes:
    return sha256(f"dhc-hash-only-research/synthetic-seed/v1/{tag}".encode("ascii"))


def bind_script(tag32: bytes, body: bytes) -> bytes:
    if len(tag32) != 32:
        raise ValueError("leaf tag must be 32 bytes")
    return bytes([32]) + tag32 + bytes([OP_DROP]) + body


def single_hashlock(commitment32: bytes) -> bytes:
    if len(commitment32) != 32:
        raise ValueError("commitment must be 32 bytes")
    return bytes([OP_SHA256, 32]) + commitment32 + bytes([OP_EQUALVERIFY])


def chained_hashlock(commitment32: bytes, depth: int) -> bytes:
    if depth < 1:
        raise ValueError("hash depth must be >= 1")
    return bytes([OP_SHA256] * depth) + bytes([32]) + commitment32 + bytes([OP_EQUALVERIFY])


def deterministic_permutation(salt32: bytes, domain: bytes, n: int) -> list[int]:
    """Fisher-Yates permutation derived solely from SHA-256."""
    items = list(range(n))
    for i in range(n - 1, 0, -1):
        h = sha256(domain + salt32 + struct.pack(">I", i))
        j = int.from_bytes(h[:8], "big") % (i + 1)
        items[i], items[j] = items[j], items[i]
    return items


def synthetic_payout_spk(label: str) -> bytes:
    return b"\x52\x20" + sha256(f"dhc/synthetic-recipient/{label}".encode("ascii"))


def standard_payouts(total_sats: int = 10_000_000, fee_sats: int = 10_000) -> dict[str, list[TxOut]]:
    net = total_sats - fee_sats
    return {
        "cancel": [TxOut(net, synthetic_payout_spk("borrower-cancel"))],
        "liquidate-tier-1": [
            TxOut(7_000_000, synthetic_payout_spk("recipient-tier-1")),
            TxOut(net - 7_000_000, synthetic_payout_spk("borrower-change")),
        ],
        "liquidate-tier-2": [
            TxOut(8_500_000, synthetic_payout_spk("recipient-tier-2")),
            TxOut(net - 8_500_000, synthetic_payout_spk("borrower-change")),
        ],
        "repay": [TxOut(net, synthetic_payout_spk("borrower-repay"))],
    }


# ---------------------------------------------------------------------------
# Public-bulletin oracle (plus optional per-contract keyed oracle extension)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PublicAnnouncement:
    event_id: bytes
    commitments: dict[str, bytes]  # sorted label -> 32B SHA256(opening)
    signature: bytes
    oracle_pk: bytes
    # Optional extra public keys announced (e.g., for OTS-key experiment)
    outcome_pks: dict[str, bytes] = field(default_factory=dict)


@dataclass(frozen=True)
class PerContractAnnouncement:
    event_id: bytes
    contract_id: bytes
    commitments: dict[str, bytes]  # label -> SHA256(s_{cid,label})
    signature: bytes
    oracle_pk: bytes


class PublicOracle:
    """Hash-only synthetic oracle using HMAC-SHA256 openings + stateless hash sigs."""

    ANN_CONTEXT = b"dhc/research/announcement/v1"
    PER_CONTRACT_CONTEXT = b"dhc/research/per-contract-announcement/v1"

    def __init__(self, name: str) -> None:
        self.name = name
        self._hmac_key = synthetic_seed(f"oracle-hmac/{name}")
        self._signer = HashSigner(synthetic_seed(f"oracle-sig/{name}"), depth=0)
        self.public_key = self._signer.public_key
        self._decisions: dict[bytes, str] = {}
        # Oracle's private ledger of per-contract arrangements (Construction 3)
        self.per_contract_ledger: dict[bytes, dict[str, bytes]] = {}  # cid -> {label: C_{cid,l}}
        self.per_contract_openings: dict[bytes, dict[str, bytes]] = {}  # cid -> {label: s_{cid,l}}

    def _opening(self, event_id: bytes, label: str) -> bytes:
        return hmac.new(
            self._hmac_key,
            b"dhc/opening/v1" + event_id + label.encode("utf-8"),
            hashlib.sha256,
        ).digest()

    def _per_contract_opening(self, event_id: bytes, cid: bytes, label: str) -> bytes:
        return hmac.new(
            self._hmac_key,
            b"dhc/per-contract-opening/v1" + event_id + cid + label.encode("utf-8"),
            hashlib.sha256,
        ).digest()

    def _ann_message(self, event_id: bytes, commitments: dict[str, bytes]) -> bytes:
        parts = [event_id]
        for label in sorted(commitments):
            parts.append(label.encode("utf-8") + b"\x00" + commitments[label])
        return sha256(b"".join(parts))

    def announce(
        self,
        event_id: bytes,
        labels: Sequence[str] = OUTCOME_LABELS,
        *,
        include_outcome_ots_keys: bool = False,
    ) -> PublicAnnouncement:
        commitments = {label: sha256(self._opening(event_id, label)) for label in sorted(labels)}
        outcome_pks: dict[str, bytes] = {}
        if include_outcome_ots_keys:
            for label in sorted(labels):
                s = self._opening(event_id, label)
                outcome_pks[label] = HashSigner(s, depth=1).public_key
        msg = self._ann_message(event_id, commitments)
        sig = self._signer.sign_stateless(msg, self.ANN_CONTEXT)
        return PublicAnnouncement(
            event_id=event_id,
            commitments=commitments,
            signature=sig,
            oracle_pk=self.public_key,
            outcome_pks=outcome_pks,
        )

    def verify_announcement(self, ann: PublicAnnouncement) -> bool:
        msg = self._ann_message(ann.event_id, ann.commitments)
        return verify_hash_sig(ann.oracle_pk, msg, self.ANN_CONTEXT, ann.signature)

    def decide_public(self, event_id: bytes, label: str) -> bytes:
        if event_id in self._decisions and self._decisions[event_id] != label:
            raise ValueError("oracle equivocation blocked")
        self._decisions[event_id] = label
        return self._opening(event_id, label)

    def announce_per_contract(
        self, event_id: bytes, contract_id: bytes, labels: Sequence[str] = OUTCOME_LABELS
    ) -> PerContractAnnouncement:
        commitments: dict[str, bytes] = {}
        openings: dict[str, bytes] = {}
        for label in sorted(labels):
            s_cid = self._per_contract_opening(event_id, contract_id, label)
            openings[label] = s_cid
            commitments[label] = sha256(s_cid)
        self.per_contract_ledger[contract_id] = dict(commitments)
        self.per_contract_openings[contract_id] = dict(openings)
        msg = sha256(contract_id + self._ann_message(event_id, commitments))
        sig = self._signer.sign_stateless(msg, self.PER_CONTRACT_CONTEXT)
        return PerContractAnnouncement(
            event_id=event_id,
            contract_id=contract_id,
            commitments=commitments,
            signature=sig,
            oracle_pk=self.public_key,
        )

    def verify_per_contract_announcement(self, ann: PerContractAnnouncement) -> bool:
        msg = sha256(ann.contract_id + self._ann_message(ann.event_id, ann.commitments))
        return verify_hash_sig(ann.oracle_pk, msg, self.PER_CONTRACT_CONTEXT, ann.signature)

    def deliver_per_contract_opening(
        self, event_id: bytes, contract_id: bytes, *, censor: bool = False
    ) -> bytes | None:
        if event_id not in self._decisions:
            raise ValueError("event not yet decided")
        if censor:
            return None
        label = self._decisions[event_id]
        return self._per_contract_opening(event_id, contract_id, label)


# ---------------------------------------------------------------------------
# Baseline DHC & Construction 1 (Leaf-Hygiene DHC)
# ---------------------------------------------------------------------------


@dataclass
class SingleOutcomeClaim:
    """Minimal .hdkc-like single-outcome claim for a third-party recipient."""

    label: str
    leaf_tag: bytes
    offer_id_disclosed: bytes | None  # Present in baseline, None in leaf-hygiene
    branch: Branch
    borrower_sig: bytes
    lender_sig: bytes
    unsigned_tx: Transaction
    commitment: bytes


@dataclass
class StandardDHC:
    name: str
    profile: Profile
    offer_id: bytes
    contract_salt: bytes | None  # None in baseline; 32B secret in leaf-hygiene
    event_id: bytes
    announcement: PublicAnnouncement
    funding_outpoint: OutPoint
    funding_txout: TxOut
    borrower_exits_pk: bytes
    lender_exits_pk: bytes
    borrower_joint: HashSigner
    lender_joint: HashSigner
    timeout_height: int
    # Mapping from path name (outcome label or "__timeout__") to settlement data
    branches: dict[str, Branch]
    unsigned_txs: dict[str, Transaction]
    borrower_sigs: dict[str, bytes]
    lender_sigs: dict[str, bytes]
    joint_branch: Branch
    leaf_tags: dict[str, bytes]
    signing_indices: dict[str, int]
    leaf_order: list[str]
    pre_funding_verified: bool

    def settle_outcome(self, label: str, opening: bytes) -> Transaction:
        tx = _clone_tx(self.unsigned_txs[label])
        b = self.branches[label]
        tx.inputs[0].witness = [
            self.lender_sigs[label] + bytes([SIGHASH_ALL]),
            self.borrower_sigs[label] + bytes([SIGHASH_ALL]),
            opening,
            b.script,
            b.control,
        ]
        return tx

    def settle_timeout(self) -> Transaction:
        tx = _clone_tx(self.unsigned_txs["__timeout__"])
        b = self.branches["__timeout__"]
        tx.inputs[0].witness = [
            self.lender_sigs["__timeout__"] + bytes([SIGHASH_ALL]),
            self.borrower_sigs["__timeout__"] + bytes([SIGHASH_ALL]),
            b.script,
            b.control,
        ]
        return tx

    def cooperative_close(
        self, outputs: Sequence[TxOut], *, use_first_use: bool = False
    ) -> Transaction:
        tx = Transaction(
            inputs=[TxIn(prevout=self.funding_outpoint)],
            outputs=list(outputs),
            lock_time=0,
        )
        sighash = p2mr_sighash(tx, [self.funding_txout], 0, self.joint_branch.script, self.profile)
        if use_first_use:
            b_sig = self.borrower_joint.sign_stateful(sighash, self.profile.context, 0)
            l_sig = self.lender_joint.sign_stateful(sighash, self.profile.context, 0)
        else:
            b_sig = self.borrower_joint.sign_stateless(sighash, self.profile.context)
            l_sig = self.lender_joint.sign_stateless(sighash, self.profile.context)
        tx.inputs[0].witness = [
            l_sig + bytes([SIGHASH_ALL]),
            b_sig + bytes([SIGHASH_ALL]),
            self.joint_branch.script,
            self.joint_branch.control,
        ]
        return tx

    def export_claim(self, label: str) -> SingleOutcomeClaim:
        return SingleOutcomeClaim(
            label=label,
            leaf_tag=self.leaf_tags[label],
            offer_id_disclosed=self.offer_id if self.contract_salt is None else None,
            branch=self.branches[label],
            borrower_sig=self.borrower_sigs[label],
            lender_sig=self.lender_sigs[label],
            unsigned_tx=_clone_tx(self.unsigned_txs[label]),
            commitment=self.announcement.commitments[label],
        )


def _clone_tx(tx: Transaction) -> Transaction:
    return Transaction(
        inputs=[TxIn(prevout=i.prevout, sequence=i.sequence, witness=list(i.witness)) for i in tx.inputs],
        outputs=list(tx.outputs),
        lock_time=tx.lock_time,
        version=tx.version,
    )


def build_dhc(
    *,
    name: str,
    profile: Profile,
    oracle: PublicOracle,
    announcement: PublicAnnouncement,
    hidden_tags_and_permutation: bool,
    timeout_height: int = 500,
    total_sats: int = 10_000_000,
    fee_sats: int = 10_000,
    custom_commitments: dict[str, bytes] | None = None,
) -> StandardDHC:
    """Build either Baseline DHC or Construction 1 (Leaf-Hygiene DHC)."""
    if custom_commitments is None:
        assert oracle.verify_announcement(announcement)
        commitments = announcement.commitments
    else:
        commitments = custom_commitments

    payouts = standard_payouts(total_sats, fee_sats)
    labels = sorted(payouts.keys())
    offer_id = sha256(f"dhc/offer-id/{name}/{profile.value}".encode("ascii"))
    contract_salt = (
        sha256(f"dhc/contract-salt/{name}/{profile.value}".encode("ascii"))
        if hidden_tags_and_permutation
        else None
    )

    exit_count = len(labels) + 1  # outcomes + timeout
    depth = max(1, (exit_count - 1).bit_length())
    b_exit = HashSigner(synthetic_seed(f"{name}/{profile.value}/b-exit"), depth=depth)
    l_exit = HashSigner(synthetic_seed(f"{name}/{profile.value}/l-exit"), depth=depth)
    # Depth-1 joint signers support both stateless and first-use short signatures.
    b_joint = HashSigner(synthetic_seed(f"{name}/{profile.value}/b-joint"), depth=1)
    l_joint = HashSigner(synthetic_seed(f"{name}/{profile.value}/l-joint"), depth=1)

    pair_exits = profile.pair_script(b_exit.public_key, l_exit.public_key)
    pair_joint = profile.pair_script(b_joint.public_key, l_joint.public_key)

    logical_paths = list(labels) + ["__timeout__", "__joint__"]
    if hidden_tags_and_permutation:
        assert contract_salt is not None
        perm = deterministic_permutation(contract_salt, b"dhc/leaf-perm/v1", len(logical_paths))
        ordered_paths = [logical_paths[i] for i in perm]
        sig_perm = deterministic_permutation(contract_salt, b"dhc/sig-perm/v1", exit_count)
    else:
        ordered_paths = list(logical_paths)
        sig_perm = list(range(exit_count))

    leaf_tags: dict[str, bytes] = {}
    scripts: list[bytes] = []
    for tree_pos, path_name in enumerate(ordered_paths):
        if hidden_tags_and_permutation:
            assert contract_salt is not None
            tag = sha256(
                b"dhc/leaf-tag/v1" + offer_id + contract_salt + struct.pack(">H", tree_pos)
            )
        else:
            tag = offer_id
        leaf_tags[path_name] = tag
        if path_name == "__joint__":
            body = pair_joint
        elif path_name == "__timeout__":
            body = push_int(timeout_height) + bytes([OP_CLTV, OP_DROP]) + pair_exits
        else:
            body = single_hashlock(commitments[path_name]) + pair_exits
        scripts.append(bind_script(tag, body))

    spk, tree_branches = build_p2mr_tree(profile, scripts)
    branch_map = {path: br for path, br in zip(ordered_paths, tree_branches)}

    funding_tx = Transaction(
        inputs=[TxIn(prevout=OutPoint(sha256(f"dhc/source/{name}".encode("ascii")), 0))],
        outputs=[TxOut(total_sats, spk)],
    )
    funding_outpoint = OutPoint(funding_tx.txid, 0)
    funding_txout = funding_tx.outputs[0]

    # Build unsigned exit transactions and pre-sign every exit before funding
    unsigned_txs: dict[str, Transaction] = {}
    for label in labels:
        unsigned_txs[label] = Transaction(
            inputs=[TxIn(prevout=funding_outpoint)],
            outputs=payouts[label],
            lock_time=0,
        )
    unsigned_txs["__timeout__"] = Transaction(
        inputs=[TxIn(prevout=funding_outpoint)],
        outputs=[TxOut(total_sats - fee_sats, synthetic_payout_spk("borrower-timeout"))],
        lock_time=timeout_height,
    )

    signed_paths = list(labels) + ["__timeout__"]
    signing_indices = {path: sig_perm[i] for i, path in enumerate(signed_paths)}
    b_sigs: dict[str, bytes] = {}
    l_sigs: dict[str, bytes] = {}
    verified = True
    for path in signed_paths:
        sighash = p2mr_sighash(
            unsigned_txs[path], [funding_txout], 0, branch_map[path].script, profile
        )
        idx = signing_indices[path]
        bs = b_exit.sign_stateful(sighash, profile.context, idx)
        ls = l_exit.sign_stateful(sighash, profile.context, idx)
        # Pre-funding verification of every signature
        verified = (
            verified
            and verify_hash_sig(b_exit.public_key, sighash, profile.context, bs)
            and verify_hash_sig(l_exit.public_key, sighash, profile.context, ls)
        )
        b_sigs[path] = bs
        l_sigs[path] = ls

    return StandardDHC(
        name=name,
        profile=profile,
        offer_id=offer_id,
        contract_salt=contract_salt,
        event_id=announcement.event_id,
        announcement=announcement,
        funding_outpoint=funding_outpoint,
        funding_txout=funding_txout,
        borrower_exits_pk=b_exit.public_key,
        lender_exits_pk=l_exit.public_key,
        borrower_joint=b_joint,
        lender_joint=l_joint,
        timeout_height=timeout_height,
        branches={p: branch_map[p] for p in signed_paths},
        unsigned_txs=unsigned_txs,
        borrower_sigs=b_sigs,
        lender_sigs=l_sigs,
        joint_branch=branch_map["__joint__"],
        leaf_tags=leaf_tags,
        signing_indices=signing_indices,
        leaf_order=ordered_paths,
        pre_funding_verified=verified,
    )


# ---------------------------------------------------------------------------
# Construction 2: Fixed-Maturity Optimistic Dispute-Game Unilateral Exit
# ---------------------------------------------------------------------------


@dataclass
class OptimisticDisputeDHC:
    """2-tx hash-only optimistic unilateral exit (REQUIRES watchtower + bounded oracle delay).

    Flow for a fixed-maturity event with publication deadline H_pub:
      1. Assert(l): spend collateral after CLTV(H_pub + buffer) to U_dispute(l)
         with NO oracle opening or commitment in the witness!
      2a. Unchallenged Finalize(l): after CSV(challenge_delay), pay outcome l
          with NO oracle opening or commitment in the witness!
      2b. Immediate Challenge(l -> l'): any party holding the real oracle opening
          for l' != l overrides U_dispute(l) immediately, paying l' (plus optional
          penalty) and exposing the public opening on chain.
    """

    name: str
    profile: Profile
    event_id: bytes
    announcement: PublicAnnouncement
    publish_deadline_height: int
    challenge_delay_blocks: int
    funding_outpoint: OutPoint
    funding_txout: TxOut
    # Per asserted outcome: Assert tx, dispute UTXO, Finalize tx, and Challenge txs for l' != l
    assert_txs: dict[str, Transaction]
    dispute_txouts: dict[str, TxOut]
    finalize_txs: dict[str, Transaction]
    challenge_branches: dict[str, dict[str, Branch]]
    challenge_unsigned: dict[str, dict[str, Transaction]]
    challenge_sigs: dict[str, dict[str, tuple[bytes, bytes]]]
    pre_funding_verified: bool

    def build_challenge(self, asserted_label: str, true_label: str, opening: bytes) -> Transaction:
        tx = _clone_tx(self.challenge_unsigned[asserted_label][true_label])
        b = self.challenge_branches[asserted_label][true_label]
        b_sig, l_sig = self.challenge_sigs[asserted_label][true_label]
        tx.inputs[0].witness = [
            l_sig + bytes([SIGHASH_ALL]),
            b_sig + bytes([SIGHASH_ALL]),
            opening,
            b.script,
            b.control,
        ]
        return tx


def build_optimistic_dispute_dhc(
    *,
    name: str,
    profile: Profile,
    oracle: PublicOracle,
    announcement: PublicAnnouncement,
    publish_deadline_height: int = 400,
    challenge_delay_blocks: int = 144,
    total_sats: int = 10_000_000,
    fee_sats: int = 10_000,
) -> OptimisticDisputeDHC:
    assert oracle.verify_announcement(announcement)
    labels = sorted(announcement.commitments.keys())
    payouts = standard_payouts(total_sats, fee_sats)
    salt = sha256(f"dhc/opt-salt/{name}/{profile.value}".encode("ascii"))
    offer_id = sha256(f"dhc/opt-offer/{name}/{profile.value}".encode("ascii"))

    # Signers for funding -> assert (len(labels) leaves)
    d_assert = max(1, (len(labels) - 1).bit_length())
    b_assert = HashSigner(synthetic_seed(f"{name}/opt/b-assert"), depth=d_assert)
    l_assert = HashSigner(synthetic_seed(f"{name}/opt/l-assert"), depth=d_assert)
    pair_assert = profile.pair_script(b_assert.public_key, l_assert.public_key)

    # Permute assert leaves and signing indices so unchallenged Assert reveals no sorted label index
    assert_perm = deterministic_permutation(salt, b"dhc/opt-assert-perm/v1", len(labels))
    ordered_assert_labels = [labels[p] for p in assert_perm]
    assert_sig_perm = deterministic_permutation(salt, b"dhc/opt-assert-sig-perm/v1", len(labels))

    # One funding leaf per assertable outcome: <tag> DROP <H_pub> CLTV DROP <pair>
    assert_scripts: list[bytes] = []
    for pos, _label in enumerate(ordered_assert_labels):
        tag = sha256(b"dhc/opt-assert-tag/v1" + offer_id + salt + struct.pack(">H", pos))
        body = push_int(publish_deadline_height) + bytes([OP_CLTV, OP_DROP]) + pair_assert
        assert_scripts.append(bind_script(tag, body))

    funding_spk, assert_branch_list = build_p2mr_tree(profile, assert_scripts)
    assert_branch_map = {lbl: br for lbl, br in zip(ordered_assert_labels, assert_branch_list)}
    funding_tx = Transaction(
        inputs=[TxIn(prevout=OutPoint(sha256(f"dhc/opt-src/{name}".encode("ascii")), 0))],
        outputs=[TxOut(total_sats, funding_spk)],
    )
    funding_outpoint = OutPoint(funding_tx.txid, 0)
    funding_txout = funding_tx.outputs[0]

    # Build per-outcome dispute outputs, Assert txs, Finalize txs, and Challenge txs
    assert_txs: dict[str, Transaction] = {}
    dispute_txouts: dict[str, TxOut] = {}
    finalize_txs: dict[str, Transaction] = {}
    challenge_branches: dict[str, dict[str, Branch]] = {}
    challenge_unsigned: dict[str, dict[str, Transaction]] = {}
    challenge_sigs: dict[str, dict[str, tuple[bytes, bytes]]] = {}

    dispute_sats = total_sats - fee_sats // 2
    verified = True

    for i, label in enumerate(labels):
        # Fresh signers per dispute tree
        dispute_leaf_count = len(labels)  # 1 finalize + (M - 1) challenges
        d_disp = max(1, (dispute_leaf_count - 1).bit_length())
        b_disp = HashSigner(synthetic_seed(f"{name}/opt/b-disp/{label}"), depth=d_disp)
        l_disp = HashSigner(synthetic_seed(f"{name}/opt/l-disp/{label}"), depth=d_disp)
        pair_disp = profile.pair_script(b_disp.public_key, l_disp.public_key)

        disp_paths = ["__finalize__"] + [other for other in labels if other != label]
        disp_perm = deterministic_permutation(
            salt, f"dhc/opt-disp-perm/{label}".encode("ascii"), len(disp_paths)
        )
        ordered_disp_paths = [disp_paths[p] for p in disp_perm]
        disp_sig_perm = deterministic_permutation(
            salt, f"dhc/opt-disp-sig-perm/{label}".encode("ascii"), len(disp_paths)
        )
        disp_scripts: list[bytes] = []
        for j, dpath in enumerate(ordered_disp_paths):
            dtag = sha256(
                b"dhc/opt-disp-tag/v1" + offer_id + salt + struct.pack(">HH", i, j)
            )
            if dpath == "__finalize__":
                body = push_int(challenge_delay_blocks) + bytes([OP_CSV, OP_DROP]) + pair_disp
            else:
                body = single_hashlock(announcement.commitments[dpath]) + pair_disp
            disp_scripts.append(bind_script(dtag, body))

        disp_spk, disp_branch_list = build_p2mr_tree(profile, disp_scripts)
        disp_branch_map = {dp: br for dp, br in zip(ordered_disp_paths, disp_branch_list)}
        disp_txout = TxOut(dispute_sats, disp_spk)
        dispute_txouts[label] = disp_txout

        # Pre-sign Assert(label) using permuted signing index
        assert_tx = Transaction(
            inputs=[TxIn(prevout=funding_outpoint, sequence=0xFFFFFFFD)],
            outputs=[disp_txout],
            lock_time=publish_deadline_height,
        )
        a_br = assert_branch_map[label]
        sh_assert = p2mr_sighash(assert_tx, [funding_txout], 0, a_br.script, profile)
        a_sig_idx = assert_sig_perm[i]
        bs_a = b_assert.sign_stateful(sh_assert, profile.context, a_sig_idx)
        ls_a = l_assert.sign_stateful(sh_assert, profile.context, a_sig_idx)
        verified = (
            verified
            and verify_hash_sig(b_assert.public_key, sh_assert, profile.context, bs_a)
            and verify_hash_sig(l_assert.public_key, sh_assert, profile.context, ls_a)
        )
        assert_tx.inputs[0].witness = [
            ls_a + bytes([SIGHASH_ALL]),
            bs_a + bytes([SIGHASH_ALL]),
            a_br.script,
            a_br.control,
        ]
        assert_txs[label] = assert_tx

        disp_outpoint = OutPoint(assert_tx.txid, 0)
        # Adjust payouts slightly to leave second tx fee
        fin_outs = list(payouts[label])
        fin_outs[0] = TxOut(fin_outs[0].value - fee_sats // 2, fin_outs[0].script_pubkey)
        fin_tx = Transaction(
            inputs=[TxIn(prevout=disp_outpoint, sequence=challenge_delay_blocks)],
            outputs=fin_outs,
            lock_time=0,
        )
        fin_br = disp_branch_map["__finalize__"]
        sh_fin = p2mr_sighash(fin_tx, [disp_txout], 0, fin_br.script, profile)
        bs_f = b_disp.sign_stateful(sh_fin, profile.context, disp_sig_perm[0])
        ls_f = l_disp.sign_stateful(sh_fin, profile.context, disp_sig_perm[0])
        verified = (
            verified
            and verify_hash_sig(b_disp.public_key, sh_fin, profile.context, bs_f)
            and verify_hash_sig(l_disp.public_key, sh_fin, profile.context, ls_f)
        )
        fin_tx.inputs[0].witness = [
            ls_f + bytes([SIGHASH_ALL]),
            bs_f + bytes([SIGHASH_ALL]),
            fin_br.script,
            fin_br.control,
        ]
        finalize_txs[label] = fin_tx

        # Pre-sign Challenge(label -> other) for every competing outcome
        challenge_branches[label] = {}
        challenge_unsigned[label] = {}
        challenge_sigs[label] = {}
        for k, other in enumerate(disp_paths[1:], start=1):
            ch_outs = list(payouts[other])
            ch_outs[0] = TxOut(ch_outs[0].value - fee_sats // 2, ch_outs[0].script_pubkey)
            ch_tx = Transaction(
                inputs=[TxIn(prevout=disp_outpoint, sequence=0xFFFFFFFD)],
                outputs=ch_outs,
                lock_time=0,
            )
            ch_br = disp_branch_map[other]
            sh_ch = p2mr_sighash(ch_tx, [disp_txout], 0, ch_br.script, profile)
            bs_c = b_disp.sign_stateful(sh_ch, profile.context, disp_sig_perm[k])
            ls_c = l_disp.sign_stateful(sh_ch, profile.context, disp_sig_perm[k])
            verified = (
                verified
                and verify_hash_sig(b_disp.public_key, sh_ch, profile.context, bs_c)
                and verify_hash_sig(l_disp.public_key, sh_ch, profile.context, ls_c)
            )
            challenge_branches[label][other] = ch_br
            challenge_unsigned[label][other] = ch_tx
            challenge_sigs[label][other] = (bs_c, ls_c)

    return OptimisticDisputeDHC(
        name=name,
        profile=profile,
        event_id=announcement.event_id,
        announcement=announcement,
        publish_deadline_height=publish_deadline_height,
        challenge_delay_blocks=challenge_delay_blocks,
        funding_outpoint=funding_outpoint,
        funding_txout=funding_txout,
        assert_txs=assert_txs,
        dispute_txouts=dispute_txouts,
        finalize_txs=finalize_txs,
        challenge_branches=challenge_branches,
        challenge_unsigned=challenge_unsigned,
        challenge_sigs=challenge_sigs,
        pre_funding_verified=verified,
    )


# ---------------------------------------------------------------------------
# Failed Hash-Only Unilateral Unlinkability Attempts (No-Go Demonstrations)
# ---------------------------------------------------------------------------


def demo_failed_hash_attempts(profile: Profile, oracle: PublicOracle, ann: PublicAnnouncement) -> dict:
    """Execute four canonical hash-only attempts and record their exact breakage."""
    target_label = "liquidate-tier-1"
    A = ann.commitments[target_label]
    b_key = HashSigner(synthetic_seed("fail/b"), depth=2)
    l_key = HashSigner(synthetic_seed("fail/l"), depth=2)
    pair = profile.pair_script(b_key.public_key, l_key.public_key)
    payout = standard_payouts()[target_label]

    # --- Attempt 1: Post-hash salted gate C = SHA256(A) (or H(A || r)) ---
    # Parties know A at setup; script checks SHA256(x) == SHA256(A).
    # Result: malicious party spends BEFORE oracle release by pushing x = A!
    c_post = sha256(A)
    tag1 = sha256(b"fail/attempt1")
    s1 = bind_script(tag1, single_hashlock(c_post) + pair)
    dummy = bind_script(sha256(b"fail/dummy1"), pair)
    spk1, br1 = build_p2mr_tree(profile, [s1, dummy])
    f1_out = TxOut(10_000_000, spk1)
    tx1 = Transaction(inputs=[TxIn(OutPoint(sha256(b"fail/f1"), 0))], outputs=payout)
    sh1 = p2mr_sighash(tx1, [f1_out], 0, br1[0].script, profile)
    tx1.inputs[0].witness = [
        l_key.sign_stateful(sh1, profile.context, 0) + bytes([SIGHASH_ALL]),
        b_key.sign_stateful(sh1, profile.context, 0) + bytes([SIGHASH_ALL]),
        A,  # Known BEFORE oracle decides!
        br1[0].script,
        br1[0].control,
    ]
    verify_p2mr_spend(tx1, [f1_out], 0)  # Succeeds BEFORE oracle decides!
    attempt1 = {
        "name": "post_hash_transform_H(A)",
        "pre_release_spend_succeeded": True,
        "verdict": "BROKEN_SOUNDNESS (gating bypassed before oracle decision)",
    }

    # --- Attempt 2: Chained hash gate C = H^r(A), script runs OP_SHA256 d times ---
    # Fork: d <= r breaks soundness (pre-release spend); d > r breaks unlinkability
    # (observer walks forward d - r hashes from witness w and hits A!).
    r_steps = 3
    c_chain = A
    for _ in range(r_steps):
        c_chain = sha256(c_chain)

    # 2a: d = 2 <= r = 3 -> pre-release spend using H^(r-d)(A) = H(A)
    d_low = 2
    s2a = bind_script(sha256(b"fail/attempt2a"), chained_hashlock(c_chain, d_low) + pair)
    spk2a, br2a = build_p2mr_tree(profile, [s2a, dummy])
    f2a_out = TxOut(10_000_000, spk2a)
    tx2a = Transaction(inputs=[TxIn(OutPoint(sha256(b"fail/f2a"), 0))], outputs=payout)
    sh2a = p2mr_sighash(tx2a, [f2a_out], 0, br2a[0].script, profile)
    tx2a.inputs[0].witness = [
        l_key.sign_stateful(sh2a, profile.context, 1) + bytes([SIGHASH_ALL]),
        b_key.sign_stateful(sh2a, profile.context, 1) + bytes([SIGHASH_ALL]),
        sha256(A),  # H^(3-2)(A) known BEFORE oracle release!
        br2a[0].script,
        br2a[0].control,
    ]
    verify_p2mr_spend(tx2a, [f2a_out], 0)

    # 2b: d = 4 > r = 3 -> requires s = opening, pre-release fails, BUT passive
    # observer walks forward from witness item w and hits A in 1 hash!
    d_high = 4
    s2b = bind_script(sha256(b"fail/attempt2b"), chained_hashlock(c_chain, d_high) + pair)
    spk2b, br2b = build_p2mr_tree(profile, [s2b, dummy])
    f2b_out = TxOut(10_000_000, spk2b)
    tx2b = Transaction(inputs=[TxIn(OutPoint(sha256(b"fail/f2b"), 0))], outputs=payout)
    sh2b = p2mr_sighash(tx2b, [f2b_out], 0, br2b[0].script, profile)
    b_sig2b = b_key.sign_stateful(sh2b, profile.context, 2)
    l_sig2b = l_key.sign_stateful(sh2b, profile.context, 2)
    # Try spending with A before release -> MUST FAIL
    tx2b_early = _clone_tx(tx2b)
    tx2b_early.inputs[0].witness = [
        l_sig2b + bytes([SIGHASH_ALL]),
        b_sig2b + bytes([SIGHASH_ALL]),
        A,
        br2b[0].script,
        br2b[0].control,
    ]
    pre_release_2b_rejected = False
    try:
        verify_p2mr_spend(tx2b_early, [f2b_out], 0)
    except ScriptError:
        pre_release_2b_rejected = True

    # After release, spending with s succeeds, and observer hits A on forward walk
    s_real = oracle.decide_public(ann.event_id, target_label)
    tx2b.inputs[0].witness = [
        l_sig2b + bytes([SIGHASH_ALL]),
        b_sig2b + bytes([SIGHASH_ALL]),
        s_real,
        br2b[0].script,
        br2b[0].control,
    ]
    verify_p2mr_spend(tx2b, [f2b_out], 0)
    # Observer orbit walk (up to d_high steps) without knowing r_steps
    orbit_hits: list[int] = []
    cur = tx2b.inputs[0].witness[2]
    for step in range(1, d_high + 1):
        cur = sha256(cur)
        if cur == A:
            orbit_hits.append(step)
    attempt2 = {
        "name": "chained_hash_H^d(w)==H^r(A)",
        "case_d_le_r_pre_release_spend": True,
        "case_d_gt_r_pre_release_rejected": pre_release_2b_rejected,
        "case_d_gt_r_observer_orbit_hit_at_step": orbit_hits,
        "verdict": "FORK: d<=r breaks soundness; d>r links in (d-r) hashes",
    }

    # --- Attempt 3: Oracle-released OTS/SHRINCS key (pk_{E,l} in leaf, sk_{E,l} released) ---
    ann_ots = oracle.announce(sha256(b"fail/ots-event"), include_outcome_ots_keys=True)
    oracle_ots_pk = ann_ots.outcome_pks[target_label]
    verify_op, _ = profile.checks
    s3 = bind_script(
        sha256(b"fail/attempt3"),
        profile.push_key(oracle_ots_pk) + bytes([verify_op]) + pair,
    )
    spk3, br3 = build_p2mr_tree(profile, [s3, dummy])
    f3_out = TxOut(10_000_000, spk3)
    tx3 = Transaction(inputs=[TxIn(OutPoint(sha256(b"fail/f3"), 0))], outputs=payout)
    sh3 = p2mr_sighash(tx3, [f3_out], 0, br3[0].script, profile)
    s_ots = oracle.decide_public(ann_ots.event_id, target_label)
    ots_signer = HashSigner(s_ots, depth=1)
    tx3.inputs[0].witness = [
        l_key.sign_stateful(sh3, profile.context, 3) + bytes([SIGHASH_ALL]),
        b_key.sign_stateful(sh3, profile.context, 3) + bytes([SIGHASH_ALL]),
        ots_signer.sign_stateful(sh3, profile.context, 0) + bytes([SIGHASH_ALL]),
        br3[0].script,
        br3[0].control,
    ]
    verify_p2mr_spend(tx3, [f3_out], 0)
    pk_in_script = oracle_ots_pk in tx3.inputs[0].witness[-2]
    attempt3 = {
        "name": "oracle_released_ots_key",
        "spend_verified": True,
        "oracle_pk_directly_in_script": pk_in_script,
        "verdict": "BROKEN_UNLINKABILITY (public key in script matches announcement 1-to-1)",
    }

    # --- Attempt 4: Hash-only Merkle-puzzle sealed gate (Barak-Mahmoody O(m^2) wall) ---
    attempt4 = demo_merkle_puzzle_wall(num_puzzles=64, puzzle_bits=6)

    return {
        "attempt_1_post_hash": attempt1,
        "attempt_2_chained_hash": attempt2,
        "attempt_3_oracle_ots_key": attempt3,
        "attempt_4_merkle_puzzle_rom": attempt4,
    }


def demo_merkle_puzzle_wall(*, num_puzzles: int = 64, puzzle_bits: int = 6) -> dict:
    """Toy Merkle-puzzle sealed hashlock demonstrating the Barak-Mahmoody O(m^2) wall.

    In the Random Oracle Model (Impagliazzo-Rudich 1989; Barak-Mahmoody 2009),
    the best hash-only 2-message key agreement between Oracle (publishing N
    puzzles of difficulty D=N) and Sealer (solving 1 puzzle in O(N) hashes)
    gives at most a QUADRATIC gap: an eavesdropper breaks pre-release secrecy
    in O(N^2) hashes.
    """
    mask = (1 << puzzle_bits) - 1
    oracle_master = synthetic_seed("merkle-puzzle/oracle")

    # Oracle publishes N puzzles; each puzzle i hides a random gate secret k_i
    # behind a tiny `puzzle_bits`-bit hash preimage challenge.
    puzzles: list[tuple[int, bytes, bytes]] = []  # (puzzle_id, challenge, masked_k)
    oracle_secrets: dict[int, bytes] = {}
    for i in range(num_puzzles):
        nonce = int.from_bytes(
            hmac.new(oracle_master, b"nonce" + struct.pack(">I", i), hashlib.sha256).digest()[:4],
            "big",
        ) & mask
        secret_k = hmac.new(
            oracle_master, b"key" + struct.pack(">I", i), hashlib.sha256
        ).digest()
        challenge = sha256(b"puzzle" + struct.pack(">II", i, nonce))
        mask_pad = sha256(b"pad" + struct.pack(">II", i, nonce))
        masked_k = bytes(a ^ b for a, b in zip(secret_k, mask_pad))
        puzzles.append((i, challenge, masked_k))
        oracle_secrets[i] = secret_k

    # Sealer picks 1 puzzle (index 37), solves it by brute-forcing `nonce` in <= 2^puzzle_bits hashes
    chosen_idx = 37 % num_puzzles
    pid, ch, mk = puzzles[chosen_idx]
    sealer_queries = 0
    sealer_k = b""
    for guess in range(1 << puzzle_bits):
        sealer_queries += 1
        if sha256(b"puzzle" + struct.pack(">II", pid, guess)) == ch:
            pad = sha256(b"pad" + struct.pack(">II", pid, guess))
            sealer_k = bytes(a ^ b for a, b in zip(mk, pad))
            break
    # The sealer commits to SHA256(sealer_k) and keeps the puzzle index private.
    gate_commitment = sha256(sealer_k)
    # Note: if `pid` is NOT hidden from counterparty in archive, counterparty solves ONLY puzzle `pid`!
    # So sealer must commit to `H(pid || sealer_k)` and NOT reveal `pid` — meaning claimant/oracle
    # tries all N oracle_secrets against C = SHA256(k_i) (O(N) work for honest claimant after release).
    # Meanwhile eavesdropper/malicious counterparty BEFORE release brute-forces puzzles until SHA256(k_i) == C:
    eve_queries = 0
    eve_recovered_k = None
    for i, c_i, mk_i in puzzles:
        for guess in range(1 << puzzle_bits):
            eve_queries += 1
            if sha256(b"puzzle" + struct.pack(">II", i, guess)) == c_i:
                pad = sha256(b"pad" + struct.pack(">II", i, guess))
                cand_k = bytes(a ^ b for a, b in zip(mk_i, pad))
                if sha256(cand_k) == gate_commitment:
                    eve_recovered_k = cand_k
                break
        if eve_recovered_k is not None:
            break

    # Scaling table under Barak-Mahmoody O(m^2) optimality:
    # For k-bit security against Eve (2^k hashes), honest oracle & sealer need N ~= 2^(k/2).
    scaling = {}
    for target_bits in (64, 80, 128):
        n_needed = 1 << (target_bits // 2)
        # This illustrative encoding counts 64 bytes per puzzle (32B challenge + 32B masked secret)
        ann_bytes = n_needed * 64
        scaling[f"{target_bits}_bit_security"] = {
            "honest_hashes_per_gate": n_needed,
            "announcement_bytes_per_outcome": ann_bytes,
            "announcement_gib_per_outcome": round(ann_bytes / (1024**3), 2),
        }

    return {
        "name": "merkle_puzzle_sealed_gate_rom",
        "toy_params": {"num_puzzles": num_puzzles, "puzzle_bits": puzzle_bits},
        "sealer_hash_queries": sealer_queries,
        "eve_hash_queries_before_release": eve_queries,
        "quadratic_ratio_eve_over_sealer": round(eve_queries / max(1, sealer_queries), 2),
        "eve_recovered_gate_secret_before_release": eve_recovered_k == sealer_k,
        "asymptotic_scaling_barak_mahmoody": scaling,
        "verdict": "TOY_PUZZLE_ENCODING (64 bytes per puzzle, estimated 256 GiB for 2^32 puzzles)",
    }


# ---------------------------------------------------------------------------
# Multi-Observer Linkability Auditor
# ---------------------------------------------------------------------------


def _extract_script_pushes(script: bytes) -> list[bytes]:
    pushes: list[bytes] = []
    i = 0
    n = len(script)
    while i < n:
        op = script[i]
        i += 1
        if 1 <= op <= 75 and i + op <= n:
            pushes.append(script[i : i + op])
            i += op
        elif op == 0x4C and i < n:
            sz = script[i]
            i += 1
            if i + sz <= n:
                pushes.append(script[i : i + sz])
                i += sz
    return pushes


def _extract_pair_keys(profile: Profile, script: bytes) -> tuple[bytes, bytes] | None:
    verify_op, check_op = profile.checks
    if profile is Profile.TYPED:
        # tail: [49, 1, pk1(48), verify_op, 49, 1, pk2(48), check_op] = 102 bytes
        if len(script) < 102:
            return None
        tail = script[-102:]
        if tail[0] == 49 and tail[1] == 1 and tail[50] == verify_op and tail[51] == 49 and tail[52] == 1 and tail[101] == check_op:
            return (tail[2:50], tail[53:101])
    else:
        # tail: [48, pk1(48), verify_op, 48, pk2(48), check_op] = 100 bytes
        if len(script) < 100:
            return None
        tail = script[-100:]
        if tail[0] == 48 and tail[49] == verify_op and tail[50] == 48 and tail[99] == check_op:
            return (tail[1:49], tail[51:99])
    return None


def _fold_candidate_hashes(leaves: Sequence[bytes | None]) -> set[bytes]:
    """Fold known candidate leaves matching build_p2mr_tree and collect all subtree hashes."""
    known: set[bytes] = set()

    def fold(lo: int, hi: int) -> bytes | None:
        if hi - lo == 1:
            h = leaves[lo]
            if h is not None:
                known.add(h)
            return h
        mid = lo + (hi - lo) // 2
        left = fold(lo, mid)
        right = fold(mid, hi)
        if left is not None and right is not None:
            h = branch_hash(left, right)
            known.add(h)
            return h
        return None

    fold(0, len(leaves))
    return known


def audit_spend(
    *,
    tx: Transaction,
    prevout: TxOut,
    public_bulletin: dict[str, PublicAnnouncement],  # event_name -> announcement
    public_openings: dict[str, dict[str, bytes]],  # event_name -> {label: opening}
    oracle_private_ledgers: dict[str, dict[bytes, dict[str, bytes]]] | None = None,
    unused_claim: SingleOutcomeClaim | None = None,
    known_offer_id: bytes | None = None,
) -> dict:
    """Audit a confirmed P2MR spend from four distinct observer viewpoints."""
    w = tx.inputs[0].witness
    script = w[-2]
    control = w[-1]
    leaf_ver, root = root_from_control(script, control)
    profile = Profile.TYPED if leaf_ver == Profile.TYPED.leaf_version else Profile.HASH_COVER
    assert prevout.script_pubkey == b"\x52\x20" + root

    witness_items = w[:-2]
    pushes = _extract_script_pushes(script)
    siblings = {control[1 + 32 * i : 33 + 32 * i] for i in range((len(control) - 1) // 32)}

    # --- 1. Passive Third Party (chain + public bulletin + public openings) ---
    direct_opening_hits: list[tuple[str, str]] = []
    direct_commitment_hits: list[tuple[str, str]] = []
    orbit_hits: list[tuple[str, str]] = []
    sibling_hits: list[str] = []

    flat_commit: dict[bytes, tuple[str, str]] = {}
    for ename, ann in public_bulletin.items():
        for lbl, c in ann.commitments.items():
            flat_commit[c] = (ename, lbl)

    for item in witness_items:
        h1 = sha256(item)
        if h1 in flat_commit:
            direct_opening_hits.append(flat_commit[h1])
        # Orbit walk up to 8 hashes (covers chained hash attempts)
        cur = h1
        for _ in range(7):
            cur = sha256(cur)
            if cur in flat_commit:
                orbit_hits.append(flat_commit[cur])

    for p in pushes:
        if p in flat_commit:
            direct_commitment_hits.append(flat_commit[p])

    # Sibling reconstruction attack (exact baseline HDK attack):
    # If leaf starts with PUSH32 <tag> OP_DROP and ends with <pair(kb, kl)>,
    # try rebuilding every bulletin event's exit leaves with the same tag and keys.
    if len(script) >= 34 and script[0] == 32 and script[33] == OP_DROP:
        revealed_tag = script[1:33]
        keys = _extract_pair_keys(profile, script)
        if keys is not None:
            kb, kl = keys
            pair = profile.pair_script(kb, kl)
            cur_leaf = leaf_hash(script, leaf_ver)
            for ename, ann in public_bulletin.items():
                cand_leaves: list[bytes | None] = [
                    leaf_hash(bind_script(revealed_tag, single_hashlock(c) + pair), leaf_ver)
                    for _, c in sorted(ann.commitments.items())
                ]
                # Try both with timeout (revealed as current leaf) and without
                for with_timeout in (True, False):
                    tree_leaves = list(cand_leaves)
                    if with_timeout:
                        tree_leaves.append(cur_leaf)
                    tree_leaves.append(None)  # joint leaf (separate keys)
                    known_subtrees = _fold_candidate_hashes(tree_leaves)
                    if known_subtrees & siblings:
                        sibling_hits.append(ename)
                        break

    # Stateful signature leaf index check (leaks outcome index if unpermuted)
    sig_indices = [parse_stateful_index(item) for item in witness_items[:2]]
    stateful_index_visible = (
        sig_indices[0] is not None
        and sig_indices[1] is not None
        and sig_indices[0] == sig_indices[1]
    )
    visible_sig_index = sig_indices[0][1] if stateful_index_visible and sig_indices[0] else None

    passive_linked = bool(direct_opening_hits or direct_commitment_hits or orbit_hits or sibling_hits)

    # --- 2. Oracle Observer (passive view + oracle's private per-contract ledger) ---
    oracle_per_contract_hits: list[tuple[str, str]] = []
    if oracle_private_ledgers:
        for oname, cid_map in oracle_private_ledgers.items():
            for cid, c_map in cid_map.items():
                for lbl, c_val in c_map.items():
                    if c_val in pushes or any(sha256(it) == c_val for it in witness_items):
                        oracle_per_contract_hits.append((cid.hex()[:12], lbl))
    oracle_linked = passive_linked or bool(oracle_per_contract_hits)

    # --- 3. Unused Single-Outcome Claim Holder (.hdkc recipient for another outcome) ---
    unused_claim_linked = False
    unused_claim_reasons: list[str] = []
    if unused_claim is not None:
        # Does the claim's known offer_id appear directly in the spent script?
        if unused_claim.offer_id_disclosed is not None and unused_claim.offer_id_disclosed in pushes:
            unused_claim_linked = True
            unused_claim_reasons.append("offer_id_in_script")
        # Does the claim's leaf tag appear in the spent script?
        if unused_claim.leaf_tag in pushes:
            unused_claim_linked = True
            unused_claim_reasons.append("claim_leaf_tag_in_script")
        # Does the claim's known funding outpoint match the spent input?
        # (Note: an unused .hdkc holder ALWAYS knows the funding outpoint!)
        claim_knows_outpoint = (
            tx.inputs[0].prevout == unused_claim.unsigned_tx.inputs[0].prevout
        )
    else:
        claim_knows_outpoint = False

    # --- 4. Offer-ID exposure check (for any holder of the Offer/Archive) ---
    offer_id_in_script = known_offer_id is not None and known_offer_id in pushes

    return {
        "txid_prefix": tx.txid_hex[:16],
        "wtxid_prefix": tx.wtxid_hex[:16],
        "vsize": tx.vsize,
        "witness_items": len(w),
        "script_bytes": len(script),
        "merkle_depth": (len(control) - 1) // 32,
        "passive_third_party": {
            "linked_to_event": passive_linked,
            "direct_opening_hits": direct_opening_hits,
            "direct_commitment_hits": direct_commitment_hits,
            "orbit_hits": orbit_hits,
            "sibling_reconstruction_hits": sibling_hits,
            "stateful_sig_index_visible": visible_sig_index,
        },
        "oracle_observer": {
            "linked_to_event": oracle_linked,
            "per_contract_ledger_hits": oracle_per_contract_hits,
        },
        "unused_claim_holder": {
            "linked_by_witness_or_tag": unused_claim_linked,
            "witness_link_reasons": unused_claim_reasons,
            "knows_funding_outpoint_by_design": claim_knows_outpoint,
        },
        "offer_id_in_script": offer_id_in_script,
    }
