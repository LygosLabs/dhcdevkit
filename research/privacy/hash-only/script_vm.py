"""Minimal SHRINCSnet-style P2MR + Tapscript VM and hash-based OTS model.

RESEARCH MODEL ONLY — NOT PRODUCTION CRYPTOGRAPHY.
Uses only Python standard library (hashlib, hmac, secrets, struct) to faithfully
model:
  - P2MR outputs (0x52 <32-byte Merkle root>), TapLeaf/TapBranch folding, and
    leaf-to-root control blocks for both experimental profiles (Typed 0xc2 and
    HashCover 0xc0).
  - A compact hash-based signature scheme (WOTS+C-like stateful Merkle tree
    with explicit big-endian leaf index + stateless fallback marker) using real
    SHA-256 chains so verification, index leakage, and sizes mirror SHRINCS 0.2.
  - A Bitcoin Script subset interpreter covering pushes, stack ops, OP_SHA256,
    OP_HASH256, OP_EQUAL/OP_EQUALVERIFY, OP_CLTV, OP_CSV, OP_ADD,
    OP_GREATERTHANOREQUAL, OP_BOOLAND, OP_BOOLOR, OP_VERIFY, and SHRINCS
    OP_CHECKSIG/OP_CHECKSIGVERIFY (0xac/0xad for Typed, 0xd2/0xd3 for HashCover).
  - SegWit/P2MR transaction serialization with exact txid, wtxid, weight, and
    vsize computation.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass, field
from enum import Enum
from typing import Sequence

# Script opcodes used in SHRINCSnet DHC leaves and dispute games
OP_0 = 0x00
OP_1 = 0x51
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_VERIFY = 0x69
OP_TOALTSTACK = 0x6B
OP_FROMALTSTACK = 0x6C
OP_DROP = 0x75
OP_DUP = 0x76
OP_NIP = 0x77
OP_OVER = 0x78
OP_SWAP = 0x7C
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_ADD = 0x93
OP_BOOLAND = 0x9A
OP_BOOLOR = 0x9B
OP_GREATERTHANOREQUAL = 0xA2
OP_SHA256 = 0xA8
OP_HASH256 = 0xAA
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CLTV = 0xB1
OP_CSV = 0xB2
OP_HASHCOVER_CHECKSIG = 0xD2
OP_HASHCOVER_CHECKSIGVERIFY = 0xD3

SIGHASH_ALL = 0x01


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash256(data: bytes) -> bytes:
    return sha256(sha256(data))


def tagged_hash(tag: str, data: bytes) -> bytes:
    th = sha256(tag.encode("ascii"))
    return sha256(th + th + data)


def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def encode_script_num(value: int) -> bytes:
    if value == 0:
        return b""
    neg = value < 0
    abs_val = -value if neg else value
    out = bytearray()
    while abs_val:
        out.append(abs_val & 0xFF)
        abs_val >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def decode_script_num(data: bytes) -> int:
    if not data:
        return 0
    if len(data) > 5:
        raise ScriptError("script number exceeds 5 bytes")
    b = bytearray(data)
    neg = bool(b[-1] & 0x80)
    b[-1] &= 0x7F
    val = int.from_bytes(b, "little")
    return -val if neg else val


def push_bytes(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return bytes([OP_0])
    if n == 1 and 1 <= data[0] <= 16:
        return bytes([OP_1 + data[0] - 1])
    if n <= 75:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    if n <= 0xFFFF:
        return bytes([OP_PUSHDATA2]) + struct.pack("<H", n) + data
    raise ValueError("push too large")


def push_int(value: int) -> bytes:
    if value == 0:
        return bytes([OP_0])
    if 1 <= value <= 16:
        return bytes([OP_1 + value - 1])
    return push_bytes(encode_script_num(value))


class Profile(Enum):
    TYPED = "typed"
    HASH_COVER = "hash-cover"

    @property
    def leaf_version(self) -> int:
        return 0xC2 if self is Profile.TYPED else 0xC0

    @property
    def key_version(self) -> int:
        return 1 if self is Profile.TYPED else 3

    @property
    def context(self) -> bytes:
        return b"" if self is Profile.TYPED else b"bitcoin/tapscript"

    @property
    def checks(self) -> tuple[int, int]:
        return (
            (OP_CHECKSIGVERIFY, OP_CHECKSIG)
            if self is Profile.TYPED
            else (OP_HASHCOVER_CHECKSIGVERIFY, OP_HASHCOVER_CHECKSIG)
        )

    def push_key(self, pk48: bytes) -> bytes:
        if len(pk48) != 48:
            raise ValueError("SHRINCS public key must be 48 bytes")
        if self is Profile.TYPED:
            return bytes([49, 1]) + pk48
        return bytes([48]) + pk48

    def pair_script(self, first_pk: bytes, second_pk: bytes) -> bytes:
        verify_op, check_op = self.checks
        return (
            self.push_key(first_pk)
            + bytes([verify_op])
            + self.push_key(second_pk)
            + bytes([check_op])
        )


# ---------------------------------------------------------------------------
# Toy hash-based SHRINCS-like signature model (WOTS-style stateful + stateless)
# ---------------------------------------------------------------------------
# Public key: 32-byte Merkle root || 16-byte pub_seed (48 bytes total).
# Stateful signature:
#   byte 0:        255 - (depth - 1)   (e.g., 254 for depth 1, 249 for depth 6)
#   bytes 1..17:   16-byte randomizer
#   bytes 17..17+idx_len: big-endian leaf index (ceil(depth/8) bytes)
#   next 32*16 B:  32 WOTS chain values (16 bytes each, w=16 with checksum)
#   next depth*16: Merkle authentication path (16-byte nodes)
# Stateless fallback signature (toy model):
#   byte 0:        0x00 (stateless marker, no leaf index)
#   bytes 1..17:   16-byte randomizer
#   next 32*16 B:  32 WOTS chain values bound to stateless root slot
#   Note: Real SHRINCS stateless signatures are ~5,777 B (FORS + hypertree);
#   we expose `stateless_wire_padding` optionally or report exact modeled sizes
#   separately from toy verification bytes.


def _trunc16(data: bytes) -> bytes:
    return sha256(data)[:16]


def _wots_chain(x: bytes, start: int, steps: int, pub_seed: bytes, slot: int, chain_idx: int) -> bytes:
    cur = x
    for step in range(start, start + steps):
        cur = _trunc16(
            b"dhc/wots-chain/v1"
            + pub_seed
            + struct.pack(">IBB", slot, chain_idx, step)
            + cur
        )
    return cur


def _wots_digits(digest: bytes) -> list[int]:
    # 28 hex nibbles (14 bytes = 112 bits) + 4 checksum nibbles = 32 chains
    # (sufficient for a fast, genuine hash-chain verification model).
    nibbles: list[int] = []
    for byte in digest[:14]:
        nibbles.append((byte >> 4) & 0xF)
        nibbles.append(byte & 0xF)
    csum = sum(15 - d for d in nibbles)
    for shift in (12, 8, 4, 0):
        nibbles.append((csum >> shift) & 0xF)
    return nibbles


def _msg_digest(pub_seed: bytes, rand16: bytes, context: bytes, message: bytes) -> bytes:
    return sha256(
        b"dhc/shrincs-msg/v1"
        + pub_seed
        + rand16
        + compact_size(len(context))
        + context
        + message
    )


def _merkle_node(pub_seed: bytes, left: bytes, right: bytes, level: int, pos: int) -> bytes:
    return _trunc16(
        b"dhc/xmss-node/v1" + pub_seed + struct.pack(">BI", level, pos) + left + right
    )


@dataclass
class HashSigner:
    """Deterministic hash-based stateful/stateless signer modeled on SHRINCS 0.2."""

    seed: bytes
    depth: int  # 0 => stateless-only key; >= 1 => balanced stateful tree of 2^depth leaves
    pub_seed: bytes = field(init=False)
    public_key: bytes = field(init=False)
    _leaves: list[bytes] = field(init=False, repr=False)
    _levels: list[list[bytes]] = field(init=False, repr=False)
    _stateless_leaf_sk_seed: bytes = field(init=False, repr=False)
    _used_indices: set[int] = field(default_factory=set, init=False, repr=False)

    def __post_init__(self) -> None:
        if len(self.seed) != 32:
            raise ValueError("seed must be 32 bytes")
        if not (0 <= self.depth <= 10):
            raise ValueError("depth must be in 0..=10")
        self.pub_seed = sha256(b"dhc/pubseed/v1" + self.seed)[:16]
        self._stateless_leaf_sk_seed = sha256(b"dhc/stateless-sk/v1" + self.seed)
        stateless_root16 = self._leaf_pk(slot=0xFFFFFFFF, sk_seed=self._stateless_leaf_sk_seed)

        if self.depth == 0:
            self._leaves = []
            self._levels = []
            stateful_root16 = bytes(16)
        else:
            count = 1 << self.depth
            self._leaves = [self._leaf_pk(slot=i, sk_seed=self.seed) for i in range(count)]
            levels = [self._leaves]
            cur = self._leaves
            for lvl in range(self.depth):
                nxt = [
                    _merkle_node(self.pub_seed, cur[2 * j], cur[2 * j + 1], lvl, j)
                    for j in range(len(cur) // 2)
                ]
                levels.append(nxt)
                cur = nxt
            self._levels = levels
            stateful_root16 = cur[0]

        # 48-byte public key: stateful_root(16) || stateless_root(16) || pub_seed(16)
        self.public_key = stateful_root16 + stateless_root16 + self.pub_seed

    def _chain_sk(self, sk_seed: bytes, slot: int, chain_idx: int) -> bytes:
        return hmac.new(
            sk_seed, b"dhc/wots-sk/v1" + struct.pack(">IB", slot, chain_idx), hashlib.sha256
        ).digest()[:16]

    def _leaf_pk(self, slot: int, sk_seed: bytes) -> bytes:
        tops = [
            _wots_chain(self._chain_sk(sk_seed, slot, c), 0, 15, self.pub_seed, slot, c)
            for c in range(32)
        ]
        return _trunc16(b"dhc/wots-pk/v1" + self.pub_seed + struct.pack(">I", slot) + b"".join(tops))

    def sign_stateful(self, message: bytes, context: bytes, index: int) -> bytes:
        if self.depth == 0:
            raise ValueError("stateless-only signer cannot produce stateful signature")
        if not (0 <= index < (1 << self.depth)):
            raise ValueError("index out of range")
        if index in self._used_indices:
            raise ValueError(f"one-time index {index} already consumed")
        self._used_indices.add(index)

        rand16 = hmac.new(
            self.seed, b"dhc/rand/v1" + struct.pack(">I", index) + context + message, hashlib.sha256
        ).digest()[:16]
        digits = _wots_digits(_msg_digest(self.pub_seed, rand16, context, message))
        chains = b"".join(
            _wots_chain(self._chain_sk(self.seed, index, c), 0, digits[c], self.pub_seed, index, c)
            for c in range(32)
        )
        auth = bytearray()
        pos = index
        for lvl in range(self.depth):
            auth.extend(self._levels[lvl][pos ^ 1])
            pos >>= 1
        idx_len = (self.depth + 7) // 8
        header = bytes([255 - (self.depth - 1)]) + rand16 + index.to_bytes(idx_len, "big")
        return header + chains + bytes(auth)

    def sign_stateless(self, message: bytes, context: bytes) -> bytes:
        # Modeled stateless signature: binds to stateless_root16 with no leaf index.
        # (Uses fresh randomizer per message; real SHRINCS uses FORS+hypertree.)
        rand16 = hmac.new(
            self._stateless_leaf_sk_seed,
            b"dhc/stateless-rand/v1" + context + message,
            hashlib.sha256,
        ).digest()[:16]
        digits = _wots_digits(_msg_digest(self.pub_seed, rand16, context, message))
        slot = 0xFFFFFFFF
        chains = b"".join(
            _wots_chain(
                self._chain_sk(self._stateless_leaf_sk_seed, slot, c),
                0,
                digits[c],
                self.pub_seed,
                slot,
                c,
            )
            for c in range(32)
        )
        return bytes([0x00]) + rand16 + chains


def parse_stateful_index(raw_sig_with_sighash: bytes) -> tuple[int, int] | None:
    """Extract (depth, leaf_index) from a stateful signature, or None if stateless."""
    if len(raw_sig_with_sighash) < 19:
        return None
    sig = raw_sig_with_sighash[:-1]  # strip SIGHASH_ALL
    tag = sig[0]
    if tag == 0x00:
        return None
    depth = 256 - tag
    if not (1 <= depth <= 10):
        return None
    idx_len = (depth + 7) // 8
    idx = int.from_bytes(sig[17 : 17 + idx_len], "big")
    return (depth, idx)


def verify_hash_sig(public_key: bytes, message: bytes, context: bytes, sig: bytes) -> bool:
    if len(public_key) != 48 or len(sig) < 17 + 32 * 16:
        return False
    stateful_root16 = public_key[:16]
    stateless_root16 = public_key[16:32]
    pub_seed = public_key[32:48]
    tag = sig[0]
    rand16 = sig[1:17]
    digits = _wots_digits(_msg_digest(pub_seed, rand16, context, message))

    if tag == 0x00:
        if len(sig) != 1 + 16 + 32 * 16:
            return False
        slot = 0xFFFFFFFF
        tops = [
            _wots_chain(sig[17 + 16 * c : 17 + 16 * (c + 1)], digits[c], 15 - digits[c], pub_seed, slot, c)
            for c in range(32)
        ]
        leaf = _trunc16(b"dhc/wots-pk/v1" + pub_seed + struct.pack(">I", slot) + b"".join(tops))
        return hmac.compare_digest(leaf, stateless_root16)

    depth = 256 - tag
    if not (1 <= depth <= 10):
        return False
    idx_len = (depth + 7) // 8
    expected_len = 1 + 16 + idx_len + 32 * 16 + depth * 16
    if len(sig) != expected_len:
        return False
    index = int.from_bytes(sig[17 : 17 + idx_len], "big")
    if index >= (1 << depth):
        return False
    off = 17 + idx_len
    tops = [
        _wots_chain(sig[off + 16 * c : off + 16 * (c + 1)], digits[c], 15 - digits[c], pub_seed, index, c)
        for c in range(32)
    ]
    node = _trunc16(b"dhc/wots-pk/v1" + pub_seed + struct.pack(">I", index) + b"".join(tops))
    auth_off = off + 32 * 16
    pos = index
    for lvl in range(depth):
        sib = sig[auth_off + 16 * lvl : auth_off + 16 * (lvl + 1)]
        if pos & 1:
            node = _merkle_node(pub_seed, sib, node, lvl, pos >> 1)
        else:
            node = _merkle_node(pub_seed, node, sib, lvl, pos >> 1)
        pos >>= 1
    return hmac.compare_digest(node, stateful_root16)


# ---------------------------------------------------------------------------
# P2MR Merkle Tree (matching SHRINCSnet p2mr::tree)
# ---------------------------------------------------------------------------


def leaf_hash(script: bytes, leaf_version: int) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + compact_size(len(script)) + script)


def branch_hash(left: bytes, right: bytes) -> bytes:
    a, b = (left, right) if left <= right else (right, left)
    return tagged_hash("TapBranch", a + b)


def p2mr_script_pubkey(root: bytes) -> bytes:
    if len(root) != 32:
        raise ValueError("P2MR root must be 32 bytes")
    return b"\x52\x20" + root


@dataclass(frozen=True)
class Branch:
    script: bytes
    control: bytes  # bytes([leaf_version | 1]) + leaf-to-root 32B sibling hashes


def build_p2mr_tree(profile: Profile, scripts: Sequence[bytes]) -> tuple[bytes, list[Branch]]:
    if len(scripts) < 2:
        raise ValueError("P2MR tree requires at least two leaves")
    v = profile.leaf_version
    controls = [bytearray([v | 1]) for _ in scripts]

    def fold(lo: int, hi: int) -> bytes:
        if hi - lo == 1:
            return leaf_hash(scripts[lo], v)
        mid = lo + (hi - lo) // 2
        left = fold(lo, mid)
        right = fold(mid, hi)
        for i in range(lo, mid):
            controls[i].extend(right)
        for i in range(mid, hi):
            controls[i].extend(left)
        return branch_hash(left, right)

    root = fold(0, len(scripts))
    branches = [Branch(script=s, control=bytes(c)) for s, c in zip(scripts, controls)]
    return p2mr_script_pubkey(root), branches


def root_from_control(script: bytes, control: bytes) -> tuple[int, bytes]:
    if len(control) < 1 or (len(control) - 1) % 32 != 0:
        raise ScriptError("invalid control block length")
    leaf_version = control[0] & 0xFE
    node = leaf_hash(script, leaf_version)
    for i in range(1, len(control), 32):
        node = branch_hash(node, control[i : i + 32])
    return leaf_version, node


# ---------------------------------------------------------------------------
# SegWit/P2MR Transaction & Sighash
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OutPoint:
    txid: bytes  # 32 bytes internal order
    vout: int


@dataclass(frozen=True)
class TxOut:
    value: int
    script_pubkey: bytes


@dataclass
class TxIn:
    prevout: OutPoint
    sequence: int = 0xFFFFFFFD  # RBF enabled, no relative locktime
    witness: list[bytes] = field(default_factory=list)


@dataclass
class Transaction:
    inputs: list[TxIn]
    outputs: list[TxOut]
    lock_time: int = 0
    version: int = 2

    def serialize_base(self) -> bytes:
        buf = bytearray(struct.pack("<I", self.version))
        buf.extend(compact_size(len(self.inputs)))
        for txin in self.inputs:
            buf.extend(txin.prevout.txid)
            buf.extend(struct.pack("<I", txin.prevout.vout))
            buf.append(0x00)  # empty scriptSig
            buf.extend(struct.pack("<I", txin.sequence))
        buf.extend(compact_size(len(self.outputs)))
        for out in self.outputs:
            buf.extend(struct.pack("<Q", out.value))
            buf.extend(compact_size(len(out.script_pubkey)))
            buf.extend(out.script_pubkey)
        buf.extend(struct.pack("<I", self.lock_time))
        return bytes(buf)

    def serialize_witness(self) -> bytes:
        base_no_ver_lock = self.serialize_base()[4:-4]
        buf = bytearray(struct.pack("<I", self.version))
        buf.extend(b"\x00\x01")  # segwit marker + flag
        buf.extend(base_no_ver_lock)
        for txin in self.inputs:
            buf.extend(compact_size(len(txin.witness)))
            for item in txin.witness:
                buf.extend(compact_size(len(item)))
                buf.extend(item)
        buf.extend(struct.pack("<I", self.lock_time))
        return bytes(buf)

    @property
    def txid(self) -> bytes:
        return hash256(self.serialize_base())

    @property
    def txid_hex(self) -> str:
        return self.txid[::-1].hex()

    @property
    def wtxid(self) -> bytes:
        return hash256(self.serialize_witness())

    @property
    def wtxid_hex(self) -> str:
        return self.wtxid[::-1].hex()

    @property
    def weight(self) -> int:
        base_len = len(self.serialize_base())
        total_len = len(self.serialize_witness())
        return base_len * 3 + total_len

    @property
    def vsize(self) -> int:
        return (self.weight + 3) // 4


def p2mr_sighash(
    tx: Transaction,
    prevouts: Sequence[TxOut],
    input_index: int,
    script: bytes,
    profile: Profile,
) -> bytes:
    """BIP342-style TapSighash with SHRINCSnet key_version override."""
    sha_prevouts = sha256(
        b"".join(i.prevout.txid + struct.pack("<I", i.prevout.vout) for i in tx.inputs)
    )
    sha_amounts = sha256(b"".join(struct.pack("<Q", p.value) for p in prevouts))
    sha_scriptpubkeys = sha256(
        b"".join(compact_size(len(p.script_pubkey)) + p.script_pubkey for p in prevouts)
    )
    sha_sequences = sha256(b"".join(struct.pack("<I", i.sequence) for i in tx.inputs))
    sha_outputs = sha256(
        b"".join(
            struct.pack("<Q", o.value) + compact_size(len(o.script_pubkey)) + o.script_pubkey
            for o in tx.outputs
        )
    )
    leaf = leaf_hash(script, profile.leaf_version)
    msg = (
        bytes([0x00, SIGHASH_ALL])
        + struct.pack("<II", tx.version, tx.lock_time)
        + sha_prevouts
        + sha_amounts
        + sha_scriptpubkeys
        + sha_sequences
        + sha_outputs
        + bytes([0x02])  # spend_type = tapscript ext_flag=1, no annex
        + struct.pack("<I", input_index)
        + leaf
        + bytes([profile.key_version])
        + struct.pack("<I", 0xFFFFFFFF)
    )
    return tagged_hash("TapSighash", msg)


# ---------------------------------------------------------------------------
# Minimal SHRINCSnet Script VM
# ---------------------------------------------------------------------------


class ScriptError(Exception):
    pass


def _is_truthy(item: bytes) -> bool:
    for i, b in enumerate(item):
        if b != 0:
            if i == len(item) - 1 and b == 0x80:
                return False
            return True
    return False


def _parse_instructions(script: bytes) -> list[tuple[int, bytes | None]]:
    out: list[tuple[int, bytes | None]] = []
    i = 0
    n = len(script)
    while i < n:
        op = script[i]
        i += 1
        if op == OP_0:
            out.append((op, b""))
        elif 1 <= op <= 75:
            if i + op > n:
                raise ScriptError("truncated push")
            out.append((op, script[i : i + op]))
            i += op
        elif op == OP_PUSHDATA1:
            if i >= n:
                raise ScriptError("truncated PUSHDATA1")
            size = script[i]
            i += 1
            if i + size > n:
                raise ScriptError("truncated PUSHDATA1 payload")
            out.append((op, script[i : i + size]))
            i += size
        elif op == OP_PUSHDATA2:
            if i + 2 > n:
                raise ScriptError("truncated PUSHDATA2")
            size = struct.unpack("<H", script[i : i + 2])[0]
            i += 2
            if i + size > n:
                raise ScriptError("truncated PUSHDATA2 payload")
            out.append((op, script[i : i + size]))
            i += size
        elif OP_1 <= op <= 0x60:
            out.append((op, encode_script_num(op - OP_1 + 1)))
        else:
            out.append((op, None))
    return out


def verify_p2mr_spend(
    tx: Transaction,
    prevouts: Sequence[TxOut],
    input_index: int = 0,
    *,
    block_height: int = 0,
    confirmations: int = 0,
) -> Profile:
    """Verify a P2MR script-path spend under our SHRINCSnet Script VM subset."""
    if input_index >= len(tx.inputs) or len(prevouts) != len(tx.inputs):
        raise ScriptError("input/prevout count mismatch")
    prevout = prevouts[input_index]
    spk = prevout.script_pubkey
    if len(spk) != 34 or spk[:2] != b"\x52\x20":
        raise ScriptError("prevout is not a P2MR output")
    expected_root = spk[2:]

    txin = tx.inputs[input_index]
    if len(txin.witness) < 2:
        raise ScriptError("missing script or control block")
    control = txin.witness[-1]
    script = txin.witness[-2]
    stack = list(txin.witness[:-2])
    altstack: list[bytes] = []

    leaf_ver, actual_root = root_from_control(script, control)
    if actual_root != expected_root:
        raise ScriptError("control block root mismatch")
    if leaf_ver == Profile.TYPED.leaf_version:
        profile = Profile.TYPED
    elif leaf_ver == Profile.HASH_COVER.leaf_version:
        profile = Profile.HASH_COVER
    else:
        raise ScriptError(f"unsupported leaf version {leaf_ver:#x}")

    sighash = p2mr_sighash(tx, prevouts, input_index, script, profile)
    instructions = _parse_instructions(script)

    def pop() -> bytes:
        if not stack:
            raise ScriptError("stack underflow")
        return stack.pop()

    def check_sig(op: int) -> bool:
        key_bytes = pop()
        sig_bytes = pop()
        if profile is Profile.TYPED:
            if op not in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
                raise ScriptError("wrong checksig opcode for Typed profile")
            if len(key_bytes) != 49 or key_bytes[0] != 0x01:
                raise ScriptError("expected 49-byte typed SHRINCS key (0x01 || pk48)")
            pk48 = key_bytes[1:]
        else:
            if op not in (OP_HASHCOVER_CHECKSIG, OP_HASHCOVER_CHECKSIGVERIFY):
                raise ScriptError("wrong checksig opcode for HashCover profile")
            if len(key_bytes) != 48:
                raise ScriptError("expected 48-byte HashCover SHRINCS key")
            pk48 = key_bytes
        if not sig_bytes:
            return False
        if sig_bytes[-1] != SIGHASH_ALL:
            raise ScriptError("expected explicit SIGHASH_ALL (0x01)")
        return verify_hash_sig(pk48, sighash, profile.context, sig_bytes[:-1])

    for op, push_val in instructions:
        if push_val is not None:
            stack.append(push_val)
        elif op == OP_DROP:
            pop()
        elif op == OP_DUP:
            if not stack:
                raise ScriptError("DUP underflow")
            stack.append(stack[-1])
        elif op == OP_NIP:
            if len(stack) < 2:
                raise ScriptError("NIP underflow")
            del stack[-2]
        elif op == OP_OVER:
            if len(stack) < 2:
                raise ScriptError("OVER underflow")
            stack.append(stack[-2])
        elif op == OP_SWAP:
            if len(stack) < 2:
                raise ScriptError("SWAP underflow")
            stack[-1], stack[-2] = stack[-2], stack[-1]
        elif op == OP_TOALTSTACK:
            altstack.append(pop())
        elif op == OP_FROMALTSTACK:
            if not altstack:
                raise ScriptError("altstack underflow")
            stack.append(altstack.pop())
        elif op == OP_SHA256:
            stack.append(sha256(pop()))
        elif op == OP_HASH256:
            stack.append(hash256(pop()))
        elif op == OP_EQUAL:
            b = pop()
            a = pop()
            stack.append(b"\x01" if a == b else b"")
        elif op == OP_EQUALVERIFY:
            b = pop()
            a = pop()
            if a != b:
                raise ScriptError("OP_EQUALVERIFY failed")
        elif op == OP_VERIFY:
            if not _is_truthy(pop()):
                raise ScriptError("OP_VERIFY failed")
        elif op == OP_ADD:
            b = decode_script_num(pop())
            a = decode_script_num(pop())
            stack.append(encode_script_num(a + b))
        elif op == OP_BOOLAND:
            b = _is_truthy(pop())
            a = _is_truthy(pop())
            stack.append(b"\x01" if (a and b) else b"")
        elif op == OP_BOOLOR:
            b = _is_truthy(pop())
            a = _is_truthy(pop())
            stack.append(b"\x01" if (a or b) else b"")
        elif op == OP_GREATERTHANOREQUAL:
            b = decode_script_num(pop())
            a = decode_script_num(pop())
            stack.append(b"\x01" if a >= b else b"")
        elif op == OP_CLTV:
            if not stack:
                raise ScriptError("CLTV underflow")
            required_height = decode_script_num(stack[-1])
            if required_height < 0:
                raise ScriptError("negative CLTV")
            if txin.sequence == 0xFFFFFFFF:
                raise ScriptError("CLTV disabled by final nSequence")
            if tx.lock_time < required_height:
                raise ScriptError("tx.lock_time below CLTV threshold")
            if block_height < tx.lock_time:
                raise ScriptError("tx not yet final at current block_height")
        elif op == OP_CSV:
            if not stack:
                raise ScriptError("CSV underflow")
            required_delay = decode_script_num(stack[-1])
            if required_delay < 0:
                raise ScriptError("negative CSV")
            if txin.sequence & (1 << 31):
                raise ScriptError("CSV disabled by sequence flag")
            if (txin.sequence & 0xFFFF) < required_delay:
                raise ScriptError("txin.sequence below CSV threshold")
            if confirmations < required_delay:
                raise ScriptError("input confirmations below CSV threshold")
        elif op in (OP_CHECKSIG, OP_HASHCOVER_CHECKSIG):
            ok = check_sig(op)
            stack.append(b"\x01" if ok else b"")
        elif op in (OP_CHECKSIGVERIFY, OP_HASHCOVER_CHECKSIGVERIFY):
            if not check_sig(op):
                raise ScriptError("signature verification failed")
        else:
            raise ScriptError(f"unsupported opcode {op:#x}")

    if len(stack) != 1 or not _is_truthy(stack[0]):
        raise ScriptError(f"clean-stack failure (len={len(stack)})")
    return profile
