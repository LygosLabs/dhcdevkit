"""Reproducible on-chain and off-chain size calculations for non-lattice
private unilateral settlement alternatives in hash-based oracle contracts.

Zero external dependencies; uses standard Bitcoin segwit/P2MR weight rules,
SHRINCS 0.2 stateful/stateless signature formulas, October 2026 HQC
and Classic McEliece parameter sizes, and a classical BIP-340 / secp256k1
baseline.

Usage:
    python3 -I calc_sizes.py
    python3 -I calc_sizes.py --json
"""
from __future__ import annotations

import json
import math
import sys
from dataclasses import dataclass

# --- Bitcoin & SHRINCS 0.2 constants ---
SHRINCS_N = 16
SHRINCS_STATEFUL_MIN = 1 + SHRINCS_N + 1 + (2 + 32 * SHRINCS_N) + SHRINCS_N  # 548 B
SHRINCS_STATELESS = 5777

PAIR_SCRIPT_BYTES = {"typed": 102, "hash-cover": 100}
LEAF_TAG_BYTES = 34       # <32-byte hidden tag> OP_DROP
HASHLOCK_BYTES = 35       # OP_SHA256 <32-byte digest> OP_EQUALVERIFY

# 1-in, 2-out P2MR exit transaction non-witness serialization:
# version(4) + in_cnt(1) + input(32+4+1+4=41) + out_cnt(1)
# + 2 * (value(8) + len(1) + P2MR_spk(34)) + locktime(4) = 137 B
# Segwit marker + flag = 2 WU -> 137 * 4 + 2 = 550 WU
P2MR_1IN_2OUT_NONWIT_WU = 137 * 4 + 2

# Classical Taproot (BIP-340/341) 1-in, 2-out key-path spend:
# same 137 B base (P2TR spk is also 34 B) -> 550 WU + witness(1 item, 64 B sig = 66 B)
P2TR_KEYPATH_WIT_BYTES = 1 + 1 + 64
P2TR_1IN_2OUT_VSIZE = -(-(P2MR_1IN_2OUT_NONWIT_WU + P2TR_KEYPATH_WIT_BYTES) // 4)

WIRE_FRAME_BUDGET = 4 * 1024 * 1024  # 4 MiB


def compact_size_len(n: int) -> int:
    if n < 0xFD:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFFFFFF:
        return 5
    return 9


def witness_bytes(item_lengths: list[int]) -> int:
    return compact_size_len(len(item_lengths)) + sum(
        compact_size_len(length) + length for length in item_lengths
    )


def stateful_sig_bytes(count: int) -> int:
    depth = (max(count, 2) - 1).bit_length()
    return SHRINCS_STATEFUL_MIN + 16 * (depth - 1) + (-(-depth // 8) - 1)


def max_tree_depth(leaves: int) -> int:
    depths: list[int] = []

    def walk(n: int, d: int) -> None:
        if n == 1:
            depths.append(d)
        else:
            walk(n // 2, d + 1)
            walk(n - n // 2, d + 1)

    walk(leaves, 0)
    return max(depths)


def or_gate_script_bytes(u: int) -> int:
    """SHA256 [DUP <C1> EQUAL (OVER <Ci> EQUAL BOOLOR)* NIP VERIFY] or u=1 hashlock."""
    return HASHLOCK_BYTES if u == 1 else 1 + 35 + 36 * (u - 1) + 2


def quorum_script_bytes(oracles: int, prefix: int) -> int:
    """Script size for k-of-n quorum with binary prefix length `prefix`."""
    single = oracles == 1
    total = 0
    for vote in range(oracles):
        if vote > 0:
            total += 1
        for i in range(prefix):
            if i > 0 and not single:
                total += 1
            total += 35
            if not single and i > 0:
                total += 1
        if vote > 0:
            total += 2
    if not single:
        total += 3
    return total


@dataclass(frozen=True)
class KemSpec:
    name: str
    family: str
    nist_level: str
    pq: bool
    ek_bytes: int
    ct_bytes: int
    dk_seed_bytes: int
    dfr: str


KEMS = [
    KemSpec("HQC-1", "Code (QCSD)", "Level 1", True, 2241, 4433, 32, "< 2^-128"),
    KemSpec("HQC-3", "Code (QCSD)", "Level 3", True, 4514, 8978, 32, "< 2^-192"),
    KemSpec("HQC-5", "Code (QCSD)", "Level 5", True, 7237, 14421, 32, "< 2^-256"),
    KemSpec("Classic McEliece 348864", "Code (Goppa)", "Level 1", True, 261120, 96, 32, "0"),
    KemSpec("Classic McEliece 460896", "Code (Goppa)", "Level 3", True, 524160, 156, 32, "0"),
    KemSpec("secp256k1 ECIES-KEM", "Classical ECDLP", "Classical (128-bit)", False, 33, 33, 32, "0"),
]


def compute_exit_variants(outcomes: int = 52, timeout: bool = False, profile: str = "typed") -> list[dict]:
    t = 1 if timeout else 0
    pair = PAIR_SCRIPT_BYTES[profile]
    rows = []

    def add(name: str, sig_count: int, leaves: int, script: int, extra_items: list[int]) -> None:
        sig = stateful_sig_bytes(sig_count) + 1  # +1 explicit SIGHASH_ALL
        depth = max_tree_depth(leaves)
        wit = witness_bytes([sig, sig, *extra_items, script, 1 + 32 * depth])
        wu = P2MR_1IN_2OUT_NONWIT_WU + wit
        rows.append({
            "variant": name,
            "vsize": -(-wu // 4),
            "witness_bytes": wit,
            "script_bytes": script,
            "control_depth": depth,
            "exit_sigs_per_party": sig_count,
        })

    add("Public hashlock baseline", outcomes + t, outcomes + t + 1, LEAF_TAG_BYTES + HASHLOCK_BYTES + pair, [32])
    for u in (1, 4, 8):
        add(
            f"Sealed hashlock (u={u}) + public fallback",
            2 * outcomes + t,
            2 * outcomes + t + 1,
            LEAF_TAG_BYTES + 2 * or_gate_script_bytes(u) + pair,
            [32, 32],
        )
    add(
        "Sealed signature (shared 2-of-2) + public fallback",
        2 * outcomes + t,
        outcomes + t + 2,
        LEAF_TAG_BYTES + pair,
        [],
    )
    rows.append({
        "variant": "Classical Taproot BIP-340 MuSig2 DLC baseline",
        "vsize": P2TR_1IN_2OUT_VSIZE,
        "witness_bytes": P2TR_KEYPATH_WIT_BYTES,
        "script_bytes": 0,
        "control_depth": 0,
        "exit_sigs_per_party": 0,
    })
    return rows


def compute_quorum_comparison(outcomes: int = 52, profile: str = "typed") -> list[dict]:
    pair = PAIR_SCRIPT_BYTES[profile]
    base_sig = stateful_sig_bytes(outcomes) + 1
    base_depth = max_tree_depth(outcomes + 1)
    sealed_sig = stateful_sig_bytes(2 * outcomes) + 1
    sealed_depth = max_tree_depth(2 * outcomes + 1)
    sealed_script = LEAF_TAG_BYTES + 2 * HASHLOCK_BYTES + pair
    sealed_wit = witness_bytes([sealed_sig, sealed_sig, 32, 32, sealed_script, 1 + 32 * sealed_depth])
    sealed_vsize = -(-(P2MR_1IN_2OUT_NONWIT_WU + sealed_wit) // 4)

    out = []
    for label, oracles, k, prefix in [
        ("Named 1-of-1", 1, 1, 1),
        ("Named 2-of-3", 3, 2, 1),
        ("Numeric 1-of-1, 8-bit prefix", 1, 1, 8),
        ("Numeric 2-of-3, 8-bit prefix", 3, 2, 8),
        ("Numeric 2-of-3, 16-bit prefix", 3, 2, 16),
    ]:
        pub_script = LEAF_TAG_BYTES + quorum_script_bytes(oracles, prefix) + pair
        openings = [32] * (k * prefix) + [0] * ((oracles - k) * prefix)
        pub_wit = witness_bytes([base_sig, base_sig, *openings, pub_script, 1 + 32 * base_depth])
        pub_vsize = -(-(P2MR_1IN_2OUT_NONWIT_WU + pub_wit) // 4)
        out.append({
            "policy": label,
            "public_vsize": pub_vsize,
            "sealed_u1_vsize": sealed_vsize,
            "cts_per_gate_per_party": oracles * prefix,
        })
    return out


def compute_kem_offchain(outcomes: int = 52) -> list[dict]:
    # Approximate stateful signature archive overhead for 52 outcomes with fallback (104 exits x 2 parties)
    sig_archive_bytes = 2 * (2 * outcomes) * stateful_sig_bytes(2 * outcomes)
    rows = []
    for kem in KEMS:
        ann_52 = outcomes * kem.ek_bytes
        ann_16bit_num = 32 * kem.ek_bytes
        ct_52_u1 = outcomes * 2 * kem.ct_bytes
        ct_52_u4 = outcomes * 2 * 4 * kem.ct_bytes
        ct_52_u8 = outcomes * 2 * 8 * kem.ct_bytes
        ct_52_num_2of3_16b = outcomes * 2 * 48 * kem.ct_bytes
        rows.append({
            "kem": kem.name,
            "family": kem.family,
            "nist_level": kem.nist_level,
            "pq": kem.pq,
            "ek_bytes": kem.ek_bytes,
            "ct_bytes": kem.ct_bytes,
            "dfr": kem.dfr,
            "announce_52_labels_bytes": ann_52,
            "announce_16bit_numeric_bytes": ann_16bit_num,
            "archive_ct_52_u1_bytes": ct_52_u1,
            "archive_ct_52_u4_bytes": ct_52_u4,
            "archive_ct_52_u8_bytes": ct_52_u8,
            "archive_ct_52_num_2of3_16b_bytes": ct_52_num_2of3_16b,
            "raw_signatures_and_ct_u1_bytes": sig_archive_bytes + ct_52_u1,
            "raw_signatures_and_ct_under_4mib_u1": (sig_archive_bytes + ct_52_u1) <= WIRE_FRAME_BUDGET,
            "raw_signatures_and_ct_under_4mib_u8": (sig_archive_bytes + ct_52_u8) <= WIRE_FRAME_BUDGET,
            "raw_signatures_and_ct_under_4mib_num_2of3_16b": (sig_archive_bytes + ct_52_num_2of3_16b) <= WIRE_FRAME_BUDGET,
        })
    return rows


def compute_cut_and_choose(kem: KemSpec) -> list[dict]:
    rows = []
    for u, bits in [(4, 20), (8, 20), (8, 40), (16, 40)]:
        n = u
        while math.log2(math.comb(n, u)) < bits:
            n += 1
        # Commit 32B C + 32B H(ct) per candidate; reveal 32B seed for n-u opened; transmit u kept cts
        transcript_bytes = 64 * n + 32 * (n - u) + kem.ct_bytes * u
        rows.append({
            "kem": kem.name,
            "u": u,
            "target_bits": bits,
            "n": n,
            "exact_bits": round(math.log2(math.comb(n, u)), 2),
            "verifier_reencaps": n - u,
            "kept_ct_bytes_per_gate": kem.ct_bytes * u,
            "transcript_bytes_per_gate": transcript_bytes,
            "all_52_gates_2parties_kept_ct_bytes": 52 * 2 * kem.ct_bytes * u,
        })
    return rows


def compute_mpcith_ve_ct_model(target_bits: int = 128) -> list[dict]:
    """Illustrative ciphertext cost under a repetition model.
    each of tau = ceil(lambda / log2(N)) repetitions encrypts the unopened party's
    state/share (excludes MPCitH views, commitments, and Merkle paths).
    """
    rows = []
    for kem in [KEMS[0], KEMS[3], KEMS[5]]:  # HQC-1, McEliece 348864, secp256k1
        for parties in (16, 64):
            tau = math.ceil(target_bits / math.log2(parties))
            rows.append({
                "kem": kem.name,
                "mpc_parties_N": parties,
                "repetitions_tau": tau,
                "unopened_ct_bytes_per_gate": tau * kem.ct_bytes,
                "all_52_gates_2parties_ct_bytes": 52 * 2 * tau * kem.ct_bytes,
            })
    return rows


def main() -> None:
    report = {
        "exit_variants_52_typed": compute_exit_variants(52, False, "typed"),
        "exit_variants_52_hashcover": compute_exit_variants(52, False, "hash-cover"),
        "quorum_and_numeric_52_typed": compute_quorum_comparison(52, "typed"),
        "kem_offchain_comparison": compute_kem_offchain(52),
        "cut_and_choose_hqc1": compute_cut_and_choose(KEMS[0]),
        "cut_and_choose_mceliece348864": compute_cut_and_choose(KEMS[3]),
        "mpcith_ve_ct_model_128bit": compute_mpcith_ve_ct_model(128),
    }
    if "--json" in sys.argv:
        json.dump(report, sys.stdout, indent=2)
        print()
        return

    print("=== On-chain Exit vB (52 outcomes, Typed P2MR, stateful SHRINCS) ===")
    for r in report["exit_variants_52_typed"]:
        print(f"  {r['variant']:50s} {r['vsize']:4d} vB  (wit={r['witness_bytes']:4d} B, script={r['script_bytes']:3d} B, depth={r['control_depth']})")

    print("\n=== Off-chain KEM Overhead (52 outcomes, 2 parties) ===")
    for r in report["kem_offchain_comparison"]:
        print(
            f"  {r['kem']:24s} ek={r['ek_bytes']:6d} B  ct={r['ct_bytes']:5d} B  "
            f"ann52={r['announce_52_labels_bytes']/1000:8.1f} kB  "
            f"ct52(u=1)={r['archive_ct_52_u1_bytes']/1000:7.1f} kB  "
            f"ct52(u=8)={r['archive_ct_52_u8_bytes']/1000:8.1f} kB  "
            f"2of3-16b={r['archive_ct_52_num_2of3_16b_bytes']/1000:8.1f} kB"
        )

    print("\n=== Cut-and-Choose (R2) Kept Ciphertexts (HQC-1 vs Classic McEliece 348864) ===")
    for r in report["cut_and_choose_hqc1"] + report["cut_and_choose_mceliece348864"]:
        print(
            f"  {r['kem']:24s} u={r['u']:2d} ({r['target_bits']}b -> n={r['n']:3d}, {r['exact_bits']:5.2f}b)  "
            f"per-gate ct={r['kept_ct_bytes_per_gate']/1000:6.1f} kB  "
            f"52x2 total={r['all_52_gates_2parties_kept_ct_bytes']/1e6:5.2f} MB"
        )

    print("\n=== Illustrative ciphertext costs for repeated proofs (128-bit target) ===")
    for r in report["mpcith_ve_ct_model_128bit"]:
        print(
            f"  {r['kem']:24s} N={r['mpc_parties_N']:2d} tau={r['repetitions_tau']:2d}  "
            f"per-gate ct={r['unopened_ct_bytes_per_gate']/1000:6.1f} kB  "
            f"52x2 total={r['all_52_gates_2parties_ct_bytes']/1e6:6.2f} MB"
        )


if __name__ == "__main__":
    main()
