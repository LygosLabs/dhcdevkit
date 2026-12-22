# Fee sponsorship, CPFP, and recovery for chains of pre-signed DHC splits

The experiment raised the effective fee rate on two pre-signed splits by replacing their fee-paying children. **Both split transaction IDs stayed fixed.** The pre-signed successor still worked. Replacing the first split itself changed its ID, and recovery required fresh signatures.

This experiment uses a **separate three-output design** with a fee anchor and a cooperative recovery path. The [ladder SDK](../../hdk/LADDER.md) uses output 0 for the sold lot and output 1 for the continuing loan. It has neither the dedicated anchor nor the joint recovery leaf used here. Its fixed fees must be planned before signing. The results below describe one local node's admission policy. They give no guarantee of relay or confirmation on another network.

[Recorded regtest measurements](evidence/summary.json) · [Rust experiment driver](src/chain.rs) · [Regtest suite](regtest.py) · [Automation runner](run.sh)

## Topology and test boundary

Each experiment uses a minimal representative split-chain topology built purely from real P2MR (`OP_2 <32-byte root>`) SHRINCS signatures on both `Typed` (`0xc2` leaf, `key_version = 1`) and `HashCover` (`0xc0` leaf, `key_version = 3`) profiles, depending read-only on the sibling [`hdk`](../../hdk/README.md) crate (`hdk::contract::fees`, `hdk::p2mr`, `hdk::signing`):

- **State `k` (3-leaf P2MR tree):** commits to `(split_k, repay_k, joint_k)` using fresh SHRINCS keys and random 32-byte SHA-256 oracle openings. State `k`'s locking script depends only on State `k`'s own keys and commitments—never on a buyer's delivery transaction or earlier txids.
- **Pre-signed split `S_k` (`version = 2`, explicit `SIGHASH_ALL`, RBF signaled):** spends State `k-1` and creates three outputs:
  - `vout 0`: continuing State `k` (or final borrower remainder on the terminal step),
  - `vout 1`: sold lot (independent P2MR payout script),
  - `vout 2`: agreed fee-sponsorship anchor (`240`-sat non-dust P2A, `330`-sat keyed P2MR, or `1`-sat ephemeral dust P2A in the dust control).
- **Continuing pre-signed independent successor `S_{k+1}`:** pre-signed before broadcast against `OutPoint(txid(S_k), 0)` with real borrower and lender SHRINCS signatures.
- **Node environment:** stock isolated SHRINCSnet regtest (`Bitcoin Core v32.1.0`, `-acceptnonstdtxn=0`, `-testactivationheight=p2mr@1`, `-testactivationheight=hashcover@1`, `-minrelaytxfee=0.00005123` = `5,123 sat/kvB`, stock cluster limits `-limitclustercount=64` and `-limitclustersize=101`, `--portseed=3733`, synthetic test coins only, no live network).

All CPFP children are planned, signed, finalized, and verified with `hdk::contract::fees` (`ParentExit::from_transaction`, `SponsorPlan`, `verify_package`) using exact integer `sat/kvB` arithmetic:

`exact_target_fee_sats = ceil(total_vsize * target_sat_per_kvb / 1000)`

where `total_vsize` sums individually rounded transaction vsizes (`ceil(weight / 4)`), matching Bitcoin Core's `ancestorsize` and `m_subpackage.m_total_vsize` to the single satoshi.

## Measured sizes and fees (2-step pre-signed split chain)

All 2-step chains below use balanced depth-2 stateful SHRINCS signatures on `S1` and `S2`, and achieved `excess_fee_sats == 0` verified against `getmempoolentry` and `getmempoolcluster` before mining all transactions in a single block.

| Scenario | Profile | Anchor | Sponsor | `S1` vB (WU) | `S2` vB (WU) | Child vB (WU) | Total vB | `5.123` sat/vB | `15` sat/vB | `30` sat/vB |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Per-step 0-fee chain (`S1,C1,S2,C2`) | Typed | 240 sat P2A | P2TR | 486 (1,944) | 486 (1,944) | 153 (610) | 1,278 | 6,548 | 19,170 | 38,340 |
| Per-step 0-fee chain (`S1,C1,S2,C2`) | HashCover | 240 sat P2A | P2TR | 486 (1,942) | 486 (1,942) | 153 (610) | 1,278 | 6,548 | 19,170 | 38,340 |
| Per-step 0-fee chain (`S1,C1,S2,C2`) | Typed | 240 sat P2A | P2MR | 486 (1,944) | 486 (1,944) | 1,603 (6,411) | 4,178 | 21,404 | 62,670 | 125,340 |
| Per-step 0-fee chain (`S1,C1,S2,C2`) | HashCover | 240 sat P2A | P2MR | 486 (1,942) | 486 (1,942) | 1,603 (6,410) | 4,178 | 21,404 | 62,670 | 125,340 |
| Single-tip CPFP (`S1` 3k sat + `S2,C2`) | Typed | 240 sat P2A | P2TR | 486 (1,944) | 486 (1,944) | 153 (610) | 1,125 | — | 16,875 | 33,750 |
| Single-tip CPFP (`S1` 3k sat + `S2,C2`) | HashCover | 240 sat P2A | P2TR | 486 (1,942) | 486 (1,942) | 153 (610) | 1,125 | — | 16,875 | 33,750 |
| Single-tip CPFP (`S1` 3k sat + `S2,C2`) | Typed | 240 sat P2A | P2MR | 486 (1,944) | 486 (1,944) | 1,603 (6,411) | 2,575 | — | 38,625 | 77,250 |
| Single-tip CPFP (`S1` 3k sat + `S2,C2`) | HashCover | 240 sat P2A | P2MR | 486 (1,942) | 486 (1,942) | 1,603 (6,410) | 2,575 | — | 38,625 | 77,250 |
| Keyed-anchor chain (`S1,C1,S2,C2`) | Typed | 330 sat P2MR | P2MR | 516 | 516 | 3,070 (12,278) | 7,172 | 36,744 | — | — |
| Keyed-anchor chain (`S1,C1,S2,C2`) | HashCover | 330 sat P2MR | P2MR | 516 | 516 | 3,069 (12,276) | 7,170 | 36,732 | — | — |

Key sizing observations confirmed on both profiles:

- **Profile witness delta:** `Typed` adds 1 byte (`0x01` key tag) per SHRINCS public key push compared to `HashCover`. This produces an exact `+2 WU` difference on each 2-of-2 split (`1,944` vs `1,942 WU`), `+1 WU` on each 1-P2MR-input child (`6,411` vs `6,410 WU`), and `+2 WU` (`+1 vB`) on each 2-P2MR-input keyed-anchor child (`12,278 WU` / `3,070 vB` vs `12,276 WU` / `3,069 vB`).
- **Single-tip CPFP vs per-step children:** When `S1` carries a small baseline fee above `minrelaytxfee` (`3,000` sats), a single tip child `C2` spending `S2`'s anchor lifts the entire 3-tx chain `{S1, S2, C2}` through rising targets (`15 -> 30 sat/vB`) via child RBF, saving one full child transaction (`153 vB` / `4,590` sats at `30 sat/vB` with P2TR; `1,603 vB` / `48,090` sats at `30 sat/vB` with stateless P2MR). However, if `S1` is `0`-fee (or below relay fee), `S1` must first enter the mempool with its own 1P1C child `C1`.

## Fixed parent txid vs changed parent and recovery

| Path | Mempool & chain behavior | Pre-signed `S2` status | Recovery requirement |
| --- | --- | --- | --- |
| **Fixed parent txid (CPFP + child RBF)** | `C1` and `C2` are replaced across rising targets (`5.123 -> 15 -> 30 sat/vB`); `txid(S1)` and `txid(S2)` never change; all 4 txs mine in 1 block with exact beneficiary amounts preserved. | Valid and mined untouched. | Unilateral: any third-party sponsor with pre-signed txs and oracle openings can sponsor without counterparties online. |
| **Changed parent (`S1_alt` direct RBF)** | Validly P2MR-signed `S1_alt` (`3,084` vB Typed / `3,083` vB HashCover) pays higher direct fee and keeps `vout 0` (State 1 script & amount) **identical**, but changes `txid(S1_alt) != txid(S1)`. Submitting `S1_alt` **evicts all 4 txs `{S1, C1, S2, C2}`** from the mempool. | Permanently broken: original `S2` rejected (`missing-inputs`); rewriting `S2.input[0]` to `S1_alt:0` without re-signing rejected (`mempool-script-verify-flag-failed (Invalid SHRINCS signature)`). | Interactive: requires both counterparties online to cooperatively sign a new successor (`3,071` vB Typed / `3,070` vB HashCover via State 1's joint leaf). |

## Verified rejections and real stock policy limits

Every rejection and boundary below was empirically verified on both `Typed` and `HashCover` profiles against stock SHRINCSnet (`Bitcoin Core v32.1.0`, `-acceptnonstdtxn=0`):

1. **Multi-hop and dependent-parent packages are disallowed (`IsChildWithParentsTree`):**
   - `submitpackage([S1, S2, C2])` (grandparent-parent-child) is rejected with `package topology disallowed. not child-with-parents or parents depend on each other.`
   - Even `submitpackage([S1, S2, C_joint])`, where a single child spends **both** `S1`'s anchor and `S2`'s anchor, is rejected with the same error because `S2` spends `S1:0` (parents depend on each other).
   - **Consequence:** A `0`-fee (or sub-relay-fee) pre-signed split chain cannot enter a node in one multi-step package; every sub-relay step must carry its own anchor and enter sequentially as a 1-parent-1-child package `[S1, C1]`, then `[S2, C2]`, and so on.
2. **Ephemeral dust anchors (`1`-sat P2A) block unconfirmed split chaining (`CheckEphemeralSpends`):**
   - A `1`-sat P2A split with a non-zero parent fee (`500` sats) is rejected as `dust`.
   - A `0`-fee `[S1, C1]` with a `1`-sat P2A anchor is accepted into the mempool, **but submitting the continuing pre-signed successor `[S2, C2]` while `S1` is unconfirmed is rejected with `missing-ephemeral-spends`**, because Bitcoin Core requires every unconfirmed child of a parent with ephemeral dust to spend that parent's dust output itself (which pre-signed `S2` cannot do).
   - Once `S1` confirms in a block, `[S2, C2]` is accepted and mined.
   - **Consequence:** Chains that need same-block or unconfirmed multi-step execution must use **non-dust anchors** (`>= 240` sat P2A or `>= 330` sat keyed P2MR), never ephemeral dust.
3. **TRUC (`version = 3`, BIP 431) prevents unconfirmed split chaining and stateless P2MR children:**
   - A stateless P2MR child (`1,603` vB) spending a `v3` split anchor is rejected with `TRUC-violation` because it exceeds `TRUC_CHILD_MAX_VSIZE` (`1,000` vB).
   - A compact P2TR child (`153` vB) on `0`-fee `v3` `S1` is accepted, **but `[S2_v3, C2_v3]` is rejected with `TRUC-violation`** (`TRUC_DESCENDANT_LIMIT = 2`).
   - Even if `S1_v3` pays its own fee (no `C1`), `[S2_v3, C2_v3]` is still rejected with `TRUC-violation` (`TRUC_ANCESTOR_LIMIT = 2`).
   - **Consequence:** TRUC limits split-chain progress to **one step per block** and forbids stateless P2MR sponsor children. Standard `version = 2` allows multi-step unconfirmed chains, at the cost of losing TRUC's anti-pinning guarantees on anyone-can-spend P2A outputs (which can be mitigated with a `330`-sat keyed P2MR anchor at `3,069–3,070` vB per child).
4. **Stock cluster mempool limits (`64` transactions / `101 kvB` = `404,000 WU`):**
   - Bitcoin Core v32 enforces cluster limits across all directly or indirectly connected unconfirmed transactions:
     - **Cluster count limit (`DEFAULT_CLUSTER_LIMIT = 64`):** Chaining `[S_k, C_k]` with `240`-sat P2A + `153`-vB P2TR children (`526`-vB depth-7 stateful splits) accepted **32 unconfirmed steps (`64` txs, `21,728` vB)** into one cluster and rejected step **33** with `too-large-cluster`. Mining 1 block confirmed all 64 transactions and immediately allowed step 33 to enter and confirm.
     - **Cluster size limit (`DEFAULT_CLUSTER_SIZE_LIMIT_KVB = 101`):** Chaining `[S_k, C_k]` with `330`-sat keyed P2MR anchors + stateless P2MR children (`548`-vB splits + `3,070`/`3,069`-vB children) accepted **27 unconfirmed steps (`54` txs < `64`, `97,686` vB / `390,690` WU Typed; `97,659` vB / `390,582` WU HashCover)** and rejected step **28** (`56` txs, `> 101` kvB) with `too-large-cluster`. Mining 1 block confirmed all 54 transactions and immediately allowed step 28.
   - Note that any unconfirmed buyer claim transactions spending `Sold_k` belong to the **same** mempool cluster and consume both tx-count and cluster-vsize budget.
5. **Exact 1-satoshi package fee boundary and RBF anti-DoS:**
   - Submitting `[S1, C1]` or `[S2, C2]` 1 satoshi below `ceil((parent_vsize + child_vsize) * 5123 / 1000)` was rejected with `min relay fee not met`; the exact integer ceiling was accepted.
   - Attempting to replace `C1` with a `+1`-sat child RBF was rejected (`insufficient fee`), confirming incremental relay fee enforcement on rising bumps.
6. **Operational caveats beyond local regtest:**
   - Local `submitpackage` does not guarantee network-wide P2P relay of `0`-fee parents across peers that do not relay 1p1c packages or run higher mempool minimum fees; if standalone single-tx broadcast fallback is required, pre-signed splits need a non-zero baseline fee alongside a non-dust anchor.
   - `submitpackage` enforces `maxfeerate` (default `0.10 BTC/kvB` = `100,000` sat/vB) per individual transaction rather than on the combined chain; a small `153`-vB child paying for a long chain of splits can hit `maxfeerate` well before the effective chain feerate does.

## Reproduce

All commands run offline with Cargo `--locked --offline -j 2` and a local `target/` directory inside `research/fees/`. No existing node, wallet, or live network is used.

### Offline build, lint, and self-check (no Bitcoin node required)

```sh
cd research/fees
./run.sh
```

### Isolated regtest

Point `NODESRC` at a [built node](../../hdk/REGTEST.md). The runner uses port seed 3733 and compares each supported profile with `evidence/summary.json`. Hashstone runs HashCover. Historical SHRINCSnet also runs Typed.

```sh
cd research/fees
NODESRC=/path/to/hashstone ./run.sh --regtest
HDK_TARGET=shrincsnet NODESRC=/path/to/shrincsnet ./run.sh --regtest
```
