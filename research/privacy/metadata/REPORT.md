# DHC Metadata Privacy Without Additional Trust, Lattice Crypto, or Consensus Changes

## 1. Scope, Assumptions, and Executive Conclusions

This study investigates practical on-chain and off-chain metadata privacy improvements for Discreet Hash Contracts (DHC / HDK `0.2.0-alpha.3` on BIP-360 P2MR + SHRINCS 0.2) under three strict constraints:

1. **No additional trust**: no new third parties, blind-signing coordinators, or interactive oracle sessions.
2. **No lattice cryptography**: pure hash-based and SHRINCS primitives already used by DHC (no ML-KEM, no lattice adaptors, no STARKs).
3. **No Bitcoin consensus changes**: valid under the existing BIP-360 P2MR (`OP_2 <32B root>`) and SHRINCSnet (`Typed` `0xc2` / `HashCover` `0xc0`) script rules.

**Non-anonymity disclaimer:** Nothing in this study achieves full privacy or general transaction unlinkability. Under these constraints, unilateral oracle exits remain directly linkable to public oracle announcements/openings, and anyone holding the full `Offer` or `Archive` always knows `funding_txid:0`. The goal here is narrower and concrete: **eliminating self-inflicted protocol metadata leaks** that currently expose contract identifiers, outcome labels, menu structure, and oracle events even on **timeouts**, **cooperative closes**, and **single-recipient claims**.

### Conclusions

1. **Current HDK v1 (`M0`) leaks five avoidable metadata signals of our own making:**
   - **Direct `offer_id` tags on every spend — including cooperative closes:** `bind_script(offer_id, ...)` prepends `PUSH32 <offer_id> OP_DROP` (34 B) to every outcome, timeout, and joint leaf. Any observer holding only `offer_id` (e.g., from a log, invoice, or `BackupAck`) can locate even a cooperative close or rollover on chain, and passive observers immediately fingerprint every DHC spend via the leading `PUSH32 <32B> OP_DROP`.
   - **Synchronized sequential stateful indices:** Both borrower and lender sign exits in identical sorted-label order `0..N-1` (`idx_b == idx_l == i`). On `hdk/fixtures/wire-archive.json`, `repay` is `(4, 11)` and `<timeout>` is `(4, 12)` for both parties; on `hdk/fixtures/mined-transactions.json`, 5 of 5 stateful two-party spends share identical synchronized indices (`H3b=(4,0)`, `T3b=(4,2)`, `T0/H0=(4,11)`, `H3=(4,13)`). This reveals both the exact outcome/timeout label and exact `N_exits` within `(2^(d-1), 2^d]`.
   - **Timeout sibling reconstruction:** Because timeout and exit leaves share `(offer_id, borrower.exits, lender.exits)` and deterministic `p2mr::tree` folding, spending a timeout leaf (with **zero** oracle opening or commitment in the witness) links 100% of tested contracts to their exact public oracle event against 15 decoy announcements (`0` false positives).
   - **Single-recipient claim (`HDKC v1`) sibling leakage:** Because `HDKC v1` discloses `offer_id` and the shared `(borrower.exits, lender.exits)`, a recipient given a claim for one outcome can reconstruct unselected sibling subtrees from a public oracle announcement.
   - **Deterministic P2MR tree positions:** Placing `[sorted outcomes..., timeout?, joint]` in fixed order always puts the joint leaf at `ceil(log2(L))` and partitions outcomes into deterministic depth buckets (`floor(log2(L))` vs `ceil(log2(L))`).
2. **Most effective zero-migration (v1-compatible) cheap change — `M1` + operational hygiene (`M4`):**
   - **Independent full-tree stateful index shuffling (`M1`):** Each party independently shuffles its own `ExitSigner` positions uniformly across the full `0..2^{d_sig}` capacity (not just `0..N-1`). It requires **0 wire changes, 0 extra on-chain WU, 0 extra archive bytes, with local shuffling work**, passes unmodified upstream HDK v1 (`verify_signed_contract`, `restore_pinned`, `Claim::open`, `identify_spend`), drops `idx_b == idx_l` synchronization from `100%` to `1/2^{d_sig}` (`1.56%` at `d=6`, `0.10%` at `d=10`), and reduces index-to-label mutual information to `0` bits.
   - Pair `M1` with **operational hygiene (`M4`)** (v1-compatible): one loan per funding tx (avoiding multi-loan batching like `lock` in `mined-transactions.json`) and fresh per-loan/per-outcome payout scripts (avoiding `wire-archive.json`'s single reused borrower script across all 13 exits).
3. **Most effective protocol change (`M2`, v2 wire format) — best privacy-per-cost overall:**
   - **Tagless joint leaf** (`-34 WU / -8.5 vB` on cooperative closes and splices) + **per-leaf salted tags** `SHA256("dhc/leaf-tag/v2\0" || offer_id || contract_salt || domain)` on exit/timeout leaves (`0 WU` delta) + **secret P2MR leaf permutation** (optionally padded to `2^ceil(log2(L))` or `HotJointPermuted` placing joint at depth 1) + **independent full-tree index shuffling** (`M1`) + **`ClaimV2`** carrying only `leaf_tag` (never `contract_salt`).
   - **Result:** Eliminates `offer_id` from 100% of on-chain spends (including cooperative closes), removes `PUSH32 <32B> OP_DROP` from cooperative closes/splices, defeats timeout sibling reconstruction (`100% -> 0%`), defeats claim-holder sibling reconstruction (`100% -> 0%`), keeps keygen at `~65 ms` (identical to v1), adds only `~94–171 B` to archives, and **reduces** cooperative close size by `-8 to -9 vB` (or `-32 to -49 vB` with `HotJointPermuted`, while hiding menu size completely behind `d_p2mr = 1`).
4. **Maximal hash-only separation (`M3`, per-leaf depth-1 SHRINCS exit keys) — higher setup CPU, smaller chain footprint:**
   - Assigning each exit/timeout leaf a fresh `depth = 1` SHRINCS keypair derived from a single 48-byte `master_exit_seed` removes `PUSH32 <32B> OP_DROP` from **every** leaf (committing `offer_id` and `contract_salt` in one unspendable `OP_RETURN` P2MR leaf), eliminates `d_sig` menu-size bucket leakage (all exit, timeout, and `FirstUse` joint signatures are uniform `548 B`), and **shrinks** on-chain exits by `-33 vB` (`N=13`), `-49 vB` (`N=52`), and `-81 vB` (`N=1,002`) while shrinking archives for `N >= 13`.
   - **Tradeoff:** Setup keygen scales linearly at `~15.5 ms` per keypair per party (`~854 ms`/party single-threaded at `N=53`; `~15.5 s`/party single-threaded or `~2 s` on 8 cores at `N=1,003`), and unsigned `Offer` grows by `~200 B * N_exits` (`+10.6 KB` at `N=53`, `~+199 KB` at `N=1,003`). Practical for small/medium menus (`N <= 64`) or multi-core setups; `M2` is preferable when sub-100 ms single-core setup or compact unsigned offers are required.

---

## 2. Threat Model and Observer Tiers

All measurements distinguish five concrete observers by exact auxiliary knowledge:

| Observer | Knows Before Spend | Does NOT Know |
| --- | --- | --- |
| **O1: Passive chain observer** | Confirmed funding & spending transactions on chain | `Offer`, `offer_id`, `contract_salt`, announcements, receipts |
| **O2: `offer_id`-only observer** | 32-byte `offer_id` (e.g., from logs, invoices, `BackupAck`) | `funding_txid`, `contract_salt`, `Offer`, announcements |
| **O3: Public announcement observer** | Public oracle bulletin (`label -> SHA256(s)` for target + 15 decoys) and public release `s` | `Offer`, `offer_id`, `contract_salt`, `funding_txid` |
| **O4: Single-recipient claim holder** | Valid `HDKC` claim for ONE outcome (`claim_label`, containing `funding_txid:0`) + public bulletin | `contract_salt`, other outcomes' payouts/keys, joint keys |
| **O5: Full-offer / archive holder** | Complete `Offer` or `Archive` (counterparty, backup custodian) | Only counterparty's secret signing seeds |

---

## 3. Baseline Audit on Real Shared Public Fixtures

Verified offline by `tests/metadata_privacy.rs` and recorded in [`results/summary.json`](results/summary.json):

### 3.1 `hdk/fixtures/wire-archive.json` + `wire-receipt.json` (13 exits, 14 leaves, `typed`)

- **Offer ID:** `e8be5e03ca17f4556aaa8c7b5ac00405c27aea013c62e4823be5fc6a79184697`
- **Repay exit (`479 vB`, `1,914 WU`, `d_p2mr = 4`):** Directly discloses `offer_id` via `PUSH32 <offer_id> OP_DROP`, synchronized stateful index `[(4, 11), (4, 11)]` (`repay`), and direct oracle opening/commitment.
- **Timeout exit (`463 vB`, `1,850 WU`, `d_p2mr = 4`):** Contains **zero** oracle opening and **zero** oracle commitment, yet:
  - Directly discloses `offer_id` via `PUSH32 <offer_id> OP_DROP`.
  - Links to the exact oracle event via **sibling reconstruction alone** against a 16-event bulletin (15 decoys, `0` false positives).
  - Discloses synchronized stateful index `[(4, 12), (4, 12)]`, deterministically identifying `<timeout>` and proving `N_exits >= 13`.
- **Output script reuse:** `distinct_borrower_payout_scripts = 1` — the exact same borrower P2MR script (`52203bde3cb6...`) is reused across `cancel`, `repay`, `<timeout>`, and all 10 liquidation change outputs.

### 3.2 `hdk/fixtures/mined-transactions.json` (8 replayed SHRINCSnet signet transactions)

| Case | vB | Inputs / Outputs | `d_p2mr` | `OP_SHA256` | Stateful Indices (`in[0]`) | Synced? | Parent in Fixture | Metadata Leak Observed |
| --- | ---: | ---: | ---: | --- | --- | --- | --- | --- |
| `lock` | 1,033 | 1 / 19 | 1 | No | `[(2, 0)]` | n/a | external | Batches **17 loans** (all `55,000` sat) + reserve + change into 1 tx |
| `T0` | 513 | 1 / 2 | 4 | Yes | `[(4, 11), (4, 11)]` | **Yes** | `lock` | Synced index 11 + 2-output liquidation split + shared `lock` parent |
| `H0` | 513 | 1 / 2 | 4 | Yes | `[(4, 11), (4, 11)]` | **Yes** | `lock` | Synced index 11 + shared `lock` parent |
| `H3` | 657 | 2 / 1 | 4 | No | `[(4, 13), (4, 13)]` | **Yes** | `lock` | Synced index 13 + reserve input from `lock` |
| `H3b` | 462 | 1 / 1 | 3 | Yes | `[(4, 0), (4, 0)]` | **Yes** | `H3` | Synced index 0 (`repay`) + shallower `d=3` vs `d=4` |
| `T3` | 1,749 | 1 / 1 | 4 | No | `[(4, 13), None]` | No | `lock` | Stateless fallback (`5,778 B`) + lender synced index 13 |
| `T3b` | 513 | 1 / 2 | 4 | Yes | `[(4, 2), (4, 2)]` | **Yes** | `T3` | Synced index 2 (recipient 2) + parent chain `lock -> T3 -> T3b` |
| `T4` | 677 | 1 / 2 | 5 | Yes | hybrid triple-sig | No | `lock` | Shared `lock` parent + hybrid key fingerprint |

---

## 4. Candidate Schemes Evaluated (`M0`–`M3`)

All schemes preserve exact payouts, fees, oracle semantics, and zero-trust unilateral liveness:

- **`M0` (Baseline HDK v1):** Shared `PUSH32 <offer_id> OP_DROP` on every leaf; deterministic `[outcomes..., timeout?, joint]` balanced tree; synchronized sequential indices `0..N-1`; single exit keypair per party.
- **`M1` (v1-Compat Independent Index Shuffle):** Same v1 wire format, scripts and tree with different signatures; each party independently draws `N_exits` distinct stateful indices uniformly without replacement from `[0, 2^{d_sig})` using local entropy.
  - Verified by Monte Carlo (`1,000` trials, `d_sig = 6`, `N = 53`, capacity `64`): expected sync rate `1/64 = 0.015625`, observed `0.015642`; expected identity hit rate `0.015625`, observed `0.015887` (borrower) and `0.015264` (lender); `max_index_observed = 63` (full tree capacity covered, hiding exact `N` within `(32, 64]`).
- **`M2` (v2 Leaf & Tree Hygiene):**
  - `contract_salt = SHA256("dhc/research/salt/v2\0" || nonce_b || nonce_l)` committed in `OfferV2`.
  - **Tagless joint leaf:** `pair(borrower.joint, lender.joint)` (`-34 WU / -8.5 vB`, no `PUSH32 OP_DROP`).
  - **Per-leaf salted tags** on exits/timeout: `tag_i = SHA256("dhc/research/leaf-tag/v2\0" || offer_id_v2 || contract_salt || domain_i)`.
  - **Secret P2MR tree permutation** keyed by `(offer_id_v2, contract_salt)` evaluated in three topologies:
    - `PermutedBalanced`: randomizes leaf positions and depth parity.
    - `PermutedPadded`: pads to `2^ceil(log2(L))` with unspendable random `TapNodeHash` dummies so all leaves share identical `d_p2mr = ceil(log2(L))`.
    - `HotJointPermuted`: pins the tagless joint leaf at **depth 1** (`33 B` control block, hiding menu size completely on cooperative closes/splices) and permutes all exit/timeout leaves in the sibling subtree.
  - **Independent full-tree index shuffling** (`M1`) + **`ClaimV2`** carrying only `leaf_tag` (omitting `contract_salt`).
- **`M3` (v2 Per-Leaf Independent Depth-1 Keys):**
  - Each exit/timeout leaf `i` uses its own `depth = 1` SHRINCS keypair derived from `master_exit_seed` (`SHA512("dhc/research/leaf-key/v2\0" || master_seed || i)[0..48]`), signing index `0` (`548 B` raw, identical to `FirstUse` joint/wallet spends).
  - **Zero `PUSH32 <tag> OP_DROP` on any leaf** (exit, timeout, and joint are all tagless).
  - **Unspendable offer commitment leaf** `TapLeafHash(OP_RETURN <SHA256("dhc/research/commit/v2\0" || offer_id_v2 || contract_salt)>)` included in the permuted P2MR tree so `script_pubkey` and every BIP-342 sighash still cryptographically bind `offer_id_v2` and `contract_salt`.

---

## 5. Quantified Linkability Matrix (Before vs. After)

Each cell reports whether the observer can link or extract the property from serialized on-chain transactions (verified across `wire_13_typed`, `lots_52_typed`, `lots_52_hashcover`, and `bands_2of3_typed` in `results/summary.json`):

These figures describe the selected fixtures and specific tests. Zero matches give no guarantee against another observer or against a chance match. The prototypes use reproducible test inputs, including deterministic secrets. The test keys and salts must never be used for funds. The assumptions about secret permutations apply only to implementations with fresh private randomness.

| Observer & Leak Vector | `M0` (v1 Baseline) | `M1` (v1 Shuffle) | `M2` (v2 Hygiene) | `M3` (v2 Per-Leaf Keys) |
| --- | --- | --- | --- | --- |
| **O1 Passive:** `PUSH32 <32B> OP_DROP` tag fingerprint (exit / joint) | Yes / **Yes** | Yes / **Yes** | Yes / **No** | **No / No** |
| **O1 Passive:** Synchronized `idx_b == idx_l` batch fingerprint | **100%** | `1/2^{d_sig}` (`1.56%` @ d6) | `1/2^{d_sig}` (`1.56%` @ d6) | Constant `(1, 0)` (matches `FirstUse`) |
| **O1 Passive:** SHRINCS sig length reveals `N_exits` bucket `d_sig` | **Yes** (`564–693 B`) | **Yes** | **Yes** | **No** (always `548 B`) |
| **O1 Passive:** P2MR `d_p2mr` reveals menu size on coop close | **Yes** (always max `d`) | **Yes** | Randomized (`Permuted`) / **No** (`HotJoint`: `d=1`) | Randomized / **No** (`HotJoint`: `d=1`) |
| **O1 Passive:** Leaf kind (`OP_SHA256` / `OP_CLTV` / `2-of-2`), profile, amounts | Yes | Yes | Yes | Yes *(irreducible)* |
| **O2 `offer_id`-only:** Locate exit, timeout, or **coop close** on chain | **100% (4/4 paths)** | **100% (4/4 paths)** | **0% (0/4 paths)** | **0% (0/4 paths)** |
| **O3 Announcement:** Link **unilateral oracle exit** (direct opening/hash) | **100%** | **100%** | **100%** *(public hashlock)* | **100%** *(public hashlock)* |
| **O3 Announcement:** Link **timeout spend** via sibling reconstruction | **100% (0 decoy FP)** | **100% (0 decoy FP)** | **0%** | **0%** |
| **O3 Announcement:** Map stateful index directly to outcome/timeout label | **100%** | No fixed mapping (chance `1/2^{d_sig}`) | No fixed mapping (chance `1/2^{d_sig}`) | No fixed mapping (always index 0) |
| **O3 Announcement:** Link **cooperative close** via siblings or commitments | **0%** | **0%** | **0%** | **0%** |
| **O4 Claim holder:** Reconstruct unselected sibling leaves from claim | **100%** | **100%** | **0%** (`ClaimV2` omits salt) | **0%** (distinct keys) |
| **O4 Claim holder:** See `offer_id` verbatim in cooperative close | **100%** | **100%** | **0%** | **0%** |
| **O4 Claim holder:** Detect contract spend via known `funding_txid:0` | **100%** | **100%** | **100%** *(irreducible)* | **100%** *(irreducible)* |
| **O5 Full-offer holder:** Link any spend path (`funding_txid:0`, terms, salt) | **100%** | **100%** | **100%** *(irreducible)* | **100%** *(irreducible)* |

---

## 6. Quantified Size, Weight, and Latency Measurements

All numbers below are measured from real signed transactions, full signed announcements, and compact binary claims (`cargo run --offline --release -- --out results/summary.json`, single-threaded release build):

### 6.1 `wire_13_typed` (Real `wire-archive.json` terms: 12 outcomes + timeout + joint = 14 leaves, `d_sig = 4`)

| Scheme | Exit (vB) | Timeout (vB) | Coop Stateless (vB) | Coop FirstUse (vB) | Offer (B) | Archive (B) | Claim (B) | Keygen (ms, 2p) | Sign (ms, 2p) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `M0` Baseline v1 | 479 (`d4`) | 463 (`d4`) | 3,052 (`d4`) | 438 (`d4`) | 16,711 | 48,081 | 1,654 | 63.9 | 12.0 |
| `M1` v1 Index Shuffle | 479 (`d4`) | 463 (`d4`) | 3,052 (`d4`) | 438 (`d4`) | 16,711 | 48,081 | 1,654 | 65.2 | 11.6 |
| `M2` PermutedBalanced | 479 (`d4`) | 463 (`d4`) | 3,044 (`d4`) | 429 (`d4`) | 16,933 | 48,175 | 1,687 | 66.3 | 11.8 |
| `M2` PermutedPadded | 479 (`d4`) | 463 (`d4`) | 3,044 (`d4`) | 429 (`d4`) | 16,931 | 48,168 | 1,687 | 64.7 | 11.8 |
| `M2` HotJointPermuted | 487 (`d5`) | 463 (`d4`) | **3,020 (`d1`)** | **405 (`d1`)** | 16,934 | 48,176 | 1,719 | 64.9 | 12.1 |
| `M3` PermutedBalanced | **446 (`d4`)** | **430 (`d4`)** | 3,044 (`d4`) | 429 (`d4`) | 19,310 | **48,056** | **1,559** | 447.5 | **1.4** |
| `M3` HotJointPermuted | 454 (`d5`) | 430 (`d4`) | **3,020 (`d1`)** | **405 (`d1`)** | 19,311 | **48,058** | 1,591 | 449.5 | **1.5** |

### 6.2 `lots_52_typed` (52 outcomes + timeout + joint = 54 leaves, `d_sig = 6`; `hash-cover` is `0` to `-1 vB`)

| Scheme | Exit (vB) | Timeout (vB) | Coop Stateless (vB) | Coop FirstUse (vB) | Offer (B) | Archive (B) | Claim (B) | Keygen (ms, 2p) | Sign (ms, 2p) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `M0` Baseline v1 | 554 (`d6`) | 495 (`d6`) | 3,111 (`d6`) | 497 (`d6`) | 30,384 | 164,148 | 1,786 | 66.6 | 196.8 |
| `M1` v1 Index Shuffle | 554 (`d6`) | 495 (`d6`) | 3,111 (`d6`) | 497 (`d6`) | 30,384 | 164,148 | 1,786 | 66.8 | 190.7 |
| `M2` PermutedBalanced | 546 (`d5`) | 495 (`d6`) | 3,103 (`d6`) | 488 (`d6`) | 30,692 | 164,316 | 1,787 | 66.3 | 189.8 |
| `M2` PermutedPadded | 554 (`d6`) | 495 (`d6`) | 3,103 (`d6`) | 488 (`d6`) | 30,690 | 164,319 | 1,819 | 68.5 | 193.2 |
| `M2` HotJointPermuted | 562 (`d7`) | 503 (`d7`) | **3,063 (`d1`)** | **448 (`d1`)** | 30,693 | 164,315 | 1,819 | 66.8 | 191.8 |
| `M3` PermutedBalanced | **505 (`d6`)** | **447 (`d6`)** | 3,103 (`d6`) | 488 (`d6`) | 40,989 | **157,654** | **1,627** | 1,708.4 | **5.6** |
| `M3` HotJointPermuted | 505 (`d6`) | 455 (`d7`) | **3,063 (`d1`)** | **448 (`d1`)** | 40,990 | **157,652** | 1,659 | 1,696.3 | **5.3** |

### 6.3 `bands_2of3_typed` (2-of-3 quorum 4 bands + timeout + joint = 6 leaves, `d_sig = 3`)

| Scheme | Exit (vB) | Timeout (vB) | Coop Stateless / FU (vB) | Offer (B) | Archive (B) | Claim (B) | Quorum Commitments / Voters Visible |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `M0` / `M1` | 534 (`d3`) | 447 (`d3`) | 3,087 / 473 (`d3`) | 38,636 | 50,582 | 1,666 | All 3 commitments; 2 present + 1 empty slot |
| `M2` PermutedPadded | 534 (`d3`) | 447 (`d3`) | 3,079 / 464 (`d3`) | 38,792 | 50,599 | 1,699 | All 3 commitments; 2 present + 1 empty slot |
| `M2` HotJointPermuted | 534 (`d3`) | 455 (`d4`) | **3,063 / 448 (`d1`)** | 38,795 | 50,591 | 1,699 | All 3 commitments; 2 present + 1 empty slot |
| `M3` PermutedBalanced | **502 (`d2`)** | **423 (`d3`)** | 3,079 / 464 (`d3`) | 39,587 | 50,751 | **1,603** | All 3 commitments; 2 present + 1 empty slot |

### 6.4 Analytical Scaling to `N = 1,002` Exits (`d_sig = 10`, `d_p2mr = 10`)

- **`M2` vs `M0`:** `0 vB` on exits/timeouts (`PermutedPadded`), `-8.5 vB` on tagless joint close, or **`-81 vB` (`d10 -> d1` + tagless)** on `HotJointPermuted` joint close (`-2,695 vB` combined with `FirstUse`). Keygen remains `~65 ms` (two parties).
- **`M3` vs `M0`:** Exits and timeouts save **`-81.0 vB` (`-324 WU` = `-34 WU` tagless + `-290 WU` for two `548 B` vs `693 B` sigs)**; Archive shrinks by **`~384 KB`** (hex signature savings `~582 KB` minus hex pubkey growth `~198 KB`); unsigned `Offer` grows by `~+199 KB`; single-threaded keygen grows to **`~15.5 s` per party** (`~2 s` across 8 cores).

---

## 7. What Cannot Be Hidden Under These Constraints

Even with `M2`, `M3`, `FirstUse`, and `M4` combined, the following correlations **cannot** be eliminated without lattice/structured encryption, interactive oracle changes, or consensus changes:

1. **Unilateral oracle openings and commitments (ROM boundary):** With a hash-only oracle (`A = SHA256(s)`, later `s`) and static Bitcoin Script hashlocks, any unilateral oracle exit must push `s` against a funding-time constant `A`. Salting `H(H(s)||r)` gates nothing; `H(s||r)` requires `s` at setup. Thus `O3` always links unilateral oracle exits to `(event_id, outcome_label)`, and in `k-of-n` quorums always sees all `n` oracle commitments (including non-voters) plus which `k`-subset voted.
2. **Funding txid and UTXO graph linkage:** Anyone holding `Offer`, `Archive`, or an `HDKC` claim knows `funding_txid:0` and `script_pubkey`. Multi-contract funding transactions (like `lock` in `mined-transactions.json`) link all co-funded loans and reserves permanently, and funding inputs/change link back to the funder's wallet history.
3. **Collateral amounts, payout splits, and output script reuse:** Exact satoshi values (`locked_sats`, `exit_fee_sats`, e.g., `8,491,500 / 1,498,500` 85%/15% liquidation split vs `9,990,000` single-output repayment) and any reused destination scripts are directly visible in `tx.output[]` across every path — including cooperative closes if outputs are held identical.
4. **Broadcast and confirmation timing:** Confirming immediately after an oracle release or right at `nLockTime` maturity leaks event correlation statistically, even on tagless cooperative closes or timeouts.
5. **Structural witness and script fingerprints:** Presence of `OP_SHA256` (oracle exit), `OP_CLTV` + non-zero `nLockTime` (timeout), `2-of-2` SHRINCS checks (joint), leaf version (`0xc2` vs `0xc0`), stateless `5,777 B` signature spikes (`~3,040–3,111 vB` vs `~405–560 vB`), and P2MR depth `d_p2mr` (unless uniform-padded or pinned via `HotJointPermuted`). Note also that `FirstUse` currently enforces `index == 0` (`sig[17] == 0`), a minor 1-bit fingerprint removable by allowing `index in {0, 1}`.
6. **Post-spend recipient key disclosure:** Recipient P2MR outputs conceal their underlying SHRINCS keys at contract exit, but reveal them when the recipient later spends the payout UTXO.

---

## 8. Required Binding, Reopening, and v1 Migration Constraints

### 8.1 Cryptographic Binding Requirements

Any removal of `PUSH32 <offer_id> OP_DROP` must preserve **full commitment of `funding.output[0].script_pubkey` and every BIP-342 sighash to the complete `Offer`** (including non-script terms such as `event_id`, human-readable labels, `contract_salt`, funding plan, and oracle identities):

- **In `M2` (tagless joint + salted exit/timeout tags):** Every contract has `>= 2` outcome leaves (`Terms::validate`), each carrying `tag_i = SHA256("dhc/leaf-tag/v2\0" || offer_id_v2 || contract_salt || domain_i)`. Because `TapBranch` folds all leaves into the P2MR Merkle root `script_pubkey`, and BIP-342 commits `sha_scriptpubkeys` (containing `script_pubkey`) into every exit, timeout, and joint sighash, **the tagless joint leaf remains cryptographically bound to `offer_id_v2` and `contract_salt`**.
- **In `M3` (all spendable leaves tagless):** Because no spendable leaf embeds `offer_id_v2`, an explicit **unspendable commitment leaf** `TapLeafHash(OP_RETURN <SHA256("dhc/research/commit/v2\0" || offer_id_v2 || contract_salt)>)` is **mandatory** inside the P2MR tree. Without it, altering off-chain offer metadata (such as `event_id` or label mappings when commitments are reused) would not change `script_pubkey`.
- **Mutual salt contribution:** Both parties should contribute 32-byte nonces (`contract_salt = SHA256(dom || nonce_b || nonce_l)`) before finalizing `OfferV2` so neither party can grind tags or tree permutations to cause collisions or leak entropy.
- **Verified fail-closed behavior:** Prototype tests prove that flipping 1 bit of `contract_salt` or 1 satoshi of `exit_fee_sats` changes `offer_id_v2` and `funding.output[0].script_pubkey` in both `M2` and `M3`, causing `ClaimV2::open_and_verify` against the original coin to fail closed.

### 8.2 Reopening, Recovery, and Verification Requirements

| Component / Role | Needs `contract_salt` & Tree Spec? | Required Changes for `M2` / `M3` |
| --- | --- | --- |
| **Bitcoin / SHRINCSnet node** | **No** | **Zero changes.** Validates bottom-up `TapBranch` Merkle proofs and SHRINCS signatures directly. |
| **Single-recipient `ClaimV2` (`HDKC v2`)** | **No** (`leaf_tag` only in `M2`; none in `M3`) | Never include `contract_salt` in `ClaimV2`. Verifier checks `proof_root(script, control) == coin.script_pubkey` and both SHRINCS sigs against the externally pinned `claim.sha256()`. |
| **Parties, `Archive`, `RecoveryBundle` (`HDKR`), `BackupAck`** | **Yes** | `OfferV2` carries `contract_salt` (and `N` exit pubkeys per party in `M3`) so offline recovery deterministically rebuilds the exact P2MR root, control blocks, and leaf scripts. `BackupAck` signs `SHA256(archive_v2_frame)` as before. |
| **`identify_spend` / `ContractUtxoTracker` / `dhc-verify` / `hdk-js` / `hdk-wasm`** | **Yes** | Must reconstruct v2 scripts, permuted control blocks, and tagless joint leaf from `OfferV2`; must reject unknown versions fail-closed. |
| **External hardware exit signer** | **Yes** | Reconstructs `OfferV2` locally (including `contract_salt` and permuted leaves) to compute exact sighashes. In `M1`/`M2`, draws its own local random permutation of `[0, 2^{d_sig})` without needing counterparty coordination. |

### 8.3 v1 Migration Constraints

1. **Zero-migration tier (`M1` + `M4`):** Candidates for independent review in `ExitSigner::sign` and wallet coin selection with **zero** wire version bump. Existing `HDK\x01\x01`, `HDKC\x01\x01`, `HDKR`, `BackupAck`, `hdk-js`, `hdk-wasm`, and `dhc-verify` remain 100% byte-compatible because no v1 verifier constrains SHRINCS stateful leaf indices.
2. **Breaking protocol tier (`M2` / `M3`):** Changing leaf scripts, tagless joint leaves, or tree ordering alters `funding.output[0].script_pubkey`, `funding.txid`, and every exit sighash. Therefore `M2`/`M3` **must** be version-isolated:
   - Distinct offer ID domain (`"dhc/offer/v2\0"`, never `"hdk/regtest/offer/v1\0"`).
   - Distinct wire header version (`HDK\x02\x01`) and claim header (`HDKC\x02\x01`) so every unupgraded v1 reader fails closed with `wire::Error::UnsupportedHeader` (verified by test).
   - **No in-place migration of funded v1 contracts:** Already-funded v1 loans must keep their v1 archives/claims until spent; transitioning an active loan from v1 to v2 is cleanly achieved via a standard **cooperative rollover / splice** whose predecessor input spends the v1 joint leaf and whose successor output commits a v2 P2MR tree!
   - Do not carry mixed v1/v2 fallback heuristics inside one offer: decode strictly by header version byte (`0x01` vs `0x02`).

---

## 9. Assumptions, Limitations, and Reproducibility

- **Assumptions:** Honest local OS randomness (`getrandom`) for `M1` index shuffling and `contract_salt` nonces; one-use `ExitSigner` discipline (no process cloning or VM rollback); SHRINCSnet `52785a9` P2MR consensus rules as implemented in `hdk`.
- **Limitations:** Offline Rust cryptographic verification only (no live network broadcast or mempool propagation test; P2MR consensus layout-agnosticism and tagless `2-of-2` scripts are already validated on SHRINCSnet `52785a9` via `mined-transactions.json` `H3`/`T3` and prior regtest suites). Keygen/signing latencies were measured single-threaded on one host CPU and will scale down proportionally with multi-threaded workers (matching `ExitSigner::with_workers`).
- **Reproducible offline commands:** See [`README.md`](README.md).
