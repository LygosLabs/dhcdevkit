# Exhaustive 16-bit numeric price sweep

This experiment verifies an entire 16-bit unsigned numeric price domain (`0..=65,535`) on a two-of-three multi-oracle HDK contract for both `Profile::Typed` and `Profile::HashCover`, using only the public `hdk` library, synthetic counterfactual observations, and a disposable isolated SHRINCSnet `52785a9` regtest node.

No production keys, real funds, external oracles, or mainnet transactions are used.

## Contract and payout schedule

Each profile runs one 16-bit, 2-of-3 stateful-exit contract locking `10,000,000` sats (funded from a `10,500,000`-sat P2MR wallet coin with `490,000` sats change and `10,000` sats funding fee) and committing a fixed `10,000`-sat exit fee (`9,990,000` sats net payout).

The four-band schedule preserves the non-power-of-two `19,999 / 20,000` liquidation boundary from [`examples/splice.rs`](examples/splice.rs), adds two 2-output partial-margin bands, and places an even/odd boundary at `30,000 / 30,001` so `numeric::payouts` exercises every prefix scale from 1 bit (`32,768..=65,535`) to exact 16-bit single-price leaves (`30,000` and `30,001`):

| Band | Price range (inclusive) | Prices | Prefixes | Prefix depth (bits) | Intended outputs (net `9,990,000` sats) |
| --- | --- | ---: | ---: | --- | --- |
| `sell` | `0..=19,999` | 20,000 | 5 | `2..=11` | `9,990,000` sats to liquidator (1 output) |
| `margin_70_30` | `20,000..=24,999` | 5,000 | 9 | `4..=13` | `6,993,000` sats liquidator + `2,997,000` sats borrower (2 outputs) |
| `margin_30_70` | `25,000..=30,000` | 5,001 | 11 | `5..=16` | `2,997,000` sats liquidator + `6,993,000` sats borrower (2 outputs) |
| `repay` | `30,001..=65,535` | 35,535 | 9 | `1..=16` | `9,990,000` sats to borrower (1 output) |
| **Total** | **`0..=65,535`** | **65,536** | **34** | **`1..=16`** | **34 exit leaves + 1 joint leaf = 35 P2MR leaves** |

## What the experiment verifies

1. **Single-setup archive and fee estimate verification (per profile):**
   - Builds one contract once per profile (keeping CPU bounded), verifies `Offer::estimate(Mode::Stateful, Mode::Stateful)` matches the exact canonical `wire::encode` archive byte count and every exit virtual size, and restores the contract through `VerifiedContract::restore_pinned` against independent `(outpoint, collateral)`.
2. **Exhaustive 65,536-price settlement, spend identification, and byte deduplication:**
   - Synthesizes counterfactual observations in memory from the 16 zero-bit (`0`) and 16 one-bit (`65,535`) openings extracted via `numeric::decide` on isolated temporary directories.
   - For every price `0..=65,535` and every valid quorum subset (`{0,1}`, `{0,2}`, `{1,2}` threshold pairs and `{0,1,2}` threshold+extra) — `65,536 × 4 = 262,144` settlements per profile (`524,288` total):
     - Settles through `Receipt::Numeric::settle` (`VerifiedContract::settle_numeric`).
     - Verifies the transaction's outputs against the independent band specification **before** calling `VerifiedContract::identify_spend`.
     - Confirms `VerifiedContract::identify_spend` returns `Spend::Numeric { prefix, first, last, oracles }` with `first <= price <= last` and `oracles == subset`.
     - Verifies full byte-for-byte equality (`serialize(&tx)`) against the canonical deduplicated witness variant for `(prefix, subset)`, collapsing `262,144` settlements into `34 × 4 = 136` distinct signed witness variants per profile (`272` total).
3. **Multi-oracle comparisons and disagreement samples:**
   - **Threshold pairs vs threshold+extra:** All four subsets for one prefix share the exact same `txid` and outputs with four distinct `wtxid`s; all three 2-of-3 pairs have identical weight/vsize, while 3-of-3 adds exactly `+32 WU` (`+8 vB`) per prefix bit. `Collector` always selects the minimal canonical `{0,1}` pair even when all three oracles support the prefix.
   - **Order invariance and same-prefix disagreement:** Reversed vote order produces byte-identical exits; across all 32 multi-value prefixes, distinct raw prices `(first, last, mid)` within the same prefix collapse to the exact same signed exit bytes.
   - **Cross-band boundary straddling:** Pairs straddling `19,999 | 20,000`, `24,999 | 25,000`, and `30,000 | 30,001` are rejected by `settle_numeric` and stay `Status::Pending` in `Collector`; a third oracle resolves cleanly to either side even with a different raw price in the winning prefix.
   - **Same-band, different-prefix disagreement:** Oracles observing distinct prefixes inside the same band (e.g. `16,383`, `16,384`, `18,432` all paying `sell`) never mix despite identical outputs, and a 3-way split across distinct prefixes reaches `Status::Unreachable`.
   - **Negative SDK, equivocation, and durable `numeric::decide` checks:** Verifies rejection of 1-of-3 votes, duplicate oracle indices, tampered prefix and non-prefix digits (`Observation::verify` validates all 16 digits), bit-recombination equivocation (`{0, 65_535}`) producing `Status::Competing` plus `Collector` JSON snapshot round-trip, and real durable `numeric::decide` single-decision persistence + idempotent retry + conflict rejection for each profile's mined choice.
4. **Isolated SHRINCSnet `52785a9` regtest verification (`tools/price_sweep.py`):**
   - Mines the funding lock transaction per profile and verifies the collateral UTXO via `gettxout`.
   - For each of the 136 distinct witness variants per profile **one-by-one**: deserializes `tx_hex` independently in Python, verifies outputs against the independent band table before inspecting `txid`/`wtxid` or mempool status, checks SHA-256 of the signed bytes, and confirms `testmempoolaccept([tx_hex])` returns `allowed: true` with exact `vsize == estimate_vbytes` and `fee == 10,000` sats.
   - Confirms 3 invalid raw witness transactions (`insufficient_1_of_3`, `tampered_preimage`, and `boundary_straddle_script_mix` splicing oracle 1's `20,000` bit-10 preimage into the `19,999` leaf) are rejected one-by-one by `bitcoind` (`mempool-script-verify-flag-failed (Script failed an OP_VERIFY operation)`).
   - Mines one chosen exit per profile (Typed: `19,999`, `sell`, 11-bit prefix `01001110000`, oracles `0+2`; HashCover: `30,000`, `margin_30_70`, 16-bit single-price prefix `0111010100110000`, oracles `0+1+2`), confirms all payout UTXOs via `gettxout` and collateral spend, verifies post-mine rejection of both a different-band witness (`missing-inputs`) and a same-band alternate-prefix witness sharing the identical `txid` (`txn-already-known`), and fetches the confirmed raw transaction back from `bitcoind` to verify `VerifiedContract::restore_pinned` + `VerifiedContract::identify_spend`.

## Reproducible commands (Linux)

All commands use offline Cargo, `--release --locked --offline`, and `CARGO_TARGET_DIR=$PWD/target/price`.

### Offline exhaustive sweep (no node required)

```sh
export CARGO_TARGET_DIR="$PWD/target/price"
cargo run --release --locked --offline --no-default-features --example price_sweep
```

### Isolated SHRINCSnet regtest sweep (`--portseed=3651`)

Requires the built SHRINCSnet `52785a9` checkout at `.lab/shrincsnet` (or another path passed via `NODESRC`).

```sh
export CARGO_TARGET_DIR="$PWD/target/price"
HDK_TARGET=shrincsnet NODESRC="$PWD/.lab/shrincsnet" bash tools/price_sweep.sh --out-dir="$PWD/.lab/alpha3/price"
```

### Lint and formatting check for the example

```sh
export CARGO_TARGET_DIR="$PWD/target/price"
cargo fmt --all --check
cargo clippy --release --locked --offline --no-default-features --example price_sweep -- -D warnings
cargo clippy --release --locked --offline --all-features --example price_sweep -- -D warnings
```

## Recorded regtest measurements

Verified on Linux against `.lab/shrincsnet` (`52785a9`, regtest, `-acceptnonstdtxn=0`, `-testactivationheight=p2mr@1`, `-testactivationheight=hashcover@1`, `--portseed=3651`). Concise evidence files are generated under `.lab/alpha3/price/`:

- `summary.csv` — per-profile aggregate metrics, archive sizes, mined choices, and timings
- `variants.csv` — all 272 deduplicated witness variants (136 Typed + 136 HashCover) with estimated vs actual vs node `vsize`, `weight`, `txid`, `wtxid`, and `signed_sha256`
- `samples.csv` — 40 rows covering same-prefix disagreements, boundary straddles, same-band different-prefix splits, SDK negatives, bit-recombination equivocation, durable `numeric::decide`, `bitcoind` script rejections, and post-mine exclusivity
- `regtest.log` — test framework output and `SUMMARY_JSON`

| Profile | Archive (B) | Lock (vB) | Sweep settlements | Distinct witnesses | Exit vB range | Mined choice (`price`, band, prefix, oracles) | Mined vB | Setup / Sweep / Samples (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | --- |
| `typed` | 141,515 | 1,605 | 262,144 | 136 | `539..=1,378` | `19,999`, `sell`, `01001110000` (11b), `0+2` | 977 | 713 / 1,965 / 26 |
| `hashcover` | 141,541 | 1,605 | 262,144 | 136 | `539..=1,378` | `30,000`, `margin_30_70`, `0111010100110000` (16b), `0+1+2` | 1,378 | 713 / 2,004 / 24 |

Representative prefix sizes (every single one of the 136 `(prefix, subset)` variants matched `Offer::estimate`, matched `bitcoind`'s reported `vsize`, and showed the exact `+2 WU` Typed vs HashCover delta from Typed's two 1-byte SHRINCS key tags):

| Prefix | Depth | Band (outputs) | Range (count) | Typed 2-of-3 vB (WU) | Typed 3-of-3 vB (WU) | HashCover 2-of-3 vB (WU) | HashCover 3-of-3 vB (WU) |
| --- | ---: | --- | --- | ---: | ---: | ---: | ---: |
| `1` | 1 | `repay` (1) | `32,768..=65,535` (32,768) | 539 (2,155) | 547 (2,187) | 539 (2,153) | 547 (2,185) |
| `00` | 2 | `sell` (1) | `0..=16,383` (16,384) | 576 (2,303) | 592 (2,367) | 576 (2,301) | 592 (2,365) |
| `01001110000` | 11 | `sell` (1) | `19,968..=19,999` (32) | 977 (3,905) | 1,065 (4,257) | 976 (3,903) | 1,064 (4,255) |
| `01001110001` | 11 | `margin_70_30` (2) | `20,000..=20,031` (32) | 1,020 (4,077) | 1,108 (4,429) | 1,019 (4,075) | 1,107 (4,427) |
| `0111010100110000` | 16 | `margin_30_70` (2) | `30,000..=30,000` (1) | 1,250 (4,999) | 1,378 (5,511) | 1,250 (4,997) | 1,378 (5,509) |
| `0111010100110001` | 16 | `repay` (1) | `30,001..=30,001` (1) | 1,207 (4,827) | 1,335 (5,339) | 1,207 (4,825) | 1,335 (5,337) |

## Real limitations and design implications

1. **Prefix-boundary disagreement can deadlock even inside one economic band:** `hdk::contract::events` counts matching oracles per P2MR prefix leaf, never across distinct leaves paying the same outputs. As `samples.csv` records, three honest oracles observing `16,383`, `16,384`, and `18,432` all agree on the `sell` payout (`9,990,000` sats to liquidator), yet they land in three different prefixes (`00`, `01000`, `010010`) and produce `Collector::status() == Status::Unreachable`. The same occurs around exact 16-bit leaves (`29,999`, `30,000`, `30,001`). Production designs using numeric quorums need either coarser binary-aligned band schedules, a higher oracle-to-threshold margin, or a `Timeout` / cooperative-close fallback.
2. **Counterfactual bit extraction is strictly for synthetic testing:** Exhaustively sweeping all 65,536 prices without regenerating the contract requires extracting both bit preimages (`0` and `65,535`) per digit from each simulated oracle. A real oracle must enforce single-decision persistence (`numeric::decide` / `hdk-oracle`) and never reveal both bits of any digit for an event: disclosing two distinct numeric observations enables digit recombination across unrelated prefixes, which `Collector` flags as `Delivery::Conflicted` and `Status::Competing`.
3. **Same-band prefixes share a single pre-witness `txid`:** Every prefix inside one band spends the same collateral outpoint to the exact same outputs and locktime, so all of its exits (across all prefixes in that band and all oracle vote subsets) share one `txid` and differ only in `wtxid` / witness. Watchers must classify spends via `VerifiedContract::identify_spend` rather than by `txid` or output amounts alone; on-chain confirmation of one prefix rejects another prefix in the same band with `txn-already-known` rather than `missing-inputs`.
4. **Wide exit-size spread under a single fixed `exit_fee_sats`:** Exit size scales linearly with prefix depth (`+44–45 vB` per bit in script + 2-of-3 openings, plus `+8 vB` per bit for a 3rd oracle). On this contract, exit virtual size ranges from `539 vB` (`1`-bit 1-output `repay`, 2 votes) to `1,378 vB` (`16`-bit 2-output `margin_30_70`, 3 votes) — a `2.56×` spread under one fixed `exit_fee_sats`. Applications should budget `exit_fee_sats` for the worst-case leaf (or attach a CPFP sponsor anchor via `hdk::contract::fees`) and prefer `Collector`'s minimal `threshold` witness over `threshold+extra`.
5. **Script witness budget (`oracle_count * longest_prefix <= 208`):** `Offer::validate` caps total oracle digit openings per leaf at 208 (`3 × 16 = 48` here). Larger bit widths combined with larger oracle committees must bound prefix depth accordingly.
6. **Isolated regtest scope and platform constraints:** Passing `testmempoolaccept` and mining on pinned SHRINCSnet `52785a9` regtest verifies experimental script consensus and local standardness (`-acceptnonstdtxn=0`) only; it does not establish mainnet compatibility, P2P relay policy, or live oracle operations. `tools/price_sweep.sh` is Linux-only and uses `--portseed=3651`.
