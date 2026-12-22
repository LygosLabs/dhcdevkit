# Banded Named Price Feeds (`hdk::bands`)

`hdk::bands` is an optional compilation layer over HDK's existing v1 named-event stack (`wire`, `oracle` / `hdk-oracle`, `contract::events::Policy { bits: None, .. }`, `Collector::record_named`, `Receipt::Event` / `Receipt::Quorum`, and `Spend::Outcome`). It preserves `hdk::numeric` untouched and adds no new wire frames, consensus rules, or collector state machines.

All examples and tests are synthetic and offline only. No real funds, production keys, or mainnet transactions are used.

## Why `hdk::bands` exists

As recorded in [`PRICE-SWEEP.md`](PRICE-SWEEP.md), `hdk::numeric` compiles each non-power-of-two payout band into multiple binary prefix leaves and counts matching oracles **per prefix leaf**, never across distinct leaves paying the same outputs. On the 16-bit 2-of-3 four-band schedule (`sell = 0..=19,999`, `margin_70_30 = 20,000..=24,999`, `margin_30_70 = 25,000..=30,000`, `repay = 30,001..=65,535`), three honest oracles observing `16,383`, `16,384`, and `18,432` all agree economically on `sell` (`9,990,000` sats to liquidator), yet fall into three distinct numeric prefixes (`00`, `01000`, `010010`) and reach `Status::Unreachable`.

`hdk::bands` eliminates spurious intra-band prefix boundaries by compiling an agreed canonical schedule of inclusive `u64` ranges into **one named outcome label per band**.

## Protocol and API design

### 1. Canonical schedule (`Schedule`, `Range`)

A `Schedule` partitions `0..=(2^bits - 1)` (`1 <= bits <= 63`) into at least two contiguous, non-overlapping inclusive `u64` ranges, represented canonically by `(bits, ends)` where `ends` are strictly increasing inclusive upper endpoints ending at `(1u64 << bits) - 1`.

- Construct via `Schedule::new(bits, &ends)`, `Schedule::from_ranges(bits, &ranges)`, `Schedule::from_numeric(bits, &numeric_bands)`, or `serde_json` deserialization (validated via `TryFrom`, failing closed on gaps, overlaps, duplicates, wrong bounds, or unknown fields).
- Each band compiles to one fixed-width zero-padded ASCII label:
  `hdk-band-v1/{bits}/{first:0w$}-{last:0w$}` where `w` is the decimal width of `(1u64 << bits) - 1`.
  For the 16-bit `PRICE-SWEEP.md` schedule:
  - `hdk-band-v1/16/00000-19999`
  - `hdk-band-v1/16/20000-24999`
  - `hdk-band-v1/16/25000-30000`
  - `hdk-band-v1/16/30001-65535`
- Fixed-width zero-padding guarantees that lexicographical `BTreeMap` key order equals ascending numeric band order.
- `Schedule::range_for_label` / `Schedule::index_for_label` resolve a canonical label from `Spend::Outcome` or `Selection::outcome` back to its exact `Range { first, last }` while rejecting malformed or non-member labels.

### 2. Deterministic domain-separated event ID

`Schedule::event_id(&external_event)` derives the 32-byte HDK `event_id` via:

```text
SHA256(
  "hdk/regtest/bands-event/v1\0"
  || external_event (32 bytes)
  || bits (1 byte)
  || ends.len() as u64 (8 bytes, big-endian)
  || ends[0] (8 bytes, big-endian)
  || ...
  || ends[k-1] (8 bytes, big-endian)
)
```

**Caller requirement:** `external_event` must be derived by the caller from the complete off-band event specification—measurement unit, scale, observation timestamp, feed/source, **and a fresh event nonce**. Binding `external_event`, `bits`, and every canonical endpoint into `event_id` ensures that changing any band boundary (even when another band such as `0..=19,999` keeps the exact same range label) yields an unrelated `event_id`, so announcements and openings cannot be replayed across schedules or events.

### 3. Strict separation of oracles and contracting parties

- **Independent oracles (`bands::announce`, `bands::decide`, or unchanged `hdk-oracle`):**
  Oracles receive only `(external_event, schedule)` and their local integer observation `value`. `bands::announce` delegates to `oracle::announce`; `bands::decide` maps `value` to its canonical label, checks that the announcement's commitments match `schedule.labels()` exactly, persists the single choice via `oracle::decide`, and returns `Opening { label, opening }`. Oracles never learn counterparties, scripts, payout amounts, or UTXOs. Existing `hdk-oracle announce --labels` and `hdk-oracle decide --label` work unchanged using `schedule.event_id(&external_event)` and `schedule.labels()`.
- **Contracting parties (`Schedule::payouts`, `Schedule::verify_announcement`, `Schedule::verify_offer`):**
  Parties attach their private payout vectors separately via `schedule.payouts(&outputs)` and build a standard named-event offer with `Policy { threshold, additional, bits: None }`. Counterparties verify an incoming offer against `(external_event, schedule)` with `schedule.verify_offer(&external_event, &offer)`. Vote collection (`Collector::record_named`), snapshots (`export_json` / `import_json`), wire frames (`wire::encode` / `wire::decode`), recovery (`VerifiedContract::restore_pinned`), settlement (`Receipt::settle` / `VerifiedContract::settle_quorum`), and spend classification (`VerifiedContract::identify_spend`) all run on the existing v1 code paths.

## Size comparison vs `hdk::numeric` (`PRICE-SWEEP.md` 16-bit 2-of-3 contract)

Measured offline with `examples/bands.rs` on the exact 4-band `PRICE-SWEEP.md` schedule (`10,000,000` sats locked, `10,000` sats exit fee, `Mode::Stateful`, 2-of-3 quorum). JSON byte counts vary by a few dozen bytes across runs due to decimal serialization of random 32-byte commitment arrays.

| Profile | Mode | Exit leaves (P2MR total) | `Offer` frame (B) | `Accept` frame (B) | `Archive` frame (B) | Exit vB (`2-of-3`) | Exit vB (`3-of-3`) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `typed` | `bands` | 4 (5) | ~38,446 | ~4,706 | ~47,804 | `475..=518` | `483..=526` |
| `typed` | `numeric` | 34 (35) | ~55,226 | ~42,988 | ~141,148 | `539..=1,250` | `547..=1,378` |
| `hashcover` | `bands` | 4 (5) | ~38,438 | ~4,710 | ~47,804 | `475..=518` | `483..=526` |
| `hashcover` | `numeric` | 34 (35) | ~55,212 | ~42,979 | ~141,116 | `539..=1,250` | `547..=1,378` |

Key size observations:
- **Archive & signing batch:** `Accept`/`Sign` frames shrink by **~9.1×** (4 stateful signatures per party vs 34) and the complete `Archive` shrinks by **~2.95×** (the fixed floor is dominated by 3 stateless SHRINCS oracle announcement signatures).
- **Exit virtual size & fee spread:** Every `bands` exit reveals exactly one 32-byte opening per voting oracle regardless of bit width or boundary alignment (`475 vB` for 1-output `sell`/`repay`, `518 vB` for 2-output `margin_*`; `+8 vB` for a 3rd oracle). Worst-case exit size drops by **2.41× (`2-of-3`)** and **2.62× (`3-of-3`)**, and exit-size spread drops from `2.56×` (`539..=1,378 vB`) to `1.09×` (`475..=518 vB`).
- **65,536-price payout parity:** Verified exhaustively for every integer `0..=65,535` against `numeric::payouts`.

## Semantic comparison and limits vs `hdk::numeric`

| Dimension | `hdk::bands` (named per band) | `hdk::numeric` (binary prefix cover) |
| --- | --- | --- |
| Intra-band oracle disagreement (e.g. `16,383 / 16,384 / 18,432`) | **Resolves cleanly** to `Status::Ready` (one shared band label) | Can hit `Status::Unreachable` across internal prefix splits |
| True economic boundary disagreement (`19,999` vs `20,000`) | Stays `Pending`; 3rd oracle breaks tie; 3-way band split hits `Unreachable` | Same (genuine economic disagreement still requires timeout/close fallback) |
| Oracle announcement reusability | **Schedule-specific:** bound to one canonical `(bits, ends)` grid; different band grids need separate announcements | **Contract-agnostic:** one `(event_id, bits)` announcement serves any contract's band schedule |
| Oracle knowledge of schedule | Learns public `(bits, ends)` grid (never payouts, scripts, parties, or UTXOs) | Learns only `bits` (not even band endpoints) |
| Dense curves (many bands, e.g. fine `linear_bands`) | `O(bands)` commitments per oracle and `O(bands)` P2MR leaves | `2 * bits` commitments per oracle, but `>= bands` (typically `2×–8×`) P2MR leaves |
| Raw measurement disclosure | Reveals only the winning band range (never the raw integer); retries with another integer in the same band are idempotent | `Observation` discloses all `bits` digits to parties; on-chain witness discloses the matching prefix |
| Equivocation surface | Independent preimage per band; no cross-band digit recombination (equivocation still produces `Delivery::Conflicted` / `Status::Competing`) | Conflicting observations expose both bits of differing digits, allowing prefix recombination |
| Script witness budget | `oracle_count <= 16` (1 opening per oracle per leaf) | `oracle_count * longest_prefix <= 208` |
| Finality | Same as `numeric`: `Status::Ready` proves spendability, not chain finality | Same |

## One-outcome `Claim` delivery and SHRINCSnet regtest confirmation

Using [`hdk::contract::claim::Claim`](src/contract/claim.rs), either party extracts one pre-signed named band (`VerifiedContract::claim(&label)`) and delivers a standalone `.hdkc` file with its independently pinned `Claim::sha256()`. After the oracles publish openings, the recipient runs `Claim::open(&bytes, pin, outpoint, &coin)` and `Claim::settle(&receipt)` with payer, lender, and the full archive absent.

Verified on Linux against disposable SHRINCSnet regtest (`NODESRC=$PWD/.lab/shrincsnet`, `-acceptnonstdtxn=0`, `-testactivationheight=p2mr@1`, `-testactivationheight=hashcover@1`, `-persistmempool=0`, `--portseed=3654`) via [`tools/bands_regtest.sh`](tools/bands_regtest.sh) and [`tools/bands_regtest.py`](tools/bands_regtest.py). Recorded evidence lives in `.lab/alpha3/bands/summary.csv` (32 rows: 2 profiles × 4 bands × 4 oracle subsets) and `.lab/alpha3/bands/regtest.log`.

### Multi-oracle SDK comparison (both `typed` and `hashcover`)

| Scenario | Oracle prices | `hdk::numeric` | `hdk::bands` | Result |
| --- | --- | --- | --- | --- |
| Equal prices | `35,000 / 35,000 / 35,000` | `Ready` (`1`) | `Ready` (`30001-65535`, `0+1`) | Both settle identical `repay` outputs |
| Same-band, different-prefix | `16,383 / 16,384 / 18,432` | `Unreachable` (`00` / `01000` / `010010`) | `Ready` (`00000-19999`, `0+1`) | Named bands form 2-of-3 where exact prefixes cannot |
| Economic boundary tie-break | `19,999 / 20,000`, then `24,999` | `Pending` -> `Pending`/`Ready` | `Pending` -> `Ready` (`20000-24999`, `1+2`) | Third oracle resolves genuine boundary straddle |
| True 3-way economic split | `19,999 / 20,000 / 25,000` | `Unreachable` | `Unreachable` | Genuine 3-band split still requires timeout/close |

### Recorded regtest measurements (`summary.csv`)

Every `(profile, band, subset)` row below was redeemed in an isolated recipient subprocess (`examples/bands --redeem-claim`) using only `Claim::open` + `Claim::settle` against the node-observed collateral UTXO (`gettxout`), verified byte-for-byte against `Receipt::settle(&ready)`, checked for exact output values/scripts before `txid`/`wtxid` inspection, and accepted by `bitcoind` (`testmempoolaccept`, `fee = 10,000` sats, exact `vsize == estimate_vbytes`). Each band also passed 5 standalone negative `Claim` rejections (wrong pin, wrong coin value, tampered claim byte with recomputed SHA-256, 1-of-3 receipt, wrong-band receipt), and each profile passed 2 `bitcoind` script rejections (`insufficient_1_of_3`, `tampered_preimage`) plus exact `+2 WU` Typed-vs-HashCover parity across all 16 rows.

| Profile | Band (`label`) | Archive (B) | Claim (B) | 2-of-3 vB (WU) | 3-of-3 vB (WU) | Mined subset | Mined `txid` / `wtxid` (prefix) |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| `typed` | `sell` (`00000-19999`) | 48,148 | 1,595 | 475 (1,899) | 483 (1,931) | `0+1` (`16383\|16384\|18432`) | `f02c64b48b3a` / `cdb6036bdd4a` |
| `typed` | `margin_70_30` (`20000-24999`) | 48,148 | 1,638 | 518 (2,071) | 526 (2,103) | `1+2` (`20000\|22500\|24999`) | `5d7e95703998` / `406cd8481218` |
| `typed` | `margin_30_70` (`25000-30000`) | 48,148 | 1,638 | 518 (2,071) | 526 (2,103) | `0+2` (`25000\|29999\|30000`) | `468e84d35556` / `5116621b380d` |
| `typed` | `repay` (`30001-65535`) | 48,148 | 1,627 | 483 (1,931) | 491 (1,963) | `0+1+2` (`35000\|35000\|35000`) | `c9eddf33d771` / `1c995d9c71bf` |
| `hashcover` | `sell` (`00000-19999`) | 48,169 | 1,595 | 475 (1,897) | 483 (1,929) | `0+1` (`16383\|16384\|18432`) | `9c451674c6c2` / `732afe059aef` |
| `hashcover` | `margin_70_30` (`20000-24999`) | 48,169 | 1,638 | 518 (2,069) | 526 (2,101) | `1+2` (`20000\|22500\|24999`) | `82a1adf6c0ea` / `487e06b13174` |
| `hashcover` | `margin_30_70` (`25000-30000`) | 48,169 | 1,638 | 518 (2,069) | 526 (2,101) | `0+2` (`25000\|29999\|30000`) | `4187c42358f8` / `b5eb8d820486` |
| `hashcover` | `repay` (`30001-65535`) | 48,169 | 1,627 | 483 (1,929) | 491 (1,961) | `0+1+2` (`35000\|35000\|35000`) | `6055503a20be` / `842cad2a073a` |

Each of the 8 mined settlements (`sell`, `margin_70_30`, `margin_30_70`, and `repay` on both profiles) was confirmed on chain, verified for collateral spend and exact payout UTXOs via `gettxout`, checked for post-mine exclusivity (competing band rejected with `missing-inputs`; alternate same-band oracle pair sharing `txid` rejected with `txn-already-known`), and fetched back via `getrawtransaction` to confirm byte-for-byte parity and `VerifiedContract::restore_pinned` + `VerifiedContract::identify_spend` + `Schedule::range_for_label`. One-outcome `.hdkc` claims (`1,595..=1,638 B`) are ~30× smaller than the funded bands archive (`48,148..=48,169 B`) and ~87× smaller than the paired numeric archive (`141,122..=141,163 B`).

## Reproducible verification

```sh
export CARGO_TARGET_DIR="$PWD/target"

# Run the integration test suite (including hdk-oracle CLI interop)
cargo test --offline --locked --test bands
cargo test --offline --locked --no-default-features --test bands

# Run the offline comparison, 65,536-price parity, and Claim parity example
cargo run --release --offline --locked --no-default-features --example bands

# Run the disposable SHRINCSnet regtest suite (--portseed=3654, Linux-only)
HDK_TARGET=shrincsnet NODESRC="$PWD/.lab/shrincsnet" bash tools/bands_regtest.sh --out-dir="$PWD/.lab/alpha3/bands"

# Format and lint checks
cargo fmt --all --check
cargo clippy --offline --locked --no-default-features --lib --example bands --test bands -- -D warnings
cargo clippy --offline --locked --all-features --lib --example bands --test bands -- -D warnings
```
