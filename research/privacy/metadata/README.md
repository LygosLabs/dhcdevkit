# DHC Metadata Privacy Research Prototype

Self-contained offline research prototype and technical report evaluating practical DHC metadata privacy improvements with **no additional trust, no lattice cryptography, and no consensus changes**.

## Layout

- [`REPORT.md`](REPORT.md): Rigorous findings, quantified observer linkability matrix, measured size/weight/latency tables, irreducible leaks, and binding/reopening/v1-migration constraints.
- [`src/fixtures.rs`](src/fixtures.rs): Read-only loaders for shared public HDK fixtures (`../../../hdk/fixtures/{wire-archive,wire-receipt,mined-transactions}.json`) plus deterministic synthetic loan menus (`wire_13_typed`, `lots_52_typed`, `lots_52_hashcover`, `bands_2of3_typed`).
- [`src/schemes.rs`](src/schemes.rs): Real SHRINCS 0.2 + BIP-360 P2MR + BIP-342 implementations of `M0` (v1 baseline), `M1` (v1-compatible independent full-tree index shuffling), `M2` (v2 per-leaf salted tags, tagless joint leaf, secret tree permutation / padding / hot-joint, `ClaimV2`), and `M3` (v2 per-leaf depth-1 keys, all-tagless leaves, unspendable `OP_RETURN` offer commitment leaf).
- [`src/observers.rs`](src/observers.rs): Five adversarial observer models (`Passive`, `offer_id`-only, `Announcement`-bulletin with 15 decoys, `Claim`-holder, and `Full-Offer`).
- [`tests/metadata_privacy.rs`](tests/metadata_privacy.rs): Offline integration test suite proving baseline fixture leaks, `M1` upstream HDK v1 compatibility, `M2`/`M3` mitigations, fail-closed v1/v2 version isolation, and tamper rejection.
- [`results/summary.json`](results/summary.json): Reproducible machine-readable measurement output.

## Reproducing Offline

Run all commands from this directory (`research/privacy/metadata/`) with local Cargo cache only. Upstream `../../../hdk` is read-only and never modified.

```sh
export CARGO_TARGET_DIR="$PWD/target"
export CARGO_BUILD_JOBS=3

# 1. Lint check (zero warnings)
cargo clippy --offline --all-targets -- -D warnings

# 2. Run offline integration test suite (verifies real shared fixtures, M0..M3,
#    unmodified upstream HDK v1 compatibility of M1, fail-closed v2 isolation & binding)
cargo test --offline --release -- --nocapture

# 3. Regenerate machine-readable measurements in results/summary.json
cargo run --offline --release -- --out results/summary.json
```
