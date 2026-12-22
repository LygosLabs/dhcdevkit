# Fee sponsorship for precommitted HDK exits

Pre-signed HDK settlement transactions commit to every input, output, locktime and baseline fee with explicit `SIGHASH_ALL`. Once counterparties archive and fund a contract, an exit transaction cannot be edited or directly RBF-replaced without re-signing or executing a cooperative splice.

[`hdk::contract::fees`](src/contract/fees.rs) implements independent CPFP fee sponsorship without modifying the existing HDK contract model or canonical v1 wire format:

1. **Agreed anchor output at offer time.** Parties append an agreed anchor output to each outcome and optional timeout using `with_anchor` (typically `standard_anchor_output()`, a 240-sat Pay-to-Anchor output, or a keyed native witness anchor). `with_anchor` adds the anchor value to `Terms::locked_sats`, preserving every beneficiary output and satoshi amount unchanged.
2. **Untouched parent exit and signed batch.** At settlement time, the parent exit is reconstructed from the existing archive and oracle receipt (or timeout) with its original signatures and pre-witness txid intact.
3. **Separate sponsor wallet coin.** Any independent sponsor (with or without the contract archive) contributes one or more confirmed native witness coins (`P2MR` two-leaf payout under `Typed` or `HashCover`, `P2TR` key-path, or `P2WPKH`) and builds a BIP174 v0 CPFP child spending the parent's anchor output at input 0.
4. **Exact integer package accounting.** Package fees use integer `sat/kvB` arithmetic matching Bitcoin Core's `CFeeRate` and `m_subpackage.m_total_vsize`:

   `exact_target_fee_sats = ceil((parent_vsize + child_vsize) * target_sat_per_kvb / 1000)`

   where `parent_vsize = ceil(parent_weight / 4)` and `child_vsize = ceil(child_weight / 4)` are measured from actual signed/templated transaction witnesses, never floating-point estimates and never naive summed-weight division.

## Public Rust API

| Item | Purpose |
| --- | --- |
| `anchor_script`, `anchor_output`, `standard_anchor_output`, `find_anchor_vout`, `with_anchor` | Construct and locate Pay-to-Anchor (`OP_1 <0x4e73>`) or keyed anchor outputs while preserving beneficiary payouts and the HDK v1 wire format. |
| `dust_threshold_sats`, `FeeRate` | Exact integer dust threshold (`GetDustThreshold`) and `sat/kvB` fee ceiling / cross-multiplication checks. |
| `WitnessKind`, `SponsorInput`, `ChangePolicy` | Declare and validate native witness input types (`P2A`, `P2wpkh`, `P2trKeyPath`, `P2mrTyped`, `P2mrHashCover`) and explicit change handling (`RequireChange` vs `DropDustToFee`). |
| `ParentExit::from_ready`, `ParentExit::from_ready_at`, `ParentExit::from_transaction` | Validate a signed parent exit (with full archive/signature/oracle checks when `VerifiedContract` is held, or standalone against chain-verified prevouts for a third-party sponsor). |
| `SponsorPlan::new`, `SponsorPlan::with_exact_package_fee`, `create_psbt`, `sign_payout_input`, `finalize` | Plan, sign and verify a CPFP child without mutating its pre-witness txid; enforces weight limits and finalized package feerates. |
| `sponsor_with_signer`, `SponsoredPackage`, `verify_package` | End-to-end callback signing (with low-S P2WPKH DER convergence) and standalone verification of `[parent, child]` packages. |

See [the integration tests](tests/fees.rs) and [the sponsor example](examples/sponsor.rs) for complete workflows covering both `Profile::Typed` and `Profile::HashCover`.

## Independent verification commands

All commands below use offline Cargo, local `target`, and test coins only (no network access or real funds).

### Offline Rust library, tests and example

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo clippy --locked --offline --lib --test fees --example sponsor --all-features -- -D warnings
cargo clippy --locked --offline --lib --test fees --example sponsor --no-default-features -- -D warnings
cargo test --locked --offline --all-features --test fees
cargo test --locked --offline --no-default-features --test fees
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked --offline --all-features
cargo run --locked --offline --no-default-features --example sponsor
```

### Isolated SHRINCSnet regtest experiment

Requires the pinned SHRINCSnet `52785a9` checkout with a built `bitcoind` under `.lab/shrincsnet` (or another checkout path passed via `NODESRC`). The runner launches a disposable local regtest datadir on `--portseed=3901`, activates P2MR and HashCover at height 1, enforces `-acceptnonstdtxn=0`, and sets `-minrelaytxfee=0.00005123` (`5,123 sat/kvB`, a fractional `sat/vB` rate that directly tests exact ceiling division).

```sh
export CARGO_TARGET_DIR="$PWD/target"
HDK_TARGET=shrincsnet NODESRC="$PWD/.lab/shrincsnet" bash tools/sponsor_regtest.sh
```

`tools/sponsor_regtest.sh` defaults `NODESRC` to `.lab/hashstone` or `.lab/shrincsnet` according to the selected [target](REGTEST.md) and passes `--portseed=3901` explicitly so it runs independently of `tools/regtest.sh`.

## Recorded regtest evidence

Verified against local SHRINCSnet `52785a9` (`Bitcoin Core v32.1.0`, regtest, `-acceptnonstdtxn=0`, `-minrelaytxfee=0.00005123`, `--portseed=3901`). Every scenario restored the contract from its canonical HDK v1 wire archive, confirmed that pre-witness and post-witness txids matched for both parent and child, verified `getmempoolentry` sizes and fees against `PackageMetrics`, mined both transactions in a single block, confirmed every beneficiary payout amount unchanged via `gettxout`, and confirmed the anchor output spent.

| Scenario | Profile | Anchor | Sponsor coin | Target (sat/kvB) | Parent vB (WU) | Parent fee | Child vB (WU) | Child fee | Pkg vB | Pkg fee (excess) |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `typed-p2mr-0fee` | Typed | 240 sat P2A | P2MR Typed | 5,123 | 503 (2,010) | 0 | 1,603 (6,411) | 10,790 | 2,106 | 10,790 (0) |
| `hashcover-p2mr-0fee` | HashCover | 240 sat P2A | P2MR HashCover | 5,123 | 502 (2,008) | 0 | 1,603 (6,410) | 10,784 | 2,105 | 10,784 (0) |
| `typed-p2tr-lowfee` | Typed | 240 sat P2A | P2TR | 5,123 | 503 (2,010) | 500 | 153 (610) | 2,861 | 656 | 3,361 (0) |
| `hashcover-p2wpkh-ephemeral` | HashCover | 1 sat P2A | P2WPKH | 5,123 | 502 (2,008) | 0 | 151 (602–603) | 3,346 | 653 | 3,346 (0) |
| `typed-mempool-cpfp-rbf` (initial) | Typed | 240 sat P2A | P2TR | 15,000 | 503 (2,010) | 3,000 | 153 (610) | 6,840 | 656 | 9,840 (0) |
| `typed-mempool-cpfp-rbf` (bumped) | Typed | 240 sat P2A | P2TR | 30,000 | 503 (2,010) | 3,000 | 153 (610) | 16,680 | 656 | 19,680 (0) |
| `hashcover-keyed-timeout` | HashCover | 330 sat P2MR | P2MR HashCover | 5,123 | 482 (1,925) | 0 | 3,069 (12,276) | 18,192 | 3,551 | 18,192 (0) |
| `typed-stateless-p2tr-sweep` | Typed | 240 sat P2A | P2TR (`OP_RETURN`) | 5,123 | 3,109 (12,436) | 0 | 121 (482) | 16,548 | 3,230 | 16,548 (0) |

### Observed node rejections and exact boundaries

- **Exact 1-satoshi fee boundary:** Across `typed-p2mr-0fee` (`10,789` vs `10,790`), `hashcover-p2mr-0fee` (`10,783` vs `10,784`), `typed-p2tr-lowfee` (`3,360` vs `3,361`), `hashcover-p2wpkh-ephemeral` (`3,345` vs `3,346`), and `hashcover-keyed-timeout` (`18,191` vs `18,192`), submitting `[parent, child]` 1 satoshi short of `exact_target_fee_sats` was rejected by `submitpackage` with `min relay fee not met`, while the exact integer fee was accepted and mined.
- **Vsize summation vs weight summation:** In `typed-p2tr-lowfee`, `parent_weight + child_weight = 2,010 + 610 = 2,620 WU` (`655 vB` if divided after summing), whereas Bitcoin Core sums individually rounded vsizes (`503 + 153 = 656 vB`). `bitcoind` reported `ancestorsize = 656`, rejected `3,360` sats, and required the exact `ceil(656 * 5123 / 1000) = 3,361` sats.
- **Profile witness size difference:** `typed-p2mr-0fee` and `hashcover-p2mr-0fee` confirmed the exact 1-WU child difference (`6,411 WU` vs `6,410 WU`) caused by Typed's 51-byte leaf script (`[49, 1, <48>, 0xac]`) versus HashCover's 50-byte leaf script (`[48, <48>, 0xd2]`).
- **Missing, wrong and misordered parents:** Submitting `child` alone was rejected with `missing-inputs`; submitting `[wrong_parent, child]` (another valid pre-signed exit from the same contract) and `[child, parent]` (reversed order) were both rejected by `submitpackage` (`package topology disallowed` / `not child-with-parents`).
- **Standalone vs package evaluation:** Parents below `-minrelaytxfee` were rejected alone by `testmempoolaccept([parent])` (`min relay fee not met`) and also rejected by `testmempoolaccept([parent, child])` (which validates individual feerates in Bitcoin Core v32), then accepted atomically by `submitpackage([parent, child])`.
- **Ephemeral dust rule:** A 0-fee parent with a 1-sat P2A anchor (`hashcover-p2wpkh-ephemeral`) succeeded via `submitpackage`, whereas a 1-sat P2A parent with a 500-sat parent fee (`invalid-dust-nonzero`) was rejected by both `ParentExit::from_ready` and `bitcoind` (`dust`).
- **Child RBF without touching the parent:** In `typed-mempool-cpfp-rbf`, the 3,000-sat parent entered the mempool alone, was fee-bumped to 15 sat/vB via `submitpackage` (deduplicating the parent), and was bumped again to 30 sat/vB by replacing only the child (`sendrawtransaction`); the parent txid, signatures and beneficiary outputs remained unchanged.
- **Timelocked parent maturity:** In `hashcover-keyed-timeout`, submitting `[timeout_parent, child]` before the lock height was rejected (`non-final`); after reaching maturity, the same package was accepted and mined.

## Honest constraints and limitations

1. **No direct RBF of pre-signed exits:** Pre-signed exits commit to all inputs, outputs and fees with `SIGHASH_ALL`. Only the sponsor's CPFP child can be replaced via RBF (or both parties can cooperatively splice before settlement).
2. **Version-2 transactions have no TRUC (BIP 431) pinning protection:** Existing HDK exit transactions use `version = 2`, and this module does not change the contract format. An anyone-can-spend P2A anchor on a version-2 parent therefore does not get TRUC's 1P1C pinning restrictions: if an unconfirmed parent becomes visible before the sponsor's child confirms, a third party could attach a competing/large spend of the P2A output (up to cluster/descendant limits), raising child-RBF costs. Using a **keyed anchor** (such as an agreed HDK two-leaf P2MR output, demonstrated in `hashcover-keyed-timeout`) prevents third-party anchor spends at the cost of agreeing on the sponsor key at setup time and paying extra witness weight (~3,069 vB for a two-P2MR-input child vs ~1,603 vB for P2A + P2MR). Even with a keyed anchor, unconfirmed spends of beneficiary outputs remain subject to standard v2 cluster/descendant policy.
3. **No zero-satoshi anchor outputs in HDK:** `Terms::validate` rejects zero-value outputs. Use a non-dust P2A anchor (`240` sats at `3,000 sat/kvB`) whenever the parent exit may carry a non-zero baseline fee or be broadcast standalone. Sub-dust P2A anchors (`1..239` sats, minimum `1` sat) are only standard when `exit_fee_sats == 0` and the anchor is spent in the same package.
4. **Local `submitpackage` does not guarantee network-wide P2P relay:** A zero-fee or below-`minrelaytxfee` parent depends on peers supporting 1p1c package relay and matching mempool policies. Contracts that require standard single-transaction relay fallback should include a non-zero baseline `exit_fee_sats` alongside a non-dust anchor.
5. **Individual `maxfeerate` safeguard in `submitpackage`:** Bitcoin Core checks `maxfeerate` (default `0.10 BTC/kvB` = `100,000 sat/vB`) against each transaction individually rather than the combined package. A small child (e.g., 121–153 vB) paying fees for a large stateless parent (3,109 vB) carries a much higher individual child feerate (~21–27x the package feerate) and can trip a caller's `maxfeerate` guard at extreme target feerates.
6. **P2WPKH DER length variance and RFC 6979 oscillation:** `P2A`, `P2trKeyPath`, `P2mrTyped` and `P2mrHashCover` have fixed deterministic witness lengths and always achieve `excess_fee_sats == 0` on the first pass (under `RequireChange`). P2WPKH low-S DER signatures vary between 71 and 72 bytes (occasionally shorter), as observed across regtest runs (`602` vs `603` WU). `SponsorPlan` plans conservatively at the 72-byte low-S maximum so it never underpays; `sponsor_with_signer` attempts one exact-size re-plan if the witness drops `child_vsize`, falling back safely to the first verified signature if RFC 6979 oscillates back to 72 bytes (at most 1 vB of extra fee per P2WPKH input).
7. **Post-quantum vs child size trade-off:** Pairing a P2A anchor with an HDK P2MR sponsor coin keeps the entire exit and CPFP package free of elliptic-curve signatures, at ~1,603 vB per child (~3,069 vB with a keyed P2MR anchor). Using a `P2TR` or `P2WPKH` sponsor coin reduces the child to 121–153 vB while retaining elliptic-curve assumptions on the sponsor's wallet coin only.
8. **Change dust boundary:** Bitcoin forbids zero-output transactions and standard policy forbids dust outputs on fee-paying transactions. `ChangePolicy::RequireChange` fails closed when leftover sponsor funds fall below the change script's dust threshold (294 sats P2WPKH, 330 sats P2TR/P2MR); `ChangePolicy::DropDustToFee` explicitly sweeps through a 0-sat empty `OP_RETURN` output, absorbing any sub-dust remainder into the child fee.
