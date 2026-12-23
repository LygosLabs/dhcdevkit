# DHC Dev Kit · Rust SDK

HDK is an experimental Rust library for building two-party Discreet Hash Contracts (DHCs) on [Hashstone and legacy SHRINCSnet regtest](REGTEST.md). Before funding, the parties agree on the exact transactions for each outcome and sign them with SHRINCS. An independent oracle later publishes the opening for an outcome. Anyone holding that opening and a complete archive can assemble the corresponding transaction. Its payouts are already fixed.

**Alpha 0.2.0-alpha.3 · test coins only.** The examples discard keys. Never fund their outputs. The experimental rules do not apply on Bitcoin mainnet. The crate is [MIT licensed](../LICENSE) and available from this checkout. Cargo registry publication is disabled.

The current Rust source uses a revised contract API. [Migrate a caller](MIGRATION.md) to the new names and external signing flow. Saved v1 messages and backups keep their original encoding.

## Select a target before signing

Use `Profile::HashCover` (the default) and `hdk::p2mr::Target::Hashstone` for new work. Check each proposed profile with `target.check_profile(profile)?` before constructing wallet scripts. Apply `.for_target(target)?` to the observed or restored `Exchange` before approval and to a separately verified or restored `VerifiedContract` before wallet handoff. This checks the contract and enforces the selected rules when signing or verifying funding and splices. `Target::check_inputs` checks disclosed P2MR paths against ordered prevouts. Use the full funding verifier for signature checks.

The target is local configuration. Reapply it after each restart. Untargeted readers can still verify either historical v1 profile. A P2MR address hides its script versions, so independently reconstruct every payout and change address. Hashstone reserves Typed leaves (`0xc2`) for upgrades. Never use them to protect funds there.

For the Rust command line, export `HDK_TARGET=hashstone` to require HashCover. New demo contracts and wallet keys default to HashCover. Leaving the variable unset also permits explicit legacy profiles and reading historical files. For a two-profile regtest set `HDK_TARGET=shrincsnet` with the matching [node build](REGTEST.md). DHC Verify takes its own `--target hashstone` flag.

## Which example fits?

| Goal | Start here |
| --- | --- |
| Compare terms, oracle keys, signatures and backups against local records | [Independent review](REVIEW.md) and [Rust API](src/contract/review.rs) |
| Move a funded DLC into a timestamped DHC with both parties | [Upgrade guide](UPGRADE.md) and [native API](src/contract/upgrade.rs) |
| Let either wallet withhold a classical spend while preserving DHC settlement | [Two-secret tripwire](TRIPWIRE.md) and [Hashstone example](../examples/paired-paths/README.md#two-wallet-secrets) |
| Resume Offer, Accept and Sign after a restart | [Exchange guide](EXCHANGE.md) and [two-peer example](examples/exchange.rs) |
| Recover from an offline bundle or unordered fragments | [Recovery guide](RECOVERY.md) and [example](examples/recovery.rs) |
| Give a third party one precommitted exit | [Recipient claims](CLAIMS.md) |
| Quote short and restored signatures before funding | [Wallet and joint signing](FIRST-USE.md) |
| Compare exact prices with named oracle ranges | [Price bands](BANDS.md) and [numeric sweep](PRICE-SWEEP.md) |
| Restore and settle a contract from an archive | [Basic Rust example](examples/basic.rs) |
| Run borrower, lender, wallet and oracle as independent local processes | [Message exchange and recovery](HANDOFF.md) |
| Top up, withdraw, change lender or agree on a final payout | [Contract design](DESIGN.md) and [node scenarios](REGTEST.md) |
| Collect asynchronous oracle votes and resume after restart | [Quorum example](examples/quorum.rs) and [collection API](src/contract/collector.rs) |
| Plan signed transaction sizes and sponsor fees | [Measurements](MEASUREMENTS.md) and [fee sponsorship](FEES.md) |
| Check active and pending oracle events across branches | [Tracker](TRACKER.md) and [observer example](examples/watch.rs) |
| Recover a spend with an unfamiliar witness or a missing successor archive | [Spend observations](TRACKER.md#record-a-spend-before-interpreting-it) |

## Try the library

Use a current stable Rust toolchain. A first build needs access to Cargo dependencies. These examples run without a node.

```sh
cargo run --locked --no-default-features --example basic
cargo run --locked --no-default-features --example splice
cargo run --locked --no-default-features --example splice -- --hashcover --enum
```

The [basic example](examples/basic.rs) builds a two-outcome contract, archives it, drops the live contract and reconstructs a payment. The [splice example](examples/splice.rs) adds collateral, returns wallet change, withdraws part of the collateral and settles with two out of three oracle votes. Its default price schedule covers 65,536 prices using 12 pre-signed exits.

For another Rust project, point Cargo at this unpacked directory. Adjust the path to match its location.

```toml
[dependencies]
hdk = { package = "discreet-hash-contracts", path = "../hdk", default-features = false }
```

The import is `hdk`. The Cargo name `hdk` already belongs to [Holochain](https://crates.io/crates/hdk). The SDK re-exports its Bitcoin types as `hdk::bitcoin`. Applications can disable default features to omit the CLI and historical P-521 replay code. The `replay` feature enables the fixture reader. The default `cli` feature adds the offline command and includes replay. The optional `first-use` feature enables generation of short wallet and joint signatures. Verification and stateless recovery do not require that feature.

Release builds are recommended for signing. Cargo uses the root project's profiles, so a consuming workspace does not inherit HDK's development optimizations. For debug builds you can add the following at your workspace root.

```toml
[profile.dev.package."*"]
opt-level = 2
```

## Recover an exit

This example uses a canonical HDK archive, the transaction that created the collateral, and the published oracle receipt. A real application obtains the expected outpoint and coin from an independent source, checks confirmation and unspent status, and verifies the payout against local policy.

```rust
use hdk::{
    bitcoin::{OutPoint, Transaction, TxOut},
    contract::{VerifiedContract, events::Receipt},
};

fn recover(
    backup: &[u8],
    approved_id: [u8; 32],
    expected: OutPoint,
    coin: &TxOut,
    receipt: &Receipt,
) -> Result<Transaction, Box<dyn std::error::Error + Send + Sync>> {
    let ready = VerifiedContract::restore_pinned(backup, approved_id, expected, coin)?;
    Ok(receipt.settle(&ready)?)
}
```

The ID must come from the approved terms in your application. Reading it from the backup would only demonstrate internal consistency. `VerifiedContract::restore_pinned` requires a canonical frame. `VerifiedContract::restore` also accepts the local JSON format and uses the expected outpoint and coin as its independent checks. Errors can be inspected using `error.is::<hdk::contract::CoinMismatch>()` or `error.downcast_ref::<hdk::wire::Error>()`.

Run the recovery in a fresh process. The CLI reads local files and never broadcasts.

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo build --release --locked
HDK="$PWD/target/release/hdk"
work=$(mktemp -d)
loan="$work/loan"
cargo run --locked --example splice -- --hashcover --save "$loan"
"$HDK" verify "$loan/archive.hdk" "$loan/funding.hex" --approved "$loan/approved.id"
"$HDK" settle "$loan/archive.hdk" "$loan/funding.hex" "$loan/receipt.json" --approved "$loan/approved.id" > "$work/recovered.hex"
test "$(cat "$work/recovered.hex")" = "$(cat "$loan/exit.hex")" && echo "Identical settlement"
```

The examples write all inputs together to make them reproducible. In a real integration the ID and observed collateral must come from independent records. Use `--approved` for canonical archive operations and `--successor-approved` for a second archive supplied to `identify`. Without a pin, `verify`, `identify` and `settle` support local fixtures and use only the supplied coin to anchor the agreement. See [claims](CLAIMS.md) for a recipient who needs one payment and [recovery](RECOVERY.md) for a full party backup.

## Design a contract

1. Agree on a unique event, independently trusted attester keys, exact payouts and a fee. Use [oracle](src/oracle.rs) for named outcomes or [numeric](src/numeric.rs) for integer measurements.
2. Each role generates an exit signer for one exact batch and a separate joint key for future updates. Exchange the public keys first.
3. Call [contract::create_offer](src/contract/create.rs) with [CreateOfferParams](src/contract/types.rs). Use `policy: None` for one named-event oracle or supply the quorum or numeric policy. Attach a [Funding](src/contract/funding.rs) plan with `Offer::with_funding` for PSBT signing. Each party independently reviews the complete offer and pins its ID. Call `Offer::estimate` then `Estimate::require_fit` for both planned signing modes before signing.
4. Exchange the offer, acceptance and signature messages. The [external signer API](src/contract/external.rs) reconstructs every transaction before signing. [An integration test](tests/external.rs) shows both roles and a custom signer. The [wire specification](WIRE.md) includes a Python implementation.
5. Each party calls `verify_signed_contract`, writes the canonical archive durably, reads it back, and signs a `BackupAck`. See the [handoff guide](HANDOFF.md). The acknowledgment is a signed assertion of storage. Keep your own verified backup.
6. Call [external::finalize_request](src/contract/finalize.rs) with the verified contract and both acknowledgments. Give the wallet a copy of the returned PSBT. Sign only the reviewed inputs and transaction. Use [the funding helpers](DESIGN.md) to estimate weight, check partial splice approvals and combine separate PSBTs with `VerifiedContract::combine_funding_psbt`. Call `external::complete_finalize` to verify each wallet and splice input before submission.
7. Register the contract with the [tracker](TRACKER.md) before scanning its funding block. Supply connected blocks, mempool events and rollbacks. Save a snapshot separately from the signed archive.
8. Settle from an opening, a quorum, a numeric observation or an agreed height or timestamp refund. For multiple asynchronous responses, `VerifiedContract::collector` retains conflicts and supports snapshot replay.
9. For a splice, complete the successor through step 5 before either current party signs the old input. For a final split by mutual consent use `VerifiedContract::cooperative_close`. Verify against the agreed outputs and fee. A txid alone does not distinguish identical payouts authorized by different paths.

## More experiments

With the same shell variables from the recovery example, each demo below creates a different loan directory.

```sh
"$HDK" replay
python3 -B tools/participants.py target/release --check-restarts
"$HDK" demo "$work/auction" --profile hashcover --lots --outcome liquidate-07-85
"$HDK" quote "$work/auction/offer.hdk" --borrower stateful --lender stateful
"$HDK" identify "$work/auction/archive.hdk" "$work/auction/funding.hex" "$work/auction/exit.hex" --approved "$work/auction/approved.id"
"$HDK" demo "$work/roll" --profile hashcover --mode mixed --rollover --outcome liquidate-02
"$HDK" demo "$work/reserve" --profile hashcover --top-up --outcome repay
"$HDK" demo "$work/stateless" --mode stateless --outcome cancel
"$HDK" demo "$work/timeout" --outcome timeout --height 500
```

The 52-exit demo offers five amounts per recipient, ten recipient scripts, repayment and cancellation. The smaller menu includes a height-locked refund. The fixed top-up needs a previously identified reserve coin and previously signed successor. For fresh wallet inputs use a cooperative splice. Add `--workers 8` to a demo to bound parallel exit signing. The default uses one worker.

The Rust release is usable by itself. Optional companion packages are `hdk-js` for independent TypeScript framing, structural checks and oracle openings, and `hdk-wasm` for actual Rust signature verification and settlement. They are local research packages. The TypeScript codec alone cannot verify SHRINCS signatures.

## Verify and extend

- [Design, trust assumptions and differences from DDK](DESIGN.md)
- [Wire format, test vectors and Python codec](WIRE.md)
- [Standalone synthetic oracle](ORACLE.md)
- [External signing test with independent keys](tests/remote.rs)
- [Regtest instructions and recorded results](REGTEST.md)
- [Rust tests](evidence/rust-tests.log) and [offline historical replay](evidence/replay.txt)

Run `bash tools/check.sh` for formatting, Clippy, tests, documentation and packaging. The interoperability tests use Python 3. The optional node experiment requires the separate pinned Bitcoin checkout. The package contains neither the node nor any application dependency.
