# Migrating the Rust contract API

**Rust callers need a source update.** Existing HDK v1 Offer, Accept, Sign, Archive and BackupAck frames retain their encoding and IDs. Keep the original approval, signed messages, backups and recovery files. Regenerating a signature with an already consumed stateful signer is unsafe.

The new optional `Offer::parent` field defaults to absent on the wire. Set `parent: None` in ordinary Rust struct literals, or use `create_offer`. For a [two-event top-up](DISJOINT.md), use `disjoint::top_up` and bind the approved predecessor again after decoding. Use the dedicated two-archive verifier for recovery.

## Renamed operations

| Previous Rust call or type | Current equivalent |
| --- | --- |
| `contract::Party` | `contract::PartyKeys` holds the public exit and joint keys. Use `contract::delivery::Role` to name the borrower or lender. |
| `contract::create_offer(terms, borrower, lender, announcement)` | Pass one `contract::CreateOfferParams` with `policy: None`. |
| `contract::events::create_offer(..., policy)` | Use the same constructor with `policy: Some(policy)` for quorum or numeric offers. Keep the original oracle ordering. |
| `contract::finalize_sign(archive, approved)` | `contract::verify_signed_contract(archive, approved)` checks the pinned proposal and the two exit batches. |
| `contract::Ready` | `contract::VerifiedContract`. Its `funding()` still returns an unsigned transaction. The separate vote collector still uses `Status::Ready`. |
| `funding_after_backups` then `finalize_funding` | These methods remain available. Use `external::finalize_request` and `external::complete_finalize` for an external wallet. |

The [contract module](src/contract.rs) re-exports the public operations. Import from `hdk::contract` and its public submodules. The implementation files for [creation](src/contract/create.rs), [reconstruction](src/contract/context.rs), [verification](src/contract/verify.rs) and [funding finalization](src/contract/finalize.rs) are private.

## Before signing

Use `terms.funding_requirements(fee_sats, &extra_outputs)?` to get the input target. It includes the collateral, the absolute funding fee and any already promised extra outputs. The collateral already includes the exit fee. Call `target.change(available)?` to calculate remaining change. Recheck the fee and dust constraints after selecting outputs.

```rust
use hdk::contract::{self, CreateOfferParams};

let offer = contract::create_offer(CreateOfferParams {
    terms,
    borrower,
    lender,
    announcement,
    policy: None,
})?.with_funding(funding)?;
```

Each participant [checks its own reference](REVIEW.md) and saves the approved ID after reviewing the complete offer. Accept and Sign cover the agreed exits. Store each completed reply before sending it. On retry, replay the saved bytes. The [exchange example](examples/exchange.rs) shows the restart boundary.

## Wallet handoff

Each party verifies the signed archive, saves it durably, reads it back, and signs its own archive acknowledgment. Acknowledgments attest to a readback. The application remains responsible for storage durability.

```rust
use hdk::contract::{external, verify_signed_contract};

let verified = verify_signed_contract(archive, approved)?;
let request = external::finalize_request(&verified, &borrower_ack, &lender_ack)?;
let signed_psbt = wallet_sign(request.funding().clone())?;
let funding_tx = external::complete_finalize(request, &signed_psbt, &[])?;
```

Here `wallet_sign` is the application's wallet callback. For a splice supply every verified predecessor once in the final argument. For a compact offer, call `resolve_funding` with the independently checked source coin and funding fee before requesting the PSBT, including after a restore. A restart can rebuild the request from the approved contract and the acknowledgments.

The low-level PSBT methods permit constructing and checking transactions without the two acknowledgments. Use the checked handoff on every signing route. The application must check the chain, fee policy and wallet ownership before signing and decide when to broadcast.

## Error handling

Creation, exit signing, contract verification, funding finalization and receipt settlement now expose [`ContractError`](src/contract/error.rs). Match the non-exhaustive enum with a wildcard for other cases. `InsufficientFunds { required, available }` carries two Bitcoin `Amount` values. `InvalidBackup` identifies a failed handoff, `PsbtMismatch` identifies a changed template and `InvalidFundingWitness` identifies missing or invalid signatures.

Callers returning `anyhow::Result` can use `?` at the boundary. For a callback that returns `anyhow::Result`, use `|request| Ok(request.sign(signer)?)`. Wire decoding and archive recovery retain their existing error interfaces, including `wire::Error` and `CoinMismatch` downcasts.

## Check the migration

Run these from the crate with the dependencies cached.

```sh
cargo test --offline --locked --no-default-features --test external --test wire --test exchange
cargo run --offline --locked --no-default-features --example exchange
```

The [external signer tests](tests/external.rs) exercise exact funding targets, one-satoshi shortfalls, wrong approvals, duplicate acknowledgments, modified PSBTs and signed transaction equality after restart.
