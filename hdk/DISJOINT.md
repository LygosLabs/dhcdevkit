# Two events on a top-up

Experimental [Hashstone and legacy SHRINCSnet regtest](REGTEST.md) only. A splice spends a parent contract and one additional coin to fund a larger successor. The successor accepts either of two named events signed by the same oracle. Each leaf checks one original opening. No second attestation is needed to use the parent decision after the splice.

For example, suppose an exit paid 100,000 sats and the additional collateral after funding fees is 20,000 sats. Both events include a single-output `released` outcome paying the same return script. Here are the resulting payouts after the unchanged exit fee.

| Decision | Parent | Successor |
| --- | --- | --- |
| Old transfer | Original recipient gets 100,000 | Original recipient gets 100,000 and return script gets 20,000 |
| Old release | Return script gets 100,000 | Return script gets 120,000 |
| New transfer | Unavailable | New event's agreed outputs total 120,000 |
| New release | Unavailable | Return script gets 120,000 |

All parent outcomes carry over. When the original recipient is the return script, the amounts merge into one output. The old and new menus may have different labels or recipients. An identical label in both events still has two independent commitments.

## Construction and review

1. Start from a fully signed, independently approved parent. Verify its archive against the stored offer ID and check its outpoint and collateral against independent chain data. Confirm that its event and openings are still suitable for inheritance.
2. Assemble `CreateOfferParams` for the new event only. Use fresh party keys and provision exit signers for the **sum** of both menu sizes. Call `contract::disjoint::top_up(params, &parent, funding)`. Supply a full funding plan with `create_dhc_splice_input(&parent)` first and the added coin second. Check ownership, fees, change, added value and all destinations independently.
3. Each recipient of a decoded offer calls `offer.bind_parent(&parent)?` before signing. This compares the signed predecessor announcement, event, ID, exact coin and inherited outputs. Binding is local and disappears on serialization. A changed offer must be checked again. Verify the entire successor against local terms and pin its ID before calling `accept_offer` or `sign_accept`. When decoding a signed archive manually, bind its offer before calling `verify_signed_contract`.
4. Retain both canonical archive frames and both complete local `contract::review::VerifyPolicy` records including party keys and independently approved offer IDs. Derive records with `VerifyPolicy::from_local_offer(&local)?.with_approved_offer_id(approved)` from independently constructed terms. Never derive expectations from a received archive. Call `contract::disjoint::restore(parent_frame, &parent_policy, successor_frame, &successor_policy)` to verify both policies, announcements, inheritance and both pairs of signature batches. Ordinary single-archive review and recovery lack the predecessor and reject the successor.
5. Back up and verify the archives before jointly authorizing the splice. Check the actual transaction, funding witnesses and chain state separately. Recovery alone cannot establish that either coin exists or remains unspent.

The ordinary offer domain and serialization remain unchanged. The successor uses `hdk/regtest/offer/disjoint/v1` followed by a zero byte and the canonical offer JSON. Its `parent` field commits the old ID, event and complete signed announcement. The successor menu uses `old/` and `new/` prefixes internally. Resolve a row with `offer.row(event_id, original_label)?` or reverse it with `offer.event_outcome(&row)?`.

Both contracts require explicit funding, the same profile, oracle and exit fee, and distinct event IDs. The parent must have one recipient per outcome. Chained inheritance, numeric or quorum events, DLC upgrades, timeouts and timestamp schedules are unsupported. The added amount must be positive and meet the return script's dust threshold.

## Settlement and limits

Use `ready.settle_event(event_id, original_label, opening)?`. A claim issued with `ready.claim(&row)?` carries the original event ID and label. Deliver its independent SHA-256 pin and check the actual funding coin. A parent claim and an inherited claim spend different coins and need separate pins, even though the same opening satisfies both.

A replacement or reorg can leave the parent spendable. The new event alone cannot settle it. If both decisions are published, either successor exit can win the race. A single decision per event does **not** prevent this. Coordinate decisions across events, account for reorgs, and never assume that checking a signature proves the timing or truth of an event.

Register the two event IDs in one [exclusive pair](../dhc-oracle/README.md#http-contract) before authorizing the splice. The example oracle enforces the pair even when a client uses the single-event route. It has no knowledge of Bitcoin confirmations or buyer eligibility. The operator still decides which event applies. Use [DHC Verify](../dhc-verify/README.md#verify-a-ladder-or-a-two-event-top-up) for independent local review of both signed archives.

The Rust wire codec and dedicated DHC Verify mode support this flow. Generic single-archive recovery, the standalone TypeScript message codec and the original peer exchange cannot bind a predecessor on their own.

## Reproduce

From the repository root, with a local node build and cached Cargo dependencies, run

```sh
NODESRC=/path/to/hashstone tests/disjoint/run.sh
HDK_TARGET=shrincsnet NODESRC=/path/to/shrincsnet tests/disjoint/run.sh
```

The harness starts a disconnected clean regtest node on port seed 3732. It mines synthetic coins, signs splices, checks claim redemption in a separate CLI process and verifies confirmed outputs under HashCover on both nodes and Typed on historical SHRINCSnet. It exercises replacement, unconfirmed children, reorgs, old-only and new-only recipients, release and deliberately conflicting openings.

To create disposable offline fixtures in a fresh directory, run

```sh
fixture_dir=$(mktemp -d)
cargo run --manifest-path hdk/Cargo.toml --locked --offline --release --example disjoint -- fixture "$fixture_dir"
```

The example writes two archives, corresponding local policies and two receipts for the same label. Its deliberate dual decision is a negative control. Never reuse this example's synthetic records as trusted inputs.
