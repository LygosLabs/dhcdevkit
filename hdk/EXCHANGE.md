# Restartable borrower and lender setup

[Exchange](src/exchange.rs) manages one participant's setup for one experimental SHRINCSnet regtest offer. It takes and returns [HDK v1 frames](WIRE.md). A DDK-style application supplies the transport, authenticated identities, independent review, durable store and signer. Each side runs its own exchange. Setup ends at the unsigned wallet PSBT.

Run the [two-peer example](examples/exchange.rs) and [integration tests](tests/exchange.rs) with the locked dependencies available locally.

```sh
export CARGO_TARGET_DIR="$PWD/target/exchange" CARGO_BUILD_JOBS=3
cargo run --locked --offline --no-default-features --example exchange
cargo test --locked --offline --no-default-features --test exchange
```

The example uses synthetic coins, simulates a restart in memory and writes, syncs and rereads two disposable archive files on a local Linux filesystem. Both reviews use the same fixture as their independent expectation. There is no network, wallet connection or broadcast. Never fund an example script.

Use the [independent review guide](REVIEW.md) to export six stages with `--export NEW_DIRECTORY` and check them with `hdk review --exchange … --pins …`. The trusted pins establish local progress. A separate policy supplies the agreed terms.

## Drive one peer

Import `hdk::exchange::{Exchange, Frame, Stage, Update}` and `hdk::contract::delivery::Role`. Create fresh per-contract exit and joint keys for each participant. Keep their private material outside the exchange. The borrower can construct an ordinary `Offer` and call `wire::encode`. Both sides start with `Exchange::observe(role, local_party, &offer_frame)`, using their **own** public keys.

| `stage()` | Next action | Evidence checked |
| --- | --- | --- |
| `Review` | Review `offer()` and call `approve(independent_id)` | Observation already checked the frame, role's public keys, terms and signed announcements. Approval compares the complete local ID. |
| `AwaitingAccept` | Lender calls `accept(\|request\| request.sign(lender_exits))`. Borrower posts `Frame::Accept`. | Approved ID, exact batch size and every lender signature, including timeout |
| `AwaitingSign` | Borrower calls `sign(\|request\| request.sign(borrower_exits))`. Lender posts `Frame::Sign`. | Rebuilt transactions, both complete batches and the actual archive size |
| `AwaitingBackups { borrower, lender }` | Each side stores `frame(Frame::Archive)?` durably and calls `acknowledge(&readback, \|request\| request.sign(&joint))`. Exchange `Frame::BackupAck(role)` in either order. | Exact local readback before issuing the request. Each flag requires a valid role-specific signature over this offer ID and this archive's full frame hash. |
| `BackedUp` | Call `funding()?` for `(&VerifiedContract, Psbt)` | Both acknowledgments are rechecked together by `VerifiedContract::funding_after_backups`. A complete funding plan is required. |

**Review before approval.** Independently authenticate all party and oracle keys. Check the event, quorum, timeout, inputs, amounts, scripts, exact ordered payouts, change and fees. Check coins and confirmations against an independent chain source. Apply local resource limits and call `offer.estimate(borrower_mode, lender_mode)?.require_fit()?` before consuming a signer. Key bytes alone cannot predict signature sizes. Decline an unacceptable proposal by dropping it. Never approve an ID copied from an incoming frame.

**Persist before delivery.** After each transition commit `snapshot()?` as described below. Use `frame(slot)?` to send or retry the exact bytes. The receiver calls `post(slot, &bytes)?` with the expected kind and, for an acknowledgment, the expected role. Both local and posted replies follow the same verification path. A new message returns `Update::Recorded`. Identical retries return `Update::Duplicate`, even at later stages. A second local call skips the signing callback once a reply exists. For acknowledgment retries the supplied readback must still match.

An out-of-order message, alternate encoding, different signature for a filled slot or invalid signature fails without replacing accepted evidence. There is no out-of-order queue. Redeliver once prerequisites are present. Posting an Offer or Archive only compares with the original or locally derived frame. An unsolicited archive cannot skip Accept or Sign. Treat conflicting valid replies as a reason to stop and investigate.

**External signers.** Inspect the callback's [reconstructed request](src/contract/external.rs) before signing. An asynchronous device can also rebuild the request itself from the approved v1 frames and return a complete signed frame. Post it using the same `post` call, even for the local role. The device must enforce its own independent review, one-use policy and archive readback. An acknowledgment asserts storage and cannot prove future retention.

## Restart and custody

`let (transcript, pins) = peer.snapshot()?;` produces two records with different trust requirements.

* Keep `Pins` in an authenticated local store protected against rollback. It contains the locally chosen role, both local public keys, optional separately approved offer ID and SHA-256 of the latest transcript. Serde support is provided for the host store. Never load these pins from a courier or derive them from the bytes being checked.
* Keep the corresponding transcript durably. One approach writes the immutable transcript under its digest, syncs it, then atomically advances the trusted record. Serialize writers per negotiation. Preserve the previous record until commit. Persist approval even when the transcript is unchanged. Protect the transcript's confidentiality, since its frames can reconstruct the full archive.
* Keep a **separate full canonical Archive** on each side. Sync the archive and its directory, reread it, then acknowledge those bytes. Retain the approved ID, independent coin data and joint keys separately. See [handoff](HANDOFF.md) and [recovery](RECOVERY.md).

Bound the read to `MAX_TRANSCRIPT_SIZE` and call `Exchange::restore(&transcript, pins)?`. Restore checks the digest, local keys and approval, revalidates the offer, replays every populated slot and reconstructs the archive. Use `stage()` and `frame(slot)` to resume. Re-encoding verified canonical messages reproduces the original bytes without a signer. This trades replay and serialization time for a single source of evidence. A stale transcript fails against current pins. Replaying an old trusted record together with its old transcript cannot be detected by the library.

**An interrupted signing operation needs special handling.** The host or device must prevent concurrent use and record that an exit batch has started before entering the signer. If signing may have begun and no complete verified reply can be recovered, retire that signer and restart negotiation with fresh keys and event. Never restore an exit seed, reuse an index or infer from an empty slot that the signer is unused. A callback error leaves the exchange unchanged and may have consumed its signer. The transcript cannot restore a live signer lost before its turn.

## Transcript v1

This local storage format adds no wire kinds. It starts with the five bytes `48 44 4b 58 01` (ASCII `HDKX`, version 1). Exactly five slots follow in fixed order.

1. Offer, required
2. Accept, requires local approval
3. Sign, requires Accept
4. Borrower BackupAck, requires Sign
5. Lender BackupAck, requires Sign

Each slot is a four-byte unsigned big-endian length followed by exactly that many bytes of one complete canonical [v1 frame](WIRE.md). Zero denotes an absent slot. Each frame is bounded by `wire::MAX_FRAME_SIZE`. The total bound is `5 + 5 * (4 + wire::MAX_FRAME_SIZE)` bytes. Unknown versions, gaps in the required sequence, role substitutions, truncation and trailing data fail. The hash covers the entire transcript including the prefix and lengths.

The transcript omits the local approval decision, local role selection, private keys, derived archive, acknowledgment flags, PSBT and locally resolved funding information. Peers with equal evidence get identical bytes regardless of acknowledgment arrival order.

## Wallet boundary

A compact offer needs `resolve_funding(independently_checked_source, approved_fee_sats)?` after Sign and again after every restore. Verify any reserve separately. Resolution leaves the offer, archive and transcript unchanged. Full plans already commit their coins and fees. Use the returned `VerifiedContract` for [existing wallet and splice checks](DESIGN.md). Apply the same backup gate to every signing route in the host, including predecessor approvals. The lower-level `VerifiedContract::create_funding_psbt` remains available outside the exchange and does not enforce this policy.

The exchange neither authenticates the courier nor establishes chain status, wallet ownership, relay policy or confirmation. It has no servicing, settlement or broadcast loop.
