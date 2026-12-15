# HDK v1 offline recovery bundle

`hdk::recovery` defines a versioned, wallet-independent recovery container and bounded fragment transport on top of [`VerifiedContract::restore_pinned`](src/contract/verify.rs) and the [canonical HDK v1 wire format](WIRE.md). It targets **experimental SHRINCSnet regtest only** and has no mainnet support.

An offline desktop or mobile consumer who has lost all local wallet state and signing keys can recover and settle an HDK contract using only:

1. A v1 recovery bundle (file, stream, or reassembled binary fragments).
2. An independently recorded approved offer ID (`Offer::id()`).
3. An independently obtained chain coin (`OutPoint` and `TxOut`, or confirmed funding transaction) from a trusted node or chain view.
4. A public [`Receipt`](src/contract/events.rs) for the event (`Event`, `Quorum`, `Numeric`, or `Timeout`).

No signing keys, wallet seeds, or external services are required to open or settle a bundle.

## What a bundle stores

Each v1 `RecoveryBundle` preserves four things in a single deterministic, bounded binary format:

* **Network marker**: `0x01` for experimental SHRINCSnet regtest (`Network::ExperimentalRegtest`), matching the HDK v1 wire network byte.
* **Pinned offer ID**: the 32-byte `Offer::id()` digest in SHA-256 output order.
* **Raw canonical archive frame**: the exact HDK v1 wire kind-4 (`Archive`) frame, including its 42-byte header. Its SHA-256 matches `BackupAck::archive_sha256` directly.
* **Exact funding transaction**: the canonical Bitcoin consensus serialization of the contract's funding transaction (preserving any input witnesses). Non-witness fields must match `VerifiedContract::funding()` identically.

## Binary format: Bundle v1 (`HDKR`)

All integer fields are unsigned big-endian. Maximum total size is `MAX_BUNDLE_SIZE` = `5,242,958` bytes (`46` header + `4,194,304` max wire frame + `1,048,576` max funding tx + `32` checksum trailer). Minimum structurally valid size is `MIN_BUNDLE_SIZE` = `130` bytes.

| Offset | Size | Field | Meaning |
| --- | ---: | --- | --- |
| 0 | 4 | `magic` | ASCII `HDKR`, hex `48 44 4b 52` |
| 4 | 1 | `version` | Format version `01` (`BUNDLE_VERSION`) |
| 5 | 1 | `network` | Network marker `01` (`Network::ExperimentalRegtest`) |
| 6 | 32 | `pinned_id` | Raw 32-byte offer ID |
| 38 | 4 | `archive_len` | Byte length of `archive_frame` (`42..=4,194,304`) |
| 42 | 4 | `funding_len` | Byte length of `funding_tx` (`10..=1,048,576`) |
| 46 | `archive_len` | `archive_frame` | Exact raw canonical HDK v1 kind-4 `Archive` frame |
| `46 + archive_len` | `funding_len` | `funding_tx` | Canonical Bitcoin consensus serialization of the funding transaction |
| `46 + archive_len + funding_len` | 32 | `checksum` | `SHA-256(bytes[0 .. 46 + archive_len + funding_len])` |

Canonical encoding rules:

* `archive_frame` must decode via `wire::decode::<Archive>(archive_frame, pinned_id)` as a canonical v1 kind-4 frame with matching internal offer, accept, and sign IDs.
* `funding_tx` must have at least one input and one output, deserialize with no trailing bytes, and re-serialize identically under `bitcoin::consensus::encode::serialize` (rejecting noncanonical witness flags or varints).
* Stream readers (`RecoveryBundle::read`) validate the 46-byte header and declared lengths before allocating payload buffers, and leave subsequent bytes unread. Slice decoders (`RecoveryBundle::decode`) reject any trailing bytes.
* `RecoveryBundle::sha256()` computes `SHA-256` over the **entire** encoded bundle (including the 32-byte trailer), matching standard `sha256sum` output on a saved file.

## Binary format: Fragment v1 (`HDKF`)

For piecemeal backup delivery (such as QR sequences, NFC tags, BLE messages, or chunked files), `RecoveryBundle::fragment(max_chunk_bytes)` splits the exact encoded bundle bytes into self-describing, reorderable binary frames.

Bounds:

* `MIN_FRAGMENT_PAYLOAD` = `64` bytes
* `MAX_FRAGMENT_PAYLOAD` = `65,535` bytes (`u16::MAX`)
* `MAX_FRAGMENT_COUNT` = `4,096` fragments
* `MAX_FRAGMENT_FRAME_SIZE` = `65,649` bytes (`82` header + `65,535` max payload + `32` trailer)

| Offset | Size | Field | Meaning |
| --- | ---: | --- | --- |
| 0 | 4 | `magic` | ASCII `HDKF`, hex `48 44 4b 46` |
| 4 | 1 | `version` | Format version `01` (`FRAGMENT_VERSION`) |
| 5 | 1 | `network` | Network marker `01` (`Network::ExperimentalRegtest`) |
| 6 | 32 | `pinned_id` | Raw 32-byte offer ID of the fragmented bundle |
| 38 | 32 | `bundle_sha256` | `SHA-256` of the complete encoded bundle bytes |
| 70 | 4 | `total_bytes` | Complete encoded bundle length (`MIN_BUNDLE_SIZE..=MAX_BUNDLE_SIZE`) |
| 74 | 2 | `index` | Zero-based fragment index (`0..count`) |
| 76 | 2 | `count` | Total fragment count (`1..=MAX_FRAGMENT_COUNT`, must equal `ceil(total_bytes / chunk_size)`) |
| 78 | 2 | `chunk_size` | Nominal payload bytes for non-final fragments (`64..=65,535`) |
| 80 | 2 | `payload_len` | Exact payload bytes in this frame |
| 82 | `payload_len` | `payload` | Slice `bundle[index * chunk_size .. index * chunk_size + payload_len]` |
| `82 + payload_len` | 32 | `checksum` | `SHA-256(bytes[0 .. 82 + payload_len])` |

Geometry and reassembly rules:

* Every non-final fragment (`index + 1 < count`) must have `payload_len == chunk_size`. The final fragment must have `payload_len == total_bytes - index * chunk_size` (non-zero).
* `Reassembler` accepts fragments in any order and allocates fragment payloads incrementally.
* Identical duplicate deliveries return `Ok(FragmentProgress { accepted: false, .. })` without mutating state.
* Reusing an already received `index` with different payload bytes fails with `Error::ConflictingFragment` without mutating state.
* Mixing fragments from a different contract, a different bundle encoding (different `bundle_sha256` or `total_bytes`), a different network, or a different chunk geometry (`chunk_size` / `count`) fails with `Error::MixedBackup` without mutating state.
* `Reassembler::for_anchor(&anchor)` and `Reassembler::with_bounds(max_fragments, max_bundle_bytes)` enforce caller-selected pins and tighter count/size caps on the very first fragment.
* Finalizing (`finish` / `finish_and_open`) verifies that every slot arrived, that `SHA-256(assembled) == bundle_sha256`, and that the decoded bundle's network and pinned ID agree with the fragment headers.

## Security model and explicit limits

### Decode vs. open

`RecoveryBundle::decode`, `RecoveryBundle::read`, `RecoveryBundle::load`, and `Reassembler::finish` are **unanchored**. They verify binary framing, bounds, canonical encoding, internal ID agreement, and integrity trailers only. They do **not** check local approval, verify oracle or SHRINCS signatures, or anchor the archive to chain state. A `RecoveryBundle` deliberately exposes no settlement method.

Settlement requires opening the bundle into a `RecoveredContract` with an external `OpenAnchor` (`open`, `open_bytes`, `open_file`, or `Reassembler::finish_and_open`). Opening verifies:

1. Optional `expected_sha256` pin against the complete encoded bundle bytes (when supplied).
2. Network marker matches `anchor.network`.
3. Pinned offer ID matches `anchor.approved_offer_id`.
4. Full archive verification (`wire::decode`, `contract::verify_signed_contract`, and exact collateral `(OutPoint, TxOut)` check, matching `VerifiedContract::restore_pinned`) — canonical v1 wire decode (performed once when opening encoded bytes, files, or reassembled fragments), offer validation, oracle announcement verification, lender and borrower SHRINCS exit signature verification, and exact collateral coin match.
5. Exact non-witness equality between the stored `funding_tx` and `ready.funding()` (version, locktime, inputs' outpoints/empty scriptSigs/sequences, and all outputs).

### What checksums do and do not prove

* The 32-byte embedded SHA-256 trailer on each bundle and fragment detects accidental corruption or truncation during storage or transfer (including bit flips in funding transaction witness bytes). It is **not** a signature or MAC: anyone who alters a bundle can recompute the trailer.
* The optional external SHA-256 pin (`OpenAnchor::with_sha256`) verifies byte identity against a digest the user recorded separately. It does **not** prove who originally created the bundle, whether the contract terms were approved, or whether the funding coin is confirmed, unspent, or unaffected by a reorg.
* Checking that the funding transaction is confirmed on your node's active chain, that output 0 is still unspent, that the chain has reached the required height or passed the required median time, and that no competing spend or cooperative splice has confirmed remains the caller's responsibility.

### Storage and witness limits

* `RecoveryBundle::save` writes to a random temporary file in the target directory, calls `sync_all`, atomically renames into place, and syncs the parent directory. It assumes a local POSIX/Linux filesystem with atomic rename and directory sync; it provides no encryption, access control, or anti-rollback protection against deletion or replacement by an older file.
* Opening a bundle verifies all contract exit signatures and checks that `funding_tx` matches `VerifiedContract::funding()` in every non-witness field, but does not verify wallet spending signatures inside `funding_tx`'s input witnesses against external parent transactions; a validating Bitcoin node checks funding validity on chain.
* Recovery bundles are public contract artifacts and carry no private keys, so leaking a bundle does not compromise signing keys, though it discloses public contract terms, keys, and payout scripts.

## Use in Rust

```rust
use hdk::{
    contract::events::Receipt,
    recovery::{Network, OpenAnchor, Reassembler, RecoveryBundle},
};

// Before losing local state: package and optionally fragment or save atomically.
let bundle = RecoveryBundle::from_ready(&ready, funding_tx.clone(), Network::ExperimentalRegtest)?;
let bundle_pin = bundle.sha256()?;
bundle.save(std::path::Path::new("loan.hdkr"))?;
let frames: Vec<Vec<u8>> = bundle
    .fragment(1024)?
    .into_iter()
    .map(|f| f.encode())
    .collect();

// After losing local state (no signing keys): supply independent offer ID + chain coin.
let anchor = OpenAnchor::from_funding_tx(Network::ExperimentalRegtest, approved_id, &chain_funding_tx)?
    .with_sha256(bundle_pin);

let mut reassembler = Reassembler::for_anchor(&anchor);
for frame in frames.iter().rev() {
    reassembler.push(frame)?;
}
let recovered = reassembler.finish_and_open(&anchor)?;

// Settle any supported Receipt variant offline (Event, Quorum, Numeric, or Timeout).
let exit_tx = recovered.settle(&receipt)?;
```

Inspect structured failures via `err.downcast_ref::<hdk::recovery::Error>()`, `err.downcast_ref::<hdk::wire::Error>()`, or `err.is::<hdk::contract::CoinMismatch>()`.

## Testing

With `pub mod recovery;` enabled in `src/lib.rs`:

```sh
CARGO_TARGET_DIR="$PWD/target" cargo test --locked --offline --test recovery
CARGO_TARGET_DIR="$PWD/target" cargo test --locked --offline --no-default-features --test recovery
CARGO_TARGET_DIR="$PWD/target" cargo run --locked --offline --example recovery
```
