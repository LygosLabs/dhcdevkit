# HDK v1 message encoding

HDK v1 carries a proposal, either party's reply, a recovery archive or a backup acknowledgment for **experimental SHRINCSnet regtest only**. The codec has no network transport. The CLI's ordinary archive JSON can serve as input to an encoder. It lacks the header required on the wire.

## A single frame

All offsets count bytes from zero. The maximum total size is 4,194,304 bytes. A stream reader should check the header and length before allocating the payload, then pass exactly one frame to the decoder.

| Offset | Size | Meaning |
| --- | --- | --- |
| 0 | 3 | ASCII `HDK`, hex `48 44 4b` |
| 3 | 1 | Version `01` |
| 4 | 1 | Network `01` for experimental regtest |
| 5 | 1 | Kind `01` Offer, `02` Accept, `03` Sign, `04` Archive, `05` BackupAck |
| 6 | 4 | Unsigned big-endian payload byte count, at most 4,194,262 |
| 10 | 32 | Raw offer ID, in SHA-256 output order |
| 42 | variable | Exactly the indicated number of canonical UTF-8 JSON bytes |

The offer ID is the existing `Offer::id()`. Hash the ASCII domain, one zero byte and the canonical **Offer payload alone** in that order, with one SHA-256 invocation.

```python
sha256(b"hdk/regtest/offer/v1\0" + canonical_offer_bytes).digest()
```

For a [two-event successor](DISJOINT.md) only, replace the ASCII domain with `hdk/regtest/offer/disjoint/v1`, keeping the zero byte. An ordinary decoder without predecessor support must reject this offer. The separate [ladder archive](LADDER.md#archive-and-trust-boundaries) has its own encoding outside the HDK frame format.

For an Offer, recompute the ID and compare it with the header. For Accept, Sign and BackupAck, the body reference must match the header. For an Archive, recompute the ID from the nested offer and require the header and both nested references to match it. All messages after initial proposal must also match the ID independently approved by the recipient.

## Canonical payloads

Use the following fields in the order listed. Every field is required except ones marked `?`, which disappear entirely when absent. Array elements keep their order. Only label maps sort their keys, in ascending lexicographic order of **unescaped UTF-8 bytes**. Preserve Unicode scalar values without normalization. Reject duplicate keys at every depth.

| Object | Ordered fields and types |
| --- | --- |
| Offer | `parent?` Parent, `terms` Terms, `borrower` PartyKeys, `lender` PartyKeys, `announcement` Announcement, `policy?` Policy, `funding?` Funding, `timestamps?` Timestamps, `dlc?` DlcSource |
| Parent | `id` Digest of the approved predecessor, `event` Digest, `announcement` Announcement |
| Timestamps | `outcome_time` u32, `refund_time` u32, `refund_outputs` Output array |
| DlcSource | `contract_id` 32-byte hex in DDK byte order, `keys` array of two distinct compressed 33-byte hex funding keys in ascending byte order |
| Terms | `profile` Profile, `event_id` Digest, `oracle` Key, `source` Outpoint, `reserve?` Reserve, `locked_sats` u64, `exit_fee_sats` u64, `outcomes` label map of Output arrays, `timeout` Timeout or null |
| Policy | `threshold` u8, `additional` array of two-element arrays `[Key, Announcement]`, `bits` u8 or null |
| Funding | `inputs` Reserve array, `change` Output array, `fee_sats` u64 |
| Reserve | `outpoint` Outpoint, `output` Output |
| Output | `value` u64 satoshis, `script_pubkey` hex |
| Timeout | `height` u32, `outputs` Output array |
| PartyKeys | `exits` Key, `joint` Key |
| Announcement | `commitments` label map of Digests, `signature` hex |
| Accept | `offer_id` Digest, `lender` array of hex signatures |
| Sign | `offer_id` Digest, `borrower` array of hex signatures |
| Archive | `offer` Offer, `accept` Accept, `sign` Sign |
| BackupAck | `offer_id` Digest, `role` string (`borrower` or `lender`), `archive_sha256` Digest, `signature` hex |

* Profile is the string `"typed"` or `"hash-cover"`. Outpoint is a string consisting of the lowercase 64-digit display txid, a colon and a decimal u32 output index.
* Digest is an array of exactly 32 unsigned bytes (0 through 255). Hex is a string of two lowercase hex digits per byte, without a prefix. Key is 48 bytes of hex. Signatures contain raw signature bytes before the transaction sighash suffix.
* Use unsigned decimal integers within the indicated width, with no leading zeroes except zero itself. No floats, exponent notation, booleans, BOM, extra whitespace or final newline.
* Escape quote and backslash as `\"` and `\\`. Use `\b`, `\t`, `\n`, `\f`, `\r` for the five corresponding controls and lowercase `\u00xx` for other U+0000 through U+001F controls. Emit all other characters directly, including slash, DEL and non-ASCII characters.
* Reject any unknown field, kind, version or network, incorrect type or length, truncation or trailing data. Both codecs rebuild the typed canonical representation and require byte equality. A change to field order or serialization that changes existing bytes would break v1 and existing offer IDs.

## Timestamp schedules and DLC upgrades

Both extensions are omitted for existing offers. Their canonical bytes and IDs are unchanged. An earlier decoder rejects the new fields. Require capable readers on both sides before approving an extended offer.

With `timestamps`, set `terms.timeout` to null. The outcome time is zero or a Unix timestamp at least 500,000,000. The refund timestamp is strictly later and at least 500,000,000. Every scheduled exit carries its signed locktime and a non-final sequence. A nonzero lock adds a minimal script-number push of that lock, CHECKLOCKTIMEVERIFY and DROP immediately after the offer-ID binding. The refund comes last in each exit batch. Use the existing timeout receipt for either kind of refund.

A [DLC upgrade](UPGRADE.md) requires `dlc`, `timestamps`, named events and a full funding plan. Input zero spends the exact P2WSH of the two sorted keys in a 2-of-2 CHECKMULTISIG script. The old transaction's output index is explicit in the outpoint. No DLC signatures, private messages or old oracle attestations are embedded in the DHC archive.

## Backup acknowledgments

Kind 5 is an additive application message. Kinds 1 through 4 and their IDs remain byte compatible with the first alpha. A reader without kind 5 support must reject that kind. Acknowledgments are separate from the archive.

The signer hashes the entire canonical kind 4 frame, including its 42-byte header, with SHA-256. After rereading that frame from storage, the signer uses its stateless joint key with the exact ASCII SHRINCS context `hdk/regtest/backup/v1` (no terminator). The message is 65 bytes in this order.

| Offset | Size | Meaning |
|---|---|---|
| 0 | 1 | Role byte, zero for borrower or one for lender |
| 1 | 32 | Raw approved offer ID |
| 33 | 32 | SHA-256 of the complete archive frame |

The signature is the raw SHRINCS result encoded in lowercase hex without a Bitcoin sighash byte. Recompute the hash and ID locally, verify the signature under the role's joint key and require one valid acknowledgment from each role. See the [process walkthrough](HANDOFF.md).

## Use in Rust

The [Rust codec](src/wire.rs) depends only on the library's existing dependencies. `wire::Message` is sealed to the five message types. The receiver chooses the expected type. `wire::read_offer` and `wire::read` consume one frame at a time from a stream, checking header validity and payload bounds before allocating; the caller sets read deadlines. `wire::decode_offer`, `wire::decode` and `wire::decode_archive_unverified` require exactly one frame and reject any trailing bytes. The example assumes `approved` came from a separate local review.

```rust
use hdk::{contract::{Archive, Offer, VerifiedContract, verify_signed_contract}, oracle::Digest, wire};
use std::io::Read;

fn propose(offer: &Offer) -> anyhow::Result<Vec<u8>> {
    wire::encode(offer)
}

fn inspect(frame: &[u8]) -> anyhow::Result<Offer> {
    let offer = wire::decode_offer(frame)?;
    offer.validate()?;
    Ok(offer) // Review the terms and authenticate the keys before approving the ID.
}

fn receive_offer(stream: &mut impl Read) -> anyhow::Result<Offer> {
    let offer = wire::read_offer(stream)?;
    offer.validate()?;
    Ok(offer) // Approve offer.id() locally before calling wire::read for follow-up frames.
}

fn recover(frame: &[u8], approved: Digest) -> anyhow::Result<VerifiedContract> {
    let archive = wire::decode::<Archive>(frame, approved)?;
    Ok(verify_signed_contract(archive, approved)?)
}
```

Use `wire::decode::<Accept>`, `wire::decode::<Sign>`, `wire::decode::<BackupAck>` or `wire::decode::<Offer>` (and the matching `wire::read::<T>`) for a locally approved ID. `wire::decode_archive_unverified` decodes a single canonical archive frame without an approved ID for unanchored display or inspection only; it checks framing, canonical JSON and internal ID consistency, **not** local approval, loan terms, oracle or exit signatures, or chain anchors. Never authorize funding, rely on terms, or settle from an unverified archive—verify it against a locally approved ID via `wire::decode::<Archive>` and `contract::verify_signed_contract`, or anchor it to an independently confirmed coin via `VerifiedContract::restore`.

All public `wire` functions return `anyhow::Result` for compatibility with existing callers and attach a `#[non_exhaustive]` typed `wire::Error` (`UnsupportedHeader`, `UnexpectedKind`, `LimitExceeded`, `Truncated`, `TrailingData`, `Io`, `OfferIdMismatch`, `MalformedBody`, `NoncanonicalBody`). Inspect wire failures without string matching via `err.downcast_ref::<wire::Error>()`.

A framing check alone cannot establish who sent a message. A party can supply a self-consistent ID for an entirely different proposal or archive. A reply can reference the expected ID while carrying invalid signatures.

Check the oracle identity, terms, parties, expected chain inputs, fees and payout scripts independently. Use the contract workflow to validate the announcement, rebuild transactions, verify both signature batches and anchor recovery to the expected funding coin. Confirm its current unspent status separately. Neither codec enforces replay protection, durable backup or transport authentication.

## Fixed cross-language vectors

[The archive](fixtures/wire-archive.json) and [event receipt](fixtures/wire-receipt.json) are public outputs of one disposable `hdk demo` run. Use the corresponding nested object for each individual message. These fixture files contain a final line feed for text tools. It is excluded from all wire payloads.

The offer ID is `e8be5e03ca17f4556aaa8c7b5ac00405c27aea013c62e4823be5fc6a79184697`. The Offer header begins with `48444b0101010000411d` followed by those 32 bytes.

| Kind | Frame bytes | SHA-256 of complete frame |
| --- | ---: | --- |
| Offer | 16,711 | `34356160b43d32efd6f02f5c7730e5ffa13e8eb967ba04676aeddaa22b3b895a` |
| Accept | 15,713 | `6dcf47790b8bfdd71e00d25e1cf0ec2a60a80b04e3b7eb1ff5f6784fd83ac6cc` |
| Sign | 15,715 | `69777e0debce3c86a8914a1a717b9e4d92aa79282945eb53179f206b5a297390` |
| Archive | 48,083 | `762fdc80aa1744cb81a52858a1b6870ee98657e9ae328a3531b4f6eed73aecbe` |

Run from the repository root with Python 3 and the locked Rust dependencies available locally.

```sh
CARGO_TARGET_DIR="$PWD/target" cargo test --locked --offline --test wire
work=$(mktemp -d)
id=e8be5e03ca17f4556aaa8c7b5ac00405c27aea013c62e4823be5fc6a79184697
python3 tools/wire.py encode archive fixtures/wire-archive.json > "$work/loan.hdk"
sha256sum "$work/loan.hdk"
python3 tools/wire.py decode archive "$work/loan.hdk" --id "$id" \
  --receipt fixtures/wire-receipt.json > "$work/loan.json"
python3 tools/wire.py encode archive "$work/loan.json" | cmp - "$work/loan.hdk"
```

[The integration test](tests/wire.rs) sends each Rust frame to Python. In the other direction it gives Python reordered, pretty JSON and passes Python's binary frames to Rust. Rust finalizes the messages and reproduces the repayment transaction. Only the interoperability tests need Python.

[The independent Python implementation](tools/wire.py) uses the standard library. Its CLI reads from a file or stdin and writes raw bytes to stdout. `decode` requires `--id` except for an initial offer. The optional `--receipt` checks the SHA-256 of the raw 32-byte event opening against the announced commitment for its label in an Offer or Archive. For `repay` the expected commitment is `b6223484d1b833d36244184cf6c92b36a82674d648ede18a84dae19f4822f368`. This checks a single opening for the primary oracle. Quorum checks, numeric observations, signature verification and the truth of the event remain outside this utility.
