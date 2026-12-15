# hdk-js

Browser-compatible, zero-runtime-dependency TypeScript ESM codec and structural review library for **HDK v1** wire frames (**experimental SHRINCSnet regtest only**).

- Pure ESM TypeScript compiled against Web standards (`ES2022` + `DOM`, Web Crypto `crypto.subtle`, `TextEncoder`/`TextDecoder`) with zero Node-only runtime imports.
- Zero private-key handling or signing operations.
- Strict canonical wire framing for all five HDK v1 message kinds (`offer`, `accept`, `sign`, `archive`, `ack`).
- Strict canonical **HDK v1 recovery bundle (`HDKR`) and fragment (`HDKF`)** encode/decode, canonical Bitcoin funding transaction validation, and bounded order-independent fragment reassembly (`RecoveryReassembler`).
- Strict read, inspect, exact completed-frame retry matching, and canonical re-encoding for local **HDK v1 Exchange transcripts (`HDKX\x01`) and trusted `Pins`** matching Rust `hdk::exchange` (with an optional caller-supplied `ExchangeVerifier` hook compatible with `hdk-wasm`).
- Exact `bigint` handling for all `u64` satoshi and numeric measurement fields (no IEEE-754 silent rounding).
- Canonical UTF-8 byte ordering for label maps (matching Rust `BTreeMap` and Python `sorted`, avoiding JavaScript UTF-16 surrogate and integer-key property ordering pitfalls).
- Structural and economic contract review helpers plus explicit Web Crypto SHA-256 opening and prefix checks for enumerated, quorum, and numeric outcomes.

> **Status & License**: This package is marked `"private": true` and currently has **no license selected** (license undecided). It targets experimental SHRINCSnet regtest research and synthetic fixtures only; do not use with Bitcoin mainnet keys or real funds.

## Security & Verification Boundary

Every review and opening-verification result surfaces a `verificationBoundary` object describing what was checked and what was **not** checked:

### Verified by `hdk-js`
- **Wire framing**: 42-byte header (`HDK\x01\x01`, kind `1..5`, big-endian payload length, 32-byte `offer_id`), exact payload length, and the 4 MiB (`4,194,304` bytes) frame size cap.
- **Canonical UTF-8 JSON**: exact field ordering per object, unescaped UTF-8 byte ordering in label maps, minimal `serde_json` string escaping, no duplicate keys at any depth, no unknown fields, no `null` in optional (`?`) fields, no UTF-8 BOM, no lone UTF-16 surrogates, no floats/exponents/booleans/leading zeros in integer fields, and byte-for-byte canonical round-trip equality.
- **Pinned ID consistency**: recomputed Offer ID (`SHA-256("hdk/regtest/offer/v1\0" || canonical_offer_bytes)`) for `offer` and `archive`, matching nested `accept.offer_id` and `sign.offer_id`, and caller-pinned `expectedOfferId` enforcement (mandatory for `accept`, `sign`, `archive`, and `ack`).
- **Structural & economic review (`review*`)**: pairwise-distinct party and oracle 48-byte keys, `MAX_MONEY` satoshi bounds, exact `bigint` conservation for every outcome/timeout/funding plan, valid witness script classes (`P2WPKH`, `P2TR`, `P2MR` and the specific 2-of-2 DLC P2WSH at input zero of an [upgrade](../hdk/UPGRADE.md)), block-height locktime bounds (`1..499,999,999`), oracle quorum bounds (`1..16`, `1 <= threshold <= n`), numeric prefix-cover completeness (`1..63` bits) and witness item budget (`n * longest <= 208`), cross-oracle commitment uniqueness and non-empty-hash enforcement, exit signature batch counts, SHRINCS v0.2.0 stateless/stateful byte-length/mode framing and stateful leaf-index uniqueness, and `BackupAck` `archive_sha256` / 65-byte preimage binding.
- **SHA-256 openings (`verify*`)**: Web Crypto SHA-256 commitment checks for single-oracle named (`event`), multi-oracle named (`quorum`), full numeric (`numeric`), and prefix-only numeric (`verifyNumericPrefixOpenings`) openings.
- **Recovery bundle & fragment transport (`HDKR` / `HDKF`)**: 46-byte `HDKR` v1 bundle header and 82-byte `HDKF` v1 fragment header bounds (`MAX_RECOVERY_BUNDLE_SIZE = 5,242,958`, `MAX_FUNDING_TX_SIZE = 1,048,576`, `MAX_RECOVERY_FRAGMENT_COUNT = 4,096`, `64..=65,535`-byte chunks), 32-byte embedded SHA-256 integrity trailers, optional caller-supplied `expectedBundleSha256` and `expectedOfferId` pins, canonical kind-4 archive framing against `pinned_id`, canonical Bitcoin consensus funding transaction parsing (minimal CompactSize varints, non-empty inputs/outputs, canonical BIP-144 SegWit marker/flag, exact `txid`/`wtxid`), and bounded out-of-order reassembly rejecting mixed backups and conflicting fragment payloads.
- **Local Exchange transcript & trusted Pins (`HDKX` v1)**: 5-byte prefix `HDKX\x01`, exact 5-slot layout (`offer`, `accept`, `sign`, `borrower-ack`, `lender-ack`) with big-endian `u32` slot lengths (`<= 4 MiB` each, total `<= 20,971,545` bytes, no trailing bytes), SHA-256 equality against caller-supplied `pins.transcript_sha256`, exact Rust `serde_json` `Pins` parsing/serialization, local `role`/`party` public-key binding, `approved` pin enforcement, slot prerequisite ordering, `BackupAck` role-slot matching, derived canonical Archive size/hash checks, exact duplicate retry matching for completed slots, and optional cryptographic delegation via a deliberately supplied `ExchangeVerifier` (matching `hdk-wasm`'s `verifyOffer`/`verifyAccept`/`verifySign`/`verifyArchive`/`verifyBackupAck`/`verifyBackupAcks`).

### Explicitly NOT verified by `hdk-js`
- **No SHRINCS cryptographic signature verification by default**: announcement signatures, lender/borrower exit signatures, and `BackupAck` signatures are checked for hex syntax and SHRINCS v0.2.0 byte-length/mode framing only unless a cryptographic `ExchangeVerifier` (such as `hdk-wasm`) is explicitly passed to `restoreExchangeTranscript`. Structural-only inspection always sets `signaturesVerified: false`, all `verified*` milestones to `false`, and `fundingEligibility: "not-verified"`.
- **No signing, key generation, exchange advancement, or rollback/stale-pin detection**: `ExchangeTranscript` only reads, inspects, verifies exact completed-frame retries, and canonically re-encodes existing transcripts and pins. It never generates keys, issues signatures, builds PSBTs, or advances an exchange. Replaying an older transcript paired with its older `Pins` passes digest verification and cannot be detected by this library without an independently authenticated, rollback-protected local store.
- **No recovery bundle origin, approval, or independent chain-coin verification**: embedded SHA-256 trailers and external `expectedBundleSha256` pins prove transport integrity / byte identity only—anyone who alters a bundle can recompute its embedded trailer, and an external SHA-256 pin never proves who created the bundle or whether the funding coin is confirmed or unspent. Decoding a recovery bundle in `hdk-js` does **not** verify oracle or SHRINCS exit signatures, P2MR script/funding txid derivation, funding input witness signatures, or that `bundle.fundingTx` matches an independently verified on-chain UTXO. Before relying on terms or settling, pass `bundle.archiveFrame`, your independently approved Offer ID, and an independently obtained chain coin `(outpoint, valueSats, scriptPubkeyHex)` to `hdk-wasm` (`restoreContract` / `settleContract`) or Rust `hdk::recovery::RecoveryBundle::open`.
- **No Bitcoin chain or consensus verification**: UTXO existence, confirmation depth, unspent status, input ownership, P2MR script/funding txid derivation, dust policy, relay feerates, and timelock height or median time past are not checked.
- **No key authentication, replay protection, or transport security**: applications must authenticate counterparty and oracle public keys out-of-band before approving an Offer ID.

## Wire Format Summary

Rust's `hdk::contract::PartyKeys` corresponds to the existing TypeScript `Party` interface. Its `exits` and `joint` public keys keep their original v1 field order. Rust callers construct offers through `CreateOfferParams` for both single-oracle and quorum contracts. The encoded offer still omits an absent policy. Contract verification in Rust uses `verify_signed_contract`, while `hdk-js` provides structural review and can use a separate verifier for signatures.

| Kind | Code | Ordered JSON fields | Pinned ID on decode |
| --- | ---: | --- | --- |
| `offer` | `1` | `terms`, `borrower`, `lender`, `announcement`, `policy?`, `funding?` | Optional (unsolicited proposal) or required |
| `accept` | `2` | `offer_id`, `lender` | Required |
| `sign` | `3` | `offer_id`, `borrower` | Required |
| `archive` | `4` | `offer`, `accept`, `sign` | Required |
| `ack` | `5` | `offer_id`, `role` (`"borrower"` \| `"lender"`), `archive_sha256`, `signature` | Required |

### Container & Local Transcript Format Summary (`HDKR` / `HDKF` / `HDKX`)

| Container | Magic + ver + net | Header | Body | Trailer | Size bounds |
| --- | --- | ---: | --- | ---: | --- |
| Recovery bundle v1 | `HDKR` `0x01` `0x01` | 46 B (`pinned_id`, `archive_len`, `funding_len`) | Raw canonical kind-4 `archive_frame` + canonical Bitcoin `funding_tx` | 32 B SHA-256 | `130..=5,242,958` B |
| Recovery fragment v1 | `HDKF` `0x01` `0x01` | 82 B (`pinned_id`, `bundle_sha256`, `total_bytes`, `index`, `count`, `chunk_size`, `payload_len`) | Bundle slice `bundle[index * chunk_size .. +payload_len]` | 32 B SHA-256 | `<= 65,649` B (`1..=4,096` frags) |
| Exchange transcript v1 | `HDKX` `0x01` | 5 B prefix | 5 × (`u32` BE len + canonical v1 frame): `offer`, `accept`, `sign`, `borrower-ack`, `lender-ack` | Separate `Pins` JSON (`transcript_sha256`) | `<= 20,971,545` B |

## Usage

### 1. Inspect a stream header before buffering

```ts
import { HEADER_SIZE, parseFrameHeader } from "hdk-js";

const header = parseFrameHeader(first42Bytes);
// header.kind: "offer" | "accept" | "sign" | "archive" | "ack"
// header.payloadLength <= 4_194_262
// header.totalFrameLength === HEADER_SIZE + header.payloadLength
// header.offerIdHex: 64-char lowercase hex
```

### 2. Decode an unsolicited Offer and review its terms before pinning the ID

```ts
import { decodeOffer, reviewOffer } from "hdk-js";

const offer = await decodeOffer(offerFrameBytes);
const review = await reviewOffer(offer);

if (!review.valid) {
  throw new Error(`Invalid offer: ${review.issues.map((i) => i.message).join("; ")}`);
}

// Inspect exact satoshis (bigint), scripts, timeouts, fees, and oracle policy
console.log({
  offerId: review.offerIdHex,
  profile: review.profile,
  lockedSats: review.funding.lockedSats,
  exitFeeSats: review.funding.exitFeeSats,
  fundingMode: review.funding.mode,
  exitCount: review.exits.exitCount,
  timeoutHeight: review.exits.timeout?.height ?? null,
  refundTime: review.exits.timeout?.timestamp ?? null,
  oracleKind: review.oraclePolicy.kind,
  threshold: `${review.oraclePolicy.threshold}-of-${review.oraclePolicy.oracleCount}`,
  shrincsVerified: review.verificationBoundary.notVerified.shrincsSignatures, // false
});

// After independent review & key authentication, pin the approved ID for all later frames:
const approvedOfferId = review.offerIdHex;
```

### 3. Decode replies, Archive, and BackupAck (kind 5) against the pinned ID

```ts
import {
  decodeAccept,
  decodeArchive,
  decodeBackupAck,
  decodeSign,
  encodeFrame,
  reviewArchive,
  reviewBackupAcks,
} from "hdk-js";

const accept = await decodeAccept(acceptFrame, approvedOfferId);
const sign = await decodeSign(signFrame, approvedOfferId);
const archive = await decodeArchive(archiveFrame, approvedOfferId);

const archiveReview = await reviewArchive(archive);
// archiveReview.archiveSha256Hex is the SHA-256 of the complete canonical Archive frame

const borrowerAck = await decodeBackupAck(borrowerAckFrame, approvedOfferId);
const lenderAck = await decodeBackupAck(lenderAckFrame, approvedOfferId);

const ackPairReview = await reviewBackupAcks(archive, borrowerAck, lenderAck);
// Checks borrower + lender roles, Offer ID, canonical archive_sha256, and stateless 5777B framing.
// Still requires external SHRINCS signature verification against each party's joint key.

const canonicalArchiveBytes = await encodeFrame("archive", archive);
```

### 4. Parse pretty or reordered JSON without losing 64-bit integer precision

Do not call `JSON.parse()` on untrusted HDK JSON, as IEEE-754 numbers silently round integers above `2^53 - 1` and `JSON.parse` silently accepts duplicate object keys. Use `parseMessageJson` or `encodeMessageJson` directly on UTF-8 bytes or strings:

```ts
import { encodeMessageJson, parseMessageJson, toCanonicalJson } from "hdk-js";

const archive = parseMessageJson("archive", archiveJsonBytes);
const wireFrame = await encodeMessageJson("archive", archiveJsonBytes);
const canonicalJson = toCanonicalJson("archive", archive);
```

### 5. Verify SHA-256 outcome openings (named, quorum, numeric, and prefix-only)

```ts
import {
  verifyNamedOpening,
  verifyNumericObservation,
  verifyNumericPrefixOpenings,
  verifyReceiptJson,
} from "hdk-js";

// Verify any HDK Receipt JSON ("event", "quorum", "numeric", or "timeout")
const settled = await verifyReceiptJson(archive, receiptJsonBytes);
// settled.label, settled.exitIndex, settled.outputs, settled.matchedOracles
// For numeric receipts: settled.revealedPrefixLength and settled.revealedPrefixOpenings

// Verify prefix-only numeric openings (as revealed in a settlement witness)
const prefixCheck = await verifyNumericPrefixOpenings(numericOffer, "01", [
  { oracleIndex: 0, prefixOpenings: [digit0Opening, digit1Opening] },
  { oracleIndex: 1, prefixOpenings: [oracle1Digit0, oracle1Digit1] },
]);

// Or check a single oracle opening directly
const singleNamed = await verifyNamedOpening(offer, "repay", openingHex, 0);
const singleNumeric = await verifyNumericObservation(numericOffer, observation, 0);
```

### 6. Encode, fragment, and reassemble v1 Recovery Bundles (`HDKR` / `HDKF`)

`hdk-js` handles pure-browser transport framing, canonical encoding, embedded SHA-256 integrity trailers, optional SHA-256 byte-identity pins, and bounded out-of-order reassembly. **Always hand the reassembled `archiveFrame` to `hdk-wasm` (or Rust `hdk::recovery`) with your independently approved Offer ID and independently obtained chain coin to verify SHRINCS signatures and settle.**

```ts
import {
  decodeRecoveryBundle,
  encodeRecoveryBundle,
  encodeRecoveryFragment,
  fragmentRecoveryBundle,
  parseRecoveryFragmentHeader,
  RecoveryReassembler,
  reviewArchive,
  sha256Hex,
} from "hdk-js";
// Cryptographic signature verification + coin-anchored settlement lives in hdk-wasm:
// import { restoreContract, settleContract } from "hdk-wasm";

// 1. Package a canonical Archive frame + canonical Bitcoin funding tx into an HDKR bundle
const bundleBytes = await encodeRecoveryBundle({
  archiveFrame: canonicalArchiveBytes,
  fundingTx: canonicalFundingTxBytes,
  pinnedId: approvedOfferId,
});
// Matches `sha256sum` on a saved .hdkr file (byte identity only; not a signature or UTXO proof)
const bundlePinHex = await sha256Hex(bundleBytes);

// 2. Fragment for QR / NFC / BLE / chunked transfer (64..=65,535 bytes per chunk)
const fragments = await fragmentRecoveryBundle(bundleBytes, 1024);
const fragmentFrames = await Promise.all(fragments.map(encodeRecoveryFragment));

// 3. Receiver: inspect header bounds, then reassemble in any order with explicit ceilings + pins
const header = parseRecoveryFragmentHeader(fragmentFrames[0]!);
const reassembler = new RecoveryReassembler({
  expectedOfferId: approvedOfferId,
  expectedBundleSha256: bundlePinHex, // optional byte-identity pin
  maxFragments: 256,
  maxBundleBytes: 512 * 1024,
});
for (const frame of [...fragmentFrames].reverse()) {
  const progress = await reassembler.push(frame);
  if (progress.complete) break;
}

// Structural & digest check ONLY (no SHRINCS signature or on-chain UTXO verification yet!)
const bundle = await reassembler.finish();
const structuralReview = await reviewArchive(bundle.archive);
// bundle.verificationBoundary.notVerified.shrincsSignatures === false
// bundle.verificationBoundary.notVerified.bitcoinChainState === false

// 4. Hand off to hdk-wasm with an INDEPENDENTLY obtained chain coin from your own node:
//    (Never blindly trust bundle.fundingTx as proof of confirmation or unspent status!)
// const restored = await restoreContract(bundle.archiveFrame, approvedOfferId, {
//   outpoint: chainOutpointFromYourNode,
//   valueSats: chainValueFromYourNode,
//   scriptPubkeyHex: chainSpkFromYourNode,
// });
// const settled = await settleContract(bundle.archiveFrame, approvedOfferId, independentCoin, receiptJson);
```

### 7. Restore, inspect, verify retries, and re-encode local Exchange transcripts (`HDKX` v1) & trusted `Pins`

`ExchangeTranscript` interoperates byte-for-byte with Rust `hdk::exchange::{Exchange, Pins}` across all public phases (`review`, `awaiting-accept`, `awaiting-sign`, `awaiting-backups`, and `backed-up`). Supply a cryptographic verifier such as `hdk-wasm` to verify SHRINCS signatures on restore; structural-only inspection never reports verified signatures or funding eligibility.

```ts
import {
  ExchangeTranscript,
  parseExchangePinsJson,
  restoreExchangeTranscript,
} from "hdk-js";
// Optional cryptographic verifier (never imported by hdk-js itself):
// import { createVerifier } from "hdk-wasm";

// Pins MUST come from an authenticated, rollback-protected local store (never from a courier)
const pins = parseExchangePinsJson(trustedLocalPinsJsonBytes);

// Structural-only inspection (signaturesVerified === false, fundingEligibility === "not-verified")
const structural = await restoreExchangeTranscript(transcriptBytes, pins);

// Cryptographic verification via a deliberately supplied verifier (e.g. hdk-wasm)
// const verifier = await createVerifier();
// const verified = await ExchangeTranscript.restore(transcriptBytes, pins, { verifier });
// verified.stage                           // exact parity with Rust Exchange::stage()
// verified.status.verifiedLocalExitReply   // signed reply recorded & verified for local role
// verified.status.verifiedArchive          // both exit batches verified & canonical archive derived
// verified.status.verifiedFullyAcknowledgedArchive // both BackupAcks verified
// verified.status.fundingEligibility       // "ready-for-wallet-handoff" | "requires-funding-resolution" | ...

// Exact canonical frame retrieval & duplicate retry check (never invokes a signer or advances state)
const offerBytes = structural.frame("offer");
const retry = structural.checkRetryFrame("offer", offerBytes); // { status: "duplicate", ... }

// Canonical re-encoding back to Rust Exchange::restore(&snap.transcript, serde_json::from_slice(&snap.pinsJsonBytes))
const snap = await structural.snapshot();
```

## Development & Testing

Requirements: Node.js >= 20 (built-in `node:test` and Web Crypto) and TypeScript (`devDependencies`). No runtime dependencies are required.

```sh
# Typecheck both browser-only library build (types: []) and test suite
npm run typecheck

# Build dist/ (browser ESM + .d.ts) and run the self-contained test suite
npm test
```

### Test suites

- `test/wire-fixtures.test.ts`: verifies the bundled public synthetic demo fixtures (`fixtures/wire-archive.json` and `fixtures/wire-receipt.json`) against the exact Offer ID, frame lengths, SHA-256 digests, review summaries, and event receipt commitment from HDK `WIRE.md`.
- `test/wire-strict.test.ts`: tests independent field-order manipulation across all 5 wire kinds, UTF-8 vs UTF-16 sorting (`\u{e000}` vs `\u{10000}`, `"00"` vs `"1"` vs `"2"` vs `"10"`), string escaping (`\u0000..\u001f`, `/`, DEL, non-ASCII, lone surrogates), exact `u64` values (`2^53`, `2^53 + 1`, `2^63 - 1`, `2^64 - 1`), duplicate keys (including escape-aliased keys), optional vs nullable fields, pinned ID enforcement, Kind 5 `BackupAck`, and the exact `4,194,304` vs `4,194,305` byte 4 MiB boundary.
- `test/review-openings.test.ts`: tests SHRINCS v0.2.0 stateless/stateful length and leaf-index inspection, multi-oracle quorum and 63-bit numeric reviews, numeric prefix-cover and 208-item witness-budget rejection, `BackupAck` preimage/pair review, and named/quorum/numeric/prefix-only SHA-256 opening verification.
- `test/recovery.test.ts`: standalone offline tests for v1 `HDKR` recovery bundles, canonical Bitcoin funding transaction parsing (legacy & BIP-144 SegWit), v1 `HDKF` fragmentation, bounded order-independent `RecoveryReassembler` (duplicates, conflicts, mixed backups, pre-pinned anchors, forged headers, ceilings), verification boundaries, and zero-Node-import purity of `dist/`.
- `test/exchange.test.ts`: standalone offline tests for v1 `HDKX` local exchange transcripts and Rust-format `Pins` JSON across all 7 public phases (full and compact offers, borrower and lender), structural-only vs cryptographic-verifier boundaries, exact completed-frame retry/conflict checks, strict bounds/digest/role/key/approval/order rejections, zero sibling/Node imports, and portable browser-only `dist/index.d.ts` compilation.
- `test/cross-language.test.ts`: standalone-safe cross-language interoperability tests. When a sibling HDK checkout (`../hdk/tools/wire.py`, prebuilt `../hdk/target/debug/{hdk,hdk-oracle,hdk-peer}`, `../hdk/src/recovery.rs`, `../hdk/src/exchange.rs`, and/or `../hdk-wasm/dist/node.js`) is present locally, runs live bidirectional wire parity across Python, Rust, and TypeScript (including fresh synthetic top-up, numeric oracle, full 5-kind `hdk-peer` `BackupAck` ceremonies, offline Rust `hdk::recovery` bundle/fragment/settlement parity, and offline Rust `hdk::exchange` transcript/pins/retry/funding-eligibility round-trip parity across all 7 phases plus live `hdk-wasm` cryptographic verifier checks via ephemeral `--offline --locked` Cargo consumers). When absent, those sibling interop subtests skip cleanly so `hdk-js` installs and tests standalone without HDK.

To require the sibling cross-language interoperability checks instead of skipping when absent:

```sh
CARGO_BUILD_JOBS=3 HDK_REQUIRE_INTEROP=1 npm test
```

You can also override paths with `HDK_PY_WIRE=/path/to/wire.py`, `HDK_RUST_BIN_DIR=/path/to/hdk/target/debug`, `HDK_RUST_CRATE_DIR=/path/to/hdk`, and `HDK_WASM_DIR=/path/to/hdk-wasm`.
