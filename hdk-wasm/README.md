# hdk-wasm

Portable offline WebAssembly cryptographic verification and settlement assembly for TypeScript/JavaScript consumers of **HDK v1** wire frames (**experimental SHRINCSnet regtest only**).

`hdk-wasm` compiles the actual Rust HDK library (`discreet-hash-contracts`, `path = "../hdk"`, `default-features = false`) — together with `shrincs = 0.2.0` and `rust-bitcoin = 0.32.102` — to `wasm32-unknown-unknown` via `wasm-bindgen 0.2.127`, wrapped in a zero-runtime-dependency Node and browser ESM adapter with full TypeScript declarations.

> **Experimental regtest only.** Use synthetic fixtures and disposable keys. The [MIT License](../LICENSE) covers this project. Registry publication is disabled.

## Design Properties

- **Verification only**: no RNG, no key generation, no private key material, no signing, and no networking.
- **Compile-time RNG removal**: built with `RUSTFLAGS='--cfg getrandom_backend="unsupported"'`, eliminating host RNG bindings; the compiled `.wasm` binary has zero RNG, crypto, filesystem, WASI, clock, or network imports.
- **No `unsafe` code**: `#![forbid(unsafe_code)]` in both `src/lib.rs` and `tools/bindgen/src/main.rs`.
- **Zero reimplemented crypto or wire codecs**: every operation delegates directly to `hdk`:
  - `hdk::wire::decode` / `hdk::wire::decode_offer` for strict canonical HDK v1 wire frames (`Uint8Array` inputs only)
  - `hdk::contract::external::accept_request` / `sign_request` and `hdk::contract::verify_signed_contract` for P2MR script tree, sighash, oracle announcement, lender exit, and borrower exit SHRINCS verification
  - `hdk::contract::delivery::BackupAck::verify` and `hdk::contract::VerifiedContract::verify_backups` for Kind 5 backup acknowledgments
  - `hdk::contract::VerifiedContract::restore_pinned` against a caller-supplied independently pinned `approvedOfferId` and `(outpoint, coin)` (or funding transaction output 0) — enforcing canonical v1 Archive framing and rejecting unframed JSON
  - `hdk::recovery::OpenAnchor` + `hdk::recovery::RecoveryBundle::open_bytes` + `hdk::recovery::RecoveredContract::settle` for wallet-independent offline v1 recovery bundles (`HDKR\x01\x01...`), requiring an independent `approvedOfferId` and coin or funding transaction (plus an optional complete-bundle `expectedBundleSha256` pin)
  - `hdk::contract::claim::Claim::open` + `Claim::settle` for archive-free single-exit portable claims (`HDKC\x01\x01...`), requiring an independent claim SHA-256 pin plus an independent coin or funding transaction anchor
  - `hdk::contract::VerifiedContract::verify_signed_funding` for offline verification of every wallet and joint predecessor witness in a finalized funding transaction against a full archived funding plan
  - `hdk::contract::events::Receipt::settle` + `hdk::bitcoin::consensus::encode::serialize` for signed settlement transaction bytes and hex
  - `hdk::contract::VerifiedContract::identify_spend` for spend witness classification (enumerated, numeric, timeout, and cooperative splice/rollover)
  - `hdk::contract::VerifiedContract::cooperative_close(...).verify(&signed_tx)` for offline verification of a mutually signed cooperative close transaction against caller-approved ordered outputs and fee
  - `hdk::bitcoin::Address::from_script(..., Network::Regtest)` and `Address::from_str` + `require_network(Network::Regtest)` for regtest script/address helpers (`regtestAddress`, `regtestScript`) without reimplementing Bech32/Bech32m or Base58Check encoding
- **Exact numeric precision**: all satoshi amounts and 64-bit numeric interval endpoints are returned as JS `bigint` (transferred losslessly as decimal strings across the WASM boundary).
- **Node + Browser ESM**:
  - `hdk-wasm` (default export condition maps `"browser"` -> `dist/browser.js`, `"node"` -> `dist/node.js`, `"default"` -> `dist/index.js`)
  - `hdk-wasm/browser`: pure Web standards (`ES2022` + `DOM`), zero `node:*` imports
  - `hdk-wasm/node`: automatic local `.wasm` loading via `node:fs` (both async `init()` and sync `initSync()`)

## Security & Verification Boundary

The JavaScript entrypoints `verifySign` (three messages) and `verifyArchive` (one archive) use the same Rust `verify_signed_contract` operation. Its `VerifiedContract` contains an unsigned funding transaction. Use `verifyBackupAcks` for both signed archive acknowledgments and `verifySignedFunding` for a wallet's completed funding transaction. The Rust contract errors map to the existing `VERIFICATION_FAILED` code when checking signatures. Frame, coin and settlement failures retain their own codes.

Every verification, recovery, settlement, and spend-classification response includes a `verificationBoundary` object separating cryptographic properties proven offline from Bitcoin chain and operational properties that offline verification **cannot** prove:

### Verified offline by `hdk-wasm`
- **Canonical HDK v1 wire framing**: magic/version/network header, message kind, exact payload length, 4 MiB frame cap, canonical JSON reserialization, and pinned `approvedOfferId` (mandatory for `verifyAccept`, `verifySign`, `verifyArchive`, `verifyBackupAck`, `verifyBackupAcks`, `restoreContract`, `settleContract`, `verifyRecoveryBundle`, `settleRecoveryBundle`, `identifySpend`, `verifyCooperativeClose`, and optional for unsolicited `verifyOffer`).
- **Offline v1 recovery bundles (`HDKR` v1)**: header version (`1`) and network (`0x01` / `"experimental-regtest"`), explicit size bounds (`130`..=`5,242,958` bytes total; canonical archive frame `<= 4,194,304` bytes; canonical funding tx `10`..=`1,048,576` bytes), no trailing bytes, embedded 32-byte SHA-256 trailer, optional caller-supplied complete-bundle `expectedBundleSha256` pin (checked before decode), canonical funding tx non-witness match against `VerifiedContract::funding()`, and full `VerifiedContract::restore_pinned` signature + external coin anchor verification. Neither the embedded trailer nor `expectedBundleSha256` proves bundle origin, local term approval, or current on-chain UTXO status.
- **Cryptographic SHRINCS signatures** (stateless and stateful):
  - Oracle announcement signatures (primary + all additional quorum oracles)
  - Lender exit signature batch (`verifyAccept`, `verifySign`, `verifyArchive`, `restoreContract`, `settleContract`)
  - Borrower exit signature batch (`verifySign`, `verifyArchive`, `restoreContract`, `settleContract`)
  - Joint-key stateless `BackupAck` signatures in domain `"hdk/regtest/backup/v1"` (`verifyBackupAck`, `verifyBackupAcks`)
  - Joint-key cooperative splice/rollover approval signatures (`identifySpend` with successor archive)
  - Joint-key cooperative close approval signatures and P2MR joint-leaf proof (`verifyCooperativeClose`, without any oracle decision)
- **P2MR tree, sighashes, and consensus transaction serialization**: exact funding output 0 script/value derivation, BIP342 + profile `key_version` SIGHASH_ALL digests, SHA-256 receipt openings (`event`, `quorum`, `numeric`, `timeout`), exact caller-approved ordered cooperative close outputs and fee, and exact `rust-bitcoin` consensus transaction bytes/hex.
- **External coin anchor comparison**: `restoreContract`, `settleContract`, `verifyRecoveryBundle`, `settleRecoveryBundle`, `identifySpend`, and `verifyCooperativeClose` verify via `VerifiedContract::restore_pinned` that the canonical archive's derived collateral outpoint and output 0 exactly match the caller's independently supplied `{ outpoint, valueSats, scriptPubkeyHex }` or `{ fundingTx }`.

### Explicitly NOT verified by `hdk-wasm` (`notVerified.* === false`)
- **Bitcoin chain inclusion & confirmation depth** (`bitcoinChainInclusion: false`) — unconfirmed observations are provisional, and competing pre-signed exits or joint spends can race a cooperative close until confirmation
- **UTXO unspent status / double-spend checks** (`utxoUnspentStatus: false`)
- **Funding transaction input signatures** (`fundingTxSignatures: false` on archive/recovery/claim/preapproval methods) — passing `{ fundingTx }` extracts txid and output 0 only; it does not validate funding input witnesses or on-chain acceptance. Use `verifySignedFunding` (`VerifiedContract::verify_signed_funding`) to verify all wallet and joint predecessor witnesses of a full archived funding plan offline (`planInputChainAuthentication: false` still applies: callers must authenticate plan input UTXOs against the chain).
- **Timelock maturity** (`timelockMaturity: false`) — an outcome or refund can be assembled offline before the required height or median time past
- **Relay, dust, and feerate policy** (`relayAndFeePolicy: false`) — dust thresholds, script standardness, and feerate eligibility remain with the Bitcoin node
- **Out-of-band key authentication & payout intent** (`keyAuthentication: false`) — applications must authenticate counterparty and oracle public keys before approving an Offer ID, and a verified joint spend does not establish a business reason; callers must supply trusted, independently approved ordered outputs and fee
- **Remote backup durability** (`backupDurability: false`) — `BackupAck` proves only what each joint key signed, not durable storage on another machine

## Offline Build

Prerequisites on this machine (no network access, no global `cargo install` or `npm install`):

- `rustc` + `cargo` with installed `rustup` target `wasm32-unknown-unknown`
- `clang` and `llvm-ar` (for compiling `secp256k1-sys`'s wasm32 C build script target)
- Cached crates in `CARGO_HOME` (default `$HOME/.cargo`), including `wasm-bindgen 0.2.127` and `wasm-bindgen-cli-support 0.2.127`
- Sibling read-only HDK crate at `../hdk`
- Node.js >= 20 (for tests)

Build offline with the following commands. Cargo places its build caches in `./target` and `./target-tools`.

```sh
bash ./scripts/build.sh
# or:
npm run build
```

The build copies both Rust source directories and the verifier’s lockfile into a temporary tree. It adjusts only the temporary manifest so that HDK is underneath the wrapper. This makes Cargo identify the local dependency by the same relative path in each extraction directory. Rust then remaps source paths before embedding panic messages. The original manifests remain unchanged. Reproducing identical bytes also requires matching toolchains and dependencies.

The build has four steps.
1. Compiles `hdk-wasm` (`cdylib`) for `wasm32-unknown-unknown` with `CARGO_TARGET_DIR=$PWD/target` and `RUSTFLAGS='--cfg getrandom_backend="unsupported"'`.
2. Compiles the local `wasm-bindgen 0.2.127` generator (`tools/bindgen`) using `wasm-bindgen-cli-support = "=0.2.127"` into `CARGO_TARGET_DIR=$PWD/target-tools`.
3. Emits `dist/wasm/hdk_wasm.{js,d.ts}` and `dist/wasm/hdk_wasm_bg.wasm`.
4. Stages the portable ESM adapter and TypeScript declarations (`dist/index.{js,d.ts}`, `dist/browser.{js,d.ts}`, `dist/node.{js,d.ts}`, `dist/types.d.ts`, etc.).

## Usage

### Node.js ESM (auto-loads sibling `.wasm`)

```ts
import {
  verifyOffer,
  verifyArchive,
  verifyBackupAcks,
  restoreContract,
  settleContract,
  verifyCooperativeClose,
} from "hdk-wasm";

// 1. Inspect an unsolicited Offer frame and cryptographically verify oracle announcement(s)
const offer = await verifyOffer(offerFrameBytes);
// After out-of-band key authentication and terms review, pin the approved Offer ID:
const approvedOfferId = offer.offerId;

// 2. Cryptographically verify the complete canonical Archive frame (all oracle + exit SHRINCS sigs)
const contract = await verifyArchive(archiveFrameBytes, approvedOfferId);

// 3. Verify both Kind 5 BackupAcks before releasing funding signatures
const acks = await verifyBackupAcks(
  archiveFrameBytes,
  approvedOfferId,
  borrowerAckFrameBytes,
  lenderAckFrameBytes,
);

// 4. Recover against an independently obtained chain coin (or funding tx) and assemble settlement tx
const restored = await restoreContract(archiveFrameBytes, approvedOfferId, {
  outpoint: externalOutpoint,       // "<64-hex-txid>:0" from your chain source
  valueSats: externalValueSats,     // bigint satoshis
  scriptPubkeyHex: externalSpkHex,  // hex scriptPubKey
});

const settled = await settleContract(
  archiveFrameBytes,
  approvedOfferId,
  {
    outpoint: externalOutpoint,
    valueSats: externalValueSats,
    scriptPubkeyHex: externalSpkHex,
  },
  receiptJsonBytes,
);

console.log({
  txid: settled.txid,
  vbytes: settled.vbytes,
  outcomeLabel: settled.outcomeLabel,
  txHex: settled.txHex,
  chainVerified: settled.verificationBoundary.notVerified.bitcoinChainInclusion, // false
});

// 5. Or verify a mutually signed cooperative close against caller-approved ordered outputs and fee
const closed = await verifyCooperativeClose(
  archiveFrameBytes,
  approvedOfferId,
  {
    outpoint: externalOutpoint,
    valueSats: externalValueSats,
    scriptPubkeyHex: externalSpkHex,
  },
  {
    outputs: [
      { valueSats: 6_000_000n, scriptPubkeyHex: borrowerRefundSpkHex },
      { valueSats: 3_990_000n, scriptPubkeyHex: lenderDestSpkHex },
    ],
    feeSats: 10_000n,
  },
  signedCloseTxHex,
);
console.log({
  txid: closed.txid,
  wtxid: closed.wtxid,
  txBytes: closed.txBytes,
  jointVerified: closed.verificationBoundary.verified.jointSpendSignatures, // true
  chainVerified: closed.verificationBoundary.notVerified.bitcoinChainInclusion, // false
});
```

### Browser / Worker ESM (zero Node builtins)

```ts
import { createVerifier, createVerifierSync, WASM_URL } from "hdk-wasm/browser";

// Async: fetches WASM_URL in browsers (or pass a Response / URL / Uint8Array / WebAssembly.Module)
const verifier = await createVerifier();
const contract = verifier.verifyArchive(archiveFrameBytes, approvedOfferId);

// Or synchronous with preloaded WASM bytes / compiled WebAssembly.Module (no fetch):
const syncVerifier = createVerifierSync(preloadedWasmBytes);
const settled = syncVerifier.settleContract(
  archiveFrameBytes,
  approvedOfferId,
  { fundingTx: fundingTxHex },
  receiptJsonString,
);
```

### Verify and settle an offline recovery bundle (`HDKR` v1)

`verifyRecoveryBundle` and `settleRecoveryBundle` delegate directly to `hdk::recovery::RecoveryBundle::open_bytes` and `hdk::recovery::RecoveredContract::settle` using an independently supplied `OpenAnchor` (`approvedOfferId` + `{ outpoint, valueSats, scriptPubkeyHex }` or `{ fundingTx }`, plus an optional complete-bundle `expectedBundleSha256` digest pin matching `sha256sum`). Pass raw reassembled v1 bundle bytes (`Uint8Array`).

```ts
import {
  identifySpend,
  inspectFundingTx,
  settleRecoveryBundle,
  verifyRecoveryBundle,
} from "hdk-wasm";

// 1. Open and cryptographically verify the bundle against an independent OpenAnchor
const recovered = await verifyRecoveryBundle(bundleBytes, approvedOfferId, {
  outpoint: externalOutpoint,
  valueSats: externalValueSats,
  scriptPubkeyHex: externalSpkHex,
  expectedBundleSha256, // optional 64-char lowercase hex or 32-byte Uint8Array
});

// Reuse existing methods for funding tx review and archive workflows:
const fundingReview = await inspectFundingTx(recovered.bundleFundingTxBytes);
const canonicalArchiveFrame = recovered.archiveFrame; // raw HDK v1 kind-4 Archive frame

// 2. Or verify and settle directly with a Receipt (event, quorum, numeric, or timeout)
const settled = await settleRecoveryBundle(
  bundleBytes,
  approvedOfferId,
  { fundingTx: independentFundingTxBytes, expectedBundleSha256 },
  receiptJson,
);

// Classify the settled exit using the extracted canonical Archive frame:
const spend = await identifySpend(
  canonicalArchiveFrame,
  approvedOfferId,
  { fundingTx: independentFundingTxBytes },
  settled.txBytes,
);
console.log({
  bundleSha256: recovered.bundleSha256,
  fundingWtxid: fundingReview.wtxid,
  exitTxid: settled.txid,
  spend: spend.spend,
});
```

#### Recovery bundle bounds & error codes

- **Format & bounds** (enforced by `hdk::recovery`):
  - Magic `"HDKR"`, version `1`, network `0x01` (`"experimental-regtest"` only; mainnet rejected).
  - Header: `46` bytes; SHA-256 integrity trailer: `32` bytes.
  - Minimum bundle size: `130` bytes; maximum bundle size: `5,242,958` bytes (`46 + 4,194,304 + 1,048,576 + 32`).
  - Canonical HDK v1 archive frame: `42`..=`4,194,304` bytes (`4 MiB`); canonical funding tx: `10`..=`1,048,576` bytes (`1 MiB`).
- **Typed error mapping** (`HdkWasmError.code`, mapped via Rust downcasts to `hdk::recovery::Error`, `hdk::wire::Error`, and `hdk::contract::CoinMismatch` without string matching):
  - `INVALID_INPUT`: missing/malformed JS arguments, missing independent coin/funding tx anchor, or invalid `expectedBundleSha256` format.
  - `TX_DECODE_FAILED`: invalid caller-supplied `expectedAnchor.fundingTx` bytes (or missing inputs/output 0).
  - `RECOVERY_BUNDLE_FAILED`: invalid bundle header/version/network, truncation, trailing bytes, or size limit exceeded.
  - `WIRE_DECODE_FAILED`: malformed/noncanonical/wrong-kind/mismatched embedded HDK v1 archive frame (`hdk::wire::Error`).
  - `RECOVERY_MISMATCH`: embedded trailer or `expectedBundleSha256` mismatch, offer ID mismatch, network mismatch, embedded funding tx invalid or mismatching `VerifiedContract::funding()`, or external coin anchor mismatch (`CoinMismatch`).
  - `VERIFICATION_FAILED`: oracle announcement or lender/borrower SHRINCS exit signature verification failed.
  - `SETTLEMENT_FAILED`: invalid receipt JSON or failed receipt opening/quorum/numeric/timeout settlement.

### Check a lender handoff before signing

For a single previous contract, the lender can sign an exact successor while both parties are online. The borrower can review and use it later. Both IDs come from locally approved terms. Obtain the previous funding transaction independently.

```js
import { verifyLenderPreapproval } from "hdk-wasm/node";

const option = await verifyLenderPreapproval(
  previousArchive, previousId, { fundingTx: observedTransaction },
  {
    archiveFrame: nextArchive,
    approvedOfferId: nextId,
    backupAcks: [borrowerAck, lenderAck],
    lenderPsbt,
  },
);
console.log(option.successor.fundingTxid, option.collateralDeltaSats, option.feeSats);
```

Use raw `Uint8Array` frames and binary BIP174 PSBT bytes. The successor needs an explicit funding plan. HDK checks both signed exit batches for each loan, the previous collateral, the two successor backup acknowledgments and the previous lender's approval over every input and output. The predecessor can appear at any input index. The response lists all input coins and all non-collateral outputs. A positive delta increases collateral, zero leaves it unchanged, and a negative delta withdraws it. The weight estimate uses `VerifiedContract::estimate_approved_funding_weight` on the actual `lenderPsbt`, crediting verified signatures already present (such as a short first-use lender approval) while using conservative stateless/wallet templates for missing signatures; retaining the signed PSBT is required to preserve any smaller estimate.

The application still checks payout rules, participant changes, fee limits, key ownership, chain state and the availability of all required coins. The new collateral has no independent chain anchor yet. The borrower and wallets still need to sign. `lenderApprovalVerified` is true while `jointSpendSignatures` remains false. See [the handoff tests](test/preapproval.test.mjs) and the [portable node driver](scripts/preapproval.mjs). The tests use Python 3 and the sibling HDK tools to generate the handoff locally.

### Verify and settle an archive-free portable claim (`HDKC` v1)

`verifyClaim` and `settleClaim` delegate directly to `hdk::contract::claim::Claim::open` and `Claim::settle` without any contract archive. The recipient must supply both an independently authenticated SHA-256 pin of the exact claim bytes (`expectedClaimSha256`) and an independent collateral coin or funding transaction anchor (`{ outpoint, valueSats, scriptPubkeyHex }` or `{ fundingTx }`).

```ts
import { verifyClaim, settleClaim } from "hdk-wasm";

// 1. Verify before an event (no archive required) and review exact outputs & fee
const claim = await verifyClaim(claimBytes, expectedClaimSha256, {
  outpoint: externalOutpoint,
  valueSats: externalValueSats,
  scriptPubkeyHex: externalSpkHex,
});
console.log({
  offerId: claim.offerId,
  eventId: claim.eventId,
  label: claim.label,
  threshold: claim.threshold,
  prevout: claim.prevout.outpoint,
  outputs: claim.outputs,
  feeSats: claim.feeSats,
  oracleAnnouncementsChecked: claim.verificationBoundary.notVerified.oracleAnnouncements, // false
  otherExitsChecked: claim.verificationBoundary.notVerified.otherExits, // false
});

// 2. Redeem after a named oracle decision (Receipt::Event or Receipt::Quorum)
const settled = await settleClaim(
  claimBytes,
  expectedClaimSha256,
  { fundingTx: independentFundingTxBytes },
  receiptJson,
);
console.log({
  txid: settled.txid,
  txHex: settled.txHex,
  matchedOracles: settled.matchedOracles,
});
```

`ClaimVerificationBoundary` separates what `Claim::open` proves (canonical HDKC v1 format, required SHA-256 pin, Merkle proof path to the supplied coin, single-exit sighash and both exit signatures, and named receipt openings on `settleClaim`) from what it does **not** prove (`otherExits: false`, `oracleAnnouncements: false`, `bitcoinChainInclusion: false`, `utxoUnspentStatus: false`, `fundingTxSignatures: false`, `relayAndFeePolicy: false`). An offer ID alone cannot authenticate the label or event; each recipient must independently approve the claim digest, ordered outputs, and fee.

### Verify a finalized signed funding transaction (`verifySignedFunding`)

`verifySignedFunding` delegates to `VerifiedContract::verify_signed_funding` for contracts with a full archived funding plan (`offer.funding`). Supply the canonical archive frame, explicit `approvedOfferId`, finalized funding transaction bytes/hex, and all independently anchored predecessor contracts (empty or omitted for wallet-only initial funding; any order for single- or multi-predecessor splices).

```ts
import { verifySignedFunding } from "hdk-wasm";

const funded = await verifySignedFunding(
  successorArchiveFrame,
  successorApprovedOfferId,
  signedFundingTxBytes,
  [
    {
      archiveFrame: previousArchiveFrame,
      approvedOfferId: previousApprovedOfferId,
      expectedAnchor: { fundingTx: previousFundingTxBytes },
    },
  ],
);
console.log({
  txid: funded.txid,
  wtxid: funded.wtxid,
  weight: funded.weight,
  inputs: funded.inputs,           // kind: "predecessor" | "wallet", valueSats, witnessItemCount
  outputs: funded.outputs,         // output 0 = collateral, 1.. = change/withdrawals
  feeSats: funded.feeSats,
  fundingSigsVerified: funded.verificationBoundary.verified.fundingTxSignatures, // true
  planInputsChainChecked: funded.verificationBoundary.notVerified.planInputChainAuthentication, // false
});
```

Every joint predecessor witness and every wallet input witness (P2WPKH, Taproot key-path, or HDK two-leaf P2MR payout) is cryptographically verified offline against the approved funding plan. Callers still authenticate plan wallet input UTXOs on chain and check confirmation, unspent status, backup acknowledgments, and fee policy separately.

### Regtest address helpers (`regtestAddress`, `regtestScript`)

`regtestAddress` and `regtestScript` are available on both the synchronous verifier (`HdkWasmVerifier`) and the top-level async convenience exports (`hdk-wasm`, `hdk-wasm/browser`, `hdk-wasm/node`), backed directly by `rust-bitcoin`'s `Address::from_script(..., Network::Regtest)` and `Address::from_str` + `require_network(Network::Regtest)`:

```ts
import { regtestAddress, regtestScript } from "hdk-wasm";

// Encode standard addressable scripts on regtest (including P2MR bcrt1z, P2TR bcrt1p, P2A, P2WPKH/P2WSH bcrt1q):
const p2mrAddr = await regtestAddress("52203bde3cb6378cea0ee215678a4d6a5ee4c61ee23b2d5835c0d6d3a4636774a434");
// => "bcrt1z..."

// Valid unaddressable scripts (such as OP_RETURN) return null:
const opReturnAddr = await regtestAddress("6a04deadbeef");
// => null

// Decode genuine regtest-specific bcrt1... witness addresses with valid BIP173/BIP350 checksum:
const scriptHex = await regtestScript(p2mrAddr!);
// => "52203bde3cb6378cea0ee215678a4d6a5ee4c61ee23b2d5835c0d6d3a4636774a434"
```

- **Display-only legacy ambiguity**: `regtestAddress` delegates directly to `Address::from_script(&script, Network::Regtest)`, which formats legacy P2PKH (`m...`/`n...`) and P2SH (`2...`) scripts using Bitcoin's shared test-network Base58Check prefixes (`0x6f`/`0xc4`). Those prefixes are identical across regtest, testnet3, testnet4, and signet, so legacy outputs from `regtestAddress` are **display-only** and network-ambiguous.
- **Strict witness-only decoding**: `regtestScript` accepts only genuine regtest-specific `bcrt1...` (or all-uppercase BIP173/BIP350 `BCRT1...`) witness addresses with valid checksums, and explicitly rejects mainnet (`bc1...`, `1...`, `3...`), testnet/signet (`tb1...`), and network-ambiguous legacy Base58Check (`m...`, `n...`, `2...`) addresses with `HdkWasmError("INVALID_INPUT", ...)`.

### Pairing with `hdk-js`

`hdk-js` provides pure-TypeScript canonical wire encoding/decoding and structural review without SHRINCS signature verification; `hdk-wasm` accepts the raw canonical `Uint8Array` frames produced by `hdk-js` (or Rust `hdk` / Python `tools/wire.py`) and performs full cryptographic verification and `rust-bitcoin` settlement transaction assembly.

## Review fixed lots and top-ups

The synchronous `HdkWasmVerifier` exposes two additional checks. Both require independent policy JSON bytes and throw on incomplete or inconsistent evidence.

- `reviewLadder(archive, policy, funding, vout, spends)` takes the signed [ladder](../hdk/LADDER.md) bytes, observed funding transaction, numeric output index and an optional array of witnessed transaction hex strings. Include all parent splits in any order. The report separates remaining collateral from sales without a supplied collection.
- `reviewDisjoint(parent, parentPolicy, successor, policy)` takes two signed archive frames and the corresponding approved policy bytes, with both offer IDs pinned. It checks the inherited payouts and identifies the event behind every row.

Neither method connects to a chain. See [DHC Verify](../dhc-verify/README.md#verify-a-ladder-or-a-two-event-top-up) for executable fixtures and the limits of offline review.

## Reproducible Tests

Run the self-contained Node test suite (no browser tools, no server, no global installs):

```sh
npm test
# or:
node --test test/*.test.mjs
```

### What the test suite proves

- [`test/parity-and-tamper.test.mjs`](test/parity-and-tamper.test.mjs):
  - **WIRE.md synthetic fixture**: verifies `offer`, `accept`, `sign`, `archive`, recovery (`VerifiedContract::restore_pinned`), and exact byte-for-byte settlement parity against native Rust `hdk settle`.
  - **Fresh mixed-mode contract** (`hdk demo --profile typed --mode mixed --outcome liquidate-02`, stateless 5777B borrower + stateful 596B lender): proves exact byte parity with Rust `exit.hex` using both explicit coin anchors and funding transaction anchors, plus tamper detection for flipped borrower exit signature, flipped lender exit signature, flipped oracle announcement signature, changed approved Offer ID, changed outpoint txid/vout, changed coin value/scriptPubKey, modified funding tx, tampered receipt opening/label/schema, raw unframed JSON, and trailing bytes.
  - **Fresh hash-cover 52-exit top-up + splice & stateless timeout contracts**: proves exact settlement byte parity, cooperative splice identification via `identifySpend` with successor archive, splice witness tamper detection, and height-locked timeout settlement parity.
  - **Full 5-kind ceremony** (`hdk-oracle` 16-bit numeric + two live `hdk-peer` processes): proves cryptographic verification of `Offer`, `Accept`, `Sign`, `Archive`, and Kind 5 `BackupAck` pairs (both orders), tamper detection on duplicate roles / flipped ack signature / wrong `archive_sha256` / swapped role, and exact byte-for-byte 16-bit numeric settlement parity + tampered digit opening rejection.
  - **Fresh 2-of-3 multi-oracle quorum contract**: proves exact `Receipt::Quorum` settlement parity with native Rust, additional oracle announcement signature tamper rejection, and insufficient/duplicate/flipped quorum vote rejection.
- [`test/cooperative-close.test.mjs`](test/cooperative-close.test.mjs):
  - Exercises genuine local `../hdk/target/release/hdk-peer` `close-draft` / `close-sign` / `close-finalize` with synthetic `typed` (stateful) and `hash-cover` (mixed) loans, verifying explicit coin and funding-tx anchors across both Node async and browser sync verifier APIs with zero oracle decisions.
  - Verifies refusal of mismatched proposals (swapped output order, balanced value/script changes, unbalanced fee, zero-sat output, alternate signed close), mismatched/tampered witnesses (unsigned draft, flipped lender/borrower joint signatures, bad `SIGHASH_ALL`, swapped/duplicate signatures, tampered joint script or P2MR control block, extra witness item), same-txid pre-signed oracle exits, wrong pinned offer ID, unframed archive JSON, wrong external coin anchor, tampered archive exit signature, and malformed transaction bytes.
- [`test/recovery-bundle.test.mjs`](test/recovery-bundle.test.mjs):
  - Builds an ephemeral offline native Rust crate depending on `../hdk` (`default-features = false`) to generate real v1 recovery bundles for the WIRE.md fixture, a witnessed funding-tx named+timeout contract, a `hash-cover` 2-of-3 quorum contract, and an 8-bit 2-of-3 numeric contract, proving exact byte-for-byte settlement parity between `hdk-wasm` (`verifyRecoveryBundle` / `settleRecoveryBundle` across Node async and Browser sync) and native `RecoveryBundle::open_bytes` + `RecoveredContract::settle`.
  - Proves `archiveFrame` extraction interoperates directly with `verifyArchive`, `restoreContract`, `settleContract`, and `identifySpend`, and `bundleFundingTxBytes` interoperates directly with `inspectFundingTx` (preserving witnessed `wtxid`).
  - Covers tampered embedded trailers, wrong `expectedBundleSha256` pins, changed `approvedOfferId` and independent coin/funding-tx anchors, attacker-recomputed trailers over mutated signatures/archive frames/funding transactions, cross-bundle substitution, invalid headers/versions/networks, truncation, trailing bytes, oversize limits, tampered receipts, and a clean isolated consumer package (`package.json` + `dist/` only).
- [`test/claim-and-funding.test.mjs`](test/claim-and-funding.test.mjs):
  - Builds an ephemeral offline native Rust crate depending on `../hdk` (`default-features = false`, `features = ["first-use"]`) to prove exact cross-language parity for archive-free `verifyClaim` / `settleClaim` (typed multi-output single-oracle and hash-cover 2-of-3 quorum claims, explicit coin and funding-tx anchors, Node async and Browser sync, exact byte parity with both `Claim::settle` and `VerifiedContract::settle`), `verifySignedFunding` (wallet-only P2WPKH + Taproot + HDK P2MR funding, single-predecessor `FirstUse` splice, multi-predecessor consolidation in any order, pure rollover, plus compact-offer/missing/duplicate/tampered-witness/bad-anchor rejection), and `verifyLenderPreapproval` crediting verified `FirstUse` short signatures via `estimate_approved_funding_weight` while keeping stateless weight estimates unchanged.
- [`test/regtest-address.test.mjs`](test/regtest-address.test.mjs):
  - Tests `regtestAddress` and `regtestScript` (Node async and Browser sync) against independent BIP173/BIP350/rust-bitcoin known vectors (P2MR `bcrt1z...`, P2TR `bcrt1p...`, P2A `bcrt1pfeesnyr2tx`, P2WPKH/P2WSH `bcrt1q...`, uppercase QR format, valid unaddressable scripts like `OP_RETURN` returning `null`), real HDK contract collateral and exit outputs (WIRE.md fixture and fresh `hdk demo` contract), display-only legacy P2PKH/P2SH formatting and explicit rejection on decode, and explicit rejection of mainnet, testnet/signet, mixed-case, bad-checksum, wrong-variant, and malformed inputs.
- [`test/consumer-and-portability.test.mjs`](test/consumer-and-portability.test.mjs):
  - Audits `WebAssembly.Module.imports` on `dist/wasm/hdk_wasm_bg.wasm` to verify zero RNG, crypto, network, WASI, or filesystem host imports.
  - Verifies browser ESM output files contain zero Node-only imports or globals.
  - Tests strict input validation (missing `approvedOfferId`, non-`Uint8Array` frames, ambiguous/out-of-range anchors, uninitialized sync access).
  - Stages a fresh isolated consumer directory containing **only** `package.json` + `dist/` and verifies loading via bare `"hdk-wasm"`, `"hdk-wasm/browser"` (explicit WASM bytes), `"hdk-wasm/node"` (zero-arg sync init), direct `./node_modules/hdk-wasm/dist/index.js`, and strict browser-only TypeScript typechecking (`lib: ["ES2022", "DOM"]`, `types: []`).

### Timestamped exits and cooperative DLC upgrades

For a [DLC upgrade](../hdk/UPGRADE.md), verified offers, acceptances and archives expose `dlc` (old contract ID and sorted funding keys), `outcomeTime` and `refundTime`. The existing `timeoutHeight` is null for Unix schedules. An identified refund has `kind: "timeout"` and either `timestamp` or `height`. Inspect the chain separately for maturity.

`verifySignedFunding` checks both original funding signatures and returns `inputs[0].kind === "dlc"` and `verificationBoundary.verified.dlcFundingSignatures === true`. Supply previous DHC archives only for DHC splices. Use the [DDK adapter](../hdk-ddk/README.md) to verify the original DLC messages independently.

## Distribution notices

The build embeds the [project license](../LICENSE) and [third-party notices](THIRD_PARTY_NOTICES.txt) in `dist/core.js`. The standalone verifier and recovery desk keep them when bundling. The package also carries both files in `dist/`. Include both files if you distribute the WebAssembly binary separately.

After updating the locked WebAssembly dependencies, cache the new crates, then run `python3 scripts/notices.py > THIRD_PARTY_NOTICES.txt` from this directory and review the changes. The script reads Cargo's local package metadata and license files. The [MITNFA template](scripts/MITNFA.txt) for `hex_lit` comes from [SPDX](https://spdx.org/licenses/MITNFA.html).
