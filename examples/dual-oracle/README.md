# Dual-Oracle Example (Synthetic Regtest Only)

Standalone example pairing genuine **DDK `2.0.0-rc.11`** classical DLC oracle primitives (`OracleAnnouncement`, `OracleAttestation`, BIP340 Schnorr nonce signing, adaptor point derivation, and standalone TLV wire encoding) with local **HDK** (`discreet-hash-contracts`) DHC oracle primitives (`hdk::signing::Key`, `hdk::oracle::{announce, decide, commitment, Announcement}`, `hdk::contract::events::Receipt`) for the **same recorded enumerated decision**.

Events are opaque 32-byte identifiers (`lowercase64hex`) with generic enumerated string labels (`>= 2` unique non-empty strings sorted lexicographically by UTF-8 bytes). There is no business, loan, collateral, or contract state logic in this crate.

## Safe Boundary & Trust Model

Read this boundary before running or integrating:

1. **Synthetic regtest only:** For local synthetic fixtures and regtest experimentation. Never use with deployed keys, production oracles, Bitcoin mainnet, or real funds.
2. **Single synthetic process/session test signer boundary:**
   - **Offline mode (`LocalDualOracle`):** One local synthetic session owns ephemeral (or explicit synthetic test seed) keys for both protocols and persists the DHC decision **first** through `hdk::oracle::decide` in a disposable temporary directory before deriving the single classical DLC Schnorr attestation for that exact label. There is **no** independent DLC signer command, so a caller cannot sign a conflicting DLC outcome or reuse a Schnorr nonce across two messages.
   - **Read-only HTTP loopback consumer (`LoopbackDhcClient` + `CompanionDlcOracle`):** Consumes a local DHC oracle HTTP service using strictly read-only `GET` requests. It **never** reads `DHC_ADMIN_TOKEN` or any credential environment variable, **never** sends `POST` requests or `Authorization` headers, and **never** contacts non-loopback hosts or proxies. It verifies the upstream DHC announcement against an independently pinned `hdk::signing::Key`, verifies the DHC SHA-256 opening preimage against that signed announcement, and derives at most one classical DLC attestation for the event under an in-memory and optional on-disk single-decision guard (protecting the DLC Schnorr nonce even if an upstream test server equivocates).
3. **No DLC-to-DHC cryptographic bridge:** An existing classical DLC Schnorr signature cannot be converted into a valid DHC SHA-256 preimage opening, and this example makes no claim of doing so. Derivation is strictly one-way from a recorded, verified DHC decision (`label` + verified `opening`) to a classical DLC Schnorr attestation for the same `label`.
4. **No production bridging guarantees:** Because DHC (SHRINCS + SHA-256 hash openings) and classical DLC (secp256k1 Schnorr adaptor signatures) use distinct keys and primitives, agreement between the two outputs is enforced operationally by the single synthetic session boundary and checked on the resulting artifacts via `verify_dual_announcement` and `verify_dual_outcome`. Secrets are kept ephemeral in memory or derived from disposable test seeds and are never written to stdout or state files.

## Quickstart (Offline, No Service Required)

From this directory (`examples/dual-oracle`), using a local target directory, 2 build jobs, and cached dependencies:

```sh
CARGO_TARGET_DIR=./target cargo test --offline -j 2
CARGO_TARGET_DIR=./target cargo run --offline -j 2 -- demo
CARGO_TARGET_DIR=./target cargo run --offline -j 2 -- demo --outcome beta
```

`demo` uses a deterministic synthetic test seed and a disposable temporary directory that is removed on exit. Re-running `demo` with the same `--outcome` produces identical DHC and DLC announcements, receipts, attestations, and standalone DLC TLV hex strings.

## Connecting to a Local DHC Oracle HTTP Service

### HTTP Contract

The local loopback service exposes:

| Method | Path | Auth | Body / Response |
| --- | --- | --- | --- |
| `GET` | `/v1/key` | none | Raw `hdk::signing::Key` (JSON 96-char lowercase hex string) |
| `GET` | `/v1/events/{lowercase64hex}/announcement` | none | Raw `hdk::oracle::Announcement` JSON |
| `GET` | `/v1/events/{lowercase64hex}/receipt` | none | Raw `hdk::contract::events::Receipt` JSON |
| `POST` | `/v1/events/{lowercase64hex}/announcement` | `Authorization: Bearer <DHC_ADMIN_TOKEN>` | Request `{"labels":["a","b"]}`; idempotent; `409 Conflict` on mismatch |
| `POST` | `/v1/events/{lowercase64hex}/receipt` | `Authorization: Bearer <DHC_ADMIN_TOKEN>` | Request `{"label":"a"}`; idempotent; `409 Conflict` on mismatch |

`dual-oracle consume` calls **only** the three read-only `GET` endpoints and rejects any `--base-url` that is not plain `http://` targeting `127.0.0.1`, `localhost`, or `[::1]`.

### End-to-End Local Service Flow

1. Start the local DHC HTTP oracle service on a dedicated loopback port (e.g. `127.0.0.1:PORT`) with its own `DHC_ADMIN_TOKEN` in the service/operator shell.
2. Pin the oracle's public key independently out-of-band (for a local test run, inspect `/v1/key` once and pass that pinned hex value to `--dhc-key`):

   ```sh
   BASE_URL="http://127.0.0.1:${PORT}"
   DHC_KEY=$(curl -sf "${BASE_URL}/v1/key" | tr -d '"')
   EVENT_HEX="1111111111111111111111111111111111111111111111111111111111111111"
   ```

3. From the admin/service test harness (never from `dual-oracle`), announce and decide the event:

   ```sh
   curl -sf -X POST "${BASE_URL}/v1/events/${EVENT_HEX}/announcement" \
     -H "Authorization: Bearer ${DHC_ADMIN_TOKEN}" \
     -H "Content-Type: application/json" \
     -d '{"labels":["alpha","beta"]}'

   curl -sf -X POST "${BASE_URL}/v1/events/${EVENT_HEX}/receipt" \
     -H "Authorization: Bearer ${DHC_ADMIN_TOKEN}" \
     -H "Content-Type: application/json" \
     -d '{"label":"alpha"}'
   ```

4. Run the read-only dual-oracle consumer in a shell without `DHC_ADMIN_TOKEN`:

   ```sh
   STATE_DIR=$(mktemp -d)
   CARGO_TARGET_DIR=./target cargo run --offline -j 2 -- consume \
     --base-url "${BASE_URL}" \
     --dhc-key "${DHC_KEY}" \
     --event "${EVENT_HEX}" \
     --state-dir "${STATE_DIR}"
   rm -rf "${STATE_DIR}"
   ```

   To inspect and pin the dual announcement before a decision has been posted (using a disposable deterministic synthetic `--seed-hex` so a second invocation after decision reuses the same synthetic DLC announcement key and event nonce under `--state-dir` single-decision protection):

   ```sh
   SYNTHETIC_SEED="2222222222222222222222222222222222222222222222222222222222222222"
   CARGO_TARGET_DIR=./target cargo run --offline -j 2 -- consume \
     --base-url "${BASE_URL}" \
     --dhc-key "${DHC_KEY}" \
     --event "${EVENT_HEX}" \
     --seed-hex "${SYNTHETIC_SEED}" \
     --state-dir "${STATE_DIR}" \
     --announcement-only
   ```

   Then re-run the same command without `--announcement-only` after the receipt is posted to derive and verify the matching classical DLC attestation once.

## What `verify_dual_outcome` Checks

- Both announcements carry valid signatures under their independently pinned keys (`hdk::oracle::Announcement::verify` and `ddk::ddk_messages::oracle_msgs::OracleAnnouncement::validate`).
- Both announcements bind the exact same 32-byte `event_id` and canonical enumerated label set, with distinct non-empty DHC SHA-256 commitments and one DLC nonce.
- The DHC receipt is `Receipt::Event` and `SHA256(opening)` equals the signed DHC commitment for `label`.
- The classical DLC attestation passes `OracleAttestation::validate`, matches the pinned DLC key, `event_id`, single announced nonce, and the **exact same `label`**.
- The classical DLC signature scalar satisfies `s * G == adaptor_point` computed via `ddk_dlc::get_adaptor_point_from_oracle_info` and `ddk_dlc::secp_utils::schnorrsig_decompose`.
- Both `OracleAnnouncement` and `OracleAttestation` round-trip cleanly through standalone DLC TLV serialization (`TlvRecord::to_tlv_bytes` / `from_tlv_bytes`).
