# Review an agreement before funding

Each party can use [contract::review](src/contract/review.rs) to compare a proposed or signed HDK v1 contract with its own records. The reviewer needs public data only. It reconstructs the P2MR lock and every exit, checks the signed oracle announcements and verifies each available participant signature batch. The software cannot tell who controls an oracle key. Obtain that key and the intended event through an independent channel.

## Try the full exchange locally

Run from this directory with the dependencies cached. The [example](examples/exchange.rs) creates synthetic test records in a new directory. The saved approvals and public messages are bundled together for demonstration only.

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo build --offline --locked --bin hdk
demo="$(mktemp -d)/exchange"
cargo run --offline --locked --no-default-features --example exchange -- --export "$demo"
reviewer="$CARGO_TARGET_DIR/debug/hdk"
"$reviewer" review --require-terms --require-backups --policy "$demo/approved.json" \
    --exchange "$demo/complete.hdkx" --pins "$demo/complete.pins.json"
```

The complete review returns `match`. Repeat with `one-backup.hdkx` and its matching `one-backup.pins.json` to get `incomplete`. Using the older transcript with the current pins fails restoration. See [Exchange](EXCHANGE.md) for storage and retry rules.

## What to compare

1. Prepare the expected oracle keys in order, threshold, event ID, collateral and exit fee from your own records. Include the exact funding plan, participant keys and ordered destinations for **every** outcome. Check timeout, change, scripts and fees before approving the offer. For a first review, omit `offerId`.
2. Review `offer.hdk`. A lender signs the exits in Accept. The borrower checks `offer.hdk accept.hdk` before signing. Inspect `mismatches`, `checked`, `unreferenced` and `signatures`. A matching offer is still incomplete at this stage.
3. After independent approval, save the exact offer ID locally. Review `offer.hdk accept.hdk sign.hdk` or the canonical `archive.hdk` with that ID in the reference. Do not copy an ID from an unreviewed archive.
4. Save and reread the full archive on each side. Verify both role-specific acknowledgments before asking a wallet to fund. The signatures attest to the archive hash. They cannot guarantee continued storage.

```sh
hdk review --require-terms --policy pre-sign.json offer.hdk accept.hdk
hdk review --require-terms --require-backups --policy approved.json \
    offer.hdk accept.hdk sign.hdk borrower.ack lender.ack
hdk review --require-terms --require-backups --policy approved.json \
    archive.hdk borrower.ack lender.ack
```

Frames may arrive in either order for review. Each kind and acknowledgment role must be unique, and prerequisites must be present. The [wire format](WIRE.md) caps each frame at 4 MiB. The distinct `hdk verify` command checks an archive against a supplied funding transaction.

## Policy and report

| Coverage | JSON fields |
| --- | --- |
| Required for a basic match | `oracleKeys`, `threshold`, `eventId`, `lockedSats`, `exitFeeSats`, `offerId` |
| Also required by `--require-terms` | `profile`, `bits`, `parties`, `funding`, `exits` |
| Required for timestamped offers | All fields from the first two rows, including exact Unix `lockTime` values |
| Additionally required for a DLC upgrade | `dlc` with the old `contract_id` and both sorted `keys`, plus both signed backup acknowledgments |
| Required by `--require-backups` or by supplying either acknowledgment | Both valid role signatures on this exact archive |

The reviewer compares every supplied field, including order. Use lowercase hex for scripts, 48-byte keys and 32-byte IDs. Use canonical decimal strings for satoshis. Numeric widths and heights are integers. Named outcomes have explicit `"bits": null`. In compact offers the first coin's value and script and the funding fee are unknown. A complete comparison of a compact description still requires separate coin resolution.

For [timestamp schedules and upgrades](UPGRADE.md), use `VerifyPolicy::from_local_offer` on a proposal reconstructed independently from your own records. A peer offer cannot supply its own trusted terms.

`VerifyPolicy::from_terms` takes local `Terms`, optional `&Funding`, optional borrower and lender `PartyKeys` as a pair, additional ordered oracle keys, threshold and optional numeric width. Keep its `to_json_pretty()` output as a pre-sign reference. Use `with_approved_offer_id` after approval. For sparse JSON, parse `Expectations::from_json_slice`, then call `review(&frames, options)` or `review_exchange(&transcript, pins, options)`. The CLI accepts the same sparse JSON. Use `ReviewOptions { require_terms: true, require_backups: true }` for both checks. See the [tests](tests/review.rs) for full and partial references.

| Exit | Verdict | Interpretation |
| ---: | --- | --- |
| 0 | `match` | All requested references and signatures verified. |
| 2 | `incomplete` | Required references, signatures or acknowledgments are missing. |
| 1 | `mismatch` | At least one supplied expectation differs, even if other evidence is missing. |
| 1 | Input or verification error | The reviewer could not validate the supplied data. |

`missing` names absent reference fields. Inspect `signatures` and `evidence.backups` separately. Even a complete review makes no chain observation and signs nothing. Verify funding witnesses with `VerifiedContract::verify_signed_funding`, check the actual coins against a trusted node and identify spending paths from the witness. Two outcomes can share a transaction ID. All examples use disposable SHRINCSnet regtest coins.
