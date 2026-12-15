# Give one recipient a single agreed payment

A liquidator usually needs the right to collect one payout. The two parties can give them a small **HDKC claim** for a particular named exit. It contains both parties' signatures, the exact transaction, one script proof and only the selected oracle commitments. A named quorum or an explicit [price band](BANDS.md) works. A claim for a timed outcome preserves its Unix locktime. Check chain median time past before broadcast. Numeric prefix exits and both kinds of refunds require a [full backup](RECOVERY.md).

The claim includes the event, label, contract ID, collateral outpoint and **every output of this exit**, including a borrower's change or a fee anchor. It omits the other destinations, other event commitments, funding inputs and full announcements. Anyone with the file and a matching receipt can broadcast the agreed payout. Only the designated recipients can spend their keyed outputs.

## Before funding

Both parties approve the offer, verify the signed archive and keep their own complete backups. Each independently computes `ready.claim(label)?` and authenticates its `sha256()` to the recipient over a trusted channel. They should agree on the exact file digest. A hash supplied only by the person sending an untrusted file provides no independent approval.

The recipient compares the intended outcome, payment script, amount, fee, event and deadline policy with its own records. Check the **entire** payout including any other outputs. The claim does not prove that the human-readable label belongs to the event. Authenticating the digest binds that metadata to the approved file. The script verifies the opening against a hash. Oracle identity and announcement validation remain with the parties that verified the full offer.

## After funding

Use the independently observed funding output and approved claim digest with [Claim::open](src/contract/claim.rs). Confirm that the UTXO is still unspent and this is the active contract. On a rollover authenticate new claims and retire the old ones after confirmation. Recheck on a reorg.

- `commitments()` returns the ordered hashes for this one label. Use `verify_opening(index, &opening)` to check a single response as it arrives. A matching opening alone may fall short of the threshold.
- For a named quorum, collect distinct indices and call `settle` with a `Receipt::Quorum`. For one oracle use `Receipt::Event`. The resulting transaction has exactly the same bytes as settlement from the full archive with the same receipt.
- Other outcomes are absent. A recipient cannot diagnose a competing quorum across the full menu. Keep the parties' [collector](src/contract/collector.rs) and chain observer active. Distinct witnesses can share a transaction ID. Classify a confirmed payment from its actual witness.

## Try a disposable loan

From the root of a built Rust checkout, run the following offline. The one machine plays every role, so the computed digest and coin only illustrate the data flow.

```sh
HDK="$PWD/target/release/hdk"
work=$(mktemp -d)
"$HDK" demo "$work/loan" --profile hashcover --lots --outcome liquidate-07-85
(
  cd "$work/loan"
  "$HDK" claim archive.hdk funding.hex liquidate-07-85 --approved approved.id > "$work/pay.hdkc"
  cp funding.hex receipt.json "$work"
)
(
  cd "$work"
  pin=$(sha256sum pay.hdkc | cut -d' ' -f1)
  "$HDK" redeem pay.hdkc funding.hex --sha256 "$pin"
  "$HDK" redeem pay.hdkc funding.hex --sha256 "$pin" --receipt receipt.json > paid.hex
  test "$(cat paid.hex)" = "$(cat loan/exit.hex)"
)
```

A real recipient can use a separately observed outpoint and coin directly with Rust or the WebAssembly client. The CLI takes the funding transaction in hex and uses output zero. It never broadcasts.

## Binary layout

The six-byte prefix is ASCII `HDKC`, version 1, network 1 (experimental regtest). The remaining bytes encode a Bitcoin witness-style vector of byte strings with CompactSize lengths. Its first ten fields are the offer ID, event ID, UTF-8 label, two bytes for leaf version and threshold, two exit public keys, two raw exit signatures, control block and unsigned transaction. Each remaining field is one 32-byte oracle commitment, in policy order. A claim admits one to sixteen oracles and fits the 4 MiB HDK limit. The external pin is SHA-256 over the complete file.
