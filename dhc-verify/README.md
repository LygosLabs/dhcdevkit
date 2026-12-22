# DHC Verify

A borrower or lender can inspect a proposed agreement and verify its signed exits locally. These tools use experimental HDK on Hashstone and historical SHRINCSnet regtest. Use synthetic data and test coins only. The HTML and CLI never sign, broadcast or call a node. The HTML is fully offline. The CLI makes requests only when given an explicit loopback oracle URL.

## Try the standalone verifier

After the [source build](../README.md#build-and-check-the-clients), run `(cd dist && sha256sum -c SHA256SUMS)`. The build generates a manifest for the two standalone files, the license and third-party notices. The full check also creates `dist/dhc-verify.zip` with fixed timestamps and tests the extracted CLI in a clean directory. Run `python3 -B tools/package.py` to recreate the ZIP after a local build. CI builds the bundle twice and checks equality with the same WebAssembly input and toolchain. To check a downloaded artifact, run the same command inside its extracted directory and confirm its origin separately.

Open `dist/dhc-verify.html` in a browser that enables WebAssembly and Web Crypto for local files. The file contains its own verifier and sample transactions. No server is needed.

* Choose **Follow the exchange**. Advance through Offer, Accept, Sign, both backup acknowledgments, funding, lender approval, the signed top-up and a split settlement. Look for the 2,000,000 sat increase in collateral and the changed liquidation destination. Each step runs the actual checks on synthetic messages.
* Choose **Try a signed example**, then **Try a different trusted oracle**. The original signature still verifies. The agreement fails the independent key check. Switching the expectation back restores the original verdict.

Files and reports can expose the full loan. Keep them local. Never supply private keys or seeds.

## Verify a ladder or a two-event top-up

Select the agreement type in the offline HTML, or start a CLI command with `--ladder` or `--disjoint`. Each mode requires complete signed agreements and separate local references. Exit code 0 means the supplied evidence matches. Missing evidence or a failed check returns 1. Omit `--summary` for JSON. Run the examples below from `dhc-verify/` after building.

Append `--target hashstone` or select Hashstone in the HTML to require HashCover for the ladder or both top-up agreements. These reviews check agreement profiles only. They do not verify wallet funding witnesses or detect the active network. The built-in ladder uses HashCover and the historical top-up example uses Typed.

**Fixed lots.** In the HTML choose **Partial liquidation ladder** and **Replay three sales and repayment**. Advance from **Third sale** to **Repayment** and **East**. The loan closes while the third lot stays collectible. The example uses only the built-in public test records.

[Replay the public example](../README.md#three-sales-repayment-and-a-late-collection) with `bash test/ladder/replay.sh --summary`. To see the position after the first sale and before its buyer collects, run

```sh
node dist/dhc-verify.mjs --ladder test/ladder/ladder.json \
  --policy test/ladder/policy.json --observed test/ladder/funding.hex --vout 0 \
  --spend test/ladder/split-0.hex --summary
```

The verifier rebuilds every continuation and payment from the [approved policy](../hdk/LADDER.md), checks both parties' signatures, matches the exact funding output and authenticates the two event menus at every step. A fixed buyer can compare its script with the roster. A registered buyer should compare its verification key. Buyer selection uses that same roster at every step. The report includes the gross lot, fees and the split between collateral and sold funds.

Supply zero or more witnessed transaction hex files in any order. Include the parent splits. A gap, conflicting spend, or altered witness fails verification. `remainingSats` and `uncollected` describe **only the supplied history**. Omitting a valid later collection leaves the lot outstanding in this report. A registered buyer can construct another valid transaction shape outside the SDK. Such a spend needs separate investigation. For a live position, follow the [wallet tracker](../hdk-bdk/README.md).

**Two-event top-up.** In the HTML choose **Top-up with two oracle events** and **Try a two-event top-up**. To check your own files, use the original archive and its original approved policy alongside the successor and its own approved policy.

```sh
node dist/dhc-verify.mjs --disjoint test/disjoint/successor.hdk \
  --policy test/disjoint/successor.json --parent test/disjoint/parent.hdk \
  --parent-policy test/disjoint/parent.json --summary
```

Compare the two rows for `buyer-1`. The original event pays 100,000,000 sats to the buyer and 20,000,000 sats to the return script. The new event pays 120,000,000 sats to the buyer. The [top-up guide](../hdk/DISJOINT.md) explains the two pins, the exact parent input and the required oracle coordination.

All references here are synthetic test fixtures. For an independent review, obtain the policies and observed funding data from trusted records outside the bundle. These modes cannot establish confirmations, funding witness validity, backup availability, or whether the oracle made the right decision.

## Review your own test agreement

1. Get the expected **oracle public key and event ID** independently of the person sending the contract. A single oracle can sign many events. For a quorum, check the entire ordered key list and threshold.
2. Compare the Offer against agreed records before signing. Inspect the funding coins and change, the two parties' public keys, the fee, every payout, and any timeout. At Accept the lender has signed all exits. The borrower can verify that batch before returning Sign.
3. Once you approve the exact terms, save the offer ID in your own records. If it comes only from the archive under review, comparing it proves no independent approval. Both parties need their own records.
4. Supply **either** the signed Archive **or** the three messages. Add your local policy file. Select **Require all terms and both participants’ keys** and **Require both backup acknowledgments** for the full handoff. Both signatures cover the same canonical archive digest. They cannot prove future storage.
5. Check the funding transaction separately. Verify the actual coins, unspent status and confirmation depth with a trusted regtest node. The offline result alone never establishes these facts.

The policy file replaces the manual fields. [example-policy.json](example-policy.json) shows the six basic expectations. [A complete reference](walkthrough/initial/reference.json) shows all eleven. These sample approvals are for testing only.

| Fields | Comparison |
| --- | --- |
| `oracleKeys`, `threshold`, `eventId` | Ordered, distinct 48-byte keys, integer vote count and exact 32-byte event ID |
| `lockedSats`, `exitFeeSats`, `offerId` | Exact decimal strings and an independently approved 32-byte fingerprint |
| `profile`, `bits`, `parties` | Script profile, numeric width or explicit `null` for named outcomes, both exit and joint key pairs |
| `funding`, `exits` | All inputs, change in order, fee and every ordered payout including script, satoshis and locktime |

Use lowercase hex. Every supplied field is compared in full. Unknown or duplicate top-level fields fail. The last five fields become mandatory with `--require-terms` or a Unix timestamp schedule. A [DLC upgrade](#check-a-dlc-upgrade) additionally requires the `dlc` reference and both backup acknowledgments. The `checked` and `unreferenced` lists show exactly what you supplied. A compact offer omits its first input's value and script and therefore the funding fee. Resolving those facts still requires an external source.

## Standalone CLI

Run from this directory with Node 22 or newer. The single `dist/dhc-verify.mjs` file has no runtime package dependencies. It prints JSON by default. Add `--summary` for a readable list of oracle keys, amounts, timeout, payout addresses and unchecked fields. Use `--help` for all flags.

```sh
v=dist/dhc-verify.mjs
a=walkthrough/initial
b=walkthrough/topup
node "$v" --policy example-policy.json example.hdk
node "$v" --require-terms --require-backups --policy "$a/reference.json" \
  "$a/offer.hdk" "$a/accept.hdk" "$a/sign.hdk" "$a/borrower.ack" "$a/lender.ack" \
  --funding "$a/funding.hex"
```

| Exit | Verdict | Meaning |
| ---: | --- | --- |
| 0 | `match` | The six basic references, all requested comparisons, both participant exit batches and the oracle signatures verified. |
| 2 | `incomplete` | Required reference values, signatures or acknowledgments are missing. Inspect `missing`, `signatures` and `evidence.backups` separately. |
| 1 | `mismatch` | An expectation differs. The report lists fields and up to 24 specific differences. This takes precedence over missing evidence. |
| 1 | `error` | Invalid input, unsupported target, target incompatibility or failed verification. The CLI writes the error to stderr. |

### Target compatibility (`--target hashstone`)

Pass `--target hashstone` on the CLI, select **Hashstone (HashCover / 0xc0 only)** under **Compatibility target** in the standalone HTML, or pass `{ target: "hashstone" }` to `review()`.

* Requires the contract to use the `hash-cover` profile (P2MR tapscript leaf version `0xc0`). Rejects `typed` (`0xc2`) contracts before a positive verdict—including Offer-only checks and restored HDKX exchanges—even if your policy sets `"profile": "typed"`.
* Rejects any supplied `typed` (`0xc2`) predecessor contract (`--previous`, with either `--lender-psbt` or `--funding`) and any supplied P2MR wallet or predecessor input proof whose witness uses leaf version `0xc2`, another unsupported leaf version, or a non-standard annex.
* Adds a `target` object to the JSON report (`name`, `requiredProfile`, `requiredLeafVersion`, `contractChecked`, `predecessorsChecked`, `fundingWitnessesVerified`, `bareScriptRootsChecked`, `nodeRulesChecked`), prints a `Target` line in `--summary`, and renders a **Target compatibility** section in the HTML.

```sh
node dist/dhc-verify.mjs --target hashstone --require-terms --require-backups \
  --policy walkthrough/initial/reference.json \
  --funding walkthrough/initial/funding.hex \
  walkthrough/initial/archive.hdk walkthrough/initial/borrower.ack walkthrough/initial/lender.ack
```

**Limits of target checking**

* **Bare P2MR script roots and addresses (`bcrt1z...`) cannot prove hidden leaf compatibility.** A P2MR `scriptPubKey` (`5220...`) commits only to a Merkle root. Payout destinations, change outputs, backup leaves, `--address` matches, and unsigned or unverified wallet inputs can still hide incompatible (`0xc2`) leaves behind that root. Require a compatible wallet descriptor or independently verified script for every payout, backup, and change path.
* **Funding witness scope.** `--funding` cryptographically verifies every wallet and predecessor input witness (P2WPKH, Taproot key-path, DLC 2-of-2 P2WSH, or `0xc0` P2MR payout/predecessor). `--observed` checks only the transaction body and leaves `target.fundingWitnessesVerified` false, though any witness present on a known P2MR input is still rejected if it uses `0xc2` or another incompatible leaf version.
* **No node rule checks offline.** Offline verification cannot confirm a node's active consensus rules, activation heights, or standard relay policy. Check those separately against a trusted node.
* **Legacy default preserved.** Omitting `--target` (or leaving the HTML selector on **Default**) preserves existing workflows and historical `typed` fixture replay without changing legacy references.

### Compare a separately obtained oracle announcement

Supply the trusted keys, threshold and event ID in your policy. The verifier first checks the signatures inside the agreement. It then compares the complete signed commitment maps and signatures with the independent records. Neither comparison establishes that the oracle will publish or that its decision is true.

The HTML accepts one raw signed JSON announcement per oracle. The CLI accepts the same files in any order. Alternatively, supply one [local oracle](../dhc-oracle/README.md) URL per key in policy order.

```sh
node dist/dhc-verify.mjs --policy approved.json --require-terms --summary \
  --announcement announcement.json archive.hdk
node dist/dhc-verify.mjs --policy approved.json --require-terms \
  --oracle-url http://127.0.0.1:8787 archive.hdk
```

Lookup requires an explicit port on IPv4 loopback. The CLI checks each public key before requesting the pinned event. It sends no archive, token, balances, participant keys or intended payout. **The service can learn which event you are reviewing.** Use independent files to avoid that lookup. Redirects, oversized replies, mixed file/URL input, missing responses and changed announcements are errors.

### Check the node separately

Use the [read-only companion](chain/README.md) with a trusted regtest node to check input availability, collateral depth or settlement. It reruns the local CLI from the supplied files. For exits with the same transaction ID it inspects the actual witness. History unavailable to a pruned or unindexed node can leave the spend unresolved.

### Resume a saved exchange

Use a transcript with its current trusted local record. These are alternatives to the message files. The pins identify a role, local keys, approval and transcript hash. They do not supply your expected terms. Protect the pins against rollback. An old matching pair can replay an earlier stage.

```sh
r=walkthrough/restart
node "$v" --policy "$r/approved.json" --require-terms --require-backups \
  --exchange "$r/complete.hdkx" --pins "$r/complete.pins.json"
```

Try `one-backup` in both filenames to see the incomplete handoff. A valid signed agreement can still be waiting for backups. One acknowledgment always requires the other.

### Review a proposed top-up, then its settlement

First check the lender's approval before the borrower signs. The predecessor triple consists of its archive, your saved offer ID file and its independently obtained funding transaction. Review the successor against its own policy. `evidence.update` summarizes changes, including destinations. A change is never approved by that summary.

```sh
node "$v" --require-terms --require-backups --policy "$b/reference.json" \
  "$b/archive.hdk" "$b/borrower.ack" "$b/lender.ack" \
  --previous "$a/archive.hdk" "$a/approved.id" "$a/funding.hex" \
  --lender-psbt "$b/lender.psbt"

node "$v" --require-terms --require-backups --policy "$b/reference.json" \
  "$b/archive.hdk" "$b/borrower.ack" "$b/lender.ack" \
  --previous "$a/archive.hdk" "$a/approved.id" "$a/funding.hex" \
  --funding "$b/funding.hex" --receipt "$b/receipt.json" --exit "$b/exit.hex"
```

* `--funding` checks every wallet and joint input signature against the full archived plan. Repeat `--previous` in the CLI for multiple predecessors. The HTML accepts one predecessor. Lender preapproval needs exactly one predecessor and both successor acknowledgments.
* `--observed` checks only the funding body. It leaves `witnessesVerified` false. This is the only available funding mode for compact offers.
* `--address` checks for an output at a regtest witness address in at least one exit. Add `--outcome` and `--payout-sats` to narrow the search to an exact payment. This excludes change and cooperative closes. It cannot establish wallet ownership.
* `--receipt` verifies the oracle opening or timeout record and assembles the selected exit. Adding `--exit` checks all proposed transaction bytes including the witness. Check height locks against the chain height and Unix locks against chain median time past.

### Distinguish two spends with the same transaction ID

These synthetic alternatives pay identical outputs. The first uses an oracle opening. The second uses the joint keys and a separately agreed close proposal. Compare `evidence.settlement`, especially the witness transaction ID. An unsigned transaction ID cannot distinguish the paths.

```sh
c=walkthrough/comparison
node "$v" --policy "$c/reference.json" "$c/archive.hdk" \
  --funding "$c/funding.hex" --spend "$c/exit.hex"
node "$v" --policy "$c/reference.json" "$c/archive.hdk" \
  --funding "$c/funding.hex" --spend "$c/joint.hex" --close "$c/close.json"
```

`--spend` identifies an observed witness without an oracle receipt. The `kind` field describes the contract branch. `receiptKind` describes the receipt supplied by the caller or is `null` for witness identification.

## Scope and source build

The verifier checks a contract against an independently prepared policy. It reads HDK v1 messages and HDKX v1 saved exchanges. Classical DLC messages, sealed experiments, recovery bundles and single-recipient claims have other formats. It cannot derive the correct commercial event from an agreement alone, establish who operates a key, predict publication or decide default, maturity and grace rules. The project uses the [MIT License](../LICENSE).

The source workspace uses adjacent `hdk-js/dist` and `hdk-wasm/dist`, cached build dependencies and the 11 synthetic cases in `test/fixtures`. The standalone files each embed the Rust WebAssembly verifier. Tests run the bundled HTML in a DOM with Web Crypto and no network APIs. The native file picker is outside that test.

```sh
pnpm install --offline --frozen-lockfile --ignore-scripts
npm run build
npm test
```

## Check a DLC upgrade

Read [the migration guide](../hdk/UPGRADE.md) before signing. The [DDK adapter](../hdk-ddk/README.md) authenticates the **old** signed messages. Build your reference from that verified contract and your own agreed successor keys, event and fee plan. In Rust, generate the JSON with `VerifyPolicy::from_local_offer(&local)` and add `with_approved_offer_id(saved_id)` after approval.

```sh
node dist/dhc-verify.mjs --policy approved.json --summary \
  --dlc-funding original.hex --funding upgrade.hex archive.hdk borrower.ack lender.ack
```

In the HTML, select the original transaction under **Funding and settlement** and the upgrade under **Funding transaction**. Both clients compare the previous contract ID, sorted compressed funding keys, full input list, fee, change, new oracle and every output and locktime. An upgrade requires all reference fields including `dlc` and both signed backups for a match. The report lists the two Unix times separately. It cannot check chain maturity offline.

* The optional `--dlc-funding` checks the old transaction ID and the value and script at the specified output index against the first input. It also works at the Offer stage. The previous transaction by itself cannot establish original CETs, confirmation or unspent status.
* `--funding` verifies the **new transaction** spending the old output, including both original funding signatures. The report identifies input zero as `dlc`. With `--observed`, only the body is compared.
* DHC Verify reads your independent policy and DHC messages. It does not run DDK or contact the old oracle. The application decides whether the new event definition preserves the agreement.
