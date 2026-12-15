# Application guide

HDK follows the message-driven lifecycle of [DDK 2.0.0-rc.11](../examples/ddk/). An application can keep a verified signed archive and reconstruct the transactions later. HDK has its own wire messages, signing rules and oracle protocol. Existing DLC messages and attestations cannot be substituted.

## Compatibility boundary

An application can reuse a DDK-style separation between a contract engine, a wallet, a transport, a chain observer and a durable message store. HDK does not decode DLC messages, use Schnorr adaptor secrets or depend on an existing DLC wallet. It has no hosted manager, wallet database, authenticated network transport or background synchronizer. The caller supplies those services and controls the approval boundary.

## What a participant controls

The collateral is one P2MR output per contract. Every event leaf checks both party signatures and the required hash openings. The optional timeout checks the agreed height or Unix time and both signatures. A [timestamp schedule](UPGRADE.md) can also delay the outcome exits. Both participants pre-sign every event and timeout. A separate two-party leaf lets the parties agree to another transaction. Typed P2MR and HashCover both use SHRINCS on every new contract path. The historical hybrid example only runs in replay.

An oracle sees an event ID and public outcome labels or a digit layout. It can withhold an opening or release the wrong one. A complete set of openings for an outcome enables exactly its pre-signed payout. The oracle has no amendment key. For a public feed the oracle need never receive party identities, funding outpoints or addresses. A loan-specific payment service may still know its customers. A public opening visible in a witness can link an event to a spend. The word “Discreet” in the project name makes no guarantee of unlinkability. A leaked backup plus an opening lets anyone broadcast that transaction. This matters for timing, especially after an old contract has been superseded off chain. A replacement must confirm to invalidate the old exits.

A height refund is a real change to the parties' rights. After maturity, that refund can compete with a valid oracle exit. The application sets the policy for races, reorgs and event finality. Scripts do not validate payment ledgers or market data.

## Signing and storage

| Operation | Call | What to keep |
| --- | --- | --- |
| Propose | `Terms::funding_requirements`, `contract::create_offer`, `Offer::with_funding` | Exact target, selected coins, fees and change |
| Review | `Offer::validate`, `Offer::id` | Approved terms, authenticated keys, proposed inputs and local ID |
| Accept | `external::accept_request`, `complete_accept` | Exact signed lender reply |
| Sign | `external::sign_request`, `complete_sign` | Exact signed borrower reply |
| Verify | `contract::verify_signed_contract` | Canonical encoded archive and agreement on the funding output |
| Acknowledge | `BackupAck::after_readback`, `VerifiedContract::verify_backups` | Both signed acknowledgments, stored separately from the contract |
| Fund | `external::finalize_request`, `combine_funding_psbt`, `external::complete_finalize` | Confirmed outpoint, coin, chain history |
| Settle | `VerifiedContract::restore_pinned`, `Receipt::settle` | Archive plus public receipt and independently observed coin |

An external device can rebuild an exit request locally and inspect `funding()`, `exits()` and `signing_data()`. Hardware integration and secure storage belong to the host. Each independent application must bind its own trusted key set, event, addresses and fee expectations to the displayed offer. Reject proposals that exceed its size, output, fee or signing budgets before expensive processing.

Stateful SHRINCS tracks **signatures**, including off-chain ones. A 52-exit contract consumes positions 0 through 51 in a fresh depth-six tree per stateful participant. The in-process signer is consumed once. Retransmit saved bytes on retries. Start with fresh keys if setup fails. The API cannot prevent process cloning, rollback or parallel hardware use. Use stateless signatures when state cannot be protected. Keep joint amendment keys separately. Neither exit signer is needed to use a verified archive. There is no secure deletion, key vault or live wallet in the examples.

The [first-use guide](FIRST-USE.md) explains when a wallet can offer one short signature for a joint spend or a wallet coin. A fixed loan output does not guarantee a single signing attempt.

### External signers

Use `contract::external` for the exit batch. For one stateless operation, the corresponding request exposes `public_key()` and `signing_data()`. The latter returns the context first and the message second. A Bitcoin spend uses the exact sighash. An acknowledgment, for example, uses a 65-byte application message in its own signing domain. The external device must reconstruct the operation from its own reviewed data. Never approve an opaque digest supplied by a counterparty.

| Purpose | Request |
| --- | --- |
| Oracle commitments | `Announcement::request` |
| Archive receipt | `BackupAck::request_after_readback` |
| Wallet input | `VerifiedContract::payout_input_request` |
| Successor funding | `VerifiedContract::splice_input_request` or `VerifiedContract::rollover_request` |
| Sponsor input | `SponsorPlan::payout_input_request` |
| Mutually agreed final payout | `CooperativeClose::request` |

Return a raw SHRINCS signature without an appended sighash byte to `request.complete(signature)`. HDK checks it before changing an input. Dropping a pending request leaves the PSBT unchanged. The [remote signer exercise](tests/remote.rs) uses an independent software signer. It does not establish hardware support.

## Oracle policy

The demonstration oracle uses a separate HMAC key and a stateless SHRINCS identity. It signs commitments for an event and derives each opening deterministically. `oracle::decide` and `numeric::decide` persist one choice under a directory lock before returning it. This assumes cooperating processes on a trusted Linux filesystem, fsync support and no data rollback. A holder of the HMAC key can bypass that local guard. Use distinct fresh event IDs for every contract and amendment. Multiple attesters also need independent secrets and storage.

For k-of-n, each oracle publishes its own commitments. Index zero is the primary oracle. Additional oracles follow the order in the policy. Every event leaf checks votes from the stack and counts matches. A missing vote uses an empty element per expected opening. Identical keys, duplicate commitments and the hash of an empty witness item are rejected. Quorum settles by script even when a different set of attesters responds. Each party still signs just once per exit.

Numeric measurements are unsigned, most significant digit first, with 1 to 63 bits. Define feed, scale, rounding and observation time externally. Use `linear_bands` for piecewise linear integer payouts with a rounding quantum and band budget. Use `payouts` to cover the domain with disjoint binary prefixes. An oracle commits to both choices at every bit position and releases the complete observation once. The claimant checks all digits. The script checks only the prefix identifying this payout, separately for each counted oracle. Two values in the same economic band can fall under different prefixes and fail to form a quorum. Quorums do not compute a median or tolerate arbitrary disagreement. Conflicting digit releases from one oracle can be recombined, which is why the one-observation rule matters.

For durable asynchronous collection, export `ready.collector()` using `export_json` after recording responses. Restore with `Collector::import_json(&ready, bytes)`. The importer rechecks every opening, keeps conflicting evidence and recomputes the decision. A snapshot cannot prove that no one suppressed or rolled back evidence. `Status::Ready` means a transaction can be assembled. Verify whether a competing quorum is still possible and enforce a separate broadcast policy.

If two oracles should agree whenever they observe the same economic band, consider a [named band schedule](BANDS.md). Attesters must know the thresholds, and reports cannot be reused for a differently partitioned price schedule.

The current implementation limits policies to 16 oracles and 208 oracle-digit comparisons per numeric leaf. Wire frames have a 4 MiB limit. Test the complete signed archive against this limit before funding. Fees, dust, standardness and device budgets remain application responsibilities.

## Cooperative splicing

A full funding plan commits to every input coin, the collateral at output zero, ordered change or withdrawal outputs and a positive fee. Both sides verify input values against the chain. Build the successor with fresh party keys, a new event, a complete set of exit signatures and a new backup. Include the old collateral via `create_dhc_splice_input`. Each previous party signs a separate copy of the PSBT. Combine the copies, add wallet signatures and pass all verified predecessors to `finalize_funding`.

Check both successor backup acknowledgments using `funding_after_backups`. Never treat the lower-level PSBT constructor as a policy check. Use `combine_funding_psbt` so conflicting partial approvals are rejected before changing the local PSBT. When recovering a compact v1 loan without an explicit funding plan, call `resolve_funding` with the independently verified first coin and the approved fee. Validate any agreed reserve coin against the chain as well. This local input information does not change the pinned offer ID, archive or funding transaction. Reacquire it if the application restarts.

Check the funding fee before releasing a signature. Use `VerifiedContract::estimate_funding_paths` to check one explicit path for every input and quote both intended and recovered signing modes. After collecting approvals, use `estimate_approved_funding_weight` with every predecessor to count only verified savings. The simpler `estimate_funding_weight` assumes every unsigned P2MR input omitted from the predecessor list is a wallet. The result can be too low if the caller omits a predecessor. Call `verify_signed_funding` with the final transaction and check the actual weight and fee rate.

Compact offers can describe a native witness reserve outside HDK's wallet types. The PSBT helpers resolve only P2WPKH, P2TR key path and HDK P2MR inputs. Other witness programs need an independent wallet and verifier. Check that support before signing the offer.

For deferred signing, call `VerifiedContract::verify_splice_approvals` with the partially signed PSBT and the same predecessors. It returns a `SpliceApprovals` record per predecessor, in the supplied order, with the input index and verified borrower and lender flags. An absent signature is reported as false. An invalid signature or an unrelated HDK approval raises an error. Check for the exact approvals expected at this stage. Wallet inputs still require verification during finalization.

The new participant set may differ, allowing a cooperative lender transfer. Until confirmation the earlier contract can still settle. The generic library supports multiple predecessor contracts. An application requiring segregated collateral should accept exactly one previous contract and verify all other inputs as wallet inputs. A fixed reserve supports a specific earlier approval, never an arbitrary later coin.

Funding uses [BIP174](https://bips.dev/174/) v0 PSBTs. Prior joint signatures use proprietary prefix `HDK`, subtype 1, raw joint public key as key data, and raw SHRINCS signature bytes as value. Wallet verification accepts native P2WPKH, Taproot key-path spends with explicit SIGHASH_ALL, and HDK's two-leaf P2MR payout path. Conventional wallet inputs retain their original elliptic-curve assumptions. Conventional wallet signers must preserve the approved inputs and explicit sighash mode. Supply prior transactions separately if the signer needs them. P2SH-wrapped inputs and generic script wallets are outside this release. For fee sponsorship use the [separate CPFP flow](FEES.md), which requires a spendable output and an adequately funded child. Wallets must preserve the agreed transaction body. Check relay, fee and recovery policies with the target node.

### A lender can preapprove specific choices

At setup, authorize one complete successor per choice. Each binds the old loan, the exact reserve outpoint, amount, change, fees, fresh keys and event. Back up each new archive and both acknowledgments. Save a separate lender PSBT for each choice. The borrower can later finish the selected option with its current joint key and the reserve wallet. This works if those inputs remain available. A different outpoint, amount or payout menu requires a new approval.

To review a saved choice in Rust, load one binary PSBT with `funding::decode_funding_psbt`. Verify the archive and both signed backup acknowledgments and pass the PSBT and previous contract to `successor.verify_lender_preapproval(&psbt, &previous)`. This returns the input index after checking the prior lender's signature and confirming the other inputs remain unsigned. Only the borrower and wallet signatures should still be needed. The portable client combines these steps in `verifyLenderPreapproval` for offers with an explicit funding plan.

All choices compete for the same original collateral. A lender cannot retract one issued signature by editing a database. A previous state can become spendable again after a reorg. Avoid delivering multiple fully signed choices to a broadcaster, monitor all approved choices and only activate the event for the currently funded state under the application's confirmation policy. An oracle that sees only an opaque event cannot enforce that policy on its own.

### Final agreement without an oracle

Use `ready.cooperative_close(ordered_outputs, fee_sats)` and review `transaction()` before pinning its txid independently on each side. Both current parties authorize the same payout with their stateless joint keys. Either participant can call `finalize`. Check a confirmed transaction with `CooperativeClose::verify` against locally trusted terms. This does not give either signer or the oracle a unilateral power to redirect funds. Existing pre-signed exits can still race it. A cooperative payout may have the same txid as an oracle exit, so examine the witness before inferring which authority was used.

## Chain tracking

Register all known contracts before scanning. Feed the [tracker](TRACKER.md) connected blocks, mempool changes and rollbacks from a trusted node. The tracker checks continuity and relevant spends. It does not check proof of work, scripts or inclusion. Provide external wallet conflicts and evictions. A transaction discarded before registration may require a rescan. Explicit checkpoints keep relevant witnessed transactions and set a floor below which a reorg requires an earlier snapshot or a rescan. Keep signed archives and authenticated contract IDs separately.
