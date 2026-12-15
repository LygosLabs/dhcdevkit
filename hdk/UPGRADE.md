# Move a funded DLC into a DHC

A borrower and lender can spend their existing DLC collateral directly into one new DHC output. **Both original funding keys sign the move. The old oracle can be offline.** There is no intermediate payment, return of principal or second deposit of the same collateral.

This guide assumes a future deployment on the **same chain**, well after the consensus rules for the chosen output and signature profile are active. The SDK’s DDK adapter accepts only regtest. A separate [public SHRINCSnet signet replay](../examples/ddk/README.md#replay-the-public-upgrade) shows a completed move with test coins. Never send live collateral to the example scripts. Mainnet coins cannot move into a regtest contract.

## Who agrees to what?

| Step | Who acts | What they authorize |
| --- | --- | --- |
| Check the existing agreement | Each party independently | Authenticate the original messages, saved DLC ID, live outpoint and all payouts and times. |
| Select a successor oracle | Both parties | Agree on the provider, event definition, observation window, key, threshold, labels and signed hash commitments. |
| Prepare the new exits | Borrower and lender with fresh DHC keys | Exchange Offer → Accept → Sign and verify every exit. Each saves and rereads the archive and signs a backup acknowledgment. |
| Move the collateral | Both original DLC funding keys | Sign the same transaction spending the old 2-of-2 output into the new P2MR output. Wallets sign any additional fee inputs. |
| Settle the DHC | Any holder of the relevant signed exit | Use the new opening once eligible, or the agreed oracle-free refund after its deadline. |

The old DLC oracle helps complete a pre-agreed CET when the parties need unilateral settlement. The original funding script accepts two ordinary funding signatures for a cooperative transaction. No old attestation, cancellation, retirement request or provider permission enters that transaction. The parties keep the old public announcement as part of their DLC records.

**Oracle continuity means continuity of the agreed decision.** The successor may use the same operator or a replacement both parties accept. A classical DLC announcement and Schnorr attestation cannot serve as a DHC hash commitment and opening. Obtain a fresh signed DHC announcement before signing exits. Independently check how the new event covers the existing loan, including observations that predate the move. A matching label or timestamp alone cannot establish equivalent event semantics. If the operator cannot cover the agreed period or the parties disagree, keep the original DLC.

Default, grace periods, maturity decisions and other servicing rules stay in the application. A released opening lets a holder of the signed exit assemble the payout. Arrange the handoff before releasing any new opening. Use existing servicing checks for decisions already made, pending closes or payment in flight.

## Preserve the economic agreement

The [DDK adapter](../hdk-ddk/src/lib.rs) verifies the signed DDK messages for one enumerated DLC, matches the independently saved ID and locates the unique P2WSH collateral in a node-supplied funding transaction. Its output index may be nonzero. The [native SDK](src/contract/upgrade.rs) carries the exact ordered scripts and satoshis of each named CET and of the refund into the successor. It requires a common net payout total, a common CET locktime, and a later Unix refund time. It refuses ambiguous mappings, relative locks and unsupported schedules. Numeric and disjoint DLCs require separate mapping rules.

The original parallel comparison deliberately used different test timelocks. **An upgrade copies the actual transaction locktimes.** The original CET time may be zero for immediate eligibility. Otherwise the outcome and refund times are Unix seconds, with no conversion to estimated block heights. Each timed exit uses a non-final input, the exact signed `nLockTime`, and [CHECKLOCKTIMEVERIFY](https://bips.dev/65/) in its script. The outcome still needs the new oracle opening. The refund still needs no oracle. Joint replacement remains cooperative.

A valid transaction can be assembled before it can be mined. For a timestamp lock `T`, the previous block's [median time past](https://bips.dev/113/) must be **strictly greater** than `T`. Wall-clock time and an oracle's event maturity are separate inputs. Reaching the refund time makes it available alongside eligible outcomes. It does not automatically close the contract.

The funding transaction can change fees and the amount locked while preserving every net payment. Both parties review that difference. The two tested fee plans use the following values in sats.

| Plan | Old DLC | Extra input | New DHC | Move fee | Reserved exit fee | Net payout |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Spend old coin only | 102,028 | 0 | 101,000 | 1,028 | 1,000 | 100,000 |
| Add a wallet coin | 100,338 | 1,162 | 101,000 | 500 | 1,000 | 100,000 |

An additional fee input is optional. Any change, its destination and the migration fee must balance exactly. The adapter does not reduce a beneficiary's payout to make up a shortfall. Review the fee budget against actual exit sizes and prevailing relay policy before approval.

## Integrate the native flow

The [runnable implementation](../examples/ddk/examples/upgrade.rs) uses DDK only for the original transcript and the synthetic fixture. HDK itself has no DDK dependency. Another DLC engine can call `DlcPredecessor::from_verified_transactions` after authenticating its own transcript, CET mapping and funding coin. That constructor checks transaction structure and economics. Only the DLC engine can validate the original adaptor signatures.

1. On each side call `hdk_ddk::verify_predecessor(&old_offer, &old_accept, &old_sign, saved_dlc_id, &observed_tx)`. Compare `prior.coin()` with the confirmed unspent output from your node. Check for pending spends. Keep the original DLC recovery material.
2. Allocate fresh exit signers for `prior.exit_count()` and fresh joint keys. Obtain the new signed announcement over `prior.labels()`. Build `UpgradeParams` from independently authenticated keys, event, fees, extra inputs and change. Call `prior.create_upgrade(params)` and `offer.estimate(...)` before consuming either exit signer.
3. Compare the received offer with a locally built proposal. `prior.verify_upgrade(&peer_offer)` checks the inherited rights. `VerifyPolicy::from_local_offer(&local)` adds the newly agreed fields for independent review. Pin `local.id()?` only after approval. Pass that ID into the normal exchange and signed-contract verification. Never generate the reference from the received proposal.
4. Save the canonical archive twice, once in each party's custody. Use `BackupAck::after_readback` and verify both roles. Call `prior.finalize_request(&ready, approved_id, &borrower_ack, &lender_ack)`. Each signer must independently approve this template before issuing its signature.
5. Use a standard [BIP174 PSBT](https://bips.dev/174/) signer or `request.sign_dlc_input(&prior, &local_key)` for each old funding key. Input zero spends exactly the old sorted-key 2-of-2 native P2WSH. HDK checks both [BIP143](https://bips.dev/143/) signatures with explicit `SIGHASH_ALL`. Merge with `ready.combine_funding_psbt`, sign the other wallet inputs and call `external::complete_finalize(request, &psbt, &[])`. The empty slice is for earlier **DHC** contracts. The DLC is already committed by the offer.
6. Check `ready.verify_signed_funding(&signed, &[])`, node policy and the live coins before broadcasting. Persist the old ID, new approved ID, signed transaction and handoff state. After the required confirmations verify the new coin independently, restore with `VerifiedContract::restore_pinned` and use `Receipt::settle` for an eligible outcome or `Receipt::Timeout` for the refund.

For a new DHC without a DLC predecessor, use `Offer::with_timestamps(Timestamps { outcome_time, refund_time, refund_outputs })` before approving the offer. Set `Terms.timeout` to `None` and allocate one extra signature per party for the refund. `Offer::exit_count()` includes that signature. Existing height timeouts remain available.

## Confirmation and recovery

Schedule upgrades after activation is established. There is no need for a special transition across the activation block. The usual competing-spend rules still apply. A fully signed transaction can be broadcast by either party and cannot be revoked by deleting a local copy. Until it confirms, an eligible original CET or refund can also spend the old coin. Once the upgrade confirms, the old coin is spent. An old oracle publication cannot spend the new output.

Observe the actual spender and wait for the application's normal confirmation depth before relying on the successor. If another spend wins, keep the prior settlement record and leave the successor unfunded. If a normal reorganization disconnects the move, recheck both outpoints before resuming. A previously published opening remains public. The [node rehearsal](../examples/ddk/README.md#exercise-a-cooperative-upgrade) tests these ordinary races with both profiles long after activation.

Payout equality and timestamp equality cover on-chain rights. They do not guarantee equivalent oracle behavior, wallet support or privacy. The transaction links the old and new collateral. Preserved payout scripts and original funding signatures still use their original cryptography.
