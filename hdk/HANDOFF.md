# Two signers and a separate oracle

This is a local, disposable experiment. The Python coordinator sends public messages between Rust processes. Each participant has its own directory and its own ephemeral exit signer. A local oracle knows the opaque event ID and the outcome menu. It receives no Bitcoin addresses, outpoints, or agreement frames. Published openings can still link an on-chain exit to that event.

## Run it

Use Rust and Python 3 on Linux. The first build needs Cargo dependencies. No node is needed for this walkthrough.

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked --release --bins
python3 -B tools/participants.py target/release --check-restarts
python3 -B tools/participants.py target/release --hashcover --mixed --liquidate
```

The first command recovers a repayment. The second exercises a stateless borrower, stateful lender and an 85% liquidation. Each run builds a new synthetic loan. The runner checks the pre-signing size forecast against all four exchange frames, replays saved signatures, requires two distinct acknowledgments, signs a wallet input, verifies the funding transaction and recovers the exit after the signers have gone away. It prints only a short JSON summary and deletes the temporary directories.

The [process test](tests/peer_process.rs) also stops a signer just after key publication, tries to reuse its retired directory, removes both joint keys and checks recovery from a damaged cached reply. The archive can still recover the payout. Losing the joint keys prevents future amendments.

## What goes between the processes

| Step | Process | Public data |
| --- | --- | --- |
| 1 | Oracle | Signed commitments for one unique event and the agreed labels or bit width |
| 2 | Borrower and lender | Two different public keys per party, one for all agreed exits and one for amendments |
| 3 | Applications | Exact offer and independently approved offer ID |
| 4 | Lender | Accept frame containing all lender signatures |
| 5 | Borrower | Sign frame containing all borrower signatures after checking the acceptance |
| 6 | Both applications | Complete archive, then one signed backup acknowledgment per role |
| 7 | Wallet and any previous parties | PSBT signatures after both acknowledgments pass local checks |
| 8 | Oracle and claimant | Opening or observations, then the already agreed exit |

The borrower and lender can work on different machines. The example runs everything as one OS user. It models a trusted local courier and both approval decisions. It provides no transport authentication, device isolation, user interface or independent chain source. **A real wallet must calculate its own approved ID after checking the terms and keys.** Copying the ID out of an incoming frame skips that decision.

Check the input coins against a trusted node, including amounts, scripts, unspent status and confirmations. Check every payout, fee, timeout and counterparty key. Authenticate oracle keys independently. Keep the confirmed funding outpoint and output separate from the archive so recovery has an independent anchor.

## Signer lifecycle

Run `hdk-peer participate DIR ROLE COUNT --approved FILE` once per signer, using a **new** directory. Choose `borrower` or `lender` for ROLE. COUNT includes the optional timeout. The default is stateful. Use `--stateless` for a stateless exit batch. Either mode accepts `--workers N` for local CPU parallelism within one batch.

1. Read one line of JSON public keys from stdout. This process is still running. Do not start a second signer to continue this session.
2. Once both parties have agreed, write exactly the locally approved 32-byte ID as hex to FILE. Deliver the binary Offer frame on stdin. For the borrower, append the lender's Accept frame immediately after it. Close stdin.
3. The signer verifies the local ID, rebuilds all spending transactions, signs once and stores its canonical reply before emitting the binary frame on stdout. A lender emits Accept. A borrower emits Sign.
4. To retry delivery, use `hdk-peer resend DIR`. This rechecks and returns the saved frame. An interrupted session without a complete saved reply is retired. Restart the negotiation with fresh signer keys and a fresh event.

Each stateful signer assigns one position to each transaction in the approved order. One final spend still requires a separate pre-signature for every possible exit. Worker ranges never overlap. No exit seed or reusable counter is written to disk. A failed batch retires the signer. Forking or rolling back a running process would violate the model.

## Before funding

Each participant checks and stores the full archive. Run `hdk-peer backup DIR < archive.hdk` at each end. The process checks the archive against its own reply, writes and synchronizes it, reads it back and signs a [BackupAck](WIRE.md) with its stateless joint key. `hdk-peer confirm DIR` returns the saved acknowledgment after revalidating it. Acknowledgments indicate what each party signed. They cannot prove the other device will retain its backup.

The following commands illustrate the file interface used by the runner for one synthetic wallet input. They assume the two signed acknowledgments and a pre-existing test wallet.

```sh
common=(--approved approved.id --archive archive.hdk --acks borrower.ack lender.ack)
hdk-peer request "${common[@]}" > unsigned.psbt
hdk-peer wallet-sign wallet 0 "${common[@]}" > wallet.psbt
hdk-peer finalize "${common[@]}" --partial wallet.psbt > funding.hex
hdk verify --approved approved.id archive.hdk funding.hex
```

For a splice, prepare and back up the successor first. Each old party runs `hdk-peer splice OLD_DIR` with the **successor** arguments above. Pass both resulting PSBTs to `finalize` with repeated `--partial` options and the old canonical archive with `--previous`. Include signatures for any new wallet inputs. Confirmation retires the old collateral. A reorg can revive it, so retain the old archive and chain data.

The library equivalents are `BackupAck::after_readback`, `external::finalize_request`, `VerifiedContract::combine_funding_psbt` and `external::complete_finalize`. The lower-level `create_funding_psbt` does not enforce the acknowledgment policy. Apply that policy to **every** wallet and old-contract signing route.

## Recover and observe

The claimant needs one complete archive, the funding transaction from the chain and the valid event receipt. A timeout uses the separate timeout receipt and must be mature. The other signer and the joint keys are unnecessary.

```sh
hdk settle archive.hdk funding.hex receipt.json > exit.hex
hdk identify archive.hdk funding.hex exit.hex
hdk identify archive.hdk funding.hex rollover.hex --successor next.hdk
```

Use the witnessed transaction obtained from your node for observation. A txid alone can be identical across labels with identical payouts. A numeric result identifies the revealed interval. An amendment requires the verified successor archive. Classification does not determine maturity, inclusion, the validity of other inputs or whether a reorg will undo a spend.

## Local storage limits

Use a trusted local Linux filesystem with working directory synchronization, locks and hard links. The examples use small plaintext files, including one stateless seed per signer or test wallet. The oracle has its own [test-only local store](ORACLE.md). The payout fixture discards its alternate key. This setup has no encrypted keystore, HSM, durable rollback protection, authenticated transport or mainnet support. Never fund any example script.

## Lender-offline choices

The [participant runner](tools/participants.py) can prepare a successor with `prior=opened, defer=True`. Both new participants sign its exits and save the full archive. The current lender signs its part of the successor PSBT. The current borrower and reserve wallet have not signed the funding transaction yet. The file `lender.psbt` belongs to that specific choice.

Only after selecting one option should the borrower run `Lab.finish(chosen, opened)`. This reuses the stored lender approval, adds the current borrower's joint approval and the wallet signature, combines all three PSBTs and verifies the completed transaction. No amendment key of the lender is opened. Keep all candidate archives until the application can handle any reorg that would revive an alternative.

Run `bash tools/regtest.sh --branches` with the environment in [REGTEST.md](REGTEST.md) to watch a borrower choose one of two amounts. The harness deliberately completes a competing option *after* the first has confirmed, solely to exercise a reorg on a private node. In normal operation avoid signing multiple competing transactions.

## Agreed final close

An application can use the same two joint identities for a final split without asking the oracle to decide. The local JSON file has `outputs` in exact order, each with integer `value` in sats and a hex `script_pubkey`, and an integer `fee_sats`. The payouts plus fee must equal the collateral. The proposal is separate from the named oracle menu.

```sh
hdk-peer close-draft borrower payout.json > unsigned.hex
hdk-peer close-draft lender payout.json > lender-review.hex
cmp unsigned.hex lender-review.hex
# Each signer must independently inspect the previous coin, all outputs
# and the fee and derive its own approved unsigned txid before signing.
hdk-peer close-sign borrower payout.json --approved "$BORROWER_APPROVED_TXID" > borrower.sig
hdk-peer close-sign lender payout.json --approved "$LENDER_APPROVED_TXID" > lender.sig
hdk-peer close-finalize borrower payout.json borrower.sig lender.sig > agreed.hex
```

This one-input path has no successor loan. For a rollover insist on a fresh, verified and acknowledged archive before issuing a signature. The two operations use the same Bitcoin authority. A signing application must distinguish the business purposes locally.

## Fee sponsorship after the lender goes offline

Preapprove an exact transaction with a spendable anchor. The borrower can complete it later while the lender is offline. A third party can add fees without receiving the archives or the oracle event. It must verify the witnessed parent independently and approve its wtxid, obtain all previous transactions from a trusted chain source, and supply its own confirmed coin and fee cap.

```sh
hdk-peer sponsor sponsor-wallet --parent signed-topup.hex \
  --previous confirmed-loan.hex --previous confirmed-reserve.hex \
  --coin sponsor-coin.json --approved "$PARENT_WTXID" \
  --sat-per-kvb 5000 --cap 40000 > sponsorship.json
```

Supply each distinct previous transaction once in any order. If both inputs are outputs of one transaction, give one `--previous`. HDK matches the referenced transaction IDs and output indices and calculates the parent fee from those coins. The signed sponsor child spends the P2A output and the sponsor's wallet coin. Its remaining change returns to the sponsor. Review the package before broadcasting. See [the node experiment](REGTEST.md) for fees and [the fee guide](FEES.md) for relay limitations.


## Recovery after a handoff

Preserve the locally approved ID before signing. Keep a separate copy of the full signed archive per party. Once funding is observed, [package the archive with the funding transaction](RECOVERY.md) for restart recovery. Acquire the current coin independently when opening the bundle. A compact archive omits the first wallet coin and funding fee. Reacquire and check those facts before calling `resolve_funding` for a later PSBT operation.

For a recipient who should see only one precommitted outcome, issue a [single claim](CLAIMS.md) and independently authenticate its digest. A recipient claim cannot replace the complete backups required by the two parties.
