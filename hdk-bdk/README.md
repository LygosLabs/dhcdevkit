# Share a BDK wallet sync with HDK

This private experimental adapter accepts the wallet's `bdk_chain 0.23.4` data. One BDK request can watch wallet scripts, HDK funding scripts and collateral outpoints together. HDK retains the exact witnessed transactions and handles confirmations, replacements, checkpoints and reorgs. There is no second transaction graph in this adapter.

## Wallet integration

Start the tracker at a checkpoint **before** the earliest funding to discover. Register each independently verified contract, including any candidate successors. When restoring, call `ContractUtxoTracker::from_changeset(wallet.local_chain(), saved)` instead. The following example uses a BDK 3.2.1 wallet. The host supplies the sync client and database.

```rust,no_run
use bdk_chain::{CheckPoint, ConfirmationBlockTime, TxUpdate, spk_client::SyncRequest};
use bdk_wallet::{Update, Wallet};
use hdk_bdk::ContractUtxoTracker;
# use hdk::bitcoin::ScriptBuf;
# fn example(wallet: &mut Wallet, verified: &hdk::contract::VerifiedContract,
#     wallet_scripts: Vec<ScriptBuf>, start: u64,
#     scan: impl FnOnce(SyncRequest) -> anyhow::Result<(CheckPoint, TxUpdate<ConfirmationBlockTime>)>,
#     commit_both: impl FnOnce(Option<&bdk_wallet::ChangeSet>, Option<&hdk_bdk::ChangeSet>) -> anyhow::Result<()>
# ) -> anyhow::Result<()> {
let mut contracts = ContractUtxoTracker::new(wallet.local_chain());
contracts.register(verified)?;
let builder = SyncRequest::builder_at(start)
    .chain_tip(wallet.latest_checkpoint())
    .spks(wallet_scripts);
let (tip, txs) = scan(contracts.add_to_sync(builder).build())?;

// Check both the candidate chain and HDK evidence before advancing the wallet.
let mut next = wallet.local_chain().clone();
let _ = next.apply_update(tip.clone())?;
contracts.apply_update(&next, &txs, start)?;
wallet.apply_update(Update {
    chain: Some(tip),
    tx_update: txs,
    ..Default::default()
})?;

// Retry this commit on a storage failure, keeping both live objects.
commit_both(wallet.staged(), contracts.staged())?;
wallet.take_staged();
contracts.take_staged();
# Ok(())
# }
```

Serialize updates and use a single database transaction. After a failed commit both stages remain available. The HDK `ChangeSet` holds a replacement snapshot including registrations, chain evidence, mempool and the last scan time. A single row suffices. For an append-only store, replay both logs in commit order using `bdk_chain::Merge`. Protect the store against tampering, rollback and disclosure of oracle openings.

Read `contracts.tracker().observed_spend(verified, successor)` after changes. A joint close and an oracle exit can pay identical outputs with the same transaction ID. The live witness distinguishes them. Query the tracker for balances, spend confirmation depths and classification.

## Liquidation ladders

Call `contracts.register_ladder(&ladder)?` before the scan above. This adds every possible successor and sold lot to the same watch set, including both outputs of each intermediate split. Keep scanning after repayment or the final sale. Buyers can collect earlier lots later, in any order.

After each sync, read `contracts.ladder(&ladder)?`. The `confirmed` view uses the active chain alone. The `projected` view also follows pending transactions and replacements. In each view:

- `position` describes the borrower. Only `Position::Locked(coin)` contributes remaining loan collateral.
- `outstanding` lists uncollected lots at their actual output values after split fees. A buyer still needs the applicable winner authorization to collect.
- `delivered` gives each collected lot's zero-based step, buyer, transaction ID and confirmation status.

The tracker's aggregate balance includes sold outputs. Use the separate positions for loan accounting. The adapter checks exact spend witnesses when reading the ladder. A missing parent or unrecognized spend makes that read fail even if the raw scan was accepted. Treat the state as unresolved in that case.

Persist the wallet and tracker together as above. Store the verified archive separately and authenticate the policy and funding outpoint independently. The tracker snapshot holds registrations and chain evidence. It cannot reconstruct the parties' approvals. After restoring the wallet and tracker:

```rust,no_run
# use hdk::ladder::{VerifiedLadder, Policy};
# use hdk::bitcoin::OutPoint;
# fn restored(contracts: &hdk_bdk::ContractUtxoTracker, archive: &[u8], policy: &Policy, funding: OutPoint) -> anyhow::Result<()> {
let ladder = VerifiedLadder::restore(archive, policy, funding)?;
let view = contracts.ladder(&ladder)?;
for lot in &view.confirmed.outstanding {
    println!("step {} still holds {} at {}", lot.step, lot.value, lot.outpoint);
}
# Ok(())
# }
```

The [offline ladder test](tests/ladder/mod.rs) follows a pending split, competing repayment, SQLite restart, late buyer collection and a reorg that restores both outstanding lots.

## Source requirements

- Use a trusted validating source. Supply consecutive wallet checkpoints over the new or replacement suffix, including empty blocks, and a retained common block. Sparse responses need additional checkpoints. After `checkpoint_keeping(depth)`, a deeper reorg requires a rescan.
- Supply the raw `TxUpdate` before merging by txid. Include every relevant funding and spend, plus conflicts with pending external inputs. Provide fresh witnessed bytes in block order with exact active inclusion anchors. An anchor alone cannot select a witness. Previously unknown historical confirmations require a rescan from before inclusion.
- Use one strictly increasing request start time per scan, including after restart. Give mempool sightings and explicit evictions that timestamp. Include parents before children. One scan must report a single consistent position per transaction. Absence alone never evicts a transaction.
- Missing checkpoints, conflicting positions, stripped HDK witnesses and ambiguous witness variants reject the update atomically. An entirely omitted transaction, false inclusion or wrong block linkage cannot be inferred from BDK checkpoints and transaction bodies. The host must establish source coverage and consensus validity. This adapter authorizes no spending or loan state changes.

## Offline checks

With the sibling HDK source and Cargo dependencies cached, run `cargo test --offline --locked` and `cargo clippy --offline --locked --all-targets -- -D warnings`. The [integration tests](tests/wallet.rs) use signed synthetic P2MR transactions, a descriptor wallet, synthetic checkpoints and in-memory SQLite. They cover a failed second write, retry, restart, same-txid reorg, mempool conflicts and refusal of incomplete scans. No node or network access is required.

## Test a mined splice and a reorg

With the sibling [node rehearsal](../tests/node/README.md) and the [matching experimental node build](../hdk/REGTEST.md) available, run `bash tools/regtest.sh` from this directory. The script runs one isolated regtest on port seed 3876. It removes the temporary chain and exported blocks on exit.

The [wallet replay](tests/regtest/mod.rs) checks each block's parent, transaction Merkle root and witness commitment, then builds ordered BDK updates from those blocks. Both profiles lock 10 million test sats and splice into a 12 million sat successor. The first branch confirms a numeric exit with one extra oracle digit. After a SQLite reload, a longer branch replaces that witness under the same transaction ID. A second reload must recover the exact replacement witness and two confirmations. The tracker reports the same two complete voters and zero remaining contract collateral on both forks.

The node provides the blocks and chooses the active branch. The test constructs BDK updates locally, without a production sync server. The descriptor wallet follows the chain. The synthetic payout scripts in this test belong to the node fixture. The separate offline wallet test exercises ownership of a 99,000-sat payout.
