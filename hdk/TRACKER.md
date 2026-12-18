# Contract UTXO tracker

[`hdk::contract::tracker`](src/contract/tracker.rs) tracks the collateral of each [`VerifiedContract`](src/contract/verify.rs). Supply blocks, rollbacks, reorgs and mempool transactions from a trusted chain source. The tracker records the transactions, computes balances and lets you checkpoint and save a versioned snapshot. It owns no RPC client.

## Record a spend before interpreting it

Use [`observed_spend`](src/contract/spend.rs) for monitoring. The chain source establishes which transaction consumed the coin. The verified archives determine how much of that transaction HDK can explain. The tracker keeps the exact witness even if the reader cannot identify the spend.

```rust
tracker.apply_block(height, &block)?;
tracker.save(snapshot_path)?;
if let Some(observed) = tracker.observed_spend(&loan, successor)? {
    println!("{} {}", observed.info.txid, observed.wtxid);
    println!("{}", serde_json::to_string(&observed)?);
}
```

The result includes the input index, block and confirmation status in `info`, plus the witness ID and a reference to the original transaction. The JSON summary omits the transaction and its raw openings. Protect the full snapshot, which contains both. An unseen or unspent loan returns `None`. An unregistered loan, mismatched coin or missing tracked transaction returns an error.

| Classification | What the monitor established |
| --- | --- |
| `Canonical` | The strict reader recognized this exit, timeout or verified successor splice. |
| `Noncanonical` | A numeric exit matches the archived transaction, signatures and proof. Every nonempty digit matches its commitment and enough complete rows agree. Extra digits from incomplete rows are listed separately in `partial_oracles`. |
| `Unclassified` | No matching spend was established from the available evidence. Examples include an unavailable successor archive, a joint close without its local proposal, an incorrect opening or too few complete votes. |

For example, a 2-of-3 exit requiring 11 digits can disclose 11, 1 and 11 matching digits. Only oracles 0 and 2 vote. Oracle 1 appears in `partial_oracles`. With 11, 5 and 6 matches the reader has just one complete vote and returns `Unclassified`. The strict `identify_spend` API rejects both witnesses. Only `Canonical` returns a value from `classification.canonical()`. No observation authorizes release of an opening or a change to a loan's business state.

Requery after every replacement or reorg. Identical txids can carry different witnesses, even for a numeric exit and a cooperative close with the same outputs. Check the active block and `wtxid` before reusing any interpretation. If a successor archive arrives late, verify it against local approvals, register it, and pass `Some(&successor)` to `observed_spend`. The retained splice can be recognized even after checkpointing. Rescan from its inclusion block for later spends of the newly registered coin, including transactions in that same block. The tracker only retained transactions relevant to its registrations at scan time.

## Which oracle event is active?

Use `ContractUtxoTracker::loan_position` with the verified initial loan and all registered candidate successors. The order of candidates is immaterial. This view is for one segregated history, including forks and repeated updates. It rejects a splice that merges multiple registered loans. The caller must independently check that any other inputs really are wallet coins.

```rust
let view = tracker.loan_position(&original, &[&first_choice, &second_choice])?;
let confirmed_event = view.confirmed.event_at_depth(minimum_confirmations);
let pending_change = view.confirmed != view.projected;
```

Choose a `NonZeroU32` depth in local policy. The confirmed view follows the active chain. The projected view also follows the observed mempool. A pending splice leaves the old event on the confirmed side and a zero-confirmation candidate on the projected side. Neither a mempool replacement nor a lender signature alone activates the new event. This distinction lets an application keep monitoring the funded loan while evaluating competing transactions. Recompute after every chain or mempool update.

A known splice must have both actual joint signatures on the exact successor. A terminal spend or an update without a supplied successor ends the known path at `Position::Spent`. Use `identify_spend` and the actual witnessed transaction to distinguish an agreed exit. An absent archive does not establish repayment. A disconnected funding block can restore a previous event.

`event_at_depth` returns just an opaque event ID, never a key, outpoint or amount. Keep the rest of the view inside the application. Depth alone cannot authorize a decision, prove event facts, retract a released opening or ensure that an oracle cannot correlate an opening with an on-chain witness. Keep tracking during a reorganization, even if an event has already fired.

## Separate collateral from uncollected lots

Call `register_ladder(&verified_ladder)` to register the funding coin, every possible continuation and every sold lot together. Re-registering the same ladder leaves the tracker unchanged. Keep the signed archive and the independently approved policy and funding outpoint for recovery.

A split creates two tracked outputs. Only the continuation backs the next stage. A raw sum of all tracked coins includes amounts owed to buyers and **overstates the collateral**. The [wallet adapter](../hdk-bdk/README.md) exposes the loan position, outstanding lots and deliveries separately for the confirmed and projected chain views. Even after repayment, keep watching outstanding lots until the buyers collect.

## Balance accounting

`ContractUtxoTracker::balance()` returns a [`Balance`](src/contract/tracker.rs) partitioned into four mutually exclusive, additive buckets so every active contract lineage is counted **at most once** and never double-counts a splice predecessor alongside its registered successor:

| Funding status | Unspent in mempool | Terminal unconfirmed mempool spend |
| --- | --- | --- |
| Confirmed | `confirmed` | `spending` |
| Unconfirmed | `unconfirmed` | `unconfirmed_spending` |

- **Lineage superseding (no double-counting).** When a registered contract (confirmed or unconfirmed) has an unconfirmed mempool spend that also funds another registered contract in the mempool (e.g., an unconfirmed rollover or top-up splice `A -> B`), predecessor `A` is omitted from `spending` / `unconfirmed_spending`; successor `B` accounts for the lineage's active collateral in `unconfirmed` (or `unconfirmed_spending` if `B` is itself terminally spent).
- **Terminal unconfirmed spends (no value loss).** When an observed contract (confirmed or unconfirmed) has an unconfirmed spend that does not fund any registered contract in this tracker (an exit, or a splice whose successor is not registered yet), its value is reported in `spending` (if confirmed) or `unconfirmed_spending` (if unconfirmed).
- **Totals.** `Balance::total_unspent()` returns `confirmed + unconfirmed`, `Balance::total_spending()` returns `spending + unconfirmed_spending`, and `Balance::total()` returns the sum across all four disjoint buckets.
- **JSON compatibility.** `unconfirmed_spending` defaults to `0` (`#[serde(default)]`) so legacy three-field `Balance` JSON still deserializes cleanly while unknown fields remain rejected.

## External-input conflict handling

Tracked funding transactions and top-up splices depend on external wallet and reserve inputs in addition to tracked contract outpoints. The tracker tracks every non-null input spent by confirmed tracked transactions (`confirmed_spent_inputs`) and tracked mempool transactions (`mempool_spent_inputs`):

- **In `apply_block` / `apply_block_txs`.** Every transaction in a supplied block is scanned for conflicts against `mempool_spent_inputs` (including unrelated wallet sweeps that neither fund nor spend any registered contract). Once the full block validates—enforcing contiguous headers, no duplicate txids, no duplicate inputs on relevant/conflicting txs, and no double-spends against confirmed or same-block tracked inputs—conflicting mempool transactions and all of their transitive unconfirmed descendants are evicted atomically. Unrelated conflicting transactions are not retained in `BlockRecord::txs`. Any validation error leaves both chain state and mempool completely unchanged.
- **In `observe_mempool_tx`.** A mempool transaction conflicting with an existing tracked mempool transaction on either a contract outpoint or an external wallet/reserve input atomically evicts the conflicting transaction and all of its transitive unconfirmed descendants. An unrelated conflicting mempool transaction evicts the invalidated lineage and returns `Ok(true)` without itself being retained. Self-contradictory transactions (spending an output of a transaction they conflict with), transactions with duplicate non-null inputs, and transactions conflicting with `confirmed_spent_inputs` are rejected atomically before mutating tracker state.

## Explicit checkpointing and reorg floor

Without compaction, retained `BlockRecord` headers grow linearly with chain height. Callers bound retained header history explicitly using:

- `checkpoint_at(height)` — compacts all retained blocks at or below `height` into a [`TrackerCheckpoint`](src/contract/tracker.rs), advancing `reorg_floor()` and `anchor()` to the active block at `height`.
- `checkpoint_block(block)` — like `checkpoint_at`, additionally verifying the exact `(height, hash)` in the retained active chain.
- `checkpoint_keeping(max_reorg_depth)` — compacts history so at most `max_reorg_depth` applied `BlockRecord`s remain above `reorg_floor()` (returning `Ok(0)` when already within budget).

Inspection helpers: `checkpoint()`, `reorg_floor()`, and `retained_blocks()`.

### What a checkpoint compacts and what it preserves

- **Compacted:** Every empty block at or below the checkpoint height is discarded, and contiguous `prev_hash` header links below the checkpoint are dropped.
- **Preserved sparsely:** Each non-empty block containing at least one contract-relevant confirmed transaction is retained as a [`CheckpointedBlock`](src/contract/tracker.rs) with its exact historical `BlockRef` (`height`, `hash`) and full witnessed transactions in original consensus order.
- **Invariants preserved across checkpointing and persistence:**
  - Exact historical funding and spend block positions (`BlockRef`), `txid`s, `input_index` values, amounts, and confirmation counts relative to the current tip.
  - Full `transaction(&txid)` lookups and `identify_spend(&loan, successor)` witness verification for outcomes, timeouts, and cooperative splices.
  - External-input double-spend detection, duplicate txid and block-hash rejection, mempool rebuilds, and late registration of successor contracts funded by retained rollover transactions.
- **Hard reorg floor:** Once checkpointed at `H`, `block_at(h)` returns `None` for `h < H`, and `rollback_to`, `rollback_to_block`, `reorg`, `reorg_records`, and `disconnect_tip` fail atomically if asked to cross below `H`. Rollbacks and reorgs down to `H` itself succeed, evicting only mempool dependents of disconnected blocks above `H` while preserving mempool transactions anchored in checkpointed history.

## Snapshot versions (`v1` and `v2`)

- `export()`, `export_json()`, and `save()` emit `SNAPSHOT_VERSION` (`2`), including optional `checkpoint` metadata (omitted when `None`).
- `import()`, `import_json()`, and `load()` accept both `SNAPSHOT_VERSION` (`2`) and legacy `SNAPSHOT_VERSION_V1` (`1`, requiring `checkpoint: None`). Legacy v1 snapshots (both anchored and unanchored genesis) recover all chain state, mempool transactions, lookups, and balances coherently, and can immediately be checkpointed and re-exported as v2.
- All snapshot imports fail closed on unknown fields, non-canonical transaction hex, version mismatches, mismatched `anchor` vs `checkpoint.block`, empty/out-of-order/out-of-range checkpointed blocks, irrelevant checkpoint transactions, duplicate block hashes or txids, or conflicting confirmed/mempool inputs.

## Verification

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo test --offline --locked --test tracker
cargo test --offline --locked --test tracker_checkpoint
cargo test --offline --locked --no-default-features --test tracker --test tracker_checkpoint
cargo clippy --offline --locked --test tracker --test tracker_checkpoint -- -D warnings
```

## Restarting observer

The [watch example](examples/watch.rs) reads approved archive paths and one update from standard input. Each contract row carries an `observation` for any known spender and a `spend` only for a strict match. An unfamiliar witness leaves `spend` null and the observer saves the transaction. If a known successor txid lacks a verified joint witness, `position` is null so neither projection can activate its event. A joint close needs its own locally approved proposal for separate verification. Invalid chain updates and wrong approval pins still fail before writing.

To inspect the exact bytes after a restart, use the same contract list with a read-only `recover` request. Supply the approved offer ID and the `observation.wtxid` from the report under review. Both values are 64 hex characters.

```json
{
  "contracts": [{"archive": "loan.hdk", "approved": "<approved offer id>"}],
  "update": {"kind": "recover", "approved": "<approved offer id>", "wtxid": "<witness id>"}
}
```

Run `cargo run --locked --example watch -- view.json < request.json`. Only this explicit request returns `tx`, the full consensus transaction in hex, alongside `tip`, `info` and `wtxid`. Recovery fails if the loan has no current spender or its witness changed in the snapshot. Check the tip against the node separately. A local snapshot can be stale. Keep the raw response private because it may contain unpublished openings.

The [fork runner](tools/branches.py) starts a new process for every step using real local blocks. It checkpoints a top-up with only the original archive, restarts and recognizes the same splice after receiving the approved successor. It also simulates a feed missing the witness locally and restores the complete transaction. The [offline tests](tests/observed_spend.rs) exercise witness changes, reversals and all 2,048 subsets of one 11-digit row at each of three oracle positions with one or two other votes, across both profiles.

Run `bash tools/regtest.sh --branches` with the environment in [REGTEST.md](REGTEST.md). The observer checkpoints the original loan, records a collateral increase and repayment, then restores a three-block branch with the other authorized increase and a different repayment. It checks that an incomplete fork and a rollback below the checkpoint both leave the durable snapshot untouched. A real application needs an earlier snapshot or a fresh scan if its chain source reorganizes below the checkpoint.
