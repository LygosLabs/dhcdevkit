# Live Node RPC Sync for BDK + `hdk-bdk`

This small, independent Rust example connects directly to a disposable local experimental `regtest` node over loopback JSON-RPC and feeds live blocks, full witnesses, mempool sightings, explicit evictions, and chain reorganizations into a standard `bdk_wallet` (`3.2.1`) descriptor wallet and the read-only sibling [`hdk-bdk`](../../hdk-bdk/README.md) adapter.

Unlike `hdk-bdk/tests/regtest`, which replays exported raw blocks offline, this example talks directly to a live `bitcoind` process using `.cookie` authentication, funds an HDK `HashCover` contract from an actual BDK descriptor wallet UTXO, persists both wallet and tracker stages atomically in SQLite, restarts cold from disk, and tracks a live same-txid / different-witness reorganization.

**Experimental regtest only. Not production-ready.** Synthetic keys and disposable regtest coins only. No public network access, no wallet fork, and no protocol changes.

## What is included

- [Cargo.toml](Cargo.toml): Standalone crate pinned to cached local dependencies (`bdk_wallet =3.2.1`, `bdk_chain =0.23.4`, `bitcoincore-rpc =0.19.0`, `rusqlite =0.41.1`) and sibling path dependencies (`../../hdk`, `../../hdk-bdk`).
- [src/rpc_sync.rs](src/rpc_sync.rs): Reusable `RpcSync` scanner built on `bitcoincore-rpc` that produces a single atomic `ScanBundle` (`CheckPoint` + `TxUpdate<ConfirmationBlockTime>` + strictly increasing `start_time`) satisfying `hdk-bdk`'s source requirements:
  - Loopback-only URL check, `.cookie` file auth (no credentials in arguments or logs), and `regtest` + `networkactive=false` verification.
  - Consecutive block checkpoints from the highest common checkpoint through the node tip, including empty intermediate blocks.
  - Full witnessed block and mempool transactions in consensus block order and topological parent-before-child mempool order.
  - Explicit `evicted_ats` entries (stamped with the scan's `start_time`) for tracked unconfirmed or disconnected transactions that disappeared from the active chain and mempool.
- [src/store.rs](src/store.rs): Single-transaction SQLite persistence (`Store`) committing `bdk_wallet::ChangeSet` and `hdk_bdk::ChangeSet` together, and cold reload via `Wallet::load()` and `ContractUtxoTracker::from_changeset()`.
- [src/lib.rs](src/lib.rs): `shared_sync(wallet, contracts, scan)` helper that validates the candidate chain and `hdk-bdk` update before mutating `wallet`.
- [src/main.rs](src/main.rs): Seven-stage self-verifying live regtest walkthrough.
- [run.sh](run.sh): Repeatable offline script that builds the crate locally (`CARGO_TARGET_DIR="$PWD/target"`, `CARGO_BUILD_JOBS=2`), starts one isolated `bitcoind` on a deterministic port derived from seed `3722`, runs the example, and shuts down and removes all temporary chain and SQLite files on exit.

### Why `bitcoincore-rpc` instead of `bdk_bitcoind_rpc`

`bitcoincore-rpc =0.19.0` is already available in the offline Cargo cache and shares `bitcoin 0.32.102` with `hdk`, `bdk_chain`, and `bdk_wallet`. In addition, `hdk-bdk::ContractUtxoTracker::apply_update` requires one complete, consistent `TxUpdate<ConfirmationBlockTime>` paired with every consecutive checkpoint from the common ancestor, full witness bytes, topologically ordered mempool entries sharing one monotonic `start_time`, and explicit evictions covering both wallet and contract tracked transactions. Driving `bitcoincore-rpc` directly keeps that translation explicit and small (~350 lines) without creating or forking a wallet library.

## Verified stages in `src/main.rs`

1. **Isolated local node connection**: Connects over loopback HTTP using `.cookie` authentication and verifies `chain == "regtest"`, `networkactive == false`, and initial height `0`.
2. **Actual BDK wallet funding**: Mines 1 coinbase block to a BDK BIP84 P2WPKH address plus 100 maturity blocks to a separate synthetic regtest miner address, syncs all 101 consecutive checkpoints via live RPC, and uses `Wallet::build_tx` + `Psbt::sign` + `Wallet::finalize_psbt` to split off two confirmed 1,500,000-sat BDK UTXOs.
3. **Live mempool observation and explicit eviction**: Builds and signs an HDK `HashCover` contract funding transaction spending the first BDK UTXO, broadcasts it without mining, confirms both `bdk_wallet` and `hdk-bdk` observe it unconfirmed via `getrawmempool`, then broadcasts a higher-fee BDK RBF replacement sweep so `bitcoind` evicts the contract funding transaction. The next `RpcSync` explicitly emits the evicted txid in `TxUpdate::evicted_ats`, clearing both `hdk-bdk` (`balance == 0`, empty mempool) and `bdk_wallet`'s canonical view before confirming the RBF sweep.
4. **Actual BDK-funded contract, missing intermediate checkpoint guard, and backfill**: Signs the main HDK `HashCover` contract funding PSBT (`external::finalize_request` + `wallet.get_psbt_input` + `Psbt::sign` + `wallet.finalize_psbt` + `external::complete_finalize`), observes it in mempool, then mines an empty intermediate block (`H_empty`) followed by the confirmation block (`H_fund`). Dropping the empty intermediate checkpoint from the live tip is atomically rejected with `hdk_bdk::Error::MissingCheckpoint(H_empty)` leaving wallet and tracker unchanged; applying the full live `ScanBundle` backfills both consecutive checkpoints and confirms the collateral.
5. **Confirmed spend (witness W1) and cold SQLite restart #1**: Broadcasts a cooperative close (`joint_close`, witness `W1`) paying 990,000 sats to a BDK receive address, observes it in mempool and then confirmed at `H_spend`, commits both stages in one SQLite transaction, drops the live wallet, tracker, and DB connection, and reloads cleanly from SQLite.
6. **Live same-txid / different-witness reorg and stripped-witness rejection**: Invalidates `H_spend`, mines a competing two-block branch confirming the canonical oracle `repay` exit (identical `txid`, distinct `wtxid`, full actual SHRINCS + hash-opening witness `W2`), and calls `reconsiderblock` so the longer branch wins. A mutated copy of the live scan with stripped witness data is atomically rejected with `hdk_bdk::Error::MissingTransaction(spend_txid)` leaving Branch A intact; applying the real live `ScanBundle` switches both wallet and tracker cleanly to `repay` (`Canonical(Spend::Outcome { label: "repay" })`, 2 confirmations, exact byte match).
7. **Cold SQLite restart #2 and monotonic post-restart sync**: Commits to SQLite, drops all live objects, reloads a second time from disk, runs an idempotent post-restart live `RpcSync` verifying strictly increasing `start_time > last_sync`, and checks final balances and spend witness recovery.

## Repeatable commands

Run from this directory (`examples/node-sync`) with a built [Hashstone checkout](../../hdk/REGTEST.md) pointed to by `NODESRC` (or at the default relative path `../../hdk/.lab/hashstone`):

```sh
# 1. Offline lint and compile check
CARGO_TARGET_DIR="$PWD/target" CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true \
  cargo clippy --offline --locked --all-targets -- -D warnings

# 2. Full live regtest sync run (default seed 3722 -> loopback RPC port 20768)
NODESRC=/path/to/built/hashstone bash run.sh
HDK_TARGET=shrincsnet NODESRC=/path/to/built/shrincsnet bash run.sh
```

Override the deterministic port seed if needed with `HDK_PORT_SEED=<integer>`. All temporary chain data, cookie files, and SQLite state live inside a private `mktemp` directory under `target/` and are removed automatically when `run.sh` exits.

## Liveness and coverage limitations

- **Local regtest only**: Refuses non-loopback URLs, non-regtest chains, and nodes with P2P networking enabled (`-networkactive=0` is required). Does not test peer propagation, mempool policy variance across nodes, or public network finality.
- **Polling without push notifications**: `RpcSync::fetch_scan` is pull-based and retries up to 3 times if the node tip or mempool races mid-scan. There is no ZMQ listener, background sync loop, fee estimator, or RBF pinning defense.
- **No pure chain-truncation apply**: BDK's `LocalChain::apply_update` requires a replacement block hash at `common.height + 1` to disambiguate a reorg. If a node is temporarily truncated via `invalidateblock` with no competing block yet, `fetch_scan` returns an explicit error instead of silently shrinking `LocalChain`.
- **Reorg depth bounded by `reorg_floor`**: A reorg deeper than `contracts.tracker().reorg_floor()` (for example after `checkpoint_keeping(depth)`) is rejected with `hdk_bdk::Error::NoCommonBlock`; callers must orchestrate a full rescan from an earlier checkpoint.
- **Revealed-script scope**: `RpcSync` tracks `wallet.spk_index().revealed_spks(..)`, `contracts.sync_spks()`, `contracts.sync_outpoints()`, and external inputs of tracked unconfirmed transactions. External deposits to unrevealed addresses beyond the wallet's revealed set are not discovered unless the host pre-reveals lookahead scripts or rescans.
- **Unindexed full-mempool reads**: `fetch_scan` inspects `getrawmempool()` and fetches raw transactions for topological parent-before-child sorting. This is exact on small isolated regtest mempools but does not scale to large public mempools without an indexed backend.
- **Trusted node assumption**: `RpcSync` checks block parent linkage, Merkle roots, and witness commitments, and `hdk-bdk` rejects missing checkpoints and stripped witnesses, but a malicious or non-validating RPC endpoint that completely omits a transaction or fabricates chain/mempool state cannot be detected from RPC responses alone.
- **Not production-ready**: Uses synthetic keys, unencrypted temporary SQLite storage, fixed regtest fees, and no external key-management boundary or business-state authorization.
