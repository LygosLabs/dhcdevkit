//! Direct local regtest `bitcoind` RPC scanner feeding `bdk_wallet` and `hdk-bdk`.

use anyhow::{Context, Result, bail, ensure};
use bdk_chain::{BlockId, CheckPoint, ConfirmationBlockTime, TxUpdate};
use bdk_wallet::Wallet;
use bitcoincore_rpc::{Auth, Client, RpcApi};
use hdk::bitcoin::{Block, BlockHash, OutPoint, ScriptBuf, Transaction, Txid};
use hdk_bdk::ContractUtxoTracker;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_SCAN_RETRIES: usize = 3;

/// Connection settings for a local loopback regtest `bitcoind` RPC endpoint.
///
/// Authentication uses a `.cookie` file so credentials never appear in CLI arguments or logs.
#[derive(Clone, Debug)]
pub struct RpcConfig {
    /// Loopback HTTP URL, e.g. `http://127.0.0.1:20768`.
    pub url: String,
    /// Path to `bitcoind`'s regtest `.cookie` file.
    pub cookie_file: PathBuf,
}

/// One complete, consistent scan fetched from the local validating node.
#[derive(Clone, Debug)]
pub struct ScanBundle {
    /// New `bdk_chain::CheckPoint` tip containing every consecutive block above `common`.
    pub tip: CheckPoint,
    /// Raw `TxUpdate` with full witnessed transactions, exact anchors, mempool sightings and explicit evictions.
    pub tx_update: TxUpdate<ConfirmationBlockTime>,
    /// Strictly increasing scan timestamp shared across `seen_ats` and `evicted_ats`.
    pub start_time: u64,
    /// Highest retained checkpoint shared with the node before this scan.
    pub common: BlockId,
    /// Number of new or replacement blocks fetched above `common`.
    pub blocks_fetched: u32,
    /// Number of relevant mempool transactions observed in this scan.
    pub mempool_txs: usize,
    /// Previously tracked transactions explicitly evicted in this scan.
    pub evicted_txids: Vec<Txid>,
}

/// Direct JSON-RPC sync client bound to an isolated local regtest node.
pub struct RpcSync {
    client: Client,
}

impl RpcSync {
    /// Connect to a local loopback regtest node with cookie authentication and verify isolation.
    pub fn connect(config: &RpcConfig) -> Result<Self> {
        ensure_loopback_url(&config.url)?;
        ensure!(
            config.cookie_file.is_file(),
            "RPC cookie file does not exist or is not a regular file"
        );
        let client = Client::new(&config.url, Auth::CookieFile(config.cookie_file.clone()))
            .context("failed to initialize bitcoind RPC client")?;

        let chain_info: Value = client
            .call("getblockchaininfo", &[])
            .context("getblockchaininfo RPC failed")?;
        let chain = chain_info
            .get("chain")
            .and_then(Value::as_str)
            .context("getblockchaininfo missing chain field")?;
        ensure!(
            chain == "regtest",
            "refusing to connect to non-regtest network: {chain}"
        );

        let net_info: Value = client
            .call("getnetworkinfo", &[])
            .context("getnetworkinfo RPC failed")?;
        let network_active = net_info
            .get("networkactive")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        ensure!(
            !network_active,
            "refusing to connect to a node with P2P networking active; expected -networkactive=0"
        );

        Ok(Self { client })
    }

    /// Access the underlying `bitcoincore_rpc::Client` for regtest harness actions.
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Fetch a complete, consistent chain + mempool update for `wallet` and `contracts`.
    ///
    /// Guarantees:
    /// - Consecutive block checkpoints from the common ancestor to the node tip (including empty blocks).
    /// - Full witnessed transactions in consensus block order and topological mempool order.
    /// - One strictly increasing `start_time` shared by all mempool sightings and explicit evictions.
    /// - Explicit `evicted_ats` for tracked unconfirmed or disconnected transactions no longer active.
    pub fn fetch_scan(
        &self,
        wallet: &Wallet,
        contracts: &ContractUtxoTracker,
    ) -> Result<ScanBundle> {
        let start_time = next_start_time(contracts.last_sync());
        for _attempt in 0..MAX_SCAN_RETRIES {
            if let Some(bundle) = self.try_fetch_scan(wallet, contracts, start_time)? {
                return Ok(bundle);
            }
        }
        bail!("node tip changed during {MAX_SCAN_RETRIES} consecutive scan attempts")
    }

    fn try_fetch_scan(
        &self,
        wallet: &Wallet,
        contracts: &ContractUtxoTracker,
        start_time: u64,
    ) -> Result<Option<ScanBundle>> {
        let tip_height_u64 = self.client.get_block_count()?;
        let tip_height: u32 = tip_height_u64
            .try_into()
            .context("block height exceeds u32")?;
        let tip_hash = self.client.get_block_hash(tip_height_u64)?;

        let common_cp = find_common_checkpoint(&self.client, wallet, tip_height)?;
        let common = common_cp.block_id();

        if tip_height < wallet.latest_checkpoint().height() && common.height == tip_height {
            bail!(
                "node tip ({}) is strictly shorter than wallet tip ({}) with no replacement block; \
                 BDK LocalChain::apply_update requires a replacement block hash at height {} to disambiguate a reorg",
                tip_height,
                wallet.latest_checkpoint().height(),
                common.height + 1
            );
        }

        let mut watch = WatchSet::from_state(wallet, contracts);
        let mut tx_update = TxUpdate::<ConfirmationBlockTime>::default();
        let mut confirmed_in_scan = BTreeSet::new();

        let mut tip = common_cp;
        let mut prev_hash = common.hash;
        let mut blocks_fetched = 0_u32;

        for height in (common.height + 1)..=tip_height {
            let hash = self.client.get_block_hash(u64::from(height))?;
            let block: Block = self.client.get_block(&hash)?;
            if block.header.prev_blockhash != prev_hash {
                return Ok(None);
            }
            ensure!(
                block.check_merkle_root(),
                "block {hash} at height {height} failed merkle root check"
            );
            ensure!(
                block.check_witness_commitment(),
                "block {hash} at height {height} failed witness commitment check"
            );

            let block_id = BlockId { height, hash };
            tip = tip
                .push(block_id)
                .map_err(|err| anyhow::anyhow!("failed to extend checkpoint at {height}: {err:?}"))?;
            prev_hash = hash;
            blocks_fetched += 1;

            let confirmation_time = u64::from(block.header.time);
            for tx in block.txdata {
                let txid = tx.compute_txid();
                if watch.is_relevant_and_track(&tx, txid) {
                    tx_update.anchors.insert((
                        ConfirmationBlockTime {
                            block_id,
                            confirmation_time,
                        },
                        txid,
                    ));
                    tx_update.txs.push(Arc::new(tx));
                    confirmed_in_scan.insert(txid);
                }
            }
        }

        // Fetch full witnessed mempool transactions and sort parents before children.
        let mempool_ids = self.client.get_raw_mempool()?;
        let mut raw_mempool: BTreeMap<Txid, Transaction> = BTreeMap::new();
        for txid in mempool_ids {
            if confirmed_in_scan.contains(&txid) {
                continue;
            }
            match self.client.get_raw_transaction(&txid, None) {
                Ok(tx) => {
                    ensure!(
                        tx.compute_txid() == txid,
                        "node returned mismatched transaction bytes for {txid}"
                    );
                    raw_mempool.insert(txid, tx);
                }
                Err(_) => {
                    // Mempool raced with block/eviction; re-validate tip below.
                    return Ok(None);
                }
            }
        }

        // Confirm the active chain did not move while blocks and mempool were read.
        if self.client.get_block_count()? != tip_height_u64
            || self.client.get_block_hash(tip_height_u64)? != tip_hash
        {
            return Ok(None);
        }

        let ordered_mempool = topo_sort_mempool(raw_mempool)?;
        let mut seen_in_mempool = BTreeSet::new();
        let mut mempool_txs = 0_usize;
        for (txid, tx) in ordered_mempool {
            if watch.is_relevant_and_track(&tx, txid) {
                tx_update.seen_ats.insert((txid, start_time));
                tx_update.txs.push(Arc::new(tx));
                seen_in_mempool.insert(txid);
                mempool_txs += 1;
            }
        }

        // Explicitly evict any previously unconfirmed or disconnected transactions
        // that are neither confirmed on the active suffix nor present in the mempool.
        let evicted_candidates = collect_eviction_candidates(wallet, contracts, common.height);
        let mut evicted_txids = Vec::new();
        for txid in evicted_candidates {
            if !confirmed_in_scan.contains(&txid) && !seen_in_mempool.contains(&txid) {
                tx_update.evicted_ats.insert((txid, start_time));
                evicted_txids.push(txid);
            }
        }

        Ok(Some(ScanBundle {
            tip,
            tx_update,
            start_time,
            common,
            blocks_fetched,
            mempool_txs,
            evicted_txids,
        }))
    }
}

fn ensure_loopback_url(url: &str) -> Result<()> {
    let rest = url
        .strip_prefix("http://")
        .context("RPC URL must use http:// on a loopback interface")?;
    ensure!(
        !rest.contains('@'),
        "RPC URL must not embed credentials; use cookie authentication"
    );
    let host_port = rest.split('/').next().unwrap_or("");
    let is_loopback = host_port.starts_with("127.0.0.1:")
        || host_port == "127.0.0.1"
        || host_port.starts_with("localhost:")
        || host_port == "localhost"
        || host_port.starts_with("[::1]:")
        || host_port == "[::1]";
    ensure!(
        is_loopback,
        "refusing non-loopback RPC URL; limit this example to a local regtest node"
    );
    Ok(())
}

fn next_start_time(last_sync: Option<u64>) -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1)
        .max(1);
    match last_sync {
        Some(prev) => now.max(prev.saturating_add(1)),
        None => now,
    }
}

fn find_common_checkpoint(
    client: &Client,
    wallet: &Wallet,
    tip_height: u32,
) -> Result<CheckPoint> {
    for cp in wallet.local_chain().iter_checkpoints() {
        if cp.height() > tip_height {
            continue;
        }
        let node_hash: BlockHash = client.get_block_hash(u64::from(cp.height()))?;
        if node_hash == cp.hash() {
            return Ok(cp);
        }
    }
    bail!("no common checkpoint found between local wallet chain and node (genesis mismatch?)")
}

struct WatchSet {
    spks: BTreeSet<ScriptBuf>,
    outpoints: BTreeSet<OutPoint>,
    txids: BTreeSet<Txid>,
}

impl WatchSet {
    fn from_state(wallet: &Wallet, contracts: &ContractUtxoTracker) -> Self {
        let mut spks = BTreeSet::new();
        for (_, spk) in wallet.spk_index().revealed_spks(..) {
            spks.insert(spk);
        }
        for spk in contracts.sync_spks() {
            spks.insert(spk);
        }

        let mut outpoints = BTreeSet::new();
        for (op, txout) in wallet.tx_graph().all_txouts() {
            if spks.contains(&txout.script_pubkey) {
                outpoints.insert(op);
            }
        }
        for op in contracts.sync_outpoints() {
            outpoints.insert(op);
        }

        let mut txids = BTreeSet::new();
        for op in contracts.sync_outpoints() {
            txids.insert(op.txid);
        }
        // Include external inputs of any currently tracked unconfirmed transactions so
        // conflicting external spends or wallet sweeps are always forwarded.
        for txid in contracts.tracker().mempool_txids() {
            txids.insert(txid);
            if let Some(tx) = contracts.tracker().transaction(&txid) {
                for input in &tx.input {
                    if !input.previous_output.is_null() {
                        outpoints.insert(input.previous_output);
                    }
                }
            }
        }
        for wtx in wallet.transactions() {
            if wtx.chain_position.is_unconfirmed() {
                txids.insert(wtx.tx_node.txid);
                for input in &wtx.tx_node.tx.input {
                    if !input.previous_output.is_null() {
                        outpoints.insert(input.previous_output);
                    }
                }
            }
        }

        Self {
            spks,
            outpoints,
            txids,
        }
    }

    fn is_relevant_and_track(&mut self, tx: &Transaction, txid: Txid) -> bool {
        let matches = self.txids.contains(&txid)
            || tx
                .output
                .iter()
                .any(|o| self.spks.contains(&o.script_pubkey))
            || tx
                .input
                .iter()
                .any(|i| !i.previous_output.is_null() && self.outpoints.contains(&i.previous_output));
        if matches {
            for (vout, out) in tx.output.iter().enumerate() {
                if self.spks.contains(&out.script_pubkey) {
                    self.outpoints.insert(OutPoint::new(txid, vout as u32));
                }
            }
            for input in &tx.input {
                if !input.previous_output.is_null() {
                    self.outpoints.insert(input.previous_output);
                }
            }
        }
        matches
    }
}

fn topo_sort_mempool(mut txs: BTreeMap<Txid, Transaction>) -> Result<Vec<(Txid, Transaction)>> {
    let mut indegree: BTreeMap<Txid, usize> = BTreeMap::new();
    let mut children: BTreeMap<Txid, Vec<Txid>> = BTreeMap::new();

    for (&txid, tx) in &txs {
        let mut parents = BTreeSet::new();
        for input in &tx.input {
            let parent = input.previous_output.txid;
            if parent != txid && txs.contains_key(&parent) {
                parents.insert(parent);
            }
        }
        indegree.insert(txid, parents.len());
        for parent in parents {
            children.entry(parent).or_default().push(txid);
        }
    }

    let mut ready: VecDeque<Txid> = indegree
        .iter()
        .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
        .collect();
    let mut ordered = Vec::with_capacity(txs.len());

    while let Some(id) = ready.pop_front() {
        if let Some(tx) = txs.remove(&id) {
            ordered.push((id, tx));
        }
        if let Some(kids) = children.remove(&id) {
            for kid in kids {
                if let Some(deg) = indegree.get_mut(&kid) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.push_back(kid);
                    }
                }
            }
        }
    }

    ensure!(
        txs.is_empty(),
        "cyclic dependency detected while sorting mempool transactions"
    );
    Ok(ordered)
}

fn collect_eviction_candidates(
    wallet: &Wallet,
    contracts: &ContractUtxoTracker,
    common_height: u32,
) -> BTreeSet<Txid> {
    let mut retained_confirmed = BTreeSet::new();
    let mut candidates = BTreeSet::new();

    for wtx in wallet.transactions() {
        let txid = wtx.tx_node.txid;
        match wtx.chain_position.confirmation_height_upper_bound() {
            Some(h) if h <= common_height => {
                retained_confirmed.insert(txid);
            }
            Some(_) => {
                // Confirmed in a disconnected block above `common_height`.
                candidates.insert(txid);
            }
            None => {
                candidates.insert(txid);
            }
        }
    }

    for txid in contracts.tracker().mempool_txids() {
        candidates.insert(txid);
    }
    for coin in contracts.tracker().utxos() {
        if let Some(info) = coin.funding {
            if let Some(block) = info.status.block() {
                if block.height <= common_height {
                    retained_confirmed.insert(info.txid);
                } else {
                    candidates.insert(info.txid);
                }
            } else {
                candidates.insert(info.txid);
            }
        }
        if let Some(info) = coin.spend {
            if let Some(block) = info.status.block() {
                if block.height <= common_height {
                    retained_confirmed.insert(info.txid);
                } else {
                    candidates.insert(info.txid);
                }
            } else {
                candidates.insert(info.txid);
            }
        }
    }

    for confirmed in retained_confirmed {
        candidates.remove(&confirmed);
    }
    candidates
}
