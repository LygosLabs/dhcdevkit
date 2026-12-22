//! Standalone, chain-source-agnostic UTXO tracker for verified HDK contracts.
//!
//! Tracks multiple [`VerifiedContract`] contracts by their exact expected funding
//! [`OutPoint`] and [`TxOut`], observes confirmed blocks and unconfirmed mempool
//! transactions supplied by the caller, computes confirmation counts and locked
//! collateral balances, handles chain reorgs (including single-transaction
//! rollovers that spend one contract and fund its successor), supports explicit
//! checkpointing to bound retained header history above a reorg floor, and
//! exports versioned snapshots for durable persistence.
//!
//! The tracker owns no network or RPC client. The caller queries its chosen
//! chain source using [`crate::contract::tracker::ContractUtxoTracker::sync_outpoints`],
//! [`crate::contract::tracker::ContractUtxoTracker::sync_spks`], and
//! [`crate::contract::tracker::ContractUtxoTracker::mempool_txids`], then feeds blocks, rollbacks,
//! and mempool updates back into the tracker.

use crate::{contract::VerifiedContract, ladder::VerifiedLadder, oracle::Digest};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Amount, Block, BlockHash, OutPoint, ScriptBuf, Transaction, TxOut, Txid, hashes::Hash,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write,
    path::Path,
};

/// Legacy pre-checkpoint serialization schema version accepted on import.
pub const SNAPSHOT_VERSION_V1: u32 = 1;

/// Current serialization schema version for [`TrackerSnapshot`].
pub const SNAPSHOT_VERSION: u32 = 2;

/// Offer ID for a contract or a domain-separated outpoint digest for a ladder coin.
pub type ContractId = Digest;

/// Block height and header hash identifying a point in the active chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockRef {
    /// Height of the block in the chain.
    pub height: u32,
    /// Consensus block header hash.
    pub hash: BlockHash,
}

impl BlockRef {
    /// Creates a [`BlockRef`] from a height and header hash.
    pub const fn new(height: u32, hash: BlockHash) -> Self {
        Self { height, hash }
    }
}

/// Block header linkage and transactions supplied to or persisted by the tracker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockRecord {
    /// Height and hash of the block.
    pub block: BlockRef,
    /// Hash of the immediately preceding block (`BlockHash::all_zeros()` at genesis).
    pub prev_hash: BlockHash,
    /// Block transactions in consensus order.
    #[serde(with = "tx_vec_hex")]
    pub txs: Vec<Transaction>,
}

impl BlockRecord {
    /// Builds a [`BlockRecord`] from explicit header metadata and transactions.
    pub fn new(block: BlockRef, prev_hash: BlockHash, txs: Vec<Transaction>) -> Self {
        Self {
            block,
            prev_hash,
            txs,
        }
    }

    /// Builds a [`BlockRecord`] from a full Bitcoin [`Block`] at `height`.
    pub fn from_block(height: u32, block: &Block) -> Self {
        Self {
            block: BlockRef::new(height, block.block_hash()),
            prev_hash: block.header.prev_blockhash,
            txs: block.txdata.clone(),
        }
    }
}

/// Immutable registration descriptor for a verified contract or ladder output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackedContract {
    /// Identifier for this watched output.
    #[serde(with = "hex::serde")]
    pub contract_id: ContractId,
    /// Expected deterministic funding outpoint.
    pub outpoint: OutPoint,
    /// Expected deterministic funding output.
    pub txout: TxOut,
}

impl TrackedContract {
    fn from_ready(contract: &VerifiedContract) -> Result<Self> {
        let contract_id = contract.archive().offer.id()?;
        ensure!(
            contract.archive().accept.offer_id == contract_id
                && contract.archive().sign.offer_id == contract_id,
            "verified contract offer ID mismatch"
        );
        let outpoint = contract.outpoint();
        let vout = usize::try_from(outpoint.vout).context("funding vout overflows usize")?;
        let txout = contract
            .funding()
            .output
            .get(vout)
            .context("funding transaction missing expected output")?
            .clone();
        Ok(Self {
            contract_id,
            outpoint,
            txout,
        })
    }

    fn validate(&self) -> Result<()> {
        ensure!(!self.outpoint.is_null(), "tracked outpoint cannot be null");
        ensure!(
            self.txout.value > Amount::ZERO && self.txout.value <= Amount::MAX_MONEY,
            "tracked output value out of range"
        );
        ensure!(
            !self.txout.script_pubkey.is_empty(),
            "tracked output script_pubkey cannot be empty"
        );
        Ok(())
    }
}

/// Confirmation status of an observed funding or spending transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum TxStatus {
    /// Observed in the mempool and not yet confirmed in an active block.
    Unconfirmed,
    /// Confirmed in an active chain block.
    Confirmed {
        /// Block that included the transaction.
        block: BlockRef,
        /// Number of blocks from `block` through the current tip (at least 1).
        confirmations: u32,
    },
}

impl TxStatus {
    /// Whether the transaction is confirmed in the active chain.
    pub const fn is_confirmed(self) -> bool {
        matches!(self, Self::Confirmed { .. })
    }

    /// Confirmation count relative to the current tip (`0` when unconfirmed).
    pub const fn confirmations(self) -> u32 {
        match self {
            Self::Unconfirmed => 0,
            Self::Confirmed { confirmations, .. } => confirmations,
        }
    }

    /// Block containing the transaction, if confirmed.
    pub const fn block(self) -> Option<BlockRef> {
        match self {
            Self::Unconfirmed => None,
            Self::Confirmed { block, .. } => Some(block),
        }
    }
}

/// Observed funding transaction details for a tracked contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FundingInfo {
    /// Funding transaction ID.
    pub txid: Txid,
    /// Confirmation state of the funding transaction.
    pub status: TxStatus,
}

/// Observed spending transaction details for a tracked contract output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendInfo {
    /// Spending transaction ID (settlement, timeout, rollover, or other close).
    pub txid: Txid,
    /// Index of the input in `txid` that consumed the contract outpoint.
    pub input_index: u32,
    /// Confirmation state of the spending transaction.
    pub status: TxStatus,
}

/// High-level lifecycle state of a tracked contract output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractStatus {
    /// Neither funding nor spend has been observed.
    Unseen,
    /// Funding transaction is in the mempool and unspent.
    Unconfirmed,
    /// Funding transaction is confirmed in the active chain and unspent.
    Confirmed,
    /// Funding output has an unconfirmed spend in the mempool.
    Spending,
    /// Funding output is spent by a confirmed transaction in the active chain.
    Spent,
}

/// Chain state of a tracked contract funding output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractUtxo {
    /// Verified contract ID.
    #[serde(with = "hex::serde")]
    pub contract_id: ContractId,
    /// Expected funding outpoint.
    pub outpoint: OutPoint,
    /// Expected funding output.
    pub txout: TxOut,
    /// Lifecycle state of the funding output.
    pub status: ContractStatus,
    /// Observed funding transaction and confirmation state, if seen.
    pub funding: Option<FundingInfo>,
    /// Observed spending transaction and confirmation state, if spent.
    pub spend: Option<SpendInfo>,
}

impl ContractUtxo {
    /// Whether the funding transaction is confirmed in the active chain.
    pub const fn confirmed(&self) -> bool {
        match self.funding {
            Some(info) => info.status.is_confirmed(),
            None => false,
        }
    }

    /// Confirmations of the funding transaction (`0` if unseen or unconfirmed).
    pub const fn funding_confirmations(&self) -> u32 {
        match self.funding {
            Some(info) => info.status.confirmations(),
            None => 0,
        }
    }

    /// Transaction ID that spent the funding output, if observed.
    pub const fn spent_by(&self) -> Option<Txid> {
        match self.spend {
            Some(info) => Some(info.txid),
            None => None,
        }
    }

    /// Confirmations of the spending transaction (`0` if unspent or unconfirmed).
    pub const fn spend_confirmations(&self) -> u32 {
        match self.spend {
            Some(info) => info.status.confirmations(),
            None => 0,
        }
    }

    /// Whether the funding output has been observed and has no observed spend.
    pub const fn is_unspent(&self) -> bool {
        self.funding.is_some() && self.spend.is_none()
    }
}

/// Aggregate locked collateral balance across tracked contracts.
///
/// Every active contract lineage is counted in at most one bucket so that a
/// predecessor contract and its registered successor in an unconfirmed splice
/// are never double-counted:
///
/// - [`Self::confirmed`]: confirmed, unspent contract outputs.
/// - [`Self::unconfirmed`]: unconfirmed (mempool), unspent contract outputs,
///   including unspent registered successors of unconfirmed splices.
/// - [`Self::spending`]: confirmed contract outputs with a terminal unconfirmed
///   mempool spend (an exit or a splice whose successor is not registered in
///   this tracker).
/// - [`Self::unconfirmed_spending`]: unconfirmed (mempool) contract outputs
///   with a terminal unconfirmed mempool spend (an exit or a splice whose
///   successor is not registered in this tracker).
///
/// Predecessor contracts whose unconfirmed spend funds another registered
/// contract in the mempool are superseded by that successor and omitted from
/// `spending` and `unconfirmed_spending`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Balance {
    /// Collateral in confirmed, unspent contract outputs.
    pub confirmed: Amount,
    /// Collateral in unconfirmed (mempool), unspent contract outputs.
    pub unconfirmed: Amount,
    /// Collateral in confirmed contract outputs with a terminal unconfirmed mempool spend.
    pub spending: Amount,
    /// Collateral in unconfirmed contract outputs with a terminal unconfirmed mempool spend.
    #[serde(default)]
    pub unconfirmed_spending: Amount,
}

impl Balance {
    /// Sum of [`Self::confirmed`] and [`Self::unconfirmed`] unspent collateral.
    pub fn total_unspent(self) -> Amount {
        self.confirmed
            .checked_add(self.unconfirmed)
            .expect("tracked contract values fit within Amount")
    }

    /// Sum of [`Self::spending`] and [`Self::unconfirmed_spending`] collateral
    /// currently leaving the tracker via terminal unconfirmed mempool spends.
    pub fn total_spending(self) -> Amount {
        self.spending
            .checked_add(self.unconfirmed_spending)
            .expect("tracked contract values fit within Amount")
    }

    /// Sum of all active tracked collateral across unspent and terminal-spending
    /// buckets without double-counting spliced predecessors and successors.
    pub fn total(self) -> Amount {
        self.total_unspent()
            .checked_add(self.total_spending())
            .expect("tracked contract values fit within Amount")
    }
}

/// Non-empty historical block retained inside a [`TrackerCheckpoint`].
///
/// Empty blocks at or below the checkpoint height are discarded; only blocks
/// containing contract-relevant confirmed transactions are kept, preserving
/// exact confirmation coordinates and full transaction witnesses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointedBlock {
    /// Exact historical height and header hash where `txs` confirmed.
    pub block: BlockRef,
    /// Relevant confirmed transactions in original consensus order, with witnesses.
    #[serde(with = "tx_vec_hex")]
    pub txs: Vec<Transaction>,
}

/// Compact finalized chain baseline establishing the tracker's reorg floor.
///
/// All retained [`BlockRecord`]s at or below [`Self::block`] are compacted into
/// this checkpoint. Rollbacks and reorgs cannot cross below [`Self::block`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackerCheckpoint {
    /// Finalized checkpoint block (the reorg floor).
    pub block: BlockRef,
    /// Sparse historical blocks at or below [`Self::block`] that contained
    /// contract-relevant transactions, in strictly ascending height order.
    pub confirmed_blocks: Vec<CheckpointedBlock>,
}

/// Versioned, serializable snapshot of a [`ContractUtxoTracker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackerSnapshot {
    /// Snapshot schema version ([`SNAPSHOT_VERSION`] on export; legacy
    /// [`SNAPSHOT_VERSION_V1`] snapshots without checkpoints are also accepted
    /// on import).
    pub version: u32,
    /// Anchor block immediately preceding the first applied block, if any.
    /// When [`Self::checkpoint`] is present, this equals `checkpoint.block`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<BlockRef>,
    /// Optional compact finalized checkpoint establishing the reorg floor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<TrackerCheckpoint>,
    /// Registered contracts ordered by [`ContractId`].
    pub contracts: Vec<TrackedContract>,
    /// Active connected blocks in strictly ascending height order.
    pub blocks: Vec<BlockRecord>,
    /// Observed unconfirmed mempool transactions in observation order.
    #[serde(with = "tx_vec_hex")]
    pub mempool: Vec<Transaction>,
}

#[derive(Debug, Default)]
struct TxEffects {
    spends: Vec<(ContractId, u32)>,
    funds: Vec<ContractId>,
}

impl TxEffects {
    fn is_empty(&self) -> bool {
        self.spends.is_empty() && self.funds.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
struct DerivedState {
    confirmed_funding: BTreeMap<ContractId, (Txid, BlockRef)>,
    confirmed_spend: BTreeMap<ContractId, (Txid, u32, BlockRef)>,
    confirmed_spent_inputs: BTreeMap<OutPoint, Txid>,
    mempool_funding: BTreeMap<ContractId, Txid>,
    mempool_spend: BTreeMap<ContractId, (Txid, u32)>,
    mempool_spent_inputs: BTreeMap<OutPoint, Txid>,
    confirmed_txs: BTreeMap<Txid, Transaction>,
    mempool_txs: BTreeMap<Txid, Transaction>,
}

/// Standalone UTXO tracker for verified HDK [`VerifiedContract`] contracts.
///
/// Register contracts with [`Self::register`], feed connected chain blocks with
/// [`Self::apply_block`] or [`Self::apply_block_txs`], handle reorgs with
/// [`Self::rollback_to`], [`Self::rollback_to_block`], [`Self::reorg`], or
/// [`Self::reorg_records`], bound retained header history with
/// [`Self::checkpoint_at`], [`Self::checkpoint_block`], or
/// [`Self::checkpoint_keeping`], and track unconfirmed transactions with
/// [`Self::observe_mempool_tx`] and [`Self::evict_mempool_tx`].
#[derive(Debug, Clone, Default)]
pub struct ContractUtxoTracker {
    anchor: Option<BlockRef>,
    checkpoint: Option<TrackerCheckpoint>,
    contracts: BTreeMap<ContractId, TrackedContract>,
    outpoint_index: BTreeMap<OutPoint, ContractId>,
    txid_index: BTreeMap<Txid, Vec<ContractId>>,
    blocks: Vec<BlockRecord>,
    mempool: Vec<Transaction>,
    derived: DerivedState,
}

impl ContractUtxoTracker {
    /// Creates an empty tracker with no chain anchor.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty tracker anchored at a known chain block.
    ///
    /// The first applied block must have height `anchor.height + 1` and
    /// `prev_hash == anchor.hash`.
    pub fn with_anchor(anchor: BlockRef) -> Self {
        Self {
            anchor: Some(anchor),
            ..Self::default()
        }
    }

    /// Registers a verified [`VerifiedContract`] contract from its expected funding
    /// outpoint and output.
    ///
    /// Registration is idempotent: re-registering the same contract returns
    /// `Ok(false)`. Any transactions already retained in the tracker (for
    /// example, a rollover that spent a previously tracked predecessor and
    /// funded this successor) are immediately re-indexed.
    pub fn register(&mut self, contract: &VerifiedContract) -> Result<bool> {
        self.register_records([TrackedContract::from_ready(contract)?])
    }

    /// Atomically watch the initial collateral, all possible successor balances
    /// and every sold lot, including lots that can outlive the loan. Each coin
    /// has its own ID so a single split can fund two tracked outputs.
    pub fn register_ladder(&mut self, ladder: &VerifiedLadder) -> Result<bool> {
        use sha2::{Digest as _, Sha256};
        let coin = |outpoint, txout: &TxOut| TrackedContract {
            contract_id: Sha256::new()
                .chain_update(b"HDK/ladder/coin/v1")
                .chain_update(bitcoin::consensus::serialize(&outpoint))
                .finalize()
                .into(),
            outpoint,
            txout: txout.clone(),
        };
        let mut records = vec![coin(ladder.funding(), ladder.funding_output())];
        for step in 0..ladder.stages() {
            let split = ladder.split_template(step)?;
            let txid = split.compute_txid();
            for (vout, output) in split.output.iter().enumerate() {
                records.push(coin(OutPoint::new(txid, vout.try_into()?), output));
            }
        }
        self.register_records(records)
    }

    fn register_records(
        &mut self,
        records: impl IntoIterator<Item = TrackedContract>,
    ) -> Result<bool> {
        let mut staged = None;
        for record in records {
            record.validate()?;
            let current = staged.as_ref().unwrap_or(self);
            if let Some(existing) = current.contracts.get(&record.contract_id) {
                ensure!(
                    existing == &record,
                    "contract {} is already registered with a different expected output",
                    hex::encode(record.contract_id)
                );
                continue;
            }
            ensure!(
                !current.outpoint_index.contains_key(&record.outpoint),
                "outpoint {} is already registered under another contract",
                record.outpoint
            );

            staged
                .get_or_insert_with(|| self.clone())
                .insert_contract_unchecked(record);
        }
        let Some(mut staged) = staged else {
            return Ok(false);
        };
        staged.rebuild_derived()?;
        *self = staged;
        Ok(true)
    }

    fn insert_contract_unchecked(&mut self, record: TrackedContract) {
        self.outpoint_index
            .insert(record.outpoint, record.contract_id);
        let entries = self.txid_index.entry(record.outpoint.txid).or_default();
        if !entries.contains(&record.contract_id) {
            entries.push(record.contract_id);
        }
        self.contracts.insert(record.contract_id, record);
    }

    /// Whether a contract with `contract_id` is registered.
    pub fn contains(&self, contract_id: &ContractId) -> bool {
        self.contracts.contains_key(contract_id)
    }

    /// Whether a contract expecting `outpoint` is registered.
    pub fn contains_outpoint(&self, outpoint: &OutPoint) -> bool {
        self.outpoint_index.contains_key(outpoint)
    }

    /// Number of registered contracts.
    pub fn len(&self) -> usize {
        self.contracts.len()
    }

    /// Whether no contracts are registered.
    pub fn is_empty(&self) -> bool {
        self.contracts.is_empty()
    }

    /// Expected funding outpoints of all registered contracts, in contract ID order.
    pub fn sync_outpoints(&self) -> Vec<OutPoint> {
        self.contracts.values().map(|c| c.outpoint).collect()
    }

    /// Unique expected funding scripts of all registered contracts.
    pub fn sync_spks(&self) -> Vec<ScriptBuf> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for contract in self.contracts.values() {
            if seen.insert(contract.txout.script_pubkey.clone()) {
                out.push(contract.txout.script_pubkey.clone());
            }
        }
        out
    }

    /// Unconfirmed transaction IDs currently tracked in the mempool view.
    pub fn mempool_txids(&self) -> Vec<Txid> {
        self.mempool.iter().map(Transaction::compute_txid).collect()
    }

    /// Current active chain tip, or the anchor if no blocks have been applied on top of it.
    pub fn tip(&self) -> Option<BlockRef> {
        self.blocks.last().map(|b| b.block).or(self.anchor)
    }

    /// Anchor block preceding the first retained block, if any.
    ///
    /// After checkpointing, this equals the checkpoint block (the reorg floor).
    pub fn anchor(&self) -> Option<BlockRef> {
        self.anchor
    }

    /// Current finalized checkpoint, if history has been compacted.
    pub fn checkpoint(&self) -> Option<&TrackerCheckpoint> {
        self.checkpoint.as_ref()
    }

    /// Earliest block reachable by rollback or reorg, if the chain is non-empty.
    ///
    /// Equal to the checkpoint block once checkpointed, otherwise the anchor,
    /// otherwise the first applied block (genesis).
    pub fn reorg_floor(&self) -> Option<BlockRef> {
        self.checkpoint
            .as_ref()
            .map(|cp| cp.block)
            .or(self.anchor)
            .or_else(|| self.blocks.first().map(|record| record.block))
    }

    /// Number of full [`BlockRecord`]s currently retained above the anchor or
    /// checkpoint floor.
    pub fn retained_blocks(&self) -> usize {
        self.blocks.len()
    }

    /// Active chain block (or anchor/checkpoint floor) at `height`, if retained.
    ///
    /// Returns `None` for heights strictly below [`Self::reorg_floor`].
    pub fn block_at(&self, height: u32) -> Option<BlockRef> {
        if let Some(anchor) = self.anchor
            && anchor.height == height
        {
            return Some(anchor);
        }
        let first = self.blocks.first()?;
        let offset = usize::try_from(height.checked_sub(first.block.height)?).ok()?;
        self.blocks.get(offset).map(|record| record.block)
    }

    /// Explicitly compacts all retained block records at or below `height` into
    /// a [`TrackerCheckpoint`], advancing [`Self::reorg_floor`] to the active
    /// block at `height`.
    ///
    /// Empty blocks at or below `height` are discarded; blocks containing
    /// contract-relevant transactions are retained sparsely with their exact
    /// historical [`BlockRef`] and full transaction witnesses so that funding
    /// and spend positions, amounts, confirmations, [`Self::transaction`],
    /// `identify_spend`, external-input conflict checks, mempool rebuilds, and
    /// late contract registrations continue to behave identically.
    ///
    /// Once checkpointed, rollbacks, reorgs, and [`Self::disconnect_tip`]
    /// cannot move below `height`.
    ///
    /// Returns the number of retained [`BlockRecord`]s compacted (`0` if
    /// `height` is already at the current reorg floor with no blocks at or
    /// below it). Fails atomically if the chain is empty or `height` lies
    /// outside `[reorg_floor, tip]`.
    pub fn checkpoint_at(&mut self, height: u32) -> Result<usize> {
        let tip = self.tip().context("cannot checkpoint an empty chain")?;
        ensure!(
            height <= tip.height,
            "cannot checkpoint height {height} above current tip {}",
            tip.height
        );
        let floor = self
            .reorg_floor()
            .expect("chain with tip has a reorg floor");
        ensure!(
            height >= floor.height,
            "cannot checkpoint height {height} below reorg floor {}",
            floor.height
        );
        let target = self.block_at(height).with_context(|| {
            format!("block at height {height} is not in the retained active chain")
        })?;

        let split_idx = self
            .blocks
            .partition_point(|record| record.block.height <= height);
        if split_idx == 0 {
            return Ok(0);
        }

        let remaining = self.blocks.split_off(split_idx);
        let compacted = std::mem::replace(&mut self.blocks, remaining);
        let pruned = compacted.len();

        let mut confirmed_blocks = self
            .checkpoint
            .take()
            .map(|cp| cp.confirmed_blocks)
            .unwrap_or_default();
        for record in compacted {
            if !record.txs.is_empty() {
                confirmed_blocks.push(CheckpointedBlock {
                    block: record.block,
                    txs: record.txs,
                });
            }
        }

        self.checkpoint = Some(TrackerCheckpoint {
            block: target,
            confirmed_blocks,
        });
        self.anchor = Some(target);
        Ok(pruned)
    }

    /// Explicitly checkpoints the tracker at an exact known `(height, hash)`
    /// block in the retained active chain.
    ///
    /// Fails atomically if `block` is not present in the retained active chain
    /// at `block.height`.
    pub fn checkpoint_block(&mut self, block: BlockRef) -> Result<usize> {
        let actual = self.block_at(block.height).with_context(|| {
            format!(
                "block {} at height {} is not in the retained active chain",
                block.hash, block.height
            )
        })?;
        ensure!(
            actual == block,
            "chain mismatch at height {}: active hash is {}, requested {}",
            block.height,
            actual.hash,
            block.hash
        );
        self.checkpoint_at(block.height)
    }

    /// Compacts retained block history so that at most `max_reorg_depth`
    /// applied blocks remain above [`Self::reorg_floor`].
    ///
    /// When the active tip is at height `tip`, this checkpoints at height
    /// `tip - max_reorg_depth` if that height is at or above the current reorg
    /// floor. Returns the number of block records compacted (`0` if the tracker
    /// has no tip or already retains at most `max_reorg_depth` blocks).
    pub fn checkpoint_keeping(&mut self, max_reorg_depth: u32) -> Result<usize> {
        let Some(tip) = self.tip() else {
            return Ok(0);
        };
        let Some(target_height) = tip.height.checked_sub(max_reorg_depth) else {
            return Ok(0);
        };
        let Some(floor) = self.reorg_floor() else {
            return Ok(0);
        };
        if target_height < floor.height {
            return Ok(0);
        }
        self.checkpoint_at(target_height)
    }

    /// Validates chain continuity and atomically applies a full Bitcoin [`Block`].
    pub fn apply_block(&mut self, height: u32, block: &Block) -> Result<()> {
        self.apply_block_txs(
            BlockRef::new(height, block.block_hash()),
            block.header.prev_blockhash,
            &block.txdata,
        )
    }

    /// Validates chain continuity and atomically applies a block's header
    /// linkage and transactions (in block order).
    ///
    /// Only transactions that fund or spend a registered contract are retained.
    /// Any block transaction (including an unrelated wallet spend) that spends
    /// an input required by a tracked unconfirmed mempool transaction evicts
    /// that mempool transaction and all of its transitive unconfirmed
    /// descendants atomically once the block validates. If any continuity,
    /// ordering, output-matching, or double-spend check fails, the tracker is
    /// left completely unchanged.
    pub fn apply_block_txs(
        &mut self,
        block: BlockRef,
        prev_hash: BlockHash,
        txs: &[Transaction],
    ) -> Result<()> {
        self.validate_next_block(block, prev_hash)?;

        let mut seen_in_block = BTreeSet::new();
        let mut block_seen_inputs: BTreeMap<OutPoint, Txid> = BTreeMap::new();
        let mut staged_funding = BTreeMap::new();
        let mut staged_spend = BTreeMap::new();
        let mut staged_spent_inputs = BTreeMap::new();
        let mut relevant_txs = Vec::new();
        let mut confirmed_in_block = BTreeSet::new();
        let mut external_mempool_conflicts = BTreeSet::new();

        for tx in txs {
            let txid = tx.compute_txid();
            ensure!(
                seen_in_block.insert(txid),
                "duplicate transaction {txid} in block {}",
                block.height
            );
            ensure!(
                !self.derived.confirmed_txs.contains_key(&txid),
                "transaction {txid} is already confirmed in the active chain"
            );

            let effects = self.validate_confirmed_tx(
                tx,
                txid,
                &self.derived.confirmed_funding,
                &self.derived.confirmed_spend,
                &self.derived.confirmed_spent_inputs,
                &staged_funding,
                &staged_spend,
                &staged_spent_inputs,
            )?;

            let is_relevant = !effects.is_empty();
            let mut tx_seen_inputs = BTreeSet::new();
            let mut has_mempool_conflict = false;
            for txin in &tx.input {
                let outpoint = txin.previous_output;
                if outpoint.is_null() {
                    continue;
                }
                ensure!(
                    !self.derived.confirmed_spent_inputs.contains_key(&outpoint)
                        && !staged_spent_inputs.contains_key(&outpoint),
                    "transaction {txid} double-spends input {outpoint} already spent in the active chain"
                );
                let conflicts_mempool = self
                    .derived
                    .mempool_spent_inputs
                    .get(&outpoint)
                    .is_some_and(|&mempool_txid| mempool_txid != txid);
                if is_relevant || conflicts_mempool {
                    ensure!(
                        !block_seen_inputs.contains_key(&outpoint),
                        "transaction {txid} double-spends input {outpoint} within block {}",
                        block.height
                    );
                }
                let duplicate_in_tx = !tx_seen_inputs.insert(outpoint);
                if let Some(&mempool_txid) = self.derived.mempool_spent_inputs.get(&outpoint)
                    && mempool_txid != txid
                {
                    has_mempool_conflict = true;
                    external_mempool_conflicts.insert(mempool_txid);
                }
                if duplicate_in_tx && (is_relevant || has_mempool_conflict) {
                    anyhow::bail!("transaction {txid} spends input {outpoint} more than once");
                }
            }
            if has_mempool_conflict && !is_relevant {
                // Re-check earlier inputs in case a duplicate occurred before the conflicting input.
                let mut unique = BTreeSet::new();
                for txin in &tx.input {
                    let outpoint = txin.previous_output;
                    if !outpoint.is_null() {
                        ensure!(
                            unique.insert(outpoint),
                            "transaction {txid} spends input {outpoint} more than once"
                        );
                    }
                }
            }

            for txin in &tx.input {
                if !txin.previous_output.is_null() {
                    block_seen_inputs
                        .entry(txin.previous_output)
                        .or_insert(txid);
                }
            }

            if is_relevant {
                for (cid, input_index) in effects.spends {
                    staged_spend.insert(cid, (txid, input_index));
                }
                for cid in effects.funds {
                    staged_funding.insert(cid, txid);
                }
                for txin in &tx.input {
                    if !txin.previous_output.is_null() {
                        staged_spent_inputs.insert(txin.previous_output, txid);
                    }
                }
                confirmed_in_block.insert(txid);
                relevant_txs.push(tx.clone());
            }
        }

        // All validation passed; commit atomically.
        if self.blocks.is_empty() && self.anchor.is_none() && block.height > 0 {
            self.anchor = Some(BlockRef::new(block.height - 1, prev_hash));
        }
        for tx in &relevant_txs {
            self.derived
                .confirmed_txs
                .insert(tx.compute_txid(), tx.clone());
        }
        for (cid, txid) in &staged_funding {
            self.derived.confirmed_funding.insert(*cid, (*txid, block));
        }
        for (cid, (txid, input_index)) in &staged_spend {
            self.derived
                .confirmed_spend
                .insert(*cid, (*txid, *input_index, block));
        }
        self.derived
            .confirmed_spent_inputs
            .extend(staged_spent_inputs);
        self.blocks.push(BlockRecord {
            block,
            prev_hash,
            txs: relevant_txs,
        });

        self.reconcile_mempool_after_block(
            &confirmed_in_block,
            &staged_funding,
            &staged_spend,
            &external_mempool_conflicts,
        );
        Ok(())
    }

    /// Disconnects the current tip block, reverting its confirmations and
    /// pruning any unconfirmed mempool transactions that depended on it.
    pub fn disconnect_tip(&mut self) -> Result<BlockRef> {
        let Some(tip) = self.blocks.last().map(|record| record.block) else {
            anyhow::bail!("no applied blocks to disconnect");
        };
        if let Some(target_height) = tip.height.checked_sub(1)
            && self.block_at(target_height).is_some()
        {
            let _ = self.rollback_to(target_height)?;
            return Ok(tip);
        }

        // Only genesis (height 0) was applied with no anchor below it.
        let popped = self.blocks.pop().expect("checked non-empty");
        let rolled_back_txids: BTreeSet<Txid> =
            popped.txs.iter().map(Transaction::compute_txid).collect();
        self.evict_mempool_dependents(&rolled_back_txids);
        self.rebuild_derived()
            .expect("disconnecting a validated block cannot invalidate prior state");
        Ok(popped.block)
    }

    /// Rolls back the active chain to `height`, disconnecting every block above
    /// `height` and returning the disconnected blocks in tip-first order.
    ///
    /// Fails if the tracker has no chain tip, `height` is above the current
    /// tip, or `height` is below the lowest known block/anchor.
    pub fn rollback_to(&mut self, height: u32) -> Result<Vec<BlockRef>> {
        let tip = self.tip().context("cannot roll back an empty chain")?;
        ensure!(
            height <= tip.height,
            "cannot roll back to height {height} above current tip {}",
            tip.height
        );
        ensure!(
            self.block_at(height).is_some(),
            "cannot roll back to height {height} below reorg floor {}",
            self.earliest_height().unwrap_or(0)
        );
        if height == tip.height {
            return Ok(Vec::new());
        }

        let mut disconnected = Vec::new();
        let mut rolled_back_txids = BTreeSet::new();
        while let Some(last) = self.blocks.last() {
            if last.block.height <= height {
                break;
            }
            let popped = self.blocks.pop().expect("checked last");
            for tx in &popped.txs {
                rolled_back_txids.insert(tx.compute_txid());
            }
            disconnected.push(popped.block);
        }

        self.evict_mempool_dependents(&rolled_back_txids);
        self.rebuild_derived()
            .expect("rolling back validated blocks cannot invalidate prior state");
        Ok(disconnected)
    }

    /// Rolls back the active chain to an exact known `(height, hash)` ancestor.
    ///
    /// Fails if `block` is not present in the active chain at `block.height`.
    pub fn rollback_to_block(&mut self, block: BlockRef) -> Result<Vec<BlockRef>> {
        let actual = self.block_at(block.height).with_context(|| {
            format!(
                "block {} at height {} is not in the active chain",
                block.hash, block.height
            )
        })?;
        ensure!(
            actual == block,
            "chain mismatch at height {}: active hash is {}, requested {}",
            block.height,
            actual.hash,
            block.hash
        );
        self.rollback_to(block.height)
    }

    /// Atomically rolls back to `common_ancestor` and applies `blocks`.
    ///
    /// Returns the disconnected blocks (tip-first). If `common_ancestor` is
    /// unknown or any replacement block fails validation, the tracker is left
    /// completely unchanged.
    pub fn reorg<'a>(
        &mut self,
        common_ancestor: BlockRef,
        blocks: impl IntoIterator<Item = (u32, &'a Block)>,
    ) -> Result<Vec<BlockRef>> {
        let mut staged = self.clone();
        let disconnected = staged.rollback_to_block(common_ancestor)?;
        for (height, block) in blocks {
            staged.apply_block(height, block)?;
        }
        *self = staged;
        Ok(disconnected)
    }

    /// Atomically rolls back to `common_ancestor` and applies [`BlockRecord`]s.
    ///
    /// Returns the disconnected blocks (tip-first). If `common_ancestor` is
    /// unknown or any replacement block fails validation, the tracker is left
    /// completely unchanged.
    pub fn reorg_records(
        &mut self,
        common_ancestor: BlockRef,
        blocks: &[BlockRecord],
    ) -> Result<Vec<BlockRef>> {
        let mut staged = self.clone();
        let disconnected = staged.rollback_to_block(common_ancestor)?;
        for record in blocks {
            staged.apply_block_txs(record.block, record.prev_hash, &record.txs)?;
        }
        *self = staged;
        Ok(disconnected)
    }

    /// Observes an unconfirmed mempool transaction if it funds or spends any
    /// registered contract, or if it spends an external input currently used by
    /// a tracked mempool transaction.
    ///
    /// Returns `Ok(true)` if the mempool state changed, or `Ok(false)` if the
    /// transaction is irrelevant, already confirmed, or already recorded
    /// identically. If the transaction conflicts with any existing unconfirmed
    /// transaction (on a contract outpoint or on an external wallet/reserve
    /// input), the conflicting unconfirmed transaction and all of its
    /// transitive unconfirmed descendants are evicted atomically. Unrelated
    /// conflicting transactions evict the invalidated mempool lineage without
    /// themselves being retained. If any validation check fails, the tracker is
    /// left completely unchanged.
    pub fn observe_mempool_tx(&mut self, tx: &Transaction) -> Result<bool> {
        let txid = tx.compute_txid();
        if self.derived.confirmed_txs.contains_key(&txid) {
            return Ok(false);
        }

        if let Some(existing) = self.derived.mempool_txs.get(&txid) {
            if existing == tx {
                return Ok(false);
            }
            let effects = self.validate_mempool_tx(tx, txid, false)?;
            ensure!(
                !effects.is_empty(),
                "mempool transaction {txid} no longer matches any tracked contract"
            );
            if let Some(slot) = self
                .mempool
                .iter_mut()
                .find(|entry| entry.compute_txid() == txid)
            {
                *slot = tx.clone();
            }
            self.derived.mempool_txs.insert(txid, tx.clone());
            return Ok(true);
        }

        let effects = self.validate_mempool_tx(tx, txid, false)?;

        let mut conflicting_txids = BTreeSet::new();
        for txin in &tx.input {
            let outpoint = txin.previous_output;
            if !outpoint.is_null()
                && let Some(&old_txid) = self.derived.mempool_spent_inputs.get(&outpoint)
                && old_txid != txid
            {
                conflicting_txids.insert(old_txid);
            }
        }
        for (cid, _) in &effects.spends {
            if let Some((old_txid, _)) = self.derived.mempool_spend.get(cid)
                && *old_txid != txid
            {
                conflicting_txids.insert(*old_txid);
            }
        }

        if effects.is_empty() && conflicting_txids.is_empty() {
            return Ok(false);
        }

        if effects.is_empty() {
            // Unrelated mempool transaction conflicting with an external input of
            // a tracked mempool transaction: validate its inputs before evicting.
            let mut tx_seen_inputs = BTreeSet::new();
            for txin in &tx.input {
                let outpoint = txin.previous_output;
                if outpoint.is_null() {
                    continue;
                }
                ensure!(
                    tx_seen_inputs.insert(outpoint),
                    "mempool transaction {txid} spends input {outpoint} more than once"
                );
                ensure!(
                    !self.derived.confirmed_spent_inputs.contains_key(&outpoint),
                    "mempool transaction {txid} double-spends input {outpoint} already spent in a confirmed block"
                );
            }
        }

        let evicted = self.mempool_eviction_closure(&conflicting_txids);
        ensure!(
            !tx.input
                .iter()
                .any(|txin| evicted.contains(&txin.previous_output.txid)),
            "mempool transaction {txid} depends on a transaction it conflicts with"
        );

        let mut staged = self.clone();
        if !evicted.is_empty() {
            staged
                .mempool
                .retain(|entry| !evicted.contains(&entry.compute_txid()));
        }
        if !effects.is_empty() {
            staged.mempool.push(tx.clone());
        }
        staged.rebuild_mempool_derived()?;
        *self = staged;
        Ok(true)
    }

    /// Evicts an unconfirmed transaction (and any unconfirmed transactions that
    /// spend its outputs) from the mempool view.
    ///
    /// Returns `true` if `txid` was present in the mempool view.
    pub fn evict_mempool_tx(&mut self, txid: &Txid) -> bool {
        if !self.derived.mempool_txs.contains_key(txid) {
            return false;
        }
        let mut seed = BTreeSet::new();
        seed.insert(*txid);
        self.evict_mempool_set(&seed);
        self.rebuild_mempool_derived()
            .expect("evicting mempool transactions cannot invalidate remaining state");
        true
    }

    /// Observed chain state of a registered contract by [`ContractId`].
    pub fn utxo(&self, contract_id: &ContractId) -> Option<ContractUtxo> {
        let contract = self.contracts.get(contract_id)?;
        Some(self.build_utxo(contract))
    }

    /// Observed chain state of a registered contract by its expected funding [`OutPoint`].
    pub fn utxo_by_outpoint(&self, outpoint: &OutPoint) -> Option<ContractUtxo> {
        let cid = self.outpoint_index.get(outpoint)?;
        self.utxo(cid)
    }

    /// Observed chain state of all registered contracts, ordered by [`ContractId`].
    pub fn utxos(&self) -> Vec<ContractUtxo> {
        self.contracts
            .values()
            .map(|contract| self.build_utxo(contract))
            .collect()
    }

    /// Observed contracts whose funding output is currently funded and unspent.
    pub fn unspent_utxos(&self) -> Vec<ContractUtxo> {
        self.contracts
            .values()
            .map(|contract| self.build_utxo(contract))
            .filter(ContractUtxo::is_unspent)
            .collect()
    }

    /// Aggregate locked collateral balance across all registered contracts.
    ///
    /// Predecessor contracts whose unconfirmed spend also funds a registered
    /// mempool successor are accounted for via that successor rather than
    /// double-counted. Terminal unconfirmed spends (exits or splices to
    /// unregistered successors) are reported in [`Balance::spending`] for
    /// confirmed outputs or [`Balance::unconfirmed_spending`] for unconfirmed
    /// outputs.
    pub fn balance(&self) -> Balance {
        let mut confirmed = 0u64;
        let mut unconfirmed = 0u64;
        let mut spending = 0u64;
        let mut unconfirmed_spending = 0u64;

        let mempool_funding_txids: BTreeSet<Txid> =
            self.derived.mempool_funding.values().copied().collect();

        for contract in self.contracts.values() {
            let value = contract.txout.value.to_sat();
            let cid = &contract.contract_id;
            if self.derived.confirmed_spend.contains_key(cid) {
                continue;
            }
            if let Some(&(spend_txid, _)) = self.derived.mempool_spend.get(cid) {
                if mempool_funding_txids.contains(&spend_txid) {
                    continue;
                }
                if self.derived.confirmed_funding.contains_key(cid) {
                    spending = spending
                        .checked_add(value)
                        .expect("tracked contract values fit within u64");
                } else if self.derived.mempool_funding.contains_key(cid) {
                    unconfirmed_spending = unconfirmed_spending
                        .checked_add(value)
                        .expect("tracked contract values fit within u64");
                }
                continue;
            }
            if self.derived.confirmed_funding.contains_key(cid) {
                confirmed = confirmed
                    .checked_add(value)
                    .expect("tracked contract values fit within u64");
            } else if self.derived.mempool_funding.contains_key(cid) {
                unconfirmed = unconfirmed
                    .checked_add(value)
                    .expect("tracked contract values fit within u64");
            }
        }

        Balance {
            confirmed: Amount::from_sat(confirmed),
            unconfirmed: Amount::from_sat(unconfirmed),
            spending: Amount::from_sat(spending),
            unconfirmed_spending: Amount::from_sat(unconfirmed_spending),
        }
    }

    /// Observed confirmed or mempool transaction by ID, including witnesses.
    pub fn transaction(&self, txid: &Txid) -> Option<&Transaction> {
        self.derived
            .confirmed_txs
            .get(txid)
            .or_else(|| self.derived.mempool_txs.get(txid))
    }

    /// Exports a versioned [`TrackerSnapshot`] suitable for persistence.
    pub fn export(&self) -> TrackerSnapshot {
        TrackerSnapshot {
            version: SNAPSHOT_VERSION,
            anchor: self.anchor,
            checkpoint: self.checkpoint.clone(),
            contracts: self.contracts.values().cloned().collect(),
            blocks: self.blocks.clone(),
            mempool: self.mempool.clone(),
        }
    }

    /// Exports the tracker as versioned JSON bytes.
    pub fn export_json(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&self.export())?)
    }

    /// Validates and reconstructs a tracker from a versioned [`TrackerSnapshot`].
    ///
    /// Supports both current v2 snapshots (with or without a
    /// [`TrackerCheckpoint`]) and legacy v1 snapshots without checkpoints.
    pub fn import(snapshot: TrackerSnapshot) -> Result<Self> {
        match snapshot.version {
            SNAPSHOT_VERSION_V1 => {
                ensure!(
                    snapshot.checkpoint.is_none(),
                    "v1 tracker snapshot cannot contain a checkpoint"
                );
            }
            SNAPSHOT_VERSION => {}
            other => {
                anyhow::bail!(
                    "unsupported tracker snapshot version {other} (supported: {SNAPSHOT_VERSION_V1}, {SNAPSHOT_VERSION})"
                );
            }
        }
        if let Some(cp) = &snapshot.checkpoint {
            ensure!(
                snapshot.anchor == Some(cp.block),
                "checkpointed snapshot anchor must match checkpoint block {} at height {}",
                cp.block.hash,
                cp.block.height
            );
        } else if let Some(first) = snapshot.blocks.first()
            && first.block.height > 0
        {
            ensure!(
                snapshot.anchor.is_some(),
                "non-genesis snapshot starting at height {} requires an anchor block",
                first.block.height
            );
        }

        let mut tracker = match snapshot.anchor {
            Some(anchor) => Self::with_anchor(anchor),
            None => Self::new(),
        };

        for contract in snapshot.contracts {
            contract.validate()?;
            ensure!(
                !tracker.contracts.contains_key(&contract.contract_id),
                "duplicate contract {} in snapshot",
                hex::encode(contract.contract_id)
            );
            ensure!(
                !tracker.outpoint_index.contains_key(&contract.outpoint),
                "duplicate outpoint {} in snapshot",
                contract.outpoint
            );
            tracker.insert_contract_unchecked(contract);
        }

        if let Some(cp) = snapshot.checkpoint {
            let mut seen_block_hashes = BTreeSet::new();
            let mut prev_height: Option<u32> = None;
            for record in &cp.confirmed_blocks {
                ensure!(
                    !record.txs.is_empty(),
                    "checkpointed block at height {} cannot be empty",
                    record.block.height
                );
                ensure!(
                    record.block.height <= cp.block.height,
                    "checkpointed block height {} exceeds checkpoint floor {}",
                    record.block.height,
                    cp.block.height
                );
                if let Some(prev) = prev_height {
                    ensure!(
                        record.block.height > prev,
                        "checkpointed blocks must be in strictly ascending height order (saw {} after {prev})",
                        record.block.height
                    );
                }
                if record.block.height == cp.block.height {
                    ensure!(
                        record.block.hash == cp.block.hash,
                        "checkpointed block hash mismatch at checkpoint height {}",
                        cp.block.height
                    );
                } else {
                    ensure!(
                        record.block.hash != cp.block.hash,
                        "duplicate block hash {} between checkpointed height {} and checkpoint floor {}",
                        record.block.hash,
                        record.block.height,
                        cp.block.height
                    );
                }
                ensure!(
                    seen_block_hashes.insert(record.block.hash),
                    "duplicate block hash {} in checkpoint",
                    record.block.hash
                );
                prev_height = Some(record.block.height);
            }

            let mut next_derived = std::mem::take(&mut tracker.derived);
            for record in &cp.confirmed_blocks {
                tracker.replay_confirmed_block_txs(
                    record.block,
                    &record.txs,
                    &mut next_derived,
                    true,
                )?;
            }
            tracker.derived = next_derived;
            tracker.checkpoint = Some(cp);
        }

        for record in snapshot.blocks {
            tracker.apply_block_txs(record.block, record.prev_hash, &record.txs)?;
        }

        let mut seen_mempool = BTreeSet::new();
        for tx in snapshot.mempool {
            let txid = tx.compute_txid();
            ensure!(
                seen_mempool.insert(txid),
                "duplicate mempool transaction {txid} in snapshot"
            );
            ensure!(
                !tracker.derived.confirmed_txs.contains_key(&txid),
                "snapshot mempool transaction {txid} is already confirmed"
            );
            let effects = tracker.validate_mempool_tx(&tx, txid, true)?;
            ensure!(
                !effects.is_empty(),
                "snapshot contains irrelevant mempool transaction {txid}"
            );
            for (cid, input_index) in effects.spends {
                tracker
                    .derived
                    .mempool_spend
                    .insert(cid, (txid, input_index));
            }
            for cid in effects.funds {
                tracker.derived.mempool_funding.insert(cid, txid);
            }
            for txin in &tx.input {
                if !txin.previous_output.is_null() {
                    tracker
                        .derived
                        .mempool_spent_inputs
                        .insert(txin.previous_output, txid);
                }
            }
            tracker.derived.mempool_txs.insert(txid, tx.clone());
            tracker.mempool.push(tx);
        }

        Ok(tracker)
    }

    /// Parses, validates, and reconstructs a tracker from versioned JSON bytes.
    pub fn import_json(bytes: &[u8]) -> Result<Self> {
        let snapshot: TrackerSnapshot =
            serde_json::from_slice(bytes).context("invalid tracker snapshot JSON")?;
        Self::import(snapshot)
    }

    /// Durably writes a versioned JSON snapshot to `path` via a synced
    /// temporary file, atomic rename, and synced parent directory.
    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = self.export_json()?;
        let parent = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        fs::create_dir_all(parent)?;

        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("tracker");
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce)?;
        let temp = parent.join(format!(
            ".{file_name}.{}.{}.tmp",
            std::process::id(),
            hex::encode(nonce)
        ));

        let write_result = (|| -> Result<()> {
            let mut file = File::create_new(&temp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temp, path)?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        write_result?;
        File::open(parent)?.sync_all()?;
        Ok(())
    }

    /// Loads and validates a versioned tracker snapshot from `path`.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = fs::read(path)
            .with_context(|| format!("failed to read snapshot {}", path.display()))?;
        Self::import_json(&bytes)
    }

    fn earliest_height(&self) -> Option<u32> {
        self.reorg_floor().map(|block| block.height)
    }

    fn has_block_hash(&self, hash: BlockHash) -> bool {
        self.anchor.is_some_and(|a| a.hash == hash)
            || self.checkpoint.as_ref().is_some_and(|cp| {
                cp.block.hash == hash
                    || cp
                        .confirmed_blocks
                        .iter()
                        .any(|record| record.block.hash == hash)
            })
            || self.blocks.iter().any(|record| record.block.hash == hash)
    }

    fn validate_next_block(&self, block: BlockRef, prev_hash: BlockHash) -> Result<()> {
        ensure!(
            block.hash != prev_hash,
            "block {} at height {} cannot reference itself as parent",
            block.hash,
            block.height
        );
        match self.tip() {
            Some(tip) => {
                let expected_height = tip.height.checked_add(1).context("block height overflow")?;
                ensure!(
                    block.height == expected_height,
                    "non-contiguous block height: expected {expected_height}, got {}",
                    block.height
                );
                ensure!(
                    prev_hash == tip.hash,
                    "block parent hash mismatch at height {}: expected {}, got {prev_hash}",
                    block.height,
                    tip.hash
                );
                ensure!(
                    !self.has_block_hash(block.hash),
                    "duplicate block hash {} in active chain",
                    block.hash
                );
            }
            None => {
                if block.height == 0 {
                    ensure!(
                        prev_hash == BlockHash::all_zeros(),
                        "genesis block must have an all-zero parent hash"
                    );
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_confirmed_tx(
        &self,
        tx: &Transaction,
        txid: Txid,
        confirmed_funding: &BTreeMap<ContractId, (Txid, BlockRef)>,
        confirmed_spend: &BTreeMap<ContractId, (Txid, u32, BlockRef)>,
        confirmed_spent_inputs: &BTreeMap<OutPoint, Txid>,
        staged_funding: &BTreeMap<ContractId, Txid>,
        staged_spend: &BTreeMap<ContractId, (Txid, u32)>,
        staged_spent_inputs: &BTreeMap<OutPoint, Txid>,
    ) -> Result<TxEffects> {
        let mut spends = Vec::new();
        let mut tx_spent_ids = BTreeSet::new();

        for (i, txin) in tx.input.iter().enumerate() {
            if let Some(&cid) = self.outpoint_index.get(&txin.previous_output) {
                ensure!(
                    tx_spent_ids.insert(cid),
                    "transaction {txid} double-spends contract {}",
                    hex::encode(cid)
                );
                ensure!(
                    !confirmed_spend.contains_key(&cid) && !staged_spend.contains_key(&cid),
                    "contract {} is already spent in the active chain",
                    hex::encode(cid)
                );
                let input_index = u32::try_from(i).context("input index overflows u32")?;
                spends.push((cid, input_index));
            }
        }

        let mut funds = Vec::new();
        if let Some(cids) = self.txid_index.get(&txid) {
            for &cid in cids {
                let contract = &self.contracts[&cid];
                let vout = usize::try_from(contract.outpoint.vout)
                    .context("contract vout overflows usize")?;
                let actual_out = tx.output.get(vout).with_context(|| {
                    format!("funding transaction {txid} missing expected output {vout}")
                })?;
                ensure!(
                    actual_out == &contract.txout,
                    "funding transaction {txid} output {vout} does not match expected contract output"
                );
                ensure!(
                    !tx_spent_ids.contains(&cid),
                    "transaction {txid} cannot spend its own contract output"
                );
                ensure!(
                    !confirmed_funding.contains_key(&cid) && !staged_funding.contains_key(&cid),
                    "contract {} is already funded in the active chain",
                    hex::encode(cid)
                );
                ensure!(
                    !confirmed_spend.contains_key(&cid) && !staged_spend.contains_key(&cid),
                    "contract {} spent before funding",
                    hex::encode(cid)
                );
                funds.push(cid);
            }
        }

        let effects = TxEffects { spends, funds };
        if !effects.is_empty() {
            let mut tx_seen_inputs = BTreeSet::new();
            for txin in &tx.input {
                let outpoint = txin.previous_output;
                if outpoint.is_null() {
                    continue;
                }
                ensure!(
                    tx_seen_inputs.insert(outpoint),
                    "transaction {txid} spends input {outpoint} more than once"
                );
                ensure!(
                    !confirmed_spent_inputs.contains_key(&outpoint)
                        && !staged_spent_inputs.contains_key(&outpoint),
                    "transaction {txid} double-spends input {outpoint} already spent in the active chain"
                );
            }
        }

        Ok(effects)
    }

    fn validate_mempool_tx(
        &self,
        tx: &Transaction,
        txid: Txid,
        reject_mempool_conflicts: bool,
    ) -> Result<TxEffects> {
        let mut spends = Vec::new();
        let mut tx_spent_ids = BTreeSet::new();

        for (i, txin) in tx.input.iter().enumerate() {
            if let Some(&cid) = self.outpoint_index.get(&txin.previous_output) {
                ensure!(
                    tx_spent_ids.insert(cid),
                    "mempool transaction {txid} double-spends contract {}",
                    hex::encode(cid)
                );
                ensure!(
                    !self.derived.confirmed_spend.contains_key(&cid),
                    "contract {} is already spent in a confirmed block",
                    hex::encode(cid)
                );
                if reject_mempool_conflicts {
                    ensure!(
                        !self.derived.mempool_spend.contains_key(&cid),
                        "conflicting mempool spend for contract {}",
                        hex::encode(cid)
                    );
                }
                let input_index = u32::try_from(i).context("input index overflows u32")?;
                spends.push((cid, input_index));
            }
        }

        let mut funds = Vec::new();
        if let Some(cids) = self.txid_index.get(&txid) {
            for &cid in cids {
                let contract = &self.contracts[&cid];
                let vout = usize::try_from(contract.outpoint.vout)
                    .context("contract vout overflows usize")?;
                let actual_out = tx.output.get(vout).with_context(|| {
                    format!("mempool funding transaction {txid} missing expected output {vout}")
                })?;
                ensure!(
                    actual_out == &contract.txout,
                    "mempool funding transaction {txid} output {vout} does not match expected contract output"
                );
                ensure!(
                    !tx_spent_ids.contains(&cid),
                    "mempool transaction {txid} cannot spend its own contract output"
                );
                ensure!(
                    !self.derived.confirmed_funding.contains_key(&cid),
                    "contract {} is already funded in a confirmed block",
                    hex::encode(cid)
                );
                ensure!(
                    !self.derived.confirmed_spend.contains_key(&cid),
                    "contract {} is already spent in a confirmed block",
                    hex::encode(cid)
                );
                if reject_mempool_conflicts {
                    ensure!(
                        !self.derived.mempool_funding.contains_key(&cid),
                        "duplicate mempool funding for contract {}",
                        hex::encode(cid)
                    );
                }
                funds.push(cid);
            }
        }

        let effects = TxEffects { spends, funds };
        if !effects.is_empty() {
            let mut tx_seen_inputs = BTreeSet::new();
            for txin in &tx.input {
                let outpoint = txin.previous_output;
                if outpoint.is_null() {
                    continue;
                }
                ensure!(
                    tx_seen_inputs.insert(outpoint),
                    "mempool transaction {txid} spends input {outpoint} more than once"
                );
                ensure!(
                    !self.derived.confirmed_spent_inputs.contains_key(&outpoint),
                    "mempool transaction {txid} double-spends input {outpoint} already spent in a confirmed block"
                );
                if reject_mempool_conflicts {
                    ensure!(
                        !self.derived.mempool_spent_inputs.contains_key(&outpoint),
                        "conflicting mempool spend for input {outpoint}"
                    );
                }
            }
        }

        Ok(effects)
    }

    fn reconcile_mempool_after_block(
        &mut self,
        confirmed_in_block: &BTreeSet<Txid>,
        staged_funding: &BTreeMap<ContractId, Txid>,
        staged_spend: &BTreeMap<ContractId, (Txid, u32)>,
        external_mempool_conflicts: &BTreeSet<Txid>,
    ) {
        if self.mempool.is_empty() {
            return;
        }
        self.mempool
            .retain(|tx| !confirmed_in_block.contains(&tx.compute_txid()));

        let mut conflicting = external_mempool_conflicts.clone();
        conflicting.retain(|txid| !confirmed_in_block.contains(txid));
        for tx in &self.mempool {
            let txid = tx.compute_txid();
            for txin in &tx.input {
                if let Some(&cid) = self.outpoint_index.get(&txin.previous_output)
                    && let Some((confirmed_txid, _)) = staged_spend.get(&cid)
                    && *confirmed_txid != txid
                {
                    conflicting.insert(txid);
                }
            }
            if let Some(cids) = self.txid_index.get(&txid) {
                for cid in cids {
                    if staged_funding.contains_key(cid) || staged_spend.contains_key(cid) {
                        conflicting.insert(txid);
                    }
                }
            }
        }
        if !conflicting.is_empty() {
            self.evict_mempool_set(&conflicting);
        }

        self.rebuild_mempool_derived()
            .expect("reconciled mempool must remain consistent with confirmed state");
    }

    fn mempool_eviction_closure(&self, seed: &BTreeSet<Txid>) -> BTreeSet<Txid> {
        let mut evicted = seed.clone();
        if self.mempool.is_empty() || evicted.is_empty() {
            return evicted;
        }
        loop {
            let mut grew = false;
            for tx in &self.mempool {
                let txid = tx.compute_txid();
                if evicted.contains(&txid) {
                    continue;
                }
                if tx
                    .input
                    .iter()
                    .any(|txin| evicted.contains(&txin.previous_output.txid))
                {
                    evicted.insert(txid);
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        evicted
    }

    fn evict_mempool_set(&mut self, seed: &BTreeSet<Txid>) {
        if self.mempool.is_empty() || seed.is_empty() {
            return;
        }
        let evicted = self.mempool_eviction_closure(seed);
        self.mempool
            .retain(|tx| !evicted.contains(&tx.compute_txid()));
    }

    fn evict_mempool_dependents(&mut self, rolled_back_txids: &BTreeSet<Txid>) {
        if self.mempool.is_empty() || rolled_back_txids.is_empty() {
            return;
        }
        let mut dependents = BTreeSet::new();
        for tx in &self.mempool {
            if tx
                .input
                .iter()
                .any(|txin| rolled_back_txids.contains(&txin.previous_output.txid))
            {
                dependents.insert(tx.compute_txid());
            }
        }
        self.evict_mempool_set(&dependents);
    }

    fn replay_confirmed_block_txs(
        &self,
        block: BlockRef,
        txs: &[Transaction],
        derived: &mut DerivedState,
        require_relevant: bool,
    ) -> Result<()> {
        let mut seen_in_block = BTreeSet::new();
        let mut staged_funding = BTreeMap::new();
        let mut staged_spend = BTreeMap::new();
        let mut staged_spent_inputs = BTreeMap::new();

        for tx in txs {
            let txid = tx.compute_txid();
            ensure!(
                seen_in_block.insert(txid),
                "duplicate transaction {txid} in block {}",
                block.height
            );
            ensure!(
                !derived.confirmed_txs.contains_key(&txid),
                "transaction {txid} is already confirmed in the active chain"
            );
            let effects = self.validate_confirmed_tx(
                tx,
                txid,
                &derived.confirmed_funding,
                &derived.confirmed_spend,
                &derived.confirmed_spent_inputs,
                &staged_funding,
                &staged_spend,
                &staged_spent_inputs,
            )?;
            if require_relevant {
                ensure!(
                    !effects.is_empty(),
                    "checkpoint contains irrelevant transaction {txid} at height {}",
                    block.height
                );
            }
            for (cid, input_index) in effects.spends {
                staged_spend.insert(cid, (txid, input_index));
            }
            for cid in effects.funds {
                staged_funding.insert(cid, txid);
            }
            for txin in &tx.input {
                if !txin.previous_output.is_null() {
                    staged_spent_inputs.insert(txin.previous_output, txid);
                }
            }
            derived.confirmed_txs.insert(txid, tx.clone());
        }
        for (cid, txid) in staged_funding {
            derived.confirmed_funding.insert(cid, (txid, block));
        }
        for (cid, (txid, input_index)) in staged_spend {
            derived
                .confirmed_spend
                .insert(cid, (txid, input_index, block));
        }
        derived.confirmed_spent_inputs.extend(staged_spent_inputs);
        Ok(())
    }

    fn rebuild_derived(&mut self) -> Result<()> {
        let mut next = DerivedState::default();
        if let Some(cp) = &self.checkpoint {
            for record in &cp.confirmed_blocks {
                self.replay_confirmed_block_txs(record.block, &record.txs, &mut next, true)?;
            }
        }
        for record in &self.blocks {
            self.replay_confirmed_block_txs(record.block, &record.txs, &mut next, false)?;
        }
        self.derived = next;
        self.rebuild_mempool_derived()
    }

    fn rebuild_mempool_derived(&mut self) -> Result<()> {
        self.derived.mempool_funding.clear();
        self.derived.mempool_spend.clear();
        self.derived.mempool_spent_inputs.clear();
        self.derived.mempool_txs.clear();

        let mempool = self.mempool.clone();
        for tx in mempool {
            let txid = tx.compute_txid();
            let effects = self.validate_mempool_tx(&tx, txid, true)?;
            for (cid, input_index) in effects.spends {
                self.derived.mempool_spend.insert(cid, (txid, input_index));
            }
            for cid in effects.funds {
                self.derived.mempool_funding.insert(cid, txid);
            }
            for txin in &tx.input {
                if !txin.previous_output.is_null() {
                    self.derived
                        .mempool_spent_inputs
                        .insert(txin.previous_output, txid);
                }
            }
            self.derived.mempool_txs.insert(txid, tx);
        }
        Ok(())
    }

    fn confirmations_for(&self, block: BlockRef) -> u32 {
        let tip = self
            .tip()
            .expect("confirmed transaction implies an active chain tip");
        tip.height
            .checked_sub(block.height)
            .and_then(|delta| delta.checked_add(1))
            .expect("confirmed block height cannot exceed tip height")
    }

    fn build_utxo(&self, contract: &TrackedContract) -> ContractUtxo {
        let cid = &contract.contract_id;

        let funding = if let Some(&(txid, block)) = self.derived.confirmed_funding.get(cid) {
            Some(FundingInfo {
                txid,
                status: TxStatus::Confirmed {
                    block,
                    confirmations: self.confirmations_for(block),
                },
            })
        } else {
            self.derived
                .mempool_funding
                .get(cid)
                .map(|&txid| FundingInfo {
                    txid,
                    status: TxStatus::Unconfirmed,
                })
        };

        let spend = if let Some(&(txid, input_index, block)) = self.derived.confirmed_spend.get(cid)
        {
            Some(SpendInfo {
                txid,
                input_index,
                status: TxStatus::Confirmed {
                    block,
                    confirmations: self.confirmations_for(block),
                },
            })
        } else {
            self.derived
                .mempool_spend
                .get(cid)
                .map(|&(txid, input_index)| SpendInfo {
                    txid,
                    input_index,
                    status: TxStatus::Unconfirmed,
                })
        };

        let status = match (funding.map(|f| f.status), spend.map(|s| s.status)) {
            (_, Some(TxStatus::Confirmed { .. })) => ContractStatus::Spent,
            (_, Some(TxStatus::Unconfirmed)) => ContractStatus::Spending,
            (Some(TxStatus::Confirmed { .. }), None) => ContractStatus::Confirmed,
            (Some(TxStatus::Unconfirmed), None) => ContractStatus::Unconfirmed,
            (None, None) => ContractStatus::Unseen,
        };

        ContractUtxo {
            contract_id: contract.contract_id,
            outpoint: contract.outpoint,
            txout: contract.txout.clone(),
            status,
            funding,
            spend,
        }
    }
}

mod tx_vec_hex {
    use bitcoin::{Transaction, consensus::encode};
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

    pub fn serialize<S: Serializer>(txs: &[Transaction], serializer: S) -> Result<S::Ok, S::Error> {
        let hexes: Vec<String> = txs.iter().map(encode::serialize_hex).collect();
        hexes.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Transaction>, D::Error> {
        let hexes = Vec::<String>::deserialize(deserializer)?;
        hexes
            .into_iter()
            .map(|raw| {
                let bytes = hex::decode(&raw).map_err(de::Error::custom)?;
                let tx: Transaction = encode::deserialize(&bytes).map_err(de::Error::custom)?;
                if encode::serialize(&tx) != bytes {
                    return Err(de::Error::custom("non-canonical transaction encoding"));
                }
                Ok(tx)
            })
            .collect()
    }
}
