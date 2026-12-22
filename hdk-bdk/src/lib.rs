#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use bdk_chain::{
    BlockId, ConfirmationBlockTime, Merge, TxUpdate, local_chain::LocalChain,
    spk_client::SyncRequestBuilder,
};
use hdk::{
    bitcoin::{OutPoint, ScriptBuf, Txid},
    contract::{
        VerifiedContract,
        tracker::{BlockRef, ContractUtxoTracker as Tracker, TrackerSnapshot},
    },
    ladder::VerifiedLadder,
};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

pub mod ladder;
mod sync;

/// A failed import, registration, chain update or checkpoint. A rejected
/// update leaves the old tracker and any staged changes intact.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The HDK tracker rejected the operation.
    #[error(transparent)]
    Hdk(#[from] anyhow::Error),
    /// The stored state must be paired with the wallet at the same tip.
    #[error("missing contract snapshot or wallet and tracker checkpoints disagree")]
    InconsistentSnapshot,
    /// No shared checkpoint at or above the reorg floor.
    #[error("no retained common block, rescan from an earlier checkpoint")]
    NoCommonBlock,
    /// A checkpoint is missing from the replacement or extension.
    #[error("missing BDK checkpoint at height {0}")]
    MissingCheckpoint(u32),
    /// An old scan arrived, or timestamps span multiple scans.
    #[error("expected one fresh, strictly increasing sync start time")]
    StaleUpdate,
    /// A relevant position is absent or contradictory.
    #[error("missing or conflicting chain or mempool position for {0}")]
    InvalidPosition(Txid),
    /// The source lacked the full transaction or a required witness.
    #[error("missing transaction or contract witness for {0}")]
    MissingTransaction(Txid),
    /// A sync response or retained block contains contradictory bytes.
    #[error("conflicting transaction evidence for {0}")]
    ConflictingTransaction(Txid),
    /// Newly discovered historical transactions require a scan starting earlier.
    #[error("rescan from before the historical confirmation of {0}")]
    RescanRequired(Txid),
}

/// A replacement snapshot. Merge in durable commit order. This preserves
/// rollbacks and same-txid witness changes that a union of transactions loses.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ChangeSet(Option<State>);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    snapshot: TrackerSnapshot,
    last_sync: Option<u64>,
}

impl Merge for ChangeSet {
    fn merge(&mut self, other: Self) {
        if !other.is_empty() {
            *self = other;
        }
    }

    fn is_empty(&self) -> bool {
        self.0.is_none()
    }
}

/// A BDK companion with a single HDK chain view. Keep the corresponding
/// wallet and tracker changes in one durable transaction.
pub struct ContractUtxoTracker {
    inner: Tracker,
    last_sync: Option<u64>,
    // Export only if the host actually requests a snapshot.
    stage: Option<OnceLock<ChangeSet>>,
}

fn block(id: BlockId) -> BlockRef {
    BlockRef::new(id.height, id.hash)
}

impl ContractUtxoTracker {
    /// Start scanning *after* the wallet's current tip. Choose a checkpoint
    /// strictly earlier than every funding transaction you need to discover.
    pub fn new(chain: &LocalChain) -> Self {
        Self {
            inner: Tracker::with_anchor(block(chain.tip().block_id())),
            last_sync: None,
            stage: Some(OnceLock::new()),
        }
    }

    /// Reload the last durable state against the wallet restored from the same
    /// commit. Apply subsequent chain updates only after restoring both.
    pub fn from_changeset(chain: &LocalChain, changes: ChangeSet) -> Result<Self, Error> {
        let state = changes.0.ok_or(Error::InconsistentSnapshot)?;
        let inner = Tracker::import(state.snapshot)?;
        if inner.anchor().is_none() || inner.tip() != Some(block(chain.tip().block_id())) {
            return Err(Error::InconsistentSnapshot);
        }
        sync::check_history(&inner, chain, chain.tip().height())?;
        Ok(Self {
            inner,
            last_sync: state.last_sync,
            stage: None,
        })
    }

    /// Read balances, UTXOs, witnessed transactions and observed spends using HDK.
    pub fn tracker(&self) -> &Tracker {
        &self.inner
    }

    /// Start time of the latest applied BDK request, including empty scans.
    pub fn last_sync(&self) -> Option<u64> {
        self.last_sync
    }

    /// Register the verified funding output. Repeating a registration is harmless.
    /// A newly watched contract whose funding predates the scan needs a rescan.
    pub fn register(&mut self, contract: &VerifiedContract) -> Result<bool, Error> {
        let added = self.inner.register(contract)?;
        if added {
            self.stage = Some(OnceLock::new());
        }
        Ok(added)
    }

    /// Include every possible lot and successor in the next scan and snapshot.
    pub fn register_ladder(&mut self, ladder: &VerifiedLadder) -> Result<bool, Error> {
        let added = self.inner.register_ladder(ladder)?;
        if added {
            self.stage = Some(OnceLock::new());
        }
        Ok(added)
    }

    /// Resolve a registered ladder against the latest scan. Requires the verified
    /// plan again after restart. Incomplete ancestry or an unrecognized witness
    /// is an error even when the transaction ID matches a known template.
    pub fn ladder(&self, ladder: &VerifiedLadder) -> Result<ladder::View, Error> {
        Ok(ladder::View::read(&self.inner, ladder)?)
    }

    /// Compact HDK history while preserving spend witnesses and the indicated
    /// number of disconnectable tip blocks. A deeper reorg needs a rescan.
    pub fn checkpoint_keeping(&mut self, depth: u32) -> Result<usize, Error> {
        let removed = self.inner.checkpoint_keeping(depth)?;
        if removed > 0 {
            self.stage = Some(OnceLock::new());
        }
        Ok(removed)
    }

    /// Watched collateral scripts, including contracts not yet funded.
    pub fn sync_spks(&self) -> Vec<ScriptBuf> {
        self.inner.sync_spks()
    }

    /// Deterministic outpoints for all registered contracts.
    pub fn sync_outpoints(&self) -> Vec<OutPoint> {
        self.inner.sync_outpoints()
    }

    /// Only observed funding transactions and spends belong in the expected
    /// history. A never-seen funding transaction cannot be evicted.
    pub fn expected_spk_txids(&self) -> Vec<(ScriptBuf, Txid)> {
        let mut expected = Vec::new();
        for coin in self.inner.utxos() {
            if let Some(funding) = coin.funding {
                expected.push((coin.txout.script_pubkey.clone(), funding.txid));
            }
            if let Some(spend) = coin.spend {
                expected.push((coin.txout.script_pubkey, spend.txid));
            }
        }
        expected
    }

    /// Extend the wallet's existing BDK request without replacing its tip or scope.
    pub fn add_to_sync(&self, builder: SyncRequestBuilder) -> SyncRequestBuilder {
        builder
            .spks(self.sync_spks())
            .outpoints(self.sync_outpoints())
            .expected_spk_txids(self.expected_spk_txids())
    }

    /// Apply one complete BDK scan against the wallet's **new** local chain.
    ///
    /// Supply every checkpoint from the common ancestor to the new tip.
    /// Include all relevant transactions and external conflicts in the new
    /// blocks, exact inclusion anchors and fresh witnessed bytes in block
    /// order. Supply mempool parents before children, and explicit evictions.
    /// Use one monotonically increasing request start time for all mempool
    /// observations. Pass the raw scan, before any txid-based graph merge.
    ///
    /// Completeness, header linkage, correct inclusion and consensus validity
    /// are properties of the trusted source. An entirely omitted transaction
    /// cannot be detected. Unrelated wallet transactions need no prefiltering.
    pub fn apply_update(
        &mut self,
        chain: &LocalChain,
        update: &TxUpdate<ConfirmationBlockTime>,
        start_time: u64,
    ) -> Result<(), Error> {
        if self
            .last_sync
            .is_some_and(|previous| start_time <= previous)
        {
            return Err(Error::StaleUpdate);
        }
        let mut next = self.inner.clone();
        sync::apply(&mut next, chain, update, start_time)?;
        self.inner = next;
        self.last_sync = Some(start_time);
        self.stage = Some(OnceLock::new());
        Ok(())
    }

    fn snapshot(&self) -> ChangeSet {
        ChangeSet(Some(State {
            snapshot: self.inner.export(),
            last_sync: self.last_sync,
        }))
    }

    /// Include these changes alongside the wallet's staged changes in one
    /// database transaction. On failure keep both stages and retry.
    pub fn staged(&self) -> Option<&ChangeSet> {
        self.stage
            .as_ref()
            .map(|stage| stage.get_or_init(|| self.snapshot()))
    }

    /// Clear the stage only after the wallet and tracker commit succeeded.
    pub fn take_staged(&mut self) -> Option<ChangeSet> {
        self.stage
            .take()
            .map(|stage| stage.into_inner().unwrap_or_else(|| self.snapshot()))
    }
}
