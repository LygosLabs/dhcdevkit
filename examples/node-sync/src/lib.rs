//! Reusable live regtest RPC sync glue for a BDK descriptor wallet and `hdk-bdk`.
#![forbid(unsafe_code)]

pub mod rpc_sync;
pub mod store;

pub use rpc_sync::{RpcConfig, RpcSync, ScanBundle};
pub use store::Store;

use anyhow::{Result, ensure};
use bdk_wallet::{Update, Wallet};
use hdk_bdk::ContractUtxoTracker;

/// Atomically validate and apply one [`ScanBundle`] to both `contracts` and `wallet`.
///
/// Validates the candidate chain and `hdk-bdk` evidence **before** mutating `wallet`, so any
/// rejected update (missing checkpoint, stripped witness, conflicting transaction, stale timestamp,
/// or rollback below reorg floor) leaves both live objects and their staged changesets untouched.
pub fn shared_sync(
    wallet: &mut Wallet,
    contracts: &mut ContractUtxoTracker,
    scan: ScanBundle,
) -> Result<()> {
    let mut candidate = wallet.local_chain().clone();
    let _ = candidate.apply_update(scan.tip.clone())?;
    contracts.apply_update(&candidate, &scan.tx_update, scan.start_time)?;
    wallet.apply_update(Update {
        chain: Some(scan.tip),
        tx_update: scan.tx_update,
        ..Default::default()
    })?;
    ensure!(
        wallet.local_chain() == &candidate,
        "wallet and hdk-bdk local chains diverged after update"
    );
    Ok(())
}
