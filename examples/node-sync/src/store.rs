//! Atomic SQLite persistence for a BDK descriptor wallet and `hdk-bdk` tracker.

use anyhow::{Context, Result};
use bdk_chain::Merge;
use bdk_wallet::Wallet;
use hdk::bitcoin::Network;
use hdk_bdk::{ChangeSet as ContractChangeSet, ContractUtxoTracker};
use rusqlite::Connection;
use serde::de::DeserializeOwned;
use std::path::Path;

/// Single-file SQLite store committing wallet and contract stages together.
pub struct Store {
    conn: Connection,
}

impl Store {
    /// Open or create a SQLite database at `path` and ensure schema tables exist.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open SQLite store at {}", path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS wallet(state BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS contracts(state BLOB NOT NULL);",
        )?;
        Ok(Self { conn })
    }

    /// Persist any staged changes from both `wallet` and `contracts` in one SQLite transaction.
    ///
    /// If the commit fails, both stages remain untouched so the caller can retry safely.
    pub fn save(
        &mut self,
        wallet: &mut Wallet,
        contracts: &mut ContractUtxoTracker,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        if let Some(wallet_changes) = wallet.staged() {
            tx.execute(
                "INSERT INTO wallet(state) VALUES (?1)",
                [serde_json::to_vec(wallet_changes)?],
            )?;
        }
        if let Some(contract_changes) = contracts.staged() {
            tx.execute(
                "INSERT INTO contracts(state) VALUES (?1)",
                [serde_json::to_vec(contract_changes)?],
            )?;
        }
        tx.commit()?;
        wallet.take_staged();
        contracts.take_staged();
        Ok(())
    }

    /// Reload both the BDK descriptor wallet and the paired `hdk-bdk` tracker from disk.
    ///
    /// Returns `Ok(None)` if the database has no committed state yet.
    pub fn load(&self) -> Result<Option<(Wallet, ContractUtxoTracker)>> {
        let wallet_changes: bdk_wallet::ChangeSet =
            replay(&self.conn, "SELECT state FROM wallet ORDER BY rowid")?;
        if wallet_changes.is_empty() {
            return Ok(None);
        }
        let wallet = Wallet::load()
            .check_network(Network::Regtest)
            .load_wallet_no_persist(wallet_changes)?
            .context("wallet changeset was non-empty but produced no wallet")?;
        let contract_changes: ContractChangeSet =
            replay(&self.conn, "SELECT state FROM contracts ORDER BY rowid")?;
        let contracts = ContractUtxoTracker::from_changeset(wallet.local_chain(), contract_changes)
            .context("failed to restore paired hdk-bdk tracker from store")?;
        Ok(Some((wallet, contracts)))
    }
}

fn replay<C: Default + Merge + DeserializeOwned>(conn: &Connection, query: &str) -> Result<C> {
    let mut merged = C::default();
    let mut stmt = conn.prepare(query)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let bytes: Vec<u8> = row.get(0)?;
        merged.merge(serde_json::from_slice(&bytes)?);
    }
    Ok(merged)
}
