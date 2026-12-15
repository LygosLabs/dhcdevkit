//! One local SQLite database per HDK exchange, for synthetic regtest only.
//! The host owns the private directory, local review, signer and peer identity.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod local;

use anyhow::{Context, Result, ensure};
use hdk::{
    contract::{
        Accept, PartyKeys, Sign,
        delivery::{BackupAck, Role},
        external,
    },
    exchange::{Exchange, Frame, MAX_TRANSCRIPT_SIZE, Update},
    oracle::Digest,
    signing::StatelessRequest,
    wire,
};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::Duration,
};

/// One locally provisioned role and party. Every operation reads the latest commit.
pub struct Store {
    db: Connection,
    role: Role,
    party: PartyKeys,
}

impl Store {
    /// Create a new database in an existing private directory. Does not approve.
    pub fn create(path: &Path, role: Role, party: PartyKeys, offer: &[u8]) -> Result<Self> {
        let exchange = Exchange::observe(role, party, offer)?;
        File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        let mut store = Self::connect(path, role, party)?;
        let tx = store.db.transaction()?;
        tx.execute_batch(
            "CREATE TABLE session (
            id INTEGER PRIMARY KEY CHECK(id=1),
            pins BLOB NOT NULL,
            transcript BLOB NOT NULL,
            signing INTEGER NOT NULL CHECK(signing IN (0,1))
        ) STRICT",
        )?;
        let (bytes, pins) = exchange.snapshot()?;
        tx.execute(
            "INSERT INTO session VALUES(1, ?, ?, 0)",
            params![serde_json::to_vec(&pins)?, bytes],
        )?;
        tx.commit()?;
        File::open(
            path.canonicalize()?
                .parent()
                .context("database needs a parent directory")?,
        )?
        .sync_all()?;
        Ok(store)
    }

    /// Reopen only an existing, verifiable session. Never clears an interrupted batch.
    pub fn open(path: &Path, role: Role, party: PartyKeys) -> Result<Self> {
        let store = Self::connect(path, role, party)?;
        store.load()?;
        Ok(store)
    }

    fn connect(path: &Path, role: Role, party: PartyKeys) -> Result<Self> {
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.pragma_update(None, "synchronous", "EXTRA")?;
        Ok(Self { db, role, party })
    }

    /// Detached verified view for review, retry, stage inspection and funding.
    /// Mutating the returned value cannot update this store.
    pub fn load(&self) -> Result<Exchange> {
        restore(&self.db, self.role, self.party)
    }

    fn begin(&mut self) -> Result<(Transaction<'_>, Exchange)> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exchange = restore(&tx, self.role, self.party)?;
        Ok((tx, exchange))
    }

    /// Persist the independently reviewed ID even though the transcript is unchanged.
    pub fn approve(&mut self, id: Digest) -> Result<()> {
        let (tx, mut peer) = self.begin()?;
        peer.approve(id)?;
        save(tx, &peer)
    }

    /// Record only the other party's evidence. The transport must authenticate it first.
    pub fn post(&mut self, slot: Frame, bytes: &[u8]) -> Result<Update> {
        ensure!(sender(slot)? != self.role, "unexpected sender");
        let (tx, mut peer) = self.begin()?;
        let status = peer.post(slot, bytes)?;
        if status == Update::Recorded {
            save(tx, &peer)?;
        }
        Ok(status)
    }

    /// Issue the lender batch once. A callback error retires the session.
    pub fn accept(
        &mut self,
        issue: impl FnOnce(external::AcceptRequest<'_>) -> Result<Accept>,
    ) -> Result<Update> {
        self.batch(|peer, tx| {
            peer.accept(|request| {
                reserve(tx)?;
                issue(request)
            })
        })
    }

    /// Issue the borrower batch once. A callback error retires the session.
    pub fn sign(
        &mut self,
        issue: impl FnOnce(external::SignRequest<'_>) -> Result<Sign>,
    ) -> Result<Update> {
        self.batch(|peer, tx| {
            peer.sign(|request| {
                reserve(tx)?;
                issue(request)
            })
        })
    }

    fn batch(
        &mut self,
        run: impl FnOnce(&mut Exchange, Transaction<'_>) -> Result<Update>,
    ) -> Result<Update> {
        let (tx, mut peer) = self.begin()?;
        let status = run(&mut peer, tx)?;
        // While reserved, every other writer fails in restore. Only the
        // original callback can reach this commit with its verified reply.
        if status == Update::Recorded {
            save(
                self.db
                    .transaction_with_behavior(TransactionBehavior::Immediate)?,
                &peer,
            )?;
        }
        Ok(status)
    }

    /// Sync a separate full archive without overwriting, then acknowledge its readback.
    /// The directory must be durable, private and dedicated to this session.
    pub fn backup(
        &mut self,
        dir: &Path,
        issue: impl FnOnce(StatelessRequest<'static, BackupAck>) -> Result<BackupAck>,
    ) -> Result<Update> {
        let (tx, mut peer) = self.begin()?;
        let archive = dir.join("archive.hdk");
        if !archive.try_exists()? {
            let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
            tmp.write_all(&peer.frame(Frame::Archive)?)?;
            tmp.as_file().sync_all()?;
            tmp.persist_noclobber(&archive)?;
        }
        let file = File::open(archive)?;
        file.sync_all()?;
        File::open(dir)?.sync_all()?;
        let mut bytes = Vec::new();
        file.take(wire::MAX_FRAME_SIZE as u64 + 1)
            .read_to_end(&mut bytes)?;
        let status = peer.acknowledge(&bytes, issue)?;
        if status == Update::Recorded {
            save(tx, &peer)?;
        }
        Ok(status)
    }
}

fn sender(slot: Frame) -> Result<Role> {
    match slot {
        Frame::Offer | Frame::Sign => Ok(Role::Borrower),
        Frame::Accept => Ok(Role::Lender),
        Frame::BackupAck(role) => Ok(role),
        Frame::Archive => anyhow::bail!("archive has no sender"),
    }
}

fn restore(db: &Connection, role: Role, party: PartyKeys) -> Result<Exchange> {
    let (pins, transcript, signing): (Vec<u8>, Vec<u8>, i64) = db.query_row(
        "SELECT pins, transcript, signing FROM session
         WHERE id=1 AND length(transcript)<=? AND length(pins)<=4096",
        [MAX_TRANSCRIPT_SIZE as i64],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    ensure!(
        signing == 0,
        "exit signing in progress or interrupted; never re-enter signer"
    );
    let pins: hdk::exchange::Pins = serde_json::from_slice(&pins)?;
    ensure!(
        pins.role == role && pins.party == party,
        "wrong local identity"
    );
    Exchange::restore(&transcript, pins)
}

fn reserve(tx: Transaction<'_>) -> Result<()> {
    ensure!(tx.execute("UPDATE session SET signing=1 WHERE id=1 AND signing=0", [])? == 1);
    tx.commit()?;
    Ok(())
}

fn save(tx: Transaction<'_>, peer: &Exchange) -> Result<()> {
    let (bytes, pins) = peer.snapshot()?;
    ensure!(
        tx.execute(
            "UPDATE session SET pins=?, transcript=?, signing=0 WHERE id=1",
            params![serde_json::to_vec(&pins)?, bytes]
        )? == 1
    );
    tx.commit()?;
    Ok(())
}
