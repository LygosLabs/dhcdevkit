//! Translate one trusted, complete BDK response into ordered HDK observations.

use crate::{BlockRef, ConfirmationBlockTime, Error, LocalChain, Tracker, TxUpdate, Txid, block};
use hdk::bitcoin::Transaction;
use std::collections::{BTreeMap, BTreeSet};

/// Overlapping checkpoints must agree even when the tip is the same.
pub(super) fn check_history(
    tracker: &Tracker,
    chain: &LocalChain,
    through: u32,
) -> Result<(), Error> {
    let floor = tracker.reorg_floor().ok_or(Error::InconsistentSnapshot)?;
    if chain
        .range(floor.height..=through)
        .any(|cp| tracker.block_at(cp.height()) != Some(block(cp.block_id())))
    {
        return Err(Error::InconsistentSnapshot);
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Position {
    Block(BlockRef),
    Mempool,
    Evicted,
}

// A TxUpdate can encode competing histories. Accept one active scan only.
// In particular a txid cannot identify *which* witness to choose on two forks.
fn positions(
    chain: &LocalChain,
    update: &TxUpdate<ConfirmationBlockTime>,
    start: u64,
) -> Result<BTreeMap<Txid, Position>, Error> {
    let mut positions = BTreeMap::new();
    for (anchor, id) in &update.anchors {
        let b = block(anchor.block_id);
        if chain.get(b.height).is_none_or(|cp| cp.hash() != b.hash)
            || positions.insert(*id, Position::Block(b)).is_some()
        {
            return Err(Error::InvalidPosition(*id));
        }
    }
    for (batch, pos) in [
        (&update.seen_ats, Position::Mempool),
        (&update.evicted_ats, Position::Evicted),
    ] {
        for &(id, timestamp) in batch {
            if timestamp != start {
                return Err(Error::StaleUpdate);
            }
            if positions.insert(id, pos).is_some() {
                return Err(Error::InvalidPosition(id));
            }
        }
    }
    Ok(positions)
}

// A previously seen txid does not supply the witness for a replacement block.
// Only a fresh transaction from this scan can establish its bytes.
fn transactions(
    update: &TxUpdate<ConfirmationBlockTime>,
) -> Result<Vec<(Txid, &Transaction)>, Error> {
    let mut unique = BTreeMap::new();
    let mut ordered = Vec::new();
    for tx in &update.txs {
        let tx = tx.as_ref();
        let id = tx.compute_txid();
        if let Some(old) = unique.insert(id, tx) {
            if old != tx {
                return Err(Error::ConflictingTransaction(id));
            }
        } else {
            ordered.push((id, tx));
        }
    }
    Ok(ordered)
}

pub(super) fn apply(
    tracker: &mut Tracker,
    chain: &LocalChain,
    update: &TxUpdate<ConfirmationBlockTime>,
    start: u64,
) -> Result<(), Error> {
    let tip = tracker.tip().ok_or(Error::InconsistentSnapshot)?;
    let common = chain
        .range(..=tip.height)
        .find_map(|cp| {
            tracker
                .block_at(cp.height())
                .filter(|b| b.hash == cp.hash())
        })
        .ok_or(Error::NoCommonBlock)?;
    check_history(tracker, chain, common.height)?;
    tracker.rollback_to_block(common)?;

    let mut positions = positions(chain, update, start)?;
    let mut funding_ids = BTreeSet::new();
    let mut confirmed = BTreeMap::new();
    for coin in tracker.utxos() {
        let id = coin.outpoint.txid;
        funding_ids.insert(id);
        if let Some(output) = update.txouts.get(&coin.outpoint) {
            if output != &coin.txout {
                return Err(Error::ConflictingTransaction(id));
            }
            if coin.funding.is_none() && !positions.contains_key(&id) {
                return Err(Error::MissingTransaction(id));
            }
        }
        if let Some(b) = coin.funding.and_then(|info| info.status.block()) {
            confirmed.insert(id, b);
        }
        if let Some(spend) = coin.spend
            && let Some(b) = spend.status.block()
        {
            confirmed.insert(spend.txid, b);
        }
    }

    let mut mined: BTreeMap<u32, Vec<Transaction>> = BTreeMap::new();
    let mut pending = Vec::new();
    let mut spent = BTreeSet::new();
    for (id, tx) in transactions(update)? {
        let pos = positions.remove(&id).ok_or(Error::InvalidPosition(id))?;
        if let Some(&prior) = confirmed.get(&id) {
            if !matches!(pos, Position::Block(b) if b == prior) {
                return Err(Error::InvalidPosition(id));
            }
            if tracker.transaction(&id) != Some(tx) {
                return Err(Error::ConflictingTransaction(id));
            }
            continue;
        }

        let funds = funding_ids.contains(&id);
        let mut relevant = funds;
        for input in &tx.input {
            let outpoint = input.previous_output;
            if !outpoint.is_null() && !spent.insert(outpoint) {
                return Err(Error::ConflictingTransaction(id));
            }
            if funds || tracker.contains_outpoint(&outpoint) {
                relevant = true;
                if input.witness.is_empty() {
                    return Err(Error::MissingTransaction(id));
                }
            }
        }
        match pos {
            Position::Block(b) if b.height <= common.height => {
                if relevant {
                    return Err(Error::RescanRequired(id));
                }
            }
            Position::Block(b) => mined.entry(b.height).or_default().push(tx.clone()),
            Position::Mempool => pending.push(tx),
            Position::Evicted => return Err(Error::InvalidPosition(id)),
        }
    }
    for (id, pos) in positions {
        if !matches!(pos, Position::Evicted) {
            return Err(Error::MissingTransaction(id));
        }
        if confirmed.contains_key(&id) {
            return Err(Error::InvalidPosition(id));
        }
        tracker.evict_mempool_tx(&id);
    }

    // BDK iterates from tip to genesis. Never invent blocks across a gap.
    let extension: Vec<_> = chain
        .iter_checkpoints()
        .take_while(|cp| cp.height() > common.height)
        .map(|cp| block(cp.block_id()))
        .collect();
    let mut prev = common;
    for next in extension.into_iter().rev() {
        if next.height != prev.height + 1 {
            return Err(Error::MissingCheckpoint(prev.height + 1));
        }
        let txs = mined.remove(&next.height).unwrap_or_default();
        tracker.apply_block_txs(next, prev.hash, &txs)?;
        prev = next;
    }
    for tx in pending {
        tracker.observe_mempool_tx(tx)?;
    }
    Ok(())
}
