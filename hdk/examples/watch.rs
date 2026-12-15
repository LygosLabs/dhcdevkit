//! A restarting, read-only contract observer using a caller-supplied node view.
//! Each request on stdin carries independent approved IDs and paths to public
//! archives. Only the derived tracker snapshot is written to the local path.
//! Run with tools/regtest.sh --branches on an isolated test node.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use hdk::{
    bitcoin::{
        Block, Transaction, Wtxid,
        consensus::encode::{deserialize_hex, serialize_hex},
    },
    contract::{
        self, VerifiedContract,
        tracker::{BlockRef, ContractUtxoTracker},
    },
    oracle::Digest,
    wire,
};
use serde::Deserialize;
use serde_json::json;
use std::{fs, io, path::PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Contract {
    archive: PathBuf,
    #[serde(with = "hex::serde")]
    approved: Digest,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum Update {
    Start {
        anchor: BlockRef,
    },
    Pending {
        tx: String,
    },
    Connect {
        height: u32,
        block: String,
    },
    Checkpoint {
        height: u32,
    },
    Reorg {
        ancestor: BlockRef,
        blocks: Vec<String>,
    },
    /// Read the exact spender for one loan only if its witness still matches.
    Recover {
        #[serde(with = "hex::serde")]
        approved: Digest,
        wtxid: Wtxid,
    },
    Read,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    contracts: Vec<Contract>,
    update: Update,
}

fn main() -> Result<()> {
    let path = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .context("expected a snapshot path")?,
    );
    let request: Request = serde_json::from_reader(io::stdin().lock())?;
    let mut tracker = match request.update {
        Update::Start { anchor } => {
            ensure!(!path.try_exists()?, "snapshot already exists");
            ContractUtxoTracker::with_anchor(anchor)
        }
        _ => ContractUtxoTracker::load(&path)?,
    };
    let mut loans: Vec<VerifiedContract> = Vec::new();
    for entry in request.contracts {
        let archive = wire::decode(&fs::read(entry.archive)?, entry.approved)?;
        let ready = contract::verify_signed_contract(archive, entry.approved)?;
        tracker.register(&ready)?;
        loans.push(ready);
    }
    ensure!(
        !loans.is_empty() && tracker.len() == loans.len(),
        "incomplete loan set"
    );

    match &request.update {
        Update::Start { .. } | Update::Read => {}
        Update::Recover { approved, wtxid } => {
            let loan = loans
                .iter()
                .find(|loan| loan.id() == *approved)
                .context("unknown loan")?;
            let observed = tracker
                .observed_spend(loan, None)?
                .context("no current spend for this loan")?;
            ensure!(observed.wtxid == *wtxid, "spending witness changed");
            let response = json!({
                "tip":tracker.tip(), "info":observed.info, "wtxid":observed.wtxid,
                "tx":serialize_hex(observed.transaction),
            });
            println!("{response}");
            return Ok(());
        }
        Update::Pending { tx } => {
            let tx: Transaction = deserialize_hex(tx)?;
            tracker.observe_mempool_tx(&tx)?;
        }
        Update::Connect { height, block } => {
            tracker.apply_block(*height, &deserialize_hex(block)?)?
        }
        Update::Checkpoint { height } => {
            tracker.checkpoint_at(*height)?;
        }
        Update::Reorg { ancestor, blocks } => {
            let blocks: Vec<(u32, Block)> = blocks
                .iter()
                .enumerate()
                .map(|(i, raw)| {
                    let height = ancestor
                        .height
                        .checked_add(u32::try_from(i + 1)?)
                        .context("height overflow")?;
                    Ok((height, deserialize_hex(raw)?))
                })
                .collect::<Result<_>>()?;
            tracker.reorg(
                *ancestor,
                blocks.iter().map(|(height, block)| (*height, block)),
            )?;
        }
    }
    let mut entries = serde_json::Map::new();
    let mut unverified_successor = false;
    for loan in &loans {
        let state = tracker.utxo(&loan.id()).context("missing registration")?;
        let next = loans
            .iter()
            .find(|n| Some(n.outpoint().txid) == state.spent_by());
        let observation = tracker.observed_spend(loan, next)?;
        let spend = observation
            .as_ref()
            .and_then(|o| o.classification.canonical());
        unverified_successor |= next.is_some() && spend.is_none();
        let row = json!({
            "status":state.status, "confirmations":state.funding_confirmations(),
            "spend":spend, "observation":observation,
        });
        ensure!(
            entries.insert(hex::encode(loan.id()), row).is_none(),
            "duplicate loan"
        );
    }
    let successors = loans[1..].iter().collect::<Vec<_>>();
    // Never follow an unverified splice. Keep the evidence for inspection
    // while withholding both event projections until the path is verified.
    let position = if unverified_successor {
        None
    } else {
        Some(tracker.loan_position(&loans[0], &successors)?)
    };
    let response = json!({
        "position":position,
        "tip":tracker.tip(), "floor":tracker.reorg_floor(),
        "balance_sats":tracker.balance().total().to_sat(),
        "contracts":entries, "retained":tracker.retained_blocks(),
    });
    if !matches!(request.update, Update::Read) {
        tracker.save(&path)?;
    }
    println!("{response}");
    Ok(())
}
