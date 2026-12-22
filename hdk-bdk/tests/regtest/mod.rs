//! The same BDK and SQLite path as the offline tests, using two forks mined on the selected node.
use super::{Scan, load, save, shared_sync, wallet};
use anyhow::{Context, Result};
use bdk_chain::{BlockId, ConfirmationBlockTime, local_chain::LocalChain};
use bdk_wallet::Update;
use hdk::{
    bitcoin::{
        Amount, Block, BlockHash, Transaction, consensus::encode::deserialize_hex, hex::FromHex,
    },
    contract::{
        VerifiedContract,
        spend::{Spend, SpendClassification},
    },
};
use hdk_bdk::ContractUtxoTracker;
use rusqlite::Connection;
use serde::Deserialize;
use std::{env, fs, path::PathBuf};

#[derive(Deserialize)]
struct Pin {
    wire: String,
    approved: String,
}

impl Pin {
    fn restore(&self, tx: &Transaction) -> Result<VerifiedContract> {
        VerifiedContract::restore_pinned(
            &Vec::from_hex(&self.wire)?,
            <[u8; 32]>::from_hex(&self.approved)?,
            hdk::bitcoin::OutPoint::new(tx.compute_txid(), 0),
            &tx.output[0],
        )
    }
}

#[derive(Deserialize)]
struct Anchor {
    height: u32,
    hash: BlockHash,
}

#[derive(Deserialize)]
struct Replay {
    anchor: Anchor,
    archives: [Pin; 2],
    common: [String; 3],
    first: String,
    replacement: [String; 2],
}

// Construct a complete ordered BDK response directly from the supplied raw blocks.
// The disposable node validates consensus and selects the active chain.
fn extend(mut chain: LocalChain, blocks: &[String]) -> Result<(LocalChain, Scan)> {
    let mut scan = Scan::default();
    for raw in blocks {
        let block: Block = deserialize_hex(raw)?;
        assert_eq!(block.header.prev_blockhash, chain.tip().hash());
        assert!(block.check_merkle_root() && block.check_witness_commitment());
        let block_id = BlockId {
            height: chain.tip().height() + 1,
            hash: block.block_hash(),
        };
        let _ = chain.insert_block(block_id)?;
        for tx in block.txdata.into_iter().filter(|tx| !tx.is_coinbase()) {
            scan.anchors.insert((
                ConfirmationBlockTime {
                    block_id,
                    confirmation_time: block.header.time.into(),
                },
                tx.compute_txid(),
            ));
            scan.txs.push(tx.into());
        }
    }
    Ok((chain, scan))
}

#[test]
#[ignore = "tools/regtest.sh supplies the two fresh regtest forks"]
fn mined_splice_and_reorg() -> Result<()> {
    let dir = PathBuf::from(env::var_os("HDK_NODE_EXPORT").context("use tools/regtest.sh")?);
    let target = env::var("HDK_TARGET")
        .unwrap_or_else(|_| "hashstone".into())
        .parse::<hdk::p2mr::Target>()?;
    let profiles: &[&str] = match target {
        hdk::p2mr::Target::Hashstone => &["hashcover"],
        hdk::p2mr::Target::Shrincsnet => &["typed", "hashcover"],
    };
    for name in profiles {
        let data: Replay = serde_json::from_slice(&fs::read(dir.join(format!("{name}.json")))?)?;
        let mut wallet = wallet()?;
        let mut anchor = wallet.local_chain().clone();
        let _ = anchor.insert_block(BlockId {
            height: data.anchor.height,
            hash: data.anchor.hash,
        })?;
        wallet.apply_update(Update {
            chain: Some(anchor.tip()),
            ..Default::default()
        })?;
        let (common, scan) = extend(anchor, &data.common)?;
        assert_eq!(scan.txs.len(), 2);
        let old = data.archives[0].restore(&scan.txs[0])?.for_target(target)?;
        let next = data.archives[1].restore(&scan.txs[1])?.for_target(target)?;
        old.verify_signed_funding(&scan.txs[0], &[])?;
        next.verify_signed_funding(&scan.txs[1], &[&old])?;
        let mut contracts = ContractUtxoTracker::new(wallet.local_chain());
        contracts.register(&old)?;
        contracts.register(&next)?;
        shared_sync(&mut wallet, &mut contracts, &common, scan, 1)?;
        assert_eq!(
            contracts.tracker().balance().total(),
            Amount::from_sat(12_000_000)
        );
        let observed = contracts
            .tracker()
            .observed_spend(&old, Some(&next))?
            .unwrap();
        assert_eq!(
            observed.classification.canonical(),
            Some(&Spend::Splice {
                successor: next.id(),
                input: 1
            })
        );
        contracts.checkpoint_keeping(0)?;

        let (first, scan) = extend(common.clone(), &[data.first])?;
        let original = scan.txs[0].clone();
        shared_sync(&mut wallet, &mut contracts, &first, scan, 2)?;
        let mut db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE wallet(state BLOB); CREATE TABLE contracts(state BLOB);")?;
        save(&mut db, &mut wallet, &mut contracts)?;
        drop((wallet, contracts));
        let (mut wallet, mut contracts) = load(&db)?;
        let observed = contracts.tracker().observed_spend(&next, None)?.unwrap();
        assert_eq!(observed.transaction, original.as_ref());
        assert_eq!(observed.info.status.confirmations(), 1);
        let SpendClassification::Noncanonical {
            spend,
            partial_oracles,
        } = observed.classification
        else {
            anyhow::bail!("expected one incomplete oracle row");
        };
        assert_eq!(partial_oracles, [1]);
        assert!(
            matches!(&spend, Spend::Numeric{first: 20000, last: 20031, oracles, ..} if oracles == &[0, 2])
        );

        let (fork, scan) = extend(common, &data.replacement)?;
        let replacement = scan.txs[0].clone();
        assert_eq!(replacement.compute_txid(), original.compute_txid());
        assert_ne!(replacement.compute_wtxid(), original.compute_wtxid());
        shared_sync(&mut wallet, &mut contracts, &fork, scan, 3)?;
        save(&mut db, &mut wallet, &mut contracts)?;
        drop((wallet, contracts));
        let (wallet, contracts) = load(&db)?;
        assert_eq!(wallet.latest_checkpoint().block_id(), fork.tip().block_id());
        let updated = contracts.tracker().observed_spend(&next, None)?.unwrap();
        assert_eq!(updated.classification.canonical(), Some(&spend));
        assert_eq!(updated.transaction, replacement.as_ref());
        assert_eq!(updated.wtxid, replacement.compute_wtxid());
        assert_eq!(updated.info.status.confirmations(), 2);
        assert_eq!(contracts.tracker().balance().total(), Amount::ZERO);
        println!("{name} witnessed splice and reorg matched after both SQLite reloads");
    }
    Ok(())
}
