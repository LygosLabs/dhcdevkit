//! Offline integration tests for checkpointing, bounded history, reorg floors,
//! and v1 snapshot recovery in `hdk::contract::tracker`.

use anyhow::Result;
use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxMerkleNode, TxOut, Txid, Witness, absolute,
    block::{Header, Version as BlockVersion},
    hashes::Hash,
    transaction,
};
use hdk::{
    contract::{
        self, Archive, PartyKeys, Reserve, Terms, Timeout, VerifiedContract,
        spend::Spend,
        tracker::{
            Balance, BlockRecord, BlockRef, CheckpointedBlock, ContractId, ContractStatus,
            ContractUtxoTracker, SNAPSHOT_VERSION, SNAPSHOT_VERSION_V1, TxStatus,
        },
    },
    oracle::{self, Digest},
    p2mr::{self, Profile},
    signing::{ExitSigner, Mode, StatelessKey},
};
use std::{collections::BTreeMap, fs, path::PathBuf};

struct BuiltContract {
    ready: VerifiedContract,
    id: ContractId,
    borrower_joint: StatelessKey,
    lender_joint: StatelessKey,
    oracle_key: Digest,
    event_id: Digest,
}

impl BuiltContract {
    fn settle(&self, label: &str) -> Result<Transaction> {
        let opening = oracle::opening(&self.oracle_key, &self.event_id, label);
        Ok(self.ready.settle(label, opening)?)
    }

    fn rollover_to(&self, next: &Self) -> Result<Transaction> {
        let b = self
            .ready
            .approve_rollover(&next.ready, &self.borrower_joint)?;
        let l = self
            .ready
            .approve_rollover(&next.ready, &self.lender_joint)?;
        self.ready.rollover(&next.ready, &b, &l)
    }
}

fn build_contract(
    profile: Profile,
    source: OutPoint,
    locked_sats: u64,
    reserve: Option<Reserve>,
    timeout_height: Option<u32>,
    tag: u8,
) -> Result<BuiltContract> {
    let oracle_signer = StatelessKey::fresh()?;
    let oracle_key = [tag.wrapping_add(17); 32];
    let event_id = [tag.wrapping_add(91); 32];
    let payout_spk = || -> Result<ScriptBuf> {
        p2mr::payout(
            profile,
            StatelessKey::fresh()?.public_key(),
            StatelessKey::fresh()?.public_key(),
        )
    };
    let exit_fee_sats = 1_000;
    let net = locked_sats - exit_fee_sats;
    let repay_out = TxOut {
        value: Amount::from_sat(net),
        script_pubkey: payout_spk()?,
    };
    let liq_main = TxOut {
        value: Amount::from_sat(net * 85 / 100),
        script_pubkey: payout_spk()?,
    };
    let liq_change = TxOut {
        value: Amount::from_sat(net - liq_main.value.to_sat()),
        script_pubkey: repay_out.script_pubkey.clone(),
    };
    let mut outcomes = BTreeMap::new();
    outcomes.insert("repay".into(), vec![repay_out.clone()]);
    outcomes.insert("liquidate".into(), vec![liq_main, liq_change]);

    let timeout = timeout_height.map(|height| Timeout {
        height,
        outputs: vec![repay_out],
    });
    let terms = Terms {
        profile,
        event_id,
        oracle: oracle_signer.public_key(),
        source,
        reserve,
        locked_sats,
        exit_fee_sats,
        outcomes,
        timeout,
    };
    let announcement = oracle::announce(
        &oracle_key,
        &oracle_signer,
        &event_id,
        terms.outcomes.keys(),
    )?;
    let exits = terms.exit_count();
    let borrower_exits = ExitSigner::fresh(Mode::Stateful, exits)?;
    let lender_exits = ExitSigner::fresh(Mode::Stateful, exits)?;
    let borrower_joint = StatelessKey::fresh()?;
    let lender_joint = StatelessKey::fresh()?;

    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower_exits, &borrower_joint),
        lender: PartyKeys::new(&lender_exits, &lender_joint),
        announcement,
        policy: None,
    })?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender_exits)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower_exits)?;
    let ready = contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        id,
    )?;

    Ok(BuiltContract {
        ready,
        id,
        borrower_joint,
        lender_joint,
        oracle_key,
        event_id,
    })
}

fn attach_wallet_witnesses(tx: &Transaction) -> Transaction {
    let mut signed = tx.clone();
    for (idx, input) in signed.input.iter_mut().enumerate() {
        if input.witness.is_empty() {
            let mut witness = Witness::new();
            witness.push([0x30, idx as u8, 0xaa, 0xbb]);
            input.witness = witness;
        }
    }
    assert_eq!(signed.compute_txid(), tx.compute_txid());
    signed
}

fn make_coinbase(height: u32, branch: u32) -> Transaction {
    let mut script_bytes = Vec::new();
    script_bytes.extend_from_slice(&height.to_le_bytes());
    script_bytes.extend_from_slice(&branch.to_le_bytes());
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(script_bytes),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50_000_000),
            script_pubkey: ScriptBuf::new_op_return([]),
        }],
    }
}

fn make_block(
    height: u32,
    prev_blockhash: BlockHash,
    branch: u32,
    mut txs: Vec<Transaction>,
) -> Block {
    let mut txdata = Vec::with_capacity(txs.len() + 1);
    txdata.push(make_coinbase(height, branch));
    txdata.append(&mut txs);
    let mut block = Block {
        header: Header {
            version: BlockVersion::TWO,
            prev_blockhash,
            merkle_root: TxMerkleNode::all_zeros(),
            time: 1_700_000_000 + height * 600 + branch,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: branch,
        },
        txdata,
    };
    block.header.merkle_root = block
        .compute_merkle_root()
        .expect("block always has a coinbase tx");
    block
}

fn block_ref(height: u32, block: &Block) -> BlockRef {
    BlockRef::new(height, block.block_hash())
}

fn temp_snapshot_path(label: &str) -> Result<(PathBuf, PathBuf)> {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce)?;
    let dir = std::env::temp_dir().join(format!(
        "hdk-tracker-cp-{label}-{}-{}",
        std::process::id(),
        hex::encode(nonce)
    ));
    let file = dir.join("tracker.json");
    Ok((dir, file))
}

#[test]
fn checkpoint_bounds_history_and_preserves_positions_confirmations_lookups_and_reorg_floor()
-> Result<()> {
    let coin_a = OutPoint::new(Txid::from_byte_array([0x11; 32]), 0);
    let coin_reserve = OutPoint::new(Txid::from_byte_array([0x12; 32]), 0);
    let coin_timeout = OutPoint::new(Txid::from_byte_array([0x13; 32]), 0);
    let coin_joint_1 = OutPoint::new(Txid::from_byte_array([0x14; 32]), 0);
    let coin_joint_2 = OutPoint::new(Txid::from_byte_array([0x15; 32]), 0);
    let coin_above_floor = OutPoint::new(Txid::from_byte_array([0x16; 32]), 0);

    let a = build_contract(Profile::Typed, coin_a, 100_000, None, None, 1)?;
    let b = build_contract(Profile::Typed, a.ready.outpoint(), 99_000, None, None, 2)?;
    let reserve_spk = p2mr::payout(
        Profile::Typed,
        StatelessKey::fresh()?.public_key(),
        StatelessKey::fresh()?.public_key(),
    )?;
    let c = build_contract(
        Profile::Typed,
        b.ready.outpoint(),
        119_000,
        Some(Reserve {
            outpoint: coin_reserve,
            output: TxOut {
                value: Amount::from_sat(21_000),
                script_pubkey: reserve_spk,
            },
        }),
        None,
        3,
    )?;
    let d_timeout = build_contract(
        Profile::HashCover,
        coin_timeout,
        200_000,
        None,
        Some(105),
        4,
    )?;
    let j1 = build_contract(Profile::Typed, coin_joint_1, 70_000, None, None, 5)?;
    let j2 = build_contract(Profile::HashCover, coin_joint_2, 80_000, None, None, 6)?;
    let late = build_contract(Profile::Typed, coin_above_floor, 150_000, None, None, 7)?;

    let fund_a = attach_wallet_witnesses(a.ready.funding());
    let roll_ab = a.rollover_to(&b)?;
    let roll_bc = attach_wallet_witnesses(&b.rollover_to(&c)?);
    let exit_c = c.settle("repay")?;
    let fund_d = attach_wallet_witnesses(d_timeout.ready.funding());
    let timeout_d = d_timeout.ready.timeout()?;
    let fund_j1 = attach_wallet_witnesses(j1.ready.funding());
    let fund_j2 = attach_wallet_witnesses(j2.ready.funding());
    let joint_close = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([0xee; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
            TxIn {
                previous_output: j1.ready.outpoint(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
            TxIn {
                previous_output: j2.ready.outpoint(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
        ],
        output: vec![TxOut {
            value: Amount::from_sat(148_000),
            script_pubkey: ScriptBuf::new_op_return([1]),
        }],
    };
    let fund_late = attach_wallet_witnesses(late.ready.funding());
    let exit_late = late.settle("liquidate")?;

    let anchor = BlockRef::new(99, BlockHash::from_byte_array([0x99; 32]));
    let mut tracker = ContractUtxoTracker::with_anchor(anchor);
    // Register everything EXCEPT `b` initially to also prove late registration through a checkpoint.
    tracker.register(&a.ready)?;
    tracker.register(&c.ready)?;
    tracker.register(&d_timeout.ready)?;
    tracker.register(&j1.ready)?;
    tracker.register(&j2.ready)?;
    tracker.register(&late.ready)?;

    // Build a 36-block chain (heights 100..=135) mostly empty except for contract events.
    let mut blocks = Vec::new();
    let mut prev = anchor.hash;
    for height in 100..=135u32 {
        let txs = match height {
            100 => vec![fund_a.clone(), fund_d.clone()],
            101 => vec![roll_ab.clone()],
            102 => vec![roll_bc.clone()],
            105 => vec![timeout_d.clone(), fund_j1.clone(), fund_j2.clone()],
            107 => vec![joint_close.clone()],
            132 => vec![fund_late.clone()],
            _ => vec![],
        };
        let block = make_block(height, prev, 0, txs);
        prev = block.block_hash();
        tracker.apply_block(height, &block)?;
        blocks.push((height, block));
    }
    let ref_at = |h: u32| -> BlockRef {
        let (bh, blk) = &blocks[(h - 100) as usize];
        block_ref(*bh, blk)
    };

    // Mempool has an unconfirmed exit of checkpointed C and an unconfirmed exit of post-floor `late`.
    assert!(tracker.observe_mempool_tx(&exit_c)?);
    assert!(tracker.observe_mempool_tx(&exit_late)?);

    let full_json_len = tracker.export_json()?.len();
    let utxos_before = tracker.utxos();
    let balance_before = tracker.balance();
    let mempool_before = tracker.mempool_txids();
    assert_eq!(tracker.retained_blocks(), 36);
    assert_eq!(tracker.reorg_floor(), Some(anchor));
    assert!(tracker.checkpoint().is_none());

    // Checkpoint keeping a 6-block reorg window -> floor advances to height 129, retaining 130..=135.
    let compacted = tracker.checkpoint_keeping(6)?;
    assert_eq!(compacted, 30);
    assert_eq!(tracker.retained_blocks(), 6);
    assert_eq!(tracker.reorg_floor(), Some(ref_at(129)));
    assert_eq!(tracker.anchor(), Some(ref_at(129)));
    assert_eq!(tracker.tip(), Some(ref_at(135)));

    // Only the 5 non-empty historical blocks (100, 101, 102, 105, 107) remain inside the checkpoint.
    let cp = tracker.checkpoint().expect("checkpoint must exist");
    assert_eq!(cp.block, ref_at(129));
    let cp_heights: Vec<u32> = cp.confirmed_blocks.iter().map(|b| b.block.height).collect();
    assert_eq!(cp_heights, vec![100, 101, 102, 105, 107]);

    // Serialized snapshot is strictly smaller than full uncheckpointed header history.
    let compact_json = tracker.export_json()?;
    assert!(
        compact_json.len() < full_json_len,
        "checkpointed snapshot ({} bytes) should be smaller than uncheckpointed ({} bytes)",
        compact_json.len(),
        full_json_len
    );

    // Every UTXO, balance, confirmation count, mempool entry, tx lookup, and identify_spend matches!
    assert_eq!(tracker.utxos(), utxos_before);
    assert_eq!(tracker.balance(), balance_before);
    assert_eq!(tracker.mempool_txids(), mempool_before);

    // Exact historical positions & confirmations preserved below the checkpoint floor.
    let ua = tracker.utxo(&a.id).unwrap();
    assert_eq!(
        ua.funding.unwrap().status,
        TxStatus::Confirmed {
            block: ref_at(100),
            confirmations: 36,
        }
    );
    assert_eq!(
        ua.spend.unwrap().status,
        TxStatus::Confirmed {
            block: ref_at(101),
            confirmations: 35,
        }
    );
    assert_eq!(ua.spend.unwrap().input_index, 0);

    let uj1 = tracker.utxo(&j1.id).unwrap();
    let uj2 = tracker.utxo(&j2.id).unwrap();
    assert_eq!(uj1.spend.unwrap().input_index, 1);
    assert_eq!(uj2.spend.unwrap().input_index, 2);
    assert_eq!(uj1.spend.unwrap().status.block(), Some(ref_at(107)));
    assert_eq!(uj1.spend_confirmations(), 29);

    // Transaction lookups & identify_spend work identically across checkpointed spends.
    assert_eq!(tracker.transaction(&roll_ab.compute_txid()), Some(&roll_ab));
    assert_eq!(
        tracker.transaction(&timeout_d.compute_txid()),
        Some(&timeout_d)
    );
    assert_eq!(
        tracker.identify_spend(&a.ready, Some(&b.ready))?,
        Some(Spend::Splice {
            successor: b.id,
            input: 0
        })
    );
    assert_eq!(
        tracker.identify_spend(&d_timeout.ready, None)?,
        Some(Spend::Timeout { height: 105 })
    );
    assert_eq!(
        tracker.identify_spend(&c.ready, None)?,
        Some(Spend::Outcome {
            label: "repay".into(),
            oracles: vec![0]
        })
    );

    // Late registration of `b` discovers both its funding (roll_ab at 101) and spend (roll_bc at 102)
    // directly from the compacted checkpoint!
    assert!(tracker.register(&b.ready)?);
    let ub = tracker.utxo(&b.id).unwrap();
    assert_eq!(ub.status, ContractStatus::Spent);
    assert_eq!(ub.funding.unwrap().status.block(), Some(ref_at(101)));
    assert_eq!(ub.funding_confirmations(), 35);
    assert_eq!(ub.spend.unwrap().status.block(), Some(ref_at(102)));
    assert_eq!(ub.spend_confirmations(), 34);
    assert_eq!(
        tracker.identify_spend(&b.ready, Some(&c.ready))?,
        Some(Spend::Splice {
            successor: c.id,
            input: 0
        })
    );

    // Save/load and export/import preserve everything identically.
    let (dir, path) = temp_snapshot_path("roundtrip")?;
    tracker.save(&path)?;
    let mut loaded = ContractUtxoTracker::load(&path)?;
    fs::remove_dir_all(&dir)?;

    assert_eq!(loaded.tip(), tracker.tip());
    assert_eq!(loaded.anchor(), tracker.anchor());
    assert_eq!(loaded.reorg_floor(), tracker.reorg_floor());
    assert_eq!(loaded.checkpoint(), tracker.checkpoint());
    assert_eq!(loaded.retained_blocks(), 6);
    assert_eq!(loaded.utxos(), tracker.utxos());
    assert_eq!(loaded.balance(), tracker.balance());
    assert_eq!(loaded.mempool_txids(), tracker.mempool_txids());
    assert_eq!(
        loaded.identify_spend(&a.ready, Some(&b.ready))?,
        Some(Spend::Splice {
            successor: b.id,
            input: 0
        })
    );
    assert_eq!(
        loaded.identify_spend(&d_timeout.ready, None)?,
        Some(Spend::Timeout { height: 105 })
    );
    assert_eq!(
        loaded.identify_spend(&c.ready, None)?,
        Some(Spend::Outcome {
            label: "repay".into(),
            oracles: vec![0]
        })
    );

    // Reorg floor boundary checks: block_at returns None below 129 and Some at/above 129.
    assert_eq!(loaded.block_at(128), None);
    assert_eq!(loaded.block_at(129), Some(ref_at(129)));
    assert_eq!(loaded.block_at(135), Some(ref_at(135)));

    // Rolling back or checkpointing below the reorg floor fails atomically.
    assert!(loaded.rollback_to(128).is_err());
    assert!(loaded.rollback_to_block(ref_at(128)).is_err());
    assert!(loaded.reorg(ref_at(128), []).is_err());
    assert!(loaded.checkpoint_at(128).is_err());
    assert!(loaded.checkpoint_at(136).is_err());
    assert!(
        loaded
            .checkpoint_block(BlockRef::new(130, BlockHash::from_byte_array([0xfe; 32])))
            .is_err()
    );
    // Idempotent checkpoint at current floor returns 0.
    assert_eq!(loaded.checkpoint_at(129)?, 0);
    assert_eq!(loaded.checkpoint_keeping(6)?, 0);
    assert_eq!(loaded.checkpoint_keeping(20)?, 0);
    assert_eq!(loaded.tip(), Some(ref_at(135)));

    // Reusing a historical block hash from inside the checkpoint is rejected.
    assert!(
        loaded
            .apply_block_txs(BlockRef::new(136, ref_at(100).hash), ref_at(135).hash, &[])
            .is_err()
    );
    // Double-spending an external wallet input from a checkpointed funding tx is still rejected!
    let conflicting_a = build_contract(Profile::HashCover, coin_a, 101_000, None, None, 9)?;
    loaded.register(&conflicting_a.ready)?;
    let fund_conflict_a = attach_wallet_witnesses(conflicting_a.ready.funding());
    assert!(loaded.observe_mempool_tx(&fund_conflict_a).is_err());
    let bad_b136 = make_block(136, ref_at(135).hash, 0, vec![fund_conflict_a]);
    assert!(loaded.apply_block(136, &bad_b136).is_err());

    // Rollback to the exact reorg floor (129): disconnects 135..=130, evicts exit_late (depended on
    // block 132 above floor), while preserving exit_c (depends on block 102 inside checkpoint)!
    let disconnected = loaded.rollback_to_block(ref_at(129))?;
    assert_eq!(disconnected.len(), 6);
    assert_eq!(loaded.tip(), Some(ref_at(129)));
    assert_eq!(loaded.retained_blocks(), 0);
    assert_eq!(loaded.mempool_txids(), vec![exit_c.compute_txid()]);
    assert_eq!(
        loaded.utxo(&late.id).unwrap().status,
        ContractStatus::Unseen
    );
    assert_eq!(loaded.utxo(&c.id).unwrap().status, ContractStatus::Spending);
    assert_eq!(loaded.utxo(&c.id).unwrap().funding_confirmations(), 28); // 129 - 102 + 1
    assert_eq!(loaded.balance().spending, Amount::from_sat(119_000));
    assert_eq!(loaded.balance().confirmed, Amount::ZERO);

    // At the reorg floor, disconnect_tip fails and rollback_to(129) is a no-op.
    assert!(loaded.disconnect_tip().is_err());
    assert!(loaded.rollback_to(129)?.is_empty());

    // Reorg cleanly on top of the floor (confirming exit_c on an alternate branch at height 130).
    let b130_alt = make_block(130, ref_at(129).hash, 7, vec![exit_c.clone()]);
    let b131_alt = make_block(131, b130_alt.block_hash(), 7, vec![]);
    let reorged = loaded.reorg(ref_at(129), [(130, &b130_alt), (131, &b131_alt)])?;
    assert!(reorged.is_empty());
    assert_eq!(loaded.tip(), Some(block_ref(131, &b131_alt)));
    assert_eq!(loaded.utxo(&c.id).unwrap().status, ContractStatus::Spent);
    assert_eq!(loaded.utxo(&c.id).unwrap().spend_confirmations(), 2);
    assert_eq!(loaded.balance(), Balance::default());

    // Advance checkpoint explicitly via `checkpoint_block` to height 131 (tip).
    assert_eq!(loaded.checkpoint_block(block_ref(131, &b131_alt))?, 2);
    assert_eq!(loaded.retained_blocks(), 0);
    assert_eq!(loaded.reorg_floor(), Some(block_ref(131, &b131_alt)));
    let cp2 = loaded.checkpoint().unwrap();
    let cp2_heights: Vec<u32> = cp2
        .confirmed_blocks
        .iter()
        .map(|b| b.block.height)
        .collect();
    assert_eq!(cp2_heights, vec![100, 101, 102, 105, 107, 130]);

    // Round-trip a tip-checkpointed tracker (empty `blocks` vec).
    let reloaded = ContractUtxoTracker::import_json(&loaded.export_json()?)?;
    assert_eq!(reloaded.tip(), Some(block_ref(131, &b131_alt)));
    assert_eq!(reloaded.utxos(), loaded.utxos());
    assert_eq!(
        reloaded.identify_spend(&c.ready, None)?,
        Some(Spend::Outcome {
            label: "repay".into(),
            oracles: vec![0]
        })
    );
    Ok(())
}

#[test]
fn incremental_checkpoint_keeping_and_genesis_checkpoint_floor() -> Result<()> {
    // 1. Empty tracker checkpoint_keeping is a no-op; checkpoint_at fails.
    let mut empty = ContractUtxoTracker::new();
    assert_eq!(empty.checkpoint_keeping(6)?, 0);
    assert!(empty.checkpoint_at(0).is_err());

    // 2. Genesis chain: checkpointing height 0 seals genesis as the reorg floor.
    let c = build_contract(
        Profile::Typed,
        OutPoint::new(Txid::from_byte_array([0x21; 32]), 0),
        100_000,
        None,
        None,
        20,
    )?;
    let fund_c = attach_wallet_witnesses(c.ready.funding());

    let mut tracker = ContractUtxoTracker::new();
    tracker.register(&c.ready)?;

    let b0 = make_block(0, BlockHash::all_zeros(), 0, vec![fund_c]);
    let b1 = make_block(1, b0.block_hash(), 0, vec![]);
    let b2 = make_block(2, b1.block_hash(), 0, vec![]);
    tracker.apply_block(0, &b0)?;
    tracker.apply_block(1, &b1)?;
    tracker.apply_block(2, &b2)?;

    assert_eq!(tracker.anchor(), None);
    assert_eq!(tracker.reorg_floor(), Some(block_ref(0, &b0)));

    // Keep 2 blocks -> compacts genesis block 0, leaving [1, 2] above floor 0.
    assert_eq!(tracker.checkpoint_keeping(2)?, 1);
    assert_eq!(tracker.retained_blocks(), 2);
    assert_eq!(tracker.reorg_floor(), Some(block_ref(0, &b0)));
    assert_eq!(tracker.anchor(), Some(block_ref(0, &b0)));
    assert_eq!(tracker.utxo(&c.id).unwrap().funding_confirmations(), 3);

    // Roll back to genesis 0, then verify disconnect_tip can no longer erase height 0.
    assert_eq!(
        tracker.rollback_to(0)?,
        vec![block_ref(2, &b2), block_ref(1, &b1)]
    );
    assert!(tracker.disconnect_tip().is_err());
    assert_eq!(tracker.tip(), Some(block_ref(0, &b0)));
    assert_eq!(tracker.utxo(&c.id).unwrap().funding_confirmations(), 1);

    // 3. Steady-state incremental loop over 30 blocks never exceeds `max_reorg_depth = 4`.
    let mut prev = b0.block_hash();
    for height in 1..=30u32 {
        let blk = make_block(height, prev, 1, vec![]);
        prev = blk.block_hash();
        tracker.apply_block(height, &blk)?;
        let _ = tracker.checkpoint_keeping(4)?;
        assert!(tracker.retained_blocks() <= 4);
    }
    assert_eq!(tracker.retained_blocks(), 4);
    assert_eq!(tracker.reorg_floor().unwrap().height, 26);
    assert_eq!(tracker.utxo(&c.id).unwrap().funding_confirmations(), 31);

    let restored = ContractUtxoTracker::import_json(&tracker.export_json()?)?;
    assert_eq!(restored.retained_blocks(), 4);
    assert_eq!(restored.reorg_floor(), tracker.reorg_floor());
    assert_eq!(restored.utxos(), tracker.utxos());
    Ok(())
}

#[test]
fn recovers_legacy_v1_snapshots_and_rejects_corrupted_checkpoints() -> Result<()> {
    let a = build_contract(
        Profile::Typed,
        OutPoint::new(Txid::from_byte_array([0x31; 32]), 0),
        100_000,
        None,
        None,
        30,
    )?;
    let b = build_contract(Profile::Typed, a.ready.outpoint(), 99_000, None, None, 31)?;
    let fund_a = attach_wallet_witnesses(a.ready.funding());
    let roll_ab = a.rollover_to(&b)?;
    let exit_b = b.settle("repay")?;

    // 1. Anchored v1 JSON snapshot (no `checkpoint` field, `version: 1`).
    let anchor = BlockRef::new(199, BlockHash::from_byte_array([0xaa; 32]));
    let mut orig = ContractUtxoTracker::with_anchor(anchor);
    orig.register(&a.ready)?;
    orig.register(&b.ready)?;
    let b200 = make_block(200, anchor.hash, 0, vec![fund_a.clone()]);
    let b201 = make_block(201, b200.block_hash(), 0, vec![roll_ab.clone()]);
    let b202 = make_block(202, b201.block_hash(), 0, vec![]);
    orig.apply_block(200, &b200)?;
    orig.apply_block(201, &b201)?;
    orig.apply_block(202, &b202)?;
    orig.observe_mempool_tx(&exit_b)?;

    let mut v1_json: serde_json::Value = serde_json::to_value(orig.export())?;
    v1_json["version"] = serde_json::json!(SNAPSHOT_VERSION_V1);
    assert!(v1_json.get("checkpoint").is_none());
    let v1_bytes = serde_json::to_vec(&v1_json)?;

    let mut recovered = ContractUtxoTracker::import_json(&v1_bytes)?;
    assert_eq!(recovered.tip(), orig.tip());
    assert_eq!(recovered.anchor(), orig.anchor());
    assert_eq!(recovered.checkpoint(), None);
    assert_eq!(recovered.utxos(), orig.utxos());
    assert_eq!(recovered.balance(), orig.balance());
    assert_eq!(recovered.mempool_txids(), orig.mempool_txids());
    assert_eq!(
        recovered.identify_spend(&a.ready, Some(&b.ready))?,
        Some(Spend::Splice {
            successor: b.id,
            input: 0
        })
    );
    assert_eq!(
        recovered.identify_spend(&b.ready, None)?,
        Some(Spend::Outcome {
            label: "repay".into(),
            oracles: vec![0]
        })
    );

    // Upgraded export emits SNAPSHOT_VERSION (v2), and recovered tracker can checkpoint seamlessly.
    assert_eq!(recovered.export().version, SNAPSHOT_VERSION);
    assert_eq!(recovered.checkpoint_at(201)?, 2);
    assert_eq!(recovered.retained_blocks(), 1);
    assert_eq!(recovered.reorg_floor(), Some(block_ref(201, &b201)));
    assert_eq!(recovered.utxos(), orig.utxos());
    assert_eq!(recovered.balance(), orig.balance());

    // 2. Unanchored genesis v1 JSON snapshot (no `anchor`, no `checkpoint`, `version: 1`).
    let mut genesis_orig = ContractUtxoTracker::new();
    genesis_orig.register(&a.ready)?;
    let g0 = make_block(0, BlockHash::all_zeros(), 0, vec![fund_a]);
    let g1 = make_block(1, g0.block_hash(), 0, vec![]);
    genesis_orig.apply_block(0, &g0)?;
    genesis_orig.apply_block(1, &g1)?;
    let mut g_v1: serde_json::Value = serde_json::to_value(genesis_orig.export())?;
    g_v1["version"] = serde_json::json!(SNAPSHOT_VERSION_V1);
    assert!(g_v1.get("anchor").is_none());
    assert!(g_v1.get("checkpoint").is_none());
    let g_recovered = ContractUtxoTracker::import_json(&serde_json::to_vec(&g_v1)?)?;
    assert_eq!(g_recovered.tip(), genesis_orig.tip());
    assert_eq!(g_recovered.anchor(), None);
    assert_eq!(g_recovered.utxos(), genesis_orig.utxos());

    // 3. Tampered v1 snapshot carrying a checkpoint must fail closed.
    let valid_cp_snap = recovered.export();
    let mut v1_with_cp = valid_cp_snap.clone();
    v1_with_cp.version = SNAPSHOT_VERSION_V1;
    assert!(ContractUtxoTracker::import(v1_with_cp).is_err());

    // 4. Corrupted v2 checkpoint snapshots must all fail closed.
    // Missing anchor when checkpoint is present.
    let mut missing_anchor = valid_cp_snap.clone();
    missing_anchor.anchor = None;
    assert!(ContractUtxoTracker::import(missing_anchor).is_err());

    // Anchor hash/height mismatch with checkpoint block.
    let mut mismatched_anchor = valid_cp_snap.clone();
    mismatched_anchor.anchor = Some(block_ref(200, &b200));
    assert!(ContractUtxoTracker::import(mismatched_anchor).is_err());

    // Empty CheckpointedBlock inside checkpoint.
    let mut empty_cp_block = valid_cp_snap.clone();
    empty_cp_block
        .checkpoint
        .as_mut()
        .unwrap()
        .confirmed_blocks
        .insert(
            0,
            CheckpointedBlock {
                block: BlockRef::new(198, BlockHash::from_byte_array([0x10; 32])),
                txs: vec![],
            },
        );
    assert!(ContractUtxoTracker::import(empty_cp_block).is_err());

    // CheckpointedBlock height exceeds checkpoint floor.
    let mut above_floor = valid_cp_snap.clone();
    above_floor.checkpoint.as_mut().unwrap().confirmed_blocks[1]
        .block
        .height = 202;
    assert!(ContractUtxoTracker::import(above_floor).is_err());

    // Out-of-order heights in confirmed_blocks.
    let mut out_of_order = valid_cp_snap.clone();
    out_of_order
        .checkpoint
        .as_mut()
        .unwrap()
        .confirmed_blocks
        .reverse();
    assert!(ContractUtxoTracker::import(out_of_order).is_err());

    // Hash mismatch at exact checkpoint height.
    let mut bad_floor_hash = valid_cp_snap.clone();
    bad_floor_hash.checkpoint.as_mut().unwrap().confirmed_blocks[1]
        .block
        .hash = BlockHash::from_byte_array([0xde; 32]);
    assert!(ContractUtxoTracker::import(bad_floor_hash).is_err());

    // Duplicate block hash between earlier checkpointed block and checkpoint floor.
    let mut dup_cp_hash = valid_cp_snap.clone();
    let floor_hash = dup_cp_hash.checkpoint.as_ref().unwrap().block.hash;
    dup_cp_hash.checkpoint.as_mut().unwrap().confirmed_blocks[0]
        .block
        .hash = floor_hash;
    assert!(ContractUtxoTracker::import(dup_cp_hash).is_err());

    // Irrelevant tx injected into checkpoint.
    let mut irrelevant_cp_tx = valid_cp_snap.clone();
    irrelevant_cp_tx
        .checkpoint
        .as_mut()
        .unwrap()
        .confirmed_blocks[0]
        .txs
        .push(make_coinbase(200, 99));
    assert!(ContractUtxoTracker::import(irrelevant_cp_tx).is_err());

    // Reverse topological order (roll_ab before fund_a in same checkpointed block).
    let mut reverse_topo = valid_cp_snap.clone();
    let fund_tx = reverse_topo.checkpoint.as_ref().unwrap().confirmed_blocks[0].txs[0].clone();
    let roll_tx = reverse_topo.checkpoint.as_ref().unwrap().confirmed_blocks[1].txs[0].clone();
    reverse_topo.checkpoint.as_mut().unwrap().confirmed_blocks = vec![CheckpointedBlock {
        block: block_ref(201, &b201),
        txs: vec![roll_tx, fund_tx],
    }];
    assert!(ContractUtxoTracker::import(reverse_topo).is_err());

    // Block above checkpoint reuses a block hash already inside checkpoint.
    let mut dup_active_hash = valid_cp_snap.clone();
    dup_active_hash.blocks[0] = BlockRecord::new(
        BlockRef::new(202, block_ref(200, &b200).hash),
        block_ref(201, &b201).hash,
        vec![],
    );
    assert!(ContractUtxoTracker::import(dup_active_hash).is_err());

    // Unknown field inside checkpoint JSON fails closed.
    let mut bad_cp_json: serde_json::Value = serde_json::to_value(&valid_cp_snap)?;
    bad_cp_json["checkpoint"]
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), serde_json::json!(123));
    assert!(ContractUtxoTracker::import_json(&serde_json::to_vec(&bad_cp_json)?).is_err());

    // Non-canonical tx hex inside checkpoint fails closed.
    let mut bad_cp_hex: serde_json::Value = serde_json::to_value(&valid_cp_snap)?;
    let raw = bad_cp_hex["checkpoint"]["confirmed_blocks"][0]["txs"][0]
        .as_str()
        .unwrap()
        .to_owned();
    bad_cp_hex["checkpoint"]["confirmed_blocks"][0]["txs"][0] =
        serde_json::Value::String(format!("{raw}00"));
    assert!(ContractUtxoTracker::import_json(&serde_json::to_vec(&bad_cp_hex)?).is_err());

    // Sanity check: unmodified checkpointed snapshot still imports cleanly.
    let clean = ContractUtxoTracker::import(valid_cp_snap)?;
    assert_eq!(clean.utxos(), recovered.utxos());
    assert_eq!(clean.balance(), recovered.balance());
    Ok(())
}
