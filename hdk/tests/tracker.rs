//! Offline integration tests for `hdk::contract::tracker` using real verified contracts.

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
        tracker::{
            Balance, BlockRecord, BlockRef, ContractId, ContractStatus, ContractUtxoTracker,
            SNAPSHOT_VERSION, TrackedContract, TrackerSnapshot, TxStatus,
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
    let oracle_key = [tag.wrapping_add(11); 32];
    let event_id = [tag.wrapping_add(73); 32];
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

/// Simulates an external wallet adding witnesses to unsigned inputs without changing the txid.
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
        "hdk-tracker-{label}-{}-{}",
        std::process::id(),
        hex::encode(nonce)
    ));
    let file = dir.join("tracker.json");
    Ok((dir, file))
}

fn assert_snapshot_round_trip(tracker: &ContractUtxoTracker) -> Result<()> {
    let snapshot = tracker.export();
    assert_eq!(snapshot.version, SNAPSHOT_VERSION);
    let from_struct = ContractUtxoTracker::import(snapshot)?;
    let bytes = tracker.export_json()?;
    let from_json = ContractUtxoTracker::import_json(&bytes)?;

    for restored in [&from_struct, &from_json] {
        assert_eq!(restored.tip(), tracker.tip());
        assert_eq!(restored.anchor(), tracker.anchor());
        assert_eq!(restored.utxos(), tracker.utxos());
        assert_eq!(restored.balance(), tracker.balance());
        assert_eq!(restored.sync_outpoints(), tracker.sync_outpoints());
        assert_eq!(restored.sync_spks(), tracker.sync_spks());
        assert_eq!(restored.mempool_txids(), tracker.mempool_txids());
    }
    Ok(())
}

#[test]
fn tracks_multiple_contracts_confirmations_settlement_and_timeout() -> Result<()> {
    let c1 = build_contract(
        Profile::Typed,
        OutPoint::new(Txid::from_byte_array([0x11; 32]), 0),
        100_000,
        None,
        None,
        1,
    )?;
    let c2 = build_contract(
        Profile::HashCover,
        OutPoint::new(Txid::from_byte_array([0x22; 32]), 1),
        250_000,
        None,
        Some(400),
        2,
    )?;

    let mut tracker = ContractUtxoTracker::new();
    assert!(tracker.is_empty());
    assert!(tracker.register(&c1.ready)?);
    assert!(!tracker.register(&c1.ready)?);
    assert!(tracker.register(&c2.ready)?);
    assert_eq!(tracker.len(), 2);
    assert!(tracker.contains(&c1.id));
    assert!(tracker.contains_outpoint(&c1.ready.outpoint()));
    assert!(tracker.contains(&c2.id));
    assert_eq!(tracker.sync_outpoints().len(), 2);
    assert_eq!(tracker.sync_spks().len(), 2);
    assert_eq!(tracker.balance(), Balance::default());
    assert_eq!(tracker.utxo(&c1.id).unwrap().status, ContractStatus::Unseen);
    assert!(tracker.unspent_utxos().is_empty());

    // Wallet authorizes c1's funding tx and broadcasts it to the mempool.
    // First observe the unsigned template, then update it with the wallet witness.
    let unsigned_fund1 = c1.ready.funding().clone();
    assert!(tracker.observe_mempool_tx(&unsigned_fund1)?);
    let fund1 = attach_wallet_witnesses(&unsigned_fund1);
    let fund1_txid = fund1.compute_txid();
    assert!(tracker.observe_mempool_tx(&fund1)?);
    assert!(!tracker.observe_mempool_tx(&fund1)?);
    assert_eq!(tracker.mempool_txids(), vec![fund1_txid]);
    assert_eq!(tracker.transaction(&fund1_txid), Some(&fund1));

    // A stray payment to c2's exact P2MR scriptPubKey at a different outpoint is ignored.
    let stray_tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([0xde; 32]), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![c2.ready.funding().output[0].clone()],
    };
    assert!(!tracker.observe_mempool_tx(&stray_tx)?);
    assert_eq!(tracker.utxo(&c2.id).unwrap().status, ContractStatus::Unseen);

    let u1 = tracker.utxo(&c1.id).unwrap();
    assert_eq!(u1.status, ContractStatus::Unconfirmed);
    assert_eq!(u1.funding.unwrap().status, TxStatus::Unconfirmed);
    assert!(!u1.confirmed());
    assert!(u1.is_unspent());
    assert_eq!(u1.funding_confirmations(), 0);
    assert_eq!(u1.spent_by(), None);
    assert_eq!(tracker.balance().confirmed, Amount::ZERO);
    assert_eq!(tracker.balance().unconfirmed, Amount::from_sat(100_000));
    assert_eq!(tracker.balance().total_unspent(), Amount::from_sat(100_000));

    // Block 100 confirms c1's funding tx (and ignores the stray payment to c2's script).
    let anchor_hash = BlockHash::from_byte_array([0x99; 32]);
    let b100 = make_block(100, anchor_hash, 0, vec![stray_tx, fund1.clone()]);
    tracker.apply_block(100, &b100)?;
    assert_eq!(tracker.anchor(), Some(BlockRef::new(99, anchor_hash)));
    assert_eq!(tracker.tip(), Some(block_ref(100, &b100)));
    assert!(tracker.mempool_txids().is_empty());
    assert_eq!(tracker.utxo(&c2.id).unwrap().status, ContractStatus::Unseen);

    let u1 = tracker.utxo(&c1.id).unwrap();
    assert_eq!(u1.status, ContractStatus::Confirmed);
    assert_eq!(
        u1.funding.unwrap().status,
        TxStatus::Confirmed {
            block: block_ref(100, &b100),
            confirmations: 1,
        }
    );
    assert!(u1.confirmed());
    assert_eq!(u1.funding_confirmations(), 1);
    assert_eq!(tracker.balance().confirmed, Amount::from_sat(100_000));
    assert_eq!(tracker.balance().unconfirmed, Amount::ZERO);

    // Block 101 confirms c2's funding tx; c1 advances to 2 confirmations.
    let fund2 = attach_wallet_witnesses(c2.ready.funding());
    let b101 = make_block(101, b100.block_hash(), 0, vec![fund2]);
    tracker.apply_block(101, &b101)?;
    assert_eq!(tracker.utxo(&c1.id).unwrap().funding_confirmations(), 2);
    assert_eq!(tracker.utxo(&c2.id).unwrap().funding_confirmations(), 1);
    assert_eq!(tracker.balance().confirmed, Amount::from_sat(350_000));
    assert_eq!(tracker.unspent_utxos().len(), 2);

    // Observe an unconfirmed settlement exit for c1, then evict it (dropped from mempool).
    let settle1 = c1.settle("repay")?;
    let settle1_txid = settle1.compute_txid();
    assert!(tracker.observe_mempool_tx(&settle1)?);
    let u1 = tracker.utxo(&c1.id).unwrap();
    assert_eq!(u1.status, ContractStatus::Spending);
    assert_eq!(u1.spent_by(), Some(settle1_txid));
    assert_eq!(u1.spend_confirmations(), 0);
    assert_eq!(tracker.balance().confirmed, Amount::from_sat(250_000));
    assert_eq!(tracker.balance().spending, Amount::from_sat(100_000));

    assert!(tracker.evict_mempool_tx(&settle1_txid));
    assert!(!tracker.evict_mempool_tx(&settle1_txid));
    assert_eq!(
        tracker.utxo(&c1.id).unwrap().status,
        ContractStatus::Confirmed
    );
    assert_eq!(tracker.utxo(&c1.id).unwrap().spent_by(), None);
    assert_eq!(tracker.balance().confirmed, Amount::from_sat(350_000));
    assert_eq!(tracker.balance().spending, Amount::ZERO);

    // Block 102 confirms c1's oracle settlement and c2's timeout exit.
    let timeout2 = c2.ready.timeout()?;
    let timeout2_txid = timeout2.compute_txid();
    let b102 = make_block(
        102,
        b101.block_hash(),
        0,
        vec![settle1.clone(), timeout2.clone()],
    );
    tracker.apply_block(102, &b102)?;

    let u1 = tracker.utxo(&c1.id).unwrap();
    assert_eq!(u1.status, ContractStatus::Spent);
    assert_eq!(u1.funding_confirmations(), 3);
    assert_eq!(u1.spent_by(), Some(settle1_txid));
    assert_eq!(u1.spend_confirmations(), 1);
    assert_eq!(u1.spend.unwrap().input_index, 0);
    assert_eq!(
        u1.spend.unwrap().status.block(),
        Some(block_ref(102, &b102))
    );

    let u2 = tracker.utxo_by_outpoint(&c2.ready.outpoint()).unwrap();
    assert_eq!(u2.status, ContractStatus::Spent);
    assert_eq!(u2.funding_confirmations(), 2);
    assert_eq!(u2.spent_by(), Some(timeout2_txid));
    assert_eq!(
        tracker.identify_spend(&c2.ready, None)?,
        Some(hdk::contract::spend::Spend::Timeout { height: 400 })
    );
    assert_eq!(u2.spend_confirmations(), 1);

    assert_eq!(tracker.balance(), Balance::default());
    assert!(tracker.unspent_utxos().is_empty());

    // Witness data (including the 32-byte oracle opening) is preserved on retained transactions.
    let expected_opening = oracle::opening(&c1.oracle_key, &c1.event_id, "repay");
    let observed_settle = tracker.transaction(&settle1_txid).unwrap();
    assert_eq!(
        &observed_settle.input[0].witness[2],
        expected_opening.as_slice()
    );

    assert_snapshot_round_trip(&tracker)?;
    Ok(())
}

#[test]
fn rollover_and_topup_rollback_on_reorg_and_competing_exit() -> Result<()> {
    let a = build_contract(
        Profile::Typed,
        OutPoint::new(Txid::from_byte_array([0x31; 32]), 0),
        100_000,
        None,
        None,
        10,
    )?;
    let b = build_contract(Profile::Typed, a.ready.outpoint(), 99_000, None, None, 11)?;
    let reserve_spk = p2mr::payout(
        Profile::Typed,
        StatelessKey::fresh()?.public_key(),
        StatelessKey::fresh()?.public_key(),
    )?;
    let reserve = Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([0x32; 32]), 0),
        output: TxOut {
            value: Amount::from_sat(21_000),
            script_pubkey: reserve_spk,
        },
    };
    let c = build_contract(
        Profile::Typed,
        b.ready.outpoint(),
        119_000,
        Some(reserve),
        None,
        12,
    )?;

    let fund_a = attach_wallet_witnesses(a.ready.funding());
    let roll_ab = a.rollover_to(&b)?;
    let roll_bc = attach_wallet_witnesses(&b.rollover_to(&c)?);
    let exit_a = a.settle("liquidate")?;
    let exit_c = c.settle("repay")?;

    assert_eq!(roll_ab.compute_txid(), b.ready.outpoint().txid);
    assert_eq!(roll_bc.compute_txid(), c.ready.outpoint().txid);

    let anchor = BlockRef::new(99, BlockHash::from_byte_array([0x50; 32]));
    let mut tracker = ContractUtxoTracker::with_anchor(anchor);
    tracker.register(&a.ready)?;
    tracker.register(&b.ready)?;
    tracker.register(&c.ready)?;

    let b100 = make_block(100, anchor.hash, 0, vec![fund_a]);
    let b101 = make_block(101, b100.block_hash(), 0, vec![roll_ab.clone()]);
    let b102 = make_block(102, b101.block_hash(), 0, vec![roll_bc.clone()]);

    tracker.apply_block(100, &b100)?;
    tracker.apply_block(101, &b101)?;
    tracker.apply_block(102, &b102)?;
    assert!(tracker.observe_mempool_tx(&exit_c)?);

    use hdk::contract::spend::Spend;
    assert!(tracker.identify_spend(&a.ready, None).is_err());
    assert_eq!(
        tracker.identify_spend(&a.ready, Some(&b.ready))?,
        Some(Spend::Splice {
            successor: b.id,
            input: 0
        })
    );
    assert_eq!(
        tracker.identify_spend(&b.ready, Some(&c.ready))?,
        Some(Spend::Splice {
            successor: c.id,
            input: 0
        })
    );
    assert_eq!(
        tracker.identify_spend(&c.ready, None)?,
        Some(Spend::Outcome {
            label: "repay".into(),
            oracles: vec![0]
        })
    );
    let mut broken = roll_ab.clone();
    broken.input[0].witness.clear();
    assert!(a.ready.identify_spend(&broken, Some(&b.ready)).is_err());

    // Before reorg: A spent by roll_ab, B spent by roll_bc, C confirmed with unconfirmed exit_c.
    let ua = tracker.utxo(&a.id).unwrap();
    let ub = tracker.utxo(&b.id).unwrap();
    let uc = tracker.utxo(&c.id).unwrap();
    assert_eq!(ua.status, ContractStatus::Spent);
    assert_eq!(ua.spent_by(), Some(roll_ab.compute_txid()));
    assert_eq!(ua.funding_confirmations(), 3);
    assert_eq!(ua.spend_confirmations(), 2);
    assert_eq!(ub.status, ContractStatus::Spent);
    assert_eq!(ub.funding.unwrap().txid, roll_ab.compute_txid());
    assert_eq!(ub.spent_by(), Some(roll_bc.compute_txid()));
    assert_eq!(uc.status, ContractStatus::Spending);
    assert_eq!(uc.funding.unwrap().txid, roll_bc.compute_txid());
    assert_eq!(uc.spent_by(), Some(exit_c.compute_txid()));
    assert_eq!(tracker.balance().confirmed, Amount::ZERO);
    assert_eq!(tracker.balance().spending, Amount::from_sat(119_000));

    // Roll back to block 100: both rollovers are undone and mempool exit_c is pruned.
    let b100_ref = block_ref(100, &b100);
    let disconnected = tracker.rollback_to_block(b100_ref)?;
    assert_eq!(
        disconnected,
        vec![block_ref(102, &b102), block_ref(101, &b101)]
    );
    assert_eq!(tracker.tip(), Some(b100_ref));

    let ua = tracker.utxo(&a.id).unwrap();
    assert_eq!(ua.status, ContractStatus::Confirmed);
    assert_eq!(ua.funding_confirmations(), 1);
    assert_eq!(ua.spent_by(), None);
    assert_eq!(tracker.utxo(&b.id).unwrap().status, ContractStatus::Unseen);
    assert_eq!(tracker.utxo(&c.id).unwrap().status, ContractStatus::Unseen);
    assert!(tracker.mempool_txids().is_empty());
    assert!(tracker.transaction(&roll_ab.compute_txid()).is_none());
    assert!(tracker.transaction(&roll_bc.compute_txid()).is_none());
    assert_eq!(tracker.balance().confirmed, Amount::from_sat(100_000));
    assert_eq!(tracker.balance().spending, Amount::ZERO);

    assert_eq!(tracker.identify_spend(&a.ready, Some(&b.ready))?, None);

    // Competing branch confirms oracle liquidation of A instead of rollover.
    let b101_alt = make_block(101, b100.block_hash(), 1, vec![exit_a.clone()]);
    let b102_alt = make_block(102, b101_alt.block_hash(), 1, vec![]);
    tracker.apply_block(101, &b101_alt)?;
    tracker.apply_block(102, &b102_alt)?;

    let ua = tracker.utxo(&a.id).unwrap();
    assert_eq!(ua.status, ContractStatus::Spent);
    assert_eq!(ua.spent_by(), Some(exit_a.compute_txid()));
    assert_eq!(
        tracker.identify_spend(&a.ready, Some(&b.ready))?,
        Some(Spend::Outcome {
            label: "liquidate".into(),
            oracles: vec![0]
        })
    );
    assert_eq!(ua.spend_confirmations(), 2);
    assert_eq!(tracker.utxo(&b.id).unwrap().status, ContractStatus::Unseen);
    assert_eq!(tracker.balance(), Balance::default());

    // Atomic reorg back to block 100 onto a branch that re-includes roll_ab at height 102.
    let b101_v2 = make_block(101, b100.block_hash(), 2, vec![]);
    let b102_v2 = make_block(102, b101_v2.block_hash(), 2, vec![roll_ab.clone()]);
    let b103_v2 = make_block(103, b102_v2.block_hash(), 2, vec![]);

    // A broken replacement chain fails atomically without altering current tracker state.
    let bad_b102 = make_block(102, BlockHash::from_byte_array([0xfe; 32]), 9, vec![]);
    assert!(
        tracker
            .reorg(b100_ref, [(101, &b101_v2), (102, &bad_b102)])
            .is_err()
    );
    assert_eq!(tracker.tip(), Some(block_ref(102, &b102_alt)));
    assert_eq!(
        tracker.utxo(&a.id).unwrap().spent_by(),
        Some(exit_a.compute_txid())
    );

    // Valid atomic reorg succeeds.
    let reorged_out = tracker.reorg(
        b100_ref,
        [(101, &b101_v2), (102, &b102_v2), (103, &b103_v2)],
    )?;
    assert_eq!(
        reorged_out,
        vec![block_ref(102, &b102_alt), block_ref(101, &b101_alt)]
    );
    assert_eq!(tracker.tip(), Some(block_ref(103, &b103_v2)));
    assert_eq!(
        tracker.utxo(&a.id).unwrap().spent_by(),
        Some(roll_ab.compute_txid())
    );
    assert_eq!(tracker.utxo(&a.id).unwrap().spend_confirmations(), 2);
    assert_eq!(
        tracker.utxo(&b.id).unwrap().status,
        ContractStatus::Confirmed
    );
    assert_eq!(tracker.utxo(&b.id).unwrap().funding_confirmations(), 2);
    assert_eq!(tracker.balance().confirmed, Amount::from_sat(99_000));

    assert_snapshot_round_trip(&tracker)?;
    Ok(())
}

#[test]
fn same_block_funding_and_rollover_supports_late_registration_and_rollback() -> Result<()> {
    let a = build_contract(
        Profile::HashCover,
        OutPoint::new(Txid::from_byte_array([0x41; 32]), 0),
        120_000,
        None,
        None,
        20,
    )?;
    let b = build_contract(
        Profile::HashCover,
        a.ready.outpoint(),
        119_000,
        None,
        None,
        21,
    )?;

    let fund_a = attach_wallet_witnesses(a.ready.funding());
    let roll_ab = a.rollover_to(&b)?;

    let anchor_hash = BlockHash::from_byte_array([0x60; 32]);
    let mut tracker = ContractUtxoTracker::new();
    // Only register A before applying block 50.
    tracker.register(&a.ready)?;

    let b50 = make_block(50, anchor_hash, 0, vec![fund_a.clone(), roll_ab.clone()]);
    tracker.apply_block(50, &b50)?;

    let ua = tracker.utxo(&a.id).unwrap();
    assert_eq!(ua.status, ContractStatus::Spent);
    assert_eq!(ua.funding_confirmations(), 1);
    assert_eq!(ua.spend_confirmations(), 1);
    assert_eq!(tracker.balance(), Balance::default());

    // Late registration of B immediately discovers its funding from the retained rollover tx.
    assert!(tracker.register(&b.ready)?);
    let ub = tracker.utxo(&b.id).unwrap();
    assert_eq!(ub.status, ContractStatus::Confirmed);
    assert_eq!(ub.funding.unwrap().txid, roll_ab.compute_txid());
    assert_eq!(ub.funding_confirmations(), 1);
    assert_eq!(tracker.balance().confirmed, Amount::from_sat(119_000));

    // Rolling back block 50 returns tip to the inferred anchor (height 49) and resets both A and B.
    let disconnected = tracker.disconnect_tip()?;
    assert_eq!(disconnected, block_ref(50, &b50));
    assert_eq!(tracker.tip(), Some(BlockRef::new(49, anchor_hash)));
    assert_eq!(tracker.utxo(&a.id).unwrap().status, ContractStatus::Unseen);
    assert_eq!(tracker.utxo(&b.id).unwrap().status, ContractStatus::Unseen);
    assert_eq!(tracker.balance(), Balance::default());

    // Replacement block 50' must still connect to anchor_hash.
    let b50_alt = make_block(50, anchor_hash, 1, vec![fund_a]);
    tracker.apply_block(50, &b50_alt)?;
    assert_eq!(
        tracker.utxo(&a.id).unwrap().status,
        ContractStatus::Confirmed
    );
    assert_eq!(tracker.utxo(&b.id).unwrap().status, ContractStatus::Unseen);
    assert_eq!(tracker.balance().confirmed, Amount::from_sat(120_000));

    Ok(())
}

#[test]
fn mempool_replacement_and_block_conflict_evict_descendants() -> Result<()> {
    let a = build_contract(
        Profile::Typed,
        OutPoint::new(Txid::from_byte_array([0x51; 32]), 0),
        100_000,
        None,
        None,
        30,
    )?;
    let b = build_contract(Profile::Typed, a.ready.outpoint(), 99_000, None, None, 31)?;

    let fund_a = attach_wallet_witnesses(a.ready.funding());
    let roll_ab = a.rollover_to(&b)?;
    let exit_a = a.settle("repay")?;
    let exit_b = b.settle("liquidate")?;

    let anchor = BlockRef::new(9, BlockHash::from_byte_array([0x09; 32]));
    let mut tracker = ContractUtxoTracker::with_anchor(anchor);
    tracker.register(&a.ready)?;
    tracker.register(&b.ready)?;

    let b10 = make_block(10, anchor.hash, 0, vec![fund_a]);
    tracker.apply_block(10, &b10)?;

    // Mempool has unconfirmed rollover A->B and unconfirmed exit of B.
    assert!(tracker.observe_mempool_tx(&roll_ab)?);
    assert!(tracker.observe_mempool_tx(&exit_b)?);
    assert_eq!(
        tracker.utxo(&a.id).unwrap().status,
        ContractStatus::Spending
    );
    assert_eq!(
        tracker.utxo(&b.id).unwrap().status,
        ContractStatus::Spending
    );
    assert_eq!(tracker.mempool_txids().len(), 2);

    // Competing mempool exit of A replaces roll_ab and transitively evicts exit_b.
    assert!(tracker.observe_mempool_tx(&exit_a)?);
    assert_eq!(tracker.mempool_txids(), vec![exit_a.compute_txid()]);
    assert_eq!(
        tracker.utxo(&a.id).unwrap().spent_by(),
        Some(exit_a.compute_txid())
    );
    assert_eq!(tracker.utxo(&b.id).unwrap().status, ContractStatus::Unseen);

    // Re-seed mempool with roll_ab + exit_b, then confirm competing exit_a in block 11.
    assert!(tracker.evict_mempool_tx(&exit_a.compute_txid()));
    assert!(tracker.observe_mempool_tx(&roll_ab)?);
    assert!(tracker.observe_mempool_tx(&exit_b)?);

    let b11 = make_block(11, b10.block_hash(), 0, vec![exit_a.clone()]);
    tracker.apply_block(11, &b11)?;
    assert!(tracker.mempool_txids().is_empty());
    assert_eq!(tracker.utxo(&a.id).unwrap().status, ContractStatus::Spent);
    assert_eq!(
        tracker.utxo(&a.id).unwrap().spent_by(),
        Some(exit_a.compute_txid())
    );
    assert_eq!(tracker.utxo(&b.id).unwrap().status, ContractStatus::Unseen);

    // Observing a mempool spend against an already confirmed-spent contract fails.
    assert!(tracker.observe_mempool_tx(&roll_ab).is_err());

    Ok(())
}

#[test]
fn continuity_and_consensus_checks_reject_invalid_inputs_atomically() -> Result<()> {
    let a = build_contract(
        Profile::Typed,
        OutPoint::new(Txid::from_byte_array([0x61; 32]), 0),
        100_000,
        None,
        None,
        40,
    )?;
    let b = build_contract(Profile::Typed, a.ready.outpoint(), 99_000, None, None, 41)?;

    let fund_a = attach_wallet_witnesses(a.ready.funding());
    let roll_ab = a.rollover_to(&b)?;
    let exit_a_repay = a.settle("repay")?;
    let exit_a_liq = a.settle("liquidate")?;

    // Genesis continuity checks.
    let mut genesis_tracker = ContractUtxoTracker::new();
    let bad_genesis = make_block(0, BlockHash::from_byte_array([0x01; 32]), 0, vec![]);
    assert!(genesis_tracker.apply_block(0, &bad_genesis).is_err());
    let genesis = make_block(0, BlockHash::all_zeros(), 0, vec![]);
    genesis_tracker.apply_block(0, &genesis)?;
    assert_eq!(genesis_tracker.anchor(), None);
    assert_eq!(genesis_tracker.tip(), Some(block_ref(0, &genesis)));
    let b1 = make_block(1, genesis.block_hash(), 0, vec![]);
    genesis_tracker.apply_block(1, &b1)?;
    assert_eq!(genesis_tracker.rollback_to(0)?, vec![block_ref(1, &b1)]);
    assert_eq!(genesis_tracker.disconnect_tip()?, block_ref(0, &genesis));
    assert_eq!(genesis_tracker.tip(), None);

    // Anchored continuity checks.
    let anchor = BlockRef::new(99, BlockHash::from_byte_array([0x99; 32]));
    let mut tracker = ContractUtxoTracker::with_anchor(anchor);
    tracker.register(&a.ready)?;
    tracker.register(&b.ready)?;

    // Reject gap, wrong prev_hash, self-parent, and invalid rollbacks.
    let gap_block = make_block(101, anchor.hash, 0, vec![]);
    assert!(tracker.apply_block(101, &gap_block).is_err());

    let wrong_parent = make_block(100, BlockHash::from_byte_array([0xaa; 32]), 0, vec![]);
    assert!(tracker.apply_block(100, &wrong_parent).is_err());

    assert!(
        tracker
            .apply_block_txs(BlockRef::new(100, anchor.hash), anchor.hash, &[])
            .is_err()
    );
    assert!(tracker.disconnect_tip().is_err());
    assert!(tracker.rollback_to(98).is_err());
    assert!(tracker.rollback_to(100).is_err());
    assert!(
        tracker
            .rollback_to_block(BlockRef::new(99, BlockHash::from_byte_array([0x00; 32])))
            .is_err()
    );

    // Reverse topological order in the same block (rollover before funding) fails atomically.
    let reverse_order = make_block(100, anchor.hash, 0, vec![roll_ab.clone(), fund_a.clone()]);
    assert!(tracker.apply_block(100, &reverse_order).is_err());
    assert_eq!(tracker.tip(), Some(anchor));
    assert_eq!(tracker.utxo(&a.id).unwrap().status, ContractStatus::Unseen);

    // Duplicate txid in the same block fails atomically.
    let dup_tx = make_block(100, anchor.hash, 1, vec![fund_a.clone(), fund_a.clone()]);
    assert!(tracker.apply_block(100, &dup_tx).is_err());
    assert_eq!(tracker.tip(), Some(anchor));

    // Apply valid block 100 funding A.
    let b100 = make_block(100, anchor.hash, 2, vec![fund_a.clone()]);
    tracker.apply_block(100, &b100)?;

    // Stale height, duplicate block hash, and re-confirming fund_a all fail.
    assert!(tracker.apply_block(100, &b100).is_err());
    assert!(
        tracker
            .apply_block_txs(
                BlockRef::new(101, b100.block_hash()),
                b100.block_hash(),
                &[],
            )
            .is_err()
    );
    assert!(
        tracker
            .apply_block_txs(BlockRef::new(101, anchor.hash), b100.block_hash(), &[],)
            .is_err()
    );
    let reconfirm = make_block(101, b100.block_hash(), 0, vec![fund_a]);
    assert!(tracker.apply_block(101, &reconfirm).is_err());

    // Double-spending A within block 101 fails atomically.
    let intra_double_spend = make_block(
        101,
        b100.block_hash(),
        1,
        vec![exit_a_repay.clone(), exit_a_liq.clone()],
    );
    assert!(tracker.apply_block(101, &intra_double_spend).is_err());
    assert_eq!(tracker.tip(), Some(block_ref(100, &b100)));
    assert_eq!(
        tracker.utxo(&a.id).unwrap().status,
        ContractStatus::Confirmed
    );

    // Confirm exit_a_repay at 101, then reject conflicting spend at 102.
    let b101 = make_block(101, b100.block_hash(), 2, vec![exit_a_repay]);
    tracker.apply_block(101, &b101)?;
    let cross_double_spend = make_block(102, b101.block_hash(), 0, vec![exit_a_liq]);
    assert!(tracker.apply_block(102, &cross_double_spend).is_err());
    assert_eq!(tracker.tip(), Some(block_ref(101, &b101)));

    Ok(())
}

#[test]
fn durable_versioned_export_import_save_load_and_corruption_checks() -> Result<()> {
    let a = build_contract(
        Profile::Typed,
        OutPoint::new(Txid::from_byte_array([0x71; 32]), 0),
        100_000,
        None,
        None,
        50,
    )?;
    let b = build_contract(Profile::Typed, a.ready.outpoint(), 99_000, None, None, 51)?;
    let c = build_contract(
        Profile::HashCover,
        OutPoint::new(Txid::from_byte_array([0x72; 32]), 0),
        200_000,
        None,
        None,
        52,
    )?;

    let fund_a = attach_wallet_witnesses(a.ready.funding());
    let roll_ab = a.rollover_to(&b)?;
    let fund_c = attach_wallet_witnesses(c.ready.funding());
    let exit_c = c.settle("repay")?;

    let anchor = BlockRef::new(199, BlockHash::from_byte_array([0xc7; 32]));
    let mut tracker = ContractUtxoTracker::with_anchor(anchor);
    tracker.register(&a.ready)?;
    tracker.register(&b.ready)?;
    tracker.register(&c.ready)?;

    let b200 = make_block(200, anchor.hash, 0, vec![fund_a, fund_c]);
    let b201 = make_block(201, b200.block_hash(), 0, vec![roll_ab.clone()]);
    let b202 = make_block(202, b201.block_hash(), 0, vec![]);
    tracker.apply_block(200, &b200)?;
    tracker.apply_block(201, &b201)?;
    tracker.apply_block(202, &b202)?;
    tracker.observe_mempool_tx(&exit_c)?;

    // Durable file save + load round-trip.
    let (dir, path) = temp_snapshot_path("persist")?;
    tracker.save(&path)?;
    let mut loaded = ContractUtxoTracker::load(&path)?;
    assert_eq!(loaded.tip(), tracker.tip());
    assert_eq!(loaded.anchor(), tracker.anchor());
    assert_eq!(loaded.utxos(), tracker.utxos());
    assert_eq!(loaded.balance(), tracker.balance());
    assert_eq!(loaded.transaction(&roll_ab.compute_txid()), Some(&roll_ab));
    assert_eq!(loaded.transaction(&exit_c.compute_txid()), Some(&exit_c));

    // Continue operating on the loaded tracker: confirm exit_c, then reorg via reorg_records, then overwrite save.
    let b203 = make_block(203, b202.block_hash(), 0, vec![exit_c.clone()]);
    loaded.apply_block(203, &b203)?;
    assert_eq!(loaded.utxo(&c.id).unwrap().status, ContractStatus::Spent);
    assert_eq!(loaded.balance().confirmed, Amount::from_sat(99_000));
    assert_eq!(loaded.balance().spending, Amount::ZERO);

    let b201_rec = BlockRecord::from_block(201, &make_block(201, b200.block_hash(), 7, vec![]));
    loaded.reorg_records(block_ref(200, &b200), &[b201_rec])?;
    assert_eq!(
        loaded.utxo(&a.id).unwrap().status,
        ContractStatus::Confirmed
    );
    assert_eq!(loaded.utxo(&b.id).unwrap().status, ContractStatus::Unseen);
    assert_eq!(
        loaded.utxo(&c.id).unwrap().status,
        ContractStatus::Confirmed
    );
    assert_eq!(loaded.balance().confirmed, Amount::from_sat(300_000));

    // Atomic overwrite of existing snapshot file.
    loaded.save(&path)?;
    let reloaded = ContractUtxoTracker::load(&path)?;
    assert_eq!(reloaded.utxos(), loaded.utxos());
    assert_eq!(reloaded.tip(), loaded.tip());
    fs::remove_dir_all(&dir)?;

    // Snapshot corruption and version rejection tests.
    let valid = tracker.export();

    let mut wrong_version = valid.clone();
    wrong_version.version = SNAPSHOT_VERSION + 1;
    assert!(ContractUtxoTracker::import(wrong_version).is_err());

    let mut zero_version = valid.clone();
    zero_version.version = 0;
    assert!(ContractUtxoTracker::import(zero_version).is_err());

    let mut missing_anchor = valid.clone();
    missing_anchor.anchor = None;
    assert!(ContractUtxoTracker::import(missing_anchor).is_err());

    let mut broken_chain = valid.clone();
    broken_chain.blocks[1].prev_hash = BlockHash::from_byte_array([0xee; 32]);
    assert!(ContractUtxoTracker::import(broken_chain).is_err());

    let mut height_gap = valid.clone();
    height_gap.blocks[2].block.height = 205;
    assert!(ContractUtxoTracker::import(height_gap).is_err());

    let mut dup_contract = valid.clone();
    dup_contract
        .contracts
        .push(dup_contract.contracts[0].clone());
    assert!(ContractUtxoTracker::import(dup_contract).is_err());

    let mut dup_outpoint = valid.clone();
    dup_outpoint.contracts.push(TrackedContract {
        contract_id: [0xff; 32],
        outpoint: dup_outpoint.contracts[0].outpoint,
        txout: dup_outpoint.contracts[0].txout.clone(),
    });
    assert!(ContractUtxoTracker::import(dup_outpoint).is_err());

    let mut mismatched_txout = valid.clone();
    mismatched_txout.contracts[0].txout.value = Amount::from_sat(1);
    assert!(ContractUtxoTracker::import(mismatched_txout).is_err());

    let mut confirmed_in_mempool = valid.clone();
    confirmed_in_mempool.mempool.push(roll_ab);
    assert!(ContractUtxoTracker::import(confirmed_in_mempool).is_err());

    let mut conflicting_mempool = valid.clone();
    conflicting_mempool.mempool.push(c.settle("liquidate")?);
    assert!(ContractUtxoTracker::import(conflicting_mempool).is_err());

    // Unknown field in JSON fails closed.
    let mut json_val: serde_json::Value = serde_json::to_value(&valid)?;
    json_val
        .as_object_mut()
        .unwrap()
        .insert("unexpected".into(), serde_json::json!(true));
    let bad_json = serde_json::to_vec(&json_val)?;
    assert!(ContractUtxoTracker::import_json(&bad_json).is_err());

    // Non-canonical transaction hex (trailing byte) fails closed.
    let mut bad_hex_json: serde_json::Value = serde_json::to_value(&valid)?;
    let first_tx = bad_hex_json["mempool"][0].as_str().unwrap().to_owned();
    bad_hex_json["mempool"][0] = serde_json::Value::String(format!("{first_tx}00"));
    assert!(ContractUtxoTracker::import_json(&serde_json::to_vec(&bad_hex_json)?).is_err());

    // Sanity check clean struct/JSON import of untouched snapshot still passes.
    let _ = ContractUtxoTracker::import(TrackerSnapshot { ..valid })?;

    Ok(())
}

#[test]
fn restored_ready_and_multi_input_spend_track_exact_input_indices_and_rollback() -> Result<()> {
    let c1 = build_contract(
        Profile::Typed,
        OutPoint::new(Txid::from_byte_array([0x81; 32]), 0),
        100_000,
        None,
        None,
        60,
    )?;
    let c2 = build_contract(
        Profile::HashCover,
        OutPoint::new(Txid::from_byte_array([0x82; 32]), 0),
        150_000,
        None,
        None,
        61,
    )?;

    // Register contracts obtained through VerifiedContract::restore as well as verify_signed_contract.
    let c1_bytes = serde_json::to_vec(c1.ready.archive())?;
    let c1_restored = VerifiedContract::restore(
        &c1_bytes,
        c1.ready.outpoint(),
        &c1.ready.funding().output[0],
    )?;

    let anchor = BlockRef::new(499, BlockHash::from_byte_array([0xab; 32]));
    let mut tracker = ContractUtxoTracker::with_anchor(anchor);
    assert!(tracker.register(&c1_restored)?);
    assert!(tracker.register(&c2.ready)?);

    let b500 = make_block(
        500,
        anchor.hash,
        0,
        vec![
            attach_wallet_witnesses(c1_restored.funding()),
            attach_wallet_witnesses(c2.ready.funding()),
        ],
    );
    tracker.apply_block(500, &b500)?;
    assert_eq!(tracker.balance().confirmed, Amount::from_sat(250_000));

    // A joint close transaction spends an external coin at input 0, c1 at input 1, and c2 at input 2.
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
                previous_output: c1_restored.outpoint(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
            TxIn {
                previous_output: c2.ready.outpoint(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
        ],
        output: vec![TxOut {
            value: Amount::from_sat(248_000),
            script_pubkey: ScriptBuf::new_op_return([]),
        }],
    };
    let close_txid = joint_close.compute_txid();

    let b501 = make_block(501, b500.block_hash(), 0, vec![joint_close]);
    tracker.apply_block(501, &b501)?;

    let u1 = tracker.utxo(&c1.id).unwrap();
    let u2 = tracker.utxo(&c2.id).unwrap();
    assert_eq!(u1.status, ContractStatus::Spent);
    assert_eq!(u1.spend.unwrap().txid, close_txid);
    assert_eq!(u1.spend.unwrap().input_index, 1);
    assert_eq!(u2.status, ContractStatus::Spent);
    assert_eq!(u2.spend.unwrap().txid, close_txid);
    assert_eq!(u2.spend.unwrap().input_index, 2);
    assert_eq!(tracker.balance(), Balance::default());

    // Rolling back block 501 restores both contracts simultaneously.
    tracker.rollback_to(500)?;
    assert_eq!(
        tracker.utxo(&c1.id).unwrap().status,
        ContractStatus::Confirmed
    );
    assert_eq!(
        tracker.utxo(&c2.id).unwrap().status,
        ContractStatus::Confirmed
    );
    assert_eq!(tracker.balance().confirmed, Amount::from_sat(250_000));

    assert_snapshot_round_trip(&tracker)?;
    Ok(())
}

fn make_external_spend(outpoint: OutPoint, value_sats: u64, tag: u8) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::from_slice(&[[0xaa, tag, 0x01]]),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value_sats),
            script_pubkey: ScriptBuf::new_op_return([tag]),
        }],
    }
}

#[test]
fn balance_accounts_unconfirmed_splices_without_loss_or_double_counting() -> Result<()> {
    let a = build_contract(
        Profile::Typed,
        OutPoint::new(Txid::from_byte_array([0x91; 32]), 0),
        100_000,
        None,
        None,
        70,
    )?;
    let b = build_contract(Profile::Typed, a.ready.outpoint(), 99_000, None, None, 71)?;
    let reserve_spk = p2mr::payout(
        Profile::Typed,
        StatelessKey::fresh()?.public_key(),
        StatelessKey::fresh()?.public_key(),
    )?;
    let reserve = Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([0x92; 32]), 0),
        output: TxOut {
            value: Amount::from_sat(21_000),
            script_pubkey: reserve_spk,
        },
    };
    let c = build_contract(
        Profile::Typed,
        b.ready.outpoint(),
        119_000,
        Some(reserve),
        None,
        72,
    )?;

    let fund_a = attach_wallet_witnesses(a.ready.funding());
    let roll_ab = a.rollover_to(&b)?;
    let roll_bc = attach_wallet_witnesses(&b.rollover_to(&c)?);
    let exit_a = a.settle("repay")?;
    let exit_b = b.settle("repay")?;
    let exit_c = c.settle("liquidate")?;

    // 1. Unconfirmed funding immediately spent by an unconfirmed splice to an unregistered successor:
    // value must be preserved in `unconfirmed_spending`, not silently dropped.
    let mut tracker = ContractUtxoTracker::new();
    tracker.register(&a.ready)?;
    assert!(tracker.observe_mempool_tx(&fund_a)?);
    assert_eq!(
        tracker.balance(),
        Balance {
            confirmed: Amount::ZERO,
            unconfirmed: Amount::from_sat(100_000),
            spending: Amount::ZERO,
            unconfirmed_spending: Amount::ZERO,
        }
    );
    assert_eq!(tracker.balance().total(), Amount::from_sat(100_000));

    assert!(tracker.observe_mempool_tx(&roll_ab)?);
    assert_eq!(
        tracker.utxo(&a.id).unwrap().status,
        ContractStatus::Spending
    );
    assert_eq!(
        tracker.balance(),
        Balance {
            confirmed: Amount::ZERO,
            unconfirmed: Amount::ZERO,
            spending: Amount::ZERO,
            unconfirmed_spending: Amount::from_sat(100_000),
        }
    );
    assert_eq!(tracker.balance().total_unspent(), Amount::ZERO);
    assert_eq!(
        tracker.balance().total_spending(),
        Amount::from_sat(100_000)
    );
    assert_eq!(tracker.balance().total(), Amount::from_sat(100_000));

    // Late-registering successor B moves the lineage to B's unconfirmed output with zero double-counting.
    assert!(tracker.register(&b.ready)?);
    assert_eq!(
        tracker.balance(),
        Balance {
            confirmed: Amount::ZERO,
            unconfirmed: Amount::from_sat(99_000),
            spending: Amount::ZERO,
            unconfirmed_spending: Amount::ZERO,
        }
    );
    assert_eq!(tracker.balance().total(), Amount::from_sat(99_000));

    // Chaining another unconfirmed top-up splice B -> C (registered) accounts only for C (119k).
    assert!(tracker.register(&c.ready)?);
    assert!(tracker.observe_mempool_tx(&roll_bc)?);
    assert_eq!(
        tracker.balance(),
        Balance {
            confirmed: Amount::ZERO,
            unconfirmed: Amount::from_sat(119_000),
            spending: Amount::ZERO,
            unconfirmed_spending: Amount::ZERO,
        }
    );
    assert_eq!(tracker.balance().total(), Amount::from_sat(119_000));

    // Observing an unconfirmed exit of C moves only C (not A + B + C) into `unconfirmed_spending`.
    assert!(tracker.observe_mempool_tx(&exit_c)?);
    assert_eq!(
        tracker.balance(),
        Balance {
            confirmed: Amount::ZERO,
            unconfirmed: Amount::ZERO,
            spending: Amount::ZERO,
            unconfirmed_spending: Amount::from_sat(119_000),
        }
    );
    assert_eq!(tracker.balance().total(), Amount::from_sat(119_000));

    // Unwinding the mempool chain step by step restores exact lineage values.
    assert!(tracker.evict_mempool_tx(&exit_c.compute_txid()));
    assert_eq!(tracker.balance().unconfirmed, Amount::from_sat(119_000));
    assert_eq!(tracker.balance().total(), Amount::from_sat(119_000));

    assert!(tracker.evict_mempool_tx(&roll_bc.compute_txid()));
    assert_eq!(tracker.balance().unconfirmed, Amount::from_sat(99_000));
    assert_eq!(tracker.balance().total(), Amount::from_sat(99_000));

    // Unconfirmed funding spent by an unconfirmed exit is accounted in `unconfirmed_spending`.
    assert!(tracker.observe_mempool_tx(&exit_a)?);
    assert_eq!(
        tracker.balance(),
        Balance {
            confirmed: Amount::ZERO,
            unconfirmed: Amount::ZERO,
            spending: Amount::ZERO,
            unconfirmed_spending: Amount::from_sat(100_000),
        }
    );

    // 2. Confirmed predecessor A spent by an unconfirmed splice to registered B:
    // never double-counts A (100k) + B (99k).
    let anchor = BlockRef::new(9, BlockHash::from_byte_array([0x19; 32]));
    let mut conf_tracker = ContractUtxoTracker::with_anchor(anchor);
    conf_tracker.register(&a.ready)?;
    let b10 = make_block(10, anchor.hash, 0, vec![fund_a.clone()]);
    conf_tracker.apply_block(10, &b10)?;

    // Before B is registered, confirmed A spent by roll_ab is in `spending`.
    assert!(conf_tracker.observe_mempool_tx(&roll_ab)?);
    assert_eq!(
        conf_tracker.balance(),
        Balance {
            confirmed: Amount::ZERO,
            unconfirmed: Amount::ZERO,
            spending: Amount::from_sat(100_000),
            unconfirmed_spending: Amount::ZERO,
        }
    );

    // Once B is registered, B supersedes A in `unconfirmed` without double-counting A in `spending`.
    assert!(conf_tracker.register(&b.ready)?);
    assert_eq!(
        conf_tracker.balance(),
        Balance {
            confirmed: Amount::ZERO,
            unconfirmed: Amount::from_sat(99_000),
            spending: Amount::ZERO,
            unconfirmed_spending: Amount::ZERO,
        }
    );
    assert_eq!(
        conf_tracker.balance().total_unspent(),
        Amount::from_sat(99_000)
    );
    assert_eq!(conf_tracker.balance().total(), Amount::from_sat(99_000));

    // Adding unconfirmed exit_b moves B into `unconfirmed_spending`; confirming roll_ab
    // promotes B smoothly into confirmed `spending`.
    assert!(conf_tracker.observe_mempool_tx(&exit_b)?);
    assert_eq!(
        conf_tracker.balance(),
        Balance {
            confirmed: Amount::ZERO,
            unconfirmed: Amount::ZERO,
            spending: Amount::ZERO,
            unconfirmed_spending: Amount::from_sat(99_000),
        }
    );
    let b11 = make_block(11, b10.block_hash(), 0, vec![roll_ab]);
    conf_tracker.apply_block(11, &b11)?;
    assert_eq!(
        conf_tracker.balance(),
        Balance {
            confirmed: Amount::ZERO,
            unconfirmed: Amount::ZERO,
            spending: Amount::from_sat(99_000),
            unconfirmed_spending: Amount::ZERO,
        }
    );
    let b12 = make_block(12, b11.block_hash(), 0, vec![exit_b]);
    conf_tracker.apply_block(12, &b12)?;
    assert_eq!(conf_tracker.balance(), Balance::default());

    // Legacy 3-field Balance JSON deserializes cleanly with `unconfirmed_spending == 0`.
    let legacy_balance: Balance =
        serde_json::from_str(r#"{"confirmed":1000,"unconfirmed":2000,"spending":3000}"#)?;
    assert_eq!(
        legacy_balance,
        Balance {
            confirmed: Amount::from_sat(1_000),
            unconfirmed: Amount::from_sat(2_000),
            spending: Amount::from_sat(3_000),
            unconfirmed_spending: Amount::ZERO,
        }
    );

    // 3. Confirmed and unconfirmed contracts both leaving via terminal unconfirmed spends
    // populate `spending` and `unconfirmed_spending` independently without cross-contamination.
    let d_conf = build_contract(
        Profile::Typed,
        OutPoint::new(Txid::from_byte_array([0x93; 32]), 0),
        120_000,
        None,
        None,
        73,
    )?;
    let e_unconf = build_contract(
        Profile::HashCover,
        OutPoint::new(Txid::from_byte_array([0x94; 32]), 0),
        80_000,
        None,
        None,
        74,
    )?;
    let mut mixed_tracker = ContractUtxoTracker::with_anchor(anchor);
    mixed_tracker.register(&d_conf.ready)?;
    mixed_tracker.register(&e_unconf.ready)?;
    let mb10 = make_block(
        10,
        anchor.hash,
        5,
        vec![attach_wallet_witnesses(d_conf.ready.funding())],
    );
    mixed_tracker.apply_block(10, &mb10)?;
    assert!(mixed_tracker.observe_mempool_tx(&attach_wallet_witnesses(e_unconf.ready.funding()))?);
    assert_eq!(
        mixed_tracker.balance(),
        Balance {
            confirmed: Amount::from_sat(120_000),
            unconfirmed: Amount::from_sat(80_000),
            spending: Amount::ZERO,
            unconfirmed_spending: Amount::ZERO,
        }
    );
    let joint_exit = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: d_conf.ready.outpoint(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
            TxIn {
                previous_output: e_unconf.ready.outpoint(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
        ],
        output: vec![TxOut {
            value: Amount::from_sat(198_000),
            script_pubkey: ScriptBuf::new_op_return([2]),
        }],
    };
    assert!(mixed_tracker.observe_mempool_tx(&joint_exit)?);
    assert_eq!(
        mixed_tracker.balance(),
        Balance {
            confirmed: Amount::ZERO,
            unconfirmed: Amount::ZERO,
            spending: Amount::from_sat(120_000),
            unconfirmed_spending: Amount::from_sat(80_000),
        }
    );
    assert_eq!(
        mixed_tracker.balance().total_spending(),
        Amount::from_sat(200_000)
    );
    assert_eq!(mixed_tracker.balance().total(), Amount::from_sat(200_000));

    assert_snapshot_round_trip(&tracker)?;
    assert_snapshot_round_trip(&conf_tracker)?;
    assert_snapshot_round_trip(&mixed_tracker)?;
    Ok(())
}

#[test]
fn external_input_conflicts_in_block_and_mempool_evict_descendants_atomically() -> Result<()> {
    let wallet_coin = OutPoint::new(Txid::from_byte_array([0xa1; 32]), 0);
    let reserve_coin = OutPoint::new(Txid::from_byte_array([0xa2; 32]), 1);
    let other_coin = OutPoint::new(Txid::from_byte_array([0xa3; 32]), 0);

    let a = build_contract(Profile::Typed, wallet_coin, 100_000, None, None, 80)?;
    let a_alt = build_contract(Profile::HashCover, wallet_coin, 105_000, None, None, 81)?;
    let b = build_contract(Profile::Typed, a.ready.outpoint(), 99_000, None, None, 82)?;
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
            outpoint: reserve_coin,
            output: TxOut {
                value: Amount::from_sat(21_000),
                script_pubkey: reserve_spk,
            },
        }),
        None,
        83,
    )?;
    let d = build_contract(Profile::Typed, other_coin, 50_000, None, None, 84)?;

    let fund_a = attach_wallet_witnesses(a.ready.funding());
    let fund_a_alt = attach_wallet_witnesses(a_alt.ready.funding());
    let roll_ab = a.rollover_to(&b)?;
    let roll_bc = attach_wallet_witnesses(&b.rollover_to(&c)?);
    let exit_c = c.settle("repay")?;
    let fund_d = attach_wallet_witnesses(d.ready.funding());

    let wallet_sweep = make_external_spend(wallet_coin, 98_000, 1);
    let wallet_sweep_2 = make_external_spend(wallet_coin, 97_000, 2);
    let reserve_sweep = make_external_spend(reserve_coin, 20_000, 3);

    let anchor = BlockRef::new(99, BlockHash::from_byte_array([0x44; 32]));
    let mut tracker = ContractUtxoTracker::with_anchor(anchor);
    tracker.register(&a.ready)?;
    tracker.register(&a_alt.ready)?;
    tracker.register(&b.ready)?;
    tracker.register(&c.ready)?;
    tracker.register(&d.ready)?;

    // Seed unconfirmed chain fund_a -> roll_ab -> roll_bc -> exit_c plus independent fund_d.
    assert!(tracker.observe_mempool_tx(&fund_a)?);
    assert!(tracker.observe_mempool_tx(&roll_ab)?);
    assert!(tracker.observe_mempool_tx(&roll_bc)?);
    assert!(tracker.observe_mempool_tx(&exit_c)?);
    assert!(tracker.observe_mempool_tx(&fund_d)?);
    assert_eq!(tracker.mempool_txids().len(), 5);

    // 1. Self-contradictory mempool tx spending both wallet_coin (conflicting with fund_a)
    // and A's output (created by fund_a) is rejected atomically without evicting anything.
    let self_contradicting = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: wallet_coin,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
            TxIn {
                previous_output: a.ready.outpoint(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
        ],
        output: vec![TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::new_op_return([0xff]),
        }],
    };
    assert!(tracker.observe_mempool_tx(&self_contradicting).is_err());
    assert_eq!(tracker.mempool_txids().len(), 5);

    // Duplicate non-null input inside a single conflicting tx fails atomically in both mempool and block.
    let dup_input_sweep = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: wallet_coin,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
            TxIn {
                previous_output: wallet_coin,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
        ],
        output: vec![TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::new_op_return([0xfe]),
        }],
    };
    assert!(tracker.observe_mempool_tx(&dup_input_sweep).is_err());
    let bad_dup_input_block = make_block(100, anchor.hash, 9, vec![dup_input_sweep]);
    assert!(tracker.apply_block(100, &bad_dup_input_block).is_err());
    assert_eq!(tracker.tip(), Some(anchor));
    assert_eq!(tracker.mempool_txids().len(), 5);

    // 2. Invalid block containing wallet_sweep + duplicate txid fails atomically;
    // mempool must remain completely untouched.
    let bad_block = make_block(
        100,
        anchor.hash,
        0,
        vec![wallet_sweep.clone(), fund_d.clone(), fund_d.clone()],
    );
    assert!(tracker.apply_block(100, &bad_block).is_err());
    assert_eq!(tracker.tip(), Some(anchor));
    assert_eq!(tracker.mempool_txids().len(), 5);

    // Intra-block double spend of wallet_coin (wallet_sweep + fund_a in either order,
    // or two wallet sweeps) also fails atomically.
    let bad_double_1 = make_block(
        100,
        anchor.hash,
        1,
        vec![wallet_sweep.clone(), fund_a.clone()],
    );
    assert!(tracker.apply_block(100, &bad_double_1).is_err());
    let bad_double_2 = make_block(
        100,
        anchor.hash,
        2,
        vec![fund_a.clone(), wallet_sweep.clone()],
    );
    assert!(tracker.apply_block(100, &bad_double_2).is_err());
    let bad_double_3 = make_block(
        100,
        anchor.hash,
        3,
        vec![wallet_sweep.clone(), wallet_sweep_2.clone()],
    );
    assert!(tracker.apply_block(100, &bad_double_3).is_err());
    assert_eq!(tracker.tip(), Some(anchor));
    assert_eq!(tracker.mempool_txids().len(), 5);

    // 3. Valid block confirming unrelated wallet_sweep evicts fund_a and ALL its
    // transitive descendants (roll_ab, roll_bc, exit_c), while keeping fund_d intact.
    let b100 = make_block(100, anchor.hash, 4, vec![wallet_sweep.clone()]);
    tracker.apply_block(100, &b100)?;
    assert_eq!(tracker.mempool_txids(), vec![fund_d.compute_txid()]);
    assert_eq!(tracker.utxo(&a.id).unwrap().status, ContractStatus::Unseen);
    assert_eq!(tracker.utxo(&b.id).unwrap().status, ContractStatus::Unseen);
    assert_eq!(tracker.utxo(&c.id).unwrap().status, ContractStatus::Unseen);
    assert_eq!(
        tracker.utxo(&d.id).unwrap().status,
        ContractStatus::Unconfirmed
    );
    assert!(tracker.transaction(&wallet_sweep.compute_txid()).is_none());
    assert_eq!(tracker.balance().unconfirmed, Amount::from_sat(50_000));
    assert_eq!(tracker.balance().total(), Amount::from_sat(50_000));

    // 4. Mempool external-input conflict between two contracts sharing wallet_coin,
    // followed by an unrelated mempool wallet sweep evicting the active lineage.
    assert!(tracker.observe_mempool_tx(&fund_a)?);
    assert!(tracker.observe_mempool_tx(&roll_ab)?);
    assert!(tracker.observe_mempool_tx(&roll_bc)?);
    assert!(tracker.observe_mempool_tx(&exit_c)?);

    // Observing competing fund_a_alt (same external wallet_coin) replaces fund_a
    // and transitively evicts roll_ab, roll_bc, and exit_c.
    assert!(tracker.observe_mempool_tx(&fund_a_alt)?);
    assert_eq!(
        tracker.mempool_txids(),
        vec![fund_d.compute_txid(), fund_a_alt.compute_txid()]
    );
    assert_eq!(tracker.utxo(&a.id).unwrap().status, ContractStatus::Unseen);
    assert_eq!(
        tracker.utxo(&a_alt.id).unwrap().status,
        ContractStatus::Unconfirmed
    );

    // Observing an unrelated mempool wallet_sweep evicts fund_a_alt without retaining wallet_sweep.
    assert!(tracker.observe_mempool_tx(&wallet_sweep)?);
    assert_eq!(tracker.mempool_txids(), vec![fund_d.compute_txid()]);
    assert_eq!(
        tracker.utxo(&a_alt.id).unwrap().status,
        ContractStatus::Unseen
    );
    assert!(tracker.transaction(&wallet_sweep.compute_txid()).is_none());
    // Observing the same unrelated sweep again is a no-op once conflict is gone.
    assert!(!tracker.observe_mempool_tx(&wallet_sweep)?);

    // 5. Block transaction spending the external reserve input of an unconfirmed top-up splice
    // evicts the splice and its descendants while keeping earlier confirmed/unconfirmed ancestors.
    let b101 = make_block(
        101,
        b100.block_hash(),
        0,
        vec![fund_a.clone(), fund_d.clone()],
    );
    tracker.apply_block(101, &b101)?;
    assert!(tracker.observe_mempool_tx(&roll_ab)?);
    assert!(tracker.observe_mempool_tx(&roll_bc)?);
    assert!(tracker.observe_mempool_tx(&exit_c)?);

    // Confirming reserve_sweep invalidates roll_bc (which needs reserve_coin) and exit_c,
    // while roll_ab (spending only confirmed A) survives!
    let b102 = make_block(102, b101.block_hash(), 0, vec![reserve_sweep]);
    tracker.apply_block(102, &b102)?;
    assert_eq!(tracker.mempool_txids(), vec![roll_ab.compute_txid()]);
    assert_eq!(
        tracker.utxo(&a.id).unwrap().status,
        ContractStatus::Spending
    );
    assert_eq!(
        tracker.utxo(&b.id).unwrap().status,
        ContractStatus::Unconfirmed
    );
    assert_eq!(tracker.utxo(&c.id).unwrap().status, ContractStatus::Unseen);

    // 6. Conflicting with an already-confirmed tracked tx's external input is rejected
    // in both mempool and subsequent blocks, atomically.
    assert!(tracker.observe_mempool_tx(&fund_a_alt).is_err());
    let bad_confirmed_ext = make_block(103, b102.block_hash(), 0, vec![fund_a_alt.clone()]);
    assert!(tracker.apply_block(103, &bad_confirmed_ext).is_err());
    let bad_confirmed_sweep = make_block(103, b102.block_hash(), 1, vec![wallet_sweep]);
    assert!(tracker.apply_block(103, &bad_confirmed_sweep).is_err());
    assert_eq!(tracker.tip(), Some(block_ref(102, &b102)));

    // 7. Unrelated mempool tx spending both a confirmed-spent external input and a
    // mempool-watched external input fails atomically without evicting the mempool tx.
    let other_coin_2 = OutPoint::new(Txid::from_byte_array([0xa9; 32]), 0);
    let e1 = build_contract(Profile::Typed, other_coin_2, 60_000, None, None, 85)?;
    let e2 = build_contract(Profile::HashCover, other_coin_2, 61_000, None, None, 86)?;
    tracker.register(&e1.ready)?;
    tracker.register(&e2.ready)?;
    let fund_e1 = attach_wallet_witnesses(e1.ready.funding());
    let fund_e2 = attach_wallet_witnesses(e2.ready.funding());
    assert!(tracker.observe_mempool_tx(&fund_e1)?);
    let mixed_bad_sweep = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: wallet_coin, // already spent by confirmed fund_a
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
            TxIn {
                previous_output: other_coin_2, // spent by unconfirmed fund_e1
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
        ],
        output: vec![TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::new_op_return([0xee]),
        }],
    };
    assert!(tracker.observe_mempool_tx(&mixed_bad_sweep).is_err());
    assert_eq!(
        tracker.utxo(&e1.id).unwrap().status,
        ContractStatus::Unconfirmed
    );

    // 8. Snapshot import rejects mempool transactions conflicting on an external input.
    let mut bad_snap = tracker.export();
    bad_snap.mempool.push(fund_e2);
    assert!(ContractUtxoTracker::import(bad_snap).is_err());

    assert_snapshot_round_trip(&tracker)?;
    Ok(())
}

#[test]
fn loan_position_follows_verified_events_across_a_splice_race() -> Result<()> {
    use hdk::contract::position::Position;
    use std::num::NonZeroU32;
    let one = NonZeroU32::new(1).unwrap();
    let two = NonZeroU32::new(2).unwrap();
    let source = OutPoint::new(Txid::from_byte_array([0xb1; 32]), 2);
    let a = build_contract(Profile::Typed, source, 100_000, None, None, 90)?;
    let b = build_contract(Profile::Typed, a.ready.outpoint(), 99_000, None, None, 91)?;
    let c = build_contract(
        Profile::HashCover,
        b.ready.outpoint(),
        98_000,
        None,
        None,
        92,
    )?;
    let alternative = build_contract(Profile::Typed, a.ready.outpoint(), 96_000, None, None, 93)?;
    let choices = [&c.ready, &alternative.ready, &b.ready];
    let mut tracker = ContractUtxoTracker::new();
    tracker.register(&a.ready)?;
    assert!(tracker.loan_position(&a.ready, &choices).is_err());
    for next in choices {
        tracker.register(next)?;
    }
    assert!(
        tracker
            .loan_position(&a.ready, &[&b.ready, &b.ready])
            .is_err()
    );
    assert!(tracker.loan_position(&a.ready, &[&c.ready]).is_err());
    let view = |tracker: &ContractUtxoTracker| tracker.loan_position(&a.ready, &choices);
    let funding = attach_wallet_witnesses(a.ready.funding());
    let ab = a.rollover_to(&b)?;
    let bc = b.rollover_to(&c)?;
    let alt = a.rollover_to(&alternative)?;
    assert_eq!(view(&tracker)?.confirmed, Position::Unseen);
    tracker.observe_mempool_tx(&funding)?;
    tracker.observe_mempool_tx(&ab)?;
    tracker.observe_mempool_tx(&bc)?;
    assert_eq!(view(&tracker)?.confirmed, Position::Unseen);
    assert!(
        matches!(view(&tracker)?.projected,Position::Locked{contract_id, confirmations:0, collateral_sats:98_000,..} if contract_id==c.id)
    );
    let first = make_block(0, BlockHash::all_zeros(), 0, vec![funding]);
    tracker.apply_block(0, &first)?;
    let pending = view(&tracker)?;
    assert_eq!(pending.confirmed.event_at_depth(one), Some(a.event_id));
    assert_eq!(pending.confirmed.event_at_depth(two), None);
    assert_eq!(pending.projected.event_at_depth(one), None);

    // A transaction's base bytes can be correct even if its actual splice
    // witness is absent. The projection must not select that event.
    let mut unverified = tracker.clone();
    unverified.evict_mempool_tx(&ab.compute_txid());
    unverified.observe_mempool_tx(b.ready.funding())?;
    assert!(view(&unverified).is_err());

    let both = make_block(1, first.block_hash(), 0, vec![ab, bc]);
    tracker.apply_block(1, &both)?;
    assert_eq!(
        view(&tracker)?.confirmed.event_at_depth(one),
        Some(c.event_id)
    );
    assert_eq!(view(&tracker)?.projected, view(&tracker)?.confirmed);
    tracker.apply_block(2, &make_block(2, both.block_hash(), 0, vec![]))?;
    assert_eq!(
        view(&tracker)?.confirmed.event_at_depth(two),
        Some(c.event_id)
    );
    let mut restarted = ContractUtxoTracker::import_json(&tracker.export_json()?)?;
    let other = make_block(1, first.block_hash(), 1, vec![alt]);
    restarted.reorg(block_ref(0, &first), [(1, &other)])?;
    let changed = view(&restarted)?;
    assert_eq!(
        changed.confirmed.event_at_depth(one),
        Some(alternative.event_id)
    );
    assert_eq!(changed.confirmed.event_at_depth(two), None);
    let exit = alternative.settle("liquidate")?;
    restarted.observe_mempool_tx(&exit)?;
    let paying = view(&restarted)?;
    assert_eq!(paying.confirmed, changed.confirmed);
    assert!(matches!(
        paying.projected,
        Position::Spent {
            confirmations: 0,
            ..
        }
    ));
    restarted.apply_block(2, &make_block(2, other.block_hash(), 0, vec![exit]))?;
    let closed = view(&restarted)?;
    assert_eq!(closed.confirmed.event_at_depth(one), None);
    assert_eq!(closed.projected, closed.confirmed);
    assert!(matches!(
        closed.confirmed,
        Position::Spent {
            confirmations: 1,
            ..
        }
    ));
    Ok(())
}
