//! One real descriptor wallet, a signed HDK loan, and a transactional local store.
use anyhow::{Context, Result};
use bdk_chain::{
    BlockId, ConfirmationBlockTime, Merge, TxUpdate, local_chain::LocalChain,
    spk_client::SyncRequest,
};
use bdk_wallet::{KeychainKind, Update, Wallet};
use hdk::{
    bitcoin::{
        Amount, BlockHash, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid,
        bip32::{Xpriv, Xpub},
        constants::genesis_block,
        hashes::Hash,
        secp256k1::Secp256k1,
    },
    contract::{
        self, Archive, CreateOfferParams, PartyKeys, Reserve, Terms, VerifiedContract,
        delivery::{BackupAck, Role},
        external,
        funding::Funding,
        spend::{Spend, SpendClassification},
    },
    oracle,
    p2mr::{self, Profile},
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use hdk_bdk::{ChangeSet, ContractUtxoTracker, Error};
use rusqlite::Connection;

type Scan = TxUpdate<ConfirmationBlockTime>;

fn wallet() -> Result<Wallet> {
    let private = Xpriv::new_master(Network::Regtest, &[7; 32])?;
    let public = Xpub::from_priv(&Secp256k1::new(), &private);
    Ok(Wallet::create_single(format!("wpkh({public}/0/*)"))
        .network(Network::Regtest)
        .create_wallet_no_persist()?)
}

struct Loan {
    contract: VerifiedContract,
    funding: Transaction,
    repay: Transaction,
    joint: Transaction,
}

// Two genuine witnesses for the same payout, only one oracle decision.
fn loan(script_pubkey: ScriptBuf) -> Result<Loan> {
    loan_spending(
        script_pubkey,
        &StatelessKey::fresh()?,
        &StatelessKey::fresh()?,
        [8; 32],
    )
}

fn loan_spending(
    script_pubkey: ScriptBuf,
    primary: &StatelessKey,
    backup: &StatelessKey,
    event: [u8; 32],
) -> Result<Loan> {
    let profile = Profile::HashCover;
    let coin = Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([123; 32]), 0),
        output: TxOut {
            value: Amount::from_sat(104_000),
            script_pubkey: p2mr::payout(profile, primary.public_key(), backup.public_key())?,
        },
    };
    let oracle_key = StatelessKey::fresh()?;
    let fixture_key = [3; 32];
    let amount = Amount::from_sat(99_000);
    let borrower_output = TxOut {
        value: amount,
        script_pubkey,
    };
    let lender_output = TxOut {
        value: amount,
        script_pubkey: coin.output.script_pubkey.clone(),
    };
    let terms = Terms {
        profile,
        event_id: event,
        oracle: oracle_key.public_key(),
        source: coin.outpoint,
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes: [
            ("repay".into(), vec![borrower_output.clone()]),
            ("liquidate".into(), vec![lender_output]),
        ]
        .into(),
        timeout: None,
    };
    let announcement = oracle::announce(&fixture_key, &oracle_key, &event, terms.outcomes.keys())?;
    let a = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let b = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let (aj, bj) = (StatelessKey::fresh()?, StatelessKey::fresh()?);
    let offer = contract::create_offer(CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&a, &aj),
        lender: PartyKeys::new(&b, &bj),
        announcement,
        policy: None,
    })?
    .with_funding(Funding {
        inputs: vec![coin],
        change: vec![],
        fee_sats: 4_000,
    })?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, b)?;
    let sign = contract::sign_accept(&offer, id, &accept, a)?;
    let contract = contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        id,
    )?;

    // Simulate the two archive readbacks locally.
    let frame = wire::encode(contract.archive())?;
    let ack_a = BackupAck::after_readback(&contract, Role::Borrower, &aj, &frame)?;
    let ack_b = BackupAck::after_readback(&contract, Role::Lender, &bj, &frame)?;
    let request = external::finalize_request(&contract, &ack_a, &ack_b)?;
    let mut signed = request.funding().clone();
    contract.sign_payout_input(&mut signed, 0, profile, primary, backup.public_key())?;
    let funding = external::complete_finalize(request, &signed, &[])?;
    let repay = contract.settle("repay", oracle::opening(&fixture_key, &event, "repay"))?;
    let proposal = contract.cooperative_close(vec![borrower_output], 1_000)?;
    let signature = |key: &StatelessKey| {
        proposal
            .request(repay.compute_txid(), key.public_key())?
            .sign(key)
    };
    let joint = proposal.finalize(&signature(&aj)?, &signature(&bj)?)?;
    proposal.verify(&joint)?;
    assert_eq!(repay.compute_txid(), joint.compute_txid());
    assert_ne!(repay.compute_wtxid(), joint.compute_wtxid());
    Ok(Loan {
        contract,
        funding,
        repay,
        joint,
    })
}

fn chain(suffix: &[u8]) -> Result<LocalChain> {
    let (mut chain, _) =
        LocalChain::from_genesis_hash(genesis_block(Network::Regtest).block_hash());
    for (i, &tag) in suffix.iter().enumerate() {
        let _ = chain.insert_block(BlockId {
            height: (i + 1) as u32,
            hash: BlockHash::from_byte_array([tag; 32]),
        })?;
    }
    Ok(chain)
}

fn mined(chain: &LocalChain, entries: &[(u32, &Transaction)]) -> Scan {
    let mut scan = Scan::default();
    for &(height, tx) in entries {
        let block_id = chain.get(height).unwrap().block_id();
        scan.anchors.insert((
            ConfirmationBlockTime {
                block_id,
                confirmation_time: u64::from(height),
            },
            tx.compute_txid(),
        ));
        scan.txs.push(tx.clone().into());
    }
    scan
}

fn pending(time: u64, txs: &[&Transaction]) -> Scan {
    let mut scan = Scan::default();
    for &tx in txs {
        scan.txs.push(tx.clone().into());
        scan.seen_ats.insert((tx.compute_txid(), time));
    }
    scan
}

fn save(
    db: &mut Connection,
    wallet: &mut Wallet,
    contracts: &mut ContractUtxoTracker,
) -> Result<()> {
    let tx = db.transaction()?;
    if let Some(coins) = wallet.staged() {
        tx.execute(
            "INSERT INTO wallet VALUES (?)",
            [serde_json::to_vec(coins)?],
        )?;
    }
    if let Some(changes) = contracts.staged() {
        tx.execute(
            "INSERT INTO contracts VALUES (?)",
            [serde_json::to_vec(changes)?],
        )?;
    }
    tx.commit()?;
    wallet.take_staged();
    contracts.take_staged();
    Ok(())
}

fn load(db: &Connection) -> Result<(Wallet, ContractUtxoTracker)> {
    fn replay<C: Merge + serde::de::DeserializeOwned>(db: &Connection, query: &str) -> Result<C> {
        let mut merged = C::default();
        let mut statement = db.prepare(query)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            merged.merge(serde_json::from_slice(&row.get::<_, Vec<u8>>(0)?)?);
        }
        Ok(merged)
    }
    let coins = replay(db, "SELECT state FROM wallet ORDER BY rowid")?;
    let wallet = Wallet::load()
        .load_wallet_no_persist(coins)?
        .context("missing wallet")?;
    let changes: ChangeSet = replay(db, "SELECT state FROM contracts ORDER BY rowid")?;
    let contracts = ContractUtxoTracker::from_changeset(wallet.local_chain(), changes)?;
    Ok((wallet, contracts))
}

fn shared_sync(
    wallet: &mut Wallet,
    contracts: &mut ContractUtxoTracker,
    chain: &LocalChain,
    scan: Scan,
    at: u64,
) -> Result<()> {
    // Reject incomplete evidence before advancing the live wallet. The
    // preview shares its checkpoint chain with the wallet.
    let mut candidate = wallet.local_chain().clone();
    let _ = candidate.apply_update(chain.tip())?;
    contracts.apply_update(&candidate, &scan, at)?;
    wallet.apply_update(Update {
        chain: Some(chain.tip()),
        tx_update: scan,
        ..Default::default()
    })?;
    assert_eq!(wallet.local_chain(), &candidate);
    Ok(())
}

#[test]
fn wallet_commit_rolls_back_then_retries_and_reloads_the_exact_active_witness() -> Result<()> {
    let mut wallet = wallet()?;
    let script = wallet
        .reveal_next_address(KeychainKind::External)
        .script_pubkey();
    let loan = loan(script.clone())?;
    let mut contracts = ContractUtxoTracker::new(wallet.local_chain());
    assert!(contracts.register(&loan.contract)?);
    assert!(!contracts.register(&loan.contract)?);
    assert_eq!(contracts.sync_outpoints(), [loan.contract.outpoint()]);
    assert!(contracts.expected_spk_txids().is_empty());

    let mut db = Connection::open_in_memory()?;
    db.execute_batch(
        "CREATE TABLE wallet(state BLOB); CREATE TABLE contracts(state BLOB);
        CREATE TRIGGER deny_insert BEFORE INSERT ON contracts
        BEGIN SELECT RAISE(ABORT,'write failed'); END;",
    )?;
    let first = chain(&[1, 2])?;
    shared_sync(
        &mut wallet,
        &mut contracts,
        &first,
        mined(&first, &[(1, &loan.funding), (2, &loan.joint)]),
        10,
    )?;
    assert_eq!(wallet.balance().confirmed, Amount::from_sat(99_000));
    let observed = contracts
        .tracker()
        .observed_spend(&loan.contract, None)?
        .unwrap();
    assert_eq!(observed.transaction, &loan.joint);
    assert!(matches!(
        observed.classification,
        SpendClassification::Unclassified { .. }
    ));
    let before = contracts.staged().unwrap().clone();
    assert!(save(&mut db, &mut wallet, &mut contracts).is_err());
    assert!(wallet.staged().is_some());
    assert_eq!(contracts.staged(), Some(&before));
    assert_eq!(
        db.query_row("SELECT count(*) FROM wallet", [], |r| r.get::<_, i64>(0))?,
        0
    );
    db.execute_batch("DROP TRIGGER deny_insert")?;
    save(&mut db, &mut wallet, &mut contracts)?;
    assert!(wallet.staged().is_none() && contracts.staged().is_none());
    drop((wallet, contracts));

    let (mut wallet, mut contracts) = load(&db)?;
    assert_eq!(
        contracts.tracker().transaction(&loan.joint.compute_txid()),
        Some(&loan.joint)
    );
    assert!(contracts.staged().is_none());
    let builder = SyncRequest::builder_at(20)
        .chain_tip(wallet.latest_checkpoint())
        .spks([script.clone()]);
    let mut request = contracts.add_to_sync(builder).build();
    assert_eq!(
        request.iter_outpoints().collect::<Vec<_>>(),
        [loan.contract.outpoint()]
    );
    let scripts: Vec<_> = request.iter_spks_with_expected_txids().collect();
    assert_eq!(scripts.len(), 2);
    assert_eq!(scripts[0].spk, script);
    assert_eq!(scripts[1].spk, loan.contract.collateral().script_pubkey);
    assert_eq!(scripts[1].expected_txids.len(), 2);
    assert!(
        scripts[1]
            .expected_txids
            .contains(&loan.funding.compute_txid())
    );
    assert!(
        scripts[1]
            .expected_txids
            .contains(&loan.joint.compute_txid())
    );

    let fork = chain(&[1, 22, 23])?;
    let mut incomplete = mined(&fork, &[(2, &loan.repay)]);
    incomplete.txs.clear();
    assert!(
        shared_sync(
            &mut wallet,
            &mut contracts,
            &fork,
            incomplete,
            request.start_time(),
        )
        .is_err()
    );
    assert_eq!(wallet.local_chain(), &first);
    assert!(wallet.staged().is_none() && contracts.staged().is_none());
    shared_sync(
        &mut wallet,
        &mut contracts,
        &fork,
        mined(&fork, &[(2, &loan.repay)]),
        request.start_time(),
    )?;
    assert_eq!(contracts.checkpoint_keeping(1)?, 2);
    save(&mut db, &mut wallet, &mut contracts)?;
    drop((wallet, contracts));
    let (wallet, contracts) = load(&db)?;
    assert_eq!(wallet.balance().confirmed, Amount::from_sat(99_000));
    assert_eq!(contracts.tracker().balance().total(), Amount::ZERO);
    let observed = contracts
        .tracker()
        .observed_spend(&loan.contract, None)?
        .unwrap();
    assert_eq!(observed.transaction, &loan.repay);
    assert_eq!(observed.wtxid, loan.repay.compute_wtxid());
    assert_eq!(observed.info.status.confirmations(), 2);
    assert!(
        matches!(observed.classification.canonical(), Some(Spend::Outcome{label,..}) if label == "repay")
    );
    assert_eq!(contracts.last_sync(), Some(20));
    Ok(())
}

#[test]
fn mempool_eviction_substitution_external_conflict_and_timestamp_replay() -> Result<()> {
    let mut wallet = wallet()?;
    let script = wallet
        .reveal_next_address(KeychainKind::External)
        .script_pubkey();
    let (primary, backup) = (StatelessKey::fresh()?, StatelessKey::fresh()?);
    let loan = loan_spending(script.clone(), &primary, &backup, [8; 32])?;
    let competing = loan_spending(script, &primary, &backup, [9; 32])?.funding;
    let mut tracker = ContractUtxoTracker::new(wallet.local_chain());
    let chain = wallet.local_chain();
    tracker.register(&loan.contract)?;
    tracker.apply_update(chain, &pending(1, &[&loan.funding, &loan.joint]), 1)?;
    assert_eq!(
        tracker.tracker().balance().unconfirmed_spending.to_sat(),
        100_000
    );
    tracker.apply_update(chain, &pending(2, &[&loan.repay]), 2)?;
    assert_eq!(
        tracker
            .tracker()
            .observed_spend(&loan.contract, None)?
            .unwrap()
            .transaction,
        &loan.repay
    );
    let mut removal = Scan::default();
    removal.evicted_ats.insert((loan.repay.compute_txid(), 3));
    tracker.apply_update(chain, &removal, 3)?;
    assert_eq!(
        tracker.expected_spk_txids(),
        [(
            loan.contract.collateral().script_pubkey.clone(),
            loan.funding.compute_txid()
        )]
    );
    let saved = tracker.take_staged().unwrap();
    let mut tracker = ContractUtxoTracker::from_changeset(chain, saved)?;
    assert!(matches!(
        tracker.apply_update(chain, &pending(2, &[&loan.joint]), 2),
        Err(Error::StaleUpdate)
    ));
    assert!(matches!(
        tracker.apply_update(chain, &pending(2, &[&loan.joint]), 4),
        Err(Error::StaleUpdate)
    ));
    assert!(tracker.staged().is_none());
    tracker.apply_update(chain, &pending(4, &[&loan.joint]), 4)?;
    // A second genuine funding signature spends the same wallet coin. Seeing
    // both transactions in one mempool snapshot is contradictory.
    assert!(matches!(
        tracker.apply_update(chain, &pending(5, &[&loan.funding, &competing]), 5),
        Err(Error::ConflictingTransaction(_))
    ));
    assert_eq!(tracker.tracker().mempool_txids().len(), 2);
    // A replacement alone evicts the entire lineage. The unregistered
    // contract's funding remains the wallet's responsibility.
    tracker.apply_update(chain, &pending(5, &[&competing]), 5)?;
    assert!(tracker.expected_spk_txids().is_empty());
    assert!(tracker.tracker().mempool_txids().is_empty());
    assert!(
        tracker
            .tracker()
            .transaction(&competing.compute_txid())
            .is_none()
    );
    Ok(())
}

#[test]
fn incomplete_and_conflicting_updates_never_replace_the_last_valid_stage() -> Result<()> {
    let mut wallet = wallet()?;
    let loan = loan(
        wallet
            .reveal_next_address(KeychainKind::External)
            .script_pubkey(),
    )?;
    let mut tracker = ContractUtxoTracker::new(wallet.local_chain());
    tracker.register(&loan.contract)?;
    let first = chain(&[1, 2])?;
    let fork = chain(&[1, 3])?;
    tracker.apply_update(
        &first,
        &mined(&first, &[(1, &loan.funding), (2, &loan.joint)]),
        1,
    )?;
    let saved = tracker.staged().unwrap().clone();
    assert!(matches!(
        ContractUtxoTracker::from_changeset(&fork, saved.clone()),
        Err(Error::InconsistentSnapshot)
    ));
    assert!(matches!(
        ContractUtxoTracker::from_changeset(&first, ChangeSet::default()),
        Err(Error::InconsistentSnapshot)
    ));
    let exit_id = loan.repay.compute_txid();
    let mut missing = mined(&fork, &[(2, &loan.repay)]);
    missing.txs.clear();
    assert!(
        matches!(tracker.apply_update(&fork, &missing, 2), Err(Error::MissingTransaction(id)) if id == exit_id)
    );
    let mut stripped = loan.repay.clone();
    stripped.input[0].witness.clear();
    assert!(
        matches!(tracker.apply_update(&fork, &mined(&fork, &[(2,&stripped)]), 2), Err(Error::MissingTransaction(id)) if id == exit_id)
    );
    let mut conflicting = mined(&fork, &[(2, &loan.repay)]);
    conflicting.txs.push(loan.joint.clone().into());
    assert!(
        matches!(tracker.apply_update(&fork, &conflicting, 2), Err(Error::ConflictingTransaction(id)) if id == exit_id)
    );
    assert!(
        matches!(tracker.apply_update(&first, &mined(&first,&[(2, &loan.repay)]), 2), Err(Error::ConflictingTransaction(id)) if id == exit_id)
    );
    assert!(
        matches!(tracker.apply_update(&fork, &mined(&first,&[(2, &loan.joint)]), 2), Err(Error::InvalidPosition(id)) if id == exit_id)
    );
    let mut floating = Scan::default();
    let mut wrong = loan.contract.collateral().clone();
    wrong.value -= Amount::ONE_SAT;
    floating.txouts.insert(loan.contract.outpoint(), wrong);
    assert!(matches!(
        tracker.apply_update(&fork, &floating, 2),
        Err(Error::ConflictingTransaction(_))
    ));
    let mut sparse = chain(&[1])?;
    let _ = sparse.insert_block(BlockId {
        height: 3,
        hash: BlockHash::from_byte_array([7; 32]),
    })?;
    assert!(matches!(
        tracker.apply_update(&sparse, &Scan::default(), 2),
        Err(Error::MissingCheckpoint(2))
    ));
    assert_eq!(tracker.staged(), Some(&saved));
    assert_eq!(tracker.tracker().transaction(&exit_id), Some(&loan.joint));
    tracker.checkpoint_keeping(0)?;
    assert!(matches!(
        tracker.apply_update(&fork, &mined(&fork, &[(2, &loan.repay)]), 2),
        Err(Error::NoCommonBlock)
    ));
    assert_eq!(tracker.tracker().transaction(&exit_id), Some(&loan.joint));
    Ok(())
}

#[test]
fn late_discovery_requires_rescan_and_same_block_children_need_consensus_order() -> Result<()> {
    let mut wallet = wallet()?;
    let loan = loan(
        wallet
            .reveal_next_address(KeychainKind::External)
            .script_pubkey(),
    )?;
    let tip = chain(&[1])?;
    let mut late = ContractUtxoTracker::new(&tip);
    late.register(&loan.contract)?;
    let ordered = mined(&tip, &[(1, &loan.funding), (1, &loan.repay)]);
    assert!(matches!(
        late.apply_update(&tip, &ordered, 1),
        Err(Error::RescanRequired(_))
    ));
    let mut fresh = ContractUtxoTracker::new(wallet.local_chain());
    fresh.register(&loan.contract)?;
    let mut reversed = ordered.clone();
    reversed.txs.reverse();
    assert!(fresh.apply_update(&tip, &reversed, 1).is_err());
    assert!(fresh.expected_spk_txids().is_empty());
    fresh.apply_update(&tip, &ordered, 2)?;
    assert_eq!(
        fresh
            .tracker()
            .utxo(&loan.contract.id())
            .unwrap()
            .spent_by(),
        Some(loan.repay.compute_txid())
    );
    // A full repeat of the same confirmed evidence is harmless.
    fresh.apply_update(&tip, &ordered, 3)?;
    assert_eq!(fresh.tracker().balance().total(), Amount::ZERO);
    fresh.apply_update(wallet.local_chain(), &Scan::default(), 4)?;
    assert!(fresh.expected_spk_txids().is_empty());
    Ok(())
}

mod ladder;
mod regtest;
