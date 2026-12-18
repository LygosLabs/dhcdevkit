//! Synthetic regtest branches share funding and the first sale.
use super::*;
use hdk::{
    bitcoin::{TxIn, Witness, absolute, transaction},
    ladder::{Delivery, Plan, Policy, VerifiedLadder},
};
use hdk_bdk::ladder::{Coin, Position};

const SECRET: [u8; 32] = [19; 32];

fn fixture(wallet: &mut Wallet) -> Result<(VerifiedLadder, Transaction)> {
    let mut address = || {
        wallet
            .reveal_next_address(KeychainKind::External)
            .script_pubkey()
    };
    let borrower = ExitSigner::fresh(Mode::Stateful, 8)?;
    let lender = ExitSigner::fresh(Mode::Stateful, 8)?;
    let signer = StatelessKey::fresh()?;
    let policy = Policy {
        profile: Profile::HashCover,
        id: [27; 32],
        oracle: signer.public_key(),
        borrower: borrower.public_key(),
        lender: lender.public_key(),
        collateral_sat: 200_000,
        lot_sat: 100_000,
        split_fee_sat: 1_000,
        repay_fee_sat: 2_000,
        repay_script: address(),
        delivery: Delivery::Fixed {
            fee_sat: 3_000,
            buyers: [("one".into(), address()), ("two".into(), address())].into(),
        },
    };
    let events = policy.announce(&SECRET, &signer)?;
    let plan = Plan::new(policy, events)?;
    // Synthetic P2WSH(OP_TRUE) prevout, unrelated to the descriptor wallet.
    let funding = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([8; 32]), 1),
            witness: Witness::from_slice(&[[0x51]]),
            ..Default::default()
        }],
        output: vec![plan.funding_output().clone()],
    };
    let bound = plan.bind(OutPoint::new(funding.compute_txid(), 0))?;
    let a = bound.approve(borrower)?;
    let b = bound.approve(lender)?;
    Ok((bound.finish(a, b)?, funding))
}

#[test]
fn split_replacement_restart_late_collection_and_reorg() -> Result<()> {
    let mut wallet = wallet()?;
    let (ladder, funding) = fixture(&mut wallet)?;
    let mut contracts = ContractUtxoTracker::new(wallet.local_chain());
    assert!(contracts.ladder(&ladder).is_err());
    assert!(contracts.register_ladder(&ladder)?);
    assert!(!contracts.register_ladder(&ladder)?);
    assert_eq!(
        contracts.ladder(&ladder)?.confirmed.position,
        Position::Unfunded
    );

    let (first, winner) = ladder.policy().event_ids(0)?;
    let (second, second_winner) = ladder.policy().event_ids(1)?;
    let sell = oracle::opening(&SECRET, &first, "sell");
    let split = ladder.split(0, sell)?;
    let last = ladder.split(1, oracle::opening(&SECRET, &second, "sell"))?;
    let repay = ladder.repay(1, oracle::opening(&SECRET, &second, "repay"))?;
    let lot = OutPoint::new(split.compute_txid(), 0);
    let next = OutPoint::new(split.compute_txid(), 1);
    let mut request = contracts.add_to_sync(SyncRequest::builder_at(1)).build();
    let watched = request.iter_outpoints().collect::<Vec<_>>();
    assert_eq!(watched.len(), 4);
    for point in [
        ladder.funding(),
        lot,
        next,
        OutPoint::new(last.compute_txid(), 0),
    ] {
        assert!(watched.contains(&point));
    }

    let tip = chain(&[1])?;
    shared_sync(
        &mut wallet,
        &mut contracts,
        &tip,
        mined(&tip, &[(1, &funding)]),
        1,
    )?;
    shared_sync(&mut wallet, &mut contracts, &tip, pending(2, &[&split]), 2)?;
    let view = contracts.ladder(&ladder)?;
    assert!(matches!(
        view.confirmed.position,
        Position::Locked(Coin { step: 0, .. })
    ));
    assert!(view.confirmed.outstanding.is_empty());
    let Position::Locked(balance) = view.projected.position else {
        panic!("missing successor")
    };
    assert_eq!(balance.outpoint, next);
    assert_eq!(balance.value.to_sat(), 100_000);
    assert_eq!(view.projected.outstanding[0].outpoint, lot);
    assert_eq!(view.projected.outstanding[0].value.to_sat(), 99_000);

    // Same transaction ID with a bad witness must never be classified by txid.
    let mut bad = split.clone();
    bad.input[0].witness = Witness::from_slice(&[[1]]);
    contracts.apply_update(&tip, &pending(3, &[&bad]), 3)?;
    assert!(contracts.ladder(&ladder).is_err());
    shared_sync(
        &mut wallet,
        &mut contracts,
        &tip,
        pending(4, &[&split, &last]),
        4,
    )?;
    assert_eq!(contracts.ladder(&ladder)?.projected.outstanding.len(), 2);
    assert!(
        contracts
            .apply_update(&tip, &pending(5, &[&last, &repay]), 5)
            .is_err()
    );
    assert_eq!(contracts.last_sync(), Some(4));
    shared_sync(&mut wallet, &mut contracts, &tip, pending(5, &[&repay]), 5)?;
    let replacement = contracts.ladder(&ladder)?.projected;
    assert!(matches!(
        replacement.position,
        Position::Repaid { step: 1, .. }
    ));
    assert_eq!(replacement.outstanding, view.projected.outstanding);

    let branch = chain(&[1, 2, 3])?;
    shared_sync(
        &mut wallet,
        &mut contracts,
        &branch,
        mined(&branch, &[(2, &split), (3, &repay)]),
        6,
    )?;
    assert_eq!(wallet.balance().confirmed.to_sat(), 98_000);
    contracts.checkpoint_keeping(1)?;
    let mut db = Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE wallet(state BLOB); CREATE TABLE contracts(state BLOB);")?;
    save(&mut db, &mut wallet, &mut contracts)?;
    let archive = ladder.archive()?;
    let pins = (ladder.policy().clone(), ladder.funding());
    drop((wallet, contracts, ladder));

    let (mut wallet, mut contracts) = load(&db)?;
    let ladder = VerifiedLadder::restore(&archive, &pins.0, pins.1)?;
    let view = contracts.ladder(&ladder)?;
    assert_eq!(view.confirmed, view.projected);
    assert!(matches!(
        view.confirmed.position,
        Position::Repaid { step: 1, .. }
    ));
    assert_eq!(view.confirmed.outstanding[0].outpoint, lot);
    let collect = ladder.deliver(0, "two", sell, oracle::opening(&SECRET, &winner, "two"))?;
    shared_sync(
        &mut wallet,
        &mut contracts,
        &branch,
        pending(7, &[&collect]),
        7,
    )?;
    let pending_delivery = contracts.ladder(&ladder)?;
    assert_eq!(pending_delivery.confirmed, view.confirmed);
    assert!(pending_delivery.projected.outstanding.is_empty());
    assert_eq!(pending_delivery.projected.delivered[0].buyer, "two");
    let paid = chain(&[1, 2, 3, 4])?;
    shared_sync(
        &mut wallet,
        &mut contracts,
        &paid,
        mined(&paid, &[(4, &collect)]),
        8,
    )?;
    assert_eq!(wallet.balance().confirmed.to_sat(), 194_000);
    let state = contracts.ladder(&ladder)?.confirmed;
    assert!(state.outstanding.is_empty());
    assert!(state.delivered[0].spend.status.is_confirmed());

    let fork = chain(&[1, 2, 33, 44, 55])?;
    shared_sync(
        &mut wallet,
        &mut contracts,
        &fork,
        mined(&fork, &[(3, &last)]),
        9,
    )?;
    let view = contracts.ladder(&ladder)?;
    assert_eq!(view.confirmed, view.projected);
    assert!(matches!(view.confirmed.position, Position::SoldOut(_)));
    assert!(view.confirmed.delivered.is_empty());
    assert_eq!(view.confirmed.outstanding.len(), 2);
    assert_eq!(view.confirmed.outstanding[0].outpoint, lot);
    assert_eq!(
        view.confirmed.outstanding[1].outpoint,
        OutPoint::new(last.compute_txid(), 0)
    );

    // Collection order is independent of sale order. Eviction reopens only
    // the affected lot and leaves the terminal borrower position unchanged.
    let newer = ladder.deliver(
        1,
        "one",
        oracle::opening(&SECRET, &second, "sell"),
        oracle::opening(&SECRET, &second_winner, "one"),
    )?;
    shared_sync(
        &mut wallet,
        &mut contracts,
        &fork,
        pending(10, &[&newer]),
        10,
    )?;
    let projected = contracts.ladder(&ladder)?.projected;
    assert_eq!(projected.position, view.confirmed.position);
    assert_eq!(projected.outstanding, view.confirmed.outstanding[..1]);
    assert_eq!(projected.delivered[0].step, 1);
    let mut eviction = Scan::default();
    eviction.evicted_ats.insert((newer.compute_txid(), 11));
    shared_sync(&mut wallet, &mut contracts, &fork, eviction, 11)?;
    assert_eq!(contracts.ladder(&ladder)?, view);
    Ok(())
}
