//! Real menus, independent approvals and recovery without loan signing keys.
use anyhow::Result;
use hdk::{
    bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid, hashes::Hash},
    ladder::{Delivery, Plan, Policy, Spend, VerifiedLadder},
    oracle,
    p2mr::Profile,
    signing::{ExitSigner, Mode, StatelessKey},
};

fn script(tag: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&hdk::bitcoin::WPubkeyHash::from_byte_array([tag; 20]))
}

fn exercise(profile: Profile, fixed: bool) -> Result<()> {
    let first = StatelessKey::fresh()?;
    let other = StatelessKey::fresh()?;
    let delivery = if fixed {
        Delivery::Fixed {
            fee_sat: 1_000,
            buyers: [("a".into(), script(1)), ("b".into(), script(2))].into(),
        }
    } else {
        Delivery::Registered {
            buyers: [
                ("a".into(), first.public_key()),
                ("b".into(), other.public_key()),
            ]
            .into(),
        }
    };
    let n = delivery.signatures_per_party(3)?;
    assert_eq!(n, if fixed { 12 } else { 6 });
    let borrower = ExitSigner::fresh(Mode::Stateful, n)?;
    let lender = ExitSigner::fresh(Mode::Stateful, n)?;
    let signer = StatelessKey::fresh()?;
    let secret = [17; 32];
    let policy = Policy {
        profile,
        id: [1; 32],
        oracle: signer.public_key(),
        borrower: borrower.public_key(),
        lender: lender.public_key(),
        collateral_sat: 300_000,
        lot_sat: 100_000,
        split_fee_sat: 2_000,
        repay_fee_sat: 3_000,
        repay_script: script(3),
        delivery,
    };
    for (collateral_sat, lot_sat, split_fee_sat) in [
        (300_000, 0, 2_000),
        (300_001, 100_000, 2_000),
        (300_000, 100_000, 99_999),
        (300_000, 100_000, u64::MAX),
        (6_500_000, 100_000, 2_000),
    ] {
        let invalid = Policy {
            collateral_sat,
            lot_sat,
            split_fee_sat,
            ..policy.clone()
        };
        assert!(invalid.stages().is_err());
    }
    let outpoint = OutPoint::new(Txid::from_byte_array([2; 32]), 3);
    let events = policy.announce(&secret, &signer)?;
    let plan = || Plan::new(policy.clone(), events.clone())?.bind(outpoint);
    let a = plan()?.approve(borrower)?;
    let b = plan()?.approve(lender)?;
    assert!(plan()?.finish(b.clone(), a.clone()).is_err());
    let backup = plan()?.finish(a, b)?.archive()?;
    let ready = VerifiedLadder::restore(&backup, &policy, outpoint)?;
    assert_eq!(ready.archive()?, backup);
    assert_eq!(ready.funding_output().value.to_sat(), 300_000);

    let mut wrong = policy.clone();
    wrong.repay_fee_sat += 1;
    assert!(VerifiedLadder::restore(&backup, &wrong, outpoint).is_err());
    assert!(Plan::new(wrong, events.clone()).is_err());
    assert!(VerifiedLadder::restore(&backup, &policy, OutPoint::new(outpoint.txid, 4)).is_err());
    let mut switched = events.clone();
    switched.swap(0, 1);
    assert!(Plan::new(policy.clone(), switched).is_err());
    // Even an authentic signature cannot authorize reusing a commitment
    // across stages, or removing a buyer from an agreed roster.
    let mut invalid = events.clone();
    let mut menu = invalid[1].winner.commitments.clone();
    menu.insert("a".into(), events[0].winner.commitments["a"]);
    let (_, id) = policy.event_ids(1)?;
    invalid[1].winner =
        oracle::Announcement::request(policy.oracle, &id, menu.clone())?.sign(&signer)?;
    assert!(Plan::new(policy.clone(), invalid.clone()).is_err());
    use hdk::bitcoin::hashes::sha256;
    menu.insert("a".into(), sha256::Hash::hash(&[]).to_byte_array());
    invalid[1].winner =
        oracle::Announcement::request(policy.oracle, &id, menu.clone())?.sign(&signer)?;
    assert!(Plan::new(policy.clone(), invalid.clone()).is_err());
    menu.remove("a");
    invalid[1].winner = oracle::Announcement::request(policy.oracle, &id, menu)?.sign(&signer)?;
    assert!(Plan::new(policy.clone(), invalid).is_err());

    let mut noncanonical = backup.clone();
    noncanonical.push(b' ');
    assert!(VerifiedLadder::restore(&noncanonical, &policy, outpoint).is_err());
    let mut corrupt = backup.clone();
    let i = corrupt.len() - 5;
    corrupt[i] = if corrupt[i] == b'f' { b'e' } else { b'f' };
    assert!(VerifiedLadder::restore(&corrupt, &policy, outpoint).is_err());
    assert!(VerifiedLadder::restore(&backup[..backup.len() - 1], &policy, outpoint).is_err());

    let mut next = outpoint;
    let mut sold = vec![];
    for step in 0..3 {
        let (main, winner) = policy.event_ids(step)?;
        let repay = oracle::opening(&secret, &main, "repay");
        let sale = oracle::opening(&secret, &main, "sell");
        assert!(ready.split(step, repay).is_err());
        assert!(ready.split((step + 1) % 3, sale).is_err());
        assert!(ready.repay(step, sale).is_err());
        let returned = ready.repay(step, repay)?;
        assert_eq!(returned.input[0].previous_output, next);
        assert_eq!(
            returned.output,
            [TxOut {
                value: Amount::from_sat((3 - step as u64) * 100_000 - 3000),
                script_pubkey: script(3)
            }]
        );
        assert_eq!(ready.identify(&returned)?, Spend::Repay { step });
        let split = ready.split(step, sale)?;
        assert_eq!(ready.identify(&split)?, Spend::Split { step });
        assert_eq!(split.input[0].previous_output, next);
        assert_eq!(split.output[0].value.to_sat(), 98_000);
        assert_eq!(
            split.compute_txid(),
            ready.split_template(step)?.compute_txid()
        );
        if step == 2 {
            assert_eq!(split.output.len(), 1);
        } else {
            assert_eq!(split.output[1].value.to_sat(), (2 - step as u64) * 100_000);
            next = OutPoint::new(split.compute_txid(), 1);
        }
        let mut diverted = split.clone();
        diverted.output.last_mut().unwrap().script_pubkey = script(9);
        assert!(ready.identify(&diverted).is_err());
        sold.push((step, split, sale, winner));
    }
    assert!(ready.split_template(3).is_err());
    // Collect only after the loan is exhausted. Both alternative histories
    // use the same txids for every split, even for repeat winners.
    for (step, split, sale, winner) in sold.into_iter().rev() {
        let won = oracle::opening(&secret, &winner, "a");
        let wrong = oracle::opening(&secret, &winner, "b");
        let mut payment = if fixed {
            assert!(ready.deliver(step, "a", sale, wrong).is_err());
            assert!(ready.deliver(step, "a", won, won).is_err());
            let alt = ready.deliver(step, "b", sale, wrong)?;
            assert_eq!(alt.output[0].script_pubkey, script(2));
            assert_eq!(
                alt.input[0].previous_output,
                OutPoint::new(split.compute_txid(), 0)
            );
            ready.deliver(step, "a", sale, won)?
        } else {
            let payout = TxOut {
                value: Amount::from_sat(97_000),
                script_pubkey: script(1),
            };
            assert!(ready.claim(step, "a", won, won, payout.clone()).is_err());
            assert!(ready.claim(step, "a", sale, wrong, payout.clone()).is_err());
            assert!(
                ready
                    .claim(step, "a", sale, won, payout.clone())?
                    .sign(&other)
                    .is_err()
            );
            assert!(
                ready
                    .claim(step, "a", sale, won, split.output[0].clone())
                    .is_err()
            );
            ready.claim(step, "a", sale, won, payout)?.sign(&first)?
        };
        assert_eq!(
            payment.input[0].previous_output,
            OutPoint::new(split.compute_txid(), 0)
        );
        assert_eq!(payment.output[0].script_pubkey, script(1));
        assert_eq!(payment.output[0].value.to_sat(), 97_000);
        assert_eq!(
            ready.identify(&payment)?,
            Spend::Delivery {
                step,
                buyer: "a".into()
            }
        );
        payment.output[0].script_pubkey = script(2);
        assert!(ready.identify(&payment).is_err());
        payment.output[0].script_pubkey = script(1);
        let mut stack = payment.input[0].witness.to_vec();
        stack.last_mut().unwrap()[1] ^= 1;
        payment.input[0].witness = hdk::bitcoin::Witness::from_slice(&stack);
        assert!(ready.identify(&payment).is_err());
        payment.input[0].witness.clear();
        assert!(ready.identify(&payment).is_err());
    }
    Ok(())
}

#[test]
fn fixed_paths() -> Result<()> {
    for profile in [Profile::Typed, Profile::HashCover] {
        exercise(profile, true)?;
    }
    Ok(())
}

#[test]
fn registered_paths() -> Result<()> {
    for profile in [Profile::Typed, Profile::HashCover] {
        exercise(profile, false)?;
    }
    Ok(())
}
