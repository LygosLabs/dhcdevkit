//! Each participant rebuilds its own request from serialized contract messages.
use anyhow::Result;
use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid, hashes::Hash};
use hdk::{
    contract::{
        self, Archive, ContractError, Offer, PartyKeys, Terms, Timeout,
        external::{self, Exit, accept_request, complete_accept, complete_sign, sign_request},
    },
    oracle,
    p2mr::Profile,
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};

const OPENING_KEY: oracle::Digest = [5; 32];

fn setup(timeout: bool) -> Result<(Offer, ExitSigner, ExitSigner)> {
    let oracle_key = StatelessKey::fresh()?;
    let payout = TxOut {
        value: Amount::from_sat(99_000),
        script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
    };
    // Identical payouts still require distinct signatures for the two leaves.
    let terms = Terms {
        profile: Profile::HashCover,
        event_id: [7; 32],
        oracle: oracle_key.public_key(),
        source: OutPoint::new(Txid::from_byte_array([13; 32]), 1),
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes: [
            ("timeout".into(), vec![payout.clone()]),
            ("repay".into(), vec![payout.clone()]),
        ]
        .into(),
        timeout: timeout.then_some(Timeout {
            height: 318,
            outputs: vec![payout],
        }),
    };
    let announcement = oracle::announce(
        &OPENING_KEY,
        &oracle_key,
        &terms.event_id,
        terms.outcomes.keys(),
    )?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement,
        policy: None,
    })?;
    Ok((offer, lender, borrower))
}

#[test]
fn independent_reviews_match_the_exits_recovered_from_the_archive() -> Result<()> {
    let (offer, lender, borrower) = setup(true)?;
    let approved = offer.id()?;
    let coordinator = accept_request(&offer, approved)?;
    let offer_frame = wire::encode(&offer)?;
    let lender_offer = wire::decode(&offer_frame, approved)?;
    let lender_request = accept_request(&lender_offer, approved)?;
    assert_eq!(lender_request.funding(), coordinator.funding());
    assert!(lender_request.exits().eq(coordinator.exits()));
    assert_eq!(
        lender_request
            .exits()
            .map(|(exit, _)| exit)
            .collect::<Vec<_>>(),
        [
            Exit::Outcome("repay"),
            Exit::Outcome("timeout"),
            Exit::Timeout
        ]
    );
    let reply = wire::encode(&lender_request.sign(lender)?)?;
    let accepted = complete_accept(coordinator, wire::decode(&reply, approved)?)?;

    let coordinator = sign_request(&offer, approved, &accepted)?;
    let borrower_offer = wire::decode(&offer_frame, approved)?;
    let borrower_accept = wire::decode(&wire::encode(&accepted)?, approved)?;
    let borrower_request = sign_request(&borrower_offer, approved, &borrower_accept)?;
    assert_eq!(borrower_request.funding(), lender_request.funding());
    assert!(borrower_request.exits().eq(lender_request.exits()));
    let reply = wire::encode(&borrower_request.sign(borrower)?)?;
    let signed = complete_sign(coordinator, wire::decode(&reply, approved)?)?;

    let archive = Archive {
        offer,
        accept: accepted,
        sign: signed,
    };
    let backup = wire::encode(&archive)?;
    let ready = contract::verify_signed_contract(wire::decode(&backup, approved)?, approved)?;
    assert_eq!(ready.funding(), borrower_request.funding());
    for (exit, unsigned) in borrower_request.exits() {
        let mut tx = match exit {
            Exit::Outcome(label) => {
                let opening = oracle::opening(&OPENING_KEY, &borrower_offer.terms.event_id, label);
                ready.settle(label, opening)?
            }
            Exit::Timeout => ready.timeout()?,
        };
        assert!(!tx.input[0].witness.is_empty());
        tx.input[0].witness.clear();
        assert_eq!(&tx, unsigned);
    }
    Ok(())
}

#[test]
fn unapproved_offer_and_wrong_role_cannot_sign() -> Result<()> {
    let (offer, lender, borrower) = setup(false)?;
    let approved = offer.id()?;
    let mut altered = offer.clone();
    altered.terms.source.vout += 1;
    assert!(matches!(
        accept_request(&altered, approved),
        Err(ContractError::UnapprovedOffer)
    ));
    let request = accept_request(&offer, approved)?;
    assert_eq!(request.exits().count(), 2);
    assert!(matches!(
        request.sign(borrower),
        Err(ContractError::Signing(_))
    ));
    let accept = request.sign(lender)?;
    assert!(matches!(
        sign_request(&altered, approved, &accept),
        Err(ContractError::UnapprovedOffer)
    ));
    let unrelated = ExitSigner::fresh(Mode::Stateful, offer.terms.exit_count())?;
    assert!(
        sign_request(&offer, approved, &accept)?
            .sign(unrelated)
            .is_err()
    );
    Ok(())
}

#[test]
fn coordinator_and_borrower_check_untrusted_replies() -> Result<()> {
    let (offer, lender, borrower) = setup(true)?;
    let approved = offer.id()?;
    let accept = accept_request(&offer, approved)?.sign(lender)?;
    let mut wrong_id = accept.clone();
    wrong_id.offer_id[0] ^= 1;
    let mut partial = accept.clone();
    partial.lender.pop();
    let mut reordered = accept.clone();
    reordered.lender.swap(0, 1);
    for bad in [wrong_id, partial, reordered] {
        assert!(matches!(
            sign_request(&offer, approved, &bad),
            Err(ContractError::InvalidAccept(_))
        ));
        assert!(matches!(
            complete_accept(accept_request(&offer, approved)?, bad),
            Err(ContractError::InvalidAccept(_))
        ));
    }

    let sign = sign_request(&offer, approved, &accept)?.sign(borrower)?;
    let mut wrong_id = sign.clone();
    wrong_id.offer_id[0] ^= 1;
    let mut extra = sign.clone();
    extra.borrower.push(sign.borrower[0].clone());
    let mut wrong_key = sign.clone();
    wrong_key.borrower[2] = accept.lender[2].clone();
    for bad in [wrong_id, extra, wrong_key] {
        assert!(matches!(
            complete_sign(sign_request(&offer, approved, &accept)?, bad),
            Err(ContractError::InvalidSign(_))
        ));
    }
    Ok(())
}

#[test]
fn custom_signer_can_use_only_the_reviewed_batch_and_context() -> Result<()> {
    use hdk::contract::Accept;
    use hdk::signing::{Key, Signature};
    let (mut offer, _, borrower) = setup(false)?;
    let key = shrincs::keygen(&[8; 48], shrincs::TreeStructure::Balanced { depth: 1 })?;
    offer.lender.exits = Key(key.public);
    let approved = offer.id()?;
    let req = accept_request(&offer, approved)?;
    let (ctx, messages) = req.signing_data();
    assert_eq!(messages.len(), 2);
    let mut signatures = Vec::new();
    for (i, msg) in messages.iter().enumerate() {
        let signature = shrincs::sign(msg, ctx, &key.secret, Some(i as u64), None)?;
        signatures.push(Signature(signature.as_bytes().to_vec()));
    }
    let accept = complete_accept(
        req,
        Accept {
            offer_id: approved,
            lender: signatures,
        },
    )?;
    let sign = sign_request(&offer, approved, &accept)?.sign(borrower)?;
    contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        approved,
    )?;
    Ok(())
}

#[test]
fn coin_selection_and_offer_validation_agree_on_the_funding_target() -> Result<()> {
    use hdk::contract::{Reserve, funding::Funding};
    let (offer, _, _) = setup(false)?;
    let sat = Amount::from_sat;
    let fee = 500;
    let terms = &offer.terms;
    let base = terms.funding_requirements(fee, &[])?;
    assert_eq!(base.funding_fee, sat(fee));
    // The exit fee comes out of the lock. Add only the funding fee here.
    assert_eq!(base.required, sat(100_500));
    let mut change = terms.outcomes["repay"][0].clone();
    change.value = base.change(sat(105_000))?;
    assert_eq!(change.value, sat(4_500));
    let target = terms.funding_requirements(fee, std::slice::from_ref(&change))?;
    assert_eq!(target.change(sat(105_000))?, Amount::ZERO);
    let mut plan = Funding {
        inputs: vec![Reserve {
            outpoint: terms.source,
            output: TxOut {
                value: sat(104_999),
                script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(
                    [18; 20],
                )),
            },
        }],
        fee_sats: fee,
        change: vec![change],
    };
    for error in [
        target.change(sat(104_999)).unwrap_err(),
        offer.clone().with_funding(plan.clone()).unwrap_err(),
    ] {
        assert!(
            matches!(error, ContractError::InsufficientFunds { required, available }
            if required == sat(105_000) && available == sat(104_999))
        );
    }
    for invalid in [0, u64::MAX, Amount::MAX_MONEY.to_sat()] {
        assert!(matches!(
            terms.funding_requirements(invalid, &[]),
            Err(ContractError::InvalidFundingInput(_))
        ));
    }
    assert!(matches!(
        target.change(sat(u64::MAX)),
        Err(ContractError::InvalidFundingInput(_))
    ));
    plan.inputs[0].output.value = sat(105_000);
    offer.with_funding(plan)?;
    Ok(())
}

#[test]
fn require_independent_readbacks_before_releasing_funding() -> Result<()> {
    use hdk::contract::{
        Reserve,
        delivery::{BackupAck, Role},
        funding::Funding,
    };
    let (mut offer, lender, borrower) = setup(false)?;
    let (b, l) = (StatelessKey::fresh()?, StatelessKey::fresh()?);
    offer.borrower.joint = b.public_key();
    offer.lender.joint = l.public_key();
    let wallet = StatelessKey::fresh()?;
    let backup = StatelessKey::fresh()?.public_key();
    let profile = offer.terms.profile;
    let coin = Reserve {
        outpoint: offer.terms.source,
        output: TxOut {
            value: Amount::from_sat(100_500),
            script_pubkey: hdk::p2mr::payout(profile, wallet.public_key(), backup)?,
        },
    };
    let offer = offer.with_funding(Funding {
        inputs: vec![coin],
        fee_sats: 500,
        change: vec![],
    })?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
    let ready = contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        id,
    )?;
    let saved = wire::encode(ready.archive())?;
    assert!(BackupAck::after_readback(&ready, Role::Lender, &b, &saved).is_err());
    assert!(
        BackupAck::after_readback(&ready, Role::Lender, &l, &saved[..saved.len() - 1]).is_err()
    );
    let a = BackupAck::after_readback(&ready, Role::Borrower, &b, &saved)?;
    let z = BackupAck::after_readback(&ready, Role::Lender, &l, &saved)?;
    let ack = wire::encode(&z)?;
    let from_backup = contract::VerifiedContract::restore_pinned(
        &saved,
        id,
        ready.outpoint(),
        ready.collateral(),
    )?;
    let psbt = from_backup.funding_after_backups(&wire::decode(&ack, id)?, &a)?;
    assert_eq!(psbt.unsigned_tx, *ready.funding());
    assert!(matches!(
        ready.funding_after_backups(&a, &a),
        Err(ContractError::InvalidBackup(_))
    ));
    let request = || external::finalize_request(&from_backup, &z, &a);
    assert_eq!(request()?.funding(), &psbt);
    assert!(matches!(
        external::complete_finalize(request()?, &psbt, &[]),
        Err(ContractError::InvalidFundingWitness(_))
    ));
    let mut signed = external::finalize_request(&ready, &a, &z)?.into_funding();
    ready.sign_payout_input(&mut signed, 0, profile, &wallet, backup)?;
    let tx = external::complete_finalize(request()?, &signed, &[])?;
    assert_eq!(tx, ready.finalize_funding(&signed, &[])?);
    ready.verify_signed_funding(&tx, &[])?;
    signed.unsigned_tx.output[0].value = Amount::from_sat(99_999);
    assert!(matches!(
        external::complete_finalize(request()?, &signed, &[]),
        Err(ContractError::PsbtMismatch(_))
    ));
    assert!(matches!(
        ready.timeout(),
        Err(ContractError::TimeoutUnavailable)
    ));
    assert!(matches!(
        ready.settle("repay", [0; 32]),
        Err(ContractError::InvalidAttestation(_))
    ));
    let mut broken = a.clone();
    broken.role = Role::Lender;
    assert!(ready.verify_backups(&broken, &a).is_err());
    let mut broken = z.clone();
    broken.archive_sha256[1] ^= 1;
    assert!(ready.funding_after_backups(&broken, &a).is_err());
    let mut broken = z.clone();
    broken.offer_id[2] ^= 1;
    assert!(ready.verify_backups(&a, &broken).is_err());
    let mut broken = z;
    broken.signature.0[37] ^= 1;
    assert!(ready.funding_after_backups(&a, &broken).is_err());
    Ok(())
}

#[test]
fn identical_payouts_have_one_txid_but_distinct_verified_outcomes() -> Result<()> {
    use hdk::contract::spend::Spend;
    let (offer, l, b) = setup(true)?;
    let estimate = offer.estimate(Mode::Stateful, Mode::Stateful)?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, l)?;
    let sign = contract::sign_accept(&offer, id, &accept, b)?;
    let ready = contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        id,
    )?;
    let settle = |label| ready.settle(label, oracle::opening(&OPENING_KEY, &[7; 32], label));
    let repay = settle("repay")?;
    let other = settle("timeout")?;
    assert_eq!(repay.compute_txid(), other.compute_txid());
    assert_ne!(repay.compute_wtxid(), other.compute_wtxid());
    for (tx, label) in [(&repay, "repay"), (&other, "timeout")] {
        assert_eq!(
            ready.identify_spend(tx, None)?,
            Spend::Outcome {
                label: label.into(),
                oracles: vec![0]
            }
        );
    }
    let timeout = ready.timeout()?;
    assert_eq!(
        ready.identify_spend(&timeout, None)?,
        Spend::Timeout { height: 318 }
    );
    assert_eq!(
        estimate.exits.last().unwrap().threshold_vbytes,
        timeout.vsize()
    );
    let mut unsigned = repay;
    unsigned.input[0].witness.clear();
    assert!(ready.identify_spend(&unsigned, None).is_err());
    Ok(())
}

#[test]
fn oversized_stateless_archive_is_detected_before_signing() -> Result<()> {
    let (mut offer, _, _) = setup(false)?;
    let payout = offer.terms.outcomes["repay"].clone();
    offer.terms.outcomes = (0..260)
        .map(|i| (format!("branch-{i:03}"), payout.clone()))
        .collect();
    let attester = StatelessKey::fresh()?;
    offer.terms.oracle = attester.public_key();
    offer.announcement = oracle::announce(
        &OPENING_KEY,
        &attester,
        &offer.terms.event_id,
        offer.terms.outcomes.keys(),
    )?;
    let stateless = offer.estimate(Mode::Stateless, Mode::Stateless)?;
    assert!(
        stateless.sign_bytes < wire::MAX_FRAME_SIZE
            && stateless.accept_bytes < wire::MAX_FRAME_SIZE
    );
    assert!(stateless.archive_bytes > wire::MAX_FRAME_SIZE);
    assert!(stateless.require_fit().is_err());
    let stateful = offer.estimate(Mode::Stateful, Mode::Stateful)?;
    stateful.require_fit()?;
    assert_eq!(stateful.exits.len(), 260);
    assert!(Mode::Stateful.signature_bytes(1025).is_err());
    Ok(())
}

#[test]
fn timestamp_schedule_checks_units_maturity_and_refund_without_a_dlc() -> Result<()> {
    use contract::{Timestamps, spend::Spend};
    let (mut offer, lender, borrower) = setup(true)?;
    let original = offer.id()?;
    let mut times = Timestamps {
        outcome_time: 500_000_000,
        refund_time: u32::MAX,
        refund_outputs: offer.terms.timeout.as_ref().unwrap().outputs.clone(),
    };
    assert!(offer.clone().with_timestamps(times.clone()).is_err());
    offer.terms.timeout = None;
    for (outcome_time, refund_time) in [
        (0, 499_999_999),
        (1, u32::MAX),
        (500_000_000, 500_000_000),
        (1_800_000_000, 1_700_000_000),
    ] {
        assert!(
            offer
                .clone()
                .with_timestamps(Timestamps {
                    outcome_time,
                    refund_time,
                    ..times.clone()
                })
                .is_err()
        );
    }
    let immediate = offer.clone().with_timestamps(Timestamps {
        outcome_time: 0,
        ..times.clone()
    })?;
    assert_eq!(immediate.outcome_lock_time().to_consensus_u32(), 0);
    let signed = offer.clone().with_timestamps(times.clone())?;
    times.refund_outputs[0].value += Amount::ONE_SAT;
    assert!(offer.with_timestamps(times).is_err());
    let pin = signed.id()?;
    assert_ne!(pin, original);
    assert!(accept_request(&immediate, pin).is_err());
    let request = accept_request(&signed, pin)?;
    assert_eq!(signed.exit_count(), 3);
    let locks = request
        .exits()
        .map(|(_, tx)| {
            assert!(!tx.input[0].sequence.is_final());
            tx.lock_time.to_consensus_u32()
        })
        .collect::<Vec<_>>();
    assert_eq!(locks, [500_000_000, 500_000_000, u32::MAX]);
    let accept = request.sign(lender)?;
    let sign = sign_request(&signed, pin, &accept)?.sign(borrower)?;
    let ready = contract::verify_signed_contract(
        Archive {
            offer: signed,
            accept,
            sign,
        },
        pin,
    )?;
    let refund = ready.timeout()?;
    assert_eq!(
        ready.identify_spend(&refund, None)?,
        Spend::TimedRefund {
            timestamp: u32::MAX
        }
    );
    let mut changed = refund.clone();
    changed.lock_time = bitcoin::absolute::LockTime::from_time(u32::MAX - 1)?;
    assert!(ready.identify_spend(&changed, None).is_err());
    Ok(())
}
