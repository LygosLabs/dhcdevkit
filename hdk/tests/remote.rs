//! Use SHRINCS directly behind an independent signing boundary. The SDK has
//! only the public keys for announcements, acknowledgments, wallet and splice.
use anyhow::Result;
use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid, hashes::Hash};
use hdk::{
    contract::{
        self, Archive, PartyKeys, Reserve, Terms, VerifiedContract,
        delivery::{BackupAck, Role},
        fees::{
            ChangePolicy, FeeRate, ParentExit, SponsorInput, SponsorPlan, standard_anchor_output,
            with_anchor,
        },
        funding::{Funding, create_dhc_splice_input},
        spend::Spend,
    },
    oracle::{self, Announcement},
    p2mr::{self, Profile},
    signing::{ExitSigner, Key, Mode, Signature, StatelessRequest},
    wire,
};

struct Device(shrincs::Keypair);
impl Device {
    fn new() -> Result<Self> {
        let mut seed = [0; 48];
        getrandom::fill(&mut seed)?;
        Ok(Self(shrincs::keygen(
            &seed,
            shrincs::TreeStructure::Balanced { depth: 0 },
        )?))
    }
    fn key(&self) -> Key {
        Key(self.0.public)
    }
    fn reply<T>(&self, request: &StatelessRequest<'_, T>) -> Result<Signature> {
        let (context, message) = request.signing_data();
        Ok(Signature(
            shrincs::sign(message, context, &self.0.secret, None, None)?
                .as_bytes()
                .to_vec(),
        ))
    }
    fn finish<T>(&self, request: StatelessRequest<'_, T>) -> Result<T> {
        assert_eq!(request.public_key(), self.key());
        let signature = self.reply(&request)?;
        request.complete(signature)
    }
}

struct Parties {
    borrower: Device,
    lender: Device,
    ready: VerifiedContract,
    psbt: bitcoin::Psbt,
}

fn open(input: Reserve, profile: Profile, event: u8, script: &ScriptBuf) -> Result<Parties> {
    negotiate(input, profile, event, script, false, None)
}

fn negotiate(
    input: Reserve,
    profile: Profile,
    event: u8,
    script: &ScriptBuf,
    compact: bool,
    reserve: Option<Reserve>,
) -> Result<Parties> {
    let (borrower, lender, oracle) = (Device::new()?, Device::new()?, Device::new()?);
    let locked = input.output.value.to_sat()
        + reserve.as_ref().map_or(0, |r| r.output.value.to_sat())
        - 1_000;
    let amount = locked - 500 - standard_anchor_output().value.to_sat();
    let outcomes = ["repay", "liquidate"]
        .into_iter()
        .map(|name| {
            (
                name.into(),
                vec![TxOut {
                    value: Amount::from_sat(amount),
                    script_pubkey: script.clone(),
                }],
            )
        })
        .collect();
    let terms = with_anchor(
        Terms {
            event_id: [event; 32],
            profile,
            source: input.outpoint,
            reserve,
            oracle: oracle.key(),
            locked_sats: amount + 500,
            exit_fee_sats: 500,
            outcomes,
            timeout: None,
        },
        standard_anchor_output(),
    )?;
    let commitments = terms
        .outcomes
        .keys()
        .map(|s| {
            (
                s.clone(),
                oracle::commitment(&oracle::opening(&[92; 32], &terms.event_id, s)),
            )
        })
        .collect();
    let request = Announcement::request(oracle.key(), &terms.event_id, commitments)?;
    let announced = oracle.finish(request)?;
    let b = ExitSigner::fresh(Mode::Stateful, 2)?;
    let l = ExitSigner::fresh(Mode::Stateful, 2)?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys {
            exits: b.public_key(),
            joint: borrower.key(),
        },
        lender: PartyKeys {
            exits: l.public_key(),
            joint: lender.key(),
        },
        announcement: announced,
        policy: None,
    })?;
    let offer = if compact {
        offer
    } else {
        offer.with_funding(Funding {
            inputs: vec![input.clone()],
            change: vec![],
            fee_sats: 1_000,
        })?
    };
    let approved = offer.id()?;
    let accept = contract::accept_offer(&offer, approved, l)?;
    let sign = contract::sign_accept(&offer, approved, &accept, b)?;
    let mut ready = contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        approved,
    )?;
    let bytes = wire::encode(ready.archive())?;
    let ack = |role| BackupAck::request_after_readback(&ready, role, &bytes);
    let first = borrower.finish(ack(Role::Borrower)?)?;
    let second = lender.finish(ack(Role::Lender)?)?;
    assert!(
        ack(Role::Lender)?
            .complete(first.signature.clone())
            .is_err()
    );
    if compact {
        assert!(ready.funding_after_backups(&first, &second).is_err());
        assert!(ready.funding_plan().is_none());
        let mut wrong = input.clone();
        wrong.outpoint.vout += 1;
        assert!(ready.resolve_funding(wrong, 1_000).is_err());
    }
    assert!(ready.resolve_funding(input.clone(), 999).is_err());
    ready.resolve_funding(input.clone(), 1_000)?;
    ready.resolve_funding(input.clone(), 1_000)?;
    let mut changed = input;
    changed.output.script_pubkey = bitcoin::ScriptBuf::new();
    assert!(ready.resolve_funding(changed, 1_000).is_err());
    assert_eq!(wire::encode(ready.archive())?, bytes);
    assert_eq!(ready.id(), approved);
    let psbt = ready.funding_after_backups(&first, &second)?;
    Ok(Parties {
        borrower,
        lender,
        ready,
        psbt,
    })
}

#[test]
fn remote_wallet_and_joint_signatures_drive_splice_and_fee_sponsorship() -> Result<()> {
    let profile = Profile::HashCover;
    let (wallet, backup) = (Device::new()?, Device::new()?);
    let script = p2mr::payout(profile, wallet.key(), backup.key())?;
    let coin = |i| Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([i; 32]), 0),
        output: TxOut {
            value: Amount::from_sat(200_000),
            script_pubkey: script.clone(),
        },
    };
    let mut first = open(coin(1), profile, 11, &script)?;
    let original = first.psbt.clone();
    let req = first.ready.payout_input_request(
        &mut first.psbt,
        0,
        profile,
        wallet.key(),
        backup.key(),
    )?;
    let wrong = backup.reply(&req)?;
    assert!(req.complete(wrong).is_err());
    assert_eq!(first.psbt, original);
    wallet.finish(first.ready.payout_input_request(
        &mut first.psbt,
        0,
        profile,
        wallet.key(),
        backup.key(),
    )?)?;
    let lock = first.ready.finalize_funding(&first.psbt, &[])?;
    assert_eq!(lock.compute_txid(), first.ready.outpoint().txid);
    // The old joint authorization must use the old profile even when changing rules.
    let mut next = open(
        create_dhc_splice_input(&first.ready),
        Profile::Typed,
        12,
        &script,
    )?;
    let direct = first
        .ready
        .rollover_request(&next.ready, first.borrower.key())?;
    let signature = first.borrower.finish(direct)?;
    let req =
        next.ready
            .splice_input_request(&mut next.psbt, &first.ready, first.borrower.key())?;
    req.complete(signature)?;
    assert!(
        next.ready
            .finalize_funding(&next.psbt, &[&first.ready])
            .is_err()
    );
    first.lender.finish(next.ready.splice_input_request(
        &mut next.psbt,
        &first.ready,
        first.lender.key(),
    )?)?;
    let rollover = next.ready.finalize_funding(&next.psbt, &[&first.ready])?;
    assert!(matches!(
        first.ready.identify_spend(&rollover, Some(&next.ready))?,
        Spend::Splice { input: 0, .. }
    ));
    let exit = next
        .ready
        .settle("repay", oracle::opening(&[92; 32], &[12; 32], "repay"))?;
    let plan = SponsorPlan::new(
        ParentExit::from_ready(&next.ready, exit.clone())?,
        vec![SponsorInput::p2mr(coin(2), profile)?],
        ChangePolicy::RequireChange(script),
        FeeRate::from_sat_per_vb(5)?,
    )?;
    let mut child = plan.create_psbt()?;
    backup.finish(plan.payout_input_request(
        &mut child,
        1,
        profile,
        backup.key(),
        wallet.key(),
    )?)?;
    let package = plan.finalize(&child)?;
    assert_eq!(package.parent(), &exit);
    assert_eq!(package.metrics().excess_fee_sats, 0);
    Ok(())
}

#[test]
fn mutual_close_needs_both_exact_approvals_even_if_an_exit_has_the_same_txid() -> Result<()> {
    let (wallet, backup) = (Device::new()?, Device::new()?);
    let profile = Profile::Typed;
    let script = p2mr::payout(profile, wallet.key(), backup.key())?;
    let first = open(
        Reserve {
            outpoint: OutPoint::new(Txid::from_byte_array([31; 32]), 2),
            output: TxOut {
                value: Amount::from_sat(200_000),
                script_pubkey: script.clone(),
            },
        },
        profile,
        88,
        &script,
    )?;
    let ready = &first.ready;
    let archived = ready.settle("repay", oracle::opening(&[92; 32], &[88; 32], "repay"))?;
    let outputs = archived.output.clone();
    assert!(ready.cooperative_close(outputs.clone(), 501).is_err());
    assert!(ready.cooperative_close(vec![], 199_000).is_err());
    let proposal = ready.cooperative_close(outputs.clone(), 500)?;
    let approved = archived.compute_txid();
    assert_eq!(proposal.transaction().compute_txid(), approved);
    assert!(proposal.verify(&archived).is_err());
    assert!(proposal.request(approved, wallet.key()).is_err());
    let mut changed = outputs.clone();
    changed.swap(0, 1);
    let other = ready.cooperative_close(changed, 500)?;
    assert!(other.request(approved, first.borrower.key()).is_err());
    let approval = |d: &Device| d.finish(proposal.request(approved, d.key())?);
    let b = approval(&first.borrower)?;
    let l = approval(&first.lender)?;
    let alternate = first
        .borrower
        .finish(other.request(other.transaction().compute_txid(), first.borrower.key())?)?;
    assert!(proposal.finalize(&alternate, &l).is_err());
    assert!(proposal.finalize(&b, &b).is_err());
    let mut signed = proposal.finalize(&b, &l)?;
    assert_eq!(signed.compute_txid(), approved);
    assert_ne!(signed.compute_wtxid(), archived.compute_wtxid());
    assert!(ready.identify_spend(&signed, None).is_err());
    assert!(other.verify(&signed).is_err());
    let restored = VerifiedContract::restore(
        &wire::encode(ready.archive())?,
        ready.outpoint(),
        &ready.funding().output[0],
    )?;
    let restored_close = restored.cooperative_close(outputs, 500)?;
    restored_close.verify(&signed)?;
    signed.input[0].witness.push([1]);
    assert!(restored_close.verify(&signed).is_err());
    Ok(())
}

#[test]
fn compact_archives_gain_full_psbt_handoff_without_changing_either_approval() -> Result<()> {
    let profile = Profile::HashCover;
    let (wallet, backup) = (Device::new()?, Device::new()?);
    let script = p2mr::payout(profile, wallet.key(), backup.key())?;
    let coin = |i| Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([i; 32]), 0),
        output: TxOut {
            value: Amount::from_sat(200_000),
            script_pubkey: script.clone(),
        },
    };
    let (borrower, old, frame, approved, outpoint, collateral, source, handoff) = {
        let mut old = negotiate(coin(2), profile, 38, &script, true, None)?;
        wallet.finish(old.ready.payout_input_request(
            &mut old.psbt,
            0,
            profile,
            wallet.key(),
            backup.key(),
        )?)?;
        let lock = old.ready.finalize_funding(&old.psbt, &[])?;
        let source = create_dhc_splice_input(&old.ready);
        assert_eq!(source.outpoint.txid, lock.compute_txid());
        let mut next = negotiate(source.clone(), profile, 39, &script, true, Some(coin(3)))?;
        let frame = wire::encode(next.ready.archive())?;
        let approved = next.ready.id();
        let outpoint = next.ready.outpoint();
        let collateral = next.ready.collateral().clone();
        old.lender.finish(next.ready.splice_input_request(
            &mut next.psbt,
            &old.ready,
            old.lender.key(),
        )?)?;
        let handoff = next.psbt.serialize();
        (
            old.borrower,
            old.ready,
            frame,
            approved,
            outpoint,
            collateral,
            source,
            handoff,
        )
    };
    // Reopen using only the independent collateral record, archive, approved
    // offer ID and the lender's previously saved PSBT.
    let check = |id, point| {
        VerifiedContract::restore_pinned(&frame, id, point, &collateral)
            .err()
            .unwrap()
    };
    assert!(check([0; 32], outpoint).is::<wire::Error>());
    assert!(check(approved, old.outpoint()).is::<contract::CoinMismatch>());
    let mut wrong = VerifiedContract::restore_pinned(&frame, approved, outpoint, &collateral)?;
    let mut other_source = source.clone();
    other_source.output.script_pubkey = script.clone();
    wrong.resolve_funding(other_source, 1_000)?;
    assert!(wrong.estimate_funding_weight(&[&old]).is_err());
    let mut restored = VerifiedContract::restore_pinned(&frame, approved, outpoint, &collateral)?;
    assert!(restored.funding_plan().is_none());
    restored.resolve_funding(source, 1_000)?;
    let mut psbt = restored.create_funding_psbt()?;
    use hdk::contract::funding::decode_funding_psbt;
    assert!(decode_funding_psbt(&[handoff.as_slice(), handoff.as_slice()].concat()).is_err());
    restored.combine_funding_psbt(&mut psbt, decode_funding_psbt(&handoff)?)?;
    assert_eq!(restored.verify_lender_preapproval(&psbt, &old)?, 0);
    assert!(
        restored
            .verify_lender_preapproval(&restored.create_funding_psbt()?, &old)
            .is_err()
    );
    let mut signed_wallet = psbt.clone();
    wallet.finish(restored.payout_input_request(
        &mut signed_wallet,
        1,
        profile,
        wallet.key(),
        backup.key(),
    )?)?;
    assert!(
        restored
            .verify_lender_preapproval(&signed_wallet, &old)
            .is_err()
    );
    let [partial] = restored.verify_splice_approvals(&psbt, &[&old])?[..] else {
        panic!("expected one predecessor");
    };
    assert!(partial.lender && !partial.borrower && partial.input == 0);
    let mut unknown = psbt.clone();
    let mut key = unknown.inputs[0].proprietary.keys().next().unwrap().clone();
    let mut wallet_meta = key.clone();
    wallet_meta.prefix = b"example-wallet".to_vec();
    psbt.inputs[0].proprietary.insert(wallet_meta, vec![1]);
    assert_eq!(restored.verify_lender_preapproval(&psbt, &old)?, 0);
    key.subtype += 1;
    unknown.inputs[0].proprietary.insert(key, vec![1]);
    assert!(restored.verify_splice_approvals(&unknown, &[&old]).is_err());
    borrower.finish(restored.splice_input_request(&mut psbt, &old, borrower.key())?)?;
    assert!(restored.finalize_funding(&psbt, &[&old]).is_err());
    wallet.finish(restored.payout_input_request(
        &mut psbt,
        1,
        profile,
        wallet.key(),
        backup.key(),
    )?)?;
    let topup = restored.finalize_funding(&psbt, &[&old])?;
    assert!(restored.verify_lender_preapproval(&psbt, &old).is_err());
    let complete = restored.verify_splice_approvals(&psbt, &[&old])?;
    assert!(complete[0].borrower && complete[0].lender);
    use hdk::contract::funding::{InputPath, SpendMode};
    let quote = restored.estimate_funding_paths(&[
        InputPath::Splice {
            previous: &old,
            borrower: SpendMode::Stateless,
            lender: SpendMode::Stateless,
        },
        InputPath::Payout {
            profile,
            keys: [wallet.key(), backup.key()],
            mode: SpendMode::Stateless,
        },
    ])?;
    assert_eq!(quote.planned, topup.weight());
    assert_eq!(quote.stateless, topup.weight());
    let estimate = restored.estimate_funding_weight(&[&old])?;
    assert_eq!(estimate.to_wu(), topup.weight().to_wu() + 1);
    assert_eq!(topup.compute_txid(), outpoint.txid);
    assert_eq!(topup.output[0].value.to_sat(), 398_000);
    assert_eq!(restored.offer().oracles().count(), 1);
    assert_eq!(restored.offer().threshold(), 1);
    assert!(restored.offer().bits().is_none());
    assert!(matches!(
        old.identify_spend(&topup, Some(&restored))?,
        Spend::Splice { input: 0, .. }
    ));
    Ok(())
}

#[test]
fn recover_wallet_from_seed_and_approved_public_key_in_a_standard_build() -> Result<()> {
    use hdk::signing::StatelessKey;
    let profile = Profile::HashCover;
    let seed = [39; 48];
    let backup = Device::new()?.key();
    for depth in [0, 1, 2] {
        let expected =
            Key(shrincs::keygen(&seed, shrincs::TreeStructure::Balanced { depth })?.public);
        assert!(StatelessKey::restore(&[21; 48], expected).is_err());
        let recovered = StatelessKey::restore(&seed, expected);
        if depth == 2 {
            assert!(recovered.is_err());
            continue;
        }
        let wallet = recovered?;
        let script = p2mr::payout(profile, expected, backup)?;
        let coin = Reserve {
            outpoint: OutPoint::new(Txid::from_byte_array([depth + 1; 32]), 0),
            output: TxOut {
                value: Amount::from_sat(200_000),
                script_pubkey: script.clone(),
            },
        };
        let mut loan = open(coin, profile, 33, &script)?;
        loan.ready
            .sign_payout_input(&mut loan.psbt, 0, profile, &wallet, backup)?;
        let tx = loan.ready.finalize_funding(&loan.psbt, &[])?;
        loan.ready.verify_signed_funding(&tx, &[])?;
        assert_eq!(
            tx.input[0].witness.nth(0).unwrap().len(),
            shrincs::STATELESS_SIGNATURE_SIZE + 1
        );
    }
    Ok(())
}
