//! Contract-to-contract tests with a real, signed DDK transcript and no node.
#![forbid(unsafe_code)]
use anyhow::Result;
use hdk::{
    bitcoin::{
        Amount, EcdsaSighashType, Network, ScriptBuf, Sequence, Witness, absolute::LockTime,
    },
    contract::{
        self as dhc, Archive, PartyKeys,
        delivery::{BackupAck, Role},
        events::Receipt,
        external,
        funding::InputPath,
        review::{Expectations, ReviewOptions, ReviewVerdict, VerifyPolicy},
        spend::Spend,
        upgrade::{DlcPredecessor, UpgradeParams},
    },
    oracle,
    p2mr::Profile,
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use hdk_ddk::verify_predecessor;
use hdk_ddk_example::parallel_loan::{DdkLoanRun, LoanSpec};

fn source() -> Result<(DdkLoanRun, DlcPredecessor)> {
    let mut spec = LoanSpec::synthetic()?;
    spec.ddk_fee_rate_per_vb = 12;
    let old = DdkLoanRun::execute(&spec)?;
    let verified = verify_predecessor(
        &old.offer,
        &old.accept,
        &old.sign,
        old.contract_id,
        &old.funding_tx,
    )?;
    Ok((old, verified))
}

#[test]
fn import_requires_authenticated_messages_and_the_right_coin() -> Result<()> {
    let (old, prior) = source()?;
    let check = |offer: &_, accept: &_, id, observed: &_| {
        verify_predecessor(offer, accept, &old.sign, id, observed)
    };
    assert!(check(&old.offer, &old.accept, [0; 32], &old.funding_tx).is_err());
    let mut altered = old.funding_tx.clone();
    altered.output[old.funding_outpoint.vout as usize].value -= Amount::ONE_SAT;
    assert!(check(&old.offer, &old.accept, old.contract_id, &altered).is_err());
    let mut accept = old.accept.clone();
    accept.refund_signature = old.sign.refund_signature;
    assert!(check(&old.offer, &accept, old.contract_id, &old.funding_tx).is_err());
    let mut offer = old.offer.clone();
    offer.chain_hash = ddk::contract::chain_hash_from_network(Network::Bitcoin);
    assert!(check(&offer, &old.accept, old.contract_id, &old.funding_tx).is_err());

    let import = |menu, refund: &_| {
        DlcPredecessor::from_verified_transactions(
            old.contract_id,
            [old.accept.funding_pubkey, old.offer.funding_pubkey],
            prior.coin().clone(),
            menu,
            refund,
        )
    };
    let mut cets = old.settled_cets.clone();
    cets.values_mut().next().unwrap().lock_time = LockTime::ZERO;
    assert!(import(cets, &old.refund_tx).is_err());
    let mut cets = old.settled_cets.clone();
    cets.values_mut().next().unwrap().output[0].value -= Amount::ONE_SAT;
    assert!(import(cets, &old.refund_tx).is_err());
    let mut disabled = old.refund_tx.clone();
    disabled.input[0].sequence = Sequence::MAX;
    assert!(import(old.settled_cets.clone(), &disabled).is_err());
    disabled.input[0].sequence = Sequence::from_height(2);
    assert!(import(old.settled_cets.clone(), &disabled).is_err());
    disabled = old.refund_tx.clone();
    disabled.input[0].previous_output.vout ^= 1;
    assert!(import(old.settled_cets.clone(), &disabled).is_err());
    Ok(())
}

#[test]
fn independently_pin_the_successor_before_spending_the_original_dlc() -> Result<()> {
    for profile in [Profile::Typed, Profile::HashCover] {
        let (old, prior) = source()?;
        let event_id = [7; 32];
        let signer = StatelessKey::fresh()?;
        let opening_key = [8; 32];
        let announcement = oracle::announce(&opening_key, &signer, &event_id, prior.labels())?;
        let b = ExitSigner::fresh(Mode::Stateful, prior.exit_count())?;
        let l = ExitSigner::fresh(Mode::Stateful, prior.exit_count())?;
        let bj = StatelessKey::fresh()?;
        let lj = StatelessKey::fresh()?;
        let params = UpgradeParams {
            profile,
            event_id,
            oracle: signer.public_key(),
            announcement,
            policy: None,
            borrower: PartyKeys::new(&b, &bj),
            lender: PartyKeys::new(&l, &lj),
            exit_fee_sats: 1_000,
            extra_inputs: vec![],
            change: vec![],
            funding_fee_sats: 1_028,
        };
        let mut bad = params.clone();
        bad.oracle = StatelessKey::fresh()?.public_key();
        assert!(prior.create_upgrade(bad).is_err());
        let mut bad = params.clone();
        bad.funding_fee_sats += 1;
        assert!(prior.create_upgrade(bad).is_err());
        let local = prior.create_upgrade(params.clone())?;
        let pin = local.id()?;
        let policy = VerifyPolicy::from_local_offer(&local)?.with_approved_offer_id(pin);
        let reference = policy.to_json_compact()?;
        assert_eq!(VerifyPolicy::from_json_str(&reference)?, policy);
        let source = policy.dlc.as_ref().unwrap();
        let id = hex::encode(source.contract_id);
        let key = source.keys[0].to_string();
        for malformed in [
            reference.replace(&id, &id.to_uppercase()),
            reference.replace(&key, &key.to_uppercase()),
            reference.replace(&key, &hex::encode(source.keys[0].serialize_uncompressed())),
        ] {
            assert!(VerifyPolicy::from_json_str(&malformed).is_err());
        }
        let estimate = local.estimate(Mode::Stateful, Mode::Stateful)?;
        let offer = wire::decode_offer(&wire::encode(&prior.create_upgrade(params)?)?)?;
        prior.verify_upgrade(&offer)?;
        assert_eq!(offer.exit_count(), old.settled_cets.len() + 1);
        for change in 0..9 {
            let mut other = offer.clone();
            match change {
                0 => other
                    .terms
                    .outcomes
                    .get_mut("liquidated")
                    .unwrap()
                    .reverse(),
                1 => other.timestamps.as_mut().unwrap().outcome_time -= 1,
                2 => other.timestamps.as_mut().unwrap().refund_time += 1,
                3 => {
                    other.timestamps.as_mut().unwrap().refund_outputs =
                        other.terms.outcomes["default"].clone()
                }
                4 => other.dlc.as_mut().unwrap().contract_id[0] ^= 1,
                5 => other.dlc.as_mut().unwrap().keys.swap(0, 1),
                6 => other.dlc = None,
                7 => other.funding = None,
                _ => {
                    other.funding.as_mut().unwrap().inputs[0]
                        .output
                        .script_pubkey = ScriptBuf::new()
                }
            }
            assert!(prior.verify_upgrade(&other).is_err());
            assert!(external::accept_request(&other, pin).is_err());
        }
        let accept = dhc::accept_offer(&offer, pin, l)?;
        let sign = dhc::sign_accept(&offer, pin, &accept, b)?;
        let ready = dhc::verify_signed_contract(
            Archive {
                offer,
                accept,
                sign,
            },
            pin,
        )?;
        let frame = wire::encode(ready.archive())?;
        assert_eq!(frame.len(), estimate.archive_bytes);
        let ack_b = BackupAck::after_readback(&ready, Role::Borrower, &bj, &frame)?;
        let ack_l = BackupAck::after_readback(&ready, Role::Lender, &lj, &frame)?;
        assert!(prior.finalize_request(&ready, pin, &ack_b, &ack_b).is_err());
        assert!(
            prior
                .finalize_request(&ready, [9; 32], &ack_b, &ack_l)
                .is_err()
        );
        let frames: &[&[u8]] = &[&frame, &wire::encode(&ack_b)?, &wire::encode(&ack_l)?];
        assert_eq!(
            policy.review_frames(&[&frame])?.verdict,
            ReviewVerdict::Incomplete
        );
        assert_eq!(policy.review_frames(frames)?.verdict, ReviewVerdict::Match);
        let mut expectations = Expectations::from(&policy);
        expectations.dlc = None;
        assert_eq!(
            expectations
                .review(frames, ReviewOptions::default())?
                .missing,
            ["dlc"]
        );
        expectations.dlc = policy.dlc.clone();
        expectations.dlc.as_mut().unwrap().contract_id[0] ^= 1;
        assert_eq!(
            expectations
                .review(frames, ReviewOptions::default())?
                .mismatches,
            ["dlc"]
        );

        let request = prior.finalize_request(&ready, pin, &ack_b, &ack_l)?;
        assert!(
            request
                .sign_dlc_input(&prior, &LoanSpec::synthetic()?.borrower_wallet_sk)
                .is_err()
        );
        let mut psbt = request.sign_dlc_input(&prior, &old.borrower_funding_sk)?;
        let peer = request.sign_dlc_input(&prior, &old.lender_funding_sk)?;
        assert!(ready.finalize_funding(&psbt, &[]).is_err());
        let original = psbt.clone();
        let mut wrong = peer.clone();
        wrong.inputs[0]
            .partial_sigs
            .values_mut()
            .next()
            .unwrap()
            .sighash_type = EcdsaSighashType::None;
        assert!(ready.combine_funding_psbt(&mut psbt, wrong).is_err());
        assert_eq!(psbt, original);
        let mut wrong = peer.clone();
        wrong.inputs[0].witness_script = Some(ScriptBuf::new());
        assert!(ready.combine_funding_psbt(&mut psbt, wrong).is_err());
        ready.combine_funding_psbt(&mut psbt, peer)?;
        let exact = ready.estimate_approved_funding_weight(&psbt, &[])?;
        let signed = external::complete_finalize(request, &psbt, &[])?;
        assert_eq!(exact, signed.weight());
        assert!(exact <= ready.estimate_funding_paths(&[InputPath::Dlc])?.planned);
        assert!(
            ready
                .estimate_funding_paths(&[InputPath::NativeWallet])
                .is_err()
        );
        ready.verify_signed_funding(&signed, &[])?;
        let mut changed = signed.clone();
        let mut stack = signed.input[0].witness.to_vec();
        stack.swap(1, 2);
        changed.input[0].witness = Witness::from_slice(&stack);
        assert!(ready.verify_signed_funding(&changed, &[]).is_err());
        let restored = dhc::VerifiedContract::restore_pinned(
            &frame,
            pin,
            ready.outpoint(),
            &signed.output[0],
        )?;
        for (label, cet) in old.settled_cets {
            let receipt = Receipt::Event {
                opening: oracle::opening(&opening_key, &event_id, &label),
                label: label.clone(),
            };
            let exit = receipt.settle(&restored)?;
            assert_eq!(exit.output, cet.output);
            assert_eq!(exit.lock_time, cet.lock_time);
            assert_eq!(restored.claim(&label)?.settle(&receipt)?, exit);
        }
        let refund = Receipt::Timeout.settle(&restored)?;
        assert_eq!(refund.output, old.refund_tx.output);
        assert_eq!(refund.lock_time, old.refund_tx.lock_time);
        assert_eq!(
            restored.identify_spend(&refund, None)?,
            Spend::TimedRefund {
                timestamp: old.refund_tx.lock_time.to_consensus_u32()
            }
        );
    }
    Ok(())
}
