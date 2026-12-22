//! Node selection is local. The same v1 files can still be replayed under historical rules.
use anyhow::Result;
use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid, WPubkeyHash, hashes::Hash};
use hdk::{
    contract::{
        self, Archive, PartyKeys, Reserve, Terms, VerifiedContract,
        delivery::Role,
        funding::{Funding, InputPath, SpendMode, create_dhc_splice_input},
    },
    exchange::{Exchange, Frame},
    oracle,
    p2mr::{self, Profile, Target},
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};

fn coin() -> Reserve {
    Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([3; 32]), 0),
        output: TxOut {
            value: Amount::from_sat(120_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([3; 20])),
        },
    }
}

fn negotiate(
    profile: Profile,
    input: Reserve,
    tag: u8,
) -> Result<(VerifiedContract, StatelessKey)> {
    let oracle = StatelessKey::fresh()?;
    let joint = StatelessKey::fresh()?;
    let locked_sats = input.output.value.to_sat() - 1_000;
    let payout = |tag| {
        vec![TxOut {
            value: Amount::from_sat(locked_sats - 1_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([tag; 20])),
        }]
    };
    let terms = Terms {
        profile,
        event_id: [tag; 32],
        oracle: oracle.public_key(),
        source: input.outpoint,
        reserve: None,
        locked_sats,
        exit_fee_sats: 1_000,
        outcomes: [("paid".into(), payout(1)), ("default".into(), payout(2))].into(),
        timeout: None,
    };
    let announcement = oracle::announce(&[7; 32], &oracle, &terms.event_id, terms.outcomes.keys())?;
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &joint),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement,
        policy: None,
    })?
    .with_funding(Funding {
        inputs: vec![input],
        change: vec![],
        fee_sats: 1_000,
    })?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
    Ok((
        contract::verify_signed_contract(
            Archive {
                offer,
                accept,
                sign,
            },
            id,
        )?,
        joint,
    ))
}

#[test]
fn target_is_local_on_initial_review_and_signed_restart() -> Result<()> {
    assert_eq!(Target::default(), Target::Hashstone);
    assert_eq!(Profile::default(), Profile::HashCover);
    for profile in [Profile::Typed, Profile::HashCover] {
        let (ready, _) = negotiate(profile, coin(), 1)?;
        let frame = wire::encode(ready.offer())?;
        let observe = || Exchange::observe(Role::Borrower, ready.offer().borrower, &frame);
        let compatible = profile == Profile::HashCover;
        assert_eq!(observe()?.for_target(Target::Hashstone).is_ok(), compatible);
        let mut historical = observe()?.for_target(Target::Shrincsnet)?;
        historical.approve(ready.id())?;
        historical.post(Frame::Accept, &wire::encode(&ready.archive().accept)?)?;
        historical.post(Frame::Sign, &wire::encode(&ready.archive().sign)?)?;
        let (bytes, pins) = historical.snapshot()?;
        let restored = Exchange::restore(&bytes, pins)?;
        assert_eq!(
            restored.frame(Frame::Archive)?,
            wire::encode(ready.archive())?
        );
        assert_eq!(restored.for_target(Target::Hashstone).is_ok(), compatible);
        assert_eq!(ready.for_target(Target::Hashstone).is_ok(), compatible);
    }
    Ok(())
}

#[test]
fn wallet_proof_is_checked_independently_of_the_contract_profile() -> Result<()> {
    for profile in [Profile::Typed, Profile::HashCover] {
        let key = StatelessKey::fresh()?;
        let other = StatelessKey::fresh()?.public_key();
        let mut input = coin();
        input.output.script_pubkey = p2mr::payout(profile, key.public_key(), other)?;
        let prevouts = [input.output.clone()];
        let (ready, _) = negotiate(Profile::HashCover, input, 2)?;
        let mut signed = ready.create_funding_psbt()?;
        ready.sign_payout_input(&mut signed, 0, profile, &key, other)?;
        let tx = ready.finalize_funding(&signed, &[])?;
        Target::Shrincsnet.check_inputs(&tx, &prevouts)?;
        let pinned = ready.for_target(Target::Hashstone)?;
        let compatible = profile == Profile::HashCover;
        let path = InputPath::Payout {
            profile,
            keys: [key.public_key(), other],
            mode: SpendMode::Stateless,
        };
        assert_eq!(pinned.estimate_funding_paths(&[path]).is_ok(), compatible);
        assert_eq!(
            pinned
                .sign_payout_input(&mut pinned.create_funding_psbt()?, 0, profile, &key, other)
                .is_ok(),
            compatible
        );
        assert_eq!(
            pinned
                .estimate_approved_funding_weight(&signed, &[])
                .is_ok(),
            compatible
        );
        assert_eq!(pinned.finalize_funding(&signed, &[]).is_ok(), compatible);
        assert_eq!(pinned.verify_signed_funding(&tx, &[]).is_ok(), compatible);
        assert_eq!(
            Target::Hashstone.check_inputs(&tx, &prevouts).is_ok(),
            compatible
        );
        assert!(Target::Hashstone.check_inputs(&tx, &[]).is_err());
        assert!(
            Target::Hashstone
                .check_inputs(&tx, &[pinned.collateral().clone()])
                .is_err()
        );
        assert!(
            Target::Hashstone
                .check_inputs(pinned.funding(), &prevouts)
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn either_side_of_a_splice_can_require_hashstone() -> Result<()> {
    for (old_profile, new_profile) in [
        (Profile::Typed, Profile::HashCover),
        (Profile::HashCover, Profile::Typed),
    ] {
        let (old, key) = negotiate(old_profile, coin(), 3)?;
        let (next, _) = negotiate(new_profile, create_dhc_splice_input(&old), 4)?;
        let mut psbt = next.create_funding_psbt()?;
        next.sign_splice_input(&mut psbt, &old, &key)?;
        next.estimate_approved_funding_weight(&psbt, &[&old])?;
        let (old, next) = if old_profile == Profile::HashCover {
            (old.for_target(Target::Hashstone)?, next)
        } else {
            (old, next.for_target(Target::Hashstone)?)
        };
        assert!(old.approve_rollover(&next, &key).is_err());
        assert!(
            next.sign_splice_input(&mut next.create_funding_psbt()?, &old, &key)
                .is_err()
        );
        assert!(
            next.estimate_approved_funding_weight(&psbt, &[&old])
                .is_err()
        );
    }
    Ok(())
}
