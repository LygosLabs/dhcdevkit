//! Two independent signers, one transferred event, two pinned archives.
use anyhow::Result;
use bitcoin::{Amount, OutPoint, TxOut, Txid, hashes::Hash};
use hdk::{
    contract::{
        self, Archive, CreateOfferParams, PartyKeys, Reserve, Terms, VerifiedContract, disjoint,
        events::Policy,
        external,
        funding::{Funding, create_dhc_splice_input},
        review::VerifyPolicy,
    },
    oracle::{self, Announcement},
    p2mr::{self, Profile},
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use std::collections::BTreeMap;

#[test]
fn top_up_requires_two_approved_archives_and_preserves_original_claims() -> Result<()> {
    let signer = StatelessKey::fresh()?;
    let profile = Profile::Typed;
    let script = || {
        p2mr::payout(
            profile,
            StatelessKey::fresh()?.public_key(),
            StatelessKey::fresh()?.public_key(),
        )
    };
    let (back, buyer) = (script()?, script()?);
    let seed = [3; 32];
    let build =
        |n: u8, prev: Option<&VerifiedContract>| -> Result<(VerifiedContract, VerifyPolicy)> {
            let event = [n; 32];
            let value = Amount::from_sat(100_000 * n as u64);
            let outcomes = BTreeMap::from([
                (
                    "released".into(),
                    vec![TxOut {
                        value,
                        script_pubkey: back.clone(),
                    }],
                ),
                (
                    "transfer".into(),
                    vec![TxOut {
                        value,
                        script_pubkey: buyer.clone(),
                    }],
                ),
            ]);
            let mut inputs = Vec::new();
            if let Some(old) = prev {
                inputs.push(create_dhc_splice_input(old));
            }
            inputs.push(Reserve {
                outpoint: OutPoint::new(Txid::from_byte_array(event), 0),
                output: TxOut {
                    value: Amount::from_sat(if prev.is_some() { 101_000 } else { 102_000 }),
                    script_pubkey: script()?,
                },
            });
            let announcement = oracle::announce(&seed, &signer, &event, outcomes.keys())?;
            let terms = Terms {
                profile,
                event_id: event,
                oracle: signer.public_key(),
                source: inputs[0].outpoint,
                reserve: None,
                locked_sats: value.to_sat() + 1000,
                exit_fee_sats: 1000,
                outcomes,
                timeout: None,
            };
            let count = terms.exit_count() + prev.map_or(0, |c| c.offer().exit_count());
            let borrower = ExitSigner::fresh(Mode::Stateful, count)?;
            let lender = ExitSigner::fresh(Mode::Stateful, count)?;
            let params = CreateOfferParams {
                terms,
                announcement,
                borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
                lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
                policy: None,
            };
            let funding = Funding {
                inputs,
                change: vec![],
                fee_sats: 1000,
            };
            let local = match prev {
                Some(parent) => disjoint::top_up(params, parent, funding)?,
                None => contract::create_offer(params)?.with_funding(funding)?,
            };
            let id = local.id()?;
            let policy = VerifyPolicy::from_local_offer(&local)?.with_approved_offer_id(id);
            let mut offer = wire::decode_offer(&wire::encode(&local)?)?;
            if let Some(parent) = prev {
                assert!(external::accept_request(&offer, id).is_err());
                assert!(policy.review_frames(&[&wire::encode(&offer)?]).is_err());
                offer.bind_parent(parent)?;
            }
            let accept = contract::accept_offer(&offer, id, lender)?;
            let sign = contract::sign_accept(&local, id, &accept, borrower)?;
            Ok((
                contract::verify_signed_contract(
                    Archive {
                        offer,
                        accept,
                        sign,
                    },
                    id,
                )?,
                policy,
            ))
        };
    let (a, ap) = build(1, None)?;
    let (b, bp) = build(2, Some(&a))?;
    let af = wire::encode(a.archive())?;
    let bf = wire::encode(b.archive())?;
    let restored = disjoint::restore(&af, &ap, &bf, &bp)?;
    let label = "transfer";
    let old = oracle::opening(&seed, &[1; 32], label);
    let new = oracle::opening(&seed, &[2; 32], label);
    let split = restored.settle_event([1; 32], label, old)?;
    assert_eq!(split.output[0], a.settle(label, old)?.output[0]);
    assert_eq!(
        split.output[1],
        TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: back.clone()
        }
    );
    assert_eq!(
        restored.settle_event([2; 32], label, new)?.output,
        vec![TxOut {
            value: Amount::from_sat(200_000),
            script_pubkey: buyer.clone()
        }]
    );
    assert!(restored.settle_event([1; 32], label, new).is_err());
    assert!(restored.settle_event([2; 32], label, old).is_err());
    assert!(restored.settle_event([3; 32], label, new).is_err());
    let mut votes = restored.collector();
    votes.record_named(0, "old/transfer", old)?;
    assert_eq!(votes.receipt()?.settle(&restored)?, split);
    votes.record_named(0, "new/transfer", new)?;
    assert!(votes.receipt().is_err());

    let reject = |mut offer: contract::Offer| -> Result<()> {
        assert!(external::accept_request(&offer, offer.id()?).is_err());
        assert!(offer.bind_parent(&a).is_err());
        Ok(())
    };
    let mut changed = b.offer().clone();
    let split = changed.terms.outcomes.get_mut("old/transfer").unwrap();
    split[0].value += Amount::ONE_SAT;
    split[1].value -= Amount::ONE_SAT;
    reject(changed)?;
    let mut changed = b.offer().clone();
    changed.terms.outcomes.get_mut("old/transfer").unwrap()[0].script_pubkey = back;
    reject(changed)?;
    let mut changed = b.offer().clone();
    changed.terms.outcomes.remove("old/transfer");
    reject(changed)?;
    let mut changed = b.offer().clone();
    changed.funding.as_mut().unwrap().inputs[0]
        .output
        .script_pubkey = buyer;
    reject(changed)?;
    let mut changed = b.offer().clone();
    changed.policy = Some(Policy {
        threshold: 1,
        additional: vec![],
        bits: None,
    });
    reject(changed)?;
    let mut changed = b.offer().clone();
    changed.announcement = a.offer().announcement.clone();
    reject(changed.clone())?;
    // Even a valid signature for the new event cannot recycle the old openings.
    changed.announcement = Announcement::request(
        signer.public_key(),
        &[2; 32],
        changed.announcement.commitments,
    )?
    .sign(&signer)?;
    reject(changed)?;
    assert!(b.offer().clone().bind_parent(&b).is_err());
    assert!(disjoint::restore(&af, &ap.clone().without_offer_id(), &bf, &bp).is_err());
    let mut wrong = bp.clone();
    wrong.exits[0].outputs[0].sats = "17".into();
    assert!(disjoint::restore(&af, &ap, &bf, &wrong).is_err());
    let mut unsigned = a.archive().clone();
    unsigned.sign.borrower.clear();
    assert!(disjoint::restore(&wire::encode(&unsigned)?, &ap, &bf, &bp).is_err());
    let mut unsigned = b.archive().clone();
    unsigned.accept.lender.clear();
    assert!(disjoint::restore(&af, &ap, &wire::encode(&unsigned)?, &bp).is_err());
    Ok(())
}
