//! Check the numeric and multi-oracle boundaries and restore a cooperative splice.
use anyhow::Result;
use bitcoin::{Amount, OutPoint, Psbt, ScriptBuf, TxOut, Txid, hashes::Hash};
use hdk::{
    contract::{
        self, Archive, PartyKeys, Terms, VerifiedContract,
        events::Policy,
        funding::{Funding, create_dhc_splice_input},
    },
    numeric::{self, Band},
    oracle,
    p2mr::Profile,
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use std::collections::BTreeMap;

fn script(tag: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([tag; 20]))
}
fn out(tag: u8, n: u64) -> TxOut {
    TxOut {
        script_pubkey: script(tag),
        value: Amount::from_sat(n),
    }
}

#[test]
fn curve_and_prefix_cover_preserve_every_value_and_sat() -> Result<()> {
    let scripts = [script(1), script(2)];
    let curve = [(0, 0), (100, 10_000), (255, 0)];
    let bands = numeric::linear_bands(8, &curve, 1_000, 10_000, scripts.clone(), 21)?;
    let menu = numeric::payouts(8, &bands)?;
    for x in 0..=255u64 {
        let first = if x <= 100 {
            100 * x
        } else {
            (255 - x) * 10_000 / 155
        } / 1_000
            * 1_000;
        let binary = format!("{x:08b}");
        let matching: Vec<_> = menu
            .iter()
            .filter(|(k, _)| binary.starts_with(k.as_str()))
            .collect();
        assert_eq!(matching.len(), 1);
        let outputs = matching[0].1;
        let sats = |tag| {
            outputs
                .iter()
                .filter(|o| o.script_pubkey == script(tag))
                .map(|o| o.value.to_sat())
                .sum::<u64>()
        };
        assert_eq!((sats(1), sats(2)), (first, 10_000 - first));
        assert!(outputs.iter().all(|o| o.value > Amount::ZERO));
    }
    assert!(numeric::linear_bands(8, &curve, 1_000, 10_000, scripts, 20).is_err());
    assert!(numeric::payouts(8, &bands[..bands.len() - 1]).is_err());
    assert!(numeric::payouts(7, &bands).is_err());
    let huge = numeric::linear_bands(
        63,
        &[(0, 0), (i64::MAX as u64, 1000)],
        500,
        1000,
        [script(1), script(2)],
        3,
    )?;
    assert_eq!(huge.len(), 3);
    assert_eq!(huge.last().unwrap().through, i64::MAX as u64);
    Ok(())
}

struct Position {
    loan: VerifiedContract,
    b: StatelessKey,
    l: StatelessKey,
}

fn create(tag: u8, price: bool, funding: Option<Funding>) -> Result<Position> {
    let event = [tag; 32];
    let outcomes = if price {
        numeric::payouts(
            16,
            &[
                Band {
                    through: 19_999,
                    outputs: vec![out(1, 99_000)],
                },
                Band {
                    through: 65_535,
                    outputs: vec![out(2, 99_000)],
                },
            ],
        )?
    } else {
        BTreeMap::from([
            ("paid".to_owned(), vec![out(1, 99_000)]),
            ("due".into(), vec![out(2, 99_000)]),
        ])
    };
    let mut oracles = Vec::new();
    for i in 1..=3 {
        let signer = StatelessKey::fresh()?;
        let a = if price {
            numeric::announce(&[i; 32], &signer, &event, 16)?
        } else {
            oracle::announce(&[i; 32], &signer, &event, outcomes.keys())?
        };
        oracles.push((signer.public_key(), a));
    }
    let (oracle, announcement) = oracles.remove(0);
    let source = funding
        .as_ref()
        .map(|f| f.inputs[0].outpoint)
        .unwrap_or_else(|| OutPoint::new(Txid::from_byte_array(event), 0));
    let terms = Terms {
        profile: if price {
            Profile::Typed
        } else {
            Profile::HashCover
        },
        event_id: event,
        oracle,
        source,
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes,
        timeout: None,
    };
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let b = StatelessKey::fresh()?;
    let l = StatelessKey::fresh()?;
    let mut offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &b),
        lender: PartyKeys::new(&lender, &l),
        announcement,
        policy: Some(Policy {
            threshold: 2,
            additional: oracles,
            bits: price.then_some(16),
        }),
    })?;
    if let Some(f) = funding {
        offer = offer.with_funding(f)?;
    }
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
    let archive = wire::encode(&Archive {
        offer,
        accept,
        sign,
    })?;
    let loan = contract::verify_signed_contract(wire::decode(&archive, id)?, id)?;
    Ok(Position { loan, b, l })
}

#[test]
fn votes_must_come_from_distinct_announcements_for_one_label() -> Result<()> {
    let r = create(11, false, None)?.loan;
    let opening = |i, label| oracle::opening(&[i; 32], &[11; 32], label);
    let first = (0, opening(1, "due"));
    let third = (2, opening(3, "due"));
    assert!(r.settle("due", first.1).is_err());
    assert!(r.settle_quorum("due", &[first, first]).is_err());
    assert!(
        r.settle_quorum("due", &[first, (1, opening(2, "paid"))])
            .is_err()
    );
    assert!(r.settle_quorum("due", &[first, (1, third.1)]).is_err());
    let tx = r.settle_quorum("due", &[third, first])?;
    let estimate = r.archive().offer.estimate(Mode::Stateful, Mode::Stateful)?;
    assert_eq!(estimate.archive_bytes, wire::encode(r.archive())?.len());
    let due = estimate
        .exits
        .iter()
        .find(|e| e.label.as_deref() == Some("due"))
        .unwrap();
    assert_eq!(due.threshold_vbytes, tx.vsize());
    assert_eq!(
        due.all_vbytes,
        r.settle_quorum("due", &[first, (1, opening(2, "due")), third])?
            .vsize()
    );
    assert_eq!(tx.output, [out(2, 99_000)]);
    assert_eq!(tx, r.settle_quorum("due", &[first, third])?);
    let mut offer = r.archive().offer.clone();
    let policy = offer.policy.as_mut().unwrap();
    policy.additional[0] = policy.additional[1].clone();
    assert!(offer.validate().is_err());
    Ok(())
}

#[test]
fn measurement_threshold_checks_complete_observations_and_durable_retries() -> Result<()> {
    let r = create(21, true, None)?.loan;
    let offer = &r.archive().offer;
    assert_eq!(offer.terms.exit_count(), 12);
    let p = offer.policy.as_ref().unwrap();
    let root = std::env::temp_dir().join(format!("hdk-receipts-{:016x}", getrandom::u64()?));
    let read = |i: u8, x| {
        numeric::decide(
            &root.join(i.to_string()),
            &[i; 32],
            &[21; 32],
            16,
            x,
            if i == 1 {
                &offer.announcement
            } else {
                &p.additional[i as usize - 2].1
            },
        )
    };
    let a = read(1, 19_999)?;
    let b = read(2, 19_998)?;
    let c = read(3, 20_000)?;
    assert_eq!(read(1, 19_999)?.openings, a.openings);
    assert!(read(1, 20_000).is_err());
    assert!(read(1, 65_536).is_err());
    assert!(r.settle_numeric(&[(0, a.clone()), (2, c)]).is_err());
    assert!(r.settle_numeric(&[(0, a.clone()), (0, a.clone())]).is_err());
    let mut wrong = a.clone();
    wrong.openings[15][1] ^= 1;
    assert!(r.settle_numeric(&[(0, wrong), (1, b.clone())]).is_err());
    let prefix = format!("{:016b}", 19_999);
    let sizes = offer.estimate(Mode::Stateful, Mode::Stateful)?;
    let fee = sizes
        .exits
        .iter()
        .find(|e| prefix.starts_with(e.label.as_deref().unwrap()))
        .unwrap();
    let exit = r.settle_numeric(&[(0, a), (1, b)])?;
    assert_eq!(exit.vsize(), fee.threshold_vbytes);
    assert_eq!(
        r.identify_spend(&exit, None)?,
        hdk::contract::spend::Spend::Numeric {
            prefix: prefix[..11].to_owned(),
            first: 19_968,
            last: 19_999,
            oracles: vec![0, 1]
        }
    );
    assert_eq!(exit.output, [out(1, 99_000)]);
    assert_eq!(exit.input[0].witness.len(), 4 + 3 * 11);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn independent_old_contracts_require_all_four_approvals_on_the_same_psbt() -> Result<()> {
    let a = create(41, false, None)?;
    let b = create(42, false, None)?;
    let plan = Funding {
        inputs: vec![
            create_dhc_splice_input(&a.loan),
            create_dhc_splice_input(&b.loan),
        ],
        change: vec![out(4, 60_000), out(5, 39_000)],
        fee_sats: 1_000,
    };
    let next = create(43, true, Some(plan))?.loan;
    let mut p = next.create_funding_psbt()?;
    for prior in [&a, &b] {
        for key in [&prior.b, &prior.l] {
            assert!(next.finalize_funding(&p, &[&a.loan, &b.loan]).is_err());
            let mut remote = next.create_funding_psbt()?;
            next.sign_splice_input(&mut remote, &prior.loan, key)?;
            next.combine_funding_psbt(&mut p, Psbt::deserialize(&remote.serialize())?)?;
            let before_retry = p.clone();
            next.combine_funding_psbt(&mut p, remote.clone())?;
            assert_eq!(p, before_retry);
            let mut wrong_coin = remote.clone();
            wrong_coin.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::ZERO;
            assert!(next.combine_funding_psbt(&mut p, wrong_coin).is_err());
            let approval = remote
                .inputs
                .iter_mut()
                .find_map(|input| input.proprietary.values_mut().next())
                .unwrap();
            approval[0] ^= 1;
            assert!(next.combine_funding_psbt(&mut p, remote).is_err());
            assert_eq!(p, before_retry);
        }
    }
    assert!(next.finalize_funding(&p, &[&a.loan]).is_err());
    assert!(next.finalize_funding(&p, &[&a.loan, &a.loan]).is_err());
    let tx = next.finalize_funding(&p, &[&b.loan, &a.loan])?;
    assert_eq!(tx.compute_txid(), next.outpoint().txid);
    assert_eq!(
        next.estimate_funding_weight(&[&b.loan, &a.loan])?,
        tx.weight()
    );
    assert!(next.estimate_funding_weight(&[&a.loan, &a.loan]).is_err());
    let approvals = next.verify_splice_approvals(&p, &[&b.loan, &a.loan])?;
    assert_eq!([approvals[0].input, approvals[1].input], [1, 0]);
    assert!(approvals.iter().all(|s| s.borrower && s.lender));
    for (input, prior) in [&a.loan, &b.loan].into_iter().enumerate() {
        assert_eq!(
            prior.identify_spend(&tx, Some(&next))?,
            hdk::contract::spend::Spend::Splice {
                successor: next.archive().offer.id()?,
                input
            }
        );
    }
    assert_eq!(tx.output[1..], [out(4, 60_000), out(5, 39_000)]);
    assert!(tx.input.iter().all(|i| i.witness.len() == 4));
    let mut altered = p.clone();
    altered.unsigned_tx.output.swap(1, 2);
    assert!(
        next.finalize_funding(&altered, &[&a.loan, &b.loan])
            .is_err()
    );
    let mut altered = p.clone();
    altered.inputs[0].witness_utxo.as_mut().unwrap().value += Amount::ONE_SAT;
    assert!(
        next.finalize_funding(&altered, &[&a.loan, &b.loan])
            .is_err()
    );
    p.inputs[1].proprietary.values_mut().next().unwrap()[0] ^= 1;
    assert!(next.finalize_funding(&p, &[&a.loan, &b.loan]).is_err());
    Ok(())
}
