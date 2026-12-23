//! Independent wallet approval, recovery without wallet state and release checks.
use anyhow::Result;
use bitcoin::{
    Amount, OutPoint, ScriptBuf, TxOut, Txid, WPubkeyHash,
    hashes::Hash,
    secp256k1::{Keypair, Message, Secp256k1, SecretKey},
};
use hdk::{
    contract::{
        Reserve, Terms, Timeout,
        claim::Claim,
        delivery::Role,
        events::Receipt,
        funding::Funding,
        tripwire::{PairedOffer, Party, Secret},
    },
    oracle::{self, Digest},
    p2mr::{Profile, Target},
    signing::{ExitSigner, Mode, StatelessKey},
};

struct Loan {
    offer: PairedOffer,
    gates: [Secret; 2],
    signers: [ExitSigner; 2],
    keys: [Keypair; 2],
}

fn loan() -> Result<Loan> {
    let secp = Secp256k1::new();
    let keys =
        [1, 2].map(|b| Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[b; 32]).unwrap()));
    let signers = [
        ExitSigner::fresh(Mode::Stateful, 2)?,
        ExitSigner::fresh(Mode::Stateful, 2)?,
    ];
    let gates = [Secret::fresh()?, Secret::fresh()?];
    let party = |i: usize| Party {
        secp: keys[i].x_only_public_key().0,
        exits: signers[i].public_key(),
        gate: gates[i].commitment(),
    };
    let oracle = StatelessKey::fresh()?;
    let output = |tag, sats| TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([tag; 20])),
    };
    let terms = Terms {
        profile: Profile::HashCover,
        event_id: [3; 32],
        oracle: oracle.public_key(),
        source: OutPoint::new(Txid::from_byte_array([4; 32]), 1),
        reserve: None,
        locked_sats: 1_000_000,
        exit_fee_sats: 10_000,
        outcomes: [
            (
                "liquidate".into(),
                vec![output(5, 690_000), output(6, 300_000)],
            ),
            ("repay".into(), vec![output(6, 990_000)]),
        ]
        .into(),
        timeout: None,
    };
    let offer = PairedOffer {
        funding: Funding {
            inputs: vec![Reserve {
                outpoint: terms.source,
                output: output(7, 1_100_000),
            }],
            change: vec![output(8, 99_000)],
            fee_sats: 1_000,
        },
        announcement: oracle::announce(&[9; 32], &oracle, &terms.event_id, terms.outcomes.keys())?,
        terms,
        dlc_announcement_sha256: [10; 32],
        borrower: party(0),
        lender: party(1),
    };
    Ok(Loan {
        offer,
        gates,
        signers,
        keys,
    })
}

fn receipt(label: &str) -> Receipt {
    Receipt::Event {
        label: label.to_owned(),
        opening: oracle::opening(&[9; 32], &[3; 32], label),
    }
}

#[test]
fn approved_payout_and_cold_claim_have_the_same_body() -> Result<()> {
    for label in ["repay", "liquidate"] {
        let Loan {
            offer,
            gates: [a, b],
            signers: [x, y],
            keys,
        } = loan()?;
        let approved = offer.id()?;
        let plan = offer.clone().prepare(approved)?;
        let peer: PairedOffer = serde_json::from_slice(&serde_json::to_vec(&offer)?)?;
        let peer = peer.prepare(approved)?;
        assert_eq!(plan.funding(), peer.funding());
        let borrower = a.bind(&plan, Role::Borrower)?;
        let lender = b.bind(&peer, Role::Lender)?;
        let sigs = |digest: Digest| {
            keys.map(|k| {
                Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(digest), &k)
            })
        };
        let signatures = sigs(plan.dlc_sighash(label)?);
        let other = if label == "repay" {
            "liquidate"
        } else {
            "repay"
        };
        let wrong = sigs(plan.dlc_sighash(other)?);
        let bs = plan.sign_fallbacks(x)?;
        let ls = peer.sign_fallbacks(y)?;
        let mut bad = ls.clone();
        bad[0].0[20] ^= 1;
        assert!(offer.clone().prepare(approved)?.verify(&bs, &bad).is_err());
        assert!(
            offer
                .clone()
                .prepare(approved)?
                .verify(&bs, &ls[..1])
                .is_err()
        );
        let ready = plan.verify(&bs, &ls)?;
        let peer = peer.verify(&bs, &ls)?;
        let pin = peer.claim(label)?.sha256();
        let bytes = ready.claim(label)?.encode();
        let expected = OutPoint::new(ready.funding().compute_txid(), 0);
        let coin = ready.funding().output[0].clone();
        let event = receipt(label);
        assert!(ready.request_release(&event, wrong).is_err());
        assert!(ready.request_release(&receipt(other), signatures).is_err());
        let corrupt = Receipt::Event {
            label: label.into(),
            opening: [0; 32],
        };
        assert!(ready.request_release(&corrupt, signatures).is_err());
        let request = ready.request_release(&event, signatures)?;
        let a = borrower.disclose(&request)?;
        let b = lender.disclose(&peer.request_release(&event, signatures)?)?;
        assert!(
            ready
                .request_release(&event, signatures)?
                .complete(a, [0; 32])
                .is_err()
        );
        assert!(
            ready
                .request_release(&event, signatures)?
                .complete(b, a)
                .is_err()
        );
        let dlc = request.complete(a, b)?;
        drop((ready, peer));
        let claim = Claim::open(&bytes, pin, expected, &coin)?;
        assert!(claim.settle(&receipt(other)).is_err());
        let dhc = claim.settle(&event)?;
        assert_eq!(dlc.compute_txid(), dhc.compute_txid());
        assert_ne!(dlc.compute_wtxid(), dhc.compute_wtxid());
        assert_eq!(dhc.output, offer.terms.outcomes[label]);
        assert_eq!(dlc.input[0].witness[2], b);
        assert_eq!(dlc.input[0].witness[3], a);
        for tx in [dlc, dhc] {
            Target::Hashstone.check_inputs(&tx, std::slice::from_ref(&coin))?;
        }
    }
    Ok(())
}

#[test]
fn a_copied_gate_cannot_request_disclosure_for_a_different_loan() -> Result<()> {
    let Loan {
        offer,
        gates: [a, b],
        ..
    } = loan()?;
    let approved = offer.id()?;
    let plan = offer.clone().prepare(approved)?;
    assert!(b.bind(&plan, Role::Borrower).is_err());
    let original = a.commitment();
    let borrower = a.bind(&plan, Role::Borrower)?;
    let Loan {
        mut offer,
        keys,
        signers: [x, y],
        ..
    } = loan()?;
    offer.borrower.gate = original;
    assert!(offer.clone().prepare(approved).is_err());
    let plan = offer.clone().prepare(offer.id()?)?;
    let msg = Message::from_digest(plan.dlc_sighash("repay")?);
    let sigs = keys.map(|k| Secp256k1::new().sign_schnorr_no_aux_rand(&msg, &k));
    let bs = plan.sign_fallbacks(x)?;
    let ls = plan.sign_fallbacks(y)?;
    let ready = plan.verify(&bs, &ls)?;
    assert!(
        borrower
            .disclose(&ready.request_release(&receipt("repay"), sigs)?)
            .is_err()
    );
    Ok(())
}

#[test]
fn invalid_or_downgraded_agreements_cannot_be_prepared() -> Result<()> {
    let offer = loan()?.offer;
    let bad = |change: fn(&mut PairedOffer)| -> Result<()> {
        let mut o = offer.clone();
        change(&mut o);
        let id = o.id()?;
        assert_ne!(offer.id()?, id);
        assert!(o.prepare(id).is_err());
        Ok(())
    };
    bad(|o| o.lender.gate = o.borrower.gate)?;
    bad(|o| o.lender.gate = o.announcement.commitments["repay"])?;
    bad(|o| o.lender.gate = oracle::commitment(&[0; 32]))?;
    bad(|o| o.lender.secp = o.borrower.secp)?;
    bad(|o| o.lender.exits = o.borrower.exits)?;
    bad(|o| o.terms.profile = Profile::Typed)?;
    bad(|o| o.announcement.signature.0[0] ^= 1)?;
    bad(|o| {
        o.terms.timeout = Some(Timeout {
            height: 100,
            outputs: o.terms.outcomes["repay"].clone(),
        })
    })?;
    bad(|o| o.funding.fee_sats += 1)?;
    Ok(())
}
