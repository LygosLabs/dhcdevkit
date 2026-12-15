//! Independent peers and an untrusted courier, using synthetic regtest coins only.
use anyhow::Result;
use hdk::{
    bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid, WPubkeyHash, hashes::Hash},
    contract::{
        self, Archive, Offer, PartyKeys, Reserve, Sign, Terms, Timeout,
        delivery::{BackupAck, Role},
        events::Policy,
        external,
        funding::Funding,
        review::{Expectations, ReviewOptions, ReviewVerdict, VerifyPolicy},
    },
    exchange::{Exchange, Frame, MAX_TRANSCRIPT_SIZE, Pins, Stage, Update},
    oracle,
    p2mr::{self, Profile},
    signing::{ExitSigner, Key, Mode, Signature, StatelessKey},
    wire,
};
use sha2::{Digest as _, Sha256};

const BORROWER_ACK: Frame = Frame::BackupAck(Role::Borrower);
const LENDER_ACK: Frame = Frame::BackupAck(Role::Lender);

fn restart(peer: Exchange) -> Result<Exchange> {
    let stage = peer.stage();
    let (bytes, pins) = peer.snapshot()?;
    let local = serde_json::to_vec(&pins)?;
    drop(peer);
    let restored = Exchange::restore(&bytes, serde_json::from_slice(&local)?)?;
    assert_eq!(restored.stage(), stage);
    assert_eq!(restored.snapshot()?, (bytes, pins));
    Ok(restored)
}

// Lose the first delivery, restart the sender, then deliver two copies.
fn resend(sender: Exchange, receiver: &mut Exchange, frame: Frame) -> Result<Exchange> {
    let lost = sender.frame(frame)?;
    let sender = restart(sender)?;
    let retry = sender.frame(frame)?;
    assert_eq!(retry, lost);
    assert_eq!(receiver.post(frame, &retry)?, Update::Recorded);
    let before = receiver.snapshot()?;
    assert_eq!(receiver.post(frame, &lost)?, Update::Duplicate);
    assert_eq!(receiver.snapshot()?, before);
    Ok(sender)
}

fn refuse(peer: &mut Exchange, frame: Frame, bytes: &[u8]) -> Result<()> {
    let before = peer.snapshot()?;
    assert!(peer.post(frame, bytes).is_err(), "accepted bad {frame:?}");
    assert_eq!(peer.snapshot()?, before);
    Ok(())
}

fn payout(tag: u8, sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([tag; 20])),
    }
}

fn quorum(borrower: PartyKeys, lender: PartyKeys, source: OutPoint) -> Result<Offer> {
    let primary = StatelessKey::fresh()?;
    let terms = Terms {
        profile: Profile::HashCover,
        event_id: [14; 32],
        oracle: primary.public_key(),
        source,
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes: [
            ("repay".into(), vec![payout(1, 99_000)]),
            ("sell".into(), vec![payout(2, 80_000), payout(1, 19_000)]),
        ]
        .into(),
        timeout: Some(Timeout {
            height: 501,
            outputs: vec![payout(2, 99_000)],
        }),
    };
    let announce = |key: &StatelessKey, tag| {
        oracle::announce(&[tag; 32], key, &terms.event_id, terms.outcomes.keys())
    };
    let announcement = announce(&primary, 1)?;
    let mut additional = vec![];
    for tag in [2, 3] {
        let key = StatelessKey::fresh()?;
        additional.push((key.public_key(), announce(&key, tag)?));
    }
    Ok(contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower,
        lender,
        announcement,
        policy: Some(Policy {
            threshold: 2,
            additional,
            bits: None,
        }),
    })?)
}

#[test]
fn independent_quorum_peers_survive_lost_deliveries_and_gate_wallet_handoff() -> Result<()> {
    let wallet = StatelessKey::fresh()?;
    let backup = StatelessKey::fresh()?.public_key();
    let input = Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([17; 32]), 2),
        output: TxOut {
            value: Amount::from_sat(105_000),
            script_pubkey: p2mr::payout(Profile::Typed, wallet.public_key(), backup)?,
        },
    };
    let borrower_exits = ExitSigner::fresh(Mode::Stateless, 3)?;
    let lender_exits = ExitSigner::fresh(Mode::Stateful, 3)?;
    let borrower_joint = StatelessKey::fresh()?;
    let lender_joint = StatelessKey::fresh()?;
    let borrower_keys = PartyKeys::new(&borrower_exits, &borrower_joint);
    let lender_keys = PartyKeys::new(&lender_exits, &lender_joint);
    let expected = quorum(borrower_keys, lender_keys, input.outpoint)?.with_funding(Funding {
        inputs: vec![input.clone()],
        change: vec![payout(1, 4_000)],
        fee_sats: 1_000,
    })?;
    expected
        .estimate(Mode::Stateless, Mode::Stateful)?
        .require_fit()?;
    let id = expected.id()?;
    let proposal = wire::encode(&expected)?;
    let mut borrower = restart(Exchange::observe(Role::Borrower, borrower_keys, &proposal)?)?;
    assert_eq!(borrower.stage(), Stage::Review);
    borrower.approve(id)?;
    let mut borrower = restart(borrower)?;
    assert_eq!(borrower.stage(), Stage::AwaitingAccept);
    assert_eq!(borrower.frame(Frame::Offer)?, proposal);
    let mut lender = Exchange::observe(Role::Lender, lender_keys, &borrower.frame(Frame::Offer)?)?;
    assert_eq!(lender.offer(), &expected);
    assert!(lender.accept(|_| panic!("no local approval")).is_err());
    lender.approve(expected.id()?)?;
    assert!(borrower.accept(|_| panic!("wrong role")).is_err());
    assert!(lender.sign(|_| panic!("wrong role")).is_err());
    assert!(borrower.sign(|_| panic!("missing acceptance")).is_err());
    assert!(lender.funding().is_err());
    let before_accept = lender.snapshot()?.0;
    assert_eq!(
        lender.accept(|req| {
            assert_eq!(req.exits().count(), 3);
            assert_eq!(req.funding().input[0].previous_output, input.outpoint);
            Ok(req.sign(lender_exits)?)
        })?,
        Update::Recorded
    );
    assert!(Exchange::restore(&before_accept, lender.snapshot()?.1).is_err());
    let mut lender = resend(lender, &mut borrower, Frame::Accept)?;
    assert_eq!(
        lender.accept(|_| panic!("second accept"))?,
        Update::Duplicate
    );
    let mut borrower = restart(borrower)?;
    let (before_sign, local) = borrower.snapshot()?;
    let mut awaiting_sign = Exchange::restore(&before_sign, local)?;
    assert_eq!(borrower.stage(), Stage::AwaitingSign);
    assert!(borrower.frame(Frame::Archive).is_err());
    assert!(
        borrower
            .acknowledge(&[], |_| panic!("premature backup"))
            .is_err()
    );
    assert_eq!(
        borrower.sign(|req| Ok(req.sign(borrower_exits)?))?,
        Update::Recorded
    );
    let mut borrower = resend(borrower, &mut lender, Frame::Sign)?;
    assert_eq!(borrower.sign(|_| panic!("second sign"))?, Update::Duplicate);

    let borrower_copy = borrower.frame(Frame::Archive)?;
    let lender_copy = lender.frame(Frame::Archive)?;
    assert_eq!(borrower_copy, lender_copy);
    assert_eq!(
        lender.post(Frame::Archive, &borrower_copy)?,
        Update::Duplicate
    );
    assert_eq!(
        lender.stage(),
        Stage::AwaitingBackups {
            borrower: false,
            lender: false
        }
    );
    assert!(
        lender
            .acknowledge(&lender_copy[1..], |_| panic!("bad readback"))
            .is_err()
    );
    assert!(
        borrower
            .acknowledge(&borrower_copy, |req| req.sign(&lender_joint))
            .is_err()
    );
    assert!(borrower.funding().is_err());
    borrower.acknowledge(&borrower_copy, |req| req.sign(&borrower_joint))?;
    lender.acknowledge(&lender_copy, |req| req.sign(&lender_joint))?;
    assert_eq!(
        borrower.stage(),
        Stage::AwaitingBackups {
            borrower: true,
            lender: false
        }
    );
    assert_eq!(
        lender.stage(),
        Stage::AwaitingBackups {
            borrower: false,
            lender: true
        }
    );
    assert!(borrower.funding().is_err() && lender.funding().is_err());
    let borrower_ack = borrower.frame(BORROWER_ACK)?;
    refuse(&mut borrower, LENDER_ACK, &borrower_ack)?;
    refuse(&mut awaiting_sign, BORROWER_ACK, &borrower_ack)?;
    assert_invalid(
        &transcript([
            &proposal,
            &borrower.frame(Frame::Accept)?,
            &[],
            &borrower_ack,
            &[],
        ]),
        borrower.snapshot()?.1,
    );
    let mut damaged: BackupAck = wire::decode(&borrower_ack, id)?;
    damaged.signature.0[11] ^= 1;
    refuse(&mut lender, BORROWER_ACK, &wire::encode(&damaged)?)?;
    assert!(lender.funding().is_err());

    let mut borrower = resend(borrower, &mut lender, BORROWER_ACK)?;
    let mut lender = resend(lender, &mut borrower, LENDER_ACK)?;
    assert_eq!(
        borrower.acknowledge(&borrower_copy, |_| panic!("second backup"))?,
        Update::Duplicate
    );
    assert_eq!(
        lender.acknowledge(&lender_copy, |_| panic!("second backup"))?,
        Update::Duplicate
    );
    let mut borrower = restart(borrower)?;
    assert_eq!(borrower.stage(), Stage::BackedUp);
    let (bytes, pins) = borrower.snapshot()?;
    assert_eq!(bytes, lender.snapshot()?.0);
    assert_ne!(pins, lender.snapshot()?.1);
    for frame in [
        Frame::Offer,
        Frame::Accept,
        Frame::Sign,
        Frame::Archive,
        BORROWER_ACK,
        LENDER_ACK,
    ] {
        let mut posted = lender.frame(frame)?;
        assert_eq!(borrower.post(frame, &posted)?, Update::Duplicate);
        posted.pop();
        refuse(&mut borrower, frame, &posted)?;
    }

    // The reviewing wallet can independently require the complete archive and
    // both acknowledgments, even if the two transcript files no longer exist.
    let keys = expected
        .oracles()
        .skip(1)
        .map(|(key, _)| key)
        .collect::<Vec<_>>();
    let policy = VerifyPolicy::from_terms(
        &expected.terms,
        expected.funding.as_ref(),
        Some((borrower_keys, lender_keys)),
        &keys,
        2,
        None,
    )?
    .with_approved_offer_id(id);
    assert_eq!(
        policy
            .review_frames(&[&lender_copy, &borrower_ack])?
            .verdict,
        ReviewVerdict::Incomplete
    );
    assert!(
        policy
            .review_frames(&[&lender_copy, &borrower_ack, &borrower_ack])
            .is_err()
    );
    assert!(
        policy
            .review_frames(&[&lender_copy, &wire::encode(&damaged)?])
            .is_err()
    );
    let lender_ack = lender.frame(LENDER_ACK)?;
    let report = policy.review_with_backups(&[&borrower_ack, &lender_copy, &lender_ack])?;
    assert_eq!(report.verdict, ReviewVerdict::Match);
    assert!(report.evidence.backups.lender && report.evidence.backups.borrower);
    assert_eq!(
        report.evidence,
        policy
            .review_frames(&[
                &lender_ack,
                &proposal,
                &borrower.frame(Frame::Sign)?,
                &borrower_ack,
                &lender.frame(Frame::Accept)?
            ])?
            .evidence
    );
    let local = Expectations::from(&policy);
    let strict = ReviewOptions {
        require_terms: true,
        require_backups: true,
    };
    let resumed = local.review_exchange(&bytes, pins, strict)?;
    assert_eq!(resumed.verdict, ReviewVerdict::Match);
    assert_eq!(resumed.evidence, report.evidence);
    assert_eq!(resumed.exchange.unwrap().stage, Stage::BackedUp);
    let mut bad_pins = pins;
    bad_pins.transcript_sha256[0] ^= 1;
    assert!(local.review_exchange(&bytes, bad_pins, strict).is_err());
    let mut unpinned = local;
    unpinned.offer_id = None;
    assert_eq!(
        unpinned.review_exchange(&bytes, pins, strict)?.verdict,
        ReviewVerdict::Incomplete
    );
    let mut reordered = policy;
    reordered.oracle_keys.swap(0, 1);
    assert_eq!(
        reordered.review_frames(&[&lender_copy])?.mismatches,
        ["oracleKeys"]
    );

    let (ready, mut psbt) = borrower.funding()?;
    assert_eq!(psbt, lender.funding()?.1);
    assert_eq!(psbt.inputs[0].witness_utxo.as_ref(), Some(&input.output));
    ready.sign_payout_input(&mut psbt, 0, Profile::Typed, &wallet, backup)?;
    let tx = ready.finalize_funding(&psbt, &[])?;
    lender.funding()?.0.verify_signed_funding(&tx, &[])?;

    // Even a freshly hashed transcript must verify the actual acknowledgment.
    let corrupt = transcript([
        &proposal,
        &borrower.frame(Frame::Accept)?,
        &borrower.frame(Frame::Sign)?,
        &wire::encode(&damaged)?,
        &borrower.frame(LENDER_ACK)?,
    ]);
    assert_invalid(&corrupt, pins);
    Ok(())
}

fn fixture() -> Result<Archive> {
    Ok(serde_json::from_slice(include_bytes!(
        "../fixtures/wire-archive.json"
    ))?)
}

#[test]
fn v1_posts_reject_invalid_order_wrong_approval_and_bad_batches_immediately() -> Result<()> {
    let archive = fixture()?;
    let id = archive.offer.id()?;
    let proposal = wire::encode(&archive.offer)?;
    let accepted = wire::encode(&archive.accept)?;
    let signed = wire::encode(&archive.sign)?;
    let stored = wire::encode(&archive)?;
    let party = archive.offer.lender;
    assert!(Exchange::observe(Role::Borrower, party, &proposal).is_err());
    let mut invalid = archive.offer.clone();
    invalid.announcement.signature.0[9] ^= 1;
    assert!(Exchange::observe(Role::Lender, party, &wire::encode(&invalid)?).is_err());
    let mut peer = Exchange::observe(Role::Lender, party, &proposal)?;
    assert!(peer.approve([0; 32]).is_err());
    refuse(&mut peer, Frame::Accept, &accepted)?;
    refuse(&mut peer, Frame::Sign, &signed)?;
    peer.approve(id)?;
    refuse(&mut peer, Frame::Archive, &stored)?;
    refuse(&mut peer, Frame::Sign, &signed)?;
    refuse(&mut peer, Frame::Accept, &signed)?;
    let mut wrong = archive.accept.clone();
    wrong.offer_id[0] ^= 1;
    refuse(&mut peer, Frame::Accept, &wire::encode(&wrong)?)?;
    let mut damaged = archive.accept.clone();
    damaged.lender.last_mut().unwrap().0[7] ^= 1;
    assert!(peer.accept(|_| Ok(damaged.clone())).is_err());
    refuse(&mut peer, Frame::Accept, &wire::encode(&damaged)?)?;
    assert_eq!(peer.stage(), Stage::AwaitingAccept);
    peer.post(Frame::Accept, &accepted)?;
    refuse(&mut peer, Frame::Archive, &stored)?;
    let mut bad_sign = archive.sign.clone();
    bad_sign.borrower.swap(0, 1);
    refuse(&mut peer, Frame::Sign, &wire::encode(&bad_sign)?)?;
    assert_eq!(peer.stage(), Stage::AwaitingSign);
    assert!(peer.frame(Frame::Archive).is_err());
    peer.post(Frame::Sign, &signed)?;
    let mut peer = restart(peer)?;
    peer.approve(id)?;
    assert!(peer.approve([1; 32]).is_err());
    assert_eq!(peer.frame(Frame::Archive)?, stored);
    refuse(&mut peer, Frame::Accept, &wire::encode(&damaged)?)?;
    assert!(peer.funding().is_err());
    Ok(())
}

// Build foreign transcripts independently of Exchange::snapshot, including
// deliberately invalid ones. Re-pin the digest to exercise the replay checks.
fn transcript(slots: [&[u8]; 5]) -> Vec<u8> {
    let mut bytes = b"HDKX\x01".to_vec();
    for frame in slots {
        bytes.extend((frame.len() as u32).to_be_bytes());
        bytes.extend(frame);
    }
    bytes
}

fn assert_invalid(bytes: &[u8], mut pins: Pins) {
    pins.transcript_sha256 = Sha256::digest(bytes).into();
    assert!(Exchange::restore(bytes, pins).is_err());
}

#[test]
fn transcript_requires_local_pins_valid_frames_order_and_exact_bounds() -> Result<()> {
    let archive = fixture()?;
    let offer = wire::encode(&archive.offer)?;
    let accept = wire::encode(&archive.accept)?;
    let sign = wire::encode(&archive.sign)?;
    let saved = transcript([&offer, &accept, &sign, &[], &[]]);
    let pins = Pins {
        role: Role::Borrower,
        party: archive.offer.borrower,
        approved: Some(archive.offer.id()?),
        transcript_sha256: Sha256::digest(&saved).into(),
    };
    let restored = Exchange::restore(&saved, pins)?;
    assert_eq!(restored.snapshot()?, (saved.clone(), pins));
    assert_eq!(restored.frame(Frame::Archive)?, wire::encode(&archive)?);
    for wrong in [
        Pins {
            role: Role::Lender,
            ..pins
        },
        Pins {
            approved: None,
            ..pins
        },
        Pins {
            approved: Some([3; 32]),
            ..pins
        },
        Pins {
            party: PartyKeys {
                joint: archive.offer.lender.joint,
                ..pins.party
            },
            ..pins
        },
    ] {
        assert!(Exchange::restore(&saved, wrong).is_err());
    }
    assert_invalid(&transcript([&offer, &[], &sign, &[], &[]]), pins);
    assert_invalid(&transcript([&offer, &sign, &accept, &[], &[]]), pins);
    assert_invalid(&transcript([&offer, &accept, &sign, &accept, &[]]), pins);
    let mut invalid = archive.accept;
    invalid.lender.pop();
    assert_invalid(
        &transcript([&offer, &wire::encode(&invalid)?, &[], &[], &[]]),
        pins,
    );
    let mut invalid = archive.sign;
    invalid.borrower[1].0[4] ^= 1;
    assert_invalid(
        &transcript([&offer, &accept, &wire::encode(&invalid)?, &[], &[]]),
        pins,
    );
    let mut unknown = saved.clone();
    unknown[4] += 1;
    assert_invalid(&unknown, pins);
    assert_invalid(&saved[..saved.len() - 1], pins);
    assert_invalid(&saved[..8], pins);
    assert_invalid(&[saved.as_slice(), &[0]].concat(), pins);
    let mut huge_slot = saved;
    huge_slot[5..9].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_invalid(&huge_slot, pins);
    assert!(Exchange::restore(&vec![0; MAX_TRANSCRIPT_SIZE + 1], pins).is_err());
    Ok(())
}

#[test]
fn even_valid_alternatives_cannot_replace_a_reply_or_acknowledge_another_archive() -> Result<()> {
    // A stateless external signer can generate two valid encodings for a
    // batch using different randomizers. No one-use position is reused.
    let mut seed = [0; 48];
    getrandom::fill(&mut seed)?;
    let device = shrincs::keygen(&seed, shrincs::TreeStructure::Balanced { depth: 0 })?;
    let bj = StatelessKey::fresh()?;
    let lj = StatelessKey::fresh()?;
    let borrower = PartyKeys {
        exits: Key(device.public),
        joint: bj.public_key(),
    };
    let l = ExitSigner::fresh(Mode::Stateful, 3)?;
    let lender = PartyKeys::new(&l, &lj);
    let input = Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([18; 32]), 1),
        output: payout(3, 100_500),
    };
    let offer = quorum(borrower, lender, input.outpoint)?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, l)?;
    let reply = |randomizer| -> Result<Sign> {
        let request = external::sign_request(&offer, id, &accept)?;
        let (context, messages) = request.signing_data();
        let mut borrower = Vec::new();
        for message in messages {
            let sig = shrincs::sign(
                message,
                context,
                &device.secret,
                None,
                Some(&[randomizer; 16]),
            )?;
            borrower.push(Signature(sig.as_bytes().to_vec()));
        }
        Ok(external::complete_sign(
            request,
            Sign {
                offer_id: id,
                borrower,
            },
        )?)
    };
    let sign = reply(7)?;
    let alternate = reply(8)?;
    assert_ne!(sign, alternate);
    let mut peer = Exchange::observe(Role::Borrower, borrower, &wire::encode(&offer)?)?;
    peer.approve(id)?;
    peer.post(Frame::Accept, &wire::encode(&accept)?)?;
    peer.post(Frame::Sign, &wire::encode(&sign)?)?;
    let mut peer = restart(peer)?;
    assert_eq!(peer.sign(|_| panic!("already issued"))?, Update::Duplicate);
    refuse(&mut peer, Frame::Sign, &wire::encode(&alternate)?)?;
    let other = contract::verify_signed_contract(
        Archive {
            offer: offer.clone(),
            accept: accept.clone(),
            sign: alternate,
        },
        id,
    )?;
    let other_bytes = wire::encode(other.archive())?;
    refuse(&mut peer, Frame::Archive, &other_bytes)?;
    let other_ack = BackupAck::after_readback(&other, Role::Lender, &lj, &other_bytes)?;
    other_ack.verify(&other)?;
    let stored = peer.frame(Frame::Archive)?;
    peer.acknowledge(&stored, |req| req.sign(&bj))?;
    refuse(&mut peer, LENDER_ACK, &wire::encode(&other_ack)?)?;
    assert_eq!(
        peer.stage(),
        Stage::AwaitingBackups {
            borrower: true,
            lender: false
        }
    );

    let ready = contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        id,
    )?;
    let ack = BackupAck::after_readback(&ready, Role::Lender, &lj, &stored)?;
    peer.post(LENDER_ACK, &wire::encode(&ack)?)?;
    assert_eq!(peer.stage(), Stage::BackedUp);
    assert!(peer.funding().is_err());
    assert!(peer.resolve_funding(input.clone(), 499).is_err());
    peer.resolve_funding(input.clone(), 500)?;
    let expected = peer.funding()?.1;
    let mut peer = restart(peer)?;
    assert!(peer.funding().is_err());
    peer.resolve_funding(input, 500)?;
    assert_eq!(peer.funding()?.1, expected);
    assert_eq!(peer.frame(Frame::Archive)?, stored);
    Ok(())
}
