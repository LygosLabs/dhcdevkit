//! Integration tests for wallet-independent offline HDK recovery bundles and
//! bounded fragment transport.
#![forbid(unsafe_code)]

use anyhow::Result;
use hdk::{
    bitcoin::{
        Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid, Witness,
        consensus::encode::serialize as consensus_serialize, hashes::Hash,
    },
    contract::{
        self, Archive, CoinMismatch, PartyKeys, Reserve, Terms, Timeout, VerifiedContract,
        events::{Policy, Receipt},
        funding::Funding,
        spend::Spend,
    },
    numeric::{self, Band, Observation},
    oracle::{self, Digest},
    p2mr::{self, Profile},
    recovery::{
        BUNDLE_HEADER_LEN, BUNDLE_TRAILER_LEN, BUNDLE_VERSION, Error as RecoveryError,
        FRAGMENT_HEADER_LEN, FRAGMENT_TRAILER_LEN, FRAGMENT_VERSION, Fragment, MAX_BUNDLE_SIZE,
        MAX_FRAGMENT_COUNT, MAX_FRAGMENT_PAYLOAD, MAX_FUNDING_TX_SIZE, MIN_BUNDLE_SIZE,
        MIN_FRAGMENT_PAYLOAD, Network, OpenAnchor, Reassembler, RecoveryBundle,
    },
    signing::{ExitSigner, Mode, StatelessKey},
    wire::{self, Error as WireError},
};
use sha2::{Digest as _, Sha256};
use std::{
    fs,
    io::{self, Cursor, Read},
    path::PathBuf,
};

const FIXTURE_ID: &str = "e8be5e03ca17f4556aaa8c7b5ac00405c27aea013c62e4823be5fc6a79184697";
const FIXTURE_ARCHIVE_SHA256: &str =
    "762fdc80aa1744cb81a52858a1b6870ee98657e9ae328a3531b4f6eed73aecbe";
const FIXTURE_REPAY_TXID: &str = "b62bd386e1bbecb06e72a10617625a16ad3c8270bf26951f2f1f229838a8c0a9";

fn fixture_archive() -> Result<Archive> {
    Ok(serde_json::from_slice(include_bytes!(
        "../fixtures/wire-archive.json"
    ))?)
}

fn fixture_receipt() -> Result<Receipt> {
    Ok(serde_json::from_slice(include_bytes!(
        "../fixtures/wire-receipt.json"
    ))?)
}

fn payout_script(profile: Profile) -> Result<ScriptBuf> {
    p2mr::payout(
        profile,
        StatelessKey::fresh()?.public_key(),
        StatelessKey::fresh()?.public_key(),
    )
}

fn single_payout(profile: Profile, sats: u64) -> Result<Vec<TxOut>> {
    Ok(vec![TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: payout_script(profile)?,
    }])
}

fn temp_dir(label: &str) -> Result<PathBuf> {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce)?;
    let dir = std::env::temp_dir().join(format!(
        "hdk-recovery-{label}-{}-{}",
        std::process::id(),
        hex::encode(nonce)
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

struct FundedContract {
    ready: VerifiedContract,
    funding_tx: Transaction,
    event_id: Digest,
    opening_keys: Vec<Digest>,
}

fn build_funded_named_contract(seed_byte: u8, with_timeout: bool) -> Result<FundedContract> {
    let profile = Profile::Typed;
    let wallet_primary = StatelessKey::fresh()?;
    let wallet_backup = StatelessKey::fresh()?;
    let wallet_coin = Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([seed_byte; 32]), 0),
        output: TxOut {
            value: Amount::from_sat(120_000),
            script_pubkey: p2mr::payout(
                profile,
                wallet_primary.public_key(),
                wallet_backup.public_key(),
            )?,
        },
    };
    let mut event_id = [0u8; 32];
    let mut opening_key = [0u8; 32];
    getrandom::fill(&mut event_id)?;
    getrandom::fill(&mut opening_key)?;
    let oracle_key = StatelessKey::fresh()?;

    let terms = Terms {
        profile,
        event_id,
        oracle: oracle_key.public_key(),
        source: wallet_coin.outpoint,
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes: [
            ("repay".into(), single_payout(profile, 99_000)?),
            ("default".into(), single_payout(profile, 99_000)?),
        ]
        .into(),
        timeout: with_timeout
            .then(|| -> Result<Timeout> {
                Ok(Timeout {
                    height: 300_000,
                    outputs: single_payout(profile, 99_000)?,
                })
            })
            .transpose()?,
    };
    let announcement =
        oracle::announce(&opening_key, &oracle_key, &event_id, terms.outcomes.keys())?;
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement,
        policy: None,
    })?
    .with_funding(Funding {
        inputs: vec![wallet_coin],
        change: single_payout(profile, 19_000)?,
        fee_sats: 1_000,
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

    let mut psbt = ready.create_funding_psbt()?;
    ready.sign_payout_input(
        &mut psbt,
        0,
        profile,
        &wallet_primary,
        wallet_backup.public_key(),
    )?;
    let funding_tx = ready.finalize_funding(&psbt, &[])?;
    assert!(!funding_tx.input[0].witness.is_empty());

    Ok(FundedContract {
        ready,
        funding_tx,
        event_id,
        opening_keys: vec![opening_key],
    })
}

fn build_quorum_contract() -> Result<FundedContract> {
    let profile = Profile::Typed;
    let mut event_id = [0u8; 32];
    getrandom::fill(&mut event_id)?;

    let mut opening_keys = Vec::new();
    let mut oracle_keys = Vec::new();
    for _ in 0..3 {
        let mut k = [0u8; 32];
        getrandom::fill(&mut k)?;
        opening_keys.push(k);
        oracle_keys.push(StatelessKey::fresh()?);
    }

    let terms = Terms {
        profile,
        event_id,
        oracle: oracle_keys[0].public_key(),
        source: OutPoint::new(Txid::from_byte_array([11; 32]), 0),
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes: [
            ("repay".into(), single_payout(profile, 99_000)?),
            ("liquidate".into(), single_payout(profile, 99_000)?),
        ]
        .into(),
        timeout: Some(Timeout {
            height: 310_000,
            outputs: single_payout(profile, 99_000)?,
        }),
    };
    let primary_ann = oracle::announce(
        &opening_keys[0],
        &oracle_keys[0],
        &event_id,
        terms.outcomes.keys(),
    )?;
    let additional = (1..3)
        .map(|i| {
            Ok((
                oracle_keys[i].public_key(),
                oracle::announce(
                    &opening_keys[i],
                    &oracle_keys[i],
                    &event_id,
                    terms.outcomes.keys(),
                )?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let policy = Policy {
        threshold: 2,
        additional,
        bits: None,
    };

    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement: primary_ann,
        policy: Some(policy),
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
    let funding_tx = ready.funding().clone();
    Ok(FundedContract {
        ready,
        funding_tx,
        event_id,
        opening_keys,
    })
}

fn build_numeric_quorum_contract() -> Result<(FundedContract, u8)> {
    let profile = Profile::Typed;
    let bits = 8u8;
    let mut event_id = [0u8; 32];
    getrandom::fill(&mut event_id)?;

    let mut opening_keys = Vec::new();
    let mut oracle_keys = Vec::new();
    for _ in 0..3 {
        let mut k = [0u8; 32];
        getrandom::fill(&mut k)?;
        opening_keys.push(k);
        oracle_keys.push(StatelessKey::fresh()?);
    }

    let outcomes = numeric::payouts(
        bits,
        &[
            Band {
                through: 127,
                outputs: single_payout(profile, 99_000)?,
            },
            Band {
                through: 255,
                outputs: single_payout(profile, 99_000)?,
            },
        ],
    )?;

    let terms = Terms {
        profile,
        event_id,
        oracle: oracle_keys[0].public_key(),
        source: OutPoint::new(Txid::from_byte_array([22; 32]), 0),
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes,
        timeout: Some(Timeout {
            height: 320_000,
            outputs: single_payout(profile, 99_000)?,
        }),
    };
    let primary_ann = numeric::announce(&opening_keys[0], &oracle_keys[0], &event_id, bits)?;
    let additional = (1..3)
        .map(|i| {
            Ok((
                oracle_keys[i].public_key(),
                numeric::announce(&opening_keys[i], &oracle_keys[i], &event_id, bits)?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let policy = Policy {
        threshold: 2,
        additional,
        bits: Some(bits),
    };

    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement: primary_ann,
        policy: Some(policy),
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
    let funding_tx = ready.funding().clone();
    Ok((
        FundedContract {
            ready,
            funding_tx,
            event_id,
            opening_keys,
        },
        bits,
    ))
}

fn observe_numeric(
    dir: &std::path::Path,
    opening_key: &Digest,
    event_id: &Digest,
    bits: u8,
    value: u64,
    ready: &VerifiedContract,
    oracle_index: usize,
) -> Result<Observation> {
    let (_, ann) = ready
        .offer()
        .oracles()
        .nth(oracle_index)
        .expect("valid oracle index");
    numeric::decide(dir, opening_key, event_id, bits, value, ann)
}

fn recompute_trailer(frame: &mut [u8]) {
    let body_end = frame.len() - BUNDLE_TRAILER_LEN;
    let digest: Digest = Sha256::digest(&frame[..body_end]).into();
    frame[body_end..].copy_from_slice(&digest);
}

#[test]
fn fixture_archive_bundle_roundtrip_and_settle() -> Result<()> {
    let archive = fixture_archive()?;
    let id = archive.offer.id()?;
    assert_eq!(hex::encode(id), FIXTURE_ID);

    let archive_frame = wire::encode(&archive)?;
    assert_eq!(
        hex::encode(Sha256::digest(&archive_frame)),
        FIXTURE_ARCHIVE_SHA256
    );

    let ready = contract::verify_signed_contract(archive, id)?;
    let funding_tx = ready.funding().clone();
    let outpoint = ready.outpoint();
    let coin = ready.collateral().clone();
    drop(ready);

    let bundle = RecoveryBundle::from_archive_frame(
        archive_frame.clone(),
        id,
        funding_tx.clone(),
        Network::ExperimentalRegtest,
    )?;
    assert_eq!(bundle.network(), Network::ExperimentalRegtest);
    assert_eq!(bundle.pinned_id(), id);
    assert_eq!(bundle.archive_frame(), archive_frame.as_slice());
    assert_eq!(hex::encode(bundle.archive_sha256()), FIXTURE_ARCHIVE_SHA256);
    assert_eq!(bundle.funding_tx(), &funding_tx);
    assert_eq!(bundle.funding_outpoint(), outpoint);
    assert_eq!(bundle.collateral(), &coin);

    // Deterministic canonical encoding.
    let encoded_a = bundle.encode()?;
    let encoded_b = bundle.encode()?;
    assert_eq!(encoded_a, encoded_b);
    let pin = bundle.sha256()?;
    assert_eq!(Digest::from(Sha256::digest(&encoded_a)), pin);

    // Stream write and exact single-bundle stream read (preserving trailing bytes).
    let mut stream_buf = Vec::new();
    bundle.write(&mut stream_buf)?;
    stream_buf.extend_from_slice(b"NEXT");
    let mut cursor = Cursor::new(stream_buf);
    let from_stream = RecoveryBundle::read(&mut cursor)?;
    assert_eq!(from_stream, bundle);
    let mut remainder = Vec::new();
    cursor.read_to_end(&mut remainder)?;
    assert_eq!(remainder, b"NEXT");

    // Open with independent anchor (both without and with optional SHA-256 pin).
    let anchor = OpenAnchor::new(Network::ExperimentalRegtest, id, outpoint, coin);
    let anchor_pinned = anchor.clone().with_sha256(pin);
    for opened in [
        RecoveryBundle::open_bytes(&encoded_a, &anchor)?,
        RecoveryBundle::open_bytes(&encoded_a, &anchor_pinned)?,
        from_stream.open(&anchor_pinned)?,
    ] {
        assert_eq!(opened.offer_id(), id);
        assert_eq!(opened.outpoint(), outpoint);
        let exit = opened.settle(&fixture_receipt()?)?;
        assert_eq!(exit.compute_txid().to_string(), FIXTURE_REPAY_TXID);
    }
    Ok(())
}

#[test]
fn witnessed_funding_tx_preserved_and_atomic_file_storage() -> Result<()> {
    let c1 = build_funded_named_contract(1, true)?;
    let c2 = build_funded_named_contract(2, false)?;
    let b1 = RecoveryBundle::from_ready(
        &c1.ready,
        c1.funding_tx.clone(),
        Network::ExperimentalRegtest,
    )?;
    let b2 = RecoveryBundle::from_ready(
        &c2.ready,
        c2.funding_tx.clone(),
        Network::ExperimentalRegtest,
    )?;

    let root = temp_dir("atomic")?;
    let path = root.join("nested").join("loan.hdkr");
    b1.save(&path)?;

    // No temporary files left behind and exact bytes written.
    let entries: Vec<_> =
        fs::read_dir(path.parent().unwrap())?.collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(entries.len(), 1);
    let disk_bytes = fs::read(&path)?;
    assert_eq!(disk_bytes, b1.encode()?);

    // Witnessed funding transaction survives file round-trip verbatim.
    let loaded = RecoveryBundle::load(&path)?;
    assert_eq!(loaded, b1);
    assert_eq!(
        loaded.funding_tx().compute_wtxid(),
        c1.funding_tx.compute_wtxid()
    );
    assert!(!loaded.funding_tx().input[0].witness.is_empty());

    let anchor1 =
        OpenAnchor::from_funding_tx(Network::ExperimentalRegtest, c1.ready.id(), &c1.funding_tx)?
            .with_sha256(b1.sha256()?);
    let opened1 = RecoveryBundle::open_file(&path, &anchor1)?;
    assert_eq!(
        opened1.funding_tx().compute_wtxid(),
        c1.funding_tx.compute_wtxid()
    );

    // Atomic overwrite replaces the file cleanly with b2.
    b2.save(&path)?;
    let anchor2 =
        OpenAnchor::from_funding_tx(Network::ExperimentalRegtest, c2.ready.id(), &c2.funding_tx)?;
    let opened2 = RecoveryBundle::open_file(&path, &anchor2)?;
    assert_eq!(opened2.offer_id(), c2.ready.id());

    // Saving onto a directory path fails cleanly and leaves no stray .tmp file.
    let dir_target = root.join("as-dir");
    fs::create_dir_all(&dir_target)?;
    let err = b2.save(&dir_target).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<RecoveryError>(),
        Some(RecoveryError::Io(_))
    ));
    let leftovers: Vec<_> = fs::read_dir(&root)?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty());

    fs::remove_dir_all(&root)?;
    Ok(())
}

#[test]
fn settles_named_quorum_numeric_and_timeout_receipts_offline() -> Result<()> {
    // 1. Named single-oracle + Timeout (with witnessed funding transaction).
    {
        let c = build_funded_named_contract(3, true)?;
        let bundle = RecoveryBundle::from_ready(
            &c.ready,
            c.funding_tx.clone(),
            Network::ExperimentalRegtest,
        )?;
        let encoded = bundle.encode()?;
        let anchor =
            OpenAnchor::from_funding_tx(Network::ExperimentalRegtest, c.ready.id(), &c.funding_tx)?
                .with_sha256(bundle.sha256()?);
        let event_id = c.event_id;
        let opening_key = c.opening_keys[0];
        drop(c);

        let recovered = RecoveryBundle::open_bytes(&encoded, &anchor)?;
        let repay = Receipt::Event {
            label: "repay".into(),
            opening: oracle::opening(&opening_key, &event_id, "repay"),
        };
        let exit = recovered.settle(&repay)?;
        assert_eq!(
            recovered.ready().identify_spend(&exit, None)?,
            Spend::Outcome {
                label: "repay".into(),
                oracles: vec![0],
            }
        );

        let timeout_tx = recovered.settle(&Receipt::Timeout)?;
        assert_eq!(
            recovered.ready().identify_spend(&timeout_tx, None)?,
            Spend::Timeout { height: 300_000 }
        );

        // Wrong opening fails closed.
        let bad_receipt = Receipt::Event {
            label: "repay".into(),
            opening: [0x55; 32],
        };
        assert!(recovered.settle(&bad_receipt).is_err());
    }

    // 2. Quorum 2-of-3 enumerated contract + Timeout.
    {
        let c = build_quorum_contract()?;
        let bundle = RecoveryBundle::from_ready(
            &c.ready,
            c.funding_tx.clone(),
            Network::ExperimentalRegtest,
        )?;
        let encoded = bundle.encode()?;
        let anchor =
            OpenAnchor::from_funding_tx(Network::ExperimentalRegtest, c.ready.id(), &c.funding_tx)?;
        let event_id = c.event_id;
        let keys = c.opening_keys.clone();
        drop(c);

        let recovered = RecoveryBundle::open_bytes(&encoded, &anchor)?;
        let quorum = Receipt::Quorum {
            label: "liquidate".into(),
            votes: vec![
                (0, oracle::opening(&keys[0], &event_id, "liquidate")),
                (2, oracle::opening(&keys[2], &event_id, "liquidate")),
            ],
        };
        let exit = recovered.settle(&quorum)?;
        assert_eq!(
            recovered.ready().identify_spend(&exit, None)?,
            Spend::Outcome {
                label: "liquidate".into(),
                oracles: vec![0, 2],
            }
        );

        // Single vote is rejected for threshold 2.
        let insufficient = Receipt::Quorum {
            label: "liquidate".into(),
            votes: vec![(0, oracle::opening(&keys[0], &event_id, "liquidate"))],
        };
        assert!(recovered.settle(&insufficient).is_err());

        let timeout_tx = recovered.settle(&Receipt::Timeout)?;
        assert_eq!(
            recovered.ready().identify_spend(&timeout_tx, None)?,
            Spend::Timeout { height: 310_000 }
        );
    }

    // 3. Numeric 2-of-3 contract (differing observations in same prefix) + Timeout.
    {
        let (c, bits) = build_numeric_quorum_contract()?;
        let dir0 = temp_dir("num-o0")?;
        let dir1 = temp_dir("num-o1")?;
        let dir2 = temp_dir("num-o2")?;
        let obs0 = observe_numeric(
            &dir0,
            &c.opening_keys[0],
            &c.event_id,
            bits,
            140,
            &c.ready,
            0,
        )?;
        let obs1 = observe_numeric(
            &dir1,
            &c.opening_keys[1],
            &c.event_id,
            bits,
            250,
            &c.ready,
            1,
        )?;
        let obs2_other_band = observe_numeric(
            &dir2,
            &c.opening_keys[2],
            &c.event_id,
            bits,
            10,
            &c.ready,
            2,
        )?;
        fs::remove_dir_all(&dir0)?;
        fs::remove_dir_all(&dir1)?;
        fs::remove_dir_all(&dir2)?;

        let bundle = RecoveryBundle::from_ready(
            &c.ready,
            c.funding_tx.clone(),
            Network::ExperimentalRegtest,
        )?;
        let encoded = bundle.encode()?;
        let anchor =
            OpenAnchor::from_funding_tx(Network::ExperimentalRegtest, c.ready.id(), &c.funding_tx)?;
        drop(c);

        let recovered = RecoveryBundle::open_bytes(&encoded, &anchor)?;
        let numeric_receipt = Receipt::Numeric {
            votes: vec![(0, obs0.clone()), (1, obs1)],
        };
        let exit = recovered.settle(&numeric_receipt)?;
        assert_eq!(
            recovered.ready().identify_spend(&exit, None)?,
            Spend::Numeric {
                prefix: "1".into(),
                first: 128,
                last: 255,
                oracles: vec![0, 1],
            }
        );

        // Conflicting prefix observations are rejected.
        let conflicting = Receipt::Numeric {
            votes: vec![(0, obs0), (2, obs2_other_band)],
        };
        assert!(recovered.settle(&conflicting).is_err());

        let timeout_tx = recovered.settle(&Receipt::Timeout)?;
        assert_eq!(
            recovered.ready().identify_spend(&timeout_tx, None)?,
            Spend::Timeout { height: 320_000 }
        );
    }

    Ok(())
}

#[test]
fn external_anchor_validation_rejects_mismatched_id_coin_pin_and_funding_tx() -> Result<()> {
    let c = build_funded_named_contract(4, true)?;
    let bundle =
        RecoveryBundle::from_ready(&c.ready, c.funding_tx.clone(), Network::ExperimentalRegtest)?;
    let encoded = bundle.encode()?;
    let good_pin = bundle.sha256()?;
    let id = c.ready.id();
    let outpoint = c.ready.outpoint();
    let coin = c.ready.collateral().clone();

    // 1. Wrong approved offer ID.
    let mut wrong_id = id;
    wrong_id[0] ^= 0xff;
    let err = RecoveryBundle::open_bytes(
        &encoded,
        &OpenAnchor::new(
            Network::ExperimentalRegtest,
            wrong_id,
            outpoint,
            coin.clone(),
        ),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err.downcast_ref::<RecoveryError>(),
        Some(RecoveryError::OfferIdMismatch { expected, found }) if *expected == wrong_id && *found == id
    ));

    // 2. Wrong chain outpoint -> CoinMismatch from VerifiedContract::restore_pinned.
    let wrong_outpoint = OutPoint::new(outpoint.txid, 1);
    let err = RecoveryBundle::open_bytes(
        &encoded,
        &OpenAnchor::new(
            Network::ExperimentalRegtest,
            id,
            wrong_outpoint,
            coin.clone(),
        ),
    )
    .err()
    .unwrap();
    assert!(err.is::<CoinMismatch>());

    // 3. Wrong chain coin value -> CoinMismatch.
    let mut wrong_coin = coin.clone();
    wrong_coin.value = Amount::from_sat(coin.value.to_sat() - 1);
    let err = RecoveryBundle::open_bytes(
        &encoded,
        &OpenAnchor::new(Network::ExperimentalRegtest, id, outpoint, wrong_coin),
    )
    .err()
    .unwrap();
    assert!(err.is::<CoinMismatch>());

    // 4. Wrong optional SHA-256 pin (both open_bytes and open).
    let mut wrong_pin = good_pin;
    wrong_pin[31] ^= 1;
    let pinned_wrong = OpenAnchor::new(Network::ExperimentalRegtest, id, outpoint, coin.clone())
        .with_sha256(wrong_pin);
    for err in [
        RecoveryBundle::open_bytes(&encoded, &pinned_wrong)
            .err()
            .unwrap(),
        bundle.open(&pinned_wrong).err().unwrap(),
    ] {
        assert!(matches!(
            err.downcast_ref::<RecoveryError>(),
            Some(RecoveryError::ChecksumMismatch { expected, found }) if *expected == wrong_pin && *found == good_pin
        ));
    }

    // 5. Swapped funding transaction inside bundle (even with recomputed trailer checksum) fails at open.
    let mut bad_funding = c.funding_tx.clone();
    bad_funding.output.push(TxOut {
        value: Amount::from_sat(500),
        script_pubkey: payout_script(Profile::Typed)?,
    });
    assert!(matches!(
        RecoveryBundle::from_ready(&c.ready, bad_funding.clone(), Network::ExperimentalRegtest)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::InvalidFundingTx)
    ));
    let forged = craft_bundle_bytes(
        Network::ExperimentalRegtest.as_u8(),
        id,
        bundle.archive_frame(),
        &consensus_serialize(&bad_funding),
    );
    let err = RecoveryBundle::open_bytes(
        &forged,
        &OpenAnchor::new(Network::ExperimentalRegtest, id, outpoint, coin.clone()),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err.downcast_ref::<RecoveryError>(),
        Some(RecoveryError::InvalidFundingTx)
    ));

    // 6. Funding transaction with non-empty script_sig is rejected.
    let mut scriptsig_funding = c.funding_tx.clone();
    scriptsig_funding.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]);
    assert!(matches!(
        RecoveryBundle::from_ready(&c.ready, scriptsig_funding, Network::ExperimentalRegtest)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::InvalidFundingTx)
    ));

    // 7. Non-canonical Bitcoin funding tx bytes (empty-witness segwit flag 00 01) rejected at decode.
    let unsigned = c.ready.funding().clone();
    let raw_unsigned = consensus_serialize(&unsigned);
    let mut noncanonical_tx = Vec::new();
    noncanonical_tx.extend_from_slice(&raw_unsigned[..4]); // version
    noncanonical_tx.extend_from_slice(&[0x00, 0x01]); // segwit marker+flag with empty witnesses
    noncanonical_tx.extend_from_slice(&raw_unsigned[4..raw_unsigned.len() - 4]);
    noncanonical_tx.extend(std::iter::repeat_n(0x00, unsigned.input.len())); // empty witness stack
    noncanonical_tx.extend_from_slice(&raw_unsigned[raw_unsigned.len() - 4..]); // locktime
    let noncanonical_bundle = craft_bundle_bytes(
        Network::ExperimentalRegtest.as_u8(),
        id,
        bundle.archive_frame(),
        &noncanonical_tx,
    );
    let err = RecoveryBundle::decode(&noncanonical_bundle).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<RecoveryError>(),
        Some(RecoveryError::InvalidFundingTx)
    ));

    // 8. Archive frame whose offer ID disagrees with bundle header pinned_id fails at decode.
    let mismatched_pin_bundle = craft_bundle_bytes(
        Network::ExperimentalRegtest.as_u8(),
        wrong_id,
        bundle.archive_frame(),
        &consensus_serialize(&c.funding_tx),
    );
    let err = RecoveryBundle::decode(&mismatched_pin_bundle).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<WireError>(),
        Some(WireError::OfferIdMismatch { .. })
    ));

    // 9. Tampered SHRINCS signature in a syntactically canonical archive frame is rejected at open.
    let mut tampered_archive = c.ready.archive().clone();
    tampered_archive.accept.lender[0].0[0] ^= 0x01;
    let tampered_frame = wire::encode(&tampered_archive)?;
    let tampered_bundle = craft_bundle_bytes(
        Network::ExperimentalRegtest.as_u8(),
        id,
        &tampered_frame,
        &consensus_serialize(&c.funding_tx),
    );
    // Decodes structurally (unanchored), but open MUST fail signature verification.
    let decoded_unanchored = RecoveryBundle::decode(&tampered_bundle)?;
    assert!(
        decoded_unanchored
            .open(&OpenAnchor::new(
                Network::ExperimentalRegtest,
                id,
                outpoint,
                coin
            ))
            .is_err()
    );

    Ok(())
}

fn craft_bundle_bytes(network: u8, pinned_id: Digest, archive: &[u8], funding: &[u8]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(BUNDLE_HEADER_LEN + archive.len() + funding.len() + BUNDLE_TRAILER_LEN);
    out.extend_from_slice(b"HDKR");
    out.push(BUNDLE_VERSION);
    out.push(network);
    out.extend_from_slice(&pinned_id);
    out.extend_from_slice(&(archive.len() as u32).to_be_bytes());
    out.extend_from_slice(&(funding.len() as u32).to_be_bytes());
    out.extend_from_slice(archive);
    out.extend_from_slice(funding);
    let checksum: Digest = Sha256::digest(&out).into();
    out.extend_from_slice(&checksum);
    out
}

#[test]
fn bundle_binary_framing_bounds_and_corruption_checks() -> Result<()> {
    let c = build_funded_named_contract(5, false)?;
    let bundle =
        RecoveryBundle::from_ready(&c.ready, c.funding_tx.clone(), Network::ExperimentalRegtest)?;
    let encoded = bundle.encode()?;

    // Bad magic and unsupported version.
    let mut bad_magic = encoded.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        RecoveryBundle::decode(&bad_magic)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::UnsupportedHeader { version: 1, .. })
    ));

    let mut bad_ver = encoded.clone();
    bad_ver[4] = 2;
    assert!(matches!(
        RecoveryBundle::decode(&bad_ver)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::UnsupportedHeader { version: 2, .. })
    ));

    // Unsupported network marker.
    let mut bad_net = encoded.clone();
    bad_net[5] = 0;
    assert!(matches!(
        RecoveryBundle::decode(&bad_net)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::UnsupportedNetwork { network: 0 })
    ));

    // Truncated header, body, and trailer.
    assert!(matches!(
        RecoveryBundle::decode(&encoded[..10])
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::Truncated)
    ));
    assert!(matches!(
        RecoveryBundle::decode(&encoded[..encoded.len() - 1])
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::Truncated)
    ));

    // Trailing bytes rejected.
    let mut trailing = encoded.clone();
    trailing.extend_from_slice(b"abc");
    assert!(matches!(
        RecoveryBundle::decode(&trailing)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::TrailingData { extra: 3 })
    ));

    // Bit flips anywhere (header, archive, funding witness, trailer) fail checksum.
    let archive_len = u32::from_be_bytes(encoded[38..42].try_into().unwrap()) as usize;
    let funding_start = BUNDLE_HEADER_LEN + archive_len;
    let witness_byte = encoded.len() - BUNDLE_TRAILER_LEN - 10;
    for pos in [
        6usize,
        BUNDLE_HEADER_LEN + 10,
        funding_start + 5,
        witness_byte,
        encoded.len() - 1,
    ] {
        let mut flipped = encoded.clone();
        flipped[pos] ^= 0x01;
        assert!(matches!(
            RecoveryBundle::decode(&flipped)
                .unwrap_err()
                .downcast_ref::<RecoveryError>(),
            Some(RecoveryError::ChecksumMismatch { .. })
        ));
    }

    // Stream reader checks declared lengths BEFORE allocating.
    let mut huge_archive_header = [0u8; BUNDLE_HEADER_LEN];
    huge_archive_header[..4].copy_from_slice(b"HDKR");
    huge_archive_header[4] = BUNDLE_VERSION;
    huge_archive_header[5] = Network::ExperimentalRegtest.as_u8();
    huge_archive_header[38..42].copy_from_slice(&((wire::MAX_FRAME_SIZE as u32) + 1).to_be_bytes());
    huge_archive_header[42..46].copy_from_slice(&100u32.to_be_bytes());
    assert!(matches!(
        RecoveryBundle::read(&mut Cursor::new(huge_archive_header))
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::LimitExceeded { .. })
    ));

    let mut huge_funding_header = huge_archive_header;
    huge_funding_header[38..42].copy_from_slice(&100u32.to_be_bytes());
    huge_funding_header[42..46].copy_from_slice(&((MAX_FUNDING_TX_SIZE as u32) + 1).to_be_bytes());
    assert!(matches!(
        RecoveryBundle::read(&mut Cursor::new(huge_funding_header))
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::LimitExceeded { .. })
    ));

    // Underlying I/O error surfaces as RecoveryError::Io.
    struct FailingReader;
    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
        }
    }
    assert!(matches!(
        RecoveryBundle::read(&mut FailingReader)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::Io(_))
    ));

    Ok(())
}

#[test]
fn fragmentation_reordering_idempotent_duplicates_and_mixed_backup_detection() -> Result<()> {
    let c1 = build_funded_named_contract(6, true)?;
    let c2 = build_funded_named_contract(7, false)?;
    let b1 = RecoveryBundle::from_ready(
        &c1.ready,
        c1.funding_tx.clone(),
        Network::ExperimentalRegtest,
    )?;
    let b2 = RecoveryBundle::from_ready(
        &c2.ready,
        c2.funding_tx.clone(),
        Network::ExperimentalRegtest,
    )?;

    // Also build an alternate bundle for the SAME contract (unsigned vs witnessed funding tx).
    let b1_unsigned = RecoveryBundle::from_ready(
        &c1.ready,
        c1.ready.funding().clone(),
        Network::ExperimentalRegtest,
    )?;
    assert_eq!(b1.pinned_id(), b1_unsigned.pinned_id());
    assert_ne!(b1.sha256()?, b1_unsigned.sha256()?);

    let anchor1 =
        OpenAnchor::from_funding_tx(Network::ExperimentalRegtest, c1.ready.id(), &c1.funding_tx)?
            .with_sha256(b1.sha256()?);

    // 1. Multi-fragment out-of-order delivery + idempotent duplicates + stream read.
    let frags = b1.fragment(1024)?;
    assert!(frags.len() > 20);
    let mut concatenated = Vec::new();
    for f in &frags {
        f.write(&mut concatenated)?;
    }
    let mut cursor = Cursor::new(concatenated);
    let mut decoded_frames = Vec::new();
    for expected in &frags {
        let read_frag = Fragment::read(&mut cursor)?;
        assert_eq!(&read_frag, expected);
        decoded_frames.push(read_frag.encode());
    }

    // Build an out-of-order delivery schedule (odd indices reversed, then even indices).
    let mut schedule: Vec<usize> = (0..decoded_frames.len())
        .filter(|i| i % 2 == 1)
        .rev()
        .chain((0..decoded_frames.len()).filter(|i| i % 2 == 0))
        .collect();

    let mut reassembler = Reassembler::new();
    assert!(!reassembler.is_complete());
    assert!(matches!(
        reassembler
            .finish()
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::IncompleteFragments {
            received: 0,
            expected: 0
        })
    ));

    // Push first half, test early finish and missing_indices, test idempotent duplicate.
    let mid = schedule.len() / 2;
    let first_half: Vec<usize> = schedule.drain(..mid).collect();
    for idx in &first_half {
        let p = reassembler.push(&decoded_frames[*idx])?;
        assert!(p.accepted);
        assert_eq!(p.index, *idx as u16);
        assert_eq!(p.total, decoded_frames.len() as u16);
    }
    assert_eq!(reassembler.received(), mid as u16);
    assert_eq!(
        reassembler.missing_indices().len(),
        decoded_frames.len() - mid
    );
    assert!(matches!(
        reassembler.finish().unwrap_err().downcast_ref::<RecoveryError>(),
        Some(RecoveryError::IncompleteFragments { received, expected })
            if *received == mid as u16 && *expected == decoded_frames.len() as u16
    ));

    // Idempotent duplicate of already-received fragment.
    let dup = reassembler.push(&decoded_frames[first_half[0]])?;
    assert!(!dup.accepted);
    assert_eq!(dup.received, mid as u16);

    // Mixed backup #1: fragment from a different contract.
    let other_contract_frag = b2.fragment(1024)?[0].encode();
    assert!(matches!(
        reassembler
            .push(&other_contract_frag)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::MixedBackup)
    ));

    // Mixed backup #2: fragment from the SAME contract with different bundle SHA-256.
    let same_contract_other_bundle = b1_unsigned.fragment(1024)?[0].encode();
    assert!(matches!(
        reassembler
            .push(&same_contract_other_bundle)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::MixedBackup)
    ));

    // Mixed backup #3: fragment from the SAME bundle with a different chunk_size.
    let other_geometry = b1.fragment(2048)?[0].encode();
    assert!(matches!(
        reassembler
            .push(&other_geometry)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::MixedBackup)
    ));

    // Conflicting duplicate: same index & header metadata, altered payload bytes + valid trailer.
    let mut conflicting = decoded_frames[first_half[0]].clone();
    conflicting[FRAGMENT_HEADER_LEN] ^= 0x80;
    recompute_trailer(&mut conflicting);
    assert!(matches!(
        reassembler
            .push(&conflicting)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::ConflictingFragment { index }) if *index == first_half[0] as u16
    ));

    // Reassembler state remained uncorrupted after all rejections; finish remaining fragments.
    for idx in schedule {
        let p = reassembler.push(&decoded_frames[idx])?;
        assert!(p.accepted);
    }
    assert!(reassembler.is_complete());
    assert!(reassembler.missing_indices().is_empty());

    // Duplicate after completion is still idempotent.
    let late_dup = reassembler.push(&decoded_frames[0])?;
    assert!(!late_dup.accepted && late_dup.is_complete());

    let reassembled = reassembler.finish()?;
    assert_eq!(reassembled, b1);
    let recovered = reassembler.finish_and_open(&anchor1)?;
    let exit = recovered.settle(&Receipt::Event {
        label: "repay".into(),
        opening: oracle::opening(&c1.opening_keys[0], &c1.event_id, "repay"),
    })?;
    assert_eq!(
        recovered.ready().identify_spend(&exit, None)?,
        Spend::Outcome {
            label: "repay".into(),
            oracles: vec![0],
        }
    );

    // 2. Single-fragment bundle (chunk_size = MAX_FRAGMENT_PAYLOAD).
    let single = b1.fragment(MAX_FRAGMENT_PAYLOAD)?;
    assert_eq!(single.len(), 1);
    let mut r_single = Reassembler::for_anchor(&anchor1);
    let p = r_single.push(&single[0].encode())?;
    assert!(p.accepted && p.is_complete());
    assert_eq!(r_single.finish()?, b1);

    // 3. Pre-pinned Reassembler::for_anchor rejects wrong contract or wrong pin on the first fragment.
    let mut pinned = Reassembler::for_anchor(&anchor1);
    assert!(matches!(
        pinned
            .push(&other_contract_frag)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::OfferIdMismatch { .. })
    ));
    assert!(matches!(
        pinned
            .push(&same_contract_other_bundle)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::ChecksumMismatch { .. })
    ));
    assert_eq!(pinned.received(), 0);

    // 4. Forged fragments whose assembled payload does not match claimed bundle_sha256 fail finish().
    let mut bad_frags = b1.fragment(MAX_FRAGMENT_PAYLOAD)?;
    let mut forged_single = bad_frags.pop().unwrap().encode();
    forged_single[38] ^= 0x01; // mutate claimed bundle_sha256 in header
    recompute_trailer(&mut forged_single);
    let mut r_bad_hash = Reassembler::new();
    r_bad_hash.push(&forged_single)?;
    assert!(matches!(
        r_bad_hash
            .finish()
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::ChecksumMismatch { .. })
    ));

    // 5. Forged fragment claiming wrong pinned_id in header while carrying a valid bundle fails finish().
    let mut forged_id = b1.fragment(MAX_FRAGMENT_PAYLOAD)?[0].encode();
    forged_id[6] ^= 0x01; // mutate pinned_id in fragment header (bundle bytes unchanged)
    recompute_trailer(&mut forged_id);
    let mut r_bad_id = Reassembler::new();
    r_bad_id.push(&forged_id)?;
    assert!(matches!(
        r_bad_id
            .finish()
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::MixedBackup)
    ));
    assert!(matches!(
        r_bad_id
            .finish_and_open(&anchor1)
            .err()
            .unwrap()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::MixedBackup)
    ));

    Ok(())
}

#[test]
fn fragment_bounds_and_header_validation() -> Result<()> {
    let c = build_funded_named_contract(8, false)?;
    let bundle =
        RecoveryBundle::from_ready(&c.ready, c.funding_tx.clone(), Network::ExperimentalRegtest)?;

    // Invalid chunk sizes at fragmentation time.
    assert!(matches!(
        bundle
            .fragment(MIN_FRAGMENT_PAYLOAD - 1)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::InvalidFragmentHeader)
    ));
    assert!(matches!(
        bundle
            .fragment(MAX_FRAGMENT_PAYLOAD + 1)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::LimitExceeded { .. })
    ));

    // Caller-chosen Reassembler bounds reject oversized counts and total sizes.
    assert!(matches!(
        Reassembler::with_bounds(0, MAX_BUNDLE_SIZE)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::InvalidFragmentHeader)
    ));
    assert!(matches!(
        Reassembler::with_bounds(MAX_FRAGMENT_COUNT + 1, MAX_BUNDLE_SIZE)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::LimitExceeded { .. })
    ));
    assert!(matches!(
        Reassembler::with_bounds(10, MIN_BUNDLE_SIZE - 1)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::InvalidFragmentHeader)
    ));
    assert!(matches!(
        Reassembler::with_bounds(10, MAX_BUNDLE_SIZE + 1)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::LimitExceeded { .. })
    ));

    let frags = bundle.fragment(1024)?;
    let first_raw = frags[0].encode();
    let mut small_count = Reassembler::with_bounds(5, MAX_BUNDLE_SIZE)?;
    assert!(matches!(
        small_count
            .push(&first_raw)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::LimitExceeded { .. })
    ));
    let mut small_bytes = Reassembler::with_bounds(MAX_FRAGMENT_COUNT, 10_000)?;
    assert!(matches!(
        small_bytes
            .push(&first_raw)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::LimitExceeded { .. })
    ));

    // Header field corruption / malformed geometry checks.
    let mut bad_magic = first_raw.clone();
    bad_magic[3] = b'X';
    assert!(matches!(
        Fragment::decode(&bad_magic)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::UnsupportedHeader { .. })
    ));

    let mut bad_ver = first_raw.clone();
    bad_ver[4] = FRAGMENT_VERSION + 1;
    assert!(matches!(
        Fragment::decode(&bad_ver)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::UnsupportedHeader { .. })
    ));

    let mut bad_net = first_raw.clone();
    bad_net[5] = 9;
    assert!(matches!(
        Fragment::decode(&bad_net)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::UnsupportedNetwork { network: 9 })
    ));

    // Bit-flip in payload fails checksum.
    let mut bad_checksum = first_raw.clone();
    bad_checksum[FRAGMENT_HEADER_LEN + 1] ^= 0x01;
    assert!(matches!(
        Fragment::decode(&bad_checksum)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::ChecksumMismatch { .. })
    ));

    // Truncated and trailing bytes.
    assert!(matches!(
        Fragment::decode(&first_raw[..first_raw.len() - 1])
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::Truncated)
    ));
    let mut trailing = first_raw.clone();
    trailing.push(0);
    assert!(matches!(
        Fragment::decode(&trailing)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::TrailingData { extra: 1 })
    ));

    // Stream reader checks fragment header limits BEFORE allocating.
    let mut huge_total = [0u8; FRAGMENT_HEADER_LEN];
    huge_total[..4].copy_from_slice(b"HDKF");
    huge_total[4] = FRAGMENT_VERSION;
    huge_total[5] = Network::ExperimentalRegtest.as_u8();
    huge_total[70..74].copy_from_slice(&((MAX_BUNDLE_SIZE as u32) + 1).to_be_bytes());
    huge_total[74..76].copy_from_slice(&0u16.to_be_bytes());
    huge_total[76..78].copy_from_slice(&1u16.to_be_bytes());
    huge_total[78..80].copy_from_slice(&1024u16.to_be_bytes());
    huge_total[80..82].copy_from_slice(&1024u16.to_be_bytes());
    assert!(matches!(
        Fragment::read(&mut Cursor::new(huge_total))
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::LimitExceeded { .. })
    ));

    // Exceeding MAX_FRAGMENT_COUNT in fragment header fails immediately.
    let mut huge_count = huge_total;
    huge_count[70..74].copy_from_slice(&(MIN_BUNDLE_SIZE as u32).to_be_bytes());
    huge_count[76..78].copy_from_slice(&(MAX_FRAGMENT_COUNT + 1).to_be_bytes());
    assert!(matches!(
        Fragment::read(&mut Cursor::new(huge_count))
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::LimitExceeded { .. })
    ));

    // index >= count fails InvalidFragmentHeader.
    let mut oob_index = first_raw.clone();
    let count = u16::from_be_bytes(oob_index[76..78].try_into().unwrap());
    oob_index[74..76].copy_from_slice(&count.to_be_bytes());
    recompute_trailer(&mut oob_index);
    assert!(matches!(
        Fragment::decode(&oob_index)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::InvalidFragmentHeader)
    ));

    // Wrong payload_len for non-final chunk fails InvalidFragmentHeader.
    let mut wrong_len = first_raw[..first_raw.len() - FRAGMENT_TRAILER_LEN - 1].to_vec();
    wrong_len[80..82].copy_from_slice(&1023u16.to_be_bytes());
    let trailer: Digest = Sha256::digest(&wrong_len).into();
    wrong_len.extend_from_slice(&trailer);
    assert!(matches!(
        Fragment::decode(&wrong_len)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::InvalidFragmentHeader)
    ));

    // Keep unused imports clean (TxIn/Witness used for funding mutation check below).
    let mut empty_tx = Transaction {
        version: hdk::bitcoin::transaction::Version::TWO,
        lock_time: hdk::bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            witness: Witness::new(),
            ..TxIn::default()
        }],
        output: vec![],
    };
    assert!(matches!(
        OpenAnchor::from_funding_tx(Network::ExperimentalRegtest, c.ready.id(), &empty_tx)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::InvalidFundingTx)
    ));
    empty_tx.input.clear();
    assert!(matches!(
        OpenAnchor::from_funding_tx(Network::ExperimentalRegtest, c.ready.id(), &empty_tx)
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::InvalidFundingTx)
    ));

    Ok(())
}

#[test]
fn single_pass_open_and_reassembly_error_typing() -> Result<()> {
    let c = build_funded_named_contract(9, false)?;
    let bundle =
        RecoveryBundle::from_ready(&c.ready, c.funding_tx.clone(), Network::ExperimentalRegtest)?;
    let encoded = bundle.encode()?;
    let good_pin = bundle.sha256()?;
    let id = c.ready.id();
    let anchor = OpenAnchor::from_funding_tx(Network::ExperimentalRegtest, id, &c.funding_tx)?;

    // 1. Wrong expected_sha256 on truncated bytes reports ChecksumMismatch; matching pin surfaces Truncated.
    let truncated = &encoded[..20];
    let truncated_pin: Digest = Sha256::digest(truncated).into();
    assert!(matches!(
        RecoveryBundle::open_bytes(truncated, &anchor.clone().with_sha256(good_pin))
            .err()
            .unwrap()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::ChecksumMismatch { expected, found })
            if *expected == good_pin && *found == truncated_pin
    ));
    assert!(matches!(
        RecoveryBundle::open_bytes(truncated, &anchor.clone().with_sha256(truncated_pin))
            .err()
            .unwrap()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::Truncated)
    ));

    // 2. Corrupted embedded trailer still fails even when expected_sha256 (or fragment bundle_sha256) matches the corrupted bytes.
    let mut bad_trailer = encoded.clone();
    *bad_trailer.last_mut().unwrap() ^= 0x01;
    let bad_trailer_pin: Digest = Sha256::digest(&bad_trailer).into();
    assert!(matches!(
        RecoveryBundle::open_bytes(&bad_trailer, &anchor.clone().with_sha256(bad_trailer_pin))
            .err()
            .unwrap()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::ChecksumMismatch { .. })
    ));

    let mut bad_trailer_frag =
        Vec::with_capacity(FRAGMENT_HEADER_LEN + bad_trailer.len() + FRAGMENT_TRAILER_LEN);
    bad_trailer_frag.extend_from_slice(b"HDKF");
    bad_trailer_frag.push(FRAGMENT_VERSION);
    bad_trailer_frag.push(Network::ExperimentalRegtest.as_u8());
    bad_trailer_frag.extend_from_slice(&id);
    bad_trailer_frag.extend_from_slice(&bad_trailer_pin);
    bad_trailer_frag.extend_from_slice(&(bad_trailer.len() as u32).to_be_bytes());
    bad_trailer_frag.extend_from_slice(&0u16.to_be_bytes());
    bad_trailer_frag.extend_from_slice(&1u16.to_be_bytes());
    bad_trailer_frag.extend_from_slice(&(MAX_FRAGMENT_PAYLOAD as u16).to_be_bytes());
    bad_trailer_frag.extend_from_slice(&(bad_trailer.len() as u16).to_be_bytes());
    bad_trailer_frag.extend_from_slice(&bad_trailer);
    let frag_trailer: Digest = Sha256::digest(&bad_trailer_frag).into();
    bad_trailer_frag.extend_from_slice(&frag_trailer);

    let mut r_bad_trailer = Reassembler::new();
    r_bad_trailer.push(&bad_trailer_frag)?;
    assert!(matches!(
        r_bad_trailer
            .finish()
            .unwrap_err()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::ChecksumMismatch { .. })
    ));
    assert!(matches!(
        r_bad_trailer
            .finish_and_open(&anchor.clone().with_sha256(bad_trailer_pin))
            .err()
            .unwrap()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::ChecksumMismatch { .. })
    ));

    // 3. Unpinned reassembler still checks anchor.expected_sha256 in finish_and_open without rehashing.
    let mut wrong_pin = good_pin;
    wrong_pin[0] ^= 0xff;
    let mut r_valid = Reassembler::new();
    for frag in bundle.fragment(4096)? {
        r_valid.push_fragment(frag)?;
    }
    assert!(matches!(
        r_valid
            .finish_and_open(&anchor.clone().with_sha256(wrong_pin))
            .err()
            .unwrap()
            .downcast_ref::<RecoveryError>(),
        Some(RecoveryError::ChecksumMismatch { expected, found })
            if *expected == wrong_pin && *found == good_pin
    ));

    // 4. Header pinned_id vs inner archive ID mismatch preserves WireError::OfferIdMismatch in open_bytes.
    let mut wrong_id = id;
    wrong_id[0] ^= 0x55;
    let mismatched_header = craft_bundle_bytes(
        Network::ExperimentalRegtest.as_u8(),
        wrong_id,
        bundle.archive_frame(),
        &consensus_serialize(&c.funding_tx),
    );
    assert!(matches!(
        RecoveryBundle::open_bytes(&mismatched_header, &anchor)
            .err()
            .unwrap()
            .downcast_ref::<WireError>(),
        Some(WireError::OfferIdMismatch { .. })
    ));

    // 5. Tampered SHRINCS signature fails open_bytes, open_file, and finish_and_open.
    let mut tampered_archive = c.ready.archive().clone();
    tampered_archive.sign.borrower[0].0[0] ^= 0x01;
    let tampered_bundle = craft_bundle_bytes(
        Network::ExperimentalRegtest.as_u8(),
        id,
        &wire::encode(&tampered_archive)?,
        &consensus_serialize(&c.funding_tx),
    );
    assert!(RecoveryBundle::open_bytes(&tampered_bundle, &anchor).is_err());

    let dir = temp_dir("tampered-open")?;
    let path = dir.join("tampered.hdkr");
    fs::write(&path, &tampered_bundle)?;
    assert!(RecoveryBundle::open_file(&path, &anchor).is_err());
    fs::remove_dir_all(&dir)?;

    let tampered_decoded = RecoveryBundle::decode(&tampered_bundle)?;
    let mut r_tampered = Reassembler::new();
    for frag in tampered_decoded.fragment(4096)? {
        r_tampered.push_fragment(frag)?;
    }
    assert!(r_tampered.finish_and_open(&anchor).is_err());

    Ok(())
}

#[test]
#[ignore = "manual release benchmark for large synthetic bundle open and fragment reassembly"]
fn bench_large_bundle_open_and_reassemble() -> Result<()> {
    use std::time::Instant;

    let profile = Profile::Typed;
    let outcome_count = 512usize;
    let payout = single_payout(profile, 99_000)?;
    let mut outcomes = std::collections::BTreeMap::new();
    for i in 0..outcome_count {
        outcomes.insert(format!("o{i:04}"), payout.clone());
    }
    let event_id = [0x42u8; 32];
    let opening_key = [0x24u8; 32];
    let oracle_key = StatelessKey::fresh()?;
    let terms = Terms {
        profile,
        event_id,
        oracle: oracle_key.public_key(),
        source: OutPoint::new(Txid::from_byte_array([0x99; 32]), 0),
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes,
        timeout: Some(Timeout {
            height: 350_000,
            outputs: payout,
        }),
    };
    let announcement =
        oracle::announce(&opening_key, &oracle_key, &event_id, terms.outcomes.keys())?;
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement,
        policy: None,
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
    let funding_tx = ready.funding().clone();
    let bundle =
        RecoveryBundle::from_ready(&ready, funding_tx.clone(), Network::ExperimentalRegtest)?;
    let encoded = bundle.encode()?;
    let pin = bundle.sha256()?;
    let anchor = OpenAnchor::from_funding_tx(Network::ExperimentalRegtest, id, &funding_tx)?;
    let anchor_pinned = anchor.clone().with_sha256(pin);

    let root = temp_dir("bench")?;
    let file_path = root.join("large.hdkr");
    bundle.save(&file_path)?;

    let fragments = bundle.fragment(4096)?;
    let mut reassembler = Reassembler::for_anchor(&anchor_pinned);
    for frag in fragments {
        reassembler.push_fragment(frag)?;
    }

    let iters = 15usize;
    fn measure(
        label: &str,
        bundle_len: usize,
        iters: usize,
        mut f: impl FnMut() -> Result<()>,
    ) -> Result<()> {
        // Warm up once.
        f()?;
        let mut samples = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t0 = Instant::now();
            f()?;
            samples.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        samples.sort_by(|a, b| a.total_cmp(b));
        let median = samples[iters / 2];
        let mean = samples.iter().sum::<f64>() / iters as f64;
        eprintln!(
            "{label}: bundle={bundle_len} bytes, iters={iters}, median={median:.2} ms, mean={mean:.2} ms"
        );
        Ok(())
    }

    measure("open_bytes (unpinned)", encoded.len(), iters, || {
        let r = RecoveryBundle::open_bytes(&encoded, &anchor)?;
        assert_eq!(r.offer_id(), id);
        Ok(())
    })?;
    measure("open_bytes (pinned)", encoded.len(), iters, || {
        let r = RecoveryBundle::open_bytes(&encoded, &anchor_pinned)?;
        assert_eq!(r.offer_id(), id);
        Ok(())
    })?;
    measure("open_file (pinned)", encoded.len(), iters, || {
        let r = RecoveryBundle::open_file(&file_path, &anchor_pinned)?;
        assert_eq!(r.offer_id(), id);
        Ok(())
    })?;
    measure("finish_and_open (pinned)", encoded.len(), iters, || {
        let r = reassembler.finish_and_open(&anchor_pinned)?;
        assert_eq!(r.offer_id(), id);
        Ok(())
    })?;

    fs::remove_dir_all(&root)?;
    Ok(())
}
