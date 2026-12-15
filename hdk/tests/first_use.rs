//! These keys and payouts exist only inside disposable processes and fixtures.
#![cfg(feature = "first-use")]
#![forbid(unsafe_code)]
use anyhow::{Result, bail};
use bitcoin::{Amount, OutPoint, TxOut, Txid, hashes::Hash};
use hdk::{
    contract::{
        self, Archive, PartyKeys, Reserve, Terms, VerifiedContract,
        delivery::{BackupAck, Role},
        funding::{Funding, create_dhc_splice_input},
    },
    oracle,
    p2mr::{self, Profile},
    signing::{
        ExitSigner, Mode, Signature, StatelessKey,
        first_use::{FirstUse, Retired, savings_wu},
    },
    wire,
};
use std::{
    fs::{self, File},
    io::Write,
    path::Path,
    process::{Command, exit},
    sync::Barrier,
    thread,
};

fn fresh() -> Result<FirstUse> {
    FirstUse::create(|_, _| Ok(())) // disposable test identities
}

fn input(key: &FirstUse, backup: &StatelessKey) -> Result<Reserve> {
    Ok(Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([1; 32]), 0),
        output: TxOut {
            value: Amount::from_sat(200_000),
            script_pubkey: p2mr::payout(Profile::Typed, key.public_key(), backup.public_key())?,
        },
    })
}

fn negotiate(
    b: &FirstUse,
    l: &FirstUse,
    inputs: Vec<Reserve>,
    nonce: u8,
) -> Result<VerifiedContract> {
    let oracle = StatelessKey::fresh()?;
    let event_id = [nonce; 32];
    let locked_sats = inputs.iter().map(|i| i.output.value.to_sat()).sum::<u64>() - 10_000;
    let outputs = ["paid", "liquidated"]
        .into_iter()
        .map(|label| {
            let script_pubkey = p2mr::payout(
                Profile::HashCover,
                StatelessKey::fresh()?.public_key(),
                StatelessKey::fresh()?.public_key(),
            )?;
            Ok((
                label.into(),
                vec![TxOut {
                    value: Amount::from_sat(locked_sats - 2_000),
                    script_pubkey,
                }],
            ))
        })
        .collect::<Result<_>>()?;
    let terms = Terms {
        profile: Profile::HashCover,
        event_id,
        oracle: oracle.public_key(),
        locked_sats,
        source: inputs[0].outpoint,
        reserve: None,
        exit_fee_sats: 2_000,
        outcomes: outputs,
        timeout: None,
    };
    let announce = oracle::announce(&[95; 32], &oracle, &event_id, terms.outcomes.keys())?;
    let borrower = ExitSigner::fresh(Mode::Stateful, 2)?;
    let lender = ExitSigner::fresh(Mode::Stateful, 2)?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, b.stateless()),
        lender: PartyKeys::new(&lender, l.stateless()),
        announcement: announce,
        policy: None,
    })?
    .with_funding(Funding {
        inputs,
        change: vec![],
        fee_sats: 10_000,
    })?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
    Ok(contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        id,
    )?)
}

#[test]
fn only_one_concurrent_proposal_can_receive_a_short_signature() -> Result<()> {
    assert!(FirstUse::create(|_, _| bail!("backup unavailable")).is_err());
    let b = fresh()?;
    let l = fresh()?;
    let loan = negotiate(&b, &l, vec![input(&fresh()?, &StatelessKey::fresh()?)?], 1)?;
    let ack =
        || BackupAck::request_after_readback(&loan, Role::Borrower, &wire::encode(loan.archive())?);
    assert!(b.approve(&ack()?).is_err());
    let signed = ack()?.sign(b.stateless())?;
    assert!(ack()?.complete_spend(signed.signature).is_err());
    let proposals = ["paid", "liquidated"].map(|label| {
        loan.cooperative_close(loan.offer().terms.outcomes[label].clone(), 2_000)
            .unwrap()
    });
    let request =
        |i: usize| proposals[i].request(proposals[i].transaction().compute_txid(), b.public_key());
    assert!(l.approve(&request(0)?).is_err());
    let gate = Barrier::new(12);
    let replies = thread::scope(|scope| {
        let pending: Vec<_> = (0..12)
            .map(|i| {
                let b = &b;
                let gate = &gate;
                let req = request(i % 2).unwrap();
                scope.spawn(move || {
                    gate.wait();
                    (i % 2, b.sign(req))
                })
            })
            .collect();
        pending
            .into_iter()
            .map(|p| p.join().unwrap())
            .collect::<Vec<_>>()
    });
    let (winner, first) = replies.iter().find(|(_, r)| r.is_ok()).unwrap();
    let signature = first.as_ref().unwrap();
    assert!(signature.is_first_use());
    for (i, r) in &replies {
        if i == winner {
            assert_eq!(r.as_ref().unwrap(), signature);
        } else {
            assert!(r.as_ref().unwrap_err().is::<Retired>());
        }
    }
    assert!(request(*winner)?.complete(signature.clone()).is_err());
    assert!(
        request(1 - winner)?
            .complete_spend(signature.clone())
            .is_err()
    );
    for offset in [0, 17, 130] {
        let mut bad = signature.clone();
        bad.0[offset] ^= 1;
        assert!(request(*winner)?.complete_spend(bad).is_err());
    }
    assert_eq!(b.sign(request(*winner)?)?, *signature);
    let revised = request(1 - winner)?.sign(b.stateless())?;
    assert_eq!(revised.0.len(), 5777);
    assert_eq!(ack()?.sign(b.stateless())?.signature.0.len(), 5777);
    Ok(())
}

#[test]
fn estimate_credits_only_present_and_verified_approvals() -> Result<()> {
    let (b, l) = (fresh()?, fresh()?);
    let old = negotiate(&b, &l, vec![input(&fresh()?, &StatelessKey::fresh()?)?], 1)?;
    let (wallet, backup) = (fresh()?, StatelessKey::fresh()?);
    let mut top_up = input(&wallet, &backup)?;
    top_up.outpoint.vout = 1;
    let new = negotiate(
        &fresh()?,
        &fresh()?,
        vec![top_up, create_dhc_splice_input(&old)],
        2,
    )?;
    let estimate = |p: &bitcoin::Psbt| {
        new.estimate_approved_funding_weight(p, &[&old])
            .map(|w| w.to_wu())
    };
    let mut p = new.create_funding_psbt()?;
    use hdk::contract::funding::{InputPath, SpendMode};
    let path = InputPath::Payout {
        profile: Profile::Typed,
        keys: [wallet.public_key(), backup.public_key()],
        mode: SpendMode::FirstUse,
    };
    let joint = InputPath::Splice {
        previous: &old,
        borrower: SpendMode::FirstUse,
        lender: SpendMode::FirstUse,
    };
    let quote = new.estimate_funding_paths(&[path, joint])?;
    assert!(new.estimate_funding_paths(&[path]).is_err());
    assert!(new.estimate_funding_paths(&[path, path]).is_err());
    assert!(new.estimate_funding_paths(&[joint, path]).is_err());
    assert!(
        new.estimate_funding_paths(&[path, InputPath::NativeWallet])
            .is_err()
    );
    let max = new.estimate_funding_weight(&[&old])?.to_wu();
    assert_eq!(quote.stateless.to_wu(), max);
    assert_eq!(estimate(&p)?, max);
    l.sign(new.splice_input_request(&mut p, &old, l.public_key())?)?;
    assert_eq!(new.verify_lender_preapproval(&p, &old)?, 1);
    assert_eq!(estimate(&p)?, max - savings_wu());
    let mut bad = p.clone();
    bad.inputs[1].proprietary.values_mut().next().unwrap()[73] ^= 1;
    assert!(estimate(&bad).is_err());
    assert!(new.finalize_funding(&p, &[&old]).is_err());
    let mut other = new.create_funding_psbt()?;
    b.sign(new.splice_input_request(&mut other, &old, b.public_key())?)?;
    new.combine_funding_psbt(&mut p, other)?;
    assert_eq!(estimate(&p)?, max - 2 * savings_wu());
    wallet.sign(new.payout_input_request(
        &mut p,
        0,
        Profile::Typed,
        wallet.public_key(),
        backup.public_key(),
    )?)?;
    let actual = new.finalize_funding(&p, &[&old])?;
    assert_eq!(estimate(&p)?, max - 3 * savings_wu());
    assert_eq!(estimate(&p)?, actual.weight().to_wu());
    assert_eq!(quote.planned, actual.weight());
    new.verify_signed_funding(&actual, &[&old])?;
    assert!(new.verify_signed_funding(&actual, &[]).is_err());
    assert!(new.verify_signed_funding(&actual, &[&old, &old]).is_err());
    for i in [0, 1] {
        let mut modified = actual.clone();
        modified.input[i].witness.clear();
        assert!(new.verify_signed_funding(&modified, &[&old]).is_err());
    }
    let mut modified = actual.clone();
    modified.output[0].value = Amount::from_sat(321_000);
    assert!(new.verify_signed_funding(&modified, &[&old]).is_err());
    p.inputs[0].final_script_witness.as_mut().unwrap().push([0]);
    assert!(estimate(&p).is_err());
    Ok(())
}

// Stop without Drop after signing, either side of saving the *public* response.
fn interrupted(path: &Path, publish: bool) -> Result<()> {
    let save = |name: &str, bytes: &[u8]| -> Result<()> {
        let mut f = File::create_new(path.join(name))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        File::open(path)?.sync_all()?;
        Ok(())
    };
    let signer = FirstUse::create(|_, seed| save("test.seed", seed))?;
    let loan = negotiate(
        &signer,
        &fresh()?,
        vec![input(&fresh()?, &StatelessKey::fresh()?)?],
        1,
    )?;
    save("contract.json", &serde_json::to_vec(loan.archive())?)?;
    let proposal = loan.cooperative_close(loan.offer().terms.outcomes["paid"].clone(), 2_000)?;
    let signature = signer
        .sign(proposal.request(proposal.transaction().compute_txid(), signer.public_key())?)?;
    assert!(signature.is_first_use());
    if publish {
        save("response", &signature.0)?;
    }
    exit(73)
}

#[test]
#[cfg(unix)]
fn process_loss_recovers_only_stateless_signing() -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if let Some(dir) = std::env::var_os("HDK_TEST_CHILD_DIR") {
        return interrupted(
            Path::new(&dir),
            std::env::var_os("HDK_TEST_PUBLISH").is_some(),
        );
    }
    for publish in [false, true] {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)?;
        let path = std::env::temp_dir().join(format!("hdk-test-{}", hex::encode(nonce)));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let mut child = Command::new(std::env::current_exe()?);
        child
            .args(["--exact", "process_loss_recovers_only_stateless_signing"])
            .env("HDK_TEST_CHILD_DIR", &path)
            .env_remove("HDK_TEST_PUBLISH");
        if publish {
            child.env("HDK_TEST_PUBLISH", "1");
        }
        assert_eq!(child.output()?.status.code(), Some(73));
        let archive: Archive = serde_json::from_slice(&fs::read(path.join("contract.json"))?)?;
        let ready = contract::verify_signed_contract(archive.clone(), archive.offer.id()?)?;
        let seed = fs::read(path.join("test.seed"))?;
        let seed = seed.as_slice().try_into()?;
        let b = ready.offer().borrower.joint;
        assert!(StatelessKey::restore(seed, ready.offer().lender.joint).is_err());
        let restored = StatelessKey::restore(seed, b)?;
        let proposal =
            ready.cooperative_close(ready.offer().terms.outcomes["paid"].clone(), 2_000)?;
        let request = || proposal.request(proposal.transaction().compute_txid(), b);
        assert_eq!(request()?.sign(&restored)?.0.len(), 5777);
        if publish {
            let cached = Signature(fs::read(path.join("response"))?);
            assert!(request()?.complete_spend(cached)?.is_first_use());
        } else {
            assert!(!path.join("response").exists());
        }
        fs::remove_dir_all(&path)?;
    }
    Ok(())
}
