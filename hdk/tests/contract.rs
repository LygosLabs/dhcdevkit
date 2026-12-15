//! Both roles move serialized messages, then a third process reconstructs the exit.
use anyhow::Result;
use bitcoin::{Amount, OutPoint, TxOut, Txid, hashes::Hash};
use hdk::{
    contract::{self, Archive, PartyKeys, Terms, Timeout, VerifiedContract},
    oracle,
    p2mr::{self, Profile},
    signing::{ExitSigner, Mode, StatelessKey},
};
use std::collections::BTreeMap;

fn round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(x: &T) -> Result<T> {
    Ok(serde_json::from_slice(&serde_json::to_vec(x)?)?)
}

#[test]
fn approved_menu_survives_loss_of_both_signers() -> Result<()> {
    let profile = Profile::Typed;
    let office = StatelessKey::fresh()?;
    let key = [42; 32];
    let event = [37; 32];
    let back = StatelessKey::fresh()?;
    let pay = |n: u64| -> Result<_> {
        Ok(TxOut {
            value: Amount::from_sat(n),
            script_pubkey: p2mr::payout(
                profile,
                StatelessKey::fresh()?.public_key(),
                back.public_key(),
            )?,
        })
    };
    let repay = pay(99_000)?;
    let mut outcomes = BTreeMap::new();
    outcomes.insert("repay".into(), vec![repay.clone()]);
    outcomes.insert("cancel".into(), vec![repay.clone()]);
    let mut change = repay.clone();
    change.value = Amount::from_sat(14_000);
    for n in 1..=10 {
        outcomes.insert(
            format!("liquidate-{n:02}"),
            vec![pay(85_000)?, change.clone()],
        );
    }
    let source = OutPoint::new(Txid::from_byte_array([12; 32]), 2);
    let terms = Terms {
        profile,
        event_id: event,
        oracle: office.public_key(),
        source,
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes,
        timeout: Some(Timeout {
            height: 400,
            outputs: vec![repay.clone()],
        }),
    };
    let announcement = oracle::announce(&key, &office, &event, terms.outcomes.keys())?;
    // Compare a parallel signer with the default sequential signer over an
    // uneven batch. Both must place each leaf index in transaction order.
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?
        .with_workers(std::num::NonZeroUsize::new(4).unwrap());
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms: terms.clone(),
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement,
        policy: None,
    })?;
    let approved = offer.id()?;
    let accepted = contract::accept_offer(&round_trip(&offer)?, approved, lender)?;
    let signed = contract::sign_accept(&offer, approved, &round_trip(&accepted)?, borrower)?;
    let package = Archive {
        offer: round_trip(&offer)?,
        accept: accepted,
        sign: round_trip(&signed)?,
    };
    let loan = contract::verify_signed_contract(package.clone(), approved)?;
    let bytes = serde_json::to_vec(loan.archive())?;
    let coin = loan.funding().output[0].clone();
    let original = loan.outpoint();
    drop(loan);
    let recovered = VerifiedContract::restore(&bytes, original, &coin)?;
    for (index, label) in terms.outcomes.keys().enumerate() {
        let x = oracle::opening(&key, &event, label);
        let tx = recovered.settle(label, x)?;
        assert_eq!(tx.output, terms.outcomes[label]);
        let w = &tx.input[0].witness;
        assert_eq!(&w[2], x.as_slice());
        for i in 0..2 {
            assert_eq!(w[i].len(), 597);
            assert_eq!(w[i][17], index as u8);
        }
        assert_eq!(tx.input[0].previous_output, original);
    }
    let timed = recovered.timeout()?;
    assert_eq!(timed.lock_time.to_consensus_u32(), 400);
    assert_eq!(timed.input[0].witness[0][17], 12);
    assert_eq!(timed.output, [repay]);
    let x = oracle::opening(&key, &event, "repay");
    assert!(recovered.settle("cancel", x).is_err());
    assert!(recovered.settle("unknown", x).is_err());
    assert!(VerifiedContract::restore(&bytes, source, &coin).is_err());
    let mut altered = package.clone();
    altered
        .offer
        .terms
        .outcomes
        .get_mut("liquidate-01")
        .unwrap()
        .swap(0, 1);
    assert!(contract::verify_signed_contract(altered, approved).is_err());
    let mut partial = package.clone();
    partial.accept.lender.pop();
    assert!(contract::verify_signed_contract(partial, approved).is_err());
    let mut corrupt = package.clone();
    corrupt.sign.borrower.swap(0, 1);
    assert!(contract::verify_signed_contract(corrupt, approved).is_err());
    let mut relabeled = package.offer;
    relabeled.terms.event_id[0] ^= 1;
    assert!(relabeled.validate().is_err());
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn borrower_can_finish_an_archived_hashcover_top_up_and_exit() -> Result<()> {
    use bitcoin::{Transaction, consensus::encode::deserialize_hex};
    use std::{fs, process::Command};
    let folder = std::env::temp_dir().join(format!(
        "hdk-reserve-{}-{}",
        std::process::id(),
        hex::encode(getrandom::u64()?.to_be_bytes())
    ));
    let run = Command::new(env!("CARGO_BIN_EXE_hdk"))
        .arg("demo")
        .arg(&folder)
        .args([
            "--profile",
            "hashcover",
            "--lots",
            "--top-up",
            "--outcome",
            "liquidate-07-85",
        ])
        .output()?;
    assert!(run.status.success(), "{:?}", run.stderr);
    let load = |path: &str| -> Result<Transaction> {
        Ok(deserialize_hex(&fs::read_to_string(folder.join(path))?)?)
    };
    let initial = load("initial.hex")?;
    let amended = load("funding.hex")?;
    assert_eq!(amended.input.len(), 2);
    assert_eq!(
        amended.input[0].previous_output,
        OutPoint::new(initial.compute_txid(), 0)
    );
    assert!(amended.input[1].witness.is_empty());
    assert_eq!(amended.output[0].value.to_sat(), 11_990_000);
    let a = fs::read(folder.join("archive.json"))?;
    assert!(
        VerifiedContract::restore(
            &a,
            OutPoint::new(initial.compute_txid(), 0),
            &initial.output[0]
        )
        .is_err()
    );
    let ready = VerifiedContract::restore(
        &a,
        OutPoint::new(amended.compute_txid(), 0),
        &amended.output[0],
    )?;
    assert_eq!(ready.archive().accept.lender.len(), 52);
    let preapproval: hdk::signing::Signature =
        serde_json::from_slice(&fs::read(folder.join("lender-approval.json"))?)?;
    let mut expected = preapproval.0;
    expected.push(1);
    assert_eq!(&amended.input[0].witness[0], expected.as_slice());
    let result = Command::new(env!("CARGO_BIN_EXE_hdk"))
        .arg("settle")
        .args(["archive.json", "funding.hex", "receipt.json"].map(|name| folder.join(name)))
        .output()?;
    assert!(result.status.success(), "{:?}", result.stderr);
    let tx: Transaction = deserialize_hex(std::str::from_utf8(&result.stdout)?.trim())?;
    assert_eq!(tx, load("exit.hex")?);
    assert_eq!(
        tx.output
            .iter()
            .map(|o| o.value.to_sat())
            .collect::<Vec<_>>(),
        [10_183_000, 1_797_000]
    );
    fs::remove_dir_all(folder)?;
    Ok(())
}
