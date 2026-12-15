//! Disposable test only. All secrets and outcomes in the fixture are synthetic.
#![forbid(unsafe_code)]
use anyhow::{Result, bail, ensure};
use ddk_dlc::secp256k1_zkp::{Secp256k1, SecretKey};
use ddk_messages::{AcceptDlc, OfferDlc, SignDlc};
use hdk::{
    bitcoin::{
        Amount, OutPoint, PublicKey, ScriptBuf, Transaction, TxOut,
        consensus::encode::{deserialize, serialize_hex},
        hashes::{Hash, sha256},
    },
    contract::{
        self as dhc,
        delivery::{BackupAck, Role},
        events::Receipt,
        external,
        review::{ReviewVerdict, VerifyPolicy},
        upgrade::UpgradeParams,
    },
    oracle,
    p2mr::Profile,
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use hdk_ddk_example::parallel_loan::{
    ALL_OUTCOMES, DdkLoanRun, LoanSpec, normalized_outputs, sign_p2wpkh_psbt,
};
use serde_json::json;
use std::{fs, io::Write, path::Path};

fn tx(path: &str) -> Result<Transaction> {
    Ok(deserialize(&hex::decode(
        fs::read_to_string(path)?.trim(),
    )?)?)
}
fn save(path: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    let mut f = fs::File::create_new(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::File::open(".")?.sync_all()?;
    let copy = fs::read(path)?;
    ensure!(copy == bytes);
    Ok(copy)
}
fn payee(n: u8) -> Result<ScriptBuf> {
    let pubkey = SecretKey::from_slice(&[n; 32])?.public_key(&Secp256k1::new());
    Ok(ScriptBuf::new_p2wpkh(
        &PublicKey::new(pubkey).wpubkey_hash()?,
    ))
}
fn build_dlc(sponsored: bool) -> Result<DdkLoanRun> {
    let mut spec = LoanSpec::synthetic()?;
    let epoch: u32 = fs::read_to_string("epoch.txt")?.trim().parse()?;
    spec.ddk_event_maturity_unix = epoch;
    spec.ddk_now_unix = u64::from(epoch) - 1000;
    spec.ddk_cet_locktime = epoch;
    spec.ddk_refund_locktime = epoch + 86400;
    spec.borrower_payout_spk = payee(0x41)?;
    spec.lender_payout_spk = payee(0x42)?;
    spec.ddk_fee_rate_per_vb = if sponsored { 2 } else { 12 };
    spec.prev_tx = tx("source.hex")?;
    spec.funding_outpoint = OutPoint::new(spec.prev_tx.compute_txid(), 0);
    ensure!(
        spec.prev_tx.output[0]
            == TxOut {
                value: Amount::from_sat(spec.borrower_utxo_sats),
                script_pubkey: spec.borrower_wallet_spk.clone()
            }
    );
    let old = DdkLoanRun::execute(&spec)?;
    for label in ALL_OUTCOMES {
        ensure!(normalized_outputs(&old.settled_cets[label]) == spec.expected_net_payouts(label)?);
    }
    ensure!(normalized_outputs(&old.refund_tx) == spec.expected_timeout_payouts());
    Ok(old)
}

fn migrate(profile: Profile, sponsored: bool) -> Result<()> {
    // Only the public original messages and local approval record cross
    // the process boundary. No old oracle keys, attestations or CETs.
    let (offer, accept, sign): (OfferDlc, AcceptDlc, SignDlc) =
        serde_json::from_slice(&fs::read("dlc-messages.json")?)?;
    let approved_dlc = fs::read("dlc.id")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("bad DLC pin"))?;
    let confirmed = tx("observed-dlc.hex")?;
    let prior = hdk_ddk::verify_predecessor(&offer, &accept, &sign, approved_dlc, &confirmed)?;
    let point = prior.coin().outpoint;
    let mut spec = LoanSpec::synthetic()?;
    spec.prev_tx = tx("source.hex")?;
    let locked = spec.principal_sats + spec.hdk_exit_fee_sats;
    let fee = if sponsored { 500 } else { 1028 };
    let reserve = if sponsored {
        let coin = spec.prev_tx.output[1].clone();
        ensure!(coin.value.to_sat() == 1162 && coin.script_pubkey == spec.borrower_wallet_spk);
        Some(dhc::Reserve {
            outpoint: OutPoint::new(spec.prev_tx.compute_txid(), 1),
            output: coin,
        })
    } else {
        None
    };
    ensure!(
        prior.coin().output.value.to_sat()
            + reserve.as_ref().map_or(0, |c| c.output.value.to_sat())
            == locked + fee
    );
    let event_id =
        sha256::Hash::hash(format!("upgrade/v1/{point}/{profile:?}").as_bytes()).to_byte_array();
    let signing = StatelessKey::fresh()?;
    let announcement = oracle::announce(&[0x62; 32], &signing, &event_id, prior.labels())?;
    let be = ExitSigner::fresh(Mode::Stateful, prior.exit_count())?;
    let le = ExitSigner::fresh(Mode::Stateful, prior.exit_count())?;
    let bj = StatelessKey::fresh()?;
    let lj = StatelessKey::fresh()?;
    let borrower = dhc::PartyKeys::new(&be, &bj);
    let lender = dhc::PartyKeys::new(&le, &lj);
    // The local reference uses verified old messages, an independently
    // selected announcement, authenticated keys and an explicit fee budget.
    let proposal = UpgradeParams {
        profile,
        event_id,
        oracle: signing.public_key(),
        announcement,
        policy: None,
        borrower,
        lender,
        exit_fee_sats: spec.hdk_exit_fee_sats,
        extra_inputs: reserve.into_iter().collect(),
        change: vec![],
        funding_fee_sats: fee,
    };
    let local = prior.create_upgrade(proposal.clone())?;
    let policy = VerifyPolicy::from_local_offer(&local)?;
    let offer = prior.create_upgrade(proposal)?;
    prior.verify_upgrade(&offer)?;
    let wire_offer = wire::encode(&offer)?;
    ensure!(policy.review_frames(&[&wire_offer])?.mismatches.is_empty());
    let approved = local.id()?;
    let policy = policy.with_approved_offer_id(approved);
    let accept = dhc::accept_offer(&wire::decode_offer(&wire_offer)?, approved, le)?;
    let sign = dhc::sign_accept(&offer, approved, &accept, be)?;
    let ready = dhc::verify_signed_contract(
        dhc::Archive {
            offer,
            accept,
            sign,
        },
        approved,
    )?;
    let frame = wire::encode(ready.archive())?;
    let b = BackupAck::after_readback(&ready, Role::Borrower, &bj, &save("borrower.hdk", &frame)?)?;
    let l = BackupAck::after_readback(&ready, Role::Lender, &lj, &save("lender.hdk", &frame)?)?;
    ensure!(ready.verify_backups(&b, &b).is_err());
    ready.verify_backups(&b, &l)?;
    let bw = save("borrower.ack", &wire::encode(&b)?)?;
    let lw = save("lender.ack", &wire::encode(&l)?)?;
    ensure!(policy.review_with_backups(&[&frame, &bw, &lw])?.verdict == ReviewVerdict::Match);
    save("policy.json", &serde_json::to_vec(&policy)?)?;
    save("approved.id", &approved)?;
    // Only now may either of the original funding keys authorize the move.
    let unsigned = ready.funding();
    ensure!(
        unsigned.input.len() == 1 + usize::from(sponsored)
            && unsigned.input[0].previous_output == point
    );
    ensure!(
        unsigned.output.len() == 1
            && unsigned.output[0].value.to_sat() == locked
            && unsigned.output[0]
                .script_pubkey
                .as_bytes()
                .starts_with(&[0x52, 0x20])
    );
    let request = prior.finalize_request(&ready, approved, &b, &l)?;
    let (borrower_key, lender_key) = DdkLoanRun::synthetic_funding_keys()?;
    let mut psbt = request.sign_dlc_input(&prior, &borrower_key)?;
    let other = request.sign_dlc_input(&prior, &lender_key)?;
    ready.combine_funding_psbt(&mut psbt, other)?;
    if sponsored {
        psbt = sign_p2wpkh_psbt(&psbt, &spec.borrower_wallet_sk, &spec.borrower_wallet_spk)?;
    }
    let estimate = ready.estimate_approved_funding_weight(&psbt, &[])?;
    let signed = external::complete_finalize(request, &psbt, &[])?;
    ready.verify_signed_funding(&signed, &[])?;
    ensure!(signed.compute_txid() == ready.outpoint().txid && signed.weight() <= estimate);
    save("migration.hex", serialize_hex(&signed).as_bytes())?;
    println!(
        "{}",
        json!({
            "funding_vout": point.vout,
            "old_sats": prior.coin().output.value.to_sat(),
            "reserve_sats": if sponsored { 1162 } else { 0 },
            "migration_fee_sats": fee,
            "new_sats": locked,
            "exit_fee_sats": spec.hdk_exit_fee_sats,
            "vbytes": signed.vsize(),
            "txid": signed.compute_txid().to_string()
        })
    );
    Ok(())
}

fn recover(label: &str) -> Result<()> {
    let approved: [u8; 32] = fs::read("approved.id")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("bad pin"))?;
    let observed = tx("observed-migration.hex")?;
    let outpoint = OutPoint::new(observed.compute_txid(), 0);
    let restore = |path| {
        dhc::VerifiedContract::restore_pinned(
            &fs::read(path)?,
            approved,
            outpoint,
            &observed.output[0],
        )
    };
    let ready = restore("borrower.hdk")?;
    let receipt = if label == "timeout" {
        Receipt::Timeout
    } else {
        let offer = ready.offer();
        let opening = oracle::decide(
            Path::new("oracle"),
            &[0x62; 32],
            &offer.terms.event_id,
            label,
            &offer.announcement.commitments,
        )?;
        Receipt::Event {
            label: label.to_owned(),
            opening,
        }
    };
    let exit = receipt.settle(&ready)?;
    ensure!(exit == receipt.settle(&restore("lender.hdk")?)?);
    if label != "timeout" {
        let claim = ready.claim(label)?;
        let opened = dhc::claim::Claim::open(
            &claim.encode(),
            claim.sha256(),
            outpoint,
            &observed.output[0],
        )?;
        ensure!(exit == opened.settle(&receipt)?);
    }
    let expected = tx(&format!("old-{label}.hex"))?;
    ensure!(exit.output == expected.output && exit.lock_time == expected.lock_time);
    save("receipt.json", &serde_json::to_vec(&receipt)?)?;
    save("exit.hex", serialize_hex(&exit).as_bytes())?;
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    match args[1].as_str() {
        "script" => println!(
            "{}",
            hex::encode(LoanSpec::synthetic()?.borrower_wallet_spk.as_bytes())
        ),
        "old" => {
            let old = build_dlc(args[2] == "extra")?;
            save(
                "dlc-messages.json",
                &serde_json::to_vec(&(&old.offer, &old.accept, &old.sign))?,
            )?;
            save("dlc.id", &old.contract_id)?;
            save("dlc.hex", serialize_hex(&old.funding_tx).as_bytes())?;
            for (label, cet) in old.settled_cets {
                save(&format!("old-{label}.hex"), serialize_hex(&cet).as_bytes())?;
            }
            save("old-timeout.hex", serialize_hex(&old.refund_tx).as_bytes())?;
            println!("{}", old.funding_outpoint.vout);
        }
        "migrate" => migrate(
            match args[2].as_str() {
                "typed" => Profile::Typed,
                "hash-cover" => Profile::HashCover,
                _ => bail!("bad profile"),
            },
            args[3] == "extra",
        )?,
        "recover" => recover(&args[2])?,
        _ => bail!("unknown test stage"),
    }
    Ok(())
}
