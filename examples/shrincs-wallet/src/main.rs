//! Disposable Hashstone wallet using HDK's two-key HashCover payout paths.
use anyhow::{Context, Result, ensure};
use hdk::{
    bitcoin::{
        Amount, OutPoint, Psbt, TapSighashType, Transaction, TxIn, TxOut, absolute::LockTime,
        transaction::Version,
    },
    contract::{Reserve, wallet},
    p2mr::{Profile, Target, payout},
    signing::StatelessKey,
};
use hdk_shrincs_wallet::{finalize, finish, negotiate, parent};

fn main() -> Result<()> {
    let target = Target::Hashstone;
    let profile = Profile::HashCover;
    target.check_profile(profile)?;
    let primary = StatelessKey::fresh()?;
    let backup = StatelessKey::fresh()?;
    let script = payout(profile, primary.public_key(), backup.public_key())?;

    // Match the locally derived script against the mined transaction.
    let source = parent(&script)?;
    let (vout, output) = source
        .output
        .iter()
        .enumerate()
        .find(|(_, output)| output.script_pubkey == script)
        .context("parent did not pay this wallet")?;
    let coin = Reserve {
        outpoint: OutPoint::new(source.compute_txid(), vout.try_into()?),
        output: output.clone(),
    };
    let (ready, exit) = negotiate(target, profile, coin)?;
    let mut signed = ready.create_funding_psbt()?;

    // A Typed proof for the same keys must fail before a signing request is issued.
    ensure!(
        ready
            .payout_input_request(
                &mut signed,
                0,
                Profile::Typed,
                primary.public_key(),
                backup.public_key(),
            )
            .is_err()
    );
    ready.sign_payout_input(&mut signed, 0, profile, &primary, backup.public_key())?;
    let (actual, _) = wallet::verified_payout(&signed, std::slice::from_ref(output), 0)?;
    target.check_profile(actual)?;
    let funding = finalize(&ready, signed)?;

    // Spend the paid output via the other leaf. Both keys were chosen locally.
    let received = &exit.output[0];
    ensure!(received.script_pubkey == script && received.value == Amount::from_sat(90_000));
    let mut sweep = Psbt::from_unsigned_tx(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(exit.compute_txid(), 0),
            ..TxIn::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(89_000),
            script_pubkey: script,
        }],
    })?;
    sweep.inputs[0].witness_utxo = Some(received.clone());
    sweep.inputs[0].sighash_type = Some(TapSighashType::All.into());
    let prevouts = std::slice::from_ref(received);
    wallet::payout_request(
        &mut sweep,
        prevouts,
        0,
        profile,
        backup.public_key(),
        primary.public_key(),
    )?
    .sign(&backup)?;
    let (actual, _) = wallet::verified_payout(&sweep, prevouts, 0)?;
    target.check_profile(actual)?;
    finish(&ready, funding, exit, sweep.extract_tx()?)
}
