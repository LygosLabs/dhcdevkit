//! Shared wallet checks for synthetic funding and sponsorship transactions.
use crate::{
    p2mr::{self, Profile},
    signing::{Key, Signature, StatelessRequest},
};
use bitcoin::{Script, taproot::LeafVersion};

use anyhow::{Context, Result, bail, ensure};
use bitcoin::{
    EcdsaSighashType, Psbt, PublicKey, ScriptBuf, TapSighashType, TxOut, Witness, XOnlyPublicKey,
    ecdsa,
    hashes::Hash,
    psbt::Input,
    secp256k1::{Scalar, Secp256k1, VerifyOnly},
    sighash::{Prevouts, SighashCache},
    taproot,
};

/// Verify and return the witness for one native P2WPKH or Taproot key-path input.
///
/// The caller must approve the unsigned transaction and supply an independently
/// trusted output for **every** input, in transaction order. Taproot commits to
/// all those outputs. P2WPKH commits only to this input's amount and script.
/// The wallet may omit UTXO metadata. Any supplied for this input must agree.
///
/// Accepts either a final witness or one matching partial signature, with
/// explicit SIGHASH_ALL (including Taproot). No wrapped scripts, script-path
/// spends or annexes. Attach only the returned witness to preserve the txid.
/// Other inputs' signatures and wallet derivation paths are not authenticated.
pub fn verified_witness(psbt: &Psbt, prevouts: &[TxOut], index: usize) -> Result<Witness> {
    let input = checked_input(psbt, prevouts, index)?;
    let prevout = &prevouts[index];
    let program = &prevout.script_pubkey;
    let secp = Secp256k1::verification_only();
    let mut cache = SighashCache::new(&psbt.unsigned_tx);
    if program.is_p2wpkh() {
        let (key, sig) = p2wpkh_signature(input)?;
        ensure!(
            ScriptBuf::new_p2wpkh(&key.wpubkey_hash()?) == *program
                && input.bip32_derivation.keys().all(|k| *k == key.inner),
            "P2WPKH key does not match wallet input"
        );
        ensure!(
            sig.sighash_type == EcdsaSighashType::All,
            "expected P2WPKH SIGHASH_ALL"
        );
        let hash = cache.p2wpkh_signature_hash(index, program, prevout.value, sig.sighash_type)?;
        key.verify(&secp, &hash.into(), &sig)
            .context("invalid P2WPKH signature")?;
        Ok(Witness::p2wpkh(&sig, &key.inner))
    } else if program.is_p2tr() {
        let sig = taproot_signature(input)?;
        ensure!(
            sig.sighash_type == TapSighashType::All,
            "expected Taproot SIGHASH_ALL"
        );
        let output_key = XOnlyPublicKey::from_slice(&program.as_bytes()[2..])?;
        check_taproot_key(&secp, input, output_key)?;
        let hash = cache.taproot_key_spend_signature_hash(
            index,
            &Prevouts::All(prevouts),
            sig.sighash_type,
        )?;
        secp.verify_schnorr(&sig.signature, &hash.into(), &output_key)
            .context("invalid Taproot signature")?;
        Ok(Witness::p2tr_key_spend(&sig))
    } else {
        bail!("unsupported wallet output script")
    }
}

fn checked_input<'a>(psbt: &'a Psbt, prevouts: &[TxOut], index: usize) -> Result<&'a Input> {
    let tx = &psbt.unsigned_tx;
    ensure!(psbt.version == 0, "unsupported PSBT version");
    ensure!(
        psbt.inputs.len() == tx.input.len()
            && prevouts.len() == tx.input.len()
            && psbt.outputs.len() == tx.output.len(),
        "PSBT maps or prevouts do not match the transaction"
    );
    let input = psbt
        .inputs
        .get(index)
        .context("wallet input out of range")?;
    let prevout = &prevouts[index];
    ensure!(
        tx.input
            .iter()
            .all(|i| i.script_sig.is_empty() && i.witness.is_empty()),
        "expected an unsigned transaction"
    );
    ensure!(
        input
            .witness_utxo
            .as_ref()
            .is_none_or(|output| output == prevout),
        "wallet witness UTXO differs from trusted output"
    );
    if let Some(previous) = &input.non_witness_utxo {
        let point = tx.input[index].previous_output;
        ensure!(
            previous.compute_txid() == point.txid
                && previous.output.get(point.vout as usize) == Some(prevout),
            "wallet previous transaction does not match outpoint and trusted output"
        );
    }
    ensure!(
        input.final_script_sig.as_ref().is_none_or(|s| s.is_empty())
            && input.redeem_script.is_none()
            && input.witness_script.is_none()
            && input.tap_scripts.is_empty()
            && input.tap_script_sigs.is_empty(),
        "unexpected script or script signature for native wallet input"
    );
    ensure!(
        input
            .sighash_type
            .is_none_or(|t| t == EcdsaSighashType::All.into()),
        "wallet input requires SIGHASH_ALL"
    );
    Ok(input)
}

fn p2wpkh_signature(input: &Input) -> Result<(PublicKey, ecdsa::Signature)> {
    ensure!(
        input.tap_key_sig.is_none()
            && input.tap_internal_key.is_none()
            && input.tap_merkle_root.is_none()
            && input.tap_key_origins.is_empty(),
        "unexpected Taproot data on P2WPKH input"
    );
    match (&input.final_script_witness, input.partial_sigs.len()) {
        (Some(w), 0) if w.len() == 2 => Ok((
            PublicKey::from_slice(&w[1])?,
            ecdsa::Signature::from_slice(&w[0])?,
        )),
        (None, 1) => {
            let (&key, &sig) = input
                .partial_sigs
                .first_key_value()
                .context("missing signature")?;
            Ok((key, sig))
        }
        _ => bail!("expected a P2WPKH witness or one partial signature"),
    }
}

fn taproot_signature(input: &Input) -> Result<taproot::Signature> {
    ensure!(
        input.partial_sigs.is_empty() && input.bip32_derivation.is_empty(),
        "unexpected ECDSA data on Taproot input"
    );
    match (&input.final_script_witness, input.tap_key_sig) {
        (Some(w), None) if w.len() == 1 => Ok(taproot::Signature::from_slice(&w[0])?),
        (None, Some(sig)) => Ok(sig),
        _ => bail!("expected a Taproot key-path witness or one key signature"),
    }
}

fn check_taproot_key(
    secp: &Secp256k1<VerifyOnly>,
    input: &Input,
    output_key: XOnlyPublicKey,
) -> Result<()> {
    // A stripped reply needs only the output key. Check any internal key
    // supplied by the wallet using fallible tweak operations.
    let internal = input
        .tap_internal_key
        .or_else(|| input.tap_key_origins.keys().next().copied());
    if let Some(key) = internal {
        ensure!(
            input
                .tap_key_origins
                .iter()
                .all(|(k, (leaves, _))| *k == key && leaves.is_empty()),
            "unexpected Taproot key origin"
        );
        let tweak = taproot::TapTweakHash::from_key_and_tweak(key, input.tap_merkle_root);
        let scalar = Scalar::from_be_bytes(tweak.to_byte_array())?;
        ensure!(
            key.add_tweak(secp, &scalar)?.0 == output_key,
            "Taproot key does not match output"
        );
    } else {
        ensure!(
            input.tap_merkle_root.is_none(),
            "Taproot root without internal key"
        );
    }
    Ok(())
}

pub(super) use crate::p2mr::is_p2mr;

/// Prepare a spend from one leaf of a two-key HDK payout, including a standalone
/// sweep. Approve the unsigned transaction and authenticate all input coins in
/// order before signing. The selected key, alternate key and profile must
/// reconstruct the trusted output. Completing the request sets its final witness.
/// Check the result with [verified_payout] before extracting the transaction.
pub fn payout_request<'a>(
    p: &'a mut Psbt,
    prevouts: &[TxOut],
    index: usize,
    profile: Profile,
    key: Key,
    other: Key,
) -> Result<StatelessRequest<'a, ()>> {
    let input = checked_input(p, prevouts, index)?;
    ensure!(
        input.tap_key_sig.is_none() && input.partial_sigs.is_empty(),
        "ambiguous wallet signature"
    );
    let output = prevouts.get(index).context("bad wallet input index")?;
    let (program, paths) = p2mr::payout_paths(profile, key, other)?;
    ensure!(
        output.script_pubkey == program,
        "wallet key or payout profile mismatch"
    );
    let path = paths.into_iter().next().context("missing payout leaf")?;
    let msg = p2mr::message(
        &p.unsigned_tx,
        prevouts,
        index,
        &path.script,
        profile.version(),
        profile.key_version(),
    )?;
    let m = &mut p.inputs[index];
    ensure!(m.final_script_witness.is_none(), "already signed");
    Ok(StatelessRequest::new_spend(
        key,
        msg,
        profile,
        move |signature| {
            let mut w = Witness::new();
            w.push(signature.all());
            w.push(&path.script);
            w.push(&path.control);
            m.final_script_witness = Some(w);
        },
    ))
}

/// Verify a finalized two-leaf HDK payout input against trusted coins in
/// transaction order. Returns the profile authenticated by the script proof
/// and the witness to use. The caller approves the complete transaction.
pub fn verified_payout(p: &Psbt, prevouts: &[TxOut], i: usize) -> Result<(Profile, Witness)> {
    let m = checked_input(p, prevouts, i)?;
    ensure!(
        m.tap_key_sig.is_none() && m.partial_sigs.is_empty(),
        "ambiguous wallet signature"
    );
    let w = m
        .final_script_witness
        .as_ref()
        .context("missing P2MR payout witness")?;
    ensure!(
        w.len() == 3 && w[2].len() == 33,
        "expected HDK payout witness"
    );
    let control = &w[2];
    let profile = Profile::from_control(control[0])?;
    let script = Script::from_bytes(&w[1]);
    let bytes = script.as_bytes();
    let prefix: &[u8] = match profile {
        Profile::HashCover => &[48],
        Profile::Typed => &[49, 1],
    };
    ensure!(
        bytes.len() == prefix.len() + 49
            && bytes.starts_with(prefix)
            && bytes.last() == Some(&profile.checks().1),
        "bad wallet leaf"
    );
    let key = Key(bytes[prefix.len()..prefix.len() + 48].try_into()?);
    let root = p2mr::proof_root(
        script,
        LeafVersion::from_consensus(profile.version())?,
        &control[1..],
    )?;
    ensure!(
        p2mr::program(root) == prevouts[i].script_pubkey,
        "wrong wallet proof"
    );
    let msg = p2mr::message(
        &p.unsigned_tx,
        prevouts,
        i,
        script,
        profile.version(),
        profile.key_version(),
    )?;
    key.check(&msg, profile.context(), &Signature::from_all(&w[0])?)?;
    Ok((profile, w.clone()))
}

pub(super) fn funding_witness(
    p: &Psbt,
    prevouts: &[TxOut],
    index: usize,
    target: p2mr::Target,
) -> Result<Witness> {
    if is_p2mr(&prevouts[index].script_pubkey) {
        let (profile, witness) = verified_payout(p, prevouts, index)?;
        target.check_profile(profile)?;
        Ok(witness)
    } else {
        verified_witness(p, prevouts, index)
    }
}
