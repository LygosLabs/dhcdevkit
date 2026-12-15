//! A synthetic two-coin funding PSBT signed by rust-bitcoin's wallet signer.
use anyhow::Result;
use bitcoin::{
    Amount, EcdsaSighashType, Network, OutPoint, PrivateKey, Psbt, PublicKey, ScriptBuf,
    TapSighashType, Transaction, TxIn, TxOut, Witness, absolute, psbt::Input, secp256k1::Secp256k1,
    transaction,
};
use hdk::contract::wallet::verified_witness;
use std::collections::BTreeMap;

fn signed(ecdsa: EcdsaSighashType, tap: TapSighashType) -> Result<(Psbt, Vec<TxOut>)> {
    let secp = Secp256k1::new();
    let a = PrivateKey::from_slice(&[1; 32], Network::Regtest)?;
    let b = PrivateKey::from_slice(&[2; 32], Network::Regtest)?;
    let key = a.public_key(&secp);
    let internal = b.public_key(&secp).into();
    let previous = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![
            TxOut {
                value: Amount::from_sat(40_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&key.wpubkey_hash()?),
            },
            TxOut {
                value: Amount::from_sat(61_000),
                script_pubkey: ScriptBuf::new_p2tr(&secp, internal, None),
            },
        ],
    };
    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: (0..2)
            .map(|vout| TxIn {
                previous_output: OutPoint::new(previous.compute_txid(), vout),
                ..Default::default()
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: previous.output[1].script_pubkey.clone(),
        }],
    })?;
    for (input, coin) in psbt.inputs.iter_mut().zip(&previous.output) {
        input.witness_utxo = Some(coin.clone());
        input.non_witness_utxo = Some(previous.clone());
    }
    psbt.inputs[0]
        .bip32_derivation
        .insert(key.inner, Default::default());
    psbt.inputs[0].sighash_type = Some(ecdsa.into());
    psbt.inputs[1].tap_internal_key = Some(internal);
    psbt.inputs[1]
        .tap_key_origins
        .insert(internal, Default::default());
    psbt.inputs[1].sighash_type = Some(tap.into());
    let keys = BTreeMap::from([(key, a), (b.public_key(&secp), b)]);
    psbt.sign(&keys, &secp)
        .expect("synthetic wallet signs both inputs");
    Ok((Psbt::deserialize(&psbt.serialize())?, previous.output))
}

fn funding() -> Result<(Psbt, Vec<TxOut>)> {
    signed(EcdsaSighashType::All, TapSighashType::All)
}

fn finalized(psbt: &Psbt) -> [Witness; 2] {
    let (key, sig) = psbt.inputs[0].partial_sigs.first_key_value().unwrap();
    [
        Witness::p2wpkh(sig, &key.inner),
        Witness::p2tr_key_spend(&psbt.inputs[1].tap_key_sig.unwrap()),
    ]
}

#[test]
fn partial_and_final_replies_preserve_the_funding_txid() -> Result<()> {
    let (mut psbt, coins) = funding()?;
    let mut tx = psbt.unsigned_tx.clone();
    for (index, witness) in finalized(&psbt).into_iter().enumerate() {
        assert_eq!(verified_witness(&psbt, &coins, index)?, witness);
        // A signer can return just the partial signatures or just a witness.
        let input = std::mem::take(&mut psbt.inputs[index]);
        psbt.inputs[index].partial_sigs = input.partial_sigs;
        psbt.inputs[index].tap_key_sig = input.tap_key_sig;
        assert_eq!(verified_witness(&psbt, &coins, index)?, witness);
        psbt.inputs[index] = Input {
            final_script_witness: Some(witness.clone()),
            ..Default::default()
        };
        tx.input[index].witness = verified_witness(&psbt, &coins, index)?;
        assert_eq!(tx.input[index].witness, witness);
    }
    assert_eq!(tx.compute_txid(), psbt.unsigned_tx.compute_txid());
    assert_ne!(tx.compute_wtxid(), psbt.unsigned_tx.compute_wtxid());
    Ok(())
}

#[test]
fn signatures_commit_to_the_funding_transaction_and_trusted_values() -> Result<()> {
    let (mut psbt, mut coins) = funding()?;
    for (index, witness) in finalized(&psbt).into_iter().enumerate() {
        psbt.inputs[index] = Input {
            final_script_witness: Some(witness),
            ..Default::default()
        };
    }
    coins[0].value += Amount::ONE_SAT;
    // BIP143 commits to its own amount. BIP341 also commits to its neighbor's.
    for index in 0..2 {
        assert!(verified_witness(&psbt, &coins, index).is_err());
    }
    coins[0].value -= Amount::ONE_SAT;
    psbt.unsigned_tx.output[0].value -= Amount::ONE_SAT;
    for index in 0..2 {
        assert!(verified_witness(&psbt, &coins, index).is_err());
    }
    Ok(())
}

#[test]
fn rejects_a_valid_signature_whose_public_key_does_not_own_the_coin() -> Result<()> {
    let (mut psbt, coins) = funding()?;
    let secp = Secp256k1::new();
    let other = PrivateKey::from_slice(&[3; 32], Network::Regtest)?;
    let key = other.public_key(&secp);
    let input = &mut psbt.inputs[0];
    input.partial_sigs.clear();
    input.bip32_derivation = BTreeMap::from([(key.inner, Default::default())]);
    psbt.sign(&BTreeMap::from([(key, other)]), &secp).unwrap();
    assert!(psbt.inputs[0].partial_sigs.contains_key(&key));
    assert!(verified_witness(&psbt, &coins, 0).is_err());
    Ok(())
}

#[test]
fn valid_signatures_for_other_sighashes_are_refused_even_without_metadata() -> Result<()> {
    let (mut psbt, coins) = signed(
        EcdsaSighashType::AllPlusAnyoneCanPay,
        TapSighashType::Default,
    )?;
    for (index, witness) in finalized(&psbt).into_iter().enumerate() {
        psbt.inputs[index].sighash_type = None;
        assert!(verified_witness(&psbt, &coins, index).is_err());
        psbt.inputs[index] = Input {
            final_script_witness: Some(witness),
            ..Default::default()
        };
        assert!(verified_witness(&psbt, &coins, index).is_err());
    }
    Ok(())
}

#[test]
fn refuses_conflicting_answers_and_malformed_witnesses() -> Result<()> {
    let (psbt, coins) = funding()?;
    for (index, mut witness) in finalized(&psbt).into_iter().enumerate() {
        let mut reply = psbt.clone();
        reply.inputs[index].final_script_witness = Some(witness.clone());
        assert!(verified_witness(&reply, &coins, index).is_err());
        reply.inputs[index] = Input::default();
        assert!(verified_witness(&reply, &coins, index).is_err());
        witness.push([0x50]);
        for bad in [Witness::new(), Witness::from_slice(&[&[0xff]]), witness] {
            reply.inputs[index].final_script_witness = Some(bad);
            assert!(verified_witness(&reply, &coins, index).is_err());
        }
    }
    let mut mixed = psbt.clone();
    mixed.inputs[0].tap_key_sig = psbt.inputs[1].tap_key_sig;
    mixed.inputs[1].partial_sigs = psbt.inputs[0].partial_sigs.clone();
    for index in 0..2 {
        assert!(verified_witness(&mixed, &coins, index).is_err());
    }
    let mut reply = psbt;
    let (key, sig) = reply.inputs[0].partial_sigs.pop_first().unwrap();
    reply.inputs[0]
        .partial_sigs
        .insert(PublicKey::new_uncompressed(key.inner), sig);
    assert!(verified_witness(&reply, &coins, 0).is_err());
    reply.inputs[0].partial_sigs.insert(key, sig);
    assert!(verified_witness(&reply, &coins, 0).is_err());
    Ok(())
}

#[test]
fn refuses_inconsistent_metadata_and_unsupported_scripts() -> Result<()> {
    let (psbt, coins) = funding()?;
    for index in 0..2 {
        let mut reply = psbt.clone();
        reply.inputs[index].witness_utxo = Some(coins[1 - index].clone());
        assert!(verified_witness(&reply, &coins, index).is_err());
        let mut reply = psbt.clone();
        reply.inputs[index]
            .non_witness_utxo
            .as_mut()
            .unwrap()
            .output
            .clear();
        assert!(verified_witness(&reply, &coins, index).is_err());
        let mut reply = psbt.clone();
        reply.inputs[index].sighash_type = Some(TapSighashType::None.into());
        assert!(verified_witness(&reply, &coins, index).is_err());
        let mut reply = psbt.clone();
        reply.inputs[index].final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51]));
        assert!(verified_witness(&reply, &coins, index).is_err());
    }
    let mut reply = psbt.clone();
    reply.inputs[1].tap_key_origins.clear();
    let (wrong_key, _) = psbt.inputs[0].partial_sigs.first_key_value().unwrap();
    reply.inputs[1].tap_internal_key = Some((*wrong_key).into());
    assert!(verified_witness(&reply, &coins, 1).is_err());
    let mut wrapped = coins.clone();
    reply.inputs[0].redeem_script = Some(coins[0].script_pubkey.clone());
    assert!(verified_witness(&reply, &coins, 0).is_err());
    reply.inputs[0].non_witness_utxo = None;
    reply.inputs[0].witness_utxo = None;
    wrapped[0].script_pubkey = coins[0].script_pubkey.to_p2sh();
    assert!(verified_witness(&reply, &wrapped, 0).is_err());
    Ok(())
}

#[test]
fn malformed_indexes_and_unsigned_transactions_return_errors() -> Result<()> {
    let (mut psbt, coins) = funding()?;
    assert!(verified_witness(&psbt, &coins, usize::MAX).is_err());
    assert!(verified_witness(&psbt, &coins[..1], 0).is_err());
    psbt.unsigned_tx.input[0].witness.push([1]);
    assert!(verified_witness(&psbt, &coins, 0).is_err());
    psbt.unsigned_tx.input[0].witness.clear();
    psbt.unsigned_tx.input[0].script_sig = ScriptBuf::from_bytes(vec![0]);
    assert!(verified_witness(&psbt, &coins, 0).is_err());
    psbt.unsigned_tx.input[0].script_sig = ScriptBuf::new();
    let mut truncated = psbt.clone();
    truncated.outputs.clear();
    assert!(verified_witness(&truncated, &coins, 0).is_err());
    let mut bad_vout = psbt.clone();
    bad_vout.unsigned_tx.input[0].previous_output.vout = u32::MAX;
    assert!(verified_witness(&bad_vout, &coins, 0).is_err());
    psbt.inputs.pop();
    assert!(verified_witness(&psbt, &coins, 0).is_err());
    Ok(())
}
