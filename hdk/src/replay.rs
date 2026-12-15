//! Offline verification of the original public SHRINCSnet fixture set.
use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use anyhow::{Context, Result, anyhow, ensure};
use bitcoin::consensus::encode;
use bitcoin::hashes::{Hash, sha256};
use bitcoin::opcodes::all::OP_PUSHNUM_2;
use bitcoin::taproot::{LeafVersion, TAPROOT_ANNEX_PREFIX, TAPROOT_LEAF_MASK, TapNodeHash};
use bitcoin::{Amount, OutPoint, Script, ScriptBuf, Transaction, TxOut, Txid, Wtxid};
use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Eq)]
/// A decoded transaction with the expected accounting and script witnesses checked.
pub struct Record {
    /// Fixture label.
    pub case: String,
    /// Non-witness transaction ID.
    pub txid: Txid,
    /// Virtual size in bytes.
    pub vbytes: usize,
    /// Difference between supplied input values and decoded outputs.
    pub fee_sats: u64,
    /// Decoded witnessed transaction.
    pub tx: Transaction,
    /// Spent outputs in input order. External prevouts are supplied by the fixture.
    pub prevouts: Vec<TxOut>,
}

#[derive(Debug, Deserialize)]
struct FixtureFile {
    transactions: Vec<FixtureTx>,
}

#[derive(Debug, Deserialize)]
struct FixtureTx {
    case: String,
    txid: String,
    wtxid: String,
    weight: u64,
    vbytes: usize,
    fee_sats: u64,
    inputs: Vec<FixtureInput>,
    outputs: Vec<FixtureOutput>,
    raw_hex: String,
}

#[derive(Debug, Deserialize)]
struct FixtureInput {
    txid: String,
    vout: u32,
    value_sats: u64,
    script_pubkey: String,
    witness_lengths: Vec<usize>,
}

#[derive(Debug, Deserialize)]
struct FixtureOutput {
    value_sats: u64,
    script_pubkey: String,
}

/// Offline replay and signature verification of a mined-transactions fixture JSON.
///
/// Validates raw consensus decoding, canonical serialization, txid, wtxid, weight,
/// virtual size, input outpoints and prevouts (including cross-fixture parent/child
/// relationships and absence of double-spends), exact outputs, fee calculation,
/// witness item lengths, BIP-360 OP_2 P2MR Merkle inclusion proofs from control
/// blocks, and visible leading `OP_SHA256 <hash> OP_EQUALVERIFY` oracle preimages.
pub fn replay(json: &str) -> Result<Vec<Record>> {
    let fixture: FixtureFile =
        serde_json::from_str(json).context("failed to parse fixture JSON")?;

    ensure!(!fixture.transactions.is_empty(), "empty transaction list");
    let mut records = Vec::with_capacity(fixture.transactions.len());
    let mut tx_by_txid: HashMap<Txid, usize> = HashMap::with_capacity(fixture.transactions.len());
    let mut spent_outpoints: HashSet<OutPoint> = HashSet::new();

    for entry in fixture.transactions {
        let case = entry.case.as_str();

        let raw_bytes =
            hex::decode(&entry.raw_hex).with_context(|| format!("{case}: invalid raw_hex"))?;
        let tx: Transaction = encode::deserialize(&raw_bytes)
            .with_context(|| format!("{case}: failed to deserialize raw transaction"))?;
        let reserialized = encode::serialize(&tx);
        ensure!(
            reserialized == raw_bytes,
            "{case}: raw_hex is not canonically serialized"
        );

        let expected_txid = Txid::from_str(&entry.txid)
            .with_context(|| format!("{case}: invalid expected txid"))?;
        let actual_txid = tx.compute_txid();
        ensure!(
            actual_txid == expected_txid,
            "{case}: txid mismatch: expected {expected_txid}, got {actual_txid}"
        );

        let expected_wtxid = Wtxid::from_str(&entry.wtxid)
            .with_context(|| format!("{case}: invalid expected wtxid"))?;
        let actual_wtxid = tx.compute_wtxid();
        ensure!(
            actual_wtxid == expected_wtxid,
            "{case}: wtxid mismatch: expected {expected_wtxid}, got {actual_wtxid}"
        );

        let actual_weight = tx.weight().to_wu();
        ensure!(
            actual_weight == entry.weight,
            "{case}: weight mismatch: expected {}, got {actual_weight}",
            entry.weight
        );

        let actual_vbytes = tx.vsize();
        ensure!(
            actual_vbytes == entry.vbytes,
            "{case}: vbytes mismatch: expected {}, got {actual_vbytes}",
            entry.vbytes
        );

        ensure!(
            tx.output.len() == entry.outputs.len(),
            "{case}: output count mismatch: expected {}, got {}",
            entry.outputs.len(),
            tx.output.len()
        );
        for (out_idx, (txout, expected_out)) in
            tx.output.iter().zip(entry.outputs.iter()).enumerate()
        {
            ensure!(
                txout.value.to_sat() == expected_out.value_sats,
                "{case}: output[{out_idx}] value mismatch: expected {}, got {}",
                expected_out.value_sats,
                txout.value.to_sat()
            );
            let expected_spk = hex::decode(&expected_out.script_pubkey)
                .with_context(|| format!("{case}: output[{out_idx}] invalid script_pubkey hex"))?;
            ensure!(
                txout.script_pubkey.as_bytes() == expected_spk.as_slice(),
                "{case}: output[{out_idx}] script_pubkey mismatch: expected {}, got {}",
                expected_out.script_pubkey,
                hex::encode(txout.script_pubkey.as_bytes())
            );
        }

        ensure!(
            tx.input.len() == entry.inputs.len(),
            "{case}: input count mismatch: expected {}, got {}",
            entry.inputs.len(),
            tx.input.len()
        );

        let mut prevouts = Vec::with_capacity(entry.inputs.len());
        for (in_idx, (txin, expected_in)) in tx.input.iter().zip(entry.inputs.iter()).enumerate() {
            let expected_prev_txid = Txid::from_str(&expected_in.txid)
                .with_context(|| format!("{case}: input[{in_idx}] invalid prevout txid"))?;
            let expected_outpoint = OutPoint::new(expected_prev_txid, expected_in.vout);
            ensure!(
                txin.previous_output == expected_outpoint,
                "{case}: input[{in_idx}] outpoint mismatch: expected {expected_outpoint}, got {}",
                txin.previous_output
            );
            ensure!(
                spent_outpoints.insert(txin.previous_output),
                "{case}: input[{in_idx}] double-spends outpoint {}",
                txin.previous_output
            );

            let actual_witness_lengths: Vec<usize> =
                txin.witness.iter().map(|item| item.len()).collect();
            ensure!(
                actual_witness_lengths == expected_in.witness_lengths,
                "{case}: input[{in_idx}] witness_lengths mismatch: expected {:?}, got {:?}",
                expected_in.witness_lengths,
                actual_witness_lengths
            );

            let prevout_spk_bytes = hex::decode(&expected_in.script_pubkey).with_context(|| {
                format!("{case}: input[{in_idx}] invalid prevout script_pubkey hex")
            })?;
            let prevout = TxOut {
                value: Amount::from_sat(expected_in.value_sats),
                script_pubkey: ScriptBuf::from_bytes(prevout_spk_bytes),
            };

            if let Some(expected_root) = p2mr_merkle_root(&prevout.script_pubkey) {
                verify_p2mr_input(txin, expected_root, case, in_idx)?;
            }

            prevouts.push(prevout);
        }

        let total_in = prevouts
            .iter()
            .try_fold(0u64, |acc, out| acc.checked_add(out.value.to_sat()))
            .ok_or_else(|| anyhow!("{case}: input value sum overflow"))?;
        let total_out = tx
            .output
            .iter()
            .try_fold(0u64, |acc, out| acc.checked_add(out.value.to_sat()))
            .ok_or_else(|| anyhow!("{case}: output value sum overflow"))?;
        let actual_fee = total_in.checked_sub(total_out).ok_or_else(|| {
            anyhow!("{case}: outputs ({total_out} sats) exceed inputs ({total_in} sats)")
        })?;
        ensure!(
            actual_fee == entry.fee_sats,
            "{case}: fee mismatch: expected {}, got {actual_fee}",
            entry.fee_sats
        );

        let rec_idx = records.len();
        ensure!(
            tx_by_txid.insert(actual_txid, rec_idx).is_none(),
            "{case}: duplicate txid {actual_txid} in fixture"
        );

        records.push(Record {
            case: entry.case,
            txid: actual_txid,
            vbytes: actual_vbytes,
            fee_sats: actual_fee,
            tx,
            prevouts,
        });
    }

    verify_fixture_prevout_relationships(&records, &tx_by_txid)?;

    for record in &records {
        ensure!(
            record
                .prevouts
                .iter()
                .all(|out| p2mr_merkle_root(&out.script_pubkey).is_some()),
            "expected P2MR inputs"
        );
        crate::witness::check_signatures(&record.tx, &record.prevouts)
            .with_context(|| format!("{}: failed signature checks", record.case))?;
    }
    Ok(records)
}

fn verify_fixture_prevout_relationships(
    records: &[Record],
    tx_by_txid: &HashMap<Txid, usize>,
) -> Result<()> {
    for (rec_idx, record) in records.iter().enumerate() {
        for (in_idx, (txin, prevout)) in record
            .tx
            .input
            .iter()
            .zip(record.prevouts.iter())
            .enumerate()
        {
            if let Some(&parent_idx) = tx_by_txid.get(&txin.previous_output.txid) {
                ensure!(
                    parent_idx != rec_idx,
                    "{}: input[{in_idx}] spends an output of itself",
                    record.case
                );
                let parent = &records[parent_idx];
                let vout = usize::try_from(txin.previous_output.vout).with_context(|| {
                    format!("{}: input[{in_idx}] vout overflows usize", record.case)
                })?;
                let parent_out = parent.tx.output.get(vout).ok_or_else(|| {
                    anyhow!(
                        "{}: input[{in_idx}] references missing output {vout} of parent {}",
                        record.case,
                        parent.case
                    )
                })?;
                ensure!(
                    parent_out == prevout,
                    "{}: input[{in_idx}] prevout does not match parent {} output[{vout}]: \
                     parent has ({} sats, {}), prevout has ({} sats, {})",
                    record.case,
                    parent.case,
                    parent_out.value.to_sat(),
                    hex::encode(parent_out.script_pubkey.as_bytes()),
                    prevout.value.to_sat(),
                    hex::encode(prevout.script_pubkey.as_bytes()),
                );
            }
        }
    }
    Ok(())
}

/// Extracts the 32-byte Merkle root from a BIP-360 OP_2 P2MR scriptPubKey (`0x52 0x20 <root>`).
fn p2mr_merkle_root(script_pubkey: &Script) -> Option<TapNodeHash> {
    let bytes = script_pubkey.as_bytes();
    if bytes.len() == 34 && bytes[0] == OP_PUSHNUM_2.to_u8() && bytes[1] == 0x20 {
        TapNodeHash::from_slice(&bytes[2..34]).ok()
    } else {
        None
    }
}

fn verify_p2mr_input(
    txin: &bitcoin::TxIn,
    expected_root: TapNodeHash,
    case: &str,
    in_idx: usize,
) -> Result<()> {
    ensure!(
        txin.script_sig.is_empty(),
        "{case}: input[{in_idx}] P2MR input must have an empty scriptSig"
    );

    let mut stack: Vec<&[u8]> = txin.witness.iter().collect();
    ensure!(
        stack.last().and_then(|c| c.first()) != Some(&TAPROOT_ANNEX_PREFIX),
        "unsupported annex"
    );
    ensure!(
        stack.len() >= 2,
        "{case}: input[{in_idx}] P2MR witness must contain at least script and control block"
    );

    let control_block = stack.pop().expect("checked stack.len() >= 2");
    let leaf_script_bytes = stack.pop().expect("checked stack.len() >= 2");

    ensure!(
        !control_block.is_empty(),
        "{case}: input[{in_idx}] P2MR control block is empty"
    );

    let control_byte = control_block[0];
    ensure!(
        control_byte & 0x01 == 0x01,
        "{case}: input[{in_idx}] P2MR control block parity bit must be 1 (got {control_byte:#04x})"
    );

    let leaf_version = LeafVersion::from_consensus(control_byte & TAPROOT_LEAF_MASK)
        .with_context(|| {
            format!("{case}: input[{in_idx}] invalid P2MR leaf version in control byte {control_byte:#04x}")
        })?;

    let leaf_script = Script::from_bytes(leaf_script_bytes);
    let computed_root = crate::p2mr::proof_root(leaf_script, leaf_version, &control_block[1..])
        .with_context(|| {
            format!("{case}: input[{in_idx}] invalid P2MR control block Merkle path")
        })?;
    ensure!(
        computed_root == expected_root,
        "{case}: input[{in_idx}] P2MR Merkle root mismatch: expected {expected_root}, got {computed_root}"
    );

    if let [0xa8, 0x20, tail @ ..] = leaf_script_bytes {
        let x = stack.last().context("missing oracle opening")?;
        ensure!(
            x.len() == 32 && tail.len() >= 33 && tail[32] == 0x88,
            "unsupported hashlock"
        );
        ensure!(
            sha256::Hash::hash(x).as_byte_array() == &tail[..32],
            "{case}: input[{in_idx}] oracle preimage SHA-256 mismatch"
        );
    }

    Ok(())
}
