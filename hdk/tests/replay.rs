#![cfg(feature = "replay")]
use std::str::FromStr;

use bitcoin::consensus::encode;
use bitcoin::{Transaction, Txid};
use hdk::replay::replay;
use serde_json::{Value, json};

const MINED_FIXTURE: &str = include_str!("../fixtures/mined-transactions.json");

#[test]
fn replays_all_eight_mined_transactions() {
    let records = replay(MINED_FIXTURE).expect("fixture replay must succeed");
    assert_eq!(records.len(), 8);

    let expected = [
        (
            "lock",
            "0206a418ffc48bfbbdd97f85308da3e6264bf5e82a1941fd0b89ac2a6f85b06f",
            1033usize,
            1033u64,
            1usize,
            19usize,
        ),
        (
            "T0",
            "79e46b944ead1e89e2104f284e7219de5e00652a7be66ed827308c6772c00a8d",
            513,
            513,
            1,
            2,
        ),
        (
            "H0",
            "d372806853d1c98627854bdebc25f7785edf59010933b9cd18411ea6e2f47e81",
            513,
            513,
            1,
            2,
        ),
        (
            "H3",
            "356a363f5978476d57eafbe2fbd9aa55e0e77cc3b4525a29a10fcf0efe356831",
            657,
            657,
            2,
            1,
        ),
        (
            "H3b",
            "8ee356b13987f6a8457e11d53a2b27196cb822bc4d304bba3f39224589cbfed7",
            462,
            462,
            1,
            1,
        ),
        (
            "T3",
            "25ce29e6ce6516da62fbd2bc0e8a0f21aa4c6b10adb90d8e576c1b79f188ef88",
            1749,
            1749,
            1,
            1,
        ),
        (
            "T3b",
            "51e248b5bea02d5e8ee9bc8c22e1b2555895f19aa998e0076b0ac56ec525d60e",
            513,
            513,
            1,
            2,
        ),
        (
            "T4",
            "70542989a75cf833497e4d862985c3dffabf1a93ccc6883b5c1453ffd5ff20fa",
            677,
            677,
            1,
            2,
        ),
    ];

    for (rec, (case, txid_hex, vbytes, fee_sats, n_in, n_out)) in
        records.iter().zip(expected.iter())
    {
        assert_eq!(rec.case, *case);
        assert_eq!(rec.txid, Txid::from_str(txid_hex).unwrap());
        assert_eq!(rec.vbytes, *vbytes);
        assert_eq!(rec.fee_sats, *fee_sats);
        assert_eq!(rec.tx.input.len(), *n_in);
        assert_eq!(rec.prevouts.len(), *n_in);
        assert_eq!(rec.tx.output.len(), *n_out);
    }

    // Verify cross-fixture parent/child outpoint links are reflected in returned records.
    let lock = &records[0];
    let t0 = &records[1];
    let h0 = &records[2];
    let h3 = &records[3];
    let h3b = &records[4];
    let t3 = &records[5];
    let t3b = &records[6];
    let t4 = &records[7];

    assert_eq!(t0.prevouts[0], lock.tx.output[5]);
    assert_eq!(h0.prevouts[0], lock.tx.output[11]);
    assert_eq!(h3.prevouts[0], lock.tx.output[14]);
    assert_eq!(h3.prevouts[1], lock.tx.output[17]);
    assert_eq!(h3b.prevouts[0], h3.tx.output[0]);
    assert_eq!(t3.prevouts[0], lock.tx.output[8]);
    assert_eq!(t3b.prevouts[0], t3.tx.output[0]);
    assert_eq!(t4.prevouts[0], lock.tx.output[9]);
}

#[test]
fn rejects_mismatching_receipt_fields() {
    let base: Value = serde_json::from_str(MINED_FIXTURE).unwrap();

    // 1. Mismatched txid
    let mut bad_txid = base.clone();
    bad_txid["transactions"][0]["txid"] =
        json!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    let err = replay(&bad_txid.to_string()).unwrap_err().to_string();
    assert!(err.contains("txid mismatch"), "unexpected error: {err}");

    // 2. Mismatched weight
    let mut bad_weight = base.clone();
    bad_weight["transactions"][0]["weight"] = json!(4130);
    let err = replay(&bad_weight.to_string()).unwrap_err().to_string();
    assert!(err.contains("weight mismatch"), "unexpected error: {err}");

    // 3. Mismatched fee_sats
    let mut bad_fee = base.clone();
    bad_fee["transactions"][1]["fee_sats"] = json!(514);
    let err = replay(&bad_fee.to_string()).unwrap_err().to_string();
    assert!(err.contains("fee mismatch"), "unexpected error: {err}");

    // 4. Mismatched vbytes
    let mut bad_vbytes = base.clone();
    bad_vbytes["transactions"][0]["vbytes"] = json!(1034);
    let err = replay(&bad_vbytes.to_string()).unwrap_err().to_string();
    assert!(err.contains("vbytes mismatch"), "unexpected error: {err}");

    // 5. Mismatched witness_lengths
    let mut bad_wit_len = base.clone();
    bad_wit_len["transactions"][2]["inputs"][0]["witness_lengths"][2] = json!(33);
    let err = replay(&bad_wit_len.to_string()).unwrap_err().to_string();
    assert!(
        err.contains("witness_lengths mismatch"),
        "unexpected error: {err}"
    );

    // 6. Mismatched output value
    let mut bad_out = base.clone();
    bad_out["transactions"][7]["outputs"][0]["value_sats"] = json!(36001);
    let err = replay(&bad_out.to_string()).unwrap_err().to_string();
    assert!(
        err.contains("output[0] value mismatch"),
        "unexpected error: {err}"
    );

    // 7. Mismatched cross-fixture prevout (H3b value disagrees with H3 output[0], fee adjusted)
    let mut bad_parent_link = base.clone();
    bad_parent_link["transactions"][4]["inputs"][0]["value_sats"] = json!(74344);
    bad_parent_link["transactions"][4]["fee_sats"] = json!(463);
    let err = replay(&bad_parent_link.to_string())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("does not match parent H3"),
        "unexpected error: {err}"
    );
}

#[test]
fn rejects_corrupted_p2mr_merkle_proof_and_oracle_preimage() {
    let base: Value = serde_json::from_str(MINED_FIXTURE).unwrap();

    // Mutate a byte in T0's P2MR control block Merkle path and update wtxid so only
    // the P2MR Merkle inclusion check fails.
    {
        let mut bad_merkle = base.clone();
        let raw_hex = bad_merkle["transactions"][1]["raw_hex"].as_str().unwrap();
        let mut tx: Transaction = encode::deserialize(&hex::decode(raw_hex).unwrap()).unwrap();
        let mut wit_items: Vec<Vec<u8>> = tx.input[0]
            .witness
            .iter()
            .map(|item| item.to_vec())
            .collect();
        let last = wit_items.len() - 1;
        wit_items[last][1] ^= 0x01; // flip a bit in first Merkle sibling hash
        tx.input[0].witness = bitcoin::Witness::from_slice(&wit_items);

        bad_merkle["transactions"][1]["raw_hex"] = json!(hex::encode(encode::serialize(&tx)));
        bad_merkle["transactions"][1]["wtxid"] = json!(tx.compute_wtxid().to_string());

        let err = replay(&bad_merkle.to_string()).unwrap_err().to_string();
        assert!(
            err.contains("P2MR Merkle root mismatch"),
            "unexpected error: {err}"
        );
    }

    // Mutate a byte in T0's 32-byte oracle preimage and update wtxid so txid, wtxid,
    // weight, vbytes, fee, witness lengths, and P2MR Merkle inclusion all pass, isolating
    // the oracle preimage SHA-256 verification.
    {
        let mut bad_preimage = base.clone();
        let raw_hex = bad_preimage["transactions"][1]["raw_hex"].as_str().unwrap();
        let mut tx: Transaction = encode::deserialize(&hex::decode(raw_hex).unwrap()).unwrap();
        let mut wit_items: Vec<Vec<u8>> = tx.input[0]
            .witness
            .iter()
            .map(|item| item.to_vec())
            .collect();
        wit_items[2][0] ^= 0xff; // corrupt 32-byte oracle preimage
        tx.input[0].witness = bitcoin::Witness::from_slice(&wit_items);

        bad_preimage["transactions"][1]["raw_hex"] = json!(hex::encode(encode::serialize(&tx)));
        bad_preimage["transactions"][1]["wtxid"] = json!(tx.compute_wtxid().to_string());

        let err = replay(&bad_preimage.to_string()).unwrap_err().to_string();
        assert!(
            err.contains("oracle preimage SHA-256 mismatch"),
            "unexpected error: {err}"
        );
    }
}

#[test]
fn authenticates_the_mined_signatures_even_if_wtxid_is_recomputed() {
    let mut f: Value = serde_json::from_str(MINED_FIXTURE).unwrap();
    let record = &mut f["transactions"][1];
    let mut tx: Transaction = encode::deserialize_hex(record["raw_hex"].as_str().unwrap()).unwrap();
    let mut stack = tx.input[0].witness.to_vec();
    stack[0][30] ^= 1;
    tx.input[0].witness = bitcoin::Witness::from_slice(&stack);
    record["raw_hex"] = json!(encode::serialize_hex(&tx));
    record["wtxid"] = json!(tx.compute_wtxid().to_string());
    let error = replay(&f.to_string()).unwrap_err();
    assert!(
        error
            .root_cause()
            .to_string()
            .contains("invalid SHRINCS signature")
    );
}
