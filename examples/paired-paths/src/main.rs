//! One synthetic decision completes two different witnesses for the same payout.
//! The companion Python harness is trusted to build the transactions and sighashes.
//! Never use this digest-only test signer with real keys or untrusted requests.

#![forbid(unsafe_code)]

use anyhow::{Context, Result, ensure};
use ddk_dlc::{
    OracleInfo, get_adaptor_point_from_oracle_info, secp_utils, secp256k1_zkp::Secp256k1,
};
use ddk_messages::oracle_msgs::tagged_attestation_msg;
use dual_oracle_example::{
    EventId, OutcomeMenu, signer::LocalDualOracle, verify_dual_announcement, verify_dual_outcome,
};
use hdk::contract::events::Receipt;
use schnorr_fun::{
    Message, Schnorr,
    adaptor::{Adaptor, EncryptedSign},
    fun::{Point, Scalar, nonce},
};
use serde_json::{Value, json};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::io::{self, Write};

const CONTEXT: &[u8] = b"bitcoin/tapscript";

fn send(v: Value) -> Result<()> {
    println!("{v}");
    io::stdout().flush()?;
    Ok(())
}

fn read() -> Result<Value> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(serde_json::from_str(&line)?)
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0; N];
    getrandom::fill(&mut b)?;
    Ok(b)
}

fn main() -> Result<()> {
    let labels = ["repay", "liquidate"];
    let dir = tempfile::tempdir()?;
    let mut oracle = LocalDualOracle::new_ephemeral(dir.path().to_owned())?;
    let id = EventId::from_bytes(random()?);
    let keys = oracle.keys();
    let ann = oracle.announce(id, &OutcomeMenu::new(labels)?, 1_800_000_000)?;
    verify_dual_announcement(keys.dhc_key, keys.dlc_public_key, id, &ann)?;
    let schnorr = Schnorr::<Sha256, nonce::Deterministic<Sha256>>::default();
    let mut presigs = BTreeMap::new();
    let mut dhc = BTreeMap::new();
    // Only the public keys and presigned exits survive until the decision.
    let pubs;
    {
        let mut secp_keys = Vec::new();
        let mut sh_keys = Vec::new();
        for _ in 0..2 {
            secp_keys.push(schnorr.new_keypair(Scalar::from_bytes(random()?).context("scalar")?));
            sh_keys.push(shrincs::keygen(
                &random()?,
                shrincs::TreeStructure::Balanced { depth: 1 },
            )?);
        }
        pubs = secp_keys.iter().map(|k| k.public_key()).collect::<Vec<_>>();
        let commitments = ann
            .dhc
            .commitments
            .iter()
            .map(|(k, v)| (k, hex::encode(v)))
            .collect::<BTreeMap<_, _>>();
        send(json!({
            "tag": hex::encode(random::<32>()?),
            "secp": pubs.iter().map(|k| hex::encode(k.to_xonly_bytes())).collect::<Vec<_>>(),
            "shrincs": sh_keys.iter().map(|k| hex::encode(k.public)).collect::<Vec<_>>(),
            "commitments": commitments,
        }))?;
        let requests = read()?;
        for (i, label) in labels.iter().enumerate() {
            let digest = |n: &str| -> Result<[u8; 32]> {
                let mut out = [0; 32];
                hex::decode_to_slice(requests[*label][n].as_str().context("digest")?, &mut out)?;
                Ok(out)
            };
            let msg = digest("secp")?;
            let sh_msg = digest("dhc")?;
            // Encrypt both Schnorr signatures against the announced DLC outcome.
            let p = get_adaptor_point_from_oracle_info(
                &Secp256k1::new(),
                &[OracleInfo::from(&ann.dlc)],
                &[vec![tagged_attestation_msg(label)]],
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            let y: Point = Point::from_bytes(p.serialize()).context("adaptor")?;
            let mut enc = Vec::new();
            let mut sigs = Vec::new();
            for j in 0..2 {
                let a = schnorr.encrypted_sign(&secp_keys[j], &y, Message::raw(&msg));
                ensure!(schnorr.verify_encrypted_signature(&pubs[j], &y, Message::raw(&msg), &a));
                enc.push(a);
                // Each party signs each DHC leaf once, at a distinct tree index.
                let s = shrincs::sign(&sh_msg, CONTEXT, &sh_keys[j].secret, Some(i as u64), None)?;
                ensure!(shrincs::verify(
                    &sh_msg,
                    s.as_bytes(),
                    CONTEXT,
                    &sh_keys[j].public
                ));
                sigs.push(hex::encode(s.as_bytes()));
            }
            presigs.insert(*label, (msg, enc));
            dhc.insert(*label, sigs);
        }
    }
    send(json!({"presigned": presigs.len(), "parties": pubs.len()}))?;

    // Wait for confirmation of the funding transaction before learning the outcome.
    let choice = read()?;
    let chosen = choice.as_str().context("choice")?;
    ensure!(labels.contains(&chosen));
    let out = oracle.decide(id, chosen)?;
    verify_dual_outcome(keys.dhc_key, keys.dlc_public_key, id, &ann, &out)?;
    let other = if chosen == "repay" {
        "liquidate"
    } else {
        "repay"
    };
    ensure!(oracle.decide(id, other).is_err());
    let Receipt::Event { opening, .. } = out.dhc_receipt else {
        anyhow::bail!("unexpected evidence")
    };
    // The public DLC attestation should complete exactly the selected pair.
    let (_, scalar) = secp_utils::schnorrsig_decompose(&out.dlc_attestation.signatures[0])
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let attestation: Scalar = Scalar::from_slice(scalar).context("attestation")?;
    let mut completed = Vec::new();
    for (label, (msg, enc)) in presigs {
        for (pk, a) in pubs.iter().zip(enc) {
            let sig = schnorr.decrypt_signature(attestation, a);
            ensure!(schnorr.verify(pk, Message::raw(&msg), &sig) == (label == chosen));
            if label == chosen {
                completed.push(hex::encode(sig.to_bytes()));
            }
        }
    }
    send(json!({
        "secp": completed,
        "dhc": dhc[chosen],
        "opening": hex::encode(opening),
    }))
}
