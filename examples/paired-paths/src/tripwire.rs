//! Exercise HDK with two disposable wallets in one process. Only this
//! regtest harness exchanges synthetic witness data over a local pipe.
use super::{read, send};
use anyhow::{Context, Result, ensure};
use dual_oracle_example::{DualAnnouncement, DualKeys};
use hdk::{
    bitcoin::{Amount, ScriptBuf, TxOut, XOnlyPublicKey, consensus::serialize, secp256k1::schnorr},
    contract::{
        Reserve, Terms,
        delivery::Role,
        events::Receipt,
        funding::Funding,
        tripwire::{PairedOffer, Party, Secret, VerifiedPair, WalletGate},
    },
    oracle::Digest,
    p2mr::Profile,
    signing::{ExitSigner, Mode},
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

pub struct Wallets {
    ready: VerifiedPair,
    gates: [WalletGate; 2],
}

pub fn prepare(
    ann: &DualAnnouncement,
    keys: DualKeys,
    secp: &[[u8; 32]],
) -> Result<(Wallets, BTreeMap<String, Digest>)> {
    let input = read()?;
    let script = |v: &Value| -> Result<ScriptBuf> {
        Ok(ScriptBuf::from_bytes(hex::decode(
            v.as_str().context("script")?,
        )?))
    };
    let source = input["outpoint"].as_str().context("outpoint")?.parse()?;
    let amount = input["value"].as_u64().context("amount")?;
    let change = amount
        .checked_sub(1_001_000)
        .context("insufficient funds")?;
    let wallet = script(&input["wallet"])?;
    let mut outcomes = BTreeMap::new();
    for label in ann.dhc.commitments.keys() {
        outcomes.insert(
            label.clone(),
            vec![TxOut {
                value: Amount::from_sat(990_000),
                script_pubkey: script(&input["recipients"][label])?,
            }],
        );
    }
    let terms = Terms {
        profile: Profile::HashCover,
        event_id: *ann.event_id.as_bytes(),
        oracle: keys.dhc_key,
        source,
        reserve: None,
        locked_sats: 1_000_000,
        exit_fee_sats: 10_000,
        outcomes,
        timeout: None,
    };
    let funding = Funding {
        inputs: vec![Reserve {
            outpoint: source,
            output: TxOut {
                value: Amount::from_sat(amount),
                script_pubkey: wallet.clone(),
            },
        }],
        change: vec![TxOut {
            value: Amount::from_sat(change),
            script_pubkey: wallet,
        }],
        fee_sats: 1_000,
    };
    let signers = [
        ExitSigner::fresh(Mode::Stateful, 2)?,
        ExitSigner::fresh(Mode::Stateful, 2)?,
    ];
    let secrets = [Secret::fresh()?, Secret::fresh()?];
    let party = |i: usize| -> Result<Party> {
        Ok(Party {
            secp: XOnlyPublicKey::from_slice(&secp[i])?,
            exits: signers[i].public_key(),
            gate: secrets[i].commitment(),
        })
    };
    let offer = PairedOffer {
        terms,
        funding,
        announcement: ann.dhc.clone(),
        dlc_announcement_sha256: Sha256::digest(hex::decode(ann.dlc_tlv_hex())?).into(),
        borrower: party(0)?,
        lender: party(1)?,
    };
    // Synthetic local terms. Real peers independently approve the ID.
    let id = offer.id()?;
    let plan = offer.clone().prepare(id)?;
    let peer = offer.clone().prepare(id)?;
    let [a, b] = secrets;
    let gates = [a.bind(&plan, Role::Borrower)?, b.bind(&peer, Role::Lender)?];
    let [x, y] = signers;
    let bs = plan.sign_fallbacks(x)?;
    let ls = peer.sign_fallbacks(y)?;
    let mut messages = BTreeMap::new();
    for label in ann.dhc.commitments.keys() {
        messages.insert(label.clone(), plan.dlc_sighash(label)?);
    }
    let ready = plan.verify(&bs, &ls)?;
    let peer = peer.verify(&bs, &ls)?;
    let mut backups = BTreeMap::new();
    for label in ann.dhc.commitments.keys() {
        let claim = ready.claim(label)?;
        let pin = peer.claim(label)?.sha256();
        ensure!(claim.sha256() == pin);
        backups.insert(
            label,
            json!({"claim": hex::encode(claim.encode()), "pin": hex::encode(pin)}),
        );
    }
    let parties = [offer.borrower, offer.lender];
    send(json!({
        "tag": hex::encode(id),
        "backups": backups,
        "secp": secp.iter().map(hex::encode).collect::<Vec<_>>(),
        "shrincs": parties.map(|p| hex::encode(p.exits.0)),
        "gates": parties.map(|p| hex::encode(p.gate)),
        "commitments": ann.dhc.commitments.iter().map(|(k, v)| (k, hex::encode(v))).collect::<BTreeMap<_, _>>(),
        "funding": hex::encode(serialize(ready.funding())),
        "messages": messages.iter().map(|(k, v)| (k, hex::encode(v))).collect::<BTreeMap<_, _>>(),
    }))?;
    Ok((Wallets { ready, gates }, messages))
}

impl Wallets {
    pub fn settle(self, receipt: &Receipt, signatures: &[[u8; 64]], withhold: &str) -> Result<()> {
        let Self {
            ready,
            gates: [a, b],
        } = self;
        let Receipt::Event { opening, .. } = receipt else {
            anyhow::bail!("named decision required")
        };
        let mut reply = json!({"opening":hex::encode(opening)});
        reply["secp"] = json!(signatures.iter().map(hex::encode).collect::<Vec<_>>());
        let request = ready.request_release(
            receipt,
            [
                schnorr::Signature::from_slice(&signatures[0])?,
                schnorr::Signature::from_slice(&signatures[1])?,
            ],
        )?;
        match withhold {
            "neither" => {
                let x = a.disclose(&request)?;
                let y = b.disclose(&request)?;
                reply["dlc"] = hex::encode(serialize(&request.complete(x, y)?)).into();
            }
            "borrower" => {
                reply["other"] = hex::encode(b.disclose(&request)?).into();
            }
            "lender" => {
                reply["other"] = hex::encode(a.disclose(&request)?).into();
            }
            _ => anyhow::bail!("unexpected wallet policy"),
        }
        send(reply)
    }
}
