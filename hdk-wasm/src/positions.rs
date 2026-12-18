//! Offline review of agreements which can keep a smaller or larger balance locked.
use super::*;
use anyhow::{Context, Result, ensure};
use hdk::{
    contract::{
        disjoint,
        review::{ExpectedOutput, VerifyPolicy},
    },
    ladder::{Delivery, Policy, VerifiedLadder},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const LIMITS: &str = "Local evidence only. Chain inclusion, funding witnesses, unspent status, backup availability and the truth of oracle decisions remain unchecked.";

fn report(result: Result<Value>) -> Result<String, JsValue> {
    to_js_json(&result.map_err(|e| WasmErr::verification(e).into_js())?)
}

fn reference<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    ensure!(bytes.len() <= wire::MAX_FRAME_SIZE, "reference too large");
    Ok(serde_json::from_slice(bytes)?)
}

/// Require the exact original funding output and both exit signature batches.
/// Spends, if present, are raw transaction hex in any order.
#[wasm_bindgen]
pub fn review_ladder(
    archive: &[u8],
    policy: &[u8],
    funding: &[u8],
    vout: u32,
    spends: &str,
) -> Result<String, JsValue> {
    report(ladder(archive, policy, funding, vout, spends))
}

fn ladder(archive: &[u8], policy: &[u8], funding: &[u8], vout: u32, spends: &str) -> Result<Value> {
    let p: Policy = reference(policy)?;
    ensure!(funding.len() <= wire::MAX_FRAME_SIZE, "funding too large");
    let tx: Transaction = deserialize(funding)?;
    let anchor = OutPoint::new(tx.compute_txid(), vout);
    let coin = tx
        .output
        .get(vout as usize)
        .context("no such funding output")?;
    let ladder = VerifiedLadder::restore(archive, &p, anchor)?;
    ensure!(
        ladder.funding_output() == coin,
        "wrong funding amount or script"
    );
    let mut stages = Vec::with_capacity(ladder.stages());
    for step in 0..ladder.stages() {
        let split = ladder.split_template(step)?;
        let repay = ladder.repay_template(step)?;
        let (main, winner) = p.event_ids(step)?;
        stages.push(json!({
            "step":step,
            "collateral":split.input[0].previous_output.to_string(),
            "eventId":hex::encode(main),
            "winnerEventId":hex::encode(winner),
            "repayTxid":repay.compute_txid().to_string(),
            "repayment":ExpectedOutput::from_txout(&repay.output[0]),
            "splitTxid":split.compute_txid().to_string(),
            "sold":ExpectedOutput::from_txout(&split.output[0]),
            "continuation":split.output.get(1).map(ExpectedOutput::from_txout)
        }));
    }
    // identify() only admits edges of this finite, acyclic plan. Checking
    // each input against the union of supplied parents handles unordered
    // file selection while rejecting gaps and competing sibling spends.
    let mut created = BTreeMap::from([(anchor, (coin.value, false))]);
    let mut spent = BTreeSet::new();
    let mut history = Vec::new();
    ensure!(spends.len() <= wire::MAX_FRAME_SIZE, "history too large");
    for raw in spends.lines() {
        ensure!(history.len() < 2 * ladder.stages(), "too many spends");
        let spend: Transaction = deserialize(&hex::decode(raw)?)?;
        let kind = ladder.identify(&spend)?;
        ensure!(
            spent.insert(spend.input[0].previous_output),
            "duplicate or conflicting spend"
        );
        let txid = spend.compute_txid();
        if matches!(kind, hdk::ladder::Spend::Split { .. }) {
            for (i, out) in spend.output.iter().enumerate() {
                created.insert(OutPoint::new(txid, i as u32), (out.value, i == 0));
            }
        }
        history.push(json!({
            "spend":kind, "txid":txid.to_string(), "wtxid":spend.compute_wtxid().to_string(),
            "outputs":spend.output.iter().map(ExpectedOutput::from_txout).collect::<Vec<_>>()
        }));
    }
    for input in spent {
        created.remove(&input).context("missing parent split")?;
    }
    let mut remaining = 0;
    let mut uncollected = Vec::new();
    for (outpoint, (value, sold)) in created {
        if sold {
            uncollected.push(
                json!({"outpoint": outpoint.to_string(), "sats": value.to_sat().to_string()}),
            );
        } else {
            remaining = value.to_sat();
        }
    }
    let delivery = match &p.delivery {
        Delivery::Fixed { fee_sat, buyers } => {
            json!({"mode":"fixed","buyers":buyers,"feeSats":fee_sat.to_string(),
            "netSats":(p.lot_sat - p.split_fee_sat - fee_sat).to_string()})
        }
        Delivery::Registered { buyers } => json!({"mode":"registered","buyers":buyers}),
    };
    Ok(json!({
        "kind":"ladder","verdict":"match","id":hex::encode(p.id),"profile":p.profile,
        "oracle":p.oracle,"borrower":p.borrower,"lender":p.lender,
        "outpoint":anchor.to_string(),"funding":ExpectedOutput::from_txout(coin),
        "lotSats":p.lot_sat.to_string(),"splitFeeSats":p.split_fee_sat.to_string(),
        "repayFeeSats":p.repay_fee_sat.to_string(),"signaturesPerParty":p.signatures_per_party()?,
        "remainingSats":remaining.to_string(),"uncollected":uncollected,
        "delivery":delivery,"stages":stages,"history":history,"limits":LIMITS
    }))
}

/// Check both pinned agreements, each oracle announcement, the parent input,
/// and the exact distribution of the top-up for every inherited outcome.
#[wasm_bindgen]
pub fn review_disjoint(
    parent: &[u8],
    original: &[u8],
    successor: &[u8],
    updated: &[u8],
) -> Result<String, JsValue> {
    report(top_up(parent, original, successor, updated))
}

fn top_up(parent: &[u8], original: &[u8], successor: &[u8], updated: &[u8]) -> Result<Value> {
    let before: VerifyPolicy = reference(original)?;
    let after: VerifyPolicy = reference(updated)?;
    let checked = disjoint::restore(parent, &before, successor, &after)?;
    let mut rows = Vec::new();
    for (row, outputs) in &checked.offer().terms.outcomes {
        let (event, label) = checked.offer().event_outcome(row)?;
        rows.push(json!({"eventId":hex::encode(event),"row":row,"label":label,
            "outputs":outputs.iter().map(ExpectedOutput::from_txout).collect::<Vec<_>>() }));
    }
    Ok(json!({
        "verdict":"match","kind":"disjoint","profile":after.profile,
        "oracle":after.oracle_keys[0],"before":before,"after":after,
        "parentOutpoint":checked.funding().input[0].previous_output.to_string(),
        "outpoint":checked.outpoint().to_string(),"funding":ExpectedOutput::from_txout(checked.collateral()),
        "rows":rows,"limits":LIMITS
    }))
}
