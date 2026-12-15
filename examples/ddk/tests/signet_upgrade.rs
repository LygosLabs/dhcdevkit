//! Replay a public, synthetic SHRINCSnet upgrade without either party’s keys.
//! The recorded signet genesis hash cannot identify a custom signet challenge.
#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use ddk::contract as dlc;
use ddk_messages::{
    AcceptDlc, OfferDlc, SignDlc,
    contract_msgs::{ContractDescriptor, ContractInfo},
};
use hdk::{
    bitcoin::{Network, OutPoint, Transaction, consensus::encode::deserialize_hex},
    contract::{
        VerifiedContract,
        events::Receipt,
        review::{ReviewVerdict, VerifyPolicy},
    },
};
use std::{fs, path::Path};

#[test]
fn replay_signet_upgrade() -> Result<()> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/signet-upgrade");
    let read = |name: &str| fs::read(dir.join(name));
    let tx = |name: &str| -> Result<Transaction> {
        Ok(deserialize_hex(fs::read_to_string(dir.join(name))?.trim())?)
    };
    let funding = tx("dlc.hex")?;
    let upgrade = tx("upgrade.hex")?;
    let repayment = tx("repayment.hex")?;

    // This single-funded DLC carries the entire wallet witness in SignDlc.
    let (offer, accept, sign): (OfferDlc, AcceptDlc, SignDlc) =
        serde_json::from_slice(&read("dlc-messages.json")?)?;
    assert_eq!(
        offer.chain_hash,
        dlc::chain_hash_from_network(Network::Signet)
    );
    let old = dlc::verify_signed_contract(&offer, &accept, &sign)?;
    // Keep this historical replay separate from the regtest-only import path.
    assert!(
        hdk_ddk::verify_predecessor(&offer, &accept, &sign, old.contract_id(), &funding).is_err()
    );
    let request = dlc::external::finalize_request(&offer, &accept, &sign)?;
    let psbt = request.funding().psbt.clone();
    assert_eq!(dlc::external::complete_finalize(request, &psbt)?, funding);
    let txs = old.transactions();
    let prevout = OutPoint::new(
        funding.compute_txid(),
        txs.get_fund_output_index().try_into()?,
    );
    assert_eq!(prevout.vout, 1);
    assert_eq!(upgrade.input.len(), 1);
    assert_eq!(upgrade.input[0].previous_output, prevout);
    assert_eq!(upgrade.output.len(), 1);

    // Review both signed backups, then verify the two DLC signatures on the move.
    let policy: VerifyPolicy = serde_json::from_slice(&read("policy.json")?)?;
    let archive = read("archive.hdk")?;
    let review =
        policy.review_with_backups(&[&archive, &read("borrower.ack")?, &read("lender.ack")?])?;
    assert_eq!(review.verdict, ReviewVerdict::Match);
    let pin = policy.offer_id.context("missing approved DHC ID")?;
    let ready = VerifiedContract::restore_pinned(
        &archive,
        hex::FromHex::from_hex(pin)?,
        OutPoint::new(upgrade.compute_txid(), 0),
        &upgrade.output[0],
    )?;
    ready.verify_signed_funding(&upgrade, &[])?;
    let new = ready.offer();
    let source = new.dlc.as_ref().context("missing DLC predecessor")?;
    assert_eq!(source.contract_id, old.contract_id());
    assert_eq!(source.witness_script(), txs.funding_witness_script);
    assert_eq!(
        &ready.funding_plan().context("missing funding plan")?.inputs[0].output,
        txs.get_fund_output()
    );

    // Use the original descriptor order, which differs from DHC label order.
    let ContractInfo::SingleContractInfo(info) = &offer.contract_info else {
        anyhow::bail!("expected one DLC event")
    };
    let ContractDescriptor::EnumeratedContractDescriptor(menu) =
        &info.contract_info.contract_descriptor
    else {
        anyhow::bail!("expected named outcomes")
    };
    assert_eq!(menu.payouts.len(), txs.cets.len());
    assert_eq!(new.terms.outcomes.len(), txs.cets.len());
    for (item, cet) in menu.payouts.iter().zip(&txs.cets) {
        assert_eq!(new.terms.outcomes[&item.outcome], cet.output);
        assert_eq!(new.outcome_lock_time(), cet.lock_time);
    }
    let refund = Receipt::Timeout.settle(&ready)?;
    assert_eq!(refund.output, txs.refund.output);
    assert_eq!(refund.lock_time, txs.refund.lock_time);

    let receipt: Receipt = serde_json::from_slice(&read("receipt.json")?)?;
    assert!(matches!(&receipt, Receipt::Event { label, .. } if label == "repaid"));
    assert_eq!(receipt.settle(&ready)?, repayment);
    assert_eq!(ready.claim("repaid")?.settle(&receipt)?, repayment);
    for (step, tx) in [
        ("DLC", funding),
        ("Upgrade", upgrade),
        ("Repayment", repayment),
    ] {
        println!("{step}  {}  {} vB", tx.compute_txid(), tx.vsize());
    }
    Ok(())
}
