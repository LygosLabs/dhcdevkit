//! Import a signed, enumerated DDK contract into the native HDK upgrade path.
//! The caller independently authenticates the DLC ID and the observed, unspent
//! regtest funding coin. No DLC outcome attestation or oracle access is needed.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use anyhow::{Context, Result, bail, ensure};
use ddk::contract::{chain_hash_from_network, verify_signed_contract};
use ddk_messages::{
    AcceptDlc, OfferDlc, SignDlc,
    contract_msgs::{ContractDescriptor, ContractInfo},
};
use hdk::{
    bitcoin::{Network, OutPoint, Transaction},
    contract::{Reserve, upgrade::DlcPredecessor},
};
use std::collections::BTreeMap;

/// Verify the original messages, pinned contract ID, funding transaction and
/// the exact unambiguous mapping from named outcomes to CETs. The supplied
/// transaction must come from a trusted node. Transaction equality alone
/// cannot establish confirmation, unspent status or chain finality.
pub fn verify_predecessor(
    offer: &OfferDlc,
    accept: &AcceptDlc,
    sign: &SignDlc,
    approved_id: [u8; 32],
    observed: &Transaction,
) -> Result<DlcPredecessor> {
    ensure!(
        offer.chain_hash == chain_hash_from_network(Network::Regtest),
        "only experimental regtest is supported"
    );
    let ContractInfo::SingleContractInfo(info) = &offer.contract_info else {
        bail!("expected one enumerated DLC")
    };
    let ContractDescriptor::EnumeratedContractDescriptor(desc) =
        &info.contract_info.contract_descriptor
    else {
        bail!("numeric DLCs require an explicit payout mapping")
    };
    let old = verify_signed_contract(offer, accept, sign)?;
    ensure!(old.contract_id() == approved_id, "wrong approved DLC ID");
    let txs = old.transactions();
    let txid = observed.compute_txid();
    ensure!(
        txs.fund.compute_txid() == txid,
        "different DLC funding transaction"
    );
    let spk = txs.funding_script_pubkey();
    let mut outputs = observed
        .output
        .iter()
        .enumerate()
        .filter(|(_, out)| out.script_pubkey == spk);
    let (index, output) = outputs.next().context("missing DLC collateral")?;
    ensure!(outputs.next().is_none(), "ambiguous DLC collateral");
    ensure!(
        desc.payouts.len() == txs.cets.len(),
        "ambiguous DLC settlement mapping"
    );
    let cets: BTreeMap<_, _> = desc
        .payouts
        .iter()
        .zip(&txs.cets)
        .map(|(p, tx)| (p.outcome.clone(), tx.clone()))
        .collect();
    ensure!(cets.len() == desc.payouts.len(), "duplicate outcome label");
    DlcPredecessor::from_verified_transactions(
        approved_id,
        [offer.funding_pubkey, accept.funding_pubkey],
        Reserve {
            outpoint: OutPoint::new(txid, index.try_into()?),
            output: output.clone(),
        },
        cets,
        &txs.refund,
    )
}
