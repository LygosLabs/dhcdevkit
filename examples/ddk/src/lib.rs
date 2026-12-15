//! Compile-time and runnable side-by-side comparison of two independent contract engines:
//! DDK 2.0.0-rc.11 (`ddk::contract`) and local HDK (`hdk::contract`).
//!
//! The top-level paired functions check type-level and call-shape alignment for each wallet
//! task across the two protocols without signing, broadcasting, or authorizing funding.
//! See [`parallel_loan`] for a complete synthetic offline loan executed through both engines.
#![forbid(unsafe_code)]

pub mod parallel_loan;

use ddk::contract as dlc;
use ddk_messages::{AcceptDlc, OfferDlc, SignDlc};
use hdk::bitcoin::{OutPoint, Psbt, ScriptBuf, Transaction};
use hdk::contract as dhc;
use hdk::contract::delivery::BackupAck;

/// Reconstruct the request and check a remote offerer's reply, including funding.
pub fn ddk_complete_sign(
    offer: &OfferDlc,
    accept: &AcceptDlc,
    signatures: dlc::external::ContractSignatures,
    signed_funding: &Psbt,
) -> Result<SignDlc, dlc::ContractError> {
    let request = dlc::external::sign_request(offer, accept)?;
    Ok(dlc::external::complete_sign(request, signatures, signed_funding)?.sign)
}

/// Reconstruct the pinned request and check a remote borrower's exit signatures only.
pub fn hdk_complete_sign(
    offer: &dhc::Offer,
    approved: [u8; 32],
    accept: &dhc::Accept,
    reply: dhc::Sign,
) -> Result<dhc::Sign, dhc::ContractError> {
    let request = dhc::external::sign_request(offer, approved, accept)?;
    dhc::external::complete_sign(request, reply)
}

/// DDK checks all signatures carried by the exchange. Return the unsigned funding template.
pub fn ddk_check(
    offer: &OfferDlc,
    accept: &AcceptDlc,
    sign: &SignDlc,
) -> Result<Transaction, dlc::ContractError> {
    Ok(dlc::verify_signed_contract(offer, accept, sign)?
        .into_transactions()
        .fund)
}

/// HDK checks the pinned exchange. Return the unsigned funding template.
pub fn hdk_check(
    archive: dhc::Archive,
    approved: [u8; 32],
) -> Result<Transaction, dhc::ContractError> {
    Ok(dhc::verify_signed_contract(archive, approved)?
        .funding()
        .clone())
}

/// DDK can prepare funding from just Offer and Accept.
pub fn ddk_psbt(offer: &OfferDlc, accept: &AcceptDlc) -> Result<Psbt, dlc::ContractError> {
    dlc::create_funding_psbt(offer, accept)
}

/// Use HDK's backup-gated external finalize request with a resolved funding plan.
pub fn hdk_psbt(
    verified: &dhc::VerifiedContract,
    a: &BackupAck,
    b: &BackupAck,
) -> Result<Psbt, dhc::ContractError> {
    Ok(dhc::external::finalize_request(verified, a, b)?.into_funding())
}

/// DDK completes funding with the accepting party's signed PSBT.
pub fn ddk_fund(
    offer: &OfferDlc,
    accept: &AcceptDlc,
    sign: &SignDlc,
    signed: &Psbt,
) -> Result<Transaction, dlc::ContractError> {
    dlc::finalize_sign(offer, accept, sign, signed)
}

/// HDK completes funding from its own PSBT and any verified predecessors.
pub fn hdk_fund(
    verified: &dhc::VerifiedContract,
    signed: &Psbt,
    previous: &[&dhc::VerifiedContract],
) -> Result<Transaction, dhc::ContractError> {
    verified.finalize_funding(signed, previous)
}

/// DDK external finalize path: verify the three messages, then verify and apply accept-side funding.
pub fn ddk_complete_finalize(
    offer: &OfferDlc,
    accept: &AcceptDlc,
    sign: &SignDlc,
    signed: &Psbt,
) -> Result<Transaction, dlc::ContractError> {
    let request = dlc::external::finalize_request(offer, accept, sign)?;
    dlc::external::complete_finalize(request, signed)
}

/// HDK external finalize path: require both backup acks, then verify and apply wallet/splice inputs.
pub fn hdk_complete_finalize(
    verified: &dhc::VerifiedContract,
    borrower_ack: &BackupAck,
    lender_ack: &BackupAck,
    signed: &Psbt,
    previous: &[&dhc::VerifiedContract],
) -> Result<Transaction, dhc::ContractError> {
    let request = dhc::external::finalize_request(verified, borrower_ack, lender_ack)?;
    dhc::external::complete_finalize(request, signed, previous)
}

/// Both trackers can supply one wallet's watch list. Their update and storage APIs differ.
pub fn both_watch(
    ddk: &dlc::tracker::ContractUtxoTracker,
    hdk: &dhc::tracker::ContractUtxoTracker,
) -> (Vec<OutPoint>, Vec<ScriptBuf>) {
    let (mut ops, mut scripts) = (ddk.sync_outpoints(), ddk.sync_spks());
    ops.extend(hdk.sync_outpoints());
    scripts.extend(hdk.sync_spks());
    (ops, scripts)
}
