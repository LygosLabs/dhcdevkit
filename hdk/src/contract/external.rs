//! Exit signing across a process boundary.
//!
//! Send the lender the [`Offer`] and the borrower the [`Offer`] and [`Accept`].
//! Each process supplies its own independently approved offer ID. Both signer
//! and coordinator call [`accept_request`] or [`sign_request`] locally, so no
//! transaction or signing digest needs to cross the boundary.
//!
//! Review [`Request::funding`] and [`Request::exits`] before signing. Return
//! the resulting [`Accept`] or [`Sign`] to the coordinator for [`complete_accept`]
//! or [`complete_sign`]. Keep the reply for retries. Signing consumes the
//! entire [`ExitSigner`], even on error. Once both replies are verified, use
//! [`super::verify_signed_contract`] to check the archive before authorizing funding.

pub use super::finalize::{FinalizeRequest, complete_finalize, finalize_request};
use super::{Accept, ContractError, Offer, Plan, Sign};
use crate::{oracle::Digest, signing::ExitSigner};
use anyhow::anyhow;
use bitcoin::Transaction;
use std::marker::PhantomData;

/// Condition for an exit in signature order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit<'a> {
    /// Outcome label from the approved payout menu.
    Outcome(&'a str),
    /// Height or timestamp lock with no oracle condition, distinct from any outcome label.
    Timeout,
}

/// Locally reconstructed signing plan. The reply type fixes the signing role.
///
/// Only [`accept_request`] and [`sign_request`] can construct a request. It
/// borrows the approved offer and has no wire representation.
pub struct Request<'a, Reply> {
    offer: &'a Offer,
    approved: Digest,
    pub(super) plan: Plan,
    reply: PhantomData<Reply>,
}

impl<Reply> Request<'_, Reply> {
    /// Unsigned transaction creating the collateral output. This batch only signs exits.
    pub fn funding(&self) -> &Transaction {
        &self.plan.funding
    }

    /// SHRINCS signing context and exact SIGHASH_ALL messages for a custom
    /// signer, in the same order as [Self::exits]. Rebuild this request on
    /// the signing device and review its transactions before authorizing
    /// a batch. One-time key allocation belongs to the device.
    pub fn signing_data(&self) -> (&'static [u8], &[Digest]) {
        (self.offer.terms.profile.context(), &self.plan.messages)
    }

    /// Unsigned exits in signature order, with any timeout last.
    pub fn exits(&self) -> impl Iterator<Item = (Exit<'_>, &Transaction)> {
        let terms = &self.offer.terms;
        terms
            .outcomes
            .keys()
            .map(|label| Exit::Outcome(label))
            .chain(self.offer.refund().map(|_| Exit::Timeout))
            .zip(&self.plan.exits)
    }
}

/// Lender request prepared from an independently approved offer.
pub type AcceptRequest<'a> = Request<'a, Accept>;

/// Borrower request prepared after checking the complete lender response.
pub type SignRequest<'a> = Request<'a, Sign>;

/// Check the offer against the lender's independently approved ID and rebuild all exits.
pub fn accept_request(offer: &Offer, approved: Digest) -> Result<AcceptRequest<'_>, ContractError> {
    Ok(Request {
        offer,
        approved,
        plan: Plan::new(offer, approved)?,
        reply: PhantomData,
    })
}

impl Request<'_, Accept> {
    /// Consume the lender's one-use signer to answer this request.
    pub fn sign(&self, lender: ExitSigner) -> Result<Accept, ContractError> {
        if lender.public_key() != self.offer.lender.exits {
            return Err(ContractError::Signing(anyhow!("wrong lender")));
        }
        Ok(Accept {
            offer_id: self.approved,
            lender: lender
                .sign(self.offer.terms.profile, &self.plan.messages)
                .map_err(ContractError::Signing)?,
        })
    }

    pub(super) fn verify(&self, reply: &Accept) -> Result<(), ContractError> {
        if reply.offer_id != self.approved {
            return Err(ContractError::InvalidAccept(anyhow!(
                "accept references another offer"
            )));
        }
        self.plan
            .check(
                &reply.lender,
                self.offer.lender.exits,
                self.offer.terms.profile,
            )
            .map_err(ContractError::InvalidAccept)
    }
}

/// Verify the reply ID and every lender signature against the coordinator's plan.
pub fn complete_accept(request: AcceptRequest<'_>, reply: Accept) -> Result<Accept, ContractError> {
    request.verify(&reply)?;
    Ok(reply)
}

/// Rebuild the independently approved offer and verify the entire acceptance
/// before making a borrower signing request available.
pub fn sign_request<'a>(
    offer: &'a Offer,
    approved: Digest,
    accept: &Accept,
) -> Result<SignRequest<'a>, ContractError> {
    let request = accept_request(offer, approved)?;
    request.verify(accept)?;
    Ok(Request {
        offer,
        approved,
        plan: request.plan,
        reply: PhantomData,
    })
}

impl Request<'_, Sign> {
    /// Consume the borrower's one-use signer to answer this request.
    pub fn sign(&self, borrower: ExitSigner) -> Result<Sign, ContractError> {
        if borrower.public_key() != self.offer.borrower.exits {
            return Err(ContractError::Signing(anyhow!("wrong borrower")));
        }
        Ok(Sign {
            offer_id: self.approved,
            borrower: borrower
                .sign(self.offer.terms.profile, &self.plan.messages)
                .map_err(ContractError::Signing)?,
        })
    }

    pub(super) fn verified_plan(self, reply: &Sign) -> Result<Plan, ContractError> {
        if reply.offer_id != self.approved {
            return Err(ContractError::InvalidSign(anyhow!(
                "sign references another offer"
            )));
        }
        self.plan
            .check(
                &reply.borrower,
                self.offer.borrower.exits,
                self.offer.terms.profile,
            )
            .map_err(ContractError::InvalidSign)?;
        Ok(self.plan)
    }
}

/// Verify the reply ID and every borrower signature against the coordinator's plan.
pub fn complete_sign(request: SignRequest<'_>, reply: Sign) -> Result<Sign, ContractError> {
    request.verified_plan(&reply)?;
    Ok(reply)
}
