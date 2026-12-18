//! Agreement terms, unsigned proposal parameters and the three wire messages.
use super::{events, funding};
use crate::{
    oracle::{Announcement, Digest},
    p2mr::Profile,
    signing::{ExitSigner, Key, Signature, StatelessKey},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Amount, OutPoint, TxOut, absolute};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Explicit optional height and fully specified outputs, with no oracle condition.
/// A timeout changes the parties' economic rights. Never infer it from maturity.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Timeout {
    /// Absolute block height encoded in the timeout transaction's lock time.
    pub height: u32,
    /// Ordered payouts once the timeout is available.
    pub outputs: Vec<TxOut>,
}

/// One independently confirmed native witness coin for a funding plan or fixed top-up.
/// Both parties must verify this output against the chain during setup.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Reserve {
    /// Agreed Bitcoin input. In the compact top-up format this is input 1.
    pub outpoint: OutPoint,
    /// Expected value and locking script of that coin.
    pub output: TxOut,
}

/// Funding, oracle and payout terms agreed by both parties.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Terms {
    /// Experimental script and signature rules for this loan.
    pub profile: Profile,
    /// Unique event covered by the oracle announcement.
    pub event_id: Digest,
    /// Independently authenticated announcement verification key.
    pub oracle: Key,
    /// One confirmed native witness coin. The wallet must check its value and fee.
    pub source: OutPoint,
    /// Additional coin committed to a specific top-up, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserve: Option<Reserve>,
    /// Collateral value of funding output zero, in satoshis.
    pub locked_sats: u64,
    /// Fee in satoshis paid by each outcome or timeout transaction.
    pub exit_fee_sats: u64,
    /// Order of outputs is significant. Labels are ordered lexicographically.
    pub outcomes: BTreeMap<String, Vec<TxOut>>,
    /// Optional exit that needs no oracle opening.
    pub timeout: Option<Timeout>,
}

pub(super) fn validate_payouts(outputs: &[TxOut], locked_sats: u64, fee_sats: u64) -> Result<()> {
    ensure!(!outputs.is_empty(), "missing outputs");
    let mut total = fee_sats;
    for out in outputs {
        ensure!(
            out.value != Amount::ZERO && !out.script_pubkey.is_empty(),
            "empty payout"
        );
        total = total
            .checked_add(out.value.to_sat())
            .context("output overflow")?;
    }
    ensure!(
        total == locked_sats,
        "payouts and fee must equal collateral"
    );
    Ok(())
}

impl Terms {
    /// Number of exits in these base terms. Use [Offer::exit_count] once a schedule is attached.
    pub fn exit_count(&self) -> usize {
        self.outcomes.len() + usize::from(self.timeout.is_some())
    }
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(!self.source.is_null(), "missing funding input");
        if let Some(extra) = &self.reserve {
            ensure!(
                extra.outpoint != self.source && !extra.outpoint.is_null(),
                "invalid reserve outpoint"
            );
            ensure!(
                extra.output.script_pubkey.is_witness_program()
                    && extra.output.value > Amount::ZERO
                    && extra.output.value <= Amount::MAX_MONEY,
                "invalid reserve output"
            );
        }
        ensure!(
            self.locked_sats <= Amount::MAX_MONEY.to_sat() && self.exit_fee_sats < self.locked_sats,
            "invalid collateral or fee"
        );
        ensure!(
            self.outcomes.len() >= 2 && self.outcomes.keys().all(|s| !s.is_empty()),
            "need a labeled outcome menu"
        );
        for outputs in self
            .outcomes
            .values()
            .chain(self.timeout.iter().map(|t| &t.outputs))
        {
            validate_payouts(outputs, self.locked_sats, self.exit_fee_sats)?;
        }
        if let Some(t) = &self.timeout {
            ensure!(t.height > 0, "invalid timeout");
            absolute::LockTime::from_height(t.height)?;
        }
        Ok(())
    }
}

/// One participant's two public keys for this loan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartyKeys {
    /// Fresh key dedicated to signing the agreed exit batch.
    pub exits: Key,
    /// Separate joint key for replacements. Stateless signatures are the default.
    pub joint: Key,
}
impl PartyKeys {
    /// Extract the public keys without consuming either signer.
    pub fn new(exits: &ExitSigner, joint: &StatelessKey) -> Self {
        Self {
            exits: exits.public_key(),
            joint: joint.public_key(),
        }
    }
}

/// Inputs to [super::create_offer]. Exchange both sets of public keys first.
/// Attach a full [funding::Funding] plan with [Offer::with_funding] before approval.
#[derive(Clone, Debug)]
pub struct CreateOfferParams {
    /// Independently agreed terms and ordered payouts.
    pub terms: Terms,
    /// Exit and joint keys of the offering borrower.
    pub borrower: PartyKeys,
    /// Exit and joint keys of the accepting lender.
    pub lender: PartyKeys,
    /// Signed commitments from the primary oracle named by the terms.
    pub announcement: Announcement,
    /// Quorum or numeric policy. Use `None` for a single named-outcome oracle.
    pub policy: Option<events::Policy>,
}

/// Draft wire format. Peers exchange public keys before building this message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    /// Event carried from the approved parent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<super::disjoint::Parent>,
    /// Complete proposed loan terms.
    pub terms: Terms,
    /// Borrower's exit and replacement keys.
    pub borrower: PartyKeys,
    /// Lender's exit and replacement keys.
    pub lender: PartyKeys,
    /// Signed oracle commitments for the exact outcome menu.
    pub announcement: Announcement,
    /// Optional quorum and numeric measurement parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<events::Policy>,
    /// Full funding plan for wallet and cooperative splice PSBTs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funding: Option<funding::Funding>,
    /// Optional Unix locktimes and refund. Mutually exclusive with the height timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamps: Option<super::Timestamps>,
    /// Identity and public funding keys of the DLC spent at input zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dlc: Option<super::upgrade::DlcSource>,
}

/// Lender's reply to an offer. Verify it before signing as the borrower.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Accept {
    /// Identifier of the approved offer.
    pub offer_id: Digest,
    /// Lender signatures in label order followed by the optional timeout.
    pub lender: Vec<Signature>,
}

/// Borrower's reply after verifying the lender's entire batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sign {
    /// Identifier of the approved offer.
    pub offer_id: Digest,
    /// Borrower signatures in label order followed by the optional timeout.
    pub borrower: Vec<Signature>,
}

/// Public setup messages for recovery. Verify with [`super::verify_signed_contract`] or [`super::VerifiedContract::restore`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Archive {
    /// Proposal that determines the funding transaction and all exits.
    pub offer: Offer,
    /// Lender's signed exit batch.
    pub accept: Accept,
    /// Borrower's signed exit batch.
    pub sign: Sign,
}
