//! Follow one segregated loan across competing preapproved successors.
//!
//! Applications often need two answers. Which event belongs to the coin on
//! the confirmed branch? Which contract would remain if the observed mempool
//! were mined as-is? Neither answer authorizes an oracle to publish an opening.
//! The application decides how to treat pending changes and reorgs.

use super::{
    VerifiedContract,
    tracker::{ContractId, ContractUtxoTracker},
};
use crate::oracle::Digest;
use anyhow::{Context, Result, ensure};
use bitcoin::Txid;
use serde::Serialize;
use std::{collections::BTreeMap, num::NonZeroU32};

/// Last known state along one branch of a loan's history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Position {
    /// The initial funding transaction has not been observed in this view.
    Unseen,
    /// The last observed contract output is still unspent in this view.
    Locked {
        /// Approved offer corresponding to the collateral.
        #[serde(with = "hex::serde")]
        contract_id: ContractId,
        /// Oracle event for this contract. A new loan uses a new event.
        #[serde(with = "hex::serde")]
        event_id: Digest,
        /// Amount still locked in the contract, excluding wallet change.
        collateral_sats: u64,
        /// Number of blocks confirming the funding transaction, zero if pending.
        confirmations: u32,
    },
    /// A spend ended the known path. This can also mean that the next
    /// archive is unknown. No payout or business outcome is inferred.
    Spent {
        /// Last known contract.
        #[serde(with = "hex::serde")]
        contract_id: ContractId,
        /// Observed spending transaction.
        txid: Txid,
        /// Number of blocks confirming the spend, zero if pending.
        confirmations: u32,
    },
}

impl Position {
    /// Return only the event ID if a live contract meets the caller's depth.
    /// This omits all outpoints, keys and amounts. It does not establish that
    /// the event happened, or undo an opening published before a reorg.
    pub fn event_at_depth(self, minimum: NonZeroU32) -> Option<Digest> {
        match self {
            Self::Locked {
                event_id,
                confirmations,
                ..
            } if confirmations >= minimum.get() => Some(event_id),
            _ => None,
        }
    }
}

/// Two projections taken from the same tracker snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LoanPosition {
    /// The confirmed chain only. A pending update leaves the old event here.
    pub confirmed: Position,
    /// The same chain plus all observed mempool replacements and descendants.
    pub projected: Position,
}

impl ContractUtxoTracker {
    /// Follow a registered loan through registered, verified successor archives.
    ///
    /// Supply the initial archive and all candidate successors in any order.
    /// Each successor must spend one tracked loan from this set. Other inputs
    /// must be wallet coins. Multi-loan merges belong in the general tracker.
    /// Register before scanning and provide the complete active chain and
    /// mempool view. The tracker cannot detect a withheld transaction or a
    /// loan input that was never registered.
    ///
    /// Every followed splice requires the actual previous parties' joint
    /// signatures on that exact transaction. Wallet signatures and chain
    /// validity still require a validating node. An unrecognized spend ends
    /// the path at [Position::Spent]. Use [Self::identify_spend] separately
    /// when you need to verify an outcome or timeout.
    pub fn loan_position(
        &self,
        initial: &VerifiedContract,
        successors: &[&VerifiedContract],
    ) -> Result<LoanPosition> {
        let mut by_txid = BTreeMap::new();
        for loan in std::iter::once(initial).chain(successors.iter().copied()) {
            let state = self.registered_loan(loan)?;
            ensure!(
                by_txid
                    .insert(loan.outpoint().txid, (loan, state))
                    .is_none(),
                "duplicate loan"
            );
        }
        for next in successors {
            let mut parents = next
                .funding()
                .input
                .iter()
                .map(|input| input.previous_output)
                .filter(|point| self.contains_outpoint(point));
            let parent = parents
                .next()
                .context("successor has no registered predecessor")?;
            ensure!(
                parents.next().is_none(),
                "multiple registered loans in one splice"
            );
            let (old, _) = by_txid
                .get(&parent.txid)
                .context("missing predecessor archive")?;
            ensure!(old.outpoint() == parent, "wrong predecessor outpoint");
            old.amendment_message(next)?;
        }

        let mut id = initial.outpoint().txid;
        let mut confirmed = None;
        let mut observed = 0;
        let projected = loop {
            let (loan, state) = by_txid.get(&id).context("unknown contract")?;
            let Some(funding) = state.funding else {
                ensure!(observed == 0, "observed splice lacks successor funding");
                break Position::Unseen;
            };
            observed += 1;
            ensure!(observed <= by_txid.len(), "cycle in loan history");
            if !funding.status.is_confirmed() {
                confirmed.get_or_insert(Position::Unseen);
            }
            let locked = Position::Locked {
                contract_id: loan.id(),
                event_id: loan.offer().terms.event_id,
                collateral_sats: loan.collateral().value.to_sat(),
                confirmations: state.funding_confirmations(),
            };
            let Some(spend) = state.spend else {
                break locked;
            };
            if !spend.status.is_confirmed() {
                confirmed.get_or_insert(locked);
            }
            let Some((next, _)) = by_txid.get(&spend.txid) else {
                break Position::Spent {
                    contract_id: loan.id(),
                    txid: spend.txid,
                    confirmations: state.spend_confirmations(),
                };
            };
            let tx = self
                .transaction(&spend.txid)
                .context("missing spending transaction")?;
            loan.identify_spend(tx, Some(next))?;
            id = spend.txid;
        };
        ensure!(
            observed
                == by_txid
                    .values()
                    .filter(|(_, s)| s.funding.is_some())
                    .count(),
            "funded successor disconnected from initial contract"
        );
        Ok(LoanPosition {
            confirmed: confirmed.unwrap_or(projected),
            projected,
        })
    }
}
