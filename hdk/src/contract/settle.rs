//! Assemble the pre-signed transaction from the approved leaf and its openings.
use super::{ContractError, VerifiedContract, events::named_openings, witness};
use crate::{numeric::Observation, oracle::Digest};
use anyhow::{Context, Result, ensure};
use bitcoin::Transaction;

impl VerifiedContract {
    pub(super) fn materialize(&self, i: usize, x: &[Vec<u8>]) -> Transaction {
        let mut tx = self.plan.exits[i].clone();
        tx.input[0].witness = witness(
            &self.plan.branches[i],
            &self.archive.accept.lender[i],
            &self.archive.sign.borrower[i],
            x,
        );
        tx
    }

    /// Assemble the signed outcome transaction after checking its oracle opening.
    pub fn settle(&self, label: &str, x: Digest) -> Result<Transaction, ContractError> {
        self.settle_quorum(label, &[(0, x)])
    }

    /// Build the exact timelocked transaction. The chain determines maturity.
    pub fn timeout(&self) -> Result<Transaction, ContractError> {
        let t = &self.archive.offer.terms;
        if self.offer().refund().is_none() {
            return Err(ContractError::TimeoutUnavailable);
        }
        Ok(self.materialize(t.outcomes.len(), &[]))
    }

    /// Supply each oracle's zero-based position and opening for the same label.
    /// Missing votes occupy empty witness slots and cannot satisfy a commitment.
    pub fn settle_quorum(
        &self,
        label: &str,
        votes: &[(usize, Digest)],
    ) -> Result<Transaction, ContractError> {
        let o = &self.archive.offer;
        let commitments = o
            .named_commitments(label)
            .map_err(ContractError::InvalidAttestation)?;
        let slots = named_openings(&commitments, o.threshold(), votes)
            .map_err(ContractError::InvalidAttestation)?;
        self.reveal(label, &slots)
            .map_err(ContractError::InvalidAttestation)
    }
    /// Verify complete measurements. Only the common payout prefix is published.
    pub fn settle_numeric(
        &self,
        votes: &[(usize, Observation)],
    ) -> Result<Transaction, ContractError> {
        self.numeric_exit(votes)
            .map_err(ContractError::InvalidAttestation)
    }

    fn numeric_exit(&self, votes: &[(usize, Observation)]) -> Result<Transaction> {
        let o = &self.archive.offer;
        let bits = o.bits().context("expected an enumerated outcome")?;
        ensure!(votes.len() >= o.threshold(), "insufficient observations");
        let mut selected = None;
        let mut slots = vec![None; o.oracles().count()];
        for (i, v) in votes {
            let (_, a) = o.oracles().nth(*i).context("unknown oracle")?;
            let binary = v.verify(bits, a)?;
            let label = o.prefix_for(&binary)?;
            ensure!(
                selected.get_or_insert(label) == &label && slots[*i].is_none(),
                "conflicting prefix or duplicate oracle"
            );
            slots[*i] = Some(&v.openings[..label.len()]);
        }
        let label = selected.context("missing observations")?;
        let mut openings = Vec::new();
        for slot in slots {
            match slot {
                Some(values) => openings.extend(values.iter().map(|x| x.to_vec())),
                None => openings.resize(openings.len() + label.len(), Vec::new()),
            }
        }
        self.reveal(label, &openings)
    }
    fn reveal(&self, label: &str, openings: &[Vec<u8>]) -> Result<Transaction> {
        let i = self
            .archive
            .offer
            .terms
            .outcomes
            .keys()
            .position(|name| name == label)
            .context("unknown outcome")?;
        Ok(self.materialize(i, openings))
    }
}
