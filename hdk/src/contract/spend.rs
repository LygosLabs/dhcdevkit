//! Interpret the actual spending witness using a recovered archive.
//!
//! Different oracle outcomes may pay identical outputs and have the same txid.
//! Only the confirmed witness distinguishes those paths. An observed mempool
//! result is provisional and must be revisited after a replacement or rollback.
//! Use [ContractUtxoTracker::observed_spend] to retain the chain evidence
//! even when [VerifiedContract::identify_spend] cannot recognize a strict HDK spend.
use super::{
    VerifiedContract,
    tracker::{ContractUtxoTracker, SpendInfo},
};
use crate::oracle::{Digest, commitment};
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{Transaction, Wtxid};
use serde::Serialize;

/// An observed spend recognized against the verified HDK archive(s).
/// Other transaction inputs, inclusion, maturity and finality require a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Spend {
    /// A signed exit for an enumerated event.
    Outcome {
        /// Exact agreed outcome, even when multiple outcomes pay the same script.
        label: String,
        /// Zero-based announcement indices whose openings are present.
        oracles: Vec<usize>,
    },
    /// A numeric observation reveals an interval, possibly a single value.
    Numeric {
        /// Bits disclosed by each matching oracle.
        prefix: String,
        /// Smallest consistent measurement, inclusive.
        first: u64,
        /// Largest consistent measurement, inclusive.
        last: u64,
        /// Zero-based announcement indices whose complete prefixes are present.
        oracles: Vec<usize>,
    },
    /// A pre-signed height-locked transaction with no oracle condition.
    Timeout {
        /// Agreed absolute lock time. Check chain maturity separately.
        height: u32,
    },
    /// A timestamp-locked refund with no oracle condition.
    TimedRefund {
        /// Absolute timestamp. Check chain median time past separately.
        timestamp: u32,
    },
    /// Both joint keys approved the supplied successor funding transaction.
    Splice {
        /// Verified successor offer ID.
        successor: Digest,
        /// Position of this contract's coin in the spending transaction.
        input: usize,
    },
}

/// How closely an observed witness matches the supplied verified archives.
/// This is a diagnostic for monitors. It never authorizes settlement or a
/// business decision and does not establish chain validity or finality.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SpendClassification {
    /// The same result as [VerifiedContract::identify_spend].
    Canonical {
        /// Strictly recognized spend of this loan.
        spend: Spend,
    },
    /// An otherwise exact numeric exit has extra, individually matching
    /// openings in incomplete rows. Only complete rows count toward quorum.
    Noncanonical {
        /// Numeric prefix, interval and complete voters from this witness.
        spend: Spend,
        /// Zero-based indices of oracles with some but not all required digits.
        partial_oracles: Vec<usize>,
    },
    /// The supplied archives do not explain the exact witnessed transaction.
    /// This also covers joint closes and splices without a known successor.
    Unclassified {
        /// Diagnostic for humans. Use the variant for programmatic decisions.
        reason: String,
    },
}

impl SpendClassification {
    /// A strict result only. Both other variants need separate review.
    pub fn canonical(&self) -> Option<&Spend> {
        match self {
            Self::Canonical { spend } => Some(spend),
            Self::Noncanonical { .. } | Self::Unclassified { .. } => None,
        }
    }
}

/// A spend in the tracker's current chain or mempool view. Serialization
/// omits the transaction and its raw oracle openings. The tracker snapshot
/// retains the exact witnessed transaction for recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObservedSpend<'a> {
    /// Transaction ID, index of the contract input and confirmation state.
    pub info: SpendInfo,
    /// Witness transaction ID. May change while the transaction ID stays fixed.
    pub wtxid: Wtxid,
    /// Exact transaction supplied by the chain source, with no normalization.
    #[serde(skip)]
    pub transaction: &'a Transaction,
    /// Interpretation against the archives supplied for this query.
    pub classification: SpendClassification,
}

impl VerifiedContract {
    /// Check a spending transaction against this contract. Pass a verified
    /// successor for a cooperative splice, rollover or fixed reserve top-up.
    /// If an exit wins a race against that successor it is still recognized.
    /// A missing or unknown successor and a mismatched witness are errors.
    ///
    /// For a splice, this verifies only this loan's input, including both
    /// approvals of the exact successor. Other inputs need their own checks.
    pub fn identify_spend(
        &self,
        tx: &Transaction,
        successor: Option<&VerifiedContract>,
    ) -> Result<Spend> {
        self.read_spend(tx, successor, |_| bail!("partial oracle vote"))
    }

    fn read_spend(
        &self,
        tx: &Transaction,
        successor: Option<&VerifiedContract>,
        mut partial_vote: impl FnMut(usize) -> Result<()>,
    ) -> Result<Spend> {
        if let Some(next) = successor
            && tx.compute_txid() == next.outpoint().txid
        {
            let (index, msg) = self.amendment_message(next)?;
            let w = &tx
                .input
                .get(index)
                .context("missing predecessor input")?
                .witness;
            self.check_joint_witness(&msg, w)?;
            return Ok(Spend::Splice {
                successor: next.id(),
                input: index,
            });
        }
        ensure!(
            tx.input.len() == 1 && tx.input[0].previous_output == self.outpoint(),
            "expected an exit or a known successor"
        );
        let w = &tx.input[0].witness;
        ensure!(w.len() >= 4, "incomplete spending witness");
        let index = self
            .plan
            .branches
            .iter()
            .take(self.plan.exits.len())
            .position(|branch| {
                &w[w.len() - 2] == branch.script.as_bytes()
                    && &w[w.len() - 1] == branch.control.as_slice()
            })
            .context("unknown exit proof or missing successor")?;
        let offer = &self.archive.offer;
        if index == offer.terms.outcomes.len() {
            ensure!(
                &self.timeout()? == tx,
                "unexpected timeout witness or transaction"
            );
            return Ok(match tx.lock_time {
                bitcoin::absolute::LockTime::Blocks(h) => Spend::Timeout {
                    height: h.to_consensus_u32(),
                },
                bitcoin::absolute::LockTime::Seconds(t) => Spend::TimedRefund {
                    timestamp: t.to_consensus_u32(),
                },
            });
        }
        let label = offer
            .terms
            .outcomes
            .keys()
            .nth(index)
            .context("unknown outcome")?;
        let names = offer.opening_names(label);
        ensure!(
            w.len() == 4 + offer.oracles().count() * names.len(),
            "wrong opening count"
        );
        let mut votes = Vec::new();
        let mut openings = Vec::with_capacity(w.len() - 4);
        for (i, (_, announcement)) in offer.oracles().enumerate() {
            let mut present = 0;
            for name in &names {
                let raw = &w[w.len() - 3 - openings.len()];
                if !raw.is_empty() {
                    let x: Digest = raw.try_into().context("wrong opening length")?;
                    ensure!(
                        offer.opening_hash(announcement, name) == Some(commitment(&x)),
                        "incorrect oracle opening"
                    );
                    present += 1;
                }
                openings.push(raw.to_vec());
            }
            if present == names.len() && present > 0 {
                votes.push(i);
            } else if present > 0 {
                partial_vote(i)?;
            }
        }
        ensure!(
            votes.len() >= offer.threshold(),
            "insufficient matching votes"
        );
        // Reusing the signed transaction builder checks the exact input,
        // outputs, locktime, both archived signatures, script and proof.
        ensure!(
            &self.materialize(index, &openings) == tx,
            "unexpected exit transaction or witness"
        );
        if let Some(bits) = offer.bits() {
            let shift = usize::from(bits) - label.len();
            let first = u64::from_str_radix(label, 2)? << shift;
            return Ok(Spend::Numeric {
                prefix: label.clone(),
                first,
                last: first + ((1_u64 << shift) - 1),
                oracles: votes,
            });
        }
        Ok(Spend::Outcome {
            label: label.clone(),
            oracles: votes,
        })
    }
}

impl ContractUtxoTracker {
    pub(super) fn registered_loan(
        &self,
        loan: &VerifiedContract,
    ) -> Result<super::tracker::ContractUtxo> {
        let state = self.utxo(&loan.id()).context("contract not registered")?;
        ensure!(
            state.outpoint == loan.outpoint() && state.txout == loan.funding().output[0],
            "registered collateral mismatch"
        );
        Ok(state)
    }

    /// Classify the tracker's current confirmed or unconfirmed spender.
    /// Returns None when registered but unspent or unseen. No interpretation
    /// is cached, so the result follows block disconnects and replacements.
    pub fn identify_spend(
        &self,
        loan: &VerifiedContract,
        successor: Option<&VerifiedContract>,
    ) -> Result<Option<Spend>> {
        self.tracked_spend(loan)?
            .map(|(_, tx)| loan.identify_spend(tx, successor))
            .transpose()
    }

    fn tracked_spend(&self, loan: &VerifiedContract) -> Result<Option<(SpendInfo, &Transaction)>> {
        let Some(info) = self.registered_loan(loan)?.spend else {
            return Ok(None);
        };
        let tx = self
            .transaction(&info.txid)
            .context("missing spending transaction")?;
        ensure!(
            tx.input
                .get(info.input_index as usize)
                .map(|i| i.previous_output)
                == Some(loan.outpoint()),
            "tracked input does not spend the registered collateral"
        );
        Ok(Some((info, tx)))
    }

    /// Return the current spender, including witnesses outside HDK's strict
    /// format. Only an unseen or unspent loan returns `None`. An unregistered
    /// loan, inconsistent collateral or missing tracker data is still an error.
    ///
    /// Pass the verified successor to recognize a splice. This always reads
    /// the actual witness and recomputes the interpretation, so callers can
    /// supply a recovered successor later or revisit a transaction after a
    /// reorg. Trust a validating chain source for inclusion and script validity.
    /// Use [Self::identify_spend] when a strict match is required.
    pub fn observed_spend(
        &self,
        loan: &VerifiedContract,
        successor: Option<&VerifiedContract>,
    ) -> Result<Option<ObservedSpend<'_>>> {
        let Some((info, transaction)) = self.tracked_spend(loan)? else {
            return Ok(None);
        };
        let mut partial_oracles = Vec::new();
        let classification = match loan.read_spend(transaction, successor, |i| {
            partial_oracles.push(i);
            Ok(())
        }) {
            Ok(spend) if partial_oracles.is_empty() => SpendClassification::Canonical { spend },
            Ok(spend) => SpendClassification::Noncanonical {
                spend,
                partial_oracles,
            },
            Err(error) => SpendClassification::Unclassified {
                reason: error.to_string(),
            },
        };
        Ok(Some(ObservedSpend {
            info,
            wtxid: transaction.compute_wtxid(),
            transaction,
            classification,
        }))
    }
}
