//! Unix-time protection for an outcome menu and a later oracle-free refund.
//! Locktimes are enforced by the Bitcoin transaction and each corresponding
//! script. The caller checks the active chain's median time past.
use super::{ContractError, Offer, validate_payouts};
use anyhow::{Result, ensure};
use bitcoin::{TxOut, absolute::LockTime};
use serde::{Deserialize, Serialize};

/// Alternative to the optional height-only timeout in [super::Terms].
/// Both times use consensus seconds. Zero is allowed only for immediate outcomes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timestamps {
    /// Common nLockTime for every oracle exit.
    pub outcome_time: u32,
    /// Strictly later nLockTime for the oracle-free exit.
    pub refund_time: u32,
    /// Ordered refund outputs, including any agreed split.
    pub refund_outputs: Vec<TxOut>,
}

impl Timestamps {
    pub(super) fn validate(&self) -> Result<()> {
        if self.outcome_time != 0 {
            LockTime::from_time(self.outcome_time)?;
        }
        LockTime::from_time(self.refund_time)?;
        ensure!(
            self.refund_time > self.outcome_time,
            "refund must follow the outcome locktime"
        );
        Ok(())
    }
}

impl Offer {
    /// Attach the timestamp schedule before either party approves the offer ID.
    pub fn with_timestamps(mut self, timestamps: Timestamps) -> Result<Self, ContractError> {
        self.timestamps = Some(timestamps);
        self.validate()?;
        Ok(self)
    }

    pub(super) fn validate_schedule(&self) -> Result<()> {
        if let Some(t) = &self.timestamps {
            ensure!(
                self.terms.timeout.is_none(),
                "choose either a height timeout or timestamps"
            );
            t.validate()?;
            validate_payouts(
                &t.refund_outputs,
                self.terms.locked_sats,
                self.terms.exit_fee_sats,
            )?;
        }
        Ok(())
    }

    /// Number of exit signatures needed per party including either kind of timeout.
    pub fn exit_count(&self) -> usize {
        self.terms.exit_count() + usize::from(self.timestamps.is_some())
    }

    /// Absolute nLockTime shared by the outcome transactions.
    pub fn outcome_lock_time(&self) -> LockTime {
        LockTime::from_consensus(self.timestamps.as_ref().map_or(0, |t| t.outcome_time))
    }

    /// The single oracle-independent exit, if present, in the agreed locktime unit.
    pub fn refund(&self) -> Option<(LockTime, &[TxOut])> {
        if let Some(t) = &self.timestamps {
            return Some((LockTime::from_consensus(t.refund_time), &t.refund_outputs));
        }
        self.terms
            .timeout
            .as_ref()
            .map(|t| (LockTime::from_consensus(t.height), t.outputs.as_slice()))
    }
}
