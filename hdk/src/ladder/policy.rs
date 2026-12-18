use super::*;
use crate::contract::fees;
use std::collections::{BTreeMap, BTreeSet};

/// A closed, ordered roster. A buyer may win repeatedly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Delivery {
    /// Both parties pre-sign every exact recipient payment.
    Fixed {
        /// Fee taken from the sold output, after the split fee.
        fee_sat: u64,
        /// Public winner labels and immutable payout scripts.
        buyers: BTreeMap<String, ScriptBuf>,
    },
    /// Each buyer signs its own transaction after winning.
    Registered {
        /// Public winner labels and independent buyer verification keys.
        buyers: BTreeMap<String, Key>,
    },
}

impl Delivery {
    pub(super) fn labels(&self) -> Vec<&String> {
        match self {
            Self::Fixed { buyers, .. } => buyers.keys().collect(),
            Self::Registered { buyers } => buyers.keys().collect(),
        }
    }

    /// Size each fresh signer before exchanging public keys.
    pub fn signatures_per_party(&self, stages: usize) -> Result<usize> {
        ensure!((1..=64).contains(&stages), "expected 1 to 64 lots");
        let buyers = match self {
            Self::Fixed { buyers, .. } => buyers.len(),
            Self::Registered { buyers } => buyers.len(),
        };
        ensure!((2..=128).contains(&buyers), "expected 2 to 128 buyers");
        let count = stages * self.batch_width();
        ensure!(count <= 1024, "too many approvals");
        Ok(count)
    }

    pub(super) fn batch_width(&self) -> usize {
        2 + match self {
            Self::Fixed { buyers, .. } => buyers.len(),
            Self::Registered { .. } => 0,
        }
    }
}

/// Independently agreed terms. Use fresh party keys and a fresh ID for each ladder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Experimental SHRINCSnet script rules.
    pub profile: Profile,
    /// Unique ladder identifier.
    pub id: Digest,
    /// Trusted announcement verification key.
    pub oracle: Key,
    /// Borrower's fresh exit verification key.
    pub borrower: Key,
    /// Lender's fresh exit verification key.
    pub lender: Key,
    /// Initial funding output amount.
    pub collateral_sat: u64,
    /// Gross decrement, including both sale fees.
    pub lot_sat: u64,
    /// Fee deducted from the gross lot in every split.
    pub split_fee_sat: u64,
    /// Fixed fee for returning the remaining collateral.
    pub repay_fee_sat: u64,
    /// Destination for all repayment paths.
    pub repay_script: ScriptBuf,
    /// Agreed winner authorization and payout rules.
    pub delivery: Delivery,
}

pub(super) fn check_payout(script: &ScriptBuf, sats: u64) -> Result<()> {
    ensure!(
        crate::p2mr::is_p2mr(script) || script.is_p2wpkh() || script.is_p2tr() || script.is_p2wsh(),
        "unsupported payout script"
    );
    ensure!(
        sats >= fees::dust_threshold_sats(script, fees::DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB)?,
        "dust payout"
    );
    Ok(())
}

impl Policy {
    /// Validate the policy and return the number of gross lots.
    pub fn stages(&self) -> Result<usize> {
        ensure!(self.id != [0; 32], "missing ladder id");
        ensure!(
            self.collateral_sat <= Amount::MAX_MONEY.to_sat()
                && self.lot_sat > 0
                && self.collateral_sat.is_multiple_of(self.lot_sat),
            "expected whole lots within the money range"
        );
        let count = self.collateral_sat / self.lot_sat;
        let count = usize::try_from(count)?;
        self.delivery.signatures_per_party(count)?;
        for label in self.delivery.labels() {
            ensure!(
                (1..=64).contains(&label.len())
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)),
                "invalid buyer label"
            );
        }
        let mut keys = BTreeSet::new();
        let mut check_key = |key: Key| {
            ensure!(
                key.0 != [0; 48] && keys.insert(key.0),
                "empty or duplicate key"
            );
            Ok::<_, anyhow::Error>(())
        };
        for key in [self.borrower, self.lender, self.oracle] {
            check_key(key)?;
        }
        ensure!(
            self.split_fee_sat > 0 && self.repay_fee_sat > 0,
            "missing fee"
        );
        check_payout(
            &self.repay_script,
            self.lot_sat
                .checked_sub(self.repay_fee_sat)
                .context("repayment fee exceeds lot")?,
        )?;
        let sold = self
            .lot_sat
            .checked_sub(self.split_fee_sat)
            .context("split fee exceeds lot")?;
        ensure!(sold >= 330, "dust P2MR lot");
        match &self.delivery {
            Delivery::Fixed { fee_sat, buyers } => {
                ensure!(*fee_sat > 0, "missing delivery fee");
                let net = sold
                    .checked_sub(*fee_sat)
                    .context("delivery fee exceeds sold output")?;
                let mut destinations = BTreeSet::from([&self.repay_script]);
                for script in buyers.values() {
                    check_payout(script, net)?;
                    ensure!(destinations.insert(script), "duplicate payout script");
                }
            }
            Delivery::Registered { buyers } => {
                for key in buyers.values() {
                    check_key(*key)?;
                }
            }
        }
        Ok(count)
    }

    /// Exact batch size for each party's fresh [ExitSigner].
    pub fn signatures_per_party(&self) -> Result<usize> {
        Ok(self.stages()? * self.delivery.batch_width())
    }

    /// Main decision and winner event IDs for a zero-based step.
    pub fn event_ids(&self, step: usize) -> Result<(Digest, Digest)> {
        ensure!(step < self.stages()?, "unknown step");
        self.ids(step)
    }

    pub(super) fn ids(&self, step: usize) -> Result<(Digest, Digest)> {
        use sha2::{Digest as _, Sha256};
        let id = |kind: &str| -> Result<Digest> {
            Ok(Sha256::digest(serde_json::to_vec(&("hdk/ladder/v1", self, step, kind))?).into())
        };
        Ok((id("main")?, id("winner")?))
    }

    /// Synthetic oracle helper. Keep both oracle secrets outside the party archives.
    pub fn announce(&self, key: &Digest, signer: &StatelessKey) -> Result<Vec<Events>> {
        ensure!(self.oracle == signer.public_key(), "wrong oracle");
        let count = self.stages()?;
        let labels = self.delivery.labels();
        let decisions = [String::from("repay"), String::from("sell")];
        (0..count)
            .map(|step| {
                let (main, winner) = self.ids(step)?;
                Ok(Events {
                    main: oracle::announce(key, signer, &main, decisions.iter())?,
                    winner: oracle::announce(key, signer, &winner, labels.iter().copied())?,
                })
            })
            .collect()
    }
}
