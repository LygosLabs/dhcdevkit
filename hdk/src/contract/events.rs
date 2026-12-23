//! Independent attesters for one enumerated or numeric event. Script counts
//! matching *oracles*, never individual digits. For a numeric exit each counted
//! oracle must reveal the entire prefix. Measurements within that prefix can differ.
use super::{ContractError, Offer, Terms, VerifiedContract};
use crate::{
    numeric::{self, Observation},
    oracle::{Announcement, Digest, commitment},
    signing::Key,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Transaction, opcodes::all::*};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;

/// Oracle zero is the key in the terms. Other keys appear in their agreed order.
/// Each oracle must use independent keys, including its private opening derivation key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Matching votes required in each exit script, from one through the number of oracles.
    pub threshold: u8,
    /// Additional trusted announcement keys and their signed commitments.
    pub additional: Vec<(Key, Announcement)>,
    /// Set for a numeric event. Terms then carry the prefix menu from [numeric::payouts].
    pub bits: Option<u8>,
}

pub(super) const MAX_ORACLES: usize = 16;

impl Terms {
    // Both the locally proposed menu and the remote announcements must use
    // a representable threshold and a complete, spendable numeric cover.
    pub(super) fn check_oracles(&self, n: usize, threshold: usize, bits: Option<u8>) -> Result<()> {
        ensure!(
            n <= MAX_ORACLES && (1..=n).contains(&threshold),
            "invalid oracle threshold"
        );
        if let Some(bits) = bits {
            numeric::validate(bits, &self.outcomes)?;
            let longest = self.outcomes.keys().map(String::len).max().unwrap_or(0);
            ensure!(
                n * longest <= 208,
                "numeric witness exceeds the script budget"
            );
        }
        Ok(())
    }
}

impl Offer {
    /// Announcement keys and commitments in the agreed oracle index order.
    pub fn oracles(&self) -> impl Iterator<Item = (Key, &Announcement)> {
        std::iter::once((self.terms.oracle, &self.announcement)).chain(
            self.policy
                .iter()
                .flat_map(|p| p.additional.iter())
                .map(|(k, a)| (*k, a)),
        )
    }
    /// How many different oracles must supply a matching vote.
    pub fn threshold(&self) -> usize {
        self.policy.as_ref().map_or(1, |p| p.threshold.into())
    }
    /// Measurement width for numeric events. Named events return None.
    pub fn bits(&self) -> Option<u8> {
        self.policy.as_ref().and_then(|p| p.bits)
    }

    pub(super) fn validate_events(&self) -> Result<()> {
        let n = self.oracles().count();
        self.terms.check_oracles(n, self.threshold(), self.bits())?;
        let mut labels = if let Some(bits) = self.bits() {
            numeric::labels(bits)?
        } else {
            self.terms.outcomes.keys().cloned().collect()
        };
        labels.sort_unstable();
        validate_announcements(&self.terms.event_id, &labels, self.keys(), self.oracles())
    }

    pub(super) fn prefix_for(&self, binary: &str) -> Result<&str> {
        self.terms
            .outcomes
            .keys()
            .find(|prefix| binary.starts_with(prefix.as_str()))
            .map(String::as_str)
            .context("no matching payout")
    }

    pub(super) fn opening_names(&self, label: &str) -> Vec<String> {
        if let Some(bits) = self.bits() {
            label
                .chars()
                .enumerate()
                .map(|(i, b)| numeric::digit(bits, i, b))
                .collect::<Vec<_>>()
        } else {
            vec![label.to_owned()]
        }
    }

    pub(super) fn named_commitments(&self, label: &str) -> Result<Vec<Digest>> {
        ensure!(self.bits().is_none(), "numeric observation required");
        self.oracles()
            .map(|(_, a)| a.commitments.get(label).copied().context("unknown outcome"))
            .collect()
    }

    pub(super) fn conditions(&self, label: &str) -> Vec<u8> {
        let names = self.opening_names(label);
        condition_script(
            self.threshold(),
            self.oracles().count(),
            self.oracles()
                .map(|(_, a)| names.iter().map(move |name| a.commitments[name])),
        )
    }
}

pub(super) fn validate_announcements<'a>(
    event_id: &Digest,
    labels: &[String],
    parties: impl IntoIterator<Item = Key>,
    oracles: impl IntoIterator<Item = (Key, &'a Announcement)>,
) -> Result<()> {
    let mut keys = Vec::new();
    for key in parties {
        ensure!(!keys.contains(&key), "distinct loan keys required");
        keys.push(key);
    }
    let mut hashes = BTreeSet::from([Digest::from(Sha256::digest([]))]);
    for (key, a) in oracles {
        ensure!(!keys.contains(&key), "duplicate oracle or party key");
        keys.push(key);
        ensure!(
            a.commitments.keys().eq(labels.iter()),
            "oracle labels differ from event"
        );
        ensure!(
            a.commitments.values().all(|h| hashes.insert(*h)),
            "duplicate or empty opening commitment"
        );
        a.verify(key, event_id)?;
    }
    Ok(())
}

pub(super) fn condition_script(
    threshold: usize,
    count: usize,
    commitments: impl IntoIterator<Item = impl IntoIterator<Item = Digest>>,
) -> Vec<u8> {
    let mut script = Vec::new();
    let single = count == 1;
    for (vote, row) in commitments.into_iter().enumerate() {
        if vote > 0 {
            script.push(OP_TOALTSTACK.to_u8());
        }
        for (i, hash) in row.into_iter().enumerate() {
            if i > 0 && !single {
                script.push(OP_SWAP.to_u8());
            }
            script.extend([OP_SHA256.to_u8(), 32]);
            script.extend(hash);
            if single {
                script.push(OP_EQUALVERIFY.to_u8());
            } else {
                script.push(OP_EQUAL.to_u8());
                if i > 0 {
                    script.push(OP_BOOLAND.to_u8());
                }
            }
        }
        if vote > 0 {
            script.extend([OP_FROMALTSTACK.to_u8(), OP_ADD.to_u8()]);
        }
    }
    if !single {
        script.extend([
            OP_PUSHNUM_1.to_u8() + threshold as u8 - 1,
            OP_GREATERTHANOREQUAL.to_u8(),
            OP_VERIFY.to_u8(),
        ]);
    }
    script
}

pub(super) fn verify_named_opening(
    commitments: &[Digest],
    index: usize,
    opening: &Digest,
) -> Result<()> {
    let expected = commitments.get(index).context("unknown oracle")?;
    ensure!(*expected == commitment(opening), "invalid oracle opening");
    Ok(())
}

pub(super) fn named_openings(
    commitments: &[Digest],
    threshold: usize,
    votes: &[(usize, Digest)],
) -> Result<Vec<Vec<u8>>> {
    let mut slots = vec![Vec::new(); commitments.len()];
    for &(i, x) in votes {
        verify_named_opening(commitments, i, &x)?;
        ensure!(slots[i].is_empty(), "duplicate vote");
        slots[i] = x.to_vec();
    }
    ensure!(votes.len() >= threshold, "insufficient votes");
    Ok(slots)
}

/// Public outcome data used alongside a verified archive. This JSON format is
/// separate from the contract message frames. A timeout carries no oracle vote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Receipt {
    /// One opening from the primary oracle.
    Event {
        /// Exact label in the menu.
        label: String,
        /// SHA256 preimage encoded in hex.
        #[serde(with = "hex::serde")]
        opening: Digest,
    },
    /// Openings for one enumerated outcome.
    Quorum {
        /// Exact label in each oracle's menu.
        label: String,
        /// Pairs of zero-based oracle index and 32-byte opening.
        votes: Vec<(usize, Digest)>,
    },
    /// Measurements that prove the same outcome prefix.
    Numeric {
        /// Pairs of zero-based oracle index and complete observation.
        votes: Vec<(usize, Observation)>,
    },
    /// Timelocked spend subject to node validation of the height.
    Timeout,
}

impl Receipt {
    /// Verify all supplied votes and assemble the committed transaction.
    pub fn settle(&self, ready: &VerifiedContract) -> Result<Transaction, ContractError> {
        match self {
            Self::Event { label, opening } => ready.settle(label, *opening),
            Self::Quorum { label, votes } => ready.settle_quorum(label, votes),
            Self::Numeric { votes } => ready.settle_numeric(votes),
            Self::Timeout => ready.timeout(),
        }
    }
}
