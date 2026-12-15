//! Asynchronous oracle vote collection for a single verified [`VerifiedContract`] contract.
//!
//! [`Collector`] accepts named openings ([`Collector::record_named`]) or complete
//! numeric observations ([`Collector::record_numeric`]) as they arrive in any
//! order, validates every response against the contract's signed announcements,
//! ignores duplicate deliveries idempotently, disqualifies equivocating oracles
//! from clean quorum selection, never mixes distinct numeric prefixes even when
//! they pay identical outputs, and refuses to pick a winner when multiple exit
//! leaves are simultaneously spendable.
//!
//! When a unique clean quorum is reached, [`Collector::status`] and
//! [`Collector::receipt`] produce the smallest sufficient [`Receipt`] (exactly
//! `threshold` votes from the lowest supporting oracle indices, using
//! [`Receipt::Event`] for single-oracle enumerated contracts) verified by the
//! existing [`Receipt::settle`] path with no new wire or consensus rules.
//!
//! # Finality limits of observing a subset
//!
//! Reaching [`Status::Ready`] proves only that the selected exit transaction is
//! currently spendable; it never proves finality:
//!
//! - When unobserved oracles remain, they (together with any non-winning valid
//!   votes already observed) may still form a competing quorum for another
//!   outcome without any further equivocation whenever
//!   `max_other_valid + pending_oracles >= threshold` (always true for
//!   `threshold <= n / 2` before additional votes arrive; surfaced via
//!   [`Selection::competing_quorum_still_possible`]).
//! - Even when a strict majority (`threshold > n / 2`) or all `n` oracles have
//!   responded cleanly to this collector, any oracle holding its opening
//!   derivation key can equivocate off-chain to another party without this
//!   collector observing it. For numeric contracts, two conflicting observations
//!   from one oracle also expose digit openings that an observer can recombine.
//! - An agreed [`super::Timeout`] (once mature) or a cooperative rollover/splice
//!   can also spend the same funding output.
//!
//! Only confirmation on the chain, according to the application's confirmation
//! and reorg policy, makes a settlement exit final.
//!
//! # Persistence and recovery
//!
//! Applications that need to resume vote collection after process exit can call
//! [`Collector::export`] or [`Collector::export_json`] to produce a compact,
//! deterministic, versioned [`Snapshot`], persist those bytes in their own
//! durable storage, and rebuild the collector with [`Collector::import`] or
//! [`Collector::import_json`] against an independently verified [`VerifiedContract`]
//! contract (for example from [`VerifiedContract::restore`] or [`super::verify_signed_contract`]).
//!
//! A [`Snapshot`] stores only the schema version, the approved offer ID, and
//! the minimum typed oracle evidence needed to reconstruct all observed valid
//! responses, including conflicts. Derived state—tallies, quorum counts,
//! numeric prefixes, status decisions, and receipts—is never stored or trusted;
//! import rebuilds every vote by replaying it through [`Collector::record_named`]
//! or [`Collector::record_numeric`]. Export order and retry handling are
//! deterministic and independent of arrival order or duplicate deliveries.
//!
//! This module owns no filesystem or database layer. A valid snapshot verifies
//! only that each included response matches the contract's signed oracle
//! announcements. It cannot prove:
//!
//! - **Absence of withholding:** additional valid votes or conflicting openings
//!   may exist off-chain or have been omitted before export, making a restored
//!   collector appear [`Status::Pending`] or [`Status::Ready`] while a
//!   conflicting exit is already spendable.
//! - **Absence of rollback or deletion:** replacing stored bytes with an older
//!   snapshot or deleting storage silently discards previously observed votes
//!   and oracle conflicts; anti-rollback durability belongs to the host store.
//! - **External authentication or freshness:** snapshots carry no signature,
//!   MAC, or timestamp authenticating who wrote them or when votes arrived;
//!   integrity of the backing store and independent verification of [`VerifiedContract`]
//!   remain the application's responsibility.

use super::{Offer, VerifiedContract, events::Receipt};
use crate::{
    numeric::Observation,
    oracle::{Digest, commitment},
    signing::Key,
};
use anyhow::{Context, Result, bail, ensure};
use bitcoin::Transaction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Current serialization schema version for [`Snapshot`].
pub const SNAPSHOT_VERSION: u32 = 1;

/// Outcome of validating and recording one oracle delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// First valid vote recorded for this oracle under `outcome`.
    Accepted {
        /// Exact outcome label (enumerated) or matching binary prefix (numeric).
        outcome: String,
    },
    /// Identical valid vote was already recorded for this oracle; state is unchanged.
    Duplicate {
        /// Exact outcome label (enumerated) or matching binary prefix (numeric).
        outcome: String,
    },
    /// Valid vote that conflicts with a different valid vote already recorded for
    /// the same oracle.
    ///
    /// Conflicted oracles are excluded from clean quorum selection and reported
    /// in [`Diagnostics::conflicts`].
    Conflicted {
        /// Exact outcome label (enumerated) or matching binary prefix (numeric).
        outcome: String,
    },
}

/// Collected vote progress for one exact outcome label or numeric prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tally {
    /// Exact label (enumerated) or binary prefix key (numeric) from [`super::Terms::outcomes`].
    pub outcome: String,
    /// Ascending zero-based indices of non-conflicting oracles supporting this outcome.
    pub oracles: Vec<usize>,
    /// Ascending zero-based indices of conflicted oracles that also supplied a valid vote
    /// for this outcome.
    pub conflicted_oracles: Vec<usize>,
}

impl Tally {
    /// Number of non-conflicting oracles voting for this outcome.
    pub fn clean_votes(&self) -> usize {
        self.oracles.len()
    }

    /// Total distinct oracles whose valid openings can satisfy this outcome's script.
    pub fn total_valid_votes(&self) -> usize {
        self.oracles.len() + self.conflicted_oracles.len()
    }
}

/// Diagnostic record for an oracle that produced conflicting valid responses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    /// Zero-based index of the equivocating oracle in the contract policy.
    pub oracle: usize,
    /// Sorted unique outcome labels or numeric prefixes validly attested by this oracle.
    pub outcomes: Vec<String>,
    /// Sorted unique raw observations for numeric contracts; empty for enumerated contracts.
    pub values: Vec<u64>,
    /// Number of distinct valid responses observed from this oracle (at least 2).
    pub responses: usize,
}

/// Deterministic smallest sufficient quorum proof ready for [`Receipt::settle`].
///
/// Observing a `k`-of-`n` subset establishes spendability, not on-chain finality.
/// Check [`Self::competing_quorum_still_possible`] and [`Collector::diagnostics`]
/// alongside your timeout and chain-confirmation policy before acting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    /// Exact outcome label (enumerated) or matching binary prefix (numeric).
    pub outcome: String,
    /// Ascending zero-based indices of the exact `threshold` oracles included in [`Self::receipt`].
    pub selected_oracles: Vec<usize>,
    /// Ascending zero-based indices of all non-conflicting oracles supporting [`Self::outcome`].
    pub supporting_oracles: Vec<usize>,
    /// Minimal valid [`Receipt`] verified by [`Receipt::settle`].
    pub receipt: Receipt,
    /// Whether still-silent oracles (combined with any non-winning valid votes
    /// already collected) could still form a competing quorum for another outcome
    /// without any further oracle equivocation.
    ///
    /// Even when `false`, unobserved off-chain equivocation, an agreed timeout,
    /// or a cooperative replacement can still compete until chain confirmation.
    pub competing_quorum_still_possible: bool,
}

/// Current decision state of a [`Collector`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// No clean quorum has formed yet, and enough silent oracles remain to reach one.
    Pending {
        /// Minimum additional clean votes required by the leading outcome (or `threshold` if none).
        needed: usize,
        /// Ascending zero-based indices of oracles with no valid vote recorded yet.
        pending_oracles: Vec<usize>,
    },
    /// Exactly one outcome has a clean quorum and no other outcome has threshold valid votes.
    Ready(Selection),
    /// Two or more outcomes simultaneously have at least `threshold` valid oracle votes.
    ///
    /// Multiple distinct exit leaves are spendable; the collector never picks a winner silently.
    Competing {
        /// Outcomes that each have at least `threshold` valid oracle votes, in label order.
        outcomes: Vec<Tally>,
    },
    /// No competing quorums were observed, no clean quorum formed, and too few silent
    /// oracles remain for any outcome to reach `threshold` clean votes.
    Unreachable {
        /// Ascending zero-based indices of any still-silent oracles.
        pending_oracles: Vec<usize>,
    },
}

/// Complete, delivery-order-independent diagnostic snapshot of a [`Collector`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostics {
    /// Quorum threshold required by the contract policy.
    pub threshold: usize,
    /// Total number of oracles in the contract policy.
    pub oracle_count: usize,
    /// Bit width for numeric contracts, or `None` for enumerated contracts.
    pub bits: Option<u8>,
    /// Tallies for all outcomes with at least one valid vote, sorted by outcome label.
    pub tallies: Vec<Tally>,
    /// Ascending zero-based indices of oracles with no valid vote recorded yet.
    pub pending_oracles: Vec<usize>,
    /// Oracles that delivered conflicting valid responses, sorted by oracle index.
    pub conflicts: Vec<Conflict>,
}

/// One observed named outcome opening persisted in a [`Snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedVote {
    /// Zero-based index of the oracle in the contract policy.
    pub oracle: usize,
    /// Exact outcome label from the oracle's signed announcement.
    pub label: String,
    /// 32-byte SHA-256 preimage opening for [`Self::label`], encoded in lowercase hex.
    #[serde(with = "hex::serde")]
    pub opening: Digest,
}

/// One observed numeric measurement persisted in a [`Snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NumericVote {
    /// Zero-based index of the oracle in the contract policy.
    pub oracle: usize,
    /// Complete digit-opening observation verified against the oracle's announcement.
    pub observation: Observation,
}

/// Minimum typed oracle evidence persisted in a [`Snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Evidence {
    /// Observed named openings for an enumerated contract.
    Named {
        /// Valid openings in canonical ascending `(oracle, label, opening)` order.
        votes: Vec<NamedVote>,
    },
    /// Observed complete numeric measurements for a numeric contract.
    Numeric {
        /// Valid observations in canonical ascending `(oracle, value, openings)` order.
        votes: Vec<NumericVote>,
    },
}

/// Compact, deterministic, versioned persistence snapshot for a [`Collector`].
///
/// Contains only the schema version, the approved offer identifier, and the
/// minimum typed oracle responses needed to reconstruct collector state
/// (including conflicts) by replaying them against an independently verified
/// [`VerifiedContract`]. Derived tallies, quorum counts, numeric prefixes, and decisions
/// are never stored.
///
/// A snapshot proves only that its entries verify against the contract's signed
/// announcements; it cannot prove the absence of withheld votes or conflicts,
/// prevent storage rollback or deletion, or provide external authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    /// Snapshot schema version; must equal [`SNAPSHOT_VERSION`].
    pub version: u32,
    /// Approved contract offer identifier ([`Offer::id`]), encoded in lowercase hex.
    #[serde(with = "hex::serde")]
    pub offer_id: Digest,
    /// Minimum typed oracle responses observed so far, including any conflicts.
    pub evidence: Evidence,
}

#[derive(Clone, Debug)]
enum StoredVote {
    Named {
        openings: BTreeSet<(String, Digest)>,
    },
    Numeric {
        observations: BTreeMap<(u64, Vec<Digest>), String>,
    },
}

impl StoredVote {
    fn response_count(&self) -> usize {
        match self {
            Self::Named { openings } => openings.len(),
            Self::Numeric { observations } => observations.len(),
        }
    }

    fn is_empty(&self) -> bool {
        self.response_count() == 0
    }

    fn is_conflicted(&self) -> bool {
        self.response_count() > 1
    }

    fn clean_outcome(&self) -> Option<&str> {
        if self.response_count() != 1 {
            return None;
        }
        match self {
            Self::Named { openings } => openings.first().map(|(label, _)| label.as_str()),
            Self::Numeric { observations } => observations.values().next().map(String::as_str),
        }
    }

    fn outcomes(&self) -> BTreeSet<&str> {
        match self {
            Self::Named { openings } => openings.iter().map(|(label, _)| label.as_str()).collect(),
            Self::Numeric { observations } => observations.values().map(String::as_str).collect(),
        }
    }

    fn satisfies_outcome(&self, outcome: &str, bits: Option<u8>) -> bool {
        match (self, bits) {
            (Self::Named { openings }, None) => openings.iter().any(|(label, _)| label == outcome),
            (Self::Numeric { observations }, Some(bits)) => {
                if observations.is_empty() {
                    return false;
                }
                if observations.len() == 1 {
                    return observations.values().next().map(String::as_str) == Some(outcome);
                }
                // Two distinct numeric observations from the same oracle reveal
                // digit preimages that an observer can recombine into any prefix
                // whose bits were each opened by at least one observation.
                outcome.bytes().enumerate().all(|(pos, byte)| {
                    let bit = u64::from(byte == b'1');
                    let shift = usize::from(bits) - 1 - pos;
                    observations
                        .keys()
                        .any(|(value, _)| ((*value >> shift) & 1) == bit)
                })
            }
            _ => false,
        }
    }

    fn clean_named_opening(&self) -> Option<(&str, Digest)> {
        match self {
            Self::Named { openings } if openings.len() == 1 => openings
                .first()
                .map(|(label, opening)| (label.as_str(), *opening)),
            _ => None,
        }
    }

    fn clean_numeric_observation(&self) -> Option<(&str, Observation)> {
        match self {
            Self::Numeric { observations } if observations.len() == 1 => observations
                .iter()
                .next()
                .map(|((value, openings), prefix)| {
                    (
                        prefix.as_str(),
                        Observation {
                            value: *value,
                            openings: openings.clone(),
                        },
                    )
                }),
            _ => None,
        }
    }

    fn conflict_detail(&self, oracle: usize) -> Option<Conflict> {
        if !self.is_conflicted() {
            return None;
        }
        let outcomes = self.outcomes().into_iter().map(str::to_owned).collect();
        let values = match self {
            Self::Named { .. } => Vec::new(),
            Self::Numeric { observations } => observations
                .keys()
                .map(|(value, _)| *value)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        };
        Some(Conflict {
            oracle,
            outcomes,
            values,
            responses: self.response_count(),
        })
    }
}

/// Collects and validates asynchronous oracle responses for one verified [`VerifiedContract`] contract.
///
/// The collected state depends only on the set of valid responses received, never
/// on their delivery order or duplicate re-deliveries.
#[derive(Clone, Debug)]
pub struct Collector {
    offer: Offer,
    oracles: Vec<StoredVote>,
}

impl VerifiedContract {
    /// Start collecting asynchronous oracle responses for this verified contract.
    pub fn collector(&self) -> Collector {
        Collector::new(self)
    }
}

impl Collector {
    /// Create a collector bound to the verified announcements and quorum policy of `ready`.
    pub fn new(ready: &VerifiedContract) -> Self {
        let offer = ready.archive().offer.clone();
        let count = offer.oracles().count();
        let template = if offer.bits().is_some() {
            StoredVote::Numeric {
                observations: BTreeMap::new(),
            }
        } else {
            StoredVote::Named {
                openings: BTreeSet::new(),
            }
        };
        Self {
            offer,
            oracles: vec![template; count],
        }
    }

    /// Matching oracle votes required by the contract policy (`1..=oracle_count`).
    pub fn threshold(&self) -> usize {
        self.offer.threshold()
    }

    /// Total number of oracles in the contract policy (`1..=16`).
    pub fn oracle_count(&self) -> usize {
        self.oracles.len()
    }

    /// Bit width for a numeric contract, or `None` for an enumerated contract.
    pub fn bits(&self) -> Option<u8> {
        self.offer.bits()
    }

    /// Resolve an authenticated oracle verification key to its zero-based policy index.
    pub fn oracle_index(&self, key: Key) -> Option<usize> {
        self.offer.oracles().position(|(k, _)| k == key)
    }

    /// Approved offer identifier ([`Offer::id`]) for the contract bound to this collector.
    pub fn offer_id(&self) -> Result<Digest> {
        self.offer.id()
    }

    /// Export a compact, deterministic, versioned [`Snapshot`] of all valid
    /// responses observed so far, including any conflicting responses.
    ///
    /// Output depends only on the set of valid responses recorded, never on
    /// arrival order or duplicate retries. No derived decisions, tallies,
    /// prefixes, or quorum counts are persisted.
    pub fn export(&self) -> Result<Snapshot> {
        let offer_id = self.offer.id()?;
        let evidence = if self.offer.bits().is_some() {
            let mut votes = Vec::new();
            for (oracle, stored) in self.oracles.iter().enumerate() {
                let StoredVote::Numeric { observations } = stored else {
                    unreachable!("collector vote storage matches offer.bits()");
                };
                for (value, openings) in observations.keys() {
                    votes.push(NumericVote {
                        oracle,
                        observation: Observation {
                            value: *value,
                            openings: openings.clone(),
                        },
                    });
                }
            }
            Evidence::Numeric { votes }
        } else {
            let mut votes = Vec::new();
            for (oracle, stored) in self.oracles.iter().enumerate() {
                let StoredVote::Named { openings } = stored else {
                    unreachable!("collector vote storage matches offer.bits()");
                };
                for (label, opening) in openings {
                    votes.push(NamedVote {
                        oracle,
                        label: label.clone(),
                        opening: *opening,
                    });
                }
            }
            Evidence::Named { votes }
        };
        Ok(Snapshot {
            version: SNAPSHOT_VERSION,
            offer_id,
            evidence,
        })
    }

    /// Export the canonical versioned [`Snapshot`] encoded as compact JSON bytes.
    pub fn export_json(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&self.export()?)?)
    }

    /// Validate a versioned [`Snapshot`] against an independently verified
    /// [`VerifiedContract`] contract and rebuild the [`Collector`] by replaying every
    /// response through [`Self::record_named`] or [`Self::record_numeric`].
    ///
    /// Fails closed on unsupported versions, mismatched offer IDs, wrong
    /// evidence kind, or any malformed or invalid oracle response. Duplicate
    /// valid entries in the snapshot are absorbed idempotently, and re-exporting
    /// the restored collector always produces canonical deduplicated output.
    ///
    /// Importing a snapshot verifies only the cryptographic validity of each
    /// included response against `ready`'s signed announcements; it cannot
    /// detect withheld votes, storage rollback or deletion, or unauthenticated
    /// snapshot tampering that removes valid evidence.
    pub fn import(ready: &VerifiedContract, snapshot: &Snapshot) -> Result<Self> {
        ensure!(
            snapshot.version == SNAPSHOT_VERSION,
            "unsupported collector snapshot version {} (expected {SNAPSHOT_VERSION})",
            snapshot.version
        );
        let expected_offer_id = ready.offer().id()?;
        ensure!(
            ready.archive().accept.offer_id == expected_offer_id
                && ready.archive().sign.offer_id == expected_offer_id,
            "verified contract offer ID mismatch"
        );
        ensure!(
            snapshot.offer_id == expected_offer_id,
            "collector snapshot does not match this contract"
        );

        let mut collector = Self::new(ready);
        match &snapshot.evidence {
            Evidence::Named { votes } => {
                ensure!(
                    collector.bits().is_none(),
                    "collector snapshot contains named evidence for a numeric contract"
                );
                for (index, vote) in votes.iter().enumerate() {
                    collector
                        .record_named(vote.oracle, &vote.label, vote.opening)
                        .with_context(|| format!("invalid named snapshot vote at index {index}"))?;
                }
            }
            Evidence::Numeric { votes } => {
                ensure!(
                    collector.bits().is_some(),
                    "collector snapshot contains numeric evidence for an enumerated contract"
                );
                for (index, vote) in votes.iter().enumerate() {
                    collector
                        .record_numeric(vote.oracle, vote.observation.clone())
                        .with_context(|| {
                            format!("invalid numeric snapshot vote at index {index}")
                        })?;
                }
            }
        }
        Ok(collector)
    }

    /// Parse versioned JSON bytes and rebuild a [`Collector`] against an
    /// independently verified [`VerifiedContract`] contract via [`Self::import`].
    pub fn import_json(ready: &VerifiedContract, bytes: &[u8]) -> Result<Self> {
        let snapshot: Snapshot =
            serde_json::from_slice(bytes).context("invalid collector snapshot JSON")?;
        Self::import(ready, &snapshot)
    }

    /// Verify and record one named outcome opening from oracle `oracle` (zero-based).
    ///
    /// Rejects numeric contracts, out-of-range oracle indices, unannounced labels,
    /// and openings that do not match the oracle's signed announcement without
    /// altering collector state.
    pub fn record_named(
        &mut self,
        oracle: usize,
        label: &str,
        opening: Digest,
    ) -> Result<Delivery> {
        ensure!(
            self.offer.bits().is_none(),
            "numeric observation required for this contract"
        );
        let (_, announcement) = self.offer.oracles().nth(oracle).context("unknown oracle")?;
        let expected = announcement
            .commitments
            .get(label)
            .context("unknown outcome")?;
        ensure!(
            *expected == commitment(&opening),
            "invalid opening for oracle {oracle} and outcome {label:?}"
        );

        let StoredVote::Named { openings } = &mut self.oracles[oracle] else {
            unreachable!("collector vote storage matches offer.bits()");
        };
        if !openings.insert((label.to_owned(), opening)) {
            return Ok(Delivery::Duplicate {
                outcome: label.to_owned(),
            });
        }
        if openings.len() > 1 {
            Ok(Delivery::Conflicted {
                outcome: label.to_owned(),
            })
        } else {
            Ok(Delivery::Accepted {
                outcome: label.to_owned(),
            })
        }
    }

    /// Verify and record one complete numeric [`Observation`] from oracle `oracle` (zero-based).
    ///
    /// Validates every digit opening via the SDK's existing numeric verification
    /// and maps the measurement to its unique payout prefix in [`super::Terms::outcomes`].
    /// Measurements in different prefixes are never combined even if they pay
    /// identical outputs. Invalid inputs fail without altering collector state.
    pub fn record_numeric(&mut self, oracle: usize, observation: Observation) -> Result<Delivery> {
        let bits = self
            .offer
            .bits()
            .context("expected an enumerated outcome")?;
        let (_, announcement) = self.offer.oracles().nth(oracle).context("unknown oracle")?;
        let binary = observation.verify(bits, announcement)?;
        let prefix = self.offer.prefix_for(&binary)?.to_owned();

        let StoredVote::Numeric { observations } = &mut self.oracles[oracle] else {
            unreachable!("collector vote storage matches offer.bits()");
        };
        let key = (observation.value, observation.openings);
        if observations.contains_key(&key) {
            return Ok(Delivery::Duplicate { outcome: prefix });
        }
        observations.insert(key, prefix.clone());
        if observations.len() > 1 {
            Ok(Delivery::Conflicted { outcome: prefix })
        } else {
            Ok(Delivery::Accepted { outcome: prefix })
        }
    }

    /// Evaluate the current quorum status and minimal deterministic selection, if ready.
    pub fn status(&self) -> Status {
        let threshold = self.threshold();
        let (tallies, pending_oracles, _) = self.collect_tallies();
        let spendable: Vec<_> = tallies
            .iter()
            .filter(|t| t.total_valid_votes() >= threshold)
            .cloned()
            .collect();
        if spendable.len() >= 2 {
            return Status::Competing {
                outcomes: spendable,
            };
        }

        if let Some(winner) = tallies
            .iter()
            .find(|tally| tally.clean_votes() >= threshold)
        {
            let selected_oracles: Vec<usize> =
                winner.oracles.iter().copied().take(threshold).collect();
            let max_other_valid = tallies
                .iter()
                .filter(|t| t.outcome != winner.outcome)
                .map(Tally::total_valid_votes)
                .max()
                .unwrap_or(0);
            let competing_quorum_still_possible =
                max_other_valid + pending_oracles.len() >= threshold;
            let receipt = self.build_receipt(&winner.outcome, &selected_oracles);
            return Status::Ready(Selection {
                outcome: winner.outcome.clone(),
                selected_oracles,
                supporting_oracles: winner.oracles.clone(),
                receipt,
                competing_quorum_still_possible,
            });
        }

        let best_clean = tallies.iter().map(Tally::clean_votes).max().unwrap_or(0);
        if best_clean + pending_oracles.len() >= threshold {
            Status::Pending {
                needed: threshold - best_clean,
                pending_oracles,
            }
        } else {
            Status::Unreachable { pending_oracles }
        }
    }

    /// Return a complete, order-independent diagnostic summary of all valid responses recorded so far.
    pub fn diagnostics(&self) -> Diagnostics {
        let (tallies, pending_oracles, conflicts) = self.collect_tallies();
        Diagnostics {
            threshold: self.threshold(),
            oracle_count: self.oracle_count(),
            bits: self.bits(),
            tallies,
            pending_oracles,
            conflicts,
        }
    }

    /// Return the smallest sufficient [`Receipt`] when [`Self::status`] is [`Status::Ready`].
    ///
    /// Returns an error if the quorum is still incomplete, unreachable, or has
    /// competing spendable outcomes.
    pub fn receipt(&self) -> Result<Receipt> {
        match self.status() {
            Status::Ready(selection) => Ok(selection.receipt),
            Status::Pending {
                needed,
                pending_oracles,
            } => bail!(
                "quorum incomplete: need at least {needed} more clean vote(s); waiting on oracle(s) {pending_oracles:?}"
            ),
            Status::Competing { outcomes } => {
                let labels: Vec<&str> = outcomes.iter().map(|t| t.outcome.as_str()).collect();
                bail!("competing quorums observed for outcomes {labels:?}")
            }
            Status::Unreachable { .. } => bail!(
                "no clean quorum reachable for threshold {} of {} oracles",
                self.threshold(),
                self.oracle_count()
            ),
        }
    }

    /// Verify contract identity and settle via [`Receipt::settle`] when [`Self::status`] is [`Status::Ready`].
    pub fn settle(&self, ready: &VerifiedContract) -> Result<Transaction> {
        ensure!(
            self.offer.id()? == ready.id(),
            "collector does not match this contract"
        );
        Ok(self.receipt()?.settle(ready)?)
    }

    fn collect_tallies(&self) -> (Vec<Tally>, Vec<usize>, Vec<Conflict>) {
        let bits = self.bits();
        let mut by_outcome: BTreeMap<&str, (Vec<usize>, Vec<usize>)> = BTreeMap::new();
        let mut pending_oracles = Vec::new();
        let mut conflicts = Vec::new();

        for (oracle, stored) in self.oracles.iter().enumerate() {
            if stored.is_empty() {
                pending_oracles.push(oracle);
                continue;
            }
            if let Some(conflict) = stored.conflict_detail(oracle) {
                // A second numeric value can expose additional prefixes. Use
                // the same set of possible votes for diagnostics and selection.
                if bits.is_some() {
                    for prefix in self.offer.terms.outcomes.keys() {
                        if stored.satisfies_outcome(prefix, bits) {
                            by_outcome.entry(prefix).or_default().1.push(oracle);
                        }
                    }
                } else {
                    for label in stored.outcomes() {
                        by_outcome.entry(label).or_default().1.push(oracle);
                    }
                }
                conflicts.push(conflict);
            } else if let Some(outcome) = stored.clean_outcome() {
                by_outcome.entry(outcome).or_default().0.push(oracle);
            }
        }

        let tallies = by_outcome
            .into_iter()
            .map(|(outcome, (oracles, conflicted_oracles))| Tally {
                outcome: outcome.to_owned(),
                oracles,
                conflicted_oracles,
            })
            .collect();
        (tallies, pending_oracles, conflicts)
    }

    fn build_receipt(&self, outcome: &str, selected_oracles: &[usize]) -> Receipt {
        if self.offer.bits().is_some() {
            let votes = selected_oracles
                .iter()
                .map(|&oracle| {
                    let (prefix, observation) = self.oracles[oracle]
                        .clean_numeric_observation()
                        .expect("selected oracle has one verified numeric observation");
                    debug_assert_eq!(prefix, outcome);
                    (oracle, observation)
                })
                .collect();
            Receipt::Numeric { votes }
        } else if self.oracle_count() == 1 {
            let oracle = selected_oracles[0];
            let (label, opening) = self.oracles[oracle]
                .clean_named_opening()
                .expect("selected oracle has one verified named opening");
            debug_assert_eq!(oracle, 0);
            debug_assert_eq!(label, outcome);
            Receipt::Event {
                label: outcome.to_owned(),
                opening,
            }
        } else {
            let votes = selected_oracles
                .iter()
                .map(|&oracle| {
                    let (label, opening) = self.oracles[oracle]
                        .clean_named_opening()
                        .expect("selected oracle has one verified named opening");
                    debug_assert_eq!(label, outcome);
                    (oracle, opening)
                })
                .collect();
            Receipt::Quorum {
                label: outcome.to_owned(),
                votes,
            }
        }
    }
}
