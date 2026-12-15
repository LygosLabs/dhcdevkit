//! Optional independently bucketed price feeds for fixed payout bands.
//!
//! Unlike [`crate::numeric`], which splits each non-power-of-two interval into
//! multiple binary prefix leaves and can reach `Status::Unreachable` when honest
//! oracles disagree across an internal prefix boundary inside the same payout
//! band, this module compiles a canonical schedule of inclusive `u64` ranges
//! into ordinary named HDK events—one label per band—on the existing v1
//! [`crate::wire`], [`crate::contract::collector::Collector`], and
//! [`crate::oracle`] layers.
//!
//! # Separation of concerns
//!
//! * **Public event agreement:** parties and independent oracles share only a
//!   caller-supplied `external_event` digest (which must bind the measurement
//!   unit, scale, observation time, feed/source, and a fresh event nonce) and a
//!   canonical [`Schedule`] (`bits` and inclusive upper endpoints).
//! * **Independent oracles:** [`announce`] and [`decide`] take only the
//!   schedule, `external_event`, oracle credentials, and local integer
//!   observation. Oracles never learn counterparties, scripts, payout amounts,
//!   or UTXOs.
//! * **Contracting parties:** [`Schedule::payouts`] binds each party's private
//!   payout vectors to the canonical band labels, and [`Schedule::verify_offer`]
//!   checks that a proposal uses named-event mode (`bits == None`), the exact
//!   derived event ID, and the exact canonical band labels.

use crate::{
    contract::Offer,
    numeric,
    oracle::{self, Announcement, Digest},
    signing::{Key, StatelessKey},
};
use anyhow::{Result, ensure};
use bitcoin::TxOut;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeMap, path::Path};

const EVENT_DOMAIN: &[u8] = b"hdk/regtest/bands-event/v1\0";
const LABEL_PREFIX: &str = "hdk-band-v1";

fn domain(bits: u8) -> Result<u64> {
    ensure!((1..=63).contains(&bits), "expected 1 to 63 bits");
    Ok(1u64 << bits)
}

/// One inclusive unsigned integer interval inside a canonical [`Schedule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Range {
    /// Smallest integer in this band, inclusive.
    pub first: u64,
    /// Largest integer in this band, inclusive.
    pub last: u64,
}

impl Range {
    /// Return `true` when `value` falls within `self.first..=self.last`.
    pub fn contains(self, value: u64) -> bool {
        (self.first..=self.last).contains(&value)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSchedule {
    bits: u8,
    ends: Vec<u64>,
}

/// Canonical, total partition of an unsigned `bits`-bit domain (`0..=(2^bits - 1)`)
/// into at least two contiguous inclusive `u64` ranges.
///
/// Contains only public domain parameters (`bits` and strictly increasing
/// inclusive upper endpoints) and never carries payout scripts, amounts,
/// parties, or UTXOs. Every constructed or deserialized `Schedule` is guaranteed
/// valid and canonical.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawSchedule")]
pub struct Schedule {
    bits: u8,
    ends: Vec<u64>,
}

impl TryFrom<RawSchedule> for Schedule {
    type Error = anyhow::Error;

    fn try_from(raw: RawSchedule) -> Result<Self> {
        Self::new(raw.bits, &raw.ends)
    }
}

impl Schedule {
    /// Build a canonical schedule from `bits` (`1..=63`) and strictly increasing
    /// inclusive upper endpoints covering `0..=(2^bits - 1)` with at least two bands.
    pub fn new(bits: u8, ends: &[u64]) -> Result<Self> {
        let limit = domain(bits)?;
        ensure!(ends.len() >= 2, "need at least two price bands");
        let mut prev: Option<u64> = None;
        for &end in ends {
            ensure!(end < limit, "band endpoint out of domain");
            if let Some(previous) = prev {
                ensure!(end > previous, "band endpoints must be strictly increasing");
            }
            prev = Some(end);
        }
        ensure!(
            prev == Some(limit - 1),
            "band schedule must cover the entire domain"
        );
        Ok(Self {
            bits,
            ends: ends.to_vec(),
        })
    }

    /// Build a canonical schedule from explicit contiguous inclusive [`Range`]s
    /// covering `0..=(2^bits - 1)` without gaps or overlaps.
    pub fn from_ranges(bits: u8, ranges: &[Range]) -> Result<Self> {
        let limit = domain(bits)?;
        ensure!(ranges.len() >= 2, "need at least two price bands");
        let mut expected_first = 0u64;
        let mut ends = Vec::with_capacity(ranges.len());
        for range in ranges {
            ensure!(
                range.first == expected_first && range.first <= range.last && range.last < limit,
                "invalid or non-contiguous band range"
            );
            ends.push(range.last);
            expected_first = range.last + 1;
        }
        ensure!(
            expected_first == limit,
            "band schedule must cover the entire domain"
        );
        Ok(Self { bits, ends })
    }

    /// Extract only the public canonical endpoints from a [`numeric::Band`] slice,
    /// discarding all private payout outputs.
    pub fn from_numeric(bits: u8, bands: &[numeric::Band]) -> Result<Self> {
        let ends: Vec<u64> = bands.iter().map(|band| band.through).collect();
        Self::new(bits, &ends)
    }

    /// Bit width of the unsigned integer domain (`1..=63`).
    pub fn bits(&self) -> u8 {
        self.bits
    }

    /// Canonical strictly increasing inclusive upper endpoints.
    pub fn ends(&self) -> &[u64] {
        &self.ends
    }

    /// Number of bands in the schedule (always at least 2).
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    /// Always `false` because a valid schedule contains at least two bands.
    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// Inclusive integer range for zero-based band `index`.
    pub fn range(&self, index: usize) -> Option<Range> {
        let &last = self.ends.get(index)?;
        let first = if index == 0 {
            0
        } else {
            self.ends[index - 1] + 1
        };
        Some(Range { first, last })
    }

    /// All inclusive ranges in ascending order.
    pub fn ranges(&self) -> impl ExactSizeIterator<Item = Range> + '_ {
        (0..self.ends.len()).map(|i| self.range(i).expect("index within schedule bounds"))
    }

    /// Zero-based band index containing `value`. Fails if `value >= 2^bits`.
    pub fn band_index(&self, value: u64) -> Result<usize> {
        let limit = domain(self.bits)?;
        ensure!(value < limit, "observation out of range");
        Ok(self.ends.partition_point(|&end| end < value))
    }

    /// Inclusive [`Range`] containing `value`. Fails if `value >= 2^bits`.
    pub fn range_for(&self, value: u64) -> Result<Range> {
        let index = self.band_index(value)?;
        Ok(self.range(index).expect("partition_point within bounds"))
    }

    fn label_width(&self) -> usize {
        // Decimal width of the domain maximum `(1 << bits) - 1`, so fixed-width
        // zero-padded labels preserve ascending numeric band order under
        // lexicographical UTF-8 BTreeMap ordering.
        let mut max = (1u64 << self.bits) - 1;
        let mut digits = 1;
        while max >= 10 {
            max /= 10;
            digits += 1;
        }
        digits
    }

    fn format_range(&self, range: Range) -> String {
        let w = self.label_width();
        format!(
            "{LABEL_PREFIX}/{}/{:0w$}-{:0w$}",
            self.bits, range.first, range.last
        )
    }

    /// Canonical named-event label for zero-based band `index`.
    pub fn label(&self, index: usize) -> Option<String> {
        self.range(index).map(|range| self.format_range(range))
    }

    /// All canonical named-event labels in ascending numeric and lexicographical order.
    pub fn labels(&self) -> Vec<String> {
        self.ranges()
            .map(|range| self.format_range(range))
            .collect()
    }

    /// Canonical named-event label for raw integer `value`. Fails if `value >= 2^bits`.
    pub fn label_for(&self, value: u64) -> Result<String> {
        Ok(self.format_range(self.range_for(value)?))
    }

    /// Resolve an exact canonical label back to its zero-based band index in this schedule.
    ///
    /// Returns `None` for malformed strings, non-canonical padding, wrong bit
    /// widths, or ranges that do not match an exact band in this schedule.
    pub fn index_for_label(&self, label: &str) -> Option<usize> {
        let prefix = format!("{LABEL_PREFIX}/{}/", self.bits);
        let rest = label.strip_prefix(&prefix)?;
        let (first_s, last_s) = rest.split_once('-')?;
        let width = self.label_width();
        if first_s.len() != width
            || last_s.len() != width
            || !first_s.bytes().all(|b| b.is_ascii_digit())
            || !last_s.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let first: u64 = first_s.parse().ok()?;
        let last: u64 = last_s.parse().ok()?;
        let index = self.ends.binary_search(&last).ok()?;
        let range = self.range(index)?;
        (range.first == first && range.last == last).then_some(index)
    }

    /// Resolve an exact canonical label (for example from
    /// [`crate::contract::spend::Spend::Outcome`] or
    /// [`crate::contract::collector::Selection::outcome`]) back to its inclusive [`Range`].
    pub fn range_for_label(&self, label: &str) -> Option<Range> {
        self.index_for_label(label)
            .and_then(|index| self.range(index))
    }

    /// Derive the deterministic, domain-separated HDK event identifier binding
    /// `external_event`, `self.bits`, and every canonical endpoint in `self.ends`.
    ///
    /// Callers must derive `external_event` from the full off-band event
    /// agreement—measurement unit, scale, observation time, feed/source, and a
    /// fresh event nonce—before calling this function. Changing any endpoint,
    /// bit width, or `external_event` produces an unrelated event ID and
    /// prevents cross-schedule announcement or opening replay.
    pub fn event_id(&self, external_event: &Digest) -> Digest {
        let mut hasher = Sha256::new();
        hasher.update(EVENT_DOMAIN);
        hasher.update(external_event);
        hasher.update([self.bits]);
        hasher.update((self.ends.len() as u64).to_be_bytes());
        for &end in &self.ends {
            hasher.update(end.to_be_bytes());
        }
        hasher.finalize().into()
    }

    /// Bind the contracting parties' private payout vectors to this schedule's
    /// canonical named-event labels, one output list per band in ascending order.
    pub fn payouts(&self, outputs: &[Vec<TxOut>]) -> Result<BTreeMap<String, Vec<TxOut>>> {
        ensure!(
            outputs.len() == self.ends.len(),
            "expected {} payout vectors, got {}",
            self.ends.len(),
            outputs.len()
        );
        let mut menu = BTreeMap::new();
        for (i, band_outputs) in outputs.iter().enumerate() {
            ensure!(!band_outputs.is_empty(), "band {i} has no payout outputs");
            menu.insert(
                self.label(i).expect("index within schedule bounds"),
                band_outputs.clone(),
            );
        }
        Ok(menu)
    }

    /// Verify one oracle [`Announcement`] against an independently trusted key,
    /// `external_event`, and this canonical schedule.
    pub fn verify_announcement(
        &self,
        trusted: Key,
        external_event: &Digest,
        announcement: &Announcement,
    ) -> Result<()> {
        let expected = self.labels();
        ensure!(
            announcement.commitments.keys().eq(expected.iter()),
            "announcement labels do not match band schedule"
        );
        announcement.verify(trusted, &self.event_id(external_event))
    }

    /// Verify that a contract [`Offer`] uses named-event mode (`bits == None`),
    /// the exact derived event ID for `(external_event, self)`, and the exact
    /// canonical band labels, in addition to full [`Offer::validate`] checks.
    pub fn verify_offer(&self, external_event: &Digest, offer: &Offer) -> Result<()> {
        offer.validate()?;
        ensure!(
            offer.bits().is_none(),
            "banded contract must use named events, not numeric mode"
        );
        ensure!(
            offer.terms.event_id == self.event_id(external_event),
            "offer event ID does not match band schedule and external event"
        );
        let expected = self.labels();
        ensure!(
            offer.terms.outcomes.keys().eq(expected.iter()),
            "offer outcome labels do not match band schedule"
        );
        Ok(())
    }
}

/// One oracle's band attestation: the winning canonical label and its 32-byte opening.
///
/// Feed `label` and `opening` directly into
/// [`crate::contract::collector::Collector::record_named`],
/// [`crate::contract::VerifiedContract::settle`], or
/// [`crate::contract::VerifiedContract::settle_quorum`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opening {
    /// Canonical band label from the agreed [`Schedule`].
    pub label: String,
    /// 32-byte SHA-256 preimage opening for [`Self::label`], encoded in lowercase hex.
    #[serde(with = "hex::serde")]
    pub opening: Digest,
}

/// Announce one commitment per canonical band in `schedule`, bound to the
/// deterministic event ID for `(external_event, schedule)`.
///
/// The oracle learns only `external_event` and `schedule`, never parties,
/// payouts, or UTXOs.
pub fn announce(
    key: &Digest,
    signer: &StatelessKey,
    external_event: &Digest,
    schedule: &Schedule,
) -> Result<Announcement> {
    let event_id = schedule.event_id(external_event);
    let labels = schedule.labels();
    oracle::announce(key, signer, &event_id, labels.iter())
}

/// Map a local integer `value` to its canonical band in `schedule`, validate
/// `announcement` against the schedule and derived event ID, persist the single
/// band decision via [`oracle::decide`], and return the winning [`Opening`].
///
/// Use the same `directory` for every retry. Retrying with any integer in the
/// already-decided band is idempotent; retrying with an integer in a different
/// band or against a mismatched announcement fails closed.
pub fn decide(
    directory: &Path,
    key: &Digest,
    external_event: &Digest,
    schedule: &Schedule,
    value: u64,
    announcement: &Announcement,
) -> Result<Opening> {
    let label = schedule.label_for(value)?;
    let event_id = schedule.event_id(external_event);
    let expected = schedule.labels();
    ensure!(
        announcement.commitments.keys().eq(expected.iter()),
        "announcement labels do not match band schedule"
    );
    let opening = oracle::decide(directory, key, &event_id, &label, &announcement.commitments)?;
    Ok(Opening { label, opening })
}
