//! Unsigned binary price or measurement contracts. A band pays the same outputs
//! throughout an interval. Each exit needs only the high bits that identify it.
//! Oracle messages include all digits. A spend reveals just the matching prefix.
use crate::{
    oracle::{self, Announcement, Digest},
    signing::StatelessKey,
};
use anyhow::{Context, Result, ensure};
use bitcoin::TxOut;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};

/// One inclusive upper endpoint in an ordered schedule starting at zero.
#[derive(Clone, Debug)]
pub struct Band {
    /// Highest unsigned value in this band, inclusive.
    pub through: u64,
    /// Exact transaction outputs after the exit fee.
    pub outputs: Vec<TxOut>,
}

/// Compile a total, piecewise constant schedule into a minimal binary prefix
/// cover per band. For example 0..=127 in an 8-bit event needs one exit, "0".
/// Units, scale and the feed's observation time belong in the event agreement.
pub fn payouts(bits: u8, bands: &[Band]) -> Result<BTreeMap<String, Vec<TxOut>>> {
    let limit = domain(bits)?;
    let mut start = 0;
    let mut menu = BTreeMap::new();
    ensure!(bands.len() >= 2, "need at least two price bands");
    for band in bands {
        ensure!(
            band.through >= start && band.through < limit && !band.outputs.is_empty(),
            "invalid band"
        );
        while start <= band.through {
            let width = (band.through - start + 1)
                .ilog2()
                .min(start.trailing_zeros());
            let label = format!(
                "{:0w$b}",
                start >> width,
                w = bits as usize - width as usize
            );
            menu.insert(label, band.outputs.clone());
            start += 1 << width;
        }
    }
    ensure!(
        start == limit,
        "numeric schedule must cover the entire domain"
    );
    Ok(menu)
}

fn domain(bits: u8) -> Result<u64> {
    ensure!((1..=63).contains(&bits), "expected 1 to 63 bits");
    Ok(1u64 << bits)
}

pub(crate) fn validate(bits: u8, menu: &BTreeMap<String, Vec<TxOut>>) -> Result<()> {
    let end = domain(bits)?;
    let mut cursor = 0;
    for label in menu.keys() {
        ensure!(
            !label.is_empty()
                && label.len() <= bits as usize
                && label.bytes().all(|v| matches!(v, b'0' | b'1')),
            "invalid numeric prefix"
        );
        let width = bits as usize - label.len();
        let start = u64::from_str_radix(label, 2)? << width;
        ensure!(start == cursor, "overlapping or incomplete prefix cover");
        cursor += 1 << width;
    }
    ensure!(cursor == end, "incomplete prefix cover");
    Ok(())
}

pub(crate) fn digit(bits: u8, index: usize, bit: char) -> String {
    format!("hdk-bit-v1/{bits}/{index}/{bit}")
}

pub(crate) fn labels(bits: u8) -> Result<Vec<String>> {
    domain(bits)?;
    Ok((0..usize::from(bits))
        .flat_map(|i| ['0', '1'].map(move |b| digit(bits, i, b)))
        .collect())
}

/// Announce two commitments per digit, independent of any recipient or payout.
pub fn announce(
    key: &Digest,
    signer: &StatelessKey,
    event: &Digest,
    bits: u8,
) -> Result<Announcement> {
    oracle::announce(key, signer, event, labels(bits)?.iter())
}

/// Public receipt for one measured value. Digit openings run most significant first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    /// Unsigned raw measurement in the agreed unit.
    pub value: u64,
    /// One opening for each digit of the complete measurement.
    pub openings: Vec<Digest>,
}

impl Observation {
    pub(crate) fn verify(&self, bits: u8, a: &Announcement) -> Result<String> {
        ensure!(
            self.value < domain(bits)? && self.openings.len() == usize::from(bits),
            "wrong measurement width"
        );
        let binary = format!("{:0w$b}", self.value, w = bits as usize);
        for (i, (bit, x)) in binary.chars().zip(&self.openings).enumerate() {
            ensure!(
                a.commitments.get(&digit(bits, i, bit)) == Some(&oracle::commitment(x)),
                "wrong digit opening"
            );
        }
        Ok(binary)
    }
}

/// Record exactly one observation across cooperating local callers before
/// returning its digit openings. Use the same directory for every retry.
pub fn decide(
    directory: &Path,
    key: &Digest,
    event: &Digest,
    bits: u8,
    value: u64,
    a: &Announcement,
) -> Result<Observation> {
    ensure!(value < domain(bits)?, "observation out of range");
    let menu: BTreeMap<_, _> = labels(bits)?
        .into_iter()
        .map(|label| {
            let h = oracle::commitment(&oracle::opening(key, event, &label));
            (label, h)
        })
        .collect();
    ensure!(menu == a.commitments, "unexpected numeric announcement");
    let binary = format!("{value:0w$b}", w = bits as usize);
    let openings = binary
        .chars()
        .enumerate()
        .map(|(i, b)| oracle::opening(key, event, &digit(bits, i, b)))
        .collect();
    let observation = Observation { value, openings };
    observation.verify(bits, a).context("numeric receipt")?;
    oracle::record(
        directory,
        event,
        &format!("hdk-observation-v1/{bits}/{value}"),
        &menu,
    )?;
    Ok(observation)
}

/// Convert a piecewise linear curve to payout bands without visiting every
/// integer in a large domain. Points are (measurement, first recipient sats).
/// Both endpoints must be present. Round the first share down to a multiple
/// of `quantum` and send the exact remainder to the other recipient. Omit
/// zero-valued outputs. The caller chooses a band budget and dust policy.
pub fn linear_bands(
    bits: u8,
    points: &[(u64, u64)],
    quantum: u64,
    net_sats: u64,
    scripts: [bitcoin::ScriptBuf; 2],
    max_bands: usize,
) -> Result<Vec<Band>> {
    let end = domain(bits)? - 1;
    ensure!(
        quantum > 0 && net_sats > 0 && net_sats <= bitcoin::Amount::MAX_MONEY.to_sat(),
        "invalid rounding or net amount"
    );
    ensure!(
        points.first().map(|p| p.0) == Some(0) && points.last().map(|p| p.0) == Some(end),
        "missing curve endpoints"
    );
    let mut bands: Vec<Band> = Vec::new();
    for pair in points.windows(2) {
        let ((x0, y0), (x1, y1)) = (pair[0], pair[1]);
        ensure!(
            x1 > x0 && y0 <= net_sats && y1 <= net_sats,
            "invalid curve coordinates"
        );
        let payout = |x: u64| {
            let amount = (u128::from(y0) * u128::from(x1 - x)
                + u128::from(y1) * u128::from(x - x0))
                / u128::from(x1 - x0);
            amount as u64 / quantum * quantum
        };
        let mut from = if x0 == 0 { 0 } else { x0 + 1 };
        while from <= x1 {
            let first = payout(from);
            // Within a single segment a rounded share is monotone.
            let (mut lo, mut hi) = (from, x1);
            while lo < hi {
                let mid = lo + (hi - lo).div_ceil(2);
                if payout(mid) == first {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            let outputs: Vec<_> = [first, net_sats - first]
                .into_iter()
                .zip(&scripts)
                .filter(|(value, _)| *value != 0)
                .map(|(value, script)| TxOut {
                    value: bitcoin::Amount::from_sat(value),
                    script_pubkey: script.clone(),
                })
                .collect();
            if let Some(last) = bands.last_mut().filter(|b| b.outputs == outputs) {
                last.through = lo;
            } else {
                ensure!(bands.len() < max_bands, "curve exceeds the band budget");
                bands.push(Band {
                    through: lo,
                    outputs,
                });
            }
            from = lo + 1;
        }
    }
    Ok(bands)
}
