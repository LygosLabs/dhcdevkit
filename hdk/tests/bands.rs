//! Integration tests for `hdk::bands`: canonical schedules, domain-separated
//! event IDs, independent oracles, replay rejection, `PRICE-SWEEP.md` parity,
//! disagreement scenarios, snapshot/settlement parity, and size comparison.
use anyhow::{Context, Result, bail};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, TxOut, Txid, consensus::encode::serialize, hashes::Hash,
};
use hdk::{
    bands::{self, Opening, Range, Schedule},
    contract::{
        self, Archive, PartyKeys, Terms, VerifiedContract,
        collector::{Collector, Delivery, Status},
        events::{Policy, Receipt},
        spend::Spend,
    },
    numeric::{self, Band},
    oracle::{Announcement, Digest},
    p2mr::{self, Profile},
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use sha2::{Digest as _, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};

const BITS: u8 = 16;
const PRICE_COUNT: u64 = 1 << BITS;
const LOCKED_SATS: u64 = 10_000_000;
const EXIT_FEE_SATS: u64 = 10_000;
const NET_PAYOUT_SATS: u64 = LOCKED_SATS - EXIT_FEE_SATS;
const SPLIT_HIGH_SATS: u64 = 6_993_000;
const SPLIT_LOW_SATS: u64 = 2_997_000;
const SWEEP_ENDS: [u64; 4] = [19_999, 24_999, 30_000, 65_535];

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "hdk-bands-test-{name}-{}-{:016x}",
            std::process::id(),
            getrandom::u64()?
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fresh_bytes() -> Result<Digest> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

fn external_digest(tag: &[u8]) -> Digest {
    Sha256::new()
        .chain_update(b"test-external-event/v1\0")
        .chain_update(tag)
        .finalize()
        .into()
}

fn tx_out(sats: u64, script: &ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: script.clone(),
    }
}

fn payout_script(profile: Profile) -> Result<ScriptBuf> {
    p2mr::payout(
        profile,
        StatelessKey::fresh()?.public_key(),
        StatelessKey::fresh()?.public_key(),
    )
}

fn sweep_payouts(profile: Profile) -> Result<Vec<Vec<TxOut>>> {
    let liquidator = payout_script(profile)?;
    let borrower = payout_script(profile)?;
    Ok(vec![
        vec![tx_out(NET_PAYOUT_SATS, &liquidator)],
        vec![
            tx_out(SPLIT_HIGH_SATS, &liquidator),
            tx_out(SPLIT_LOW_SATS, &borrower),
        ],
        vec![
            tx_out(SPLIT_LOW_SATS, &liquidator),
            tx_out(SPLIT_HIGH_SATS, &borrower),
        ],
        vec![tx_out(NET_PAYOUT_SATS, &borrower)],
    ])
}

struct QuorumContract {
    ready: VerifiedContract,
    frame: Vec<u8>,
    oracle_keys: Vec<Digest>,
    estimate: contract::estimate::Estimate,
}

fn build_band_contract(
    profile: Profile,
    external_event: &Digest,
    schedule: &Schedule,
    payouts: &[Vec<TxOut>],
    threshold: u8,
    oracles: &[(Digest, StatelessKey)],
) -> Result<QuorumContract> {
    let outcomes = schedule.payouts(payouts)?;
    let mut announcements = Vec::with_capacity(oracles.len());
    let mut oracle_keys = Vec::with_capacity(oracles.len());
    for (key, signer) in oracles {
        let a = bands::announce(key, signer, external_event, schedule)?;
        schedule.verify_announcement(signer.public_key(), external_event, &a)?;
        announcements.push((signer.public_key(), a));
        oracle_keys.push(*key);
    }
    let (primary_key, primary_announcement) = announcements.remove(0);
    let terms = Terms {
        profile,
        event_id: schedule.event_id(external_event),
        oracle: primary_key,
        source: OutPoint::new(Txid::from_byte_array(fresh_bytes()?), 0),
        reserve: None,
        locked_sats: LOCKED_SATS,
        exit_fee_sats: EXIT_FEE_SATS,
        outcomes,
        timeout: None,
    };
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement: primary_announcement,
        policy: Some(Policy {
            threshold,
            additional: announcements,
            bits: None,
        }),
    })?;
    schedule.verify_offer(external_event, &offer)?;
    let estimate = offer.estimate(Mode::Stateful, Mode::Stateful)?;
    let id = offer.id()?;
    let offer_wire: contract::Offer = wire::decode_offer(&wire::encode(&offer)?)?;
    assert_eq!(offer_wire.id()?, id);
    let accept = contract::accept_offer(&offer_wire, id, lender)?;
    let accept_wire: contract::Accept = wire::decode(&wire::encode(&accept)?, id)?;
    let sign = contract::sign_accept(&offer, id, &accept_wire, borrower)?;
    let sign_wire: contract::Sign = wire::decode(&wire::encode(&sign)?, id)?;
    let frame = wire::encode(&Archive {
        offer: offer_wire,
        accept: accept_wire,
        sign: sign_wire,
    })?;
    assert_eq!(frame.len(), estimate.archive_bytes);
    let ready = contract::verify_signed_contract(wire::decode(&frame, id)?, id)?;
    Ok(QuorumContract {
        ready,
        frame,
        oracle_keys,
        estimate,
    })
}

fn build_numeric_contract(
    profile: Profile,
    bits: u8,
    ends: &[u64],
    payouts: &[Vec<TxOut>],
    threshold: u8,
    oracles: &[(Digest, StatelessKey)],
) -> Result<QuorumContract> {
    let bands_vec: Vec<Band> = ends
        .iter()
        .zip(payouts)
        .map(|(&through, outputs)| Band {
            through,
            outputs: outputs.clone(),
        })
        .collect();
    let outcomes = numeric::payouts(bits, &bands_vec)?;
    let event_id = fresh_bytes()?;
    let mut announcements = Vec::with_capacity(oracles.len());
    let mut oracle_keys = Vec::with_capacity(oracles.len());
    for (key, signer) in oracles {
        let a = numeric::announce(key, signer, &event_id, bits)?;
        announcements.push((signer.public_key(), a));
        oracle_keys.push(*key);
    }
    let (primary_key, primary_announcement) = announcements.remove(0);
    let terms = Terms {
        profile,
        event_id,
        oracle: primary_key,
        source: OutPoint::new(Txid::from_byte_array(fresh_bytes()?), 0),
        reserve: None,
        locked_sats: LOCKED_SATS,
        exit_fee_sats: EXIT_FEE_SATS,
        outcomes,
        timeout: None,
    };
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement: primary_announcement,
        policy: Some(Policy {
            threshold,
            additional: announcements,
            bits: Some(bits),
        }),
    })?;
    let estimate = offer.estimate(Mode::Stateful, Mode::Stateful)?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
    let frame = wire::encode(&Archive {
        offer,
        accept,
        sign,
    })?;
    assert_eq!(frame.len(), estimate.archive_bytes);
    let ready = contract::verify_signed_contract(wire::decode(&frame, id)?, id)?;
    Ok(QuorumContract {
        ready,
        frame,
        oracle_keys,
        estimate,
    })
}

fn fresh_oracles(count: usize) -> Result<Vec<(Digest, StatelessKey)>> {
    (0..count)
        .map(|_| Ok((fresh_bytes()?, StatelessKey::fresh()?)))
        .collect()
}

fn announcement_for(ready: &VerifiedContract, i: usize) -> &Announcement {
    ready
        .offer()
        .oracles()
        .nth(i)
        .expect("oracle index in range")
        .1
}

#[test]
fn schedule_validation_and_canonical_encoding() -> Result<()> {
    let schedule = Schedule::new(BITS, &SWEEP_ENDS)?;
    assert_eq!(schedule.bits(), BITS);
    assert_eq!(schedule.ends(), &SWEEP_ENDS);
    assert_eq!(schedule.len(), 4);
    assert!(!schedule.is_empty());

    let expected_ranges = vec![
        Range {
            first: 0,
            last: 19_999,
        },
        Range {
            first: 20_000,
            last: 24_999,
        },
        Range {
            first: 25_000,
            last: 30_000,
        },
        Range {
            first: 30_001,
            last: 65_535,
        },
    ];
    let collected: Vec<Range> = schedule.ranges().collect();
    assert_eq!(collected, expected_ranges);
    assert_eq!(Schedule::from_ranges(BITS, &expected_ranges)?, schedule);

    // JSON round-trip succeeds for valid schedules and fails closed on invalid ones.
    let json = serde_json::to_vec(&schedule)?;
    let decoded: Schedule = serde_json::from_slice(&json)?;
    assert_eq!(decoded, schedule);
    assert!(serde_json::from_str::<Schedule>(r#"{"bits":16,"ends":[19999,19999,65535]}"#).is_err());
    assert!(serde_json::from_str::<Schedule>(r#"{"bits":16,"ends":[65535]}"#).is_err());
    assert!(
        serde_json::from_str::<Schedule>(r#"{"bits":16,"ends":[19999,65535],"extra":1}"#).is_err()
    );

    // Reject invalid bit widths, lengths, ordering, gaps, overlaps, and bounds.
    assert!(Schedule::new(0, &[0, 1]).is_err());
    assert!(Schedule::new(64, &[0, u64::MAX]).is_err());
    assert!(Schedule::new(BITS, &[]).is_err());
    assert!(Schedule::new(BITS, &[65_535]).is_err());
    assert!(Schedule::new(BITS, &[19_999, 19_999, 65_535]).is_err());
    assert!(Schedule::new(BITS, &[25_000, 19_999, 65_535]).is_err());
    assert!(Schedule::new(BITS, &[19_999, 30_000]).is_err());
    assert!(Schedule::new(BITS, &[19_999, 65_536]).is_err());

    assert!(
        Schedule::from_ranges(
            BITS,
            &[
                Range {
                    first: 1,
                    last: 19_999
                },
                Range {
                    first: 20_000,
                    last: 65_535
                },
            ]
        )
        .is_err()
    );
    assert!(
        Schedule::from_ranges(
            BITS,
            &[
                Range {
                    first: 0,
                    last: 19_999
                },
                Range {
                    first: 20_001,
                    last: 65_535
                },
            ]
        )
        .is_err()
    );
    assert!(
        Schedule::from_ranges(
            BITS,
            &[
                Range {
                    first: 0,
                    last: 20_000
                },
                Range {
                    first: 20_000,
                    last: 65_535
                },
            ]
        )
        .is_err()
    );
    assert!(
        Schedule::from_ranges(
            BITS,
            &[
                Range {
                    first: 0,
                    last: 19_999
                },
                Range {
                    first: 30_000,
                    last: 20_000
                },
            ]
        )
        .is_err()
    );

    // Extreme supported bit widths: 1-bit and 63-bit without overflow.
    let one_bit = Schedule::new(1, &[0, 1])?;
    assert_eq!(
        one_bit.labels(),
        vec!["hdk-band-v1/1/0-0", "hdk-band-v1/1/1-1"]
    );
    assert_eq!(one_bit.band_index(0)?, 0);
    assert_eq!(one_bit.band_index(1)?, 1);
    assert!(one_bit.band_index(2).is_err());

    let max_63 = (1u64 << 63) - 1;
    let wide = Schedule::new(63, &[max_63 - 1, max_63])?;
    assert_eq!(
        wide.range(0),
        Some(Range {
            first: 0,
            last: max_63 - 1
        })
    );
    assert_eq!(
        wide.range(1),
        Some(Range {
            first: max_63,
            last: max_63
        })
    );
    assert_eq!(wide.band_index(max_63)?, 1);
    assert!(wide.band_index(1u64 << 63).is_err());
    assert_eq!(
        wide.range_for_label(&wide.label(1).unwrap()),
        Some(Range {
            first: max_63,
            last: max_63,
        })
    );

    // Canonical label sorting matches ascending numeric order even across digit boundaries.
    let small = Schedule::new(4, &[2, 9, 15])?;
    let labels = small.labels();
    let mut sorted = labels.clone();
    sorted.sort();
    assert_eq!(labels, sorted);
    assert_eq!(
        labels,
        vec![
            "hdk-band-v1/4/00-02",
            "hdk-band-v1/4/03-09",
            "hdk-band-v1/4/10-15",
        ]
    );
    assert_eq!(small.index_for_label("hdk-band-v1/4/03-09"), Some(1));
    assert_eq!(small.index_for_label("hdk-band-v1/4/3-9"), None);
    assert_eq!(small.index_for_label("hdk-band-v1/4/+3-09"), None);
    assert_eq!(small.index_for_label("hdk-band-v1/5/03-09"), None);
    assert_eq!(small.index_for_label("hdk-band-v1/4/00-09"), None);

    // Payout vector count and non-empty checks.
    let script = payout_script(Profile::Typed)?;
    let one_out = vec![tx_out(NET_PAYOUT_SATS, &script)];
    assert!(
        schedule
            .payouts(&[one_out.clone(), one_out.clone()])
            .is_err()
    );
    assert!(
        schedule
            .payouts(&[one_out.clone(), Vec::new(), one_out.clone(), one_out])
            .is_err()
    );
    Ok(())
}

#[test]
fn exhaustive_65536_price_parity_with_numeric_payouts() -> Result<()> {
    let payouts = sweep_payouts(Profile::Typed)?;
    let numeric_bands: Vec<Band> = SWEEP_ENDS
        .iter()
        .zip(&payouts)
        .map(|(&through, outputs)| Band {
            through,
            outputs: outputs.clone(),
        })
        .collect();
    let schedule = Schedule::from_numeric(BITS, &numeric_bands)?;
    assert_eq!(schedule, Schedule::new(BITS, &SWEEP_ENDS)?);

    let band_menu = schedule.payouts(&payouts)?;
    let numeric_menu = numeric::payouts(BITS, &numeric_bands)?;
    assert_eq!(band_menu.len(), 4);
    assert_eq!(numeric_menu.len(), 34);

    for price in 0..PRICE_COUNT {
        let range = schedule.range_for(price)?;
        assert!(range.contains(price));
        let band_label = schedule.label_for(price)?;
        assert_eq!(schedule.range_for_label(&band_label), Some(range));
        let band_outs = band_menu.get(&band_label).context("missing band label")?;

        let binary = format!("{price:016b}");
        let numeric_outs = numeric_menu
            .iter()
            .find(|(prefix, _)| binary.starts_with(prefix.as_str()))
            .map(|(_, outs)| outs)
            .context("missing numeric prefix")?;
        assert_eq!(band_outs, numeric_outs, "payout mismatch at price {price}");
    }

    // Also verify parity on a piecewise linear curve compiled via numeric::linear_bands.
    let linear = numeric::linear_bands(
        8,
        &[(0, 0), (50, 0), (200, 99_000), (255, 99_000)],
        9_000,
        99_000,
        [
            payout_script(Profile::Typed)?,
            payout_script(Profile::Typed)?,
        ],
        32,
    )?;
    let linear_schedule = Schedule::from_numeric(8, &linear)?;
    let linear_outs: Vec<Vec<TxOut>> = linear.iter().map(|b| b.outputs.clone()).collect();
    let linear_band_menu = linear_schedule.payouts(&linear_outs)?;
    let linear_num_menu = numeric::payouts(8, &linear)?;
    for value in 0u64..256 {
        let bl = linear_schedule.label_for(value)?;
        let binary = format!("{value:08b}");
        let no = linear_num_menu
            .iter()
            .find(|(prefix, _)| binary.starts_with(prefix.as_str()))
            .map(|(_, outs)| outs)
            .context("missing linear numeric prefix")?;
        assert_eq!(linear_band_menu.get(&bl), Some(no));
    }
    Ok(())
}

#[test]
fn two_of_three_in_band_disagreement_vs_numeric_unreachable() -> Result<()> {
    let dir = TempDir::new("inband")?;
    let oracles = fresh_oracles(3)?;
    let payouts = sweep_payouts(Profile::Typed)?;
    let schedule = Schedule::new(BITS, &SWEEP_ENDS)?;
    let external = external_digest(b"in-band-disagreement");

    let numeric_contract =
        build_numeric_contract(Profile::Typed, BITS, &SWEEP_ENDS, &payouts, 2, &oracles)?;
    let band_contract =
        build_band_contract(Profile::Typed, &external, &schedule, &payouts, 2, &oracles)?;

    // Exact PRICE-SWEEP.md triple: 16,383 / 16,384 / 18,432 all pay `sell` (0..=19,999).
    let numeric_event = numeric_contract.ready.offer().terms.event_id;
    let mut num_collector = numeric_contract.ready.collector();
    for (i, price) in [16_383u64, 16_384, 18_432].into_iter().enumerate() {
        let obs = numeric::decide(
            &dir.path().join(format!("num-{i}")),
            &numeric_contract.oracle_keys[i],
            &numeric_event,
            BITS,
            price,
            announcement_for(&numeric_contract.ready, i),
        )?;
        num_collector.record_numeric(i, obs)?;
    }
    assert_eq!(
        num_collector.status(),
        Status::Unreachable {
            pending_oracles: vec![]
        }
    );

    // Under `bands`, all three independently map their local integers to 00000-19999.
    let mut band_collector = band_contract.ready.collector();
    let sell_label = schedule.label(0).unwrap();
    let mut votes = Vec::new();
    for (i, price) in [16_383u64, 16_384, 18_432].into_iter().enumerate() {
        let vote = bands::decide(
            &dir.path().join(format!("band-{i}")),
            &band_contract.oracle_keys[i],
            &external,
            &schedule,
            price,
            announcement_for(&band_contract.ready, i),
        )?;
        assert_eq!(vote.label, sell_label);
        assert_eq!(
            band_collector.record_named(i, &vote.label, vote.opening)?,
            Delivery::Accepted {
                outcome: sell_label.clone()
            }
        );
        votes.push((i, vote.opening));
    }

    let Status::Ready(selection) = band_collector.status() else {
        bail!("expected VerifiedContract in bands mode");
    };
    assert_eq!(selection.outcome, sell_label);
    assert_eq!(selection.selected_oracles, vec![0, 1]);
    assert_eq!(selection.supporting_oracles, vec![0, 1, 2]);
    assert!(!selection.competing_quorum_still_possible);

    let tx_from_receipt = selection.receipt.settle(&band_contract.ready)?;
    let tx_from_quorum = band_contract
        .ready
        .settle_quorum(&sell_label, &votes[..2])?;
    assert_eq!(serialize(&tx_from_receipt), serialize(&tx_from_quorum));
    assert_eq!(tx_from_receipt.output, payouts[0]);
    assert_eq!(
        tx_from_receipt.vsize(),
        band_contract.estimate.exits[0].threshold_vbytes
    );

    let spend = band_contract.ready.identify_spend(&tx_from_receipt, None)?;
    assert_eq!(
        spend,
        Spend::Outcome {
            label: sell_label.clone(),
            oracles: vec![0, 1],
        }
    );
    assert_eq!(
        schedule.range_for_label(&sell_label),
        Some(Range {
            first: 0,
            last: 19_999,
        })
    );

    // 3-of-3 witness also settles and matches all_vbytes estimate.
    let tx_all = band_contract.ready.settle_quorum(&sell_label, &votes)?;
    assert_eq!(tx_all.vsize(), band_contract.estimate.exits[0].all_vbytes);
    assert_eq!(
        band_contract.ready.identify_spend(&tx_all, None)?,
        Spend::Outcome {
            label: sell_label,
            oracles: vec![0, 1, 2],
        }
    );

    // Also verify the 16-bit exact-leaf pair {29,999, 30,000} inside margin_30_70.
    let margin_label = schedule.label(2).unwrap();
    let mut c2 = band_contract.ready.collector();
    let v0 = bands::decide(
        &dir.path().join("m-0"),
        &band_contract.oracle_keys[0],
        &external,
        &schedule,
        29_999,
        announcement_for(&band_contract.ready, 0),
    )?;
    let v1 = bands::decide(
        &dir.path().join("m-1"),
        &band_contract.oracle_keys[1],
        &external,
        &schedule,
        30_000,
        announcement_for(&band_contract.ready, 1),
    )?;
    c2.record_named(0, &v0.label, v0.opening)?;
    c2.record_named(1, &v1.label, v1.opening)?;
    let Status::Ready(sel2) = c2.status() else {
        bail!("expected VerifiedContract for 29,999 and 30,000 inside margin_30_70");
    };
    assert_eq!(sel2.outcome, margin_label);
    assert_eq!(
        sel2.receipt.settle(&band_contract.ready)?.output,
        payouts[2]
    );
    Ok(())
}

#[test]
fn true_economic_boundary_disagreement_and_three_way_split() -> Result<()> {
    let dir = TempDir::new("boundary")?;
    let oracles = fresh_oracles(3)?;
    let payouts = sweep_payouts(Profile::Typed)?;
    let schedule = Schedule::new(BITS, &SWEEP_ENDS)?;
    let external = external_digest(b"economic-boundary");
    let contract =
        build_band_contract(Profile::Typed, &external, &schedule, &payouts, 2, &oracles)?;

    // True economic boundary straddle: 19,999 (sell) vs 20,000 (margin_70_30) -> Pending.
    let mut collector = contract.ready.collector();
    let v0 = bands::decide(
        &dir.path().join("b-0"),
        &contract.oracle_keys[0],
        &external,
        &schedule,
        19_999,
        announcement_for(&contract.ready, 0),
    )?;
    let v1 = bands::decide(
        &dir.path().join("b-1"),
        &contract.oracle_keys[1],
        &external,
        &schedule,
        20_000,
        announcement_for(&contract.ready, 1),
    )?;
    collector.record_named(0, &v0.label, v0.opening)?;
    collector.record_named(1, &v1.label, v1.opening)?;
    assert_eq!(
        collector.status(),
        Status::Pending {
            needed: 1,
            pending_oracles: vec![2],
        }
    );

    // Third oracle reports 24,999 (same economic band as 20,000) -> resolves cleanly to margin_70_30.
    let v2 = bands::decide(
        &dir.path().join("b-2"),
        &contract.oracle_keys[2],
        &external,
        &schedule,
        24_999,
        announcement_for(&contract.ready, 2),
    )?;
    collector.record_named(2, &v2.label, v2.opening)?;
    let Status::Ready(sel) = collector.status() else {
        bail!("expected VerifiedContract after third oracle broke tie");
    };
    assert_eq!(sel.outcome, schedule.label(1).unwrap());
    assert_eq!(sel.selected_oracles, vec![1, 2]);
    let tx = sel.receipt.settle(&contract.ready)?;
    assert_eq!(tx.output, payouts[1]);

    // 3-way economic split: 19,999 (sell), 20,000 (margin_70_30), 25,000 (margin_30_70) -> Unreachable.
    let mut split = contract.ready.collector();
    for (i, price) in [19_999u64, 20_000, 25_000].into_iter().enumerate() {
        let vote = bands::decide(
            &dir.path().join(format!("split-{i}")),
            &contract.oracle_keys[i],
            &external,
            &schedule,
            price,
            announcement_for(&contract.ready, i),
        )?;
        split.record_named(i, &vote.label, vote.opening)?;
    }
    assert_eq!(
        split.status(),
        Status::Unreachable {
            pending_oracles: vec![]
        }
    );
    Ok(())
}

#[test]
fn replay_across_changed_schedule_and_event_digest_rejected() -> Result<()> {
    let dir = TempDir::new("replay")?;
    let oracles = fresh_oracles(3)?;
    let payouts = sweep_payouts(Profile::Typed)?;
    let external = external_digest(b"shared-external-event");
    let other_external = external_digest(b"different-nonce-or-time");

    let sched_a = Schedule::new(BITS, &[19_999, 24_999, 30_000, 65_535])?;
    // Identical band 0 (`0..=19,999`) and band 3 (`30,001..=65,535`), shifted middle boundary.
    let sched_b = Schedule::new(BITS, &[19_999, 25_000, 30_000, 65_535])?;

    assert_eq!(sched_a.label(0), sched_b.label(0));
    assert_ne!(sched_a.event_id(&external), sched_b.event_id(&external));
    assert_ne!(
        sched_a.event_id(&external),
        sched_a.event_id(&other_external)
    );

    // Bit-width change also changes event_id.
    let sched_8 = Schedule::new(8, &[127, 255])?;
    let sched_9 = Schedule::new(9, &[127, 511])?;
    assert_ne!(sched_8.event_id(&external), sched_9.event_id(&external));

    let contract_a =
        build_band_contract(Profile::Typed, &external, &sched_a, &payouts, 2, &oracles)?;
    let contract_b =
        build_band_contract(Profile::Typed, &external, &sched_b, &payouts, 2, &oracles)?;
    let contract_other_ext = build_band_contract(
        Profile::Typed,
        &other_external,
        &sched_a,
        &payouts,
        2,
        &oracles,
    )?;

    // Announcement from sched_a cannot verify under sched_b or other_external.
    let ann_a0 = announcement_for(&contract_a.ready, 0);
    assert!(
        sched_b
            .verify_announcement(oracles[0].1.public_key(), &external, ann_a0)
            .is_err()
    );
    assert!(
        sched_a
            .verify_announcement(oracles[0].1.public_key(), &other_external, ann_a0)
            .is_err()
    );
    assert!(
        sched_b
            .verify_offer(&external, contract_a.ready.offer())
            .is_err()
    );
    assert!(
        sched_a
            .verify_offer(&other_external, contract_a.ready.offer())
            .is_err()
    );

    // Numeric offer is rejected by Schedule::verify_offer.
    let numeric_contract =
        build_numeric_contract(Profile::Typed, BITS, &SWEEP_ENDS, &payouts, 2, &oracles)?;
    assert!(
        sched_a
            .verify_offer(&external, numeric_contract.ready.offer())
            .is_err()
    );

    // Valid openings for band 0 (`0..=19,999`) under sched_a are rejected on sched_b & other_external.
    let mut votes_a = Vec::new();
    for i in 0..2 {
        let vote = bands::decide(
            &dir.path().join(format!("a-{i}")),
            &contract_a.oracle_keys[i],
            &external,
            &sched_a,
            18_000 + i as u64,
            announcement_for(&contract_a.ready, i),
        )?;
        votes_a.push((i, vote));
    }
    let shared_label = &votes_a[0].1.label;
    assert_eq!(shared_label, &sched_b.label(0).unwrap());

    let mut collector_b = contract_b.ready.collector();
    assert!(
        collector_b
            .record_named(0, shared_label, votes_a[0].1.opening)
            .is_err()
    );
    assert!(
        contract_b
            .ready
            .settle_quorum(
                shared_label,
                &[(0, votes_a[0].1.opening), (1, votes_a[1].1.opening)],
            )
            .is_err()
    );
    assert!(
        Receipt::Quorum {
            label: shared_label.clone(),
            votes: vec![(0, votes_a[0].1.opening), (1, votes_a[1].1.opening)],
        }
        .settle(&contract_b.ready)
        .is_err()
    );

    let mut collector_other = contract_other_ext.ready.collector();
    assert!(
        collector_other
            .record_named(0, shared_label, votes_a[0].1.opening)
            .is_err()
    );
    Ok(())
}

#[test]
fn independent_oracle_persistence_idempotency_and_conflict() -> Result<()> {
    let dir = TempDir::new("oracle-state")?;
    let schedule = Schedule::new(BITS, &SWEEP_ENDS)?;
    let external = external_digest(b"oracle-persistence");
    let key = fresh_bytes()?;
    let signer = StatelessKey::fresh()?;
    let announcement = bands::announce(&key, &signer, &external, &schedule)?;
    schedule.verify_announcement(signer.public_key(), &external, &announcement)?;

    // Invalid calls fail closed without consuming the event directory.
    assert!(
        bands::decide(
            dir.path(),
            &key,
            &external,
            &schedule,
            PRICE_COUNT,
            &announcement
        )
        .is_err()
    );
    let mut bad_ann = announcement.clone();
    bad_ann.commitments.values_mut().next().unwrap()[0] ^= 1;
    assert!(bands::decide(dir.path(), &key, &external, &schedule, 100, &bad_ann).is_err());
    let mut trimmed = announcement.clone();
    trimmed.commitments.remove(&schedule.label(3).unwrap());
    assert!(bands::decide(dir.path(), &key, &external, &schedule, 100, &trimmed).is_err());

    // First valid decision persists; retries with same or different integer in SAME band succeed.
    let first = bands::decide(
        dir.path(),
        &key,
        &external,
        &schedule,
        16_383,
        &announcement,
    )?;
    let retry_same = bands::decide(
        dir.path(),
        &key,
        &external,
        &schedule,
        16_383,
        &announcement,
    )?;
    let retry_in_band = bands::decide(
        dir.path(),
        &key,
        &external,
        &schedule,
        19_999,
        &announcement,
    )?;
    assert_eq!(first, retry_same);
    assert_eq!(first, retry_in_band);

    // Retry with an integer in a DIFFERENT band fails closed.
    assert!(
        bands::decide(
            dir.path(),
            &key,
            &external,
            &schedule,
            20_000,
            &announcement
        )
        .is_err()
    );

    // Opening JSON round-trip.
    let opening_json = serde_json::to_vec(&first)?;
    let decoded: Opening = serde_json::from_slice(&opening_json)?;
    assert_eq!(decoded, first);

    // Equivocating oracle (using two separate directories to simulate key misuse) is caught by Collector.
    let oracles = vec![
        (key, signer),
        (fresh_bytes()?, StatelessKey::fresh()?),
        (fresh_bytes()?, StatelessKey::fresh()?),
    ];
    let payouts = sweep_payouts(Profile::Typed)?;
    let contract =
        build_band_contract(Profile::Typed, &external, &schedule, &payouts, 2, &oracles)?;
    let mut collector = contract.ready.collector();
    let ann0 = announcement_for(&contract.ready, 0);
    let eq_sell = bands::decide(
        &dir.path().join("eq-a"),
        &contract.oracle_keys[0],
        &external,
        &schedule,
        5_000,
        ann0,
    )?;
    let eq_repay = bands::decide(
        &dir.path().join("eq-b"),
        &contract.oracle_keys[0],
        &external,
        &schedule,
        40_000,
        ann0,
    )?;
    assert!(matches!(
        collector.record_named(0, &eq_sell.label, eq_sell.opening)?,
        Delivery::Accepted { .. }
    ));
    assert!(matches!(
        collector.record_named(0, &eq_repay.label, eq_repay.opening)?,
        Delivery::Conflicted { .. }
    ));
    assert_eq!(collector.diagnostics().conflicts.len(), 1);
    assert_eq!(collector.diagnostics().conflicts[0].oracle, 0);
    Ok(())
}

#[test]
fn snapshot_restore_settlement_parity_and_size_comparison() -> Result<()> {
    let dir = TempDir::new("parity")?;
    let schedule = Schedule::new(BITS, &SWEEP_ENDS)?;

    for profile in [Profile::Typed, Profile::HashCover] {
        let oracles = fresh_oracles(3)?;
        let payouts = sweep_payouts(profile)?;
        let external = external_digest(match profile {
            Profile::Typed => b"parity-typed",
            Profile::HashCover => b"parity-hashcover",
        });

        let band_c = build_band_contract(profile, &external, &schedule, &payouts, 2, &oracles)?;
        let num_c = build_numeric_contract(profile, BITS, &SWEEP_ENDS, &payouts, 2, &oracles)?;

        // Bands has a ~3x smaller archive and >2.4x smaller worst-case exit vsize than numeric.
        assert!(band_c.estimate.archive_bytes * 2 < num_c.estimate.archive_bytes);
        let band_min_2 = band_c
            .estimate
            .exits
            .iter()
            .map(|e| e.threshold_vbytes)
            .min()
            .unwrap();
        let band_max_2 = band_c
            .estimate
            .exits
            .iter()
            .map(|e| e.threshold_vbytes)
            .max()
            .unwrap();
        let num_min_2 = num_c
            .estimate
            .exits
            .iter()
            .map(|e| e.threshold_vbytes)
            .min()
            .unwrap();
        let num_max_2 = num_c
            .estimate
            .exits
            .iter()
            .map(|e| e.threshold_vbytes)
            .max()
            .unwrap();
        assert!(band_min_2 < num_min_2);
        assert!(band_max_2 * 2 < num_max_2);

        // Out-of-order deliveries + duplicate + snapshot round-trip + restore_pinned parity.
        let v0 = bands::decide(
            &dir.path().join(format!("{profile:?}-0")),
            &band_c.oracle_keys[0],
            &external,
            &schedule,
            25_000,
            announcement_for(&band_c.ready, 0),
        )?;
        let v2 = bands::decide(
            &dir.path().join(format!("{profile:?}-2")),
            &band_c.oracle_keys[2],
            &external,
            &schedule,
            30_000,
            announcement_for(&band_c.ready, 2),
        )?;

        let mut c_forward = band_c.ready.collector();
        c_forward.record_named(0, &v0.label, v0.opening)?;
        let mid_snap = c_forward.export_json()?;
        let restored_ready = VerifiedContract::restore_pinned(
            &band_c.frame,
            band_c.ready.id(),
            band_c.ready.outpoint(),
            band_c.ready.collateral(),
        )?;
        let mut c_resumed = Collector::import_json(&restored_ready, &mid_snap)?;
        assert_eq!(
            c_resumed.status(),
            Status::Pending {
                needed: 1,
                pending_oracles: vec![1, 2],
            }
        );
        assert!(matches!(
            c_resumed.record_named(0, &v0.label, v0.opening)?,
            Delivery::Duplicate { .. }
        ));
        c_resumed.record_named(2, &v2.label, v2.opening)?;

        let mut c_reverse = band_c.ready.collector();
        c_reverse.record_named(2, &v2.label, v2.opening)?;
        c_reverse.record_named(0, &v0.label, v0.opening)?;

        assert_eq!(c_resumed.export_json()?, c_reverse.export_json()?);
        let Status::Ready(sel_resumed) = c_resumed.status() else {
            bail!("expected VerifiedContract from resumed collector");
        };
        let Status::Ready(sel_reverse) = c_reverse.status() else {
            bail!("expected VerifiedContract from reverse collector");
        };
        assert_eq!(sel_resumed, sel_reverse);

        let tx_resumed = sel_resumed.receipt.settle(&restored_ready)?;
        let tx_reverse = sel_reverse.receipt.settle(&band_c.ready)?;
        assert_eq!(serialize(&tx_resumed), serialize(&tx_reverse));
        assert_eq!(tx_resumed.output, payouts[2]);
        assert_eq!(
            tx_resumed.vsize(),
            band_c.estimate.exits[2].threshold_vbytes
        );
        assert_eq!(
            restored_ready.identify_spend(&tx_resumed, None)?,
            Spend::Outcome {
                label: schedule.label(2).unwrap(),
                oracles: vec![0, 2],
            }
        );
    }
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn interoperates_with_existing_hdk_oracle_binary() -> Result<()> {
    use std::process::Command;

    let dir = TempDir::new("cli-oracle")?;
    let oracle_dir = dir.path().join("oracle0");
    let labels_path = dir.path().join("labels.json");
    let schedule = Schedule::new(BITS, &SWEEP_ENDS)?;
    let external = external_digest(b"cli-interop");
    let event_hex = hex::encode(schedule.event_id(&external));
    fs::write(&labels_path, serde_json::to_vec(&schedule.labels())?)?;

    let init = Command::new(env!("CARGO_BIN_EXE_hdk-oracle"))
        .args(["init"])
        .arg(&oracle_dir)
        .output()?;
    assert!(
        init.status.success(),
        "{:?}",
        String::from_utf8_lossy(&init.stderr)
    );
    let oracle_key: hdk::signing::Key = serde_json::from_slice(&init.stdout)?;

    let ann_out = Command::new(env!("CARGO_BIN_EXE_hdk-oracle"))
        .args(["announce"])
        .arg(&oracle_dir)
        .arg(&event_hex)
        .arg("--labels")
        .arg(&labels_path)
        .output()?;
    assert!(
        ann_out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&ann_out.stderr)
    );
    let announcement: Announcement = serde_json::from_slice(&ann_out.stdout)?;
    schedule.verify_announcement(oracle_key, &external, &announcement)?;

    let chosen_label = schedule.label_for(18_432)?;
    let dec_out = Command::new(env!("CARGO_BIN_EXE_hdk-oracle"))
        .args(["decide"])
        .arg(&oracle_dir)
        .arg(&event_hex)
        .args(["--label", &chosen_label])
        .output()?;
    assert!(
        dec_out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&dec_out.stderr)
    );
    let receipt: Receipt = serde_json::from_slice(&dec_out.stdout)?;

    // Build a 1-of-1 contract with the CLI oracle's announcement and settle using its receipt.
    let payouts = sweep_payouts(Profile::Typed)?;
    let outcomes = schedule.payouts(&payouts)?;
    let terms = Terms {
        profile: Profile::Typed,
        event_id: schedule.event_id(&external),
        oracle: oracle_key,
        source: OutPoint::new(Txid::from_byte_array(fresh_bytes()?), 0),
        reserve: None,
        locked_sats: LOCKED_SATS,
        exit_fee_sats: EXIT_FEE_SATS,
        outcomes,
        timeout: None,
    };
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement,
        policy: None,
    })?;
    schedule.verify_offer(&external, &offer)?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
    let ready = contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        id,
    )?;

    let tx = receipt.settle(&ready)?;
    assert_eq!(tx.output, payouts[0]);
    assert_eq!(
        ready.identify_spend(&tx, None)?,
        Spend::Outcome {
            label: chosen_label,
            oracles: vec![0],
        }
    );
    Ok(())
}
