//! Offline asynchronous quorum collection example using synthesized data only.
//!
//! Demonstrates fresh typed multi-oracle announcements, out-of-order delivery,
//! idempotent duplicates, strict separation of non-matching numeric prefixes
//! with identical payouts, compact `Receipt::settle` verification, and the
//! finality limits of observing only a subset of oracles.
use anyhow::{Result, ensure};
use hdk::{
    bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid, hashes::Hash},
    contract::{
        self, Archive, PartyKeys, Terms,
        collector::{Delivery, Status},
        events::Policy,
    },
    numeric::{self, Band},
    oracle::Digest,
    p2mr::{self, Profile},
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use std::fs;

fn fresh_bytes() -> Result<Digest> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

fn payout_script(profile: Profile) -> Result<ScriptBuf> {
    p2mr::payout(
        profile,
        StatelessKey::fresh()?.public_key(),
        StatelessKey::fresh()?.public_key(),
    )
}

fn main() -> Result<()> {
    // 8-bit 2-of-4 numeric contract where 0..=199 all pay identical `sell` outputs,
    // split across three binary prefixes: "0" (0..=127), "10" (128..=191), "11000" (192..=199).
    let bits = 8u8;
    let profile = Profile::HashCover;
    let event_id = fresh_bytes()?;
    let sell = vec![TxOut {
        value: Amount::from_sat(99_000),
        script_pubkey: payout_script(profile)?,
    }];
    let repay = vec![TxOut {
        value: Amount::from_sat(99_000),
        script_pubkey: payout_script(profile)?,
    }];
    let outcomes = numeric::payouts(
        bits,
        &[
            Band {
                through: 199,
                outputs: sell,
            },
            Band {
                through: 255,
                outputs: repay,
            },
        ],
    )?;

    let mut oracle_keys = Vec::new();
    let mut announcements = Vec::new();
    for _ in 0..4 {
        let key = fresh_bytes()?;
        let signer = StatelessKey::fresh()?;
        let announcement = numeric::announce(&key, &signer, &event_id, bits)?;
        oracle_keys.push(key);
        announcements.push((signer.public_key(), announcement));
    }

    let (primary_key, primary_announcement) = announcements.remove(0);
    let terms = Terms {
        profile,
        event_id,
        oracle: primary_key,
        source: OutPoint::new(Txid::from_byte_array(fresh_bytes()?), 0),
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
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
            threshold: 2,
            additional: announcements,
            bits: Some(bits),
        }),
    })?;

    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
    let frame = wire::encode(&Archive {
        offer,
        accept,
        sign,
    })?;
    let ready = contract::verify_signed_contract(wire::decode(&frame, id)?, id)?;

    let folder =
        std::env::temp_dir().join(format!("hdk-quorum-example-{:016x}", getrandom::u64()?));
    fs::create_dir(&folder)?;
    let run = (|| -> Result<()> {
        let offer = &ready.archive().offer;
        let policy = offer.policy.as_ref().expect("quorum policy");
        let announcement = |i: usize| {
            if i == 0 {
                &offer.announcement
            } else {
                &policy.additional[i - 1].1
            }
        };
        let decide = |i: usize, value: u64| {
            numeric::decide(
                &folder.join(format!("oracle-{i}")),
                &oracle_keys[i],
                &event_id,
                bits,
                value,
                announcement(i),
            )
        };

        // Oracles 0 and 2 observe values in prefix "0" (100 and 120).
        // Oracles 1 and 3 observe values in prefix "10" (150 and 160), which pay the exact
        // same outputs as prefix "0" but use a different P2MR exit leaf.
        let obs0 = decide(0, 100)?;
        let obs1 = decide(1, 150)?;
        let obs2 = decide(2, 120)?;
        let obs3 = decide(3, 160)?;

        let mut collector = ready.collector();
        // Out-of-order deliveries: oracle 2 ("0") and oracle 1 ("10") never mix despite identical payouts.
        ensure!(matches!(
            collector.record_numeric(2, obs2.clone())?,
            Delivery::Accepted { ref outcome } if outcome == "0"
        ));
        ensure!(matches!(
            collector.record_numeric(2, obs2)?,
            Delivery::Duplicate { ref outcome } if outcome == "0"
        ));
        ensure!(matches!(
            collector.record_numeric(1, obs1)?,
            Delivery::Accepted { ref outcome } if outcome == "10"
        ));
        ensure!(matches!(
            collector.status(),
            Status::Pending { needed: 1, .. }
        ));

        // Oracle 0 completes a 2-of-4 quorum for prefix "0".
        collector.record_numeric(0, obs0)?;
        let Status::Ready(selection) = collector.status() else {
            anyhow::bail!("expected VerifiedContract status after 2 matching votes");
        };
        let exit = selection.receipt.settle(&ready)?;
        println!(
            "Observed subset ready: prefix={:?}, selected_oracles={:?}, exit_vsize={} vB, competing_quorum_still_possible={}",
            selection.outcome,
            selection.selected_oracles,
            exit.vsize(),
            selection.competing_quorum_still_possible,
        );

        // Finality limit demonstration: because threshold (2) <= n / 2 (4 / 2), observing
        // only {0, 1, 2} could not rule out oracle 3 completing prefix "10". Once oracle 3
        // arrives, both exit leaves are spendable and the collector refuses to pick a winner.
        collector.record_numeric(3, obs3)?;
        let Status::Competing { outcomes } = collector.status() else {
            anyhow::bail!("expected Competing status once prefix 10 also reached threshold");
        };
        let competing_labels: Vec<&str> = outcomes.iter().map(|t| t.outcome.as_str()).collect();
        println!(
            "After final oracle arrived: competing spendable prefixes={competing_labels:?} (settlement requires chain confirmation for finality)."
        );
        Ok(())
    })();
    let _ = fs::remove_dir_all(&folder);
    run
}
