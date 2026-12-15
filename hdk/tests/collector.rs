//! Integration tests for asynchronous quorum collection over verified HDK contracts.
use anyhow::Result;
use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid, hashes::Hash};
use hdk::{
    contract::{
        self, Archive, PartyKeys, Terms, VerifiedContract,
        collector::{
            Collector, Conflict, Delivery, Evidence, NamedVote, NumericVote, SNAPSHOT_VERSION,
            Snapshot, Status, Tally,
        },
        events::{Policy, Receipt},
    },
    numeric::{self, Band, Observation},
    oracle::{self, Digest},
    p2mr::{self, Profile},
    signing::{ExitSigner, Key, Mode, StatelessKey},
    wire,
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

struct OracleFixture {
    key: Digest,
    public_key: Key,
}

struct ContractFixture {
    ready: VerifiedContract,
    event_id: Digest,
    oracles: Vec<OracleFixture>,
    sell_outputs: Vec<TxOut>,
    repay_outputs: Vec<TxOut>,
}

fn fresh_bytes() -> Result<Digest> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

fn payout_script() -> Result<ScriptBuf> {
    p2mr::payout(
        Profile::Typed,
        StatelessKey::fresh()?.public_key(),
        StatelessKey::fresh()?.public_key(),
    )
}

fn payout_output(sats: u64) -> Result<TxOut> {
    Ok(TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: payout_script()?,
    })
}

fn fresh_named_contract(
    oracle_count: usize,
    threshold: u8,
    labels: &[&str],
) -> Result<ContractFixture> {
    let event_id = fresh_bytes()?;
    let repay_outputs = vec![payout_output(99_000)?];
    let sell_outputs = vec![payout_output(80_000)?, payout_output(19_000)?];
    let mut outcomes = BTreeMap::new();
    for &label in labels {
        let outputs = if label == "repay" {
            repay_outputs.clone()
        } else {
            sell_outputs.clone()
        };
        outcomes.insert(label.to_owned(), outputs);
    }

    let mut oracles = Vec::with_capacity(oracle_count);
    let mut announcements = Vec::with_capacity(oracle_count);
    for _ in 0..oracle_count {
        let key = fresh_bytes()?;
        let signer = StatelessKey::fresh()?;
        let announcement = oracle::announce(&key, &signer, &event_id, outcomes.keys())?;
        oracles.push(OracleFixture {
            key,
            public_key: signer.public_key(),
        });
        announcements.push((signer.public_key(), announcement));
    }

    let (primary_key, primary_announcement) = announcements.remove(0);
    let terms = Terms {
        profile: Profile::Typed,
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
    let borrower_party = PartyKeys::new(&borrower, &StatelessKey::fresh()?);
    let lender_party = PartyKeys::new(&lender, &StatelessKey::fresh()?);

    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: borrower_party,
        lender: lender_party,
        announcement: primary_announcement,
        policy: (oracle_count != 1 || threshold != 1).then_some(Policy {
            threshold,
            additional: announcements,
            bits: None,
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

    Ok(ContractFixture {
        ready,
        event_id,
        oracles,
        sell_outputs,
        repay_outputs,
    })
}

fn fresh_numeric_contract(
    bits: u8,
    split_through: u64,
    oracle_count: usize,
    threshold: u8,
) -> Result<ContractFixture> {
    let event_id = fresh_bytes()?;
    let sell_outputs = vec![payout_output(80_000)?, payout_output(19_000)?];
    let repay_outputs = vec![payout_output(99_000)?];
    let max_value = (1u64 << bits) - 1;
    let outcomes = numeric::payouts(
        bits,
        &[
            Band {
                through: split_through,
                outputs: sell_outputs.clone(),
            },
            Band {
                through: max_value,
                outputs: repay_outputs.clone(),
            },
        ],
    )?;

    let mut oracles = Vec::with_capacity(oracle_count);
    let mut announcements = Vec::with_capacity(oracle_count);
    for _ in 0..oracle_count {
        let key = fresh_bytes()?;
        let signer = StatelessKey::fresh()?;
        let announcement = numeric::announce(&key, &signer, &event_id, bits)?;
        oracles.push(OracleFixture {
            key,
            public_key: signer.public_key(),
        });
        announcements.push((signer.public_key(), announcement));
    }

    let (primary_key, primary_announcement) = announcements.remove(0);
    let terms = Terms {
        profile: Profile::Typed,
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
            threshold,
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

    Ok(ContractFixture {
        ready,
        event_id,
        oracles,
        sell_outputs,
        repay_outputs,
    })
}

impl ContractFixture {
    fn announcement(&self, oracle: usize) -> &oracle::Announcement {
        let offer = &self.ready.archive().offer;
        if oracle == 0 {
            &offer.announcement
        } else {
            &offer.policy.as_ref().unwrap().additional[oracle - 1].1
        }
    }

    fn named_opening(&self, oracle: usize, label: &str) -> Digest {
        oracle::opening(&self.oracles[oracle].key, &self.event_id, label)
    }

    fn numeric_observation(&self, dir: &Path, oracle: usize, value: u64) -> Result<Observation> {
        let bits = self
            .ready
            .archive()
            .offer
            .policy
            .as_ref()
            .unwrap()
            .bits
            .unwrap();
        numeric::decide(
            dir,
            &self.oracles[oracle].key,
            &self.event_id,
            bits,
            value,
            self.announcement(oracle),
        )
    }

    fn restore_ready(&self) -> Result<VerifiedContract> {
        let frame = wire::encode(self.ready.archive())?;
        let outpoint = self.ready.outpoint();
        let coin = &self.ready.funding().output[0];
        VerifiedContract::restore(&frame, outpoint, coin)
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn fresh(tag: &str) -> Result<Self> {
        let path =
            std::env::temp_dir().join(format!("hdk-collector-{tag}-{:016x}", getrandom::u64()?));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn child(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn named_single_oracle_emits_event_receipt_handles_duplicates_and_equivocation() -> Result<()> {
    let fx = fresh_named_contract(1, 1, &["repay", "liquidate"])?;
    let mut collector = fx.ready.collector();

    assert_eq!(collector.threshold(), 1);
    assert_eq!(collector.oracle_count(), 1);
    assert_eq!(collector.bits(), None);
    assert_eq!(collector.oracle_index(fx.oracles[0].public_key), Some(0));
    assert_eq!(
        collector.oracle_index(StatelessKey::fresh()?.public_key()),
        None
    );
    assert_eq!(
        collector.status(),
        Status::Pending {
            needed: 1,
            pending_oracles: vec![0],
        }
    );
    assert!(collector.receipt().is_err());

    // Invalid deliveries leave state untouched.
    assert!(
        collector
            .record_numeric(
                0,
                Observation {
                    value: 0,
                    openings: vec![],
                }
            )
            .is_err()
    );
    assert!(collector.record_named(1, "repay", [0u8; 32]).is_err());
    assert!(collector.record_named(0, "missing", [0u8; 32]).is_err());
    assert!(collector.record_named(0, "repay", [0u8; 32]).is_err());
    assert!(collector.diagnostics().tallies.is_empty());
    assert!(collector.diagnostics().conflicts.is_empty());

    let dir = TempDir::fresh("single-named")?;
    let repay_opening = oracle::decide(
        &dir.child("oracle0"),
        &fx.oracles[0].key,
        &fx.event_id,
        "repay",
        &fx.announcement(0).commitments,
    )?;

    assert_eq!(
        collector.record_named(0, "repay", repay_opening)?,
        Delivery::Accepted {
            outcome: "repay".to_owned(),
        }
    );
    assert_eq!(
        collector.record_named(0, "repay", repay_opening)?,
        Delivery::Duplicate {
            outcome: "repay".to_owned(),
        }
    );

    let Status::Ready(selection) = collector.status() else {
        panic!("expected VerifiedContract status");
    };
    assert_eq!(selection.outcome, "repay");
    assert_eq!(selection.selected_oracles, vec![0]);
    assert_eq!(selection.supporting_oracles, vec![0]);
    assert!(!selection.competing_quorum_still_possible);
    assert!(matches!(
        selection.receipt,
        Receipt::Event { ref label, opening } if label == "repay" && opening == repay_opening
    ));

    let via_receipt = selection.receipt.settle(&fx.ready)?;
    let via_collector = collector.settle(&fx.ready)?;
    assert_eq!(via_receipt, via_collector);
    assert_eq!(via_receipt, fx.ready.settle("repay", repay_opening)?);
    assert_eq!(via_receipt.output, fx.repay_outputs);

    // Simulated equivocation from the sole oracle makes both exits spendable.
    let liq_opening = fx.named_opening(0, "liquidate");
    assert_eq!(
        collector.record_named(0, "liquidate", liq_opening)?,
        Delivery::Conflicted {
            outcome: "liquidate".to_owned(),
        }
    );
    // Re-delivering either conflicting opening stays an idempotent duplicate.
    assert_eq!(
        collector.record_named(0, "repay", repay_opening)?,
        Delivery::Duplicate {
            outcome: "repay".to_owned(),
        }
    );

    assert_eq!(
        collector.status(),
        Status::Competing {
            outcomes: vec![
                Tally {
                    outcome: "liquidate".to_owned(),
                    oracles: vec![],
                    conflicted_oracles: vec![0],
                },
                Tally {
                    outcome: "repay".to_owned(),
                    oracles: vec![],
                    conflicted_oracles: vec![0],
                },
            ],
        }
    );
    assert!(collector.receipt().is_err());
    assert!(collector.settle(&fx.ready).is_err());
    assert_eq!(
        collector.diagnostics().conflicts,
        vec![Conflict {
            oracle: 0,
            outcomes: vec!["liquidate".to_owned(), "repay".to_owned()],
            values: vec![],
            responses: 2,
        }]
    );
    Ok(())
}

#[test]
fn named_quorum_selection_is_minimal_and_independent_of_delivery_order() -> Result<()> {
    let fx = fresh_named_contract(3, 2, &["repay", "liquidate"])?;
    let other = fresh_named_contract(3, 2, &["repay", "liquidate"])?;
    let openings: Vec<Digest> = (0..3).map(|i| fx.named_opening(i, "repay")).collect();

    let estimate = fx
        .ready
        .archive()
        .offer
        .estimate(Mode::Stateful, Mode::Stateful)?;
    let repay_size = estimate
        .exits
        .iter()
        .find(|exit| exit.label.as_deref() == Some("repay"))
        .unwrap();
    assert!(repay_size.threshold_vbytes < repay_size.all_vbytes);

    let permutations = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];

    let mut reference_status = None;
    let mut reference_diag = None;
    let mut reference_tx = None;

    for perm in permutations {
        let mut collector = Collector::new(&fx.ready);
        for &oracle in &perm {
            assert_eq!(
                collector.record_named(oracle, "repay", openings[oracle])?,
                Delivery::Accepted {
                    outcome: "repay".to_owned(),
                }
            );
            // Interleaved duplicate delivery is idempotent.
            assert_eq!(
                collector.record_named(oracle, "repay", openings[oracle])?,
                Delivery::Duplicate {
                    outcome: "repay".to_owned(),
                }
            );
        }

        let status = collector.status();
        let diag = collector.diagnostics();
        let receipt = collector.receipt()?;
        let tx = receipt.settle(&fx.ready)?;

        let Status::Ready(ref sel) = status else {
            panic!("expected VerifiedContract status");
        };
        assert_eq!(sel.outcome, "repay");
        assert_eq!(sel.selected_oracles, vec![0, 1]);
        assert_eq!(sel.supporting_oracles, vec![0, 1, 2]);
        assert!(!sel.competing_quorum_still_possible);
        assert!(matches!(
            receipt,
            Receipt::Quorum { ref label, ref votes }
                if label == "repay" && votes.len() == 2 && votes[0].0 == 0 && votes[1].0 == 1
        ));
        assert_eq!(tx.vsize(), repay_size.threshold_vbytes);
        assert_eq!(tx, collector.settle(&fx.ready)?);
        assert!(collector.settle(&other.ready).is_err());

        match &reference_status {
            None => {
                reference_status = Some(status);
                reference_diag = Some(diag);
                reference_tx = Some(tx);
            }
            Some(expected_status) => {
                assert_eq!(&status, expected_status);
                assert_eq!(&diag, reference_diag.as_ref().unwrap());
                assert_eq!(&tx, reference_tx.as_ref().unwrap());
            }
        }
    }

    // Two-of-three subset [2, 0] vs [0, 2] also yields identical compact receipts.
    let mut a = Collector::new(&fx.ready);
    a.record_named(2, "repay", openings[2])?;
    a.record_named(0, "repay", openings[0])?;

    let mut b = Collector::new(&fx.ready);
    b.record_named(0, "repay", openings[0])?;
    b.record_named(2, "repay", openings[2])?;

    assert_eq!(a.status(), b.status());
    assert_eq!(a.diagnostics(), b.diagnostics());
    let Status::Ready(sel) = a.status() else {
        panic!("expected VerifiedContract status");
    };
    assert_eq!(sel.selected_oracles, vec![0, 2]);
    assert!(!sel.competing_quorum_still_possible);
    assert_eq!(
        sel.receipt.settle(&fx.ready)?.vsize(),
        repay_size.threshold_vbytes
    );
    Ok(())
}

#[test]
fn split_votes_unreachable_and_simultaneous_competing_quorums() -> Result<()> {
    // Part A: 3-way split in a 2-of-3 contract becomes Unreachable.
    let fx3 = fresh_named_contract(3, 2, &["cancel", "liquidate", "repay"])?;
    let mut c3 = fx3.ready.collector();
    c3.record_named(0, "repay", fx3.named_opening(0, "repay"))?;
    assert_eq!(
        c3.status(),
        Status::Pending {
            needed: 1,
            pending_oracles: vec![1, 2],
        }
    );
    c3.record_named(1, "liquidate", fx3.named_opening(1, "liquidate"))?;
    assert_eq!(
        c3.status(),
        Status::Pending {
            needed: 1,
            pending_oracles: vec![2],
        }
    );
    c3.record_named(2, "cancel", fx3.named_opening(2, "cancel"))?;
    assert_eq!(
        c3.status(),
        Status::Unreachable {
            pending_oracles: vec![],
        }
    );
    assert!(c3.receipt().is_err());

    // Part B: 2-of-4 subset can still be overtaken by the remaining 2 oracles.
    let fx4 = fresh_named_contract(4, 2, &["liquidate", "repay"])?;
    let mut c4 = fx4.ready.collector();
    c4.record_named(0, "repay", fx4.named_opening(0, "repay"))?;
    c4.record_named(1, "repay", fx4.named_opening(1, "repay"))?;
    let Status::Ready(sel_subset) = c4.status() else {
        panic!("expected VerifiedContract after 2-of-4");
    };
    assert_eq!(sel_subset.outcome, "repay");
    assert_eq!(sel_subset.selected_oracles, vec![0, 1]);
    // Finality limit: oracles 2 and 3 can still form an honest competing quorum.
    assert!(sel_subset.competing_quorum_still_possible);

    c4.record_named(2, "liquidate", fx4.named_opening(2, "liquidate"))?;
    let Status::Ready(sel_after_three) = c4.status() else {
        panic!("expected VerifiedContract while only one outcome has threshold");
    };
    assert!(sel_after_three.competing_quorum_still_possible);

    c4.record_named(3, "liquidate", fx4.named_opening(3, "liquidate"))?;
    let expected_competing = Status::Competing {
        outcomes: vec![
            Tally {
                outcome: "liquidate".to_owned(),
                oracles: vec![2, 3],
                conflicted_oracles: vec![],
            },
            Tally {
                outcome: "repay".to_owned(),
                oracles: vec![0, 1],
                conflicted_oracles: vec![],
            },
        ],
    };
    assert_eq!(c4.status(), expected_competing);
    assert!(c4.receipt().is_err());
    assert!(c4.settle(&fx4.ready).is_err());

    // Reversed delivery order yields the exact same Competing state and diagnostics.
    let mut c4_rev = fx4.ready.collector();
    c4_rev.record_named(3, "liquidate", fx4.named_opening(3, "liquidate"))?;
    c4_rev.record_named(1, "repay", fx4.named_opening(1, "repay"))?;
    c4_rev.record_named(2, "liquidate", fx4.named_opening(2, "liquidate"))?;
    c4_rev.record_named(0, "repay", fx4.named_opening(0, "repay"))?;
    assert_eq!(c4_rev.status(), expected_competing);
    assert_eq!(c4_rev.diagnostics(), c4.diagnostics());

    // Part C: Observing 3 of 4 agreeing leaves only 1 silent oracle (< threshold 2).
    let mut c4_three = fx4.ready.collector();
    for i in [2, 0, 1] {
        c4_three.record_named(i, "repay", fx4.named_opening(i, "repay"))?;
    }
    let Status::Ready(sel3) = c4_three.status() else {
        panic!("expected VerifiedContract");
    };
    assert_eq!(sel3.selected_oracles, vec![0, 1]);
    assert_eq!(sel3.supporting_oracles, vec![0, 1, 2]);
    assert!(!sel3.competing_quorum_still_possible);
    Ok(())
}

#[test]
fn same_oracle_conflicts_disqualify_equivocator_and_preserve_order_independence() -> Result<()> {
    let fx = fresh_named_contract(3, 2, &["cancel", "liquidate", "repay"])?;

    // Forged invalid preimage never marks an oracle conflicted.
    let mut forged = fx.ready.collector();
    forged.record_named(0, "repay", fx.named_opening(0, "repay"))?;
    assert!(forged.record_named(0, "liquidate", [9u8; 32]).is_err());
    assert!(forged.diagnostics().conflicts.is_empty());

    // Oracle 0 equivocates on repay and liquidate; oracle 1 votes repay.
    // Neither delivery order allows equivocating oracle 0 to form a quorum.
    let mut order_a = fx.ready.collector();
    assert_eq!(
        order_a.record_named(0, "repay", fx.named_opening(0, "repay"))?,
        Delivery::Accepted {
            outcome: "repay".to_owned(),
        }
    );
    assert_eq!(
        order_a.record_named(0, "liquidate", fx.named_opening(0, "liquidate"))?,
        Delivery::Conflicted {
            outcome: "liquidate".to_owned(),
        }
    );
    order_a.record_named(1, "repay", fx.named_opening(1, "repay"))?;

    let mut order_b = fx.ready.collector();
    order_b.record_named(0, "liquidate", fx.named_opening(0, "liquidate"))?;
    order_b.record_named(1, "repay", fx.named_opening(1, "repay"))?;
    order_b.record_named(0, "repay", fx.named_opening(0, "repay"))?;

    assert_eq!(order_a.status(), order_b.status());
    assert_eq!(order_a.diagnostics(), order_b.diagnostics());
    assert_eq!(
        order_a.status(),
        Status::Pending {
            needed: 1,
            pending_oracles: vec![2],
        }
    );
    assert_eq!(
        order_a.diagnostics().conflicts,
        vec![Conflict {
            oracle: 0,
            outcomes: vec!["liquidate".to_owned(), "repay".to_owned()],
            values: vec![],
            responses: 2,
        }]
    );

    // Branch 1: Honest oracle 2 also votes repay -> clean quorum [1, 2] settles without oracle 0.
    let mut recover_a = order_a.clone();
    let mut recover_b = order_b.clone();
    recover_a.record_named(2, "repay", fx.named_opening(2, "repay"))?;
    recover_b.record_named(2, "repay", fx.named_opening(2, "repay"))?;
    assert_eq!(recover_a.status(), recover_b.status());
    let Status::Ready(sel) = recover_a.status() else {
        panic!("expected clean VerifiedContract using [1, 2]");
    };
    assert_eq!(sel.outcome, "repay");
    assert_eq!(sel.selected_oracles, vec![1, 2]);
    assert_eq!(sel.supporting_oracles, vec![1, 2]);
    assert!(!sel.competing_quorum_still_possible);
    assert_eq!(sel.receipt.settle(&fx.ready)?.output, fx.repay_outputs);
    assert_eq!(recover_a.diagnostics().conflicts.len(), 1);

    // Branch 2: Oracle 2 votes liquidate -> both repay ({0,1}) and liquidate ({0,2}) are spendable.
    let mut compete = order_a.clone();
    compete.record_named(2, "liquidate", fx.named_opening(2, "liquidate"))?;
    assert_eq!(
        compete.status(),
        Status::Competing {
            outcomes: vec![
                Tally {
                    outcome: "liquidate".to_owned(),
                    oracles: vec![2],
                    conflicted_oracles: vec![0],
                },
                Tally {
                    outcome: "repay".to_owned(),
                    oracles: vec![1],
                    conflicted_oracles: vec![0],
                },
            ],
        }
    );
    assert!(compete.receipt().is_err());

    // Branch 3: Oracle 2 votes cancel -> no clean quorum possible and only 1 spendable outcome.
    let mut dead = order_a;
    dead.record_named(2, "cancel", fx.named_opening(2, "cancel"))?;
    assert_eq!(
        dead.status(),
        Status::Unreachable {
            pending_oracles: vec![],
        }
    );
    assert!(dead.receipt().is_err());

    // 2-of-4 with equivocator 0 + honest [1, 2] -> VerifiedContract flags competing_quorum_still_possible
    // because silent oracle 3 voting liquidate makes {0, 3} spendable on chain.
    let fx4 = fresh_named_contract(4, 2, &["liquidate", "repay"])?;
    let mut c4 = fx4.ready.collector();
    c4.record_named(0, "repay", fx4.named_opening(0, "repay"))?;
    c4.record_named(0, "liquidate", fx4.named_opening(0, "liquidate"))?;
    c4.record_named(1, "repay", fx4.named_opening(1, "repay"))?;
    c4.record_named(2, "repay", fx4.named_opening(2, "repay"))?;
    let Status::Ready(sel4) = c4.status() else {
        panic!("expected VerifiedContract before oracle 3 responds");
    };
    assert_eq!(sel4.selected_oracles, vec![1, 2]);
    assert!(sel4.competing_quorum_still_possible);

    c4.record_named(3, "liquidate", fx4.named_opening(3, "liquidate"))?;
    assert!(matches!(c4.status(), Status::Competing { .. }));
    assert!(c4.receipt().is_err());
    Ok(())
}

#[test]
fn numeric_quorum_never_mixes_distinct_prefixes_with_identical_payouts() -> Result<()> {
    // 8-bit contract: band 0..=199 pays identical `sell_outputs` across three distinct
    // binary prefixes: "0" (0..=127), "10" (128..=191), and "11000" (192..=199).
    let fx = fresh_numeric_contract(8, 199, 3, 2)?;
    let outcomes = &fx.ready.archive().offer.terms.outcomes;
    assert_eq!(outcomes["0"], fx.sell_outputs);
    assert_eq!(outcomes["10"], fx.sell_outputs);
    assert_eq!(outcomes["11000"], fx.sell_outputs);
    assert_eq!(outcomes["0"], outcomes["10"]);

    let dir = TempDir::fresh("numeric-prefixes")?;
    let obs0_100 = fx.numeric_observation(&dir.child("o0"), 0, 100)?; // prefix "0"
    let obs1_150 = fx.numeric_observation(&dir.child("o1"), 1, 150)?; // prefix "10" (same payout!)
    let obs2_127 = fx.numeric_observation(&dir.child("o2"), 2, 127)?; // prefix "0"

    let mut collector = fx.ready.collector();
    assert_eq!(collector.bits(), Some(8));

    // Reject wrong-kind, unknown oracle, out-of-range, truncated, mutated, and cross-oracle votes.
    assert!(collector.record_named(0, "0", [0u8; 32]).is_err());
    assert!(collector.record_numeric(3, obs0_100.clone()).is_err());
    assert!(collector.record_numeric(1, obs0_100.clone()).is_err());
    let mut bad_value = obs0_100.clone();
    bad_value.value = 256;
    assert!(collector.record_numeric(0, bad_value).is_err());
    let mut bad_len = obs0_100.clone();
    bad_len.openings.pop();
    assert!(collector.record_numeric(0, bad_len).is_err());
    let mut bad_digit = obs0_100.clone();
    bad_digit.openings[7][0] ^= 1;
    assert!(collector.record_numeric(0, bad_digit).is_err());
    assert!(collector.diagnostics().tallies.is_empty());

    // Values 100 ("0") and 150 ("10") pay identical outputs yet MUST NOT combine into a quorum.
    assert_eq!(
        collector.record_numeric(0, obs0_100.clone())?,
        Delivery::Accepted {
            outcome: "0".to_owned(),
        }
    );
    assert_eq!(
        collector.record_numeric(1, obs1_150.clone())?,
        Delivery::Accepted {
            outcome: "10".to_owned(),
        }
    );
    assert_eq!(
        collector.status(),
        Status::Pending {
            needed: 1,
            pending_oracles: vec![2],
        }
    );
    assert!(collector.receipt().is_err());
    assert_eq!(
        collector.diagnostics().tallies,
        vec![
            Tally {
                outcome: "0".to_owned(),
                oracles: vec![0],
                conflicted_oracles: vec![],
            },
            Tally {
                outcome: "10".to_owned(),
                oracles: vec![1],
                conflicted_oracles: vec![],
            },
        ]
    );

    // Oracle 2 observes 127 (different value from 100, same prefix "0") -> valid 2-of-3 quorum!
    assert_eq!(
        collector.record_numeric(2, obs2_127.clone())?,
        Delivery::Accepted {
            outcome: "0".to_owned(),
        }
    );
    assert_eq!(
        collector.record_numeric(2, obs2_127.clone())?,
        Delivery::Duplicate {
            outcome: "0".to_owned(),
        }
    );

    let Status::Ready(sel) = collector.status() else {
        panic!("expected VerifiedContract for prefix \"0\"");
    };
    assert_eq!(sel.outcome, "0");
    assert_eq!(sel.selected_oracles, vec![0, 2]);
    assert!(!sel.competing_quorum_still_possible);
    let tx = sel.receipt.settle(&fx.ready)?;
    assert_eq!(tx, collector.settle(&fx.ready)?);
    assert_eq!(tx.output, fx.sell_outputs);

    let estimate = fx
        .ready
        .archive()
        .offer
        .estimate(Mode::Stateful, Mode::Stateful)?;
    let prefix_zero = estimate
        .exits
        .iter()
        .find(|exit| exit.label.as_deref() == Some("0"))
        .unwrap();
    assert_eq!(tx.vsize(), prefix_zero.threshold_vbytes);
    assert!(prefix_zero.threshold_vbytes < prefix_zero.all_vbytes);

    // Order independence across all 6 permutations when all 3 oracles agree on prefix "0".
    let obs1_55 = fx.numeric_observation(&dir.child("o1-alt"), 1, 55)?;
    let votes = [(0, obs0_100), (1, obs1_55), (2, obs2_127)];
    let perms = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let mut ref_status = None;
    let mut ref_tx = None;
    for perm in perms {
        let mut c = fx.ready.collector();
        for idx in perm {
            let (oracle, obs) = &votes[idx];
            c.record_numeric(*oracle, obs.clone())?;
            c.record_numeric(*oracle, obs.clone())?;
        }
        let status = c.status();
        let tx = c.settle(&fx.ready)?;
        assert_eq!(tx.vsize(), prefix_zero.threshold_vbytes);
        let Status::Ready(ref s) = status else {
            panic!("expected VerifiedContract");
        };
        assert_eq!(s.selected_oracles, vec![0, 1]);
        assert_eq!(s.supporting_oracles, vec![0, 1, 2]);
        match &ref_status {
            None => {
                ref_status = Some(status);
                ref_tx = Some(tx);
            }
            Some(expected) => {
                assert_eq!(&status, expected);
                assert_eq!(&tx, ref_tx.as_ref().unwrap());
            }
        }
    }

    // Two distinct prefixes with identical payouts reaching threshold simultaneously -> Competing!
    let fx4 = fresh_numeric_contract(8, 199, 4, 2)?;
    let mut c4 = fx4.ready.collector();
    c4.record_numeric(0, fx4.numeric_observation(&dir.child("f4-0"), 0, 10)?)?; // "0"
    c4.record_numeric(1, fx4.numeric_observation(&dir.child("f4-1"), 1, 20)?)?; // "0"
    c4.record_numeric(2, fx4.numeric_observation(&dir.child("f4-2"), 2, 140)?)?; // "10"
    c4.record_numeric(3, fx4.numeric_observation(&dir.child("f4-3"), 3, 180)?)?; // "10"
    assert_eq!(
        c4.status(),
        Status::Competing {
            outcomes: vec![
                Tally {
                    outcome: "0".to_owned(),
                    oracles: vec![0, 1],
                    conflicted_oracles: vec![],
                },
                Tally {
                    outcome: "10".to_owned(),
                    oracles: vec![2, 3],
                    conflicted_oracles: vec![],
                },
            ],
        }
    );
    assert!(c4.receipt().is_err());
    Ok(())
}

#[test]
fn numeric_same_oracle_conflicts_cover_same_prefix_and_digit_recombination() -> Result<()> {
    let dir = TempDir::fresh("numeric-conflicts")?;

    // Part A: Same-oracle equivocation on two values inside the SAME prefix "0" (42 vs 43).
    let fx = fresh_numeric_contract(8, 199, 3, 2)?;
    let o0_42 = fx.numeric_observation(&dir.child("a-o0-42"), 0, 42)?;
    let o0_43 = fx.numeric_observation(&dir.child("a-o0-43"), 0, 43)?;
    let o1_44 = fx.numeric_observation(&dir.child("a-o1-44"), 1, 44)?;
    let o2_45 = fx.numeric_observation(&dir.child("a-o2-45"), 2, 45)?;

    let mut c_ab = fx.ready.collector();
    assert_eq!(
        c_ab.record_numeric(0, o0_42.clone())?,
        Delivery::Accepted {
            outcome: "0".to_owned(),
        }
    );
    assert_eq!(
        c_ab.record_numeric(0, o0_43.clone())?,
        Delivery::Conflicted {
            outcome: "0".to_owned(),
        }
    );
    c_ab.record_numeric(1, o1_44.clone())?;

    let mut c_ba = fx.ready.collector();
    c_ba.record_numeric(0, o0_43.clone())?;
    c_ba.record_numeric(1, o1_44.clone())?;
    c_ba.record_numeric(0, o0_42.clone())?;

    assert_eq!(c_ab.status(), c_ba.status());
    assert_eq!(c_ab.diagnostics(), c_ba.diagnostics());
    assert_eq!(
        c_ab.status(),
        Status::Pending {
            needed: 1,
            pending_oracles: vec![2],
        }
    );
    assert_eq!(
        c_ab.diagnostics().conflicts,
        vec![Conflict {
            oracle: 0,
            outcomes: vec!["0".to_owned()],
            values: vec![42, 43],
            responses: 2,
        }]
    );

    // Honest oracle 2 completes clean quorum [1, 2], avoiding equivocating oracle 0.
    c_ab.record_numeric(2, o2_45.clone())?;
    c_ba.record_numeric(2, o2_45)?;
    assert_eq!(c_ab.status(), c_ba.status());
    let Status::Ready(sel) = c_ab.status() else {
        panic!("expected VerifiedContract using honest [1, 2]");
    };
    assert_eq!(sel.outcome, "0");
    assert_eq!(sel.selected_oracles, vec![1, 2]);
    assert_eq!(sel.receipt.settle(&fx.ready)?.output, fx.sell_outputs);

    // Part B: 1-of-1 numeric oracle equivocating within the same prefix becomes Unreachable.
    let fx1 = fresh_numeric_contract(8, 199, 1, 1)?;
    let mut c1 = fx1.ready.collector();
    c1.record_numeric(0, fx1.numeric_observation(&dir.child("b-42"), 0, 42)?)?;
    c1.record_numeric(0, fx1.numeric_observation(&dir.child("b-43"), 0, 43)?)?;
    assert_eq!(
        c1.status(),
        Status::Unreachable {
            pending_oracles: vec![],
        }
    );
    assert!(c1.receipt().is_err());

    // Part C: Cross-prefix equivocation (0 = 00000000 and 255 = 11111111) exposes every bit
    // of oracle 0, allowing an observer to recombine a valid observation for 128 ("10")
    // and form an on-chain competing quorum alongside oracle 3's "10" observation.
    let fx4 = fresh_numeric_contract(8, 199, 4, 2)?;
    let o0_zero = fx4.numeric_observation(&dir.child("c-o0-0"), 0, 0)?;
    let o0_max = fx4.numeric_observation(&dir.child("c-o0-255"), 0, 255)?;
    let o1_100 = fx4.numeric_observation(&dir.child("c-o1-100"), 1, 100)?;
    let o2_101 = fx4.numeric_observation(&dir.child("c-o2-101"), 2, 101)?;
    let o3_150 = fx4.numeric_observation(&dir.child("c-o3-150"), 3, 150)?;

    let mut c4 = fx4.ready.collector();
    c4.record_numeric(0, o0_zero.clone())?;
    c4.record_numeric(0, o0_max.clone())?;
    c4.record_numeric(1, o1_100)?;
    c4.record_numeric(2, o2_101)?;
    let Status::Ready(sel4) = c4.status() else {
        panic!("expected VerifiedContract before oracle 3 responds");
    };
    assert_eq!(sel4.selected_oracles, vec![1, 2]);
    assert!(sel4.competing_quorum_still_possible);

    c4.record_numeric(3, o3_150.clone())?;
    assert_eq!(
        c4.status(),
        Status::Competing {
            outcomes: vec![
                Tally {
                    outcome: "0".to_owned(),
                    oracles: vec![1, 2],
                    conflicted_oracles: vec![0],
                },
                Tally {
                    outcome: "10".to_owned(),
                    oracles: vec![3],
                    conflicted_oracles: vec![0],
                },
            ],
        }
    );
    assert!(c4.receipt().is_err());

    // Confirm on-chain spendability of the recombined competing prefix "10":
    let mut recombined_openings = o0_zero.openings.clone();
    recombined_openings[0] = o0_max.openings[0];
    let recombined = Observation {
        value: 128,
        openings: recombined_openings,
    };
    let competing_receipt = Receipt::Numeric {
        votes: vec![(0, recombined), (3, o3_150)],
    };
    assert_eq!(
        competing_receipt.settle(&fx4.ready)?.output,
        fx4.sell_outputs
    );
    Ok(())
}

#[test]
fn one_of_n_enumerated_uses_quorum_receipt_and_updates_deterministically() -> Result<()> {
    let fx = fresh_named_contract(3, 1, &["liquidate", "repay"])?;
    let mut collector = fx.ready.collector();

    collector.record_named(2, "repay", fx.named_opening(2, "repay"))?;
    let Status::Ready(sel_first) = collector.status() else {
        panic!("expected VerifiedContract after 1-of-3");
    };
    assert_eq!(sel_first.selected_oracles, vec![2]);
    assert!(sel_first.competing_quorum_still_possible);
    assert!(matches!(
        sel_first.receipt,
        Receipt::Quorum { ref label, ref votes } if label == "repay" && votes.len() == 1 && votes[0].0 == 2
    ));
    assert_eq!(
        sel_first.receipt.settle(&fx.ready)?.output,
        fx.repay_outputs
    );

    // Adding oracle 0's matching vote deterministically selects lowest index [0].
    collector.record_named(0, "repay", fx.named_opening(0, "repay"))?;
    let Status::Ready(sel_second) = collector.status() else {
        panic!("expected VerifiedContract");
    };
    assert_eq!(sel_second.selected_oracles, vec![0]);
    assert_eq!(sel_second.supporting_oracles, vec![0, 2]);
    assert!(sel_second.competing_quorum_still_possible);
    assert_eq!(
        sel_second.receipt.settle(&fx.ready)?.output,
        fx.repay_outputs
    );

    // Oracle 1 voting liquidate creates a competing 1-of-3 quorum.
    collector.record_named(1, "liquidate", fx.named_opening(1, "liquidate"))?;
    assert!(matches!(collector.status(), Status::Competing { .. }));
    assert!(collector.receipt().is_err());
    Ok(())
}

#[test]
fn snapshot_roundtrip_and_deterministic_serialization_named_and_numeric() -> Result<()> {
    let dir = TempDir::fresh("snapshot-roundtrip")?;

    // 1. Single-oracle named contract: empty export, decided vote, restore via VerifiedContract::restore.
    let single = fresh_named_contract(1, 1, &["repay", "liquidate"])?;
    let mut single_collector = single.ready.collector();
    let single_offer_id = single.ready.archive().offer.id()?;
    assert_eq!(single_collector.offer_id()?, single_offer_id);

    let empty_snapshot = single_collector.export()?;
    assert_eq!(empty_snapshot.version, SNAPSHOT_VERSION);
    assert_eq!(empty_snapshot.offer_id, single_offer_id);
    assert_eq!(empty_snapshot.evidence, Evidence::Named { votes: vec![] });
    let empty_bytes = single_collector.export_json()?;
    let restored_single_ready = single.restore_ready()?;
    let restored_empty = Collector::import_json(&restored_single_ready, &empty_bytes)?;
    assert_eq!(restored_empty.status(), single_collector.status());
    assert_eq!(restored_empty.diagnostics(), single_collector.diagnostics());
    assert_eq!(restored_empty.export_json()?, empty_bytes);

    let single_opening = oracle::decide(
        &dir.child("single-o0"),
        &single.oracles[0].key,
        &single.event_id,
        "repay",
        &single.announcement(0).commitments,
    )?;
    single_collector.record_named(0, "repay", single_opening)?;
    let single_snapshot = single_collector.export()?;
    let single_bytes = single_collector.export_json()?;

    // Verify JSON carries only version, offer_id, and minimal typed evidence (no cached status/counts).
    let raw_single: serde_json::Value = serde_json::from_slice(&single_bytes)?;
    let top_keys: Vec<&str> = raw_single
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(top_keys, vec!["evidence", "offer_id", "version"]);
    assert_eq!(raw_single["version"], SNAPSHOT_VERSION);
    assert_eq!(raw_single["offer_id"], hex::encode(single_offer_id));
    assert_eq!(raw_single["evidence"]["kind"], "named");

    let restored_single = Collector::import_json(&restored_single_ready, &single_bytes)?;
    assert_eq!(
        Collector::import(&restored_single_ready, &single_snapshot)?.export_json()?,
        single_bytes
    );
    assert_eq!(restored_single.status(), single_collector.status());
    assert_eq!(
        restored_single.diagnostics(),
        single_collector.diagnostics()
    );
    assert_eq!(
        restored_single.settle(&restored_single_ready)?,
        single_collector.settle(&single.ready)?
    );
    assert_eq!(restored_single.export_json()?, single_bytes);

    // 2. Multi-oracle named contract: deterministic export across arrival orders and duplicates.
    let named = fresh_named_contract(3, 2, &["liquidate", "repay"])?;
    let named_openings: Vec<Digest> = (0..3)
        .map(|i| {
            oracle::decide(
                &dir.child(&format!("named-o{i}")),
                &named.oracles[i].key,
                &named.event_id,
                "repay",
                &named.announcement(i).commitments,
            )
        })
        .collect::<Result<_>>()?;

    let mut named_a = named.ready.collector();
    for i in [2, 0, 2, 1, 0] {
        named_a.record_named(i, "repay", named_openings[i])?;
    }
    let mut named_b = named.ready.collector();
    for i in [1, 2, 0] {
        named_b.record_named(i, "repay", named_openings[i])?;
    }
    assert_eq!(named_a.export()?, named_b.export()?);
    let named_bytes = named_a.export_json()?;
    assert_eq!(named_bytes, named_b.export_json()?);

    let restored_named_ready = named.restore_ready()?;
    let restored_named = Collector::import_json(&restored_named_ready, &named_bytes)?;
    assert_eq!(restored_named.status(), named_a.status());
    assert_eq!(restored_named.diagnostics(), named_a.diagnostics());
    assert_eq!(restored_named.export_json()?, named_bytes);
    assert_eq!(
        restored_named.settle(&restored_named_ready)?,
        named_a.settle(&named.ready)?
    );

    // 3. Multi-oracle numeric contract: deterministic export, no cached prefix, full restore.
    let numeric = fresh_numeric_contract(8, 199, 3, 2)?;
    let restored_numeric_ready = numeric.restore_ready()?;
    let empty_num = numeric.ready.collector();
    let empty_num_bytes = empty_num.export_json()?;
    assert_eq!(
        empty_num.export()?.evidence,
        Evidence::Numeric { votes: vec![] }
    );
    assert_eq!(
        Collector::import_json(&restored_numeric_ready, &empty_num_bytes)?.export_json()?,
        empty_num_bytes
    );

    let obs0 = numeric.numeric_observation(&dir.child("num-o0"), 0, 100)?;
    let obs1 = numeric.numeric_observation(&dir.child("num-o1"), 1, 55)?;
    let obs2 = numeric.numeric_observation(&dir.child("num-o2"), 2, 127)?;

    let mut num_a = numeric.ready.collector();
    num_a.record_numeric(2, obs2.clone())?;
    num_a.record_numeric(0, obs0.clone())?;
    num_a.record_numeric(2, obs2.clone())?;
    num_a.record_numeric(1, obs1.clone())?;

    let mut num_b = numeric.ready.collector();
    num_b.record_numeric(1, obs1)?;
    num_b.record_numeric(2, obs2)?;
    num_b.record_numeric(0, obs0)?;

    assert_eq!(num_a.export()?, num_b.export()?);
    let num_bytes = num_a.export_json()?;
    assert_eq!(num_bytes, num_b.export_json()?);

    // Confirm numeric snapshot JSON stores raw Observation without derived prefix or status fields.
    let raw_num: serde_json::Value = serde_json::from_slice(&num_bytes)?;
    assert_eq!(raw_num["evidence"]["kind"], "numeric");
    let first_vote = raw_num["evidence"]["votes"][0].as_object().unwrap();
    let vote_keys: Vec<&str> = first_vote.keys().map(String::as_str).collect();
    assert_eq!(vote_keys, vec!["observation", "oracle"]);

    let restored_num = Collector::import_json(&restored_numeric_ready, &num_bytes)?;
    assert_eq!(restored_num.status(), num_a.status());
    assert_eq!(restored_num.diagnostics(), num_a.diagnostics());
    assert_eq!(restored_num.export_json()?, num_bytes);
    assert_eq!(
        restored_num.settle(&restored_numeric_ready)?,
        num_a.settle(&numeric.ready)?
    );
    Ok(())
}

#[test]
fn snapshot_completes_partial_quorum_only_after_restore_named_and_numeric() -> Result<()> {
    let dir = TempDir::fresh("snapshot-partial-quorum")?;

    // Part A: 2-of-3 named contract stops after 1 vote, persists, exits, restores, then completes.
    let named = fresh_named_contract(3, 2, &["liquidate", "repay"])?;
    let op0 = oracle::decide(
        &dir.child("named-o0"),
        &named.oracles[0].key,
        &named.event_id,
        "repay",
        &named.announcement(0).commitments,
    )?;
    let op2 = oracle::decide(
        &dir.child("named-o2"),
        &named.oracles[2].key,
        &named.event_id,
        "repay",
        &named.announcement(2).commitments,
    )?;

    let saved_named = {
        let mut before_exit = named.ready.collector();
        assert_eq!(
            before_exit.record_named(2, "repay", op2)?,
            Delivery::Accepted {
                outcome: "repay".to_owned(),
            }
        );
        assert_eq!(
            before_exit.status(),
            Status::Pending {
                needed: 1,
                pending_oracles: vec![0, 1],
            }
        );
        assert!(before_exit.receipt().is_err());
        before_exit.export_json()?
    };

    // Resume in a fresh VerifiedContract + Collector reconstructed from wire archive + snapshot bytes.
    let restored_named_ready = named.restore_ready()?;
    let mut after_restart = Collector::import_json(&restored_named_ready, &saved_named)?;
    assert_eq!(
        after_restart.status(),
        Status::Pending {
            needed: 1,
            pending_oracles: vec![0, 1],
        }
    );
    assert!(after_restart.receipt().is_err());

    // Retrying the previously persisted vote is a deterministic no-op duplicate.
    assert_eq!(
        after_restart.record_named(2, "repay", op2)?,
        Delivery::Duplicate {
            outcome: "repay".to_owned(),
        }
    );
    assert_eq!(after_restart.export_json()?, saved_named);

    // Second vote arrives after restore and completes the 2-of-3 quorum.
    assert_eq!(
        after_restart.record_named(0, "repay", op0)?,
        Delivery::Accepted {
            outcome: "repay".to_owned(),
        }
    );
    let Status::Ready(sel) = after_restart.status() else {
        panic!("expected VerifiedContract after completing partial named quorum");
    };
    assert_eq!(sel.outcome, "repay");
    assert_eq!(sel.selected_oracles, vec![0, 2]);
    assert!(!sel.competing_quorum_still_possible);
    let tx = after_restart.settle(&restored_named_ready)?;
    assert_eq!(tx.output, named.repay_outputs);

    // Matches an uninterrupted collector with the same two votes byte-for-byte.
    let mut uninterrupted = named.ready.collector();
    uninterrupted.record_named(0, "repay", op0)?;
    uninterrupted.record_named(2, "repay", op2)?;
    assert_eq!(after_restart.status(), uninterrupted.status());
    assert_eq!(after_restart.diagnostics(), uninterrupted.diagnostics());
    assert_eq!(after_restart.export_json()?, uninterrupted.export_json()?);
    assert_eq!(tx, uninterrupted.settle(&named.ready)?);

    // Part B: 2-of-3 numeric contract with split prefixes ("0" vs "10", identical payout)
    // remains Pending across process exit and completes only once prefix "0" gets its 2nd vote.
    let numeric = fresh_numeric_contract(8, 199, 3, 2)?;
    let obs0 = numeric.numeric_observation(&dir.child("num-o0"), 0, 100)?; // prefix "0"
    let obs1 = numeric.numeric_observation(&dir.child("num-o1"), 1, 150)?; // prefix "10"
    let obs2 = numeric.numeric_observation(&dir.child("num-o2"), 2, 127)?; // prefix "0"

    let saved_numeric = {
        let mut before_exit = numeric.ready.collector();
        before_exit.record_numeric(0, obs0.clone())?;
        before_exit.record_numeric(1, obs1.clone())?;
        assert_eq!(
            before_exit.status(),
            Status::Pending {
                needed: 1,
                pending_oracles: vec![2],
            }
        );
        assert!(before_exit.receipt().is_err());
        before_exit.export_json()?
    };

    let restored_numeric_ready = numeric.restore_ready()?;
    let mut resumed_numeric = Collector::import_json(&restored_numeric_ready, &saved_numeric)?;
    assert_eq!(
        resumed_numeric.status(),
        Status::Pending {
            needed: 1,
            pending_oracles: vec![2],
        }
    );
    assert!(resumed_numeric.receipt().is_err());

    // Retrying already-persisted numeric votes stays a deterministic duplicate.
    assert_eq!(
        resumed_numeric.record_numeric(0, obs0.clone())?,
        Delivery::Duplicate {
            outcome: "0".to_owned(),
        }
    );
    assert_eq!(
        resumed_numeric.record_numeric(1, obs1.clone())?,
        Delivery::Duplicate {
            outcome: "10".to_owned(),
        }
    );
    assert_eq!(resumed_numeric.export_json()?, saved_numeric);

    // Completing vote arrives after restart.
    assert_eq!(
        resumed_numeric.record_numeric(2, obs2.clone())?,
        Delivery::Accepted {
            outcome: "0".to_owned(),
        }
    );
    let Status::Ready(num_sel) = resumed_numeric.status() else {
        panic!("expected VerifiedContract after completing partial numeric quorum");
    };
    assert_eq!(num_sel.outcome, "0");
    assert_eq!(num_sel.selected_oracles, vec![0, 2]);
    let num_tx = resumed_numeric.settle(&restored_numeric_ready)?;
    assert_eq!(num_tx.output, numeric.sell_outputs);

    let mut uninterrupted_num = numeric.ready.collector();
    uninterrupted_num.record_numeric(2, obs2)?;
    uninterrupted_num.record_numeric(1, obs1)?;
    uninterrupted_num.record_numeric(0, obs0)?;
    assert_eq!(resumed_numeric.status(), uninterrupted_num.status());
    assert_eq!(
        resumed_numeric.diagnostics(),
        uninterrupted_num.diagnostics()
    );
    assert_eq!(
        resumed_numeric.export_json()?,
        uninterrupted_num.export_json()?
    );
    assert_eq!(num_tx, uninterrupted_num.settle(&numeric.ready)?);
    Ok(())
}

#[test]
fn snapshot_replays_conflicts_and_duplicate_votes_deterministically() -> Result<()> {
    let dir = TempDir::fresh("snapshot-conflicts")?;

    // Part A: Named equivocation + duplicate replay (both post-restore and inside a snapshot).
    let named = fresh_named_contract(3, 2, &["cancel", "liquidate", "repay"])?;
    let o0_repay = named.named_opening(0, "repay");
    let o0_liq = named.named_opening(0, "liquidate");
    let o1_repay = named.named_opening(1, "repay");
    let o2_repay = named.named_opening(2, "repay");
    let o2_liq = named.named_opening(2, "liquidate");

    let mut order_a = named.ready.collector();
    order_a.record_named(0, "repay", o0_repay)?;
    order_a.record_named(0, "liquidate", o0_liq)?;
    order_a.record_named(1, "repay", o1_repay)?;

    let mut order_b = named.ready.collector();
    order_b.record_named(1, "repay", o1_repay)?;
    order_b.record_named(0, "liquidate", o0_liq)?;
    order_b.record_named(0, "repay", o0_repay)?;

    let canonical_bytes = order_a.export_json()?;
    assert_eq!(canonical_bytes, order_b.export_json()?);

    let restored_ready = named.restore_ready()?;
    let mut restored = Collector::import_json(&restored_ready, &canonical_bytes)?;
    assert_eq!(restored.status(), order_a.status());
    assert_eq!(restored.diagnostics(), order_a.diagnostics());
    assert_eq!(
        restored.status(),
        Status::Pending {
            needed: 1,
            pending_oracles: vec![2],
        }
    );
    assert_eq!(
        restored.diagnostics().conflicts,
        vec![Conflict {
            oracle: 0,
            outcomes: vec!["liquidate".to_owned(), "repay".to_owned()],
            values: vec![],
            responses: 2,
        }]
    );

    // Retrying either conflicting opening or clean vote after restore is a deterministic duplicate.
    assert_eq!(
        restored.record_named(0, "repay", o0_repay)?,
        Delivery::Duplicate {
            outcome: "repay".to_owned(),
        }
    );
    assert_eq!(
        restored.record_named(0, "liquidate", o0_liq)?,
        Delivery::Duplicate {
            outcome: "liquidate".to_owned(),
        }
    );
    assert_eq!(
        restored.record_named(1, "repay", o1_repay)?,
        Delivery::Duplicate {
            outcome: "repay".to_owned(),
        }
    );
    assert_eq!(restored.export_json()?, canonical_bytes);

    // Snapshot containing out-of-order and duplicate valid votes replays idempotently and
    // normalizes back to the exact canonical JSON bytes.
    let noisy_snapshot = Snapshot {
        version: SNAPSHOT_VERSION,
        offer_id: named.ready.archive().offer.id()?,
        evidence: Evidence::Named {
            votes: vec![
                NamedVote {
                    oracle: 1,
                    label: "repay".to_owned(),
                    opening: o1_repay,
                },
                NamedVote {
                    oracle: 0,
                    label: "repay".to_owned(),
                    opening: o0_repay,
                },
                NamedVote {
                    oracle: 1,
                    label: "repay".to_owned(),
                    opening: o1_repay,
                },
                NamedVote {
                    oracle: 0,
                    label: "liquidate".to_owned(),
                    opening: o0_liq,
                },
                NamedVote {
                    oracle: 0,
                    label: "repay".to_owned(),
                    opening: o0_repay,
                },
            ],
        },
    };
    let noisy_bytes = serde_json::to_vec(&noisy_snapshot)?;
    let from_noisy = Collector::import_json(&restored_ready, &noisy_bytes)?;
    assert_eq!(from_noisy.status(), order_a.status());
    assert_eq!(from_noisy.diagnostics(), order_a.diagnostics());
    assert_eq!(from_noisy.export_json()?, canonical_bytes);

    // Branch 1 after restore: honest oracle 2 completes clean quorum [1, 2], skipping equivocator 0.
    let mut clean_branch = restored.clone();
    clean_branch.record_named(2, "repay", o2_repay)?;
    let Status::Ready(sel) = clean_branch.status() else {
        panic!("expected VerifiedContract using honest [1, 2]");
    };
    assert_eq!(sel.selected_oracles, vec![1, 2]);
    assert_eq!(
        clean_branch.settle(&restored_ready)?.output,
        named.repay_outputs
    );

    // Branch 2 after restore: oracle 2 votes liquidate -> Competing persists across another export/import.
    let mut competing_branch = restored.clone();
    competing_branch.record_named(2, "liquidate", o2_liq)?;
    assert!(matches!(
        competing_branch.status(),
        Status::Competing { .. }
    ));
    let competing_bytes = competing_branch.export_json()?;
    let restored_competing = Collector::import_json(&restored_ready, &competing_bytes)?;
    assert_eq!(restored_competing.status(), competing_branch.status());
    assert_eq!(
        restored_competing.diagnostics(),
        competing_branch.diagnostics()
    );
    assert!(restored_competing.receipt().is_err());

    // Branch 3 after restore: oracle 2 votes cancel -> Unreachable persists across export/import.
    let mut unreachable_branch = restored;
    unreachable_branch.record_named(2, "cancel", named.named_opening(2, "cancel"))?;
    assert_eq!(
        unreachable_branch.status(),
        Status::Unreachable {
            pending_oracles: vec![],
        }
    );
    let unreachable_bytes = unreachable_branch.export_json()?;
    let restored_unreachable = Collector::import_json(&restored_ready, &unreachable_bytes)?;
    assert_eq!(restored_unreachable.status(), unreachable_branch.status());
    assert_eq!(
        restored_unreachable.diagnostics(),
        unreachable_branch.diagnostics()
    );
    assert!(restored_unreachable.receipt().is_err());

    // Part B: Numeric conflicts (same-prefix and cross-prefix digit recombination) + duplicate replay.
    let num_same = fresh_numeric_contract(8, 199, 3, 2)?;
    let o0_42 = num_same.numeric_observation(&dir.child("s-o0-42"), 0, 42)?;
    let o0_43 = num_same.numeric_observation(&dir.child("s-o0-43"), 0, 43)?;
    let o1_44 = num_same.numeric_observation(&dir.child("s-o1-44"), 1, 44)?;
    let o2_45 = num_same.numeric_observation(&dir.child("s-o2-45"), 2, 45)?;

    let mut same_c = num_same.ready.collector();
    same_c.record_numeric(0, o0_43.clone())?;
    same_c.record_numeric(1, o1_44.clone())?;
    same_c.record_numeric(0, o0_42.clone())?;
    let same_bytes = same_c.export_json()?;

    let num_same_ready = num_same.restore_ready()?;
    let mut restored_same = Collector::import_json(&num_same_ready, &same_bytes)?;
    assert_eq!(restored_same.status(), same_c.status());
    assert_eq!(restored_same.diagnostics(), same_c.diagnostics());
    assert_eq!(
        restored_same.record_numeric(0, o0_42.clone())?,
        Delivery::Duplicate {
            outcome: "0".to_owned(),
        }
    );
    assert_eq!(
        restored_same.record_numeric(0, o0_43.clone())?,
        Delivery::Duplicate {
            outcome: "0".to_owned(),
        }
    );
    assert_eq!(restored_same.export_json()?, same_bytes);

    // Noisy numeric snapshot with reordered & duplicated observations normalizes cleanly.
    let noisy_num = Snapshot {
        version: SNAPSHOT_VERSION,
        offer_id: num_same.ready.archive().offer.id()?,
        evidence: Evidence::Numeric {
            votes: vec![
                NumericVote {
                    oracle: 1,
                    observation: o1_44,
                },
                NumericVote {
                    oracle: 0,
                    observation: o0_43.clone(),
                },
                NumericVote {
                    oracle: 0,
                    observation: o0_42,
                },
                NumericVote {
                    oracle: 0,
                    observation: o0_43,
                },
            ],
        },
    };
    let from_noisy_num = Collector::import(&num_same_ready, &noisy_num)?;
    assert_eq!(from_noisy_num.export_json()?, same_bytes);

    restored_same.record_numeric(2, o2_45)?;
    let Status::Ready(same_sel) = restored_same.status() else {
        panic!("expected VerifiedContract using honest [1, 2]");
    };
    assert_eq!(same_sel.selected_oracles, vec![1, 2]);
    assert_eq!(
        restored_same.settle(&num_same_ready)?.output,
        num_same.sell_outputs
    );

    // Cross-prefix digit recombination (0 vs 255 exposes prefix "10" alongside oracle 3's 150).
    let num_recomb = fresh_numeric_contract(8, 199, 4, 2)?;
    let o0_zero = num_recomb.numeric_observation(&dir.child("r-o0-0"), 0, 0)?;
    let o0_max = num_recomb.numeric_observation(&dir.child("r-o0-255"), 0, 255)?;
    let o1_100 = num_recomb.numeric_observation(&dir.child("r-o1-100"), 1, 100)?;
    let o2_101 = num_recomb.numeric_observation(&dir.child("r-o2-101"), 2, 101)?;
    let o3_150 = num_recomb.numeric_observation(&dir.child("r-o3-150"), 3, 150)?;

    let mut recomb_c = num_recomb.ready.collector();
    recomb_c.record_numeric(0, o0_zero.clone())?;
    recomb_c.record_numeric(0, o0_max.clone())?;
    recomb_c.record_numeric(1, o1_100)?;
    recomb_c.record_numeric(2, o2_101)?;
    recomb_c.record_numeric(3, o3_150.clone())?;
    assert!(matches!(recomb_c.status(), Status::Competing { .. }));

    let recomb_bytes = recomb_c.export_json()?;
    let recomb_ready = num_recomb.restore_ready()?;
    let mut restored_recomb = Collector::import_json(&recomb_ready, &recomb_bytes)?;
    assert_eq!(restored_recomb.status(), recomb_c.status());
    assert_eq!(restored_recomb.diagnostics(), recomb_c.diagnostics());
    assert!(restored_recomb.receipt().is_err());
    assert_eq!(
        restored_recomb.record_numeric(0, o0_zero)?,
        Delivery::Duplicate {
            outcome: "0".to_owned(),
        }
    );
    assert_eq!(
        restored_recomb.record_numeric(3, o3_150)?,
        Delivery::Duplicate {
            outcome: "10".to_owned(),
        }
    );
    assert_eq!(restored_recomb.export_json()?, recomb_bytes);
    Ok(())
}

#[test]
fn snapshot_rejects_wrong_archive_and_malformed_evidence() -> Result<()> {
    let dir = TempDir::fresh("snapshot-malformed")?;

    let named_a = fresh_named_contract(3, 2, &["liquidate", "repay"])?;
    let named_b = fresh_named_contract(3, 2, &["liquidate", "repay"])?;
    let numeric_a = fresh_numeric_contract(8, 199, 3, 2)?;
    let numeric_b = fresh_numeric_contract(8, 199, 3, 2)?;

    let named_op0 = named_a.named_opening(0, "repay");
    let named_op1 = named_a.named_opening(1, "repay");
    let mut named_c = named_a.ready.collector();
    named_c.record_named(0, "repay", named_op0)?;
    let valid_named_snap = named_c.export()?;
    let valid_named_bytes = named_c.export_json()?;

    let num_obs0 = numeric_a.numeric_observation(&dir.child("na-o0"), 0, 100)?;
    let mut num_c = numeric_a.ready.collector();
    num_c.record_numeric(0, num_obs0.clone())?;
    let valid_num_snap = num_c.export()?;
    let valid_num_bytes = num_c.export_json()?;

    // 1. Wrong archive (mismatched offer ID and swapped offer ID with foreign votes).
    assert!(Collector::import(&named_b.ready, &valid_named_snap).is_err());
    assert!(Collector::import_json(&named_b.ready, &valid_named_bytes).is_err());
    assert!(Collector::import(&numeric_b.ready, &valid_num_snap).is_err());
    assert!(Collector::import_json(&numeric_b.ready, &valid_num_bytes).is_err());

    let mut forged_named_id = valid_named_snap.clone();
    forged_named_id.offer_id = named_b.ready.archive().offer.id()?;
    assert!(Collector::import(&named_b.ready, &forged_named_id).is_err());

    let mut forged_num_id = valid_num_snap.clone();
    forged_num_id.offer_id = numeric_b.ready.archive().offer.id()?;
    assert!(Collector::import(&numeric_b.ready, &forged_num_id).is_err());

    // 2. Unsupported snapshot versions.
    for bad_version in [0, SNAPSHOT_VERSION + 1, u32::MAX] {
        let mut bad = valid_named_snap.clone();
        bad.version = bad_version;
        assert!(Collector::import(&named_a.ready, &bad).is_err());
        let raw = serde_json::to_vec(&bad)?;
        assert!(Collector::import_json(&named_a.ready, &raw).is_err());
    }

    // 3. Wrong evidence kind (both empty and non-empty).
    let empty_named_for_numeric = Snapshot {
        version: SNAPSHOT_VERSION,
        offer_id: numeric_a.ready.archive().offer.id()?,
        evidence: Evidence::Named { votes: vec![] },
    };
    assert!(Collector::import(&numeric_a.ready, &empty_named_for_numeric).is_err());

    let empty_numeric_for_named = Snapshot {
        version: SNAPSHOT_VERSION,
        offer_id: named_a.ready.archive().offer.id()?,
        evidence: Evidence::Numeric { votes: vec![] },
    };
    assert!(Collector::import(&named_a.ready, &empty_numeric_for_named).is_err());

    let mut named_votes_on_numeric = valid_named_snap.clone();
    named_votes_on_numeric.offer_id = numeric_a.ready.archive().offer.id()?;
    assert!(Collector::import(&numeric_a.ready, &named_votes_on_numeric).is_err());

    let mut num_votes_on_named = valid_num_snap.clone();
    num_votes_on_named.offer_id = named_a.ready.archive().offer.id()?;
    assert!(Collector::import(&named_a.ready, &num_votes_on_named).is_err());

    // 4. Malformed named evidence (bad oracle index, unknown label, bad opening, cross-oracle,
    //    and valid vote followed by invalid vote).
    let named_offer_id = named_a.ready.archive().offer.id()?;
    let bad_named_cases = vec![
        vec![NamedVote {
            oracle: 3,
            label: "repay".to_owned(),
            opening: named_op0,
        }],
        vec![NamedVote {
            oracle: 0,
            label: "unannounced".to_owned(),
            opening: named_op0,
        }],
        vec![NamedVote {
            oracle: 0,
            label: "repay".to_owned(),
            opening: {
                let mut flipped = named_op0;
                flipped[0] ^= 1;
                flipped
            },
        }],
        vec![NamedVote {
            oracle: 1,
            label: "repay".to_owned(),
            opening: named_op0,
        }],
        vec![
            NamedVote {
                oracle: 0,
                label: "repay".to_owned(),
                opening: named_op0,
            },
            NamedVote {
                oracle: 1,
                label: "repay".to_owned(),
                opening: {
                    let mut flipped = named_op1;
                    flipped[31] ^= 1;
                    flipped
                },
            },
        ],
    ];
    for votes in bad_named_cases {
        let snap = Snapshot {
            version: SNAPSHOT_VERSION,
            offer_id: named_offer_id,
            evidence: Evidence::Named { votes },
        };
        assert!(Collector::import(&named_a.ready, &snap).is_err());
    }

    // 5. Malformed numeric evidence (bad oracle, out-of-range value, truncated/extra digits,
    //    corrupted digit preimage, cross-oracle observation, mixed valid + invalid).
    let num_offer_id = numeric_a.ready.archive().offer.id()?;
    let mut bad_value = num_obs0.clone();
    bad_value.value = 256;
    let mut truncated_openings = num_obs0.clone();
    truncated_openings.openings.pop();
    let mut extra_openings = num_obs0.clone();
    extra_openings.openings.push([0u8; 32]);
    let mut bad_digit = num_obs0.clone();
    bad_digit.openings[7][0] ^= 1;

    let bad_num_cases = vec![
        vec![NumericVote {
            oracle: 3,
            observation: num_obs0.clone(),
        }],
        vec![NumericVote {
            oracle: 0,
            observation: bad_value,
        }],
        vec![NumericVote {
            oracle: 0,
            observation: truncated_openings,
        }],
        vec![NumericVote {
            oracle: 0,
            observation: extra_openings,
        }],
        vec![NumericVote {
            oracle: 0,
            observation: bad_digit.clone(),
        }],
        vec![NumericVote {
            oracle: 1,
            observation: num_obs0.clone(),
        }],
        vec![
            NumericVote {
                oracle: 0,
                observation: num_obs0,
            },
            NumericVote {
                oracle: 0,
                observation: bad_digit,
            },
        ],
    ];
    for votes in bad_num_cases {
        let snap = Snapshot {
            version: SNAPSHOT_VERSION,
            offer_id: num_offer_id,
            evidence: Evidence::Numeric { votes },
        };
        assert!(Collector::import(&numeric_a.ready, &snap).is_err());
    }

    // 6. Malformed JSON, truncated/trailing bytes, bad hex, and injected/cached unknown fields.
    assert!(Collector::import_json(&named_a.ready, b"").is_err());
    assert!(
        Collector::import_json(
            &named_a.ready,
            &valid_named_bytes[..valid_named_bytes.len() - 1]
        )
        .is_err()
    );
    let mut with_trailing = valid_named_bytes.clone();
    with_trailing.extend_from_slice(b" {}");
    assert!(Collector::import_json(&named_a.ready, &with_trailing).is_err());

    // Bad hex in offer_id and opening.
    let bad_offer_hex =
        br#"{"version":1,"offer_id":"zzzz","evidence":{"kind":"named","votes":[]}}"#;
    assert!(Collector::import_json(&named_a.ready, bad_offer_hex).is_err());
    let bad_opening_hex = format!(
        r#"{{"version":1,"offer_id":"{}","evidence":{{"kind":"named","votes":[{{"oracle":0,"label":"repay","opening":"abcd"}}]}}}}"#,
        hex::encode(named_offer_id)
    );
    assert!(Collector::import_json(&named_a.ready, bad_opening_hex.as_bytes()).is_err());

    // Unknown/cached fields rejected at every nesting level.
    let mut top_extra: serde_json::Value = serde_json::from_slice(&valid_named_bytes)?;
    top_extra["status"] = serde_json::json!("ready");
    assert!(Collector::import_json(&named_a.ready, &serde_json::to_vec(&top_extra)?).is_err());

    let mut evidence_extra: serde_json::Value = serde_json::from_slice(&valid_named_bytes)?;
    evidence_extra["evidence"]["quorum"] = serde_json::json!(2);
    assert!(Collector::import_json(&named_a.ready, &serde_json::to_vec(&evidence_extra)?).is_err());

    let mut named_vote_extra: serde_json::Value = serde_json::from_slice(&valid_named_bytes)?;
    named_vote_extra["evidence"]["votes"][0]["outcome"] = serde_json::json!("repay");
    assert!(
        Collector::import_json(&named_a.ready, &serde_json::to_vec(&named_vote_extra)?).is_err()
    );

    let mut num_vote_extra: serde_json::Value = serde_json::from_slice(&valid_num_bytes)?;
    num_vote_extra["evidence"]["votes"][0]["prefix"] = serde_json::json!("0");
    assert!(
        Collector::import_json(&numeric_a.ready, &serde_json::to_vec(&num_vote_extra)?).is_err()
    );

    let mut obs_extra: serde_json::Value = serde_json::from_slice(&valid_num_bytes)?;
    obs_extra["evidence"]["votes"][0]["observation"]["bits"] = serde_json::json!(8);
    assert!(Collector::import_json(&numeric_a.ready, &serde_json::to_vec(&obs_extra)?).is_err());

    // Duplicate JSON keys rejected.
    let dup_version = format!(
        r#"{{"version":1,"version":1,"offer_id":"{}","evidence":{{"kind":"named","votes":[]}}}}"#,
        hex::encode(named_offer_id)
    );
    assert!(Collector::import_json(&named_a.ready, dup_version.as_bytes()).is_err());

    let dup_kind = format!(
        r#"{{"version":1,"offer_id":"{}","evidence":{{"kind":"named","kind":"named","votes":[]}}}}"#,
        hex::encode(named_offer_id)
    );
    assert!(Collector::import_json(&named_a.ready, dup_kind.as_bytes()).is_err());
    Ok(())
}

#[test]
fn a_recipient_can_settle_one_named_quorum_without_the_rest_of_the_menu() -> Result<()> {
    use hdk::contract::claim::Claim;
    let fx = fresh_named_contract(3, 2, &["repay", "sell", "private-other-route"])?;
    let loan = &fx.ready;
    let label = "sell";
    let claim = loan.claim(label)?;
    let bytes = claim.encode();
    let pin = claim.sha256();
    let point = loan.outpoint();
    let coin = loan.collateral().clone();
    let event = fx.event_id;
    let offer_id = loan.id();
    let approved_outputs = loan.offer().terms.outcomes[label].clone();
    let mut collector = loan.collector();
    assert!(loan.claim("absent").is_err());
    assert!(
        !bytes
            .windows("private-other-route".len())
            .any(|w| w == b"private-other-route")
    );
    let receipt = |indices: &[usize]| Receipt::Quorum {
        label: label.into(),
        votes: indices
            .iter()
            .map(|&i| (i, fx.named_opening(i, label)))
            .collect(),
    };
    let full = receipt(&[0, 1, 2]);
    let complete = full.settle(loan)?;
    for index in [2, 0] {
        collector.record_named(index, label, fx.named_opening(index, label))?;
    }
    let selected = collector.receipt()?;
    let expected = selected.settle(loan)?;
    let rejected = [
        receipt(&[1]),
        receipt(&[0, 0]),
        Receipt::Timeout,
        Receipt::Event {
            label: label.into(),
            opening: fx.named_opening(0, label),
        },
        Receipt::Quorum {
            label: "private-other-route".into(),
            votes: vec![
                (0, fx.named_opening(0, label)),
                (1, fx.named_opening(1, label)),
            ],
        },
    ];
    drop(collector);
    drop(fx);
    let recipient = Claim::open(&bytes, pin, point, &coin)?;
    assert_eq!(recipient.commitments().len(), 3);
    let Receipt::Quorum { votes, .. } = &selected else {
        unreachable!()
    };
    for (index, opening) in votes {
        recipient.verify_opening(*index, opening)?;
        assert_eq!(
            recipient.commitments()[*index],
            hdk::oracle::commitment(opening)
        );
        assert!(recipient.verify_opening((*index + 1) % 3, opening).is_err());
        assert!(recipient.verify_opening(3, opening).is_err());
    }
    assert_eq!(recipient.offer_id(), offer_id);
    assert_eq!(recipient.event_id(), event);
    assert_eq!(recipient.threshold(), 2);
    assert_eq!(recipient.transaction().output, approved_outputs);
    assert_eq!(recipient.settle(&selected)?, expected);
    assert_eq!(recipient.settle(&full)?, complete);
    for r in rejected {
        assert!(recipient.settle(&r).is_err());
    }
    let numeric = fresh_numeric_contract(8, 127, 3, 2)?;
    assert!(numeric.ready.claim("0").is_err());
    Ok(())
}
