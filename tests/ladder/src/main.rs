//! Drive a real HDK fixed-step ladder on a disposable SHRINCSnet regtest.
//! BitcoinTestFramework owns all chain I/O, mempool checks and block mining.

use anyhow::{Context, Result, bail, ensure};
use hdk::{
    bitcoin::{
        Amount, OutPoint, ScriptBuf, Transaction, TxOut,
        consensus::encode::{deserialize_hex, serialize_hex},
    },
    ladder::{Delivery, Plan, Policy, Spend, VerifiedLadder},
    oracle::{self, Digest},
    p2mr::{self, Profile},
    signing::{ExitSigner, Mode, StatelessKey},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{self, Write},
};

const COLLATERAL_SAT: u64 = 100_000_000;
const LOT_SAT: u64 = 10_000_000;
const STEPS: usize = 10;
const BUYER_COUNT: usize = 8;
const SPLIT_FEE_SAT: u64 = 10_000;
const REPAY_FEE_SAT: u64 = 10_000;
const FIXED_DELIVERY_FEE_SAT: u64 = 10_000;
const REGISTERED_CLAIM_FEE_SAT: u64 = 20_000;

fn random_digest() -> Result<Digest> {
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

fn txout(sats: u64, script: &ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: script.clone(),
    }
}

fn exchange(message: Value) -> Result<String> {
    println!("{message}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line)
}

fn parse_tx(value: &Value) -> Result<Transaction> {
    Ok(deserialize_hex(
        value.as_str().context("expected transaction hex")?,
    )?)
}

fn main() -> Result<()> {
    let profile = match std::env::args().nth(1).as_deref() {
        Some("typed") => Profile::Typed,
        Some("hashcover") => Profile::HashCover,
        _ => bail!("expected profile: typed or hashcover"),
    };
    let registered = match std::env::args().nth(2).as_deref() {
        Some("fixed") => false,
        Some("registered") => true,
        _ => bail!("expected delivery mode: fixed or registered"),
    };

    let ladder_id = random_digest()?;
    let oracle_secret = random_digest()?;
    let oracle_signer = StatelessKey::fresh()?;
    let repay_script = payout_script(profile)?;

    let mut buyer_labels = Vec::with_capacity(BUYER_COUNT);
    for i in 1..=BUYER_COUNT {
        buyer_labels.push(format!("buyer-{i:02}"));
    }

    let mut buyer_keys = BTreeMap::new();
    let mut buyer_scripts = BTreeMap::new();
    let delivery = if registered {
        let mut buyers = BTreeMap::new();
        for label in &buyer_labels {
            let key = StatelessKey::fresh()?;
            buyers.insert(label.clone(), key.public_key());
            buyer_keys.insert(label.clone(), key);
            buyer_scripts.insert(label.clone(), payout_script(profile)?);
        }
        Delivery::Registered { buyers }
    } else {
        let mut buyers = BTreeMap::new();
        for label in &buyer_labels {
            let script = payout_script(profile)?;
            buyers.insert(label.clone(), script.clone());
            buyer_scripts.insert(label.clone(), script);
        }
        Delivery::Fixed {
            fee_sat: FIXED_DELIVERY_FEE_SAT,
            buyers,
        }
    };
    // Distinct secondary destination for buyer-01's repeat win in registered mode.
    let buyer01_repeat_script = payout_script(profile)?;

    let expected_sigs = delivery.signatures_per_party(STEPS)?;
    let borrower_signer = ExitSigner::fresh(Mode::Stateful, expected_sigs)?;
    let lender_signer = ExitSigner::fresh(Mode::Stateful, expected_sigs)?;

    let policy = Policy {
        profile,
        id: ladder_id,
        oracle: oracle_signer.public_key(),
        borrower: borrower_signer.public_key(),
        lender: lender_signer.public_key(),
        collateral_sat: COLLATERAL_SAT,
        lot_sat: LOT_SAT,
        split_fee_sat: SPLIT_FEE_SAT,
        repay_fee_sat: REPAY_FEE_SAT,
        repay_script: repay_script.clone(),
        delivery,
    };
    ensure!(policy.stages()? == STEPS);
    ensure!(policy.signatures_per_party()? == expected_sigs);

    let events = policy.announce(&oracle_secret, &oracle_signer)?;
    ensure!(events.len() == STEPS);
    let plan = Plan::new(policy.clone(), events)?;
    let funding_output = plan.funding_output().clone();
    ensure!(funding_output.value.to_sat() == COLLATERAL_SAT);

    let funding_reply = exchange(json!({
        "funding_script": hex::encode(funding_output.script_pubkey.as_bytes()),
        "funding_sats": funding_output.value.to_sat(),
        "repay_script": hex::encode(repay_script.as_bytes()),
        "signatures_per_party": expected_sigs,
    }))?;
    let funding_msg: Value = serde_json::from_str(&funding_reply)?;
    let funding: OutPoint = funding_msg["funding_outpoint"]
        .as_str()
        .context("missing funding_outpoint")?
        .parse()?;

    let bound = plan.bind(funding)?;
    ensure!(bound.templates().len() == expected_sigs);
    let borrower_approval = bound.approve(borrower_signer)?;
    let lender_approval = bound.approve(lender_signer)?;
    let verified = bound.finish(borrower_approval, lender_approval)?;

    // Archive and restore round-trip with negative pin and canonicality checks.
    let archive_bytes = verified.archive()?;
    let mut wrong_funding = funding;
    wrong_funding.vout = funding.vout.wrapping_add(1);
    ensure!(VerifiedLadder::restore(&archive_bytes, &policy, wrong_funding).is_err());

    let mut wrong_policy = policy.clone();
    wrong_policy.repay_fee_sat += 1;
    ensure!(VerifiedLadder::restore(&archive_bytes, &wrong_policy, funding).is_err());

    let mut noncanonical = archive_bytes.clone();
    noncanonical.push(b' ');
    ensure!(VerifiedLadder::restore(&noncanonical, &policy, funding).is_err());

    let ladder = VerifiedLadder::restore(&archive_bytes, &policy, funding)?;
    ensure!(ladder.policy() == &policy);
    ensure!(ladder.funding() == funding);
    ensure!(ladder.funding_output() == &funding_output);
    ensure!(ladder.events() == verified.events());
    ensure!(ladder.stages() == STEPS);

    // Check stage templates across all 10 steps (including terminal step 9).
    let sold_sat = LOT_SAT - SPLIT_FEE_SAT;
    for step in 0..STEPS {
        let split_tpl = ladder.split_template(step)?;
        let repay_tpl = ladder.repay_template(step)?;
        ensure!(split_tpl.input[0].previous_output == repay_tpl.input[0].previous_output);
        let expected_collateral = COLLATERAL_SAT - LOT_SAT * step as u64;
        ensure!(repay_tpl.output.len() == 1);
        ensure!(repay_tpl.output[0].value.to_sat() == expected_collateral - REPAY_FEE_SAT);
        ensure!(repay_tpl.output[0].script_pubkey == repay_script);
        ensure!(split_tpl.output[0].value.to_sat() == sold_sat);
        if step + 1 < STEPS {
            ensure!(split_tpl.output.len() == 2);
            ensure!(split_tpl.output[1].value.to_sat() == expected_collateral - LOT_SAT);
            ensure!(
                ladder.split_template(step + 1)?.input[0].previous_output
                    == OutPoint::new(split_tpl.compute_txid(), 1)
            );
        } else {
            ensure!(split_tpl.output.len() == 1);
        }
    }
    ensure!(ladder.split_template(STEPS).is_err());
    ensure!(ladder.repay_template(STEPS).is_err());

    // Canonical oracle decisions persisted in a disposable temp directory.
    let oracle_dir =
        std::env::temp_dir().join(format!("ladder-oracle-{}", hex::encode(&ladder_id[..8])));
    let decide_main = |step: usize, label: &str| -> Result<Digest> {
        let (main_id, _) = policy.event_ids(step)?;
        oracle::decide(
            &oracle_dir,
            &oracle_secret,
            &main_id,
            label,
            &ladder.events()[step].main.commitments,
        )
    };
    let decide_winner = |step: usize, buyer: &str| -> Result<Digest> {
        let (_, winner_id) = policy.event_ids(step)?;
        oracle::decide(
            &oracle_dir,
            &oracle_secret,
            &winner_id,
            buyer,
            &ladder.events()[step].winner.commitments,
        )
    };

    // Three consecutive partial liquidations (steps 0, 1, 2), then repayment at step 3.
    // buyer-01 wins step 0 and step 2 (repeated winner); buyer-02 wins step 1.
    let sale_0 = decide_main(0, "sell")?;
    let sale_1 = decide_main(1, "sell")?;
    let sale_2 = decide_main(2, "sell")?;
    let repay_3_open = decide_main(3, "repay")?;
    // Conflicting decision in the same oracle directory must fail closed.
    ensure!(decide_main(0, "repay").is_err());
    ensure!(decide_main(3, "sell").is_err());

    let winner_0 = decide_winner(0, "buyer-01")?;
    let winner_1 = decide_winner(1, "buyer-02")?;
    let winner_2 = decide_winner(2, "buyer-01")?;
    ensure!(decide_winner(0, "buyer-02").is_err());

    // Counterfactual openings derived directly for negative & pre-conflict tests.
    let alt_main = |step: usize, label: &str| -> Result<Digest> {
        let (main_id, _) = policy.event_ids(step)?;
        Ok(oracle::opening(&oracle_secret, &main_id, label))
    };
    let alt_winner = |step: usize, buyer: &str| -> Result<Digest> {
        let (_, winner_id) = policy.event_ids(step)?;
        Ok(oracle::opening(&oracle_secret, &winner_id, buyer))
    };
    let repay_0_alt_open = alt_main(0, "repay")?;
    let sale_3_alt_open = alt_main(3, "sell")?;
    let step0_buyer02_open = alt_winner(0, "buyer-02")?;
    let step1_buyer01_open = alt_winner(1, "buyer-01")?;
    let bogus_open = [0x42u8; 32];

    // SDK-level negative checks on openings, steps, buyers, and delivery modes.
    ensure!(ladder.split(0, repay_0_alt_open).is_err());
    ensure!(ladder.split(0, sale_1).is_err());
    ensure!(ladder.split(0, bogus_open).is_err());
    ensure!(ladder.repay(3, sale_3_alt_open).is_err());
    ensure!(ladder.repay(3, repay_0_alt_open).is_err());
    ensure!(ladder.split(STEPS, sale_0).is_err());

    let split_0 = ladder.split(0, sale_0)?;
    let split_1 = ladder.split(1, sale_1)?;
    let split_2 = ladder.split(2, sale_2)?;
    let repay_0_alt = ladder.repay(0, repay_0_alt_open)?;
    let repay_3 = ladder.repay(3, repay_3_open)?;
    let split_3_alt = ladder.split(3, sale_3_alt_open)?;

    let (
        collect_0,
        collect_1,
        collect_2,
        alt_step0_wrong_buyer,
        alt_step1_wrong_buyer,
        expected_collect_fee,
        collect_scripts,
    ) = if registered {
        let net = sold_sat - REGISTERED_CLAIM_FEE_SAT;
        let p0 = txout(net, &buyer_scripts["buyer-01"]);
        let p1 = txout(net, &buyer_scripts["buyer-02"]);
        let p2 = txout(net, &buyer01_repeat_script);

        // Wrong openings, wrong buyer, dust, excessive payout, wrong mode, wrong signer.
        ensure!(ladder.deliver(0, "buyer-01", sale_0, winner_0).is_err());
        ensure!(
            ladder
                .claim(0, "buyer-01", repay_0_alt_open, winner_0, p0.clone())
                .is_err()
        );
        ensure!(
            ladder
                .claim(0, "buyer-01", sale_0, step0_buyer02_open, p0.clone())
                .is_err()
        );
        ensure!(
            ladder
                .claim(0, "buyer-01", sale_0, winner_2, p0.clone())
                .is_err()
        );
        ensure!(
            ladder
                .claim(0, "buyer-02", sale_0, winner_0, p0.clone())
                .is_err()
        );
        ensure!(
            ladder
                .claim(0, "unknown", sale_0, winner_0, p0.clone())
                .is_err()
        );
        ensure!(
            ladder
                .claim(
                    0,
                    "buyer-01",
                    sale_0,
                    winner_0,
                    txout(100, &buyer_scripts["buyer-01"])
                )
                .is_err()
        );
        ensure!(
            ladder
                .claim(
                    0,
                    "buyer-01",
                    sale_0,
                    winner_0,
                    txout(sold_sat, &buyer_scripts["buyer-01"])
                )
                .is_err()
        );
        let req_wrong_signer = ladder.claim(0, "buyer-01", sale_0, winner_0, p0.clone())?;
        ensure!(req_wrong_signer.sign(&buyer_keys["buyer-02"]).is_err());

        let c0 = ladder
            .claim(0, "buyer-01", sale_0, winner_0, p0.clone())?
            .sign(&buyer_keys["buyer-01"])?;
        let c1 = ladder
            .claim(1, "buyer-02", sale_1, winner_1, p1.clone())?
            .sign(&buyer_keys["buyer-02"])?;
        let c2 = ladder
            .claim(2, "buyer-01", sale_2, winner_2, p2.clone())?
            .sign(&buyer_keys["buyer-01"])?;

        // Counterfactual signed tx by another buyer (used to test node rejection
        // when paired with the real winner's opening or another step's opening).
        let alt0 = ladder
            .claim(
                0,
                "buyer-02",
                sale_0,
                step0_buyer02_open,
                txout(net, &buyer_scripts["buyer-02"]),
            )?
            .sign(&buyer_keys["buyer-02"])?;
        let alt1 = ladder
            .claim(
                1,
                "buyer-01",
                sale_1,
                step1_buyer01_open,
                txout(net, &buyer_scripts["buyer-01"]),
            )?
            .sign(&buyer_keys["buyer-01"])?;

        (
            c0,
            c1,
            c2,
            alt0,
            alt1,
            REGISTERED_CLAIM_FEE_SAT,
            [
                buyer_scripts["buyer-01"].clone(),
                buyer_scripts["buyer-02"].clone(),
                buyer01_repeat_script.clone(),
            ],
        )
    } else {
        let net = sold_sat - FIXED_DELIVERY_FEE_SAT;
        let dummy_payout = txout(net, &buyer_scripts["buyer-01"]);

        // Wrong openings, wrong buyer, wrong mode.
        ensure!(
            ladder
                .claim(0, "buyer-01", sale_0, winner_0, dummy_payout)
                .is_err()
        );
        ensure!(
            ladder
                .deliver(0, "buyer-01", repay_0_alt_open, winner_0)
                .is_err()
        );
        ensure!(
            ladder
                .deliver(0, "buyer-01", sale_0, step0_buyer02_open)
                .is_err()
        );
        ensure!(ladder.deliver(0, "buyer-01", sale_0, winner_2).is_err());
        ensure!(ladder.deliver(0, "buyer-02", sale_0, winner_0).is_err());
        ensure!(ladder.deliver(0, "unknown", sale_0, winner_0).is_err());

        let c0 = ladder.deliver(0, "buyer-01", sale_0, winner_0)?;
        let c1 = ladder.deliver(1, "buyer-02", sale_1, winner_1)?;
        let c2 = ladder.deliver(2, "buyer-01", sale_2, winner_2)?;
        let alt0 = ladder.deliver(0, "buyer-02", sale_0, step0_buyer02_open)?;
        let alt1 = ladder.deliver(1, "buyer-01", sale_1, step1_buyer01_open)?;

        (
            c0,
            c1,
            c2,
            alt0,
            alt1,
            FIXED_DELIVERY_FEE_SAT,
            [
                buyer_scripts["buyer-01"].clone(),
                buyer_scripts["buyer-02"].clone(),
                buyer_scripts["buyer-01"].clone(),
            ],
        )
    };

    let confirm_reply = exchange(json!({
        "archive_bytes": archive_bytes.len(),
        "archive": std::str::from_utf8(&archive_bytes)?,
        "policy": policy,
        "sold_sat": sold_sat,
        "split_fee_sat": SPLIT_FEE_SAT,
        "repay_fee_sat": REPAY_FEE_SAT,
        "collect_fee_sat": expected_collect_fee,
        "collect_scripts": collect_scripts.iter().map(|s| hex::encode(s.as_bytes())).collect::<Vec<_>>(),
        "wrong_recipient_script": hex::encode(buyer_scripts["buyer-03"].as_bytes()),
        "openings": {
            "sale_0": hex::encode(sale_0),
            "sale_1": hex::encode(sale_1),
            "repay_0_alt": hex::encode(repay_0_alt_open),
            "sale_3_alt": hex::encode(sale_3_alt_open),
            "winner_0": hex::encode(winner_0),
            "winner_1": hex::encode(winner_1),
            "winner_2": hex::encode(winner_2),
            "step0_buyer02": hex::encode(step0_buyer02_open),
            "step1_buyer01": hex::encode(step1_buyer01_open),
            "bogus": hex::encode(bogus_open),
        },
        "txs": {
            "split_0": serialize_hex(&split_0),
            "split_1": serialize_hex(&split_1),
            "split_2": serialize_hex(&split_2),
            "repay_0_alt": serialize_hex(&repay_0_alt),
            "repay_3": serialize_hex(&repay_3),
            "split_3_alt": serialize_hex(&split_3_alt),
            "collect_0": serialize_hex(&collect_0),
            "collect_1": serialize_hex(&collect_1),
            "collect_2": serialize_hex(&collect_2),
            "alt_step0_wrong_buyer": serialize_hex(&alt_step0_wrong_buyer),
            "alt_step1_wrong_buyer": serialize_hex(&alt_step1_wrong_buyer),
        },
    }))?;

    // Independently identify every confirmed transaction returned from the node
    // and verify every rejected transaction fails identification.
    let observed: Value = serde_json::from_str(&confirm_reply)?;
    let confirmed = &observed["confirmed"];
    ensure!(ladder.identify(&parse_tx(&confirmed["split_0"])?)? == Spend::Split { step: 0 });
    ensure!(ladder.identify(&parse_tx(&confirmed["split_1"])?)? == Spend::Split { step: 1 });
    ensure!(ladder.identify(&parse_tx(&confirmed["split_2"])?)? == Spend::Split { step: 2 });
    ensure!(ladder.identify(&parse_tx(&confirmed["repay_3"])?)? == Spend::Repay { step: 3 });
    ensure!(
        ladder.identify(&parse_tx(&confirmed["collect_0"])?)?
            == Spend::Delivery {
                step: 0,
                buyer: "buyer-01".into(),
            }
    );
    ensure!(
        ladder.identify(&parse_tx(&confirmed["collect_1"])?)?
            == Spend::Delivery {
                step: 1,
                buyer: "buyer-02".into(),
            }
    );
    ensure!(
        ladder.identify(&parse_tx(&confirmed["collect_2"])?)?
            == Spend::Delivery {
                step: 2,
                buyer: "buyer-01".into(),
            }
    );

    let bad_list = observed["bad_txs"]
        .as_array()
        .context("expected bad_txs array")?;
    ensure!(!bad_list.is_empty());
    for raw in bad_list {
        ensure!(
            ladder.identify(&parse_tx(raw)?).is_err(),
            "identify unexpectedly accepted rejected transaction"
        );
    }

    let _ = std::fs::remove_dir_all(&oracle_dir);
    println!(
        "{}",
        json!({
            "identified": 7,
            "rejected_identify": bad_list.len(),
        })
    );
    Ok(())
}
