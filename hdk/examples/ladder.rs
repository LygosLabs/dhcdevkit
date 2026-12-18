//! Synthetic, offline ladder and optional single-sample cost report.
use anyhow::{Result, ensure};
use hdk::{
    bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid, hashes::Hash},
    ladder::{Delivery, Plan, Policy, VerifiedLadder},
    oracle,
    p2mr::{self, Profile},
    signing::{ExitSigner, Mode, StatelessKey},
};
use std::{collections::BTreeMap, num::NonZeroUsize, time::Instant};

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut bench = false;
    let mut workers = NonZeroUsize::MIN;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bench" => bench = true,
            "--workers" => {
                workers = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("missing worker count"))?
                    .parse()?
            }
            _ => anyhow::bail!("usage: ladder [--bench] [--workers N]"),
        }
    }
    let (steps, buyers) = if bench { (10, 61) } else { (3, 2) };
    for profile in [Profile::HashCover, Profile::Typed] {
        for fixed in [true, false] {
            run(profile, fixed, steps, buyers, workers)?;
        }
    }
    Ok(())
}

fn run(
    profile: Profile,
    fixed: bool,
    steps: usize,
    count: usize,
    workers: NonZeroUsize,
) -> Result<()> {
    // Test destinations only. No keys persist beyond this process.
    let payout = || -> Result<ScriptBuf> {
        p2mr::payout(
            profile,
            StatelessKey::fresh()?.public_key(),
            StatelessKey::fresh()?.public_key(),
        )
    };
    let labels = (0..count).map(|i| format!("buyer-{i:03}"));
    let mut wallets = BTreeMap::new();
    let delivery = if fixed {
        let mut buyers = BTreeMap::new();
        for label in labels {
            buyers.insert(label, payout()?);
        }
        Delivery::Fixed {
            fee_sat: 6000,
            buyers,
        }
    } else {
        for label in labels {
            wallets.insert(label, StatelessKey::fresh()?);
        }
        Delivery::Registered {
            buyers: wallets
                .iter()
                .map(|(k, v)| (k.clone(), v.public_key()))
                .collect(),
        }
    };
    let mut secret = [0; 32];
    let mut id = [0; 32];
    getrandom::fill(&mut secret)?;
    getrandom::fill(&mut id)?;
    let oracle = StatelessKey::fresh()?;
    let batch = delivery.signatures_per_party(steps)?;
    let start = Instant::now();
    let borrower = ExitSigner::fresh(Mode::Stateful, batch)?.with_workers(workers);
    let lender = ExitSigner::fresh(Mode::Stateful, batch)?.with_workers(workers);
    let keygen = start.elapsed();
    let policy = Policy {
        profile,
        id,
        oracle: oracle.public_key(),
        borrower: borrower.public_key(),
        lender: lender.public_key(),
        collateral_sat: steps as u64 * 10_000_000,
        lot_sat: 10_000_000,
        split_fee_sat: 6000,
        repay_fee_sat: 6000,
        repay_script: payout()?,
        delivery,
    };
    let start = Instant::now();
    let events = policy.announce(&secret, &oracle)?;
    let announce = start.elapsed();
    let start = Instant::now();
    let plan = Plan::new(policy.clone(), events)?;
    // Exchange and verify the actual input, funding transaction, output and index separately.
    let coin = plan.funding_output().clone();
    let funding = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
    let bound = plan.bind(funding)?;
    let build = start.elapsed();
    let start = Instant::now();
    let a = bound.approve(borrower)?;
    let borrower_sign = start.elapsed();
    let b = bound.approve(lender)?;
    let sign = start.elapsed();
    let borrower_bytes = serde_json::to_vec(&a)?.len();
    let lender_bytes = serde_json::to_vec(&b)?.len();
    let start = Instant::now();
    let verified = bound.finish(a, b)?;
    let verify = start.elapsed();
    let bytes = verified.archive()?;
    drop(verified);
    let ready = VerifiedLadder::restore(&bytes, &policy, funding)?;
    ensure!(ready.funding_output() == &coin);
    // Two successive sales to the same buyer, then repay. This example can
    // derive secrets directly. A real observer receives only released values.
    let buyer = "buyer-001";
    let mut sales = Vec::new();
    for step in 0..2 {
        let (main, winner) = policy.event_ids(step)?;
        let sale = oracle::opening(&secret, &main, "sell");
        let won = oracle::opening(&secret, &winner, buyer);
        let split = ready.split(step, sale)?;
        let payment = if fixed {
            ready.deliver(step, buyer, sale, won)?
        } else {
            let output = TxOut {
                value: Amount::from_sat(9_974_000),
                script_pubkey: payout()?,
            };
            ready
                .claim(step, buyer, sale, won, output)?
                .sign(&wallets[buyer])?
        };
        ready.identify(&payment)?;
        sales.push((split.vsize(), payment.vsize()));
    }
    let (main, _) = policy.event_ids(2)?;
    let repay = ready.repay(2, oracle::opening(&secret, &main, "repay"))?;
    println!(
        "{}",
        serde_json::json!({
            "profile":profile,"delivery":if fixed {"fixed"} else {"registered-stateless"},
            "steps":steps,"buyers":count,"signatures_per_party":batch,
            "worker_limit":workers.get(),
            "borrower_sign_us":borrower_sign.as_micros(),
            "lender_sign_us":(sign - borrower_sign).as_micros(),
            "borrower_approval_bytes":borrower_bytes,"lender_approval_bytes":lender_bytes,
            "announce_us":announce.as_micros(),"build_us":build.as_micros(),
            "both_keygen_us":keygen.as_micros(),"both_sign_us":sign.as_micros(),
            "both_verify_us":verify.as_micros(),"archive_bytes":bytes.len(),
            "split_delivery_vbytes":sales,"repay_vbytes":repay.vsize(),
            "repay_sat":repay.output[0].value.to_sat()
        })
    );
    Ok(())
}
