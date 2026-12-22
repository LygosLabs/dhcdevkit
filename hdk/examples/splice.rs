//! Test coins only. Run with no arguments for an offline example. The regtest
//! harness uses --node, supplying two outpoints after learning the wallet script.
//! HashCover is the default. Use --typed only on legacy SHRINCSnet.
mod common;
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Amount, OutPoint, Psbt, ScriptBuf, TxOut, Txid, consensus::encode::serialize_hex, hashes::Hash,
};
use hdk::{
    contract::{
        self, Archive, PartyKeys, Reserve, Terms, VerifiedContract,
        events::{Policy, Receipt},
        funding::{Funding, create_dhc_splice_input},
    },
    numeric::{self, Band},
    oracle,
    p2mr::{self, Profile},
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::Path,
};
const FEE: u64 = 10_000;

fn out(sats: u64, script: &ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: script.clone(),
    }
}

struct Position {
    ready: VerifiedContract,
    borrower: StatelessKey,
    lender: StatelessKey,
    oracles: Vec<[u8; 32]>,
}

fn prepare(
    profile: Profile,
    inputs: Vec<Reserve>,
    locked: u64,
    change: u64,
    price: bool,
    wallet: &ScriptBuf,
) -> Result<Position> {
    let mut event_id = [0; 32];
    getrandom::fill(&mut event_id)?;
    let recipient = p2mr::payout(
        profile,
        StatelessKey::fresh()?.public_key(),
        StatelessKey::fresh()?.public_key(),
    )?;
    let repay = vec![out(locked - FEE, wallet)];
    let sell = vec![out(locked - FEE, &recipient)];
    let outcomes = if price {
        numeric::payouts(
            16,
            &[
                Band {
                    through: 19_999,
                    outputs: sell,
                },
                Band {
                    through: 65_535,
                    outputs: repay,
                },
            ],
        )?
    } else {
        BTreeMap::from([("repay".into(), repay), ("sell".into(), sell)])
    };
    let mut oracles = Vec::new();
    let mut announcements = Vec::new();
    for _ in 0..3 {
        let mut key = [0; 32];
        getrandom::fill(&mut key)?;
        let signer = StatelessKey::fresh()?;
        let announcement = if price {
            numeric::announce(&key, &signer, &event_id, 16)?
        } else {
            oracle::announce(&key, &signer, &event_id, outcomes.keys())?
        };
        oracles.push(key);
        announcements.push((signer.public_key(), announcement));
    }
    let (oracle, announcement) = announcements.remove(0);
    let terms = Terms {
        profile,
        event_id,
        oracle,
        source: inputs[0].outpoint,
        reserve: None,
        locked_sats: locked,
        exit_fee_sats: FEE,
        outcomes,
        timeout: None,
    };
    let b = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let l = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let borrower = StatelessKey::fresh()?;
    let lender = StatelessKey::fresh()?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&b, &borrower),
        lender: PartyKeys::new(&l, &lender),
        announcement,
        policy: Some(Policy {
            threshold: 2,
            additional: announcements,
            bits: price.then_some(16),
        }),
    })?
    .with_funding(Funding {
        inputs,
        change: vec![out(change, wallet)],
        fee_sats: FEE,
    })?;
    // The example trusts its own inputs. Independent peers must review terms.
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, l)?;
    let sign = contract::sign_accept(&offer, id, &accept, b)?;
    let archive = Archive {
        offer,
        accept,
        sign,
    };
    let frame = wire::encode(&archive)?;
    let ready = contract::verify_signed_contract(wire::decode(&frame, id)?, id)?;
    Ok(Position {
        ready,
        borrower,
        lender,
        oracles,
    })
}

fn approvals(old: &Position, next: &VerifiedContract) -> Result<Psbt> {
    let mut borrower = next.create_funding_psbt()?;
    let mut lender = borrower.clone();
    next.sign_splice_input(&mut borrower, &old.ready, &old.borrower)?;
    next.sign_splice_input(&mut lender, &old.ready, &old.lender)?;
    // The second approval can come from a different machine.
    next.combine_funding_psbt(&mut borrower, Psbt::deserialize(&lender.serialize())?)?;
    Ok(borrower)
}

fn receipt(pos: &Position, folder: &Path) -> Result<Receipt> {
    let o = &pos.ready.archive().offer;
    let p = o.policy.as_ref().context("expected quorum")?;
    let id = &o.terms.event_id;
    if let Some(bits) = p.bits {
        let a = numeric::decide(
            &folder.join("a"),
            &pos.oracles[0],
            id,
            bits,
            19_999,
            &o.announcement,
        )?;
        let c = numeric::decide(
            &folder.join("c"),
            &pos.oracles[2],
            id,
            bits,
            19_998,
            &p.additional[1].1,
        )?;
        Ok(Receipt::Numeric {
            votes: vec![(0, a), (2, c)],
        })
    } else {
        let a = oracle::decide(
            &folder.join("a"),
            &pos.oracles[0],
            id,
            "repay",
            &o.announcement.commitments,
        )?;
        let c = oracle::decide(
            &folder.join("c"),
            &pos.oracles[2],
            id,
            "repay",
            &p.additional[1].1.commitments,
        )?;
        Ok(Receipt::Quorum {
            label: "repay".into(),
            votes: vec![(0, a), (2, c)],
        })
    }
}

fn main() -> Result<()> {
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    let profile = common::take_profile(&mut args)?;
    let price = !args.iter().any(|a| a == "--enum");
    let node = args.iter().any(|a| a == "--node");
    let k = StatelessKey::fresh()?;
    let backup = StatelessKey::fresh()?;
    let script = p2mr::payout(profile, k.public_key(), backup.public_key())?;
    let coins: [OutPoint; 2] = if node {
        println!("{}", hex::encode(script.as_bytes()));
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        serde_json::from_str(&line)?
    } else {
        [1, 2].map(|v| OutPoint::new(Txid::from_byte_array([v; 32]), 0))
    };
    let coin = |i: usize, n| Reserve {
        outpoint: coins[i],
        output: out(n, &script),
    };
    let first = prepare(
        profile,
        vec![coin(0, 10_500_000)],
        10_000_000,
        490_000,
        false,
        &script,
    )?;
    let mut p = first.ready.create_funding_psbt()?;
    first
        .ready
        .sign_payout_input(&mut p, 0, profile, &k, backup.public_key())?;
    let lock = first.ready.finalize_funding(&p, &[])?;

    // Use the previous collateral at input one. Return unused new funds as change.
    let second = prepare(
        profile,
        vec![coin(1, 3_000_000), create_dhc_splice_input(&first.ready)],
        12_000_000,
        990_000,
        false,
        &script,
    )?;
    let mut p = approvals(&first, &second.ready)?;
    second
        .ready
        .sign_payout_input(&mut p, 0, profile, &backup, k.public_key())?;
    let add = second.ready.finalize_funding(&p, &[&first.ready])?;

    // Reduce collateral and let a fresh counterparty take the new lender role.
    let third = prepare(
        profile,
        vec![create_dhc_splice_input(&second.ready)],
        10_490_000,
        1_500_000,
        price,
        &script,
    )?;
    let p = approvals(&second, &third.ready)?;
    let withdraw = third.ready.finalize_funding(&p, &[&second.ready])?;
    let folder = std::env::temp_dir().join(format!("hdk-example-{:016x}", getrandom::u64()?));
    std::fs::create_dir(&folder)?;
    let result = receipt(&third, &folder);
    std::fs::remove_dir_all(folder)?;
    let proof = result?;
    let exit = proof.settle(&third.ready)?;
    if let Some(i) = args.iter().position(|x| x == "--save") {
        let dir = Path::new(
            args.get(i + 1)
                .context("expected a new directory after --save")?,
        );
        std::fs::create_dir(dir)?;
        std::fs::write(
            dir.join("archive.json"),
            serde_json::to_vec(third.ready.archive())?,
        )?;
        std::fs::write(
            dir.join("archive.hdk"),
            wire::encode(third.ready.archive())?,
        )?;
        std::fs::write(dir.join("approved.id"), hex::encode(third.ready.id()))?;
        std::fs::write(dir.join("receipt.json"), serde_json::to_vec(&proof)?)?;
        std::fs::write(dir.join("funding.hex"), serialize_hex(&withdraw))?;
        std::fs::write(dir.join("exit.hex"), serialize_hex(&exit))?;
    }
    ensure!(
        exit.output[0].value == Amount::from_sat(10_480_000),
        "unexpected settlement"
    );
    if node {
        println!(
            "{}",
            serde_json::to_string(
                &[lock, add, withdraw, exit]
                    .iter()
                    .map(serialize_hex)
                    .collect::<Vec<_>>()
            )?
        );
    } else {
        println!(
            "Synthetic {profile:?} loan, 10M → 12M → 10.49M sats, {} signed exits, 2 of 3 oracles, final payout {} sats. No broadcast.",
            third.ready.archive().offer.terms.exit_count(),
            exit.output[0].value.to_sat()
        );
    }
    Ok(())
}
