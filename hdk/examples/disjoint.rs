//! Synthetic regtest top-up and disposable fixture generator for tests/disjoint.
use anyhow::{Result, ensure};
use hdk::{
    bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, consensus::encode::serialize_hex},
    contract::{
        self, Archive, PartyKeys, Reserve, Terms, VerifiedContract,
        claim::Claim,
        events::Receipt,
        funding::{Funding, create_dhc_splice_input},
    },
    oracle::{self, Announcement, Digest},
    p2mr::{self, Profile},
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::Path,
};

const OLD: u64 = 100_000_000;
const ADD: u64 = 20_000_000;
const FEE: u64 = 10_000;
const RELEASE: &str = "released";

type Table = BTreeMap<String, Vec<TxOut>>;
fn output(sats: u64, script: &ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: script.clone(),
    }
}
fn id() -> Result<Digest> {
    let mut x = [0; 32];
    getrandom::fill(&mut x)?;
    Ok(x)
}
fn winner(i: usize) -> String {
    format!("buyer-{i}")
}
struct Position {
    ready: VerifiedContract,
    borrower: StatelessKey,
    lender: StatelessKey,
}
struct Setup<'a> {
    profile: Profile,
    signer: &'a StatelessKey,
}
impl Setup<'_> {
    fn build(
        &self,
        inputs: Vec<Reserve>,
        fee: u64,
        event_id: Digest,
        announcement: Announcement,
        outcomes: Table,
        prev: Option<&VerifiedContract>,
    ) -> Result<Position> {
        let locked_sats = inputs.iter().map(|x| x.output.value.to_sat()).sum::<u64>() - fee;
        let terms = Terms {
            profile: self.profile,
            event_id,
            oracle: self.signer.public_key(),
            source: inputs[0].outpoint,
            reserve: None,
            locked_sats,
            exit_fee_sats: FEE,
            outcomes,
            timeout: None,
        };
        let inherited = prev.map_or(0, |old| old.offer().exit_count());
        let count = terms.exit_count() + inherited;
        let b = ExitSigner::fresh(Mode::Stateful, count)?;
        let l = ExitSigner::fresh(Mode::Stateful, count)?;
        let borrower = StatelessKey::fresh()?;
        let lender = StatelessKey::fresh()?;
        let params = contract::CreateOfferParams {
            terms,
            announcement,
            policy: None,
            borrower: PartyKeys::new(&b, &borrower),
            lender: PartyKeys::new(&l, &lender),
        };
        let plan = Funding {
            inputs,
            change: vec![],
            fee_sats: fee,
        };
        let offer = match prev {
            Some(old) => contract::disjoint::top_up(params, old, plan)?,
            None => contract::create_offer(params)?.with_funding(plan)?,
        };
        let pinned = offer.id()?;
        let accept = contract::accept_offer(&offer, pinned, l)?;
        let sign = contract::sign_accept(&offer, pinned, &accept, b)?;
        let archive = Archive {
            offer,
            accept,
            sign,
        };
        let ready = contract::verify_signed_contract(archive, pinned)?;
        Ok(Position {
            ready,
            borrower,
            lender,
        })
    }
}

// Use only a pinned single-exit claim, the output and the public opening at redemption.
fn redeem(
    c: &VerifiedContract,
    event: Digest,
    label: &str,
    opening: Digest,
) -> Result<Transaction> {
    let issued = c.claim(&c.offer().row(event, label)?)?;
    let claim = Claim::open(
        &issued.encode(),
        issued.sha256(),
        c.outpoint(),
        &c.funding().output[0],
    )?;
    ensure!(claim.event_id() == event && claim.label() == label);
    ensure!(claim.commitments() == [oracle::commitment(&opening)]);
    let tx = claim.settle(&Receipt::Event {
        label: label.into(),
        opening,
    })?;
    ensure!(tx == c.settle_event(event, label, opening)?);
    c.identify_spend(&tx, None)?;
    Ok(tx)
}
fn ticket(c: &VerifiedContract, e: Digest, label: &str) -> Result<serde_json::Value> {
    let t = c.claim(&c.offer().row(e, label)?)?;
    ensure!(t.event_id() == e && t.label() == label);
    Ok(
        json!({"bytes":hex::encode(t.encode()),"pin":hex::encode(t.sha256()),"event":hex::encode(e)}),
    )
}
fn policy(c: &VerifiedContract) -> Result<contract::review::VerifyPolicy> {
    Ok(contract::review::VerifyPolicy::from_local_offer(c.offer())?.with_approved_offer_id(c.id()))
}

fn main() -> Result<()> {
    let args = std::env::args().collect::<Vec<_>>();
    let fixture = args.get(1).is_some_and(|s| s == "fixture");
    ensure!(
        args.len() == if fixture { 3 } else { 5 },
        "expected fixture DIR, or PROFILE CASE COUNT DIR"
    );
    let profile = match args[1].as_str() {
        "typed" | "fixture" => Profile::Typed,
        "hashcover" => Profile::HashCover,
        _ => anyhow::bail!("profile"),
    };
    let (scenario, n, dir) = if fixture {
        ("dual", 3, Path::new(&args[2]))
    } else {
        (args[2].as_str(), args[3].parse()?, Path::new(&args[4]))
    };
    ensure!((2..=61).contains(&n));
    let key = StatelessKey::fresh()?;
    let recovery = StatelessKey::fresh()?;
    let wallet = p2mr::payout(profile, key.public_key(), recovery.public_key())?;
    let payout = || -> Result<ScriptBuf> {
        p2mr::payout(
            profile,
            StatelessKey::fresh()?.public_key(),
            StatelessKey::fresh()?.public_key(),
        )
    };
    let back = payout()?;
    let parties = (0..=n).map(|_| payout()).collect::<Result<Vec<_>>>()?;
    let who = if scenario == "old-only" {
        0
    } else if scenario == "new-only" {
        n
    } else {
        1
    };
    let sale = winner(who);
    let points: [OutPoint; 2] = if fixture {
        std::fs::create_dir_all(dir)?;
        [
            format!("{}:0", hex::encode(id()?)).parse()?,
            format!("{}:1", hex::encode(id()?)).parse()?,
        ]
    } else {
        println!(
            "{}",
            json!({"wallet":hex::encode(wallet.as_bytes()),"amounts":[OLD+2*FEE,ADD+FEE],
  "back":hex::encode(back.as_bytes()),"liquidator":hex::encode(parties[who].as_bytes())})
        );
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        serde_json::from_str(&line)?
    };
    let old_coin = Reserve {
        outpoint: points[0],
        output: output(OLD + 2 * FEE, &wallet),
    };
    let extra = Reserve {
        outpoint: points[1],
        output: output(ADD + FEE, &wallet),
    };
    let signer = StatelessKey::fresh()?;
    let seed = id()?;
    let setup = Setup {
        profile,
        signer: &signer,
    };
    let (e1, e2) = (id()?, id()?);
    let mut old = Table::from([(RELEASE.into(), vec![output(OLD, &back)])]);
    let mut fresh = Table::from([(RELEASE.into(), vec![output(OLD + ADD, &back)])]);
    for (i, spk) in parties.iter().enumerate() {
        if i < n {
            old.insert(winner(i), vec![output(OLD, spk)]);
        }
        if i > 0 {
            fresh.insert(winner(i), vec![output(OLD + ADD, spk)]);
        }
    }
    let a1 = oracle::announce(&seed, &signer, &e1, old.keys())?;
    let a2 = oracle::announce(&seed, &signer, &e2, fresh.keys())?;
    let a = setup.build(vec![old_coin], FEE, e1, a1.clone(), old, None)?;
    let mut psbt = a.ready.create_funding_psbt()?;
    a.ready
        .sign_payout_input(&mut psbt, 0, profile, &key, recovery.public_key())?;
    let lock = a.ready.finalize_funding(&psbt, &[])?;
    a.ready.verify_signed_funding(&lock, &[])?;
    let b = setup.build(
        vec![create_dhc_splice_input(&a.ready), extra.clone()],
        FEE,
        e2,
        a2.clone(),
        fresh,
        Some(&a.ready),
    )?;
    let offer = b.ready.offer();
    ensure!(offer.terms.outcomes.len() == 2 * n + 2);

    ensure!(offer.row(e1, &winner(n)).is_err() && offer.row(e2, &winner(0)).is_err());
    ensure!(offer.row(id()?, RELEASE).is_err());
    let release = scenario.starts_with("release");
    let label = if release { RELEASE } else { &sale };
    // Issue before signing the splice, while neither oracle decision is known.
    let mut tickets = json!({});
    if a.ready.offer().row(e1, label).is_ok() {
        tickets["old_a"] = ticket(&a.ready, e1, label)?;
        tickets["old_b"] = ticket(&b.ready, e1, label)?;
    }
    if b.ready.offer().row(e2, label).is_ok() {
        tickets["new_b"] = ticket(&b.ready, e2, label)?;
    }
    let mut p = b.ready.create_funding_psbt()?;
    b.ready.sign_splice_input(&mut p, &a.ready, &a.borrower)?;
    b.ready.sign_splice_input(&mut p, &a.ready, &a.lender)?;
    b.ready
        .sign_payout_input(&mut p, 1, profile, &key, recovery.public_key())?;
    let splice = b.ready.finalize_funding(&p, &[&a.ready])?;
    b.ready.verify_signed_funding(&splice, &[&a.ready])?;
    a.ready.identify_spend(&splice, Some(&b.ready))?;
    let archive = wire::encode(b.ready.archive())?;
    let parent = wire::encode(a.ready.archive())?;
    let restored =
        contract::disjoint::restore(&parent, &policy(&a.ready)?, &archive, &policy(&b.ready)?)?;
    ensure!(
        restored.collateral() == &splice.output[0]
            && restored.outpoint().txid == splice.compute_txid()
    );
    let mut response = json!({"lock":serialize_hex(&lock),"splice":serialize_hex(&splice),
   "rows":restored.offer().terms.outcomes.len(),"archive_bytes":archive.len()});
    response["tickets"] = tickets;
    response["receipts"] = json!({});

    // Each first publication goes through HDK's durable single-decision logic. Only
    // the deliberate dual-release control requests two different event decisions.
    let after = matches!(scenario, "normal" | "new-only" | "release-after");
    if !after {
        let x = oracle::decide(dir, &seed, &e1, label, &a1.commitments)?;
        response["receipts"]["old"] = json!(Receipt::Event {
            label: label.into(),
            opening: x
        });
        let a_exit = redeem(&a.ready, e1, label, x)?;
        let b_exit = redeem(&restored, e1, label, x)?;
        ensure!(restored.settle_event(e2, label, x).is_err());
        ensure!(
            oracle::decide(
                dir,
                &seed,
                &e1,
                if release { &sale } else { RELEASE },
                &a1.commitments
            )
            .is_err()
        );
        response["old_a"] = json!(serialize_hex(&a_exit));
        response["old_b"] = json!(serialize_hex(&b_exit));
    }
    if after || scenario == "dual" {
        let y = oracle::decide(dir, &seed, &e2, label, &a2.commitments)?;
        response["receipts"]["new"] = json!(Receipt::Event {
            label: label.into(),
            opening: y
        });
        let b_exit = redeem(&restored, e2, label, y)?;
        ensure!(restored.settle_event(e1, label, y).is_err() && a.ready.settle(label, y).is_err());
        response["new_b"] = json!(serialize_hex(&b_exit));
    }
    if matches!(scenario, "replaced" | "reorg") {
        // The borrower can spend the extra wallet coin on a different transaction.
        // Here that independent spend funds an unrelated disposable contract.
        let e = id()?;
        let table = Table::from([
            ("one".into(), vec![output(ADD - 10 * FEE, &back)]),
            ("two".into(), vec![output(ADD - 10 * FEE, &parties[1])]),
        ]);
        let ann = oracle::announce(&seed, &signer, &e, table.keys())?;
        let other = setup.build(vec![extra], 10 * FEE, e, ann, table, None)?;
        let mut p = other.ready.create_funding_psbt()?;
        other
            .ready
            .sign_payout_input(&mut p, 0, profile, &key, recovery.public_key())?;
        response["other"] = json!(serialize_hex(&other.ready.finalize_funding(&p, &[])?));
    }
    if fixture {
        for (name, c) in [("parent", &a.ready), ("successor", &restored)] {
            std::fs::write(dir.join(format!("{name}.hdk")), wire::encode(c.archive())?)?;
            std::fs::write(
                dir.join(format!("{name}.json")),
                policy(c)?.to_json_pretty()?,
            )?;
        }
        for name in ["old", "new"] {
            std::fs::write(
                dir.join(format!("{name}.json")),
                serde_json::to_vec(&response["receipts"][name])?,
            )?;
        }
    } else {
        println!("{response}");
    }
    Ok(())
}
