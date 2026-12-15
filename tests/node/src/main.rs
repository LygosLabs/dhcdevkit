//! Drive two real HDK contracts per profile. BitcoinTestFramework owns all chain I/O.
use anyhow::{Context, Result, bail, ensure};
use hdk::{
    bitcoin::{
        Amount, OutPoint, ScriptBuf, Transaction, TxOut,
        consensus::encode::{deserialize_hex, serialize_hex},
    },
    contract::{
        self, Archive, PartyKeys, Reserve, Terms, Timeout, VerifiedContract,
        events::Policy,
        funding::{Funding, create_dhc_splice_input, decode_funding_psbt},
        spend::{ObservedSpend, Spend, SpendClassification},
        tracker::ContractUtxoTracker,
    },
    numeric::{self, Band, Observation},
    oracle::Digest,
    p2mr::{self, Profile},
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    path::Path,
};

const FEE: u64 = 10_000;
const BITS: u8 = 16;

fn random() -> Result<Digest> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

fn output(sats: u64, script: &ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: script.clone(),
    }
}

struct Loan {
    ready: VerifiedContract,
    borrower: StatelessKey,
    lender: StatelessKey,
    votes: Vec<(usize, Observation)>,
}

struct Scenario {
    profile: Profile,
    wallet: ScriptBuf,
    lender: ScriptBuf,
    borrower: ScriptBuf,
}

impl Scenario {
    fn open(
        &self,
        inputs: Vec<Reserve>,
        locked: u64,
        change: u64,
        prices: [u64; 3],
        timeout: Option<u32>,
    ) -> Result<Loan> {
        let net = locked - FEE;
        let outcomes = numeric::payouts(
            BITS,
            &[
                Band {
                    through: 19_999,
                    outputs: vec![output(net, &self.lender)],
                },
                Band {
                    through: 24_575,
                    outputs: vec![
                        output(4_000_000, &self.lender),
                        output(net - 4_000_000, &self.borrower),
                    ],
                },
                Band {
                    through: 65_535,
                    outputs: vec![output(net, &self.borrower)],
                },
            ],
        )?;
        let event_id = random()?;
        let mut announcements = vec![];
        let mut secrets = vec![];
        for _ in 0..3 {
            let key = StatelessKey::fresh()?;
            let secret = random()?;
            announcements.push((
                key.public_key(),
                numeric::announce(&secret, &key, &event_id, BITS)?,
            ));
            secrets.push(secret);
        }
        let (oracle, announcement) = announcements.remove(0);
        let terms = Terms {
            profile: self.profile,
            event_id,
            oracle,
            source: inputs[0].outpoint,
            reserve: None,
            locked_sats: locked,
            exit_fee_sats: FEE,
            outcomes,
            timeout: timeout.map(|height| Timeout {
                height,
                outputs: vec![output(net, &self.borrower)],
            }),
        };
        let borrower = StatelessKey::fresh()?;
        let lender = StatelessKey::fresh()?;
        let b = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
        let l = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
        let offer = contract::create_offer(contract::CreateOfferParams {
            terms,
            borrower: PartyKeys::new(&b, &borrower),
            lender: PartyKeys::new(&l, &lender),
            announcement,
            policy: Some(Policy {
                threshold: 2,
                additional: announcements,
                bits: Some(BITS),
            }),
        })?
        .with_funding(Funding {
            inputs,
            change: vec![output(change, &self.wallet)],
            fee_sats: FEE,
        })?;
        let id = offer.id()?;
        let accept = contract::accept_offer(&offer, id, l)?;
        let sign = contract::sign_accept(&offer, id, &accept, b)?;
        let ready = contract::verify_signed_contract(
            Archive {
                offer,
                accept,
                sign,
            },
            id,
        )?;
        let mut votes = vec![];
        for (i, (_, a)) in ready.offer().oracles().enumerate() {
            let folder = std::env::temp_dir().join(format!("{}-{i}", hex::encode(event_id)));
            let observation = numeric::decide(&folder, &secrets[i], &event_id, BITS, prices[i], a)?;
            votes.push((i, observation));
        }
        Ok(Loan {
            ready,
            borrower,
            lender,
            votes,
        })
    }
}

fn restore(ready: &VerifiedContract, mined: &Transaction) -> Result<VerifiedContract> {
    let archive = wire::encode(ready.archive())?;
    let point = OutPoint::new(mined.compute_txid(), 0);
    VerifiedContract::restore_pinned(&archive, ready.id(), point, &mined.output[0])
}

fn exchange(message: Value) -> Result<String> {
    println!("{message}");
    io::stdout().flush()?;
    let mut response = String::new();
    io::stdin().read_line(&mut response)?;
    Ok(response)
}

fn tx(raw: &Value) -> Result<Transaction> {
    Ok(deserialize_hex(
        raw.as_str().context("expected transaction hex")?,
    )?)
}

fn main() -> Result<()> {
    let profile = match std::env::args().nth(1).as_deref() {
        Some("typed") => Profile::Typed,
        Some("hashcover") => Profile::HashCover,
        _ => bail!("expected typed or hashcover"),
    };
    let wallet = StatelessKey::fresh()?;
    let backup = StatelessKey::fresh()?;
    let payout = || {
        p2mr::payout(
            profile,
            StatelessKey::fresh()?.public_key(),
            StatelessKey::fresh()?.public_key(),
        )
    };
    let scenario = Scenario {
        profile,
        wallet: p2mr::payout(profile, wallet.public_key(), backup.public_key())?,
        lender: payout()?,
        borrower: payout()?,
    };
    let reply = exchange(json!({
        "wallet": scenario.wallet, "lender": scenario.lender, "borrower": scenario.borrower,
    }))?;
    let (points, height): ([OutPoint; 2], u32) = serde_json::from_str(&reply)?;
    let coin = |index: usize, sats| Reserve {
        outpoint: points[index],
        output: output(sats, &scenario.wallet),
    };
    let old = scenario.open(
        vec![coin(0, 10_500_000)],
        10_000_000,
        490_000,
        [19_999, 19_967, 19_998],
        None,
    )?;
    let mut psbt = old.ready.create_funding_psbt()?;
    old.ready
        .sign_payout_input(&mut psbt, 0, profile, &wallet, backup.public_key())?;
    let lock = old.ready.finalize_funding(&psbt, &[])?;
    // Oracle 1 reports the same payout band, but a different prefix.
    ensure!(old.ready.settle_numeric(&old.votes[..2]).is_err());
    let pair = |loan: &Loan| {
        loan.ready
            .settle_numeric(&[loan.votes[0].clone(), loan.votes[2].clone()])
    };
    let prior = pair(&old)?;

    let new = scenario.open(
        vec![coin(1, 3_000_000), create_dhc_splice_input(&old.ready)],
        12_000_000,
        990_000,
        [20_000, 20_015, 20_031],
        Some(height),
    )?;
    let mut lender = new.ready.create_funding_psbt()?;
    new.ready
        .sign_splice_input(&mut lender, &old.ready, &old.lender)?;
    let mut psbt = decode_funding_psbt(&lender.serialize())?;
    ensure!(new.ready.verify_lender_preapproval(&psbt, &old.ready)? == 1);
    ensure!(new.ready.finalize_funding(&psbt, &[&old.ready]).is_err());
    new.ready
        .sign_splice_input(&mut psbt, &old.ready, &old.borrower)?;
    ensure!(new.ready.finalize_funding(&psbt, &[&old.ready]).is_err());
    new.ready
        .sign_payout_input(&mut psbt, 0, profile, &backup, wallet.public_key())?;
    let topup = new.ready.finalize_funding(&psbt, &[&old.ready])?;
    let response = exchange(json!({
        "lock": serialize_hex(&lock),
        "prior": serialize_hex(&prior),
        "topup": serialize_hex(&topup),
        "timeout": serialize_hex(&new.ready.timeout()?),
        "exit": serialize_hex(&pair(&new)?),
        "unanimous": serialize_hex(&new.ready.settle_numeric(&new.votes)?),
        "archives": [
            {"approved": hex::encode(old.ready.id()), "wire": hex::encode(wire::encode(old.ready.archive())?)},
            {"approved": hex::encode(new.ready.id()), "wire": hex::encode(wire::encode(new.ready.archive())?)},
        ],
    }))?;

    // Reverify the transactions returned by the node, including the extra wallet input.
    let data: Value = serde_json::from_str(&response)?;
    let (lock, topup, exit) = (tx(&data["lock"])?, tx(&data["topup"])?, tx(&data["exit"])?);
    let a = restore(&old.ready, &lock)?;
    let b = restore(&new.ready, &topup)?;
    a.verify_signed_funding(&lock, &[])?;
    b.verify_signed_funding(&topup, &[&a])?;
    ensure!(
        a.identify_spend(&topup, Some(&b))?
            == Spend::Splice {
                successor: b.id(),
                input: 1
            }
    );
    for raw in data["bad_topups"]
        .as_array()
        .context("expected top-up checks")?
    {
        ensure!(b.verify_signed_funding(&tx(raw)?, &[&a]).is_err());
    }
    for raw in data["bad_exits"]
        .as_array()
        .context("expected exit checks")?
    {
        ensure!(b.identify_spend(&tx(raw)?, None).is_err());
    }
    // The chain accepts two complete rows even with an incomplete extra row.
    // Distinguish this canonical-format refusal from a missing quorum.
    let partial = tx(&data["partial"])?;
    ensure!(partial.compute_txid() == exit.compute_txid());
    ensure!(partial.compute_wtxid() != exit.compute_wtxid());
    let refusal = b
        .identify_spend(&partial, None)
        .expect_err("partial vote accepted");
    ensure!(refusal.to_string() == "partial oracle vote", "{refusal}");
    let spend = b.identify_spend(&exit, None)?;
    let partial_tracker = ContractUtxoTracker::load(Path::new(
        data["snapshots"]["partial"]
            .as_str()
            .context("expected partial snapshot path")?,
    ))?;
    ensure!(partial_tracker.balance().total().to_sat() == 0);
    let tracker_refusal = partial_tracker
        .identify_spend(&b, None)
        .expect_err("tracker strict identify_spend accepted partial vote");
    ensure!(
        tracker_refusal.to_string() == "partial oracle vote",
        "{tracker_refusal}"
    );
    let partial_obs: ObservedSpend<'_> = partial_tracker
        .observed_spend(&b, None)?
        .context("missing partial observed spend")?;
    ensure!(partial_obs.info.txid == partial.compute_txid());
    ensure!(partial_obs.info.input_index == 0);
    ensure!(partial_obs.info.status.confirmations() == 1);
    ensure!(partial_obs.wtxid == partial.compute_wtxid());
    ensure!(partial_obs.transaction == &partial);
    ensure!(partial_obs.classification.canonical().is_none());
    ensure!(
        partial_obs.classification
            == SpendClassification::Noncanonical {
                spend: spend.clone(),
                partial_oracles: vec![1],
            }
    );
    let unclass_obs: ObservedSpend<'_> = partial_tracker
        .observed_spend(&a, None)?
        .context("missing unclassified splice observation")?;
    ensure!(unclass_obs.info.txid == topup.compute_txid());
    ensure!(unclass_obs.info.input_index == 1);
    ensure!(unclass_obs.wtxid == topup.compute_wtxid());
    ensure!(unclass_obs.transaction == &topup);
    ensure!(unclass_obs.classification.canonical().is_none());
    let SpendClassification::Unclassified {
        reason: unclassified_reason,
    } = unclass_obs.classification
    else {
        bail!("expected unclassified spend when successor is omitted");
    };
    let splice_obs: ObservedSpend<'_> = partial_tracker
        .observed_spend(&a, Some(&b))?
        .context("missing canonical splice observation")?;
    ensure!(
        splice_obs.classification
            == SpendClassification::Canonical {
                spend: Spend::Splice {
                    successor: b.id(),
                    input: 1,
                }
            }
    );

    let canonical_tracker = ContractUtxoTracker::load(Path::new(
        data["snapshots"]["canonical"]
            .as_str()
            .context("expected canonical snapshot path")?,
    ))?;
    ensure!(canonical_tracker.balance().total().to_sat() == 0);
    ensure!(canonical_tracker.identify_spend(&b, None)? == Some(spend.clone()));
    let canonical_obs: ObservedSpend<'_> = canonical_tracker
        .observed_spend(&b, None)?
        .context("missing canonical observed spend")?;
    ensure!(canonical_obs.info.txid == exit.compute_txid());
    ensure!(canonical_obs.info.txid == partial.compute_txid());
    ensure!(canonical_obs.info.input_index == 0);
    ensure!(canonical_obs.info.status.confirmations() == 2);
    ensure!(canonical_obs.wtxid == exit.compute_wtxid());
    ensure!(canonical_obs.wtxid != partial.compute_wtxid());
    ensure!(canonical_obs.transaction == &exit);
    ensure!(canonical_obs.classification.canonical() == Some(&spend));
    ensure!(
        canonical_obs.classification
            == SpendClassification::Canonical {
                spend: spend.clone(),
            }
    );

    let tracker_summary = json!({
        "strict_identify_spend_on_confirmed_partial": refusal.to_string(),
        "tracker_identify_spend_on_saved_partial_snapshot": tracker_refusal.to_string(),
        "partial_snapshot": {
            "status": "noncanonical",
            "partial_oracles": [1],
            "complete_voters": [0, 2],
            "confirmations": partial_obs.info.status.confirmations(),
            "balance_sats": partial_tracker.balance().total().to_sat(),
            "exact_tx_bytes_preserved": true,
            "wtxid_matches_partial": true,
            "canonical_accessor_is_none": true,
        },
        "unclassified_without_successor": {
            "status": "unclassified",
            "input_index": unclass_obs.info.input_index,
            "exact_tx_bytes_preserved": true,
            "canonical_accessor_is_none": true,
            "reason": unclassified_reason,
        },
        "canonical_snapshot": {
            "status": "canonical",
            "complete_voters": [0, 2],
            "confirmations": canonical_obs.info.status.confirmations(),
            "balance_sats": canonical_tracker.balance().total().to_sat(),
            "exact_tx_bytes_preserved": true,
            "wtxid_matches_canonical": true,
            "wtxid_changed_from_partial": true,
            "txid_unchanged_from_partial": true,
        },
    });
    println!(
        "{}",
        json!({"prior": a.identify_spend(&prior, None)?, "mined": spend, "tracker": tracker_summary})
    );
    Ok(())
}
