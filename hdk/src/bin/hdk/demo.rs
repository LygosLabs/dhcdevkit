//! Test fixtures only. All roles share the demonstration process. No wallet persists.
use anyhow::{Result, ensure};
use bitcoin::{Amount, OutPoint, TxOut, Txid, consensus::encode::serialize_hex, hashes::Hash};
use clap::{Args, ValueEnum};
use hdk::contract::events::Receipt;
use hdk::{
    contract::{self, Archive, PartyKeys, Reserve, Terms, Timeout, VerifiedContract},
    oracle::{self, Digest},
    p2mr::{self, Profile, Target},
    signing::{ExitSigner, Mode, StatelessKey},
};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Copy, Clone, ValueEnum)]
enum Rules {
    Typed,
    Hashcover,
}
#[derive(Copy, Clone, ValueEnum)]
enum Signers {
    Stateful,
    Mixed,
    Stateless,
}

#[derive(Args)]
pub struct Demo {
    /// New directory. Existing runs are never overwritten.
    dir: PathBuf,
    /// Typed is for legacy SHRINCSnet tests only. HDK_TARGET=hashstone rejects it.
    #[arg(long, value_enum, default_value = "hashcover")]
    profile: Rules,
    /// Borrower first. Mixed uses a stateless borrower and stateful lender.
    #[arg(long, value_enum, default_value = "stateful")]
    mode: Signers,
    /// Maximum CPU workers per one-use exit batch.
    #[arg(long, default_value = "1")]
    workers: std::num::NonZeroUsize,
    /// Distinct recipient scripts in the liquidation menu.
    #[arg(long,default_value_t=10,value_parser=clap::value_parser!(u16).range(1..=1021))]
    recipients: u16,
    /// repay, cancel, timeout or a numbered liquidation. With --lots add e.g. -85.
    #[arg(long, default_value = "repay")]
    outcome: String,
    /// Offer five amounts per recipient, plus repayment and cancellation. No timeout.
    #[arg(long)]
    lots: bool,
    /// Include every hypothetical receipt for a throwaway regtest menu. Never a live oracle.
    #[arg(long, requires = "lots", conflicts_with_all = ["rollover", "top_up"])]
    simulate_all: bool,
    /// Cooperatively replace the loan before settlement.
    #[arg(long)]
    rollover: bool,
    /// Preapprove adding a known 2,000,000-sat reserve.
    #[arg(long, conflicts_with = "rollover")]
    top_up: bool,
    /// Optional regtest reserve transaction ID and output index.
    #[arg(long,requires_all=["top_up","reserve_script"])]
    reserve: Option<OutPoint>,
    #[arg(long, requires = "reserve",value_parser=bitcoin::ScriptBuf::from_hex)]
    reserve_script: Option<bitcoin::ScriptBuf>,
    /// Optional regtest MiniWallet coin containing 10,010,000 sats.
    #[arg(long)]
    source: Option<OutPoint>,
    /// Illustrative absolute timeout height for the simple menu.
    #[arg(long, default_value_t = 120)]
    height: u32,
}

fn save(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = File::create_new(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

// Take ownership of the old lender key. The borrower only gets the approval file.
fn persist_approval(
    first: &VerifiedContract,
    next: &VerifiedContract,
    lender: StatelessKey,
    path: &Path,
) -> Result<()> {
    let approval = first.approve_rollover(next, &lender)?;
    save(path, &serde_json::to_vec(&approval)?)
}

fn nonce() -> Result<Digest> {
    let mut b = [0; 32];
    getrandom::fill(&mut b)?;
    Ok(b)
}

struct State {
    ready: VerifiedContract,
    borrower: StatelessKey,
    lender: StatelessKey,
}

impl Demo {
    fn loan(
        &self,
        profile: Profile,
        source: OutPoint,
        sats: u64,
        reserve: Option<Reserve>,
        oracle_key: &Digest,
        attester: &StatelessKey,
    ) -> Result<State> {
        let wallet = || {
            p2mr::payout(
                profile,
                StatelessKey::fresh()?.public_key(),
                StatelessKey::fresh()?.public_key(),
            )
        };
        let borrower_spk = wallet()?;
        let refund = |amount| TxOut {
            value: Amount::from_sat(amount),
            script_pubkey: borrower_spk.clone(),
        };
        let net = sats - 10_000;
        let mut outcomes = BTreeMap::from([
            ("repay".to_owned(), vec![refund(net)]),
            ("cancel".to_owned(), vec![refund(net)]),
        ]);
        let lots: &[u64] = if self.lots {
            &[55, 70, 85, 95, 100]
        } else {
            &[85]
        };
        for n in 1..=self.recipients {
            let spk = wallet()?;
            for &percent in lots {
                let label = if self.lots {
                    format!("liquidate-{n:02}-{percent}")
                } else {
                    format!("liquidate-{n:02}")
                };
                let amount = net * percent / 100;
                let mut outputs = vec![TxOut {
                    value: Amount::from_sat(amount),
                    script_pubkey: spk.clone(),
                }];
                if amount < net {
                    outputs.push(refund(net - amount));
                }
                outcomes.insert(label, outputs);
            }
        }
        let timeout = (!self.lots).then(|| Timeout {
            height: self.height,
            outputs: vec![refund(net)],
        });
        let terms = Terms {
            profile,
            event_id: nonce()?,
            oracle: attester.public_key(),
            source,
            reserve,
            locked_sats: sats,
            exit_fee_sats: 10_000,
            outcomes,
            timeout,
        };
        let event = oracle::announce(oracle_key, attester, &terms.event_id, terms.outcomes.keys())?;
        let count = terms.exit_count();
        let (bm, lm) = match self.mode {
            Signers::Stateful => (Mode::Stateful, Mode::Stateful),
            Signers::Mixed => (Mode::Stateless, Mode::Stateful),
            Signers::Stateless => (Mode::Stateless, Mode::Stateless),
        };
        let b = ExitSigner::fresh(bm, count)?.with_workers(self.workers);
        let l = ExitSigner::fresh(lm, count)?.with_workers(self.workers);
        let borrower = StatelessKey::fresh()?;
        let lender = StatelessKey::fresh()?;
        let offer = contract::create_offer(contract::CreateOfferParams {
            terms,
            borrower: PartyKeys::new(&b, &borrower),
            lender: PartyKeys::new(&l, &lender),
            announcement: event,
            policy: None,
        })?;
        offer.estimate(bm, lm)?.require_fit()?;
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
        Ok(State {
            ready,
            borrower,
            lender,
        })
    }

    pub fn run(self, target: Target) -> Result<()> {
        let profile = match self.profile {
            Rules::Typed => Profile::Typed,
            Rules::Hashcover => Profile::HashCover,
        };
        target.check_profile(profile)?;
        let key = nonce()?;
        let signer = StatelessKey::fresh()?;
        let source = match self.source {
            Some(o) => o,
            None => OutPoint::new(Txid::from_byte_array(nonce()?), 0),
        };
        ensure!(!self.dir.exists(), "demo directory already exists");
        let first = self.loan(profile, source, 10_000_000, None, &key, &signer)?;
        let next = if self.top_up {
            let (outpoint, script_pubkey) = match (self.reserve, &self.reserve_script) {
                (Some(coin), Some(script)) => (coin, script.clone()),
                _ => (
                    OutPoint::new(Txid::from_byte_array(nonce()?), 0),
                    p2mr::payout(
                        profile,
                        StatelessKey::fresh()?.public_key(),
                        StatelessKey::fresh()?.public_key(),
                    )?,
                ),
            };
            let reserve = Reserve {
                outpoint,
                output: TxOut {
                    script_pubkey,
                    value: Amount::from_sat(2_000_000),
                },
            };
            Some(self.loan(
                profile,
                first.ready.outpoint(),
                11_990_000,
                Some(reserve),
                &key,
                &signer,
            )?)
        } else if self.rollover {
            Some(self.loan(
                profile,
                first.ready.outpoint(),
                9_990_000,
                None,
                &key,
                &signer,
            )?)
        } else {
            None
        };
        let final_loan = next.as_ref().map_or(&first.ready, |s| &s.ready);
        let offer = &final_loan.archive().offer;
        ensure!(
            offer.terms.outcomes.contains_key(&self.outcome)
                || self.outcome == "timeout" && offer.refund().is_some(),
            "invalid outcome for this menu"
        );
        fs::create_dir(&self.dir)?;
        // In a real protocol each party must separately acknowledge its own durable backup.
        let archive = serde_json::to_vec_pretty(final_loan.archive())?;
        save(&self.dir.join("offer.hdk"), &hdk::wire::encode(offer)?)?;
        let backup = |stem: &str, id: &str, ready: &VerifiedContract| -> Result<()> {
            save(&self.dir.join(id), hex::encode(ready.id()).as_bytes())?;
            save(&self.dir.join(stem), &hdk::wire::encode(ready.archive())?)
        };
        save(&self.dir.join("archive.json"), &archive)?;
        backup("archive.hdk", "approved.id", final_loan)?;
        if next.is_some() {
            save(
                &self.dir.join("initial.json"),
                &serde_json::to_vec_pretty(first.ready.archive())?,
            )?;
            backup("initial.hdk", "initial.id", &first.ready)?;
        }
        File::open(&self.dir)?.sync_all()?;
        let funding = if let Some(ref next) = next {
            let stored = self.dir.join("lender-approval.json");
            persist_approval(&first.ready, &next.ready, first.lender, &stored)?;
            // The lender's old amendment key is never used beyond this step.
            let l = serde_json::from_slice(&fs::read(stored)?)?;
            let b = first.ready.approve_rollover(&next.ready, &first.borrower)?;
            let roll = first.ready.rollover(&next.ready, &b, &l)?;
            save(
                &self.dir.join("initial.hex"),
                serialize_hex(first.ready.funding()).as_bytes(),
            )?;
            roll
        } else {
            first.ready.funding().clone()
        };
        save(
            &self.dir.join("funding.hex"),
            serialize_hex(&funding).as_bytes(),
        )?;
        let receipt = if self.simulate_all {
            // A simulator can compare hypothetical worlds before selecting one
            // witness. This mode never creates a decision record or opens an
            // existing event. All material belongs to this fresh throwaway loan.
            let counterfactual = |label: &str| Receipt::Event {
                label: label.to_owned(),
                opening: oracle::opening(&key, &offer.terms.event_id, label),
            };
            let mut bytes = Vec::new();
            for label in offer.terms.outcomes.keys() {
                serde_json::to_writer(&mut bytes, &counterfactual(label))?;
                bytes.push(b'\n');
            }
            save(&self.dir.join("simulation.jsonl"), &bytes)?;
            println!(
                "Counterfactual fixture. All outcomes are open. Never fund this test contract with real coins."
            );
            counterfactual(&self.outcome)
        } else if self.outcome == "timeout" {
            Receipt::Timeout
        } else {
            let opening = oracle::decide(
                &self.dir.join("oracle"),
                &key,
                &offer.terms.event_id,
                &self.outcome,
                &offer.announcement.commitments,
            )?;
            Receipt::Event {
                label: self.outcome.clone(),
                opening,
            }
        };
        save(
            &self.dir.join("receipt.json"),
            &serde_json::to_vec_pretty(&receipt)?,
        )?;
        let restored = VerifiedContract::restore_pinned(
            &super::read_frame(&self.dir.join("archive.hdk"))?,
            final_loan.id(),
            OutPoint::new(funding.compute_txid(), 0),
            &funding.output[0],
        )?;
        let tx = receipt.settle(&restored)?;
        save(&self.dir.join("exit.hex"), serialize_hex(&tx).as_bytes())?;
        println!("Research demo only. Discarded keys. Never send funds.");
        println!(
            "{:?} · {} archived exits · {} bytes of JSON",
            offer.terms.profile,
            offer.exit_count(),
            archive.len()
        );
        println!(
            "Collateral {}  {} sats",
            restored.outpoint(),
            offer.terms.locked_sats
        );
        println!("{}  {}  {} vB", self.outcome, tx.compute_txid(), tx.vsize());
        println!(
            "Outputs in sats {:?}",
            tx.output
                .iter()
                .map(|o| o.value.to_sat())
                .collect::<Vec<_>>()
        );
        Ok(())
    }
}
