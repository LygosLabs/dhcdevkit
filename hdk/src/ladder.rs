//! Fixed gross lots with pre-signed repayment and split transactions.
//! Winner choice happens downstream of a split, so it cannot change the next
//! collateral outpoint. Only synthetic, closed-roster SHRINCSnet experiments.
//! See LADDER.md for the trust model and backup procedure.

mod policy;
mod settlement;
pub use policy::{Delivery, Policy};
pub use settlement::Spend;

use crate::{
    contract::{self, events::condition_script},
    oracle::{self, Announcement, Digest},
    p2mr::{self, Branch, Profile},
    signing::{ExitSigner, Key, Signature, StatelessKey, StatelessRequest},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, absolute};
use serde::{Deserialize, Serialize};

/// The two signed menus for a single step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Events {
    /// Exactly "repay" and "sell".
    pub main: Announcement,
    /// Exactly the buyer labels in the policy.
    pub winner: Announcement,
}

struct Stage {
    collateral: TxOut,
    main: Vec<Branch>,
    sold: TxOut,
    winners: Vec<Branch>,
}

/// Authenticated menus and reconstructed P2MR trees, before selecting a funding outpoint.
pub struct Plan {
    policy: Policy,
    events: Vec<Events>,
    stages: Vec<Stage>,
}

fn leaf(hash: Digest, checks: &[u8]) -> ScriptBuf {
    let mut bytes = condition_script(1, 1, [[hash]]);
    bytes.extend(checks);
    ScriptBuf::from_bytes(bytes)
}

fn output(sats: u64, script_pubkey: ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey,
    }
}

fn digest(profile: Profile, tx: &Transaction, coin: &TxOut, branch: &Branch) -> Result<Digest> {
    p2mr::message(
        tx,
        std::slice::from_ref(coin),
        0,
        &branch.script,
        profile.version(),
        profile.key_version(),
    )
}

impl Plan {
    /// Use independently agreed policy, including the oracle and both party keys.
    pub fn new(policy: Policy, events: Vec<Events>) -> Result<Self> {
        let count = policy.stages()?;
        ensure!(events.len() == count, "wrong event count");
        let labels = policy.delivery.labels();
        let profile = policy.profile;
        let pair = profile.pair(&policy.borrower.0, &policy.lender.0);
        oracle::check_commitments(events.iter().flat_map(|e| [&e.main, &e.winner]))?;
        let mut stages = Vec::with_capacity(count);
        for (step, e) in events.iter().enumerate() {
            let (main_id, winner_id) = policy.ids(step)?;
            ensure!(
                e.main
                    .commitments
                    .keys()
                    .map(String::as_str)
                    .eq(["repay", "sell"]),
                "wrong decisions"
            );
            ensure!(
                e.winner.commitments.keys().eq(labels.iter().copied()),
                "wrong buyer roster"
            );
            for (menu, id) in [(&e.main, main_id), (&e.winner, winner_id)] {
                menu.verify(policy.oracle, &id)?;
            }
            let scripts = e
                .main
                .commitments
                .values()
                .map(|hash| leaf(*hash, &pair))
                .collect();
            let (loan_script, main) = p2mr::tree(profile, scripts)?;
            let scripts = e
                .winner
                .commitments
                .iter()
                .map(|(label, hash)| match &policy.delivery {
                    Delivery::Fixed { .. } => leaf(*hash, &pair),
                    Delivery::Registered { buyers } => leaf(*hash, &profile.single(buyers[label])),
                })
                .collect();
            let (sold_script, winners) = p2mr::tree(profile, scripts)?;
            stages.push(Stage {
                collateral: output(
                    policy.collateral_sat - policy.lot_sat * step as u64,
                    loan_script,
                ),
                main,
                sold: output(policy.lot_sat - policy.split_fee_sat, sold_script),
                winners,
            });
        }
        Ok(Self {
            policy,
            events,
            stages,
        })
    }

    /// Exact output to include in the wallet's funding transaction.
    pub fn funding_output(&self) -> &TxOut {
        &self.stages[0].collateral
    }

    /// Bind to the agreed output of a txid-stable funding transaction.
    /// Callers must independently verify the output and its index.
    pub fn bind(self, funding: OutPoint) -> Result<BoundPlan> {
        ensure!(!funding.is_null(), "null funding outpoint");
        let p = &self.policy;
        let mut input = funding;
        let mut templates = Vec::new();
        let mut messages = Vec::new();
        let mut add = |tx: Transaction, coin: &TxOut, branch: &Branch| -> Result<()> {
            messages.push(digest(p.profile, &tx, coin, branch)?);
            templates.push(tx);
            Ok(())
        };
        for (step, s) in self.stages.iter().enumerate() {
            let repay = output(
                s.collateral.value.to_sat() - p.repay_fee_sat,
                p.repay_script.clone(),
            );
            add(
                contract::spend(input, vec![repay], absolute::LockTime::ZERO),
                &s.collateral,
                &s.main[0],
            )?;
            let mut outputs = vec![s.sold.clone()];
            if let Some(next) = self.stages.get(step + 1) {
                outputs.push(next.collateral.clone());
            }
            let split = contract::spend(input, outputs, absolute::LockTime::ZERO);
            let txid = split.compute_txid();
            add(split, &s.collateral, &s.main[1])?;
            if let Delivery::Fixed { fee_sat, buyers } = &p.delivery {
                for (script, branch) in buyers.values().zip(&s.winners) {
                    let payout = output(s.sold.value.to_sat() - fee_sat, script.clone());
                    let tx = contract::spend(
                        OutPoint::new(txid, 0),
                        vec![payout],
                        absolute::LockTime::ZERO,
                    );
                    add(tx, &s.sold, branch)?;
                }
            }
            input = OutPoint::new(txid, 1);
        }
        Ok(BoundPlan {
            plan: self,
            funding,
            templates,
            messages,
        })
    }
}

/// One party's entire ordered batch, without any private keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Approval(Vec<Signature>);

/// The exact transactions both signers reconstruct independently.
pub struct BoundPlan {
    plan: Plan,
    funding: OutPoint,
    templates: Vec<Transaction>,
    messages: Vec<Digest>,
}

impl BoundPlan {
    /// Review in approval order. Each step is repayment, split, then any
    /// fixed deliveries in ascending buyer label order.
    pub fn templates(&self) -> &[Transaction] {
        &self.templates
    }

    /// Consume a fresh signer belonging to one of the parties.
    pub fn approve(&self, signer: ExitSigner) -> Result<Approval> {
        let p = &self.plan.policy;
        ensure!(
            [p.borrower, p.lender].contains(&signer.public_key()),
            "unexpected signer"
        );
        Ok(Approval(signer.sign(p.profile, &self.messages)?))
    }

    /// Verify every transaction approval from each party before funding.
    pub fn finish(self, borrower: Approval, lender: Approval) -> Result<VerifiedLadder> {
        let p = &self.plan.policy;
        for (key, approval) in [(p.borrower, &borrower), (p.lender, &lender)] {
            ensure!(
                approval.0.len() == self.messages.len(),
                "wrong batch length"
            );
            for (i, (msg, sig)) in self.messages.iter().zip(&approval.0).enumerate() {
                key.check(msg, p.profile.context(), sig)
                    .with_context(|| format!("invalid approval {i}"))?;
            }
        }
        Ok(VerifiedLadder {
            bound: self,
            borrower,
            lender,
        })
    }
}

/// Fully checked exits. This does not establish chain state or oracle finality.
pub struct VerifiedLadder {
    bound: BoundPlan,
    borrower: Approval,
    lender: Approval,
}

/// Maximum canonical v1 JSON size. Bound transport reads before deserialization.
pub const MAX_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Archive {
    version: u8,
    policy: Policy,
    events: Vec<Events>,
    funding: OutPoint,
    borrower: Approval,
    lender: Approval,
}

impl VerifiedLadder {
    /// Locally checked policy.
    pub fn policy(&self) -> &Policy {
        &self.bound.plan.policy
    }
    /// Pinned funding outpoint.
    pub fn funding(&self) -> OutPoint {
        self.bound.funding
    }
    /// Check this exact output against the funding transaction.
    pub fn funding_output(&self) -> &TxOut {
        self.bound.plan.funding_output()
    }
    /// Authenticated menus, in stage order.
    pub fn events(&self) -> &[Events] {
        &self.bound.plan.events
    }
    /// Number of possible consecutive sales.
    pub fn stages(&self) -> usize {
        self.events().len()
    }

    /// Self-contained canonical backup. Keep independent pins separately.
    pub fn archive(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(&Archive {
            version: 1,
            policy: self.policy().clone(),
            events: self.events().to_vec(),
            funding: self.funding(),
            borrower: self.borrower.clone(),
            lender: self.lender.clone(),
        })?;
        ensure!(bytes.len() <= MAX_ARCHIVE_BYTES, "oversized archive");
        Ok(bytes)
    }

    /// Require canonical JSON and independent policy and funding pins.
    /// Reconstruct all scripts, outpoints and messages before checking approvals.
    pub fn restore(bytes: &[u8], policy: &Policy, funding: OutPoint) -> Result<Self> {
        ensure!(bytes.len() <= MAX_ARCHIVE_BYTES, "oversized archive");
        let a: Archive = serde_json::from_slice(bytes)?;
        ensure!(
            a.version == 1 && a.funding == funding && &a.policy == policy,
            "wrong archive or pins"
        );
        ensure!(serde_json::to_vec(&a)? == bytes, "noncanonical archive");
        Plan::new(a.policy, a.events)?
            .bind(funding)?
            .finish(a.borrower, a.lender)
    }
}
