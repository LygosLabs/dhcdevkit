//! Standalone fee sponsor for a reviewed transaction. The wallet
//! sees only public transactions and its own synthetic coin. No loan archive.
use crate::files;
use anyhow::{Result, ensure};
use bitcoin::{
    Transaction, Wtxid,
    consensus::encode::{deserialize, serialize_hex},
};
use clap::Args;
use hdk::contract::{
    Reserve,
    fees::{
        ChangePolicy, FeeRate, ParentExit, SponsorInput, SponsorPlan, WitnessKind, find_anchor_vout,
    },
};
use hdk::p2mr::Target;
use std::path::{Path, PathBuf};

#[derive(Args)]
pub struct Sponsor {
    /// Disposable HDK wallet directory containing the sponsor key.
    wallet: PathBuf,
    /// Exact signed transaction to sponsor, in hex.
    #[arg(long)]
    parent: PathBuf,
    /// Repeat once per distinct confirmed funding transaction, in any order.
    #[arg(long, required = true)]
    previous: Vec<PathBuf>,
    /// Independently reviewed parent wtxid, including the spending witness.
    #[arg(long)]
    approved: Wtxid,
    /// One confirmed wallet Reserve in JSON form.
    #[arg(long)]
    coin: PathBuf,
    /// Fee target over the two transactions, in satoshis per 1,000 vbytes.
    #[arg(long)]
    sat_per_kvb: u64,
    /// Maximum total fee of the child in satoshis.
    #[arg(long)]
    cap: u64,
}

fn tx(path: &Path) -> Result<Transaction> {
    let bytes = files::bytes(path)?;
    Ok(deserialize(&hex::decode(
        std::str::from_utf8(&bytes)?.trim(),
    )?)?)
}

impl Sponsor {
    pub fn execute(self, target: Target) -> Result<Vec<u8>> {
        let parent = tx(&self.parent)?;

        ensure!(
            parent.compute_wtxid() == self.approved,
            "unreviewed parent transaction"
        );
        let sources = self
            .previous
            .iter()
            .map(|p| tx(p))
            .collect::<Result<Vec<_>>>()?;
        let vout = find_anchor_vout(&parent)?;
        let parent = ParentExit::from_funding_transactions_for_target(
            parent,
            &sources,
            vout,
            WitnessKind::P2A,
            target,
        )?;
        let coin: Reserve = serde_json::from_slice(&files::bytes(&self.coin)?)?;
        let change = ChangePolicy::RequireChange(coin.output.script_pubkey.clone());
        let (profile, other) = crate::funding::wallet_info(target, &self.wallet)?;
        let plan = SponsorPlan::new(
            parent,
            vec![SponsorInput::p2mr(coin, profile)?],
            change,
            FeeRate::from_sat_per_kvb(self.sat_per_kvb)?,
        )?;
        ensure!(
            plan.planned_metrics().child_fee_sats <= self.cap,
            "over sponsor fee cap"
        );
        let mut psbt = plan.create_psbt()?;
        plan.sign_payout_input(&mut psbt, 1, profile, &files::key(&self.wallet)?, other)?;
        let package = plan.finalize(&psbt)?;
        ensure!(
            package.metrics().child_fee_sats <= self.cap,
            "over sponsor fee cap"
        );
        Ok(serde_json::to_vec(&serde_json::json!({
            "child_hex":serialize_hex(package.child()),
            "metrics":package.metrics()
        }))?)
    }
}
