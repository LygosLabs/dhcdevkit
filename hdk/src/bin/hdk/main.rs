#![forbid(unsafe_code)]
mod backup;
mod demo;

use anyhow::{Context, Result};
use bitcoin::{
    OutPoint, Transaction,
    consensus::encode::{deserialize, serialize_hex},
};
use clap::{Parser, Subcommand};
use hdk::{
    contract::{
        VerifiedContract,
        events::Receipt,
        review::{Expectations, ReviewOptions},
    },
    exchange::MAX_TRANSCRIPT_SIZE,
    signing::Mode,
    wire,
};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Parser)]
#[command(
    about = "HDK • offline Discreet Hash Contracts for test fixtures only",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Action,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Signing {
    Stateful,
    Stateless,
}

impl From<Signing> for Mode {
    fn from(value: Signing) -> Self {
        match value {
            Signing::Stateful => Self::Stateful,
            Signing::Stateless => Self::Stateless,
        }
    }
}

#[derive(clap::Args)]
struct Source {
    /// Canonical archive. Local fixture JSON is accepted only without --approved.
    archive: PathBuf,
    /// Exact funding transaction in hex, independently observed.
    funding: PathBuf,
    /// File holding the independently approved offer ID in hex.
    #[arg(long)]
    approved: Option<PathBuf>,
}

impl Source {
    fn restore(&self) -> Result<VerifiedContract> {
        anchor(
            &self.archive,
            &transaction(&self.funding)?,
            self.approved.as_deref(),
        )
    }
}

#[derive(Subcommand)]
enum Action {
    /// Compare signed contract messages with your own reference (0 match, 2 incomplete, 1 mismatch/error).
    Review {
        /// Local policy JSON, prepared independently of the peer messages.
        #[arg(long)]
        policy: PathBuf,
        /// Require both signed acknowledgments for a match.
        #[arg(long)]
        require_backups: bool,
        /// Require profile, width, both parties, funding and payouts in your reference.
        #[arg(long)]
        require_terms: bool,
        /// Restore a saved HDKX exchange in place of separate message files.
        #[arg(long, requires = "pins", conflicts_with = "frames")]
        exchange: Option<PathBuf>,
        /// Trusted local JSON record, separate from the exchange.
        #[arg(long, requires = "exchange")]
        pins: Option<PathBuf>,
        /// Offer [Accept [Sign]] or Archive, optionally with both signed backup acknowledgments.
        #[arg(required_unless_present="exchange", num_args = 1..=5)]
        frames: Vec<PathBuf>,
    },
    /// Audit eight archived SHRINCSnet transactions, or a file in that format.
    Replay { file: Option<PathBuf> },
    /// Generate synthetic loan files. All wallet keys are discarded. Never fund these.
    Demo(demo::Demo),
    /// Write a binary recovery file to stdout. Pass --chunk to emit a sequence of parts.
    Pack(backup::Pack),
    /// Write just one preapproved named outcome to stdout as an HDKC file.
    Claim(backup::Issue),
    /// Review a single claim or assemble it with a matching receipt.
    Redeem(backup::Redeem),
    /// Verify a backup against trusted records and optionally assemble a settlement.
    Recover(backup::Recover),
    /// Estimate archive bytes and each signed exit's vbytes without signing.
    Quote {
        /// Proposed contract as a canonical HDK Offer frame.
        offer: PathBuf,
        #[arg(long, value_enum, default_value = "stateful")]
        borrower: Signing,
        #[arg(long, value_enum, default_value = "stateful")]
        lender: Signing,
    },
    /// Classify the witnessed transaction spending this archive's collateral.
    Identify {
        #[command(flatten)]
        source: Source,
        spend: PathBuf,
        /// Successor archive when checking a cooperative splice or rollover.
        #[arg(long)]
        successor: Option<PathBuf>,
        /// File holding the successor's independently approved offer ID.
        #[arg(long, requires = "successor")]
        successor_approved: Option<PathBuf>,
    },
    /// Verify all signatures against an independently supplied funding transaction.
    Verify(Source),
    /// Assemble a signed exit with no signer, oracle service, or network access.
    Settle {
        #[command(flatten)]
        source: Source,
        receipt: PathBuf,
    },
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() <= limit, "input exceeds {limit} byte limit");
    Ok(bytes)
}

fn read_frame(path: &Path) -> Result<Vec<u8>> {
    read_bounded(path, wire::MAX_FRAME_SIZE)
}

fn read_receipt(path: &Path) -> Result<Receipt> {
    Ok(serde_json::from_slice(&read_frame(path)?)?)
}

fn transaction(path: &Path) -> Result<Transaction> {
    let bytes = read_bounded(path, hdk::recovery::MAX_FUNDING_TX_SIZE * 2 + 2)?;
    Ok(deserialize(&hex::decode(bytes.trim_ascii())?)?)
}

fn anchor(archive: &Path, tx: &Transaction, approved: Option<&Path>) -> Result<VerifiedContract> {
    let coin = tx.output.first().context("missing funding output")?;
    let point = OutPoint::new(tx.compute_txid(), 0);
    let bytes = read_frame(archive)?;
    match approved {
        Some(path) => {
            VerifiedContract::restore_pinned(&bytes, backup::approved_id(path)?, point, coin)
        }
        None => VerifiedContract::restore(&bytes, point, coin),
    }
}

fn main() -> Result<ExitCode> {
    match Cli::parse().command {
        Action::Review {
            policy,
            require_backups,
            require_terms,
            exchange,
            pins,
            frames,
        } => {
            let policy = Expectations::from_json_slice(&read_frame(&policy)?)?;
            let options = ReviewOptions {
                require_backups,
                require_terms,
            };
            let review = if let Some(exchange) = exchange {
                let local = read_bounded(&pins.context("missing trusted pins")?, 64 * 1024)?;
                let transcript = read_bounded(&exchange, MAX_TRANSCRIPT_SIZE)?;
                policy.review_exchange(&transcript, serde_json::from_slice(&local)?, options)?
            } else {
                let messages = frames
                    .iter()
                    .map(|path| read_frame(path))
                    .collect::<Result<Vec<_>>>()?;
                let frames = messages.iter().map(Vec::as_slice).collect::<Vec<_>>();
                policy.review(&frames, options)?
            };
            println!("{}", serde_json::to_string_pretty(&review)?);
            return Ok(ExitCode::from(u8::try_from(review.verdict.exit_code())?));
        }
        Action::Replay { file } => {
            let data = match file {
                Some(p) => String::from_utf8(read_frame(&p)?)?,
                None => include_str!("../../../fixtures/mined-transactions.json").to_string(),
            };
            let records = hdk::replay::replay(&data)?;
            anyhow::ensure!(!records.is_empty(), "no transactions to replay");
            for r in &records {
                println!(
                    "{:5} {:4} vB  {:5} sats  {}",
                    r.case, r.vbytes, r.fee_sats, r.txid
                );
            }
            println!(
                "Verified {} transactions, including P2MR paths and signatures. Block inclusion is outside this check.",
                records.len()
            );
        }
        Action::Demo(d) => d.run()?,
        Action::Pack(p) => p.run()?,
        Action::Claim(c) => c.run()?,
        Action::Redeem(c) => c.run()?,
        Action::Recover(r) => r.run()?,
        Action::Quote {
            offer,
            borrower,
            lender,
        } => {
            let proposal = wire::decode_offer(&read_frame(&offer)?)?;
            let estimate = proposal.estimate(borrower.into(), lender.into())?;
            println!("{}", serde_json::to_string_pretty(&estimate)?);
        }
        Action::Identify {
            source,
            spend,
            successor,
            successor_approved,
        } => {
            let ready = source.restore()?;
            let tx = transaction(&spend)?;
            let next = successor
                .as_ref()
                .map(|path| anchor(path, &tx, successor_approved.as_deref()))
                .transpose()?;
            let identified = ready.identify_spend(&tx, next.as_ref())?;
            println!("{}", serde_json::to_string(&identified)?);
        }
        Action::Verify(source) => {
            let ready = source.restore()?;
            println!(
                "Verified {} signed exits for {}",
                ready.archive().offer.terms.exit_count(),
                ready.outpoint()
            );
        }
        Action::Settle { source, receipt } => {
            let ready = source.restore()?;
            let receipt = read_receipt(&receipt)?;
            println!("{}", serialize_hex(&receipt.settle(&ready)?));
        }
    }
    Ok(ExitCode::SUCCESS)
}
