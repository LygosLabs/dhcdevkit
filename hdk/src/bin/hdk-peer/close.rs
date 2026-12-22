//! Separate approval of an exact, final payout by both current participants.
use crate::{files, review_local};
use anyhow::{Result, ensure};
use bitcoin::{TxOut, Txid, consensus::encode::serialize_hex};
use clap::Subcommand;
use hdk::{p2mr::Target, signing::Signature};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Terms {
    outputs: Vec<TxOut>,
    fee_sats: u64,
}

#[derive(Subcommand)]
pub enum Action {
    /// Print the exact unsigned close as transaction hex for local review.
    #[command(name = "close-draft")]
    Draft { dir: PathBuf, terms: PathBuf },
    /// Sign only the independently approved transaction ID. Emits a JSON signature.
    #[command(name = "close-sign")]
    Sign {
        dir: PathBuf,
        terms: PathBuf,
        #[arg(long)]
        approved: Txid,
    },
    /// Verify two JSON signatures and emit the exact signed close as hex.
    #[command(name = "close-finalize")]
    Finalize {
        dir: PathBuf,
        terms: PathBuf,
        borrower: PathBuf,
        lender: PathBuf,
    },
}

impl Action {
    pub fn execute(self, target: Target) -> Result<Vec<u8>> {
        let (dir, terms) = match &self {
            Self::Draft { dir, terms }
            | Self::Sign { dir, terms, .. }
            | Self::Finalize { dir, terms, .. } => (dir, terms),
        };
        let (role, loan) = review_local(target, dir, &files::bytes(&dir.join("archive.hdk"))?)?;
        let terms: Terms = serde_json::from_slice(&files::bytes(terms)?)?;
        let close = loan.cooperative_close(terms.outputs, terms.fee_sats)?;
        match &self {
            Self::Draft { .. } => Ok(serialize_hex(close.transaction()).into_bytes()),
            Self::Sign { approved, .. } => {
                let key = files::key(dir)?;
                ensure!(
                    key.public_key() == crate::expected(&loan.archive().offer, role).joint,
                    "wrong local joint key"
                );
                let signature = close.request(*approved, key.public_key())?.sign(&key)?;
                Ok(serde_json::to_vec(&signature)?)
            }
            Self::Finalize {
                borrower, lender, ..
            } => {
                let read = |path: &PathBuf| -> Result<Signature> {
                    Ok(serde_json::from_slice(&files::bytes(path)?)?)
                };
                let tx = close.finalize(&read(borrower)?, &read(lender)?)?;
                Ok(serialize_hex(&tx).into_bytes())
            }
        }
    }
}
