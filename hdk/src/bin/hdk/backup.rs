//! Offline binary transport for a contract that the caller approved separately.
use super::{check_funding_paths, read_frame, read_receipt, transaction};
use anyhow::{Result, ensure};
use bitcoin::consensus::encode::serialize_hex;
use clap::Args;
use hdk::{
    contract::{VerifiedContract, claim::Claim},
    oracle::Digest,
    p2mr::Target,
    recovery::{Fragment, MAX_FRAGMENT_COUNT, Network, OpenAnchor, Reassembler, RecoveryBundle},
};
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
};

const NETWORK: Network = Network::ExperimentalRegtest;

#[derive(Args)]
struct ApprovedArchive {
    /// Signed canonical HDK archive frame.
    archive: PathBuf,
    /// Exact funding transaction in hex.
    funding: PathBuf,
    /// File with the independently approved 32-byte offer ID, in hex.
    #[arg(long)]
    approved: PathBuf,
}

#[derive(Args)]
pub struct Issue {
    #[command(flatten)]
    source: ApprovedArchive,
    /// Exact named outcome, including any recipient and amount choice.
    label: String,
}

#[derive(Args)]
pub struct Redeem {
    /// HDKC file received from the contract participants.
    file: PathBuf,
    /// Observed funding transaction hex from an independent chain observer.
    funding: PathBuf,
    /// Independently authenticated SHA-256 of this claim file, in hex.
    #[arg(long)]
    sha256: String,
    /// Print settlement hex instead of payout details.
    #[arg(long)]
    receipt: Option<PathBuf>,
}

#[derive(Args)]
pub struct Pack {
    #[command(flatten)]
    source: ApprovedArchive,
    /// Emit a stream of HDKF parts with this many payload bytes per part.
    #[arg(long)]
    chunk: Option<usize>,
}

#[derive(Args)]
pub struct Recover {
    /// Binary HDKR file, or a stream of HDKF parts with --fragments.
    backup: PathBuf,
    /// Funding transaction in hex from an independent chain observer.
    funding: PathBuf,
    /// File with the independently approved 32-byte offer ID, in hex.
    #[arg(long)]
    approved: PathBuf,
    /// Read concatenated HDKF parts. Order does not matter.
    #[arg(long)]
    fragments: bool,
    /// Optional trusted SHA-256 of the exact HDKR file, in hex.
    #[arg(long)]
    sha256: Option<String>,
    /// Output signed transaction hex for this JSON receipt instead of a summary.
    #[arg(long)]
    receipt: Option<PathBuf>,
}

fn digest(input: &str) -> Result<Digest> {
    let mut out = [0; 32];
    hex::decode_to_slice(input.trim(), &mut out)?;
    Ok(out)
}

pub(super) fn approved_id(path: &Path) -> Result<Digest> {
    digest(std::str::from_utf8(&super::read_bounded(path, 66)?)?)
}

impl ApprovedArchive {
    fn open(self, target: Target) -> Result<(VerifiedContract, bitcoin::Transaction)> {
        let funding = transaction(&self.funding)?;
        let ready = super::anchor(target, &self.archive, &funding, Some(&self.approved))?;
        Ok((ready, funding))
    }
}

impl Issue {
    pub fn run(self, target: Target) -> Result<()> {
        let (ready, _) = self.source.open(target)?;
        let mut out = io::stdout().lock();
        out.write_all(&ready.claim(&self.label)?.encode())?;
        out.flush()?;
        Ok(())
    }
}

impl Redeem {
    pub fn run(self, target: Target) -> Result<()> {
        let tx = transaction(&self.funding)?;
        let coin = tx
            .output
            .first()
            .ok_or_else(|| anyhow::anyhow!("missing funding coin"))?;
        let claim = Claim::open(
            &read_frame(&self.file)?,
            digest(&self.sha256)?,
            bitcoin::OutPoint::new(tx.compute_txid(), 0),
            coin,
        )?;
        target.check_profile(claim.profile())?;
        if let Some(path) = self.receipt {
            let receipt = read_receipt(&path)?;
            println!("{}", serialize_hex(&claim.settle(&receipt)?));
        } else {
            println!(
                "{}",
                serde_json::json!({
                    "network":"experimental-regtest",
                    "offer_id":hex::encode(claim.offer_id()),
                    "event_id":hex::encode(claim.event_id()),
                    "label":claim.label(),
                    "threshold":claim.threshold(),
                    "txid":claim.transaction().compute_txid(),
                    "outpoint":claim.transaction().input[0].previous_output,
                    "outputs":claim.transaction().output,
                    "fee_sats":claim.fee_sats(),
                    "chain_state_verified":false,
                })
            );
        }
        Ok(())
    }
}

impl Pack {
    pub fn run(self, target: Target) -> Result<()> {
        let (ready, funding) = self.source.open(target)?;
        let bundle = RecoveryBundle::from_ready(&ready, funding, NETWORK)?;
        let mut out = io::stdout().lock();
        if let Some(chunk) = self.chunk {
            for part in bundle.fragment(chunk)? {
                part.write(&mut out)?;
            }
        } else {
            bundle.write(&mut out)?;
        }
        out.flush()?;
        Ok(())
    }
}

impl Recover {
    pub fn run(self, target: Target) -> Result<()> {
        let observed = transaction(&self.funding)?;
        let mut anchor =
            OpenAnchor::from_funding_tx(NETWORK, approved_id(&self.approved)?, &observed)?;
        if let Some(pin) = self.sha256 {
            anchor = anchor.with_sha256(digest(&pin)?);
        }
        let recovered = if self.fragments {
            let mut stream = BufReader::new(File::open(&self.backup)?);
            let mut set = Reassembler::for_anchor(&anchor);
            let mut received = 0;
            while !stream.fill_buf()?.is_empty() {
                // One retransmission of every part fits. Also cap duplicate-only streams.
                ensure!(
                    received < 2 * u32::from(MAX_FRAGMENT_COUNT),
                    "too many frames"
                );
                set.push_fragment(Fragment::read(&mut stream)?)?;
                received += 1;
            }
            set.finish_and_open(&anchor)?
        } else {
            RecoveryBundle::open_file(&self.backup, &anchor)?
        };
        target.check_profile(recovered.ready().offer().terms.profile)?;
        // The txid authenticates neither the saved nor the observed witnesses.
        check_funding_paths(target, recovered.ready(), &observed)?;
        if recovered.funding_tx() != &observed {
            check_funding_paths(target, recovered.ready(), recovered.funding_tx())?;
        }
        if let Some(path) = self.receipt {
            let receipt = read_receipt(&path)?;
            println!("{}", serialize_hex(&recovered.settle(&receipt)?));
        } else {
            println!(
                "{}",
                serde_json::json!({
                    "network": "experimental-regtest",
                    "offer_id": hex::encode(recovered.offer_id()),
                    "outpoint": recovered.outpoint().to_string(),
                    "collateral_sats": recovered.collateral().value.to_sat(),
                    "exits": recovered.ready().offer().exit_count(),
                    "sha256": hex::encode(recovered.bundle().sha256()?),
                    "chain_state_verified": false,
                })
            );
        }
        Ok(())
    }
}
