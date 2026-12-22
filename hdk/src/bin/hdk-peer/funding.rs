//! Disposable wallet and cooperative funding process. Only test coins.
use crate::files;
use anyhow::{Context, Result, ensure};
use bitcoin::{Psbt, consensus::encode::serialize_hex};
use clap::{Args, Subcommand};
use hdk::{
    contract::{self, VerifiedContract, delivery::BackupAck},
    p2mr::{self, Profile, Target},
    signing::{Key, StatelessKey},
    wire,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

#[derive(Args)]
pub struct Handoff {
    /// Canonical successor archive.
    #[arg(long)]
    archive: PathBuf,
    /// Local file containing the independently approved offer ID in hex.
    #[arg(long)]
    approved: PathBuf,
    /// One binary acknowledgment from each new participant.
    #[arg(long, num_args = 2, required = true)]
    acks: Vec<PathBuf>,
}

impl Handoff {
    fn verified(self, target: Target) -> Result<(VerifiedContract, Psbt)> {
        let id = files::id(&self.approved)?;
        let archive = wire::decode(&files::bytes(&self.archive)?, id)?;
        let ready = contract::verify_signed_contract(archive, id)?.for_target(target)?;
        let ack =
            |i: usize| -> Result<BackupAck> { wire::decode(&files::bytes(&self.acks[i])?, id) };
        let p = ready.funding_after_backups(&ack(0)?, &ack(1)?)?;
        Ok((ready, p))
    }
}

#[derive(Subcommand)]
pub enum Action {
    /// Generate a test wallet and print its HDK payout script as hex.
    WalletInit {
        dir: PathBuf,
        /// Use HashCover (default).
        #[arg(long)]
        hashcover: bool,
        /// Use Typed for legacy SHRINCSnet tests only.
        #[arg(long, conflicts_with = "hashcover")]
        typed: bool,
    },
    /// Emit the unsigned BIP174 PSBT after checking both acknowledgments.
    Request {
        #[command(flatten)]
        handoff: Handoff,
    },
    /// Sign a single HDK wallet input after checking both acknowledgments.
    WalletSign {
        dir: PathBuf,
        index: usize,
        #[command(flatten)]
        handoff: Handoff,
    },
    /// Approve a replacement by signing one prior joint input.
    Splice {
        /// Local session directory of one signer of the old contract.
        previous: PathBuf,
        #[command(flatten)]
        handoff: Handoff,
    },
    /// Merge and verify PSBTs. Print the exact funding transaction as hex.
    Finalize {
        #[command(flatten)]
        handoff: Handoff,
        /// Canonical predecessor archive, repeated once for each splice input.
        #[arg(long)]
        previous: Vec<PathBuf>,
        /// Binary signed PSBT, repeated once per signing process.
        #[arg(long, required = true)]
        partial: Vec<PathBuf>,
    },
}

fn wallet_init(target: Target, dir: &Path, typed: bool) -> Result<Vec<u8>> {
    let profile = if typed {
        Profile::Typed
    } else {
        Profile::HashCover
    };
    target.check_profile(profile)?;
    files::fresh(dir)?;
    let primary = files::create_key(dir)?;
    // The alternate key is deliberately discarded in this disposable fixture.
    let backup = StatelessKey::fresh()?.public_key();
    let script = p2mr::payout(profile, primary.public_key(), backup)?;
    files::publish(dir, "wallet.json", &serde_json::to_vec(&(profile, backup))?)?;
    Ok(hex::encode(script.as_bytes()).into_bytes())
}

pub fn wallet_info(target: Target, dir: &Path) -> Result<(Profile, Key)> {
    let (profile, backup) = serde_json::from_slice(&files::bytes(&dir.join("wallet.json"))?)?;
    target.check_profile(profile)?;
    Ok((profile, backup))
}

impl Action {
    pub fn execute(self, target: Target) -> Result<Vec<u8>> {
        match self {
            Self::WalletInit { dir, typed, .. } => wallet_init(target, &dir, typed),
            Self::Request { handoff } => Ok(handoff.verified(target)?.1.serialize()),
            Self::WalletSign {
                dir,
                index,
                handoff,
            } => {
                let (next, mut p) = handoff.verified(target)?;
                let (profile, other) = wallet_info(target, &dir)?;
                next.sign_payout_input(&mut p, index, profile, &files::key(&dir)?, other)?;
                Ok(p.serialize())
            }
            Self::Splice { previous, handoff } => {
                let (next, mut p) = handoff.verified(target)?;
                let (_, prior) = crate::review_local(
                    target,
                    &previous,
                    &files::bytes(&previous.join("archive.hdk"))?,
                )?;
                next.sign_splice_input(&mut p, &prior, &files::key(&previous)?)?;
                Ok(p.serialize())
            }
            Self::Finalize {
                handoff,
                previous,
                partial,
            } => {
                let (next, mut p) = handoff.verified(target)?;
                for path in partial {
                    let signed =
                        hdk::contract::funding::decode_funding_psbt(&files::bytes(&path)?)?;
                    next.combine_funding_psbt(&mut p, signed)?;
                }
                let plan = next.funding_plan().context("expected full funding plan")?;
                ensure!(
                    previous.len() <= plan.inputs.len(),
                    "too many predecessor archives"
                );
                let inputs: BTreeMap<_, _> = plan
                    .inputs
                    .iter()
                    .map(|coin| (coin.outpoint, &coin.output))
                    .collect();
                let mut seen = BTreeSet::new();
                let mut old = Vec::with_capacity(previous.len());
                for path in previous {
                    // The approved plan contains the independent anchor for each prior archive.
                    let verified =
                        VerifiedContract::restore_matching(&files::bytes(&path)?, |point| {
                            inputs
                                .get(&point)
                                .copied()
                                .context("predecessor does not fund the approved successor")
                        })
                        .map_err(|err| {
                            if err.is::<contract::CoinMismatch>() {
                                err.context(
                                    "predecessor coin differs from the approved funding plan",
                                )
                            } else {
                                err
                            }
                        })?;
                    ensure!(seen.insert(verified.outpoint()), "duplicate predecessor");
                    old.push(verified);
                }
                let tx = next.finalize_funding(&p, &old.iter().collect::<Vec<_>>())?;
                Ok(serialize_hex(&tx).into_bytes())
            }
        }
    }
}
