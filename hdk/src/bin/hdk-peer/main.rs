//! Offline fixture signer. Only the host application can supply the approved
//! ID. Test with synthetic coins in disposable, private Linux directories.
#![forbid(unsafe_code)]
mod close;
#[path = "../common/mod.rs"]
mod common;
mod files;
mod funding;
mod sponsor;
use anyhow::{Result, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use hdk::{
    contract::{
        self, Accept, Archive, Offer, PartyKeys, Sign, VerifiedContract,
        delivery::{BackupAck, Role},
        external,
    },
    oracle::Digest,
    p2mr::Target,
    signing::{ExitSigner, Mode},
    wire,
};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

#[derive(Parser)]
#[command(
    version,
    about = "Independent HDK process for disposable regtest loans. Test data only.",
    after_help = "Set HDK_TARGET=hashstone to require HashCover. The default shrincsnet also accepts legacy Typed contracts."
)]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Emit one JSON line of party keys. Read Offer (and Accept for the borrower)
    /// from stdin. Store the signed reply before emitting its binary frame.
    Participate {
        /// New local session directory. Never reuse a session for signing.
        dir: PathBuf,
        #[arg(value_enum)]
        role: Actor,
        /// Total exits, counting any timeout.
        count: usize,
        /// Independently reviewed local ID file, read after receiving the frames.
        #[arg(long)]
        approved: PathBuf,
        /// Use a larger stateless signature for each exit.
        #[arg(long)]
        stateless: bool,
        /// Maximum number of CPU workers for the one-use exit batch.
        #[arg(long, default_value = "1")]
        workers: std::num::NonZeroUsize,
    },
    /// Verify and retransmit a stored reply. No private key is loaded.
    Resend { dir: PathBuf },
    /// Read a complete Archive frame from stdin. Store, sync, reread, and acknowledge it.
    Backup { dir: PathBuf },
    /// Recheck the saved archive and output the previously issued acknowledgment.
    Confirm { dir: PathBuf },
    /// Pay for a reviewed parent using a separate synthetic coin and its P2A anchor.
    Sponsor(sponsor::Sponsor),
    /// Create or spend only synthetic wallet inputs, or authorize confirmed handoffs.
    #[command(flatten)]
    Funding(funding::Action),
    /// Final payouts agreed by both existing parties.
    #[command(flatten)]
    Close(close::Action),
}

#[derive(Clone, Copy, ValueEnum)]
enum Actor {
    Borrower,
    Lender,
}
impl From<Actor> for Role {
    fn from(value: Actor) -> Self {
        match value {
            Actor::Borrower => Role::Borrower,
            Actor::Lender => Role::Lender,
        }
    }
}

fn read_stdin<T: wire::Message>(input: &mut impl Read, approved: &Path) -> Result<(T, Digest)> {
    // Read a byte before loading approval. A caller can wait for the key
    // announcement and review the negotiated offer before delivering anything.
    let mut first = [0];
    input.read_exact(&mut first)?;
    let id = files::id(approved)?;
    Ok((wire::read(&mut first.as_slice().chain(input), id)?, id))
}

fn participate(
    target: Target,
    dir: &Path,
    role: Role,
    count: usize,
    approved: &Path,
    mode: Mode,
    workers: std::num::NonZeroUsize,
) -> Result<Vec<u8>> {
    ensure!(
        (2..=1024).contains(&count),
        "this demo supports 2 to 1024 exits"
    );
    files::fresh(dir)?;
    let joint = files::create_key(dir)?;
    let signer = ExitSigner::fresh(mode, count)?.with_workers(workers);
    let party = PartyKeys::new(&signer, &joint);
    files::publish(dir, "identity.json", &serde_json::to_vec(&(role, party))?)?;
    println!("{}", serde_json::to_string(&party)?);
    io::stdout().flush()?;

    let mut input = io::stdin().lock();
    let (offer, id): (Offer, _) = read_stdin(&mut input, approved)?;
    target.check_profile(offer.terms.profile)?;
    let accepted = match role {
        Role::Lender => None,
        Role::Borrower => Some(wire::read::<Accept>(&mut input, id)?),
    };
    ensure!(input.read(&mut [0u8])? == 0, "unexpected trailing message");
    ensure!(expected(&offer, role) == party, "local party keys differ");
    ensure!(offer.exit_count() == count, "unexpected exit count");
    files::publish(dir, "approved.id", hex::encode(id).as_bytes())?;
    files::publish(dir, "offer.hdk", &wire::encode(&offer)?)?;
    let (name, reply) = if let Some(a) = accepted {
        let request = external::sign_request(&offer, id, &a)?;
        files::publish(dir, "accept.hdk", &wire::encode(&a)?)?;
        let reply = request.sign(signer)?;
        (
            "sign.hdk",
            wire::encode(&external::complete_sign(request, reply)?)?,
        )
    } else {
        let request = external::accept_request(&offer, id)?;
        let reply = request.sign(signer)?;
        (
            "accept.hdk",
            wire::encode(&external::complete_accept(request, reply)?)?,
        )
    };
    files::publish(dir, name, &reply)?;
    Ok(reply)
}

fn expected(offer: &Offer, role: Role) -> PartyKeys {
    match role {
        Role::Borrower => offer.borrower,
        Role::Lender => offer.lender,
    }
}

fn local(dir: &Path) -> Result<(Role, Offer, Digest)> {
    let id = files::id(&dir.join("approved.id"))?;
    let offer: Offer = wire::decode(&files::bytes(&dir.join("offer.hdk"))?, id)?;
    let (role, party): (Role, PartyKeys) =
        serde_json::from_slice(&files::bytes(&dir.join("identity.json"))?)?;
    ensure!(expected(&offer, role) == party, "saved party keys differ");
    Ok((role, offer, id))
}

fn resend(target: Target, dir: &Path) -> Result<Vec<u8>> {
    let (role, offer, id) = local(dir)?;
    target.check_profile(offer.terms.profile)?;
    let acceptance = files::bytes(&dir.join("accept.hdk"))?;
    let a: Accept = wire::decode(&acceptance, id)?;
    match role {
        Role::Lender => {
            external::complete_accept(external::accept_request(&offer, id)?, a)?;
            Ok(acceptance)
        }
        Role::Borrower => {
            let signed = files::bytes(&dir.join("sign.hdk"))?;
            let s: Sign = wire::decode(&signed, id)?;
            external::complete_sign(external::sign_request(&offer, id, &a)?, s)?;
            Ok(signed)
        }
    }
}

fn review_local(target: Target, dir: &Path, frame: &[u8]) -> Result<(Role, VerifiedContract)> {
    let (role, _, id) = local(dir)?;
    let a: Archive = wire::decode(frame, id)?;
    ensure!(
        wire::encode(&a.accept)? == files::bytes(&dir.join("accept.hdk"))?,
        "archive uses another acceptance"
    );
    if role == Role::Borrower {
        ensure!(
            wire::encode(&a.sign)? == files::bytes(&dir.join("sign.hdk"))?,
            "archive uses another borrower reply"
        );
    }
    Ok((
        role,
        contract::verify_signed_contract(a, id)?.for_target(target)?,
    ))
}

fn confirm(target: Target, dir: &Path, frame: Option<Vec<u8>>) -> Result<Vec<u8>> {
    let lock = File::open(dir)?;
    lock.lock()?;
    let archive_path = dir.join("archive.hdk");
    let ack_path = dir.join("ack.hdk");
    if let Some(frame) = frame {
        let (role, ready) = review_local(target, dir, &frame)?;
        files::publish(dir, "archive.hdk", &frame)?;
        if !ack_path.try_exists()? {
            let reread = files::bytes(&archive_path)?;
            let ack = BackupAck::after_readback(&ready, role, &files::key(dir)?, &reread)?;
            files::publish(dir, "ack.hdk", &wire::encode(&ack)?)?;
        }
    }
    let (role, ready) = review_local(target, dir, &files::bytes(&archive_path)?)?;
    let raw = files::bytes(&ack_path)?;
    let ack: BackupAck = wire::decode(&raw, ready.archive().offer.id()?)?;
    ensure!(ack.role == role, "wrong local acknowledgment");
    ack.verify(&ready)?;
    lock.sync_all()?;
    Ok(raw)
}

fn main() -> Result<()> {
    let action = Cli::parse().action;
    let target = common::target()?;
    let result = match action {
        Action::Participate {
            dir,
            role,
            count,
            approved,
            stateless,
            workers,
        } => participate(
            target,
            &dir,
            role.into(),
            count,
            &approved,
            if stateless {
                Mode::Stateless
            } else {
                Mode::Stateful
            },
            workers,
        )?,
        Action::Resend { dir } => resend(target, &dir)?,
        Action::Backup { dir } => confirm(target, &dir, Some(files::bounded(io::stdin().lock())?))?,
        Action::Confirm { dir } => confirm(target, &dir, None)?,
        Action::Sponsor(job) => job.execute(target)?,
        Action::Funding(action) => action.execute(target)?,
        Action::Close(action) => action.execute(target)?,
    };
    io::stdout().lock().write_all(&result)?;
    Ok(())
}
