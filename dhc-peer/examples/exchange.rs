//! Synthetic regtest. The parent doubles as fixture supervisor and borrower.
//! The lender runs in two successive child processes.
#![forbid(unsafe_code)]
mod fixture;

use anyhow::{Context, Result, ensure};
use dhc_peer::{Store, local::Channel};
use hdk::{
    contract::{
        PartyKeys,
        delivery::Role::{Borrower, Lender},
        review::{ReviewVerdict, VerifyPolicy},
    },
    exchange::{
        Frame::{Accept, BackupAck, Offer, Sign},
        Update,
    },
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use rustix::{
    event::{PollFd, PollFlags, poll},
    process::{geteuid, getppid},
};
use std::{
    env,
    fs::{self, File},
    io::{self, BufRead, BufReader, Write},
    os::unix::{
        fs::OpenOptionsExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

const TIMEOUT: Duration = Duration::from_secs(60);

fn review(store: &mut Store, expected: &VerifyPolicy) -> Result<()> {
    let view = store.load()?;
    let report = expected.review_frames(&[&view.frame(Offer)?])?;
    ensure!(
        report.verdict == ReviewVerdict::Incomplete
            && report.mismatches.is_empty()
            && report.missing == ["offerId"],
        "unexpected proposal"
    );
    view.offer()
        .estimate(Mode::Stateful, Mode::Stateful)?
        .require_fit()?;
    // Simulate local consent only after matching the independent fixture.
    store.approve(view.offer().id()?)
}

fn lender(dir: &Path, resume: bool) -> Result<()> {
    let mut channel = Channel::authenticate(
        UnixStream::connect(dir.join("socket"))?,
        geteuid(),
        getppid().context("missing supervisor")?.as_raw_pid() as u32,
        TIMEOUT,
    )?;
    let db = dir.join("session.db");
    let identity = dir.join("identity.json");
    let custody = dir.join("joint.seed");
    if !resume {
        // Only this disposable stateless joint key survives the process.
        let mut seed = [0; 48];
        getrandom::fill(&mut seed)?;
        let joint = StatelessKey::from_seed(&seed)?;
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(custody)?;
        file.write_all(&seed)?;
        file.sync_all()?;
        let exits = ExitSigner::fresh(Mode::Stateful, 2)?;
        let keys = PartyKeys::new(&exits, &joint);
        fs::write(identity, serde_json::to_vec(&keys)?)?;
        println!("{}", serde_json::to_string(&keys)?);
        io::stdout().flush()?;
        let mut store = Store::create(&db, Lender, keys, &channel.offer()?)?;
        let policy = VerifyPolicy::from_json_slice(&fs::read(dir.join("expect.json"))?)?;
        review(&mut store, &policy)?;
        store.accept(|request| Ok(request.sign(exits)?))?;
        return channel.send(&store, Accept);
    }
    let keys = serde_json::from_slice(&fs::read(identity)?)?;
    let mut store = Store::open(&db, Lender, keys)?;
    channel.send(&store, Accept)?;
    channel.receive(&mut store, Sign)?;
    let joint = StatelessKey::from_seed(fs::read(custody)?.as_slice().try_into()?)?;
    store.backup(dir, |request| request.sign(&joint))?;
    ensure!(store.load()?.funding().is_err());
    channel.receive(&mut store, BackupAck(Borrower))?;
    channel.send(&store, BackupAck(Lender))?;
    let psbt = store.load()?.funding()?.1;
    fs::write(dir.join("unsigned.psbt"), psbt.serialize())?;
    Ok(())
}

fn launch(dir: &Path, listener: &UnixListener, phase: &str) -> Result<(Child, Channel)> {
    let child = Command::new(env::current_exe()?)
        .arg(phase)
        .arg(dir)
        .stdout(Stdio::piped())
        .spawn()?;
    ensure!(
        poll(
            &mut [PollFd::new(listener, PollFlags::IN)],
            Some(&TIMEOUT.try_into()?)
        )? == 1,
        "lender connection timed out"
    );
    let channel = Channel::authenticate(listener.accept()?.0, geteuid(), child.id(), TIMEOUT)?;
    Ok((child, channel))
}

fn demo() -> Result<()> {
    let b = tempfile::tempdir()?;
    let l = tempfile::tempdir()?;
    let listener = UnixListener::bind(l.path().join("socket"))?;
    let (mut child, mut channel) = launch(l.path(), &listener, "lender")?;
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line)?;
    let lender_keys = serde_json::from_str(&line)?;
    let exits = ExitSigner::fresh(Mode::Stateful, 2)?;
    let joint = StatelessKey::fresh()?;
    let keys = PartyKeys::new(&exits, &joint);
    let (offer, expected) = fixture::proposal(keys, lender_keys)?;
    fs::write(l.path().join("expect.json"), expected.to_json_pretty()?)?;
    let db = b.path().join("session.db");
    let mut store = Store::create(&db, Borrower, keys, &wire::encode(&offer)?)?;
    review(&mut store, &expected)?;
    channel.send(&store, Offer)?;
    ensure!(channel.receive(&mut store, Accept)? == Update::Recorded);
    ensure!(child.wait()?.success());
    drop(channel);
    drop(store);

    let mut store = Store::open(&db, Borrower, keys)?;
    let (mut child, mut channel) = launch(l.path(), &listener, "resume")?;
    ensure!(channel.receive(&mut store, Accept)? == Update::Duplicate);
    println!("Offer approved on both sides. Restarted lender resent byte-identical Accept.");
    store.sign(|request| Ok(request.sign(exits)?))?;
    channel.send(&store, Sign)?;
    store.backup(b.path(), |request| request.sign(&joint))?;
    ensure!(store.load()?.funding().is_err());
    channel.send(&store, BackupAck(Borrower))?;
    channel.receive(&mut store, BackupAck(Lender))?;
    ensure!(child.wait()?.success());
    let psbt = store.load()?.funding()?.1.serialize();
    ensure!(psbt == fs::read(l.path().join("unsigned.psbt"))?);
    ensure!(fs::read(b.path().join("archive.hdk"))? == fs::read(l.path().join("archive.hdk"))?);
    println!(
        "Sign verified. Both backups acknowledged. Identical {}-byte unsigned PSBT.",
        psbt.len()
    );
    Ok(())
}

fn main() -> Result<()> {
    match env::args_os().skip(1).collect::<Vec<_>>().as_slice() {
        [] => demo(),
        [phase, dir] if phase == "lender" || phase == "resume" => {
            lender(Path::new(dir), phase == "resume")
        }
        _ => anyhow::bail!("run without arguments"),
    }
}
