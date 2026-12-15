#[path = "../examples/fixture/mod.rs"]
mod fixture;

use anyhow::{Result, bail};
use dhc_peer::{Store, local::Channel};
use hdk::{
    contract::{
        PartyKeys,
        delivery::Role::{Borrower, Lender},
    },
    exchange::{Frame::*, Stage, Update},
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use rustix::process::geteuid;
use std::{fs, os::unix::net::UnixStream, process, time::Duration};

fn keys() -> Result<(ExitSigner, StatelessKey, PartyKeys)> {
    let exits = ExitSigner::fresh(Mode::Stateful, 2)?;
    let joint = StatelessKey::fresh()?;
    let party = PartyKeys::new(&exits, &joint);
    Ok((exits, joint, party))
}

#[test]
fn reservation_survives_refusal_and_excludes_a_second_connection() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("lender");
    let (_, _, b) = keys()?;
    let (exits, _, l) = keys()?;
    let (offer, _) = fixture::proposal(b, l)?;
    let mut first = Store::create(&path, Lender, l, &wire::encode(&offer)?)?;
    let mut other = Store::open(&path, Lender, l)?;
    assert!(first.accept(|_| panic!("no approval")).is_err());
    first.approve(offer.id()?)?;
    assert_eq!(other.load()?.stage(), Stage::AwaitingAccept);
    let err = first
        .accept(|request| {
            assert!(other.accept(|_| panic!("signer reentered")).is_err());
            request.sign(exits)?;
            bail!("device lost its reply")
        })
        .unwrap_err();
    assert_eq!(err.to_string(), "device lost its reply");
    drop((first, other));
    assert!(Store::open(&path, Lender, l).is_err());
    assert!(Store::create(&path, Lender, l, &wire::encode(&offer)?).is_err());
    Ok(())
}

#[test]
fn durable_retry_rejects_conflict_wrong_role_bad_backup_and_corrupt_state() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("borrower");
    let (exits, joint, b) = keys()?;
    let (lender_exits, _, l) = keys()?;
    let (offer, _) = fixture::proposal(b, l)?;
    let frame = wire::encode(&offer)?;
    let mut lender = Store::create(&dir.path().join("lender"), Lender, l, &frame)?;
    let mut borrower = Store::create(&path, Borrower, b, &frame)?;
    let mut other = Store::open(&path, Borrower, b)?;
    assert!(Store::open(&path, Borrower, l).is_err());
    assert!(Store::open(&path, Lender, b).is_err());
    assert!(borrower.approve([0; 32]).is_err());
    assert_eq!(other.load()?.stage(), Stage::Review);
    lender.approve(offer.id()?)?;
    lender.accept(|request| Ok(request.sign(lender_exits)?))?;
    let mut accept = lender.load()?.frame(Accept)?;
    assert!(borrower.post(Accept, &accept).is_err());
    borrower.approve(offer.id()?)?;
    let mut results = std::thread::scope(|scope| -> Result<_> {
        let worker = scope.spawn(|| other.post(Accept, &accept));
        Ok([borrower.post(Accept, &accept)?, worker.join().unwrap()?])
    })?;
    if results[0] == Update::Duplicate {
        results.reverse()
    }
    assert_eq!(results, [Update::Recorded, Update::Duplicate]);
    let before = borrower.load()?.snapshot()?;
    *accept.last_mut().unwrap() ^= 1;
    assert!(borrower.post(Accept, &accept).is_err());
    assert_eq!(other.load()?.snapshot()?, before);
    borrower.sign(|request| Ok(request.sign(exits)?))?;
    assert_eq!(other.sign(|_| panic!("signed twice"))?, Update::Duplicate);
    let sign = borrower.load()?.frame(Sign)?;
    assert!(other.post(Sign, &sign).is_err());
    lender.post(Sign, &sign)?;
    let bad = tempfile::tempdir()?;
    fs::write(bad.path().join("archive.hdk"), b"wrong")?;
    assert!(
        borrower
            .backup(bad.path(), |_| panic!("bad readback"))
            .is_err()
    );
    assert_eq!(fs::read(bad.path().join("archive.hdk"))?, b"wrong");
    borrower.backup(dir.path(), |request| request.sign(&joint))?;
    let ack = other.load()?.frame(BackupAck(Borrower))?;
    assert!(other.post(BackupAck(Borrower), &ack).is_err());
    assert!(other.load()?.funding().is_err());
    drop((other, borrower));
    let reopened = Store::open(&path, Borrower, b)?;
    assert_eq!(reopened.load()?.frame(Sign)?, sign);
    assert_eq!(reopened.load()?.frame(BackupAck(Borrower))?, ack);
    rusqlite::Connection::open(&path)?.execute("UPDATE session SET transcript=?", [before.0])?;
    assert!(reopened.load().is_err());
    Ok(())
}

#[test]
fn kernel_credentials_must_match_the_expected_process() -> Result<()> {
    let (a, b) = UnixStream::pair()?;
    let timeout = Duration::from_secs(1);
    assert!(Channel::authenticate(a, geteuid(), process::id() + 1, timeout).is_err());
    Channel::authenticate(b, geteuid(), process::id(), timeout)?;
    Ok(())
}
