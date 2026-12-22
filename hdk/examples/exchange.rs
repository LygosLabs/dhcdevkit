//! Two synthetic regtest peers. No wallet, network or broadcast.
use anyhow::{Result, ensure};
use hdk::{
    bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid, WPubkeyHash, hashes::Hash},
    contract::{
        self, Offer, PartyKeys, Reserve, Terms,
        delivery::Role,
        funding::Funding,
        review::{ReviewVerdict, VerifyPolicy},
    },
    exchange::{Exchange, Frame, Update},
    oracle,
    p2mr::Profile,
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use std::{
    fs::{self, File},
    io::Write,
    path::Path,
};

// Model the application's separately reviewed terms and authenticated keys.
// Never use the courier's offer or ID as the local source of approval.
fn review(peer: &mut Exchange, expected: &VerifyPolicy) -> Result<()> {
    let report = expected.review_frames(&[&peer.frame(Frame::Offer)?])?;
    ensure!(
        report.verdict == ReviewVerdict::Incomplete
            && report.mismatches.is_empty()
            && report.missing == ["offerId"],
        "unexpected proposal"
    );
    peer.offer()
        .estimate(Mode::Stateful, Mode::Stateful)?
        .require_fit()?;
    // This simulation approves after the checks above. A real UI also asks the
    // user to confirm the transaction details and stores this exact ID locally.
    peer.approve(peer.offer().id()?)
}

// Simulate a committed restart in memory. A real store atomically advances
// the trusted local record and retains the corresponding transcript.
fn restart(peer: Exchange) -> Result<Exchange> {
    let (transcript, local) = peer.snapshot()?;
    drop(peer);
    Exchange::restore(&transcript, local)
}

// Each participant keeps its own archive, separate from the setup transcript.
fn backup(peer: &mut Exchange, dir: &Path, key: &StatelessKey) -> Result<()> {
    let path = dir.join(format!("{:?}.hdk", peer.role()));
    let mut file = File::create_new(&path)?;
    file.write_all(&peer.frame(Frame::Archive)?)?;
    file.sync_all()?;
    File::open(dir)?.sync_all()?;
    let readback = fs::read(path)?;
    peer.acknowledge(&readback, |request| request.sign(key))?;
    Ok(())
}

// Export synthetic test vectors only. A real participant must keep current,
// authenticated pins in a separate store that survives device rollback.
fn record(dir: &Path, name: &str, peer: &Exchange) -> Result<()> {
    let (bytes, pins) = peer.snapshot()?;
    fs::write(dir.join(format!("{name}.hdkx")), bytes)?;
    fs::write(
        dir.join(format!("{name}.pins.json")),
        serde_json::to_vec(&pins)?,
    )?;
    Ok(())
}

fn exchange(dir: &Path) -> Result<()> {
    let borrower_exits = ExitSigner::fresh(Mode::Stateful, 2)?;
    let lender_exits = ExitSigner::fresh(Mode::Stateful, 2)?;
    let borrower_joint = StatelessKey::fresh()?;
    let lender_joint = StatelessKey::fresh()?;
    let borrower_keys = PartyKeys::new(&borrower_exits, &borrower_joint);
    let lender_keys = PartyKeys::new(&lender_exits, &lender_joint);
    let (offer, expected) = proposal(borrower_keys, lender_keys)?;
    let mut borrower = Exchange::observe(Role::Borrower, borrower_keys, &wire::encode(&offer)?)?;
    fs::write(dir.join("pre-sign.json"), expected.to_json_pretty()?)?;
    record(dir, "review", &borrower)?;
    review(&mut borrower, &expected)?;
    record(dir, "approved", &borrower)?;
    let mut borrower = restart(borrower)?;
    let mut lender = Exchange::observe(Role::Lender, lender_keys, &borrower.frame(Frame::Offer)?)?;
    review(&mut lender, &expected)?;
    let mut lender = restart(lender)?;

    lender.accept(|request| Ok(request.sign(lender_exits)?))?;
    // The first Accept delivery is lost. The signer is gone.
    let mut lender = restart(lender)?;
    record(dir, "accepted", &lender)?;
    let retry = lender.frame(Frame::Accept)?;
    borrower.post(Frame::Accept, &retry)?;
    ensure!(borrower.post(Frame::Accept, &retry)? == Update::Duplicate);
    borrower.sign(|request| Ok(request.sign(borrower_exits)?))?;
    let mut borrower = restart(borrower)?;
    lender.post(Frame::Sign, &borrower.frame(Frame::Sign)?)?;
    ensure!(borrower.frame(Frame::Archive)? == lender.frame(Frame::Archive)?);

    record(dir, "signed", &borrower)?;
    backup(&mut borrower, dir, &borrower_joint)?;
    record(dir, "one-backup", &borrower)?;
    backup(&mut lender, dir, &lender_joint)?;
    let mut borrower = restart(borrower)?;
    let mut lender = restart(lender)?;
    ensure!(borrower.funding().is_err() && lender.funding().is_err());
    let b = Frame::BackupAck(Role::Borrower);
    let l = Frame::BackupAck(Role::Lender);
    lender.post(b, &borrower.frame(b)?)?;
    borrower.post(l, &lender.frame(l)?)?;
    let borrower = restart(borrower)?;
    let lender = restart(lender)?;
    let pinned = expected.with_approved_offer_id(offer.id()?);
    fs::write(dir.join("approved.json"), pinned.to_json_pretty()?)?;
    record(dir, "complete", &lender)?;
    let report = pinned.review_with_backups(&[
        &borrower.frame(Frame::Archive)?,
        &borrower.frame(b)?,
        &lender.frame(l)?,
    ])?;
    ensure!(report.verdict == ReviewVerdict::Match);
    let (ready, psbt) = borrower.funding()?;
    ensure!(psbt == lender.funding()?.1);
    println!(
        "Both peers verified both backups. Unsigned PSBT is {} bytes for {}.",
        psbt.serialize().len(),
        ready.outpoint()
    );
    Ok(())
}

fn proposal(borrower: PartyKeys, lender: PartyKeys) -> Result<(Offer, VerifyPolicy)> {
    let output = |tag, sats| TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([tag; 20])),
    };
    let source = OutPoint::new(Txid::from_byte_array([9; 32]), 0);
    let oracle = StatelessKey::fresh()?;
    let mut event_id = [0; 32];
    let mut secret = [0; 32];
    getrandom::fill(&mut event_id)?;
    getrandom::fill(&mut secret)?;
    let terms = Terms {
        profile: Profile::HashCover,
        event_id,
        oracle: oracle.public_key(),
        source,
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes: [
            ("paid".into(), vec![output(1, 99_000)]),
            ("default".into(), vec![output(2, 99_000)]),
        ]
        .into(),
        timeout: None,
    };
    let announcement = oracle::announce(&secret, &oracle, &event_id, terms.outcomes.keys())?;
    let funding = Funding {
        inputs: vec![Reserve {
            outpoint: source,
            output: output(3, 100_500),
        }],
        change: vec![],
        fee_sats: 500,
    };
    let expected = VerifyPolicy::from_terms(
        &terms,
        Some(&funding),
        Some((borrower, lender)),
        &[],
        1,
        None,
    )?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower,
        lender,
        announcement,
        policy: None,
    })?
    .with_funding(funding)?;
    Ok((offer, expected))
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let [flag, dir] = args.as_slice() {
        ensure!(
            flag == "--export",
            "usage: exchange [--export NEW_DIRECTORY]"
        );
        fs::create_dir(dir)?;
        return exchange(Path::new(dir));
    }
    ensure!(args.is_empty(), "usage: exchange [--export NEW_DIRECTORY]");
    let dir = std::env::temp_dir().join(format!("hdk-exchange-{:016x}", getrandom::u64()?));
    fs::create_dir(&dir)?;
    let result = exchange(&dir);
    fs::remove_dir_all(dir)?;
    result
}
