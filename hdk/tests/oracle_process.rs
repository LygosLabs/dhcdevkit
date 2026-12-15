#![cfg(feature = "cli")]
//! Process-level integration tests for the simulated local `hdk-oracle` binary.
//! All tests use fresh subprocesses, disposable synthetic keys, and temporary directories.

use anyhow::{Context, Result};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid,
    consensus::encode::{deserialize_hex, serialize_hex},
    hashes::Hash,
};
use hdk::{
    contract::{
        self, Archive, PartyKeys, Terms, VerifiedContract,
        events::{Policy, Receipt},
    },
    numeric::{self, Band},
    oracle::{Announcement, Digest, commitment},
    p2mr::Profile,
    signing::{ExitSigner, Key, Mode, StatelessKey},
    wire,
};
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::Barrier,
    thread,
};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

const ORACLE_BIN: &str = env!("CARGO_BIN_EXE_hdk-oracle");
const HDK_BIN: &str = env!("CARGO_BIN_EXE_hdk");

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Result<Self> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce)?;
        let path = env::temp_dir().join(format!(
            "hdk-oracle-proc-{tag}-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        ));
        fs::create_dir(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn random_event() -> Result<(Digest, String)> {
    let mut id = [0u8; 32];
    getrandom::fill(&mut id)?;
    Ok((id, hex::encode(id)))
}

fn run_oracle<I, S>(args: I) -> Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    Ok(Command::new(ORACLE_BIN).args(args).output()?)
}

fn assert_ok_json<T: serde::de::DeserializeOwned>(out: &Output) -> Result<T> {
    assert!(
        out.status.success(),
        "expected success, got status {:?}\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn assert_failed(out: &Output) {
    assert!(
        !out.status.success(),
        "expected failure, got success\nstdout: {}",
        String::from_utf8_lossy(&out.stdout),
    );
    assert!(
        out.stdout.is_empty(),
        "failed command must not write to stdout, got: {}",
        String::from_utf8_lossy(&out.stdout),
    );
    assert!(
        !out.stderr.is_empty(),
        "failed command should report reason on stderr"
    );
}

fn read_identity_secrets(dir: &Path) -> Result<(String, String)> {
    let value: serde_json::Value = serde_json::from_slice(&fs::read(dir.join("identity.json"))?)?;
    let seed = value["signing_seed"]
        .as_str()
        .context("missing signing_seed")?
        .to_owned();
    let hmac = value["hmac_key"]
        .as_str()
        .context("missing hmac_key")?
        .to_owned();
    assert_eq!(seed.len(), 96);
    assert_eq!(hmac.len(), 64);
    Ok((seed, hmac))
}

fn assert_no_secrets_in_output(out: &Output, seed: &str, hmac: &str) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for stream in [stdout.as_ref(), stderr.as_ref()] {
        assert!(!stream.contains(seed), "signing seed leaked in output");
        assert!(!stream.contains(hmac), "hmac key leaked in output");
    }
}

fn write_json_file<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    fs::write(path, serde_json::to_vec(value)?)?;
    Ok(())
}

fn script(tag: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([tag; 20]))
}

fn payout_out(tag: u8, sats: u64) -> TxOut {
    TxOut {
        script_pubkey: script(tag),
        value: Amount::from_sat(sats),
    }
}

fn build_ready_contract(
    event_id: Digest,
    outcomes: BTreeMap<String, Vec<TxOut>>,
    oracles: Vec<(Key, Announcement)>,
    threshold: u8,
    bits: Option<u8>,
) -> Result<VerifiedContract> {
    let mut iter = oracles.into_iter();
    let (primary_key, primary_announcement) = iter.next().context("need at least one oracle")?;
    let additional: Vec<(Key, Announcement)> = iter.collect();
    let source = OutPoint::new(Txid::from_byte_array(event_id), 0);
    let terms = Terms {
        profile: Profile::Typed,
        event_id,
        oracle: primary_key,
        source,
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes,
        timeout: None,
    };
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let b_joint = StatelessKey::fresh()?;
    let l_joint = StatelessKey::fresh()?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &b_joint),
        lender: PartyKeys::new(&lender, &l_joint),
        announcement: primary_announcement,
        policy: (!additional.is_empty() || bits.is_some() || threshold != 1).then_some(Policy {
            threshold,
            additional,
            bits,
        }),
    })?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
    let frame = wire::encode(&Archive {
        offer,
        accept,
        sign,
    })?;
    Ok(contract::verify_signed_contract(
        wire::decode(&frame, id)?,
        id,
    )?)
}

fn settle_via_hdk_cli(
    work: &Path,
    ready: &VerifiedContract,
    receipt_bytes: &[u8],
) -> Result<Transaction> {
    let archive_path = work.join("archive.hdk");
    let funding_path = work.join("funding.hex");
    let receipt_path = work.join("receipt.json");
    fs::write(&archive_path, wire::encode(ready.archive())?)?;
    fs::write(&funding_path, serialize_hex(ready.funding()))?;
    fs::write(&receipt_path, receipt_bytes)?;

    let out = Command::new(HDK_BIN)
        .arg("settle")
        .args([&archive_path, &funding_path, &receipt_path])
        .output()?;
    assert!(
        out.status.success(),
        "hdk settle failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(deserialize_hex(std::str::from_utf8(&out.stdout)?.trim())?)
}

#[test]
fn init_creates_private_state_without_overwriting_or_leaking_secrets() -> Result<()> {
    let work = TempDir::new("init")?;
    let oracle_dir = work.path().join("oracle");

    let out = run_oracle(["init", oracle_dir.to_str().unwrap()])?;
    let key: Key = assert_ok_json(&out)?;
    let (seed, hmac) = read_identity_secrets(&oracle_dir)?;
    assert_no_secrets_in_output(&out, &seed, &hmac);

    // Ensure stdout is strictly the JSON Key and nothing else.
    assert_eq!(
        std::str::from_utf8(&out.stdout)?.trim(),
        serde_json::to_string(&key)?
    );

    #[cfg(unix)]
    {
        assert_eq!(fs::metadata(&oracle_dir)?.mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(oracle_dir.join("announcements"))?.mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(oracle_dir.join("decisions"))?.mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(oracle_dir.join("identity.json"))?.mode() & 0o777,
            0o600
        );
    }

    // Re-running init must fail without modifying identity.json.
    let before = fs::read(oracle_dir.join("identity.json"))?;
    let second = run_oracle(["init", oracle_dir.to_str().unwrap()])?;
    assert_failed(&second);
    assert_no_secrets_in_output(&second, &seed, &hmac);
    assert_eq!(fs::read(oracle_dir.join("identity.json"))?, before);

    // Existing empty directory is accepted and tightened to 0700.
    let empty_dir = work.path().join("precreated-empty");
    fs::create_dir(&empty_dir)?;
    let empty_out = run_oracle(["init", empty_dir.to_str().unwrap()])?;
    let key2: Key = assert_ok_json(&empty_out)?;
    assert_ne!(key, key2);
    #[cfg(unix)]
    assert_eq!(fs::metadata(&empty_dir)?.mode() & 0o777, 0o700);

    // Non-empty directory must be rejected without modifying its files.
    let nonempty_dir = work.path().join("nonempty");
    fs::create_dir(&nonempty_dir)?;
    let marker = nonempty_dir.join("keep.txt");
    fs::write(&marker, b"preserve-me")?;
    let nonempty_out = run_oracle(["init", nonempty_dir.to_str().unwrap()])?;
    assert_failed(&nonempty_out);
    assert_eq!(fs::read(&marker)?, b"preserve-me");
    assert!(!nonempty_dir.join("identity.json").exists());

    // Regular file at target path must be rejected without overwrite.
    let file_path = work.path().join("regular-file");
    fs::write(&file_path, b"untouched")?;
    let file_out = run_oracle(["init", file_path.to_str().unwrap()])?;
    assert_failed(&file_out);
    assert_eq!(fs::read(&file_path)?, b"untouched");

    // Symlink at target path must be rejected.
    #[cfg(unix)]
    {
        let link_target = work.path().join("link-target");
        fs::create_dir(&link_target)?;
        let link_path = work.path().join("link-oracle");
        std::os::unix::fs::symlink(&link_target, &link_path)?;
        let link_out = run_oracle(["init", link_path.to_str().unwrap()])?;
        assert_failed(&link_out);
        assert!(!link_target.join("identity.json").exists());
    }

    // Concurrent init race on the same path: exactly one process wins.
    let race_dir = work.path().join("race-init");
    let count = 6;
    let barrier = Barrier::new(count);
    let results: Vec<Output> = thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..count {
            handles.push(scope.spawn(|| {
                barrier.wait();
                run_oracle(["init", race_dir.to_str().unwrap()]).unwrap()
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let winners: Vec<&Output> = results.iter().filter(|o| o.status.success()).collect();
    assert_eq!(winners.len(), 1, "exactly one racing init must succeed");
    let winner_key: Key = assert_ok_json(winners[0])?;
    for loser in results.iter().filter(|o| !o.status.success()) {
        assert_failed(loser);
    }
    // Verify winning directory is functional after the race.
    let (ev, ev_hex) = random_event()?;
    let labels_path = work.path().join("race-labels.json");
    write_json_file(&labels_path, &["alpha", "beta"])?;
    let ann_out = run_oracle([
        "announce",
        race_dir.to_str().unwrap(),
        &ev_hex,
        "--labels",
        labels_path.to_str().unwrap(),
    ])?;
    let ann: Announcement = assert_ok_json(&ann_out)?;
    ann.verify(winner_key, &ev)?;
    Ok(())
}

#[test]
fn enumerated_lifecycle_pinning_restarts_and_contract_settlement() -> Result<()> {
    let work = TempDir::new("enum")?;
    let oracle_dir = work.path().join("oracle");

    let init_out = run_oracle(["init", oracle_dir.to_str().unwrap()])?;
    let oracle_key: Key = assert_ok_json(&init_out)?;
    let (seed, hmac) = read_identity_secrets(&oracle_dir)?;

    let (event_id, event_hex) = random_event()?;
    let labels_1 = work.path().join("labels1.json");
    let labels_reordered = work.path().join("labels-reordered.json");
    let labels_subset = work.path().join("labels-subset.json");
    let labels_superset = work.path().join("labels-superset.json");
    let labels_renamed = work.path().join("labels-renamed.json");
    write_json_file(&labels_1, &["repay", "liquidate", "cancel"])?;
    write_json_file(&labels_reordered, &["cancel", "repay", "liquidate"])?;
    write_json_file(&labels_subset, &["repay", "liquidate"])?;
    write_json_file(&labels_superset, &["repay", "liquidate", "cancel", "extra"])?;
    write_json_file(&labels_renamed, &["repay", "default", "cancel"])?;

    let ann_out_1 = run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--labels",
        labels_1.to_str().unwrap(),
    ])?;
    assert_no_secrets_in_output(&ann_out_1, &seed, &hmac);
    let ann_1: Announcement = assert_ok_json(&ann_out_1)?;
    ann_1.verify(oracle_key, &event_id)?;
    assert_eq!(ann_1.commitments.len(), 3);

    #[cfg(unix)]
    assert_eq!(
        fs::metadata(
            oracle_dir
                .join("announcements")
                .join(format!("event-{event_hex}.json"))
        )?
        .mode()
            & 0o777,
        0o600
    );

    // Repeated announcement with reordered identical labels and uppercase event hex must match exactly.
    let ann_out_2 = run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &event_hex.to_uppercase(),
        "--labels",
        labels_reordered.to_str().unwrap(),
    ])?;
    assert_no_secrets_in_output(&ann_out_2, &seed, &hmac);
    let ann_2: Announcement = assert_ok_json(&ann_out_2)?;
    assert_eq!(ann_1, ann_2);
    assert_eq!(ann_out_1.stdout, ann_out_2.stdout);

    // Changed menus or switching to --bits must fail closed.
    for bad in [&labels_subset, &labels_superset, &labels_renamed] {
        let out = run_oracle([
            "announce",
            oracle_dir.to_str().unwrap(),
            &event_hex,
            "--labels",
            bad.to_str().unwrap(),
        ])?;
        assert_failed(&out);
    }
    assert_failed(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--bits",
        "8",
    ])?);

    // Wrong mode (--value) and unannounced label must fail without consuming the event.
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--value",
        "0",
    ])?);
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--label",
        "nonexistent",
    ])?);

    // Decide in a fresh process.
    let dec_out_1 = run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--label",
        "repay",
    ])?;
    assert_no_secrets_in_output(&dec_out_1, &seed, &hmac);
    let receipt_1: Receipt = assert_ok_json(&dec_out_1)?;
    let opening_1 = match &receipt_1 {
        Receipt::Event { label, opening } => {
            assert_eq!(label, "repay");
            assert_eq!(ann_1.commitments["repay"], commitment(opening));
            *opening
        }
        other => panic!("expected Receipt::Event, got {other:?}"),
    };

    // Identical retry in a fresh process succeeds with exact same receipt.
    let dec_out_2 = run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--label",
        "repay",
    ])?;
    assert_eq!(dec_out_1.stdout, dec_out_2.stdout);

    // Conflicting choice in a fresh process fails closed without altering the decision file.
    let decision_file = oracle_dir
        .join("decisions")
        .join(format!("decision-{event_hex}.json"));
    let decision_before = fs::read(&decision_file)?;
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--label",
        "liquidate",
    ])?);
    assert_eq!(fs::read(&decision_file)?, decision_before);

    // Announcement remains idempotent after decision, and menu changes still fail.
    let ann_after = run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--labels",
        labels_1.to_str().unwrap(),
    ])?;
    assert_eq!(ann_after.stdout, ann_out_1.stdout);
    assert_failed(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--labels",
        labels_subset.to_str().unwrap(),
    ])?);

    // End-to-end HDK contract settlement (both library API and `hdk settle` CLI).
    let outcomes = BTreeMap::from([
        ("repay".to_owned(), vec![payout_out(1, 99_000)]),
        ("liquidate".to_owned(), vec![payout_out(2, 99_000)]),
        ("cancel".to_owned(), vec![payout_out(3, 99_000)]),
    ]);
    let ready = build_ready_contract(event_id, outcomes, vec![(oracle_key, ann_1)], 1, None)?;
    let tx_lib = receipt_1.settle(&ready)?;
    let tx_cli = settle_via_hdk_cli(work.path(), &ready, &dec_out_1.stdout)?;
    assert_eq!(tx_lib, tx_cli);
    assert_eq!(tx_lib.output, [payout_out(1, 99_000)]);
    assert_eq!(&tx_lib.input[0].witness[2], opening_1.as_slice());

    // Verify the `hdk-oracle` event receipt directly with the independent Python wire tool.
    let offer_id_hex = hex::encode(ready.archive().offer.id()?);
    let wire_check = Command::new("python3")
        .args([
            "tools/wire.py",
            "decode",
            "archive",
            work.path().join("archive.hdk").to_str().unwrap(),
            "--id",
            &offer_id_hex,
            "--receipt",
            work.path().join("receipt.json").to_str().unwrap(),
        ])
        .output()?;
    assert!(
        wire_check.status.success(),
        "tools/wire.py --receipt failed: {}",
        String::from_utf8_lossy(&wire_check.stderr)
    );

    // Unicode and special-character labels preserve exact UTF-8 scalar values.
    let (u_event, u_hex) = random_event()?;
    let special = "liquidate/雪😀\x7f\"\\\n\t";
    let u_labels = work.path().join("unicode-labels.json");
    write_json_file(&u_labels, &["repay", special])?;
    let u_ann: Announcement = assert_ok_json(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &u_hex,
        "--labels",
        u_labels.to_str().unwrap(),
    ])?)?;
    u_ann.verify(oracle_key, &u_event)?;
    let u_dec = run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &u_hex,
        "--label",
        special,
    ])?;
    let u_receipt: Receipt = assert_ok_json(&u_dec)?;
    let u_ready = build_ready_contract(
        u_event,
        BTreeMap::from([
            ("repay".to_owned(), vec![payout_out(1, 99_000)]),
            (special.to_owned(), vec![payout_out(2, 99_000)]),
        ]),
        vec![(oracle_key, u_ann)],
        1,
        None,
    )?;
    let u_tx = u_receipt.settle(&u_ready)?;
    assert_eq!(u_tx.output, [payout_out(2, 99_000)]);
    Ok(())
}

#[test]
fn numeric_lifecycle_pinning_bounds_restarts_and_contract_settlement() -> Result<()> {
    let work = TempDir::new("numeric")?;
    let oracle_dir = work.path().join("oracle");

    let oracle_key: Key = assert_ok_json(&run_oracle(["init", oracle_dir.to_str().unwrap()])?)?;
    let (seed, hmac) = read_identity_secrets(&oracle_dir)?;
    let (event_id, event_hex) = random_event()?;

    let ann_out_1 = run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--bits",
        "16",
    ])?;
    assert_no_secrets_in_output(&ann_out_1, &seed, &hmac);
    let ann_1: Announcement = assert_ok_json(&ann_out_1)?;
    ann_1.verify(oracle_key, &event_id)?;
    assert_eq!(ann_1.commitments.len(), 32);

    // Repeated announcement returns identical output.
    let ann_out_2 = run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--bits",
        "16",
    ])?;
    assert_eq!(ann_out_1.stdout, ann_out_2.stdout);

    // Changed bit width or switching to --labels fails closed.
    assert_failed(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--bits",
        "8",
    ])?);
    let labels_path = work.path().join("labels.json");
    write_json_file(&labels_path, &["low", "high"])?;
    assert_failed(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--labels",
        labels_path.to_str().unwrap(),
    ])?);

    // Wrong mode (--label) and out-of-range value fail without consuming the event.
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--label",
        "low",
    ])?);
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--value",
        "65536",
    ])?);

    // Decide value in fresh process.
    let dec_out_1 = run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--value",
        "19999",
    ])?;
    assert_no_secrets_in_output(&dec_out_1, &seed, &hmac);
    let receipt_1: Receipt = assert_ok_json(&dec_out_1)?;
    match &receipt_1 {
        Receipt::Numeric { votes } => {
            assert_eq!(votes.len(), 1);
            assert_eq!(votes[0].0, 0);
            assert_eq!(votes[0].1.value, 19_999);
            assert_eq!(votes[0].1.openings.len(), 16);
        }
        other => panic!("expected Receipt::Numeric, got {other:?}"),
    }

    // Identical retry succeeds; conflicting value fails closed.
    let dec_out_2 = run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--value",
        "19999",
    ])?;
    assert_eq!(dec_out_1.stdout, dec_out_2.stdout);
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &event_hex,
        "--value",
        "20000",
    ])?);

    // Settle a 1-of-1 numeric contract directly with the oracle's Receipt JSON.
    let outcomes = numeric::payouts(
        16,
        &[
            Band {
                through: 19_999,
                outputs: vec![payout_out(1, 99_000)],
            },
            Band {
                through: 65_535,
                outputs: vec![payout_out(2, 99_000)],
            },
        ],
    )?;
    let ready = build_ready_contract(event_id, outcomes, vec![(oracle_key, ann_1)], 1, Some(16))?;
    let tx_lib = receipt_1.settle(&ready)?;
    let tx_cli = settle_via_hdk_cli(work.path(), &ready, &dec_out_1.stdout)?;
    assert_eq!(tx_lib, tx_cli);
    assert_eq!(tx_lib.output, [payout_out(1, 99_000)]);

    // Boundary bit widths: 1 bit (0..=1) and 63 bits (0..=i64::MAX).
    let (e1, e1_hex) = random_event()?;
    let ann_b1: Announcement = assert_ok_json(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &e1_hex,
        "--bits",
        "1",
    ])?)?;
    ann_b1.verify(oracle_key, &e1)?;
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &e1_hex,
        "--value",
        "2",
    ])?);
    let r1: Receipt = assert_ok_json(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &e1_hex,
        "--value",
        "1",
    ])?)?;
    match r1 {
        Receipt::Numeric { votes } => {
            assert_eq!(votes[0].1.value, 1);
            assert_eq!(votes[0].1.openings.len(), 1);
        }
        other => panic!("unexpected receipt: {other:?}"),
    }

    let (e63, e63_hex) = random_event()?;
    let ann_b63: Announcement = assert_ok_json(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &e63_hex,
        "--bits",
        "63",
    ])?)?;
    ann_b63.verify(oracle_key, &e63)?;
    assert_eq!(ann_b63.commitments.len(), 126);
    let out_of_range = (1u64 << 63).to_string();
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &e63_hex,
        "--value",
        &out_of_range,
    ])?);
    let max_63 = ((1u64 << 63) - 1).to_string();
    let r63: Receipt = assert_ok_json(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &e63_hex,
        "--value",
        &max_63,
    ])?)?;
    match r63 {
        Receipt::Numeric { votes } => {
            assert_eq!(votes[0].1.value, (1u64 << 63) - 1);
            assert_eq!(votes[0].1.openings.len(), 63);
        }
        other => panic!("unexpected receipt: {other:?}"),
    }
    Ok(())
}

#[test]
fn independent_oracle_processes_form_enum_and_numeric_quorums() -> Result<()> {
    let work = TempDir::new("quorum")?;
    let dirs = [
        work.path().join("oracle-0"),
        work.path().join("oracle-1"),
        work.path().join("oracle-2"),
    ];
    let mut keys = Vec::new();
    for dir in &dirs {
        let key: Key = assert_ok_json(&run_oracle(["init", dir.to_str().unwrap()])?)?;
        keys.push(key);
    }
    assert_ne!(keys[0], keys[1]);
    assert_ne!(keys[1], keys[2]);
    assert_ne!(keys[0], keys[2]);

    // 2-of-3 enumerated quorum.
    let (enum_event, enum_hex) = random_event()?;
    let labels_path = work.path().join("quorum-labels.json");
    write_json_file(&labels_path, &["paid", "due"])?;
    let mut enum_oracles = Vec::new();
    for (dir, key) in dirs.iter().zip(&keys) {
        let ann: Announcement = assert_ok_json(&run_oracle([
            "announce",
            dir.to_str().unwrap(),
            &enum_hex,
            "--labels",
            labels_path.to_str().unwrap(),
        ])?)?;
        ann.verify(*key, &enum_event)?;
        enum_oracles.push((*key, ann));
    }
    let enum_ready = build_ready_contract(
        enum_event,
        BTreeMap::from([
            ("paid".to_owned(), vec![payout_out(1, 99_000)]),
            ("due".to_owned(), vec![payout_out(2, 99_000)]),
        ]),
        enum_oracles,
        2,
        None,
    )?;
    let mut quorum_votes = Vec::new();
    for idx in [0usize, 2usize] {
        let r: Receipt = assert_ok_json(&run_oracle([
            "decide",
            dirs[idx].to_str().unwrap(),
            &enum_hex,
            "--label",
            "due",
        ])?)?;
        match r {
            Receipt::Event { label, opening } => {
                assert_eq!(label, "due");
                quorum_votes.push((idx, opening));
            }
            other => panic!("expected Receipt::Event, got {other:?}"),
        }
    }
    let quorum_receipt = Receipt::Quorum {
        label: "due".to_owned(),
        votes: quorum_votes,
    };
    let enum_tx = settle_via_hdk_cli(
        work.path(),
        &enum_ready,
        &serde_json::to_vec(&quorum_receipt)?,
    )?;
    assert_eq!(enum_tx.output, [payout_out(2, 99_000)]);

    // 2-of-3 numeric quorum (values 19999 and 19998 share the same prefix).
    let (num_event, num_hex) = random_event()?;
    let mut num_oracles = Vec::new();
    for (dir, key) in dirs.iter().zip(&keys) {
        let ann: Announcement = assert_ok_json(&run_oracle([
            "announce",
            dir.to_str().unwrap(),
            &num_hex,
            "--bits",
            "16",
        ])?)?;
        ann.verify(*key, &num_event)?;
        num_oracles.push((*key, ann));
    }
    let num_outcomes = numeric::payouts(
        16,
        &[
            Band {
                through: 19_999,
                outputs: vec![payout_out(1, 99_000)],
            },
            Band {
                through: 65_535,
                outputs: vec![payout_out(2, 99_000)],
            },
        ],
    )?;
    let num_ready = build_ready_contract(num_event, num_outcomes, num_oracles, 2, Some(16))?;
    let mut num_votes = Vec::new();
    for (idx, val) in [(0usize, "19999"), (2usize, "19998")] {
        let r: Receipt = assert_ok_json(&run_oracle([
            "decide",
            dirs[idx].to_str().unwrap(),
            &num_hex,
            "--value",
            val,
        ])?)?;
        match r {
            Receipt::Numeric { mut votes } => {
                assert_eq!(votes.len(), 1);
                assert_eq!(votes[0].0, 0);
                num_votes.push((idx, votes.remove(0).1));
            }
            other => panic!("expected Receipt::Numeric, got {other:?}"),
        }
    }
    let combined = Receipt::Numeric { votes: num_votes };
    let num_tx = settle_via_hdk_cli(work.path(), &num_ready, &serde_json::to_vec(&combined)?)?;
    assert_eq!(num_tx.output, [payout_out(1, 99_000)]);
    Ok(())
}

#[test]
fn concurrent_same_and_different_requests_are_safe() -> Result<()> {
    let work = TempDir::new("concurrent")?;
    let oracle_dir = work.path().join("oracle");
    let oracle_key: Key = assert_ok_json(&run_oracle(["init", oracle_dir.to_str().unwrap()])?)?;

    let menu_a = work.path().join("menu-a.json");
    let menu_b = work.path().join("menu-b.json");
    write_json_file(&menu_a, &["repay", "liquidate"])?;
    write_json_file(&menu_b, &["repay", "cancel"])?;

    // 1. Concurrent identical announcements on the same event all agree byte-for-byte.
    let (ev_same, ev_same_hex) = random_event()?;
    let n = 6;
    let barrier = Barrier::new(n);
    let same_outs: Vec<Output> = thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..n {
            handles.push(scope.spawn(|| {
                barrier.wait();
                run_oracle([
                    "announce",
                    oracle_dir.to_str().unwrap(),
                    &ev_same_hex,
                    "--labels",
                    menu_a.to_str().unwrap(),
                ])
                .unwrap()
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let first_ann: Announcement = assert_ok_json(&same_outs[0])?;
    first_ann.verify(oracle_key, &ev_same)?;
    for out in &same_outs[1..] {
        assert!(out.status.success());
        assert_eq!(out.stdout, same_outs[0].stdout);
    }

    // 2. Concurrent conflicting announcements on the same event pin exactly one menu.
    let (ev_conflict, ev_conflict_hex) = random_event()?;
    let specs: Vec<Vec<String>> = (0..6)
        .map(|i| match i % 3 {
            0 => vec![
                "announce".into(),
                oracle_dir.to_str().unwrap().into(),
                ev_conflict_hex.clone(),
                "--labels".into(),
                menu_a.to_str().unwrap().into(),
            ],
            1 => vec![
                "announce".into(),
                oracle_dir.to_str().unwrap().into(),
                ev_conflict_hex.clone(),
                "--labels".into(),
                menu_b.to_str().unwrap().into(),
            ],
            _ => vec![
                "announce".into(),
                oracle_dir.to_str().unwrap().into(),
                ev_conflict_hex.clone(),
                "--bits".into(),
                "8".into(),
            ],
        })
        .collect();
    let barrier = Barrier::new(specs.len());
    let conflict_outs: Vec<Output> = thread::scope(|scope| {
        let barrier = &barrier;
        let mut handles = Vec::new();
        for args in &specs {
            handles.push(scope.spawn(move || {
                barrier.wait();
                run_oracle(args).unwrap()
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let winner_idx = conflict_outs
        .iter()
        .position(|o| o.status.success())
        .context("expected at least one winning announcement")?;
    let winning_kind = winner_idx % 3;
    let winning_stdout = &conflict_outs[winner_idx].stdout;
    let winning_ann: Announcement = assert_ok_json(&conflict_outs[winner_idx])?;
    winning_ann.verify(oracle_key, &ev_conflict)?;
    for (idx, out) in conflict_outs.iter().enumerate() {
        if idx % 3 == winning_kind {
            assert!(out.status.success());
            assert_eq!(&out.stdout, winning_stdout);
        } else {
            assert_failed(out);
        }
    }

    // 3. Concurrent announcements for distinct events (mix of enum and numeric) all succeed.
    let mut distinct = Vec::new();
    for i in 0..6 {
        let (id, hex_id) = random_event()?;
        distinct.push((id, hex_id, i % 2 == 0));
    }
    let barrier = Barrier::new(distinct.len());
    let distinct_anns: Vec<Output> = thread::scope(|scope| {
        let barrier = &barrier;
        let oracle_dir = oracle_dir.as_path();
        let menu_a = menu_a.as_path();
        let mut handles = Vec::new();
        for (_, hex_id, is_enum) in &distinct {
            handles.push(scope.spawn(move || {
                barrier.wait();
                if *is_enum {
                    run_oracle([
                        "announce",
                        oracle_dir.to_str().unwrap(),
                        hex_id,
                        "--labels",
                        menu_a.to_str().unwrap(),
                    ])
                    .unwrap()
                } else {
                    run_oracle([
                        "announce",
                        oracle_dir.to_str().unwrap(),
                        hex_id,
                        "--bits",
                        "8",
                    ])
                    .unwrap()
                }
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for ((id, _, _), out) in distinct.iter().zip(&distinct_anns) {
        let ann: Announcement = assert_ok_json(out)?;
        ann.verify(oracle_key, id)?;
    }

    // 4. Concurrent conflicting decisions on the same enumerated event agree on one winner.
    let choices = [
        "repay",
        "liquidate",
        "repay",
        "liquidate",
        "repay",
        "liquidate",
    ];
    let barrier = Barrier::new(choices.len());
    let dec_outs: Vec<Output> = thread::scope(|scope| {
        let barrier = &barrier;
        let oracle_dir = oracle_dir.as_path();
        let ev_same_hex = ev_same_hex.as_str();
        let mut handles = Vec::new();
        for label in choices {
            handles.push(scope.spawn(move || {
                barrier.wait();
                run_oracle([
                    "decide",
                    oracle_dir.to_str().unwrap(),
                    ev_same_hex,
                    "--label",
                    label,
                ])
                .unwrap()
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let winner_idx = dec_outs
        .iter()
        .position(|o| o.status.success())
        .context("expected one winning enumerated decision")?;
    let winning_label = choices[winner_idx];
    for (label, out) in choices.iter().zip(&dec_outs) {
        if *label == winning_label {
            assert!(out.status.success());
            assert_eq!(out.stdout, dec_outs[winner_idx].stdout);
        } else {
            assert_failed(out);
        }
    }

    // 5. Concurrent conflicting decisions on the same numeric event agree on one winner.
    let (_, num_hex, _) = &distinct[1];
    let values = ["10", "20", "10", "20", "10", "20"];
    let barrier = Barrier::new(values.len());
    let num_dec_outs: Vec<Output> = thread::scope(|scope| {
        let barrier = &barrier;
        let oracle_dir = oracle_dir.as_path();
        let num_hex = num_hex.as_str();
        let mut handles = Vec::new();
        for val in values {
            handles.push(scope.spawn(move || {
                barrier.wait();
                run_oracle([
                    "decide",
                    oracle_dir.to_str().unwrap(),
                    num_hex,
                    "--value",
                    val,
                ])
                .unwrap()
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let num_winner = num_dec_outs
        .iter()
        .position(|o| o.status.success())
        .context("expected one winning numeric decision")?;
    let winning_val = values[num_winner];
    for (val, out) in values.iter().zip(&num_dec_outs) {
        if *val == winning_val {
            assert!(out.status.success());
            assert_eq!(out.stdout, num_dec_outs[num_winner].stdout);
        } else {
            assert_failed(out);
        }
    }

    // 6. Concurrent decisions on different events all succeed independently.
    let barrier = Barrier::new(distinct.len());
    let distinct_decs: Vec<Output> = thread::scope(|scope| {
        let barrier = &barrier;
        let oracle_dir = oracle_dir.as_path();
        let mut handles = Vec::new();
        for (i, (_, hex_id, is_enum)) in distinct.iter().enumerate() {
            handles.push(scope.spawn(move || {
                barrier.wait();
                if *is_enum {
                    run_oracle([
                        "decide",
                        oracle_dir.to_str().unwrap(),
                        hex_id,
                        "--label",
                        "repay",
                    ])
                    .unwrap()
                } else if i == 1 {
                    run_oracle([
                        "decide",
                        oracle_dir.to_str().unwrap(),
                        hex_id,
                        "--value",
                        winning_val,
                    ])
                    .unwrap()
                } else {
                    run_oracle([
                        "decide",
                        oracle_dir.to_str().unwrap(),
                        hex_id,
                        "--value",
                        "42",
                    ])
                    .unwrap()
                }
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for out in &distinct_decs {
        let _: Receipt = assert_ok_json(out)?;
    }

    // 7. Concurrent announce + decide on a fresh event never observes partial state.
    let (ev_race, ev_race_hex) = random_event()?;
    let barrier = Barrier::new(2);
    let (ann_race, dec_race) = thread::scope(|scope| {
        let barrier = &barrier;
        let oracle_dir = oracle_dir.as_path();
        let ev_race_hex = ev_race_hex.as_str();
        let menu_a = menu_a.as_path();
        let h_ann = scope.spawn(move || {
            barrier.wait();
            run_oracle([
                "announce",
                oracle_dir.to_str().unwrap(),
                ev_race_hex,
                "--labels",
                menu_a.to_str().unwrap(),
            ])
            .unwrap()
        });
        let h_dec = scope.spawn(move || {
            barrier.wait();
            run_oracle([
                "decide",
                oracle_dir.to_str().unwrap(),
                ev_race_hex,
                "--label",
                "repay",
            ])
            .unwrap()
        });
        (h_ann.join().unwrap(), h_dec.join().unwrap())
    });
    let raced_ann: Announcement = assert_ok_json(&ann_race)?;
    raced_ann.verify(oracle_key, &ev_race)?;
    if dec_race.status.success() {
        let r: Receipt = assert_ok_json(&dec_race)?;
        match r {
            Receipt::Event { label, opening } => {
                assert_eq!(label, "repay");
                assert_eq!(raced_ann.commitments["repay"], commitment(&opening));
            }
            other => panic!("unexpected receipt: {other:?}"),
        }
    } else {
        assert_failed(&dec_race);
        let follow_up: Receipt = assert_ok_json(&run_oracle([
            "decide",
            oracle_dir.to_str().unwrap(),
            &ev_race_hex,
            "--label",
            "repay",
        ])?)?;
        match follow_up {
            Receipt::Event { label, .. } => assert_eq!(label, "repay"),
            other => panic!("unexpected receipt: {other:?}"),
        }
    }
    Ok(())
}

#[test]
fn malformed_inputs_missing_state_and_tampered_files_fail_closed() -> Result<()> {
    let work = TempDir::new("failures")?;
    let (_, ev_hex) = random_event()?;
    let valid_labels = work.path().join("valid-labels.json");
    write_json_file(&valid_labels, &["repay", "liquidate"])?;

    // Missing oracle directory must fail without creating it.
    let missing_dir = work.path().join("does-not-exist");
    assert_failed(&run_oracle([
        "announce",
        missing_dir.to_str().unwrap(),
        &ev_hex,
        "--labels",
        valid_labels.to_str().unwrap(),
    ])?);
    assert!(!missing_dir.exists());
    assert_failed(&run_oracle([
        "decide",
        missing_dir.to_str().unwrap(),
        &ev_hex,
        "--label",
        "repay",
    ])?);
    assert!(!missing_dir.exists());

    // Empty uninitialized directory must fail.
    let uninit_dir = work.path().join("uninitialized");
    fs::create_dir(&uninit_dir)?;
    assert_failed(&run_oracle([
        "announce",
        uninit_dir.to_str().unwrap(),
        &ev_hex,
        "--bits",
        "8",
    ])?);
    assert_failed(&run_oracle([
        "decide",
        uninit_dir.to_str().unwrap(),
        &ev_hex,
        "--value",
        "1",
    ])?);

    // Initialize valid oracle directory for input/tampering checks.
    let oracle_dir = work.path().join("oracle");
    let _: Key = assert_ok_json(&run_oracle(["init", oracle_dir.to_str().unwrap()])?)?;

    // Unannounced event cannot be decided.
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &ev_hex,
        "--label",
        "repay",
    ])?);
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &ev_hex,
        "--value",
        "0",
    ])?);

    // Malformed EVENT_HEX values.
    let too_short = "aa".repeat(31);
    let too_long = "aa".repeat(33);
    let prefixed = format!("0x{}", "aa".repeat(31));
    let non_hex = format!("{}zz", "aa".repeat(31));
    for bad_hex in [too_short, too_long, prefixed, non_hex, String::new()] {
        assert_failed(&run_oracle([
            "announce",
            oracle_dir.to_str().unwrap(),
            &bad_hex,
            "--bits",
            "8",
        ])?);
        assert_failed(&run_oracle([
            "decide",
            oracle_dir.to_str().unwrap(),
            &bad_hex,
            "--value",
            "0",
        ])?);
    }

    // Mutually exclusive / required CLI flag violations.
    assert_failed(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &ev_hex,
    ])?);
    assert_failed(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &ev_hex,
        "--labels",
        valid_labels.to_str().unwrap(),
        "--bits",
        "8",
    ])?);
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &ev_hex,
    ])?);
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &ev_hex,
        "--label",
        "repay",
        "--value",
        "1",
    ])?);

    // Invalid bit widths.
    for bad_bits in ["0", "64", "255", "256", "-1"] {
        assert_failed(&run_oracle([
            "announce",
            oracle_dir.to_str().unwrap(),
            &ev_hex,
            "--bits",
            bad_bits,
        ])?);
    }

    // Malformed --labels files.
    let bad_label_cases: &[(&str, &[u8])] = &[
        ("invalid-json.json", b"[not json"),
        ("object.json", br#"{"repay":1,"liquidate":2}"#),
        ("non-strings.json", b"[1, 2]"),
        ("empty-array.json", b"[]"),
        ("single-label.json", br#"["only"]"#),
        ("empty-label.json", br#"["", "repay"]"#),
        (
            "duplicate-label.json",
            br#"["repay", "repay", "liquidate"]"#,
        ),
    ];
    for (name, content) in bad_label_cases {
        let p = work.path().join(name);
        fs::write(&p, content)?;
        assert_failed(&run_oracle([
            "announce",
            oracle_dir.to_str().unwrap(),
            &ev_hex,
            "--labels",
            p.to_str().unwrap(),
        ])?);
    }
    // Missing labels file and directory passed as labels path.
    assert_failed(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &ev_hex,
        "--labels",
        work.path().join("missing-labels.json").to_str().unwrap(),
    ])?);
    assert_failed(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &ev_hex,
        "--labels",
        work.path().to_str().unwrap(),
    ])?);

    // Announce and decide two events, then test corruption/tampering detection.
    let (_, ev_a) = random_event()?;
    let (_, ev_b) = random_event()?;
    let _: Announcement = assert_ok_json(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &ev_a,
        "--labels",
        valid_labels.to_str().unwrap(),
    ])?)?;
    let _: Announcement = assert_ok_json(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &ev_b,
        "--labels",
        valid_labels.to_str().unwrap(),
    ])?)?;
    let _: Receipt = assert_ok_json(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &ev_a,
        "--label",
        "repay",
    ])?)?;

    // Swapping event-A announcement into event-B fails closed.
    let ann_a_path = oracle_dir
        .join("announcements")
        .join(format!("event-{ev_a}.json"));
    let ann_b_path = oracle_dir
        .join("announcements")
        .join(format!("event-{ev_b}.json"));
    let orig_b = fs::read(&ann_b_path)?;
    fs::write(&ann_b_path, fs::read(&ann_a_path)?)?;
    assert_failed(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &ev_b,
        "--labels",
        valid_labels.to_str().unwrap(),
    ])?);
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &ev_b,
        "--label",
        "repay",
    ])?);
    fs::write(&ann_b_path, orig_b)?;

    // Truncated announcement file fails closed.
    let orig_b = fs::read(&ann_b_path)?;
    fs::write(&ann_b_path, b"{")?;
    assert_failed(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &ev_b,
        "--labels",
        valid_labels.to_str().unwrap(),
    ])?);
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &ev_b,
        "--label",
        "repay",
    ])?);
    fs::write(&ann_b_path, orig_b)?;

    // Deleting an announcement while a decision file exists blocks re-announcement.
    let orig_a = fs::read(&ann_a_path)?;
    fs::remove_file(&ann_a_path)?;
    assert_failed(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &ev_a,
        "--labels",
        valid_labels.to_str().unwrap(),
    ])?);
    fs::write(&ann_a_path, orig_a)?;

    // Corrupted decision file fails closed.
    let dec_a_path = oracle_dir
        .join("decisions")
        .join(format!("decision-{ev_a}.json"));
    let orig_dec_a = fs::read(&dec_a_path)?;
    fs::write(&dec_a_path, b"")?;
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &ev_a,
        "--label",
        "repay",
    ])?);
    fs::write(&dec_a_path, orig_dec_a)?;

    // Overly permissive identity.json permissions fail closed on Unix.
    #[cfg(unix)]
    {
        let id_path = oracle_dir.join("identity.json");
        fs::set_permissions(&id_path, fs::Permissions::from_mode(0o644))?;
        assert_failed(&run_oracle([
            "decide",
            oracle_dir.to_str().unwrap(),
            &ev_a,
            "--label",
            "repay",
        ])?);
        fs::set_permissions(&id_path, fs::Permissions::from_mode(0o600))?;
    }

    // Corrupted identity.json (mismatched public key, bad version, truncated) fails closed.
    let id_path = oracle_dir.join("identity.json");
    let orig_id = fs::read(&id_path)?;
    let mut id_json: serde_json::Value = serde_json::from_slice(&orig_id)?;
    id_json["public_key"] = serde_json::json!("00".repeat(48));
    fs::write(&id_path, serde_json::to_vec(&id_json)?)?;
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &ev_a,
        "--label",
        "repay",
    ])?);
    let mut id_json: serde_json::Value = serde_json::from_slice(&orig_id)?;
    id_json["version"] = serde_json::json!(99);
    fs::write(&id_path, serde_json::to_vec(&id_json)?)?;
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &ev_a,
        "--label",
        "repay",
    ])?);
    fs::write(&id_path, b"not-json")?;
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &ev_a,
        "--label",
        "repay",
    ])?);
    fs::write(&id_path, orig_id)?;

    // Deleting decisions/ fails closed without recreating it.
    let dec_dir = oracle_dir.join("decisions");
    fs::remove_dir_all(&dec_dir)?;
    assert_failed(&run_oracle([
        "decide",
        oracle_dir.to_str().unwrap(),
        &ev_b,
        "--label",
        "repay",
    ])?);
    assert!(!dec_dir.exists());
    assert_failed(&run_oracle([
        "announce",
        oracle_dir.to_str().unwrap(),
        &ev_hex,
        "--bits",
        "8",
    ])?);
    assert!(!dec_dir.exists());
    Ok(())
}

#[test]
fn interoperable_from_external_python_program() -> Result<()> {
    let work = TempDir::new("python-interop")?;
    let script = r#"
import hashlib, json, os, subprocess, sys

oracle_bin, work_dir = sys.argv[1], sys.argv[2]
oracle_dir = os.path.join(work_dir, "py-oracle")

def run(*args):
    proc = subprocess.run([oracle_bin, *args], capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)

pub_key = run("init", oracle_dir)
assert isinstance(pub_key, str) and len(pub_key) == 96

# Enumerated event
enum_event = "11" * 32
labels_path = os.path.join(work_dir, "labels.json")
with open(labels_path, "w", encoding="utf-8") as f:
    json.dump(["repay", "liquidate"], f)

ann = run("announce", oracle_dir, enum_event, "--labels", labels_path)
assert sorted(ann["commitments"].keys()) == ["liquidate", "repay"]
assert isinstance(ann["signature"], str) and len(ann["signature"]) > 0

receipt = run("decide", oracle_dir, enum_event, "--label", "repay")
assert receipt["kind"] == "event"
assert receipt["label"] == "repay"
opening = bytes.fromhex(receipt["opening"])
assert len(opening) == 32
assert hashlib.sha256(opening).digest() == bytes(ann["commitments"]["repay"])

# Assemble a Quorum receipt JSON matching hdk::contract::events::Receipt::Quorum
quorum_receipt = {
    "kind": "quorum",
    "label": receipt["label"],
    "votes": [[0, list(opening)]],
}
with open(os.path.join(work_dir, "py-quorum.json"), "w", encoding="utf-8") as f:
    json.dump(quorum_receipt, f)

# Numeric event
num_event = "22" * 32
num_ann = run("announce", oracle_dir, num_event, "--bits", "8")
assert len(num_ann["commitments"]) == 16

num_receipt = run("decide", oracle_dir, num_event, "--value", "173")
assert num_receipt["kind"] == "numeric"
assert len(num_receipt["votes"]) == 1
idx, obs = num_receipt["votes"][0]
assert idx == 0
assert obs["value"] == 173
assert len(obs["openings"]) == 8
bits = format(173, "08b")
for i, (bit, opening_bytes) in enumerate(zip(bits, obs["openings"])):
    label = f"hdk-bit-v1/8/{i}/{bit}"
    assert hashlib.sha256(bytes(opening_bytes)).digest() == bytes(num_ann["commitments"][label])
"#;
    let out = Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(ORACLE_BIN)
        .arg(work.path())
        .output()?;
    assert!(
        out.status.success(),
        "python interop failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let parsed_quorum: Receipt =
        serde_json::from_slice(&fs::read(work.path().join("py-quorum.json"))?)?;
    assert!(matches!(
        parsed_quorum,
        Receipt::Quorum { ref label, ref votes } if label == "repay" && votes.len() == 1 && votes[0].0 == 0
    ));
    Ok(())
}
