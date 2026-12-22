//! All peers are ordinary child processes using just the published wire messages.
#![cfg(feature = "cli")]
use anyhow::Result;
use hdk::{
    bitcoin::{
        Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid, consensus::encode::deserialize,
        hashes::Hash as _,
    },
    contract::{
        self, PartyKeys, Reserve, Terms, VerifiedContract,
        delivery::{BackupAck, Role},
        funding::{Funding, create_dhc_splice_input},
        spend::Spend,
    },
    oracle::{Digest, announce},
    p2mr::Profile,
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Result<Self> {
        let path = std::env::temp_dir().join(format!("hdk-peer-{tag}-{:016x}", getrandom::u64()?));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn peer_cmd<I, S>(args: I) -> Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    Ok(Command::new(env!("CARGO_BIN_EXE_hdk-peer"))
        .env_remove("HDK_TARGET")
        .args(args)
        .output()?)
}

fn run_peer<I, S>(args: I) -> Result<Vec<u8>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let output = peer_cmd(args)?;
    assert!(
        output.status.success(),
        "hdk-peer failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
}

fn reject_peer<I, S>(args: I) -> Result<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let output = peer_cmd(args)?;
    assert!(
        !output.status.success() && output.stdout.is_empty(),
        "expected hdk-peer rejection, got status={} stdout_len={} stderr={}",
        output.status,
        output.stdout.len(),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8_lossy(&output.stderr).into_owned())
}

struct ContractFixture {
    ready: VerifiedContract,
    borrower: StatelessKey,
    lender: StatelessKey,
    archive_bytes: Vec<u8>,
    approved_path: PathBuf,
    archive_path: PathBuf,
    borrower_ack_path: PathBuf,
    lender_ack_path: PathBuf,
}

impl ContractFixture {
    fn handoff_args(&self) -> Vec<String> {
        vec![
            "--approved".into(),
            self.approved_path.to_string_lossy().into_owned(),
            "--archive".into(),
            self.archive_path.to_string_lossy().into_owned(),
            "--acks".into(),
            self.borrower_ack_path.to_string_lossy().into_owned(),
            self.lender_ack_path.to_string_lossy().into_owned(),
        ]
    }
}

enum FundingSpec {
    Full(Funding),
    Compact {
        source: OutPoint,
        reserve: Option<Reserve>,
    },
}

fn build_contract(
    dir: &Path,
    name: &str,
    event_tag: u8,
    profile: Profile,
    payout_script: &ScriptBuf,
    spec: FundingSpec,
    locked_sats: u64,
) -> Result<ContractFixture> {
    let (source, reserve, funding) = match spec {
        FundingSpec::Full(plan) => (plan.inputs[0].outpoint, None, Some(plan)),
        FundingSpec::Compact { source, reserve } => (source, reserve, None),
    };
    let oracle_secret: Digest = [event_tag.wrapping_add(0x10); 32];
    let oracle_key = StatelessKey::fresh()?;
    let event_id: Digest = [event_tag; 32];
    let labels = ["liquidate".to_string(), "repay".to_string()];
    let announcement = announce(&oracle_secret, &oracle_key, &event_id, labels.iter())?;

    let exit_fee_sats = 1_000;
    let net = locked_sats - exit_fee_sats;
    let mut outcomes = BTreeMap::new();
    for label in labels {
        outcomes.insert(
            label,
            vec![TxOut {
                value: Amount::from_sat(net),
                script_pubkey: payout_script.clone(),
            }],
        );
    }

    let terms = Terms {
        profile,
        event_id,
        oracle: oracle_key.public_key(),
        source,
        reserve,
        locked_sats,
        exit_fee_sats,
        outcomes,
        timeout: None,
    };

    let borrower_exits = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender_exits = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let borrower = StatelessKey::fresh()?;
    let lender = StatelessKey::fresh()?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower_exits, &borrower),
        lender: PartyKeys::new(&lender_exits, &lender),
        announcement,
        policy: None,
    })?;
    let offer = match funding {
        Some(plan) => offer.with_funding(plan)?,
        None => offer,
    };
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender_exits)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower_exits)?;
    let archive = contract::Archive {
        offer,
        accept,
        sign,
    };
    let archive_bytes = wire::encode(&archive)?;
    let ready = contract::verify_signed_contract(archive, id)?;

    let borrower_ack =
        BackupAck::after_readback(&ready, Role::Borrower, &borrower, &archive_bytes)?;
    let lender_ack = BackupAck::after_readback(&ready, Role::Lender, &lender, &archive_bytes)?;

    let root = dir.join(name);
    fs::create_dir_all(&root)?;
    let approved_path = root.join("approved.id");
    let archive_path = root.join("archive.hdk");
    let borrower_ack_path = root.join("borrower.ack");
    let lender_ack_path = root.join("lender.ack");
    fs::write(&approved_path, hex::encode(id))?;
    fs::write(&archive_path, &archive_bytes)?;
    fs::write(&borrower_ack_path, wire::encode(&borrower_ack)?)?;
    fs::write(&lender_ack_path, wire::encode(&lender_ack)?)?;

    Ok(ContractFixture {
        ready,
        borrower,
        lender,
        archive_bytes,
        approved_path,
        archive_path,
        borrower_ack_path,
        lender_ack_path,
    })
}

fn synthetic_coin(tag: u8, vout: u32, sats: u64, script: &ScriptBuf) -> Reserve {
    Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([tag; 32]), vout),
        output: TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: script.clone(),
        },
    }
}

fn init_wallet(dir: &Path, name: &str) -> Result<(PathBuf, ScriptBuf)> {
    let wallet_dir = dir.join(name);
    let hex_script = String::from_utf8(run_peer([
        OsStr::new("wallet-init"),
        wallet_dir.as_os_str(),
    ])?)?;
    Ok((
        wallet_dir,
        ScriptBuf::from_bytes(hex::decode(hex_script.trim())?),
    ))
}

fn write_splice_partials(
    dir: &Path,
    prefix: &str,
    next: &VerifiedContract,
    pred: &ContractFixture,
) -> Result<[PathBuf; 2]> {
    let mut b_psbt = next.create_funding_psbt()?;
    next.sign_splice_input(&mut b_psbt, &pred.ready, &pred.borrower)?;
    let b_path = dir.join(format!("{prefix}-borrower.psbt"));
    fs::write(&b_path, b_psbt.serialize())?;

    let mut l_psbt = next.create_funding_psbt()?;
    next.sign_splice_input(&mut l_psbt, &pred.ready, &pred.lender)?;
    let l_path = dir.join(format!("{prefix}-lender.psbt"));
    fs::write(&l_path, l_psbt.serialize())?;
    Ok([b_path, l_path])
}

fn wallet_sign_partial(
    dir: &Path,
    name: &str,
    wallet_dir: &Path,
    index: usize,
    next: &ContractFixture,
) -> Result<PathBuf> {
    let mut args = vec![
        "wallet-sign".to_string(),
        wallet_dir.to_string_lossy().into_owned(),
        index.to_string(),
    ];
    args.extend(next.handoff_args());
    let psbt = run_peer(args)?;
    let path = dir.join(name);
    fs::write(&path, psbt)?;
    Ok(path)
}

fn finalize_args(next: &ContractFixture, previous: &[&Path], partials: &[&Path]) -> Vec<String> {
    let mut args = vec!["finalize".to_string()];
    args.extend(next.handoff_args());
    for prev in previous {
        args.push("--previous".into());
        args.push(prev.to_string_lossy().into_owned());
    }
    for partial in partials {
        args.push("--partial".into());
        args.push(partial.to_string_lossy().into_owned());
    }
    args
}

#[test]
fn wallet_defaults_to_hashcover_and_rejects_conflicts_before_publishing() -> Result<()> {
    let dir = TempDir::new("wallet-rules")?;
    let wallet = dir.path().join("wallet");
    for (target, flags) in [
        ("hashstone", &["--typed"][..]),
        ("shrincsnet", &["--hashcover", "--typed"][..]),
        ("unknown", &[][..]),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_hdk-peer"))
            .env("HDK_TARGET", target)
            .arg("wallet-init")
            .arg(&wallet)
            .args(flags)
            .output()?;
        assert!(!result.status.success() && result.stdout.is_empty() && !wallet.exists());
    }
    let result = run_peer([OsStr::new("wallet-init"), wallet.as_os_str()])?;
    let (profile, backup): (Profile, hdk::signing::Key) =
        serde_json::from_slice(&fs::read(wallet.join("wallet.json"))?)?;
    assert_eq!(profile, Profile::HashCover);
    let seed = fs::read(wallet.join("stateless.seed"))?;
    let key = StatelessKey::from_seed(seed.as_slice().try_into()?)?;
    let script = hdk::p2mr::payout(profile, key.public_key(), backup)?;
    assert_eq!(hex::decode(result)?, script.as_bytes());
    Ok(())
}

#[test]
fn hashstone_peer_declines_a_locally_approved_typed_offer_before_signing() -> Result<()> {
    use std::{
        io::{BufRead, BufReader, Write},
        process::Stdio,
    };
    let root = TempDir::new("typed-offer")?;
    let session = root.path().join("lender");
    let pin = root.path().join("local.id");
    let fixture: contract::Archive =
        serde_json::from_slice(include_bytes!("../fixtures/wire-archive.json"))?;
    let mut offer = fixture.offer;
    let mut peer = Command::new(env!("CARGO_BIN_EXE_hdk-peer"))
        .env("HDK_TARGET", "hashstone")
        .arg("participate")
        .arg(&session)
        .args(["lender", &offer.exit_count().to_string(), "--approved"])
        .arg(&pin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut keys = String::new();
    BufReader::new(peer.stdout.as_mut().unwrap()).read_line(&mut keys)?;
    offer.lender = serde_json::from_str(&keys)?;
    offer.validate()?;
    fs::write(&pin, hex::encode(offer.id()?))?;
    peer.stdin
        .take()
        .unwrap()
        .write_all(&wire::encode(&offer)?)?;
    let reply = peer.wait_with_output()?;
    assert!(!reply.status.success() && reply.stdout.is_empty());
    assert!(String::from_utf8_lossy(&reply.stderr).contains("Hashstone"));
    assert!(!session.join("approved.id").exists() && !session.join("accept.hdk").exists());
    Ok(())
}

#[test]
fn hashstone_checks_contract_and_wallet_separately_before_funding() -> Result<()> {
    let root = TempDir::new("mixed-wallet")?;
    let wallet = root.path().join("typed");
    let script = run_peer([
        OsStr::new("wallet-init"),
        wallet.as_os_str(),
        OsStr::new("--typed"),
    ])?;
    let input = ScriptBuf::from_bytes(hex::decode(script)?);
    let (_, payout) = init_wallet(root.path(), "payout")?;
    let loan = |name, profile| {
        build_contract(
            root.path(),
            name,
            1,
            profile,
            &payout,
            FundingSpec::Full(Funding {
                inputs: vec![synthetic_coin(1, 0, 210_000, &input)],
                change: vec![],
                fee_sats: 10_000,
            }),
            200_000,
        )
    };
    let legacy = loan("legacy", Profile::Typed)?;
    let compatible = loan("compatible", Profile::HashCover)?;
    let legacy_only = |args: Vec<String>| -> Result<Vec<u8>> {
        let result = Command::new(env!("CARGO_BIN_EXE_hdk-peer"))
            .env("HDK_TARGET", "hashstone")
            .args(&args)
            .output()?;
        assert!(!result.status.success() && result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("Hashstone"));
        run_peer(args)
    };
    let mut request = vec!["request".into()];
    request.extend(legacy.handoff_args());
    legacy_only(request)?;
    let mut sign = vec![
        "wallet-sign".into(),
        wallet.to_string_lossy().into_owned(),
        "0".into(),
    ];
    sign.extend(compatible.handoff_args());
    let partial = root.path().join("legacy.psbt");
    fs::write(&partial, legacy_only(sign)?)?;
    let funding = root.path().join("funding.hex");
    fs::write(
        &funding,
        legacy_only(finalize_args(&compatible, &[], &[&partial]))?,
    )?;
    let checked = Command::new(env!("CARGO_BIN_EXE_hdk"))
        .env("HDK_TARGET", "hashstone")
        .arg("verify")
        .arg(&compatible.archive_path)
        .arg(&funding)
        .output()?;
    assert!(!checked.status.success() && checked.stdout.is_empty());
    assert!(String::from_utf8_lossy(&checked.stderr).contains("Hashstone"));
    Ok(())
}

#[test]
fn recovery_checks_compact_reserve_witnesses_in_both_the_bundle_and_observation() -> Result<()> {
    use bitcoin::consensus::encode::serialize_hex;
    use hdk::recovery::{Network, RecoveryBundle};
    let root = TempDir::new("compact-reserve")?;
    let key = StatelessKey::fresh()?;
    let other = StatelessKey::fresh()?.public_key();
    let script = |profile| hdk::p2mr::payout(profile, key.public_key(), other);
    let source = synthetic_coin(10, 0, 150_000, &script(Profile::HashCover)?);
    let mut loan = build_contract(
        root.path(),
        "compact",
        2,
        Profile::HashCover,
        &source.output.script_pubkey,
        FundingSpec::Compact {
            source: source.outpoint,
            reserve: Some(synthetic_coin(11, 0, 60_000, &script(Profile::Typed)?)),
        },
        200_000,
    )?;
    loan.ready.resolve_funding(source, 10_000)?;
    let mut psbt = loan.ready.create_funding_psbt()?;
    loan.ready
        .sign_payout_input(&mut psbt, 0, Profile::HashCover, &key, other)?;
    loan.ready
        .sign_payout_input(&mut psbt, 1, Profile::Typed, &key, other)?;
    let signed = loan.ready.finalize_funding(&psbt, &[])?;
    let unsigned = loan.ready.funding();
    let bundle = root.path().join("loan.hdkr");
    let funding = root.path().join("observed.hex");
    for (saved, observed) in [
        (unsigned, unsigned),
        (unsigned, &signed),
        (&signed, unsigned),
    ] {
        let data =
            RecoveryBundle::from_ready(&loan.ready, saved.clone(), Network::ExperimentalRegtest)?;
        fs::write(&bundle, data.encode()?)?;
        fs::write(&funding, serialize_hex(observed))?;
        let result = Command::new(env!("CARGO_BIN_EXE_hdk"))
            .env("HDK_TARGET", "hashstone")
            .arg("recover")
            .arg(&bundle)
            .arg(&funding)
            .arg("--approved")
            .arg(&loan.approved_path)
            .output()?;
        if saved == unsigned && observed == unsigned {
            assert!(result.status.success(), "{:?}", result.stderr);
        } else {
            assert!(!result.status.success() && result.stdout.is_empty());
            assert!(String::from_utf8_lossy(&result.stderr).contains("Hashstone"));
        }
    }
    Ok(())
}

#[test]
fn peers_recover_in_both_directions_after_process_exit() -> Result<()> {
    let binaries = Path::new(env!("CARGO_BIN_EXE_hdk-peer")).parent().unwrap();
    for (flags, target, profile, amounts) in [
        (&[][..], "hashstone", "hash-cover", vec![9_990_000]),
        (&["--typed"][..], "shrincsnet", "typed", vec![9_990_000]),
        (
            &["--hashcover", "--mixed", "--liquidate"][..],
            "hashstone",
            "hash-cover",
            vec![8_491_500, 1_498_500],
        ),
    ] {
        let output = Command::new("python3")
            .env("HDK_TARGET", target)
            .args(["-B", "tools/participants.py"])
            .arg(binaries)
            .args(flags)
            .arg("--check-restarts")
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let info: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(info["profile"], profile);
        assert_eq!(info["payouts_sats"], serde_json::json!(amounts));
        assert!(info["raw_exit_bytes"].as_u64().unwrap() > 1000);
    }
    Ok(())
}

#[test]
fn finalize_authenticates_non_first_compact_and_json_predecessors() -> Result<()> {
    let temp = TempDir::new("finalize-ok")?;
    let (wallet_dir, wallet_script) = init_wallet(temp.path(), "wallet")?;

    // Full-plan predecessor.
    let c1 = synthetic_coin(1, 0, 210_000, &wallet_script);
    let pred_full = build_contract(
        temp.path(),
        "pred-full",
        1,
        Profile::HashCover,
        &wallet_script,
        FundingSpec::Full(Funding {
            inputs: vec![c1],
            change: vec![],
            fee_sats: 10_000,
        }),
        200_000,
    )?;

    // Compact fixed-reserve predecessor (no offer.funding plan).
    let c2_src = synthetic_coin(2, 0, 150_000, &wallet_script);
    let c2_res = synthetic_coin(3, 1, 100_000, &wallet_script);
    let pred_compact = build_contract(
        temp.path(),
        "pred-compact",
        2,
        Profile::HashCover,
        &wallet_script,
        FundingSpec::Compact {
            source: c2_src.outpoint,
            reserve: Some(c2_res),
        },
        240_000,
    )?;
    assert!(pred_compact.ready.funding_plan().is_none());

    // Successor puts the wallet coin at index 0, so neither predecessor is first.
    let wallet_input = synthetic_coin(4, 0, 110_000, &wallet_script);
    let next = build_contract(
        temp.path(),
        "next",
        3,
        Profile::HashCover,
        &wallet_script,
        FundingSpec::Full(Funding {
            inputs: vec![
                wallet_input,
                create_dhc_splice_input(&pred_full.ready),
                create_dhc_splice_input(&pred_compact.ready),
            ],
            change: vec![TxOut {
                value: Amount::from_sat(40_000),
                script_pubkey: wallet_script.clone(),
            }],
            fee_sats: 10_000,
        }),
        500_000,
    )?;

    let w_partial = wallet_sign_partial(temp.path(), "wallet.psbt", &wallet_dir, 0, &next)?;
    let [p1_b, p1_l] = write_splice_partials(temp.path(), "p1", &next.ready, &pred_full)?;
    let [p2_b, p2_l] = write_splice_partials(temp.path(), "p2", &next.ready, &pred_compact)?;
    let partials = [
        w_partial.as_path(),
        p1_b.as_path(),
        p1_l.as_path(),
        p2_b.as_path(),
        p2_l.as_path(),
    ];

    // Supply predecessors in reversed input order (compact first, full second).
    let raw_hex = run_peer(finalize_args(
        &next,
        &[
            pred_compact.archive_path.as_path(),
            pred_full.archive_path.as_path(),
        ],
        &partials,
    ))?;
    let tx: Transaction = deserialize(&hex::decode(std::str::from_utf8(&raw_hex)?.trim())?)?;
    assert_eq!(tx.compute_txid(), next.ready.outpoint().txid);
    next.ready
        .verify_signed_funding(&tx, &[&pred_full.ready, &pred_compact.ready])?;
    assert!(matches!(
        pred_full.ready.identify_spend(&tx, Some(&next.ready))?,
        Spend::Splice { input: 1, .. }
    ));
    assert!(matches!(
        pred_compact.ready.identify_spend(&tx, Some(&next.ready))?,
        Spend::Splice { input: 2, .. }
    ));

    // Unframed JSON predecessor archives remain supported with identical output.
    let json_path = temp.path().join("pred-compact.json");
    fs::write(
        &json_path,
        serde_json::to_vec(pred_compact.ready.archive())?,
    )?;
    let json_hex = run_peer(finalize_args(
        &next,
        &[json_path.as_path(), pred_full.archive_path.as_path()],
        &partials,
    ))?;
    assert_eq!(json_hex, raw_hex);

    Ok(())
}

#[test]
fn finalize_rejects_missing_mismatched_duplicated_corrupted_and_compact_handoff() -> Result<()> {
    let temp = TempDir::new("finalize-reject")?;
    let (wallet_dir, wallet_script) = init_wallet(temp.path(), "wallet")?;

    let c1 = synthetic_coin(11, 0, 210_000, &wallet_script);
    let pred_1 = build_contract(
        temp.path(),
        "pred-1",
        11,
        Profile::HashCover,
        &wallet_script,
        FundingSpec::Full(Funding {
            inputs: vec![c1],
            change: vec![],
            fee_sats: 10_000,
        }),
        200_000,
    )?;

    let c2 = synthetic_coin(12, 0, 160_000, &wallet_script);
    let pred_2 = build_contract(
        temp.path(),
        "pred-2",
        12,
        Profile::HashCover,
        &wallet_script,
        FundingSpec::Compact {
            source: c2.outpoint,
            reserve: None,
        },
        150_000,
    )?;

    let c_other = synthetic_coin(13, 0, 210_000, &wallet_script);
    let unrelated = build_contract(
        temp.path(),
        "unrelated",
        13,
        Profile::HashCover,
        &wallet_script,
        FundingSpec::Full(Funding {
            inputs: vec![c_other],
            change: vec![],
            fee_sats: 10_000,
        }),
        200_000,
    )?;

    let wallet_input = synthetic_coin(14, 0, 110_000, &wallet_script);
    let next = build_contract(
        temp.path(),
        "next",
        14,
        Profile::HashCover,
        &wallet_script,
        FundingSpec::Full(Funding {
            inputs: vec![
                wallet_input,
                create_dhc_splice_input(&pred_1.ready),
                create_dhc_splice_input(&pred_2.ready),
            ],
            change: vec![],
            fee_sats: 10_000,
        }),
        450_000,
    )?;

    let w_partial = wallet_sign_partial(temp.path(), "wallet.psbt", &wallet_dir, 0, &next)?;
    let [p1_b, p1_l] = write_splice_partials(temp.path(), "p1", &next.ready, &pred_1)?;
    let [p2_b, p2_l] = write_splice_partials(temp.path(), "p2", &next.ready, &pred_2)?;
    let partials = [
        w_partial.as_path(),
        p1_b.as_path(),
        p1_l.as_path(),
        p2_b.as_path(),
        p2_l.as_path(),
    ];

    // Missing predecessor (only one of two supplied, and none supplied).
    reject_peer(finalize_args(
        &next,
        &[pred_1.archive_path.as_path()],
        &partials,
    ))?;
    reject_peer(finalize_args(&next, &[], &partials))?;

    // Duplicated predecessor (within input count and exceeding input count).
    let dup_err = reject_peer(finalize_args(
        &next,
        &[pred_1.archive_path.as_path(), pred_1.archive_path.as_path()],
        &partials,
    ))?;
    assert!(dup_err.contains("duplicate predecessor"), "{dup_err}");

    let dup_three_err = reject_peer(finalize_args(
        &next,
        &[
            pred_1.archive_path.as_path(),
            pred_2.archive_path.as_path(),
            pred_1.archive_path.as_path(),
        ],
        &partials,
    ))?;
    assert!(
        dup_three_err.contains("duplicate predecessor"),
        "{dup_three_err}"
    );

    let too_many_err = reject_peer(finalize_args(
        &next,
        &[
            pred_1.archive_path.as_path(),
            pred_2.archive_path.as_path(),
            pred_1.archive_path.as_path(),
            pred_2.archive_path.as_path(),
        ],
        &partials,
    ))?;
    assert!(
        too_many_err.contains("too many predecessor archives"),
        "{too_many_err}"
    );

    // Unrelated predecessor not funding the successor.
    let unrelated_err = reject_peer(finalize_args(
        &next,
        &[
            pred_1.archive_path.as_path(),
            unrelated.archive_path.as_path(),
        ],
        &partials,
    ))?;
    assert!(
        unrelated_err.contains("predecessor does not fund the approved successor"),
        "{unrelated_err}"
    );

    // Corrupted canonical frame (trailing byte) and bad exit signature.
    let mut trailing = pred_2.archive_bytes.clone();
    trailing.push(0);
    let trailing_path = temp.path().join("trailing.hdk");
    fs::write(&trailing_path, trailing)?;
    reject_peer(finalize_args(
        &next,
        &[pred_1.archive_path.as_path(), trailing_path.as_path()],
        &partials,
    ))?;

    let mut bad_archive = pred_2.ready.archive().clone();
    bad_archive.sign.borrower[0].0[0] ^= 0xff;
    let bad_sig_path = temp.path().join("bad-sig.hdk");
    fs::write(&bad_sig_path, wire::encode(&bad_archive)?)?;
    reject_peer(finalize_args(
        &next,
        &[pred_1.archive_path.as_path(), bad_sig_path.as_path()],
        &partials,
    ))?;

    // Matching outpoint but mismatched amount in the approved funding plan.
    let w_amt = synthetic_coin(15, 0, 110_000, &wallet_script);
    let mut wrong_amt = create_dhc_splice_input(&pred_1.ready);
    wrong_amt.output.value = Amount::from_sat(wrong_amt.output.value.to_sat() + 1_000);
    let bad_amount_next = build_contract(
        temp.path(),
        "bad-amount-next",
        15,
        Profile::HashCover,
        &wallet_script,
        FundingSpec::Full(Funding {
            inputs: vec![w_amt, wrong_amt],
            change: vec![],
            fee_sats: 11_000,
        }),
        300_000,
    )?;
    let w_amt_psbt = wallet_sign_partial(
        temp.path(),
        "wallet-amt.psbt",
        &wallet_dir,
        0,
        &bad_amount_next,
    )?;
    let amt_err = reject_peer(finalize_args(
        &bad_amount_next,
        &[pred_1.archive_path.as_path()],
        &[w_amt_psbt.as_path()],
    ))?;
    assert!(
        amt_err.contains("predecessor coin differs from the approved funding plan"),
        "{amt_err}"
    );

    // Matching outpoint and amount but mismatched locking script in the approved plan.
    let w_spk = synthetic_coin(16, 0, 110_000, &wallet_script);
    let mut wrong_spk = create_dhc_splice_input(&pred_1.ready);
    wrong_spk.output.script_pubkey = wallet_script.clone();
    let bad_script_next = build_contract(
        temp.path(),
        "bad-script-next",
        16,
        Profile::HashCover,
        &wallet_script,
        FundingSpec::Full(Funding {
            inputs: vec![w_spk, wrong_spk],
            change: vec![],
            fee_sats: 10_000,
        }),
        300_000,
    )?;
    let w_spk_psbt = wallet_sign_partial(
        temp.path(),
        "wallet-spk.psbt",
        &wallet_dir,
        0,
        &bad_script_next,
    )?;
    let spk_err = reject_peer(finalize_args(
        &bad_script_next,
        &[pred_1.archive_path.as_path()],
        &[w_spk_psbt.as_path()],
    ))?;
    assert!(
        spk_err.contains("predecessor coin differs from the approved funding plan"),
        "{spk_err}"
    );

    // Compact successor has no funding plan; finalize must fail cleanly without assuming one.
    let compact_next = build_contract(
        temp.path(),
        "compact-next",
        17,
        Profile::HashCover,
        &wallet_script,
        FundingSpec::Compact {
            source: pred_1.ready.outpoint(),
            reserve: None,
        },
        190_000,
    )?;
    assert!(compact_next.ready.funding_plan().is_none());
    let compact_err = reject_peer(finalize_args(
        &compact_next,
        &[pred_1.archive_path.as_path()],
        &[w_partial.as_path()],
    ))?;
    assert!(
        compact_err.contains("offer lacks a full funding plan"),
        "{compact_err}"
    );

    Ok(())
}
