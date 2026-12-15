//! Standalone CLI for the synthetic-regtest dual-oracle example.
//!
//! Subcommands:
//! - `demo`: offline deterministic demonstration using a disposable temp dir.
//! - `consume`: strictly read-only loopback HTTP consumer verifying against an
//!   independently pinned DHC key and deriving a matching classical DLC
//!   announcement and attestation once from the verified opening.

#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail, ensure};
use dual_oracle_example::{
    CompanionDlcOracle, DualAnnouncement, DualKeys, DualOutcome, EventId, LocalDualOracle,
    LoopbackDhcClient, OutcomeMenu, verify_dual_announcement, verify_dual_outcome,
};
use hdk::signing::Key as DhcKey;
use serde::Serialize;
use std::env;
use std::path::PathBuf;

const DEFAULT_MATURITY_EPOCH: u32 = 1_800_000_000;
const DEMO_SEED: [u8; 32] = [0x42; 32];
const DEMO_EVENT_ID: [u8; 32] = [0x11; 32];
const DEMO_LABELS: [&str; 3] = ["alpha", "beta", "gamma"];

#[derive(Serialize)]
struct DemoReport {
    mode: &'static str,
    keys: DualKeys,
    announcement: DualAnnouncement,
    dlc_announcement_tlv_hex: String,
    outcome: DualOutcome,
    dlc_attestation_tlv_hex: String,
    verified: bool,
}

#[derive(Serialize)]
struct ConsumeReport {
    mode: &'static str,
    keys: DualKeys,
    announcement: DualAnnouncement,
    dlc_announcement_tlv_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<DualOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dlc_attestation_tlv_hex: Option<String>,
    verified: bool,
}

fn usage() -> &'static str {
    "Usage:\n\
     \x20 dual-oracle demo [--outcome LABEL] [--maturity UNIX_SECS]\n\
     \x20 dual-oracle consume --base-url HTTP_LOOPBACK_URL --dhc-key 96HEX --event 64HEX\n\
     \x20     [--maturity UNIX_SECS] [--seed-hex 64HEX] [--state-dir DIR] [--announcement-only]\n\n\
     Synthetic regtest only. `consume` is strictly read-only over local loopback HTTP;\n\
     it never reads admin tokens, never sends POST requests, and rejects remote hosts."
}

fn parse_dhc_key_hex(raw: &str) -> Result<DhcKey> {
    ensure!(
        raw.len() == 96 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "--dhc-key must be 96 lowercase hex characters (48-byte SHRINCS key)"
    );
    let mut bytes = [0u8; 48];
    hex::decode_to_slice(raw, &mut bytes).context("invalid --dhc-key hex")?;
    Ok(DhcKey(bytes))
}

fn parse_seed_hex(raw: &str) -> Result<[u8; 32]> {
    ensure!(
        raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "--seed-hex must be 64 lowercase hex characters (32-byte synthetic test seed)"
    );
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(raw, &mut bytes).context("invalid --seed-hex")?;
    Ok(bytes)
}

fn run_demo(args: &[String]) -> Result<()> {
    let mut outcome_label = DEMO_LABELS[0].to_owned();
    let mut maturity_epoch = DEFAULT_MATURITY_EPOCH;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--outcome" => {
                i += 1;
                outcome_label = args
                    .get(i)
                    .context("missing value for --outcome")?
                    .to_owned();
            }
            "--maturity" => {
                i += 1;
                maturity_epoch = args
                    .get(i)
                    .context("missing value for --maturity")?
                    .parse()
                    .context("invalid u32 for --maturity")?;
            }
            "-h" | "--help" => {
                eprintln!("{}", usage());
                return Ok(());
            }
            other => bail!("unexpected argument {other:?}\n{}", usage()),
        }
        i += 1;
    }

    let temp_dir = tempfile::tempdir().context("failed to create disposable temp dir")?;
    let mut oracle =
        LocalDualOracle::from_synthetic_seed(DEMO_SEED, temp_dir.path().to_path_buf())?;
    let event_id = EventId::from_bytes(DEMO_EVENT_ID);
    let menu = OutcomeMenu::new(DEMO_LABELS)?;

    let announcement = oracle.announce(event_id, &menu, maturity_epoch)?;
    let outcome = oracle.decide(event_id, &outcome_label)?;

    let keys = oracle.keys();
    verify_dual_outcome(
        keys.dhc_key,
        keys.dlc_public_key,
        event_id,
        &announcement,
        &outcome,
    )?;

    let report = DemoReport {
        mode: "offline-deterministic-demo",
        keys,
        dlc_announcement_tlv_hex: announcement.dlc_tlv_hex(),
        announcement,
        dlc_attestation_tlv_hex: outcome.dlc_tlv_hex(),
        outcome,
        verified: true,
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn run_consume(args: &[String]) -> Result<()> {
    let mut base_url: Option<String> = None;
    let mut dhc_key_hex: Option<String> = None;
    let mut event_hex: Option<String> = None;
    let mut maturity_epoch = DEFAULT_MATURITY_EPOCH;
    let mut seed_hex: Option<String> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut announcement_only = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--base-url" => {
                i += 1;
                base_url = Some(
                    args.get(i)
                        .context("missing value for --base-url")?
                        .to_owned(),
                );
            }
            "--dhc-key" => {
                i += 1;
                dhc_key_hex = Some(
                    args.get(i)
                        .context("missing value for --dhc-key")?
                        .to_owned(),
                );
            }
            "--event" => {
                i += 1;
                event_hex = Some(args.get(i).context("missing value for --event")?.to_owned());
            }
            "--maturity" => {
                i += 1;
                maturity_epoch = args
                    .get(i)
                    .context("missing value for --maturity")?
                    .parse()
                    .context("invalid u32 for --maturity")?;
            }
            "--seed-hex" => {
                i += 1;
                seed_hex = Some(
                    args.get(i)
                        .context("missing value for --seed-hex")?
                        .to_owned(),
                );
            }
            "--state-dir" => {
                i += 1;
                state_dir = Some(PathBuf::from(
                    args.get(i).context("missing value for --state-dir")?,
                ));
            }
            "--announcement-only" => {
                announcement_only = true;
            }
            "-h" | "--help" => {
                eprintln!("{}", usage());
                return Ok(());
            }
            other => bail!("unexpected argument {other:?}\n{}", usage()),
        }
        i += 1;
    }

    let base_url = base_url.context("--base-url is required")?;
    let pinned_dhc_key = parse_dhc_key_hex(&dhc_key_hex.context("--dhc-key is required")?)?;
    let event_id = EventId::from_lowercase_hex(&event_hex.context("--event is required")?)?;

    let client = LoopbackDhcClient::new(&base_url)?;
    let mut companion = match seed_hex {
        Some(raw) => CompanionDlcOracle::from_synthetic_seed(
            parse_seed_hex(&raw)?,
            pinned_dhc_key,
            state_dir,
        )?,
        None => CompanionDlcOracle::new_ephemeral(pinned_dhc_key, state_dir)?,
    };

    let announcement = companion.fetch_and_pin_announcement(&client, event_id, maturity_epoch)?;
    let keys = companion.keys();
    verify_dual_announcement(keys.dhc_key, keys.dlc_public_key, event_id, &announcement)?;

    let (outcome, dlc_attestation_tlv_hex) = if announcement_only {
        (None, None)
    } else {
        let out = companion.fetch_and_attest(&client, event_id)?;
        verify_dual_outcome(
            keys.dhc_key,
            keys.dlc_public_key,
            event_id,
            &announcement,
            &out,
        )?;
        let tlv = out.dlc_tlv_hex();
        (Some(out), Some(tlv))
    };

    let report = ConsumeReport {
        mode: "loopback-read-only-consumer",
        keys,
        dlc_announcement_tlv_hex: announcement.dlc_tlv_hex(),
        announcement,
        outcome,
        dlc_attestation_tlv_hex,
        verified: true,
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("demo") => run_demo(&args[1..]),
        Some("consume") => run_consume(&args[1..]),
        Some("-h" | "--help") | None => {
            eprintln!("{}", usage());
            Ok(())
        }
        Some(other) => bail!("unknown subcommand {other:?}\n{}", usage()),
    }
}
