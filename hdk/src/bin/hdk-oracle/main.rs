#![forbid(unsafe_code)]
mod store;

use anyhow::{Result, bail};
use clap::{Args, Parser, Subcommand};
use std::{
    io::{self, Write},
    path::PathBuf,
};
use store::{AnnounceRequest, DecideChoice};

#[derive(Parser)]
#[command(
    name = "hdk-oracle",
    about = "Simulated local HDK oracle process for synthetic test fixtures only",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialize a local oracle identity directory and print its public Key as JSON.
    Init {
        /// New or empty directory for local oracle state. Existing state is never overwritten.
        dir: PathBuf,
    },
    /// Pin one event menu and print its HDK oracle::Announcement as JSON.
    Announce {
        /// Initialized local oracle directory.
        dir: PathBuf,
        /// Opaque 32-byte event identifier encoded as 64 hex characters.
        event_hex: String,
        #[command(flatten)]
        menu: AnnounceMenu,
    },
    /// Durably record one choice and print an HDK Receipt as JSON.
    Decide {
        /// Initialized local oracle directory.
        dir: PathBuf,
        /// Opaque 32-byte event identifier encoded as 64 hex characters.
        event_hex: String,
        #[command(flatten)]
        choice: DecideChoiceArgs,
    },
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct AnnounceMenu {
    /// Path to a JSON array of at least two unique non-empty outcome label strings.
    #[arg(long, value_name = "LABELS_JSON_PATH")]
    labels: Option<PathBuf>,
    /// Bit width (1..=63) for an unsigned binary numeric event.
    #[arg(long, value_name = "N")]
    bits: Option<u8>,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct DecideChoiceArgs {
    /// Chosen outcome label for an enumerated event.
    #[arg(long, value_name = "LABEL")]
    label: Option<String>,
    /// Chosen unsigned integer value for a numeric event.
    #[arg(long, value_name = "UINT")]
    value: Option<u64>,
}

fn write_json<T: serde::Serialize>(value: &T) -> Result<()> {
    let json = serde_json::to_string(value)?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{json}")?;
    stdout.flush()?;
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Init { dir } => {
            let public_key = store::init(&dir)?;
            write_json(&public_key)?;
        }
        Command::Announce {
            dir,
            event_hex,
            menu,
        } => {
            let event_id = store::parse_event_id(&event_hex)?;
            let request = match (menu.labels, menu.bits) {
                (Some(path), None) => AnnounceRequest::Enum(store::load_labels(&path)?),
                (None, Some(bits)) => AnnounceRequest::Numeric(store::validate_bits(bits)?),
                _ => bail!("specify exactly one of --labels or --bits"),
            };
            let announcement = store::announce(&dir, &event_id, request)?;
            write_json(&announcement)?;
        }
        Command::Decide {
            dir,
            event_hex,
            choice,
        } => {
            let event_id = store::parse_event_id(&event_hex)?;
            let decision = match (choice.label, choice.value) {
                (Some(label), None) => DecideChoice::Label(label),
                (None, Some(value)) => DecideChoice::Value(value),
                _ => bail!("specify exactly one of --label or --value"),
            };
            let receipt = store::decide(&dir, &event_id, decision)?;
            write_json(&receipt)?;
        }
    }
    Ok(())
}
