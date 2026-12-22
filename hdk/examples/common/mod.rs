//! Select the wallet and contract profile before exposing any payout script.
#[path = "../../src/bin/common/mod.rs"]
mod cli;
use anyhow::{Result, ensure};
use hdk::p2mr::Profile;

pub fn take_profile(args: &mut Vec<String>) -> Result<Profile> {
    let mut flags = args.extract_if(.., |arg| matches!(arg.as_str(), "--typed" | "--hashcover"));
    let profile = match flags.next().as_deref() {
        Some("--typed") => Profile::Typed,
        _ => Profile::HashCover,
    };
    ensure!(flags.next().is_none(), "select only one profile");
    cli::target()?.check_profile(profile)?;
    Ok(profile)
}
