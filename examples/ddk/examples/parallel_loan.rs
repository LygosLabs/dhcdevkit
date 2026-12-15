//! Runnable side-by-side synthetic loan executed offline through both
//! DDK 2.0.0-rc.11 (`ddk::contract`) and local HDK (`hdk::contract`).
//!
//! Run offline with:
//! `CARGO_NET_OFFLINE=true cargo run --example parallel_loan --offline --locked`
#![forbid(unsafe_code)]

use anyhow::Result;
use hdk_ddk_example::parallel_loan::ParallelLoanComparison;

fn main() -> Result<()> {
    let comparison = ParallelLoanComparison::run()?;
    print!("{}", comparison.format_report());
    Ok(())
}
