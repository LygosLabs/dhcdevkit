//! Discreet Hash Contracts on Hashstone and historical SHRINCSnet regtest rules.
//! Select [p2mr::Target] locally before approving a contract or using a wallet.
//!
//! Use [contract] for the offer, acceptance and signature exchange. Applications
//! select outcomes and authenticate oracle keys. The library builds the exact
//! transactions and verifies both sets of signatures before funding.
//!
//! * [contract::review] compares the signed messages against local terms, keys and payouts.
//! * [exchange] resumes Offer, Accept and Sign from a transcript and trusted local pins.
//! * [contract::estimate] sizes each signed exit and the complete backup.
//! * [contract::external] lets independent participants reconstruct signing requests.
//! * [contract::delivery] binds both backup acknowledgments to the same archive.
//! * [contract::funding] covers PSBTs and cooperative updates.
//! * [contract::close] verifies a mutually agreed final payout.
//! * [signing::StatelessRequest] lets an external device sign individual approvals.
//! * [numeric] and [contract::events] support digit commitments and oracle quorums.
//! * [contract::collector] selects consistent oracle votes and reports disagreement.
//! * [contract::fees] plans sponsored children for precommitted anchor outputs.
//! * [contract::spend] identifies the observed exit or cooperative replacement.
//! * [wire] exchanges canonical v1 messages across implementations.
//! * [contract::tracker] follows funding and spending from caller-supplied blocks.
//!
//! Enable the `replay` feature for historical fixtures, or `cli` for the experiment
//! runner. These experimental scripts have no mainnet support. Use test coins only.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The transaction, PSBT and consensus types used throughout HDK.
pub use bitcoin;
pub mod bands;
pub mod contract;
pub mod exchange;
pub mod ladder;
pub mod numeric;
pub mod oracle;
pub mod p2mr;
pub mod recovery;
#[cfg(feature = "replay")]
pub mod replay;
pub mod signing;
pub mod wire;
#[cfg(feature = "replay")]
mod witness;
