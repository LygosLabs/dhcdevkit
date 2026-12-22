//! Stateless contract operations for two parties with independent signers.
//!
//! 1. Exchange [PartyKeys] and [create_offer] from [CreateOfferParams]. Each
//!    participant independently reviews all terms and pins the [Offer::id].
//! 2. The lender calls [accept_offer]. The borrower checks its reply with
//!    [sign_accept]. Use [external] for the corresponding split operations.
//! 3. [verify_signed_contract] checks both exit batches and returns a
//!    [VerifiedContract] with an **unsigned** funding transaction.
//! 4. Save and reread the [Archive] on both sides, exchange [delivery::BackupAck]s,
//!    then call [external::finalize_request]. Have the wallet sign the PSBT.
//!    [external::complete_finalize] checks every witness and returns the signed
//!    funding transaction. The caller checks chain state and handles broadcast.
//! 5. Recover with [VerifiedContract::restore_pinned] and assemble an agreed
//!    exit using [events::Receipt::settle]. No signing key is needed for that exit.
//!
//! Use [upgrade::DlcPredecessor] to move an existing two-party DLC directly
//! into a timestamped DHC. Both old funding keys authorize the move.
//! [crate::exchange] adds resumable delivery around the same operations.
//! Loan servicing decisions remain with the application.

mod accept;
mod context;
mod create;
mod error;
mod finalize;
mod psbt;
mod settle;
mod sign;
mod splice;
mod types;
mod verify;

pub mod claim;
pub mod close;
pub mod collector;
pub mod delivery;
pub mod disjoint;
pub mod estimate;
pub mod events;
pub mod external;
pub mod fees;
pub mod funding;
pub mod position;
pub mod review;
pub mod spend;
mod timestamps;
pub mod tracker;
pub mod upgrade;
pub mod wallet;

pub use accept::accept_offer;
pub use create::create_offer;
pub use error::{CoinMismatch, ContractError};
pub use sign::sign_accept;
pub use timestamps::Timestamps;
pub use types::{
    Accept, Archive, CreateOfferParams, Offer, PartyKeys, Reserve, Sign, Terms, Timeout,
};
pub use verify::{VerifiedContract, verify_signed_contract};

use context::{Plan, bind_script};
pub(crate) use context::{spend, witness};
use types::validate_payouts;
