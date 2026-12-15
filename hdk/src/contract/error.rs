//! Stable classifications for contract operations, with underlying causes.
use bitcoin::Amount;
use std::{error::Error, fmt};

/// Recovery data did not match the independently supplied collateral coin.
/// Check with `error.is::<CoinMismatch>()` without matching the display text.
#[derive(Debug, Clone, Copy)]
pub struct CoinMismatch;

impl std::fmt::Display for CoinMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("backup does not match expected coin")
    }
}
impl std::error::Error for CoinMismatch {}

/// Failures at the public handoff between a contract, its signers and a wallet.
///
/// Match on the variant, never the text. Nested errors retain the original
/// diagnostics for operators. A funding shortfall is expressed in exact amounts.
#[derive(Debug)]
#[non_exhaustive]
pub enum ContractError {
    /// The supplied approval does not identify this offer.
    UnapprovedOffer,
    /// No optional timeout exit was agreed.
    TimeoutUnavailable,
    /// Invalid terms, keys, announcement, or script construction.
    InvalidOffer(anyhow::Error),
    /// The accepting lender's reply failed validation.
    InvalidAccept(anyhow::Error),
    /// The offering borrower's reply failed validation.
    InvalidSign(anyhow::Error),
    /// The local signer cannot produce this batch.
    Signing(anyhow::Error),
    /// The requested funding inputs or fee are inconsistent with the offer.
    InvalidFundingInput(anyhow::Error),
    /// Funding the agreed outputs would require more value than the selected inputs.
    InsufficientFunds {
        /// Total required to fund the lock, explicit change and fee.
        required: Amount,
        /// Total supplied by the input coins.
        available: Amount,
    },
    /// The two acknowledgments do not cover this verified archive.
    InvalidBackup(anyhow::Error),
    /// PSBT data differs from the transaction or coins the parties approved.
    PsbtMismatch(anyhow::Error),
    /// Required wallet or splice signatures are absent or invalid.
    InvalidFundingWitness(anyhow::Error),
    /// A receipt or oracle observation cannot authorize the requested exit.
    InvalidAttestation(anyhow::Error),
}

// Delegate the diagnostic and its source together, preserving the original
// error chain for CLI and portable clients that render the full cause.
impl Error for ContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::TimeoutUnavailable | Self::UnapprovedOffer | Self::InsufficientFunds { .. } => {
                None
            }
            Self::InvalidOffer(e)
            | Self::InvalidAccept(e)
            | Self::InvalidSign(e)
            | Self::Signing(e)
            | Self::InvalidFundingInput(e)
            | Self::InvalidBackup(e)
            | Self::PsbtMismatch(e)
            | Self::InvalidFundingWitness(e)
            | Self::InvalidAttestation(e) => e.source(),
        }
    }
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimeoutUnavailable => f.write_str("no timeout was agreed"),
            Self::UnapprovedOffer => f.write_str("unapproved offer"),
            Self::InsufficientFunds {
                required,
                available,
            } => write!(
                f,
                "insufficient funds: need {} sats, have {} sats",
                required.to_sat(),
                available.to_sat()
            ),
            Self::InvalidOffer(e)
            | Self::InvalidAccept(e)
            | Self::InvalidSign(e)
            | Self::Signing(e)
            | Self::InvalidFundingInput(e)
            | Self::InvalidBackup(e)
            | Self::PsbtMismatch(e)
            | Self::InvalidFundingWitness(e)
            | Self::InvalidAttestation(e) => e.fmt(f),
        }
    }
}
