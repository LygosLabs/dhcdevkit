use super::{Accept, ContractError, Offer, Sign, external};
use crate::{oracle::Digest, signing::ExitSigner};

/// Verify every lender signature before signing the borrower batch.
/// For a separate signing process, use [`external::sign_request`].
pub fn sign_accept(
    offer: &Offer,
    approved: Digest,
    accept: &Accept,
    borrower: ExitSigner,
) -> Result<Sign, ContractError> {
    let request = external::sign_request(offer, approved, accept)?;
    let reply = request.sign(borrower)?;
    external::complete_sign(request, reply)
}
