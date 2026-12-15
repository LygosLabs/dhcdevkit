use super::{Accept, ContractError, Offer, external};
use crate::{oracle::Digest, signing::ExitSigner};

/// Verify the approved offer and consume the lender's one-use exit signer.
/// For a separate signing process, use [`external::accept_request`].
pub fn accept_offer(
    offer: &Offer,
    approved: Digest,
    lender: ExitSigner,
) -> Result<Accept, ContractError> {
    let request = external::accept_request(offer, approved)?;
    let reply = request.sign(lender)?;
    external::complete_accept(request, reply)
}
