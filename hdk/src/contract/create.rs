//! Build and validate a complete proposal before approving its identifier.
use super::{ContractError, CreateOfferParams, Offer, funding};
use crate::{oracle::Digest, signing::Key};
use sha2::{Digest as _, Sha256};

impl Offer {
    pub(super) fn keys(&self) -> [Key; 4] {
        [
            self.borrower.exits,
            self.lender.exits,
            self.borrower.joint,
            self.lender.joint,
        ]
    }
    /// Check key separation, terms, payouts and the oracle announcement.
    pub fn validate(&self) -> Result<(), ContractError> {
        self.terms.validate().map_err(ContractError::InvalidOffer)?;
        self.validate_schedule()
            .map_err(ContractError::InvalidOffer)?;
        if let Some(source) = &self.funding {
            source.validate(&self.terms, self.dlc.as_ref())?;
        }
        if self.dlc.is_some()
            && (self.funding.is_none() || self.timestamps.is_none() || self.bits().is_some())
        {
            return Err(ContractError::InvalidOffer(anyhow::anyhow!(
                "DLC upgrade requires a full funding plan and timestamped named exits"
            )));
        }
        self.validate_events().map_err(ContractError::InvalidOffer)
    }

    /// Commit the complete input list, change outputs and fee before either party signs.
    pub fn with_funding(mut self, plan: funding::Funding) -> Result<Self, ContractError> {
        self.funding = Some(plan);
        self.validate()?;
        Ok(self)
    }

    /// Hash the complete serialized offer with the versioned HDK domain.
    /// The local application checks the actual loan terms and counterparties
    /// before approving this ID. Never trust an ID received alongside an offer.
    pub fn id(&self) -> anyhow::Result<Digest> {
        let data = serde_json::to_vec(self)?;
        Ok(Sha256::new()
            .chain_update(if self.parent.is_some() {
                b"hdk/regtest/offer/disjoint/v1\0".as_slice()
            } else {
                b"hdk/regtest/offer/v1\0".as_slice()
            })
            .chain_update(data)
            .finalize()
            .into())
    }
}

/// Assemble and validate a proposal for independent review by both parties.
pub fn create_offer(params: CreateOfferParams) -> Result<Offer, ContractError> {
    let offer = Offer {
        parent: None,
        terms: params.terms,
        borrower: params.borrower,
        lender: params.lender,
        announcement: params.announcement,
        policy: params.policy,
        funding: None,
        timestamps: None,
        dlc: None,
    };
    offer.validate()?;
    Ok(offer)
}
