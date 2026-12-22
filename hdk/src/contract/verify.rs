//! Verify the exchange independently of wallet authorization and broadcast.
use super::{Archive, CoinMismatch, ContractError, Offer, Plan, external, funding};
use crate::oracle::Digest;
use crate::p2mr::Target;
use anyhow::{Result, ensure};
use bitcoin::{OutPoint, Transaction, TxOut};

/// Rebuild the approved plan and verify both exit batches, including on recovery.
/// Both historical profiles are readable. Apply [VerifiedContract::for_target]
/// before using the result for a specific deployment.
pub fn verify_signed_contract(
    archive: Archive,
    approved: Digest,
) -> Result<VerifiedContract, ContractError> {
    let request = external::sign_request(&archive.offer, approved, &archive.accept)?;
    let plan = request.verified_plan(&archive.sign)?;
    Ok(VerifiedContract {
        archive,
        plan,
        resolved: None,
        target: Target::Shrincsnet,
    })
}

/// A reconstructed loan with both exit batches verified against the approved offer.
/// The funding transaction is still unsigned. Before wallet signing, obtain
/// both archive acknowledgments and call [external::finalize_request].
pub struct VerifiedContract {
    pub(super) target: Target,
    pub(super) resolved: Option<funding::Funding>,
    pub(super) archive: Archive,
    pub(super) plan: Plan,
}

impl VerifiedContract {
    /// Restrict a verified contract to locally selected deployment rules before
    /// preparing or checking funding. Also enforces the target for wallet input
    /// signatures and both sides of a splice. This setting is local. Apply again
    /// after restoring an archive. Unrestricted verification accepts legacy data.
    ///
    /// Independently approve payout, change and backup descriptors. The script
    /// roots in a transaction cannot establish which leaves its recipients own.
    pub fn for_target(mut self, target: Target) -> Result<Self> {
        self.set_target(target)?;
        Ok(self)
    }

    pub(crate) fn set_target(&mut self, target: Target) -> Result<()> {
        target.check_profile(self.offer().terms.profile)?;
        self.target = target;
        Ok(())
    }

    /// Offer identifier checked against both exit batches during verification.
    pub fn id(&self) -> Digest {
        self.archive.accept.offer_id
    }

    /// The verified terms, keys and announcements.
    pub fn offer(&self) -> &Offer {
        &self.archive.offer
    }

    /// Value and script at [Self::outpoint]. Check this against chain data.
    pub fn collateral(&self) -> &TxOut {
        &self.funding().output[0]
    }

    /// Verified messages to back up before authorizing funding.
    pub fn archive(&self) -> &Archive {
        &self.archive
    }
    /// Unsigned. Authorize only once both parties have backed up the verified
    /// archive. Only witness data may be added by the external wallet.
    pub fn funding(&self) -> &Transaction {
        &self.plan.funding
    }
    /// Collateral output spent by each exit or joint replacement.
    pub fn outpoint(&self) -> OutPoint {
        OutPoint::new(self.plan.funding.compute_txid(), 0)
    }

    /// Restore a canonical HDK frame or local JSON archive against the expected collateral output.
    /// The caller supplies independently obtained chain data.
    pub fn restore(bytes: &[u8], outpoint: OutPoint, coin: &TxOut) -> Result<Self> {
        Self::restore_matching(bytes, |point| {
            (point == outpoint)
                .then_some(coin)
                .ok_or_else(|| CoinMismatch.into())
        })
    }

    /// Restore one prior archive against a set of independently approved coins.
    /// This verifies the archive once and calls the lookup with its exact outpoint.
    /// For example, pass a lookup into the approved successor's funding inputs.
    /// Returning a coin from the archive itself would defeat this check.
    /// Use [Self::restore_pinned] when you have a separately approved offer ID.
    pub fn restore_matching<'a>(
        bytes: &[u8],
        lookup: impl FnOnce(OutPoint) -> Result<&'a TxOut>,
    ) -> Result<Self> {
        let archive = crate::wire::backup(bytes)?;
        let id = archive.offer.id()?;
        let ready = verify_signed_contract(archive, id)?;
        let point = ready.outpoint();
        ready.check_coin(point, lookup(point)?)
    }

    /// Restore a canonical v1 archive with both an independent offer ID and
    /// an independent collateral coin. Unlike [Self::restore], this deliberately
    /// rejects unframed JSON. Inspect [crate::wire::Error] and [CoinMismatch]
    /// through the returned error's downcast API.
    pub fn restore_pinned(
        frame: &[u8],
        approved: Digest,
        outpoint: OutPoint,
        coin: &TxOut,
    ) -> Result<Self> {
        let archive = crate::wire::decode(frame, approved)?;
        verify_signed_contract(archive, approved)?.check_coin(outpoint, coin)
    }

    pub(crate) fn check_coin(self, outpoint: OutPoint, coin: &TxOut) -> Result<Self> {
        ensure!(
            self.outpoint() == outpoint && self.collateral() == coin,
            CoinMismatch
        );
        Ok(self)
    }
}
