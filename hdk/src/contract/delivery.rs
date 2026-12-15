//! Backup acknowledgments before funding.
//!
//! Acknowledgments bind each participant's stateless joint key to the same
//! canonical archive. They confirm what the signer says it stored. They cannot
//! establish durability on another machine, honesty, or chain state. A wallet
//! must enforce the handoff policy before releasing funding signatures.
use super::{ContractError, PartyKeys, VerifiedContract, external};
use crate::{
    oracle::Digest,
    signing::{Signature, StatelessKey, StatelessRequest},
    wire,
};
use anyhow::{Result, ensure};
use bitcoin::Psbt;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

const CONTEXT: &[u8] = b"hdk/regtest/backup/v1";

/// Participant who reviewed the terms and stored the signed archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Proposes the offer and produces the Sign message.
    Borrower,
    /// Answers the proposal with the Accept message.
    Lender,
}

impl Role {
    fn party(self, ready: &VerifiedContract) -> PartyKeys {
        let offer = &ready.archive().offer;
        match self {
            Self::Borrower => offer.borrower,
            Self::Lender => offer.lender,
        }
    }
    fn message(self, id: Digest, archive_hash: Digest) -> [u8; 65] {
        let mut msg = [0; 65];
        msg[0] = match self {
            Self::Borrower => 0,
            Self::Lender => 1,
        };
        msg[1..33].copy_from_slice(&id);
        msg[33..].copy_from_slice(&archive_hash);
        msg
    }
}

/// A party's signed confirmation of a complete canonical archive, wire kind 5.
/// This is an application message. It is never a Bitcoin spending signature.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackupAck {
    /// ID the signer reviewed independently.
    pub offer_id: Digest,
    /// Selects the joint verification key.
    pub role: Role,
    /// SHA-256 of the full canonical HDK archive, including its header.
    pub archive_sha256: Digest,
    /// Stateless SHRINCS signature in the backup-specific domain.
    pub signature: Signature,
}

impl BackupAck {
    /// Issue only after writing, syncing and rereading the archive from storage.
    /// Pass the bytes actually read back. They must match the verified plan.
    pub fn after_readback(
        ready: &VerifiedContract,
        role: Role,
        key: &StatelessKey,
        saved: &[u8],
    ) -> Result<Self> {
        Self::request_after_readback(ready, role, saved)?.sign(key)
    }

    /// Build the same acknowledgment request for a remote joint signer after
    /// comparing the actual bytes read from storage with the verified archive.
    pub fn request_after_readback(
        ready: &VerifiedContract,
        role: Role,
        saved: &[u8],
    ) -> Result<StatelessRequest<'static, Self>> {
        ensure!(
            wire::encode(ready.archive())? == saved,
            "stored archive differs from the verified contract"
        );
        let offer_id = ready.id();
        let archive_sha256 = Sha256::digest(saved).into();
        Ok(StatelessRequest::new(
            role.party(ready).joint,
            role.message(offer_id, archive_sha256),
            CONTEXT,
            move |signature| Self {
                offer_id,
                role,
                archive_sha256,
                signature,
            },
        ))
    }

    /// Verify a single party's acknowledgment against a locally verified archive.
    pub fn verify(&self, ready: &VerifiedContract) -> Result<()> {
        self.check(ready, Sha256::digest(wire::encode(ready.archive())?).into())
    }

    fn check(&self, ready: &VerifiedContract, expected: Digest) -> Result<()> {
        ensure!(
            self.offer_id == ready.id() && self.archive_sha256 == expected,
            "acknowledgment covers a different archive"
        );
        self.role.party(ready).joint.check(
            &self.role.message(self.offer_id, expected),
            CONTEXT,
            &self.signature,
        )
    }
}

impl VerifiedContract {
    /// Verify one acknowledgment from each participant. The order is immaterial.
    /// This check also works when the wallet uses its own transaction builder.
    pub fn verify_backups(&self, a: &BackupAck, b: &BackupAck) -> Result<(), ContractError> {
        self.check_backups(a, b)
            .map_err(ContractError::InvalidBackup)
    }

    fn check_backups(&self, a: &BackupAck, b: &BackupAck) -> Result<()> {
        ensure!(
            a.role != b.role,
            "both borrower and lender acknowledgments are required"
        );
        let hash = Sha256::digest(wire::encode(self.archive())?).into();
        a.check(self, hash)?;
        b.check(self, hash)
    }

    /// Build the approved PSBT only after both parties acknowledge the same
    /// archive. Funding inputs, fee and payouts still require independent review.
    pub fn funding_after_backups(
        &self,
        a: &BackupAck,
        b: &BackupAck,
    ) -> Result<Psbt, ContractError> {
        Ok(external::finalize_request(self, a, b)?.into_funding())
    }
}
