//! External wallet signing after both counterparties have backed up the archive.
use super::{ContractError, VerifiedContract, delivery::BackupAck};
use super::{wallet, witness};
use anyhow::{Context, Result, ensure};
use bitcoin::{Psbt, Transaction, TxOut};
use std::collections::BTreeSet;

/// An unsigned funding PSBT tied to a verified contract and both archive receipts.
/// Rebuild from locally verified data after a restart. Check the fee, chain state
/// and wallet input ownership independently before giving the PSBT to the signer.
pub struct FinalizeRequest<'a> {
    pub(super) contract: &'a VerifiedContract,
    funding: Psbt,
}

impl<'a> FinalizeRequest<'a> {
    /// Funding template to copy for the wallet or splice signers.
    pub fn funding(&self) -> &Psbt {
        &self.funding
    }

    /// Consume the request to hand off an owned PSBT to another process.
    /// Reconstruct the request from the verified contract and acknowledgments
    /// before completing a response returned through an untrusted transport.
    pub fn into_funding(self) -> Psbt {
        self.funding
    }
}

/// Verify both backup acknowledgments before preparing wallet signatures.
/// Both acknowledgments must cover this archive and come from different roles.
pub fn finalize_request<'a>(
    contract: &'a VerifiedContract,
    first: &BackupAck,
    second: &BackupAck,
) -> Result<FinalizeRequest<'a>, ContractError> {
    contract.verify_backups(first, second)?;
    Ok(FinalizeRequest {
        contract,
        funding: contract.create_funding_psbt()?,
    })
}

/// Match the returned PSBT against the original plan and verify every witness.
/// Pass each verified predecessor once for a splice, or an empty slice initially.
/// The caller decides whether to broadcast.
pub fn complete_finalize(
    request: FinalizeRequest<'_>,
    signed: &Psbt,
    predecessors: &[&VerifiedContract],
) -> Result<Transaction, ContractError> {
    request.contract.finalize_funding(signed, predecessors)
}

impl VerifiedContract {
    /// Verify the finalized transaction, including every joint and wallet
    /// input, against the approved plan. Supply previous contracts in any
    /// order, once each. Resolve compact offers before calling this method.
    ///
    /// Unlike verifying a single predecessor's splice, this checks all
    /// input witnesses. The plan's input amounts and scripts still need to
    /// be authenticated against the chain by the caller, as do confirmation,
    /// unspent status and fee policy. No signing keys or PSBT are required.
    pub fn verify_signed_funding(
        &self,
        tx: &Transaction,
        predecessors: &[&VerifiedContract],
    ) -> Result<(), ContractError> {
        if tx.compute_txid() != self.outpoint().txid {
            return Err(ContractError::PsbtMismatch(anyhow::anyhow!(
                "different funding transaction"
            )));
        }
        let mut p = self.create_funding_psbt()?;
        let prevouts = self.check_psbt(&p).map_err(ContractError::PsbtMismatch)?;
        self.check_funding_witnesses(tx, predecessors, &mut p, &prevouts)
            .map_err(ContractError::InvalidFundingWitness)
    }

    fn check_funding_witnesses(
        &self,
        tx: &Transaction,
        predecessors: &[&VerifiedContract],
        p: &mut Psbt,
        prevouts: &[TxOut],
    ) -> Result<()> {
        let mut seen = BTreeSet::new();
        for old in predecessors {
            let (index, msg) = old.amendment_message(self)?;
            ensure!(seen.insert(index), "duplicate predecessor");
            old.check_joint_witness(&msg, &tx.input[index].witness)?;
        }
        for (i, input) in tx.input.iter().enumerate() {
            if !seen.contains(&i) {
                p.inputs[i].final_script_witness = Some(input.witness.clone());
                ensure!(
                    self.input_witness(p, prevouts, i)? == input.witness,
                    "noncanonical wallet witness"
                );
            }
        }
        Ok(())
    }

    /// Rebuild the approved transaction and verify every input. Pass each
    /// predecessor exactly once. Wallet inputs can be native P2WPKH, Taproot
    /// key path or HDK two-leaf payouts. All signatures use explicit SIGHASH_ALL.
    /// This does not validate the chain, wallet ownership, policy or relay fees.
    pub fn finalize_funding(
        &self,
        p: &Psbt,
        predecessors: &[&VerifiedContract],
    ) -> Result<Transaction, ContractError> {
        let prevouts = self.check_psbt(p).map_err(ContractError::PsbtMismatch)?;
        self.assemble_funding(p, predecessors, &prevouts)
            .map_err(ContractError::InvalidFundingWitness)
    }

    fn input_witness(&self, p: &Psbt, prevouts: &[TxOut], i: usize) -> Result<bitcoin::Witness> {
        if let Some(dlc) = self.offer().dlc.as_ref().filter(|_| i == 0) {
            return dlc.verified_witness(p, prevouts[0].value, false);
        }
        wallet::funding_witness(p, prevouts, i, self.target)
    }

    fn assemble_funding(
        &self,
        p: &Psbt,
        predecessors: &[&VerifiedContract],
        prevouts: &[TxOut],
    ) -> Result<Transaction> {
        let mut tx = self.funding().clone();
        for (old, signed) in predecessors
            .iter()
            .zip(self.checked_splices(p, predecessors)?)
        {
            let borrower = signed
                .borrower
                .context("missing borrower splice approval")?;
            let lender = signed.lender.context("missing lender splice approval")?;
            tx.input[signed.input].witness = witness(old.joint_branch(), &lender, &borrower, &[]);
        }
        for (i, input) in tx.input.iter_mut().enumerate() {
            if input.witness.is_empty() {
                input.witness = self.input_witness(p, prevouts, i)?;
            }
        }
        Ok(tx)
    }
}
