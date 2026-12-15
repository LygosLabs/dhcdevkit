//! Mutual final settlement with both live signers. This uses the same joint
//! leaf as a cooperative splice and never requests an oracle decision.
//!
//! Both parties can already choose any transaction through this leaf. HDK
//! restricts a final close to one loan input and an explicitly balanced payout.
//! Use the splice API to install a successor that needs pre-signed exits.
use super::{VerifiedContract, spend, validate_payouts};
use crate::{
    oracle::Digest,
    signing::{Key, Signature, StatelessRequest},
};
use anyhow::{Result, ensure};
use bitcoin::{Transaction, TxOut, Txid, absolute};

/// A single-input payout reconstructed from local terms and a verified contract.
///
/// Keep the ordered outputs and fee to verify the final transaction after a
/// restart. This object contains no keys or approvals.
pub struct CooperativeClose<'a> {
    loan: &'a VerifiedContract,
    transaction: Transaction,
    message: Digest,
}

impl VerifiedContract {
    /// Plan a mutually agreed final payment of the entire collateral balance.
    /// Verify each destination, amount, fee and chain status independently.
    /// Policy checks such as dust and relay eligibility remain with the node.
    pub fn cooperative_close(
        &self,
        outputs: Vec<TxOut>,
        fee_sats: u64,
    ) -> Result<CooperativeClose<'_>> {
        validate_payouts(&outputs, self.archive.offer.terms.locked_sats, fee_sats)?;
        let transaction = spend(self.outpoint(), outputs, absolute::LockTime::ZERO);
        let message = self.joint_message(&transaction, &self.funding().output[..1], 0)?;
        Ok(CooperativeClose {
            loan: self,
            transaction,
            message,
        })
    }
}

impl CooperativeClose<'_> {
    /// Exact unsigned payout. The final transaction must retain its txid.
    pub fn transaction(&self) -> &Transaction {
        &self.transaction
    }

    /// Request a signature only after an independent review of this exact txid.
    /// Both current joint keys must approve the same transaction. Releasing a
    /// signature lets the other party complete that close at any later time
    /// while this coin is unspent. Other exits can race it until confirmation.
    pub fn request(
        &self,
        approved: Txid,
        key: Key,
    ) -> Result<StatelessRequest<'static, Signature>> {
        ensure!(
            self.transaction.compute_txid() == approved,
            "unapproved close"
        );
        self.loan.joint_request(key, self.message, |s| s)
    }

    /// Verify and attach the two joint signatures in the correct witness order.
    pub fn finalize(&self, borrower: &Signature, lender: &Signature) -> Result<Transaction> {
        let mut tx = self.transaction.clone();
        tx.input[0].witness = self.loan.joint_witness(&self.message, borrower, lender)?;
        Ok(tx)
    }

    /// Check the complete observed payout including the joint proof and both
    /// signatures. A joint spend by itself does not establish a business reason.
    /// Supply trusted local payout terms when rebuilding the close for review.
    pub fn verify(&self, transaction: &Transaction) -> Result<()> {
        ensure!(
            transaction.compute_txid() == self.transaction.compute_txid(),
            "unexpected close transaction"
        );
        self.loan
            .check_joint_witness(&self.message, &transaction.input[0].witness)
    }
}
