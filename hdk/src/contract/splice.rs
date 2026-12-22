//! Joint approvals for a verified replacement contract.
use super::{VerifiedContract, witness};
use crate::{
    oracle::Digest,
    p2mr::{self, Branch},
    signing::{Key, Signature, StatelessKey, StatelessRequest},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Amount, Transaction, TxOut, Witness};

impl VerifiedContract {
    pub(super) fn amendment_message(&self, next: &Self) -> Result<(usize, Digest)> {
        let old = &self.archive.offer;
        let new = &next.archive.offer;
        self.target.check_profile(new.terms.profile)?;
        next.target.check_profile(old.terms.profile)?;
        if let Some(parent) = &new.parent {
            ensure!(parent.id == self.id(), "wrong predecessor");
        }
        let (index, prevouts) = if let Some(f) = &new.funding {
            let index = f
                .inputs
                .iter()
                .position(|c| c.outpoint == self.outpoint())
                .context("missing predecessor")?;
            ensure!(
                f.inputs[index].output == self.funding().output[0],
                "wrong predecessor coin"
            );
            (
                index,
                f.inputs
                    .iter()
                    .map(|c| c.output.clone())
                    .collect::<Vec<_>>(),
            )
        } else {
            ensure!(new.terms.source == self.outpoint(), "wrong predecessor");
            if let Some(plan) = next.funding_plan() {
                ensure!(
                    plan.inputs[0].output == *self.collateral(),
                    "wrong resolved predecessor coin"
                );
            }
            let mut prevouts = vec![self.funding().output[0].clone()];
            let mut available = old.terms.locked_sats;
            if let Some(reserve) = &new.terms.reserve {
                ensure!(
                    new.terms.locked_sats > available,
                    "top-up must increase collateral"
                );
                available = available
                    .checked_add(reserve.output.value.to_sat())
                    .context("reserve overflow")?;
                ensure!(
                    available <= Amount::MAX_MONEY.to_sat(),
                    "inputs exceed MAX_MONEY"
                );
                prevouts.push(reserve.output.clone());
            }
            ensure!(
                new.terms.locked_sats < available,
                "replacement must pay a fee"
            );
            (0, prevouts)
        };
        ensure!(
            new.terms.event_id != old.terms.event_id,
            "replacement needs a new event"
        );
        ensure!(
            new.keys().iter().all(|k| !old.keys().contains(k)),
            "replace all loan keys"
        );
        Ok((index, self.joint_message(next.funding(), &prevouts, index)?))
    }

    pub(super) fn joint_message(
        &self,
        tx: &Transaction,
        prevouts: &[TxOut],
        index: usize,
    ) -> Result<Digest> {
        let p = self.archive.offer.terms.profile;
        p2mr::message(
            tx,
            prevouts,
            index,
            &self.joint_branch().script,
            p.version(),
            p.key_version(),
        )
    }

    pub(super) fn joint_branch(&self) -> &Branch {
        &self.plan.branches[self.plan.exits.len()]
    }

    /// One fresh signature per party, after independently approving the successor
    /// and its fee. The new loan's fully verified exits already exist.
    pub fn approve_rollover(&self, next: &Self, key: &StatelessKey) -> Result<Signature> {
        self.rollover_request(next, key.public_key())?.sign(key)
    }

    /// Prepare an approval for a verified successor with an external joint
    /// signer. Verify both successor backups and approve all payout changes first.
    pub fn rollover_request(
        &self,
        next: &Self,
        key: Key,
    ) -> Result<StatelessRequest<'static, Signature>> {
        let (_, msg) = self.amendment_message(next)?;
        self.joint_request(key, msg, |signature| signature)
    }

    pub(super) fn joint_request<'a, T>(
        &self,
        key: Key,
        msg: Digest,
        finish: impl FnOnce(Signature) -> T + Send + 'a,
    ) -> Result<StatelessRequest<'a, T>> {
        let o = &self.archive.offer;
        ensure!(
            [o.borrower.joint, o.lender.joint].contains(&key),
            "wrong amendment key"
        );
        Ok(StatelessRequest::new_spend(
            key,
            msg,
            o.terms.profile,
            finish,
        ))
    }

    /// Complete the loan input. If the successor uses a reserve, the external
    /// wallet still signs input 1. Its scriptSig must remain empty.
    pub fn rollover(
        &self,
        next: &Self,
        borrower: &Signature,
        lender: &Signature,
    ) -> Result<Transaction> {
        let (index, msg) = self.amendment_message(next)?;
        let mut tx = next.funding().clone();
        tx.input[index].witness = self.joint_witness(&msg, borrower, lender)?;
        Ok(tx)
    }

    pub(super) fn joint_witness(
        &self,
        msg: &Digest,
        borrower: &Signature,
        lender: &Signature,
    ) -> Result<Witness> {
        let o = &self.archive.offer;
        let ctx = o.terms.profile.context();
        o.borrower.joint.check(msg, ctx, borrower)?;
        o.lender.joint.check(msg, ctx, lender)?;
        Ok(witness(self.joint_branch(), lender, borrower, &[]))
    }

    pub(super) fn check_joint_witness(&self, msg: &Digest, w: &Witness) -> Result<()> {
        ensure!(w.len() == 4, "missing joint approval or proof");
        let borrower = Signature::from_all(&w[1])?;
        let lender = Signature::from_all(&w[0])?;
        ensure!(
            *w == self.joint_witness(msg, &borrower, &lender)?,
            "wrong joint witness"
        );
        Ok(())
    }
}
