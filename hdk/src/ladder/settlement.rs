use super::*;
use anyhow::bail;

/// A canonical witnessed spend, recognized independently of chain inclusion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Spend {
    /// Return all remaining collateral less the repayment fee.
    Repay {
        /// Zero-based stage.
        step: usize,
    },
    /// Separate one gross lot.
    Split {
        /// Zero-based stage.
        step: usize,
    },
    /// Collect one sold lot.
    Delivery {
        /// Zero-based sale stage.
        step: usize,
        /// Announced buyer label.
        buyer: String,
    },
}

impl VerifiedLadder {
    fn index(&self, step: usize) -> Result<usize> {
        ensure!(step < self.stages(), "unknown step");
        Ok(step * self.policy().delivery.batch_width())
    }

    /// Unsigned repayment, spending the same outpoint as the split at this stage.
    pub fn repay_template(&self, step: usize) -> Result<&Transaction> {
        Ok(&self.bound.templates[self.index(step)?])
    }

    /// Unsigned split. Vout 0 is sold, vout 1 (if any) continues.
    pub fn split_template(&self, step: usize) -> Result<&Transaction> {
        Ok(&self.bound.templates[self.index(step)? + 1])
    }

    fn signed(&self, index: usize, branch: &Branch, opening: Digest) -> Transaction {
        let mut tx = self.bound.templates[index].clone();
        tx.input[0].witness = contract::witness(
            branch,
            &self.lender.0[index],
            &self.borrower.0[index],
            &[opening.to_vec()],
        );
        tx
    }

    fn check_main(&self, step: usize, label: &str, opening: Digest) -> Result<()> {
        let events = self.events().get(step).context("unknown step")?;
        ensure!(
            events.main.commitments.get(label) == Some(&oracle::commitment(&opening)),
            "wrong main opening"
        );
        Ok(())
    }

    fn main(&self, step: usize, label: &str, opening: Digest) -> Result<Transaction> {
        self.check_main(step, label, opening)?;
        let index = self.index(step)?;
        let offset = usize::from(label == "sell");
        Ok(self.signed(
            index + offset,
            &self.bound.plan.stages[step].main[offset],
            opening,
        ))
    }

    /// Return the balance at this step, including after any previous sales.
    pub fn repay(&self, step: usize, opening: Digest) -> Result<Transaction> {
        self.main(step, "repay", opening)
    }

    /// Separate the sold lot without choosing or waiting for a buyer.
    pub fn split(&self, step: usize, opening: Digest) -> Result<Transaction> {
        self.main(step, "sell", opening)
    }

    fn winner(&self, step: usize, buyer: &str, opening: Digest) -> Result<usize> {
        let menu = &self
            .events()
            .get(step)
            .context("unknown step")?
            .winner
            .commitments;
        ensure!(
            menu.get(buyer) == Some(&oracle::commitment(&opening)),
            "wrong buyer or opening"
        );
        menu.keys()
            .position(|name| name == buyer)
            .context("unknown buyer")
    }

    fn fixed(&self, step: usize, index: usize, opening: Digest) -> Result<Transaction> {
        ensure!(
            matches!(self.policy().delivery, Delivery::Fixed { .. }),
            "registered buyer must sign"
        );
        Ok(self.signed(
            self.index(step)? + 2 + index,
            &self.bound.plan.stages[step].winners[index],
            opening,
        ))
    }

    /// Collect a fixed payout with both decisions for this exact step.
    pub fn deliver(
        &self,
        step: usize,
        buyer: &str,
        sale: Digest,
        winner: Digest,
    ) -> Result<Transaction> {
        self.check_main(step, "sell", sale)?;
        self.fixed(step, self.winner(step, buyer, winner)?, winner)
    }

    /// The registered winner chooses a single payout and thus the fee.
    /// Review both before signing. Repeated winners should sign statelessly.
    pub fn claim(
        &self,
        step: usize,
        buyer: &str,
        sale: Digest,
        winner: Digest,
        payout: TxOut,
    ) -> Result<StatelessRequest<'static, Transaction>> {
        self.check_main(step, "sell", sale)?;
        self.request(step, buyer, winner, payout)
    }

    fn request(
        &self,
        step: usize,
        buyer: &str,
        winner: Digest,
        payout: TxOut,
    ) -> Result<StatelessRequest<'static, Transaction>> {
        let Delivery::Registered { buyers } = &self.policy().delivery else {
            bail!("fixed payout only")
        };
        let index = self.winner(step, buyer, winner)?;
        let stage = &self.bound.plan.stages[step];
        ensure!(
            payout.value < stage.sold.value,
            "missing fee or excessive payout"
        );
        policy::check_payout(&payout.script_pubkey, payout.value.to_sat())?;
        let branch = &stage.winners[index];
        let input = OutPoint::new(self.split_template(step)?.compute_txid(), 0);
        let mut tx = contract::spend(input, vec![payout], absolute::LockTime::ZERO);
        let profile = self.policy().profile;
        let msg = digest(profile, &tx, &stage.sold, branch)?;
        let script = branch.script.clone();
        let proof = branch.control.clone();
        Ok(StatelessRequest::new_spend(
            buyers[buyer],
            msg,
            profile,
            move |sig| {
                let w = &mut tx.input[0].witness;
                w.push(sig.all());
                w.push(winner);
                w.push(script);
                w.push(proof);
                tx
            },
        ))
    }

    /// Recognize only exact HDK transactions including witness and path.
    /// A delivery spends the known split txid. Its parent's witness, chain
    /// inclusion and confirmation depth must be checked separately.
    pub fn identify(&self, tx: &Transaction) -> Result<Spend> {
        let [input] = tx.input.as_slice() else {
            bail!("expected one input")
        };
        let w = &input.witness;
        ensure!(matches!(w.len(), 4 | 5), "wrong witness length");
        let opening: Digest = w[w.len() - 3].try_into()?;
        for step in 0..self.stages() {
            let split = self.split_template(step)?;
            if input.previous_output == split.input[0].previous_output {
                if self.repay(step, opening).as_ref().ok() == Some(tx) {
                    return Ok(Spend::Repay { step });
                }
                ensure!(&self.split(step, opening)? == tx, "unrecognized loan spend");
                return Ok(Spend::Split { step });
            }
            if input.previous_output == OutPoint::new(split.compute_txid(), 0) {
                let hash = oracle::commitment(&opening);
                let (index, (buyer, _)) = self.events()[step]
                    .winner
                    .commitments
                    .iter()
                    .enumerate()
                    .find(|(_, (_, h))| **h == hash)
                    .context("unrecognized winner")?;
                let expected = match self.policy().delivery {
                    Delivery::Fixed { .. } => self.fixed(step, index, opening)?,
                    Delivery::Registered { .. } => {
                        let [payout] = tx.output.as_slice() else {
                            bail!("expected one payout")
                        };
                        self.request(step, buyer, opening, payout.clone())?
                            .complete_spend(Signature::from_all(&w[0])?)?
                    }
                };
                ensure!(&expected == tx, "unrecognized delivery");
                return Ok(Spend::Delivery {
                    step,
                    buyer: buyer.clone(),
                });
            }
        }
        bail!("unknown outpoint")
    }
}
