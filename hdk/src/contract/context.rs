//! Single reconstruction path shared by the signers, verifier and cost estimates.
use super::{ContractError, Offer, Terms, funding::Funding};
use crate::{
    oracle::Digest,
    p2mr::{self, Branch, Profile},
    signing::{Key, Signature},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness, absolute, transaction,
};

pub(super) fn spend(
    input: OutPoint,
    output: Vec<TxOut>,
    lock_time: absolute::LockTime,
) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time,
        input: vec![TxIn {
            previous_output: input,
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            ..TxIn::default()
        }],
        output,
    }
}

// The offer ID binds economic terms and event labels to this exact chain state.
// The signatures enforce the transaction outputs.
pub(super) fn bind_script(id: Digest, bytes: Vec<u8>) -> ScriptBuf {
    let mut script = Vec::with_capacity(34 + bytes.len());
    script.push(32);
    script.extend(id);
    script.push(0x75); // DROP
    script.extend(bytes);
    ScriptBuf::from_bytes(script)
}

pub(super) fn time_guard(lock: absolute::LockTime) -> Vec<u8> {
    if lock == absolute::LockTime::ZERO {
        return Vec::new();
    }
    ScriptBuf::builder()
        .push_lock_time(lock)
        .push_opcode(bitcoin::opcodes::all::OP_CLTV)
        .push_opcode(bitcoin::opcodes::all::OP_DROP)
        .into_script()
        .into_bytes()
}

pub(super) struct Plan {
    pub(super) funding: Transaction,
    pub(super) exits: Vec<Transaction>,
    pub(super) branches: Vec<Branch>,
    pub(super) messages: Vec<Digest>,
}

impl Plan {
    pub(super) fn new(o: &Offer, id: Digest) -> Result<Self, ContractError> {
        if o.id().map_err(ContractError::InvalidOffer)? != id {
            return Err(ContractError::UnapprovedOffer);
        }
        o.validate()?;
        Self::build(o, id).map_err(ContractError::InvalidOffer)
    }

    fn build(o: &Offer, id: Digest) -> Result<Self> {
        let t = &o.terms;
        let p = t.profile;
        let pair = p.pair(&o.borrower.exits.0, &o.lender.exits.0);
        let mut scripts = Vec::new();
        for label in t.outcomes.keys() {
            let mut b = time_guard(o.outcome_lock_time());
            b.extend(o.conditions(label));
            b.extend(&pair);
            scripts.push(bind_script(id, b));
        }
        if let Some((lock, _)) = o.refund() {
            let mut b = time_guard(lock);
            b.extend(&pair);
            scripts.push(bind_script(id, b));
        }
        scripts.push(bind_script(
            id,
            p.pair(&o.borrower.joint.0, &o.lender.joint.0),
        ));
        let (script_pubkey, branches) = p2mr::tree(p, scripts)?;
        Self::from_tree(
            t,
            o.funding.as_ref(),
            o.outcome_lock_time(),
            o.refund(),
            script_pubkey,
            branches,
        )
    }

    // Branches for the ordered exits come first. The optional joint branch is last.
    pub(super) fn from_tree(
        t: &Terms,
        inputs: Option<&Funding>,
        outcome_time: absolute::LockTime,
        refund: Option<(absolute::LockTime, &[TxOut])>,
        script_pubkey: ScriptBuf,
        branches: Vec<Branch>,
    ) -> Result<Self> {
        let p = t.profile;
        let mut funding = spend(
            t.source,
            vec![TxOut {
                value: Amount::from_sat(t.locked_sats),
                script_pubkey,
            }],
            absolute::LockTime::ZERO,
        );
        if let Some(extra) = &t.reserve {
            funding.input.push(TxIn {
                previous_output: extra.outpoint,
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..TxIn::default()
            });
        }
        if let Some(plan) = inputs {
            for coin in plan.inputs.iter().skip(1) {
                funding.input.push(TxIn {
                    previous_output: coin.outpoint,
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    ..TxIn::default()
                });
            }
            funding.output.extend_from_slice(&plan.change);
        }
        let coin = OutPoint::new(funding.compute_txid(), 0);
        let mut exits: Vec<_> = t
            .outcomes
            .values()
            .map(|outs| spend(coin, outs.clone(), outcome_time))
            .collect();
        if let Some((lock, outputs)) = refund {
            exits.push(spend(coin, outputs.to_vec(), lock));
        }
        let messages = exits
            .iter()
            .zip(&branches)
            .map(|(tx, branch)| {
                p2mr::message(
                    tx,
                    &funding.output[..1],
                    0,
                    &branch.script,
                    p.version(),
                    p.key_version(),
                )
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            funding,
            exits,
            branches,
            messages,
        })
    }

    pub(super) fn check(&self, sigs: &[Signature], key: Key, profile: Profile) -> Result<()> {
        ensure!(
            self.messages.len() == sigs.len(),
            "expected {} exit signatures, received {}",
            self.messages.len(),
            sigs.len()
        );
        for (i, (msg, sig)) in self.messages.iter().zip(sigs).enumerate() {
            key.check(msg, profile.context(), sig)
                .with_context(|| format!("exit {i}"))?;
        }
        Ok(())
    }
}
pub(super) fn witness(
    b: &Branch,
    lender: &Signature,
    borrower: &Signature,
    x: &[Vec<u8>],
) -> Witness {
    let mut w = Witness::new();
    w.push(lender.all());
    w.push(borrower.all());
    for x in x.iter().rev() {
        w.push(x);
    }
    w.push(&b.script);
    w.push(&b.control);
    w
}
