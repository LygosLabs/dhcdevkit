//! Hand a recipient just one pre-signed named exit. The other payouts,
//! funding inputs and announcements remain with the two participants.
//!
//! The parties derive the same file from a verified [VerifiedContract]. Before losing
//! that archive, authenticate its [Claim::sha256] to the recipient over an
//! independent channel. Keep complete archives on both sides. The digest
//! binds the mapping of a label to an event, which a script alone cannot
//! prove. Each recipient should approve their exact outputs independently.
//!
//! The recipient still sees the collateral outpoint, event ID, exit keys,
//! selected oracle commitments, both signatures and every output of this
//! exit. Revealing an opening on chain is linkable to that oracle receipt.

use super::{
    VerifiedContract, bind_script,
    events::{self, Receipt},
    spend, validate_payouts, witness,
};
use crate::{
    oracle::Digest,
    p2mr::{self, Branch, Profile},
    signing::{Key, Signature},
    wire::MAX_FRAME_SIZE,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Amount, OutPoint, Transaction, TxOut, Witness, absolute,
    consensus::{deserialize, serialize},
    taproot::LeafVersion,
};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;

const MAGIC: &[u8; 6] = b"HDKC\x01\x01";
const FIXED: usize = 10;

/// A verified payment for a single named outcome. No signing capability.
/// Obtain one from [VerifiedContract::claim] or [Claim::open].
pub struct Claim {
    id: Digest,
    event: Digest,
    profile: Profile,
    label: String,
    threshold: usize,
    commitments: Vec<Digest>,
    keys: [Key; 2],
    signatures: [Signature; 2],
    branch: Branch,
    body: Transaction,
    fee: u64,
}

impl VerifiedContract {
    /// Extract one named exit for delivery before a decision. Numeric
    /// prefixes and timeouts need the ordinary archive or recovery bundle.
    pub fn claim(&self, label: &str) -> Result<Claim> {
        let offer = self.offer();
        let commitments = offer.named_commitments(label)?;
        let i = offer
            .terms
            .outcomes
            .keys()
            .position(|s| s == label)
            .context("unknown outcome")?;
        SignedMenu {
            id: self.id(),
            terms: &offer.terms,
            plan: &self.plan,
            keys: [offer.borrower.exits, offer.lender.exits],
            batches: [&self.archive.sign.borrower, &self.archive.accept.lender],
        }
        .claim(i, label, offer.threshold(), commitments)
    }
}

pub(super) struct SignedMenu<'a> {
    pub id: Digest,
    pub terms: &'a super::Terms,
    pub plan: &'a super::Plan,
    pub keys: [Key; 2],
    pub batches: [&'a [Signature]; 2],
}

impl SignedMenu<'_> {
    pub(super) fn claim(
        &self,
        i: usize,
        label: &str,
        threshold: usize,
        commitments: Vec<Digest>,
    ) -> Result<Claim> {
        let branch = &self.plan.branches[i];
        let claim = Claim {
            id: self.id,
            event: self.terms.event_id,
            profile: self.terms.profile,
            label: label.to_owned(),
            threshold,
            commitments,
            keys: self.keys,
            signatures: self.batches.map(|batch| batch[i].clone()),
            branch: Branch {
                script: branch.script.clone(),
                control: branch.control.clone(),
            },
            body: self.plan.exits[i].clone(),
            fee: self.terms.exit_fee_sats,
        };
        ensure!(
            claim.encode().len() <= MAX_FRAME_SIZE,
            "claim exceeds HDK limit"
        );
        Ok(claim)
    }
}

impl Claim {
    /// Script profile authenticated by this claim's collateral proof.
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// Experimental regtest HDKC v1. The transport uses a CompactSize
    /// vector of byte strings. It is not a transaction for broadcast.
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = Witness::new();
        fields.push(self.id);
        fields.push(self.event);
        fields.push(self.label.as_bytes());
        fields.push([self.profile.version(), self.threshold as u8]);
        for key in self.keys {
            fields.push(key.0);
        }
        for sig in &self.signatures {
            fields.push(&sig.0);
        }
        fields.push(&self.branch.control);
        fields.push(serialize(&self.body));
        for hash in &self.commitments {
            fields.push(hash);
        }
        [MAGIC.as_slice(), serialize(&fields).as_slice()].concat()
    }

    /// SHA-256 over the exact bytes. Pin this during independent approval.
    pub fn sha256(&self) -> Digest {
        Sha256::digest(self.encode()).into()
    }

    /// Verify a file before an event using an independently approved
    /// **claim digest** and the actual funding coin. Verifies the Merkle
    /// path, exact transaction, keys and both exit signatures.
    ///
    /// An offer ID alone cannot authenticate the label or event. This does
    /// not check other exits, oracle announcements, confirmation or the
    /// unspent status of the supplied coin.
    pub fn open(bytes: &[u8], approved: Digest, outpoint: OutPoint, coin: &TxOut) -> Result<Self> {
        ensure!(bytes.len() <= MAX_FRAME_SIZE, "claim exceeds HDK limit");
        ensure!(
            Digest::from(Sha256::digest(bytes)) == approved,
            "claim digest mismatch"
        );
        let payload = bytes
            .strip_prefix(MAGIC)
            .context("unsupported claim format")?;
        // The supported range always uses a one-byte CompactSize.
        let count = usize::from(*payload.first().context("truncated claim")?);
        ensure!(
            (FIXED + 1..=FIXED + 16).contains(&count),
            "invalid claim field count"
        );
        let f: Witness = deserialize(payload)?;
        ensure!(f.len() == count && f[3].len() == 2, "invalid claim header");
        let id = f[0].try_into()?;
        let event = f[1].try_into()?;
        let label = std::str::from_utf8(&f[2])?.to_owned();
        ensure!(!label.is_empty(), "empty label");
        let profile = [Profile::Typed, Profile::HashCover]
            .into_iter()
            .find(|p| p.version() == f[3][0])
            .context("unsupported profile")?;
        let threshold = usize::from(f[3][1]);
        let keys = [Key(f[4].try_into()?), Key(f[5].try_into()?)];
        ensure!(keys[0] != keys[1], "duplicate exit key");
        let signatures = [Signature(f[6].to_vec()), Signature(f[7].to_vec())];
        let commitments = f
            .iter()
            .skip(FIXED)
            .map(Digest::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        ensure!(
            (1..=commitments.len()).contains(&threshold),
            "invalid threshold"
        );
        let mut hashes = BTreeSet::from([Digest::from(Sha256::digest([]))]);
        ensure!(
            commitments.iter().all(|h| hashes.insert(*h)),
            "duplicate or empty opening commitment"
        );
        let body: Transaction = deserialize(&f[9])?;
        ensure!(
            body.lock_time == absolute::LockTime::ZERO || body.lock_time.is_block_time(),
            "invalid claim outcome locktime"
        );
        let mut condition = super::context::time_guard(body.lock_time);
        condition.extend(events::condition_script(
            threshold,
            commitments.len(),
            commitments.iter().map(|&h| [h]),
        ));
        condition.extend(profile.pair(&keys[0].0, &keys[1].0));
        let script = bind_script(id, condition);
        let control = f[8].to_vec();
        ensure!(
            control.first() == Some(&(profile.version() | 1)) && control.len() >= 33,
            "invalid control block"
        );
        let root = p2mr::proof_root(
            &script,
            LeafVersion::from_consensus(profile.version())?,
            &control[1..],
        )?;
        ensure!(
            p2mr::program(root) == coin.script_pubkey,
            "claim does not belong to this coin"
        );
        ensure!(
            outpoint.vout == 0
                && !outpoint.is_null()
                && body == spend(outpoint, body.output.clone(), body.lock_time),
            "wrong claim transaction"
        );
        ensure!(coin.value <= Amount::MAX_MONEY, "invalid collateral");
        let fee = body
            .output
            .iter()
            .try_fold(coin.value.to_sat(), |v, o| v.checked_sub(o.value.to_sat()))
            .context("overspent collateral")?;
        validate_payouts(&body.output, coin.value.to_sat(), fee)?;
        let message = p2mr::message(
            &body,
            std::slice::from_ref(coin),
            0,
            &script,
            profile.version(),
            profile.key_version(),
        )?;
        for (key, sig) in keys.iter().zip(&signatures) {
            key.check(&message, profile.context(), sig)?;
        }
        let claim = Self {
            id,
            event,
            profile,
            label,
            threshold,
            commitments,
            keys,
            signatures,
            branch: Branch { script, control },
            body,
            fee,
        };
        ensure!(claim.encode() == bytes, "noncanonical claim");
        Ok(claim)
    }

    /// ID of the signed offer.
    pub fn offer_id(&self) -> Digest {
        self.id
    }
    /// Identifier to monitor for a decision.
    pub fn event_id(&self) -> Digest {
        self.event
    }
    /// Sole outcome this file can redeem.
    pub fn label(&self) -> &str {
        &self.label
    }
    /// Required count of matching oracle openings.
    pub fn threshold(&self) -> usize {
        self.threshold
    }
    /// One SHA-256 commitment per oracle in the original agreement's order.
    /// The file omits the signing identities and other outcomes.
    pub fn commitments(&self) -> &[Digest] {
        &self.commitments
    }
    /// Check an individual opening before the other oracles respond. Count each
    /// zero-based index once. Only [Self::settle] checks the complete quorum.
    pub fn verify_opening(&self, index: usize, opening: &Digest) -> Result<()> {
        events::verify_named_opening(&self.commitments, index, opening)
    }
    /// Exact unsigned transaction. Review all output amounts and scripts.
    pub fn transaction(&self) -> &Transaction {
        &self.body
    }
    /// Precommitted miner fee in satoshis.
    pub fn fee_sats(&self) -> u64 {
        self.fee
    }

    /// Check the openings and produce the canonical signed transaction.
    pub fn settle(&self, receipt: &Receipt) -> Result<Transaction> {
        let single;
        let (label, votes) = match receipt {
            Receipt::Event { label, opening } => {
                single = [(0, *opening)];
                (label, &single[..])
            }
            Receipt::Quorum { label, votes } => (label, votes.as_slice()),
            _ => anyhow::bail!("expected a named oracle decision"),
        };
        ensure!(label == &self.label, "different claim outcome");
        let openings = events::named_openings(&self.commitments, self.threshold, votes)?;
        let mut tx = self.body.clone();
        tx.input[0].witness = witness(
            &self.branch,
            &self.signatures[1],
            &self.signatures[0],
            &openings,
        );
        Ok(tx)
    }
}
