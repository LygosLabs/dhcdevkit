//! Experimental Hashstone paired settlement. Use a fresh [Secret] per party and
//! funding output. Either party can withhold its preimage and use [Claim::settle]
//! instead. Once disclosed, a preimage cannot be revoked, even across a reorg.
//!
//! This standalone layout has one classical branch with **both** hashlocks and
//! one HashCover branch per named outcome. It has no ungated joint key, refund
//! or v1 archive. Save and independently pin every signed claim before funding.
//! The caller verifies the DLC announcement, adaptor signatures and wallet coins.

use super::{
    Plan, Terms, bind_script,
    claim::{Claim, SignedMenu},
    delivery::Role,
    events::{Receipt, condition_script, validate_announcements},
    funding::Funding,
};
use crate::{
    oracle::{Announcement, Digest, commitment},
    p2mr::{self, Branch, Profile, Target},
    signing::{ExitSigner, Key, Signature},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    ScriptBuf, Transaction, XOnlyPublicKey, absolute,
    opcodes::all::{OP_CHECKSIG, OP_CHECKSIGVERIFY},
    secp256k1::{Message, Secp256k1, schnorr},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

const PROFILE: Profile = Profile::HashCover;

/// Local wallet state. No serialization, cloning or debugging. Losing this
/// value disables local participation on the classical path only. This test
/// implementation does not harden memory, prevent backups or detect rollback.
pub struct Secret(Digest);

impl Secret {
    /// Create separately on each device, including after every rollover.
    pub fn fresh() -> Result<Self> {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Exchange only this SHA-256 hash at setup.
    pub fn commitment(&self) -> Digest {
        commitment(&self.0)
    }

    /// Pin this wallet's role and approved agreement before funding. Copying
    /// a public commitment to a different offer cannot authorize disclosure.
    pub fn bind(self, plan: &PairedPlan, role: Role) -> Result<WalletGate> {
        let party = match role {
            Role::Borrower => plan.offer.borrower,
            Role::Lender => plan.offer.lender,
        };
        ensure!(party.gate == self.commitment(), "wrong wallet commitment");
        Ok(WalletGate {
            secret: self,
            approved: plan.id,
        })
    }
}

/// One wallet's private state for exactly one paired agreement. Retire
/// this gate by dropping it. The signed DHC claims remain usable.
pub struct WalletGate {
    secret: Secret,
    approved: Digest,
}

impl WalletGate {
    /// Irreversible disclosure. Check local policy immediately before this
    /// call. Treat any preimage sent to a peer as public, even before broadcast.
    pub fn disclose(self, request: &ReleaseRequest<'_>) -> Result<Digest> {
        ensure!(
            request.pair.id == self.approved,
            "unrelated release request"
        );
        Ok(self.secret.0)
    }
}

/// Independent public material supplied by one party.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Party {
    /// Classical x-only Schnorr key for the DLC adaptor signer.
    pub secp: XOnlyPublicKey,
    /// Dedicated SHRINCS exit batch key.
    pub exits: Key,
    /// Fresh [Secret::commitment], independent of the oracle openings.
    pub gate: Digest,
}

/// Public agreement for a single named-event oracle. Review both parties'
/// keys and commitments, the entire payout menu and the funding plan locally.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairedOffer {
    /// HashCover terms with immediate exits and no reserve or timeout.
    pub terms: Terms,
    /// All input coins, ordered change outputs and exact funding fee.
    pub funding: Funding,
    /// Signed DHC announcement for the approved event.
    pub announcement: Announcement,
    /// Digest of the separately authenticated classical oracle announcement.
    pub dlc_announcement_sha256: Digest,
    /// Borrower public keys and hashlock.
    pub borrower: Party,
    /// Lender public keys and hashlock.
    pub lender: Party,
}

impl PairedOffer {
    /// Compute a separate identifier, outside the HDK v1 offer domain.
    pub fn id(&self) -> Result<Digest> {
        Ok(Sha256::new()
            .chain_update(b"hdk/regtest/tripwire/v1\0")
            .chain_update(serde_json::to_vec(self)?)
            .finalize()
            .into())
    }

    /// Rebuild the exact tree from a locally approved agreement. The first
    /// leaf is the only classical path. Every other leaf requires two SHRINCS
    /// signatures and the appropriate oracle opening.
    pub fn prepare(self, approved: Digest) -> Result<PairedPlan> {
        ensure!(approved == self.id()?, "unapproved paired offer");
        let t = &self.terms;
        Target::Hashstone.check_profile(t.profile)?;
        t.validate()?;
        self.funding.validate(t, None)?;
        ensure!(t.timeout.is_none(), "paired timeouts are unsupported");
        let (a, b) = (self.borrower, self.lender);
        ensure!(a.secp != b.secp, "distinct classical keys required");
        let labels: Vec<_> = t.outcomes.keys().cloned().collect();
        validate_announcements(
            &t.event_id,
            &labels,
            [a.exits, b.exits],
            [(t.oracle, &self.announcement)],
        )?;
        let gates = [a.gate, b.gate];
        ensure!(a.gate != b.gate, "distinct tripwire commitments required");
        for gate in gates {
            ensure!(
                gate != Digest::from(Sha256::digest([]))
                    && gate != commitment(&[0; 32])
                    && !self.announcement.commitments.values().any(|h| *h == gate),
                "invalid or shared tripwire commitment"
            );
        }
        let mut classical = condition_script(1, 1, [gates]);
        classical.extend(
            ScriptBuf::builder()
                .push_x_only_key(&a.secp)
                .push_opcode(OP_CHECKSIGVERIFY)
                .push_x_only_key(&b.secp)
                .push_opcode(OP_CHECKSIG)
                .into_script()
                .into_bytes(),
        );
        let mut scripts = vec![ScriptBuf::from_bytes(classical)];
        let pair = PROFILE.pair(&a.exits.0, &b.exits.0);
        for &hash in self.announcement.commitments.values() {
            let mut script = condition_script(1, 1, [[hash]]);
            script.extend(&pair);
            scripts.push(bind_script(approved, script));
        }
        let (spk, mut branches) = p2mr::tree(PROFILE, scripts)?;
        let classical = branches.remove(0);
        let plan = Plan::from_tree(
            t,
            Some(&self.funding),
            absolute::LockTime::ZERO,
            None,
            spk,
            branches,
        )?;
        Ok(PairedPlan {
            offer: self,
            id: approved,
            classical,
            plan,
        })
    }
}

/// Unsigned funding and exits. Use [Self::verify] before funding.
pub struct PairedPlan {
    offer: PairedOffer,
    id: Digest,
    classical: Branch,
    plan: Plan,
}

impl PairedPlan {
    fn commitments(&self) -> [Digest; 2] {
        [self.offer.borrower.gate, self.offer.lender.gate]
    }

    /// Review this transaction and every fallback before wallet signing.
    pub fn funding(&self) -> &Transaction {
        &self.plan.funding
    }

    /// The explicit SIGHASH_ALL digest for the external DLC adaptor signers.
    /// The output and transaction body are identical to the named fallback.
    pub fn dlc_sighash(&self, label: &str) -> Result<Digest> {
        let i = self
            .offer
            .terms
            .outcomes
            .keys()
            .position(|s| s == label)
            .context("unknown outcome")?;
        p2mr::message(
            &self.plan.exits[i],
            &self.plan.funding.output[..1],
            0,
            &self.classical.script,
            PROFILE.version(),
            0,
        )
    }

    /// Consume one party's signer for the exact fallback batch in label order.
    pub fn sign_fallbacks(&self, signer: ExitSigner) -> Result<Vec<Signature>> {
        ensure!(
            [self.offer.borrower.exits, self.offer.lender.exits].contains(&signer.public_key()),
            "unrelated exit key"
        );
        signer.sign(PROFILE, &self.plan.messages)
    }

    /// Verify both complete batches before exporting any claim. Each party
    /// must also check and back up the external DLC adaptor signatures.
    pub fn verify(self, borrower: &[Signature], lender: &[Signature]) -> Result<VerifiedPair> {
        let keys = [self.offer.borrower.exits, self.offer.lender.exits];
        let batches = [borrower, lender];
        for (key, batch) in keys.into_iter().zip(batches) {
            self.plan.check(batch, key, PROFILE)?;
        }
        let menu = SignedMenu {
            id: self.id,
            terms: &self.offer.terms,
            plan: &self.plan,
            keys,
            batches,
        };
        let mut claims = BTreeMap::new();
        for (i, (label, &hash)) in self.offer.announcement.commitments.iter().enumerate() {
            claims.insert(label.clone(), menu.claim(i, label, 1, vec![hash])?);
        }
        Ok(VerifiedPair { pair: self, claims })
    }
}

/// Both fallback batches verified. Chain state, wallet input signatures and
/// the external DLC adaptor negotiation are outside this check.
pub struct VerifiedPair {
    pair: PairedPlan,
    claims: BTreeMap<String, Claim>,
}

impl VerifiedPair {
    /// Unsigned funding transaction for wallet review and signing.
    pub fn funding(&self) -> &Transaction {
        self.pair.funding()
    }

    /// Export each portable HDKC fallback and its independent digest before
    /// funding. No wallet secret or subsequent party signature is needed.
    pub fn claim(&self, label: &str) -> Result<&Claim> {
        self.claims.get(label).context("unknown outcome")
    }

    /// Verify the DHC receipt and both completed DLC signatures against the
    /// same preapproved payout before asking either wallet to disclose.
    pub fn request_release(
        &self,
        receipt: &Receipt,
        signatures: [schnorr::Signature; 2],
    ) -> Result<ReleaseRequest<'_>> {
        let Receipt::Event { label, opening } = receipt else {
            anyhow::bail!("expected one named event")
        };
        let claim = self.claim(label)?;
        claim.verify_opening(0, opening)?;
        let message = Message::from_digest(self.pair.dlc_sighash(label)?);
        let secp = Secp256k1::verification_only();
        for (p, sig) in [self.pair.offer.borrower, self.pair.offer.lender]
            .iter()
            .zip(&signatures)
        {
            secp.verify_schnorr(sig, &message, &p.secp)?;
        }
        Ok(ReleaseRequest {
            pair: &self.pair,
            claim,
            signatures,
        })
    }
}

/// A checked payout. This request contains no wallet secrets.
pub struct ReleaseRequest<'a> {
    pair: &'a PairedPlan,
    claim: &'a Claim,
    signatures: [schnorr::Signature; 2],
}

impl ReleaseRequest<'_> {
    /// Inspect the label, event, approved identifier and transaction locally.
    pub fn claim(&self) -> &Claim {
        self.claim
    }

    /// Assemble the classical witness in reverse stack order. Both disclosures
    /// are mandatory, in borrower then lender order. Never log the witness.
    pub fn complete(self, borrower: Digest, lender: Digest) -> Result<Transaction> {
        ensure!(
            [commitment(&borrower), commitment(&lender)] == self.pair.commitments(),
            "wrong tripwire secrets"
        );
        let mut tx = self.claim.transaction().clone();
        let w = &mut tx.input[0].witness;
        for sig in self.signatures.iter().rev() {
            w.push(
                bitcoin::taproot::Signature {
                    signature: *sig,
                    sighash_type: bitcoin::TapSighashType::All,
                }
                .to_vec(),
            );
        }
        w.push(lender);
        w.push(borrower);
        w.push(&self.pair.classical.script);
        w.push(&self.pair.classical.control);
        Ok(tx)
    }
}
