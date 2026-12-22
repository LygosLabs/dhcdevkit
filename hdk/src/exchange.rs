//! Restartable borrower/lender setup for experimental regtest.
//!
//! Each participant [observes](Exchange::observe) an offer and independently
//! [approves](Exchange::approve) it. Post one canonical frame at a time. Save
//! the [transcript and local pins](Exchange::snapshot) **before** sending any
//! reply. After a restart, [restore](Exchange::restore) and resend the cached
//! [frame](Exchange::frame). Never recreate a lost one-use signing opportunity.
//!
//! The application owns authentication, review, signer exclusion, durable
//! storage and rollback protection. The exchange manages no private keys,
//! wallet, chain or transport. See EXCHANGE.md for storage and trust details.

use crate::{
    contract::{
        self, Accept, Archive, Offer, PartyKeys, Reserve, Sign, VerifiedContract,
        delivery::{BackupAck, Role},
        external,
    },
    oracle::Digest,
    p2mr::Target,
    signing::StatelessRequest,
    wire,
};
use anyhow::{Context, Result, bail, ensure};
use bitcoin::Psbt;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Expected v1 message, including the specific role for acknowledgments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    /// Original proposal, available even before approval.
    Offer,
    /// Lender's complete exit batch.
    Accept,
    /// Borrower's complete exit batch.
    Sign,
    /// Derived locally once both batches verify.
    Archive,
    /// One party's signed backup assertion.
    BackupAck(Role),
}

/// Progress derived from local approval and verified messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Stage {
    /// Inspect the proposal. No exit messages can be issued or recorded yet.
    Review,
    /// The approved offer needs a lender reply.
    AwaitingAccept,
    /// All lender signatures verified. The borrower can now sign.
    AwaitingSign,
    /// The archive is available. Each flag denotes a verified acknowledgment.
    AwaitingBackups {
        /// Borrower has acknowledged this archive.
        borrower: bool,
        /// Lender has acknowledged this archive.
        lender: bool,
    },
    /// Both acknowledgments verified. Compact offers still need local funding data.
    BackedUp,
}

/// Result of posting a frame or requesting a local reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Update {
    /// The new evidence verified. Persist it before delivery.
    Recorded,
    /// Already verified. A local signing callback was not invoked.
    Duplicate,
}

/// **Trusted local record**, kept separate from the portable transcript.
/// Authenticate and protect the latest record against rollback. Never accept
/// these values from the courier or recover them from the transcript itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pins {
    /// Locally selected participant.
    pub role: Role,
    /// Both local public keys, pinned before reviewing the proposal.
    pub party: PartyKeys,
    /// Independently approved ID, absent while reviewing.
    #[serde(deserialize_with = "Option::deserialize")]
    pub approved: Option<Digest>,
    /// SHA-256 of the entire last committed transcript.
    pub transcript_sha256: Digest,
}

const PREFIX: &[u8] = b"HDKX\x01";
const SLOTS: [Frame; 5] = [
    Frame::Offer,
    Frame::Accept,
    Frame::Sign,
    Frame::BackupAck(Role::Borrower),
    Frame::BackupAck(Role::Lender),
];

/// Bound reads to this many bytes before calling [Exchange::restore].
pub const MAX_TRANSCRIPT_SIZE: usize = PREFIX.len() + SLOTS.len() * (4 + wire::MAX_FRAME_SIZE);

// The verified archive owns the proposal and acceptance once both parties
// have signed. Keep a single copy of each verified message at rest.
enum Contract {
    Pending {
        offer: Box<Offer>,
        accept: Option<Accept>,
    },
    Signed(Box<VerifiedContract>),
}

/// One participant's view of one immutable proposal. No signing keys.
pub struct Exchange {
    target: Target,
    role: Role,
    party: PartyKeys,
    approved: Option<Digest>,
    contract: Contract,
    borrower_ack: Option<BackupAck>,
    lender_ack: Option<BackupAck>,
}

impl Exchange {
    /// Check one untrusted Offer frame, its terms, announcements and both
    /// locally supplied public keys. This does not approve the proposal.
    pub fn observe(role: Role, party: PartyKeys, frame: &[u8]) -> Result<Self> {
        let offer = wire::decode_offer(frame)?;
        let local = match role {
            Role::Borrower => offer.borrower,
            Role::Lender => offer.lender,
        };
        ensure!(local == party, "offer differs from local party keys");
        offer.validate()?;
        Ok(Self {
            target: Target::Shrincsnet,
            role,
            party,
            approved: None,
            contract: Contract::Pending {
                offer: Box::new(offer),
                accept: None,
            },
            borrower_ack: None,
            lender_ack: None,
        })
    }

    /// Apply a local deployment restriction before approval or when resuming a
    /// saved exchange. This setting travels neither in the transcript nor in
    /// its pins. Apply it on every restore before issuing replies or funding.
    pub fn for_target(mut self, target: Target) -> Result<Self> {
        match &mut self.contract {
            Contract::Pending { offer, .. } => target.check_profile(offer.terms.profile)?,
            Contract::Signed(ready) => ready.set_target(target)?,
        }
        self.target = target;
        Ok(self)
    }

    /// Role selected locally at observation.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Review this offer against independent terms, keys, coins and fee policy.
    pub fn offer(&self) -> &Offer {
        match &self.contract {
            Contract::Pending { offer, .. } => offer,
            Contract::Signed(ready) => ready.offer(),
        }
    }

    /// Current setup step. No chain state is implied.
    pub fn stage(&self) -> Stage {
        match &self.contract {
            Contract::Pending { .. } if self.approved.is_none() => Stage::Review,
            Contract::Pending { accept: None, .. } => Stage::AwaitingAccept,
            Contract::Pending { .. } => Stage::AwaitingSign,
            Contract::Signed(_) if self.borrower_ack.is_some() && self.lender_ack.is_some() => {
                Stage::BackedUp
            }
            Contract::Signed(_) => Stage::AwaitingBackups {
                borrower: self.borrower_ack.is_some(),
                lender: self.lender_ack.is_some(),
            },
        }
    }

    /// Pin the ID approved by this application. Never copy it from the courier.
    /// Repeating the same approval is harmless. Decline by dropping the exchange.
    pub fn approve(&mut self, approved: Digest) -> Result<()> {
        ensure!(self.offer().id()? == approved, "unapproved offer");
        self.approved = Some(approved);
        Ok(())
    }

    fn approved(&self) -> Result<Digest> {
        self.approved.context("local approval required")
    }

    fn accepted(&self) -> Option<&Accept> {
        match &self.contract {
            Contract::Pending { accept, .. } => accept.as_ref(),
            Contract::Signed(ready) => Some(&ready.archive().accept),
        }
    }

    pub(crate) fn ready(&self) -> Result<&VerifiedContract> {
        match &self.contract {
            Contract::Signed(ready) => Ok(ready),
            Contract::Pending { .. } => bail!("verified archive required"),
        }
    }

    fn ack(&self, role: Role) -> Option<&BackupAck> {
        match role {
            Role::Borrower => self.borrower_ack.as_ref(),
            Role::Lender => self.lender_ack.as_ref(),
        }
    }

    fn cached(&self, frame: Frame) -> Result<Option<Vec<u8>>> {
        match (frame, &self.contract) {
            (Frame::Offer, _) => wire::encode(self.offer()).map(Some),
            (Frame::Accept, _) => self.accepted().map(wire::encode).transpose(),
            (Frame::Sign, Contract::Signed(ready)) => wire::encode(&ready.archive().sign).map(Some),
            (Frame::Archive, Contract::Signed(ready)) => wire::encode(ready.archive()).map(Some),
            (Frame::Sign | Frame::Archive, Contract::Pending { .. }) => Ok(None),
            (Frame::BackupAck(role), _) => self.ack(role).map(wire::encode).transpose(),
        }
    }

    /// Return the exact v1 bytes for delivery, retry or archive storage. This
    /// only re-encodes verified canonical data and never invokes a signer.
    pub fn frame(&self, frame: Frame) -> Result<Vec<u8>> {
        self.cached(frame)?.context("frame not available yet")
    }

    /// Post a peer message or a completed external signer reply for either
    /// role. Exact duplicates are harmless at every later stage. The offer
    /// and derived archive can only be confirmed byte for byte. Rejection
    /// leaves all prior evidence intact.
    pub fn post(&mut self, frame: Frame, bytes: &[u8]) -> Result<Update> {
        if let Some(cached) = self.cached(frame)? {
            ensure!(bytes == cached, "conflicting {frame:?} frame");
            return Ok(Update::Duplicate);
        }
        let id = self.approved()?;
        match frame {
            Frame::Offer | Frame::Archive => bail!("verified archive required"),
            Frame::Accept => {
                let Contract::Pending { offer, accept } = &mut self.contract else {
                    bail!("acceptance already fixed")
                };
                let reply = wire::decode(bytes, id)?;
                let request = external::accept_request(offer, id)?;
                *accept = Some(external::complete_accept(request, reply)?);
            }
            Frame::Sign => {
                let accept = self.accepted().context("verified acceptance required")?;
                let sign = wire::decode(bytes, id)?;
                let archive = Archive {
                    offer: self.offer().clone(),
                    accept: accept.clone(),
                    sign,
                };
                let ready =
                    contract::verify_signed_contract(archive, id)?.for_target(self.target)?;
                // The three individual frames can fit while their archive cannot.
                wire::encode(ready.archive())?;
                self.contract = Contract::Signed(Box::new(ready));
            }
            Frame::BackupAck(role) => {
                let ready = self.ready()?;
                let ack: BackupAck = wire::decode(bytes, id)?;
                ensure!(ack.role == role, "wrong acknowledgment role");
                ack.verify(ready)?;
                match role {
                    Role::Borrower => self.borrower_ack = Some(ack),
                    Role::Lender => self.lender_ack = Some(ack),
                }
            }
        }
        Ok(Update::Recorded)
    }

    /// As lender, inspect and answer the approved request once. The callback
    /// may consume a fresh exit signer. On retry use [Self::frame].
    pub fn accept(
        &mut self,
        issue: impl FnOnce(external::Request<'_, Accept>) -> Result<Accept>,
    ) -> Result<Update> {
        ensure!(self.role == Role::Lender, "only the lender accepts");
        if self.accepted().is_some() {
            return Ok(Update::Duplicate);
        }
        let reply = issue(external::accept_request(self.offer(), self.approved()?)?)?;
        self.post(Frame::Accept, &wire::encode(&reply)?)
    }

    /// As borrower, answer only after checking the complete lender batch.
    /// Repeating the call after success never re-enters the callback.
    pub fn sign(
        &mut self,
        issue: impl FnOnce(external::Request<'_, Sign>) -> Result<Sign>,
    ) -> Result<Update> {
        ensure!(self.role == Role::Borrower, "only the borrower signs");
        if matches!(self.contract, Contract::Signed(_)) {
            return Ok(Update::Duplicate);
        }
        let request = external::sign_request(
            self.offer(),
            self.approved()?,
            self.accepted().context("verified acceptance required")?,
        )?;
        let reply = issue(request)?;
        self.post(Frame::Sign, &wire::encode(&reply)?)
    }

    /// After durable archive storage, pass the bytes actually read back.
    /// Only the local role's stateless joint signer can answer this request.
    pub fn acknowledge(
        &mut self,
        readback: &[u8],
        issue: impl FnOnce(StatelessRequest<'static, BackupAck>) -> Result<BackupAck>,
    ) -> Result<Update> {
        let request = BackupAck::request_after_readback(self.ready()?, self.role, readback)?;
        if self.ack(self.role).is_some() {
            return Ok(Update::Duplicate);
        }
        let reply = issue(request)?;
        self.post(Frame::BackupAck(self.role), &wire::encode(&reply)?)
    }

    /// Supply the locally checked first coin and fee for a compact offer.
    /// This data stays out of snapshots. Supply it again after restoring.
    pub fn resolve_funding(&mut self, source: Reserve, fee_sats: u64) -> Result<()> {
        let Contract::Signed(ready) = &mut self.contract else {
            bail!("verified archive required")
        };
        Ok(ready.resolve_funding(source, fee_sats)?)
    }

    /// Recheck both acknowledgments and build the unsigned wallet PSBT.
    /// The returned [VerifiedContract] supports the existing wallet and splice helpers.
    /// Check inputs against the chain and apply local wallet policy separately.
    pub fn funding(&self) -> Result<(&VerifiedContract, Psbt)> {
        let ready = self.ready()?;
        let borrower = self
            .borrower_ack
            .as_ref()
            .context("borrower backup required")?;
        let lender = self.lender_ack.as_ref().context("lender backup required")?;
        Ok((ready, ready.funding_after_backups(borrower, lender)?))
    }

    /// Export a deterministic, bounded transcript plus **separate local pins**.
    /// Persist the new transcript and trusted pins atomically before sending.
    /// The transcript includes only v1 messages, omitting the derived archive,
    /// approval decision, private keys, locally resolved coins and wallet PSBT.
    pub fn snapshot(&self) -> Result<(Vec<u8>, Pins)> {
        let mut bytes = PREFIX.to_vec();
        for slot in SLOTS {
            let frame = self.cached(slot)?.unwrap_or_default();
            bytes.extend((frame.len() as u32).to_be_bytes());
            bytes.extend(frame);
        }
        let pins = Pins {
            role: self.role,
            party: self.party,
            approved: self.approved,
            transcript_sha256: Sha256::digest(&bytes).into(),
        };
        Ok((bytes, pins))
    }

    /// Check the latest locally trusted pins and replay every frame through
    /// the live checks. Never take the pins from untrusted storage. Restoring
    /// an older transcript **and** older pins cannot be detected here.
    pub fn restore(bytes: &[u8], pins: Pins) -> Result<Self> {
        ensure!(bytes.len() <= MAX_TRANSCRIPT_SIZE, "oversize transcript");
        let mut rest = bytes
            .strip_prefix(PREFIX)
            .context("unsupported transcript")?;
        ensure!(
            Digest::from(Sha256::digest(bytes)) == pins.transcript_sha256,
            "transcript differs from local pin"
        );
        let offer = read_slot(&mut rest)?;
        let mut exchange = Self::observe(pins.role, pins.party, offer)?;
        if let Some(id) = pins.approved {
            exchange.approve(id)?;
        }
        for &slot in &SLOTS[1..] {
            let frame = read_slot(&mut rest)?;
            if !frame.is_empty() {
                exchange.post(slot, frame)?;
            }
        }
        ensure!(rest.is_empty(), "trailing transcript bytes");
        Ok(exchange)
    }
}

fn read_slot<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (len, rest) = bytes.split_first_chunk().context("truncated slot length")?;
    let len = u32::from_be_bytes(*len) as usize;
    ensure!(len <= wire::MAX_FRAME_SIZE, "oversize transcript slot");
    let (frame, rest) = rest
        .split_at_checked(len)
        .context("truncated transcript slot")?;
    *bytes = rest;
    Ok(frame)
}
