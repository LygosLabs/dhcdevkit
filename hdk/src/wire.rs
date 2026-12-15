//! HDK v1 frames for experimental regtest only. See WIRE.md for the byte format.
//!
//! Use [decode_offer] or [read_offer] for an unsolicited proposal. After local
//! review and approval, pass the approved ID to [decode] or [read] for every
//! message. Use [decode_archive_unverified] only for unanchored display or
//! inspection; it does not check local approval, verify signatures or anchor
//! recovery to chain state.
//!
//! Framing does not authenticate the sender, validate loan terms or verify any
//! signature. Use the [contract](crate::contract) workflow before relying on
//! decoded messages. Public functions return [`anyhow::Result`] and attach a
//! structured [`Error`] that callers can inspect via
//! [`anyhow::Error::downcast_ref`].

use crate::{
    contract::{Accept, Archive, Offer, Sign, delivery::BackupAck},
    oracle::Digest,
};
use anyhow::Result;
use serde::{Serialize, de::DeserializeOwned};
use std::{cmp::Ordering, fmt, io};

const PREFIX: &[u8; 5] = b"HDK\x01\x01"; // magic, version, experimental regtest
pub(crate) const HEADER: usize = 42;

/// Maximum size of one complete frame in bytes, including its 42-byte header.
pub const MAX_FRAME_SIZE: usize = 4 * 1024 * 1024;

/// Failure while encoding, decoding or reading an HDK v1 wire frame.
///
/// Public functions in this module return [`anyhow::Result`] for compatibility
/// with existing callers. Inspect structured wire failures without string
/// matching via [`anyhow::Error::downcast_ref::<Error>`](anyhow::Error::downcast_ref).
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The frame header does not start with the supported `HDK` v1 regtest prefix.
    UnsupportedHeader {
        /// Magic bytes observed at offsets `0..3`.
        magic: [u8; 3],
        /// Protocol version byte observed at offset `3`.
        version: u8,
        /// Network byte observed at offset `4`.
        network: u8,
    },
    /// The header kind byte does not match the requested [`Message`] type.
    UnexpectedKind {
        /// Kind byte expected for the requested message type.
        expected: u8,
        /// Kind byte observed in the frame header.
        found: u8,
    },
    /// The frame or declared payload exceeds [`MAX_FRAME_SIZE`].
    LimitExceeded {
        /// Total frame size in bytes, including the 42-byte header.
        size: u64,
        /// Maximum allowed total frame size in bytes ([`MAX_FRAME_SIZE`]).
        limit: u64,
    },
    /// The frame or stream ended before a complete header or declared payload arrived.
    Truncated,
    /// Unexpected bytes followed the declared end of a single frame.
    TrailingData {
        /// Number of extra bytes after the frame.
        extra: usize,
    },
    /// The underlying stream returned a non-EOF I/O error.
    Io(io::Error),
    /// Header, locally approved, payload or nested archive offer IDs disagree.
    OfferIdMismatch {
        /// Expected 32-byte offer ID.
        expected: Digest,
        /// Conflicting 32-byte offer ID found in the frame or message.
        found: Digest,
    },
    /// The payload is not valid UTF-8 JSON matching the requested message schema.
    MalformedBody(serde_json::Error),
    /// The payload deserializes as the requested type but is not in canonical
    /// HDK v1 byte form (for example, extra whitespace, reordered keys,
    /// noncanonical escapes, duplicate map keys or ignored nested fields).
    NoncanonicalBody,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedHeader { .. } => f.write_str("invalid HDK magic, version or network"),
            Self::UnexpectedKind { .. } => f.write_str("wrong HDK message kind"),
            Self::LimitExceeded { .. } => f.write_str("oversize HDK frame"),
            Self::Truncated => f.write_str("truncated HDK frame"),
            Self::TrailingData { .. } => f.write_str("trailing bytes after HDK frame"),
            Self::Io(_) => f.write_str("HDK stream I/O error"),
            Self::OfferIdMismatch { .. } => f.write_str("HDK offer ID mismatch"),
            Self::MalformedBody(_) => f.write_str("malformed HDK payload"),
            Self::NoncanonicalBody => f.write_str("noncanonical HDK payload"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::MalformedBody(err) => Some(err),
            _ => None,
        }
    }
}

mod private {
    /// Prevent external implementations from assigning arbitrary wire kinds.
    pub trait Sealed {}
}

/// One of the HDK v1 message types. Only this crate can implement it.
pub trait Message: private::Sealed + Serialize + DeserializeOwned {
    /// Single-byte kind in the frame header.
    const KIND: u8;

    /// Derive the offer ID or read the reference, rejecting inconsistent archives.
    fn offer_id(&self) -> Result<Digest>;
}

impl private::Sealed for Offer {}
impl Message for Offer {
    const KIND: u8 = 1;
    fn offer_id(&self) -> Result<Digest> {
        self.id()
    }
}

impl private::Sealed for Accept {}
impl Message for Accept {
    const KIND: u8 = 2;
    fn offer_id(&self) -> Result<Digest> {
        Ok(self.offer_id)
    }
}

impl private::Sealed for Sign {}
impl Message for Sign {
    const KIND: u8 = 3;
    fn offer_id(&self) -> Result<Digest> {
        Ok(self.offer_id)
    }
}

impl private::Sealed for Archive {}
impl Message for Archive {
    const KIND: u8 = 4;
    fn offer_id(&self) -> Result<Digest> {
        let id = self.offer.id()?;
        if self.accept.offer_id != id {
            return Err(Error::OfferIdMismatch {
                expected: id,
                found: self.accept.offer_id,
            }
            .into());
        }
        if self.sign.offer_id != id {
            return Err(Error::OfferIdMismatch {
                expected: id,
                found: self.sign.offer_id,
            }
            .into());
        }
        Ok(id)
    }
}

impl private::Sealed for BackupAck {}
impl Message for BackupAck {
    const KIND: u8 = 5;
    fn offer_id(&self) -> Result<Digest> {
        Ok(self.offer_id)
    }
}

/// Encode a single canonical v1 frame, checking its size and ID consistency.
pub fn encode<T: Message>(message: &T) -> Result<Vec<u8>> {
    let mut frame = Vec::from(*PREFIX);
    frame.push(T::KIND);
    frame.extend([0; 4]);
    frame.extend(message.offer_id()?);
    serde_json::to_writer(&mut frame, message).map_err(Error::MalformedBody)?;
    if frame.len() > MAX_FRAME_SIZE {
        return Err(Error::LimitExceeded {
            size: frame.len() as u64,
            limit: MAX_FRAME_SIZE as u64,
        }
        .into());
    }
    let size = (frame.len() - HEADER) as u32;
    frame[6..10].copy_from_slice(&size.to_be_bytes());
    Ok(frame)
}

/// Read exactly one typed frame from a stream, leaving subsequent frames for
/// the next call. Check the declared length before allocating a payload.
/// The caller supplies a previously reviewed ID and any read deadline.
pub fn read<T: Message>(stream: &mut impl io::Read, approved: Digest) -> Result<T> {
    read_frame(stream, Some(approved))
}

/// Read one unsolicited offer frame from a stream, checking the header and
/// payload limit before allocating and leaving subsequent frames for the next
/// call.
///
/// This checks canonical framing and the offer's self-declared header ID only.
/// It does not authenticate the sender, validate loan terms or verify oracle
/// signatures. Supply any read deadline on `stream`, independently review and
/// validate the proposal, and locally approve [Offer::id] before using that ID
/// in [decode] or [read].
pub fn read_offer(stream: &mut impl io::Read) -> Result<Offer> {
    read_frame(stream, None)
}

/// Decode an initial unsolicited offer from a single frame and check its
/// self-declared ID, rejecting any trailing bytes.
///
/// This does not authenticate the sender, validate loan terms or verify oracle
/// signatures. Independently review and validate the proposal and locally
/// approve [Offer::id] before using that ID in [decode] or [read].
pub fn decode_offer(frame: &[u8]) -> Result<Offer> {
    parse(frame, None)
}

/// Decode a single canonical archive frame without checking a locally approved
/// offer ID, for unanchored display or inspection only.
///
/// This checks canonical framing, rejects trailing bytes, and requires the
/// header ID and nested offer, accept and sign IDs to agree. It does **not**
/// check local approval, validate loan terms, verify oracle or SHRINCS exit
/// signatures, or anchor the archive to a chain coin. A party can craft a
/// self-consistent archive for an unapproved or invalid contract.
///
/// Never authorize funding, rely on terms, or settle from an archive decoded
/// here. Use [decode] with a locally approved ID and
/// [verify_signed_contract](crate::contract::verify_signed_contract), or anchor recovery to an
/// independently confirmed coin with
/// [VerifiedContract::restore](crate::contract::VerifiedContract::restore).
pub fn decode_archive_unverified(frame: &[u8]) -> Result<Archive> {
    parse(frame, None)
}

/// Decode exactly one canonical frame of the requested type for a locally
/// approved offer ID. Reject any trailing bytes, including another frame.
pub fn decode<T: Message>(frame: &[u8], approved: Digest) -> Result<T> {
    parse(frame, Some(approved))
}

// Only used with an independent chain anchor in VerifiedContract::restore.
pub(crate) fn backup(bytes: &[u8]) -> Result<Archive> {
    if bytes.starts_with(b"HDK") {
        decode_archive_unverified(bytes)
    } else {
        Ok(serde_json::from_slice(bytes)?)
    }
}

fn read_frame<T: Message>(stream: &mut impl io::Read, approved: Option<Digest>) -> Result<T> {
    let mut header = [0u8; HEADER];
    read_exact(stream, &mut header)?;
    let (length, id) = check_header::<T>(&header, approved)?;
    let mut bytes = vec![0; length];
    read_exact(stream, &mut bytes)?;
    parse_payload(&bytes, id)
}

fn read_exact(stream: &mut impl io::Read, buf: &mut [u8]) -> Result<()> {
    stream.read_exact(buf).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            Error::Truncated.into()
        } else {
            Error::Io(err).into()
        }
    })
}

fn parse<T: Message>(frame: &[u8], approved: Option<Digest>) -> Result<T> {
    if frame.len() > MAX_FRAME_SIZE {
        return Err(Error::LimitExceeded {
            size: frame.len() as u64,
            limit: MAX_FRAME_SIZE as u64,
        }
        .into());
    }
    let Some((header, payload)) = frame.split_first_chunk::<HEADER>() else {
        return Err(Error::Truncated.into());
    };
    let (length, id) = check_header::<T>(header, approved)?;
    match payload.len().cmp(&length) {
        Ordering::Less => return Err(Error::Truncated.into()),
        Ordering::Greater => {
            return Err(Error::TrailingData {
                extra: payload.len() - length,
            }
            .into());
        }
        Ordering::Equal => {}
    }
    parse_payload(payload, id)
}

// Only directs dispatch to a typed decoder. Never rely on a hint for acceptance.
pub(crate) fn kind_hint(frame: &[u8]) -> Result<u8> {
    frame
        .get(PREFIX.len())
        .copied()
        .ok_or_else(|| Error::Truncated.into())
}

fn check_header<T: Message>(
    header: &[u8; HEADER],
    approved: Option<Digest>,
) -> Result<(usize, Digest)> {
    if &header[..5] != PREFIX {
        return Err(Error::UnsupportedHeader {
            magic: [header[0], header[1], header[2]],
            version: header[3],
            network: header[4],
        }
        .into());
    }
    if header[5] != T::KIND {
        return Err(Error::UnexpectedKind {
            expected: T::KIND,
            found: header[5],
        }
        .into());
    }
    let raw_size = u32::from_be_bytes([header[6], header[7], header[8], header[9]]);
    let size = raw_size as usize;
    if size > MAX_FRAME_SIZE - HEADER {
        return Err(Error::LimitExceeded {
            size: u64::from(raw_size) + HEADER as u64,
            limit: MAX_FRAME_SIZE as u64,
        }
        .into());
    }
    let mut id = [0u8; 32];
    id.copy_from_slice(&header[10..HEADER]);
    if let Some(expected) = approved
        && id != expected
    {
        return Err(Error::OfferIdMismatch {
            expected,
            found: id,
        }
        .into());
    }
    Ok((size, id))
}

fn parse_payload<T: Message>(payload: &[u8], id: Digest) -> Result<T> {
    let message: T = serde_json::from_slice(payload).map_err(Error::MalformedBody)?;
    // Typed reserialization also catches duplicate map keys, unknown nested
    // fields ignored by dependencies and alternate representations of bytes.
    if serde_json::to_vec(&message).map_err(Error::MalformedBody)? != payload {
        return Err(Error::NoncanonicalBody.into());
    }
    let body_id = message.offer_id()?;
    if body_id != id {
        return Err(Error::OfferIdMismatch {
            expected: id,
            found: body_id,
        }
        .into());
    }
    Ok(message)
}
