//! Wallet-independent offline recovery bundles and bounded fragment transport.
//!
//! A [`RecoveryBundle`] packages the four pieces an offline desktop or mobile
//! consumer needs after losing local state—without any signing keys:
//!
//! 1. The network marker ([`Network`], experimental SHRINCSnet regtest only).
//! 2. The pinned 32-byte offer ID ([`Offer::id`](crate::contract::Offer::id)).
//! 3. The exact raw canonical HDK v1 archive frame ([`wire`] kind 4).
//! 4. The exact Bitcoin consensus-encoded funding [`Transaction`].
//!
//! # Security model
//!
//! Decoding a [`RecoveryBundle`] ([`RecoveryBundle::decode`],
//! [`RecoveryBundle::read`], [`RecoveryBundle::load`]) checks framing, bounds,
//! canonical encoding, and the embedded SHA-256 integrity trailer only. It does
//! **not** verify oracle announcements, SHRINCS exit signatures, local approval,
//! or chain anchors. A decoded bundle cannot settle directly.
//!
//! To recover and settle a contract, open the bundle with an independently
//! supplied [`OpenAnchor`] ([`RecoveryBundle::open`],
//! [`RecoveryBundle::open_bytes`], [`RecoveryBundle::open_file`], or
//! [`Reassembler::finish_and_open`]). Opening verifies the bundle through
//! [`VerifiedContract::restore_pinned`] against the caller's independent offer ID and
//! independent chain coin `(OutPoint, TxOut)`, verifies that the embedded
//! funding transaction matches the restored contract, and returns a
//! [`RecoveredContract`] that settles named, quorum, numeric, and timeout exits
//! via [`Receipt`].
//!
//! # Integrity checksums and pins
//!
//! Every encoded bundle and every [`Fragment`] ends with a 32-byte SHA-256
//! integrity trailer covering its preceding bytes, and [`OpenAnchor::with_sha256`]
//! optionally pins the SHA-256 of the complete encoded bundle bytes (matching
//! `sha256sum`).
//!
//! Neither checksum proves who created the bundle, whether the contract terms
//! were approved, or whether the funding coin is confirmed or currently unspent
//! on chain. An attacker who modifies a bundle can recompute its embedded
//! trailer, and an external SHA-256 pin proves only byte identity with a
//! previously hashed bundle. Independently authenticate the offer ID and verify
//! the funding coin's confirmation and unspent status with a trusted chain
//! source.
//!
//! # Fragmented delivery
//!
//! [`RecoveryBundle::fragment`] splits a deterministic encoded bundle into
//! bounded, self-describing, reorderable [`Fragment`] frames suitable for
//! piecemeal backup transfer (such as QR sequences, NFC, or chunked files).
//! [`Reassembler`] accepts fragments in any order, handles identical duplicate
//! deliveries idempotently, rejects conflicting payloads for the same index,
//! rejects mixed fragments from different backups or chunk geometries, and
//! enforces explicit count and byte limits before assembling the bundle.
//!
//! Public functions return [`anyhow::Result`] for compatibility with existing
//! HDK modules. Inspect structured failures via [`anyhow::Error::downcast_ref`]
//! for [`Error`], [`wire::Error`], and [`crate::contract::CoinMismatch`].

use crate::{
    contract::{self, Archive, VerifiedContract, events::Receipt},
    oracle::Digest,
    wire,
};
use anyhow::Result;
use bitcoin::{
    OutPoint, Transaction, TxOut,
    consensus::encode::{deserialize as consensus_deserialize, serialize as consensus_serialize},
};
use sha2::{Digest as _, Sha256};
use std::{
    cmp::Ordering,
    fmt,
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
};

const BUNDLE_MAGIC: [u8; 4] = *b"HDKR";
const FRAGMENT_MAGIC: [u8; 4] = *b"HDKF";
const MIN_FUNDING_TX_SIZE: usize = 10;

/// Binary format version for [`RecoveryBundle`].
pub const BUNDLE_VERSION: u8 = 1;

/// Binary format version for [`Fragment`].
pub const FRAGMENT_VERSION: u8 = 1;

/// Fixed byte length of a v1 [`RecoveryBundle`] header.
pub const BUNDLE_HEADER_LEN: usize = 46;

/// Byte length of the trailing SHA-256 integrity checksum on a [`RecoveryBundle`].
pub const BUNDLE_TRAILER_LEN: usize = 32;

/// Maximum consensus-encoded funding transaction size accepted in a v1 bundle (1 MiB).
pub const MAX_FUNDING_TX_SIZE: usize = 1024 * 1024;

/// Minimum structurally valid byte length of an encoded v1 [`RecoveryBundle`].
pub const MIN_BUNDLE_SIZE: usize =
    BUNDLE_HEADER_LEN + wire::HEADER + MIN_FUNDING_TX_SIZE + BUNDLE_TRAILER_LEN;

/// Maximum byte length of an encoded v1 [`RecoveryBundle`].
pub const MAX_BUNDLE_SIZE: usize =
    BUNDLE_HEADER_LEN + wire::MAX_FRAME_SIZE + MAX_FUNDING_TX_SIZE + BUNDLE_TRAILER_LEN;

/// Fixed byte length of a v1 [`Fragment`] header.
pub const FRAGMENT_HEADER_LEN: usize = 82;

/// Byte length of the trailing SHA-256 integrity checksum on a [`Fragment`].
pub const FRAGMENT_TRAILER_LEN: usize = 32;

/// Minimum nominal payload chunk size allowed when fragmenting a bundle.
pub const MIN_FRAGMENT_PAYLOAD: usize = 64;

/// Maximum payload chunk size allowed in a single v1 [`Fragment`].
pub const MAX_FRAGMENT_PAYLOAD: usize = u16::MAX as usize;

/// Maximum number of fragments allowed for one [`RecoveryBundle`].
pub const MAX_FRAGMENT_COUNT: u16 = 4096;

/// Maximum encoded byte length of one v1 [`Fragment`] frame.
pub const MAX_FRAGMENT_FRAME_SIZE: usize =
    FRAGMENT_HEADER_LEN + MAX_FRAGMENT_PAYLOAD + FRAGMENT_TRAILER_LEN;

/// Network marker carried in v1 recovery bundles and fragments.
///
/// Matches the HDK v1 wire network byte (`0x01` for experimental SHRINCSnet
/// regtest). Mainnet is intentionally unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Network {
    /// Experimental SHRINCSnet regtest (`0x01`). Test coins only.
    ExperimentalRegtest,
}

impl Network {
    /// Return the single-byte wire marker for this network.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::ExperimentalRegtest => 1,
        }
    }

    /// Decode a single-byte network marker.
    pub fn from_u8(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Self::ExperimentalRegtest),
            other => Err(Error::UnsupportedNetwork { network: other }.into()),
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExperimentalRegtest => f.write_str("experimental-regtest"),
        }
    }
}

/// Structured failure while building, decoding, reassembling, or opening a
/// recovery bundle.
///
/// Inspect errors returned from this module without matching display strings
/// via [`anyhow::Error::downcast_ref::<Error>`](anyhow::Error::downcast_ref).
/// Underlying wire framing errors propagate as [`wire::Error`] and chain coin
/// mismatches propagate as [`crate::contract::CoinMismatch`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The input did not begin with the expected 4-byte magic and supported version.
    UnsupportedHeader {
        /// Four-byte magic observed at offsets `0..4`.
        magic: [u8; 4],
        /// Format version byte observed at offset `4`.
        version: u8,
    },
    /// The single-byte network marker is not supported by this build.
    UnsupportedNetwork {
        /// Unknown network byte observed in the header.
        network: u8,
    },
    /// The bundle or fragment network marker disagrees with the caller's expected network.
    NetworkMismatch {
        /// Network required by the caller.
        expected: Network,
        /// Network found in the bundle or fragment.
        found: Network,
    },
    /// A bundle, funding transaction, fragment frame, or fragment count exceeded an explicit bound.
    LimitExceeded {
        /// Observed size or count.
        size: u64,
        /// Maximum allowed size or count.
        limit: u64,
    },
    /// Input ended before the declared header, payload, or trailer checksum completed.
    Truncated,
    /// Unexpected extra bytes followed the declared end of a bundle or fragment.
    TrailingData {
        /// Number of extra trailing bytes.
        extra: usize,
    },
    /// An underlying stream or filesystem I/O failure.
    Io(io::Error),
    /// An embedded SHA-256 integrity trailer or caller-supplied SHA-256 pin did not match.
    ChecksumMismatch {
        /// Expected 32-byte SHA-256 digest.
        expected: Digest,
        /// Actual 32-byte SHA-256 digest observed.
        found: Digest,
    },
    /// The pinned, fragment, archive, or caller-approved offer IDs disagree.
    OfferIdMismatch {
        /// Expected 32-byte offer ID.
        expected: Digest,
        /// Conflicting 32-byte offer ID observed.
        found: Digest,
    },
    /// The funding transaction is malformed, noncanonical, or disagrees with the verified contract.
    InvalidFundingTx,
    /// A fragment header declared impossible or out-of-range chunk geometry.
    InvalidFragmentHeader,
    /// A fragment does not belong to the backup currently being reassembled.
    MixedBackup,
    /// A duplicate fragment index carried different payload bytes than previously recorded.
    ConflictingFragment {
        /// Zero-based index of the conflicting fragment.
        index: u16,
    },
    /// Reassembly was finalized before all fragments arrived.
    IncompleteFragments {
        /// Number of distinct valid fragments collected so far.
        received: u16,
        /// Total fragments required, or `0` if no fragments have been accepted yet.
        expected: u16,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedHeader { .. } => {
                f.write_str("unsupported recovery bundle or fragment header")
            }
            Self::UnsupportedNetwork { network } => {
                write!(f, "unsupported recovery network marker 0x{network:02x}")
            }
            Self::NetworkMismatch { expected, found } => {
                write!(
                    f,
                    "recovery network mismatch: expected {expected}, found {found}"
                )
            }
            Self::LimitExceeded { size, limit } => {
                write!(f, "recovery limit exceeded: {size} > {limit}")
            }
            Self::Truncated => f.write_str("truncated recovery bundle or fragment"),
            Self::TrailingData { extra } => {
                write!(f, "trailing bytes after recovery frame ({extra} extra)")
            }
            Self::Io(_) => f.write_str("recovery I/O error"),
            Self::ChecksumMismatch { .. } => f.write_str("recovery SHA-256 checksum mismatch"),
            Self::OfferIdMismatch { .. } => f.write_str("recovery offer ID mismatch"),
            Self::InvalidFundingTx => {
                f.write_str("funding transaction is invalid, noncanonical, or mismatches contract")
            }
            Self::InvalidFragmentHeader => f.write_str("invalid recovery fragment header"),
            Self::MixedBackup => f.write_str("mixed fragments from different recovery backups"),
            Self::ConflictingFragment { index } => {
                write!(f, "conflicting payload for recovery fragment {index}")
            }
            Self::IncompleteFragments { received, expected } => {
                write!(
                    f,
                    "incomplete recovery fragments: received {received} of {expected}"
                )
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

/// Independent external inputs required to open and verify a [`RecoveryBundle`].
///
/// The offer ID must come from the consumer's independent approval record, and
/// `outpoint` and `coin` must come from an independently trusted chain source
/// (never copied blindly out of the untrusted backup being opened).
///
/// An optional `expected_sha256` pins the exact SHA-256 of the complete encoded
/// bundle bytes. That pin checks byte identity only; it never proves who
/// created the bundle or whether the funding coin is confirmed or unspent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenAnchor {
    /// Expected network marker.
    pub network: Network,
    /// Independently approved 32-byte offer ID.
    pub approved_offer_id: Digest,
    /// Independently verified collateral outpoint (`funding_txid:0`).
    pub outpoint: OutPoint,
    /// Independently verified collateral value and locking script at `outpoint`.
    pub coin: TxOut,
    /// Optional SHA-256 pin of the complete encoded [`RecoveryBundle`] bytes.
    pub expected_sha256: Option<Digest>,
}

impl OpenAnchor {
    /// Build an open anchor from an independently approved offer ID and chain coin.
    pub fn new(
        network: Network,
        approved_offer_id: Digest,
        outpoint: OutPoint,
        coin: TxOut,
    ) -> Self {
        Self {
            network,
            approved_offer_id,
            outpoint,
            coin,
            expected_sha256: None,
        }
    }

    /// Build an open anchor from an independently obtained funding transaction
    /// (for example, fetched from the consumer's own Bitcoin node).
    ///
    /// Extracts outpoint `txid:0` and output `0`. Confirming block inclusion
    /// and current unspent status remains the caller's responsibility.
    pub fn from_funding_tx(
        network: Network,
        approved_offer_id: Digest,
        funding_tx: &Transaction,
    ) -> Result<Self> {
        if funding_tx.input.is_empty() {
            return Err(Error::InvalidFundingTx.into());
        }
        let Some(coin) = funding_tx.output.first() else {
            return Err(Error::InvalidFundingTx.into());
        };
        Ok(Self::new(
            network,
            approved_offer_id,
            OutPoint::new(funding_tx.compute_txid(), 0),
            coin.clone(),
        ))
    }

    /// Attach an optional SHA-256 pin over the complete encoded bundle bytes.
    ///
    /// Matching this digest confirms byte identity with a previously hashed
    /// bundle; it does not prove origin or current on-chain UTXO status.
    pub fn with_sha256(mut self, expected_sha256: Digest) -> Self {
        self.expected_sha256 = Some(expected_sha256);
        self
    }
}

/// Versioned, wallet-independent recovery bundle for a single HDK contract.
///
/// Stores the network marker, pinned offer ID, raw canonical HDK v1 archive
/// frame, and exact Bitcoin funding transaction in a deterministic bounded
/// binary format.
///
/// A `RecoveryBundle` cannot settle directly. Pass an independent
/// [`OpenAnchor`] to [`Self::open`] (or [`Self::open_bytes`] /
/// [`Self::open_file`]) to verify the archive and coin via
/// [`VerifiedContract::restore_pinned`] and obtain a [`RecoveredContract`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryBundle {
    network: Network,
    pinned_id: Digest,
    archive_frame: Vec<u8>,
    funding_tx: Transaction,
}

impl RecoveryBundle {
    /// Construct a recovery bundle from a verified [`VerifiedContract`] contract and its
    /// exact funding transaction.
    ///
    /// `funding_tx` may be either the finalized witnessed funding transaction
    /// or the unsigned transaction from [`VerifiedContract::funding`]; all non-witness
    /// fields must match [`VerifiedContract::funding`] identically.
    pub fn from_ready(
        ready: &VerifiedContract,
        funding_tx: Transaction,
        network: Network,
    ) -> Result<Self> {
        if !funding_tx_matches_ready(&funding_tx, ready) {
            return Err(Error::InvalidFundingTx.into());
        }
        let _ = serialize_funding_tx(&funding_tx)?;
        let archive_frame = wire::encode(ready.archive())?;
        Ok(Self {
            network,
            pinned_id: ready.id(),
            archive_frame,
            funding_tx,
        })
    }

    /// Construct a recovery bundle from a raw canonical HDK v1 archive frame,
    /// an independently approved offer ID, and the exact funding transaction.
    ///
    /// Verifies the archive and signatures via [`VerifiedContract::restore_pinned`] and
    /// requires `funding_tx` non-witness fields to match the restored contract.
    pub fn from_archive_frame(
        archive_frame: Vec<u8>,
        approved_offer_id: Digest,
        funding_tx: Transaction,
        network: Network,
    ) -> Result<Self> {
        let Some(coin) = funding_tx.output.first() else {
            return Err(Error::InvalidFundingTx.into());
        };
        let _ = serialize_funding_tx(&funding_tx)?;
        let outpoint = OutPoint::new(funding_tx.compute_txid(), 0);
        let ready =
            VerifiedContract::restore_pinned(&archive_frame, approved_offer_id, outpoint, coin)?;
        if !funding_tx_matches_ready(&funding_tx, &ready) {
            return Err(Error::InvalidFundingTx.into());
        }
        Ok(Self {
            network,
            pinned_id: approved_offer_id,
            archive_frame,
            funding_tx,
        })
    }

    /// Network marker stored in this bundle.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Pinned 32-byte offer ID stored in this bundle's header.
    pub fn pinned_id(&self) -> Digest {
        self.pinned_id
    }

    /// Raw canonical HDK v1 wire kind-4 (`Archive`) frame, including its 42-byte header.
    pub fn archive_frame(&self) -> &[u8] {
        &self.archive_frame
    }

    /// SHA-256 of the raw canonical archive frame (comparable to [`BackupAck::archive_sha256`](crate::contract::delivery::BackupAck::archive_sha256)).
    pub fn archive_sha256(&self) -> Digest {
        Sha256::digest(&self.archive_frame).into()
    }

    /// Exact funding transaction stored in this bundle (including any witness data).
    pub fn funding_tx(&self) -> &Transaction {
        &self.funding_tx
    }

    /// Collateral outpoint derived from the stored funding transaction (`txid:0`).
    pub fn funding_outpoint(&self) -> OutPoint {
        OutPoint::new(self.funding_tx.compute_txid(), 0)
    }

    /// Collateral output (`output[0]`) from the stored funding transaction.
    pub fn collateral(&self) -> &TxOut {
        &self.funding_tx.output[0]
    }

    /// Encode this bundle into its deterministic, bounded v1 binary transport
    /// format, including its 32-byte SHA-256 integrity trailer.
    pub fn encode(&self) -> Result<Vec<u8>> {
        Ok(self.encode_with_sha256()?.0)
    }

    fn encode_with_sha256(&self) -> Result<(Vec<u8>, Digest)> {
        if self.archive_frame.len() < wire::HEADER
            || self.archive_frame.len() > wire::MAX_FRAME_SIZE
        {
            return Err(Error::LimitExceeded {
                size: self.archive_frame.len() as u64,
                limit: wire::MAX_FRAME_SIZE as u64,
            }
            .into());
        }
        let funding_bytes = serialize_funding_tx(&self.funding_tx)?;
        let total_len =
            BUNDLE_HEADER_LEN + self.archive_frame.len() + funding_bytes.len() + BUNDLE_TRAILER_LEN;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&BUNDLE_MAGIC);
        out.push(BUNDLE_VERSION);
        out.push(self.network.as_u8());
        out.extend_from_slice(&self.pinned_id);
        out.extend_from_slice(&(self.archive_frame.len() as u32).to_be_bytes());
        out.extend_from_slice(&(funding_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.archive_frame);
        out.extend_from_slice(&funding_bytes);
        let mut hasher = Sha256::new();
        hasher.update(&out);
        let checksum: Digest = hasher.clone().finalize().into();
        out.extend_from_slice(&checksum);
        hasher.update(checksum);
        let bundle_sha256: Digest = hasher.finalize().into();
        Ok((out, bundle_sha256))
    }

    /// Write the exact canonical v1 binary bundle to a stream.
    pub fn write(&self, writer: &mut impl Write) -> Result<()> {
        let bytes = self.encode()?;
        writer.write_all(&bytes).map_err(Error::Io)?;
        Ok(())
    }

    /// Compute the SHA-256 digest of the complete encoded bundle bytes.
    ///
    /// This matches `sha256sum` on a saved bundle file and is the value
    /// accepted by [`OpenAnchor::with_sha256`]. It checks byte identity only
    /// and never proves bundle origin or current on-chain coin status.
    pub fn sha256(&self) -> Result<Digest> {
        Ok(self.encode_with_sha256()?.1)
    }

    /// Atomically write the canonical v1 bundle to `path` via a synced
    /// temporary file, atomic rename, and synced parent directory.
    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = self.encode()?;
        atomic_write(path, &bytes)
    }

    /// Split this encoded bundle into bounded, reorderable v1 [`Fragment`]
    /// frames, each carrying at most `max_chunk_bytes` of bundle payload.
    ///
    /// `max_chunk_bytes` must lie in [`MIN_FRAGMENT_PAYLOAD`]..=[`MAX_FRAGMENT_PAYLOAD`],
    /// and the resulting fragment count must not exceed [`MAX_FRAGMENT_COUNT`].
    pub fn fragment(&self, max_chunk_bytes: usize) -> Result<Vec<Fragment>> {
        if max_chunk_bytes < MIN_FRAGMENT_PAYLOAD {
            return Err(Error::InvalidFragmentHeader.into());
        }
        if max_chunk_bytes > MAX_FRAGMENT_PAYLOAD {
            return Err(Error::LimitExceeded {
                size: max_chunk_bytes as u64,
                limit: MAX_FRAGMENT_PAYLOAD as u64,
            }
            .into());
        }
        let (encoded, bundle_sha256) = self.encode_with_sha256()?;
        let total_bytes = u32::try_from(encoded.len()).map_err(|_| Error::LimitExceeded {
            size: encoded.len() as u64,
            limit: MAX_BUNDLE_SIZE as u64,
        })?;
        let count_usize = encoded.len().div_ceil(max_chunk_bytes);
        if count_usize == 0 || count_usize > usize::from(MAX_FRAGMENT_COUNT) {
            return Err(Error::LimitExceeded {
                size: count_usize as u64,
                limit: u64::from(MAX_FRAGMENT_COUNT),
            }
            .into());
        }
        let fragment_count = count_usize as u16;
        let chunk_size = max_chunk_bytes as u16;
        let mut fragments = Vec::with_capacity(count_usize);
        for (idx, chunk) in encoded.chunks(max_chunk_bytes).enumerate() {
            fragments.push(Fragment {
                network: self.network,
                pinned_id: self.pinned_id,
                bundle_sha256,
                total_bytes,
                index: idx as u16,
                count: fragment_count,
                chunk_size,
                payload: chunk.to_vec(),
            });
        }
        Ok(fragments)
    }

    /// Decode a single canonical v1 bundle from `bytes` without an external
    /// anchor, for inspection or metadata display only.
    ///
    /// This checks header version, network marker, explicit size bounds,
    /// trailing bytes, the embedded SHA-256 integrity trailer, canonical HDK v1
    /// archive framing against the header's pinned ID, and canonical Bitcoin
    /// funding transaction encoding. It does **not** check local approval,
    /// verify oracle or SHRINCS signatures, or anchor to chain state.
    ///
    /// Call [`Self::open`] with an independent [`OpenAnchor`] before relying on
    /// terms or settling.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Ok(decode_bundle_bytes(bytes, None, None)?.0)
    }

    /// Read exactly one v1 recovery bundle from a stream, checking the header
    /// and declared lengths before allocating payload buffers and leaving any
    /// subsequent stream bytes unread.
    ///
    /// Like [`Self::decode`], this is unanchored; call [`Self::open`] with an
    /// independent [`OpenAnchor`] before relying on or settling the contract.
    pub fn read(stream: &mut impl Read) -> Result<Self> {
        let mut header = [0u8; BUNDLE_HEADER_LEN];
        read_exact(stream, &mut header)?;
        let parsed = parse_bundle_header(&header)?;
        let payload_len = parsed.archive_len + parsed.funding_len;
        let mut rest = vec![0u8; payload_len + BUNDLE_TRAILER_LEN];
        read_exact(stream, &mut rest)?;
        let found_trailer: Digest = Sha256::new()
            .chain_update(header)
            .chain_update(&rest[..payload_len])
            .finalize()
            .into();
        check_trailer(&rest[payload_len..], found_trailer)?;
        Ok(finish_bundle_decode(
            parsed,
            &rest[..parsed.archive_len],
            &rest[parsed.archive_len..payload_len],
        )?
        .0)
    }

    /// Load and decode a v1 recovery bundle from `path` with bounded reads.
    ///
    /// Like [`Self::decode`], this is unanchored; call [`Self::open`] with an
    /// independent [`OpenAnchor`] before settling.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = read_bounded_file(path, MAX_BUNDLE_SIZE)?;
        Self::decode(&bytes)
    }

    /// Verify this bundle against an independent [`OpenAnchor`] via
    /// [`VerifiedContract::restore_pinned`] and return a [`RecoveredContract`] ready for
    /// offline settlement.
    pub fn open(&self, anchor: &OpenAnchor) -> Result<RecoveredContract> {
        if let Some(expected) = anchor.expected_sha256 {
            check_checksum(expected, self.sha256()?)?;
        }
        check_bundle_anchor(self, anchor)?;
        let ready = VerifiedContract::restore_pinned(
            &self.archive_frame,
            anchor.approved_offer_id,
            anchor.outpoint,
            &anchor.coin,
        )?;
        if !funding_tx_matches_ready(&self.funding_tx, &ready) {
            return Err(Error::InvalidFundingTx.into());
        }
        Ok(RecoveredContract {
            bundle: self.clone(),
            ready,
        })
    }

    /// Decode and verify an encoded v1 bundle in one step against an
    /// independent [`OpenAnchor`].
    ///
    /// When `anchor.expected_sha256` is set, the SHA-256 pin is verified
    /// against `bytes` before decoding the archive or funding transaction.
    pub fn open_bytes(bytes: &[u8], anchor: &OpenAnchor) -> Result<RecoveredContract> {
        let (bundle, archive) = decode_bundle_bytes(bytes, anchor.expected_sha256, None)?;
        open_decoded_bundle(bundle, archive, anchor)
    }

    /// Load a bounded v1 bundle file from `path` and verify it against an
    /// independent [`OpenAnchor`].
    pub fn open_file(path: &Path, anchor: &OpenAnchor) -> Result<RecoveredContract> {
        let bytes = read_bounded_file(path, MAX_BUNDLE_SIZE)?;
        Self::open_bytes(&bytes, anchor)
    }
}

/// A [`RecoveryBundle`] verified against an independent [`OpenAnchor`] via
/// [`VerifiedContract::restore_pinned`].
///
/// Holds no signing keys. Use [`Self::settle`] with an existing [`Receipt`] to
/// assemble verified named, quorum, numeric, or timeout exit transactions
/// completely offline.
pub struct RecoveredContract {
    bundle: RecoveryBundle,
    ready: VerifiedContract,
}

impl RecoveredContract {
    /// Verified network marker.
    pub fn network(&self) -> Network {
        self.bundle.network
    }

    /// Verified 32-byte offer ID.
    pub fn offer_id(&self) -> Digest {
        self.ready.id()
    }

    /// Underlying verified [`RecoveryBundle`].
    pub fn bundle(&self) -> &RecoveryBundle {
        &self.bundle
    }

    /// Underlying restored [`VerifiedContract`] contract for inspection, spend
    /// classification, vote collection, or fee-bumping.
    pub fn ready(&self) -> &VerifiedContract {
        &self.ready
    }

    /// Exact funding transaction preserved in the bundle.
    pub fn funding_tx(&self) -> &Transaction {
        &self.bundle.funding_tx
    }

    /// Verified collateral outpoint (`funding_txid:0`).
    pub fn outpoint(&self) -> OutPoint {
        self.ready.outpoint()
    }

    /// Verified collateral output at [`Self::outpoint`].
    pub fn collateral(&self) -> &TxOut {
        self.ready.collateral()
    }

    /// Verify `receipt` (named [`Receipt::Event`], [`Receipt::Quorum`],
    /// [`Receipt::Numeric`], or [`Receipt::Timeout`]) and assemble the exact
    /// signed exit transaction using the existing [`Receipt::settle`] path.
    ///
    /// A timeout transaction still requires chain height maturity at broadcast
    /// time, and on-chain UTXO liveness must be checked against a trusted node.
    pub fn settle(&self, receipt: &Receipt) -> Result<Transaction> {
        Ok(receipt.settle(&self.ready)?)
    }
}

/// One self-describing, reorderable binary fragment of an encoded
/// [`RecoveryBundle`].
///
/// Every fragment carries the bundle's network marker, pinned offer ID,
/// complete-bundle SHA-256, total byte length, chunk geometry, payload slice,
/// and a 32-byte SHA-256 integrity trailer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment {
    network: Network,
    pinned_id: Digest,
    bundle_sha256: Digest,
    total_bytes: u32,
    index: u16,
    count: u16,
    chunk_size: u16,
    payload: Vec<u8>,
}

impl Fragment {
    /// Network marker carried by this fragment.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Pinned offer ID of the fragmented bundle.
    pub fn pinned_id(&self) -> Digest {
        self.pinned_id
    }

    /// Declared SHA-256 of the complete encoded bundle bytes.
    ///
    /// Checked against the reassembled bytes on [`Reassembler::finish`]. By
    /// itself this detects corruption and mixed backups only; it does not prove
    /// origin or current coin status.
    pub fn bundle_sha256(&self) -> Digest {
        self.bundle_sha256
    }

    /// Declared total byte length of the complete encoded bundle.
    pub fn total_bytes(&self) -> u32 {
        self.total_bytes
    }

    /// Zero-based index of this fragment (`0..self.count()`).
    pub fn index(&self) -> u16 {
        self.index
    }

    /// Total number of fragments required to reassemble the bundle.
    pub fn count(&self) -> u16 {
        self.count
    }

    /// Nominal payload size of every non-final fragment.
    pub fn chunk_size(&self) -> u16 {
        self.chunk_size
    }

    /// Raw slice of the encoded bundle carried by this fragment.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Encode this fragment into its deterministic v1 binary frame, including
    /// its 32-byte SHA-256 integrity trailer.
    pub fn encode(&self) -> Vec<u8> {
        let body_len = FRAGMENT_HEADER_LEN + self.payload.len();
        let mut out = Vec::with_capacity(body_len + FRAGMENT_TRAILER_LEN);
        out.extend_from_slice(&FRAGMENT_MAGIC);
        out.push(FRAGMENT_VERSION);
        out.push(self.network.as_u8());
        out.extend_from_slice(&self.pinned_id);
        out.extend_from_slice(&self.bundle_sha256);
        out.extend_from_slice(&self.total_bytes.to_be_bytes());
        out.extend_from_slice(&self.index.to_be_bytes());
        out.extend_from_slice(&self.count.to_be_bytes());
        out.extend_from_slice(&self.chunk_size.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        let checksum: Digest = Sha256::digest(&out).into();
        out.extend_from_slice(&checksum);
        out
    }

    /// Write the encoded binary fragment frame to a stream.
    pub fn write(&self, writer: &mut impl Write) -> Result<()> {
        let bytes = self.encode();
        writer.write_all(&bytes).map_err(Error::Io)?;
        Ok(())
    }

    /// Decode and validate a single v1 fragment frame, rejecting truncation,
    /// trailing bytes, invalid geometry, or a mismatched integrity trailer.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_FRAGMENT_FRAME_SIZE {
            return Err(Error::LimitExceeded {
                size: bytes.len() as u64,
                limit: MAX_FRAGMENT_FRAME_SIZE as u64,
            }
            .into());
        }
        let Some((header, rest)) = bytes.split_first_chunk::<FRAGMENT_HEADER_LEN>() else {
            return Err(Error::Truncated.into());
        };
        let parsed = parse_fragment_header(header)?;
        let expected_rest = parsed.payload_len + FRAGMENT_TRAILER_LEN;
        match rest.len().cmp(&expected_rest) {
            Ordering::Less => return Err(Error::Truncated.into()),
            Ordering::Greater => {
                return Err(Error::TrailingData {
                    extra: rest.len() - expected_rest,
                }
                .into());
            }
            Ordering::Equal => {}
        }
        let body_end = FRAGMENT_HEADER_LEN + parsed.payload_len;
        let found_trailer: Digest = Sha256::digest(&bytes[..body_end]).into();
        check_trailer(&bytes[body_end..], found_trailer)?;
        Ok(Self::from_header(
            parsed,
            bytes[FRAGMENT_HEADER_LEN..body_end].to_vec(),
        ))
    }

    /// Read exactly one v1 fragment frame from a stream, validating header
    /// bounds before allocating the payload buffer and leaving subsequent
    /// stream bytes unread.
    pub fn read(stream: &mut impl Read) -> Result<Self> {
        let mut header = [0u8; FRAGMENT_HEADER_LEN];
        read_exact(stream, &mut header)?;
        let parsed = parse_fragment_header(&header)?;
        let mut rest = vec![0u8; parsed.payload_len + FRAGMENT_TRAILER_LEN];
        read_exact(stream, &mut rest)?;
        let found_trailer: Digest = Sha256::new()
            .chain_update(header)
            .chain_update(&rest[..parsed.payload_len])
            .finalize()
            .into();
        check_trailer(&rest[parsed.payload_len..], found_trailer)?;
        rest.truncate(parsed.payload_len);
        Ok(Self::from_header(parsed, rest))
    }

    fn from_header(parsed: FragmentHeader, payload: Vec<u8>) -> Self {
        Self {
            network: parsed.network,
            pinned_id: parsed.pinned_id,
            bundle_sha256: parsed.bundle_sha256,
            total_bytes: parsed.total_bytes,
            index: parsed.index,
            count: parsed.count,
            chunk_size: parsed.chunk_size,
            payload,
        }
    }
}

/// Progress reported after feeding one valid [`Fragment`] into a [`Reassembler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentProgress {
    /// Zero-based index of the processed fragment.
    pub index: u16,
    /// `true` if this fragment was newly stored, or `false` if it was an
    /// identical idempotent duplicate of an already stored fragment.
    pub accepted: bool,
    /// Total number of distinct valid fragments stored so far.
    pub received: u16,
    /// Total number of fragments required for this backup.
    pub total: u16,
}

impl FragmentProgress {
    /// Returns `true` when every fragment required for reassembly has arrived.
    pub fn is_complete(self) -> bool {
        self.received == self.total
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionMeta {
    network: Network,
    pinned_id: Digest,
    bundle_sha256: Digest,
    total_bytes: u32,
    count: u16,
    chunk_size: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExpectedPins {
    network: Network,
    approved_offer_id: Digest,
    expected_sha256: Option<Digest>,
}

/// Order-independent, bounded reassembler for piecemeal [`Fragment`] backups.
///
/// Accepts fragments in any order, ignores identical duplicates idempotently,
/// rejects conflicting payloads for an already received index, and rejects
/// fragments from any other backup or chunk geometry with [`Error::MixedBackup`].
#[derive(Debug, Clone)]
pub struct Reassembler {
    max_fragments: u16,
    max_bundle_bytes: usize,
    pins: Option<ExpectedPins>,
    session: Option<SessionMeta>,
    slots: Vec<Option<Vec<u8>>>,
    received: u16,
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl Reassembler {
    /// Create a new reassembler with default crate bounds
    /// ([`MAX_FRAGMENT_COUNT`] and [`MAX_BUNDLE_SIZE`]).
    pub fn new() -> Self {
        Self {
            max_fragments: MAX_FRAGMENT_COUNT,
            max_bundle_bytes: MAX_BUNDLE_SIZE,
            pins: None,
            session: None,
            slots: Vec::new(),
            received: 0,
        }
    }

    /// Create a reassembler with caller-chosen upper bounds on fragment count
    /// and total bundle size (must not exceed [`MAX_FRAGMENT_COUNT`] and
    /// [`MAX_BUNDLE_SIZE`]).
    pub fn with_bounds(max_fragments: u16, max_bundle_bytes: usize) -> Result<Self> {
        if max_fragments == 0 {
            return Err(Error::InvalidFragmentHeader.into());
        }
        if max_fragments > MAX_FRAGMENT_COUNT {
            return Err(Error::LimitExceeded {
                size: u64::from(max_fragments),
                limit: u64::from(MAX_FRAGMENT_COUNT),
            }
            .into());
        }
        if max_bundle_bytes < MIN_BUNDLE_SIZE {
            return Err(Error::InvalidFragmentHeader.into());
        }
        if max_bundle_bytes > MAX_BUNDLE_SIZE {
            return Err(Error::LimitExceeded {
                size: max_bundle_bytes as u64,
                limit: MAX_BUNDLE_SIZE as u64,
            }
            .into());
        }
        Ok(Self {
            max_fragments,
            max_bundle_bytes,
            pins: None,
            session: None,
            slots: Vec::new(),
            received: 0,
        })
    }

    /// Create a reassembler pre-pinned to `anchor`'s expected network,
    /// independently approved offer ID, and optional bundle SHA-256 pin so
    /// mismatched backups are rejected on the very first fragment.
    pub fn for_anchor(anchor: &OpenAnchor) -> Self {
        let mut reassembler = Self::new();
        reassembler.pins = Some(ExpectedPins {
            network: anchor.network,
            approved_offer_id: anchor.approved_offer_id,
            expected_sha256: anchor.expected_sha256,
        });
        reassembler
    }

    /// Create a pre-pinned reassembler with custom fragment count and bundle
    /// byte ceilings.
    pub fn with_anchor_and_bounds(
        anchor: &OpenAnchor,
        max_fragments: u16,
        max_bundle_bytes: usize,
    ) -> Result<Self> {
        let mut reassembler = Self::with_bounds(max_fragments, max_bundle_bytes)?;
        reassembler.pins = Some(ExpectedPins {
            network: anchor.network,
            approved_offer_id: anchor.approved_offer_id,
            expected_sha256: anchor.expected_sha256,
        });
        Ok(reassembler)
    }

    /// Decode one raw binary fragment frame and feed it into this reassembler.
    pub fn push(&mut self, frame: &[u8]) -> Result<FragmentProgress> {
        let fragment = Fragment::decode(frame)?;
        self.push_fragment(fragment)
    }

    /// Feed a decoded [`Fragment`] into this reassembler.
    ///
    /// Identical retries for an already received index succeed idempotently
    /// with `accepted == false`. Conflicting bytes for the same index fail with
    /// [`Error::ConflictingFragment`]. Fragments from any different backup fail
    /// with [`Error::MixedBackup`]. State is never mutated on error.
    pub fn push_fragment(&mut self, fragment: Fragment) -> Result<FragmentProgress> {
        if fragment.count > self.max_fragments {
            return Err(Error::LimitExceeded {
                size: u64::from(fragment.count),
                limit: u64::from(self.max_fragments),
            }
            .into());
        }
        if (fragment.total_bytes as usize) > self.max_bundle_bytes {
            return Err(Error::LimitExceeded {
                size: u64::from(fragment.total_bytes),
                limit: self.max_bundle_bytes as u64,
            }
            .into());
        }
        if let Some(pins) = self.pins {
            if fragment.network != pins.network {
                return Err(Error::NetworkMismatch {
                    expected: pins.network,
                    found: fragment.network,
                }
                .into());
            }
            if fragment.pinned_id != pins.approved_offer_id {
                return Err(Error::OfferIdMismatch {
                    expected: pins.approved_offer_id,
                    found: fragment.pinned_id,
                }
                .into());
            }
            if let Some(expected_sha256) = pins.expected_sha256 {
                check_checksum(expected_sha256, fragment.bundle_sha256)?;
            }
        }
        let meta = SessionMeta {
            network: fragment.network,
            pinned_id: fragment.pinned_id,
            bundle_sha256: fragment.bundle_sha256,
            total_bytes: fragment.total_bytes,
            count: fragment.count,
            chunk_size: fragment.chunk_size,
        };
        if let Some(existing) = self.session {
            if existing != meta {
                return Err(Error::MixedBackup.into());
            }
        } else {
            self.slots = vec![None; usize::from(meta.count)];
            self.session = Some(meta);
        }

        let slot = &mut self.slots[usize::from(fragment.index)];
        if let Some(existing_payload) = slot {
            if existing_payload.as_slice() == fragment.payload.as_slice() {
                return Ok(FragmentProgress {
                    index: fragment.index,
                    accepted: false,
                    received: self.received,
                    total: meta.count,
                });
            }
            return Err(Error::ConflictingFragment {
                index: fragment.index,
            }
            .into());
        }

        *slot = Some(fragment.payload);
        self.received += 1;
        Ok(FragmentProgress {
            index: fragment.index,
            accepted: true,
            received: self.received,
            total: meta.count,
        })
    }

    /// Number of distinct valid fragments collected so far.
    pub fn received(&self) -> u16 {
        self.received
    }

    /// Total fragments required once the first valid fragment has been accepted.
    pub fn total(&self) -> Option<u16> {
        self.session.map(|s| s.count)
    }

    /// Zero-based indices of fragments still missing, in ascending order.
    /// Returns an empty vector before any fragment has been accepted or once complete.
    pub fn missing_indices(&self) -> Vec<u16> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, slot)| slot.is_none().then_some(i as u16))
            .collect()
    }

    /// Returns `true` when all fragments for the locked backup have arrived.
    pub fn is_complete(&self) -> bool {
        self.session.is_some_and(|s| self.received == s.count)
    }

    /// Pinned offer ID of the backup currently being reassembled, if any.
    pub fn pinned_id(&self) -> Option<Digest> {
        self.session
            .map(|s| s.pinned_id)
            .or_else(|| self.pins.map(|p| p.approved_offer_id))
    }

    /// Complete-bundle SHA-256 of the backup currently being reassembled, if known.
    pub fn bundle_sha256(&self) -> Option<Digest> {
        self.session
            .map(|s| s.bundle_sha256)
            .or_else(|| self.pins.and_then(|p| p.expected_sha256))
    }

    /// Reassemble and decode the complete [`RecoveryBundle`].
    ///
    /// Verifies that every fragment arrived, that the assembled bytes match the
    /// fragments' `bundle_sha256`, and that the decoded bundle's network and
    /// pinned offer ID agree with the fragment headers. Like
    /// [`RecoveryBundle::decode`], call [`RecoveryBundle::open`] (or
    /// [`Self::finish_and_open`]) with an independent [`OpenAnchor`] before
    /// settling.
    pub fn finish(&self) -> Result<RecoveryBundle> {
        Ok(self.finish_decoded(None)?.0)
    }

    /// Reassemble the complete bundle and immediately verify and open it
    /// against an independent [`OpenAnchor`] via [`VerifiedContract::restore_pinned`].
    pub fn finish_and_open(&self, anchor: &OpenAnchor) -> Result<RecoveredContract> {
        let (bundle, archive) = self.finish_decoded(anchor.expected_sha256)?;
        open_decoded_bundle(bundle, archive, anchor)
    }

    fn finish_decoded(&self, expected_sha256: Option<Digest>) -> Result<(RecoveryBundle, Archive)> {
        let (meta, bytes, trailer_sha256) = self.assemble_bytes()?;
        if let Some(expected) = expected_sha256 {
            check_checksum(expected, meta.bundle_sha256)?;
        }
        let (bundle, archive) = decode_bundle_bytes(&bytes, None, Some(trailer_sha256))?;
        if bundle.network != meta.network || bundle.pinned_id != meta.pinned_id {
            return Err(Error::MixedBackup.into());
        }
        Ok((bundle, archive))
    }

    fn assemble_bytes(&self) -> Result<(SessionMeta, Vec<u8>, Digest)> {
        let Some(meta) = self.session else {
            return Err(Error::IncompleteFragments {
                received: 0,
                expected: 0,
            }
            .into());
        };
        if self.received != meta.count {
            return Err(Error::IncompleteFragments {
                received: self.received,
                expected: meta.count,
            }
            .into());
        }
        let mut assembled = Vec::with_capacity(meta.total_bytes as usize);
        for slot in &self.slots {
            let chunk = slot.as_deref().ok_or(Error::IncompleteFragments {
                received: self.received,
                expected: meta.count,
            })?;
            assembled.extend_from_slice(chunk);
        }
        if assembled.len() != meta.total_bytes as usize {
            return Err(Error::InvalidFragmentHeader.into());
        }
        let (trailer_sha256, found) = hash_body_and_bundle(&assembled);
        check_checksum(meta.bundle_sha256, found)?;
        Ok((meta, assembled, trailer_sha256))
    }
}

#[derive(Clone, Copy)]
struct BundleHeader {
    network: Network,
    pinned_id: Digest,
    archive_len: usize,
    funding_len: usize,
}

fn parse_bundle_header(header: &[u8; BUNDLE_HEADER_LEN]) -> Result<BundleHeader> {
    let magic = [header[0], header[1], header[2], header[3]];
    let version = header[4];
    if magic != BUNDLE_MAGIC || version != BUNDLE_VERSION {
        return Err(Error::UnsupportedHeader { magic, version }.into());
    }
    let network = Network::from_u8(header[5])?;
    let mut pinned_id = [0u8; 32];
    pinned_id.copy_from_slice(&header[6..38]);
    let raw_archive_len = u32::from_be_bytes([header[38], header[39], header[40], header[41]]);
    let raw_funding_len = u32::from_be_bytes([header[42], header[43], header[44], header[45]]);
    let archive_len = raw_archive_len as usize;
    let funding_len = raw_funding_len as usize;
    if archive_len > wire::MAX_FRAME_SIZE {
        return Err(Error::LimitExceeded {
            size: u64::from(raw_archive_len),
            limit: wire::MAX_FRAME_SIZE as u64,
        }
        .into());
    }
    if archive_len < wire::HEADER {
        return Err(Error::Truncated.into());
    }
    if funding_len > MAX_FUNDING_TX_SIZE {
        return Err(Error::LimitExceeded {
            size: u64::from(raw_funding_len),
            limit: MAX_FUNDING_TX_SIZE as u64,
        }
        .into());
    }
    if funding_len < MIN_FUNDING_TX_SIZE {
        return Err(Error::InvalidFundingTx.into());
    }
    Ok(BundleHeader {
        network,
        pinned_id,
        archive_len,
        funding_len,
    })
}

fn hash_body_and_bundle(bytes: &[u8]) -> (Digest, Digest) {
    let body_end = bytes.len() - BUNDLE_TRAILER_LEN;
    let mut hasher = Sha256::new();
    hasher.update(&bytes[..body_end]);
    let trailer: Digest = hasher.clone().finalize().into();
    hasher.update(&bytes[body_end..]);
    let bundle: Digest = hasher.finalize().into();
    (trailer, bundle)
}

fn check_checksum(expected: Digest, found: Digest) -> Result<()> {
    if found != expected {
        return Err(Error::ChecksumMismatch { expected, found }.into());
    }
    Ok(())
}

fn check_trailer(expected_bytes: &[u8], found: Digest) -> Result<()> {
    let mut expected = [0u8; BUNDLE_TRAILER_LEN];
    expected.copy_from_slice(expected_bytes);
    check_checksum(expected, found)
}

struct BundleSlice<'a> {
    header: BundleHeader,
    archive: &'a [u8],
    funding: &'a [u8],
    trailer: &'a [u8],
}

fn parse_bundle_slice(bytes: &[u8]) -> Result<BundleSlice<'_>> {
    let Some((header, rest)) = bytes.split_first_chunk::<BUNDLE_HEADER_LEN>() else {
        return Err(Error::Truncated.into());
    };
    let parsed = parse_bundle_header(header)?;
    let expected_rest = parsed.archive_len + parsed.funding_len + BUNDLE_TRAILER_LEN;
    match rest.len().cmp(&expected_rest) {
        Ordering::Less => return Err(Error::Truncated.into()),
        Ordering::Greater => {
            return Err(Error::TrailingData {
                extra: rest.len() - expected_rest,
            }
            .into());
        }
        Ordering::Equal => {}
    }
    let archive_end = BUNDLE_HEADER_LEN + parsed.archive_len;
    let body_end = archive_end + parsed.funding_len;
    Ok(BundleSlice {
        header: parsed,
        archive: &bytes[BUNDLE_HEADER_LEN..archive_end],
        funding: &bytes[archive_end..body_end],
        trailer: &bytes[body_end..],
    })
}

fn decode_bundle_bytes(
    bytes: &[u8],
    expected_sha256: Option<Digest>,
    precomputed_trailer: Option<Digest>,
) -> Result<(RecoveryBundle, Archive)> {
    if bytes.len() > MAX_BUNDLE_SIZE {
        return Err(Error::LimitExceeded {
            size: bytes.len() as u64,
            limit: MAX_BUNDLE_SIZE as u64,
        }
        .into());
    }
    let (slice, found_trailer) = match (parse_bundle_slice(bytes), expected_sha256) {
        (Ok(slice), Some(expected)) => {
            let (trailer, bundle) = hash_body_and_bundle(bytes);
            check_checksum(expected, bundle)?;
            (slice, trailer)
        }
        (Err(err), Some(expected)) => {
            check_checksum(expected, Sha256::digest(bytes).into())?;
            return Err(err);
        }
        (slice, None) => {
            let slice = slice?;
            let trailer = precomputed_trailer.unwrap_or_else(|| {
                Sha256::digest(&bytes[..bytes.len() - BUNDLE_TRAILER_LEN]).into()
            });
            (slice, trailer)
        }
    };
    check_trailer(slice.trailer, found_trailer)?;
    finish_bundle_decode(slice.header, slice.archive, slice.funding)
}

fn finish_bundle_decode(
    header: BundleHeader,
    archive_bytes: &[u8],
    funding_bytes: &[u8],
) -> Result<(RecoveryBundle, Archive)> {
    let funding_tx = decode_canonical_funding_tx(funding_bytes)?;
    let archive: Archive = wire::decode(archive_bytes, header.pinned_id)?;
    Ok((
        RecoveryBundle {
            network: header.network,
            pinned_id: header.pinned_id,
            archive_frame: archive_bytes.to_vec(),
            funding_tx,
        },
        archive,
    ))
}

fn check_bundle_anchor(bundle: &RecoveryBundle, anchor: &OpenAnchor) -> Result<()> {
    if bundle.network != anchor.network {
        return Err(Error::NetworkMismatch {
            expected: anchor.network,
            found: bundle.network,
        }
        .into());
    }
    if bundle.pinned_id != anchor.approved_offer_id {
        return Err(Error::OfferIdMismatch {
            expected: anchor.approved_offer_id,
            found: bundle.pinned_id,
        }
        .into());
    }
    Ok(())
}

fn open_decoded_bundle(
    bundle: RecoveryBundle,
    archive: Archive,
    anchor: &OpenAnchor,
) -> Result<RecoveredContract> {
    check_bundle_anchor(&bundle, anchor)?;
    let ready = contract::verify_signed_contract(archive, anchor.approved_offer_id)?
        .check_coin(anchor.outpoint, &anchor.coin)?;
    if !funding_tx_matches_ready(&bundle.funding_tx, &ready) {
        return Err(Error::InvalidFundingTx.into());
    }
    Ok(RecoveredContract { bundle, ready })
}

struct FragmentHeader {
    network: Network,
    pinned_id: Digest,
    bundle_sha256: Digest,
    total_bytes: u32,
    index: u16,
    count: u16,
    chunk_size: u16,
    payload_len: usize,
}

fn parse_fragment_header(header: &[u8; FRAGMENT_HEADER_LEN]) -> Result<FragmentHeader> {
    let magic = [header[0], header[1], header[2], header[3]];
    let version = header[4];
    if magic != FRAGMENT_MAGIC || version != FRAGMENT_VERSION {
        return Err(Error::UnsupportedHeader { magic, version }.into());
    }
    let network = Network::from_u8(header[5])?;
    let mut pinned_id = [0u8; 32];
    pinned_id.copy_from_slice(&header[6..38]);
    let mut bundle_sha256 = [0u8; 32];
    bundle_sha256.copy_from_slice(&header[38..70]);
    let total_bytes = u32::from_be_bytes([header[70], header[71], header[72], header[73]]);
    let index = u16::from_be_bytes([header[74], header[75]]);
    let count = u16::from_be_bytes([header[76], header[77]]);
    let chunk_size = u16::from_be_bytes([header[78], header[79]]);
    let payload_len = usize::from(u16::from_be_bytes([header[80], header[81]]));

    if (total_bytes as usize) > MAX_BUNDLE_SIZE {
        return Err(Error::LimitExceeded {
            size: u64::from(total_bytes),
            limit: MAX_BUNDLE_SIZE as u64,
        }
        .into());
    }
    if (total_bytes as usize) < MIN_BUNDLE_SIZE {
        return Err(Error::InvalidFragmentHeader.into());
    }
    if count == 0 {
        return Err(Error::InvalidFragmentHeader.into());
    }
    if count > MAX_FRAGMENT_COUNT {
        return Err(Error::LimitExceeded {
            size: u64::from(count),
            limit: u64::from(MAX_FRAGMENT_COUNT),
        }
        .into());
    }
    if index >= count {
        return Err(Error::InvalidFragmentHeader.into());
    }
    let chunk = usize::from(chunk_size);
    if chunk < MIN_FRAGMENT_PAYLOAD {
        return Err(Error::InvalidFragmentHeader.into());
    }
    let expected_count = (total_bytes as usize).div_ceil(chunk);
    if expected_count != usize::from(count) {
        return Err(Error::InvalidFragmentHeader.into());
    }
    let offset = usize::from(index)
        .checked_mul(chunk)
        .ok_or(Error::InvalidFragmentHeader)?;
    let remaining = (total_bytes as usize)
        .checked_sub(offset)
        .ok_or(Error::InvalidFragmentHeader)?;
    let expected_payload_len = if index + 1 < count { chunk } else { remaining };
    if payload_len == 0 || payload_len != expected_payload_len {
        return Err(Error::InvalidFragmentHeader.into());
    }

    Ok(FragmentHeader {
        network,
        pinned_id,
        bundle_sha256,
        total_bytes,
        index,
        count,
        chunk_size,
        payload_len,
    })
}

fn decode_canonical_funding_tx(bytes: &[u8]) -> Result<Transaction> {
    if bytes.len() < MIN_FUNDING_TX_SIZE {
        return Err(Error::InvalidFundingTx.into());
    }
    if bytes.len() > MAX_FUNDING_TX_SIZE {
        return Err(Error::LimitExceeded {
            size: bytes.len() as u64,
            limit: MAX_FUNDING_TX_SIZE as u64,
        }
        .into());
    }
    let tx: Transaction = consensus_deserialize(bytes).map_err(|_| Error::InvalidFundingTx)?;
    if tx.input.is_empty() || tx.output.is_empty() {
        return Err(Error::InvalidFundingTx.into());
    }
    if consensus_serialize(&tx) != bytes {
        return Err(Error::InvalidFundingTx.into());
    }
    Ok(tx)
}

fn serialize_funding_tx(tx: &Transaction) -> Result<Vec<u8>> {
    let bytes = consensus_serialize(tx);
    if bytes.len() < MIN_FUNDING_TX_SIZE {
        return Err(Error::InvalidFundingTx.into());
    }
    if bytes.len() > MAX_FUNDING_TX_SIZE {
        return Err(Error::LimitExceeded {
            size: bytes.len() as u64,
            limit: MAX_FUNDING_TX_SIZE as u64,
        }
        .into());
    }
    Ok(bytes)
}

fn funding_tx_matches_ready(tx: &Transaction, ready: &VerifiedContract) -> bool {
    let expected = ready.funding();
    if tx.version != expected.version
        || tx.lock_time != expected.lock_time
        || tx.output != expected.output
        || tx.input.len() != expected.input.len()
    {
        return false;
    }
    tx.input.iter().zip(&expected.input).all(|(got, want)| {
        got.previous_output == want.previous_output
            && got.script_sig == want.script_sig
            && got.sequence == want.sequence
    })
}

fn read_exact(stream: &mut impl Read, buf: &mut [u8]) -> Result<()> {
    stream.read_exact(buf).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            Error::Truncated.into()
        } else {
            Error::Io(err).into()
        }
    })
}

fn read_bounded_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(Error::Io)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(Error::Io)?;
    if bytes.len() > limit {
        return Err(Error::LimitExceeded {
            size: bytes.len() as u64,
            limit: limit as u64,
        }
        .into());
    }
    Ok(bytes)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(Error::Io)?;

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("recovery");
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce)?;
    let temp = parent.join(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        hex::encode(nonce)
    ));

    let write_result = (|| -> io::Result<()> {
        let mut file = File::create_new(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write_result.map_err(Error::Io)?;
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(Error::Io)?;
    Ok(())
}
