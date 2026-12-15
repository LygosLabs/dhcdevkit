//! Test signers. A previous one-use signing opportunity cannot be imported.
//! The optional `first-use` feature creates fresh short-signature keys for
//! wallet or joint spends. Seed recovery permits stateless signing only.
#[cfg(feature = "first-use")]
pub mod first_use;
use crate::{oracle::Digest, p2mr::Profile};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use shrincs::{Keypair, TreeStructure, keygen, sign, verify};
use std::{num::NonZeroUsize, thread};

// Short and full responses both have a three-byte CompactSize and a one-byte sighash.
pub(crate) const FIRST_USE_SAVINGS_WU: u64 =
    (shrincs::STATELESS_SIGNATURE_SIZE - shrincs::STATEFUL_SIGNATURE_MIN_SIZE) as u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Serialized SHRINCS verification key.
pub struct Key(#[serde(with = "hex::serde")] pub [u8; 48]);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Raw SHRINCS signature without a Bitcoin sighash byte.
pub struct Signature(#[serde(with = "hex::serde")] pub Vec<u8>);

impl Key {
    pub(crate) fn check(self, message: &[u8], context: &[u8], sig: &Signature) -> Result<()> {
        ensure!(
            verify(message, &sig.0, context, &self.0),
            "invalid SHRINCS signature"
        );
        Ok(())
    }
}

impl Signature {
    pub(crate) fn from_all(raw: &[u8]) -> Result<Self> {
        Ok(Self(
            raw.strip_suffix(&[1])
                .context("expected explicit SIGHASH_ALL")?
                .to_vec(),
        ))
    }

    /// True for the short response format permitted on HDK wallet and joint
    /// requests. This checks framing only. The request verifies the signature.
    pub fn is_first_use(&self) -> bool {
        // SHRINCS 0.2 uses a height byte, 16-byte randomizer and one-byte
        // leaf index at depth one. HDK spends only the first of two positions.
        self.0.len() == shrincs::STATEFUL_SIGNATURE_MIN_SIZE && self.0[0] == 254 && self.0[17] == 0
    }

    pub(crate) fn all(&self) -> Vec<u8> {
        let mut wire = self.0.clone();
        wire.push(1);
        wire
    }
}

fn generate(depth: u8) -> Result<Keypair> {
    let mut seed = [0u8; shrincs::SEED_SIZE];
    getrandom::fill(&mut seed)?;
    Ok(keygen(&seed, TreeStructure::Balanced { depth })?)
}

fn sign_one(
    key: &Keypair,
    message: &[u8],
    context: &[u8],
    index: Option<u64>,
) -> Result<Signature> {
    let s = sign(message, context, &key.secret, index, None)?;
    ensure!(
        s.is_stateful() == index.is_some(),
        "unexpected signing mode"
    );
    Ok(Signature(s.as_bytes().to_owned()))
}

/// A separate key for later amendments or for oracle announcements. Always stateless.
pub struct StatelessKey(Keypair);
impl StatelessKey {
    /// Generate a new identity from operating system randomness.
    pub fn fresh() -> Result<Self> {
        Ok(Self(generate(0)?))
    }
    /// Derive a depth-zero identity. If a public key is known, prefer
    /// [Self::restore] to check the seed and support both wallet key types.
    pub fn from_seed(seed: &[u8; 48]) -> Result<Self> {
        Self::with_depth(seed, 0)
    }
    fn with_depth(seed: &[u8; 48], depth: u8) -> Result<Self> {
        Ok(Self(keygen(seed, TreeStructure::Balanced { depth })?))
    }
    /// Recover a stateless signer for a verified wallet or joint public key.
    /// Recognizes both ordinary and first-use identities even when first-use
    /// signing is disabled. No counter or depth tag is required. Never import
    /// an exit signing seed here. No fresh one-time position is issued.
    pub fn restore(seed: &[u8; 48], expected: Key) -> Result<Self> {
        for depth in [0, 1] {
            let candidate = Self::with_depth(seed, depth)?;
            if candidate.public_key() == expected {
                return Ok(candidate);
            }
        }
        anyhow::bail!("wallet or joint recovery key mismatch")
    }
    /// Verification key to share before constructing an offer.
    pub fn public_key(&self) -> Key {
        Key(self.0.public)
    }
    pub(crate) fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Signature> {
        sign_one(&self.0, msg, ctx, None)
    }
}

/// One stateless signature with a locally reconstructed message. Rebuild the
/// request from reviewed data at the signing device. A digest and a context
/// alone do not authenticate a transaction or convey the user's intent.
///
/// [Self::complete] checks the response before it can affect a PSBT or an
/// application message. Dropping a pending request leaves the target unchanged.
/// This type never owns a signing key. It is separate from one-use exit batches.
#[must_use = "complete the request or drop it to cancel signing"]
pub struct StatelessRequest<'a, T> {
    key: Key,
    message: Vec<u8>,
    context: &'static [u8],
    spend: bool,
    finish: Box<dyn FnOnce(Signature) -> T + Send + 'a>,
}

impl<'a, T> StatelessRequest<'a, T> {
    pub(crate) fn new(
        key: Key,
        message: impl Into<Vec<u8>>,
        context: &'static [u8],
        finish: impl FnOnce(Signature) -> T + Send + 'a,
    ) -> Self {
        Self {
            key,
            message: message.into(),
            context,
            spend: false,
            finish: Box::new(finish),
        }
    }

    // Constructed only after computing the Bitcoin transaction digest from
    // the verified contract. The oracle and backup paths cannot opt into it.
    pub(crate) fn new_spend(
        key: Key,
        message: Digest,
        profile: Profile,
        finish: impl FnOnce(Signature) -> T + Send + 'a,
    ) -> Self {
        let mut request = Self::new(key, message, profile.context(), finish);
        request.spend = true;
        request
    }
    /// Is this a joint or P2MR wallet transaction approval?
    pub fn is_spend(&self) -> bool {
        self.spend
    }

    /// Exact key that must authorize the operation.
    pub fn public_key(&self) -> Key {
        self.key
    }

    /// Return the SHRINCS context and exact message, in that order. Bitcoin
    /// messages are 32-byte sighashes. Application messages can be longer.
    pub fn signing_data(&self) -> (&'static [u8], &[u8]) {
        (self.context, &self.message)
    }

    /// Verify a raw stateless SHRINCS signature. Omit the Bitcoin sighash byte.
    pub fn complete(self, signature: Signature) -> Result<T> {
        ensure!(
            signature.0.len() == shrincs::STATELESS_SIGNATURE_SIZE,
            "expected stateless SHRINCS response"
        );
        self.verify_and_apply(signature)
    }

    /// Accept a verified Bitcoin approval in the depth-one, position-zero
    /// format or the ordinary stateless format. Only spend requests support
    /// this method. Other applications should use [Self::complete].
    ///
    /// Use only with the exact transaction the application approved. The
    /// signature cannot prove its producer kept a one-time index unique.
    pub fn complete_spend(self, signature: Signature) -> Result<T> {
        ensure!(self.spend, "expected a Bitcoin spend request");
        if signature.is_first_use() {
            self.verify_and_apply(signature)
        } else {
            self.complete(signature)
        }
    }

    fn verify_and_apply(self, signature: Signature) -> Result<T> {
        self.key.check(&self.message, self.context, &signature)?;
        Ok((self.finish)(signature))
    }

    /// Complete with the in-process fixture signer, using the same checks.
    pub fn sign(self, key: &StatelessKey) -> Result<T> {
        ensure!(key.public_key() == self.key, "wrong stateless signing key");
        let signature = key.sign(&self.message, self.context)?;
        self.complete(signature)
    }
}

#[derive(Debug, Copy, Clone)]
/// Signature strategy for the complete batch of precommitted transactions.
pub enum Mode {
    /// Consume successive positions in a fresh tree, then discard the tree.
    Stateful,
    /// Use larger stateless signatures throughout.
    Stateless,
}

impl Mode {
    fn depth(self, count: usize) -> Result<u8> {
        ensure!(count > 0, "empty exit batch");
        let depth = match self {
            Self::Stateful => ((count.max(2) - 1).ilog2() + 1) as u8,
            Self::Stateless => 0,
        };
        ensure!(
            depth <= shrincs::DEFAULT_MAX_BALANCED_DEPTH,
            "too many exits for a balanced stateful signer"
        );
        Ok(depth)
    }

    /// Bytes per exit signature with this SDK's fresh balanced tree for the
    /// whole batch. This excludes the Bitcoin sighash byte and wire encoding.
    pub fn signature_bytes(self, count: usize) -> Result<usize> {
        let depth = usize::from(self.depth(count)?);
        if depth == 0 {
            return Ok(shrincs::STATELESS_SIGNATURE_SIZE);
        }
        // SHRINCS 0.2 encodes a 16-byte sibling per level and a big-endian
        // index occupying ceil(depth / 8) bytes. The minimum includes level 1.
        Ok(shrincs::STATEFUL_SIGNATURE_MIN_SIZE + 16 * (depth - 1) + (depth.div_ceil(8) - 1))
    }
}

/// Fresh per party and contract. One exact batch consumes the entire signer.
/// No Clone, Deserialize, import, arbitrary index selection, or continuation.
/// Failed ceremonies must restart with new keys. This does not defend against
/// cloning or rolling back a running process, and memory is not hardened.
pub struct ExitSigner {
    key: Keypair,
    mode: Mode,
    count: usize,
    workers: NonZeroUsize,
}

impl ExitSigner {
    /// Allocate a fresh tree for exactly this many exits, including any timeout.
    pub fn fresh(mode: Mode, count: usize) -> Result<Self> {
        Ok(Self {
            key: generate(mode.depth(count)?)?,
            mode,
            count,
            workers: NonZeroUsize::MIN,
        })
    }
    /// Opt into scoped CPU workers for one batch. Defaults to one. The
    /// implementation caps workers at available parallelism and the batch
    /// size. Every worker owns a disjoint, predetermined range of positions.
    /// A failed batch retires the entire signer, including unstarted ranges.
    #[must_use]
    pub fn with_workers(mut self, limit: NonZeroUsize) -> Self {
        self.workers = limit;
        self
    }

    /// Verification key to share before constructing an offer.
    pub fn public_key(&self) -> Key {
        Key(self.key.public)
    }
    pub(crate) fn sign(self, profile: Profile, messages: &[Digest]) -> Result<Vec<Signature>> {
        ensure!(
            messages.len() == self.count,
            "exit count changed since signer creation"
        );
        let workers = if self.workers.get() == 1 {
            1
        } else {
            thread::available_parallelism()
                .unwrap_or(NonZeroUsize::MIN)
                .min(self.workers)
                .get()
                .min(self.count)
        };
        if workers == 1 {
            return self.sign_slice(profile, messages, 0);
        }
        // Consume the signer as a whole. Each index is a function of the
        // immutable input order and cannot depend on worker completion order.
        let signer = &self;
        let width = self.count.div_ceil(workers);
        thread::scope(|scope| {
            let mut jobs = Vec::with_capacity(workers);
            for (n, slice) in messages.chunks(width).enumerate() {
                jobs.push(
                    thread::Builder::new().spawn_scoped(scope, move || {
                        signer.sign_slice(profile, slice, n * width)
                    })?,
                );
            }
            let mut signed = Vec::with_capacity(self.count);
            for job in jobs {
                let batch = job
                    .join()
                    .map_err(|_| anyhow::anyhow!("exit signing worker failed"))??;
                signed.extend(batch);
            }
            Ok(signed)
        })
    }

    fn sign_slice(
        &self,
        profile: Profile,
        messages: &[Digest],
        offset: usize,
    ) -> Result<Vec<Signature>> {
        messages
            .iter()
            .enumerate()
            .map(|(i, msg)| {
                let position = match self.mode {
                    Mode::Stateful => Some((offset + i) as u64),
                    Mode::Stateless => None,
                };
                sign_one(&self.key, msg, profile.context(), position)
            })
            .collect()
    }
}
