//! One short transaction approval for a fresh key, plus stateless recovery.
//!
//! Test-only feature. One live object may be shared between threads with
//! `Arc`. It must never be duplicated by a process fork, VM snapshot or
//! rollback. Rust ownership and a mutex cannot enforce this across hosts.
//! If the environment cannot guarantee one live instance, use an ordinary
//! [StatelessKey] for the entire key lifetime. Never put this signer on
//! more than one coin or on both sides of a contract.
//!
//! The public key is returned only after the caller accepts an immutable
//! backup. [StatelessKey::restore] is available even in default builds
//! and never issues another first-use capability. A
//! stateless recovery signature may require additional fee funding.

use super::{Key, Signature, StatelessKey, StatelessRequest, sign_one};
use crate::oracle::Digest;
use anyhow::{Context, Result, ensure};
use std::sync::Mutex;

/// The single-use resource was consumed on another digest or an earlier
/// attempt failed. Explicit stateless approval is still possible.
#[derive(Debug)]
pub struct Retired;
impl std::fmt::Display for Retired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("first-use attempt already consumed, review stateless signing separately")
    }
}
impl std::error::Error for Retired {}

enum Slot {
    Available,
    // Set before invoking the primitive. Never roll back a failed attempt.
    Retired,
    Signed {
        context: &'static [u8],
        message: Digest,
        signature: Signature,
    },
}

/// A live, single-use signing capability with stateless fallback.
///
/// No cloning, serialization or restore path for the capability. Sharing a
/// reference across threads is supported. A matching retry gets the identical
/// stored response, including its original signature bytes.
pub struct FirstUse {
    key: StatelessKey,
    state: Mutex<Slot>,
}

impl FirstUse {
    /// Generate a fresh depth-one key. Persist the 48-byte backup and approved
    /// public key privately and durably in the callback before returning Ok.
    /// Neither the backing store nor later availability is verified by HDK.
    /// If the callback fails, the entire setup must use a fresh identity.
    pub fn create(save: impl FnOnce(Key, &[u8; shrincs::SEED_SIZE]) -> Result<()>) -> Result<Self> {
        let mut seed = [0; shrincs::SEED_SIZE];
        getrandom::fill(&mut seed)?;
        let key = StatelessKey::with_depth(&seed, 1)?;
        save(key.public_key(), &seed)?;
        Ok(Self {
            key,
            state: Mutex::new(Slot::Available),
        })
    }

    /// Joint or wallet public key. This identity is separate from exit keys.
    pub fn public_key(&self) -> Key {
        self.key.public_key()
    }

    /// Use for stateless backup acknowledgments and explicitly reviewed
    /// stateless spends. This never consumes or restores a short signature.
    pub fn stateless(&self) -> &StatelessKey {
        &self.key
    }

    /// Produce one short approval for the Bitcoin transaction digest in the
    /// request. An identical retry returns a copy. A different digest yields
    /// [Retired] once the attempt has begun. No automatic fallback occurs.
    ///
    /// Persist the result before sending if byte-identical retries are needed
    /// across a restart. Verify it with [StatelessRequest::complete_spend] on
    /// the request reconstructed from the exact approved transaction.
    pub fn approve<T>(&self, request: &StatelessRequest<'_, T>) -> Result<Signature> {
        ensure!(
            request.is_spend(),
            "short signing is limited to Bitcoin spend requests"
        );
        ensure!(
            request.public_key() == self.public_key(),
            "wrong first-use key"
        );
        let message: Digest = request
            .message
            .as_slice()
            .try_into()
            .context("expected a Bitcoin digest")?;
        let context = request.context;
        let mut guard = self.state.lock().map_err(|_| Retired)?;
        match &*guard {
            Slot::Available => (),
            Slot::Signed {
                context: ctx,
                message: msg,
                signature,
            } if message == *msg && context == *ctx => return Ok(signature.clone()),
            _ => return Err(Retired.into()),
        }
        *guard = Slot::Retired;
        let signature = sign_one(&self.key.0, &message, context, Some(0))?;
        ensure!(signature.is_first_use(), "unexpected first-use signature");
        self.public_key().check(&message, context, &signature)?;
        *guard = Slot::Signed {
            context,
            message,
            signature: signature.clone(),
        };
        Ok(signature)
    }

    /// Produce and verify the short response, then complete the Bitcoin
    /// request. Check the complete transaction and business intent first.
    pub fn sign<T>(&self, request: StatelessRequest<'_, T>) -> Result<T> {
        let signature = self.approve(&request)?;
        request.complete_spend(signature)
    }
}

/// How many witness weight units a verified short response saves relative to
/// the stateless response on the same body. Both use three-byte CompactSize
/// lengths and one sighash byte. Round only the total transaction to vbytes.
pub fn savings_wu() -> u64 {
    super::FIRST_USE_SAVINGS_WU
}
