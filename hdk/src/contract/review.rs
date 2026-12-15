//! Verify an HDK agreement against independently chosen terms.
//!
//! Build a [VerifyPolicy] from local records. Start with [VerifyPolicy::from_terms],
//! compare all fields and approve the offer outside this module. Pin the approved
//! ID for subsequent checks. A signed announcement authenticates its key and event,
//! not the real-world operator. Reports never authorize signing or imply a UTXO
//! exists. Do not manufacture trusted expectations from a received report.

use super::{
    Accept, Archive, Offer, PartyKeys, Plan, Sign, Terms,
    delivery::{BackupAck, Role},
    external,
    funding::Funding,
    verify_signed_contract,
};
use crate::{
    exchange::{Exchange, Pins, Stage},
    oracle::Digest,
    p2mr::Profile,
    signing::Key,
    wire::{self, Message},
};
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{OutPoint, TxOut};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeSet, str::FromStr};

use super::events::MAX_ORACLES;
/// Scope of a native contract review.
pub const HDK_VERIFY_LIMITS: &str = "Experimental regtest only. No chain, funding witness, wallet ownership, continued backup availability, event truth or loan servicing checks.";

// An omitted field is optional. A supplied null must never drop a requested check.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// Exact participant key pair shape expected by `dhc-verify` inside `parties`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedPartyKeys {
    /// 48-byte lowercase hex SHRINCS exit signing key.
    pub exits: String,
    /// 48-byte lowercase hex SHRINCS joint/amendment key.
    pub joint: String,
}

impl ExpectedPartyKeys {
    /// Convert locally authenticated public keys to the JSON representation.
    pub fn from_party(party: PartyKeys) -> Self {
        Self {
            exits: hex::encode(party.exits.0),
            joint: hex::encode(party.joint.0),
        }
    }
}

/// Exact `parties` object shape expected by `dhc-verify`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedParties {
    /// Borrower signing keys.
    pub borrower: ExpectedPartyKeys,
    /// Lender signing keys.
    pub lender: ExpectedPartyKeys,
}

/// Exact output object shape used inside `funding.change` and `exits[*].outputs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedOutput {
    /// Exact satoshi amount as a canonical decimal string (never a JSON number).
    pub sats: String,
    /// Lowercase hex `scriptPubKey`.
    pub script: String,
}

impl ExpectedOutput {
    /// Convert a locally agreed output to exact strings.
    pub fn from_txout(out: &TxOut) -> Self {
        Self {
            sats: out.value.to_sat().to_string(),
            script: hex::encode(out.script_pubkey.as_bytes()),
        }
    }
}

/// Exact funding input coin object shape used inside `funding.inputs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedFundingInput {
    /// Canonical lowercase `<txid>:<vout>` outpoint string.
    pub outpoint: String,
    /// Exact satoshi amount as a decimal string, or `null` for an unknown
    /// compact-offer first input.
    #[serde(deserialize_with = "Option::deserialize")]
    pub sats: Option<String>,
    /// Lowercase hex `scriptPubKey`, or `null` for an unknown compact-offer
    /// first input.
    #[serde(deserialize_with = "Option::deserialize")]
    pub script: Option<String>,
}

/// Exact `funding` object shape expected by `dhc-verify`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedFunding {
    /// Funding inputs in consensus transaction input order.
    pub inputs: Vec<ExpectedFundingInput>,
    /// Non-collateral outputs (change / withdrawals) in consensus order after
    /// collateral output 0.
    pub change: Vec<ExpectedOutput>,
    /// Exact fixed funding transaction fee in satoshis as a decimal string, or
    /// `null` for a compact offer without an embedded funding plan.
    #[serde(deserialize_with = "Option::deserialize")]
    pub fee_sats: Option<String>,
}

impl ExpectedFunding {
    /// Convert the agreed coins, change and fee to the wire review format.
    pub fn from_funding(funding: &Funding) -> Self {
        Self {
            inputs: funding
                .inputs
                .iter()
                .map(|coin| ExpectedFundingInput {
                    outpoint: coin.outpoint.to_string(),
                    sats: Some(coin.output.value.to_sat().to_string()),
                    script: Some(hex::encode(coin.output.script_pubkey.as_bytes())),
                })
                .collect(),
            change: funding
                .change
                .iter()
                .map(ExpectedOutput::from_txout)
                .collect(),
            fee_sats: Some(funding.fee_sats.to_string()),
        }
    }

    fn from_terms(terms: &Terms, funding: Option<&Funding>) -> Self {
        if let Some(funding) = funding {
            return Self::from_funding(funding);
        }
        let mut inputs = vec![ExpectedFundingInput {
            outpoint: terms.source.to_string(),
            sats: None,
            script: None,
        }];
        if let Some(reserve) = &terms.reserve {
            inputs.push(ExpectedFundingInput {
                outpoint: reserve.outpoint.to_string(),
                sats: Some(reserve.output.value.to_sat().to_string()),
                script: Some(hex::encode(reserve.output.script_pubkey.as_bytes())),
            });
        }
        Self {
            inputs,
            change: Vec::new(),
            fee_sats: None,
        }
    }
}

/// Exact exit kind string expected by `dhc-verify` inside `exits[*].kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExpectedExitKind {
    /// Named outcome or numeric prefix.
    Outcome,
    /// Oracle-independent refund at an absolute height or Unix timestamp.
    Timeout,
}

/// Exact exit entry shape expected by `dhc-verify` inside `exits`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedExit {
    /// Condition for this transaction.
    pub kind: ExpectedExitKind,
    /// Outcome label for `kind == "outcome"`, or `null` for `kind == "timeout"`.
    #[serde(deserialize_with = "Option::deserialize")]
    pub label: Option<String>,
    /// Consensus `nLockTime` (zero for immediate outcomes, a positive block
    /// height for height timeouts, Unix seconds for timestamp schedules).
    pub lock_time: u32,
    /// Ordered exit outputs in consensus transaction output order.
    pub outputs: Vec<ExpectedOutput>,
}

/// Complete local reference for the contract, independent of any received messages.
///
/// Serializes strictly to the exact fields accepted by
/// `dhc-verify/verify.js`: `oracleKeys`, `threshold`, `eventId`, `lockedSats`,
/// `exitFeeSats`, optional `offerId`, `profile`, `bits`, optional `parties`,
/// `funding`, and `exits`. Unknown keys are never emitted and are rejected on
/// deserialization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyPolicy {
    /// Ordered oracle key set, primary first.
    pub oracle_keys: Vec<String>,
    /// Minimum number of oracle openings.
    pub threshold: u8,
    /// Unique event identifier in hex.
    pub event_id: String,
    /// Agreed collateral value in satoshis.
    pub locked_sats: String,
    /// Agreed fee for each pre-signed exit.
    pub exit_fee_sats: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    /// Independent offer ID, omitted before local approval.
    pub offer_id: Option<String>,
    /// Agreed experimental script profile.
    pub profile: Profile,
    /// Numeric bit width or explicit null for a named contract.
    #[serde(deserialize_with = "Option::deserialize")]
    pub bits: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    /// Both local and remote party keys, if provided.
    pub parties: Option<ExpectedParties>,
    /// Previous DLC identifier and sorted funding keys for a migration.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub dlc: Option<super::upgrade::DlcSource>,
    /// Ordered funding inputs and change.
    pub funding: ExpectedFunding,
    /// Complete payout menu in signature order.
    pub exits: Vec<ExpectedExit>,
}

/// Independently supplied fields for manual review. Omission leaves a field
/// unchecked. The first six fields are required for a match by default.
/// Use [ReviewOptions::require_terms] to require all eleven standard fields.
/// Timed offers always require them. A DLC upgrade also requires the DLC
/// reference and both backup acknowledgments.
/// For a strongly typed complete reference see [VerifyPolicy].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Expectations {
    /// Ordered keys from the trusted oracle directory.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub oracle_keys: Option<Vec<String>>,
    /// Minimum matching oracle votes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub threshold: Option<u8>,
    /// Expected event identifier.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub event_id: Option<String>,
    /// Agreed collateral amount.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub locked_sats: Option<String>,
    /// Agreed exit fee.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub exit_fee_sats: Option<String>,
    /// Saved, independently approved offer ID.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub offer_id: Option<String>,
    /// Agreed script profile.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub profile: Option<Profile>,
    /// Some(None) explicitly requires a named event. None leaves the type unchecked.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub bits: Option<Option<u8>>,
    /// Both participants' independently authenticated keys.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub parties: Option<ExpectedParties>,
    /// Authenticated predecessor identity for a DLC upgrade.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub dlc: Option<super::upgrade::DlcSource>,
    /// Complete ordered funding plan.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub funding: Option<ExpectedFunding>,
    /// Entire payout menu including any timeout.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub exits: Option<Vec<ExpectedExit>>,
}

impl From<&VerifyPolicy> for Expectations {
    fn from(policy: &VerifyPolicy) -> Self {
        Self {
            oracle_keys: Some(policy.oracle_keys.clone()),
            threshold: Some(policy.threshold),
            event_id: Some(policy.event_id.clone()),
            locked_sats: Some(policy.locked_sats.clone()),
            exit_fee_sats: Some(policy.exit_fee_sats.clone()),
            offer_id: policy.offer_id.clone(),
            profile: Some(policy.profile),
            bits: Some(policy.bits),
            parties: policy.parties.clone(),
            dlc: policy.dlc.clone(),
            funding: Some(policy.funding.clone()),
            exits: Some(policy.exits.clone()),
        }
    }
}

/// Optional requirements in addition to the six approval fields and both
/// verified signature batches. Neither setting authorizes a wallet action.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReviewOptions {
    /// Require explicit participant keys, profile, width, funding and payouts.
    pub require_terms: bool,
    /// Require both backup holders' signatures, including when no ack was supplied.
    pub require_backups: bool,
}

/// Stage inferred from the supplied HDK wire frames, matching `dhc-verify`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReviewStage {
    #[serde(rename = "Offer")]
    /// Only the proposal.
    Offer,
    #[serde(rename = "Offer + Accept")]
    /// Proposal and lender reply.
    OfferAccept,
    #[serde(rename = "Offer + Accept + Sign")]
    /// Both batches as separate messages.
    OfferAcceptSign,
    #[serde(rename = "Archive")]
    /// Both batches in the canonical backup.
    Archive,
}

/// Verification verdict matching `dhc-verify` (`match`, `incomplete`, `mismatch`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReviewVerdict {
    /// All required checks succeeded.
    Match,
    /// Some evidence is missing.
    Incomplete,
    /// At least one supplied expectation disagrees.
    Mismatch,
}

impl ReviewVerdict {
    /// Exit code matching `dhc-verify.mjs`: `0` for `match`, `2` for
    /// `incomplete`, `1` for `mismatch`.
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Match => 0,
            Self::Incomplete => 2,
            Self::Mismatch => 1,
        }
    }
}

/// Cryptographic signature checks completed for the supplied frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureStatus {
    /// All announced events verified.
    pub oracle: bool,
    /// All lender exits verified.
    pub lender: bool,
    /// All borrower exits verified.
    pub borrower: bool,
}

/// Local restart information verified using separately supplied pins.
/// The caller is responsible for freshness. An old matching pair can replay
/// an earlier stage after a storage rollback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExchangeStatus {
    /// Which participant supplied the authenticated local record.
    pub role: Role,
    /// Verified protocol progress, independent of the review verdict.
    pub stage: Stage,
    /// Whether the local exchange already contained a separate approval.
    pub local_approval_pinned: bool,
    /// SHA-256 digest of the verified transcript.
    pub transcript_sha256: String,
    /// Always false. The verifier has no authoritative history.
    pub rollback_protection: bool,
}

/// Structured in-process review report matching the JSON report printed by
/// `dhc-verify/verify.js` and `dhc-verify/dist/dhc-verify.mjs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewReport {
    /// Result relative to the supplied reference.
    pub verdict: ReviewVerdict,
    /// Which signatures were verified.
    pub signatures: SignatureStatus,
    /// Fields compared against local expectations.
    pub checked: Vec<String>,
    /// Fields that differ from local expectations.
    pub mismatches: Vec<String>,
    /// Missing required local fields.
    pub missing: Vec<String>,
    /// The local expectations.
    pub expected: Expectations,
    /// Additional fields with no independent expectation, even in optional mode.
    pub unreferenced: Vec<String>,
    /// The independently reconstructed contract.
    pub actual: VerifyPolicy,
    /// Messages verified for this report.
    pub stage: ReviewStage,
    /// Expected collateral transaction ID and output index.
    pub collateral_outpoint: String,
    /// Expected P2MR locking script in hex.
    pub collateral_script: String,
    /// Transaction IDs in exit order. Different witnesses can share an ID.
    pub exit_txids: Vec<String>,
    /// Scope of this offline review.
    pub limits: String,
    /// Which backup holders have signed this exact archive.
    pub evidence: Evidence,
    /// Local exchange information, available only for an HDKX transcript.
    pub exchange: Option<ExchangeStatus>,
}

impl VerifyPolicy {
    /// Pin an independently saved, previously approved offer ID for post-sign
    /// verification. Never copy an unreviewed offer ID from the archive under
    /// review.
    pub fn with_approved_offer_id(mut self, approved_offer_id: Digest) -> Self {
        self.offer_id = Some(hex::encode(approved_offer_id));
        self
    }

    /// Remove any pinned `offerId` to obtain a pre-sign review policy.
    pub fn without_offer_id(mut self) -> Self {
        self.offer_id = None;
        self
    }

    /// Validate the complete reference schema, key distinctness and satoshi amounts.
    pub fn validate(&self) -> Result<()> {
        Expectations::from(self).validate()
    }

    /// Serialize this policy as pretty-printed strict JSON accepted directly by
    /// `dhc-verify --policy <file>`.
    pub fn to_json_pretty(&self) -> Result<String> {
        self.validate()?;
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Serialize this policy as compact strict JSON accepted directly by
    /// `dhc-verify --policy <file>`.
    pub fn to_json_compact(&self) -> Result<String> {
        self.validate()?;
        Ok(serde_json::to_string(self)?)
    }

    /// Parse and validate a [`VerifyPolicy`] from JSON text.
    pub fn from_json_str(json: &str) -> Result<Self> {
        Self::from_json_slice(json.as_bytes())
    }

    /// Parse and validate a [`VerifyPolicy`] from UTF-8 JSON bytes.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= wire::MAX_FRAME_SIZE,
            "reference exceeds 4 MiB"
        );
        let policy: Self = serde_json::from_slice(bytes)?;
        policy.validate()?;
        Ok(policy)
    }
}
fn is_lower_hex_bytes(value: &str, byte_len: usize) -> bool {
    value.len() == byte_len * 2
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_non_empty_lower_hex(value: &str) -> bool {
    !value.is_empty()
        && value.len().is_multiple_of(2)
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_decimal_sats(field: &str, value: &str) -> Result<u64> {
    ensure!(
        !value.is_empty()
            && (value == "0"
                || (value.as_bytes()[0].is_ascii_digit()
                    && value.as_bytes()[0] != b'0'
                    && value.bytes().all(|b| b.is_ascii_digit()))),
        "{field} must be a canonical decimal string in sats"
    );
    value
        .parse::<u64>()
        .with_context(|| format!("{field} exceeds u64 range"))
}

fn validate_output_schema(label: &str, out: &ExpectedOutput) -> Result<()> {
    validate_decimal_sats(&format!("{label}.sats"), &out.sats)?;
    ensure!(
        is_non_empty_lower_hex(&out.script),
        "{label}.script must be non-empty even-length lowercase hex"
    );
    Ok(())
}

fn validate_funding_schema(funding: &ExpectedFunding) -> Result<()> {
    ensure!(
        !funding.inputs.is_empty(),
        "funding.inputs must contain at least one input"
    );
    for (idx, input) in funding.inputs.iter().enumerate() {
        let outpoint = OutPoint::from_str(&input.outpoint).with_context(|| {
            format!(
                "funding.inputs[{idx}].outpoint {:?} is invalid",
                input.outpoint
            )
        })?;
        ensure!(
            outpoint.to_string() == input.outpoint && !outpoint.is_null(),
            "funding.inputs[{idx}].outpoint must be canonical lowercase non-null '<txid>:<vout>'"
        );
        if let Some(sats) = &input.sats {
            validate_decimal_sats(&format!("funding.inputs[{idx}].sats"), sats)?;
        }
        if let Some(script) = &input.script {
            ensure!(
                is_non_empty_lower_hex(script),
                "funding.inputs[{idx}].script must be non-empty even-length lowercase hex"
            );
        }
    }
    for (idx, change) in funding.change.iter().enumerate() {
        validate_output_schema(&format!("funding.change[{idx}]"), change)?;
    }
    if let Some(fee) = &funding.fee_sats {
        validate_decimal_sats("funding.feeSats", fee)?;
    }
    Ok(())
}

/// Backup signatures verified against a single byte-exact archive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupStatus {
    /// The borrower acknowledged this archive.
    pub borrower: bool,
    /// The lender acknowledged this archive.
    pub lender: bool,
    /// The caller requested both acknowledgments or supplied at least one.
    pub required: bool,
}

/// Offline evidence separate from the expected agreement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    /// SHA-256 of the canonical complete archive, absent before Sign.
    pub archive_sha256: Option<String>,
    /// Evidence from backup holders, independent of exit signatures.
    pub backups: BackupStatus,
}

/// Group frame references only. Decoding and validation always use [wire].
#[derive(Default)]
struct Frames<'a> {
    offer: Option<&'a [u8]>,
    accept: Option<&'a [u8]>,
    sign: Option<&'a [u8]>,
    archive: Option<&'a [u8]>,
    acks: Vec<&'a [u8]>,
}

impl<'a> Frames<'a> {
    fn group(frames: &[&'a [u8]]) -> Result<Self> {
        ensure!(
            (1..=5).contains(&frames.len()),
            "expected one to five HDK frames"
        );
        let mut result = Self::default();
        for &raw in frames {
            // A routing hint only. Every frame below must pass its strict typed decoder.
            let slot = match wire::kind_hint(raw)? {
                Offer::KIND => &mut result.offer,
                Accept::KIND => &mut result.accept,
                Sign::KIND => &mut result.sign,
                Archive::KIND => &mut result.archive,
                BackupAck::KIND => {
                    ensure!(result.acks.len() < 2, "too many acknowledgments");
                    result.acks.push(raw);
                    continue;
                }
                other => bail!("unknown HDK message kind {other}"),
            };
            ensure!(slot.replace(raw).is_none(), "duplicate contract message");
        }
        if result.archive.is_some() {
            ensure!(
                result.offer.is_none() && result.accept.is_none() && result.sign.is_none(),
                "use an archive or its component messages"
            );
        } else {
            ensure!(result.offer.is_some(), "missing Offer");
            ensure!(
                result.sign.is_none() || result.accept.is_some(),
                "missing Accept"
            );
            ensure!(
                result.acks.is_empty() || result.sign.is_some(),
                "missing signed archive"
            );
        }
        Ok(result)
    }
}

impl VerifyPolicy {
    /// Project independently agreed terms into a full reference before an offer exists.
    /// The optional pair is ordered borrower then lender. Supply the other oracle
    /// keys in index order after the primary key in `terms`. Named events use
    /// `None` for the numeric width. No announcement or signature is required.
    ///
    /// This validates the terms and reference shape. The incoming offer must
    /// still provide the signed commitments for those keys, labels and event.
    pub fn from_terms(
        terms: &Terms,
        funding: Option<&Funding>,
        parties: Option<(PartyKeys, PartyKeys)>,
        additional: &[Key],
        threshold: u8,
        bits: Option<u8>,
    ) -> Result<Self> {
        if let Some(f) = funding {
            f.validate(terms, None)?;
        }
        Self::project(terms, funding, parties, additional, threshold, bits, None)
    }

    /// Derive a policy before approval from a proposal constructed locally from
    /// independently authenticated terms. Never use a peer offer as its own reference.
    pub fn from_local_offer(offer: &Offer) -> Result<Self> {
        offer.validate()?;
        Self::project_verified_offer(offer)
    }

    // The exchange or frame review already verified the signed announcements.
    fn project_verified_offer(offer: &Offer) -> Result<Self> {
        let additional: Vec<_> = offer.oracles().skip(1).map(|(key, _)| key).collect();
        Self::project(
            &offer.terms,
            offer.funding.as_ref(),
            Some((offer.borrower, offer.lender)),
            &additional,
            offer.threshold().try_into()?,
            offer.bits(),
            Some(offer),
        )
    }

    fn project(
        terms: &Terms,
        funding: Option<&Funding>,
        parties: Option<(PartyKeys, PartyKeys)>,
        additional: &[Key],
        threshold: u8,
        bits: Option<u8>,
        offer: Option<&Offer>,
    ) -> Result<Self> {
        terms.validate()?;
        terms.check_oracles(1 + additional.len(), threshold.into(), bits)?;
        let timestamps = offer.and_then(|o| o.timestamps.as_ref());
        let oracle_keys = std::iter::once(&terms.oracle)
            .chain(additional)
            .map(|k| hex::encode(k.0))
            .collect();
        let exits = terms
            .outcomes
            .iter()
            .map(|(label, outputs)| ExpectedExit {
                kind: ExpectedExitKind::Outcome,
                label: Some(label.clone()),
                lock_time: timestamps.map_or(0, |t| t.outcome_time),
                outputs: outputs.iter().map(ExpectedOutput::from_txout).collect(),
            })
            .chain(
                terms
                    .timeout
                    .iter()
                    .map(|t| (t.height, &t.outputs))
                    .chain(timestamps.map(|t| (t.refund_time, &t.refund_outputs)))
                    .map(|(time, outputs)| ExpectedExit {
                        kind: ExpectedExitKind::Timeout,
                        label: None,
                        lock_time: time,
                        outputs: outputs.iter().map(ExpectedOutput::from_txout).collect(),
                    }),
            )
            .collect();
        let policy = Self {
            oracle_keys,
            threshold,
            event_id: hex::encode(terms.event_id),
            locked_sats: terms.locked_sats.to_string(),
            exit_fee_sats: terms.exit_fee_sats.to_string(),
            offer_id: None,
            profile: terms.profile,
            bits,
            parties: parties.map(|(borrower, lender)| ExpectedParties {
                borrower: ExpectedPartyKeys::from_party(borrower),
                lender: ExpectedPartyKeys::from_party(lender),
            }),
            dlc: offer.and_then(|o| o.dlc.clone()),
            funding: ExpectedFunding::from_terms(terms, funding),
            exits,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Inspect one canonical archive or a complete prefix of Offer, Accept, Sign.
    /// Order does not matter. Supplying either signed backup acknowledgment
    /// requires both for a match. Use [Self::review_with_backups] to require
    /// both even if neither file was received.
    ///
    /// Invalid signatures or encodings are errors. Valid messages that disagree
    /// with local records return a [ReviewVerdict::Mismatch] report. Inspect
    /// [ReviewReport::verdict] even on success.
    pub fn review_frames(&self, frames: &[&[u8]]) -> Result<ReviewReport> {
        Expectations::from(self).review(frames, ReviewOptions::default())
    }

    /// Require both backup holders to acknowledge the exact signed archive.
    pub fn review_with_backups(&self, frames: &[&[u8]]) -> Result<ReviewReport> {
        Expectations::from(self).review(
            frames,
            ReviewOptions {
                require_backups: true,
                ..Default::default()
            },
        )
    }
}

impl Expectations {
    /// Parse any subset of the comparison fields. Reject unknown fields, duplicated
    /// keys, invalid amounts, and explicit nulls other than named-event width.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= wire::MAX_FRAME_SIZE,
            "reference exceeds 4 MiB"
        );
        let local: Self = serde_json::from_slice(bytes)?;
        local.validate()?;
        Ok(local)
    }

    /// Validate that every field obeys `dhc-verify`'s strict schema, formatting,
    /// key distinctness, and integer-string satoshi rules.
    pub fn validate(&self) -> Result<()> {
        let mut all_keys = BTreeSet::new();
        if let Some(keys) = &self.oracle_keys {
            ensure!(
                !keys.is_empty() && keys.len() <= MAX_ORACLES,
                "oracleKeys must contain between 1 and {MAX_ORACLES} keys"
            );
            for key in keys {
                ensure!(
                    is_lower_hex_bytes(key, 48),
                    "each oracleKey must be 96 lowercase hex characters"
                );
                ensure!(
                    all_keys.insert(key.as_str()),
                    "oracleKeys must contain distinct keys"
                );
            }
        }
        if let Some(threshold) = self.threshold {
            let count = self.oracle_keys.as_ref().map_or(MAX_ORACLES, Vec::len);
            ensure!(
                (1..=count).contains(&usize::from(threshold)),
                "invalid oracle threshold"
            );
        }
        if let Some(event_id) = &self.event_id {
            ensure!(
                is_lower_hex_bytes(event_id, 32),
                "eventId must be 64 lowercase hex characters"
            );
        }
        if let Some(offer_id) = &self.offer_id {
            ensure!(
                is_lower_hex_bytes(offer_id, 32),
                "offerId must be 64 lowercase hex characters"
            );
        }
        if let Some(v) = &self.locked_sats {
            validate_decimal_sats("lockedSats", v)?;
        }
        if let Some(v) = &self.exit_fee_sats {
            validate_decimal_sats("exitFeeSats", v)?;
        }
        if let Some(Some(bits)) = self.bits {
            ensure!(
                (1..=63).contains(&bits),
                "bits must be in 1..=63 when present"
            );
        }
        if let Some(parties) = &self.parties {
            for (role, key) in [
                ("borrower.exits", &parties.borrower.exits),
                ("borrower.joint", &parties.borrower.joint),
                ("lender.exits", &parties.lender.exits),
                ("lender.joint", &parties.lender.joint),
            ] {
                ensure!(
                    is_lower_hex_bytes(key, 48),
                    "parties.{role} must be 96 lowercase hex characters (48 bytes)"
                );
                ensure!(
                    all_keys.insert(key.as_str()),
                    "parties.{role} must be distinct from oracleKeys and all other party keys"
                );
            }
        }
        if let Some(source) = &self.dlc {
            source.validate()?;
        }
        if let Some(funding) = &self.funding {
            validate_funding_schema(funding)?;
        }
        let Some(exits) = &self.exits else {
            return Ok(());
        };
        ensure!(exits.len() >= 2, "exits must contain at least two entries");
        for (idx, exit) in exits.iter().enumerate() {
            match exit.kind {
                ExpectedExitKind::Outcome => {
                    let label = exit
                        .label
                        .as_deref()
                        .with_context(|| format!("exits[{idx}] outcome is missing label"))?;
                    ensure!(!label.is_empty(), "exits[{idx}] outcome label is empty");
                    ensure!(
                        exit.lock_time == 0
                            || bitcoin::absolute::LockTime::from_time(exit.lock_time).is_ok(),
                        "exits[{idx}] outcome lockTime must be 0 or a Unix timestamp"
                    );
                }
                ExpectedExitKind::Timeout => {
                    ensure!(
                        exit.label.is_none(),
                        "exits[{idx}] timeout exit must have label null"
                    );
                    ensure!(
                        exit.lock_time > 0,
                        "exits[{idx}] timeout lockTime must be positive"
                    );
                }
            }
            ensure!(
                !exit.outputs.is_empty(),
                "exits[{idx}] must have at least one output"
            );
            for (out_idx, out) in exit.outputs.iter().enumerate() {
                validate_output_schema(&format!("exits[{idx}].outputs[{out_idx}]"), out)?;
            }
        }
        Ok(())
    }

    /// Restore a saved exchange and compare the verified messages to independent
    /// terms. Supply the latest [Pins] from trusted storage. The pins cannot
    /// substitute for a missing field in this review's local expectations.
    /// A restored contract never authorizes a wallet action on its own.
    pub fn review_exchange(
        &self,
        bytes: &[u8],
        pins: Pins,
        options: ReviewOptions,
    ) -> Result<ReviewReport> {
        self.validate()?;
        let session = Exchange::restore(bytes, pins)?;
        let progress = session.stage();
        let (stage, borrower, lender) = match progress {
            Stage::Review | Stage::AwaitingAccept => (ReviewStage::Offer, false, false),
            Stage::AwaitingSign => (ReviewStage::OfferAccept, false, false),
            Stage::AwaitingBackups { borrower, lender } => {
                (ReviewStage::OfferAcceptSign, borrower, lender)
            }
            Stage::BackedUp => (ReviewStage::OfferAcceptSign, true, true),
        };
        let offer = session.offer();
        let id = offer.id()?;
        let mut evidence = Evidence {
            archive_sha256: None,
            backups: BackupStatus {
                borrower,
                lender,
                required: options.require_backups || borrower || lender,
            },
        };
        // Restore already authenticated all populated slots, including any acks.
        // A signed session owns a verified plan. Only partial sessions need a rebuild.
        let pending;
        let plan = if stage == ReviewStage::OfferAcceptSign {
            let ready = session.ready()?;
            evidence.archive_sha256 =
                Some(hex::encode(Sha256::digest(wire::encode(ready.archive())?)));
            &ready.plan
        } else {
            pending = Plan::new(offer, id)?;
            &pending
        };
        let mut report = self.compare(offer, id, plan, stage, evidence, options)?;
        report.exchange = Some(ExchangeStatus {
            role: pins.role,
            stage: progress,
            local_approval_pinned: pins.approved.is_some(),
            transcript_sha256: hex::encode(pins.transcript_sha256),
            rollback_protection: false,
        });
        Ok(report)
    }

    /// Authenticate one archive or a prefix of the three peer messages, optionally
    /// accompanied by backup acknowledgments. Inspect the report's verdict even
    /// when all signatures are valid. No local expectation comes from the peer.
    pub fn review(&self, raw: &[&[u8]], options: ReviewOptions) -> Result<ReviewReport> {
        self.validate()?;
        let frames = Frames::group(raw)?;
        let mut evidence = Evidence {
            archive_sha256: None,
            backups: BackupStatus {
                required: options.require_backups || !frames.acks.is_empty(),
                ..Default::default()
            },
        };
        // Derive an ID solely to bind the messages to one another. The independent
        // local approval is compared below and never filled in from this ID.
        let (archive, stage) = if let Some(frame) = frames.archive {
            (
                wire::decode_archive_unverified(frame)?,
                ReviewStage::Archive,
            )
        } else {
            let offer = wire::decode_offer(frames.offer.context("missing Offer")?)?;
            let id = offer.id()?;
            let accept = frames
                .accept
                .map(|raw| wire::decode::<Accept>(raw, id))
                .transpose()?;
            let Some(raw_sign) = frames.sign else {
                let request = external::accept_request(&offer, id)?;
                let stage = if let Some(accept) = accept {
                    request.verify(&accept)?;
                    ReviewStage::OfferAccept
                } else {
                    ReviewStage::Offer
                };
                return self.compare(&offer, id, &request.plan, stage, evidence, options);
            };
            (
                Archive {
                    offer,
                    accept: accept.context("missing Accept")?,
                    sign: wire::decode(raw_sign, id)?,
                },
                ReviewStage::OfferAcceptSign,
            )
        };
        let id = archive.offer.id()?;
        let ready = verify_signed_contract(archive, id)?;
        let canonical;
        let bytes = if let Some(frame) = frames.archive {
            frame
        } else {
            canonical = wire::encode(ready.archive())?;
            &canonical
        };
        evidence.archive_sha256 = Some(hex::encode(Sha256::digest(bytes)));
        for raw in frames.acks {
            let ack: BackupAck = wire::decode(raw, id)?;
            ack.verify(&ready)?;
            let seen = match ack.role {
                Role::Borrower => &mut evidence.backups.borrower,
                Role::Lender => &mut evidence.backups.lender,
            };
            ensure!(!*seen, "duplicate acknowledgment role");
            *seen = true;
        }
        self.compare(ready.offer(), id, &ready.plan, stage, evidence, options)
    }

    fn compare(
        &self,
        offer: &Offer,
        id: Digest,
        plan: &Plan,
        stage: ReviewStage,
        mut evidence: Evidence,
        options: ReviewOptions,
    ) -> Result<ReviewReport> {
        evidence.backups.required |= offer.dlc.is_some();
        let signatures = SignatureStatus {
            oracle: true,
            lender: stage != ReviewStage::Offer,
            borrower: matches!(stage, ReviewStage::OfferAcceptSign | ReviewStage::Archive),
        };
        let mut actual = VerifyPolicy::project_verified_offer(offer)?;
        actual.offer_id = Some(hex::encode(id));
        let collateral_outpoint = OutPoint::new(plan.funding.compute_txid(), 0).to_string();
        let collateral_script = hex::encode(plan.funding.output[0].script_pubkey.as_bytes());
        let exit_txids = plan
            .exits
            .iter()
            .map(|tx| tx.compute_txid().to_string())
            .collect();
        let mut checked = Vec::with_capacity(11);
        let mut mismatches = Vec::new();
        let mut missing = Vec::new();
        let mut unreferenced = Vec::new();
        // Order matches the portable verifier and is stable across JSON key ordering.
        let mut check_field = |name: &str, equal: Option<bool>, required: bool| {
            if let Some(equal) = equal {
                checked.push(name.to_owned());
                if !equal {
                    mismatches.push(name.to_owned());
                }
            } else {
                if !required {
                    unreferenced.push(name.to_owned());
                }
                if required || options.require_terms || offer.timestamps.is_some() {
                    missing.push(name.to_owned());
                }
            }
        };
        check_field(
            "oracleKeys",
            self.oracle_keys.as_ref().map(|v| v == &actual.oracle_keys),
            true,
        );
        check_field(
            "threshold",
            self.threshold.as_ref().map(|v| v == &actual.threshold),
            true,
        );
        check_field(
            "eventId",
            self.event_id.as_ref().map(|v| v == &actual.event_id),
            true,
        );
        check_field(
            "lockedSats",
            self.locked_sats.as_ref().map(|v| v == &actual.locked_sats),
            true,
        );
        check_field(
            "exitFeeSats",
            self.exit_fee_sats
                .as_ref()
                .map(|v| v == &actual.exit_fee_sats),
            true,
        );
        check_field(
            "offerId",
            self.offer_id
                .as_ref()
                .map(|v| Some(v) == actual.offer_id.as_ref()),
            true,
        );
        check_field(
            "profile",
            self.profile.as_ref().map(|v| v == &actual.profile),
            false,
        );
        check_field("bits", self.bits.as_ref().map(|v| v == &actual.bits), false);
        check_field(
            "parties",
            self.parties
                .as_ref()
                .map(|v| Some(v) == actual.parties.as_ref()),
            false,
        );
        check_field(
            "funding",
            self.funding.as_ref().map(|v| v == &actual.funding),
            false,
        );
        check_field(
            "exits",
            self.exits.as_ref().map(|v| v == &actual.exits),
            false,
        );
        if actual.dlc.is_some() || self.dlc.is_some() {
            check_field(
                "dlc",
                self.dlc.as_ref().map(|v| Some(v) == actual.dlc.as_ref()),
                true,
            );
        }
        let verdict = if !mismatches.is_empty() {
            ReviewVerdict::Mismatch
        } else if !missing.is_empty()
            || !signatures.borrower
            || (evidence.backups.required
                && !(evidence.backups.borrower && evidence.backups.lender))
        {
            ReviewVerdict::Incomplete
        } else {
            ReviewVerdict::Match
        };

        Ok(ReviewReport {
            exchange: None,
            evidence,
            verdict,
            signatures,
            checked,
            mismatches,
            missing,
            expected: self.clone(),
            unreferenced,
            actual,
            stage,
            collateral_outpoint,
            collateral_script,
            exit_txids,
            limits: HDK_VERIFY_LIMITS.to_owned(),
        })
    }
}
