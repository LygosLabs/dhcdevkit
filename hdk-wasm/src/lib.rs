#![forbid(unsafe_code)]

//! Portable offline WebAssembly cryptographic verifier for HDK v1 frames.
//!
//! Verification only: no RNG, no key material, no signing, and no networking.
//! Every frame decode, SHRINCS signature check, P2MR derivation, backup
//! acknowledgment check, recovery coin check, settlement transaction assembly,
//! spend classification, and cooperative close verification delegates directly
//! to `hdk` (`default-features = false`) and `hdk::bitcoin`.
//!
//! Experimental SHRINCSnet regtest only. Offline signature verification never
//! establishes Bitcoin chain inclusion, unspent UTXO status, funding transaction
//! signatures, timelock maturity, relay fee policy, key authentication, or
//! remote backup durability.

mod positions;

use anyhow::Error as AnyhowError;
use hdk::{
    bitcoin::{
        Address, Amount, Network, OutPoint, ScriptBuf, Transaction, TxOut,
        address::AddressData,
        consensus::encode::{deserialize, serialize, serialize_hex},
    },
    contract::{
        Accept, Archive, ContractError, Offer, Sign, VerifiedContract,
        claim::Claim,
        delivery::{BackupAck, Role},
        events::Receipt,
        external::{self, Exit},
        spend::Spend,
        verify_signed_contract,
    },
    oracle::Digest,
    p2mr::Profile,
    recovery::{
        BUNDLE_VERSION, Error as RecoveryError, Network as RecoveryNetwork, OpenAnchor,
        RecoveredContract, RecoveryBundle,
    },
    wire,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::str::FromStr;
use wasm_bindgen::prelude::*;

const BACKUP_CONTEXT: &str = "hdk/regtest/backup/v1";

#[derive(Serialize)]
struct WasmErrorPayload<'a> {
    code: &'a str,
    message: String,
}

struct WasmErr {
    code: &'static str,
    message: String,
}

// Preserve the public JS codes across the more granular Rust errors.
// Wire and coin failures are classified at their respective boundaries.
impl From<ContractError> for WasmErr {
    fn from(err: ContractError) -> Self {
        match err {
            ContractError::InvalidAttestation(_) | ContractError::TimeoutUnavailable => {
                Self::settlement(err)
            }
            _ => Self::verification(err),
        }
    }
}

impl WasmErr {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn invalid_input(message: impl Into<String>) -> Self {
        Self::new("INVALID_INPUT", message)
    }

    fn wire(err: AnyhowError) -> Self {
        Self::new("WIRE_DECODE_FAILED", format!("{err:#}"))
    }

    fn verification(err: impl std::fmt::Display) -> Self {
        Self::new("VERIFICATION_FAILED", format!("{err:#}"))
    }

    fn recovery(err: AnyhowError) -> Self {
        let message = format!("{err:#}");
        let code = if err.is::<hdk::contract::CoinMismatch>() {
            "RECOVERY_MISMATCH"
        } else if err.is::<wire::Error>() {
            "WIRE_DECODE_FAILED"
        } else if let Some(rec_err) = err.downcast_ref::<RecoveryError>() {
            match rec_err {
                RecoveryError::NetworkMismatch { .. }
                | RecoveryError::ChecksumMismatch { .. }
                | RecoveryError::OfferIdMismatch { .. }
                | RecoveryError::InvalidFundingTx => "RECOVERY_MISMATCH",
                _ => "RECOVERY_BUNDLE_FAILED",
            }
        } else {
            "VERIFICATION_FAILED"
        };
        Self::new(code, message)
    }

    fn settlement(err: impl std::fmt::Display) -> Self {
        Self::new("SETTLEMENT_FAILED", format!("{err:#}"))
    }

    fn spend(err: AnyhowError) -> Self {
        Self::new("SPEND_IDENTIFICATION_FAILED", format!("{err:#}"))
    }

    fn cooperative_close(err: AnyhowError) -> Self {
        Self::new("COOPERATIVE_CLOSE_FAILED", format!("{err:#}"))
    }

    fn tx_decode(message: impl Into<String>) -> Self {
        Self::new("TX_DECODE_FAILED", message)
    }

    fn into_js(self) -> JsValue {
        let payload = WasmErrorPayload {
            code: self.code,
            message: self.message,
        };
        let encoded = serde_json::to_string(&payload).unwrap_or_else(|_| {
            format!(
                "{{\"code\":\"{}\",\"message\":\"serialization error\"}}",
                payload.code
            )
        });
        JsValue::from_str(&encoded)
    }
}

type WasmResult<T> = Result<T, WasmErr>;

fn to_js_json<T: Serialize>(value: &T) -> Result<String, JsValue> {
    serde_json::to_string(value)
        .map_err(|e| WasmErr::new("INTERNAL_SERIALIZATION_ERROR", e.to_string()).into_js())
}

fn parse_digest(bytes: &[u8], name: &str) -> WasmResult<Digest> {
    bytes.try_into().map_err(|_| {
        WasmErr::invalid_input(format!(
            "{name} must be exactly 32 bytes, received {} bytes",
            bytes.len()
        ))
    })
}

fn parse_optional_digest(bytes: Option<Vec<u8>>, name: &str) -> WasmResult<Option<Digest>> {
    bytes
        .as_deref()
        .map(|raw| parse_digest(raw, name))
        .transpose()
}

fn parse_tx_bytes(bytes: &[u8], label: &str) -> WasmResult<Transaction> {
    if bytes.is_empty() {
        return Err(WasmErr::tx_decode(format!(
            "{label} transaction bytes must not be empty"
        )));
    }
    deserialize::<Transaction>(bytes)
        .map_err(|e| WasmErr::tx_decode(format!("invalid {label} transaction bytes: {e}")))
}

fn parse_script_pubkey_hex(script_pubkey_hex: &str, label: &str) -> WasmResult<ScriptBuf> {
    let script_bytes = hex::decode(script_pubkey_hex)
        .map_err(|e| WasmErr::invalid_input(format!("invalid {label} hex: {e}")))?;
    if script_bytes.is_empty() {
        return Err(WasmErr::invalid_input(format!(
            "{label} hex must not be empty"
        )));
    }
    Ok(ScriptBuf::from_bytes(script_bytes))
}

fn parse_explicit_coin(
    expected_outpoint: &str,
    expected_value_sats: &str,
    expected_script_pubkey_hex: &str,
) -> WasmResult<(OutPoint, TxOut)> {
    let outpoint = OutPoint::from_str(expected_outpoint).map_err(|e| {
        WasmErr::invalid_input(format!(
            "invalid expected outpoint {expected_outpoint:?}: {e}"
        ))
    })?;
    if outpoint.to_string() != expected_outpoint {
        return Err(WasmErr::invalid_input(format!(
            "expected outpoint must be canonical lowercase '<txid>:<vout>', got {expected_outpoint:?}"
        )));
    }
    let value_sats = expected_value_sats.parse::<u64>().map_err(|e| {
        WasmErr::invalid_input(format!(
            "invalid expected value_sats {expected_value_sats:?}: {e}"
        ))
    })?;
    let script_pubkey =
        parse_script_pubkey_hex(expected_script_pubkey_hex, "expected script_pubkey")?;
    let coin = TxOut {
        value: Amount::from_sat(value_sats),
        script_pubkey,
    };
    Ok((outpoint, coin))
}

fn extract_funding_anchor(funding_tx_bytes: &[u8]) -> WasmResult<(OutPoint, TxOut)> {
    let tx = parse_tx_bytes(funding_tx_bytes, "funding")?;
    let coin = tx
        .output
        .first()
        .ok_or_else(|| WasmErr::tx_decode("funding transaction has no output 0"))?
        .clone();
    let outpoint = OutPoint::new(tx.compute_txid(), 0);
    Ok((outpoint, coin))
}

fn verified_archive(archive_frame: &[u8], approved: Digest) -> WasmResult<VerifiedContract> {
    let archive = wire::decode(archive_frame, approved).map_err(WasmErr::wire)?;
    verify_signed_contract(archive, approved).map_err(Into::into)
}

fn restore_canonical_archive(
    archive_frame: &[u8],
    approved: Digest,
    outpoint: OutPoint,
    coin: &TxOut,
) -> WasmResult<VerifiedContract> {
    VerifiedContract::restore_pinned(archive_frame, approved, outpoint, coin)
        .map_err(WasmErr::recovery)
}

fn build_open_anchor_with_coin(
    approved_offer_id: &[u8],
    expected_outpoint: &str,
    expected_value_sats: &str,
    expected_script_pubkey_hex: &str,
    expected_bundle_sha256: Option<Vec<u8>>,
) -> WasmResult<(OpenAnchor, bool)> {
    let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
    let (outpoint, coin) = parse_explicit_coin(
        expected_outpoint,
        expected_value_sats,
        expected_script_pubkey_hex,
    )?;
    let expected_sha256 = parse_optional_digest(
        expected_bundle_sha256,
        "expectedAnchor.expectedBundleSha256",
    )?;
    let pin_checked = expected_sha256.is_some();
    let mut anchor = OpenAnchor::new(
        RecoveryNetwork::ExperimentalRegtest,
        approved,
        outpoint,
        coin,
    );
    if let Some(digest) = expected_sha256 {
        anchor = anchor.with_sha256(digest);
    }
    Ok((anchor, pin_checked))
}

fn build_open_anchor_with_funding_tx(
    approved_offer_id: &[u8],
    funding_tx_bytes: &[u8],
    expected_bundle_sha256: Option<Vec<u8>>,
) -> WasmResult<(OpenAnchor, bool)> {
    let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
    let funding_tx = parse_tx_bytes(funding_tx_bytes, "funding")?;
    let expected_sha256 = parse_optional_digest(
        expected_bundle_sha256,
        "expectedAnchor.expectedBundleSha256",
    )?;
    let pin_checked = expected_sha256.is_some();
    let mut anchor =
        OpenAnchor::from_funding_tx(RecoveryNetwork::ExperimentalRegtest, approved, &funding_tx)
            .map_err(|e| {
                WasmErr::tx_decode(format!("invalid funding transaction anchor: {e:#}"))
            })?;
    if let Some(digest) = expected_sha256 {
        anchor = anchor.with_sha256(digest);
    }
    Ok((anchor, pin_checked))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CloseOutputInput {
    value_sats: String,
    script_pubkey_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CloseProposalInput {
    outputs: Vec<CloseOutputInput>,
    fee_sats: String,
}

fn parse_close_proposal(proposal_json: &str) -> WasmResult<(Vec<TxOut>, u64)> {
    let input: CloseProposalInput = serde_json::from_str(proposal_json).map_err(|e| {
        WasmErr::invalid_input(format!("invalid cooperative close proposal JSON: {e}"))
    })?;
    let fee_sats = input.fee_sats.parse::<u64>().map_err(|e| {
        WasmErr::invalid_input(format!(
            "invalid proposal fee_sats {:?}: {e}",
            input.fee_sats
        ))
    })?;
    let mut outputs = Vec::with_capacity(input.outputs.len());
    for (index, out) in input.outputs.iter().enumerate() {
        let value_sats = out.value_sats.parse::<u64>().map_err(|e| {
            WasmErr::invalid_input(format!(
                "invalid proposal outputs[{index}].value_sats {:?}: {e}",
                out.value_sats
            ))
        })?;
        let script_bytes = hex::decode(&out.script_pubkey_hex).map_err(|e| {
            WasmErr::invalid_input(format!(
                "invalid proposal outputs[{index}].script_pubkey_hex: {e}"
            ))
        })?;
        outputs.push(TxOut {
            value: Amount::from_sat(value_sats),
            script_pubkey: ScriptBuf::from_bytes(script_bytes),
        });
    }
    Ok((outputs, fee_sats))
}

fn profile_str(profile: Profile) -> &'static str {
    match profile {
        Profile::Typed => "typed",
        Profile::HashCover => "hash-cover",
    }
}

fn profile_context(profile: Profile) -> &'static str {
    match profile {
        Profile::Typed => "",
        Profile::HashCover => "bitcoin/tapscript",
    }
}

fn role_str(role: Role) -> &'static str {
    match role {
        Role::Borrower => "borrower",
        Role::Lender => "lender",
    }
}

fn archive_digest(ready: &VerifiedContract) -> WasmResult<(String, usize)> {
    let canonical = wire::encode(ready.archive()).map_err(WasmErr::wire)?;
    let digest = Sha256::digest(&canonical);
    Ok((hex::encode(digest), canonical.len()))
}

#[derive(Serialize)]
struct TxOutDto {
    index: usize,
    value_sats: String,
    script_pubkey_hex: String,
}

#[derive(Serialize)]
struct OutpointDto {
    txid: String,
    vout: u32,
    outpoint: String,
}

#[derive(Serialize)]
struct PartyKeysDto {
    exits: String,
    joint: String,
}

#[derive(Serialize)]
struct PartiesDto {
    borrower: PartyKeysDto,
    lender: PartyKeysDto,
}

#[derive(Serialize)]
struct OraclePolicyDto {
    kind: &'static str,
    threshold: u8,
    oracle_count: usize,
    bits: Option<u8>,
    oracle_keys: Vec<String>,
}

#[derive(Serialize)]
struct PlannedExitDto {
    index: usize,
    kind: &'static str,
    label: Option<String>,
    lock_time: u32,
    unsigned_txid: String,
    signing_message_hex: String,
    outputs: Vec<TxOutDto>,
}

#[derive(Serialize)]
struct VerifiedOfferDto {
    offer_id: String,
    pinned_offer_id_checked: bool,
    profile: &'static str,
    signing_context: &'static str,
    event_id: String,
    source_outpoint: String,
    locked_sats: String,
    exit_fee_sats: String,
    parties: PartiesDto,
    oracle_policy: OraclePolicyDto,
    funding_txid: String,
    funding_tx_hex: String,
    collateral_outpoint: OutpointDto,
    collateral_output: TxOutDto,
    exit_count: usize,
    outcome_labels: Vec<String>,
    timeout_height: Option<u32>,
    outcome_time: u32,
    refund_time: Option<u32>,
    dlc: Option<hdk::contract::upgrade::DlcSource>,
    exits: Vec<PlannedExitDto>,
}

#[derive(Serialize)]
struct VerifiedAcceptDto {
    offer_id: String,
    profile: &'static str,
    signing_context: &'static str,
    event_id: String,
    locked_sats: String,
    exit_fee_sats: String,
    parties: PartiesDto,
    oracle_policy: OraclePolicyDto,
    funding_txid: String,
    funding_tx_hex: String,
    collateral_outpoint: OutpointDto,
    collateral_output: TxOutDto,
    exit_count: usize,
    outcome_labels: Vec<String>,
    timeout_height: Option<u32>,
    outcome_time: u32,
    refund_time: Option<u32>,
    dlc: Option<hdk::contract::upgrade::DlcSource>,
    lender_signature_count: usize,
}

#[derive(Serialize)]
struct VerifiedContractDto {
    offer_id: String,
    archive_sha256: String,
    archive_byte_length: usize,
    profile: &'static str,
    signing_context: &'static str,
    event_id: String,
    locked_sats: String,
    exit_fee_sats: String,
    parties: PartiesDto,
    oracle_policy: OraclePolicyDto,
    funding_txid: String,
    funding_tx_hex: String,
    collateral_outpoint: OutpointDto,
    collateral_output: TxOutDto,
    exit_count: usize,
    outcome_labels: Vec<String>,
    timeout_height: Option<u32>,
    outcome_time: u32,
    refund_time: Option<u32>,
    dlc: Option<hdk::contract::upgrade::DlcSource>,
    lender_signature_count: usize,
    borrower_signature_count: usize,
}

#[derive(Serialize)]
struct VerifiedBackupAckDto {
    offer_id: String,
    archive_sha256: String,
    role: &'static str,
    signer_joint_key: String,
    backup_context: &'static str,
    collateral_outpoint: OutpointDto,
}

#[derive(Serialize)]
struct VerifiedBackupAcksDto {
    offer_id: String,
    archive_sha256: String,
    backup_context: &'static str,
    borrower_joint_key: String,
    lender_joint_key: String,
    collateral_outpoint: OutpointDto,
    contract: VerifiedContractDto,
}

#[derive(Serialize)]
struct RestoredContractDto {
    anchor_mode: &'static str,
    matched_outpoint: OutpointDto,
    matched_coin: TxOutDto,
    contract: VerifiedContractDto,
}

#[derive(Serialize)]
struct VerifiedRecoveryBundleDto {
    offer_id: String,
    bundle_version: u8,
    network: String,
    bundle_sha256: String,
    bundle_byte_length: usize,
    bundle_sha256_pin_checked: bool,
    anchor_mode: &'static str,
    matched_outpoint: OutpointDto,
    matched_coin: TxOutDto,
    archive_sha256: String,
    archive_byte_length: usize,
    archive_frame_hex: String,
    bundle_funding_tx_hex: String,
    contract: VerifiedContractDto,
}

#[derive(Serialize)]
struct SettledRecoveryBundleDto {
    bundle_version: u8,
    network: String,
    bundle_sha256: String,
    bundle_byte_length: usize,
    bundle_sha256_pin_checked: bool,
    #[serde(flatten)]
    settled: SettledExitDto,
}

#[derive(Serialize)]
struct TxInputDto {
    index: usize,
    txid: String,
    vout: u32,
    outpoint: String,
    sequence: u32,
    witness_item_count: usize,
}

#[derive(Serialize)]
struct NumericIntervalDto {
    prefix: String,
    first: String,
    last: String,
}

#[derive(Serialize)]
struct SettledExitDto {
    offer_id: String,
    archive_sha256: String,
    profile: &'static str,
    anchor_mode: &'static str,
    collateral_outpoint: OutpointDto,
    collateral_output: TxOutDto,
    receipt_kind: &'static str,
    outcome_label: Option<String>,
    matched_oracles: Vec<usize>,
    numeric_interval: Option<NumericIntervalDto>,
    txid: String,
    wtxid: String,
    byte_length: usize,
    vbytes: usize,
    weight: u64,
    lock_time: u32,
    fee_sats: String,
    tx_hex: String,
    inputs: Vec<TxInputDto>,
    outputs: Vec<TxOutDto>,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum SpendDto {
    Outcome {
        label: String,
        oracles: Vec<usize>,
    },
    Numeric {
        prefix: String,
        first: String,
        last: String,
        oracles: Vec<usize>,
    },
    Timeout {
        height: u32,
    },
    TimedRefund {
        timestamp: u32,
    },
    Splice {
        successor_offer_id: String,
        input_index: usize,
    },
}

#[derive(Serialize)]
struct IdentifiedSpendDto {
    offer_id: String,
    anchor_mode: &'static str,
    collateral_outpoint: OutpointDto,
    spend_txid: String,
    spend_wtxid: String,
    spend: SpendDto,
}

#[derive(Serialize)]
struct VerifiedCooperativeCloseDto {
    offer_id: String,
    archive_sha256: String,
    profile: &'static str,
    signing_context: &'static str,
    anchor_mode: &'static str,
    collateral_outpoint: OutpointDto,
    collateral_output: TxOutDto,
    borrower_joint_key: String,
    lender_joint_key: String,
    txid: String,
    wtxid: String,
    byte_length: usize,
    vbytes: usize,
    weight: u64,
    lock_time: u32,
    fee_sats: String,
    tx_hex: String,
    inputs: Vec<TxInputDto>,
    outputs: Vec<TxOutDto>,
}

#[derive(Serialize)]
struct InspectedFundingTxDto {
    txid: String,
    wtxid: String,
    byte_length: usize,
    vbytes: usize,
    weight: u64,
    input_count: usize,
    output_count: usize,
    collateral_outpoint: OutpointDto,
    collateral_output: TxOutDto,
}

fn tx_out_dto(index: usize, out: &TxOut) -> TxOutDto {
    TxOutDto {
        index,
        value_sats: out.value.to_sat().to_string(),
        script_pubkey_hex: hex::encode(out.script_pubkey.as_bytes()),
    }
}

fn outpoint_dto(op: OutPoint) -> OutpointDto {
    OutpointDto {
        txid: op.txid.to_string(),
        vout: op.vout,
        outpoint: op.to_string(),
    }
}

fn tx_inputs_dto(tx: &Transaction) -> Vec<TxInputDto> {
    tx.input
        .iter()
        .enumerate()
        .map(|(index, txin)| TxInputDto {
            index,
            txid: txin.previous_output.txid.to_string(),
            vout: txin.previous_output.vout,
            outpoint: txin.previous_output.to_string(),
            sequence: txin.sequence.0,
            witness_item_count: txin.witness.len(),
        })
        .collect()
}

fn tx_outputs_dto(tx: &Transaction) -> Vec<TxOutDto> {
    tx.output
        .iter()
        .enumerate()
        .map(|(index, out)| tx_out_dto(index, out))
        .collect()
}

fn parties_dto(offer: &Offer) -> PartiesDto {
    PartiesDto {
        borrower: PartyKeysDto {
            exits: hex::encode(offer.borrower.exits.0),
            joint: hex::encode(offer.borrower.joint.0),
        },
        lender: PartyKeysDto {
            exits: hex::encode(offer.lender.exits.0),
            joint: hex::encode(offer.lender.joint.0),
        },
    }
}

fn oracle_policy_dto(offer: &Offer) -> OraclePolicyDto {
    let mut oracle_keys = vec![hex::encode(offer.terms.oracle.0)];
    if let Some(policy) = &offer.policy {
        oracle_keys.extend(policy.additional.iter().map(|(k, _)| hex::encode(k.0)));
    }
    let threshold = offer.policy.as_ref().map_or(1, |p| p.threshold);
    let bits = offer.policy.as_ref().and_then(|p| p.bits);
    OraclePolicyDto {
        kind: if bits.is_some() {
            "numeric"
        } else {
            "enumerated"
        },
        threshold,
        oracle_count: oracle_keys.len(),
        bits,
        oracle_keys,
    }
}

fn verified_contract_dto(ready: &VerifiedContract) -> WasmResult<VerifiedContractDto> {
    let archive = ready.archive();
    let offer = &archive.offer;
    let terms = &offer.terms;
    let funding = ready.funding();
    let outpoint = ready.outpoint();
    let (archive_sha256, archive_byte_length) = archive_digest(ready)?;

    Ok(VerifiedContractDto {
        offer_id: hex::encode(ready.id()),
        archive_sha256,
        archive_byte_length,
        profile: profile_str(terms.profile),
        signing_context: profile_context(terms.profile),
        event_id: hex::encode(terms.event_id),
        locked_sats: terms.locked_sats.to_string(),
        exit_fee_sats: terms.exit_fee_sats.to_string(),
        parties: parties_dto(offer),
        oracle_policy: oracle_policy_dto(offer),
        funding_txid: outpoint.txid.to_string(),
        funding_tx_hex: serialize_hex(funding),
        collateral_outpoint: outpoint_dto(outpoint),
        collateral_output: tx_out_dto(0, &funding.output[0]),
        exit_count: offer.exit_count(),
        outcome_labels: terms.outcomes.keys().cloned().collect(),
        timeout_height: terms.timeout.as_ref().map(|t| t.height),
        outcome_time: offer.outcome_lock_time().to_consensus_u32(),
        refund_time: offer.timestamps.as_ref().map(|t| t.refund_time),
        dlc: offer.dlc.clone(),
        lender_signature_count: archive.accept.lender.len(),
        borrower_signature_count: archive.sign.borrower.len(),
    })
}

fn settled_exit_dto(
    ready: &VerifiedContract,
    approved: Digest,
    anchor_mode: &'static str,
    receipt: &Receipt,
    tx: Transaction,
) -> WasmResult<SettledExitDto> {
    let receipt_kind = match receipt {
        Receipt::Event { .. } => "event",
        Receipt::Quorum { .. } => "quorum",
        Receipt::Numeric { .. } => "numeric",
        Receipt::Timeout => "timeout",
    };
    // Reuse HDK's own spend verifier as an exact self-check and to extract the matched label/interval.
    let spend = ready
        .identify_spend(&tx, None)
        .map_err(WasmErr::settlement)?;
    let (outcome_label, matched_oracles, numeric_interval) = match spend {
        Spend::Outcome { label, oracles } => (Some(label), oracles, None),
        Spend::Numeric {
            prefix,
            first,
            last,
            oracles,
        } => (
            Some(prefix.clone()),
            oracles,
            Some(NumericIntervalDto {
                prefix,
                first: first.to_string(),
                last: last.to_string(),
            }),
        ),
        Spend::Timeout { .. } | Spend::TimedRefund { .. } => (None, Vec::new(), None),
        Spend::Splice { .. } => {
            return Err(WasmErr::new(
                "SETTLEMENT_FAILED",
                "unexpected splice classification for settled exit transaction",
            ));
        }
    };

    let raw_bytes = serialize(&tx);
    let tx_hex = hex::encode(&raw_bytes);
    let (archive_sha256, _) = archive_digest(ready)?;
    let outpoint = ready.outpoint();
    let funding_coin = &ready.funding().output[0];
    let terms = &ready.archive().offer.terms;

    let inputs = tx_inputs_dto(&tx);
    let outputs = tx_outputs_dto(&tx);

    Ok(SettledExitDto {
        offer_id: hex::encode(approved),
        archive_sha256,
        profile: profile_str(terms.profile),
        anchor_mode,
        collateral_outpoint: outpoint_dto(outpoint),
        collateral_output: tx_out_dto(0, funding_coin),
        receipt_kind,
        outcome_label,
        matched_oracles,
        numeric_interval,
        txid: tx.compute_txid().to_string(),
        wtxid: tx.compute_wtxid().to_string(),
        byte_length: raw_bytes.len(),
        vbytes: tx.vsize(),
        weight: tx.weight().to_wu(),
        lock_time: tx.lock_time.to_consensus_u32(),
        fee_sats: terms.exit_fee_sats.to_string(),
        tx_hex,
        inputs,
        outputs,
    })
}

fn settle_impl(
    ready: &VerifiedContract,
    approved: Digest,
    anchor_mode: &'static str,
    receipt_json: &[u8],
) -> WasmResult<SettledExitDto> {
    let receipt: Receipt = serde_json::from_slice(receipt_json)
        .map_err(|e| WasmErr::settlement(anyhow::anyhow!("invalid receipt JSON: {e}")))?;
    let tx = receipt.settle(ready)?;
    settled_exit_dto(ready, approved, anchor_mode, &receipt, tx)
}

fn verified_recovery_bundle_dto(
    recovered: &RecoveredContract,
    bundle_bytes: &[u8],
    anchor: &OpenAnchor,
    anchor_mode: &'static str,
    bundle_sha256_pin_checked: bool,
) -> WasmResult<VerifiedRecoveryBundleDto> {
    let offer_id = recovered.offer_id();
    let bundle = recovered.bundle();
    let archive_frame = bundle.archive_frame();
    let contract = verified_contract_dto(recovered.ready())?;

    Ok(VerifiedRecoveryBundleDto {
        offer_id: hex::encode(offer_id),
        bundle_version: BUNDLE_VERSION,
        network: recovered.network().to_string(),
        bundle_sha256: hex::encode(Sha256::digest(bundle_bytes)),
        bundle_byte_length: bundle_bytes.len(),
        bundle_sha256_pin_checked,
        anchor_mode,
        matched_outpoint: outpoint_dto(anchor.outpoint),
        matched_coin: tx_out_dto(0, &anchor.coin),
        archive_sha256: hex::encode(bundle.archive_sha256()),
        archive_byte_length: archive_frame.len(),
        archive_frame_hex: hex::encode(archive_frame),
        bundle_funding_tx_hex: serialize_hex(recovered.funding_tx()),
        contract,
    })
}

fn settle_recovery_bundle_impl(
    recovered: &RecoveredContract,
    bundle_bytes: &[u8],
    anchor_mode: &'static str,
    bundle_sha256_pin_checked: bool,
    receipt_json: &[u8],
) -> WasmResult<SettledRecoveryBundleDto> {
    let receipt: Receipt = serde_json::from_slice(receipt_json)
        .map_err(|e| WasmErr::settlement(anyhow::anyhow!("invalid receipt JSON: {e}")))?;
    let tx = recovered.settle(&receipt).map_err(WasmErr::settlement)?;
    let settled = settled_exit_dto(
        recovered.ready(),
        recovered.offer_id(),
        anchor_mode,
        &receipt,
        tx,
    )?;
    Ok(SettledRecoveryBundleDto {
        bundle_version: BUNDLE_VERSION,
        network: recovered.network().to_string(),
        bundle_sha256: hex::encode(Sha256::digest(bundle_bytes)),
        bundle_byte_length: bundle_bytes.len(),
        bundle_sha256_pin_checked,
        settled,
    })
}

fn identify_spend_impl(
    ready: &VerifiedContract,
    approved: Digest,
    anchor_mode: &'static str,
    spend_tx_bytes: &[u8],
    successor_archive_frame: Option<&[u8]>,
    successor_approved_offer_id: Option<&[u8]>,
) -> WasmResult<IdentifiedSpendDto> {
    let spend_tx = parse_tx_bytes(spend_tx_bytes, "spend")?;
    let successor_ready = match (successor_archive_frame, successor_approved_offer_id) {
        (Some(frame), Some(id_bytes)) => {
            let succ_id = parse_digest(id_bytes, "successorApprovedOfferId")?;
            let succ_coin = spend_tx.output.first().ok_or_else(|| {
                WasmErr::tx_decode("spend transaction has no output 0 for successor")
            })?;
            let succ_outpoint = OutPoint::new(spend_tx.compute_txid(), 0);
            Some(restore_canonical_archive(
                frame,
                succ_id,
                succ_outpoint,
                succ_coin,
            )?)
        }
        (Some(_), None) => {
            return Err(WasmErr::invalid_input(
                "successorApprovedOfferId is required when successorArchiveFrame is provided",
            ));
        }
        (None, Some(_)) => {
            return Err(WasmErr::invalid_input(
                "successorArchiveFrame is required when successorApprovedOfferId is provided",
            ));
        }
        (None, None) => None,
    };

    let spend = ready
        .identify_spend(&spend_tx, successor_ready.as_ref())
        .map_err(WasmErr::spend)?;

    let spend_dto = match spend {
        Spend::Outcome { label, oracles } => SpendDto::Outcome { label, oracles },
        Spend::Numeric {
            prefix,
            first,
            last,
            oracles,
        } => SpendDto::Numeric {
            prefix,
            first: first.to_string(),
            last: last.to_string(),
            oracles,
        },
        Spend::Timeout { height } => SpendDto::Timeout { height },
        Spend::TimedRefund { timestamp } => SpendDto::TimedRefund { timestamp },
        Spend::Splice { successor, input } => SpendDto::Splice {
            successor_offer_id: hex::encode(successor),
            input_index: input,
        },
    };

    Ok(IdentifiedSpendDto {
        offer_id: hex::encode(approved),
        anchor_mode,
        collateral_outpoint: outpoint_dto(ready.outpoint()),
        spend_txid: spend_tx.compute_txid().to_string(),
        spend_wtxid: spend_tx.compute_wtxid().to_string(),
        spend: spend_dto,
    })
}

fn verify_cooperative_close_impl(
    ready: &VerifiedContract,
    approved: Digest,
    anchor_mode: &'static str,
    approved_outputs: Vec<TxOut>,
    fee_sats: u64,
    signed_tx_bytes: &[u8],
) -> WasmResult<VerifiedCooperativeCloseDto> {
    let signed_tx = parse_tx_bytes(signed_tx_bytes, "cooperative close")?;
    let close = ready
        .cooperative_close(approved_outputs, fee_sats)
        .map_err(WasmErr::cooperative_close)?;
    close
        .verify(&signed_tx)
        .map_err(WasmErr::cooperative_close)?;

    let raw_bytes = serialize(&signed_tx);
    if raw_bytes != signed_tx_bytes {
        return Err(WasmErr::tx_decode(
            "non-canonical cooperative close transaction bytes",
        ));
    }
    let tx_hex = hex::encode(&raw_bytes);
    let (archive_sha256, _) = archive_digest(ready)?;
    let outpoint = ready.outpoint();
    let funding_coin = ready.collateral();
    let offer = ready.offer();
    let terms = &offer.terms;

    let inputs = tx_inputs_dto(&signed_tx);
    let outputs = tx_outputs_dto(&signed_tx);

    Ok(VerifiedCooperativeCloseDto {
        offer_id: hex::encode(approved),
        archive_sha256,
        profile: profile_str(terms.profile),
        signing_context: profile_context(terms.profile),
        anchor_mode,
        collateral_outpoint: outpoint_dto(outpoint),
        collateral_output: tx_out_dto(0, funding_coin),
        borrower_joint_key: hex::encode(offer.borrower.joint.0),
        lender_joint_key: hex::encode(offer.lender.joint.0),
        txid: signed_tx.compute_txid().to_string(),
        wtxid: signed_tx.compute_wtxid().to_string(),
        byte_length: raw_bytes.len(),
        vbytes: signed_tx.vsize(),
        weight: signed_tx.weight().to_wu(),
        lock_time: signed_tx.lock_time.to_consensus_u32(),
        fee_sats: fee_sats.to_string(),
        tx_hex,
        inputs,
        outputs,
    })
}

/// Decode and cryptographically verify a canonical HDK v1 Offer frame (kind 1),
/// including oracle announcement SHRINCS signature(s) and P2MR exit plan derivation.
/// Pass `approved_offer_id` (32 bytes) to enforce a locally pinned ID; omit only
/// when reviewing an unsolicited Offer before deciding whether to approve it.
#[wasm_bindgen]
pub fn verify_offer(
    offer_frame: &[u8],
    approved_offer_id: Option<Vec<u8>>,
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<VerifiedOfferDto> {
        let (offer, id, pinned_checked) = match approved_offer_id {
            Some(id_bytes) => {
                let approved = parse_digest(&id_bytes, "approvedOfferId")?;
                let offer: Offer = wire::decode(offer_frame, approved).map_err(WasmErr::wire)?;
                (offer, approved, true)
            }
            None => {
                let offer = wire::decode_offer(offer_frame).map_err(WasmErr::wire)?;
                let id = offer.id().map_err(WasmErr::verification)?;
                (offer, id, false)
            }
        };

        let request = external::accept_request(&offer, id)?;
        let (ctx_bytes, messages) = request.signing_data();
        let signing_context = std::str::from_utf8(ctx_bytes).map_err(|e| {
            WasmErr::verification(anyhow::anyhow!("non-UTF-8 signing context: {e}"))
        })?;
        let funding = request.funding();
        let outpoint = OutPoint::new(funding.compute_txid(), 0);
        let terms = &offer.terms;

        let exits = request
            .exits()
            .zip(messages.iter())
            .enumerate()
            .map(|(index, ((exit_kind, tx), msg))| {
                let (kind, label) = match exit_kind {
                    Exit::Outcome(name) => ("outcome", Some(name.to_owned())),
                    Exit::Timeout => ("timeout", None),
                };
                PlannedExitDto {
                    index,
                    kind,
                    label,
                    lock_time: tx.lock_time.to_consensus_u32(),
                    unsigned_txid: tx.compute_txid().to_string(),
                    signing_message_hex: hex::encode(msg),
                    outputs: tx
                        .output
                        .iter()
                        .enumerate()
                        .map(|(i, out)| tx_out_dto(i, out))
                        .collect(),
                }
            })
            .collect();

        Ok(VerifiedOfferDto {
            offer_id: hex::encode(id),
            pinned_offer_id_checked: pinned_checked,
            profile: profile_str(terms.profile),
            signing_context,
            event_id: hex::encode(terms.event_id),
            source_outpoint: terms.source.to_string(),
            locked_sats: terms.locked_sats.to_string(),
            exit_fee_sats: terms.exit_fee_sats.to_string(),
            parties: parties_dto(&offer),
            oracle_policy: oracle_policy_dto(&offer),
            funding_txid: outpoint.txid.to_string(),
            funding_tx_hex: serialize_hex(funding),
            collateral_outpoint: outpoint_dto(outpoint),
            collateral_output: tx_out_dto(0, &funding.output[0]),
            exit_count: offer.exit_count(),
            outcome_labels: terms.outcomes.keys().cloned().collect(),
            timeout_height: terms.timeout.as_ref().map(|t| t.height),
            outcome_time: offer.outcome_lock_time().to_consensus_u32(),
            refund_time: offer.timestamps.as_ref().map(|t| t.refund_time),
            dlc: offer.dlc.clone(),
            exits,
        })
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Decode canonical Offer (kind 1) and Accept (kind 2) frames against the pinned
/// approved offer ID and verify oracle announcement(s) plus every lender SHRINCS exit signature.
#[wasm_bindgen]
pub fn verify_accept(
    offer_frame: &[u8],
    accept_frame: &[u8],
    approved_offer_id: &[u8],
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<VerifiedAcceptDto> {
        let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
        let offer: Offer = wire::decode(offer_frame, approved).map_err(WasmErr::wire)?;
        let accept: Accept = wire::decode(accept_frame, approved).map_err(WasmErr::wire)?;
        let request = external::sign_request(&offer, approved, &accept)?;
        let funding = request.funding();
        let outpoint = OutPoint::new(funding.compute_txid(), 0);
        let terms = &offer.terms;

        Ok(VerifiedAcceptDto {
            offer_id: hex::encode(approved),
            profile: profile_str(terms.profile),
            signing_context: profile_context(terms.profile),
            event_id: hex::encode(terms.event_id),
            locked_sats: terms.locked_sats.to_string(),
            exit_fee_sats: terms.exit_fee_sats.to_string(),
            parties: parties_dto(&offer),
            oracle_policy: oracle_policy_dto(&offer),
            funding_txid: outpoint.txid.to_string(),
            funding_tx_hex: serialize_hex(funding),
            collateral_outpoint: outpoint_dto(outpoint),
            collateral_output: tx_out_dto(0, &funding.output[0]),
            exit_count: offer.exit_count(),
            outcome_labels: terms.outcomes.keys().cloned().collect(),
            timeout_height: terms.timeout.as_ref().map(|t| t.height),
            outcome_time: offer.outcome_lock_time().to_consensus_u32(),
            refund_time: offer.timestamps.as_ref().map(|t| t.refund_time),
            dlc: offer.dlc.clone(),
            lender_signature_count: accept.lender.len(),
        })
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Decode separate canonical Offer (kind 1), Accept (kind 2), and Sign (kind 3) frames
/// against the pinned approved offer ID and verify all oracle, lender, and borrower signatures
/// via `hdk::contract::verify_signed_contract`.
#[wasm_bindgen]
pub fn verify_sign(
    offer_frame: &[u8],
    accept_frame: &[u8],
    sign_frame: &[u8],
    approved_offer_id: &[u8],
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<VerifiedContractDto> {
        let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
        let offer: Offer = wire::decode(offer_frame, approved).map_err(WasmErr::wire)?;
        let accept: Accept = wire::decode(accept_frame, approved).map_err(WasmErr::wire)?;
        let sign: Sign = wire::decode(sign_frame, approved).map_err(WasmErr::wire)?;
        let ready = verify_signed_contract(
            Archive {
                offer,
                accept,
                sign,
            },
            approved,
        )?;
        verified_contract_dto(&ready)
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Decode a canonical Archive frame (kind 4) against the pinned approved offer ID and
/// cryptographically verify oracle announcement(s), lender exit signatures, and borrower
/// exit signatures via `hdk::wire::decode` + `hdk::contract::verify_signed_contract`.
#[wasm_bindgen]
pub fn verify_archive(archive_frame: &[u8], approved_offer_id: &[u8]) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<VerifiedContractDto> {
        let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
        let ready = verified_archive(archive_frame, approved)?;
        verified_contract_dto(&ready)
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Verify a single canonical BackupAck frame (kind 5) against a verified canonical Archive frame
/// and pinned approved offer ID via `hdk::contract::delivery::BackupAck::verify`.
#[wasm_bindgen]
pub fn verify_backup_ack(
    archive_frame: &[u8],
    approved_offer_id: &[u8],
    ack_frame: &[u8],
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<VerifiedBackupAckDto> {
        let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
        let ready = verified_archive(archive_frame, approved)?;
        let ack: BackupAck = wire::decode(ack_frame, approved).map_err(WasmErr::wire)?;
        ack.verify(&ready).map_err(WasmErr::verification)?;
        let signer_joint_key = match ack.role {
            Role::Borrower => hex::encode(ready.archive().offer.borrower.joint.0),
            Role::Lender => hex::encode(ready.archive().offer.lender.joint.0),
        };
        Ok(VerifiedBackupAckDto {
            offer_id: hex::encode(approved),
            archive_sha256: hex::encode(ack.archive_sha256),
            role: role_str(ack.role),
            signer_joint_key,
            backup_context: BACKUP_CONTEXT,
            collateral_outpoint: outpoint_dto(ready.outpoint()),
        })
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Verify a pair of canonical BackupAck frames (kind 5, one borrower and one lender in either
/// order) against a verified canonical Archive frame and pinned approved offer ID via
/// `hdk::contract::VerifiedContract::verify_backups`.
#[wasm_bindgen]
pub fn verify_backup_acks(
    archive_frame: &[u8],
    approved_offer_id: &[u8],
    ack_a_frame: &[u8],
    ack_b_frame: &[u8],
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<VerifiedBackupAcksDto> {
        let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
        let ready = verified_backup_contract(archive_frame, approved, ack_a_frame, ack_b_frame)?;
        let contract = verified_contract_dto(&ready)?;
        Ok(VerifiedBackupAcksDto {
            offer_id: hex::encode(approved),
            archive_sha256: contract.archive_sha256.clone(),
            backup_context: BACKUP_CONTEXT,
            borrower_joint_key: hex::encode(ready.archive().offer.borrower.joint.0),
            lender_joint_key: hex::encode(ready.archive().offer.lender.joint.0),
            collateral_outpoint: outpoint_dto(ready.outpoint()),
            contract,
        })
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Restore and verify a canonical Archive frame (kind 4) against a pinned approved offer ID
/// and an independently supplied outpoint and coin via `hdk::wire::decode` + `hdk::contract::VerifiedContract::restore_pinned`.
#[wasm_bindgen]
pub fn restore_with_coin(
    archive_frame: &[u8],
    approved_offer_id: &[u8],
    expected_outpoint: &str,
    expected_value_sats: &str,
    expected_script_pubkey_hex: &str,
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<RestoredContractDto> {
        let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
        let (outpoint, coin) = parse_explicit_coin(
            expected_outpoint,
            expected_value_sats,
            expected_script_pubkey_hex,
        )?;
        let ready = restore_canonical_archive(archive_frame, approved, outpoint, &coin)?;
        let contract = verified_contract_dto(&ready)?;
        Ok(RestoredContractDto {
            anchor_mode: "explicit-coin",
            matched_outpoint: outpoint_dto(outpoint),
            matched_coin: tx_out_dto(0, &coin),
            contract,
        })
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Restore and verify a canonical Archive frame (kind 4) against a pinned approved offer ID
/// and an independently supplied serialized funding transaction (extracting txid + output 0)
/// via `hdk::wire::decode` + `hdk::contract::VerifiedContract::restore_pinned`.
#[wasm_bindgen]
pub fn restore_with_funding_tx(
    archive_frame: &[u8],
    approved_offer_id: &[u8],
    funding_tx_bytes: &[u8],
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<RestoredContractDto> {
        let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
        let (outpoint, coin) = extract_funding_anchor(funding_tx_bytes)?;
        let ready = restore_canonical_archive(archive_frame, approved, outpoint, &coin)?;
        let contract = verified_contract_dto(&ready)?;
        Ok(RestoredContractDto {
            anchor_mode: "funding-tx",
            matched_outpoint: outpoint_dto(outpoint),
            matched_coin: tx_out_dto(0, &coin),
            contract,
        })
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Restore a canonical Archive frame (kind 4) against a pinned approved offer ID and independently
/// supplied outpoint/coin, verify the receipt JSON, and assemble the signed settlement transaction
/// via `hdk::contract::VerifiedContract::restore_pinned` + `hdk::contract::events::Receipt::settle`.
#[wasm_bindgen]
pub fn settle_with_coin(
    archive_frame: &[u8],
    approved_offer_id: &[u8],
    expected_outpoint: &str,
    expected_value_sats: &str,
    expected_script_pubkey_hex: &str,
    receipt_json: &[u8],
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<SettledExitDto> {
        let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
        let (outpoint, coin) = parse_explicit_coin(
            expected_outpoint,
            expected_value_sats,
            expected_script_pubkey_hex,
        )?;
        let ready = restore_canonical_archive(archive_frame, approved, outpoint, &coin)?;
        settle_impl(&ready, approved, "explicit-coin", receipt_json)
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Restore a canonical Archive frame (kind 4) against a pinned approved offer ID and independently
/// supplied serialized funding transaction, verify the receipt JSON, and assemble the signed
/// settlement transaction via `hdk::contract::VerifiedContract::restore_pinned` + `hdk::contract::events::Receipt::settle`.
#[wasm_bindgen]
pub fn settle_with_funding_tx(
    archive_frame: &[u8],
    approved_offer_id: &[u8],
    funding_tx_bytes: &[u8],
    receipt_json: &[u8],
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<SettledExitDto> {
        let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
        let (outpoint, coin) = extract_funding_anchor(funding_tx_bytes)?;
        let ready = restore_canonical_archive(archive_frame, approved, outpoint, &coin)?;
        settle_impl(&ready, approved, "funding-tx", receipt_json)
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Classify a spending transaction against a restored canonical Archive anchored by an explicit
/// outpoint/coin, optionally supplying a canonical successor archive for splice/rollover verification.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn identify_spend_with_coin(
    archive_frame: &[u8],
    approved_offer_id: &[u8],
    expected_outpoint: &str,
    expected_value_sats: &str,
    expected_script_pubkey_hex: &str,
    spend_tx_bytes: &[u8],
    successor_archive_frame: Option<Vec<u8>>,
    successor_approved_offer_id: Option<Vec<u8>>,
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<IdentifiedSpendDto> {
        let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
        let (outpoint, coin) = parse_explicit_coin(
            expected_outpoint,
            expected_value_sats,
            expected_script_pubkey_hex,
        )?;
        let ready = restore_canonical_archive(archive_frame, approved, outpoint, &coin)?;
        identify_spend_impl(
            &ready,
            approved,
            "explicit-coin",
            spend_tx_bytes,
            successor_archive_frame.as_deref(),
            successor_approved_offer_id.as_deref(),
        )
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Classify a spending transaction against a restored canonical Archive anchored by an independently
/// supplied funding transaction, optionally supplying a canonical successor archive for splice/rollover verification.
#[wasm_bindgen]
pub fn identify_spend_with_funding_tx(
    archive_frame: &[u8],
    approved_offer_id: &[u8],
    funding_tx_bytes: &[u8],
    spend_tx_bytes: &[u8],
    successor_archive_frame: Option<Vec<u8>>,
    successor_approved_offer_id: Option<Vec<u8>>,
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<IdentifiedSpendDto> {
        let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
        let (outpoint, coin) = extract_funding_anchor(funding_tx_bytes)?;
        let ready = restore_canonical_archive(archive_frame, approved, outpoint, &coin)?;
        identify_spend_impl(
            &ready,
            approved,
            "funding-tx",
            spend_tx_bytes,
            successor_archive_frame.as_deref(),
            successor_approved_offer_id.as_deref(),
        )
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Verify a signed cooperative close transaction against a restored canonical Archive anchored by an
/// explicit outpoint/coin and caller-approved ordered outputs and fee via
/// `hdk::contract::VerifiedContract::restore_pinned` + `hdk::contract::VerifiedContract::cooperative_close(...).verify(...)`.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn verify_cooperative_close_with_coin(
    archive_frame: &[u8],
    approved_offer_id: &[u8],
    expected_outpoint: &str,
    expected_value_sats: &str,
    expected_script_pubkey_hex: &str,
    proposal_json: &str,
    signed_tx_bytes: &[u8],
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<VerifiedCooperativeCloseDto> {
        let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
        let (outpoint, coin) = parse_explicit_coin(
            expected_outpoint,
            expected_value_sats,
            expected_script_pubkey_hex,
        )?;
        let (approved_outputs, fee_sats) = parse_close_proposal(proposal_json)?;
        let ready = restore_canonical_archive(archive_frame, approved, outpoint, &coin)?;
        verify_cooperative_close_impl(
            &ready,
            approved,
            "explicit-coin",
            approved_outputs,
            fee_sats,
            signed_tx_bytes,
        )
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Verify a signed cooperative close transaction against a restored canonical Archive anchored by an
/// independently supplied funding transaction and caller-approved ordered outputs and fee via
/// `hdk::contract::VerifiedContract::restore_pinned` + `hdk::contract::VerifiedContract::cooperative_close(...).verify(...)`.
#[wasm_bindgen]
pub fn verify_cooperative_close_with_funding_tx(
    archive_frame: &[u8],
    approved_offer_id: &[u8],
    funding_tx_bytes: &[u8],
    proposal_json: &str,
    signed_tx_bytes: &[u8],
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<VerifiedCooperativeCloseDto> {
        let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
        let (outpoint, coin) = extract_funding_anchor(funding_tx_bytes)?;
        let (approved_outputs, fee_sats) = parse_close_proposal(proposal_json)?;
        let ready = restore_canonical_archive(archive_frame, approved, outpoint, &coin)?;
        verify_cooperative_close_impl(
            &ready,
            approved,
            "funding-tx",
            approved_outputs,
            fee_sats,
            signed_tx_bytes,
        )
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Deserialize a raw Bitcoin transaction with `rust-bitcoin` and inspect its txid, wtxid,
/// size metrics, and output 0 (the collateral coin position used by HDK).
#[wasm_bindgen]
pub fn inspect_funding_tx(funding_tx_bytes: &[u8]) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<InspectedFundingTxDto> {
        let tx = parse_tx_bytes(funding_tx_bytes, "funding")?;
        let coin = tx
            .output
            .first()
            .ok_or_else(|| WasmErr::tx_decode("funding transaction has no output 0"))?;
        let outpoint = OutPoint::new(tx.compute_txid(), 0);
        Ok(InspectedFundingTxDto {
            txid: outpoint.txid.to_string(),
            wtxid: tx.compute_wtxid().to_string(),
            byte_length: funding_tx_bytes.len(),
            vbytes: tx.vsize(),
            weight: tx.weight().to_wu(),
            input_count: tx.input.len(),
            output_count: tx.output.len(),
            collateral_outpoint: outpoint_dto(outpoint),
            collateral_output: tx_out_dto(0, coin),
        })
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Encode a `scriptPubKey` hex string as a Bitcoin regtest address via
/// `rust-bitcoin`'s `Address::from_script(..., Network::Regtest)`.
///
/// Returns a JSON string for standard addressable scripts (including P2MR
/// `bcrt1z...`, P2TR `bcrt1p...`, P2A `bcrt1pfeesnyr2tx`, P2WPKH/P2WSH
/// `bcrt1q...`, and display-only legacy P2PKH/P2SH `m...`/`n...`/`2...`), or
/// JSON `null` for valid unaddressable scripts such as `OP_RETURN`.
///
/// Legacy Base58Check prefixes (`m...`/`n...` and `2...`) are shared across
/// regtest, testnet, and signet; they are display-only here and are explicitly
/// rejected by `regtest_script`.
#[wasm_bindgen]
pub fn regtest_address(script_pubkey_hex: &str) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<Option<String>> {
        let script = parse_script_pubkey_hex(script_pubkey_hex, "scriptPubkeyHex")?;
        let address = Address::from_script(&script, Network::Regtest)
            .ok()
            .map(|addr| addr.to_string());
        Ok(address)
    })();

    match result {
        Ok(address) => to_js_json(&address),
        Err(err) => Err(err.into_js()),
    }
}

/// Decode a genuine regtest-specific `bcrt1...` witness address with valid
/// BIP173/BIP350 checksum via `rust-bitcoin`'s `Address::from_str` and
/// `require_network(Network::Regtest)`, returning its canonical lowercase
/// `scriptPubKey` hex.
///
/// Explicitly rejects mainnet (`bc1...`, `1...`, `3...`), testnet/signet
/// (`tb1...`), and network-ambiguous legacy Base58Check (`m...`, `n...`,
/// `2...`) addresses.
#[wasm_bindgen]
pub fn regtest_script(address: &str) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<String> {
        if address.is_empty() {
            return Err(WasmErr::invalid_input("address must not be empty"));
        }
        let unchecked = Address::from_str(address)
            .map_err(|e| WasmErr::invalid_input(format!("invalid Bitcoin address: {e}")))?;
        let checked = unchecked.require_network(Network::Regtest).map_err(|e| {
            WasmErr::invalid_input(format!(
                "address is not valid on regtest (expected a regtest-specific bcrt1... witness address): {e}"
            ))
        })?;
        match checked.to_address_data() {
            AddressData::Segwit { .. } => Ok(hex::encode(checked.script_pubkey().as_bytes())),
            AddressData::P2pkh { .. } | AddressData::P2sh { .. } => Err(WasmErr::invalid_input(
                "legacy Base58Check addresses (P2PKH/P2SH) are network-ambiguous across regtest, testnet, and signet; expected a regtest-specific bcrt1... witness address",
            )),
            _ => Err(WasmErr::invalid_input(
                "expected a regtest-specific bcrt1... witness address",
            )),
        }
    })();

    match result {
        Ok(script_hex) => to_js_json(&script_hex),
        Err(err) => Err(err.into_js()),
    }
}

fn verified_backup_contract(
    archive_frame: &[u8],
    approved: Digest,
    ack_a_frame: &[u8],
    ack_b_frame: &[u8],
) -> WasmResult<VerifiedContract> {
    let ready = verified_archive(archive_frame, approved)?;
    let ack_a: BackupAck = wire::decode(ack_a_frame, approved).map_err(WasmErr::wire)?;
    let ack_b: BackupAck = wire::decode(ack_b_frame, approved).map_err(WasmErr::wire)?;
    ready.verify_backups(&ack_a, &ack_b)?;
    Ok(ready)
}

#[derive(Serialize)]
struct FundingCoinDto {
    index: usize,
    outpoint: OutpointDto,
    value_sats: String,
    script_pubkey_hex: String,
}

#[derive(Serialize)]
struct LenderPreapprovalDto {
    previous_offer_id: String,
    predecessor_input: usize,
    predecessor_lender_joint: String,
    successor: VerifiedContractDto,
    inputs: Vec<FundingCoinDto>,
    change: Vec<TxOutDto>,
    fee_sats: String,
    estimated_weight: u64,
    estimated_vbytes: u64,
}

/// Review a single-predecessor, explicit funding plan while the lender
/// is offline. The caller pins *both* offers and the previous coin. The
/// successor is still a proposal and need not exist on chain.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn verify_lender_preapproval(
    previous_frame: &[u8],
    previous_id: &[u8],
    outpoint: &str,
    value_sats: &str,
    script_hex: &str,
    successor_frame: &[u8],
    successor_id: &[u8],
    ack_a: &[u8],
    ack_b: &[u8],
    lender_psbt: &[u8],
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<LenderPreapprovalDto> {
        let previous = parse_digest(previous_id, "approvedOfferId")?;
        let approved = parse_digest(successor_id, "successor.approvedOfferId")?;
        let (point, coin) = parse_explicit_coin(outpoint, value_sats, script_hex)?;
        let old = restore_canonical_archive(previous_frame, previous, point, &coin)?;
        let next = verified_backup_contract(successor_frame, approved, ack_a, ack_b)?;
        let plan = next.funding_plan().ok_or_else(|| {
            WasmErr::invalid_input("lender handoff requires an explicit successor funding plan")
        })?;
        let psbt = hdk::contract::funding::decode_funding_psbt(lender_psbt)
            .map_err(|e| WasmErr::invalid_input(format!("invalid lender PSBT: {e}")))?;
        let index = next
            .verify_lender_preapproval(&psbt, &old)
            .map_err(WasmErr::verification)?;
        let weight = next
            .estimate_approved_funding_weight(&psbt, &[&old])
            .map_err(WasmErr::verification)?;
        let inputs = plan
            .inputs
            .iter()
            .enumerate()
            .map(|(index, coin)| FundingCoinDto {
                index,
                outpoint: outpoint_dto(coin.outpoint),
                value_sats: coin.output.value.to_sat().to_string(),
                script_pubkey_hex: hex::encode(coin.output.script_pubkey.as_bytes()),
            })
            .collect();
        Ok(LenderPreapprovalDto {
            previous_offer_id: hex::encode(previous),
            predecessor_input: index,
            predecessor_lender_joint: hex::encode(old.archive().offer.lender.joint.0),
            successor: verified_contract_dto(&next)?,
            inputs,
            change: plan
                .change
                .iter()
                .enumerate()
                .map(|(i, out)| tx_out_dto(i + 1, out))
                .collect(),
            fee_sats: plan.fee_sats.to_string(),
            estimated_weight: weight.to_wu(),
            estimated_vbytes: weight.to_vbytes_ceil(),
        })
    })();
    to_js_json(&result.map_err(WasmErr::into_js)?)
}

/// Open and verify an encoded v1 offline recovery bundle against an independent `OpenAnchor`
/// built from an explicit outpoint/coin and optional full-bundle SHA-256 pin via
/// `hdk::recovery::RecoveryBundle::open_bytes`.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn verify_recovery_bundle_with_coin(
    bundle_bytes: &[u8],
    approved_offer_id: &[u8],
    expected_outpoint: &str,
    expected_value_sats: &str,
    expected_script_pubkey_hex: &str,
    expected_bundle_sha256: Option<Vec<u8>>,
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<VerifiedRecoveryBundleDto> {
        let (anchor, pin_checked) = build_open_anchor_with_coin(
            approved_offer_id,
            expected_outpoint,
            expected_value_sats,
            expected_script_pubkey_hex,
            expected_bundle_sha256,
        )?;
        let recovered =
            RecoveryBundle::open_bytes(bundle_bytes, &anchor).map_err(WasmErr::recovery)?;
        verified_recovery_bundle_dto(
            &recovered,
            bundle_bytes,
            &anchor,
            "explicit-coin",
            pin_checked,
        )
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Open and verify an encoded v1 offline recovery bundle against an independent `OpenAnchor`
/// built from an independently obtained funding transaction and optional full-bundle SHA-256 pin
/// via `hdk::recovery::OpenAnchor::from_funding_tx` + `hdk::recovery::RecoveryBundle::open_bytes`.
#[wasm_bindgen]
pub fn verify_recovery_bundle_with_funding_tx(
    bundle_bytes: &[u8],
    approved_offer_id: &[u8],
    funding_tx_bytes: &[u8],
    expected_bundle_sha256: Option<Vec<u8>>,
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<VerifiedRecoveryBundleDto> {
        let (anchor, pin_checked) = build_open_anchor_with_funding_tx(
            approved_offer_id,
            funding_tx_bytes,
            expected_bundle_sha256,
        )?;
        let recovered =
            RecoveryBundle::open_bytes(bundle_bytes, &anchor).map_err(WasmErr::recovery)?;
        verified_recovery_bundle_dto(&recovered, bundle_bytes, &anchor, "funding-tx", pin_checked)
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Open and verify an encoded v1 offline recovery bundle against an independent explicit-coin
/// `OpenAnchor` (with optional full-bundle SHA-256 pin) and settle it with a `Receipt` via
/// `hdk::recovery::RecoveryBundle::open_bytes` + `hdk::recovery::RecoveredContract::settle`.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn settle_recovery_bundle_with_coin(
    bundle_bytes: &[u8],
    approved_offer_id: &[u8],
    expected_outpoint: &str,
    expected_value_sats: &str,
    expected_script_pubkey_hex: &str,
    expected_bundle_sha256: Option<Vec<u8>>,
    receipt_json: &[u8],
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<SettledRecoveryBundleDto> {
        let (anchor, pin_checked) = build_open_anchor_with_coin(
            approved_offer_id,
            expected_outpoint,
            expected_value_sats,
            expected_script_pubkey_hex,
            expected_bundle_sha256,
        )?;
        let recovered =
            RecoveryBundle::open_bytes(bundle_bytes, &anchor).map_err(WasmErr::recovery)?;
        settle_recovery_bundle_impl(
            &recovered,
            bundle_bytes,
            "explicit-coin",
            pin_checked,
            receipt_json,
        )
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Open and verify an encoded v1 offline recovery bundle against an independent funding-tx
/// `OpenAnchor` (with optional full-bundle SHA-256 pin) and settle it with a `Receipt` via
/// `hdk::recovery::OpenAnchor::from_funding_tx` + `RecoveryBundle::open_bytes` +
/// `RecoveredContract::settle`.
#[wasm_bindgen]
pub fn settle_recovery_bundle_with_funding_tx(
    bundle_bytes: &[u8],
    approved_offer_id: &[u8],
    funding_tx_bytes: &[u8],
    expected_bundle_sha256: Option<Vec<u8>>,
    receipt_json: &[u8],
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<SettledRecoveryBundleDto> {
        let (anchor, pin_checked) = build_open_anchor_with_funding_tx(
            approved_offer_id,
            funding_tx_bytes,
            expected_bundle_sha256,
        )?;
        let recovered =
            RecoveryBundle::open_bytes(bundle_bytes, &anchor).map_err(WasmErr::recovery)?;
        settle_recovery_bundle_impl(
            &recovered,
            bundle_bytes,
            "funding-tx",
            pin_checked,
            receipt_json,
        )
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

#[derive(Serialize)]
struct VerifiedClaimDto {
    offer_id: String,
    event_id: String,
    claim_sha256: String,
    claim_byte_length: usize,
    label: String,
    threshold: usize,
    anchor_mode: &'static str,
    prevout: OutpointDto,
    matched_coin: TxOutDto,
    unsigned_txid: String,
    lock_time: u32,
    fee_sats: String,
    outputs: Vec<TxOutDto>,
}

#[derive(Serialize)]
struct SettledClaimDto {
    offer_id: String,
    event_id: String,
    claim_sha256: String,
    claim_byte_length: usize,
    label: String,
    threshold: usize,
    anchor_mode: &'static str,
    prevout: OutpointDto,
    matched_coin: TxOutDto,
    receipt_kind: &'static str,
    matched_oracles: Vec<usize>,
    txid: String,
    wtxid: String,
    byte_length: usize,
    vbytes: usize,
    weight: u64,
    lock_time: u32,
    fee_sats: String,
    tx_hex: String,
    inputs: Vec<TxInputDto>,
    outputs: Vec<TxOutDto>,
}

fn open_claim(
    claim_bytes: &[u8],
    expected_claim_sha256: &[u8],
    outpoint: OutPoint,
    coin: &TxOut,
) -> WasmResult<(Claim, Digest)> {
    let expected = parse_digest(expected_claim_sha256, "expectedClaimSha256")?;
    let claim =
        Claim::open(claim_bytes, expected, outpoint, coin).map_err(WasmErr::verification)?;
    Ok((claim, expected))
}

fn verified_claim_dto(
    claim: &Claim,
    claim_sha256: Digest,
    claim_byte_length: usize,
    anchor_mode: &'static str,
    coin: &TxOut,
) -> VerifiedClaimDto {
    let tx = claim.transaction();
    VerifiedClaimDto {
        offer_id: hex::encode(claim.offer_id()),
        event_id: hex::encode(claim.event_id()),
        claim_sha256: hex::encode(claim_sha256),
        claim_byte_length,
        label: claim.label().to_owned(),
        threshold: claim.threshold(),
        anchor_mode,
        prevout: outpoint_dto(tx.input[0].previous_output),
        matched_coin: tx_out_dto(0, coin),
        unsigned_txid: tx.compute_txid().to_string(),
        lock_time: tx.lock_time.to_consensus_u32(),
        fee_sats: claim.fee_sats().to_string(),
        outputs: tx_outputs_dto(tx),
    }
}

fn settle_claim_impl(
    claim: &Claim,
    claim_sha256: Digest,
    claim_byte_length: usize,
    anchor_mode: &'static str,
    coin: &TxOut,
    receipt_json: &[u8],
) -> WasmResult<SettledClaimDto> {
    let receipt: Receipt = serde_json::from_slice(receipt_json)
        .map_err(|e| WasmErr::settlement(anyhow::anyhow!("invalid receipt JSON: {e}")))?;
    let tx = claim.settle(&receipt).map_err(WasmErr::settlement)?;
    let (receipt_kind, matched_oracles) = match &receipt {
        Receipt::Event { .. } => ("event", vec![0]),
        Receipt::Quorum { votes, .. } => {
            let mut oracles: Vec<usize> = votes.iter().map(|(i, _)| *i).collect();
            oracles.sort_unstable();
            ("quorum", oracles)
        }
        _ => {
            return Err(WasmErr::settlement(anyhow::anyhow!(
                "expected a named oracle decision"
            )));
        }
    };
    let raw_bytes = serialize(&tx);
    Ok(SettledClaimDto {
        offer_id: hex::encode(claim.offer_id()),
        event_id: hex::encode(claim.event_id()),
        claim_sha256: hex::encode(claim_sha256),
        claim_byte_length,
        label: claim.label().to_owned(),
        threshold: claim.threshold(),
        anchor_mode,
        prevout: outpoint_dto(tx.input[0].previous_output),
        matched_coin: tx_out_dto(0, coin),
        receipt_kind,
        matched_oracles,
        txid: tx.compute_txid().to_string(),
        wtxid: tx.compute_wtxid().to_string(),
        byte_length: raw_bytes.len(),
        vbytes: tx.vsize(),
        weight: tx.weight().to_wu(),
        lock_time: tx.lock_time.to_consensus_u32(),
        fee_sats: claim.fee_sats().to_string(),
        tx_hex: hex::encode(&raw_bytes),
        inputs: tx_inputs_dto(&tx),
        outputs: tx_outputs_dto(&tx),
    })
}

/// Verify an archive-free HDKC v1 portable claim file against an independently pinned
/// SHA-256 claim digest and explicit collateral coin via `hdk::contract::claim::Claim::open`.
#[wasm_bindgen]
pub fn verify_claim_with_coin(
    claim_bytes: &[u8],
    expected_claim_sha256: &[u8],
    expected_outpoint: &str,
    expected_value_sats: &str,
    expected_script_pubkey_hex: &str,
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<VerifiedClaimDto> {
        let (outpoint, coin) = parse_explicit_coin(
            expected_outpoint,
            expected_value_sats,
            expected_script_pubkey_hex,
        )?;
        let (claim, sha256) = open_claim(claim_bytes, expected_claim_sha256, outpoint, &coin)?;
        Ok(verified_claim_dto(
            &claim,
            sha256,
            claim_bytes.len(),
            "explicit-coin",
            &coin,
        ))
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Verify an archive-free HDKC v1 portable claim file against an independently pinned
/// SHA-256 claim digest and independently obtained funding transaction via
/// `hdk::contract::claim::Claim::open`.
#[wasm_bindgen]
pub fn verify_claim_with_funding_tx(
    claim_bytes: &[u8],
    expected_claim_sha256: &[u8],
    funding_tx_bytes: &[u8],
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<VerifiedClaimDto> {
        let (outpoint, coin) = extract_funding_anchor(funding_tx_bytes)?;
        let (claim, sha256) = open_claim(claim_bytes, expected_claim_sha256, outpoint, &coin)?;
        Ok(verified_claim_dto(
            &claim,
            sha256,
            claim_bytes.len(),
            "funding-tx",
            &coin,
        ))
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Verify and settle an archive-free HDKC v1 portable claim file against an independently
/// pinned SHA-256 claim digest, explicit collateral coin, and named oracle receipt via
/// `Claim::open` + `Claim::settle`.
#[wasm_bindgen]
pub fn settle_claim_with_coin(
    claim_bytes: &[u8],
    expected_claim_sha256: &[u8],
    expected_outpoint: &str,
    expected_value_sats: &str,
    expected_script_pubkey_hex: &str,
    receipt_json: &[u8],
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<SettledClaimDto> {
        let (outpoint, coin) = parse_explicit_coin(
            expected_outpoint,
            expected_value_sats,
            expected_script_pubkey_hex,
        )?;
        let (claim, sha256) = open_claim(claim_bytes, expected_claim_sha256, outpoint, &coin)?;
        settle_claim_impl(
            &claim,
            sha256,
            claim_bytes.len(),
            "explicit-coin",
            &coin,
            receipt_json,
        )
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

/// Verify and settle an archive-free HDKC v1 portable claim file against an independently
/// pinned SHA-256 claim digest, independently obtained funding transaction, and named
/// oracle receipt via `Claim::open` + `Claim::settle`.
#[wasm_bindgen]
pub fn settle_claim_with_funding_tx(
    claim_bytes: &[u8],
    expected_claim_sha256: &[u8],
    funding_tx_bytes: &[u8],
    receipt_json: &[u8],
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<SettledClaimDto> {
        let (outpoint, coin) = extract_funding_anchor(funding_tx_bytes)?;
        let (claim, sha256) = open_claim(claim_bytes, expected_claim_sha256, outpoint, &coin)?;
        settle_claim_impl(
            &claim,
            sha256,
            claim_bytes.len(),
            "funding-tx",
            &coin,
            receipt_json,
        )
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}

#[derive(Deserialize)]
#[serde(tag = "anchor_mode", rename_all = "kebab-case", deny_unknown_fields)]
enum PredecessorInput {
    ExplicitCoin {
        archive_frame_hex: String,
        approved_offer_id_hex: String,
        outpoint: String,
        value_sats: String,
        script_pubkey_hex: String,
    },
    FundingTx {
        archive_frame_hex: String,
        approved_offer_id_hex: String,
        funding_tx_hex: String,
    },
}

#[derive(Serialize)]
struct VerifiedFundingInputDto {
    index: usize,
    txid: String,
    vout: u32,
    outpoint: String,
    sequence: u32,
    witness_item_count: usize,
    value_sats: String,
    script_pubkey_hex: String,
    kind: &'static str,
    predecessor_offer_id: Option<String>,
}

#[derive(Serialize)]
struct VerifiedPredecessorInputDto {
    input_index: usize,
    offer_id: String,
    archive_sha256: String,
    anchor_mode: &'static str,
    matched_outpoint: OutpointDto,
    matched_coin: TxOutDto,
    borrower_joint_key: String,
    lender_joint_key: String,
}

#[derive(Serialize)]
struct VerifiedSignedFundingDto {
    offer_id: String,
    archive_sha256: String,
    contract: VerifiedContractDto,
    txid: String,
    wtxid: String,
    byte_length: usize,
    vbytes: usize,
    weight: u64,
    lock_time: u32,
    fee_sats: String,
    tx_hex: String,
    inputs: Vec<VerifiedFundingInputDto>,
    outputs: Vec<TxOutDto>,
    change: Vec<TxOutDto>,
    predecessors: Vec<VerifiedPredecessorInputDto>,
    wallet_input_count: usize,
}

/// Verify a finalized funding transaction (every wallet and joint predecessor witness)
/// against a full archived funding plan with explicit approved offer ID and independently
/// anchored previous contracts via `VerifiedContract::verify_signed_funding`.
#[wasm_bindgen]
pub fn verify_signed_funding(
    archive_frame: &[u8],
    approved_offer_id: &[u8],
    signed_tx_bytes: &[u8],
    predecessors_json: &str,
) -> Result<String, JsValue> {
    let result = (|| -> WasmResult<VerifiedSignedFundingDto> {
        let approved = parse_digest(approved_offer_id, "approvedOfferId")?;
        let ready = verified_archive(archive_frame, approved)?;
        let plan = ready.funding_plan().ok_or_else(|| {
            WasmErr::invalid_input("verifySignedFunding requires a full archived funding plan")
        })?;
        let signed_tx = parse_tx_bytes(signed_tx_bytes, "funding")?;
        let raw_bytes = serialize(&signed_tx);
        if raw_bytes != signed_tx_bytes {
            return Err(WasmErr::tx_decode(
                "non-canonical funding transaction bytes",
            ));
        }

        let pred_inputs: Vec<PredecessorInput> = serde_json::from_str(predecessors_json)
            .map_err(|e| WasmErr::invalid_input(format!("invalid predecessors JSON: {e}")))?;

        struct AnchoredPred {
            ready: VerifiedContract,
            offer_id: Digest,
            anchor_mode: &'static str,
            outpoint: OutPoint,
            coin: TxOut,
        }

        let mut anchored = Vec::with_capacity(pred_inputs.len());
        for (i, pred) in pred_inputs.into_iter().enumerate() {
            let (archive_hex, id_hex, anchor_mode, outpoint, coin) = match pred {
                PredecessorInput::ExplicitCoin {
                    archive_frame_hex,
                    approved_offer_id_hex,
                    outpoint,
                    value_sats,
                    script_pubkey_hex,
                } => {
                    let (op, coin) =
                        parse_explicit_coin(&outpoint, &value_sats, &script_pubkey_hex)?;
                    (
                        archive_frame_hex,
                        approved_offer_id_hex,
                        "explicit-coin",
                        op,
                        coin,
                    )
                }
                PredecessorInput::FundingTx {
                    archive_frame_hex,
                    approved_offer_id_hex,
                    funding_tx_hex,
                } => {
                    let tx_bytes = hex::decode(&funding_tx_hex).map_err(|e| {
                        WasmErr::invalid_input(format!(
                            "invalid predecessors[{i}].expectedAnchor.fundingTx hex: {e}"
                        ))
                    })?;
                    let (op, coin) = extract_funding_anchor(&tx_bytes)?;
                    (
                        archive_frame_hex,
                        approved_offer_id_hex,
                        "funding-tx",
                        op,
                        coin,
                    )
                }
            };
            let pred_archive = hex::decode(&archive_hex).map_err(|e| {
                WasmErr::invalid_input(format!("invalid predecessors[{i}].archiveFrame hex: {e}"))
            })?;
            let pred_id_bytes = hex::decode(&id_hex).map_err(|e| {
                WasmErr::invalid_input(format!(
                    "invalid predecessors[{i}].approvedOfferId hex: {e}"
                ))
            })?;
            let pred_id = parse_digest(&pred_id_bytes, "predecessors[].approvedOfferId")?;
            let pred_ready = restore_canonical_archive(&pred_archive, pred_id, outpoint, &coin)?;
            anchored.push(AnchoredPred {
                ready: pred_ready,
                offer_id: pred_id,
                anchor_mode,
                outpoint,
                coin,
            });
        }

        let pred_refs: Vec<&VerifiedContract> = anchored.iter().map(|p| &p.ready).collect();
        ready.verify_signed_funding(&signed_tx, &pred_refs)?;

        let mut pred_by_input = std::collections::BTreeMap::new();
        for p in &anchored {
            let input_index = plan
                .inputs
                .iter()
                .position(|c| c.outpoint == p.outpoint)
                .ok_or_else(|| {
                    WasmErr::verification(anyhow::anyhow!(
                        "verified predecessor outpoint not found in funding plan"
                    ))
                })?;
            let (pred_archive_sha256, _) = archive_digest(&p.ready)?;
            let pred_offer = p.ready.offer();
            pred_by_input.insert(
                input_index,
                VerifiedPredecessorInputDto {
                    input_index,
                    offer_id: hex::encode(p.offer_id),
                    archive_sha256: pred_archive_sha256,
                    anchor_mode: p.anchor_mode,
                    matched_outpoint: outpoint_dto(p.outpoint),
                    matched_coin: tx_out_dto(0, &p.coin),
                    borrower_joint_key: hex::encode(pred_offer.borrower.joint.0),
                    lender_joint_key: hex::encode(pred_offer.lender.joint.0),
                },
            );
        }

        let mut wallet_input_count = 0usize;
        let inputs = signed_tx
            .input
            .iter()
            .zip(plan.inputs.iter())
            .enumerate()
            .map(|(index, (txin, coin))| {
                let pred = pred_by_input.get(&index);
                let is_dlc = index == 0 && ready.offer().dlc.is_some();
                if pred.is_none() && !is_dlc {
                    wallet_input_count += 1;
                }
                VerifiedFundingInputDto {
                    index,
                    txid: txin.previous_output.txid.to_string(),
                    vout: txin.previous_output.vout,
                    outpoint: txin.previous_output.to_string(),
                    sequence: txin.sequence.0,
                    witness_item_count: txin.witness.len(),
                    value_sats: coin.output.value.to_sat().to_string(),
                    script_pubkey_hex: hex::encode(coin.output.script_pubkey.as_bytes()),
                    kind: if is_dlc {
                        "dlc"
                    } else if pred.is_some() {
                        "predecessor"
                    } else {
                        "wallet"
                    },
                    predecessor_offer_id: pred.map(|p| p.offer_id.clone()),
                }
            })
            .collect();

        let predecessors: Vec<VerifiedPredecessorInputDto> = pred_by_input.into_values().collect();
        let contract = verified_contract_dto(&ready)?;
        let change = plan
            .change
            .iter()
            .enumerate()
            .map(|(i, out)| tx_out_dto(i + 1, out))
            .collect();

        Ok(VerifiedSignedFundingDto {
            offer_id: contract.offer_id.clone(),
            archive_sha256: contract.archive_sha256.clone(),
            contract,
            txid: signed_tx.compute_txid().to_string(),
            wtxid: signed_tx.compute_wtxid().to_string(),
            byte_length: raw_bytes.len(),
            vbytes: signed_tx.vsize(),
            weight: signed_tx.weight().to_wu(),
            lock_time: signed_tx.lock_time.to_consensus_u32(),
            fee_sats: plan.fee_sats.to_string(),
            tx_hex: hex::encode(&raw_bytes),
            inputs,
            outputs: tx_outputs_dto(&signed_tx),
            change,
            predecessors,
            wallet_input_count,
        })
    })();

    match result {
        Ok(dto) => to_js_json(&dto),
        Err(err) => Err(err.into_js()),
    }
}
