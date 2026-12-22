//! Independent CPFP fee sponsorship for precommitted HDK settlement exits.
//!
//! Pre-signed HDK exit transactions use explicit `SIGHASH_ALL`, so their inputs,
//! beneficiary outputs, locktime and baseline fee cannot be modified after
//! signing. To bump an exit's effective feerate later without changing the
//! contract wire format or re-signing the exit batch, both parties agree on an
//! anchor output in the offer (see [`with_anchor`] and [`standard_anchor_output`]).
//!
//! At settlement time, any independent sponsor contributes one or more of their
//! own confirmed native witness wallet coins and constructs a CPFP child
//! transaction spending the parent exit's anchor output:
//!
//! 1. Validate the signed parent exit via [`ParentExit::from_ready`] (when the
//!    verified HDK contract is available) or [`ParentExit::from_transaction`]
//!    (for a third-party sponsor without the contract archive).
//! 2. Size and plan the child with [`SponsorPlan::new`], using exact integer
//!    `sat/kvB` arithmetic ([`FeeRate`]) and actual witness templates.
//! 3. Create a BIP174 v0 PSBT via [`SponsorPlan::create_psbt`], sign the
//!    sponsor wallet input(s) (and any keyed anchor input), and verify every
//!    witness and final weight with [`SponsorPlan::finalize`], or use
//!    [`sponsor_with_signer`] to converge variable-length P2WPKH DER witnesses.
//! 4. Submit [`SponsoredPackage::transactions`] (`[parent, child]`) to a node
//!    that supports child-with-parents package submission, or verify a received
//!    package independently via [`verify_package`].
//!
//! See `FEES.md` for verified regtest measurements and operational limitations
//! (including version-2 non-TRUC anchor pinning trade-offs, ephemeral dust
//! constraints and P2P package relay caveats).

use super::{Reserve, Terms, VerifiedContract, wallet};
use crate::{
    p2mr::Profile,
    signing::{Key, StatelessKey, StatelessRequest},
};
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{
    Amount, OutPoint, Psbt, Script, ScriptBuf, Sequence, TapSighashType, Transaction, TxIn, TxOut,
    Txid, Witness, absolute, consensus::encode::serialize, transaction,
};
use serde::{Deserialize, Serialize};
use shrincs::{STATEFUL_SIGNATURE_MIN_SIZE, STATELESS_SIGNATURE_SIZE};
use std::collections::{BTreeMap, BTreeSet};

/// Pay-to-Anchor (BIP 433) script bytes: `OP_1 OP_PUSHBYTES_2 0x4e73`.
pub const P2A_BYTES: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];

/// Bitcoin Core default `dustRelayFee` in satoshis per 1,000 vbytes (`3 sat/vB`).
pub const DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB: u64 = 3_000;

/// Exact non-dust minimum value in satoshis for a P2A output at
/// [`DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB`]: `(13 + 67) * 3000 / 1000 = 240`.
pub const ANCHOR_DUST_SATS: u64 = 240;

/// Standard single-transaction weight ceiling in weight units (Bitcoin Core).
pub const MAX_STANDARD_TX_WEIGHT: u64 = 400_000;

/// Standard package total weight ceiling in weight units (Bitcoin Core).
pub const MAX_PACKAGE_WEIGHT: u64 = 404_000;

/// Minimum standard non-witness transaction size in bytes (Bitcoin Core).
const MIN_STANDARD_NONWITNESS_SIZE: usize = 65;

/// Low-S DER ECDSA signature maximum length including the 1-byte `SIGHASH_ALL` tag.
const P2WPKH_MAX_SIG_BYTES: usize = 72;

/// Compressed secp256k1 public key length in bytes.
const COMPRESSED_PUBKEY_BYTES: usize = 33;

/// Taproot key-path Schnorr signature length with explicit `SIGHASH_ALL` byte.
const P2TR_SIG_ALL_BYTES: usize = 65;

/// HDK two-leaf P2MR control block length: 1 leaf-version byte + 32-byte sibling hash.
const P2MR_TWO_LEAF_CONTROL_BYTES: usize = 33;

/// HDK two-leaf P2MR leaf script length under [`Profile::Typed`]: `[49, 1, <48>, 0xac]`.
const P2MR_TYPED_LEAF_BYTES: usize = 51;

/// HDK two-leaf P2MR leaf script length under [`Profile::HashCover`]: `[48, <48>, 0xd2]`.
const P2MR_HASHCOVER_LEAF_BYTES: usize = 50;

/// Construct the standard Pay-to-Anchor (BIP 433) scriptPubKey (`OP_1 <0x4e73>`).
pub fn anchor_script() -> ScriptBuf {
    ScriptBuf::from_bytes(P2A_BYTES.to_vec())
}

/// Return `true` if `script` is the exact Pay-to-Anchor (`OP_1 <0x4e73>`) program.
pub fn is_anchor_script(script: &Script) -> bool {
    script.as_bytes() == P2A_BYTES
}

/// Build a Pay-to-Anchor output with the requested positive satoshi value.
///
/// HDK [`Terms`] forbids zero-value outputs. Use [`ANCHOR_DUST_SATS`] (`240`)
/// for a non-dust anchor compatible with both zero-fee and positive-fee exits,
/// or `1..ANCHOR_DUST_SATS` only with `exit_fee_sats == 0` under Bitcoin Core's
/// ephemeral dust rules.
pub fn anchor_output(value_sats: u64) -> Result<TxOut> {
    ensure!(
        value_sats > 0 && value_sats <= Amount::MAX_MONEY.to_sat(),
        "anchor value must be positive and within MAX_MONEY"
    );
    Ok(TxOut {
        value: Amount::from_sat(value_sats),
        script_pubkey: anchor_script(),
    })
}

/// Build the default non-dust Pay-to-Anchor output (`240` satoshis).
///
/// At [`DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB`], a 240-sat P2A output is not dust
/// and therefore works with both zero-fee and positive-fee precommitted exits.
pub fn standard_anchor_output() -> TxOut {
    TxOut {
        value: Amount::from_sat(ANCHOR_DUST_SATS),
        script_pubkey: anchor_script(),
    }
}

/// Locate the unique Pay-to-Anchor output index on a transaction.
pub fn find_anchor_vout(tx: &Transaction) -> Result<u32> {
    let mut found = None;
    for (i, out) in tx.output.iter().enumerate() {
        if is_anchor_script(&out.script_pubkey) {
            ensure!(found.is_none(), "transaction contains multiple P2A outputs");
            found = Some(u32::try_from(i).context("anchor output index overflow")?);
        }
    }
    found.context("transaction has no Pay-to-Anchor output")
}

/// Compute Bitcoin Core's exact integer dust threshold in satoshis for `script`
/// at `dust_relay_sat_per_kvb` (satoshis per 1,000 vbytes).
///
/// Unspendable `OP_RETURN` scripts return `0`. Witness programs add 67 bytes
/// (matching Bitcoin Core's `GetDustThreshold`); legacy scripts add 148 bytes.
pub fn dust_threshold_sats(script: &Script, dust_relay_sat_per_kvb: u64) -> Result<u64> {
    if script.is_op_return() {
        return Ok(0);
    }
    let txout_bytes = serialize(&TxOut {
        value: Amount::ZERO,
        script_pubkey: script.to_owned(),
    })
    .len() as u64;
    let spend_bytes = if script.is_witness_program() { 67 } else { 148 };
    let total_bytes = txout_bytes
        .checked_add(spend_bytes)
        .context("dust size overflow")?;
    let num = u128::from(total_bytes)
        .checked_mul(u128::from(dust_relay_sat_per_kvb))
        .context("dust calculation overflow")?;
    u64::try_from(num.div_ceil(1_000)).context("dust threshold exceeds u64")
}

/// Append an agreed anchor output to every outcome and optional timeout in
/// `terms`, adding `anchor.value` to `locked_sats` so every beneficiary output
/// and amount is preserved unchanged.
///
/// Does not modify the HDK contract or wire format. Rejects unsupported anchor
/// scripts, an already present anchor script, and sub-dust anchors when `exit_fee_sats > 0` (which
/// Bitcoin Core's ephemeral dust policy rejects as non-standard).
pub fn with_anchor(mut terms: Terms, anchor: TxOut) -> Result<Terms> {
    ensure!(
        anchor.value > Amount::ZERO && anchor.value <= Amount::MAX_MONEY,
        "invalid anchor value"
    );
    ensure!(
        is_supported_anchor_script(&anchor.script_pubkey),
        "unsupported anchor script"
    );
    let dust = dust_threshold_sats(&anchor.script_pubkey, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB)?;
    if anchor.value.to_sat() < dust {
        ensure!(
            terms.exit_fee_sats == 0,
            "sub-dust anchor requires exit_fee_sats == 0 under ephemeral dust policy"
        );
    }
    let anchor_sats = anchor.value.to_sat();
    terms.locked_sats = terms
        .locked_sats
        .checked_add(anchor_sats)
        .context("locked collateral overflow with anchor")?;
    ensure!(
        terms.locked_sats <= Amount::MAX_MONEY.to_sat(),
        "locked collateral with anchor exceeds MAX_MONEY"
    );
    for outputs in terms
        .outcomes
        .values_mut()
        .chain(terms.timeout.iter_mut().map(|t| &mut t.outputs))
    {
        ensure!(
            outputs
                .iter()
                .all(|o| o.script_pubkey != anchor.script_pubkey),
            "anchor script already present in payout"
        );
        outputs.push(anchor.clone());
    }
    Ok(terms)
}

/// Integer feerate in satoshis per 1,000 virtual bytes (`sat/kvB`), matching
/// Bitcoin Core's `CFeeRate` rounding without floating-point arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeRate {
    sat_per_kvb: u64,
}

impl FeeRate {
    /// Construct a positive feerate from satoshis per 1,000 vbytes (`sat/kvB`).
    pub fn from_sat_per_kvb(sat_per_kvb: u64) -> Result<Self> {
        ensure!(sat_per_kvb > 0, "feerate must be positive");
        Ok(Self { sat_per_kvb })
    }

    /// Construct a positive feerate from whole satoshis per virtual byte (`sat/vB`).
    pub fn from_sat_per_vb(sat_per_vb: u64) -> Result<Self> {
        let sat_per_kvb = sat_per_vb
            .checked_mul(1_000)
            .context("feerate sat/kvB overflow")?;
        Self::from_sat_per_kvb(sat_per_kvb)
    }

    /// Return the exact integer feerate in satoshis per 1,000 virtual bytes.
    pub const fn sat_per_kvb(self) -> u64 {
        self.sat_per_kvb
    }

    /// Minimum integer fee in satoshis required for `vsize` virtual bytes:
    /// `ceil(vsize * sat_per_kvb / 1000)`.
    pub fn fee_for_vsize(self, vsize: u64) -> Result<u64> {
        let num = u128::from(vsize)
            .checked_mul(u128::from(self.sat_per_kvb))
            .context("fee calculation overflow")?;
        u64::try_from(num.div_ceil(1_000)).context("fee exceeds u64")
    }

    /// Return `true` if `fee_sats / vsize >= self` using exact cross-multiplication.
    pub fn is_met_by(self, fee_sats: u64, vsize: u64) -> bool {
        vsize > 0
            && u128::from(fee_sats) * 1_000 >= u128::from(vsize) * u128::from(self.sat_per_kvb)
    }

    /// Exact additional child fee in satoshis needed for a package of
    /// `parent_vsize + child_vsize` vbytes whose parent already pays
    /// `parent_fee_sats`. Returns `0` if the combined fee is already covered.
    pub fn package_deficit_sats(
        self,
        parent_fee_sats: u64,
        parent_vsize: u64,
        child_vsize: u64,
    ) -> Result<u64> {
        let total_vsize = parent_vsize
            .checked_add(child_vsize)
            .context("package vsize overflow")?;
        let target_total = self.fee_for_vsize(total_vsize)?;
        Ok(target_total.saturating_sub(parent_fee_sats))
    }
}

/// Native witness input kind used for exact pre-sign sizing and cryptographic
/// witness verification on a CPFP child transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WitnessKind {
    /// Pay-to-Anchor (`OP_1 <0x4e73>`), spent with an empty witness.
    P2A,
    /// Native SegWit v0 P2WPKH with explicit `SIGHASH_ALL` and low-S DER signature.
    P2wpkh,
    /// Native Taproot key-path spend with explicit `SIGHASH_ALL` (65-byte witness).
    P2trKeyPath,
    /// HDK two-leaf P2MR payout under [`Profile::Typed`] (stateless SHRINCS).
    P2mrTyped,
    /// HDK two-leaf P2MR payout under [`Profile::HashCover`] (stateless SHRINCS).
    P2mrHashCover,
    /// Two-leaf P2MR with a fresh depth-one key and its first, short response.
    /// A backup requires a new child plan with the ordinary stateless kind.
    P2mrFirstUse(Profile),
}

impl WitnessKind {
    /// Return the HDK P2MR payout witness kind for `profile`.
    pub const fn for_p2mr_profile(profile: Profile) -> Self {
        match profile {
            Profile::Typed => Self::P2mrTyped,
            Profile::HashCover => Self::P2mrHashCover,
        }
    }

    /// Return the matching HDK [`Profile`] when this kind is a P2MR payout.
    pub const fn p2mr_profile(self) -> Option<Profile> {
        match self {
            Self::P2mrTyped => Some(Profile::Typed),
            Self::P2mrHashCover => Some(Profile::HashCover),
            Self::P2mrFirstUse(profile) => Some(profile),
            Self::P2A | Self::P2wpkh | Self::P2trKeyPath => None,
        }
    }

    /// Verify that `script` matches this native witness program kind.
    pub fn check_script(self, script: &Script) -> Result<()> {
        let ok = match self {
            Self::P2A => is_anchor_script(script),
            Self::P2wpkh => script.is_p2wpkh(),
            Self::P2trKeyPath => script.is_p2tr(),
            Self::P2mrTyped | Self::P2mrHashCover | Self::P2mrFirstUse(_) => {
                wallet::is_p2mr(script)
            }
        };
        ensure!(ok, "output script does not match witness kind {self:?}");
        Ok(())
    }

    /// Exact placeholder witness with worst-case standard byte length for this
    /// input kind.
    ///
    /// For [`Self::P2A`], [`Self::P2trKeyPath`], [`Self::P2mrTyped`] and
    /// [`Self::P2mrHashCover`], this byte length is exact and invariant. For
    /// [`Self::P2wpkh`], it uses the 72-byte low-S DER maximum so planned fees
    /// never underpay if a wallet signs with a 72-byte signature.
    pub fn template_witness(self) -> Witness {
        match self {
            Self::P2A => Witness::new(),
            Self::P2wpkh => Witness::from_slice(&[
                &[0u8; P2WPKH_MAX_SIG_BYTES][..],
                &[0u8; COMPRESSED_PUBKEY_BYTES][..],
            ]),
            Self::P2trKeyPath => Witness::from_slice(&[&[0u8; P2TR_SIG_ALL_BYTES][..]]),
            Self::P2mrTyped | Self::P2mrHashCover | Self::P2mrFirstUse(_) => {
                let sig_len = if matches!(self, Self::P2mrFirstUse(_)) {
                    STATEFUL_SIGNATURE_MIN_SIZE
                } else {
                    STATELESS_SIGNATURE_SIZE
                };
                let leaf_len = if self.p2mr_profile() == Some(Profile::Typed) {
                    P2MR_TYPED_LEAF_BYTES
                } else {
                    P2MR_HASHCOVER_LEAF_BYTES
                };
                Witness::from_slice(&[
                    &vec![0u8; sig_len + 1][..],
                    &vec![0u8; leaf_len][..],
                    &[0u8; P2MR_TWO_LEAF_CONTROL_BYTES][..],
                ])
            }
        }
    }
}

/// One confirmed native witness wallet coin contributed by the fee sponsor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SponsorInput {
    /// Confirmed wallet coin (`outpoint` and trusted `output`).
    pub coin: Reserve,
    /// Native witness spend kind for exact sizing and verification.
    pub kind: WitnessKind,
}

impl SponsorInput {
    /// Validate a sponsor wallet input. Pay-to-Anchor is rejected here because
    /// sponsor fee inputs must be authenticated wallet coins.
    pub fn new(coin: Reserve, kind: WitnessKind) -> Result<Self> {
        ensure!(
            kind != WitnessKind::P2A,
            "sponsor wallet input cannot be an unauthenticated P2A output"
        );
        ensure!(!coin.outpoint.is_null(), "null sponsor outpoint");
        ensure!(
            coin.output.value > Amount::ZERO && coin.output.value <= Amount::MAX_MONEY,
            "invalid sponsor input value"
        );
        kind.check_script(&coin.output.script_pubkey)?;
        Ok(Self { coin, kind })
    }

    /// Construct a native P2WPKH sponsor input.
    pub fn p2wpkh(coin: Reserve) -> Result<Self> {
        Self::new(coin, WitnessKind::P2wpkh)
    }

    /// Construct a Taproot key-path sponsor input.
    pub fn p2tr(coin: Reserve) -> Result<Self> {
        Self::new(coin, WitnessKind::P2trKeyPath)
    }

    /// Construct an HDK two-leaf P2MR payout sponsor input for `profile`.
    pub fn p2mr(coin: Reserve, profile: Profile) -> Result<Self> {
        Self::new(coin, WitnessKind::for_p2mr_profile(profile))
    }
}

/// How the sponsor handles leftover funds on the CPFP child transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "script", rename_all = "kebab-case")]
pub enum ChangePolicy {
    /// Require a standard non-dust change output back to the given script.
    /// Fails closed if sponsor funds leave change below the script's dust
    /// threshold, avoiding silent overpayments.
    RequireChange(ScriptBuf),
    /// Return change to the given script when above its dust threshold; if the
    /// remaining value falls below dust (or is zero), omit the change output,
    /// attach a 0-sat empty `OP_RETURN` so the child remains consensus-valid,
    /// and absorb any sub-dust remainder into the child fee.
    DropDustToFee(ScriptBuf),
}

impl ChangePolicy {
    fn change_script(&self) -> &Script {
        match self {
            Self::RequireChange(s) | Self::DropDustToFee(s) => s,
        }
    }

    fn validate(&self) -> Result<()> {
        let script = self.change_script();
        ensure!(!script.is_empty(), "empty sponsor change script");
        ensure!(
            !script.is_op_return(),
            "sponsor change script cannot be OP_RETURN"
        );
        ensure!(
            !is_anchor_script(script),
            "sponsor change script cannot be anyone-can-spend P2A"
        );
        ensure!(
            script.is_p2wpkh() || script.is_p2tr() || script.is_p2wsh() || wallet::is_p2mr(script),
            "sponsor change script must be a native witness output"
        );
        Ok(())
    }
}

/// A validated, signed parent settlement transaction and its agreed anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentExit {
    tx: Transaction,
    txid: Txid,
    anchor_vout: u32,
    anchor_kind: WitnessKind,
    fee_sats: u64,
    weight: u64,
    vsize: u64,
}

impl ParentExit {
    /// Verify that `exit` is a completely signed exit of `ready` (preserving
    /// its txid, beneficiary outputs, counterparty signatures and oracle
    /// openings) and locate its unique Pay-to-Anchor output.
    pub fn from_ready(ready: &VerifiedContract, exit: Transaction) -> Result<Self> {
        let anchor_vout = find_anchor_vout(&exit)?;
        Self::from_ready_at(ready, exit, anchor_vout, WitnessKind::P2A)
    }

    /// Verify that `exit` is a completely signed exit of `ready` and bind the
    /// agreed anchor output at `anchor_vout` with the expected [`WitnessKind`].
    ///
    /// Use this with [`WitnessKind::P2A`] when specifying an explicit index, or
    /// with a keyed native witness kind (`P2wpkh`, `P2trKeyPath`, `P2mrTyped`,
    /// `P2mrHashCover`) when the contract uses a sponsor-restricted anchor.
    pub fn from_ready_at(
        ready: &VerifiedContract,
        exit: Transaction,
        anchor_vout: u32,
        anchor_kind: WitnessKind,
    ) -> Result<Self> {
        ready.identify_spend(&exit, None)?;
        let prevouts = [ready.funding().output[0].clone()];
        let parent = Self::from_transaction(exit, &prevouts, anchor_vout, anchor_kind)?;
        ensure!(
            parent.fee_sats == ready.archive().offer.terms.exit_fee_sats,
            "parent exit fee differs from agreed contract terms"
        );
        Ok(parent)
    }

    /// Verify a signed initial lock or splice with an explicit, preapproved
    /// P2A output for independent fee sponsorship. All wallet inputs and all
    /// predecessor approvals must pass [VerifiedContract::verify_signed_funding].
    /// No change output other than the anchor is needed.
    pub fn from_signed_funding(
        next: &VerifiedContract,
        funding: Transaction,
        predecessors: &[&VerifiedContract],
    ) -> Result<Self> {
        let anchor_vout = find_anchor_vout(&funding)?;
        next.verify_signed_funding(&funding, predecessors)?;
        let plan = next.funding_plan().context("missing funding plan")?;
        let inputs: Vec<_> = plan.inputs.iter().map(|c| c.output.clone()).collect();
        let parent = Self::from_transaction(funding, &inputs, anchor_vout, WitnessKind::P2A)?;
        ensure!(parent.fee_sats() == plan.fee_sats, "different funding fee");
        Ok(parent)
    }

    /// Resolve the exact input coins for a sponsor with the funding transactions
    /// available in any order. Supply each distinct source transaction once,
    /// even when the parent spends several of its outputs. Missing, repeated
    /// and unrelated sources are errors. This verifies txids and output indices.
    /// The sponsor still needs independent confirmation, spendability checks
    /// and approval of the witnessed parent.
    pub fn from_funding_transactions(
        parent: Transaction,
        sources: &[Transaction],
        anchor_vout: u32,
        anchor_kind: WitnessKind,
    ) -> Result<Self> {
        let prevouts = Self::resolve_prevouts(&parent, sources)?;
        Self::from_transaction(parent, &prevouts, anchor_vout, anchor_kind)
    }

    /// Resolve the sponsor's parent as in [Self::from_funding_transactions]
    /// and check every disclosed P2MR proof against the selected node rules.
    /// The sponsor still independently approves the full witnessed parent.
    pub fn from_funding_transactions_for_target(
        parent: Transaction,
        sources: &[Transaction],
        anchor_vout: u32,
        anchor_kind: WitnessKind,
        target: crate::p2mr::Target,
    ) -> Result<Self> {
        if let Some(profile) = anchor_kind.p2mr_profile() {
            target.check_profile(profile)?;
        }
        let prevouts = Self::resolve_prevouts(&parent, sources)?;
        target.check_inputs(&parent, &prevouts)?;
        Self::from_transaction(parent, &prevouts, anchor_vout, anchor_kind)
    }

    fn resolve_prevouts(parent: &Transaction, sources: &[Transaction]) -> Result<Vec<TxOut>> {
        let mut by_id = BTreeMap::new();
        for tx in sources {
            ensure!(
                by_id.insert(tx.compute_txid(), tx).is_none(),
                "duplicate funding transaction"
            );
        }
        let mut used = BTreeSet::new();
        let mut prevouts = Vec::with_capacity(parent.input.len());
        for input in &parent.input {
            let point = input.previous_output;
            let source = by_id
                .get(&point.txid)
                .context("missing funding transaction")?;
            prevouts.push(
                source
                    .output
                    .get(point.vout as usize)
                    .context("missing funding output")?
                    .clone(),
            );
            used.insert(point.txid);
        }
        ensure!(used.len() == sources.len(), "unrelated funding transaction");
        Ok(prevouts)
    }

    /// Validate a signed parent transaction for an independent sponsor that
    /// does not hold the HDK contract archive.
    ///
    /// The caller must supply the chain-verified `parent_prevouts` spent by
    /// `exit` in input order. Rejects unsigned parents, invalid anchor scripts,
    /// unbalanced amounts, and parents that violate Bitcoin Core's ephemeral
    /// dust rules (`PreCheckEphemeralTx` and `CheckEphemeralSpends`).
    pub fn from_transaction(
        exit: Transaction,
        parent_prevouts: &[TxOut],
        anchor_vout: u32,
        anchor_kind: WitnessKind,
    ) -> Result<Self> {
        ensure!(
            !exit.input.is_empty() && !exit.output.is_empty(),
            "parent exit must have inputs and outputs"
        );
        ensure!(
            exit.version == transaction::Version::ONE || exit.version == transaction::Version::TWO,
            "parent exit must be a standard non-TRUC version 1 or 2 transaction"
        );
        ensure!(
            parent_prevouts.len() == exit.input.len(),
            "parent prevouts count does not match parent inputs"
        );
        let mut total_in = 0u64;
        let mut spent = BTreeSet::new();
        for (txin, prevout) in exit.input.iter().zip(parent_prevouts) {
            ensure!(!txin.previous_output.is_null(), "null parent input");
            ensure!(spent.insert(txin.previous_output), "repeated parent input");
            ensure!(
                prevout.value > Amount::ZERO && prevout.value <= Amount::MAX_MONEY,
                "invalid parent prevout value"
            );
            if prevout.script_pubkey.is_witness_program() {
                ensure!(
                    txin.script_sig.is_empty(),
                    "native witness parent input must have empty scriptSig"
                );
                if !is_anchor_script(&prevout.script_pubkey) {
                    ensure!(
                        !txin.witness.is_empty(),
                        "parent exit is unsigned (missing witness)"
                    );
                }
            } else {
                ensure!(
                    !txin.script_sig.is_empty() || !txin.witness.is_empty(),
                    "parent exit input is unsigned"
                );
            }
            total_in = total_in
                .checked_add(prevout.value.to_sat())
                .context("parent input value overflow")?;
        }
        ensure!(
            total_in <= Amount::MAX_MONEY.to_sat(),
            "parent input value exceeds MAX_MONEY"
        );
        let mut total_out = 0u64;
        let mut dust_outputs = Vec::new();
        for (i, out) in exit.output.iter().enumerate() {
            ensure!(
                out.value <= Amount::MAX_MONEY && !out.script_pubkey.is_empty(),
                "invalid parent output"
            );
            total_out = total_out
                .checked_add(out.value.to_sat())
                .context("parent output value overflow")?;
            let dust = dust_threshold_sats(&out.script_pubkey, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB)?;
            if out.value.to_sat() < dust {
                dust_outputs.push(u32::try_from(i).context("parent output index overflow")?);
            }
        }
        ensure!(total_in >= total_out, "parent outputs exceed parent inputs");
        let fee_sats = total_in - total_out;

        let anchor = exit
            .output
            .get(anchor_vout as usize)
            .context("anchor output index out of range")?;
        ensure!(anchor.value > Amount::ZERO, "anchor output must be > 0");
        anchor_kind.check_script(&anchor.script_pubkey)?;

        // Match Bitcoin Core's ephemeral dust policy (PreCheckEphemeralTx + CheckEphemeralSpends).
        ensure!(
            dust_outputs.len() <= 1,
            "parent has more than one dust output"
        );
        if let [dust_vout] = dust_outputs.as_slice() {
            ensure!(
                fee_sats == 0,
                "parent with dust output must have 0 fee under ephemeral dust policy"
            );
            ensure!(
                *dust_vout == anchor_vout,
                "parent dust output must be the sponsored anchor output"
            );
        }

        let weight = exit.weight().to_wu();
        ensure!(
            weight <= MAX_STANDARD_TX_WEIGHT,
            "parent weight {weight} exceeds MAX_STANDARD_TX_WEIGHT"
        );
        let vsize = exit.vsize() as u64;
        ensure!(vsize > 0, "zero parent vsize");
        let txid = exit.compute_txid();

        Ok(Self {
            tx: exit,
            txid,
            anchor_vout,
            anchor_kind,
            fee_sats,
            weight,
            vsize,
        })
    }

    /// Signed parent exit transaction (never mutated).
    pub fn tx(&self) -> &Transaction {
        &self.tx
    }

    /// Transaction ID of the parent exit (invariant before and after witness).
    pub fn txid(&self) -> Txid {
        self.txid
    }

    /// Output index of the agreed anchor on the parent exit.
    pub fn anchor_vout(&self) -> u32 {
        self.anchor_vout
    }

    /// Outpoint of the agreed anchor spent by input 0 of the CPFP child.
    pub fn anchor_outpoint(&self) -> OutPoint {
        OutPoint::new(self.txid, self.anchor_vout)
    }

    /// Anchor [`TxOut`] on the parent exit.
    pub fn anchor_output(&self) -> &TxOut {
        &self.tx.output[self.anchor_vout as usize]
    }

    /// Witness kind expected when spending the agreed anchor output.
    pub fn anchor_kind(&self) -> WitnessKind {
        self.anchor_kind
    }

    /// Baseline fee paid by the parent exit itself, in satoshis.
    pub fn fee_sats(&self) -> u64 {
        self.fee_sats
    }

    /// Exact weight of the signed parent exit, in weight units.
    pub fn weight(&self) -> u64 {
        self.weight
    }

    /// Exact virtual size of the signed parent exit, in virtual bytes.
    pub fn vsize(&self) -> u64 {
        self.vsize
    }
}

/// Exact integer weight, virtual size and fee accounting for a `[parent, child]`
/// CPFP package.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageMetrics {
    /// Target package feerate in `sat/kvB`.
    pub target_feerate: FeeRate,
    /// Exact signed parent exit weight in weight units.
    pub parent_weight: u64,
    /// Exact signed parent exit virtual size in vbytes (`ceil(parent_weight / 4)`).
    pub parent_vsize: u64,
    /// Exact child weight in weight units (planned or finalized).
    pub child_weight: u64,
    /// Exact child virtual size in vbytes (`ceil(child_weight / 4)`).
    pub child_vsize: u64,
    /// Combined package weight (`parent_weight + child_weight`).
    pub package_weight: u64,
    /// Combined package virtual size (`parent_vsize + child_vsize`), matching
    /// Bitcoin Core's `m_subpackage.m_total_vsize` and `ancestorsize`.
    pub package_vsize: u64,
    /// Baseline fee paid by the parent exit, in satoshis.
    pub parent_fee_sats: u64,
    /// Fee paid by the CPFP child, in satoshis.
    pub child_fee_sats: u64,
    /// Combined package fee (`parent_fee_sats + child_fee_sats`).
    pub package_fee_sats: u64,
    /// Exact minimum total package fee (`ceil(package_vsize * target_feerate / 1000)`).
    pub exact_target_fee_sats: u64,
    /// Satoshis paid above `exact_target_fee_sats` (`0` when exact).
    pub excess_fee_sats: u64,
}

#[derive(Clone, Copy, Debug)]
enum FeeGoal {
    Rate(FeeRate),
    ExactPackageFee(u64),
}

impl FeeGoal {
    fn exact_fee(self, package_vsize: u64) -> Result<u64> {
        match self {
            Self::Rate(rate) => rate.fee_for_vsize(package_vsize),
            Self::ExactPackageFee(sats) => Ok(sats),
        }
    }

    fn effective_rate(self, package_fee_sats: u64, package_vsize: u64) -> Result<FeeRate> {
        match self {
            Self::Rate(rate) => Ok(rate),
            Self::ExactPackageFee(_) => {
                ensure!(package_vsize > 0, "zero package vsize");
                let kvb = (u128::from(package_fee_sats) * 1_000) / u128::from(package_vsize);
                FeeRate::from_sat_per_kvb(u64::try_from(kvb).context("feerate overflow")?)
            }
        }
    }
}

/// Planned CPFP child transaction before sponsor signatures are attached.
#[derive(Clone, Debug)]
pub struct SponsorPlan {
    parent: ParentExit,
    inputs: Vec<(Reserve, WitnessKind)>,
    unsigned_tx: Transaction,
    goal: FeeGoal,
    planned: PackageMetrics,
}

impl SponsorPlan {
    /// Build a CPFP sponsorship plan targeting at least `target_feerate` across
    /// `[parent, child]` using exact integer math and standard witness templates.
    ///
    /// Input 0 of the child always spends `parent.anchor_outpoint()`. Inputs
    /// `1..` spend `sponsor_inputs` in caller order. All inputs signal RBF so
    /// the sponsor can later replace their own child without altering the
    /// precommitted parent exit.
    pub fn new(
        parent: ParentExit,
        sponsor_inputs: Vec<SponsorInput>,
        change: ChangePolicy,
        target_feerate: FeeRate,
    ) -> Result<Self> {
        let mut templates = Vec::with_capacity(1 + sponsor_inputs.len());
        templates.push(parent.anchor_kind().template_witness());
        for input in &sponsor_inputs {
            templates.push(input.kind.template_witness());
        }
        Self::with_witness_templates(
            parent,
            sponsor_inputs,
            change,
            FeeGoal::Rate(target_feerate),
            &templates,
        )
    }

    /// Build a CPFP sponsorship plan targeting an exact combined package fee in
    /// satoshis (`parent_fee_sats + child_fee_sats == package_fee_sats` when
    /// change is above dust).
    ///
    /// Useful for exact-satoshi child RBF increments or fee-budget pinning.
    /// Requires `package_fee_sats > parent.fee_sats()` and a child feerate
    /// strictly above the parent's feerate.
    pub fn with_exact_package_fee(
        parent: ParentExit,
        sponsor_inputs: Vec<SponsorInput>,
        change: ChangePolicy,
        package_fee_sats: u64,
    ) -> Result<Self> {
        ensure!(
            package_fee_sats > parent.fee_sats(),
            "target package fee must exceed parent exit fee"
        );
        let mut templates = Vec::with_capacity(1 + sponsor_inputs.len());
        templates.push(parent.anchor_kind().template_witness());
        for input in &sponsor_inputs {
            templates.push(input.kind.template_witness());
        }
        Self::with_witness_templates(
            parent,
            sponsor_inputs,
            change,
            FeeGoal::ExactPackageFee(package_fee_sats),
            &templates,
        )
    }

    fn with_witness_templates(
        parent: ParentExit,
        sponsor_inputs: Vec<SponsorInput>,
        change: ChangePolicy,
        goal: FeeGoal,
        templates: &[Witness],
    ) -> Result<Self> {
        ensure!(
            !sponsor_inputs.is_empty(),
            "sponsor must contribute at least one wallet fee input"
        );
        change.validate()?;
        if let FeeGoal::Rate(target_feerate) = goal {
            ensure!(
                !target_feerate.is_met_by(parent.fee_sats(), parent.vsize()),
                "parent exit already meets or exceeds target feerate"
            );
        }

        let parent_spent: BTreeSet<OutPoint> = parent
            .tx()
            .input
            .iter()
            .map(|txin| txin.previous_output)
            .collect();

        let anchor_coin = Reserve {
            outpoint: parent.anchor_outpoint(),
            output: parent.anchor_output().clone(),
        };
        let mut seen = BTreeSet::from([anchor_coin.outpoint]);
        let mut inputs = Vec::with_capacity(1 + sponsor_inputs.len());
        inputs.push((anchor_coin, parent.anchor_kind()));

        let mut total_in = parent.anchor_output().value.to_sat();
        for item in sponsor_inputs {
            let validated = SponsorInput::new(item.coin, item.kind)?;
            ensure!(
                !parent_spent.contains(&validated.coin.outpoint),
                "sponsor coin conflicts with parent exit input"
            );
            ensure!(
                seen.insert(validated.coin.outpoint),
                "duplicate sponsor or anchor outpoint"
            );
            total_in = total_in
                .checked_add(validated.coin.output.value.to_sat())
                .context("child input value overflow")?;
            inputs.push((validated.coin, validated.kind));
        }
        ensure!(
            total_in <= Amount::MAX_MONEY.to_sat(),
            "child inputs exceed MAX_MONEY"
        );
        ensure!(
            templates.len() == inputs.len(),
            "witness template count mismatch"
        );

        let tx_inputs: Vec<TxIn> = inputs
            .iter()
            .map(|(coin, _)| TxIn {
                previous_output: coin.outpoint,
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..TxIn::default()
            })
            .collect();

        let change_script = change.change_script().to_owned();
        let change_dust = dust_threshold_sats(&change_script, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB)?;

        // Measure the exact weight of the 1-output change transaction.
        let mut candidate = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: tx_inputs.clone(),
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: change_script.clone(),
            }],
        };
        let (change_weight, change_vsize) = measure_with_witnesses(&candidate, templates)?;
        let exact_with_change = goal.exact_fee(
            parent
                .vsize()
                .checked_add(change_vsize)
                .context("package vsize overflow")?,
        )?;
        let required_child_fee = exact_with_change
            .checked_sub(parent.fee_sats())
            .context("parent already covers package fee")?;

        let (unsigned_tx, child_weight, child_vsize, child_fee_sats, exact_target_fee_sats) =
            if let Some(change_sats) = total_in.checked_sub(required_child_fee)
                && change_sats >= change_dust
            {
                candidate.output[0].value = Amount::from_sat(change_sats);
                (
                    candidate,
                    change_weight,
                    change_vsize,
                    required_child_fee,
                    exact_with_change,
                )
            } else {
                match change {
                    ChangePolicy::RequireChange(_) => {
                        let min_needed = required_child_fee
                            .checked_add(change_dust)
                            .context("minimum sponsor input overflow")?;
                        bail!(
                            "insufficient sponsor funds for non-dust change: available {total_in} sats, need at least {min_needed} sats (child fee {required_child_fee} + change dust {change_dust})"
                        );
                    }
                    ChangePolicy::DropDustToFee(_) => {
                        let sweep = Transaction {
                            version: transaction::Version::TWO,
                            lock_time: absolute::LockTime::ZERO,
                            input: tx_inputs,
                            output: vec![TxOut {
                                value: Amount::ZERO,
                                script_pubkey: ScriptBuf::new_op_return([]),
                            }],
                        };
                        let (sweep_weight, sweep_vsize) =
                            measure_with_witnesses(&sweep, templates)?;
                        let exact_sweep = goal.exact_fee(
                            parent
                                .vsize()
                                .checked_add(sweep_vsize)
                                .context("package vsize overflow")?,
                        )?;
                        let needed_sweep = exact_sweep
                            .checked_sub(parent.fee_sats())
                            .context("parent already covers package fee")?;
                        ensure!(
                            total_in >= needed_sweep,
                            "insufficient sponsor funds: available {total_in} sats, need at least {needed_sweep} sats"
                        );
                        (sweep, sweep_weight, sweep_vsize, total_in, exact_sweep)
                    }
                }
            };

        let base_size = serialize(&unsigned_tx).len();
        ensure!(
            base_size >= MIN_STANDARD_NONWITNESS_SIZE,
            "child non-witness size {base_size} is below standard minimum {MIN_STANDARD_NONWITNESS_SIZE}"
        );
        ensure!(
            child_weight <= MAX_STANDARD_TX_WEIGHT,
            "planned child weight {child_weight} exceeds MAX_STANDARD_TX_WEIGHT"
        );
        let package_weight = parent
            .weight()
            .checked_add(child_weight)
            .context("package weight overflow")?;
        ensure!(
            package_weight <= MAX_PACKAGE_WEIGHT,
            "planned package weight {package_weight} exceeds MAX_PACKAGE_WEIGHT"
        );
        let package_vsize = parent
            .vsize()
            .checked_add(child_vsize)
            .context("package vsize overflow")?;
        let package_fee_sats = parent
            .fee_sats()
            .checked_add(child_fee_sats)
            .context("package fee overflow")?;
        let target_feerate = goal.effective_rate(exact_target_fee_sats, package_vsize)?;
        ensure!(
            package_fee_sats >= exact_target_fee_sats
                && target_feerate.is_met_by(package_fee_sats, package_vsize),
            "planned package fee does not meet target feerate"
        );
        ensure!(
            u128::from(child_fee_sats) * u128::from(parent.vsize())
                > u128::from(parent.fee_sats()) * u128::from(child_vsize),
            "child feerate must strictly exceed parent feerate for CPFP"
        );
        let planned = PackageMetrics {
            target_feerate,
            parent_weight: parent.weight(),
            parent_vsize: parent.vsize(),
            child_weight,
            child_vsize,
            package_weight,
            package_vsize,
            parent_fee_sats: parent.fee_sats(),
            child_fee_sats,
            package_fee_sats,
            exact_target_fee_sats,
            excess_fee_sats: package_fee_sats - exact_target_fee_sats,
        };

        Ok(Self {
            parent,
            inputs,
            unsigned_tx,
            goal,
            planned,
        })
    }

    /// Validated signed parent exit transaction.
    pub fn parent(&self) -> &ParentExit {
        &self.parent
    }

    /// Unsigned CPFP child transaction. Only witness data may be attached when
    /// finalizing, preserving its txid before witness.
    pub fn unsigned_child(&self) -> &Transaction {
        &self.unsigned_tx
    }

    /// Ordered child inputs (index 0 is the parent anchor; `1..` are sponsor coins).
    pub fn inputs(&self) -> &[(Reserve, WitnessKind)] {
        &self.inputs
    }

    /// Target package feerate requested (or effective rate for an exact-fee plan).
    pub fn target_feerate(&self) -> FeeRate {
        self.planned.target_feerate
    }

    /// Planned weight, virtual size and fee accounting prior to signing.
    pub fn planned_metrics(&self) -> PackageMetrics {
        self.planned
    }

    /// Build a BIP174 v0 PSBT for the CPFP child transaction.
    ///
    /// Populates `witness_utxo` on every input and sets explicit `SIGHASH_ALL`
    /// on every signed input (leaving P2A unsigned with no sighash tag).
    pub fn create_psbt(&self) -> Result<Psbt> {
        let mut psbt = Psbt::from_unsigned_tx(self.unsigned_tx.clone())?;
        for (meta, (coin, kind)) in psbt.inputs.iter_mut().zip(&self.inputs) {
            meta.witness_utxo = Some(coin.output.clone());
            if *kind != WitnessKind::P2A {
                meta.sighash_type = Some(TapSighashType::All.into());
            }
        }
        Ok(psbt)
    }

    /// Sign one HDK two-leaf P2MR payout input (either a sponsor coin or a
    /// keyed P2MR anchor) in `psbt`, mirroring [`VerifiedContract::sign_payout_input`].
    pub fn sign_payout_input(
        &self,
        psbt: &mut Psbt,
        index: usize,
        profile: Profile,
        key: &StatelessKey,
        other: Key,
    ) -> Result<()> {
        self.payout_input_request(psbt, index, profile, key.public_key(), other)?
            .sign(key)
    }

    /// Prepare a checked wallet input for an external HDK payout signer.
    /// The PSBT is updated only after the response verifies.
    pub fn payout_input_request<'a>(
        &self,
        psbt: &'a mut Psbt,
        index: usize,
        profile: Profile,
        key: Key,
        other: Key,
    ) -> Result<StatelessRequest<'a, ()>> {
        let prevouts = self.check_psbt(psbt)?;
        let (_, kind) = self
            .inputs
            .get(index)
            .context("sponsor input index out of range")?;
        ensure!(
            kind.p2mr_profile() == Some(profile),
            "P2MR signing profile does not match planned input kind"
        );
        wallet::payout_request(psbt, &prevouts, index, profile, key, other)
    }

    /// Verify every input witness in `psbt`, attach only witnesses so the child
    /// txid before witness is preserved, and verify the actual finalized
    /// weights and package feerate.
    pub fn finalize(&self, psbt: &Psbt) -> Result<SponsoredPackage> {
        let prevouts = self.check_psbt(psbt)?;
        let mut child = self.unsigned_tx.clone();
        for (i, (_, kind)) in self.inputs.iter().enumerate() {
            let meta = &psbt.inputs[i];
            ensure!(
                !meta.proprietary.keys().any(|k| k.prefix == b"HDK"),
                "unexpected HDK splice metadata on sponsor input"
            );
            child.input[i].witness = verify_psbt_input(psbt, &prevouts, i, *kind)?;
        }
        ensure!(
            child.compute_txid() == self.unsigned_tx.compute_txid(),
            "child txid changed after attaching witnesses"
        );
        let metrics = compute_and_check_final_metrics(
            &self.parent,
            &child,
            self.planned.child_fee_sats,
            self.goal,
        )?;
        Ok(SponsoredPackage {
            parent: self.parent.tx().clone(),
            child,
            metrics,
        })
    }

    fn check_psbt(&self, psbt: &Psbt) -> Result<Vec<TxOut>> {
        ensure!(
            psbt.version == 0
                && psbt.unsigned_tx == self.unsigned_tx
                && psbt.inputs.len() == self.inputs.len()
                && psbt.outputs.len() == self.unsigned_tx.output.len(),
            "PSBT differs from the planned sponsor transaction"
        );
        let mut prevouts = Vec::with_capacity(self.inputs.len());
        for (i, (meta, (coin, kind))) in psbt.inputs.iter().zip(&self.inputs).enumerate() {
            ensure!(
                meta.witness_utxo
                    .as_ref()
                    .is_none_or(|out| out == &coin.output)
                    && meta.final_script_sig.as_ref().is_none_or(|s| s.is_empty()),
                "inconsistent sponsor PSBT metadata"
            );
            if *kind == WitnessKind::P2A {
                ensure!(
                    meta.sighash_type.is_none(),
                    "P2A anchor input must not specify a sighash type"
                );
            } else {
                ensure!(
                    meta.sighash_type
                        .is_none_or(|ty| ty == TapSighashType::All.into()),
                    "sponsor input requires SIGHASH_ALL"
                );
            }
            if let Some(prev_tx) = &meta.non_witness_utxo {
                ensure!(
                    prev_tx.compute_txid() == coin.outpoint.txid
                        && prev_tx.output.get(coin.outpoint.vout as usize) == Some(&coin.output),
                    "PSBT non_witness_utxo does not match expected parent output"
                );
                if i == 0 {
                    ensure!(
                        prev_tx.compute_txid() == self.parent.txid(),
                        "PSBT anchor parent transaction does not match verified parent exit"
                    );
                }
            }
            prevouts.push(coin.output.clone());
        }
        Ok(prevouts)
    }
}

/// A finalized, verified `[parent, child]` CPFP package ready for node submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SponsoredPackage {
    parent: Transaction,
    child: Transaction,
    metrics: PackageMetrics,
}

impl SponsoredPackage {
    /// The original signed precommitted parent exit transaction (untouched).
    pub fn parent(&self) -> &Transaction {
        &self.parent
    }

    /// The finalized CPFP child transaction spending the anchor and sponsor coin(s).
    pub fn child(&self) -> &Transaction {
        &self.child
    }

    /// Both transactions in topological `[parent, child]` order for `submitpackage`.
    pub fn transactions(&self) -> [&Transaction; 2] {
        [&self.parent, &self.child]
    }

    /// Exact finalized weights, virtual sizes and integer fees.
    pub fn metrics(&self) -> PackageMetrics {
        self.metrics
    }

    /// Re-verify that this package's parent exit belongs to `ready`, that its
    /// beneficiary outputs and signatures are intact, and that the child spends
    /// the parent's anchor output.
    pub fn verify_against_ready(
        &self,
        ready: &VerifiedContract,
        sponsor_inputs: &[SponsorInput],
        anchor_vout: u32,
        anchor_kind: WitnessKind,
        target_feerate: FeeRate,
    ) -> Result<PackageMetrics> {
        let parent_exit =
            ParentExit::from_ready_at(ready, self.parent.clone(), anchor_vout, anchor_kind)?;
        verify_child_for_parent(&parent_exit, &self.child, sponsor_inputs, target_feerate)
    }
}

/// Independently verify a raw `[parent, child]` package against trusted prevouts
/// and a target feerate without requiring the contract archive.
///
/// Rejects missing or wrong parents (where `child.input[0]` does not spend
/// `parent:anchor_vout`), conflicting inputs, invalid witnesses, dust outputs on
/// the child, weight limit violations and underfunded package feerates.
pub fn verify_package(
    parent: &Transaction,
    child: &Transaction,
    parent_prevouts: &[TxOut],
    sponsor_inputs: &[SponsorInput],
    anchor_vout: u32,
    anchor_kind: WitnessKind,
    target_feerate: FeeRate,
) -> Result<PackageMetrics> {
    let parent_exit =
        ParentExit::from_transaction(parent.clone(), parent_prevouts, anchor_vout, anchor_kind)?;
    verify_child_for_parent(&parent_exit, child, sponsor_inputs, target_feerate)
}

/// Plan, sign and finalize a CPFP child using a reusable signing callback.
///
/// For deterministic witness kinds (`P2A`, `P2trKeyPath`, `P2mrTyped`,
/// `P2mrHashCover`), the callback runs once and produces an exact-fee package
/// (`excess_fee_sats == 0` under [`ChangePolicy::RequireChange`]).
///
/// For variable-length low-S P2WPKH DER signatures, if the first signed child
/// turns out smaller than the 72-byte upper-bound estimate and drops `child_vsize`,
/// this helper attempts one exact-sized re-plan using the measured witness
/// lengths. If RFC 6979 produces a 72-byte signature for the tighter change
/// amount, it falls back safely to the first verified package so the package
/// never underpays `target_feerate`. When any input uses a first-use key, the
/// helper returns the first valid package even if a DER input was shorter.
pub fn sponsor_with_signer<F>(
    parent: ParentExit,
    sponsor_inputs: Vec<SponsorInput>,
    change: ChangePolicy,
    target_feerate: FeeRate,
    mut sign: F,
) -> Result<SponsoredPackage>
where
    F: FnMut(&SponsorPlan, &mut Psbt) -> Result<()>,
{
    let plan = SponsorPlan::new(
        parent.clone(),
        sponsor_inputs.clone(),
        change.clone(),
        target_feerate,
    )?;
    let mut psbt = plan.create_psbt()?;
    sign(&plan, &mut psbt)?;
    let first = plan.finalize(&psbt)?;

    // Optimizing a variable DER length changes the digest for every input.
    // Never invoke a first-use callback a second time on a different child.
    if plan
        .inputs()
        .iter()
        .any(|(_, k)| matches!(k, WitnessKind::P2mrFirstUse(_)))
        || first.metrics().excess_fee_sats == 0
        || first.metrics().child_vsize >= plan.planned_metrics().child_vsize
    {
        return Ok(first);
    }

    let measured: Vec<Witness> = first
        .child()
        .input
        .iter()
        .map(|txin| {
            let items: Vec<Vec<u8>> = txin.witness.iter().map(|w| vec![0u8; w.len()]).collect();
            Witness::from_slice(&items)
        })
        .collect();

    if let Ok(tight_plan) = SponsorPlan::with_witness_templates(
        parent,
        sponsor_inputs,
        change,
        FeeGoal::Rate(target_feerate),
        &measured,
    ) {
        let mut tight_psbt = tight_plan.create_psbt()?;
        sign(&tight_plan, &mut tight_psbt)?;
        if let Ok(tight) = tight_plan.finalize(&tight_psbt)
            && tight.metrics().package_fee_sats <= first.metrics().package_fee_sats
        {
            return Ok(tight);
        }
    }

    Ok(first)
}

fn verify_child_for_parent(
    parent: &ParentExit,
    child: &Transaction,
    sponsor_inputs: &[SponsorInput],
    target_feerate: FeeRate,
) -> Result<PackageMetrics> {
    ensure!(
        !sponsor_inputs.is_empty(),
        "sponsor must contribute at least one wallet fee input"
    );
    ensure!(
        !child.output.is_empty(),
        "child transaction must have at least one output"
    );
    ensure!(
        child.version == transaction::Version::ONE || child.version == transaction::Version::TWO,
        "child transaction must be version 1 or 2 for a non-TRUC parent"
    );
    ensure!(
        child.input.len() == 1 + sponsor_inputs.len(),
        "child input count does not match anchor plus sponsor inputs"
    );
    ensure!(
        child.input[0].previous_output == parent.anchor_outpoint(),
        "child input 0 does not spend the verified parent anchor outpoint"
    );

    let parent_spent: BTreeSet<OutPoint> = parent
        .tx()
        .input
        .iter()
        .map(|txin| txin.previous_output)
        .collect();
    let mut seen = BTreeSet::from([parent.anchor_outpoint()]);

    let mut prevouts = Vec::with_capacity(child.input.len());
    let mut kinds = Vec::with_capacity(child.input.len());
    prevouts.push(parent.anchor_output().clone());
    kinds.push(parent.anchor_kind());

    let mut total_in = parent.anchor_output().value.to_sat();
    for (txin, sponsor) in child.input[1..].iter().zip(sponsor_inputs) {
        let validated = SponsorInput::new(sponsor.coin.clone(), sponsor.kind)?;
        ensure!(
            txin.previous_output == validated.coin.outpoint,
            "child sponsor input outpoint mismatch"
        );
        ensure!(
            !parent_spent.contains(&validated.coin.outpoint),
            "child sponsor input conflicts with parent input"
        );
        ensure!(
            seen.insert(validated.coin.outpoint),
            "duplicate child input outpoint"
        );
        total_in = total_in
            .checked_add(validated.coin.output.value.to_sat())
            .context("child input value overflow")?;
        prevouts.push(validated.coin.output);
        kinds.push(validated.kind);
    }
    ensure!(
        total_in <= Amount::MAX_MONEY.to_sat(),
        "child inputs exceed MAX_MONEY"
    );

    let mut total_out = 0u64;
    for out in &child.output {
        ensure!(
            out.value <= Amount::MAX_MONEY && !out.script_pubkey.is_empty(),
            "invalid child output"
        );
        let dust = dust_threshold_sats(&out.script_pubkey, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB)?;
        ensure!(
            out.value.to_sat() >= dust,
            "child transaction contains a dust output"
        );
        total_out = total_out
            .checked_add(out.value.to_sat())
            .context("child output value overflow")?;
    }
    ensure!(total_in > total_out, "child transaction must pay a fee");
    let child_fee_sats = total_in - total_out;

    // Strip witnesses into a synthetic PSBT and verify every input cryptographically.
    let mut unsigned = child.clone();
    for txin in &mut unsigned.input {
        ensure!(
            txin.script_sig.is_empty(),
            "child native witness input must have empty scriptSig"
        );
        txin.witness = Witness::new();
    }
    let base_size = serialize(&unsigned).len();
    ensure!(
        base_size >= MIN_STANDARD_NONWITNESS_SIZE,
        "child non-witness size {base_size} is below standard minimum {MIN_STANDARD_NONWITNESS_SIZE}"
    );
    let mut psbt = Psbt::from_unsigned_tx(unsigned)?;
    for (((meta, txin), prevout), kind) in psbt
        .inputs
        .iter_mut()
        .zip(&child.input)
        .zip(&prevouts)
        .zip(&kinds)
    {
        meta.witness_utxo = Some(prevout.clone());
        if *kind != WitnessKind::P2A || !txin.witness.is_empty() {
            meta.final_script_witness = Some(txin.witness.clone());
        }
    }
    for (i, kind) in kinds.iter().enumerate() {
        let verified = verify_psbt_input(&psbt, &prevouts, i, *kind)?;
        ensure!(
            verified == child.input[i].witness,
            "child witness failed canonical verification"
        );
    }

    compute_and_check_final_metrics(parent, child, child_fee_sats, FeeGoal::Rate(target_feerate))
}

fn compute_and_check_final_metrics(
    parent: &ParentExit,
    child: &Transaction,
    child_fee_sats: u64,
    goal: FeeGoal,
) -> Result<PackageMetrics> {
    let child_weight = child.weight().to_wu();
    ensure!(
        child_weight <= MAX_STANDARD_TX_WEIGHT,
        "finalized child weight {child_weight} exceeds MAX_STANDARD_TX_WEIGHT"
    );
    let package_weight = parent
        .weight()
        .checked_add(child_weight)
        .context("package weight overflow")?;
    ensure!(
        package_weight <= MAX_PACKAGE_WEIGHT,
        "finalized package weight {package_weight} exceeds MAX_PACKAGE_WEIGHT"
    );
    let child_vsize = child.vsize() as u64;
    ensure!(child_vsize > 0, "zero child vsize");
    let package_vsize = parent
        .vsize()
        .checked_add(child_vsize)
        .context("package vsize overflow")?;
    let package_fee_sats = parent
        .fee_sats()
        .checked_add(child_fee_sats)
        .context("package fee overflow")?;
    let exact_target_fee_sats = goal.exact_fee(package_vsize)?;
    let target_feerate = goal.effective_rate(exact_target_fee_sats, package_vsize)?;
    ensure!(
        package_fee_sats >= exact_target_fee_sats
            && target_feerate.is_met_by(package_fee_sats, package_vsize),
        "finalized package fee {package_fee_sats} sats for {package_vsize} vB falls below target {exact_target_fee_sats} sats ({} sat/kvB)",
        target_feerate.sat_per_kvb()
    );
    ensure!(
        u128::from(child_fee_sats) * u128::from(parent.vsize())
            > u128::from(parent.fee_sats()) * u128::from(child_vsize),
        "child feerate must strictly exceed parent feerate for CPFP"
    );
    Ok(PackageMetrics {
        target_feerate,
        parent_weight: parent.weight(),
        parent_vsize: parent.vsize(),
        child_weight,
        child_vsize,
        package_weight,
        package_vsize,
        parent_fee_sats: parent.fee_sats(),
        child_fee_sats,
        package_fee_sats,
        exact_target_fee_sats,
        excess_fee_sats: package_fee_sats - exact_target_fee_sats,
    })
}

fn measure_with_witnesses(unsigned_tx: &Transaction, witnesses: &[Witness]) -> Result<(u64, u64)> {
    ensure!(
        unsigned_tx.input.len() == witnesses.len(),
        "witness count does not match input count"
    );
    let mut tx = unsigned_tx.clone();
    for (txin, witness) in tx.input.iter_mut().zip(witnesses) {
        txin.witness = witness.clone();
    }
    Ok((tx.weight().to_wu(), tx.vsize() as u64))
}

fn verify_psbt_input(
    psbt: &Psbt,
    prevouts: &[TxOut],
    index: usize,
    kind: WitnessKind,
) -> Result<Witness> {
    let meta = &psbt.inputs[index];
    kind.check_script(&prevouts[index].script_pubkey)?;
    match kind {
        WitnessKind::P2A => {
            ensure!(
                meta.partial_sigs.is_empty()
                    && meta.tap_key_sig.is_none()
                    && meta.tap_script_sigs.is_empty()
                    && meta.redeem_script.is_none()
                    && meta.witness_script.is_none()
                    && meta.tap_scripts.is_empty()
                    && meta.sighash_type.is_none()
                    && meta.final_script_sig.as_ref().is_none_or(|s| s.is_empty())
                    && meta
                        .final_script_witness
                        .as_ref()
                        .is_none_or(Witness::is_empty),
                "P2A anchor input must carry an empty witness and no signatures"
            );
            Ok(Witness::new())
        }
        WitnessKind::P2wpkh | WitnessKind::P2trKeyPath => {
            wallet::verified_witness(psbt, prevouts, index)
        }
        WitnessKind::P2mrTyped | WitnessKind::P2mrHashCover | WitnessKind::P2mrFirstUse(_) => {
            let (profile, witness) = wallet::verified_payout(psbt, prevouts, index)?;
            ensure!(
                kind.p2mr_profile() == Some(profile),
                "P2MR payout witness profile differs from the plan"
            );
            let signature = crate::signing::Signature::from_all(&witness[0])?;
            ensure!(
                match kind {
                    WitnessKind::P2mrFirstUse(_) => signature.is_first_use(),
                    _ => signature.0.len() == STATELESS_SIGNATURE_SIZE,
                },
                "P2MR approval size differs from the sponsor plan"
            );
            Ok(witness)
        }
    }
}

fn is_supported_anchor_script(script: &Script) -> bool {
    is_anchor_script(script) || script.is_p2wpkh() || script.is_p2tr() || wallet::is_p2mr(script)
}
