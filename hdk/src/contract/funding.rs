//! Funding input and change plans.
pub use super::psbt::decode_funding_psbt;
use super::upgrade::DlcSource;
use super::{ContractError, Reserve, Terms, VerifiedContract, fees::WitnessKind, wallet, witness};
use crate::{
    p2mr::Profile,
    signing::{Key, Mode, Signature, StatelessKey, StatelessRequest},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Amount, Psbt, TxOut, Weight, psbt::raw::ProprietaryKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
/// All native-witness input coins and exact non-collateral outputs, in order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Funding {
    /// First input must match the offer source. A splice may include several old contracts.
    pub inputs: Vec<Reserve>,
    /// Explicit withdrawals and wallet change, after the new collateral at index zero.
    pub change: Vec<TxOut>,
    /// Fee fixed by both parties, in satoshis.
    pub fee_sats: u64,
}

/// Exact funding target before selecting coins. The exit fee is already
/// included in the collateral and must not be added a second time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FundingRequirements {
    /// Lock value plus the agreed funding fee and any explicit extra outputs.
    pub required: Amount,
    /// Absolute funding fee, independent of transaction weight.
    pub funding_fee: Amount,
}

impl FundingRequirements {
    /// Value remaining for a new change output at the specified absolute fee.
    /// Requote the fee if adding an output changes the desired fee budget.
    pub fn change(&self, available: Amount) -> Result<Amount, ContractError> {
        if available > Amount::MAX_MONEY {
            return Err(invalid_input("input amount exceeds MAX_MONEY"));
        }
        available
            .checked_sub(self.required)
            .ok_or(ContractError::InsufficientFunds {
                required: self.required,
                available,
            })
    }
}

fn invalid_input(message: &'static str) -> ContractError {
    ContractError::InvalidFundingInput(anyhow::anyhow!(message))
}

impl Terms {
    /// Compute the exact coin-selection target for this lock without an input list.
    /// Include only extra outputs already committed, such as withdrawals. Pass an
    /// empty slice when choosing how much change to return.
    pub fn funding_requirements(
        &self,
        fee_sats: u64,
        extra_outputs: &[TxOut],
    ) -> Result<FundingRequirements, ContractError> {
        if fee_sats == 0 {
            return Err(invalid_input("funding fee must be positive"));
        }
        let funding_fee = Amount::from_sat(fee_sats);
        let mut required = Amount::from_sat(self.locked_sats)
            .checked_add(funding_fee)
            .ok_or_else(|| invalid_input("fee overflow"))?;
        for output in extra_outputs {
            if output.script_pubkey.is_empty() || output.value == Amount::ZERO {
                return Err(invalid_input("invalid change"));
            }
            required = required
                .checked_add(output.value)
                .ok_or_else(|| invalid_input("change overflow"))?;
        }
        if required > Amount::MAX_MONEY {
            return Err(invalid_input("funding requirement exceeds MAX_MONEY"));
        }
        Ok(FundingRequirements {
            required,
            funding_fee,
        })
    }
}

impl Funding {
    pub(super) fn validate(&self, t: &Terms, dlc: Option<&DlcSource>) -> Result<(), ContractError> {
        if t.reserve.is_some() {
            return Err(invalid_input("duplicate reserve"));
        }
        self.check_balance(t, dlc)
    }

    fn check_balance(&self, t: &Terms, dlc: Option<&DlcSource>) -> Result<(), ContractError> {
        if self.inputs.first().map(|x| x.outpoint) != Some(t.source) {
            return Err(invalid_input("invalid first input"));
        }
        let mut coins = BTreeSet::new();
        let mut total = Amount::ZERO;
        for (idx, input) in self.inputs.iter().enumerate() {
            let spk = &input.output.script_pubkey;
            let supported = if let Some(source) = dlc.filter(|_| idx == 0) {
                source
                    .validate()
                    .map_err(ContractError::InvalidFundingInput)?;
                source.witness_script().to_p2wsh() == *spk
            } else {
                spk.is_p2wpkh() || spk.is_p2tr() || wallet::is_p2mr(spk)
            };
            if input.outpoint.is_null()
                || !coins.insert(input.outpoint)
                || !supported
                || input.output.value == Amount::ZERO
            {
                return Err(invalid_input("invalid funding input"));
            }
            total = total
                .checked_add(input.output.value)
                .ok_or_else(|| invalid_input("input overflow"))?;
        }
        let required = t.funding_requirements(self.fee_sats, &self.change)?;
        if required.change(total)? != Amount::ZERO {
            return Err(invalid_input("funding amounts or fee do not balance"));
        }
        Ok(())
    }
}

/// Reconstruct the collateral coin from the verified predecessor. Check its
/// confirmation and unspent status using your application's chain source.
pub fn create_dhc_splice_input(old: &VerifiedContract) -> Reserve {
    Reserve {
        outpoint: old.outpoint(),
        output: old.collateral().clone(),
    }
}

/// Intended signing behavior on a wallet or joint leaf. Choosing a short
/// response here only changes a quote. It does not reserve a signing position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpendMode {
    /// Full-length signature, also used when recovering from backup.
    Stateless,
    /// A fresh key on a device that can guarantee exclusive first use.
    FirstUse,
}

/// Describe every funding input in transaction order. A P2MR output alone
/// cannot distinguish a two-key wallet from a contract's joint spend.
#[derive(Clone, Copy)]
pub enum InputPath<'a> {
    /// P2WPKH or P2TR key-path with explicit ALL.
    NativeWallet,
    /// Verified DLC funding key pair at input zero.
    Dlc,
    /// The two-leaf P2MR wallet script reconstructed from both public keys.
    Payout {
        /// Script rules for this wallet, independent of the successor.
        profile: Profile,
        /// Payout leaf public keys.
        keys: [Key; 2],
        /// Expected signature on the selected leaf.
        mode: SpendMode,
    },
    /// The predecessor's exact joint leaf, with both approvals.
    Splice {
        /// Previously verified contract at this input.
        previous: &'a VerifiedContract,
        /// Borrower's intended approval.
        borrower: SpendMode,
        /// Lender's intended approval.
        lender: SpendMode,
    },
}

/// Unsigned funding weights under two signing assumptions. P2WPKH uses
/// the maximum low-S signature length in both fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FundingWeights {
    /// All signers deliver the requested lengths.
    pub planned: Weight,
    /// All wallet and joint SHRINCS responses are stateless.
    pub stateless: Weight,
}

fn wallet_kind(spk: &bitcoin::Script) -> Result<WitnessKind> {
    if spk.is_p2wpkh() {
        Ok(WitnessKind::P2wpkh)
    } else if spk.is_p2tr() {
        Ok(WitnessKind::P2trKeyPath)
    } else {
        anyhow::bail!("expected P2WPKH or P2TR wallet")
    }
}

/// Verified signatures currently present for one predecessor loan. Both can
/// be absent on a newly created PSBT. These flags apply only to the reviewed
/// PSBT. Finalization always rechecks it, including all wallet inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpliceApprovals {
    /// Input position of the previous collateral.
    pub input: usize,
    /// A valid borrower joint signature is present.
    pub borrower: bool,
    /// A valid lender joint signature is present.
    pub lender: bool,
}

pub(super) struct CheckedSplice {
    pub(super) input: usize,
    pub(super) borrower: Option<Signature>,
    pub(super) lender: Option<Signature>,
}

fn partial(key: Key) -> ProprietaryKey {
    ProprietaryKey {
        prefix: b"HDK".to_vec(),
        subtype: 1,
        key: key.0.to_vec(),
    }
}

impl VerifiedContract {
    /// Full input and fee information when supplied in the offer or resolved
    /// locally from an independently checked source. Never included in a
    /// compact archive merely by resolving it.
    pub fn funding_plan(&self) -> Option<&Funding> {
        self.offer().funding.as_ref().or(self.resolved.as_ref())
    }

    /// Complete the local PSBT information for a compact one-input lock,
    /// rollover or fixed-reserve top-up. Provide the independently obtained
    /// first coin and the exact fee approved by this wallet. Check the fixed
    /// reserve coin independently too. The offer, archive and txid never change.
    ///
    /// Full plans already include these details. Repeated calls must match the
    /// same source and fee. After restoring a compact archive, resolve it again
    /// before creating or finalizing a PSBT. Ordinary settlement never needs it.
    pub fn resolve_funding(&mut self, source: Reserve, fee_sats: u64) -> Result<(), ContractError> {
        if let Some(existing) = self.funding_plan() {
            if existing.inputs.first() != Some(&source) || existing.fee_sats != fee_sats {
                return Err(invalid_input("source or fee conflicts with funding plan"));
            }
            return Ok(());
        }
        let terms = &self.offer().terms;
        let mut inputs = vec![source];
        inputs.extend(terms.reserve.clone());
        let plan = Funding {
            inputs,
            change: vec![],
            fee_sats,
        };
        plan.check_balance(terms, None)?;
        self.resolved = Some(plan);
        Ok(())
    }

    pub(super) fn inputs(&self) -> Result<&[Reserve]> {
        Ok(&self
            .funding_plan()
            .context("offer lacks a full funding plan, resolve the first coin and fee")?
            .inputs)
    }
    /// Attach one predecessor party's approval. Independent signers can sign
    /// separate copies and merge with [Self::combine_funding_psbt]. Each partial
    /// uses a proprietary HDK key, subtype 1, followed by the joint public key.
    pub fn sign_splice_input(
        &self,
        p: &mut Psbt,
        old: &VerifiedContract,
        key: &StatelessKey,
    ) -> Result<()> {
        self.splice_input_request(p, old, key.public_key())?
            .sign(key)
    }

    /// Ask one previous joint signer to approve this successor. Completing the
    /// request adds the verified proprietary signature to the selected input.
    pub fn splice_input_request<'a>(
        &self,
        p: &'a mut Psbt,
        old: &VerifiedContract,
        key: Key,
    ) -> Result<StatelessRequest<'a, ()>> {
        self.check_psbt(p)?;
        let (index, msg) = old.amendment_message(self)?;
        let k = partial(key);
        ensure!(
            !p.inputs[index].proprietary.contains_key(&k),
            "approval already present"
        );
        old.joint_request(key, msg, move |signature| {
            p.inputs[index].proprietary.insert(k, signature.0);
        })
    }

    /// Sign one native HDK two-leaf payout coin (primary or backup). This
    /// research wallet helper accepts the other leaf's public key in either order.
    pub fn sign_payout_input(
        &self,
        p: &mut Psbt,
        index: usize,
        profile: Profile,
        key: &StatelessKey,
        other: Key,
    ) -> Result<()> {
        self.payout_input_request(p, index, profile, key.public_key(), other)?
            .sign(key)
    }

    /// Prepare a checked wallet input for an external HDK payout signer.
    /// The PSBT is updated only after the response verifies.
    pub fn payout_input_request<'a>(
        &self,
        p: &'a mut Psbt,
        index: usize,
        profile: Profile,
        key: Key,
        other: Key,
    ) -> Result<StatelessRequest<'a, ()>> {
        self.target.check_profile(profile)?;
        let prevouts = self.check_psbt(p)?;
        wallet::payout_request(p, &prevouts, index, profile, key, other)
    }

    /// Quote each explicit input path before any approvals. Reconstructs
    /// each wallet script and checks each predecessor against the transaction.
    /// The signer must decide whether it can actually use a short signature.
    /// After receiving signatures, use [Self::estimate_approved_funding_weight].
    /// Funding data for a compact offer must be resolved first.
    pub fn estimate_funding_paths(&self, paths: &[InputPath<'_>]) -> Result<FundingWeights> {
        let coins = self.inputs()?;
        ensure!(
            paths.len() == coins.len(),
            "supply a path for each funding input"
        );
        let mut tx = self.funding().clone();
        let placeholder = Signature(vec![0; Mode::Stateless.signature_bytes(1)?]);
        let mut short = 0u64;
        for (i, (&path, coin)) in paths.iter().zip(coins).enumerate() {
            let spk = &coin.output.script_pubkey;
            tx.input[i].witness = match path {
                InputPath::Dlc => {
                    ensure!(i == 0, "expected DLC at input zero");
                    self.offer()
                        .dlc
                        .as_ref()
                        .context("missing DLC predecessor")?
                        .template()
                }
                InputPath::NativeWallet => wallet_kind(spk)?.template_witness(),
                InputPath::Payout {
                    profile,
                    keys,
                    mode,
                } => {
                    self.target.check_profile(profile)?;
                    ensure!(
                        *spk == crate::p2mr::payout(profile, keys[0], keys[1])?,
                        "wrong payout at input {i}"
                    );
                    short += u64::from(mode == SpendMode::FirstUse);
                    WitnessKind::for_p2mr_profile(profile).template_witness()
                }
                InputPath::Splice {
                    previous,
                    borrower,
                    lender,
                } => {
                    ensure!(
                        previous.amendment_message(self)?.0 == i,
                        "wrong predecessor at input {i}"
                    );
                    short += u64::from(borrower == SpendMode::FirstUse)
                        + u64::from(lender == SpendMode::FirstUse);
                    witness(previous.joint_branch(), &placeholder, &placeholder, &[])
                }
            };
        }
        let stateless = tx.weight();
        let planned =
            Weight::from_wu(stateless.to_wu() - short * crate::signing::FIRST_USE_SAVINGS_WU);
        Ok(FundingWeights { planned, stateless })
    }

    /// Estimate fully signed weight from the approved plan. Supply **all**
    /// previous contracts exactly once so their joint proofs can be sized
    /// from the actual scripts. Other inputs are assumed to be wallet coins.
    /// Missing unsigned predecessors can lead to underestimation. Prefer
    /// [Self::estimate_funding_paths] to require a proof of each P2MR role.
    /// P2WPKH uses a conservative low-S size, Taproot uses explicit ALL, and
    /// HDK two-leaf P2MR uses the larger typed wallet witness. The estimate
    /// does not establish that an external wallet can sign a particular coin.
    pub fn estimate_funding_weight(&self, predecessors: &[&VerifiedContract]) -> Result<Weight> {
        self.estimate_approved_funding_weight(&self.create_funding_psbt()?, predecessors)
    }

    /// Estimate weight with the exact verified approvals already in a PSBT.
    /// Use the full stateless estimate for a missing joint signature, and the
    /// conservative wallet estimate from [Self::estimate_funding_weight] for
    /// an unsigned coin. A complete PSBT yields its actual weight. Pass each
    /// predecessor exactly once. A smaller estimate depends on retaining the
    /// signed PSBT, since signing again from backup may require more weight.
    /// This does not approve funding or prove that coins are available.
    pub fn estimate_approved_funding_weight(
        &self,
        p: &Psbt,
        predecessors: &[&VerifiedContract],
    ) -> Result<Weight> {
        let prevouts = self.check_psbt(p)?;
        let mut tx = self.funding().clone();
        let placeholder = Signature(vec![0; Mode::Stateless.signature_bytes(1)?]);
        for (old, signed) in predecessors
            .iter()
            .zip(self.checked_splices(p, predecessors)?)
        {
            tx.input[signed.input].witness = witness(
                old.joint_branch(),
                signed.lender.as_ref().unwrap_or(&placeholder),
                signed.borrower.as_ref().unwrap_or(&placeholder),
                &[],
            );
        }
        for (i, input) in tx.input.iter_mut().enumerate() {
            if !input.witness.is_empty() {
                continue;
            }
            if let Some(source) = self.offer().dlc.as_ref().filter(|_| i == 0) {
                input.witness = source.verified_witness(p, prevouts[0].value, true)?;
                continue;
            }
            let partial = &p.inputs[i];
            if partial.final_script_witness.is_some()
                || !partial.partial_sigs.is_empty()
                || partial.tap_key_sig.is_some()
                || !partial.tap_script_sigs.is_empty()
            {
                input.witness = wallet::funding_witness(p, &prevouts, i, self.target)?;
                continue;
            }
            let spk = &prevouts[i].script_pubkey;
            let kind = if wallet::is_p2mr(spk) {
                WitnessKind::P2mrTyped
            } else {
                wallet_kind(spk)?
            };
            input.witness = kind.template_witness();
        }
        Ok(tx.weight())
    }

    /// Check a partially signed funding PSBT against this successor and
    /// verify every supplied predecessor approval. The result is in the
    /// caller's predecessor order. Missing signatures are reported as false.
    /// Malformed or unrelated HDK approvals cause an error. Wallet signatures
    /// are checked separately at finalization. Check backup receipts before
    /// relying on the PSBT or releasing your own signatures.
    pub fn verify_splice_approvals(
        &self,
        p: &Psbt,
        predecessors: &[&VerifiedContract],
    ) -> Result<Vec<SpliceApprovals>> {
        self.check_psbt(p)?;
        Ok(self
            .checked_splices(p, predecessors)?
            .into_iter()
            .map(|s| SpliceApprovals {
                input: s.input,
                borrower: s.borrower.is_some(),
                lender: s.lender.is_some(),
            })
            .collect())
    }

    /// Check a lender-only handoff for one previous contract and return
    /// the index of that input. The other inputs must be unsigned. The prior
    /// lender's signature covers every input and output of this exact successor.
    /// Verify the new parties' backup acknowledgments and apply your own
    /// policy to the amounts, keys, oracle, change and fees before signing.
    ///
    /// This accepts BIP174 wallet metadata. Use [Self::verify_splice_approvals]
    /// instead when other signatures can already be present.
    pub fn verify_lender_preapproval(&self, p: &Psbt, old: &VerifiedContract) -> Result<usize> {
        let mut approvals = self.verify_splice_approvals(p, &[old])?;
        let signed = approvals.pop().context("missing prior loan")?;
        ensure!(
            signed.lender && !signed.borrower,
            "expected only the previous lender's approval"
        );
        for (i, input) in p.inputs.iter().enumerate() {
            if i != signed.input {
                ensure!(
                    input.final_script_witness.is_none()
                        && input.partial_sigs.is_empty()
                        && input.tap_key_sig.is_none()
                        && input.tap_script_sigs.is_empty(),
                    "wallet input {i} must remain unsigned before borrower completion"
                );
            }
        }
        Ok(signed.input)
    }

    pub(super) fn checked_splices(
        &self,
        p: &Psbt,
        predecessors: &[&VerifiedContract],
    ) -> Result<Vec<CheckedSplice>> {
        let mut seen = BTreeSet::new();
        let mut result = Vec::with_capacity(predecessors.len());
        for old in predecessors {
            let (index, msg) = old.amendment_message(self)?;
            ensure!(seen.insert(index), "duplicate predecessor");
            let m = &p.inputs[index];
            ensure!(
                m.final_script_witness.is_none()
                    && m.tap_key_sig.is_none()
                    && m.partial_sigs.is_empty()
                    && m.tap_script_sigs.is_empty()
                    && m.redeem_script.is_none()
                    && m.witness_script.is_none(),
                "unexpected splice witness or script"
            );
            let get = |key| -> Result<Option<Signature>> {
                m.proprietary
                    .get(&partial(key))
                    .map(|raw| {
                        old.joint_request(key, msg, |s| s)?
                            .complete_spend(Signature(raw.clone()))
                    })
                    .transpose()
            };
            let borrower = get(old.offer().borrower.joint)?;
            let lender = get(old.offer().lender.joint)?;
            ensure!(
                m.proprietary.keys().filter(|k| k.prefix == b"HDK").count()
                    == usize::from(borrower.is_some()) + usize::from(lender.is_some()),
                "unexpected HDK splice approval"
            );
            result.push(CheckedSplice {
                input: index,
                borrower,
                lender,
            });
        }
        for (i, m) in p.inputs.iter().enumerate() {
            ensure!(
                seen.contains(&i) || !m.proprietary.keys().any(|k| k.prefix == b"HDK"),
                "unexpected HDK approval on wallet input"
            );
        }
        Ok(result)
    }
}
