//! Cooperative upgrade of a funded two-party DLC into a timestamped DHC.
//!
//! Authenticate the original messages with your DLC implementation and check the
//! unspent coin independently. Keep the old recovery data until chain resolution.
//! No old oracle opening or attestation is a signing prerequisite.
use super::{
    ContractError, CreateOfferParams, Offer, PartyKeys, Reserve, Terms, Timestamps,
    VerifiedContract, create_offer, delivery::BackupAck, events::Policy, external,
    funding::Funding,
};
use crate::{
    oracle::{Announcement, Digest},
    p2mr::Profile,
    signing::Key,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Amount, EcdsaSighashType, Psbt, PublicKey, ScriptBuf, Transaction, TxOut, Witness,
    absolute::LockTime,
    ecdsa,
    opcodes::all::OP_CHECKMULTISIG,
    psbt::Input,
    secp256k1::{self, Secp256k1, SecretKey},
    sighash::SighashCache,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Public DLC identity committed in the successor offer. The coin is funding input zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DlcSource {
    /// Independently pinned previous contract ID in DDK byte order.
    #[serde(serialize_with = "hex::serialize", deserialize_with = "contract_id")]
    pub contract_id: Digest,
    /// Distinct compressed secp256k1 funding keys in BIP67 order.
    #[serde(deserialize_with = "funding_keys")]
    pub keys: [secp256k1::PublicKey; 2],
}

// Standalone reference JSON also uses this type. Require the same encoding
// there as in the canonical wire frame, including compressed public keys.
fn contract_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Digest, D::Error> {
    let raw = String::deserialize(d)?;
    let mut id = [0; 32];
    hex::decode_to_slice(&raw, &mut id).map_err(serde::de::Error::custom)?;
    if raw != hex::encode(id) {
        return Err(serde::de::Error::custom(
            "expected lowercase DLC contract ID",
        ));
    }
    Ok(id)
}

fn funding_keys<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<[secp256k1::PublicKey; 2], D::Error> {
    let keys = <[String; 2]>::deserialize(d)?;
    let [a, b] = keys.map(|raw| {
        let key = raw
            .parse::<secp256k1::PublicKey>()
            .map_err(serde::de::Error::custom)?;
        if raw != key.to_string() {
            return Err(serde::de::Error::custom(
                "expected lowercase compressed DLC funding key",
            ));
        }
        Ok::<_, D::Error>(key)
    });
    Ok([a?, b?])
}

impl DlcSource {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            self.keys[0].serialize() < self.keys[1].serialize(),
            "DLC keys must be distinct and sorted"
        );
        Ok(())
    }

    /// Exact witness script for the only supported P2WSH program.
    pub fn witness_script(&self) -> ScriptBuf {
        ScriptBuf::builder()
            .push_int(2)
            .push_key(&PublicKey::new(self.keys[0]))
            .push_key(&PublicKey::new(self.keys[1]))
            .push_int(2)
            .push_opcode(OP_CHECKMULTISIG)
            .into_script()
    }

    pub(super) fn check_metadata(&self, m: &Input) -> Result<()> {
        ensure!(
            m.witness_script
                .as_ref()
                .is_none_or(|s| s == &self.witness_script())
                && m.redeem_script.is_none()
                && m.tap_key_sig.is_none()
                && m.tap_script_sigs.is_empty()
                && m.tap_scripts.is_empty()
                && m.tap_internal_key.is_none()
                && m.tap_merkle_root.is_none()
                && m.tap_key_origins.is_empty()
                && m.bip32_derivation.keys().all(|k| self.keys.contains(k))
                && m.partial_sigs
                    .keys()
                    .all(|k| k.compressed && self.keys.contains(&k.inner))
                && (m.final_script_witness.is_none() || m.partial_sigs.is_empty()),
            "unexpected DLC input metadata or signatures"
        );
        Ok(())
    }

    fn digest(&self, tx: &Transaction, value: Amount) -> Result<secp256k1::Message> {
        Ok(SighashCache::new(tx)
            .p2wsh_signature_hash(0, &self.witness_script(), value, EcdsaSighashType::All)?
            .into())
    }

    // A low-S DER signature is at most 71 bytes, plus the sighash byte.
    pub(super) fn template(&self) -> Witness {
        Witness::from_slice(&[
            &[][..],
            &[0; 72],
            &[0; 72],
            self.witness_script().as_bytes(),
        ])
    }

    pub(super) fn verified_witness(
        &self,
        p: &Psbt,
        value: Amount,
        estimate: bool,
    ) -> Result<Witness> {
        let m = &p.inputs[0];
        self.check_metadata(m)?;
        let script = self.witness_script();
        let final_stack = m.final_script_witness.as_ref();
        if let Some(w) = final_stack {
            ensure!(
                w.len() == 4 && w[0].is_empty() && &w[3] == script.as_bytes(),
                "wrong DLC witness or script"
            );
        }
        let secp = Secp256k1::verification_only();
        let digest = self.digest(&p.unsigned_tx, value)?;
        let mut w = Witness::new();
        w.push([]);
        for (i, key) in self.keys.iter().enumerate() {
            let sig = if let Some(stack) = final_stack {
                Some(ecdsa::Signature::from_slice(&stack[i + 1])?)
            } else {
                m.partial_sigs.get(&PublicKey::new(*key)).copied()
            };
            if let Some(sig) = sig {
                ensure!(
                    sig.sighash_type == EcdsaSighashType::All,
                    "DLC signature requires SIGHASH_ALL"
                );
                secp.verify_ecdsa(&digest, &sig.signature, key)
                    .context("invalid DLC funding signature")?;
                w.push(sig.serialize());
            } else {
                ensure!(estimate, "missing DLC funding signature");
                w.push([0; 72]);
            }
        }
        w.push(script.as_bytes());
        ensure!(
            final_stack.is_none_or(|s| s == &w),
            "noncanonical DLC witness"
        );
        Ok(w)
    }
}

/// Independently verified predecessor economics. Never take these from the new offer.
#[derive(Clone, Debug)]
pub struct DlcPredecessor {
    source: DlcSource,
    coin: Reserve,
    outcomes: BTreeMap<String, Vec<TxOut>>,
    timestamps: Timestamps,
    net: u64,
}

/// Newly agreed DHC identity, oracle and fee plan. All payouts and locktimes
/// are inherited from the verified predecessor.
#[derive(Clone, Debug)]
pub struct UpgradeParams {
    /// Experimental DHC script profile.
    pub profile: Profile,
    /// Independently agreed successor event.
    pub event_id: Digest,
    /// Trusted successor oracle key. May be a different provider.
    pub oracle: Key,
    /// Successor announcement for the same outcome labels.
    pub announcement: Announcement,
    /// Optional additional named-event oracles.
    pub policy: Option<Policy>,
    /// Fresh borrower exit and joint keys.
    pub borrower: PartyKeys,
    /// Fresh lender exit and joint keys.
    pub lender: PartyKeys,
    /// Closing fee reserved in addition to the inherited net payouts.
    pub exit_fee_sats: u64,
    /// Additional ordered wallet coins after the DLC.
    pub extra_inputs: Vec<Reserve>,
    /// Ordered change after the new collateral.
    pub change: Vec<TxOut>,
    /// Agreed migration transaction fee.
    pub funding_fee_sats: u64,
}

impl DlcPredecessor {
    /// Import an authenticated DLC's exact CETs and refund, including input and
    /// nLockTime checks. This checks structure, not the old adaptor signatures.
    /// Use the DDK adapter to verify the original three messages before import.
    pub fn from_verified_transactions(
        contract_id: Digest,
        mut keys: [secp256k1::PublicKey; 2],
        coin: Reserve,
        cets: BTreeMap<String, Transaction>,
        refund: &Transaction,
    ) -> Result<Self> {
        keys.sort_by_key(|k| k.serialize());
        let source = DlcSource { contract_id, keys };
        source.validate()?;
        ensure!(
            !coin.outpoint.is_null()
                && coin.output.value <= Amount::MAX_MONEY
                && source.witness_script().to_p2wsh() == coin.output.script_pubkey,
            "DLC funding coin does not match both keys"
        );
        ensure!(
            cets.len() >= 2 && cets.keys().all(|x| !x.is_empty()),
            "invalid DLC outcome menu"
        );
        let first = cets.values().next().context("no CET")?;
        let timestamps = Timestamps {
            outcome_time: first.lock_time.to_consensus_u32(),
            refund_time: refund.lock_time.to_consensus_u32(),
            refund_outputs: refund.output.clone(),
        };
        timestamps.validate()?;
        let net = refund
            .output
            .iter()
            .try_fold(0u64, |s, o| s.checked_add(o.value.to_sat()))
            .context("refund overflow")?;
        let old_fee = coin
            .output
            .value
            .to_sat()
            .checked_sub(net)
            .context("DLC refund overspends")?;
        for (tx, expected) in cets
            .values()
            .map(|tx| (tx, first.lock_time))
            .chain([(refund, refund.lock_time)])
        {
            ensure!(
                tx.input.len() == 1
                    && tx.input[0].previous_output == coin.outpoint
                    && tx.input[0].script_sig.is_empty()
                    && tx.lock_time == expected
                    && !tx.input[0].sequence.is_relative_lock_time()
                    && (expected == LockTime::ZERO || !tx.input[0].sequence.is_final()),
                "different DLC coin, relative, disabled or unequal locktime"
            );
            super::validate_payouts(&tx.output, coin.output.value.to_sat(), old_fee)
                .context("all CETs and the refund must have the same net value")?;
        }
        Ok(Self {
            source,
            coin,
            outcomes: cets.into_iter().map(|(l, tx)| (l, tx.output)).collect(),
            timestamps,
            net,
        })
    }

    /// The previous contract funding coin, including its actual output index.
    pub fn coin(&self) -> &Reserve {
        &self.coin
    }

    /// Inherited outcome labels in DHC signing order.
    pub fn labels(&self) -> impl Iterator<Item = &String> {
        self.outcomes.keys()
    }

    /// Number of fresh exit signatures needed from each DHC participant.
    pub fn exit_count(&self) -> usize {
        self.outcomes.len() + 1
    }

    /// Construct the full native migration offer. Review all new keys, event,
    /// additional inputs, funding and closing fees and change before approval.
    pub fn create_upgrade(&self, params: UpgradeParams) -> Result<Offer, ContractError> {
        let locked_sats = self.net.checked_add(params.exit_fee_sats).ok_or_else(|| {
            ContractError::InvalidFundingInput(anyhow::anyhow!("DHC collateral overflow"))
        })?;
        let mut offer = create_offer(CreateOfferParams {
            terms: Terms {
                profile: params.profile,
                event_id: params.event_id,
                oracle: params.oracle,
                source: self.coin.outpoint,
                reserve: None,
                locked_sats,
                exit_fee_sats: params.exit_fee_sats,
                outcomes: self.outcomes.clone(),
                timeout: None,
            },
            borrower: params.borrower,
            lender: params.lender,
            announcement: params.announcement,
            policy: params.policy,
        })?;
        offer.timestamps = Some(self.timestamps.clone());
        offer.dlc = Some(self.source.clone());
        offer.with_funding(Funding {
            inputs: std::iter::once(self.coin.clone())
                .chain(params.extra_inputs)
                .collect(),
            change: params.change,
            fee_sats: params.funding_fee_sats,
        })
    }

    /// Check a peer's proposal against the original coin and every inherited
    /// right. New keys, oracle, event, fees and change need independent approval.
    pub fn verify_upgrade(&self, offer: &Offer) -> Result<()> {
        offer.validate()?;
        ensure!(
            offer.dlc.as_ref() == Some(&self.source)
                && offer.funding.as_ref().and_then(|f| f.inputs.first()) == Some(&self.coin)
                && offer.terms.outcomes == self.outcomes
                && offer.timestamps.as_ref() == Some(&self.timestamps),
            "DLC predecessor, payouts or timelocks differ"
        );
        Ok(())
    }

    /// Verify inherited rights, approval and both backup acknowledgments before
    /// releasing the funding PSBT to the two old signers.
    pub fn finalize_request<'a>(
        &self,
        contract: &'a VerifiedContract,
        approved: Digest,
        a: &BackupAck,
        b: &BackupAck,
    ) -> Result<external::FinalizeRequest<'a>, ContractError> {
        if contract.id() != approved {
            return Err(ContractError::UnapprovedOffer);
        }
        self.verify_upgrade(contract.offer())
            .map_err(ContractError::InvalidOffer)?;
        external::finalize_request(contract, a, b)
    }
}

impl external::FinalizeRequest<'_> {
    /// Sign one old key's half on an independent PSBT copy. An external signer
    /// can instead return an ordinary BIP174 partial signature for input zero.
    pub fn sign_dlc_input(&self, old: &DlcPredecessor, key: &SecretKey) -> Result<Psbt> {
        old.verify_upgrade(self.contract.offer())?;
        let mut p = self.funding().clone();
        let secp = Secp256k1::new();
        let pk = key.public_key(&secp);
        ensure!(old.source.keys.contains(&pk), "not a DLC funding key");
        let msg = old.source.digest(&p.unsigned_tx, old.coin.output.value)?;
        let sig = ecdsa::Signature::sighash_all(secp.sign_ecdsa_low_r(&msg, key));
        p.inputs[0].partial_sigs.insert(PublicKey::new(pk), sig);
        Ok(p)
    }
}
