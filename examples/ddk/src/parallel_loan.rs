//! Genuine synthetic parallel loan executed offline through both DDK 2.0.0-rc.11
//! (`ddk::contract`) and local HDK (`hdk::contract`).
//!
//! Both flows model the same single-funded Bitcoin-collateralized loan:
//! - The borrower posts a single P2WPKH wallet coin (`150_000` sats) as funding input.
//! - The lender contributes zero BTC collateral (`accept_collateral = 0`, no lender inputs).
//! - Both parties agree on the same three enumerated outcomes (`repaid`, `liquidated`, `default`)
//!   paying the exact same net satoshi amounts to the exact same P2WPKH payout scripts, plus a
//!   timeout/refund path returning the `100_000` sat principal to the borrower.
//! - Both flows prefer external signing boundaries (`external::{accept_request, complete_accept,
//!   sign_request, complete_sign, finalize_request, complete_finalize}`) and sign the borrower's
//!   P2WPKH funding input with the exact same pure-`bitcoin` PSBT wallet signer.
//!
//! Protocol differences are preserved rather than hidden:
//! - **Fees & locked amount**: DDK derives funding and CET fees from `fee_rate_per_vb` and adds
//!   the CET closing fee on top of `total_collateral` inside the 2-of-2 funding output. HDK fixes
//!   absolute satoshi fees (`funding.fee_sats` and `terms.exit_fee_sats`) and deducts
//!   `exit_fee_sats` from `locked_sats`, so delivering identical net payouts requires
//!   `locked_sats = principal_sats + exit_fee_sats`.
//! - **Timeout / refund**: DDK mandates `refund_locktime` (here a Unix timestamp checked against
//!   `event_maturity_epoch` and `now_unix`) and puts `cet_locktime` on every CET. This comparison
//!   uses HDK's optional block-height timeout with immediately eligible outcomes. The native
//!   upgrade example inherits the original DDK Unix locktimes for outcomes and refunds.
//! - **Funding authorization order**: DDK includes the borrower's funding witness inside `SignDlc`
//!   before finalization. HDK carries exit signatures only in `Accept` and `Sign`, pins an
//!   independently reviewed `offer_id`, persists and reloads saved replies across restarts
//!   (because `Mode::Stateful` `ExitSigner` is one-use), and requires both `BackupAck`s before
//!   `external::finalize_request` releases the funding PSBT.
//! - **Settlement**: DDK rc.11 `sign_cet` / `sign_refund` require a party's DLC funding secret key
//!   in-process (keyless settlement is proposed in PR #228). HDK settles keylessly from the
//!   verified archive (or single-outcome `Claim`) plus the oracle's hash preimage opening.

use anyhow::{Context, Result, ensure};
use ddk::contract as dlc;
use ddk_dlc::secp256k1_zkp::{
    All, EcdsaAdaptorSignature, Keypair, PublicKey as ZkpPublicKey, Secp256k1,
    SecretKey as ZkpSecretKey, XOnlyPublicKey,
};
use ddk_messages::contract_msgs::{
    ContractDescriptor, ContractInfo, ContractInfoInner, ContractOutcome,
    EnumeratedContractDescriptor, SingleContractInfo,
};
use ddk_messages::oracle_msgs::{
    EnumEventDescriptor, EventDescriptor, OracleAnnouncement, OracleAttestation, OracleEvent,
    OracleInfo, SingleOracleInfo, tagged_announcement_msg, tagged_attestation_msg,
};
use ddk_messages::{AcceptDlc, FundingInput, OfferDlc, SignDlc};
use hdk::bitcoin::absolute::LockTime;
use hdk::bitcoin::hashes::Hash;
use hdk::bitcoin::psbt::Psbt;
use hdk::bitcoin::sighash::{EcdsaSighashType, SighashCache};
use hdk::bitcoin::transaction::Version;
use hdk::bitcoin::{
    Amount, Network, OutPoint, PublicKey as BtcPublicKey, ScriptBuf, Sequence, Transaction, TxIn,
    TxOut, Txid, WPubkeyHash, Witness,
};
use hdk::contract as dhc;
use hdk::contract::delivery::{BackupAck, Role};
use hdk::contract::events::Receipt;
use hdk::contract::funding::Funding;
use hdk::contract::review::{ReviewVerdict, VerifyPolicy};
use hdk::oracle::{self, Digest};
use hdk::p2mr::Profile;
use hdk::signing::{ExitSigner, Mode, StatelessKey};
use hdk::wire;
use std::collections::BTreeMap;

/// Outcome labels shared by both contract engines.
pub const OUTCOME_REPAID: &str = "repaid";
pub const OUTCOME_LIQUIDATED: &str = "liquidated";
pub const OUTCOME_DEFAULT: &str = "default";
pub const ALL_OUTCOMES: [&str; 3] = [OUTCOME_REPAID, OUTCOME_LIQUIDATED, OUTCOME_DEFAULT];

/// Agreed loan economics and shared Bitcoin wallet setup.
#[derive(Clone, Debug)]
pub struct LoanSpec {
    /// Borrower's P2WPKH funding UTXO value in satoshis.
    pub borrower_utxo_sats: u64,
    /// Net principal collateral paid out across outcomes (100_000 sats).
    pub principal_sats: u64,
    /// Borrower payout on `"liquidated"`.
    pub liquidated_borrower_sats: u64,
    /// Lender payout on `"liquidated"`.
    pub liquidated_lender_sats: u64,
    /// DDK fee rate in sat/vB (applied to both funding and CETs).
    pub ddk_fee_rate_per_vb: u64,
    /// DDK oracle event maturity Unix timestamp.
    pub ddk_event_maturity_unix: u32,
    /// DDK accepting party's clock (Unix timestamp before maturity).
    pub ddk_now_unix: u64,
    /// DDK CET locktime (Unix timestamp, <= maturity).
    pub ddk_cet_locktime: u32,
    /// DDK mandatory refund locktime (Unix timestamp, maturity + 24h).
    pub ddk_refund_locktime: u32,
    /// DDK accepting policy min/max timeout interval after maturity.
    pub ddk_min_timeout_interval: u32,
    pub ddk_max_timeout_interval: u32,
    /// HDK explicit absolute exit fee per outcome/timeout transaction.
    pub hdk_exit_fee_sats: u64,
    /// HDK explicit absolute funding transaction fee.
    pub hdk_funding_fee_sats: u64,
    /// HDK explicit optional timeout block height (`OP_CLTV`).
    pub hdk_timeout_height: u32,
    /// Shared synthetic confirmed previous transaction funding the borrower's UTXO.
    pub prev_tx: Transaction,
    /// Outpoint of the borrower's funding coin (`prev_tx:0`).
    pub funding_outpoint: OutPoint,
    /// Borrower's P2WPKH wallet secret key (used by the shared external PSBT signer).
    pub borrower_wallet_sk: ZkpSecretKey,
    /// Borrower's funding UTXO scriptPubKey (native P2WPKH).
    pub borrower_wallet_spk: ScriptBuf,
    /// Borrower's payout scriptPubKey (native P2WPKH, identical in both flows).
    pub borrower_payout_spk: ScriptBuf,
    /// Lender's payout scriptPubKey (native P2WPKH, identical in both flows).
    pub lender_payout_spk: ScriptBuf,
    /// Borrower's change scriptPubKey (native P2WPKH, identical in both flows).
    pub borrower_change_spk: ScriptBuf,
}

impl LoanSpec {
    /// Deterministic synthetic regtest loan specification used by both engines.
    pub fn synthetic() -> Result<Self> {
        let secp = Secp256k1::new();
        let borrower_wallet_sk = ZkpSecretKey::from_slice(&[0x11; 32])?;
        let borrower_wallet_pk = BtcPublicKey::new(borrower_wallet_sk.public_key(&secp));
        let borrower_wallet_spk =
            ScriptBuf::new_p2wpkh(&borrower_wallet_pk.wpubkey_hash().context("compressed pk")?);

        let borrower_payout_spk = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x21; 20]));
        let lender_payout_spk = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x22; 20]));
        let borrower_change_spk = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x23; 20]));

        let borrower_utxo_sats = 150_000;
        let prev_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([0x0a; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(borrower_utxo_sats),
                script_pubkey: borrower_wallet_spk.clone(),
            }],
        };
        let funding_outpoint = OutPoint::new(prev_tx.compute_txid(), 0);

        Ok(Self {
            borrower_utxo_sats,
            principal_sats: 100_000,
            liquidated_borrower_sats: 40_000,
            liquidated_lender_sats: 60_000,
            ddk_fee_rate_per_vb: 2,
            ddk_event_maturity_unix: 1_800_000_000,
            ddk_now_unix: 1_799_990_000,
            ddk_cet_locktime: 1_800_000_000,
            ddk_refund_locktime: 1_800_086_400,
            ddk_min_timeout_interval: 3_600,
            ddk_max_timeout_interval: 604_800,
            hdk_exit_fee_sats: 1_000,
            hdk_funding_fee_sats: 500,
            hdk_timeout_height: 500_000,
            prev_tx,
            funding_outpoint,
            borrower_wallet_sk,
            borrower_wallet_spk,
            borrower_payout_spk,
            lender_payout_spk,
            borrower_change_spk,
        })
    }

    /// Agreed net payouts for each outcome label, in canonical order.
    pub fn expected_net_payouts(&self, outcome: &str) -> Result<Vec<(ScriptBuf, u64)>> {
        let mut payouts = match outcome {
            OUTCOME_REPAID => vec![(self.borrower_payout_spk.clone(), self.principal_sats)],
            OUTCOME_LIQUIDATED => vec![
                (
                    self.borrower_payout_spk.clone(),
                    self.liquidated_borrower_sats,
                ),
                (self.lender_payout_spk.clone(), self.liquidated_lender_sats),
            ],
            OUTCOME_DEFAULT => vec![(self.lender_payout_spk.clone(), self.principal_sats)],
            _ => anyhow::bail!("unknown outcome {outcome:?}"),
        };
        payouts.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()).then(a.1.cmp(&b.1)));
        Ok(payouts)
    }

    /// Agreed net payouts on timeout / refund (borrower recovers 100% of principal).
    pub fn expected_timeout_payouts(&self) -> Vec<(ScriptBuf, u64)> {
        vec![(self.borrower_payout_spk.clone(), self.principal_sats)]
    }
}

/// Shared pure-`bitcoin` external wallet PSBT signer for native P2WPKH inputs.
///
/// Signs every input in `psbt` whose `witness_utxo` matches `wallet_spk` with
/// low-R ECDSA `SIGHASH_ALL` and writes `final_script_witness`. The exact same
/// function signs funding PSBTs for both DDK and HDK.
pub fn sign_p2wpkh_psbt(
    psbt: &Psbt,
    wallet_sk: &ZkpSecretKey,
    wallet_spk: &ScriptBuf,
) -> Result<Psbt> {
    let secp = Secp256k1::new();
    let btc_pk = BtcPublicKey::new(wallet_sk.public_key(&secp));
    ensure!(
        ScriptBuf::new_p2wpkh(&btc_pk.wpubkey_hash().context("compressed pk")?) == *wallet_spk,
        "wallet secret key does not match wallet scriptPubKey"
    );

    let mut signed = psbt.clone();
    let unsigned_tx = signed.unsigned_tx.clone();
    let mut cache = SighashCache::new(&unsigned_tx);
    let mut signed_count = 0usize;

    for (idx, input) in signed.inputs.iter_mut().enumerate() {
        let Some(utxo) = &input.witness_utxo else {
            continue;
        };
        if &utxo.script_pubkey != wallet_spk {
            continue;
        }
        let sighash =
            cache.p2wpkh_signature_hash(idx, wallet_spk, utxo.value, EcdsaSighashType::All)?;
        let msg = ddk_dlc::secp256k1_zkp::Message::from(sighash);
        let sig = hdk::bitcoin::ecdsa::Signature {
            signature: secp.sign_ecdsa_low_r(&msg, wallet_sk),
            sighash_type: EcdsaSighashType::All,
        };
        input.final_script_witness = Some(Witness::p2wpkh(&sig, &btc_pk.inner));
        signed_count += 1;
    }

    ensure!(
        signed_count > 0,
        "external wallet found no P2WPKH input matching its script"
    );
    Ok(signed)
}

/// Canonical `(script_pubkey, value_sats)` multiset for economic payout comparison,
/// independent of output ordering (DDK sorts by serial IDs; HDK fixes output order).
pub fn normalized_outputs(tx: &Transaction) -> Vec<(ScriptBuf, u64)> {
    let mut outs: Vec<(ScriptBuf, u64)> = tx
        .output
        .iter()
        .map(|o| (o.script_pubkey.clone(), o.value.to_sat()))
        .collect();
    outs.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()).then(a.1.cmp(&b.1)));
    outs
}

// ============================================================================
// DDK 2.0.0-rc.11 Flow (external signing paths)
// ============================================================================

/// Synthetic DDK Schnorr oracle (keypair + fixed event nonce).
#[derive(Clone, Debug)]
pub struct DdkOracle {
    pub event_id: String,
    pub oracle_sk: ZkpSecretKey,
    pub nonce_sk: ZkpSecretKey,
    pub announcement: OracleAnnouncement,
}

impl DdkOracle {
    /// Build a deterministic enum oracle announcement for the three loan outcomes.
    pub fn synthetic(spec: &LoanSpec) -> Result<Self> {
        let secp = Secp256k1::new();
        let oracle_sk = ZkpSecretKey::from_slice(&[0x58; 32])?;
        let nonce_sk = ZkpSecretKey::from_slice(&[0x59; 32])?;
        let oracle_kp = Keypair::from_secret_key(&secp, &oracle_sk);
        let nonce_kp = Keypair::from_secret_key(&secp, &nonce_sk);
        let event_id = "parallel-loan-v1".to_string();
        let oracle_event = OracleEvent {
            oracle_nonces: vec![XOnlyPublicKey::from_keypair(&nonce_kp).0],
            event_maturity_epoch: spec.ddk_event_maturity_unix,
            event_descriptor: EventDescriptor::EnumEvent(EnumEventDescriptor {
                outcomes: ALL_OUTCOMES.iter().map(|s| (*s).to_string()).collect(),
            }),
            event_id: event_id.clone(),
        };
        let announcement = OracleAnnouncement {
            announcement_signature: secp
                .sign_schnorr_no_aux_rand(&tagged_announcement_msg(&oracle_event), &oracle_kp),
            oracle_public_key: XOnlyPublicKey::from_keypair(&oracle_kp).0,
            oracle_event,
        };
        Ok(Self {
            event_id,
            oracle_sk,
            nonce_sk,
            announcement,
        })
    }

    /// Sign a Schnorr attestation for `outcome` using the announced nonce.
    pub fn attest(&self, outcome: &str) -> OracleAttestation {
        let secp = Secp256k1::new();
        let oracle_kp = Keypair::from_secret_key(&secp, &self.oracle_sk);
        let sig = ddk_dlc::secp_utils::schnorrsig_sign_with_nonce(
            &secp,
            &tagged_attestation_msg(outcome),
            &oracle_kp,
            &self.nonce_sk.secret_bytes(),
        );
        OracleAttestation {
            event_id: self.event_id.clone(),
            oracle_public_key: XOnlyPublicKey::from_keypair(&oracle_kp).0,
            signatures: vec![sig],
            outcomes: vec![outcome.to_string()],
        }
    }
}

/// Synthetic external DDK contract signer answering a [`dlc::external::ContractSigningRequest`].
///
/// Computes the ECDSA sighash directly from each PSBT in the request, signs the refund
/// transaction with `SIGHASH_ALL`, and encrypts each CET adaptor signature to its adaptor point.
pub fn ddk_sign_contract_external(
    request: &dlc::external::ContractSigningRequest,
    funding_sk: &ZkpSecretKey,
) -> Result<dlc::external::ContractSignatures> {
    let secp: Secp256k1<All> = Secp256k1::new();
    let pubkey = ZkpPublicKey::from_secret_key(&secp, funding_sk);
    ensure!(
        pubkey == request.funding_pubkey,
        "external signer key does not match request.funding_pubkey"
    );

    let (refund_sighash, refund_sighash_type) = request
        .refund
        .sighash_ecdsa(0, &mut SighashCache::new(&request.refund.unsigned_tx))?;
    let refund_sig = hdk::bitcoin::ecdsa::Signature {
        signature: secp.sign_ecdsa_low_r(&refund_sighash, funding_sk),
        sighash_type: refund_sighash_type,
    };

    let mut cet_sighashes = Vec::with_capacity(request.cets.len());
    for cet in &request.cets {
        let (sighash, _) = cet.sighash_ecdsa(0, &mut SighashCache::new(&cet.unsigned_tx))?;
        cet_sighashes.push(sighash);
    }

    let adaptor_sigs = request
        .adaptor_points
        .iter()
        .map(|(cet_index, adaptor_point)| {
            EcdsaAdaptorSignature::encrypt(
                &secp,
                &cet_sighashes[*cet_index],
                funding_sk,
                adaptor_point,
            )
        })
        .collect();

    Ok(dlc::external::ContractSignatures::new(
        refund_sig,
        adaptor_sigs,
    ))
}

/// Complete artifacts from running the synthetic loan through DDK 2.0.0-rc.11.
pub struct DdkLoanRun {
    pub oracle: DdkOracle,
    pub borrower_funding_sk: ZkpSecretKey,
    pub lender_funding_sk: ZkpSecretKey,
    pub offer: OfferDlc,
    pub accept: AcceptDlc,
    pub sign: SignDlc,
    pub contract_id: [u8; 32],
    pub funding_outpoint: OutPoint,
    pub funding_output: TxOut,
    pub funding_tx: Transaction,
    pub funding_fee_sats: u64,
    pub borrower_change_sats: u64,
    pub cet_fee_sats: u64,
    pub refund_fee_sats: u64,
    pub settled_cets: BTreeMap<String, Transaction>,
    pub refund_tx: Transaction,
    pub tracker: dlc::tracker::ContractUtxoTracker,
}

impl DdkLoanRun {
    /// Public test vectors only. The upgrade step needs these keys without
    /// instantiating the fixture oracle or recreating old attestations.
    pub fn synthetic_funding_keys() -> Result<(ZkpSecretKey, ZkpSecretKey)> {
        Ok((
            ZkpSecretKey::from_slice(&[0x31; 32])?,
            ZkpSecretKey::from_slice(&[0x32; 32])?,
        ))
    }

    /// Execute the full DDK 2.0.0-rc.11 stateless external-signer lifecycle offline.
    pub fn execute(spec: &LoanSpec) -> Result<Self> {
        let secp = Secp256k1::new();
        let oracle = DdkOracle::synthetic(spec)?;
        let (borrower_funding_sk, lender_funding_sk) = Self::synthetic_funding_keys()?;
        let borrower_funding_pk = borrower_funding_sk.public_key(&secp);
        let lender_funding_pk = lender_funding_sk.public_key(&secp);

        // 1. Borrower builds the offer (single-funded: offer_collateral == total_collateral).
        let borrower_input: FundingInput = dlc::funding_input(
            &spec.prev_tx,
            0,
            Some(10),
            Sequence::ENABLE_RBF_NO_LOCKTIME.0,
            ddk_dlc::P2WPKH_WITNESS_SIZE as u16,
            ScriptBuf::new(),
        )?;
        let contract_info = ContractInfo::SingleContractInfo(SingleContractInfo {
            total_collateral: Amount::from_sat(spec.principal_sats),
            contract_info: ContractInfoInner {
                contract_descriptor: ContractDescriptor::EnumeratedContractDescriptor(
                    EnumeratedContractDescriptor {
                        payouts: vec![
                            ContractOutcome {
                                outcome: OUTCOME_REPAID.to_string(),
                                offer_payout: Amount::from_sat(spec.principal_sats),
                            },
                            ContractOutcome {
                                outcome: OUTCOME_LIQUIDATED.to_string(),
                                offer_payout: Amount::from_sat(spec.liquidated_borrower_sats),
                            },
                            ContractOutcome {
                                outcome: OUTCOME_DEFAULT.to_string(),
                                offer_payout: Amount::ZERO,
                            },
                        ],
                    },
                ),
                oracle_info: OracleInfo::Single(SingleOracleInfo {
                    oracle_announcement: oracle.announcement.clone(),
                }),
            },
        });
        let offer = dlc::create_offer(dlc::CreateOfferParams {
            chain_hash: dlc::chain_hash_from_network(Network::Regtest),
            temporary_contract_id: Some([0x44; 32]),
            contract_info,
            offer_collateral: Amount::from_sat(spec.principal_sats),
            party: dlc::PartyParams {
                funding_pubkey: borrower_funding_pk,
                funding_inputs: vec![borrower_input],
                payout_spk: spec.borrower_payout_spk.clone(),
                payout_serial_id: Some(100),
                change_spk: spec.borrower_change_spk.clone(),
                change_serial_id: Some(101),
            },
            fund_output_serial_id: Some(102),
            fee_rate_per_vb: spec.ddk_fee_rate_per_vb,
            cet_locktime: Some(spec.ddk_cet_locktime),
            refund_locktime: spec.ddk_refund_locktime,
            contract_flags: 0,
        })?;

        // 2. Lender validates the offer (structure, oracle announcement, clock & timeout policy)
        //    and accepts via external signing (zero lender collateral / zero lender inputs).
        dlc::validate_offer(
            &offer,
            spec.ddk_min_timeout_interval,
            spec.ddk_max_timeout_interval,
            spec.ddk_now_unix,
        )?;
        let lender_party = dlc::PartyParams {
            funding_pubkey: lender_funding_pk,
            funding_inputs: vec![],
            payout_spk: spec.lender_payout_spk.clone(),
            payout_serial_id: Some(200),
            change_spk: spec.lender_payout_spk.clone(),
            change_serial_id: Some(201),
        };
        let accept_req = dlc::external::accept_request(&offer, lender_party)?;
        ensure!(
            accept_req.funding().wallet_inputs.is_empty(),
            "single-funded loan has no lender wallet inputs"
        );
        let lender_contract_sigs =
            ddk_sign_contract_external(accept_req.contract(), &lender_funding_sk)?;
        // Lender signs no funding inputs, so the unsigned funding PSBT passes straight through.
        let accept_funding_psbt = accept_req.funding().psbt.clone();
        let accept_res =
            dlc::external::complete_accept(accept_req, lender_contract_sigs, &accept_funding_psbt)?;
        ensure!(
            accept_res.all_funding_signed(),
            "lender has no funding inputs left to sign"
        );
        let accept = accept_res.accept;

        // 3. Borrower verifies Accept and signs both contract exits AND borrower's wallet funding
        //    input via external signing. Notice that DDK puts borrower's funding witness in SignDlc.
        let sign_req = dlc::external::sign_request(&offer, &accept)?;
        ensure!(
            sign_req.funding().wallet_inputs.len() == 1,
            "borrower signs exactly one wallet input"
        );
        let borrower_contract_sigs =
            ddk_sign_contract_external(sign_req.contract(), &borrower_funding_sk)?;
        let borrower_signed_psbt = sign_p2wpkh_psbt(
            &sign_req.funding().psbt,
            &spec.borrower_wallet_sk,
            &spec.borrower_wallet_spk,
        )?;
        let sign_res =
            dlc::external::complete_sign(sign_req, borrower_contract_sigs, &borrower_signed_psbt)?;
        let sign = sign_res.sign;

        // 4. Independent 3-message verification on both sides (returns unsigned funding template).
        let verified = dlc::verify_signed_contract(&offer, &accept, &sign)?;
        let contract_id = verified.contract_id();
        ensure!(
            verified
                .transactions()
                .fund
                .input
                .iter()
                .all(|i| i.witness.is_empty()),
            "VerifiedContract exposes unsigned funding template"
        );

        // 5. External finalization: verifies the three messages again and completes funding.
        //    Because the lender contributes no inputs, the unsigned PSBT completes funding.
        let fin_req = dlc::external::finalize_request(&offer, &accept, &sign)?;
        let fin_psbt = fin_req.funding().psbt.clone();
        let funding_tx = dlc::external::complete_finalize(fin_req, &fin_psbt)?;
        ensure!(
            !funding_tx.input[0].witness.is_empty(),
            "completed DDK funding transaction must carry borrower witness"
        );

        let fund_vout = verified.transactions().get_fund_output_index() as u32;
        let funding_outpoint = OutPoint::new(funding_tx.compute_txid(), fund_vout);
        let funding_output = funding_tx.output[fund_vout as usize].clone();

        let total_funding_out: u64 = funding_tx.output.iter().map(|o| o.value.to_sat()).sum();
        let funding_fee_sats = spec.borrower_utxo_sats - total_funding_out;
        let borrower_change_sats = funding_tx
            .output
            .iter()
            .filter(|o| o.script_pubkey == spec.borrower_change_spk)
            .map(|o| o.value.to_sat())
            .sum();

        // 6. Settlement for every agreed outcome + mandatory refund.
        //    Note: DDK rc.11 requires a settling party's DLC funding secret key in-process.
        let mut settled_cets = BTreeMap::new();
        for outcome in ALL_OUTCOMES {
            let attestation = oracle.attest(outcome);
            // Demonstrate either party can settle with its own funding secret key.
            let settler_sk = if outcome == OUTCOME_DEFAULT {
                &lender_funding_sk
            } else {
                &borrower_funding_sk
            };
            let cet = dlc::sign_cet(&offer, &accept, &sign, settler_sk, &[(0, attestation)])?;
            ensure!(cet.input[0].previous_output == funding_outpoint);
            ensure!(!cet.input[0].witness.is_empty());
            settled_cets.insert(outcome.to_string(), cet);
        }
        let refund_tx = dlc::sign_refund(&offer, &accept, &sign, &borrower_funding_sk)?;
        ensure!(refund_tx.input[0].previous_output == funding_outpoint);
        ensure!(!refund_tx.input[0].witness.is_empty());

        let repaid_out_sum: u64 = settled_cets[OUTCOME_REPAID]
            .output
            .iter()
            .map(|o| o.value.to_sat())
            .sum();
        let cet_fee_sats = funding_output.value.to_sat() - repaid_out_sum;
        let refund_out_sum: u64 = refund_tx.output.iter().map(|o| o.value.to_sat()).sum();
        let refund_fee_sats = funding_output.value.to_sat() - refund_out_sum;

        // 7. Register funding script in DDK's standalone ContractUtxoTracker.
        let mut tracker = dlc::tracker::ContractUtxoTracker::new();
        tracker.register(contract_id, funding_output.script_pubkey.clone());

        Ok(Self {
            oracle,
            borrower_funding_sk,
            lender_funding_sk,
            offer,
            accept,
            sign,
            contract_id,
            funding_outpoint,
            funding_output,
            funding_tx,
            funding_fee_sats,
            borrower_change_sats,
            cet_fee_sats,
            refund_fee_sats,
            settled_cets,
            refund_tx,
            tracker,
        })
    }
}

// ============================================================================
// HDK Flow (new API: VerifiedContract, PartyKeys, CreateOfferParams,
// external::finalize_request / complete_finalize, independent ID pins,
// two BackupAcks, restart & saved-message replay, keyless settlement)
// ============================================================================

/// Synthetic HDK hash-based oracle (stateless SHRINCS announcement key + HMAC opening secret).
pub struct HdkOracle {
    pub event_id: Digest,
    pub opening_secret: Digest,
    pub signer: StatelessKey,
    pub announcement: oracle::Announcement,
}

impl HdkOracle {
    /// Build a fresh synthetic HDK oracle announcement over the three loan outcome labels.
    pub fn synthetic(outcomes: &BTreeMap<String, Vec<TxOut>>) -> Result<Self> {
        let event_id: Digest = [0x61; 32];
        let opening_secret: Digest = [0x62; 32];
        let signer = StatelessKey::fresh()?;
        let announcement = oracle::announce(&opening_secret, &signer, &event_id, outcomes.keys())?;
        Ok(Self {
            event_id,
            opening_secret,
            signer,
            announcement,
        })
    }

    /// Derive the deterministic SHA-256 preimage opening for `outcome`.
    pub fn opening(&self, outcome: &str) -> Digest {
        oracle::opening(&self.opening_secret, &self.event_id, outcome)
    }
}

/// Complete artifacts from running the synthetic loan through HDK.
pub struct HdkLoanRun {
    pub oracle: HdkOracle,
    pub borrower_keys: dhc::PartyKeys,
    pub lender_keys: dhc::PartyKeys,
    pub borrower_joint: StatelessKey,
    pub lender_joint: StatelessKey,
    pub offer: dhc::Offer,
    pub approved_id: Digest,
    pub accept: dhc::Accept,
    pub sign: dhc::Sign,
    pub saved_accept_wire: Vec<u8>,
    pub saved_sign_wire: Vec<u8>,
    pub saved_archive_wire: Vec<u8>,
    pub borrower_ack: BackupAck,
    pub lender_ack: BackupAck,
    pub verified: dhc::VerifiedContract,
    pub funding_outpoint: OutPoint,
    pub funding_output: TxOut,
    pub funding_tx: Transaction,
    pub funding_fee_sats: u64,
    pub borrower_change_sats: u64,
    pub exit_fee_sats: u64,
    pub settled_exits: BTreeMap<String, Transaction>,
    pub timeout_tx: Transaction,
    pub tracker: dhc::tracker::ContractUtxoTracker,
}

impl HdkLoanRun {
    /// Execute the full HDK external-signer, restart-safe, backup-gated lifecycle offline.
    pub fn execute(spec: &LoanSpec) -> Result<Self> {
        // 1. Both parties generate fresh one-use stateful ExitSigners and stateless joint keys.
        let exit_count = ALL_OUTCOMES.len() + 1; // 3 outcomes + 1 optional timeout
        let borrower_exits = ExitSigner::fresh(Mode::Stateful, exit_count)?;
        let lender_exits = ExitSigner::fresh(Mode::Stateful, exit_count)?;
        let borrower_joint = StatelessKey::fresh()?;
        let lender_joint = StatelessKey::fresh()?;
        let borrower_keys = dhc::PartyKeys::new(&borrower_exits, &borrower_joint);
        let lender_keys = dhc::PartyKeys::new(&lender_exits, &lender_joint);

        // 2. Build agreed economic terms (same net payouts as DDK; explicit exit_fee_sats and
        //    optional block-height timeout) and attach the full Funding plan before approval.
        let mut outcomes = BTreeMap::new();
        outcomes.insert(
            OUTCOME_REPAID.to_string(),
            vec![TxOut {
                value: Amount::from_sat(spec.principal_sats),
                script_pubkey: spec.borrower_payout_spk.clone(),
            }],
        );
        outcomes.insert(
            OUTCOME_LIQUIDATED.to_string(),
            vec![
                TxOut {
                    value: Amount::from_sat(spec.liquidated_borrower_sats),
                    script_pubkey: spec.borrower_payout_spk.clone(),
                },
                TxOut {
                    value: Amount::from_sat(spec.liquidated_lender_sats),
                    script_pubkey: spec.lender_payout_spk.clone(),
                },
            ],
        );
        outcomes.insert(
            OUTCOME_DEFAULT.to_string(),
            vec![TxOut {
                value: Amount::from_sat(spec.principal_sats),
                script_pubkey: spec.lender_payout_spk.clone(),
            }],
        );
        let oracle = HdkOracle::synthetic(&outcomes)?;

        let terms = dhc::Terms {
            profile: Profile::Typed,
            event_id: oracle.event_id,
            oracle: oracle.signer.public_key(),
            source: spec.funding_outpoint,
            reserve: None,
            locked_sats: spec
                .principal_sats
                .checked_add(spec.hdk_exit_fee_sats)
                .context("collateral overflow")?,
            exit_fee_sats: spec.hdk_exit_fee_sats,
            outcomes,
            timeout: Some(dhc::Timeout {
                height: spec.hdk_timeout_height,
                outputs: vec![TxOut {
                    value: Amount::from_sat(spec.principal_sats),
                    script_pubkey: spec.borrower_payout_spk.clone(),
                }],
            }),
        };
        let target = terms.funding_requirements(spec.hdk_funding_fee_sats, &[])?;
        let change = target.change(Amount::from_sat(spec.borrower_utxo_sats))?;
        let funding_plan = Funding {
            inputs: vec![dhc::Reserve {
                outpoint: spec.funding_outpoint,
                output: TxOut {
                    value: Amount::from_sat(spec.borrower_utxo_sats),
                    script_pubkey: spec.borrower_wallet_spk.clone(),
                },
            }],
            change: vec![TxOut {
                value: change,
                script_pubkey: spec.borrower_change_spk.clone(),
            }],
            fee_sats: spec.hdk_funding_fee_sats,
        };

        let offer = dhc::create_offer(dhc::CreateOfferParams {
            terms: terms.clone(),
            borrower: borrower_keys,
            lender: lender_keys,
            announcement: oracle.announcement.clone(),
            policy: None,
        })?
        .with_funding(funding_plan.clone())?;

        // Wire-encode the offer as it crosses from borrower to lender.
        let offer_wire = wire::encode(&offer)?;

        // 3. Independent review and independent offer ID pinning on BOTH sides.
        let local_policy = VerifyPolicy::from_terms(
            &terms,
            Some(&funding_plan),
            Some((borrower_keys, lender_keys)),
            &[],
            1,
            None,
        )?;
        let pre_sign_report = local_policy.review_frames(&[&offer_wire])?;
        ensure!(
            pre_sign_report.verdict == ReviewVerdict::Incomplete
                && pre_sign_report.mismatches.is_empty()
                && pre_sign_report.missing == ["offerId"],
            "independent offer review must match local terms before pinning offer_id"
        );
        offer
            .estimate(Mode::Stateful, Mode::Stateful)?
            .require_fit()?;

        // Each side independently computes and pins the offer ID after reviewing the proposal.
        let borrower_approved_id = offer.id()?;
        let lender_offer = wire::decode_offer(&offer_wire)?;
        let lender_approved_id = lender_offer.id()?;
        ensure!(borrower_approved_id == lender_approved_id);

        // 4. Lender external accept -> consumes one-use stateful ExitSigner -> saves wire frame.
        let accept_req = dhc::external::accept_request(&lender_offer, lender_approved_id)?;
        ensure!(
            accept_req.exits().count() == exit_count,
            "lender reviews every outcome and timeout exit before signing"
        );
        let lender_reply = accept_req.sign(lender_exits)?;
        let accept_verified = dhc::external::complete_accept(accept_req, lender_reply)?;

        // Simulate a process restart after lender signs: the stateful ExitSigner is already
        // consumed, so retries MUST replay the exact saved canonical wire bytes.
        let saved_accept_wire = wire::encode(&accept_verified)?;
        drop(accept_verified);
        let accept_replayed: dhc::Accept = wire::decode(&saved_accept_wire, borrower_approved_id)?;

        // 5. Borrower verifies Accept and signs exits only via external signing -> saves wire frame.
        let sign_req = dhc::external::sign_request(&offer, borrower_approved_id, &accept_replayed)?;
        ensure!(
            sign_req.funding().input[0].witness.is_empty(),
            "HDK Sign only signs exits; funding stays unsigned"
        );
        let borrower_reply = sign_req.sign(borrower_exits)?;
        let sign_verified = dhc::external::complete_sign(sign_req, borrower_reply)?;

        // Simulate a process restart after borrower signs: replay exact saved canonical Sign bytes.
        let saved_sign_wire = wire::encode(&sign_verified)?;
        drop(sign_verified);
        let sign_replayed: dhc::Sign = wire::decode(&saved_sign_wire, lender_approved_id)?;

        // 6. Both parties independently verify the complete 3-message Archive against their pinned
        //    offer ID via `verify_signed_contract`. Funding is STILL unsigned.
        let borrower_archive = dhc::Archive {
            offer: offer.clone(),
            accept: accept_replayed.clone(),
            sign: sign_replayed.clone(),
        };
        let lender_archive = dhc::Archive {
            offer: lender_offer,
            accept: accept_replayed.clone(),
            sign: sign_replayed.clone(),
        };
        let borrower_verified =
            dhc::verify_signed_contract(borrower_archive, borrower_approved_id)?;
        let lender_verified = dhc::verify_signed_contract(lender_archive, lender_approved_id)?;
        ensure!(
            borrower_verified.funding().input[0].witness.is_empty(),
            "verify_signed_contract returns unsigned funding transaction"
        );

        // 7. Persist and reread canonical archive on both sides, then exchange TWO BackupAcks
        //    signed by each party's stateless joint key (via the external StatelessRequest path).
        let borrower_saved_archive = wire::encode(borrower_verified.archive())?;
        let lender_saved_archive = wire::encode(lender_verified.archive())?;
        ensure!(
            borrower_saved_archive == lender_saved_archive,
            "both peers produce byte-identical canonical archives"
        );

        let borrower_ack = BackupAck::request_after_readback(
            &borrower_verified,
            Role::Borrower,
            &borrower_saved_archive,
        )?
        .sign(&borrower_joint)?;
        let lender_ack = BackupAck::request_after_readback(
            &lender_verified,
            Role::Lender,
            &lender_saved_archive,
        )?
        .sign(&lender_joint)?;

        // Round-trip both BackupAcks through canonical wire framing as exchanged across peers.
        let borrower_ack_wire = wire::encode(&borrower_ack)?;
        let lender_ack_wire = wire::encode(&lender_ack)?;
        let borrower_ack: BackupAck = wire::decode(&borrower_ack_wire, borrower_approved_id)?;
        let lender_ack: BackupAck = wire::decode(&lender_ack_wire, borrower_approved_id)?;

        // Verify the complete archive + both backups against the pinned VerifyPolicy.
        let pinned_policy = local_policy.with_approved_offer_id(borrower_approved_id);
        let full_report = pinned_policy.review_with_backups(&[
            &borrower_saved_archive,
            &borrower_ack_wire,
            &lender_ack_wire,
        ])?;
        ensure!(full_report.verdict == ReviewVerdict::Match);

        // 8. Backup-gated external funding finalization (`external::finalize_request` -> shared
        //    P2WPKH external wallet signer -> `external::complete_finalize`).
        let fin_req =
            dhc::external::finalize_request(&borrower_verified, &borrower_ack, &lender_ack)?;
        let signed_psbt = sign_p2wpkh_psbt(
            fin_req.funding(),
            &spec.borrower_wallet_sk,
            &spec.borrower_wallet_spk,
        )?;
        let funding_tx = dhc::external::complete_finalize(fin_req, &signed_psbt, &[])?;

        // Lender independently verifies the completed funding transaction without keys or PSBT.
        lender_verified.verify_signed_funding(&funding_tx, &[])?;

        // Use the signed transaction as a stand-in for an independent chain observation.
        let funding_outpoint = OutPoint::new(funding_tx.compute_txid(), 0);
        let funding_output = funding_tx.output[0].clone();
        ensure!(borrower_verified.outpoint() == funding_outpoint);
        ensure!(borrower_verified.collateral() == &funding_output);

        // 9. Cold recovery uses the saved archive, local approval and observed coin.
        // Each possible exit below is an independent counterfactual.
        let recovered = dhc::VerifiedContract::restore_pinned(
            &borrower_saved_archive,
            borrower_approved_id,
            funding_outpoint,
            &funding_output,
        )?;

        let mut settled_exits = BTreeMap::new();
        for outcome in ALL_OUTCOMES {
            let receipt = Receipt::Event {
                label: outcome.to_string(),
                opening: oracle.opening(outcome),
            };
            let exit_tx = receipt.settle(&recovered)?;
            // Single-outcome Claim produces the exact same signed transaction without exposing
            // other outcomes or funding inputs.
            let claim_tx = recovered.claim(outcome)?.settle(&receipt)?;
            ensure!(exit_tx == claim_tx);
            ensure!(exit_tx.input[0].previous_output == funding_outpoint);
            ensure!(!exit_tx.input[0].witness.is_empty());
            settled_exits.insert(outcome.to_string(), exit_tx);
        }
        let timeout_tx = Receipt::Timeout.settle(&recovered)?;
        ensure!(timeout_tx.input[0].previous_output == funding_outpoint);
        ensure!(timeout_tx.lock_time == LockTime::from_height(spec.hdk_timeout_height)?);

        // 10. Register verified contract in HDK's standalone ContractUtxoTracker.
        let mut tracker = dhc::tracker::ContractUtxoTracker::new();
        tracker.register(&borrower_verified)?;

        Ok(Self {
            oracle,
            borrower_keys,
            lender_keys,
            borrower_joint,
            lender_joint,
            offer,
            approved_id: borrower_approved_id,
            accept: accept_replayed,
            sign: sign_replayed,
            saved_accept_wire,
            saved_sign_wire,
            saved_archive_wire: borrower_saved_archive,
            borrower_ack,
            lender_ack,
            verified: borrower_verified,
            funding_outpoint,
            funding_output,
            funding_tx,
            funding_fee_sats: spec.hdk_funding_fee_sats,
            borrower_change_sats: change.to_sat(),
            exit_fee_sats: spec.hdk_exit_fee_sats,
            settled_exits,
            timeout_tx,
            tracker,
        })
    }
}

/// Side-by-side results of executing the same synthetic loan through both DDK and HDK.
pub struct ParallelLoanComparison {
    pub spec: LoanSpec,
    pub ddk: DdkLoanRun,
    pub hdk: HdkLoanRun,
    pub combined_watch_outpoints: Vec<OutPoint>,
    pub combined_watch_spks: Vec<ScriptBuf>,
}

impl ParallelLoanComparison {
    /// Run both engines end-to-end offline and verify that all agreed economic payouts match.
    pub fn run() -> Result<Self> {
        let spec = LoanSpec::synthetic()?;
        let ddk = DdkLoanRun::execute(&spec)?;
        let hdk = HdkLoanRun::execute(&spec)?;

        // Verify exact economic equivalence across every agreed outcome and timeout/refund.
        for outcome in ALL_OUTCOMES {
            let expected = spec.expected_net_payouts(outcome)?;
            let ddk_outs = normalized_outputs(&ddk.settled_cets[outcome]);
            let hdk_outs = normalized_outputs(&hdk.settled_exits[outcome]);
            ensure!(
                ddk_outs == expected && hdk_outs == expected,
                "outcome {outcome:?} payout mismatch: expected {expected:?}, ddk={ddk_outs:?}, hdk={hdk_outs:?}"
            );
        }
        let expected_timeout = spec.expected_timeout_payouts();
        ensure!(
            normalized_outputs(&ddk.refund_tx) == expected_timeout
                && normalized_outputs(&hdk.timeout_tx) == expected_timeout,
            "timeout/refund payout mismatch"
        );

        let (combined_watch_outpoints, combined_watch_spks) =
            crate::both_watch(&ddk.tracker, &hdk.tracker);

        Ok(Self {
            spec,
            ddk,
            hdk,
            combined_watch_outpoints,
            combined_watch_spks,
        })
    }

    /// Render a concise, honest human-readable side-by-side comparison report.
    pub fn format_report(&self) -> String {
        let mut out = String::new();
        out.push_str("=== Parallel Synthetic Loan: DDK 2.0.0-rc.11 vs HDK ===\n\n");
        out.push_str(&format!(
            "Shared borrower UTXO : {} ({} sats, native P2WPKH)\n",
            self.spec.funding_outpoint, self.spec.borrower_utxo_sats
        ));
        out.push_str(&format!(
            "Agreed net principal : {} sats (borrower-funded, lender collateral = 0)\n",
            self.spec.principal_sats
        ));
        out.push_str(&format!(
            "Agreed outcomes      : repaid={} B, liquidated={} B / {} L, default={} L, timeout/refund={} B\n\n",
            self.spec.principal_sats,
            self.spec.liquidated_borrower_sats,
            self.spec.liquidated_lender_sats,
            self.spec.principal_sats,
            self.spec.principal_sats,
        ));

        out.push_str("1. Funding Transaction (amounts, fees, scripts, sizes)\n");
        out.push_str(&format!(
            "   DDK : txid={} | locked={} sats (principal {} + computed CET fee {}) | funding_fee={} sats ({} sat/vB) | change={} sats | vsize={} vB | script=P2WSH(2-of-2)\n",
            self.ddk.funding_tx.compute_txid(),
            self.ddk.funding_output.value.to_sat(),
            self.spec.principal_sats,
            self.ddk.cet_fee_sats,
            self.ddk.funding_fee_sats,
            self.spec.ddk_fee_rate_per_vb,
            self.ddk.borrower_change_sats,
            self.ddk.funding_tx.vsize(),
        ));
        out.push_str(&format!(
            "   HDK : txid={} | locked={} sats (principal {} + explicit exit_fee {}) | funding_fee={} sats (fixed) | change={} sats | vsize={} vB | script=P2MR(v2)\n\n",
            self.hdk.funding_tx.compute_txid(),
            self.hdk.funding_output.value.to_sat(),
            self.spec.principal_sats,
            self.hdk.exit_fee_sats,
            self.hdk.funding_fee_sats,
            self.hdk.borrower_change_sats,
            self.hdk.funding_tx.vsize(),
        ));

        out.push_str("2. Settlement Transactions (identical net payouts; different fees, locktimes, sizes, key needs)\n");
        for outcome in ALL_OUTCOMES {
            let d_tx = &self.ddk.settled_cets[outcome];
            let h_tx = &self.hdk.settled_exits[outcome];
            out.push_str(&format!(
                "   Outcome {:<10} | DDK: lock_time={} fee={} sats vsize={} vB (keyed sign_cet) | HDK: lock_time={} fee={} sats vsize={} vB (keyless Receipt::settle)\n",
                outcome,
                d_tx.lock_time,
                self.ddk.cet_fee_sats,
                d_tx.vsize(),
                h_tx.lock_time,
                self.hdk.exit_fee_sats,
                h_tx.vsize(),
            ));
        }
        out.push_str(&format!(
            "   Timeout/Refund     | DDK: lock_time={} (mandatory Unix time) fee={} sats vsize={} vB (keyed sign_refund) | HDK: lock_time={} (optional OP_CLTV height) fee={} sats vsize={} vB (keyless Receipt::Timeout)\n\n",
            self.ddk.refund_tx.lock_time,
            self.ddk.refund_fee_sats,
            self.ddk.refund_tx.vsize(),
            self.hdk.timeout_tx.lock_time,
            self.hdk.exit_fee_sats,
            self.hdk.timeout_tx.vsize(),
        ));

        out.push_str("3. Signing Boundary, Restart Replay & Authorization Differences\n");
        out.push_str(&format!(
            "   DDK : SignDlc carries borrower funding witness before finalize; temporary_id + funding outpoint -> contract_id={}\n",
            hex_prefix(&self.ddk.contract_id)
        ));
        out.push_str(&format!(
            "   HDK : Accept ({} B) & Sign ({} B) carry exits only; replayed from saved wire frames across restart; canonical archive ({} B) requires 2 BackupAcks before finalize_request; offer_id={}\n\n",
            self.hdk.saved_accept_wire.len(),
            self.hdk.saved_sign_wire.len(),
            self.hdk.saved_archive_wire.len(),
            hex_prefix(&self.hdk.approved_id),
        ));

        out.push_str("4. Combined Watch List (`both_watch`)\n");
        out.push_str(&format!(
            "   DDK tracker : {} spk(s), {} outpoint(s) before chain sync (outpoints populate after BDK TxUpdate)\n",
            self.ddk.tracker.sync_spks().len(),
            self.ddk.tracker.sync_outpoints().len(),
        ));
        out.push_str(&format!(
            "   HDK tracker : {} spk(s), {} outpoint(s) immediately from VerifiedContract\n",
            self.hdk.tracker.sync_spks().len(),
            self.hdk.tracker.sync_outpoints().len(),
        ));
        out.push_str(&format!(
            "   Combined    : {} spk(s), {} outpoint(s)\n",
            self.combined_watch_spks.len(),
            self.combined_watch_outpoints.len(),
        ));
        out
    }
}

fn hex_prefix(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(19);
    for b in &bytes[..8] {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s.push_str("...");
    s
}
