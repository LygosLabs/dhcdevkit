//! Minimal representative pre-signed DHC split chains with real P2MR SHRINCS
//! signatures, CPFP fee sponsorship, rising targets, parent-replacement controls,
//! and recovery paths.
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{
    Amount, Network, OutPoint, PrivateKey, Psbt, Script, ScriptBuf, Sequence, TapSighashType,
    Transaction, TxIn, TxOut, Txid, Witness, absolute,
    consensus::encode::serialize_hex,
    hashes::Hash,
    opcodes::all::{OP_EQUALVERIFY, OP_SHA256},
    secp256k1::{Keypair as SecpKeypair, Message as SecpMessage, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache, TapSighash},
    taproot::{LeafVersion, TapLeafHash, TapNodeHash},
    transaction,
};
use hdk::{
    contract::{
        Reserve,
        fees::{
            ANCHOR_DUST_SATS, ChangePolicy, FeeRate, PackageMetrics, ParentExit, SponsorInput,
            SponsorPlan, SponsoredPackage, WitnessKind, anchor_output, standard_anchor_output,
            verify_package,
        },
    },
    p2mr::{self, Profile},
    signing::StatelessKey,
};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use shrincs::{Keypair as ShrincsKeypair, TreeStructure, keygen, sign, verify};

/// Default fractional minrelaytxfee used in the regtest suite (5.123 sat/vB).
pub const DEFAULT_MIN_RELAY_KVB: u64 = 5_123;

/// Fixed non-dust keyed P2MR anchor output amount (330 sats at 3,000 sat/kvB).
pub const KEYED_P2MR_ANCHOR_SATS: u64 = 330;

/// Generate 32 cryptographically random bytes.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf)?;
    Ok(buf)
}

fn leaf_version(profile: Profile) -> u8 {
    match profile {
        Profile::Typed => 0xc2,
        Profile::HashCover => 0xc0,
    }
}

fn key_version(profile: Profile) -> u8 {
    match profile {
        Profile::Typed => 1,
        Profile::HashCover => 3,
    }
}

fn signing_context(profile: Profile) -> &'static [u8] {
    match profile {
        Profile::Typed => b"",
        Profile::HashCover => b"bitcoin/tapscript",
    }
}

fn check_opcodes(profile: Profile) -> (u8, u8) {
    match profile {
        Profile::Typed => (0xad, 0xac),
        Profile::HashCover => (0xd3, 0xd2),
    }
}

fn pair_bytes(profile: Profile, first: &[u8; 48], second: &[u8; 48]) -> Vec<u8> {
    let (verify_op, check_op) = check_opcodes(profile);
    let mut out = Vec::with_capacity(104);
    for (pk, op) in [(first, verify_op), (second, check_op)] {
        match profile {
            Profile::Typed => out.extend([49, 1]),
            Profile::HashCover => out.push(48),
        }
        out.extend(pk);
        out.push(op);
    }
    out
}

fn hashlock_pair_script(
    profile: Profile,
    commitment: &[u8; 32],
    borrower: &[u8; 48],
    lender: &[u8; 48],
) -> ScriptBuf {
    let mut bytes = Vec::with_capacity(140);
    bytes.extend([OP_SHA256.to_u8(), 32]);
    bytes.extend(commitment);
    bytes.push(OP_EQUALVERIFY.to_u8());
    bytes.extend(pair_bytes(profile, borrower, lender));
    ScriptBuf::from_bytes(bytes)
}

fn joint_pair_script(profile: Profile, borrower: &[u8; 48], lender: &[u8; 48]) -> ScriptBuf {
    ScriptBuf::from_bytes(pair_bytes(profile, borrower, lender))
}

#[derive(Clone, Debug)]
struct Branch {
    script: ScriptBuf,
    control: Vec<u8>,
}

fn p2mr_program(root: TapNodeHash) -> ScriptBuf {
    let mut bytes = Vec::with_capacity(34);
    bytes.extend([0x52, 32]);
    bytes.extend(root.as_byte_array());
    ScriptBuf::from_bytes(bytes)
}

fn p2mr_tree(profile: Profile, scripts: Vec<ScriptBuf>) -> Result<(ScriptBuf, Vec<Branch>)> {
    fn fold(nodes: &mut [Branch], version: LeafVersion) -> TapNodeHash {
        if nodes.len() == 1 {
            return TapNodeHash::from_script(&nodes[0].script, version);
        }
        let (left_nodes, right_nodes) = nodes.split_at_mut(nodes.len() / 2);
        let left = fold(left_nodes, version);
        let right = fold(right_nodes, version);
        for branch in left_nodes {
            branch.control.extend(right.as_byte_array());
        }
        for branch in right_nodes {
            branch.control.extend(left.as_byte_array());
        }
        TapNodeHash::from_node_hashes(left, right)
    }

    ensure!(scripts.len() >= 2, "P2MR tree requires at least two leaves");
    let lv = leaf_version(profile);
    let mut branches: Vec<Branch> = scripts
        .into_iter()
        .map(|script| Branch {
            script,
            control: vec![lv | 1],
        })
        .collect();
    let root = fold(&mut branches, LeafVersion::from_consensus(lv)?);
    Ok((p2mr_program(root), branches))
}

fn p2mr_sighash(
    tx: &Transaction,
    prevouts: &[TxOut],
    input_index: usize,
    script: &Script,
    profile: Profile,
) -> Result<[u8; 32]> {
    let leaf =
        TapLeafHash::from_script(script, LeafVersion::from_consensus(leaf_version(profile))?);
    let mut msg = Vec::with_capacity(212);
    SighashCache::new(tx).taproot_encode_signing_data_to(
        &mut msg,
        input_index,
        &Prevouts::All(prevouts),
        None,
        Some((leaf, u32::MAX)),
        TapSighashType::All,
    )?;
    ensure!(
        msg.len() == 212 && msg[207..] == [0, 255, 255, 255, 255],
        "unexpected BIP342 signing data layout"
    );
    msg[207] = key_version(profile);
    Ok(TapSighash::hash(&msg).to_byte_array())
}

fn shrincs_sign_all(
    key: &ShrincsKeypair,
    digest: &[u8; 32],
    profile: Profile,
    index: Option<u64>,
) -> Result<Vec<u8>> {
    let ctx = signing_context(profile);
    let sig = sign(digest, ctx, &key.secret, index, None)?;
    ensure!(
        sig.is_stateful() == index.is_some(),
        "unexpected SHRINCS signing mode"
    );
    ensure!(
        verify(digest, sig.as_bytes(), ctx, &key.public),
        "generated SHRINCS signature failed verification"
    );
    let mut wire = sig.as_bytes().to_vec();
    wire.push(TapSighashType::All as u8);
    Ok(wire)
}

fn build_pair_witness(
    branch: &Branch,
    borrower_sig_all: &[u8],
    lender_sig_all: &[u8],
    opening: Option<&[u8; 32]>,
) -> Witness {
    let mut w = Witness::new();
    w.push(lender_sig_all);
    w.push(borrower_sig_all);
    if let Some(preimage) = opening {
        w.push(preimage);
    }
    w.push(branch.script.as_bytes());
    w.push(&branch.control);
    w
}

/// Anchor configuration attached to each pre-signed split transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorKindConfig {
    /// Pay-to-Anchor output with explicit satoshi value (`240` non-dust or `1` ephemeral dust).
    P2a(u64),
    /// Keyed two-leaf P2MR anchor (`330` sats), preventing third-party anchor spends on v2 txs.
    KeyedP2mr(u64),
}

/// Sponsor wallet input type used on CPFP child transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SponsorKind {
    /// Taproot key-path sponsor coin (~153 vB child with P2A).
    P2tr,
    /// Post-quantum two-leaf P2MR stateless sponsor coin (~1,603 vB with P2A, ~3,069 vB with keyed P2MR).
    P2mr,
}

/// Independent sponsor wallet key material.
pub enum SponsorWallet {
    P2tr {
        privkey: PrivateKey,
        script: ScriptBuf,
    },
    P2mr {
        profile: Profile,
        primary: Box<StatelessKey>,
        backup: Box<StatelessKey>,
        script: ScriptBuf,
    },
}

impl SponsorWallet {
    pub fn fresh(kind: SponsorKind, profile: Profile) -> Result<Self> {
        match kind {
            SponsorKind::P2tr => {
                let seed = random_bytes::<32>()?;
                let secp = Secp256k1::new();
                let privkey = PrivateKey::new(SecretKey::from_slice(&seed)?, Network::Regtest);
                let internal = privkey.public_key(&secp).into();
                let script = ScriptBuf::new_p2tr(&secp, internal, None);
                Ok(Self::P2tr { privkey, script })
            }
            SponsorKind::P2mr => {
                let primary = StatelessKey::fresh()?;
                let backup = StatelessKey::fresh()?;
                let script = p2mr::payout(profile, primary.public_key(), backup.public_key())?;
                Ok(Self::P2mr {
                    profile,
                    primary: Box::new(primary),
                    backup: Box::new(backup),
                    script,
                })
            }
        }
    }

    pub fn script(&self) -> &ScriptBuf {
        match self {
            Self::P2tr { script, .. } | Self::P2mr { script, .. } => script,
        }
    }

    pub fn sponsor_input(&self, outpoint: OutPoint, sats: u64) -> Result<SponsorInput> {
        let coin = Reserve {
            outpoint,
            output: TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: self.script().clone(),
            },
        };
        match self {
            Self::P2tr { .. } => SponsorInput::p2tr(coin),
            Self::P2mr { profile, .. } => SponsorInput::p2mr(coin, *profile),
        }
    }

    pub fn sign_in_psbt(&self, plan: &SponsorPlan, psbt: &mut Psbt, index: usize) -> Result<()> {
        match self {
            Self::P2tr { privkey, .. } => sign_p2tr_psbt_input(psbt, index, *privkey),
            Self::P2mr {
                profile,
                primary,
                backup,
                ..
            } => plan.sign_payout_input(psbt, index, *profile, primary, backup.public_key()),
        }
    }
}

fn sign_p2tr_psbt_input(psbt: &mut Psbt, index: usize, privkey: PrivateKey) -> Result<()> {
    let secp = Secp256k1::new();
    let prevouts: Vec<TxOut> = psbt
        .inputs
        .iter()
        .map(|i| {
            i.witness_utxo
                .clone()
                .context("missing witness_utxo in PSBT")
        })
        .collect::<Result<_>>()?;
    let mut cache = SighashCache::new(&psbt.unsigned_tx);
    let sighash = cache.taproot_key_spend_signature_hash(
        index,
        &Prevouts::All(&prevouts),
        TapSighashType::All,
    )?;
    let kp = SecpKeypair::from_secret_key(&secp, &privkey.inner);
    let tweaked = bitcoin::key::TapTweak::tap_tweak(kp, &secp, None);
    let sig = secp.sign_schnorr_no_aux_rand(
        &SecpMessage::from_digest(sighash.to_byte_array()),
        &tweaked.to_keypair(),
    );
    let tap_sig = bitcoin::taproot::Signature {
        signature: sig,
        sighash_type: TapSighashType::All,
    };
    psbt.inputs[index].final_script_witness = Some(Witness::from_slice(&[tap_sig.to_vec()]));
    Ok(())
}

/// Key material for a keyed P2MR anchor (when `AnchorKindConfig::KeyedP2mr` is chosen).
pub struct KeyedAnchorKeys {
    pub profile: Profile,
    pub primary: StatelessKey,
    pub backup: StatelessKey,
    pub script: ScriptBuf,
}

impl KeyedAnchorKeys {
    pub fn fresh(profile: Profile) -> Result<Self> {
        let primary = StatelessKey::fresh()?;
        let backup = StatelessKey::fresh()?;
        let script = p2mr::payout(profile, primary.public_key(), backup.public_key())?;
        Ok(Self {
            profile,
            primary,
            backup,
            script,
        })
    }
}

/// One pre-signed split state and its signed exit transactions.
pub struct SplitStep {
    /// Locking script and amount spent by `split_tx` (State k-1).
    pub prevout: TxOut,
    /// Branch for cooperative joint spend of State k-1.
    joint_branch: Branch,
    /// Pre-signed split transaction `S_k` (with real P2MR witness attached).
    pub split_tx: Transaction,
    /// Pre-signed alternative repayment transaction `R_{k-1}` spending State k-1.
    pub repay_tx: Transaction,
    /// Value of `vout 0` (continuing state or final borrower remainder).
    pub continuing_sats: u64,
    /// Value of `vout 1` (sold lot).
    pub sold_sats: u64,
    /// Output index of anchor on `split_tx` (`vout 2`).
    pub anchor_vout: u32,
    /// Baseline fee in satoshis committed by `split_tx`.
    pub baseline_fee_sats: u64,
}

/// Complete pre-signed DHC split chain built BEFORE broadcast.
pub struct SplitChain {
    pub profile: Profile,
    pub tx_version: transaction::Version,
    pub anchor_config: AnchorKindConfig,
    pub keyed_anchor: Option<KeyedAnchorKeys>,
    pub steps: Vec<SplitStep>,
    borrower_joint: ShrincsKeypair,
    lender_joint: ShrincsKeypair,
    buyer_script: ScriptBuf,
}

/// Parameters controlling a synthetic pre-signed split chain.
pub struct ChainSpec {
    pub profile: Profile,
    pub steps: usize,
    pub tx_version: transaction::Version,
    pub anchor: AnchorKindConfig,
    pub step_fees: Vec<u64>,
    pub lot_sats: u64,
    pub final_remainder_sats: u64,
    pub stateless_splits: bool,
}

fn fresh_p2mr_payout(profile: Profile) -> Result<ScriptBuf> {
    let a = StatelessKey::fresh()?;
    let b = StatelessKey::fresh()?;
    p2mr::payout(profile, a.public_key(), b.public_key())
}

fn balanced_depth(exits: usize) -> u8 {
    ((exits.max(2) - 1).ilog2() + 1) as u8
}

struct StateNode {
    script_pubkey: ScriptBuf,
    split_branch: Branch,
    repay_branch: Branch,
    joint_branch: Branch,
    split_opening: [u8; 32],
    repay_opening: [u8; 32],
}

/// Prepared split-chain state tree and keys before the funding outpoint is locked.
pub struct PreparedChain {
    profile: Profile,
    tx_version: transaction::Version,
    anchor_config: AnchorKindConfig,
    anchor_out: TxOut,
    keyed_anchor: Option<KeyedAnchorKeys>,
    step_fees: Vec<u64>,
    lot_sats: u64,
    stateless_splits: bool,
    borrower_exits: ShrincsKeypair,
    lender_exits: ShrincsKeypair,
    borrower_joint: ShrincsKeypair,
    lender_joint: ShrincsKeypair,
    borrower_payout: ScriptBuf,
    buyer_script: ScriptBuf,
    states: Vec<StateNode>,
    state_values: Vec<u64>,
    /// Exact State 0 collateral output to fund on-chain.
    pub funding_output: TxOut,
}

impl PreparedChain {
    /// Generate keys, oracle commitments, and P2MR state scripts before funding.
    pub fn prepare(spec: &ChainSpec) -> Result<Self> {
        ensure!(spec.steps >= 1, "chain needs at least one split step");
        ensure!(
            spec.step_fees.len() == spec.steps,
            "step_fees length must match steps"
        );

        let keyed_anchor = match spec.anchor {
            AnchorKindConfig::P2a(_) => None,
            AnchorKindConfig::KeyedP2mr(_) => Some(KeyedAnchorKeys::fresh(spec.profile)?),
        };
        let anchor_out = match spec.anchor {
            AnchorKindConfig::P2a(sats) => {
                if sats == ANCHOR_DUST_SATS {
                    standard_anchor_output()
                } else {
                    anchor_output(sats)?
                }
            }
            AnchorKindConfig::KeyedP2mr(sats) => TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: keyed_anchor
                    .as_ref()
                    .context("missing keyed anchor")?
                    .script
                    .clone(),
            },
        };
        let anchor_sats = anchor_out.value.to_sat();

        let total_exits = spec.steps * 2;
        let exit_tree = if spec.stateless_splits {
            TreeStructure::Balanced { depth: 0 }
        } else {
            TreeStructure::Balanced {
                depth: balanced_depth(total_exits),
            }
        };
        let borrower_exits = keygen(&random_bytes::<48>()?, exit_tree)?;
        let lender_exits = keygen(&random_bytes::<48>()?, exit_tree)?;
        let borrower_joint = keygen(&random_bytes::<48>()?, TreeStructure::Balanced { depth: 0 })?;
        let lender_joint = keygen(&random_bytes::<48>()?, TreeStructure::Balanced { depth: 0 })?;

        let borrower_payout = fresh_p2mr_payout(spec.profile)?;
        let buyer_script = fresh_p2mr_payout(spec.profile)?;

        // State k (for k = 0..steps) commits ONLY to its own keys and oracle hashes.
        // Therefore every state scriptPubKey is independent of buyer delivery and prior txids.
        let mut states = Vec::with_capacity(spec.steps);
        for _ in 0..spec.steps {
            let split_opening = random_bytes::<32>()?;
            let repay_opening = random_bytes::<32>()?;
            let split_hash: [u8; 32] = Sha256::digest(split_opening).into();
            let repay_hash: [u8; 32] = Sha256::digest(repay_opening).into();

            let s_leaf = hashlock_pair_script(
                spec.profile,
                &split_hash,
                &borrower_exits.public,
                &lender_exits.public,
            );
            let r_leaf = hashlock_pair_script(
                spec.profile,
                &repay_hash,
                &borrower_exits.public,
                &lender_exits.public,
            );
            let j_leaf =
                joint_pair_script(spec.profile, &borrower_joint.public, &lender_joint.public);

            let (script_pubkey, mut branches) =
                p2mr_tree(spec.profile, vec![s_leaf, r_leaf, j_leaf])?;
            let joint_branch = branches.pop().context("missing joint branch")?;
            let repay_branch = branches.pop().context("missing repay branch")?;
            let split_branch = branches.pop().context("missing split branch")?;
            states.push(StateNode {
                script_pubkey,
                split_branch,
                repay_branch,
                joint_branch,
                split_opening,
                repay_opening,
            });
        }

        // Compute exact locked balance required at each state from back to front.
        // State k holds: continuing_balance_{k+1} + lot_sats + anchor_sats + step_fee_k.
        let mut state_values = vec![0u64; spec.steps + 1];
        state_values[spec.steps] = spec.final_remainder_sats;
        for k in (0..spec.steps).rev() {
            state_values[k] = state_values[k + 1]
                .checked_add(spec.lot_sats)
                .and_then(|v| v.checked_add(anchor_sats))
                .and_then(|v| v.checked_add(spec.step_fees[k]))
                .context("state balance overflow")?;
        }

        let funding_output = TxOut {
            value: Amount::from_sat(state_values[0]),
            script_pubkey: states[0].script_pubkey.clone(),
        };

        Ok(Self {
            profile: spec.profile,
            tx_version: spec.tx_version,
            anchor_config: spec.anchor,
            anchor_out,
            keyed_anchor,
            step_fees: spec.step_fees.clone(),
            lot_sats: spec.lot_sats,
            stateless_splits: spec.stateless_splits,
            borrower_exits,
            lender_exits,
            borrower_joint,
            lender_joint,
            borrower_payout,
            buyer_script,
            states,
            state_values,
            funding_output,
        })
    }

    /// Pre-sign every step in the chain against `funding_outpoint` before any split broadcasts.
    pub fn sign(self, funding_outpoint: OutPoint) -> Result<SplitChain> {
        let anchor_sats = self.anchor_out.value.to_sat();
        let num_steps = self.states.len();
        let mut steps = Vec::with_capacity(num_steps);
        let mut current_outpoint = funding_outpoint;
        let mut current_prevout = self.funding_output.clone();

        for (idx, state) in self.states.iter().enumerate() {
            let fee = self.step_fees[idx];
            let continuing_sats = self.state_values[idx + 1];
            let continuing_script = if idx + 1 < num_steps {
                self.states[idx + 1].script_pubkey.clone()
            } else {
                self.borrower_payout.clone()
            };

            let mut split_tx = Transaction {
                version: self.tx_version,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: current_outpoint,
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    ..TxIn::default()
                }],
                output: vec![
                    TxOut {
                        value: Amount::from_sat(continuing_sats),
                        script_pubkey: continuing_script.clone(),
                    },
                    TxOut {
                        value: Amount::from_sat(self.lot_sats),
                        script_pubkey: self.buyer_script.clone(),
                    },
                    self.anchor_out.clone(),
                ],
            };
            let split_slot = if self.stateless_splits {
                None
            } else {
                Some((idx * 2) as u64)
            };
            let split_msg = p2mr_sighash(
                &split_tx,
                std::slice::from_ref(&current_prevout),
                0,
                &state.split_branch.script,
                self.profile,
            )?;
            let b_split =
                shrincs_sign_all(&self.borrower_exits, &split_msg, self.profile, split_slot)?;
            let l_split =
                shrincs_sign_all(&self.lender_exits, &split_msg, self.profile, split_slot)?;
            split_tx.input[0].witness = build_pair_witness(
                &state.split_branch,
                &b_split,
                &l_split,
                Some(&state.split_opening),
            );

            // Also pre-sign the alternative repayment exit for this state.
            let repay_sats = current_prevout
                .value
                .to_sat()
                .checked_sub(anchor_sats)
                .and_then(|v| v.checked_sub(fee))
                .context("repay amount underflow")?;
            let mut repay_tx = Transaction {
                version: self.tx_version,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: current_outpoint,
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    ..TxIn::default()
                }],
                output: vec![
                    TxOut {
                        value: Amount::from_sat(repay_sats),
                        script_pubkey: self.borrower_payout.clone(),
                    },
                    self.anchor_out.clone(),
                ],
            };
            let repay_slot = if self.stateless_splits {
                None
            } else {
                Some((idx * 2 + 1) as u64)
            };
            let repay_msg = p2mr_sighash(
                &repay_tx,
                std::slice::from_ref(&current_prevout),
                0,
                &state.repay_branch.script,
                self.profile,
            )?;
            let b_repay =
                shrincs_sign_all(&self.borrower_exits, &repay_msg, self.profile, repay_slot)?;
            let l_repay =
                shrincs_sign_all(&self.lender_exits, &repay_msg, self.profile, repay_slot)?;
            repay_tx.input[0].witness = build_pair_witness(
                &state.repay_branch,
                &b_repay,
                &l_repay,
                Some(&state.repay_opening),
            );

            let next_outpoint = OutPoint::new(split_tx.compute_txid(), 0);
            let next_prevout = split_tx.output[0].clone();

            steps.push(SplitStep {
                prevout: current_prevout,
                joint_branch: state.joint_branch.clone(),
                split_tx,
                repay_tx,
                continuing_sats,
                sold_sats: self.lot_sats,
                anchor_vout: 2,
                baseline_fee_sats: fee,
            });

            current_outpoint = next_outpoint;
            current_prevout = next_prevout;
        }

        Ok(SplitChain {
            profile: self.profile,
            tx_version: self.tx_version,
            anchor_config: self.anchor_config,
            keyed_anchor: self.keyed_anchor,
            steps,
            borrower_joint: self.borrower_joint,
            lender_joint: self.lender_joint,
            buyer_script: self.buyer_script,
        })
    }
}

impl SplitChain {
    /// Build and pre-sign an entire N-step chain of DHC split transactions against
    /// `funding_outpoint` before any split is broadcast.
    pub fn build(funding_outpoint: OutPoint, spec: &ChainSpec) -> Result<Self> {
        PreparedChain::prepare(spec)?.sign(funding_outpoint)
    }

    pub fn anchor_witness_kind(&self) -> WitnessKind {
        match self.anchor_config {
            AnchorKindConfig::P2a(_) => WitnessKind::P2A,
            AnchorKindConfig::KeyedP2mr(_) => WitnessKind::for_p2mr_profile(self.profile),
        }
    }

    /// Build a validly P2MR-signed direct replacement `S1_alt` spending the exact same
    /// funding outpoint via State 0's cooperative joint leaf, paying `extra_fee_sats`
    /// more direct fee (deducted from the sold lot) while keeping the EXACT same
    /// State 1 continuing scriptPubKey and value at `vout 0`.
    pub fn build_changed_parent_s1(&self, extra_fee_sats: u64) -> Result<Transaction> {
        let s1 = &self.steps[0];
        let mut alt = s1.split_tx.clone();
        alt.input[0].witness = Witness::new();
        let new_sold = alt.output[1]
            .value
            .to_sat()
            .checked_sub(extra_fee_sats)
            .context("extra fee exceeds sold lot")?;
        ensure!(new_sold >= 330, "replacement sold lot below dust");
        alt.output[1].value = Amount::from_sat(new_sold);
        ensure!(
            alt.compute_txid() != s1.split_tx.compute_txid(),
            "changed parent must have a different txid"
        );
        let digest = p2mr_sighash(
            &alt,
            std::slice::from_ref(&s1.prevout),
            0,
            &s1.joint_branch.script,
            self.profile,
        )?;
        let b_sig = shrincs_sign_all(&self.borrower_joint, &digest, self.profile, None)?;
        let l_sig = shrincs_sign_all(&self.lender_joint, &digest, self.profile, None)?;
        alt.input[0].witness = build_pair_witness(&s1.joint_branch, &b_sig, &l_sig, None);
        Ok(alt)
    }

    /// Rewrite pre-signed `S2`'s input outpoint to `alt_s1_txid:0` WITHOUT re-signing.
    /// Proves that `SIGHASH_ALL` invalidates pre-signed descendants if parent txid changes.
    pub fn rewrite_s2_without_resign(&self, alt_s1_txid: Txid) -> Result<Transaction> {
        ensure!(self.steps.len() >= 2, "chain needs at least two steps");
        let mut mutated = self.steps[1].split_tx.clone();
        mutated.input[0].previous_output = OutPoint::new(alt_s1_txid, 0);
        Ok(mutated)
    }

    /// Cooperatively re-sign a recovery successor spending `alt_s1:0` via State 1's joint
    /// leaf. Requires both counterparties online after parent txid changed.
    pub fn build_cooperative_recovery_s2(
        &self,
        alt_s1: &Transaction,
        fee_sats: u64,
    ) -> Result<Transaction> {
        ensure!(self.steps.len() >= 2, "chain needs at least two steps");
        let s2 = &self.steps[1];
        let prevout = alt_s1
            .output
            .first()
            .context("replacement S1 missing continuing output")?
            .clone();
        let total_in = prevout.value.to_sat();
        let sold = s2
            .sold_sats
            .checked_sub(fee_sats)
            .context("recovery fee exceeds sold lot")?;
        ensure!(sold >= 330, "recovery sold lot below dust");
        let rem = total_in
            .checked_sub(sold)
            .and_then(|v| v.checked_sub(fee_sats))
            .context("recovery balance underflow")?;
        let mut tx = Transaction {
            version: self.tx_version,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(alt_s1.compute_txid(), 0),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..TxIn::default()
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(rem),
                    script_pubkey: s2.split_tx.output[0].script_pubkey.clone(),
                },
                TxOut {
                    value: Amount::from_sat(sold),
                    script_pubkey: self.buyer_script.clone(),
                },
            ],
        };
        let digest = p2mr_sighash(
            &tx,
            std::slice::from_ref(&prevout),
            0,
            &s2.joint_branch.script,
            self.profile,
        )?;
        let b_sig = shrincs_sign_all(&self.borrower_joint, &digest, self.profile, None)?;
        let l_sig = shrincs_sign_all(&self.lender_joint, &digest, self.profile, None)?;
        tx.input[0].witness = build_pair_witness(&s2.joint_branch, &b_sig, &l_sig, None);
        Ok(tx)
    }

    /// Sponsor one step's pre-signed split transaction via `hdk::contract::fees`,
    /// targeting either an exact `FeeRate` or an exact combined `[parent, child]` fee.
    pub fn sponsor_step(
        &self,
        step_index_zero_based: usize,
        sponsor: &SponsorWallet,
        sponsor_outpoint: OutPoint,
        sponsor_sats: u64,
        goal: SponsorGoal,
    ) -> Result<SponsoredPackage> {
        let step = self
            .steps
            .get(step_index_zero_based)
            .context("step index out of range")?;
        let parent = ParentExit::from_transaction(
            step.split_tx.clone(),
            std::slice::from_ref(&step.prevout),
            step.anchor_vout,
            self.anchor_witness_kind(),
        )?;
        let sponsor_in = sponsor.sponsor_input(sponsor_outpoint, sponsor_sats)?;
        let change = ChangePolicy::RequireChange(sponsor.script().clone());
        let plan = match goal {
            SponsorGoal::Rate(rate) => {
                SponsorPlan::new(parent, vec![sponsor_in.clone()], change, rate)?
            }
            SponsorGoal::ExactPackageFee(sats) => {
                SponsorPlan::with_exact_package_fee(parent, vec![sponsor_in.clone()], change, sats)?
            }
        };
        let mut psbt = plan.create_psbt()?;
        if let Some(keyed) = &self.keyed_anchor {
            plan.sign_payout_input(
                &mut psbt,
                0,
                keyed.profile,
                &keyed.primary,
                keyed.backup.public_key(),
            )?;
        }
        sponsor.sign_in_psbt(&plan, &mut psbt, 1)?;
        let pkg = plan.finalize(&psbt)?;
        verify_package(
            pkg.parent(),
            pkg.child(),
            std::slice::from_ref(&step.prevout),
            std::slice::from_ref(&sponsor_in),
            step.anchor_vout,
            self.anchor_witness_kind(),
            pkg.metrics().target_feerate,
        )?;
        Ok(pkg)
    }

    /// Sponsor step `step_index_zero_based` with a single CPFP child whose fee lifts the
    /// ENTIRE ancestor chain `S_1..=S_{k}` + `C_k` to `target_rate` with zero excess satoshis.
    pub fn sponsor_chain_tip(
        &self,
        step_index_zero_based: usize,
        sponsor: &SponsorWallet,
        sponsor_outpoint: OutPoint,
        sponsor_sats: u64,
        target_rate: FeeRate,
    ) -> Result<ChainTipPackage> {
        ensure!(
            step_index_zero_based < self.steps.len(),
            "step index out of range"
        );
        // Probe once with a valid rate to measure the exact deterministic child vsize.
        let step = &self.steps[step_index_zero_based];
        let parent = ParentExit::from_transaction(
            step.split_tx.clone(),
            std::slice::from_ref(&step.prevout),
            step.anchor_vout,
            self.anchor_witness_kind(),
        )?;
        let probe_rate = FeeRate::from_sat_per_kvb(
            target_rate
                .sat_per_kvb()
                .max((step.baseline_fee_sats * 1_000 / parent.vsize()) + 1_000),
        )?;
        let probe_plan = SponsorPlan::new(
            parent,
            vec![sponsor.sponsor_input(sponsor_outpoint, sponsor_sats)?],
            ChangePolicy::RequireChange(sponsor.script().clone()),
            probe_rate,
        )?;
        let child_vsize = probe_plan.planned_metrics().child_vsize;

        let mut prior_vsize = 0u64;
        let mut prior_fee = 0u64;
        for prior in &self.steps[..step_index_zero_based] {
            prior_vsize += prior.split_tx.vsize() as u64;
            prior_fee += prior.baseline_fee_sats;
        }
        let tip_vsize = step.split_tx.vsize() as u64;
        let chain_vsize = prior_vsize + tip_vsize + child_vsize;
        let target_chain_fee = target_rate.fee_for_vsize(chain_vsize)?;
        let needed_tip_pkg_fee = target_chain_fee
            .checked_sub(prior_fee)
            .context("prior ancestors already exceed target chain fee")?;

        let pkg = self.sponsor_step(
            step_index_zero_based,
            sponsor,
            sponsor_outpoint,
            sponsor_sats,
            SponsorGoal::ExactPackageFee(needed_tip_pkg_fee),
        )?;
        ensure!(
            pkg.metrics().child_vsize == child_vsize,
            "unexpected child vsize drift"
        );
        let chain_fee = prior_fee + pkg.metrics().package_fee_sats;
        ensure!(chain_fee == target_chain_fee, "chain fee mismatch");
        Ok(ChainTipPackage {
            package: pkg,
            ancestor_count: (step_index_zero_based + 2) as u64,
            chain_vsize,
            chain_fee_sats: chain_fee,
            target_feerate_kvb: target_rate.sat_per_kvb(),
        })
    }

    /// Build a child transaction spending BOTH `S1`'s P2A anchor AND `S2`'s P2A anchor
    /// (plus a P2TR sponsor coin), used to verify that Bitcoin Core's `IsChildWithParentsTree`
    /// rejects `[S1, S2, C_joint]` because `S2` depends on `S1`.
    pub fn build_joint_anchor_child(
        &self,
        sponsor: &SponsorWallet,
        sponsor_outpoint: OutPoint,
        sponsor_sats: u64,
        fee_sats: u64,
    ) -> Result<Transaction> {
        ensure!(self.steps.len() >= 2, "need two steps");
        ensure!(
            matches!(self.anchor_config, AnchorKindConfig::P2a(_)),
            "joint anchor control uses P2A anchors"
        );
        let SponsorWallet::P2tr { privkey, script } = sponsor else {
            bail!("joint anchor control expects P2TR sponsor");
        };
        let s1 = &self.steps[0];
        let s2 = &self.steps[1];
        let a1 = &s1.split_tx.output[s1.anchor_vout as usize];
        let a2 = &s2.split_tx.output[s2.anchor_vout as usize];
        let total_in = a1.value.to_sat() + a2.value.to_sat() + sponsor_sats;
        let change_sats = total_in
            .checked_sub(fee_sats)
            .context("joint child fee exceeds inputs")?;
        let mut tx = Transaction {
            version: self.tx_version,
            lock_time: absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::new(s1.split_tx.compute_txid(), s1.anchor_vout),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    ..TxIn::default()
                },
                TxIn {
                    previous_output: OutPoint::new(s2.split_tx.compute_txid(), s2.anchor_vout),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    ..TxIn::default()
                },
                TxIn {
                    previous_output: sponsor_outpoint,
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    ..TxIn::default()
                },
            ],
            output: vec![TxOut {
                value: Amount::from_sat(change_sats),
                script_pubkey: script.clone(),
            }],
        };
        let prevouts = vec![
            a1.clone(),
            a2.clone(),
            TxOut {
                value: Amount::from_sat(sponsor_sats),
                script_pubkey: script.clone(),
            },
        ];
        let secp = Secp256k1::new();
        let mut cache = SighashCache::new(&tx);
        let sighash = cache.taproot_key_spend_signature_hash(
            2,
            &Prevouts::All(&prevouts),
            TapSighashType::All,
        )?;
        let kp = SecpKeypair::from_secret_key(&secp, &privkey.inner);
        let tweaked = bitcoin::key::TapTweak::tap_tweak(kp, &secp, None);
        let sig = secp.sign_schnorr_no_aux_rand(
            &SecpMessage::from_digest(sighash.to_byte_array()),
            &tweaked.to_keypair(),
        );
        let tap_sig = bitcoin::taproot::Signature {
            signature: sig,
            sighash_type: TapSighashType::All,
        };
        tx.input[2].witness = Witness::from_slice(&[tap_sig.to_vec()]);
        Ok(tx)
    }

    /// Build a TRUC (`version = 3`) CPFP child spending `step`'s P2A anchor with a P2TR
    /// or P2MR sponsor coin. Used to empirically demonstrate BIP 431 TRUC limits on
    /// split chains (both descendant/ancestor count limit 2 and 1,000 vB child limit).
    pub fn build_v3_child(
        &self,
        step_index_zero_based: usize,
        sponsor: &SponsorWallet,
        sponsor_outpoint: OutPoint,
        sponsor_sats: u64,
        fee_sats: u64,
    ) -> Result<Transaction> {
        ensure!(
            matches!(self.anchor_config, AnchorKindConfig::P2a(_)),
            "v3 control expects P2A anchor"
        );
        let step = &self.steps[step_index_zero_based];
        let a_out = &step.split_tx.output[step.anchor_vout as usize];
        let total_in = a_out.value.to_sat() + sponsor_sats;
        let change_sats = total_in
            .checked_sub(fee_sats)
            .context("v3 child fee exceeds inputs")?;
        let mut tx = Transaction {
            version: transaction::Version::non_standard(3),
            lock_time: absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::new(step.split_tx.compute_txid(), step.anchor_vout),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    ..TxIn::default()
                },
                TxIn {
                    previous_output: sponsor_outpoint,
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    ..TxIn::default()
                },
            ],
            output: vec![TxOut {
                value: Amount::from_sat(change_sats),
                script_pubkey: sponsor.script().clone(),
            }],
        };
        let prevouts = vec![
            a_out.clone(),
            TxOut {
                value: Amount::from_sat(sponsor_sats),
                script_pubkey: sponsor.script().clone(),
            },
        ];
        match sponsor {
            SponsorWallet::P2tr { privkey, .. } => {
                let secp = Secp256k1::new();
                let mut cache = SighashCache::new(&tx);
                let sighash = cache.taproot_key_spend_signature_hash(
                    1,
                    &Prevouts::All(&prevouts),
                    TapSighashType::All,
                )?;
                let kp = SecpKeypair::from_secret_key(&secp, &privkey.inner);
                let tweaked = bitcoin::key::TapTweak::tap_tweak(kp, &secp, None);
                let sig = secp.sign_schnorr_no_aux_rand(
                    &SecpMessage::from_digest(sighash.to_byte_array()),
                    &tweaked.to_keypair(),
                );
                let tap_sig = bitcoin::taproot::Signature {
                    signature: sig,
                    sighash_type: TapSighashType::All,
                };
                tx.input[1].witness = Witness::from_slice(&[tap_sig.to_vec()]);
            }
            SponsorWallet::P2mr {
                profile,
                primary,
                backup,
                ..
            } => {
                // Build a v2 template just to grab the exact P2MR leaf/control via hdk,
                // then sign our v3 transaction directly over BIP342 sighash.
                let (_, branches) = p2mr_tree(
                    *profile,
                    [primary.public_key().0, backup.public_key().0]
                        .into_iter()
                        .map(|pk| {
                            let mut b = match profile {
                                Profile::Typed => vec![49, 1],
                                Profile::HashCover => vec![48],
                            };
                            b.extend(pk);
                            b.push(check_opcodes(*profile).1);
                            ScriptBuf::from_bytes(b)
                        })
                        .collect(),
                )?;
                let digest = p2mr_sighash(&tx, &prevouts, 1, &branches[0].script, *profile)?;
                // Reuse HDK's SponsorPlan signer path via raw signing? Here we use a fresh
                // StatelessKey via shrincs directly by creating a fresh P2MR wallet only for v3.
                let _ = digest;
                bail!("use build_v3_p2mr_child for v3 P2MR oversized child");
            }
        }
        Ok(tx)
    }

    /// Build a TRUC (`version = 3`) child spending `step`'s P2A anchor with a fresh
    /// stateless P2MR sponsor coin (~1,603 vB > TRUC_CHILD_MAX_VSIZE = 1,000 vB).
    pub fn build_v3_p2mr_oversized_child(
        &self,
        step_index_zero_based: usize,
        wallet: &RawP2mrWallet,
        sponsor_outpoint: OutPoint,
        sponsor_sats: u64,
        fee_sats: u64,
    ) -> Result<Transaction> {
        let step = &self.steps[step_index_zero_based];
        let a_out = &step.split_tx.output[step.anchor_vout as usize];
        let change_sats = (a_out.value.to_sat() + sponsor_sats)
            .checked_sub(fee_sats)
            .context("v3 p2mr fee exceeds inputs")?;
        let mut tx = Transaction {
            version: transaction::Version::non_standard(3),
            lock_time: absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::new(step.split_tx.compute_txid(), step.anchor_vout),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    ..TxIn::default()
                },
                TxIn {
                    previous_output: sponsor_outpoint,
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    ..TxIn::default()
                },
            ],
            output: vec![TxOut {
                value: Amount::from_sat(change_sats),
                script_pubkey: wallet.script.clone(),
            }],
        };
        let (_, branches) = p2mr_tree(
            self.profile,
            [wallet.primary.public, wallet.backup_pub]
                .into_iter()
                .map(|pk| {
                    let mut b = match self.profile {
                        Profile::Typed => vec![49, 1],
                        Profile::HashCover => vec![48],
                    };
                    b.extend(pk);
                    b.push(check_opcodes(self.profile).1);
                    ScriptBuf::from_bytes(b)
                })
                .collect(),
        )?;
        let prevouts = vec![
            a_out.clone(),
            TxOut {
                value: Amount::from_sat(sponsor_sats),
                script_pubkey: wallet.script.clone(),
            },
        ];
        let digest = p2mr_sighash(&tx, &prevouts, 1, &branches[0].script, self.profile)?;
        let sig_all = shrincs_sign_all(&wallet.primary, &digest, self.profile, None)?;
        let mut w = Witness::new();
        w.push(sig_all);
        w.push(branches[0].script.as_bytes());
        w.push(&branches[0].control);
        tx.input[1].witness = w;
        Ok(tx)
    }
}

/// Raw two-leaf P2MR wallet keypair used to construct TRUC (`version = 3`) P2MR children.
pub struct RawP2mrWallet {
    pub primary: ShrincsKeypair,
    pub backup_pub: [u8; 48],
    pub script: ScriptBuf,
}

/// Construct a two-leaf P2MR payout script from raw SHRINCS keypairs (used by TRUC v3 child check).
pub fn raw_p2mr_wallet(profile: Profile) -> Result<RawP2mrWallet> {
    let primary = keygen(&random_bytes::<48>()?, TreeStructure::Balanced { depth: 0 })?;
    let backup = keygen(&random_bytes::<48>()?, TreeStructure::Balanced { depth: 0 })?;
    let (script, _) = p2mr_tree(
        profile,
        [primary.public, backup.public]
            .into_iter()
            .map(|pk| {
                let mut b = match profile {
                    Profile::Typed => vec![49, 1],
                    Profile::HashCover => vec![48],
                };
                b.extend(pk);
                b.push(check_opcodes(profile).1);
                ScriptBuf::from_bytes(b)
            })
            .collect(),
    )?;
    Ok(RawP2mrWallet {
        primary,
        backup_pub: backup.public,
        script,
    })
}

#[derive(Clone, Copy, Debug)]
pub enum SponsorGoal {
    Rate(FeeRate),
    ExactPackageFee(u64),
}

pub struct ChainTipPackage {
    pub package: SponsoredPackage,
    pub ancestor_count: u64,
    pub chain_vsize: u64,
    pub chain_fee_sats: u64,
    pub target_feerate_kvb: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct TxInfo {
    pub txid: String,
    pub vsize: u64,
    pub weight: u64,
    pub hex: String,
}

impl TxInfo {
    pub fn from_tx(tx: &Transaction) -> Self {
        Self {
            txid: tx.compute_txid().to_string(),
            vsize: tx.vsize() as u64,
            weight: tx.weight().to_wu(),
            hex: serialize_hex(tx),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct PackageReport {
    pub parent: TxInfo,
    pub child: TxInfo,
    pub metrics: PackageMetrics,
    pub anchor_vout: u32,
    pub change_sats: u64,
}

impl PackageReport {
    pub fn from_pkg(pkg: &SponsoredPackage, anchor_vout: u32) -> Self {
        let change_sats = pkg.child().output[0].value.to_sat();
        Self {
            parent: TxInfo::from_tx(pkg.parent()),
            child: TxInfo::from_tx(pkg.child()),
            metrics: pkg.metrics(),
            anchor_vout,
            change_sats,
        }
    }
}
