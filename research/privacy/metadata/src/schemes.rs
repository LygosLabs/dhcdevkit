//! Prototype contract schemes M0..M3 with real SHRINCS 0.2 signatures, BIP-360 P2MR trees,
//! BIP-342 sighashes, isolated v2 wire framing, and strict binding/reopening verification.

use crate::fixtures::{LoanScenario, det32};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Amount, OutPoint, Script, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness, absolute,
    consensus::{deserialize, serialize},
    hashes::Hash,
    opcodes::all::*,
    sighash::{Prevouts, SighashCache, TapSighash, TapSighashType},
    taproot::{LeafVersion, TapLeafHash, TapNodeHash, TaprootMerkleBranch},
    transaction,
};
use hdk::{
    contract::{
        Accept, Archive, PartyKeys, Sign, VerifiedContract,
        claim::Claim,
        events::Receipt,
        verify_signed_contract,
    },
    oracle::{Announcement, Digest},
    p2mr::Profile,
    signing::{Key, Signature, StatelessKey},
    wire,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, Sha512};
use shrincs::{Keypair, TreeStructure, keygen, sign, verify};
use std::{collections::BTreeSet, time::Instant};

/// Isolated wire prefixes for v2 prototype frames (fail-closed under upstream HDK v1 decoders).
pub const V2_WIRE_PREFIX: &[u8; 5] = b"HDK\x02\x01";
pub const V2_CLAIM_MAGIC: &[u8; 6] = b"HDKC\x02\x01";

/// P2MR tree topology options evaluated in v2 schemes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TreeTopology {
    /// Upstream HDK v1 deterministic split-at-len/2 in `[sorted outcomes..., timeout?, joint]` order.
    DeterministicBalanced,
    /// Secret permutation of all leaves keyed by `(offer_id, contract_salt)` with balanced split.
    PermutedBalanced,
    /// Secret permutation padded to `2^ceil(log2(L))` with unspendable random `TapNodeHash` dummies
    /// so every spendable leaf has identical P2MR depth `ceil(log2(L))`.
    PermutedPadded,
    /// Joint leaf at depth 1 (hiding menu size on cooperative closes) beside a permuted balanced
    /// subtree of all exit/timeout (and any commitment) leaves.
    HotJointPermuted,
}

/// Evaluated metadata privacy schemes (all: zero extra trust, zero lattice crypto, zero consensus change).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scheme {
    /// M0: Current upstream HDK v1 baseline.
    M0BaselineV1,
    /// M1: Drop-in v1-compatible independent full-tree stateful index shuffling (zero wire change).
    M1V1CompatIndexShuffle,
    /// M2: v2 per-leaf salted tags (exits/timeout), tagless joint leaf, secret tree permutation,
    /// independent full-tree index shuffling, single exit keypair per party.
    M2V2LeafHygiene(TreeTopology),
    /// M3: v2 per-leaf independent depth-1 SHRINCS exit keys, tagless EVERY leaf, unspendable
    /// offer commitment leaf in P2MR tree, secret tree permutation.
    M3V2PerLeafKeys(TreeTopology),
}

impl Scheme {
    pub fn label(self) -> String {
        match self {
            Self::M0BaselineV1 => "M0-baseline-v1".to_owned(),
            Self::M1V1CompatIndexShuffle => "M1-v1-compat-index-shuffle".to_owned(),
            Self::M2V2LeafHygiene(t) => format!("M2-v2-leaf-hygiene-{t:?}").to_lowercase(),
            Self::M3V2PerLeafKeys(t) => format!("M3-v2-perleaf-keys-{t:?}").to_lowercase(),
        }
    }

    pub fn is_v1_wire_compatible(self) -> bool {
        matches!(self, Self::M0BaselineV1 | Self::M1V1CompatIndexShuffle)
    }

    pub fn topology(self) -> TreeTopology {
        match self {
            Self::M0BaselineV1 | Self::M1V1CompatIndexShuffle => TreeTopology::DeterministicBalanced,
            Self::M2V2LeafHygiene(t) | Self::M3V2PerLeafKeys(t) => t,
        }
    }
}

/// One P2MR leaf script and its control block.
#[derive(Clone, Debug)]
pub struct Branch {
    pub script: ScriptBuf,
    pub control: Vec<u8>,
}

/// What a single-recipient claim file carries in v2 (`ClaimV2`).
/// Crucially omits `contract_salt` and unselected outcomes/keys.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClaimV2 {
    pub scheme: Scheme,
    pub event_id: Digest,
    pub label: String,
    pub profile: Profile,
    pub threshold: u8,
    /// Per-leaf tag (present only in M2; `None` in M3 tagless leaves).
    pub leaf_tag: Option<Digest>,
    pub exit_keys: [Key; 2],
    pub signatures: [Signature; 2],
    pub control: Vec<u8>,
    pub unsigned_tx_bytes: Vec<u8>,
    pub commitments: Vec<Digest>,
}

impl ClaimV2 {
    /// Encode as isolated compact binary `HDKC\x02\x01` witness vector (apples-to-apples with HDKC v1,
    /// rejected by HDK v1 `Claim::open`).
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut fields = Witness::new();
        fields.push(self.event_id);
        fields.push(self.label.as_bytes());
        let tag_flag: u8 = if self.leaf_tag.is_some() { 1 } else { 0 };
        fields.push([profile_version(self.profile), self.threshold, tag_flag]);
        if let Some(tag) = self.leaf_tag {
            fields.push(tag);
        } else {
            fields.push([]);
        }
        for key in self.exit_keys {
            fields.push(key.0);
        }
        for sig in &self.signatures {
            fields.push(&sig.0);
        }
        fields.push(&self.control);
        fields.push(&self.unsigned_tx_bytes);
        for h in &self.commitments {
            fields.push(h);
        }
        let mut out = V2_CLAIM_MAGIC.to_vec();
        out.extend(serialize(&fields));
        Ok(out)
    }

    pub fn sha256(&self) -> Result<Digest> {
        Ok(Sha256::digest(self.encode()?).into())
    }

    /// Reconstruct the single leaf script, verify P2MR Merkle root against `coin.script_pubkey`,
    /// and verify both SHRINCS signatures without needing `Offer` or `contract_salt`.
    pub fn open_and_verify(
        bytes: &[u8],
        approved_sha256: Digest,
        outpoint: OutPoint,
        coin: &TxOut,
    ) -> Result<Self> {
        ensure!(
            Digest::from(Sha256::digest(bytes)) == approved_sha256,
            "claim v2 digest mismatch"
        );
        let payload = bytes
            .strip_prefix(V2_CLAIM_MAGIC)
            .context("unsupported claim v2 prefix")?;
        let f: Witness = deserialize(payload)?;
        ensure!(f.len() >= 11 && f[2].len() == 3, "invalid claim v2 header");
        let event_id: Digest = f[0].try_into()?;
        let label = std::str::from_utf8(&f[1])?.to_owned();
        let profile = match f[2][0] {
            0xc2 => Profile::Typed,
            0xc0 => Profile::HashCover,
            _ => anyhow::bail!("unsupported claim v2 profile"),
        };
        let threshold = f[2][1];
        let leaf_tag = match f[2][2] {
            0 => {
                ensure!(f[3].is_empty(), "unexpected tag bytes for tagless claim");
                None
            }
            1 => Some(Digest::try_from(&f[3])?),
            _ => anyhow::bail!("invalid tag flag"),
        };
        let exit_keys = [Key(f[4].try_into()?), Key(f[5].try_into()?)];
        ensure!(exit_keys[0] != exit_keys[1], "duplicate exit key");
        let signatures = [Signature(f[6].to_vec()), Signature(f[7].to_vec())];
        let control = f[8].to_vec();
        let unsigned_tx_bytes = f[9].to_vec();
        let commitments: Vec<Digest> = f
            .iter()
            .skip(10)
            .map(Digest::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        ensure!(
            !commitments.is_empty() && (1..=commitments.len()).contains(&usize::from(threshold)),
            "invalid claim v2 threshold"
        );

        let mut body_script = condition_script(
            usize::from(threshold),
            commitments.len(),
            commitments.iter().map(|&h| [h]),
        );
        body_script.extend(profile_pair(profile, &exit_keys[0].0, &exit_keys[1].0));
        let script = match leaf_tag {
            Some(tag) => bind_tag(tag, body_script),
            None => ScriptBuf::from_bytes(body_script),
        };
        let leaf_ver = LeafVersion::from_consensus(profile_version(profile))?;
        ensure!(
            control.first() == Some(&(profile_version(profile) | 1)) && control.len() >= 33,
            "invalid control block"
        );
        let root = proof_root(&script, leaf_ver, &control[1..])?;
        ensure!(
            p2mr_program(root) == coin.script_pubkey,
            "claim v2 proof root does not match funding coin"
        );
        let tx: Transaction = deserialize(&unsigned_tx_bytes)?;
        ensure!(
            tx.input.len() == 1 && tx.input[0].previous_output == outpoint,
            "claim v2 tx outpoint mismatch"
        );
        let msg = p2mr_sighash(&tx, std::slice::from_ref(coin), 0, &script, profile)?;
        for (k, sig) in exit_keys.iter().zip(&signatures) {
            ensure!(
                verify(&msg, &sig.0, profile_context(profile), &k.0),
                "claim v2 SHRINCS signature invalid"
            );
        }
        Ok(Self {
            scheme: if leaf_tag.is_some() {
                Scheme::M2V2LeafHygiene(TreeTopology::PermutedBalanced)
            } else {
                Scheme::M3V2PerLeafKeys(TreeTopology::PermutedBalanced)
            },
            event_id,
            label,
            profile,
            threshold,
            leaf_tag,
            exit_keys,
            signatures,
            control,
            unsigned_tx_bytes,
            commitments,
        })
    }
}

/// Complete built & verified contract bundle for one `(LoanScenario, Scheme)`.
pub struct BuiltContract {
    pub scheme: Scheme,
    pub scenario: LoanScenario,
    pub offer_id: Digest,
    pub contract_salt: Digest,
    /// Raw unsigned offer bytes (canonical v1 wire frame for M0/M1, isolated v2 frame for M2/M3).
    pub offer_frame: Vec<u8>,
    /// Raw complete archive bytes (canonical v1 wire frame for M0/M1, isolated v2 frame for M2/M3).
    pub archive_frame: Vec<u8>,
    /// Unsigned funding transaction (`output[0]` is the P2MR collateral coin).
    pub funding_tx: Transaction,
    /// All exit + timeout branches in canonical label order (timeout last).
    pub exit_branches: Vec<Branch>,
    /// Joint (cooperative close / rollover) branch.
    pub joint_branch: Branch,
    /// Per-exit leaf tags (for M0/M1 = `offer_id`; for M2 = distinct salted tags; for M3 = `None`).
    pub exit_leaf_tags: Vec<Option<Digest>>,
    /// Per-exit keypairs `(borrower_pk, lender_pk)` (all identical in M0/M1/M2; distinct per leaf in M3).
    pub exit_pubkeys: Vec<[Key; 2]>,
    pub joint_pubkeys: [Key; 2],
    /// Signed transactions for every spend path evaluated.
    pub oracle_exit_tx: Transaction,
    pub timeout_tx: Option<Transaction>,
    pub joint_close_stateless_tx: Transaction,
    pub joint_close_first_use_tx: Transaction,
    /// Single-recipient claim bytes (v1 `HDKC` for M0/M1; `HDKC v2` for M2/M3).
    pub claim_bytes: Vec<u8>,
    pub claim_sha256: Digest,
    pub claim_v1: Option<Claim>,
    pub claim_v2: Option<ClaimV2>,
    /// Optional upstream `VerifiedContract` proving 100% v1 compatibility for M0 and M1.
    pub upstream_verified: Option<VerifiedContract>,
    /// Measured CPU latencies in milliseconds.
    pub keygen_ms: f64,
    pub sign_ms: f64,
    pub verify_ms: f64,
    /// P2MR depths of every leaf `[outcomes..., timeout?, joint]` in canonical order.
    pub leaf_depths: Vec<(String, usize)>,
}

// ------------------------------------------------------------------ Profile & script helpers

pub fn profile_version(p: Profile) -> u8 {
    match p {
        Profile::Typed => 0xc2,
        Profile::HashCover => 0xc0,
    }
}

pub fn profile_key_version(p: Profile) -> u8 {
    match p {
        Profile::Typed => 1,
        Profile::HashCover => 3,
    }
}

pub fn profile_context(p: Profile) -> &'static [u8] {
    match p {
        Profile::Typed => b"",
        Profile::HashCover => b"bitcoin/tapscript",
    }
}

pub fn profile_checks(p: Profile) -> (u8, u8) {
    match p {
        Profile::Typed => (0xad, 0xac),
        Profile::HashCover => (0xd3, 0xd2),
    }
}

pub fn profile_pair(p: Profile, first: &[u8; 48], second: &[u8; 48]) -> Vec<u8> {
    let (v, c) = profile_checks(p);
    let mut out = Vec::with_capacity(102);
    for (key, op) in [(first, v), (second, c)] {
        match p {
            Profile::Typed => out.extend([49, 1]),
            Profile::HashCover => out.push(48),
        }
        out.extend(key);
        out.push(op);
    }
    out
}

pub fn bind_tag(tag: Digest, body: Vec<u8>) -> ScriptBuf {
    let mut script = Vec::with_capacity(34 + body.len());
    script.push(32);
    script.extend(tag);
    script.push(OP_DROP.to_u8());
    script.extend(body);
    ScriptBuf::from_bytes(script)
}

pub fn condition_script(
    threshold: usize,
    count: usize,
    commitments: impl IntoIterator<Item = impl IntoIterator<Item = Digest>>,
) -> Vec<u8> {
    let mut script = Vec::new();
    let single = count == 1;
    for (vote, row) in commitments.into_iter().enumerate() {
        if vote > 0 {
            script.push(OP_TOALTSTACK.to_u8());
        }
        for (i, hash) in row.into_iter().enumerate() {
            if i > 0 && !single {
                script.push(OP_SWAP.to_u8());
            }
            script.extend([OP_SHA256.to_u8(), 32]);
            script.extend(hash);
            if single {
                script.push(OP_EQUALVERIFY.to_u8());
            } else {
                script.push(OP_EQUAL.to_u8());
                if i > 0 {
                    script.push(OP_BOOLAND.to_u8());
                }
            }
        }
        if vote > 0 {
            script.extend([OP_FROMALTSTACK.to_u8(), OP_ADD.to_u8()]);
        }
    }
    if !single {
        script.extend([
            OP_PUSHNUM_1.to_u8() + threshold as u8 - 1,
            OP_GREATERTHANOREQUAL.to_u8(),
            OP_VERIFY.to_u8(),
        ]);
    }
    script
}

pub fn p2mr_program(root: TapNodeHash) -> ScriptBuf {
    let mut bytes = vec![0x52, 32];
    bytes.extend(root.as_byte_array());
    ScriptBuf::from_bytes(bytes)
}

pub fn proof_root(script: &Script, version: LeafVersion, path: &[u8]) -> Result<TapNodeHash> {
    let mut root = TapNodeHash::from_script(script, version);
    for sibling in TaprootMerkleBranch::decode(path)? {
        root = TapNodeHash::from_node_hashes(root, sibling);
    }
    Ok(root)
}

pub fn p2mr_sighash(
    tx: &Transaction,
    prevouts: &[TxOut],
    i: usize,
    script: &Script,
    profile: Profile,
) -> Result<Digest> {
    let leaf = TapLeafHash::from_script(
        script,
        LeafVersion::from_consensus(profile_version(profile))?,
    );
    let mut msg = Vec::with_capacity(212);
    SighashCache::new(tx).taproot_encode_signing_data_to(
        &mut msg,
        i,
        &Prevouts::All(prevouts),
        None,
        Some((leaf, u32::MAX)),
        TapSighashType::All,
    )?;
    ensure!(
        msg.len() == 212 && msg[207..] == [0, 255, 255, 255, 255],
        "unexpected BIP342 sighash encoding"
    );
    msg[207] = profile_key_version(profile);
    Ok(TapSighash::hash(&msg).to_byte_array())
}

fn spend_tx(input: OutPoint, output: Vec<TxOut>, lock_time: absolute::LockTime) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time,
        input: vec![TxIn {
            previous_output: input,
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            ..TxIn::default()
        }],
        output,
    }
}

fn build_witness(
    branch: &Branch,
    lender: &Signature,
    borrower: &Signature,
    openings: &[Vec<u8>],
) -> Witness {
    let mut w = Witness::new();
    let mut l_wire = lender.0.clone();
    l_wire.push(1);
    let mut b_wire = borrower.0.clone();
    b_wire.push(1);
    w.push(l_wire);
    w.push(b_wire);
    for x in openings.iter().rev() {
        w.push(x);
    }
    w.push(&branch.script);
    w.push(&branch.control);
    w
}

// ------------------------------------------------------------------ Tree builders & permutations

enum TreeSlot {
    Real { orig_idx: usize, branch: Branch },
    Unspendable { hash: TapNodeHash },
}

fn fold_slots(nodes: &mut [TreeSlot], v: LeafVersion) -> TapNodeHash {
    if nodes.len() == 1 {
        return match &nodes[0] {
            TreeSlot::Real { branch, .. } => TapNodeHash::from_script(&branch.script, v),
            TreeSlot::Unspendable { hash } => *hash,
        };
    }
    let (a, b) = nodes.split_at_mut(nodes.len() / 2);
    let (left, right) = (fold_slots(a, v), fold_slots(b, v));
    for slot in a {
        if let TreeSlot::Real { branch, .. } = slot {
            branch.control.extend(right.as_byte_array());
        }
    }
    for slot in b {
        if let TreeSlot::Real { branch, .. } = slot {
            branch.control.extend(left.as_byte_array());
        }
    }
    TapNodeHash::from_node_hashes(left, right)
}

/// Deterministic Fisher-Yates permutation keyed by `seed_key` (SHA-256 counter stream).
pub fn keyed_shuffle<T>(slice: &mut [T], seed_key: &Digest) {
    let mut counter = 0u64;
    for i in (1..slice.len()).rev() {
        let range = (i + 1) as u64;
        // Rejection sampling for exact uniformity without modulo bias.
        let limit = u64::MAX - (u64::MAX % range);
        let j = loop {
            let block: [u8; 32] = Sha256::new()
                .chain_update(seed_key)
                .chain_update(counter.to_be_bytes())
                .finalize()
                .into();
            counter += 1;
            let sample = u64::from_be_bytes(block[..8].try_into().expect("8 bytes"));
            if sample < limit {
                break (sample % range) as usize;
            }
        };
        slice.swap(i, j);
    }
}

/// Sample `count` distinct stateful leaf indices uniformly from `[0, 2^depth)`.
pub fn sample_stateful_indices(depth: u8, count: usize, seed_key: &Digest) -> Vec<u64> {
    let capacity = 1usize << usize::from(depth);
    assert!(count <= capacity);
    let mut all: Vec<u64> = (0..capacity as u64).collect();
    keyed_shuffle(&mut all, seed_key);
    all.truncate(count);
    all
}

fn build_p2mr_tree(
    profile: Profile,
    topology: TreeTopology,
    scripts: Vec<ScriptBuf>,
    extra_unspendable: Vec<TapNodeHash>,
    perm_key: Digest,
    pad_key: Digest,
) -> Result<(ScriptBuf, Vec<Branch>)> {
    let leaf_count = scripts.len();
    ensure!(leaf_count >= 2, "need at least two leaves");
    let v = LeafVersion::from_consensus(profile_version(profile))?;
    let ctrl_hdr = profile_version(profile) | 1;

    let mut slots: Vec<TreeSlot> = scripts
        .into_iter()
        .enumerate()
        .map(|(orig_idx, script)| TreeSlot::Real {
            orig_idx,
            branch: Branch {
                script,
                control: vec![ctrl_hdr],
            },
        })
        .collect();
    for hash in extra_unspendable {
        slots.push(TreeSlot::Unspendable { hash });
    }

    let root = match topology {
        TreeTopology::DeterministicBalanced => fold_slots(&mut slots, v),
        TreeTopology::PermutedBalanced => {
            keyed_shuffle(&mut slots, &perm_key);
            fold_slots(&mut slots, v)
        }
        TreeTopology::PermutedPadded => {
            let target = slots.len().next_power_of_two();
            let pad_needed = target - slots.len();
            for k in 0..pad_needed {
                let h_bytes: [u8; 32] = Sha256::new()
                    .chain_update(b"dhc/research/tree-pad/v2\0")
                    .chain_update(pad_key)
                    .chain_update((k as u32).to_be_bytes())
                    .finalize()
                    .into();
                slots.push(TreeSlot::Unspendable {
                    hash: TapNodeHash::from_byte_array(h_bytes),
                });
            }
            keyed_shuffle(&mut slots, &perm_key);
            fold_slots(&mut slots, v)
        }
        TreeTopology::HotJointPermuted => {
            // Joint leaf is always the last real script (`orig_idx == leaf_count - 1`).
            let joint_pos = slots
                .iter()
                .position(|s| matches!(s, TreeSlot::Real { orig_idx, .. } if *orig_idx == leaf_count - 1))
                .context("missing joint leaf")?;
            let mut joint_slot = slots.remove(joint_pos);
            keyed_shuffle(&mut slots, &perm_key);
            let cold_root = fold_slots(&mut slots, v);
            let joint_hash = match &mut joint_slot {
                TreeSlot::Real { branch, .. } => {
                    branch.control.extend(cold_root.as_byte_array());
                    TapNodeHash::from_script(&branch.script, v)
                }
                TreeSlot::Unspendable { .. } => unreachable!(),
            };
            for slot in &mut slots {
                if let TreeSlot::Real { branch, .. } = slot {
                    branch.control.extend(joint_hash.as_byte_array());
                }
            }
            slots.push(joint_slot);
            TapNodeHash::from_node_hashes(joint_hash, cold_root)
        }
    };

    let mut out: Vec<Option<Branch>> = vec![None; leaf_count];
    for slot in slots {
        if let TreeSlot::Real { orig_idx, branch } = slot {
            out[orig_idx] = Some(branch);
        }
    }
    let branches: Vec<Branch> = out
        .into_iter()
        .map(|b| b.context("missing reconstructed branch"))
        .collect::<Result<_>>()?;
    for b in &branches {
        let check = proof_root(&b.script, v, &b.control[1..])?;
        ensure!(check == root, "P2MR control block failed root check");
    }
    Ok((p2mr_program(root), branches))
}

// ------------------------------------------------------------------ V2 offer serialization & IDs

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OfferV2 {
    version: u8,
    scheme: Scheme,
    profile: Profile,
    event_id: Digest,
    source: OutPoint,
    locked_sats: u64,
    exit_fee_sats: u64,
    threshold: u8,
    oracle_keys: Vec<Key>,
    contract_salt: Digest,
    /// Single exit keypair per party in M2, or `N_exits` keypairs per party in M3.
    borrower_exits: Vec<Key>,
    lender_exits: Vec<Key>,
    borrower_joint: Key,
    lender_joint: Key,
    /// Canonical outcome labels & outputs + timeout height/outputs + full signed oracle announcements.
    outcomes: Vec<(String, Vec<TxOut>)>,
    timeout: Option<(u32, Vec<TxOut>)>,
    announcements: Vec<Announcement>,
}

impl OfferV2 {
    fn id(&self) -> Result<Digest> {
        let domain: &[u8] = match self.scheme {
            Scheme::M2V2LeafHygiene(_) => b"dhc/research/offer/v2\0",
            Scheme::M3V2PerLeafKeys(_) => b"dhc/research/offer/v2-perleaf\0",
            _ => anyhow::bail!("OfferV2 only applies to M2/M3"),
        };
        let bytes = serde_json::to_vec(self)?;
        Ok(Sha256::new()
            .chain_update(domain)
            .chain_update(&bytes)
            .finalize()
            .into())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ArchiveV2 {
    offer: OfferV2,
    offer_id: Digest,
    lender_sigs: Vec<Signature>,
    borrower_sigs: Vec<Signature>,
}

fn encode_v2_frame(kind: u8, offer_id: Digest, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(42 + payload.len());
    frame.extend_from_slice(V2_WIRE_PREFIX);
    frame.push(kind);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&offer_id);
    frame.extend_from_slice(payload);
    frame
}

fn derive_contract_salt(nonce_b: &Digest, nonce_l: &Digest) -> Digest {
    Sha256::new()
        .chain_update(b"dhc/research/salt/v2\0")
        .chain_update(nonce_b)
        .chain_update(nonce_l)
        .finalize()
        .into()
}

pub fn derive_leaf_tag(offer_id: &Digest, salt: &Digest, domain_label: &str) -> Digest {
    Sha256::new()
        .chain_update(b"dhc/research/leaf-tag/v2\0")
        .chain_update(offer_id)
        .chain_update(salt)
        .chain_update((domain_label.len() as u32).to_be_bytes())
        .chain_update(domain_label.as_bytes())
        .finalize()
        .into()
}

fn derive_unspendable_offer_commit(offer_id: &Digest, salt: &Digest, profile: Profile) -> Result<TapNodeHash> {
    let digest: Digest = Sha256::new()
        .chain_update(b"dhc/research/commit/v2\0")
        .chain_update(offer_id)
        .chain_update(salt)
        .finalize()
        .into();
    let mut script = Vec::with_capacity(34);
    script.push(OP_RETURN.to_u8());
    script.push(32);
    script.extend(digest);
    let leaf = TapNodeHash::from_script(
        Script::from_bytes(&script),
        LeafVersion::from_consensus(profile_version(profile))?,
    );
    Ok(leaf)
}

fn derive_leaf_seed(master: &[u8; 48], idx: usize) -> [u8; 48] {
    let hash: [u8; 64] = Sha512::new()
        .chain_update(b"dhc/research/leaf-key/v2\0")
        .chain_update(master)
        .chain_update((idx as u32).to_be_bytes())
        .finalize()
        .into();
    let mut seed = [0u8; 48];
    seed.copy_from_slice(&hash[..48]);
    seed
}

fn stateful_depth(count: usize) -> u8 {
    ((count.max(2) - 1).ilog2() + 1) as u8
}

fn sign_shrincs(kp: &Keypair, msg: &Digest, ctx: &[u8], index: Option<u64>) -> Result<Signature> {
    let s = sign(msg, ctx, &kp.secret, index, None)?;
    ensure!(s.is_stateful() == index.is_some(), "signing mode mismatch");
    Ok(Signature(s.as_bytes().to_owned()))
}

// ------------------------------------------------------------------ Master builder

/// Build, sign, verify, and materialize all spend paths for `(scenario, scheme)`.
pub fn build_contract(scenario: &LoanScenario, scheme: Scheme) -> Result<BuiltContract> {
    let exit_count = scenario.outcomes.len() + usize::from(scenario.timeout.is_some());
    let d_sig = stateful_depth(exit_count);
    let contract_salt = derive_contract_salt(&scenario.nonce_borrower, &scenario.nonce_lender);

    // 1. Key generation (timed)
    let t_kg = Instant::now();
    // Depth-1 joint keys support BOTH stateless signing (index=None) AND first-use short signing (index=Some(0)).
    let b_joint_kp = keygen(&scenario.borrower_joint_seed, TreeStructure::Balanced { depth: 1 })?;
    let l_joint_kp = keygen(&scenario.lender_joint_seed, TreeStructure::Balanced { depth: 1 })?;
    let joint_pubkeys = [Key(b_joint_kp.public), Key(l_joint_kp.public)];

    let (b_exit_kps, l_exit_kps): (Vec<Keypair>, Vec<Keypair>) = match scheme {
        Scheme::M3V2PerLeafKeys(_) => {
            let mut bk = Vec::with_capacity(exit_count);
            let mut lk = Vec::with_capacity(exit_count);
            for i in 0..exit_count {
                bk.push(keygen(
                    &derive_leaf_seed(&scenario.borrower_exit_seed, i),
                    TreeStructure::Balanced { depth: 1 },
                )?);
                lk.push(keygen(
                    &derive_leaf_seed(&scenario.lender_exit_seed, i),
                    TreeStructure::Balanced { depth: 1 },
                )?);
            }
            (bk, lk)
        }
        _ => (
            vec![keygen(
                &scenario.borrower_exit_seed,
                TreeStructure::Balanced { depth: d_sig },
            )?],
            vec![keygen(
                &scenario.lender_exit_seed,
                TreeStructure::Balanced { depth: d_sig },
            )?],
        ),
    };
    let keygen_ms = t_kg.elapsed().as_secs_f64() * 1000.0;

    let exit_pubkeys: Vec<[Key; 2]> = match scheme {
        Scheme::M3V2PerLeafKeys(_) => b_exit_kps
            .iter()
            .zip(&l_exit_kps)
            .map(|(b, l)| [Key(b.public), Key(l.public)])
            .collect(),
        _ => vec![[Key(b_exit_kps[0].public), Key(l_exit_kps[0].public)]; exit_count],
    };

    // 2. Build Offer & compute Offer ID
    let (offer_id, offer_v1_opt, offer_v2_opt, offer_frame) = if scheme.is_v1_wire_compatible() {
        let offer = scenario.to_v1_offer(
            PartyKeys {
                exits: exit_pubkeys[0][0],
                joint: joint_pubkeys[0],
            },
            PartyKeys {
                exits: exit_pubkeys[0][1],
                joint: joint_pubkeys[1],
            },
        )?;
        let id = offer.id()?;
        let frame = wire::encode(&offer)?;
        (id, Some(offer), None, frame)
    } else {
        let offer_v2 = OfferV2 {
            version: 2,
            scheme,
            profile: scenario.profile,
            event_id: scenario.event_id,
            source: scenario.source,
            locked_sats: scenario.locked_sats,
            exit_fee_sats: scenario.exit_fee_sats,
            threshold: scenario.threshold,
            oracle_keys: scenario.oracle_keys.clone(),
            contract_salt,
            borrower_exits: b_exit_kps.iter().map(|k| Key(k.public)).collect(),
            lender_exits: l_exit_kps.iter().map(|k| Key(k.public)).collect(),
            borrower_joint: joint_pubkeys[0],
            lender_joint: joint_pubkeys[1],
            outcomes: scenario
                .outcomes
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            timeout: scenario
                .timeout
                .as_ref()
                .map(|t| (t.height, t.outputs.clone())),
            announcements: scenario.announcements.clone(),
        };
        let id = offer_v2.id()?;
        let payload = serde_json::to_vec(&offer_v2)?;
        let frame = encode_v2_frame(1, id, &payload);
        (id, None, Some(offer_v2), frame)
    };

    // 3. Build leaf scripts & P2MR tree
    let mut scripts = Vec::with_capacity(exit_count + 1);
    let mut exit_leaf_tags: Vec<Option<Digest>> = Vec::with_capacity(exit_count);
    let mut leaf_names: Vec<String> = Vec::with_capacity(exit_count + 1);

    for (i, label) in scenario.outcomes.keys().enumerate() {
        let mut cond = condition_script(
            usize::from(scenario.threshold),
            scenario.announcements.len(),
            scenario
                .announcements
                .iter()
                .map(|a| [a.commitments[label]]),
        );
        cond.extend(profile_pair(
            scenario.profile,
            &exit_pubkeys[i][0].0,
            &exit_pubkeys[i][1].0,
        ));
        let (tag_opt, script) = match scheme {
            Scheme::M0BaselineV1 | Scheme::M1V1CompatIndexShuffle => {
                (Some(offer_id), bind_tag(offer_id, cond))
            }
            Scheme::M2V2LeafHygiene(_) => {
                let tag = derive_leaf_tag(&offer_id, &contract_salt, &format!("outcome:{label}"));
                (Some(tag), bind_tag(tag, cond))
            }
            Scheme::M3V2PerLeafKeys(_) => (None, ScriptBuf::from_bytes(cond)),
        };
        exit_leaf_tags.push(tag_opt);
        scripts.push(script);
        leaf_names.push(label.clone());
    }

    let deadline = scenario
        .timeout
        .as_ref()
        .map(|t| absolute::LockTime::from_height(t.height))
        .transpose()?;
    if let Some(lock) = deadline {
        let idx = scenario.outcomes.len();
        let mut body = ScriptBuf::builder()
            .push_lock_time(lock)
            .push_opcode(OP_CLTV)
            .push_opcode(OP_DROP)
            .into_script()
            .into_bytes();
        body.extend(profile_pair(
            scenario.profile,
            &exit_pubkeys[idx][0].0,
            &exit_pubkeys[idx][1].0,
        ));
        let (tag_opt, script) = match scheme {
            Scheme::M0BaselineV1 | Scheme::M1V1CompatIndexShuffle => {
                (Some(offer_id), bind_tag(offer_id, body))
            }
            Scheme::M2V2LeafHygiene(_) => {
                let tag = derive_leaf_tag(&offer_id, &contract_salt, "timeout");
                (Some(tag), bind_tag(tag, body))
            }
            Scheme::M3V2PerLeafKeys(_) => (None, ScriptBuf::from_bytes(body)),
        };
        exit_leaf_tags.push(tag_opt);
        scripts.push(script);
        leaf_names.push("<timeout>".to_owned());
    }

    // Joint leaf
    let joint_body = profile_pair(scenario.profile, &joint_pubkeys[0].0, &joint_pubkeys[1].0);
    let joint_script = match scheme {
        Scheme::M0BaselineV1 | Scheme::M1V1CompatIndexShuffle => bind_tag(offer_id, joint_body),
        Scheme::M2V2LeafHygiene(_) | Scheme::M3V2PerLeafKeys(_) => {
            // Tagless joint leaf: saves 34 WU and eliminates PUSH32 <32B> OP_DROP fingerprint.
            ScriptBuf::from_bytes(joint_body)
        }
    };
    scripts.push(joint_script);
    leaf_names.push("<joint>".to_owned());

    // Extra unspendable offer commitment leaf in M3 (binds offer_id + salt into P2MR root
    // even though every spendable leaf is completely tagless).
    let extra_unspendable = match scheme {
        Scheme::M3V2PerLeafKeys(_) => vec![derive_unspendable_offer_commit(
            &offer_id,
            &contract_salt,
            scenario.profile,
        )?],
        _ => Vec::new(),
    };

    let perm_key: Digest = Sha256::new()
        .chain_update(b"dhc/research/tree-perm/v2\0")
        .chain_update(offer_id)
        .chain_update(contract_salt)
        .finalize()
        .into();
    let pad_key: Digest = Sha256::new()
        .chain_update(b"dhc/research/tree-pad-seed/v2\0")
        .chain_update(offer_id)
        .chain_update(contract_salt)
        .finalize()
        .into();

    let (funding_spk, mut all_branches) = build_p2mr_tree(
        scenario.profile,
        scheme.topology(),
        scripts,
        extra_unspendable,
        perm_key,
        pad_key,
    )?;
    let leaf_depths: Vec<(String, usize)> = leaf_names
        .into_iter()
        .zip(&all_branches)
        .map(|(n, b)| (n, (b.control.len() - 1) / 32))
        .collect();
    let joint_branch = all_branches.pop().context("missing joint branch")?;
    let exit_branches = all_branches;

    let funding_tx = spend_tx(
        scenario.source,
        vec![TxOut {
            value: Amount::from_sat(scenario.locked_sats),
            script_pubkey: funding_spk,
        }],
        absolute::LockTime::ZERO,
    );
    let coin = OutPoint::new(funding_tx.compute_txid(), 0);
    let prevouts = &funding_tx.output[..1];

    let mut exit_txs: Vec<Transaction> = scenario
        .outcomes
        .values()
        .map(|outs| spend_tx(coin, outs.clone(), absolute::LockTime::ZERO))
        .collect();
    if let (Some(lock), Some(t)) = (deadline, &scenario.timeout) {
        exit_txs.push(spend_tx(coin, t.outputs.clone(), lock));
    }

    let messages: Vec<Digest> = exit_txs
        .iter()
        .zip(&exit_branches)
        .map(|(tx, b)| p2mr_sighash(tx, prevouts, 0, &b.script, scenario.profile))
        .collect::<Result<_>>()?;

    // 4. Sign exit batches (timed)
    let t_sign = Instant::now();
    let ctx = profile_context(scenario.profile);
    let (lender_sigs, borrower_sigs): (Vec<Signature>, Vec<Signature>) = match scheme {
        Scheme::M0BaselineV1 => {
            let ls = messages
                .iter()
                .enumerate()
                .map(|(i, m)| sign_shrincs(&l_exit_kps[0], m, ctx, Some(i as u64)))
                .collect::<Result<Vec<_>>>()?;
            let bs = messages
                .iter()
                .enumerate()
                .map(|(i, m)| sign_shrincs(&b_exit_kps[0], m, ctx, Some(i as u64)))
                .collect::<Result<Vec<_>>>()?;
            (ls, bs)
        }
        Scheme::M1V1CompatIndexShuffle | Scheme::M2V2LeafHygiene(_) => {
            // Independent party-local permutations across the FULL 0..2^d_sig capacity!
            let l_perm_seed = det32(b"party-local-lender-perm", d_sig as u32);
            let b_perm_seed = det32(b"party-local-borrower-perm", d_sig as u32);
            let l_seed: Digest = Sha256::new()
                .chain_update(l_perm_seed)
                .chain_update(offer_id)
                .chain_update(scenario.lender_exit_seed)
                .finalize()
                .into();
            let b_seed: Digest = Sha256::new()
                .chain_update(b_perm_seed)
                .chain_update(offer_id)
                .chain_update(scenario.borrower_exit_seed)
                .finalize()
                .into();
            let l_positions = sample_stateful_indices(d_sig, exit_count, &l_seed);
            let b_positions = sample_stateful_indices(d_sig, exit_count, &b_seed);
            // Sanity: strictly distinct positions (one-time invariant preserved!)
            ensure!(
                l_positions.iter().copied().collect::<BTreeSet<_>>().len() == exit_count
                    && b_positions.iter().copied().collect::<BTreeSet<_>>().len() == exit_count,
                "duplicate stateful position"
            );
            let ls = messages
                .iter()
                .zip(l_positions)
                .map(|(m, pos)| sign_shrincs(&l_exit_kps[0], m, ctx, Some(pos)))
                .collect::<Result<Vec<_>>>()?;
            let bs = messages
                .iter()
                .zip(b_positions)
                .map(|(m, pos)| sign_shrincs(&b_exit_kps[0], m, ctx, Some(pos)))
                .collect::<Result<Vec<_>>>()?;
            (ls, bs)
        }
        Scheme::M3V2PerLeafKeys(_) => {
            // Every leaf uses its own depth-1 keypair at index 0 (548 B raw, matching FirstUse).
            let ls = messages
                .iter()
                .enumerate()
                .map(|(i, m)| sign_shrincs(&l_exit_kps[i], m, ctx, Some(0)))
                .collect::<Result<Vec<_>>>()?;
            let bs = messages
                .iter()
                .enumerate()
                .map(|(i, m)| sign_shrincs(&b_exit_kps[i], m, ctx, Some(0)))
                .collect::<Result<Vec<_>>>()?;
            (ls, bs)
        }
    };
    let sign_ms = t_sign.elapsed().as_secs_f64() * 1000.0;

    // 5. Verify all signatures & archive (timed)
    let t_ver = Instant::now();
    for i in 0..exit_count {
        ensure!(
            verify(&messages[i], &lender_sigs[i].0, ctx, &exit_pubkeys[i][1].0),
            "lender exit sig {i} failed"
        );
        ensure!(
            verify(&messages[i], &borrower_sigs[i].0, ctx, &exit_pubkeys[i][0].0),
            "borrower exit sig {i} failed"
        );
    }

    let (archive_frame, upstream_verified) = if let Some(offer_v1) = offer_v1_opt {
        let archive = Archive {
            offer: offer_v1,
            accept: Accept {
                offer_id,
                lender: lender_sigs.clone(),
            },
            sign: Sign {
                offer_id,
                borrower: borrower_sigs.clone(),
            },
        };
        let frame = wire::encode(&archive)?;
        // Crucially verify BOTH M0 and M1 through UNMODIFIED upstream HDK v1!
        let verified = verify_signed_contract(archive, offer_id)?;
        ensure!(
            verified.funding().output[0] == funding_tx.output[0]
                && verified.outpoint() == coin,
            "v1 parity mismatch against upstream HDK"
        );
        // Also verify restore_pinned round-trip!
        let restored = VerifiedContract::restore_pinned(
            &frame,
            offer_id,
            coin,
            &funding_tx.output[0],
        )?;
        ensure!(restored.id() == offer_id, "restore_pinned mismatch");
        (frame, Some(verified))
    } else {
        let archive_v2 = ArchiveV2 {
            offer: offer_v2_opt.expect("offer_v2"),
            offer_id,
            lender_sigs: lender_sigs.clone(),
            borrower_sigs: borrower_sigs.clone(),
        };
        let payload = serde_json::to_vec(&archive_v2)?;
        let frame = encode_v2_frame(4, offer_id, &payload);
        (frame, None)
    };
    let verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

    // 6. Materialize target oracle exit tx
    let target_idx = scenario
        .outcomes
        .keys()
        .position(|k| k == &scenario.target_label)
        .context("target_label not found")?;
    let mut slots = vec![Vec::new(); scenario.announcements.len()];
    for &(o_idx, opening) in &scenario.target_votes {
        ensure!(
            scenario.announcements[o_idx].commitments[&scenario.target_label]
                == hdk::oracle::commitment(&opening),
            "target opening does not match commitment"
        );
        slots[o_idx] = opening.to_vec();
    }
    let mut oracle_exit_tx = exit_txs[target_idx].clone();
    oracle_exit_tx.input[0].witness = build_witness(
        &exit_branches[target_idx],
        &lender_sigs[target_idx],
        &borrower_sigs[target_idx],
        &slots,
    );
    if let Some(ref verified) = upstream_verified {
        let receipt = if scenario.announcements.len() == 1 {
            Receipt::Event {
                label: scenario.target_label.clone(),
                opening: scenario.target_votes[0].1,
            }
        } else {
            Receipt::Quorum {
                label: scenario.target_label.clone(),
                votes: scenario.target_votes.clone(),
            }
        };
        let upstream_tx = receipt.settle(verified)?;
        ensure!(
            upstream_tx == oracle_exit_tx,
            "oracle_exit_tx disagrees with upstream HDK Receipt::settle"
        );
        let identified = verified.identify_spend(&oracle_exit_tx, None)?;
        ensure!(
            matches!(identified, hdk::contract::spend::Spend::Outcome { ref label, .. } if label == &scenario.target_label),
            "upstream identify_spend failed on v1-compat oracle exit"
        );
    }

    // 7. Materialize timeout tx (if enabled)
    let timeout_tx = if scenario.timeout.is_some() {
        let t_idx = scenario.outcomes.len();
        let mut tx = exit_txs[t_idx].clone();
        tx.input[0].witness = build_witness(
            &exit_branches[t_idx],
            &lender_sigs[t_idx],
            &borrower_sigs[t_idx],
            &[],
        );
        if let Some(ref verified) = upstream_verified {
            ensure!(verified.timeout()? == tx, "timeout_tx disagrees with upstream HDK");
            let identified = verified.identify_spend(&tx, None)?;
            ensure!(
                matches!(identified, hdk::contract::spend::Spend::Timeout { .. }),
                "upstream identify_spend failed on v1-compat timeout"
            );
        }
        Some(tx)
    } else {
        None
    };

    // 8. Materialize cooperative close txs (stateless AND first-use short)
    let close_body = spend_tx(coin, scenario.close_outputs.clone(), absolute::LockTime::ZERO);
    let close_msg = p2mr_sighash(
        &close_body,
        prevouts,
        0,
        &joint_branch.script,
        scenario.profile,
    )?;
    let b_close_stateless = sign_shrincs(&b_joint_kp, &close_msg, ctx, None)?;
    let l_close_stateless = sign_shrincs(&l_joint_kp, &close_msg, ctx, None)?;
    ensure!(
        verify(&close_msg, &b_close_stateless.0, ctx, &joint_pubkeys[0].0)
            && verify(&close_msg, &l_close_stateless.0, ctx, &joint_pubkeys[1].0),
        "stateless joint close sig invalid"
    );
    let mut joint_close_stateless_tx = close_body.clone();
    joint_close_stateless_tx.input[0].witness =
        build_witness(&joint_branch, &l_close_stateless, &b_close_stateless, &[]);

    let b_close_fu = sign_shrincs(&b_joint_kp, &close_msg, ctx, Some(0))?;
    let l_close_fu = sign_shrincs(&l_joint_kp, &close_msg, ctx, Some(0))?;
    ensure!(
        b_close_fu.is_first_use()
            && l_close_fu.is_first_use()
            && verify(&close_msg, &b_close_fu.0, ctx, &joint_pubkeys[0].0)
            && verify(&close_msg, &l_close_fu.0, ctx, &joint_pubkeys[1].0),
        "first-use joint close sig invalid"
    );
    let mut joint_close_first_use_tx = close_body;
    joint_close_first_use_tx.input[0].witness =
        build_witness(&joint_branch, &l_close_fu, &b_close_fu, &[]);

    if let Some(ref verified) = upstream_verified {
        let cc = verified.cooperative_close(scenario.close_outputs.clone(), scenario.close_fee_sats)?;
        cc.verify(&joint_close_stateless_tx)?;
        cc.verify(&joint_close_first_use_tx)?;
        // Also verify StatelessKey::restore works on joint seeds!
        let restored_b = StatelessKey::restore(&scenario.borrower_joint_seed, joint_pubkeys[0])?;
        ensure!(restored_b.public_key() == joint_pubkeys[0]);
    }

    // 9. Build & verify single-recipient claim (for `claim_label`)
    let claim_idx = scenario
        .outcomes
        .keys()
        .position(|k| k == &scenario.claim_label)
        .context("claim_label not found")?;
    let (claim_bytes, claim_sha256, claim_v1, claim_v2) = if let Some(ref verified) = upstream_verified {
        let c = verified.claim(&scenario.claim_label)?;
        let raw = c.encode();
        let pin = c.sha256();
        let opened = Claim::open(&raw, pin, coin, &funding_tx.output[0])?;
        ensure!(opened.offer_id() == offer_id);
        (raw, pin, Some(opened), None)
    } else {
        let c2 = ClaimV2 {
            scheme,
            event_id: scenario.event_id,
            label: scenario.claim_label.clone(),
            profile: scenario.profile,
            threshold: scenario.threshold,
            leaf_tag: exit_leaf_tags[claim_idx],
            exit_keys: exit_pubkeys[claim_idx],
            signatures: [borrower_sigs[claim_idx].clone(), lender_sigs[claim_idx].clone()],
            control: exit_branches[claim_idx].control.clone(),
            unsigned_tx_bytes: serialize(&exit_txs[claim_idx]),
            commitments: scenario
                .announcements
                .iter()
                .map(|a| a.commitments[&scenario.claim_label])
                .collect(),
        };
        let raw = c2.encode()?;
        let pin = c2.sha256()?;
        let opened = ClaimV2::open_and_verify(&raw, pin, coin, &funding_tx.output[0])?;
        (raw, pin, None, Some(opened))
    };

    Ok(BuiltContract {
        scheme,
        scenario: scenario.clone(),
        offer_id,
        contract_salt,
        offer_frame,
        archive_frame,
        funding_tx,
        exit_branches,
        joint_branch,
        exit_leaf_tags,
        exit_pubkeys,
        joint_pubkeys,
        oracle_exit_tx,
        timeout_tx,
        joint_close_stateless_tx,
        joint_close_first_use_tx,
        claim_bytes,
        claim_sha256,
        claim_v1,
        claim_v2,
        upstream_verified,
        keygen_ms,
        sign_ms,
        verify_ms,
        leaf_depths,
    })
}

/// Negative test helper: verify that tampering with `offer_id` or `contract_salt` changes the
/// committed P2MR funding `script_pubkey` and causes reopening against the original coin to fail closed.
pub fn verify_binding_tamper_fails_closed(built: &BuiltContract) -> Result<()> {
    let orig_spk = &built.funding_tx.output[0].script_pubkey;
    let mut tampered = built.scenario.clone();
    tampered.nonce_borrower[0] ^= 0x01;
    let rebuilt_salt = build_contract(&tampered, built.scheme)?;
    if !built.scheme.is_v1_wire_compatible() {
        ensure!(
            rebuilt_salt.funding_tx.output[0].script_pubkey != *orig_spk,
            "altering contract_salt MUST change P2MR scriptPubKey"
        );
        ensure!(
            rebuilt_salt.offer_id != built.offer_id,
            "altering contract_salt MUST change offer_id"
        );
        // Upstream HDK v1 wire decoder MUST reject v2 frames fail-closed.
        let v1_err = wire::decode_offer(&built.offer_frame)
            .expect_err("upstream HDK v1 must reject v2 offer frame");
        ensure!(
            matches!(
                v1_err.downcast_ref::<wire::Error>(),
                Some(wire::Error::UnsupportedHeader { version: 2, .. })
            ),
            "expected wire::Error::UnsupportedHeader(version=2), got {v1_err:?}"
        );
        // Upstream HDK v1 Claim::open MUST reject HDKC v2 frames fail-closed.
        let claim_err = Claim::open(
            &built.claim_bytes,
            built.claim_sha256,
            OutPoint::new(built.funding_tx.compute_txid(), 0),
            &built.funding_tx.output[0],
        );
        ensure!(
            claim_err.is_err(),
            "upstream HDK v1 Claim::open must reject v2 claim bytes"
        );
        // Opening ClaimV2 against the wrong coin (tampered salt root) MUST fail closed.
        let wrong_coin_err = ClaimV2::open_and_verify(
            &built.claim_bytes,
            built.claim_sha256,
            OutPoint::new(rebuilt_salt.funding_tx.compute_txid(), 0),
            &rebuilt_salt.funding_tx.output[0],
        );
        ensure!(
            wrong_coin_err.is_err(),
            "ClaimV2 must fail closed when anchored against a different P2MR root"
        );
    }

    // Altering terms (e.g. exit_fee_sats + 1 / outcome payout - 1) MUST change offer_id & P2MR root
    // in ALL schemes (including M3 where every spendable leaf is tagless!).
    let mut tampered_terms = built.scenario.clone();
    tampered_terms.exit_fee_sats += 1;
    for outs in tampered_terms.outcomes.values_mut() {
        outs[0].value = Amount::from_sat(outs[0].value.to_sat() - 1);
    }
    if let Some(ref mut t) = tampered_terms.timeout {
        t.outputs[0].value = Amount::from_sat(t.outputs[0].value.to_sat() - 1);
    }
    tampered_terms.close_outputs[0].value =
        Amount::from_sat(tampered_terms.close_outputs[0].value.to_sat() - 1);
    tampered_terms.close_fee_sats += 1;
    let rebuilt_terms = build_contract(&tampered_terms, built.scheme)?;
    ensure!(
        rebuilt_terms.offer_id != built.offer_id,
        "altering terms MUST change offer_id"
    );
    ensure!(
        rebuilt_terms.funding_tx.output[0].script_pubkey != *orig_spk,
        "altering terms MUST change P2MR scriptPubKey (even in tagless M3 via commitment leaf)"
    );
    Ok(())
}
