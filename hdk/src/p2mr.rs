//! Encoding used by SHRINCSnet 52785a9. Explicit SIGHASH_ALL, no annex or code separators.
use anyhow::{Result, ensure};
use bitcoin::{
    Script, ScriptBuf, Transaction, TxOut,
    hashes::Hash,
    sighash::{Prevouts, SighashCache, TapSighash, TapSighashType},
    taproot::{LeafVersion, TapLeafHash, TapNodeHash},
};
use serde::{Deserialize, Serialize};

/// Experimental rules as implemented by the pinned node.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    /// Typed script leaf with a SHRINCS key tag.
    Typed,
    /// HashCover leaf with dedicated SHRINCS opcodes.
    HashCover,
}

impl Profile {
    pub(crate) fn version(self) -> u8 {
        match self {
            Self::Typed => 0xc2,
            Self::HashCover => 0xc0,
        }
    }
    pub(crate) fn key_version(self) -> u8 {
        match self {
            Self::Typed => 1,
            Self::HashCover => 3,
        }
    }
    pub(crate) fn context(self) -> &'static [u8] {
        match self {
            Self::Typed => b"",
            Self::HashCover => b"bitcoin/tapscript",
        }
    }
    pub(crate) fn checks(self) -> (u8, u8) {
        match self {
            Self::Typed => (0xad, 0xac),
            Self::HashCover => (0xd3, 0xd2),
        }
    }
    pub(crate) fn pair(self, first: &[u8; 48], second: &[u8; 48]) -> Vec<u8> {
        let (verify, check) = self.checks();
        let mut result = Vec::new();
        for (key, op) in [(first, verify), (second, check)] {
            match self {
                Self::Typed => result.extend([49, 1]),
                Self::HashCover => result.push(48),
            }
            result.extend(key);
            result.push(op);
        }
        result
    }
}

pub(crate) struct Branch {
    pub script: ScriptBuf,
    pub control: Vec<u8>,
}

pub(crate) fn proof_root(
    script: &Script,
    version: LeafVersion,
    path: &[u8],
) -> Result<TapNodeHash> {
    let mut root = TapNodeHash::from_script(script, version);
    for sibling in bitcoin::taproot::TaprootMerkleBranch::decode(path)? {
        root = TapNodeHash::from_node_hashes(root, sibling);
    }
    Ok(root)
}

pub(crate) fn program(hash: TapNodeHash) -> ScriptBuf {
    let mut bytes = vec![0x52, 32];
    bytes.extend(hash.as_byte_array());
    ScriptBuf::from_bytes(bytes)
}

// Keep input order. At each fork the smaller half goes left. TapBranch sorts its two hashes.
pub(crate) fn tree(profile: Profile, scripts: Vec<ScriptBuf>) -> Result<(ScriptBuf, Vec<Branch>)> {
    fn fold(nodes: &mut [Branch], v: LeafVersion) -> TapNodeHash {
        if nodes.len() == 1 {
            return TapNodeHash::from_script(&nodes[0].script, v);
        }
        let (a, b) = nodes.split_at_mut(nodes.len() / 2);
        let (left, right) = (fold(a, v), fold(b, v));
        for branch in a {
            branch.control.extend(right.as_byte_array());
        }
        for branch in b {
            branch.control.extend(left.as_byte_array());
        }
        TapNodeHash::from_node_hashes(left, right)
    }
    ensure!(scripts.len() >= 2, "need at least two P2MR leaves");
    let mut branches: Vec<_> = scripts
        .into_iter()
        .map(|script| Branch {
            script,
            control: vec![profile.version() | 1],
        })
        .collect();
    let root = fold(
        &mut branches,
        LeafVersion::from_consensus(profile.version())?,
    );
    Ok((program(root), branches))
}

pub(crate) fn message(
    tx: &Transaction,
    prevouts: &[TxOut],
    i: usize,
    script: &Script,
    version: u8,
    key_version: u8,
) -> Result<[u8; 32]> {
    let leaf = TapLeafHash::from_script(script, LeafVersion::from_consensus(version)?);
    let mut msg = Vec::with_capacity(212);
    SighashCache::new(tx).taproot_encode_signing_data_to(
        &mut msg,
        i,
        &Prevouts::All(prevouts),
        None,
        Some((leaf, u32::MAX)),
        TapSighashType::All,
    )?;
    // rust-bitcoin writes BIP342 key_version=0 just before the four-byte
    // code separator. These experimental profiles override only that byte.
    ensure!(
        msg.len() == 212 && msg[207..] == [0, 255, 255, 255, 255],
        "unexpected BIP342 encoding"
    );
    msg[207] = key_version;
    Ok(TapSighash::hash(&msg).to_byte_array())
}

/// Payout to a primary key or a different backup key. Both leaves check SHRINCS.
pub fn payout(
    profile: Profile,
    primary: crate::signing::Key,
    backup: crate::signing::Key,
) -> Result<ScriptBuf> {
    Ok(payout_paths(profile, primary, backup)?.0)
}

pub(crate) fn payout_paths(
    profile: Profile,
    primary: crate::signing::Key,
    backup: crate::signing::Key,
) -> Result<(ScriptBuf, Vec<Branch>)> {
    ensure!(primary != backup, "choose two distinct wallet keys");
    let scripts = [primary, backup].map(|key| {
        let mut b = match profile {
            Profile::Typed => vec![49, 1],
            Profile::HashCover => vec![48],
        };
        b.extend(key.0);
        b.push(profile.checks().1);
        ScriptBuf::from_bytes(b)
    });
    tree(profile, Vec::from(scripts))
}
