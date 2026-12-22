//! Hashstone and legacy SHRINCSnet regtest profiles. Explicit SIGHASH_ALL, no annex or code separators.
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Script, ScriptBuf, Transaction, TxIn, TxOut,
    hashes::Hash,
    sighash::{Prevouts, SighashCache, TapSighash, TapSighashType},
    taproot::{LeafVersion, TapLeafHash, TapNodeHash},
};
use serde::{Deserialize, Serialize};

/// Local node rules, selected independently of the agreement. Never serialized
/// into a contract or inferred from its P2MR address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Target {
    /// P2MR with CHECKSHRINCS in tapscript, with or without P-521 enabled.
    #[default]
    Hashstone,
    /// Historical SHRINCSnet 52785a9 with both profile deployments active.
    Shrincsnet,
}

impl std::str::FromStr for Target {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "hashstone" => Ok(Self::Hashstone),
            "shrincsnet" => Ok(Self::Shrincsnet),
            _ => anyhow::bail!("expected target hashstone or shrincsnet"),
        }
    }
}

impl Target {
    /// Check the proposed contract or wallet profile before approving a request.
    pub fn check_profile(self, profile: Profile) -> Result<()> {
        ensure!(
            self != Self::Hashstone || profile == Profile::HashCover,
            "Hashstone requires HashCover, Typed leaf 0xc2 is reserved for upgrades"
        );
        Ok(())
    }

    /// Check the disclosed P2MR leaf versions and proofs on a signed HDK
    /// transaction against independently obtained prevouts in input order.
    /// Useful for a sponsor without the archive. Does not evaluate scripts,
    /// verify signatures, inspect hidden paths or check non-P2MR witnesses.
    pub fn check_inputs(self, tx: &Transaction, prevouts: &[TxOut]) -> Result<()> {
        ensure!(tx.input.len() == prevouts.len(), "incorrect prevout count");
        for (input, coin) in tx.input.iter().zip(prevouts) {
            self.check_input(input, coin)?;
        }
        Ok(())
    }

    /// Check the disclosed P2MR path of one signed input, as in
    /// [Self::check_inputs]. A non-P2MR input is outside this check.
    pub fn check_input(self, input: &TxIn, coin: &TxOut) -> Result<()> {
        if !is_p2mr(&coin.script_pubkey) {
            return Ok(());
        }
        let control = input.witness.last().context("missing P2MR control block")?;
        let script = input
            .witness
            .second_to_last()
            .context("missing P2MR script")?;
        let (&first, path) = control.split_first().context("empty P2MR control block")?;
        let profile = Profile::from_control(first)?;
        self.check_profile(profile)?;
        let version = LeafVersion::from_consensus(profile.version())?;
        let root = proof_root(Script::from_bytes(script), version, path)?;
        ensure!(program(root) == coin.script_pubkey, "wrong P2MR proof");
        Ok(())
    }
}

pub(crate) fn is_p2mr(spk: &Script) -> bool {
    spk.len() == 34 && spk.as_bytes().starts_with(&[0x52, 32])
}

/// Script encoding committed by the offer and by its collateral output.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    /// Typed script leaf with a SHRINCS key tag.
    Typed,
    /// HashCover leaf with dedicated SHRINCS opcodes.
    #[default]
    HashCover,
}

impl Profile {
    pub(crate) fn from_control(byte: u8) -> Result<Self> {
        match byte {
            0xc1 => Ok(Self::HashCover),
            0xc3 => Ok(Self::Typed),
            _ => anyhow::bail!("bad P2MR leaf version"),
        }
    }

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
    pub(crate) fn single(self, key: crate::signing::Key) -> Vec<u8> {
        let mut b = match self {
            Self::Typed => vec![49, 1],
            Self::HashCover => vec![48],
        };
        b.extend(key.0);
        b.push(self.checks().1);
        b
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
    let scripts = [primary, backup].map(|key| ScriptBuf::from_bytes(profile.single(key)));
    tree(profile, Vec::from(scripts))
}
