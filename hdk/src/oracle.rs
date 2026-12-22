//! A simulated oracle for synthetic events. The caller supplies the final label.
//! Anyone with the key can derive every opening. Only cooperating callers of
//! [decide] sharing one trusted local directory get the single-decision rule.
//! This assumes Linux directory locks, atomic rename and fsync, with no removal
//! or rollback of the directory. Labels must be public and contain no user data.

use crate::signing::{Key, Signature, StatelessKey, StatelessRequest};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs::{self, File},
    io::{ErrorKind, Write as _},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use hmac::{Hmac, Mac};
use sha2::{Digest as _, Sha256};

/// A 32-byte identifier, opening or hash.
pub type Digest = [u8; 32];

/// Reproduce the study's compact JSON HMAC input with numeric key version 1.
pub fn opening(key: &Digest, event_id: &Digest, outcome: &str) -> Digest {
    let json =
        serde_json::to_string(&("loan-signet-opening-v1", 1, hex::encode(event_id), outcome))
            .expect("strings and integers are JSON values");
    // Python json.dumps defaults to ensure_ascii=True, including DEL and
    // emitting supplementary characters as two escaped UTF-16 code units.
    let mut ascii = String::with_capacity(json.len());
    for unit in json.encode_utf16() {
        if unit < 0x7f {
            ascii.push(unit as u8 as char);
        } else {
            write!(ascii, "\\u{unit:04x}").expect("writing to a String cannot fail");
        }
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(ascii.as_bytes());
    mac.finalize().into_bytes().into()
}

/// The announced hash of the 32 opening bytes.
pub fn commitment(opening: &Digest) -> Digest {
    Sha256::digest(opening).into()
}

// An empty stack item represents a missing vote. Reusing any other hash
// would let one opening exercise two choices, even across different menus.
pub(crate) fn check_commitments<'a>(
    menus: impl IntoIterator<Item = &'a Announcement>,
) -> Result<()> {
    let mut seen = BTreeSet::from([Digest::from(Sha256::digest([]))]);
    for menu in menus {
        ensure!(
            menu.commitments.values().all(|h| seen.insert(*h)),
            "duplicate or empty opening commitment"
        );
    }
    Ok(())
}

/// Validate every announced commitment and persist the choice before release.
/// The first valid call binds the event to the exact sorted menu and outcome.
/// Identical retries are safe. A conflicting or damaged record fails closed.
pub fn decide(
    directory: &Path,
    key: &Digest,
    event_id: &Digest,
    outcome: &str,
    menu: &BTreeMap<String, Digest>,
) -> Result<Digest> {
    let mut selected = None;
    for (label, hash) in menu {
        let value = opening(key, event_id, label);
        ensure!(
            commitment(&value) == *hash,
            "invalid menu commitment for {label:?}"
        );
        if label == outcome {
            selected = Some(value);
        }
    }
    let selected = selected.context("unannounced outcome")?;
    record(directory, event_id, outcome, menu)?;
    Ok(selected)
}

pub(crate) fn record(
    directory: &Path,
    event_id: &Digest,
    outcome: &str,
    menu: &BTreeMap<String, Digest>,
) -> Result<()> {
    let menu_hash = Sha256::digest(serde_json::to_vec(menu)?);
    let record = serde_json::to_vec(&serde_json::json!({
        "menu_sha256": hex::encode(menu_hash),
        "outcome": outcome,
    }))?;

    fs::create_dir_all(directory)?;
    let dir = File::open(directory)?;
    dir.lock()?;
    let path = directory.join(format!("decision-{}.json", hex::encode(event_id)));
    match fs::read(&path) {
        Ok(previous) => ensure!(previous == record, "conflicting oracle decision or menu"),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            // An interrupted write can only leave a disposable temporary file.
            let temp = path.with_extension("tmp");
            let mut file = File::create(&temp)?;
            file.write_all(&record)?;
            file.sync_all()?;
            fs::rename(temp, path)?;
        }
        Err(err) => return Err(err.into()),
    }
    // A previous writer may have exited immediately after rename. Persist the
    // directory entry on retries too, including any newly created directories.
    dir.sync_all()?;
    for parent in directory.canonicalize()?.ancestors().skip(1) {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

const ANNOUNCEMENT_CONTEXT: &[u8] = b"hdk/regtest/announcement/v1";

/// The oracle learns only the event identifier and the public outcome labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Announcement {
    /// Sorted labels and their SHA256 commitments.
    pub commitments: BTreeMap<String, Digest>,
    /// SHRINCS signature over the event and complete menu.
    pub signature: Signature,
}

fn announcement_bytes(
    event_id: &Digest,
    commitments: &BTreeMap<String, Digest>,
) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(event_id, commitments))?)
}

/// Sign the deterministic menu for one identifier and set of labels.
pub fn announce<'a>(
    key: &Digest,
    signer: &StatelessKey,
    event_id: &Digest,
    labels: impl Iterator<Item = &'a String>,
) -> Result<Announcement> {
    let commitments = labels
        .map(|name| (name.clone(), commitment(&opening(key, event_id, name))))
        .collect();
    Announcement::request(signer.public_key(), event_id, commitments)?.sign(signer)
}

impl Announcement {
    /// Ask an external stateless signer to bind a public menu to the event.
    /// The signer never needs the oracle's opening derivation key. Review the
    /// menu and check the event's persisted decision policy before signing.
    pub fn request(
        key: Key,
        event_id: &Digest,
        commitments: BTreeMap<String, Digest>,
    ) -> Result<StatelessRequest<'static, Self>> {
        let bytes = announcement_bytes(event_id, &commitments)?;
        Ok(StatelessRequest::new(
            key,
            bytes,
            ANNOUNCEMENT_CONTEXT,
            move |signature| Self {
                commitments,
                signature,
            },
        ))
    }

    /// Check an announcement against an independently selected trusted key.
    pub fn verify(&self, trusted: Key, event_id: &Digest) -> Result<()> {
        trusted
            .check(
                &announcement_bytes(event_id, &self.commitments)?,
                ANNOUNCEMENT_CONTEXT,
                &self.signature,
            )
            .context("invalid oracle announcement")
    }
}
