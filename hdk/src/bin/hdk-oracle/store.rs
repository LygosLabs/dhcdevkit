use anyhow::{Context, Result, anyhow, bail, ensure};
use hdk::{
    contract::events::Receipt,
    numeric,
    oracle::{self, Announcement, Digest},
    signing::{Key, StatelessKey},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, DirBuilder, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

const STATE_VERSION: u32 = 1;
const IDENTITY_FILE: &str = "identity.json";
const ANNOUNCEMENTS_DIR: &str = "announcements";
const DECISIONS_DIR: &str = "decisions";
const MAX_LABELS_FILE_BYTES: u64 = 4 * 1024 * 1024;

pub enum AnnounceRequest {
    Enum(Vec<String>),
    Numeric(u8),
}

pub enum DecideChoice {
    Label(String),
    Value(u64),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityFile {
    version: u32,
    public_key: Key,
    #[serde(with = "hex::serde")]
    signing_seed: [u8; 48],
    #[serde(with = "hex::serde")]
    hmac_key: Digest,
}

struct Identity {
    public_key: Key,
    signer: StatelessKey,
    hmac_key: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum EventSpec {
    Enum { labels: Vec<String> },
    Numeric { bits: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventRecord {
    version: u32,
    #[serde(with = "hex::serde")]
    event_id: Digest,
    spec: EventSpec,
    announcement: Announcement,
}

pub fn parse_event_id(raw: &str) -> Result<Digest> {
    ensure!(
        raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()),
        "event id must be 64 hexadecimal characters"
    );
    let mut event_id = [0u8; 32];
    hex::decode_to_slice(raw, &mut event_id).context("invalid hexadecimal event id")?;
    Ok(event_id)
}

pub fn load_labels(path: &Path) -> Result<Vec<String>> {
    let file = File::open(path)
        .with_context(|| format!("failed to open labels file {}", path.display()))?;
    ensure!(
        !file.metadata()?.is_dir(),
        "labels path {} is a directory",
        path.display()
    );
    let mut bytes = Vec::new();
    file.take(MAX_LABELS_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read labels file {}", path.display()))?;
    ensure!(
        bytes.len() as u64 <= MAX_LABELS_FILE_BYTES,
        "labels file exceeds maximum size of {MAX_LABELS_FILE_BYTES} bytes"
    );
    let raw: Vec<String> = serde_json::from_slice(&bytes)
        .context("labels file must contain a JSON array of strings")?;
    validate_label_list(raw)
}

pub fn validate_bits(bits: u8) -> Result<u8> {
    ensure!(
        (1..=63).contains(&bits),
        "numeric bits must be between 1 and 63"
    );
    Ok(bits)
}

fn validate_label_list(raw: Vec<String>) -> Result<Vec<String>> {
    ensure!(
        raw.len() >= 2,
        "enumerated event requires at least two labels"
    );
    let mut unique = BTreeSet::new();
    for label in raw {
        ensure!(!label.is_empty(), "event labels must not be empty");
        ensure!(unique.insert(label), "duplicate label in event menu");
    }
    Ok(unique.into_iter().collect())
}

fn validate_stored_labels(labels: &[String]) -> Result<()> {
    ensure!(
        labels.len() >= 2,
        "stored enumerated event must contain at least two labels"
    );
    for (idx, label) in labels.iter().enumerate() {
        ensure!(!label.is_empty(), "stored event label must not be empty");
        if idx > 0 {
            ensure!(
                labels[idx - 1] < *label,
                "stored event labels must be strictly sorted and unique"
            );
        }
    }
    Ok(())
}

fn normalize_dir(path: &Path) -> Result<PathBuf> {
    ensure!(
        !path.as_os_str().is_empty(),
        "oracle directory path must not be empty"
    );
    Ok(path.components().collect())
}

fn identity_path(dir: &Path) -> PathBuf {
    dir.join(IDENTITY_FILE)
}

fn announcements_dir(dir: &Path) -> PathBuf {
    dir.join(ANNOUNCEMENTS_DIR)
}

fn decisions_dir(dir: &Path) -> PathBuf {
    dir.join(DECISIONS_DIR)
}

fn announcement_filename(event_id: &Digest) -> String {
    format!("event-{}.json", hex::encode(event_id))
}

fn announcement_path(dir: &Path, event_id: &Digest) -> PathBuf {
    announcements_dir(dir).join(announcement_filename(event_id))
}

fn decision_path(dir: &Path, event_id: &Digest) -> PathBuf {
    decisions_dir(dir).join(format!("decision-{}.json", hex::encode(event_id)))
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(path)
}

fn tighten_dir_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn open_private_new(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path)
}

fn check_private_file_permissions(meta: &fs::Metadata, label: &str) -> Result<()> {
    #[cfg(unix)]
    ensure!(
        meta.mode() & 0o077 == 0,
        "{label} permissions are too permissive; expected owner-only (0600)"
    );
    Ok(())
}

fn write_private_atomic(dir: &Path, dir_file: &File, filename: &str, bytes: &[u8]) -> Result<()> {
    let target = dir.join(filename);
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce)?;
    let temp = dir.join(format!(".{filename}.{}.tmp", hex::encode(nonce)));
    let write_result = (|| -> Result<()> {
        let mut file = open_private_new(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, &target)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write_result?;
    dir_file.sync_all()?;
    Ok(())
}

fn sync_ancestors(path: &Path) -> Result<()> {
    for parent in path.canonicalize()?.ancestors().skip(1) {
        if let Ok(dir) = File::open(parent) {
            dir.sync_all()?;
        }
    }
    Ok(())
}

pub fn init(raw_dir: &Path) -> Result<Key> {
    let dir = normalize_dir(raw_dir)?;
    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            ensure!(
                meta.file_type().is_dir(),
                "oracle path exists and is not a directory"
            );
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(parent) = dir.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            match create_private_dir(&dir) {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&dir)?;
                    ensure!(
                        meta.file_type().is_dir(),
                        "oracle path exists and is not a directory"
                    );
                }
                Err(create_err) => return Err(create_err.into()),
            }
        }
        Err(err) => return Err(err.into()),
    }

    let dir_file = File::open(&dir)?;
    dir_file.lock()?;

    ensure!(
        fs::read_dir(&dir)?.next().is_none(),
        "oracle directory already initialized or not empty"
    );
    tighten_dir_permissions(&dir)?;

    let mut signing_seed = [0u8; 48];
    getrandom::fill(&mut signing_seed)?;
    let mut hmac_key = [0u8; 32];
    getrandom::fill(&mut hmac_key)?;
    let signer = StatelessKey::from_seed(&signing_seed)?;
    let public_key = signer.public_key();

    let ann_dir = announcements_dir(&dir);
    let dec_dir = decisions_dir(&dir);
    create_private_dir(&ann_dir)?;
    tighten_dir_permissions(&ann_dir)?;
    create_private_dir(&dec_dir)?;
    tighten_dir_permissions(&dec_dir)?;
    File::open(&ann_dir)?.sync_all()?;
    File::open(&dec_dir)?.sync_all()?;

    let identity_bytes = serde_json::to_vec(&IdentityFile {
        version: STATE_VERSION,
        public_key,
        signing_seed,
        hmac_key,
    })?;
    write_private_atomic(&dir, &dir_file, IDENTITY_FILE, &identity_bytes)?;
    sync_ancestors(&dir)?;

    Ok(public_key)
}

fn open_initialized(raw_dir: &Path) -> Result<(PathBuf, File, Identity)> {
    let dir = normalize_dir(raw_dir)?;
    let meta = fs::symlink_metadata(&dir)
        .with_context(|| format!("missing oracle directory {}", dir.display()))?;
    ensure!(meta.file_type().is_dir(), "oracle path is not a directory");

    let dir_file = File::open(&dir)?;
    dir_file.lock_shared()?;

    for (subdir, name) in [
        (announcements_dir(&dir), ANNOUNCEMENTS_DIR),
        (decisions_dir(&dir), DECISIONS_DIR),
    ] {
        let sub_meta = fs::symlink_metadata(&subdir)
            .with_context(|| format!("missing oracle {name} directory"))?;
        ensure!(
            sub_meta.file_type().is_dir(),
            "oracle {name} path is not a directory"
        );
    }

    let id_path = identity_path(&dir);
    let id_meta = fs::symlink_metadata(&id_path)
        .context("missing oracle identity; initialize directory first")?;
    ensure!(
        id_meta.file_type().is_file(),
        "oracle identity path is not a regular file"
    );
    check_private_file_permissions(&id_meta, "oracle identity")?;

    let bytes = fs::read(&id_path).context("failed to read oracle identity")?;
    let stored: IdentityFile =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("corrupted oracle identity state"))?;
    ensure!(
        stored.version == STATE_VERSION,
        "unsupported oracle identity version"
    );
    let signer = StatelessKey::from_seed(&stored.signing_seed)
        .map_err(|_| anyhow!("corrupted oracle signing seed"))?;
    ensure!(
        signer.public_key() == stored.public_key,
        "oracle identity public key mismatch"
    );

    Ok((
        dir,
        dir_file,
        Identity {
            public_key: stored.public_key,
            signer,
            hmac_key: stored.hmac_key,
        },
    ))
}

fn load_and_verify_event_record(
    path: &Path,
    expected_event_id: &Digest,
    identity: &Identity,
    verify_numeric_commitments: bool,
) -> Result<EventRecord> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.file_type().is_file(),
        "corrupted oracle announcement entry"
    );
    let bytes = fs::read(path).context("failed to read stored announcement")?;
    let record: EventRecord =
        serde_json::from_slice(&bytes).context("corrupted stored announcement")?;
    ensure!(
        record.version == STATE_VERSION,
        "unsupported stored announcement version"
    );
    ensure!(
        record.event_id == *expected_event_id,
        "stored announcement event id mismatch"
    );
    record
        .announcement
        .verify(identity.public_key, expected_event_id)
        .context("stored announcement signature failed verification")?;

    match &record.spec {
        EventSpec::Enum { labels } => {
            validate_stored_labels(labels)?;
            let expected: BTreeMap<String, Digest> = labels
                .iter()
                .map(|label| {
                    (
                        label.clone(),
                        oracle::commitment(&oracle::opening(
                            &identity.hmac_key,
                            expected_event_id,
                            label,
                        )),
                    )
                })
                .collect();
            ensure!(
                record.announcement.commitments == expected,
                "stored enumerated announcement commitments do not match oracle key"
            );
        }
        EventSpec::Numeric { bits } => {
            validate_bits(*bits)?;
            ensure!(
                record.announcement.commitments.len() == 2 * usize::from(*bits),
                "stored numeric announcement commitment count mismatch"
            );
            if verify_numeric_commitments {
                let recomputed = numeric::announce(
                    &identity.hmac_key,
                    &identity.signer,
                    expected_event_id,
                    *bits,
                )?;
                ensure!(
                    record.announcement.commitments == recomputed.commitments,
                    "stored numeric announcement commitments do not match oracle key"
                );
            }
        }
    }

    Ok(record)
}

pub fn announce(
    raw_dir: &Path,
    event_id: &Digest,
    request: AnnounceRequest,
) -> Result<Announcement> {
    let desired_spec = match request {
        AnnounceRequest::Enum(labels) => EventSpec::Enum {
            labels: validate_label_list(labels)?,
        },
        AnnounceRequest::Numeric(bits) => EventSpec::Numeric {
            bits: validate_bits(bits)?,
        },
    };

    let (dir, _dir_lock, identity) = open_initialized(raw_dir)?;
    let ann_dir = announcements_dir(&dir);
    let ann_dir_file = File::open(&ann_dir)?;
    ann_dir_file.lock()?;

    let path = announcement_path(&dir, event_id);
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            let record = load_and_verify_event_record(&path, event_id, &identity, true)?;
            ensure!(
                record.spec == desired_spec,
                "event already announced with a different menu"
            );
            ann_dir_file.sync_all()?;
            Ok(record.announcement)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            match fs::symlink_metadata(decision_path(&dir, event_id)) {
                Err(dec_err) if dec_err.kind() == ErrorKind::NotFound => {}
                Ok(_) => bail!("inconsistent state: decision already exists without announcement"),
                Err(dec_err) => return Err(dec_err.into()),
            }

            let announcement = match &desired_spec {
                EventSpec::Enum { labels } => oracle::announce(
                    &identity.hmac_key,
                    &identity.signer,
                    event_id,
                    labels.iter(),
                )?,
                EventSpec::Numeric { bits } => {
                    numeric::announce(&identity.hmac_key, &identity.signer, event_id, *bits)?
                }
            };
            announcement
                .verify(identity.public_key, event_id)
                .context("generated announcement failed self-verification")?;

            let record = EventRecord {
                version: STATE_VERSION,
                event_id: *event_id,
                spec: desired_spec,
                announcement,
            };
            let bytes = serde_json::to_vec(&record)?;
            write_private_atomic(
                &ann_dir,
                &ann_dir_file,
                &announcement_filename(event_id),
                &bytes,
            )?;
            Ok(record.announcement)
        }
        Err(err) => Err(err.into()),
    }
}

pub fn decide(raw_dir: &Path, event_id: &Digest, choice: DecideChoice) -> Result<Receipt> {
    let (dir, _dir_lock, identity) = open_initialized(raw_dir)?;

    let ann_dir_file = File::open(announcements_dir(&dir))?;
    ann_dir_file.lock_shared()?;
    let path = announcement_path(&dir, event_id);
    let record = match fs::symlink_metadata(&path) {
        Ok(_) => load_and_verify_event_record(&path, event_id, &identity, false)?,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            bail!("event {} has not been announced", hex::encode(event_id))
        }
        Err(err) => return Err(err.into()),
    };
    drop(ann_dir_file);

    let dec_dir = decisions_dir(&dir);
    match (record.spec, choice) {
        (EventSpec::Enum { .. }, DecideChoice::Label(label)) => {
            ensure!(!label.is_empty(), "outcome label must not be empty");
            let opening = oracle::decide(
                &dec_dir,
                &identity.hmac_key,
                event_id,
                &label,
                &record.announcement.commitments,
            )?;
            Ok(Receipt::Event { label, opening })
        }
        (EventSpec::Numeric { bits }, DecideChoice::Value(value)) => {
            let observation = numeric::decide(
                &dec_dir,
                &identity.hmac_key,
                event_id,
                bits,
                value,
                &record.announcement,
            )?;
            Ok(Receipt::Numeric {
                votes: vec![(0, observation)],
            })
        }
        (EventSpec::Enum { .. }, DecideChoice::Value(_)) => {
            bail!("event was announced as enumerated; use --label instead of --value")
        }
        (EventSpec::Numeric { .. }, DecideChoice::Label(_)) => {
            bail!("event was announced as numeric; use --value instead of --label")
        }
    }
}
