//! Local synthetic process state for a trusted filesystem. No hardware storage.
use anyhow::{Context, Result, ensure};
use hdk::{oracle::Digest, signing::StatelessKey, wire};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

/// One fresh directory per key batch. A partial initialization stays retired.
pub fn fresh(path: &Path) -> Result<()> {
    let mut create = DirBuilder::new();
    #[cfg(unix)]
    create.mode(0o700);
    create
        .create(path)
        .context("need a new private directory, existing sessions cannot sign again")?;
    let canonical = path.canonicalize()?;
    File::open(canonical.parent().context("directory has no parent")?)?.sync_all()?;
    Ok(())
}

/// File content is fully synced before it gets a public name. A competing
/// writer can win only once. No published file is ever replaced or truncated.
pub fn publish(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    let tmp = dir.join(format!(".writing-{:016x}", getrandom::u64()?));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(&tmp)?;
    let result = (|| -> Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        let final_path = dir.join(name);
        if let Err(err) = fs::hard_link(&tmp, &final_path) {
            if err.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(err.into());
            }
            ensure!(
                bytes(&final_path)? == data,
                "different {name} already stored"
            );
        }
        Ok(())
    })();
    fs::remove_file(&tmp)?;
    result?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub fn bounded(reader: impl Read) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    reader
        .take(wire::MAX_FRAME_SIZE as u64 + 1)
        .read_to_end(&mut data)?;
    ensure!(data.len() <= wire::MAX_FRAME_SIZE, "oversize input");
    Ok(data)
}

pub fn bytes(path: &Path) -> Result<Vec<u8>> {
    bounded(File::open(path).with_context(|| format!("cannot read {}", path.display()))?)
}

pub fn id(path: &Path) -> Result<Digest> {
    let raw = bytes(path)?;
    let mut id = [0; 32];
    hex::decode_to_slice(std::str::from_utf8(&raw)?.trim(), &mut id)?;
    Ok(id)
}

// Only the stateless joint or synthetic wallet identity may survive a restart.
pub fn create_key(dir: &Path) -> Result<StatelessKey> {
    let mut seed = [0; 48];
    getrandom::fill(&mut seed)?;
    publish(dir, "stateless.seed", &seed)?;
    StatelessKey::from_seed(&seed)
}

pub fn key(dir: &Path) -> Result<StatelessKey> {
    let raw = bytes(&dir.join("stateless.seed"))?;
    StatelessKey::from_seed(raw.as_slice().try_into()?)
}
