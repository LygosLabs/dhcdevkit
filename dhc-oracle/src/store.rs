use super::{Choice, Error, Menu};
use anyhow::{Result, ensure};
use hdk::{
    contract::events::Receipt,
    numeric,
    oracle::{self, Announcement, Digest},
    signing::StatelessKey,
};
use serde_json::{from_slice, to_vec};
use sqlx::{PgPool, postgres::PgConnectOptions, query, query_as, query_scalar, raw_sql};
use std::sync::Arc;
use tokio::task::spawn_blocking;

pub struct Oracle {
    pool: PgPool,
    pub signer: StatelessKey,
    opening_key: Digest,
}

impl Oracle {
    pub async fn connect(url: &str) -> Result<Self> {
        let options = url.parse::<PgConnectOptions>()?;
        ensure!(
            options.get_socket().is_some()
                || matches!(options.get_host(), "localhost" | "127.0.0.1" | "::1"),
            "use a local PostgreSQL socket or loopback address"
        );
        let pool = PgPool::connect_with(options.options([("synchronous_commit", "on")])).await?;
        ensure!(
            query_scalar::<_, String>("SHOW fsync")
                .fetch_one(&pool)
                .await?
                == "on",
            "PostgreSQL fsync is required"
        );
        let mut tx = pool.begin().await?;
        raw_sql(include_str!("schema.sql"))
            .execute(&mut *tx)
            .await?;
        let keys: Option<(Vec<u8>, Vec<u8>)> =
            query_as("SELECT seed, opening_key FROM dhc_identity")
                .fetch_optional(&mut *tx)
                .await?;
        let (seed, opening_key) = match keys {
            Some((seed, key)) => (
                seed.try_into().map_err(|_| anyhow::anyhow!("bad seed"))?,
                key.try_into()
                    .map_err(|_| anyhow::anyhow!("bad opening key"))?,
            ),
            None => {
                ensure!(
                    !query_scalar::<_, bool>("SELECT EXISTS(SELECT FROM dhc_events)")
                        .fetch_one(&mut *tx)
                        .await?,
                    "missing oracle identity"
                );
                let mut seed = [0; 48];
                getrandom::fill(&mut seed)?;
                let mut key = [0; 32];
                getrandom::fill(&mut key)?;
                query("INSERT INTO dhc_identity(seed,opening_key) VALUES($1,$2)")
                    .bind(&seed[..])
                    .bind(&key[..])
                    .execute(&mut *tx)
                    .await?;
                (seed, key)
            }
        };
        let signer = StatelessKey::from_seed(&seed)?;
        tx.commit().await?;
        Ok(Self {
            pool,
            signer,
            opening_key,
        })
    }

    pub async fn announcement(&self, id: Digest) -> Result<Announcement, Error> {
        let bytes: Vec<u8> = query_scalar("SELECT announcement FROM dhc_events WHERE event_id=$1")
            .bind(&id[..])
            .fetch_optional(&self.pool)
            .await?
            .ok_or(Error::Absent)?;
        Ok(from_slice(&bytes)?)
    }

    pub async fn receipt(&self, id: Digest) -> Result<Receipt, Error> {
        let bytes: Vec<u8> = query_scalar("SELECT receipt FROM dhc_decisions WHERE event_id=$1")
            .bind(&id[..])
            .fetch_optional(&self.pool)
            .await?
            .ok_or(Error::Absent)?;
        Ok(from_slice(&bytes)?)
    }

    pub async fn announce(self: Arc<Self>, id: Digest, menu: Menu) -> Result<Announcement, Error> {
        let mut tx = self.pool.begin().await?;
        // Serialize creation even when no event row exists yet. A collision
        // only makes two unrelated announcements wait for each other.
        let lock = i64::from_be_bytes(id[..8].try_into()?);
        query("SELECT pg_advisory_xact_lock($1)")
            .bind(lock)
            .execute(&mut *tx)
            .await?;
        let existing: Option<(Vec<u8>, Vec<u8>)> =
            query_as("SELECT menu, announcement FROM dhc_events WHERE event_id=$1")
                .bind(&id[..])
                .fetch_optional(&mut *tx)
                .await?;
        if let Some((saved, bytes)) = existing {
            if from_slice::<Menu>(&saved)? != menu {
                return Err(Error::Conflict);
            }
            return Ok(from_slice(&bytes)?);
        }
        let spec = to_vec(&menu)?;
        let signed = spawn_blocking(move || match menu {
            Menu::Enum { labels } => {
                oracle::announce(&self.opening_key, &self.signer, &id, labels.iter())
            }
            Menu::Numeric { bits } => numeric::announce(&self.opening_key, &self.signer, &id, bits),
        })
        .await??;
        query("INSERT INTO dhc_events(event_id,menu,announcement) VALUES($1,$2,$3)")
            .bind(&id[..])
            .bind(spec)
            .bind(to_vec(&signed)?)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(signed)
    }

    pub async fn decide(self: Arc<Self>, id: Digest, choice: Choice) -> Result<Receipt, Error> {
        let mut tx = self.pool.begin().await?;
        let (menu, bytes): (Vec<u8>, Vec<u8>) =
            query_as("SELECT menu, announcement FROM dhc_events WHERE event_id=$1 FOR UPDATE")
                .bind(&id[..])
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(Error::Absent)?;
        let menu: Menu = from_slice(&menu)?;
        let signed: Announcement = from_slice(&bytes)?;
        let previous: Option<Vec<u8>> =
            query_scalar("SELECT receipt FROM dhc_decisions WHERE event_id=$1")
                .bind(&id[..])
                .fetch_optional(&mut *tx)
                .await?;
        if let Some(bytes) = previous {
            let recorded: Receipt = from_slice(&bytes)?;
            let matches = match (&recorded, &choice) {
                (Receipt::Event { label, .. }, Choice::Label { label: requested }) => {
                    label == requested
                }
                (Receipt::Numeric { votes }, Choice::Number { value }) => {
                    matches!(votes.as_slice(), [(0, observation)] if observation.value == *value)
                }
                _ => false,
            };
            return if matches {
                Ok(recorded)
            } else {
                Err(Error::Conflict)
            };
        }
        let receipt = spawn_blocking(move || {
            signed.verify(self.signer.public_key(), &id)?;
            // HDK requires a private directory for its local decision record.
            // Only PostgreSQL governs release across requests and processes.
            let mut scratch = tempfile::Builder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                scratch.permissions(std::fs::Permissions::from_mode(0o700));
            }
            let scratch = scratch.tempdir()?;
            let key = &self.opening_key;
            Ok::<_, Error>(match (menu, choice) {
                (Menu::Enum { labels }, Choice::Label { label }) if labels.contains(&label) => {
                    Receipt::Event {
                        opening: oracle::decide(
                            scratch.path(),
                            key,
                            &id,
                            &label,
                            &signed.commitments,
                        )?,
                        label,
                    }
                }
                (Menu::Numeric { bits }, Choice::Number { value }) if value < 1u64 << bits => {
                    Receipt::Numeric {
                        votes: vec![(
                            0,
                            numeric::decide(scratch.path(), key, &id, bits, value, &signed)?,
                        )],
                    }
                }
                _ => return Err(Error::Invalid),
            })
        })
        .await??;
        query("INSERT INTO dhc_decisions(event_id,receipt) VALUES($1,$2)")
            .bind(&id[..])
            .bind(to_vec(&receipt)?)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(receipt)
    }
}
