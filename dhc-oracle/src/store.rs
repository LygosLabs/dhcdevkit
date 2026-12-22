use super::{
    Choice, Error, ExclusiveGroup, ExclusiveReceipt, HexDigest, Menu, StageAnnouncement,
    StageChoice, StageReceipt,
};
use anyhow::{Result, anyhow, ensure};
use hdk::{
    contract::events::Receipt,
    numeric,
    oracle::{self, Announcement, Digest},
    signing::{Key, StatelessKey},
};
use serde_json::{from_slice, to_vec};
use sqlx::{
    PgPool, Postgres, Transaction, postgres::PgConnectOptions, query, query_as, query_scalar,
    raw_sql,
};
use std::{path::Path, sync::Arc};
use tokio::task::spawn_blocking;

// Lock hierarchy (strictly increasing to prevent deadlocks):
//   1. Advisory lock (EVENT_LOCK_NS, key) in ascending key order
//   2. dhc_events rows in ascending event_id order
//   3a. dhc_exclusive_groups rows in ascending group_id order
//   3b. Advisory lock (EXCLUSIVE_LOCK_NS, key)
//   4a. dhc_stages rows in ascending stage_id order
//   4b. Advisory lock (STAGE_LOCK_NS, key)
const EVENT_LOCK_NS: i32 = 1;
const EXCLUSIVE_LOCK_NS: i32 = 2;
const STAGE_LOCK_NS: i32 = 3;

const REPAY_LABEL: &str = "repay";
const SELL_LABEL: &str = "sell";

pub struct Oracle {
    pool: PgPool,
    pub signer: StatelessKey,
    opening_key: Digest,
}

fn lock_key(id: &Digest) -> i32 {
    i32::from_be_bytes(id[..4].try_into().expect("4 bytes"))
}

fn to_digest(bytes: Vec<u8>) -> Result<Digest, Error> {
    bytes
        .try_into()
        .map_err(|_| Error::Internal(anyhow!("bad digest length in database")))
}

fn canonical_pair(a: Digest, b: Digest) -> [Digest; 2] {
    if a < b { [a, b] } else { [b, a] }
}

fn choice_matches(recorded: &Receipt, choice: &Choice) -> bool {
    match (recorded, choice) {
        (Receipt::Event { label, .. }, Choice::Label { label: requested }) => label == requested,
        (Receipt::Numeric { votes }, Choice::Number { value }) => {
            matches!(votes.as_slice(), [(0, observation)] if observation.value == *value)
        }
        _ => false,
    }
}

fn make_scratch() -> Result<tempfile::TempDir, Error> {
    let mut scratch = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        scratch.permissions(std::fs::Permissions::from_mode(0o700));
    }
    Ok(scratch.tempdir()?)
}

fn derive_receipt(
    scratch: &Path,
    key: &Digest,
    public: Key,
    id: Digest,
    menu: Menu,
    signed: Announcement,
    choice: Choice,
) -> Result<Receipt, Error> {
    signed.verify(public, &id)?;
    Ok(match (menu, choice) {
        (Menu::Enum { labels }, Choice::Label { label }) if labels.contains(&label) => {
            Receipt::Event {
                opening: oracle::decide(scratch, key, &id, &label, &signed.commitments)?,
                label,
            }
        }
        (Menu::Numeric { bits }, Choice::Number { value }) if value < 1u64 << bits => {
            Receipt::Numeric {
                votes: vec![(0, numeric::decide(scratch, key, &id, bits, value, &signed)?)],
            }
        }
        _ => return Err(Error::Invalid),
    })
}

async fn lock_event_creation(
    tx: &mut Transaction<'_, Postgres>,
    ids: &[Digest],
) -> Result<(), Error> {
    let mut keys: Vec<i32> = ids.iter().map(lock_key).collect();
    keys.sort_unstable();
    keys.dedup();
    for key in keys {
        query("SELECT pg_advisory_xact_lock($1, $2)")
            .bind(EVENT_LOCK_NS)
            .bind(key)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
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
                seed.try_into().map_err(|_| anyhow!("bad seed"))?,
                key.try_into().map_err(|_| anyhow!("bad opening key"))?,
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
        lock_event_creation(&mut tx, &[id]).await?;
        let existing: Option<(Vec<u8>, Vec<u8>)> =
            query_as("SELECT menu, announcement FROM dhc_events WHERE event_id=$1 FOR UPDATE")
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
        self.lock_and_decide_event(id, choice, None).await
    }

    pub async fn exclusive_group(&self, group_id: Digest) -> Result<ExclusiveGroup, Error> {
        let (a, b): (Vec<u8>, Vec<u8>) =
            query_as("SELECT event_a, event_b FROM dhc_exclusive_groups WHERE group_id=$1")
                .bind(&group_id[..])
                .fetch_optional(&self.pool)
                .await?
                .ok_or(Error::Absent)?;
        Ok(ExclusiveGroup {
            events: [HexDigest(to_digest(a)?), HexDigest(to_digest(b)?)],
        })
    }

    pub async fn exclusive_receipt(&self, group_id: Digest) -> Result<ExclusiveReceipt, Error> {
        let (event, bytes): (Vec<u8>, Vec<u8>) = query_as(
            "SELECT g.decided_event_id, d.receipt \
             FROM dhc_exclusive_groups g \
             JOIN dhc_decisions d ON d.event_id = g.decided_event_id \
             WHERE g.group_id=$1",
        )
        .bind(&group_id[..])
        .fetch_optional(&self.pool)
        .await?
        .ok_or(Error::Absent)?;
        Ok(ExclusiveReceipt {
            event: HexDigest(to_digest(event)?),
            receipt: from_slice(&bytes)?,
        })
    }

    pub async fn create_exclusive(
        self: Arc<Self>,
        group_id: Digest,
        raw_events: [Digest; 2],
    ) -> Result<ExclusiveGroup, Error> {
        if raw_events[0] == raw_events[1] {
            return Err(Error::Invalid);
        }
        let [e1, e2] = canonical_pair(raw_events[0], raw_events[1]);
        let mut tx = self.pool.begin().await?;

        // Level 2: lock both candidate event rows in canonical order.
        let locked_events: Vec<Vec<u8>> = query_scalar(
            "SELECT event_id FROM dhc_events WHERE event_id IN ($1, $2) ORDER BY event_id FOR UPDATE",
        )
        .bind(&e1[..])
        .bind(&e2[..])
        .fetch_all(&mut *tx)
        .await?;

        // Level 3a: lock all existing exclusive groups touching either event.
        let existing_groups: Vec<(Vec<u8>, Option<Vec<u8>>)> = query_as(
            "SELECT group_id, decided_event_id \
             FROM dhc_exclusive_groups \
             WHERE event_a IN ($1, $2) OR event_b IN ($1, $2) \
             ORDER BY group_id FOR UPDATE",
        )
        .bind(&e1[..])
        .bind(&e2[..])
        .fetch_all(&mut *tx)
        .await?;

        // Level 3b: serialize creation on group_id even when no row exists yet.
        query("SELECT pg_advisory_xact_lock($1, $2)")
            .bind(EXCLUSIVE_LOCK_NS)
            .bind(lock_key(&group_id))
            .execute(&mut *tx)
            .await?;

        let existing: Option<(Vec<u8>, Vec<u8>)> =
            query_as("SELECT event_a, event_b FROM dhc_exclusive_groups WHERE group_id=$1")
                .bind(&group_id[..])
                .fetch_optional(&mut *tx)
                .await?;
        if let Some((saved_a, saved_b)) = existing {
            if saved_a.as_slice() == e1 && saved_b.as_slice() == e2 {
                return Ok(ExclusiveGroup {
                    events: [HexDigest(e1), HexDigest(e2)],
                });
            }
            return Err(Error::Conflict);
        }

        if locked_events.len() != 2 {
            return Err(Error::Absent);
        }

        // Reject grouping if either event is already decided or already closed
        // by another decided exclusive group.
        let already_decided: bool =
            query_scalar("SELECT EXISTS(SELECT 1 FROM dhc_decisions WHERE event_id IN ($1, $2))")
                .bind(&e1[..])
                .bind(&e2[..])
                .fetch_one(&mut *tx)
                .await?;
        if already_decided || existing_groups.iter().any(|(_, decided)| decided.is_some()) {
            return Err(Error::Conflict);
        }

        // Level 4a: reject grouping events that belong to a liquidation stage.
        let in_stage: Option<Vec<u8>> = query_scalar(
            "SELECT stage_id FROM dhc_stages \
             WHERE main_event_id IN ($1, $2) OR winner_event_id IN ($1, $2) \
             ORDER BY stage_id FOR UPDATE",
        )
        .bind(&e1[..])
        .bind(&e2[..])
        .fetch_optional(&mut *tx)
        .await?;
        if in_stage.is_some() {
            return Err(Error::Conflict);
        }

        query("INSERT INTO dhc_exclusive_groups(group_id,event_a,event_b) VALUES($1,$2,$3)")
            .bind(&group_id[..])
            .bind(&e1[..])
            .bind(&e2[..])
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(ExclusiveGroup {
            events: [HexDigest(e1), HexDigest(e2)],
        })
    }

    pub async fn decide_exclusive(
        self: Arc<Self>,
        group_id: Digest,
        event_id: Digest,
        choice: Choice,
    ) -> Result<ExclusiveReceipt, Error> {
        let receipt = self
            .lock_and_decide_event(event_id, choice, Some(group_id))
            .await?;
        Ok(ExclusiveReceipt {
            event: HexDigest(event_id),
            receipt,
        })
    }

    async fn lock_and_decide_event(
        self: Arc<Self>,
        id: Digest,
        choice: Choice,
        expected_group: Option<Digest>,
    ) -> Result<Receipt, Error> {
        let mut tx = self.pool.begin().await?;

        if let Some(group_id) = expected_group {
            // Event membership on a group is immutable once inserted.
            let (a, b): (Vec<u8>, Vec<u8>) =
                query_as("SELECT event_a, event_b FROM dhc_exclusive_groups WHERE group_id=$1")
                    .bind(&group_id[..])
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or(Error::Absent)?;
            if a.as_slice() != id && b.as_slice() != id {
                return Err(Error::Invalid);
            }
        }

        // Level 2: lock the event row.
        let (menu, bytes): (Vec<u8>, Vec<u8>) =
            query_as("SELECT menu, announcement FROM dhc_events WHERE event_id=$1 FOR UPDATE")
                .bind(&id[..])
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(Error::Absent)?;
        let menu: Menu = from_slice(&menu)?;
        let signed: Announcement = from_slice(&bytes)?;

        // Level 3a: lock every exclusive group containing this event in canonical order.
        let groups: Vec<(Vec<u8>, Option<Vec<u8>>)> = query_as(
            "SELECT group_id, decided_event_id \
             FROM dhc_exclusive_groups \
             WHERE event_a=$1 OR event_b=$1 \
             ORDER BY group_id FOR UPDATE",
        )
        .bind(&id[..])
        .fetch_all(&mut *tx)
        .await?;
        for (_, decided) in &groups {
            if let Some(winner) = decided
                && winner.as_slice() != id
            {
                return Err(Error::Conflict);
            }
        }

        // Level 4a: events belonging to a liquidation stage cannot be decided via
        // single-event or exclusive routes.
        let in_stage: Option<Vec<u8>> = query_scalar(
            "SELECT stage_id FROM dhc_stages \
             WHERE main_event_id=$1 OR winner_event_id=$1 \
             ORDER BY stage_id FOR UPDATE",
        )
        .bind(&id[..])
        .fetch_optional(&mut *tx)
        .await?;
        if in_stage.is_some() {
            return Err(Error::Conflict);
        }

        let previous: Option<Vec<u8>> =
            query_scalar("SELECT receipt FROM dhc_decisions WHERE event_id=$1")
                .bind(&id[..])
                .fetch_optional(&mut *tx)
                .await?;
        if let Some(bytes) = previous {
            let recorded: Receipt = from_slice(&bytes)?;
            return if choice_matches(&recorded, &choice) {
                Ok(recorded)
            } else {
                Err(Error::Conflict)
            };
        }

        let receipt = spawn_blocking(move || {
            // HDK requires a private directory for its local decision record.
            // Only PostgreSQL governs release across requests and processes.
            let scratch = make_scratch()?;
            derive_receipt(
                scratch.path(),
                &self.opening_key,
                self.signer.public_key(),
                id,
                menu,
                signed,
                choice,
            )
        })
        .await??;

        query("INSERT INTO dhc_decisions(event_id,receipt) VALUES($1,$2)")
            .bind(&id[..])
            .bind(to_vec(&receipt)?)
            .execute(&mut *tx)
            .await?;

        for (gid, _) in &groups {
            let updated = query(
                "UPDATE dhc_exclusive_groups SET decided_event_id=$1 \
                 WHERE group_id=$2 AND decided_event_id IS NULL",
            )
            .bind(&id[..])
            .bind(gid)
            .execute(&mut *tx)
            .await?;
            if updated.rows_affected() != 1 {
                return Err(Error::Internal(anyhow!(
                    "failed to pin exclusive group decision"
                )));
            }
        }

        tx.commit().await?;
        Ok(receipt)
    }

    pub async fn stage_announcement(&self, stage_id: Digest) -> Result<StageAnnouncement, Error> {
        let (main_bytes, winner_bytes): (Vec<u8>, Vec<u8>) = query_as(
            "SELECT m.announcement, w.announcement \
             FROM dhc_stages s \
             JOIN dhc_events m ON m.event_id = s.main_event_id \
             JOIN dhc_events w ON w.event_id = s.winner_event_id \
             WHERE s.stage_id=$1",
        )
        .bind(&stage_id[..])
        .fetch_optional(&self.pool)
        .await?
        .ok_or(Error::Absent)?;
        Ok(StageAnnouncement {
            main: from_slice(&main_bytes)?,
            winner: from_slice(&winner_bytes)?,
        })
    }

    pub async fn stage_receipt(&self, stage_id: Digest) -> Result<StageReceipt, Error> {
        let (decision, main_bytes, winner_bytes): (
            Option<String>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
        ) = query_as(
            "SELECT s.decision, dm.receipt, dw.receipt \
                 FROM dhc_stages s \
                 LEFT JOIN dhc_decisions dm ON dm.event_id = s.main_event_id \
                 LEFT JOIN dhc_decisions dw ON dw.event_id = s.winner_event_id \
                 WHERE s.stage_id=$1",
        )
        .bind(&stage_id[..])
        .fetch_optional(&self.pool)
        .await?
        .ok_or(Error::Absent)?;
        match decision.as_deref() {
            None => Err(Error::Absent),
            Some(REPAY_LABEL) => {
                if winner_bytes.is_some() {
                    return Err(Error::Internal(anyhow!(
                        "unexpected winner receipt on repaid stage"
                    )));
                }
                let main = from_slice(&main_bytes.ok_or_else(|| {
                    Error::Internal(anyhow!("missing main receipt on repaid stage"))
                })?)?;
                Ok(StageReceipt { main, winner: None })
            }
            Some(SELL_LABEL) => {
                let main = from_slice(&main_bytes.ok_or_else(|| {
                    Error::Internal(anyhow!("missing main receipt on sold stage"))
                })?)?;
                let winner = from_slice(&winner_bytes.ok_or_else(|| {
                    Error::Internal(anyhow!("missing winner receipt on sold stage"))
                })?)?;
                Ok(StageReceipt {
                    main,
                    winner: Some(winner),
                })
            }
            Some(_) => Err(Error::Internal(anyhow!("unknown stage decision"))),
        }
    }

    pub async fn announce_stage(
        self: Arc<Self>,
        stage_id: Digest,
        main_id: Digest,
        winner_id: Digest,
        buyers: Vec<String>,
    ) -> Result<StageAnnouncement, Error> {
        if main_id == winner_id {
            return Err(Error::Invalid);
        }
        let main_menu = Menu::Enum {
            labels: vec![REPAY_LABEL.into(), SELL_LABEL.into()],
        };
        let winner_menu = Menu::Enum { labels: buyers };
        let [e1, e2] = canonical_pair(main_id, winner_id);

        let mut tx = self.pool.begin().await?;

        // Level 1: serialize event creation for both events.
        lock_event_creation(&mut tx, &[e1, e2]).await?;

        // Level 2: lock any existing event rows in canonical order.
        let existing_events: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = query_as(
            "SELECT event_id, menu, announcement \
             FROM dhc_events \
             WHERE event_id IN ($1, $2) \
             ORDER BY event_id FOR UPDATE",
        )
        .bind(&e1[..])
        .bind(&e2[..])
        .fetch_all(&mut *tx)
        .await?;

        let mut existing_main: Option<(Menu, Announcement)> = None;
        let mut existing_winner: Option<(Menu, Announcement)> = None;
        for (eid, menu_bytes, ann_bytes) in existing_events {
            let parsed = (
                from_slice::<Menu>(&menu_bytes)?,
                from_slice::<Announcement>(&ann_bytes)?,
            );
            if eid.as_slice() == main_id {
                existing_main = Some(parsed);
            } else if eid.as_slice() == winner_id {
                existing_winner = Some(parsed);
            }
        }

        // Level 3a: lock any exclusive groups touching either event.
        let exclusive_touch: Option<Vec<u8>> = query_scalar(
            "SELECT group_id FROM dhc_exclusive_groups \
             WHERE event_a IN ($1, $2) OR event_b IN ($1, $2) \
             ORDER BY group_id FOR UPDATE",
        )
        .bind(&e1[..])
        .bind(&e2[..])
        .fetch_optional(&mut *tx)
        .await?;

        // Level 4a: lock any stages touching stage_id or either event.
        let touching_stages: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = query_as(
            "SELECT stage_id, main_event_id, winner_event_id \
             FROM dhc_stages \
             WHERE stage_id=$1 OR main_event_id IN ($2, $3) OR winner_event_id IN ($2, $3) \
             ORDER BY stage_id FOR UPDATE",
        )
        .bind(&stage_id[..])
        .bind(&e1[..])
        .bind(&e2[..])
        .fetch_all(&mut *tx)
        .await?;

        // Level 4b: serialize creation on stage_id even when no row exists yet.
        query("SELECT pg_advisory_xact_lock($1, $2)")
            .bind(STAGE_LOCK_NS)
            .bind(lock_key(&stage_id))
            .execute(&mut *tx)
            .await?;

        let existing_stage: Option<(Vec<u8>, Vec<u8>)> =
            query_as("SELECT main_event_id, winner_event_id FROM dhc_stages WHERE stage_id=$1")
                .bind(&stage_id[..])
                .fetch_optional(&mut *tx)
                .await?;
        if let Some((saved_main, saved_winner)) = existing_stage {
            if saved_main.as_slice() != main_id || saved_winner.as_slice() != winner_id {
                return Err(Error::Conflict);
            }
            let (saved_main_menu, main_ann) = existing_main
                .ok_or_else(|| Error::Internal(anyhow!("missing main event for stage")))?;
            let (saved_winner_menu, winner_ann) = existing_winner
                .ok_or_else(|| Error::Internal(anyhow!("missing winner event for stage")))?;
            if saved_main_menu != main_menu || saved_winner_menu != winner_menu {
                return Err(Error::Conflict);
            }
            return Ok(StageAnnouncement {
                main: main_ann,
                winner: winner_ann,
            });
        }

        // Neither event may already belong to another stage, an exclusive group,
        // or have an existing decision.
        if !touching_stages.is_empty() || exclusive_touch.is_some() {
            return Err(Error::Conflict);
        }
        let already_decided: bool =
            query_scalar("SELECT EXISTS(SELECT 1 FROM dhc_decisions WHERE event_id IN ($1, $2))")
                .bind(&e1[..])
                .bind(&e2[..])
                .fetch_one(&mut *tx)
                .await?;
        if already_decided {
            return Err(Error::Conflict);
        }

        if let Some((saved_menu, _)) = &existing_main
            && *saved_menu != main_menu
        {
            return Err(Error::Conflict);
        }
        if let Some((saved_menu, _)) = &existing_winner
            && *saved_menu != winner_menu
        {
            return Err(Error::Conflict);
        }

        let need_main = existing_main.is_none();
        let need_winner = existing_winner.is_none();
        let main_spec = to_vec(&main_menu)?;
        let winner_spec = to_vec(&winner_menu)?;

        let (main_ann, winner_ann) = if need_main || need_winner {
            let main_existing = existing_main.map(|(_, a)| a);
            let winner_existing = existing_winner.map(|(_, a)| a);
            spawn_blocking(move || {
                let main_ann = match main_existing {
                    Some(a) => a,
                    None => {
                        let Menu::Enum { labels } = main_menu else {
                            unreachable!()
                        };
                        oracle::announce(&self.opening_key, &self.signer, &main_id, labels.iter())?
                    }
                };
                let winner_ann = match winner_existing {
                    Some(a) => a,
                    None => {
                        let Menu::Enum { labels } = winner_menu else {
                            unreachable!()
                        };
                        oracle::announce(
                            &self.opening_key,
                            &self.signer,
                            &winner_id,
                            labels.iter(),
                        )?
                    }
                };
                Ok::<_, Error>((main_ann, winner_ann))
            })
            .await??
        } else {
            (existing_main.unwrap().1, existing_winner.unwrap().1)
        };

        if need_main {
            query("INSERT INTO dhc_events(event_id,menu,announcement) VALUES($1,$2,$3)")
                .bind(&main_id[..])
                .bind(main_spec)
                .bind(to_vec(&main_ann)?)
                .execute(&mut *tx)
                .await?;
        }
        if need_winner {
            query("INSERT INTO dhc_events(event_id,menu,announcement) VALUES($1,$2,$3)")
                .bind(&winner_id[..])
                .bind(winner_spec)
                .bind(to_vec(&winner_ann)?)
                .execute(&mut *tx)
                .await?;
        }

        query("INSERT INTO dhc_stages(stage_id,main_event_id,winner_event_id) VALUES($1,$2,$3)")
            .bind(&stage_id[..])
            .bind(&main_id[..])
            .bind(&winner_id[..])
            .execute(&mut *tx)
            .await?;
        query(
            "INSERT INTO dhc_stage_events(event_id,stage_id,role) \
             VALUES($1,$2,'main'),($3,$2,'winner')",
        )
        .bind(&main_id[..])
        .bind(&stage_id[..])
        .bind(&winner_id[..])
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(StageAnnouncement {
            main: main_ann,
            winner: winner_ann,
        })
    }

    pub async fn decide_stage(
        self: Arc<Self>,
        stage_id: Digest,
        choice: StageChoice,
    ) -> Result<StageReceipt, Error> {
        let mut tx = self.pool.begin().await?;

        // Event bindings on a stage are immutable once inserted.
        let (main_bytes, winner_bytes): (Vec<u8>, Vec<u8>) =
            query_as("SELECT main_event_id, winner_event_id FROM dhc_stages WHERE stage_id=$1")
                .bind(&stage_id[..])
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(Error::Absent)?;
        let main_id = to_digest(main_bytes)?;
        let winner_id = to_digest(winner_bytes)?;
        let [e1, e2] = canonical_pair(main_id, winner_id);

        // Level 2: lock both event rows in canonical order.
        let rows: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = query_as(
            "SELECT event_id, menu, announcement \
             FROM dhc_events \
             WHERE event_id IN ($1, $2) \
             ORDER BY event_id FOR UPDATE",
        )
        .bind(&e1[..])
        .bind(&e2[..])
        .fetch_all(&mut *tx)
        .await?;

        let mut main_event: Option<(Menu, Announcement)> = None;
        let mut winner_event: Option<(Menu, Announcement)> = None;
        for (eid, menu_bytes, ann_bytes) in rows {
            let parsed = (
                from_slice::<Menu>(&menu_bytes)?,
                from_slice::<Announcement>(&ann_bytes)?,
            );
            if eid.as_slice() == main_id {
                main_event = Some(parsed);
            } else if eid.as_slice() == winner_id {
                winner_event = Some(parsed);
            }
        }
        let (main_menu, main_ann) =
            main_event.ok_or_else(|| Error::Internal(anyhow!("missing main event")))?;
        let (winner_menu, winner_ann) =
            winner_event.ok_or_else(|| Error::Internal(anyhow!("missing winner event")))?;

        // Level 4a: lock the stage row.
        let (saved_decision, saved_winner): (Option<String>, Option<String>) =
            query_as("SELECT decision, winner_label FROM dhc_stages WHERE stage_id=$1 FOR UPDATE")
                .bind(&stage_id[..])
                .fetch_one(&mut *tx)
                .await?;

        if let Some(decision) = saved_decision {
            return match (decision.as_str(), saved_winner, &choice) {
                (REPAY_LABEL, None, StageChoice::Repay) => {
                    let main_bytes: Vec<u8> =
                        query_scalar("SELECT receipt FROM dhc_decisions WHERE event_id=$1")
                            .bind(&main_id[..])
                            .fetch_one(&mut *tx)
                            .await?;
                    Ok(StageReceipt {
                        main: from_slice(&main_bytes)?,
                        winner: None,
                    })
                }
                (SELL_LABEL, Some(saved_buyer), StageChoice::Sell { buyer })
                    if saved_buyer == *buyer =>
                {
                    let main_bytes: Vec<u8> =
                        query_scalar("SELECT receipt FROM dhc_decisions WHERE event_id=$1")
                            .bind(&main_id[..])
                            .fetch_one(&mut *tx)
                            .await?;
                    let winner_bytes: Vec<u8> =
                        query_scalar("SELECT receipt FROM dhc_decisions WHERE event_id=$1")
                            .bind(&winner_id[..])
                            .fetch_one(&mut *tx)
                            .await?;
                    Ok(StageReceipt {
                        main: from_slice(&main_bytes)?,
                        winner: Some(from_slice(&winner_bytes)?),
                    })
                }
                _ => Err(Error::Conflict),
            };
        }

        // Defense in depth: neither member event may already have a decision.
        let stray_decision: bool =
            query_scalar("SELECT EXISTS(SELECT 1 FROM dhc_decisions WHERE event_id IN ($1, $2))")
                .bind(&e1[..])
                .bind(&e2[..])
                .fetch_one(&mut *tx)
                .await?;
        if stray_decision {
            return Err(Error::Internal(anyhow!(
                "undecided stage has pre-existing event decision"
            )));
        }

        match choice {
            StageChoice::Repay => {
                let main_receipt = spawn_blocking(move || {
                    let scratch = make_scratch()?;
                    derive_receipt(
                        scratch.path(),
                        &self.opening_key,
                        self.signer.public_key(),
                        main_id,
                        main_menu,
                        main_ann,
                        Choice::Label {
                            label: REPAY_LABEL.into(),
                        },
                    )
                })
                .await??;

                query("INSERT INTO dhc_decisions(event_id,receipt) VALUES($1,$2)")
                    .bind(&main_id[..])
                    .bind(to_vec(&main_receipt)?)
                    .execute(&mut *tx)
                    .await?;
                let updated = query(
                    "UPDATE dhc_stages SET decision=$1, winner_label=NULL \
                     WHERE stage_id=$2 AND decision IS NULL",
                )
                .bind(REPAY_LABEL)
                .bind(&stage_id[..])
                .execute(&mut *tx)
                .await?;
                if updated.rows_affected() != 1 {
                    return Err(Error::Internal(anyhow!("failed to pin repay stage")));
                }
                tx.commit().await?;
                Ok(StageReceipt {
                    main: main_receipt,
                    winner: None,
                })
            }
            StageChoice::Sell { buyer } => {
                let buyer_for_worker = buyer.clone();
                let (main_receipt, winner_receipt) = spawn_blocking(move || {
                    let scratch = make_scratch()?;
                    let public = self.signer.public_key();
                    // Validate and derive the winner opening first so an unknown
                    // buyer label fails with 400 before anything is written.
                    let winner_receipt = derive_receipt(
                        scratch.path(),
                        &self.opening_key,
                        public,
                        winner_id,
                        winner_menu,
                        winner_ann,
                        Choice::Label {
                            label: buyer_for_worker,
                        },
                    )?;
                    let main_receipt = derive_receipt(
                        scratch.path(),
                        &self.opening_key,
                        public,
                        main_id,
                        main_menu,
                        main_ann,
                        Choice::Label {
                            label: SELL_LABEL.into(),
                        },
                    )?;
                    Ok::<_, Error>((main_receipt, winner_receipt))
                })
                .await??;

                query("INSERT INTO dhc_decisions(event_id,receipt) VALUES($1,$2)")
                    .bind(&main_id[..])
                    .bind(to_vec(&main_receipt)?)
                    .execute(&mut *tx)
                    .await?;
                query("INSERT INTO dhc_decisions(event_id,receipt) VALUES($1,$2)")
                    .bind(&winner_id[..])
                    .bind(to_vec(&winner_receipt)?)
                    .execute(&mut *tx)
                    .await?;
                let updated = query(
                    "UPDATE dhc_stages SET decision=$1, winner_label=$2 \
                     WHERE stage_id=$3 AND decision IS NULL",
                )
                .bind(SELL_LABEL)
                .bind(&buyer)
                .bind(&stage_id[..])
                .execute(&mut *tx)
                .await?;
                if updated.rows_affected() != 1 {
                    return Err(Error::Internal(anyhow!("failed to pin sell stage")));
                }
                tx.commit().await?;
                Ok(StageReceipt {
                    main: main_receipt,
                    winner: Some(winner_receipt),
                })
            }
        }
    }
}
