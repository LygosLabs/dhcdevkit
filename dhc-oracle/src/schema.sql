-- Serialize first startup, including concurrent DDL.
SELECT pg_advisory_xact_lock(1808876614);
CREATE TABLE IF NOT EXISTS dhc_identity (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    seed bytea NOT NULL CHECK (octet_length(seed) = 48),
    opening_key bytea NOT NULL CHECK (octet_length(opening_key) = 32)
);

CREATE TABLE IF NOT EXISTS dhc_events (
    event_id bytea PRIMARY KEY CHECK (octet_length(event_id) = 32),
    menu bytea NOT NULL,
    announcement bytea NOT NULL
);

CREATE TABLE IF NOT EXISTS dhc_decisions (
    event_id bytea PRIMARY KEY REFERENCES dhc_events,
    receipt bytea NOT NULL
);

CREATE TABLE IF NOT EXISTS dhc_exclusive_groups (
    group_id bytea PRIMARY KEY CHECK (octet_length(group_id) = 32),
    event_a bytea NOT NULL REFERENCES dhc_events(event_id),
    event_b bytea NOT NULL REFERENCES dhc_events(event_id),
    decided_event_id bytea REFERENCES dhc_decisions(event_id),
    CHECK (event_a < event_b),
    CHECK (decided_event_id IS NULL OR decided_event_id = event_a OR decided_event_id = event_b)
);

CREATE INDEX IF NOT EXISTS dhc_exclusive_groups_event_a_idx ON dhc_exclusive_groups (event_a);
CREATE INDEX IF NOT EXISTS dhc_exclusive_groups_event_b_idx ON dhc_exclusive_groups (event_b);

CREATE TABLE IF NOT EXISTS dhc_stages (
    stage_id bytea PRIMARY KEY CHECK (octet_length(stage_id) = 32),
    main_event_id bytea NOT NULL UNIQUE REFERENCES dhc_events(event_id),
    winner_event_id bytea NOT NULL UNIQUE REFERENCES dhc_events(event_id),
    decision text CHECK (decision IS NULL OR decision IN ('repay', 'sell')),
    winner_label text,
    CHECK (main_event_id <> winner_event_id),
    CHECK (
        CASE WHEN decision = 'sell' THEN coalesce(winner_label, '') <> ''
             ELSE winner_label IS NULL
        END
    )
);

CREATE TABLE IF NOT EXISTS dhc_stage_events (
    event_id bytea PRIMARY KEY REFERENCES dhc_events(event_id),
    stage_id bytea NOT NULL REFERENCES dhc_stages(stage_id),
    role text NOT NULL CHECK (role IN ('main', 'winner')),
    UNIQUE (stage_id, role)
);
