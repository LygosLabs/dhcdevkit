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
