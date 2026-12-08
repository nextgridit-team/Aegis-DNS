-- +goose Up
-- Feeds, their sync history and their normalized entries. Durations are integer seconds,
-- timestamps are RFC 3339 in UTC, and every row records when Aegis itself saw it — no
-- publisher-supplied manifest or telemetry field is stored, so nothing external can clear
-- a stale flag (criterion 9).
CREATE TABLE feeds (
    id            INTEGER PRIMARY KEY,
    name          TEXT    NOT NULL UNIQUE,
    format        TEXT    NOT NULL,
    source_url    TEXT    NOT NULL,
    license       TEXT    NOT NULL CHECK (license <> ''),
    -- An application-only licence gate holds only while every writer is the application,
    -- which is the D24(a) class. These are the same rule the API enforces (D56(a)); the two
    -- must move together.
    terms_url     TEXT    NOT NULL DEFAULT '',
    ack_by        TEXT    NOT NULL CHECK (ack_by <> ''),
    ack_at        TEXT,
    class         TEXT    NOT NULL,
    enabled       INTEGER NOT NULL DEFAULT 1,
    refresh_every INTEGER NOT NULL,
    created_at    TEXT    NOT NULL,
    updated_at    TEXT    NOT NULL
);

CREATE TABLE feed_syncs (
    id            INTEGER PRIMARY KEY,
    feed_id       INTEGER NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
    started_at    TEXT    NOT NULL,
    finished_at   TEXT,
    outcome       TEXT    NOT NULL,
    http_status   INTEGER NOT NULL DEFAULT 0,
    bytes         INTEGER NOT NULL DEFAULT 0,
    digest        TEXT    NOT NULL DEFAULT '',
    serial        TEXT    NOT NULL DEFAULT '',
    entry_count   INTEGER NOT NULL DEFAULT 0,
    drop_count    INTEGER NOT NULL DEFAULT 0,
    generation_id TEXT
);

CREATE INDEX feed_syncs_feed ON feed_syncs (feed_id, started_at);
CREATE INDEX feed_syncs_outcome ON feed_syncs (feed_id, outcome, id);

CREATE TABLE entries (
    feed_id       INTEGER NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
    pattern       TEXT    NOT NULL,
    match         TEXT    NOT NULL,
    action        TEXT    NOT NULL,
    sink          TEXT    NOT NULL DEFAULT '',
    source_serial TEXT    NOT NULL DEFAULT '',
    updated_at    TEXT    NOT NULL,
    PRIMARY KEY (feed_id, pattern, match)
);

CREATE INDEX entries_pattern ON entries (pattern);

-- +goose Down
DROP TABLE entries;
DROP TABLE feed_syncs;
DROP TABLE feeds;
