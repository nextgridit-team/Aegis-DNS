-- +goose Up
-- External evidence: what other systems reported, stored only as far as it helps judge a
-- DNS finding. The table follows docs/design/evidence.md: one row per record, the intake
-- key (source, source_event_id) unique so a resend is a duplicate rather than a second
-- row, the client resolution stamped at intake rather than recomputed at read, and
-- stored_at on this product's clock so a source with a broken clock cannot extend how
-- long its records are kept.
--
-- The record's fields are columns, not a JSON blob, because every one of them is bounded
-- and enumerated at the boundary: there is no free text to keep opaque, and a column
-- answers the join the correlation read will make without parsing anything.
CREATE TABLE evidence (
    id                  TEXT PRIMARY KEY,
    source              TEXT    NOT NULL CHECK (source IN ('edr', 'firewall', 'waf')),
    source_event_id     TEXT    NOT NULL CHECK (source_event_id <> ''),
    time                TEXT    NOT NULL,
    type                TEXT    NOT NULL CHECK (type IN ('alert', 'block', 'observe')),
    severity            TEXT    NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
    resolved_client_id  TEXT    NOT NULL DEFAULT '',
    resolved_client_tag TEXT    NOT NULL DEFAULT '',
    stored_at           TEXT    NOT NULL,
    UNIQUE (source, source_event_id)
);

-- The design names this index: the correlation read joins on the stamped client and the
-- record's time, so the join is an index hit rather than a scan.
CREATE INDEX evidence_client_time ON evidence (resolved_client_id, time);

-- One row per entity, the canonical value as intake stored it. The (type, value) index is
-- the domain join; the parent's id is the row's way back to its record.
CREATE TABLE evidence_entities (
    evidence_id TEXT NOT NULL,
    type        TEXT NOT NULL CHECK (type IN ('client', 'host', 'domain', 'address', 'url')),
    value       TEXT NOT NULL CHECK (value <> ''),
    PRIMARY KEY (evidence_id, type, value)
);

CREATE INDEX evidence_entities_type_value ON evidence_entities (type, value);

-- The retention target check gains evidence, so the sweep prunes it beside the other
-- tables. SQLite cannot alter a CHECK, so the history table is rebuilt: same columns,
-- same rows, wider check, exactly as the findings target did before it.
CREATE TABLE retention_prunes_new (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target          TEXT    NOT NULL CHECK (target IN ('query_log', 'audit_log', 'findings', 'evidence')),
    cutoff          TEXT    NOT NULL,
    pruned_at       TEXT    NOT NULL,
    rows_deleted    INTEGER NOT NULL DEFAULT 0,
    oldest_retained TEXT,
    more            INTEGER NOT NULL DEFAULT 0,
    duration_us     INTEGER NOT NULL DEFAULT 0,
    outcome         TEXT    NOT NULL CHECK (outcome IN ('pruned', 'failed')),
    detail          TEXT    NOT NULL DEFAULT ''
);
INSERT INTO retention_prunes_new (id, target, cutoff, pruned_at, rows_deleted, oldest_retained,
                                  more, duration_us, outcome, detail)
    SELECT id, target, cutoff, pruned_at, rows_deleted, oldest_retained,
           more, duration_us, outcome, detail
    FROM retention_prunes;
DROP TABLE retention_prunes;
ALTER TABLE retention_prunes_new RENAME TO retention_prunes;
CREATE INDEX retention_prunes_target ON retention_prunes (target, id DESC);

-- +goose Down
-- Reverse the check first, because an evidence row in the prune history would violate
-- the narrower check. The evidence itself goes with its tables.
DELETE FROM retention_prunes WHERE target = 'evidence';
CREATE TABLE retention_prunes_old (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target          TEXT    NOT NULL CHECK (target IN ('query_log', 'audit_log', 'findings')),
    cutoff          TEXT    NOT NULL,
    pruned_at        TEXT    NOT NULL,
    rows_deleted    INTEGER NOT NULL DEFAULT 0,
    oldest_retained TEXT,
    more            INTEGER NOT NULL DEFAULT 0,
    duration_us     INTEGER NOT NULL DEFAULT 0,
    outcome         TEXT    NOT NULL CHECK (outcome IN ('pruned', 'failed')),
    detail          TEXT    NOT NULL DEFAULT ''
);
INSERT INTO retention_prunes_old (id, target, cutoff, pruned_at, rows_deleted, oldest_retained,
                                  more, duration_us, outcome, detail)
    SELECT id, target, cutoff, pruned_at, rows_deleted, oldest_retained,
           more, duration_us, outcome, detail
    FROM retention_prunes;
DROP TABLE retention_prunes;
ALTER TABLE retention_prunes_old RENAME TO retention_prunes;
CREATE INDEX retention_prunes_target ON retention_prunes (target, id DESC);
DROP INDEX evidence_entities_type_value;
DROP TABLE evidence_entities;
DROP INDEX evidence_client_time;
DROP TABLE evidence;
