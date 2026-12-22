-- +goose Up
-- Detection's durable state, split by ownership: this migration creates only what the
-- runtime owns — the cursor the pass advances and the retention target the sweep records.
-- The findings table belongs to the change that lands the finding surfaces and registers
-- the first detector; it creates findings in the shape its reads and prune predicates are
-- written against (its migration follows this one, and goose refuses out-of-order
-- migrations, so this 00012 lands first by construction).

-- The pass's durable read position: one row, holding the newest query_log id a committed
-- pass processed, so a restart resumes after the last committed row. The replay a restart
-- performs is state-only and discards candidates; this runtime stores no findings.
CREATE TABLE detection_cursor (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    last_row_id INTEGER NOT NULL DEFAULT 0 CHECK (last_row_id >= 0),
    advanced_at TEXT    NOT NULL DEFAULT ''
);

-- The retention target check gains 'findings' now, so the sweep can record a prune of
-- that table the moment the findings change lands — the check does not depend on the
-- table existing. SQLite cannot alter a CHECK in place, so the table is rebuilt with its
-- rows and index carried over.
CREATE TABLE retention_prunes_new (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target          TEXT    NOT NULL CHECK (target IN ('query_log', 'audit_log', 'findings')),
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
    SELECT id, target, cutoff, pruned_at, rows_deleted, oldest_retained, more, duration_us,
           outcome, detail
    FROM retention_prunes;
DROP TABLE retention_prunes;
ALTER TABLE retention_prunes_new RENAME TO retention_prunes;
CREATE INDEX retention_prunes_target ON retention_prunes (target, id DESC);

-- +goose Down
CREATE TABLE retention_prunes_old (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target          TEXT    NOT NULL CHECK (target IN ('query_log', 'audit_log')),
    cutoff          TEXT    NOT NULL,
    pruned_at       TEXT    NOT NULL,
    rows_deleted    INTEGER NOT NULL DEFAULT 0,
    oldest_retained TEXT,
    more            INTEGER NOT NULL DEFAULT 0,
    duration_us     INTEGER NOT NULL DEFAULT 0,
    outcome         TEXT    NOT NULL CHECK (outcome IN ('pruned', 'failed')),
    detail          TEXT    NOT NULL DEFAULT ''
);
INSERT INTO retention_prunes_old (id, target, cutoff, pruned_at, rows_deleted, oldest_retained,
                                  more, duration_us, outcome, detail)
    SELECT id, target, cutoff, pruned_at, rows_deleted, oldest_retained, more, duration_us,
           outcome, detail
    FROM retention_prunes WHERE target <> 'findings';
DROP TABLE retention_prunes;
ALTER TABLE retention_prunes_old RENAME TO retention_prunes;
CREATE INDEX retention_prunes_target ON retention_prunes (target, id DESC);
DROP TABLE detection_cursor;
