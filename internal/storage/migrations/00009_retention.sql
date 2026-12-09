-- +goose Up
-- Retention's durable state, and it exists because deleting the oldest rows of a hash chain
-- leaves a first surviving row whose prev_hash names a row that is gone. An anchor records
-- the predecessor: the last pruned seq, that row's hash, the cutoff applied and when the pass
-- ran. audit_hash is that row's chain hash; anchor_hash commits to every column here
-- including the previous anchor, so the anchor table is a chain of its own and the newest
-- row can be checked against the first surviving audit entry.
--
-- One anchor per prune pass: seq is the pass's last removed entry, so it is unique by
-- construction. prev_anchor is empty for the first anchor.
CREATE TABLE audit_anchors (
    seq         INTEGER PRIMARY KEY,
    audit_hash  TEXT    NOT NULL CHECK (audit_hash <> ''),
    cutoff      TEXT    NOT NULL,
    pruned_at   TEXT    NOT NULL,
    rows        INTEGER NOT NULL CHECK (rows > 0),
    prev_anchor TEXT    NOT NULL DEFAULT '',
    anchor_hash TEXT    NOT NULL UNIQUE
);

-- What the last pass over each table did, kept beside the anchor because it is the same fact
-- for a table that has no chain to protect. Written in the transaction that deletes the rows,
-- so a crash cannot leave a pass recorded without its deletions or the other way round. A
-- failed pass writes a row too: a prune that never succeeded is exactly what an operator
-- needs to see rather than an absent line.
CREATE TABLE retention_prunes (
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

CREATE INDEX retention_prunes_target ON retention_prunes (target, id DESC);

-- The audit prune looks for the oldest entry whose timestamp is still inside the window; the
-- chain order is seq, so the index carries both columns and the scan stops at the first row
-- that is not due.
CREATE INDEX audit_log_at ON audit_log (at, seq);

-- +goose Down
DROP INDEX audit_log_at;
DROP TABLE retention_prunes;
DROP TABLE audit_anchors;
