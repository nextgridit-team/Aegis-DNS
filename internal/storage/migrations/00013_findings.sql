-- +goose Up
-- Detection's durable state: the findings a pass has merged, and the read position it advances
-- in the same transaction that writes them. The tables follow docs/design/detection.md: a
-- finding is one detector's statement that one client's behaviour toward one domain crossed
-- thresholds it can name, bounded by behaviour rather than query volume, because repeats
-- merge into the row instead of appending.
--
-- evidence_rows_retained is deliberately NOT a column: it is a fact about the query log at
-- read time (whether the oldest retained row still predates the finding's window), so the
-- reads compute it rather than trusting a stamp a prune could outdate.
CREATE TABLE findings (
    id               TEXT PRIMARY KEY,
    detector         TEXT    NOT NULL CHECK (detector <> ''),
    detector_version TEXT    NOT NULL CHECK (detector_version <> ''),
    client_id        TEXT    NOT NULL DEFAULT '',
    client_tag       TEXT    NOT NULL DEFAULT '',
    domain           TEXT    NOT NULL DEFAULT '',
    window_seconds   INTEGER NOT NULL CHECK (window_seconds > 0),
    first_seen       TEXT    NOT NULL,
    last_seen        TEXT    NOT NULL,
    occurrences      INTEGER NOT NULL DEFAULT 1 CHECK (occurrences >= 1),
    severity         TEXT    NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
    confidence       TEXT    NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
    status           TEXT    NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'closed')),
    evidence         TEXT    NOT NULL DEFAULT '[]',
    coverage         TEXT    NOT NULL DEFAULT 'complete' CHECK (coverage IN ('complete', 'partial')),
    opened_at        TEXT    NOT NULL,
    closed_at        TEXT,
    close_reason     TEXT    NOT NULL DEFAULT '' CHECK (close_reason IN ('', 'quiet', 'operator'))
);

-- The design names these two: status + recency answers the triage read (open findings,
-- newest behaviour first), client + recency answers "what has this client been flagged for".
CREATE INDEX findings_status_last_seen ON findings (status, last_seen);
CREATE INDEX findings_client_last_seen ON findings (client_id, last_seen);

-- The pass's durable read position: one row, so a restart resumes where the last committed
-- pass stopped instead of re-reading the window or skipping it. query_id is the query_log
-- row the last pass ended on; advanced_at is when it moved. This issue creates the table so
-- the store's shape does not change twice; the pass that writes it comes with the detectors.
CREATE TABLE detection_cursor (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    query_id    INTEGER NOT NULL DEFAULT 0,
    advanced_at TEXT    NOT NULL DEFAULT ''
);

-- The retention target check gains findings, so the existing sweep prunes it as a third
-- table. SQLite cannot alter a CHECK, so the table is rebuilt: same columns, same rows,
-- wider check. The failure rows a prune history carries survive the rebuild with their ids.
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
    SELECT id, target, cutoff, pruned_at, rows_deleted, oldest_retained,
           more, duration_us, outcome, detail
    FROM retention_prunes;
DROP TABLE retention_prunes;
ALTER TABLE retention_prunes_new RENAME TO retention_prunes;
CREATE INDEX retention_prunes_target ON retention_prunes (target, id DESC);

-- +goose Down
-- Reverse the check first, because a findings row in the prune history would violate the
-- narrower check: dropping the history of findings prunes is what restoring the old shape
-- means. The findings themselves go with their tables.
DELETE FROM retention_prunes WHERE target = 'findings';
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
    SELECT id, target, cutoff, pruned_at, rows_deleted, oldest_retained,
           more, duration_us, outcome, detail
    FROM retention_prunes;
DROP TABLE retention_prunes;
ALTER TABLE retention_prunes_old RENAME TO retention_prunes;
CREATE INDEX retention_prunes_target ON retention_prunes (target, id DESC);
DROP TABLE detection_cursor;
DROP INDEX findings_client_last_seen;
DROP INDEX findings_status_last_seen;
DROP TABLE findings;
