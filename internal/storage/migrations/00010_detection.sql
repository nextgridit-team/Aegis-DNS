-- +goose Up
-- Detection's durable state. The design (docs/design/detection.md) specifies one migration
-- creating both tables: findings for the merge that lands with the finding surfaces, and
-- the cursor the pass itself owns. The runtime that arrives first creates both so the two
-- issues that split the design never write the same tables twice.

-- One row per finding. A finding is a detector's statement that one client's behaviour
-- toward one domain crossed thresholds it can name: it is evidence for an operator, never
-- a rule and never an enforcement. client_id and client_tag are empty only for a detector
-- that measures the client as a whole (domain empty) or a future detector that is not
-- per-client. The merge key is (detector, client_id, domain): repeats update last_seen,
-- occurrences and severity rather than opening a row.
CREATE TABLE findings (
    id                     TEXT PRIMARY KEY,
    detector               TEXT    NOT NULL CHECK (detector <> ''),
    detector_version       TEXT    NOT NULL CHECK (detector_version <> ''),
    client_id              TEXT    NOT NULL DEFAULT '',
    client_tag             TEXT    NOT NULL DEFAULT '',
    domain                 TEXT    NOT NULL DEFAULT '',
    window_seconds         INTEGER NOT NULL CHECK (window_seconds > 0),
    first_seen             TEXT    NOT NULL,
    last_seen              TEXT    NOT NULL,
    occurrences            INTEGER NOT NULL DEFAULT 1 CHECK (occurrences > 0),
    severity               TEXT    NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
    confidence             TEXT    NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
    status                 TEXT    NOT NULL DEFAULT 'open'
                           CHECK (status IN ('open', 'acknowledged', 'closed')),
    -- Every measured value with the threshold it crossed, as a JSON array of
    -- {metric, value, threshold, comparator}. Storage holds the text; the service layer
    -- that writes findings owns its shape.
    evidence               TEXT    NOT NULL DEFAULT '[]',
    coverage               TEXT    NOT NULL DEFAULT 'complete'
                           CHECK (coverage IN ('complete', 'partial')),
    evidence_rows_retained INTEGER NOT NULL DEFAULT 1,
    opened_at              TEXT    NOT NULL,
    closed_at              TEXT    NOT NULL DEFAULT '',
    close_reason           TEXT    NOT NULL DEFAULT ''
                           CHECK (close_reason IN ('', 'quiet', 'operator'))
);

CREATE INDEX findings_status_last_seen ON findings (status, last_seen);
CREATE INDEX findings_client_last_seen ON findings (client_id, last_seen);

-- The pass's durable read position: one row, holding the newest query_log id a committed
-- pass processed. Written in the same transaction as the pass's findings so a restart
-- resumes after the last committed row and no committed row is ever reprocessed as a
-- finding; the replay a restart performs is state-only and discards candidates.
CREATE TABLE detection_cursor (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    last_row_id INTEGER NOT NULL DEFAULT 0 CHECK (last_row_id >= 0),
    advanced_at TEXT    NOT NULL DEFAULT ''
);

-- The retention target check gains findings, so the sweep can record a prune of this
-- table beside the other two. SQLite cannot alter a CHECK in place, so the table is
-- rebuilt with its rows and index carried over.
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
DROP INDEX findings_client_last_seen;
DROP INDEX findings_status_last_seen;
DROP TABLE findings;
