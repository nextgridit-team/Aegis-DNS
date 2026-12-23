-- +goose Up
-- Marks: an operator's statement that one detector's findings about one client and one domain
-- are expected. While a mark is valid, the detection pass counts a repeat here instead of
-- opening a finding. There is at most one mark per key, and the store bounds how many there are.
CREATE TABLE finding_marks (
    id             TEXT PRIMARY KEY,
    finding_id     TEXT    NOT NULL,
    detector       TEXT    NOT NULL CHECK (detector <> ''),
    client_id      TEXT    NOT NULL CHECK (client_id <> ''),
    client_tag     TEXT    NOT NULL DEFAULT '',
    domain         TEXT    NOT NULL DEFAULT '',
    severity       TEXT    NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
    note           TEXT    NOT NULL CHECK (note <> ''),
    marked_at      TEXT    NOT NULL,
    expires_at     TEXT    NOT NULL,
    repeats        INTEGER NOT NULL DEFAULT 0 CHECK (repeats >= 0),
    last_repeat_at TEXT,
    UNIQUE (client_id, detector, domain)
);

CREATE INDEX finding_marks_expires_at ON finding_marks (expires_at);
