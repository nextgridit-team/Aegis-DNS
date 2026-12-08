-- +goose Up
-- Idempotency records for retry-safe mutations (M3.5 criterion 5). The row is the
-- original result, keyed by (token, method+route, caller key), so a retry from one
-- credential cannot replay another credential's result.
CREATE TABLE idempotency (
    id         TEXT PRIMARY KEY,
    token_id   TEXT NOT NULL,
    route      TEXT NOT NULL,
    method     TEXT NOT NULL,
    status     INTEGER NOT NULL,
    body       BLOB NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX idempotency_created_at ON idempotency(created_at);

-- +goose Down
DROP TABLE idempotency;
