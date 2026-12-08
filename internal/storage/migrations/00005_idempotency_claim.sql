-- +goose Up
-- Two facts a replayed request needs: the hash of the body the key was first used
-- with (so a different intent under the same key is refused, not answered with the
-- original response) and the state of the record. A claim row (state 0) is written
-- BEFORE the mutation runs, so a crash between the effect and the stored response
-- leaves a claim the retry sees; it is refused rather than applied a second time.
ALTER TABLE idempotency ADD COLUMN body_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE idempotency ADD COLUMN state INTEGER NOT NULL DEFAULT 1;

-- +goose Down
-- SQLite supports DROP COLUMN since 3.35. A row written by this schema loses its
-- claim/complete distinction and body hash; replay then falls back to the old
-- behaviour for those rows.
ALTER TABLE idempotency DROP COLUMN state;
ALTER TABLE idempotency DROP COLUMN body_hash;
