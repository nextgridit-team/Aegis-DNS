-- +goose Up
-- The expiry sweep's durable marker. A temporary policy that has passed its
-- expires_at is notified exactly once: the marker records when, and it is durable, so a
-- restart between ticks does not re-emit.
--
-- expired_notified_at is deliberately NOT the lifecycle state. `state` has exactly one writer,
-- SetPolicyState, and an expired row still reads 'active' — expiry is a read filter
-- (ActivePolicies excludes expires_at <= now), not a transition. This column records delivery
-- of a notification, nothing more.
ALTER TABLE policies ADD COLUMN expired_notified_at TEXT;

-- The sweep's own query, and the only one this column is indexed for: temporary rows past
-- their expiry that have not been notified yet.
CREATE INDEX policies_expiry_sweep ON policies (expires_at, expired_notified_at);

-- +goose Down
DROP INDEX IF EXISTS policies_expiry_sweep;
-- SQLite before 3.35 cannot drop a column; the index drop is the part that matters, and the
-- column is nullable and unread by earlier code.
