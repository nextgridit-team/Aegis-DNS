-- +goose Up
-- The announcement marker, separate from the publication marker. A temporary policy is
-- announced on the bus once, on the first tick that finds it past its deadline; the publication
-- that makes the expiry visible to the resolver may fail and be retried every tick for as long
-- as the cause persists, and those retries must not re-announce.
--
-- Two columns, two facts: expired_announced_at says "operators were told", expired_notified_at
-- says "the data plane was told". A row leaves the sweep only when the second is set, so a
-- failed publication keeps retrying without a second announcement. Like expired_notified_at,
-- this is not lifecycle state: `state` keeps its single writer, SetPolicyState, and an expired
-- row still reads 'active'.
--
-- Cost of the choice: one nullable column, and one UPDATE on the announcing tick per policy
-- (not one per tick afterwards). The alternative - an in-memory announced set - costs no schema
-- but forgets on restart, so a restart re-announces a row that is still retrying.
ALTER TABLE policies ADD COLUMN expired_announced_at TEXT;

-- Backfill, and it is exact rather than approximate. In every build that could have written
-- expired_notified_at, the event was published before that stamp: the original sweep published
-- and then stamped, and this round only inserts an earlier stamp between the two. So a row
-- carrying expired_notified_at has been announced, and its announcement time is bounded by the
-- stamp. Without this every expiry handled before the upgrade keeps announced NULL with notified
-- set, for ever, which is the exact pair the new code produces when an announcement was lost --
-- a monitoring query reading the two together would report a permanent, unresolved failure.
UPDATE policies SET expired_announced_at = expired_notified_at WHERE expired_notified_at IS NOT NULL;

-- What the backfill does not claim: a row can carry expired_notified_at without a publication
-- ever succeeding. The earliest sweep build announced and stamped without republishing at all,
-- and such a row is still due whatever this migration says: the expiry never
-- reached the resolver. This backfill must not make it read as finished, and it does not, because
-- expired_announced_at is only a claim about the bus and nothing reads it as "done": the sweep's
-- due query keys on expired_notified_at alone (internal/storage/expiry.go), and this migration
-- neither sets nor clears that column. The two cannot be told apart -- there is no provenance in
-- the stamp -- so the backfill neither invents a publication nor removes the obligation; it only
-- stops the announcement marker from disagreeing with a fact that is known.

-- +goose Down
-- SQLite before 3.35 cannot drop a column; the column is nullable and unread by earlier code.
