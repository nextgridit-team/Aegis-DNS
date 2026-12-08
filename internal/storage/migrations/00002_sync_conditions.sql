-- +goose Up
-- Conditional-request state and the reason a sync failed. Both belong to a sync record:
-- the ETag is what makes the next fetch conditional, and the detail is what an operator
-- reads when a feed has been failing since Tuesday.
ALTER TABLE feed_syncs ADD COLUMN etag TEXT NOT NULL DEFAULT '';
ALTER TABLE feed_syncs ADD COLUMN last_modified TEXT NOT NULL DEFAULT '';
ALTER TABLE feed_syncs ADD COLUMN detail TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE feed_syncs DROP COLUMN detail;
ALTER TABLE feed_syncs DROP COLUMN last_modified;
ALTER TABLE feed_syncs DROP COLUMN etag;
