-- +goose Up
-- Human approvals for mutating policy requests (M5 criteria 2 and 5). One row per pending or
-- decided request. The requesting principal (agent id and token id) is recorded so the decider
-- can be refused when it is the requester, and the object it targets is resolved at decision
-- time rather than stored as a copy of the mutation.
CREATE TABLE approvals (
    id                 TEXT PRIMARY KEY,
    action             TEXT NOT NULL,
    object_type        TEXT NOT NULL,
    object_id          TEXT NOT NULL,
    requested_by       TEXT NOT NULL,
    requested_by_token TEXT NOT NULL,
    requested_at       TEXT NOT NULL,
    expires_at         TEXT NOT NULL,
    state              TEXT NOT NULL,
    decided_by         TEXT,
    decided_at         TEXT,
    reason             TEXT
);

CREATE INDEX approvals_state ON approvals(state, expires_at);

-- +goose Down
DROP TABLE approvals;
