-- +goose Up
-- Signed webhook subscriptions and their delivery attempts (#62). One row per subscription is
-- an endpoint an operator pointed at this platform's event stream, filtered by event type; one
-- row per delivery is one event that matched, frozen as the exact bytes a receiver must see on
-- every attempt, so a signature verified once holds for every retry of that delivery.
--
-- The secret is the HMAC key deliveries are signed with. It is stored because signing needs
-- the key itself - unlike a credential digest, it cannot be hashed away - and it is never
-- returned after creation: the create response is the one place it crosses the wire, and the
-- read paths select it only for the signer.
CREATE TABLE webhook_subscriptions (
    id                    TEXT PRIMARY KEY,
    url                   TEXT NOT NULL,
    event_types           TEXT NOT NULL,
    include_client_data  INTEGER NOT NULL DEFAULT 0,
    allow_private_addresses INTEGER NOT NULL DEFAULT 0,
    secret                TEXT NOT NULL,
    created_by            TEXT NOT NULL,
    created_at            TEXT NOT NULL,
    updated_at            TEXT NOT NULL
);

-- Deliveries. state is pending | delivered | failed. next_attempt_at is the backoff schedule:
-- a pending row becomes due when next_attempt_at passes, and a failed row is terminal. The
-- event's sequence is carried so a receiver can correlate deliveries with the event window.
CREATE TABLE webhook_deliveries (
    id               TEXT PRIMARY KEY,
    subscription_id  TEXT NOT NULL REFERENCES webhook_subscriptions(id) ON DELETE CASCADE,
    event_type       TEXT NOT NULL,
    event_seq        INTEGER NOT NULL,
    payload          TEXT NOT NULL,
    attempts         INTEGER NOT NULL DEFAULT 0,
    state            TEXT NOT NULL,
    next_attempt_at  TEXT NOT NULL,
    last_status      INTEGER,
    last_error       TEXT,
    delivered_at     TEXT,
    created_at       TEXT NOT NULL
);

CREATE INDEX webhook_deliveries_due ON webhook_deliveries(state, next_attempt_at);
CREATE INDEX webhook_deliveries_recent ON webhook_deliveries(subscription_id, created_at);

-- +goose Down
DROP TABLE webhook_deliveries;
DROP TABLE webhook_subscriptions;
