-- +goose Up
-- The management plane's own state. Nothing here is read by the answer path: the data
-- plane links neither this schema nor this package (D53).
--
-- Tokens store only a SHA-256 digest of the secret, never the secret itself. The prefix is
-- the identification handle: a bearer token is looked up by prefix and compared in constant
-- time, so a listing can name a credential without holding it.
CREATE TABLE tokens (
    id            TEXT PRIMARY KEY,
    agent_id      TEXT NOT NULL CHECK (agent_id <> ''),
    prefix        TEXT NOT NULL UNIQUE,
    secret_hash   TEXT NOT NULL CHECK (secret_hash <> ''),
    scopes        TEXT NOT NULL DEFAULT 'read',
    description   TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL,
    expires_at    TEXT,
    last_used_at  TEXT,
    revoked_at    TEXT
);

CREATE INDEX tokens_agent ON tokens (agent_id, created_at);

-- Policies are append-only in history: policy_versions carries every authored version and
-- the policies row carries the current head. A revert appends a new version, never rewrites.
CREATE TABLE policies (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    mode          TEXT NOT NULL,
    priority      INTEGER NOT NULL DEFAULT 0,
    client_ids    TEXT NOT NULL DEFAULT '',
    rules_json    TEXT NOT NULL,
    state         TEXT NOT NULL,
    version       INTEGER NOT NULL DEFAULT 1,
    created_by    TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    expires_at    TEXT,
    incident_id   TEXT NOT NULL DEFAULT '',
    reason        TEXT NOT NULL DEFAULT '',
    enforcement   TEXT NOT NULL DEFAULT 'unknown',
    enforcement_generation INTEGER NOT NULL DEFAULT 0,
    verified_at   TEXT,
    enforcement_detail TEXT NOT NULL DEFAULT ''
);

CREATE INDEX policies_state ON policies (state, name);
CREATE INDEX policies_name ON policies (name);

CREATE TABLE policy_versions (
    policy_id     TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    version       INTEGER NOT NULL,
    name          TEXT NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    mode          TEXT NOT NULL,
    priority      INTEGER NOT NULL DEFAULT 0,
    client_ids    TEXT NOT NULL DEFAULT '',
    rules_json    TEXT NOT NULL,
    state         TEXT NOT NULL,
    created_by    TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL,
    PRIMARY KEY (policy_id, version)
);

-- The audit log is a hash chain: each row commits to the previous row's hash, so deleting
-- or editing a row breaks verification at a locatable offset. seq is the chain order and is
-- the only ordering the verifier trusts.
CREATE TABLE audit_log (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    id         TEXT NOT NULL UNIQUE,
    at         TEXT NOT NULL,
    actor_id   TEXT NOT NULL DEFAULT '',
    actor_kind TEXT NOT NULL DEFAULT '',
    token_id   TEXT NOT NULL DEFAULT '',
    remote_addr TEXT NOT NULL DEFAULT '',
    scope      TEXT NOT NULL DEFAULT '',
    transport  TEXT NOT NULL DEFAULT '',
    route      TEXT NOT NULL DEFAULT '',
    method     TEXT NOT NULL DEFAULT '',
    action      TEXT NOT NULL DEFAULT '',
    object_type TEXT NOT NULL DEFAULT '',
    object_id   TEXT NOT NULL DEFAULT '',
    outcome    TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '',
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL UNIQUE
);

CREATE INDEX audit_log_actor ON audit_log (actor_id, seq);

-- Recorded query history. The data plane does not write this table (it links no storage);
-- the durable query-log writer is a management-plane concern and lands beside the API. Rows
-- are what PreviewPolicy replays, and they are deliberately addressable by name so a
-- preview can answer "how many recent queries would this rule have matched".
CREATE TABLE query_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    at          TEXT NOT NULL,
    client_id   TEXT NOT NULL DEFAULT '',
    client_tag  TEXT NOT NULL DEFAULT '',
    name        TEXT NOT NULL,
    qtype       INTEGER NOT NULL DEFAULT 1,
    rcode       INTEGER NOT NULL DEFAULT 0,
    action      TEXT NOT NULL DEFAULT 'allow',
    rule_id     TEXT NOT NULL DEFAULT '',
    generation  INTEGER NOT NULL DEFAULT 0,
    upstream    TEXT NOT NULL DEFAULT '',
    elapsed_us  INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX query_log_at ON query_log (at DESC, id DESC);
CREATE INDEX query_log_name ON query_log (name, at DESC);
CREATE INDEX query_log_client ON query_log (client_id, at DESC);

-- +goose Down
DROP TABLE query_log;
DROP TABLE audit_log;
DROP TABLE policy_versions;
DROP TABLE policies;
DROP TABLE tokens;
