-- +goose Up
-- Core schema for the Dwarpal control plane (see the MVP spec, "Data model").
-- Milestone 1 runs on the in-memory store; the Postgres adapter that uses
-- these tables lands in milestone 2 and must pass grantstest.Run.

CREATE TABLE users (
    id            TEXT PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL DEFAULT '',
    idp_subject   TEXT UNIQUE,
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE groups (
    id    TEXT PRIMARY KEY,
    name  TEXT NOT NULL UNIQUE
);

CREATE TABLE role_bindings (
    group_id  TEXT NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    role      TEXT NOT NULL CHECK (role IN ('admin', 'engineer', 'approver', 'auditor')),
    PRIMARY KEY (group_id, role)
);

CREATE TABLE resources (
    id                 TEXT PRIMARY KEY,
    kind               TEXT NOT NULL CHECK (kind IN ('ssh', 'k8s', 'postgres')),
    name               TEXT NOT NULL UNIQUE,
    labels             JSONB NOT NULL DEFAULT '{}',
    logins             JSONB NOT NULL DEFAULT '{}',
    agent_id           TEXT,
    connection_config  BYTEA, -- encrypted with the master key
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX resources_labels_idx ON resources USING GIN (labels);

CREATE TABLE agents (
    id           TEXT PRIMARY KEY,
    resource_id  TEXT REFERENCES resources (id) ON DELETE SET NULL,
    version      TEXT NOT NULL DEFAULT '',
    public_key   TEXT NOT NULL,
    last_seen    TIMESTAMPTZ
);
ALTER TABLE resources
    ADD CONSTRAINT resources_agent_fk FOREIGN KEY (agent_id) REFERENCES agents (id) ON DELETE SET NULL;

CREATE TABLE policies (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    yaml_source  TEXT NOT NULL,
    cedar_source TEXT NOT NULL DEFAULT '',
    version      INTEGER NOT NULL DEFAULT 1,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE access_requests (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL REFERENCES users (id),
    resource_id         TEXT NOT NULL REFERENCES resources (id),
    role                TEXT NOT NULL,
    duration_seconds    INTEGER NOT NULL CHECK (duration_seconds > 0),
    reason              TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'revoked')),
    required_approvals  INTEGER NOT NULL DEFAULT 0 CHECK (required_approvals >= 0),
    approvals           JSONB NOT NULL DEFAULT '[]',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX access_requests_status_idx ON access_requests (status, created_at);

CREATE TABLE grants (
    id            TEXT PRIMARY KEY,
    request_id    TEXT NOT NULL UNIQUE REFERENCES access_requests (id),
    user_id       TEXT NOT NULL REFERENCES users (id),
    resource_id   TEXT NOT NULL REFERENCES resources (id),
    role          TEXT NOT NULL,
    starts_at     TIMESTAMPTZ NOT NULL,
    ends_at       TIMESTAMPTZ NOT NULL,
    revoked_at    TIMESTAMPTZ,
    cert_serials  NUMERIC(20, 0)[] NOT NULL DEFAULT '{}', -- uint64 serials
    CHECK (ends_at > starts_at)
);
CREATE INDEX grants_user_active_idx ON grants (user_id, ends_at) WHERE revoked_at IS NULL;

CREATE TABLE sessions (
    id             TEXT PRIMARY KEY,
    grant_id       TEXT NOT NULL REFERENCES grants (id),
    protocol       TEXT NOT NULL CHECK (protocol IN ('ssh', 'k8s', 'postgres')),
    started_at     TIMESTAMPTZ NOT NULL,
    ended_at       TIMESTAMPTZ,
    recording_key  TEXT,
    bytes          BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX sessions_grant_idx ON sessions (grant_id);

CREATE TABLE audit_events (
    seq        BIGINT PRIMARY KEY CHECK (seq > 0),
    ts         TIMESTAMPTZ NOT NULL,
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    target     TEXT NOT NULL DEFAULT '',
    payload    JSONB,
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL UNIQUE
);
CREATE INDEX audit_events_ts_idx ON audit_events (ts);
CREATE INDEX audit_events_actor_idx ON audit_events (actor, ts);

-- Append-only: block UPDATE and DELETE on audit events at the database level.
-- +goose StatementBegin
CREATE FUNCTION audit_events_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TRIGGER audit_events_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();

-- +goose Down
DROP TRIGGER audit_events_no_update_delete ON audit_events;
DROP FUNCTION audit_events_append_only();
DROP TABLE audit_events;
DROP TABLE sessions;
DROP TABLE grants;
DROP TABLE access_requests;
DROP TABLE policies;
ALTER TABLE resources DROP CONSTRAINT resources_agent_fk;
DROP TABLE agents;
DROP TABLE resources;
DROP TABLE role_bindings;
DROP TABLE groups;
DROP TABLE users;
