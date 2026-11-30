CREATE TABLE runs (
    id TEXT PRIMARY KEY,
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    principal_id TEXT NOT NULL REFERENCES tokens(id),
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
    snapshot_digest TEXT NOT NULL REFERENCES snapshot_blobs(digest),
    profile_digest TEXT NOT NULL,
    tools_digest TEXT NOT NULL,
    max_attempts INTEGER NOT NULL CHECK (max_attempts > 0),
    timeout_secs INTEGER NOT NULL CHECK (timeout_secs > 0),
    state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'cancelling', 'completed', 'cancelled', 'failed')),
    reason TEXT,
    attempt INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    owner TEXT,
    lease_until INTEGER,
    report_reserved INTEGER NOT NULL CHECK (report_reserved >= 0),
    report_bytes INTEGER NOT NULL DEFAULT 0 CHECK (report_bytes >= 0),
    report_path TEXT,
    report_digest TEXT,
    created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    UNIQUE (principal_id, project_generation, idempotency_key),
    CHECK ((report_path IS NULL) = (report_digest IS NULL)),
    CHECK ((report_path IS NULL) = (report_bytes = 0))
) STRICT;

CREATE INDEX runs_queue ON runs (state, created_at, id);
CREATE INDEX runs_project_state ON runs (project_generation, state);
