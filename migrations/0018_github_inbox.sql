CREATE TABLE run_principals (
    id TEXT PRIMARY KEY NOT NULL,
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    kind TEXT NOT NULL CHECK (kind IN ('token', 'github_binding')),
    token_id TEXT UNIQUE REFERENCES tokens(id),
    binding_generation TEXT UNIQUE REFERENCES github_bindings(binding_generation),
    UNIQUE (id, project_generation),
    CHECK ((kind = 'token' AND token_id IS id AND binding_generation IS NULL)
        OR (kind = 'github_binding' AND binding_generation IS id AND token_id IS NULL))
) STRICT;

INSERT INTO run_principals (id, project_generation, kind, token_id)
SELECT id, project_generation, 'token', id FROM tokens;
INSERT INTO run_principals (id, project_generation, kind, binding_generation)
SELECT binding_generation, project_generation, 'github_binding', binding_generation FROM github_bindings;

CREATE TRIGGER run_principal_token AFTER INSERT ON tokens
BEGIN
    INSERT INTO run_principals (id, project_generation, kind, token_id)
    VALUES (NEW.id, NEW.project_generation, 'token', NEW.id);
END;

CREATE TRIGGER run_principal_binding AFTER INSERT ON github_bindings
BEGIN
    INSERT INTO run_principals (id, project_generation, kind, binding_generation)
    VALUES (NEW.binding_generation, NEW.project_generation, 'github_binding', NEW.binding_generation);
END;

-- The migrator wraps this rebuild in a transaction. Child foreign keys retain
-- their original names and are checked before clearing the deferred DROP debt.
PRAGMA defer_foreign_keys = ON;

CREATE TABLE runs_rebuilt (
    id TEXT PRIMARY KEY,
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    principal_id TEXT NOT NULL,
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
    git_ref TEXT,
    git_sha TEXT,
    git_generation INTEGER,
    git_depth INTEGER,
    scan_key TEXT,
    scan_input_key TEXT,
    scan_components TEXT,
    cache_reason TEXT,
    reused_from TEXT REFERENCES runs(id),
    completeness TEXT,
    gate TEXT,
    admission_sequence INTEGER,
    finding_max_count INTEGER NOT NULL DEFAULT 2048 CHECK (finding_max_count BETWEEN 1 AND 2048),
    finding_max_bytes INTEGER NOT NULL DEFAULT 4194304 CHECK (finding_max_bytes BETWEEN 1 AND 4194304),
    frozen_policy TEXT CHECK (length(CAST(frozen_policy AS BLOB)) <= 16384),
    frozen_policy_digest TEXT CHECK (length(frozen_policy_digest) = 64),
    UNIQUE (principal_id, project_generation, idempotency_key),
    FOREIGN KEY (principal_id, project_generation) REFERENCES run_principals(id, project_generation),
    CHECK ((report_path IS NULL) = (report_digest IS NULL)),
    CHECK ((report_path IS NULL) = (report_bytes = 0))
) STRICT;

INSERT INTO runs_rebuilt SELECT * FROM runs;
DROP TABLE runs;
ALTER TABLE runs_rebuilt RENAME TO runs;
CREATE INDEX runs_queue ON runs (state, created_at, id);
CREATE INDEX runs_project_state ON runs (project_generation, state);
CREATE INDEX runs_ref_history ON runs(project_generation, git_ref, created_at, id);
CREATE UNIQUE INDEX runs_admission_sequence ON runs(admission_sequence);
CREATE UNIQUE INDEX run_generation_identity ON runs(id, project_generation);

CREATE TEMP TABLE run_rebuild_fk_guard (violations INTEGER NOT NULL CHECK (violations = 0));
INSERT INTO run_rebuild_fk_guard SELECT count(*) FROM pragma_foreign_key_check;
DROP TABLE run_rebuild_fk_guard;
PRAGMA defer_foreign_keys = OFF;

CREATE TABLE github_inbox (
    app_id INTEGER NOT NULL CHECK (app_id > 0),
    delivery_guid TEXT NOT NULL CHECK (length(delivery_guid) = 36),
    event TEXT NOT NULL CHECK (length(event) BETWEEN 1 AND 64),
    request_hash BLOB NOT NULL CHECK (length(request_hash) = 32),
    receipt_status INTEGER NOT NULL CHECK (receipt_status BETWEEN 200 AND 299),
    bucket TEXT NOT NULL,
    first_committed_at INTEGER NOT NULL,
    key_expires_at INTEGER NOT NULL CHECK (key_expires_at = first_committed_at + 259200000),
    work_expires_at INTEGER NOT NULL CHECK (work_expires_at = first_committed_at + 86400000),
    work TEXT CHECK (length(CAST(work AS BLOB)) <= 1024 AND json_valid(work)),
    installation_id INTEGER GENERATED ALWAYS AS (json_extract(work, '$.installation_id')) VIRTUAL,
    repository_id INTEGER GENERATED ALWAYS AS (json_extract(work, '$.repository_id')) VIRTUAL,
    trigger_key TEXT GENERATED ALWAYS AS (json_extract(work, '$.trigger_key')) VIRTUAL,
    claimed_head TEXT GENERATED ALWAYS AS (json_extract(work, '$.claimed_head')) VIRTUAL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'leased', 'processed', 'ignored', 'expired')),
    lease_until INTEGER,
    lease_owner TEXT,
    PRIMARY KEY (app_id, delivery_guid),
    CHECK ((status IN ('pending', 'leased')) = (work IS NOT NULL)),
    CHECK ((status = 'leased') = (lease_until IS NOT NULL AND lease_owner IS NOT NULL)),
    CHECK ((lease_until IS NULL) = (lease_owner IS NULL))
) STRICT;

CREATE INDEX github_inbox_bucket ON github_inbox(bucket);
CREATE INDEX github_inbox_expiry ON github_inbox(key_expires_at);
CREATE INDEX github_inbox_work ON github_inbox(event, status, lease_until, first_committed_at)
    WHERE status IN ('pending', 'leased');
CREATE INDEX github_inbox_work_expiry ON github_inbox(work_expires_at)
    WHERE status IN ('pending', 'leased');

-- One GitHub target can be attached to multiple project registrations. The
-- transport key is counted once globally and once in each captured bucket.
CREATE TABLE github_inbox_buckets (
    app_id INTEGER NOT NULL,
    delivery_guid TEXT NOT NULL,
    bucket TEXT NOT NULL,
    PRIMARY KEY (app_id, delivery_guid, bucket),
    FOREIGN KEY (app_id, delivery_guid) REFERENCES github_inbox(app_id, delivery_guid) ON DELETE CASCADE
) STRICT;
CREATE INDEX github_inbox_bucket_keys ON github_inbox_buckets(bucket, app_id, delivery_guid);

CREATE TABLE github_main_observations (
    binding_generation TEXT PRIMARY KEY NOT NULL REFERENCES github_bindings(binding_generation),
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    ref TEXT NOT NULL,
    sha TEXT CHECK (length(sha) = 40),
    git_generation INTEGER NOT NULL CHECK (git_generation > 0),
    revision INTEGER NOT NULL CHECK (revision > 0),
    owned_run_id TEXT UNIQUE,
    FOREIGN KEY (owned_run_id, project_generation) REFERENCES runs(id, project_generation),
    FOREIGN KEY (project_generation, ref) REFERENCES git_refs(project_generation, ref)
) STRICT;

CREATE VIEW retired_github_principals AS
SELECT p.id FROM run_principals p JOIN github_bindings b ON b.binding_generation = p.binding_generation
WHERE b.enabled = 0 OR b.retired_at IS NOT NULL;
