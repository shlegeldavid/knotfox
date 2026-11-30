-- SQLx runs the rebuild and migration ledger update in one transaction.
CREATE TEMP TABLE coverage_migration_guard (passed INTEGER NOT NULL CHECK (passed = 1));
INSERT INTO coverage_migration_guard
SELECT (SELECT sql LIKE '%scopes INTEGER NOT NULL CHECK (scopes BETWEEN 1 AND 31)%'
          FROM sqlite_schema WHERE name = 'tokens')
   AND (SELECT count(*) = 2 FROM sqlite_schema s JOIN pragma_foreign_key_list(s.name) f
          WHERE s.type = 'table' AND f."table" = 'tokens')
   AND (SELECT count(*) = 2 FROM sqlite_schema s JOIN pragma_foreign_key_list(s.name) f
          WHERE s.type = 'table' AND f."table" = 'tokens' AND f."to" = 'id'
            AND f.on_delete = 'NO ACTION' AND f.on_update = 'NO ACTION'
            AND ((s.name = 'runs' AND f."from" = 'principal_id')
              OR (s.name = 'owner_issue_operations' AND f."from" = 'token_id')))
   AND NOT EXISTS (SELECT 1 FROM pragma_foreign_key_check);

PRAGMA defer_foreign_keys = ON;

CREATE TABLE coverage_migration_tokens (
    id TEXT PRIMARY KEY NOT NULL,
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    verifier BLOB NOT NULL CHECK (length(verifier) = 32),
    role TEXT NOT NULL CHECK (role IN ('agent', 'ci')),
    scopes INTEGER NOT NULL CHECK (scopes BETWEEN 1 AND 31
                                   OR (role = 'ci' AND scopes BETWEEN 32 AND 47)),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    issued_at INTEGER
) STRICT;
INSERT INTO coverage_migration_tokens (id, project_generation, verifier, role, scopes, revoked, issued_at)
    SELECT id, project_generation, verifier, role, scopes, revoked, issued_at FROM tokens;
DROP TABLE tokens;
ALTER TABLE coverage_migration_tokens RENAME TO tokens;

CREATE TABLE coverage_receipts (
    receipt_id TEXT PRIMARY KEY NOT NULL CHECK (length(receipt_id) = 32),
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    token_id TEXT NOT NULL REFERENCES tokens(id),
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL CHECK (length(request_hash) = 64),
    report_digest TEXT NOT NULL CHECK (length(report_digest) = 64),
    format TEXT NOT NULL CHECK (format IN ('lcov', 'cobertura')),
    byte_length INTEGER NOT NULL CHECK (byte_length BETWEEN 1 AND 8388608),
    claimed_sha TEXT,
    snapshot_digest TEXT,
    declared_scope TEXT NOT NULL,
    producer TEXT NOT NULL,
    producer_version TEXT NOT NULL,
    ci_ref TEXT NOT NULL,
    expected_revision INTEGER CHECK (expected_revision > 0),
    status TEXT NOT NULL,
    reason TEXT,
    received_at INTEGER NOT NULL DEFAULT (unixepoch()),
    expires_at INTEGER NOT NULL DEFAULT (unixepoch() + 86400),
    CHECK (claimed_sha IS NOT NULL OR snapshot_digest IS NOT NULL),
    UNIQUE (project_generation, token_id, idempotency_key)
) STRICT;
CREATE INDEX coverage_receipts_pending ON coverage_receipts (expires_at, project_generation) WHERE status = 'pending';
CREATE INDEX coverage_receipts_object ON coverage_receipts (report_digest) WHERE status = 'pending';

-- The restored parent resolves the references. Clear SQLite's deferred drop counters
-- only after checking the rebuilt schema and data under the same write transaction.
INSERT INTO coverage_migration_guard SELECT NOT EXISTS (SELECT 1 FROM pragma_foreign_key_check);
PRAGMA defer_foreign_keys = OFF;
DROP TABLE coverage_migration_guard;
