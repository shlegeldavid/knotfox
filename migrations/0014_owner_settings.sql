ALTER TABLE projects ADD COLUMN settings_revision INTEGER NOT NULL DEFAULT 0 CHECK(settings_revision >= 0);
ALTER TABLE projects ADD COLUMN owner_policy TEXT NOT NULL DEFAULT '{}' CHECK(length(owner_policy) <= 16384);
ALTER TABLE tokens ADD COLUMN issued_at INTEGER;

CREATE TABLE owner_issue_operations (
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 32),
    session_id TEXT NOT NULL REFERENCES owner_sessions(id) ON DELETE CASCADE,
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    token_id TEXT REFERENCES tokens(id),
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX owner_issue_operations_session ON owner_issue_operations(session_id, expires_at);
