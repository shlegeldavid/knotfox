CREATE TABLE projects (
    generation TEXT PRIMARY KEY NOT NULL,
    id TEXT NOT NULL,
    active INTEGER NOT NULL CHECK (active IN (0, 1)),
    git_url TEXT NOT NULL,
    git_ref TEXT NOT NULL,
    git_credential_file TEXT,
    git_allowed_addresses TEXT NOT NULL
) STRICT;

CREATE UNIQUE INDEX projects_active_id ON projects(id) WHERE active = 1;

CREATE TABLE tokens (
    id TEXT PRIMARY KEY NOT NULL,
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    verifier BLOB NOT NULL CHECK (length(verifier) = 32),
    role TEXT NOT NULL CHECK (role IN ('agent', 'ci')),
    scopes INTEGER NOT NULL CHECK (scopes BETWEEN 1 AND 31),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1))
) STRICT;
