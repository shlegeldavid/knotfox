CREATE TABLE snapshot_blobs (
    digest TEXT PRIMARY KEY,
    bytes INTEGER NOT NULL CHECK (bytes > 0)
) STRICT;

CREATE TABLE snapshots (
    id TEXT PRIMARY KEY,
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    digest TEXT NOT NULL REFERENCES snapshot_blobs(digest),
    UNIQUE (project_generation, digest)
) STRICT;
