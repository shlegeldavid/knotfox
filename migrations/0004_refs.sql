CREATE TABLE git_refs (
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    ref TEXT NOT NULL,
    sha TEXT,
    generation INTEGER NOT NULL CHECK (generation > 0),
    PRIMARY KEY (project_generation, ref)
) STRICT;

ALTER TABLE runs ADD COLUMN git_ref TEXT;
ALTER TABLE runs ADD COLUMN git_sha TEXT;
ALTER TABLE runs ADD COLUMN git_generation INTEGER;
ALTER TABLE runs ADD COLUMN git_depth INTEGER;

CREATE INDEX runs_ref_history ON runs(project_generation, git_ref, created_at, id);

CREATE TABLE snapshot_git_proofs (
    snapshot_id TEXT PRIMARY KEY NOT NULL REFERENCES snapshots(id),
    ref TEXT NOT NULL,
    sha TEXT NOT NULL,
    verified_scope TEXT NOT NULL,
    profile_digest TEXT NOT NULL
) STRICT;
