ALTER TABLE projects ADD COLUMN ref_authorization INTEGER NOT NULL DEFAULT 1 CHECK(ref_authorization > 0);

CREATE TABLE comparison_refs (
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    ref TEXT NOT NULL,
    PRIMARY KEY (project_generation, ref)
) STRICT;

CREATE TABLE run_lineage (
    run_id TEXT PRIMARY KEY,
    project_generation TEXT NOT NULL,
    authorization INTEGER NOT NULL CHECK(authorization > 0),
    ref TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('default', 'comparison_only')),
    canonical_scope TEXT NOT NULL CHECK(length(canonical_scope) = 64),
    capsule TEXT NOT NULL CHECK(length(CAST(capsule AS BLOB)) <= 2101248),
    FOREIGN KEY (run_id, project_generation) REFERENCES runs(id, project_generation)
) STRICT;

CREATE TABLE project_baseline_history (
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    revision INTEGER NOT NULL CHECK(revision > 0),
    run_id TEXT NOT NULL,
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
    evidence_digest TEXT NOT NULL CHECK(length(evidence_digest) = 64),
    admission_sequence INTEGER NOT NULL,
    PRIMARY KEY (project_generation, revision),
    FOREIGN KEY (run_id, project_generation) REFERENCES runs(id, project_generation)
) STRICT;

CREATE TABLE project_baselines (
    project_generation TEXT PRIMARY KEY,
    revision INTEGER NOT NULL,
    FOREIGN KEY (project_generation, revision)
        REFERENCES project_baseline_history(project_generation, revision)
) STRICT;

CREATE TABLE run_baselines (
    run_id TEXT PRIMARY KEY,
    project_generation TEXT NOT NULL,
    revision INTEGER,
    authorization INTEGER CHECK(authorization > 0),
    FOREIGN KEY (run_id, project_generation) REFERENCES runs(id, project_generation),
    FOREIGN KEY (project_generation, revision)
        REFERENCES project_baseline_history(project_generation, revision)
) STRICT;

CREATE TABLE finalized_candidates (
    run_id TEXT PRIMARY KEY,
    project_generation TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK(attempt >= 0),
    authorization INTEGER NOT NULL CHECK(authorization > 0),
    promotion TEXT,
    FOREIGN KEY (run_id, project_generation) REFERENCES runs(id, project_generation)
) STRICT;
