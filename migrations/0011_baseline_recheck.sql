CREATE TABLE baseline_rechecks (
    id TEXT PRIMARY KEY CHECK(length(id) = 64),
    project_generation TEXT NOT NULL,
    revision INTEGER NOT NULL,
    snapshot_id TEXT REFERENCES snapshots(id),
    target_toolchain TEXT NOT NULL CHECK(length(target_toolchain) = 64),
    target_profile TEXT NOT NULL CHECK(length(target_profile) = 64),
    job_run TEXT UNIQUE,
    evidence_digest TEXT CHECK(length(evidence_digest) = 64),
    failure TEXT,
    CHECK (evidence_digest IS NULL OR (job_run IS NOT NULL AND failure IS NULL)),
    CHECK (snapshot_id IS NOT NULL OR job_run IS NOT NULL OR failure IS NOT NULL),
    FOREIGN KEY (project_generation, revision)
        REFERENCES project_baseline_history(project_generation, revision),
    FOREIGN KEY (job_run, project_generation) REFERENCES runs(id, project_generation),
    UNIQUE (project_generation, id)
) STRICT;

CREATE TABLE baseline_recheck_candidates (
    run_id TEXT PRIMARY KEY,
    project_generation TEXT NOT NULL,
    recheck_id TEXT NOT NULL,
    derived_id TEXT CHECK(length(derived_id) = 64),
    payload TEXT CHECK(length(CAST(payload AS BLOB)) <= 8388608),
    payload_digest TEXT CHECK(length(payload_digest) = 64),
    failure TEXT,
    CHECK ((derived_id IS NULL) = (payload IS NULL)),
    CHECK ((derived_id IS NULL) = (payload_digest IS NULL)),
    FOREIGN KEY (run_id, project_generation) REFERENCES runs(id, project_generation),
    FOREIGN KEY (project_generation, recheck_id) REFERENCES baseline_rechecks(project_generation, id)
) STRICT;

CREATE INDEX baseline_recheck_pending ON baseline_recheck_candidates(recheck_id, derived_id);
CREATE INDEX baseline_recheck_derived ON baseline_recheck_candidates(project_generation, derived_id);
