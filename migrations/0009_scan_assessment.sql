-- A verified scan uses the original bounded, content-checked run asset for
-- its normalized payload. The assessment index is independent of scan reuse.
CREATE UNIQUE INDEX run_generation_identity ON runs(id, project_generation);

CREATE TABLE scan_evidence (
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    scan_key TEXT NOT NULL CHECK(length(scan_key) = 64),
    input_key TEXT NOT NULL CHECK(length(input_key) = 64),
    source_run TEXT NOT NULL,
    digest TEXT NOT NULL CHECK(length(digest) = 64),
    bytes INTEGER NOT NULL CHECK(bytes > 0 AND bytes <= 67108864),
    PRIMARY KEY(project_generation, scan_key, digest),
    FOREIGN KEY (source_run, project_generation) REFERENCES runs(id, project_generation)
) STRICT;

CREATE INDEX evidence_inputs ON scan_evidence(project_generation, input_key);

CREATE TABLE run_assessments (
    run_id TEXT PRIMARY KEY,
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    assessment_id TEXT NOT NULL CHECK(length(assessment_id) = 64),
    input_key TEXT NOT NULL CHECK(length(input_key) = 64),
    scan_digest TEXT NOT NULL CHECK(length(scan_digest) = 64),
    projection TEXT CHECK(length(CAST(projection AS BLOB)) <= 8388608),
    projection_digest TEXT CHECK(length(projection_digest) = 64),
    CHECK ((projection IS NULL) = (projection_digest IS NULL)),
    FOREIGN KEY (run_id, project_generation) REFERENCES runs(id, project_generation)
) STRICT;

CREATE INDEX assessment_inputs ON run_assessments(project_generation, input_key);
