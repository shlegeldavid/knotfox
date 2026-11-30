ALTER TABLE runs ADD COLUMN scan_key TEXT;
ALTER TABLE runs ADD COLUMN scan_input_key TEXT;
ALTER TABLE runs ADD COLUMN scan_components TEXT;
ALTER TABLE runs ADD COLUMN cache_reason TEXT;
ALTER TABLE runs ADD COLUMN reused_from TEXT REFERENCES runs(id);
ALTER TABLE runs ADD COLUMN completeness TEXT;
ALTER TABLE runs ADD COLUMN gate TEXT;

CREATE TABLE scan_cache (
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    input_key TEXT NOT NULL,
    scan_key TEXT NOT NULL,
    source_run TEXT NOT NULL REFERENCES runs(id),
    PRIMARY KEY (project_generation, scan_key)
) STRICT;

CREATE INDEX scan_cache_inputs ON scan_cache(project_generation, input_key);

CREATE TABLE git_current (
    project_generation TEXT NOT NULL,
    ref TEXT NOT NULL,
    generation INTEGER NOT NULL,
    sha TEXT NOT NULL,
    admission_sequence INTEGER NOT NULL,
    run_id TEXT NOT NULL REFERENCES runs(id),
    PRIMARY KEY (project_generation, ref),
    FOREIGN KEY (project_generation, ref) REFERENCES git_refs(project_generation, ref)
) STRICT;
