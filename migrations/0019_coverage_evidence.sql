CREATE TABLE coverage_normalized_evidence (
    digest TEXT PRIMARY KEY NOT NULL CHECK (length(digest) = 64),
    payload BLOB NOT NULL CHECK (length(payload) BETWEEN 1 AND 41943552)
) STRICT;

CREATE TABLE coverage_evidence (
    evidence_id TEXT PRIMARY KEY NOT NULL CHECK (length(evidence_id) = 64),
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    snapshot_digest TEXT NOT NULL REFERENCES snapshot_blobs(digest),
    canonical_scope TEXT NOT NULL,
    receipt_id TEXT NOT NULL REFERENCES coverage_receipts(receipt_id),
    normalized_digest TEXT NOT NULL REFERENCES coverage_normalized_evidence(digest),
    input_digest TEXT NOT NULL CHECK (length(input_digest) = 64),
    selection_revision INTEGER NOT NULL CHECK (selection_revision > 0),
    digest_algorithm TEXT NOT NULL DEFAULT 'sha256' CHECK (digest_algorithm = 'sha256'),
    payload TEXT NOT NULL CHECK (length(CAST(payload AS BLOB)) BETWEEN 1 AND 16384),
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    UNIQUE (project_generation, snapshot_digest, canonical_scope, input_digest),
    UNIQUE (project_generation, snapshot_digest, canonical_scope, selection_revision),
    UNIQUE (project_generation, snapshot_digest, canonical_scope, evidence_id, selection_revision)
) STRICT;
CREATE INDEX coverage_evidence_normalized ON coverage_evidence (normalized_digest);

CREATE TABLE coverage_selection (
    project_generation TEXT NOT NULL,
    snapshot_digest TEXT NOT NULL,
    canonical_scope TEXT NOT NULL,
    selection_revision INTEGER NOT NULL CHECK (selection_revision > 0),
    evidence_id TEXT NOT NULL,
    PRIMARY KEY (project_generation, snapshot_digest, canonical_scope),
    FOREIGN KEY (project_generation, snapshot_digest, canonical_scope, evidence_id, selection_revision)
        REFERENCES coverage_evidence (project_generation, snapshot_digest, canonical_scope, evidence_id, selection_revision)
) STRICT;

ALTER TABLE coverage_receipts ADD COLUMN evidence_id TEXT REFERENCES coverage_evidence(evidence_id);
ALTER TABLE coverage_receipts ADD COLUMN selection_revision INTEGER CHECK (selection_revision > 0);
ALTER TABLE coverage_receipts ADD COLUMN retained_evidence_id TEXT REFERENCES coverage_evidence(evidence_id);
ALTER TABLE coverage_receipts ADD COLUMN resolved_at INTEGER;
ALTER TABLE coverage_receipts ADD COLUMN matched_snapshot_digest TEXT REFERENCES snapshot_blobs(digest);
ALTER TABLE coverage_receipts ADD COLUMN canonical_scope TEXT;
ALTER TABLE coverage_receipts ADD COLUMN attempt_measurement TEXT
    CHECK (length(CAST(attempt_measurement AS BLOB)) <= 16384);
CREATE INDEX coverage_receipts_matching ON coverage_receipts (receipt_id) WHERE status = 'pending';
CREATE INDEX coverage_run_source ON runs (project_generation, git_ref, git_sha, snapshot_digest)
    WHERE git_sha IS NOT NULL;
CREATE INDEX coverage_snapshot_source ON snapshot_git_proofs (ref, sha);
CREATE INDEX coverage_receipts_explanation ON coverage_receipts
    (project_generation, matched_snapshot_digest, canonical_scope, received_at DESC, receipt_id DESC);
CREATE INDEX coverage_receipts_attempt_quota ON coverage_receipts (project_generation)
    WHERE attempt_measurement IS NOT NULL;
