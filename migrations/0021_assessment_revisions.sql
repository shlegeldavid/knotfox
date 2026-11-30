CREATE UNIQUE INDEX assessment_scan_identity
    ON run_assessments (run_id, project_generation, scan_digest);
CREATE UNIQUE INDEX assessment_recheck_identity
    ON baseline_recheck_candidates (run_id, project_generation, derived_id);

CREATE TABLE assessment_revisions (
    project_generation TEXT NOT NULL,
    run_id TEXT NOT NULL,
    assessment_id TEXT NOT NULL CHECK (length(assessment_id) = 64),
    scan_digest TEXT NOT NULL,
    snapshot_digest TEXT NOT NULL,
    baseline_evidence_id TEXT NOT NULL CHECK (length(baseline_evidence_id) = 64),
    baseline_candidate_id TEXT CHECK (baseline_candidate_id = baseline_evidence_id),
    baseline_revision INTEGER,
    coverage_evidence_id TEXT NOT NULL,
    selection_revision INTEGER NOT NULL,
    canonical_scope TEXT NOT NULL,
    payload TEXT NOT NULL CHECK (length(CAST(payload AS BLOB)) BETWEEN 1 AND 8388608),
    payload_digest TEXT NOT NULL CHECK (length(payload_digest) = 64),
    PRIMARY KEY (project_generation, run_id, assessment_id),
    UNIQUE (project_generation, run_id, baseline_evidence_id, coverage_evidence_id),
    FOREIGN KEY (run_id, project_generation, scan_digest)
        REFERENCES run_assessments (run_id, project_generation, scan_digest),
    FOREIGN KEY (run_id, project_generation, baseline_candidate_id)
        REFERENCES baseline_recheck_candidates (run_id, project_generation, derived_id),
    FOREIGN KEY (project_generation, snapshot_digest, canonical_scope, coverage_evidence_id, selection_revision)
        REFERENCES coverage_evidence (project_generation, snapshot_digest, canonical_scope, evidence_id, selection_revision)
) STRICT;

CREATE VIEW assessment_revision_inputs AS
SELECT r.id AS run_id, r.project_generation, p.id AS project, r.admission_sequence,
       r.git_sha, r.snapshot_digest, a.scan_digest, a.assessment_id AS original,
       CASE WHEN b.id IS NOT NULL THEN d.derived_id END AS derived,
       b.revision AS recheck_revision, b.job_run AS recheck_run,
       b.evidence_digest AS recheck_digest,
       s.canonical_scope, s.evidence_id AS coverage_evidence_id, s.selection_revision,
       v.assessment_id AS coverage_assessment
FROM runs r
JOIN projects p ON p.generation = r.project_generation AND p.active = 1
JOIN run_assessments a ON a.run_id = r.id AND a.project_generation = r.project_generation
LEFT JOIN run_baselines f ON f.run_id = r.id AND f.project_generation = r.project_generation
LEFT JOIN project_baselines pb ON pb.project_generation = r.project_generation
LEFT JOIN run_lineage l ON l.run_id = r.id AND l.project_generation = r.project_generation
LEFT JOIN baseline_recheck_candidates d ON d.run_id = r.id
    AND d.project_generation = r.project_generation AND d.derived_id IS NOT NULL AND d.failure IS NULL
LEFT JOIN baseline_rechecks b ON b.id = d.recheck_id AND b.project_generation = d.project_generation
    AND (b.revision = pb.revision OR (b.revision = f.revision AND EXISTS (
        SELECT 1 FROM finalized_candidates c WHERE c.run_id = r.id AND c.project_generation = r.project_generation
            AND c.promotion = 'advanced')))
    AND b.failure IS NULL AND b.evidence_digest IS NOT NULL
    AND EXISTS (SELECT 1 FROM runs j WHERE j.id = b.job_run
                AND j.project_generation = b.project_generation AND j.state = 'completed')
LEFT JOIN coverage_selection s ON s.project_generation = r.project_generation
    AND s.snapshot_digest = r.snapshot_digest AND s.canonical_scope = COALESCE(r.git_ref, l.ref, p.git_ref)
LEFT JOIN assessment_revisions v ON v.project_generation = r.project_generation AND v.run_id = r.id
    AND v.baseline_evidence_id = COALESCE(CASE WHEN b.id IS NOT NULL THEN d.derived_id END, a.assessment_id)
    AND v.coverage_evidence_id = s.evidence_id
WHERE r.state = 'completed';
