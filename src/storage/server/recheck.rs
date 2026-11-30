//! Bounded retries of the exact baseline snapshot on the durable run queue.

use super::*;
use serde::{Deserialize, Serialize};
use crate::{
    application::local_baseline::compatible,
    assessment::{BaselineEvidence, BaselineEvidenceStatus, CoverageMeasurement, CoverageSource, TestCoverage},
    sources::git_lineage::Evidence,
};

const ASSESSMENT_INVALID: Error = Error("assessment_invalid");

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
pub(super) struct RevisionInputs {
    #[sqlx(flatten)]
    pub(super) pin: projection::AssessmentPin,
    git_sha: Option<String>,
    snapshot_digest: String,
    scan_digest: String,
}

impl RevisionInputs {
    pub(super) async fn read<'a>(
        executor: impl sqlx::SqliteExecutor<'a>, generation: &str, run: &str,
    ) -> Result<Option<Self>> {
        sqlx::query_as("SELECT * FROM assessment_revision_inputs WHERE project_generation = ? AND run_id = ?")
            .bind(generation).bind(run).fetch_optional(executor).await.map_err(|_| FAILED)
    }

}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct RevisionPayload {
    pub(super) assessment: Assessment,
    pub(super) coverage: TestCoverage,
}

#[derive(sqlx::FromRow)]
struct StoredRevision {
    baseline_evidence_id: String,
    baseline_candidate_id: Option<String>,
    baseline_revision: Option<i64>,
    coverage_evidence_id: String,
    selection_revision: i64,
    canonical_scope: String,
    snapshot_digest: String,
    scan_digest: String,
    git_sha: Option<String>,
    payload: String,
    payload_digest: String,
}

#[derive(sqlx::FromRow)]
struct CoverageRecord {
    input_digest: String,
    normalized_digest: String,
    payload: String,
    producer: String,
    producer_version: String,
    receipt_id: String,
    token_id: String,
}

fn baseline_revision(assessment: &Assessment) -> Option<i64> {
    match &assessment.baseline {
        BaselineEvidence::Selected { revision, .. } => i64::try_from(*revision).ok(),
        BaselineEvidence::PullRequest { observation_revision, .. } => Some(*observation_revision),
        BaselineEvidence::Absent => None,
    }
}

impl SnapshotStorage {
    async fn revision_coverage(
        &self, generation: &str, original: &RunReport, sha: Option<&str>, scope: &str,
        evidence_id: &str, revision: i64,
    ) -> Result<TestCoverage> {
        let record: CoverageRecord = sqlx::query_as(
            "SELECT e.input_digest, e.normalized_digest, e.payload, q.producer, q.producer_version,
                    e.receipt_id, q.token_id
             FROM coverage_evidence e JOIN coverage_receipts q ON q.receipt_id = e.receipt_id
                 AND q.project_generation = e.project_generation AND q.evidence_id = e.evidence_id
             WHERE e.project_generation = ? AND e.snapshot_digest = ? AND e.canonical_scope = ?
                 AND e.evidence_id = ? AND e.selection_revision = ?",
        ).bind(generation).bind(&original.snapshot_digest).bind(scope).bind(evidence_id).bind(revision)
            .fetch_optional(&self.store.pool).await.map_err(|_| FAILED)?.ok_or(ASSESSMENT_INVALID)?;
        let input = digest_parts(&[b"coverage-input:v1", record.payload.as_bytes(), record.normalized_digest.as_bytes(),
            record.producer.as_bytes(), record.producer_version.as_bytes()]);
        if input != record.input_digest || evidence_id != digest_parts(&[b"coverage-evidence:v1",
            input.as_bytes(), record.receipt_id.as_bytes(), record.token_id.as_bytes()])
        {
            return Err(ASSESSMENT_INVALID);
        }
        let value: coverage::CoverageEvidence = serde_json::from_str(&record.payload).map_err(|_| ASSESSMENT_INVALID)?;
        let source = value.source_proof;
        if value.project_generation != generation || value.snapshot_digest != original.snapshot_digest
            || value.canonical_scope != scope || value.schema_version != 1
            || source.manifest_version != original.scope.manifest_version
            || source.verified_scope != original.scope.content_digest(source.manifest_version)?
            || source.dirty != original.dirty
            || !matches!(value.status.as_str(), "available" | "partial")
            || value.verified_sha.as_ref().is_some_and(|verified|
                verified != &original.base || sha.is_some_and(|sha| sha != verified)
                    || source.git_ref.as_deref() != Some(scope) || original.dirty)
            || (scope.starts_with("refs/pull/") && value.verified_sha.as_deref() != sha)
        {
            return Err(ASSESSMENT_INVALID);
        }
        let reason = if value.status == "partial" { "coverage_partial" } else { "coverage_verified" };
        Ok(TestCoverage { status: value.status, reason: reason.into(), measurement: Some(CoverageMeasurement {
            evidence_id: evidence_id.into(), input_digest: input, normalized_digest: record.normalized_digest,
            report_digest: value.report_digest, selection_revision: revision, canonical_scope: value.canonical_scope,
            scope_digest: value.scope_digest, measured_files_digest: value.measured_files_digest,
            mapping_rules_digest: value.mapping_rules_digest, files_mapped: value.files_mapped,
            files_reported: value.files_reported, lines_covered: value.lines_covered, lines_total: value.lines_total,
            lines_reason: value.lines_reason, branches_covered: value.branches_covered, branches_total: value.branches_total,
            branches_reason: value.branches_reason, verified_sha: value.verified_sha, snapshot_digest: value.snapshot_digest,
            source_proof: CoverageSource { kind: source.kind, snapshot_id: source.snapshot_id, git_ref: source.git_ref,
                source_role: source.source_role, manifest_version: source.manifest_version,
                verified_scope: source.verified_scope, dirty: source.dirty },
            parser_version: value.parser_version, mapping_version: value.mapping_version,
        }) })
    }

    async fn revision_baseline(
        &self, auth: &AuthContext, original: &RunReport, parent_id: &str, candidate: bool,
    ) -> Result<Assessment> {
        let parent = if candidate {
            self.read_derived_assessment(auth, &original.run_id, parent_id, original).await?
        } else {
            original.assessment.as_ref().filter(|assessment| assessment.id == parent_id)
                .cloned().ok_or(ASSESSMENT_INVALID)?
        };
        match &parent.baseline {
            BaselineEvidence::Selected { revision, run_id, snapshot_digest, status, .. } => {
                let base = baseline::for_run(&self.store.pool, &auth.generation, &original.run_id)
                    .await?.ok_or(ASSESSMENT_INVALID)?;
                if i64::try_from(*revision).ok() != Some(base.revision) || run_id != &base.run_id
                    || snapshot_digest != &base.snapshot_digest
                {
                    return Err(ASSESSMENT_INVALID);
                }
                if let BaselineEvidenceStatus::Ready { scan, recheck_run_id } = status {
                    let proven: bool = if let Some(job) = recheck_run_id {
                        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM baseline_rechecks b
                            JOIN runs r ON r.id = b.job_run AND r.project_generation = b.project_generation
                                AND r.state = 'completed'
                            JOIN run_assessments a ON a.run_id = r.id AND a.project_generation = r.project_generation
                            WHERE b.project_generation = ? AND b.revision = ? AND b.job_run = ?
                                AND b.evidence_digest = ? AND a.scan_digest = b.evidence_digest
                                AND r.snapshot_digest = ?)")
                            .bind(&auth.generation).bind(base.revision).bind(job).bind(&scan.digest)
                            .bind(snapshot_digest).fetch_one(&self.store.pool).await.map_err(|_| FAILED)?
                    } else {
                        scan.digest == base.evidence_digest
                    };
                    if !proven { return Err(ASSESSMENT_INVALID); }
                }
            }
            BaselineEvidence::PullRequest { number, episode, observation_revision, merge_base_sha, .. } => {
                let proven = github::pull_baseline(self, &auth.generation, &original.run_id).await?
                    .is_some_and(|value| value.number == *number && value.episode == *episode
                        && value.revision == *observation_revision && value.merge_base == *merge_base_sha);
                if candidate || !proven { return Err(ASSESSMENT_INVALID); }
                if let Some((run, snapshot, BaselineEvidenceStatus::Ready { scan, .. })) = parent.baseline.comparison_base() {
                    let proven: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM runs r JOIN run_assessments a
                        ON a.run_id = r.id AND a.project_generation = r.project_generation
                        WHERE r.project_generation = ? AND r.id = ? AND r.git_sha = ? AND r.snapshot_digest = ?
                            AND a.scan_digest = ? AND r.state = 'completed' AND r.completeness = 'complete')")
                        .bind(&auth.generation).bind(run).bind(merge_base_sha).bind(snapshot).bind(&scan.digest)
                        .fetch_one(&self.store.pool).await.map_err(|_| FAILED)?;
                    if !proven { return Err(ASSESSMENT_INVALID); }
                }
            }
            BaselineEvidence::Absent if candidate => return Err(ASSESSMENT_INVALID),
            BaselineEvidence::Absent => {}
        }
        Ok(parent)
    }

    pub(super) async fn read_assessment_revision(
        &self, auth: &AuthContext, id: &str, original: &RunReport,
    ) -> Result<Option<RevisionPayload>> {
        let record: Option<StoredRevision> = sqlx::query_as(
            "SELECT v.*, r.git_sha FROM assessment_revisions v JOIN runs r
               ON r.id = v.run_id AND r.project_generation = v.project_generation
              WHERE v.project_generation = ? AND v.run_id = ? AND v.assessment_id = ?",
        ).bind(&auth.generation).bind(&original.run_id).bind(id)
            .fetch_optional(&self.store.pool).await.map_err(|_| FAILED)?;
        let Some(record) = record else { return Ok(None); };
        if record.snapshot_digest != original.snapshot_digest
            || original.assessment.as_ref().is_none_or(|value| value.scan_evidence.digest != record.scan_digest)
            || record.git_sha.as_ref().is_some_and(|sha| sha != &original.base || original.dirty)
            || record.payload.len() > 8 << 20
            || digest_parts(&[b"server-assessment-revision:v1", record.payload.as_bytes()]) != record.payload_digest
        {
            return Err(ASSESSMENT_INVALID);
        }
        let stored: RevisionPayload = serde_json::from_str(&record.payload).map_err(|_| ASSESSMENT_INVALID)?;
        let parent = self.revision_baseline(auth, original, &record.baseline_evidence_id,
            record.baseline_candidate_id.is_some()).await?;
        let coverage = self.revision_coverage(&auth.generation, original, record.git_sha.as_deref(),
            &record.canonical_scope, &record.coverage_evidence_id, record.selection_revision).await?;
        if baseline_revision(&parent) != record.baseline_revision
            || stored.coverage != coverage || stored.assessment.id != id
            || stored.assessment != parent.with_coverage(&original.run_id, &coverage)?
        {
            return Err(ASSESSMENT_INVALID);
        }
        Ok(Some(stored))
    }

    pub(super) async fn publish_assessment_revision(
        self: &Arc<Self>, auth: &AuthContext, original: &PublishedReport, inputs: &RevisionInputs,
    ) -> Result<bool> {
        let run = &original.report.run_id;
        let pin = &inputs.pin;
        let (Some(original_id), Some(evidence), Some(revision), Some(scope)) =
            (&pin.original, &pin.coverage_evidence_id, pin.selection_revision, &pin.canonical_scope)
        else { return Err(ASSESSMENT_INVALID); };
        if original.report.snapshot_digest != inputs.snapshot_digest
            || original.report.assessment.as_ref().is_none_or(|value|
                &value.id != original_id || value.scan_evidence.digest != inputs.scan_digest)
            || inputs.git_sha.as_ref().is_some_and(|sha| sha != &original.report.base || original.report.dirty)
        {
            return Err(ASSESSMENT_INVALID);
        }
        let parent_id = pin.derived.as_deref().unwrap_or(original_id);
        let parent = self.revision_baseline(auth, &original.report, parent_id, pin.derived.is_some()).await?;
        if pin.derived.is_some() && !pin.confirmed_recheck(&parent) { return Err(ASSESSMENT_INVALID); }
        let coverage = self.revision_coverage(&auth.generation, &original.report, inputs.git_sha.as_deref(),
            scope, evidence, revision).await?;
        let baseline_revision = baseline_revision(&parent);
        let assessment = parent.with_coverage(run, &coverage)?;
        let id = assessment.id.clone();
        let payload = serde_json::to_string(&RevisionPayload { assessment, coverage }).map_err(|_| FAILED)?;
        let limit = self.config.limits.report_bytes.min(REPORT_LIMIT as u64);
        if payload.len() > 8 << 20 || (original.body.bytes.len() as u64).saturating_add(payload.len() as u64) > limit {
            return Err(Error("report_limit"));
        }
        let checksum = digest_parts(&[b"server-assessment-revision:v1", payload.as_bytes()]);
        let storage = self.clone();
        let free = blocking(move || storage.volume_space()).await;
        let _gate = self.publish.lock().await;
        let mut tx = self.store.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        if RevisionInputs::read(&mut *tx, &auth.generation, run).await?.as_ref() != Some(inputs) {
            return Ok(false);
        }
        let _reservation = self.reserve_report(&mut tx, &auth.generation, 0, payload.len() as u64, free).await?;
        sqlx::query("INSERT INTO assessment_revisions (project_generation, run_id, assessment_id,
            scan_digest, snapshot_digest, baseline_evidence_id, baseline_candidate_id, baseline_revision,
            coverage_evidence_id, selection_revision, canonical_scope, payload, payload_digest)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(&auth.generation).bind(run).bind(id).bind(&inputs.scan_digest).bind(&inputs.snapshot_digest)
            .bind(parent_id).bind(&pin.derived).bind(baseline_revision).bind(evidence).bind(revision)
            .bind(scope).bind(payload).bind(checksum).execute(&mut *tx).await.map_err(|_| FAILED)?;
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(true)
    }

    async fn reconcile_assessment_revisions(self: &Arc<Self>) -> Result<()> {
        let cursor = self.assessment_cursor.load(Ordering::Relaxed);
        let pending: Option<(String, String, String, i64)> = sqlx::query_as(
            "SELECT project_generation, run_id, project, admission_sequence FROM assessment_revision_inputs
             WHERE coverage_evidence_id IS NOT NULL AND coverage_assessment IS NULL AND admission_sequence > ?
             ORDER BY admission_sequence LIMIT 1",
        ).bind(cursor).fetch_optional(&self.store.pool).await.map_err(|_| FAILED)?;
        let Some((generation, run, project, position)) = pending else {
            self.assessment_cursor.store(0, Ordering::Relaxed);
            return Ok(());
        };
        self.assessment_cursor.store(position, Ordering::Relaxed);
        let auth = AuthContext::new(String::new(), project, generation.clone(), 0);
        let Some(inputs) = RevisionInputs::read(&self.store.pool, &generation, &run).await? else { return Ok(()); };
        if inputs.pin.needs_composition() {
            let result = async {
                let original = self.original_report(&auth, &run).await?;
                self.publish_assessment_revision(&auth, &original, &inputs).await
            }.await;
            match result {
                Ok(_) | Err(Error("results_busy" | "storage_quota" | "assessment_invalid" | "report_limit")) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

pub(super) enum Resolution {
    Ready { report: Box<RunReport>, lineage: Option<Evidence>, replacement: Option<String> },
    Pending,
    Unavailable(String),
}

impl Resolution {
    fn unavailable(reason: &str) -> Self {
        Self::Unavailable(reason.into())
    }
}

#[derive(sqlx::FromRow)]
struct Ready {
    head: String,
    project_generation: String,
    project: String,
    revision: i64,
    finding_max_count: u32,
    finding_max_bytes: u32,
}

fn key(
    generation: &str, revision: i64, snapshot: &str, tools: &str, profile: &str,
    retention: crate::findings::Retention,
) -> String {
    digest_parts(&[b"server-baseline-recheck:v1", generation.as_bytes(),
        &revision.to_be_bytes(), snapshot.as_bytes(), tools.as_bytes(), profile.as_bytes(),
        &(retention.max_count as u64).to_be_bytes(), &(retention.max_bytes as u64).to_be_bytes()])
}

#[derive(sqlx::FromRow)]
struct Pending {
    id: String,
    project_generation: String,
    snapshot_id: String,
    snapshot_digest: String,
    project: String,
    head: String,
    head_snapshot_id: String,
    head_snapshot: String,
    target_profile: String,
    policy: Option<String>,
    policy_digest: Option<String>,
    tools: String,
    finding_max_count: u32,
    finding_max_bytes: u32,
}

pub(super) async fn track(
    tx: &mut sqlx::SqliteConnection, generation: &str, run: &str, assessment: &Assessment,
) -> Result<()> {
    let BaselineEvidence::Selected {
        revision, snapshot_digest, target_toolchain, target_profile,
        status: BaselineEvidenceStatus::Pending, ..
    } = &assessment.baseline else { return Ok(()); };
    let revision = i64::try_from(*revision).map_err(|_| FAILED)?;
    let (count, bytes): (u32, u32) = sqlx::query_as(
        "SELECT finding_max_count, finding_max_bytes FROM runs WHERE id = ? AND project_generation = ?",
    ).bind(run).bind(generation).fetch_one(&mut *tx).await.map_err(|_| FAILED)?;
    let retention = crate::findings::Retention { max_count: count as usize, max_bytes: bytes as usize };
    let id = key(generation, revision, snapshot_digest, target_toolchain, target_profile, retention);
    sqlx::query(
        "INSERT INTO baseline_rechecks (id, project_generation, revision, snapshot_id,
                                        target_toolchain, target_profile)
         SELECT ?1, h.project_generation, h.revision, h.snapshot_id, ?2, ?3
         FROM project_baseline_history h JOIN snapshots s
           ON s.id = h.snapshot_id AND s.project_generation = h.project_generation
         WHERE h.project_generation = ?4 AND h.revision = ?5 AND s.digest = ?6
         ON CONFLICT(id) DO NOTHING",
    ).bind(&id).bind(target_toolchain).bind(target_profile).bind(generation)
        .bind(revision).bind(snapshot_digest)
        .execute(&mut *tx).await.map_err(|_| FAILED)?;
    sqlx::query(
        "INSERT INTO baseline_recheck_candidates (run_id, project_generation, recheck_id)
         VALUES (?, ?, ?)",
    ).bind(run).bind(generation).bind(id).execute(tx).await.map_err(|_| FAILED)?;
    Ok(())
}

pub(super) async fn finish_job(
    tx: &mut sqlx::SqliteConnection, run: &str, evidence: Option<&str>, reason: Option<&str>,
) -> Result<()> {
    let failure = match reason {
        Some("baseline_snapshot_unavailable") => "baseline_snapshot_unavailable",
        Some("analysis_identity_changed") => "baseline_recheck_identity_changed",
        _ => "baseline_recheck_incomplete",
    };
    sqlx::query(
        "UPDATE baseline_rechecks SET evidence_digest = ?1, failure = CASE WHEN ?1 IS NULL
             THEN ?3 ELSE NULL END
         WHERE job_run = ?2 AND evidence_digest IS NULL AND failure IS NULL",
    ).bind(evidence).bind(run).bind(failure).execute(tx).await.map_err(|_| FAILED)?;
    Ok(())
}

impl SnapshotStorage {
    pub(super) async fn resolve_baseline(
        self: &Arc<Self>, auth: &AuthContext, baseline: &baseline::Baseline, head: &RunReport,
        original: Option<(RunReport, Option<Evidence>)>, retention: crate::findings::Retention,
    ) -> Result<Resolution> {
        let Some((original, lineage)) = original else {
            return Ok(Resolution::unavailable("baseline_evidence_unavailable"));
        };
        if compatible(&original, head) {
            return Ok(Resolution::Ready { report: Box::new(original), lineage, replacement: None });
        }
        if original.scope.manifest_version != head.scope.manifest_version {
            return Ok(Resolution::unavailable("baseline_scope_incompatible"));
        }
        if head.completeness != "complete" || head.finding_coverage().result_loss {
            return Ok(Resolution::unavailable("baseline_incompatible"));
        }
        let Some(policy) = &head.effective_policy else {
            return Ok(Resolution::unavailable("baseline_incompatible"));
        };
        let id = key(&auth.generation, baseline.revision, &baseline.snapshot_digest,
            &head.toolchain_digest, &policy.scan_digest, retention);
        let candidate: Option<(Option<String>, Option<String>, Option<String>, Option<String>)> =
            sqlx::query_as(
                "SELECT b.job_run, b.evidence_digest, b.failure, r.state
                 FROM baseline_rechecks b LEFT JOIN runs r ON r.id = b.job_run
                   AND r.project_generation = b.project_generation
                 WHERE b.id = ? AND b.project_generation = ?",
            ).bind(id).bind(&auth.generation).fetch_optional(&self.store.pool).await.map_err(|_| FAILED)?;
        match candidate {
            Some((_, _, Some(reason), _)) => Ok(Resolution::Unavailable(reason)),
            Some((Some(job), Some(digest), None, Some(state))) if state == "completed" => {
                let base = match self.original_report(auth, &job).await {
                    Ok(base) => base.report,
                    Err(Error("results_busy")) => return Err(Error("results_busy")),
                    Err(_) => return Ok(Resolution::unavailable("baseline_recheck_evidence_unavailable")),
                };
                if base.snapshot_digest != baseline.snapshot_digest
                    || base.completeness != "complete" || base.finding_coverage().result_loss
                    || ScanEvidence::identity(&base)?.digest != digest
                {
                    return Ok(Resolution::unavailable("baseline_recheck_evidence_unavailable"));
                }
                if !compatible(&base, head) {
                    return Ok(Resolution::unavailable("baseline_recheck_incompatible"));
                }
                Ok(Resolution::Ready { report: Box::new(base), lineage, replacement: Some(job) })
            }
            Some((_, _, None, Some(state))) if matches!(state.as_str(), "completed" | "failed" | "cancelled") =>
                Ok(Resolution::unavailable("baseline_recheck_incomplete")),
            _ => Ok(Resolution::Pending),
        }
    }

    pub(crate) async fn publish_baseline_reassessment(
        self: &Arc<Self>, stop: &Arc<AtomicBool>,
    ) -> Result<()> {
        if let Err(error) = self.reconcile_assessment_revisions().await { self.note_failure(error); }
        let next: Option<Ready> = sqlx::query_as(
            "SELECT c.run_id AS head, c.project_generation, p.id AS project, b.revision,
                    h.finding_max_count, h.finding_max_bytes
             FROM baseline_recheck_candidates c JOIN baseline_rechecks b ON b.id = c.recheck_id
             JOIN runs h ON h.id = c.run_id AND h.project_generation = c.project_generation
             JOIN run_baselines a ON a.run_id = h.id AND a.project_generation = c.project_generation
             LEFT JOIN run_lineage l ON l.run_id = h.id AND l.project_generation = c.project_generation
             JOIN projects p ON p.generation = c.project_generation AND p.active = 1
             JOIN tokens t ON t.id = h.principal_id AND t.project_generation = c.project_generation
             LEFT JOIN runs job ON job.id = b.job_run AND job.project_generation = c.project_generation
             WHERE c.derived_id IS NULL AND c.failure IS NULL AND t.revoked = 0
               AND (COALESCE(a.authorization, l.authorization) IS NULL
                    OR COALESCE(a.authorization, l.authorization) = p.ref_authorization)
               AND (b.failure IS NOT NULL OR job.state IN ('completed', 'failed', 'cancelled'))
             ORDER BY h.admission_sequence, h.id LIMIT 1",
        ).fetch_optional(&self.store.pool).await.map_err(|_| FAILED)?;
        let Some(next) = next else { return Ok(()); };
        let Ready { head, project_generation: generation, project, revision,
            finding_max_count, finding_max_bytes } = next;
        let auth = AuthContext::new(String::new(), project, generation.clone(), 0);
        let original = match self.original_report(&auth, &head).await {
            Ok(original) => original,
            Err(Error("results_busy")) => return Ok(()),
            Err(_) => return self.record_projection_failure(
                &generation, &head, "baseline_recheck_original_unavailable",
            ).await,
        };
        let Some(selection) = baseline::for_run(&self.store.pool, &generation, &head).await?
            .filter(|selected| selected.revision == revision) else { return Err(FAILED); };
        let base = match self.baseline_report(&auth, Some(&selection)).await {
            Ok(base) => base,
            Err(Error("results_busy")) => return Ok(()),
            Err(error) => return Err(error),
        };
        let retention = crate::findings::Retention {
            max_count: finding_max_count as usize, max_bytes: finding_max_bytes as usize,
        };
        let resolved = match self.resolve_baseline(&auth, &selection, &original.report, base, retention).await {
            Ok(Resolution::Pending) | Err(Error("results_busy")) => return Ok(()),
            Ok(resolved) => resolved,
            Err(error) => return Err(error),
        };
        let lineage = baseline::source_lineage(&self.store.pool, &generation, &head).await?;
        let original_size = original.body.bytes.len() as u64;
        let assessment = blocking(move || {
            baseline::assessment(&original.report, &selection, &resolved, lineage.as_ref())
        }).await?;
        let payload = serde_json::to_string(&assessment).map_err(|_| FAILED)?;
        let size = payload.len() as u64;
        let max = self.config.limits.report_bytes.min(REPORT_LIMIT as u64);
        // Reserve the whole retained projection and leave room for the derived read.
        if size > 8 << 20 || original_size.saturating_add(size) > max {
            return self.record_projection_failure(&generation, &head, "baseline_recheck_report_limit").await;
        }
        let flag = stop.clone();
        blocking(move || crate::fixture::checkpoint("recheck_before_assessment_publish", &flag)).await?;
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let checksum = digest_parts(&[b"server-baseline-assessment:v1", payload.as_bytes()]);
        let storage = self.clone();
        let free = blocking(move || storage.volume_space()).await;
        let _gate = self.publish.lock().await;
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let mut tx = self.store.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        let _reservation = match self.reserve_report(&mut tx, &generation, 0, size, free).await {
            Ok(reservation) => reservation,
            Err(Error("storage_quota")) => {
                tx.rollback().await.map_err(|_| FAILED)?;
                return self.record_projection_failure(&generation, &head, "baseline_recheck_storage_quota").await;
            }
            Err(error) => return Err(error),
        };
        let updated = sqlx::query(
            "UPDATE baseline_recheck_candidates AS c
             SET derived_id = ?1, payload = ?2, payload_digest = ?3
             WHERE c.run_id = ?4 AND c.project_generation = ?5 AND c.derived_id IS NULL AND c.failure IS NULL
               AND EXISTS(SELECT 1 FROM runs r JOIN tokens t ON t.id = r.principal_id
                 AND t.project_generation = r.project_generation
                 JOIN projects p ON p.generation = r.project_generation
                 JOIN run_baselines a ON a.run_id = r.id AND a.project_generation = r.project_generation
                 LEFT JOIN run_lineage l ON l.run_id = r.id AND l.project_generation = r.project_generation
                 JOIN run_assessments s ON s.run_id = r.id AND s.project_generation = r.project_generation
                 JOIN baseline_rechecks b ON b.id = c.recheck_id AND b.project_generation = c.project_generation
                 WHERE r.id = c.run_id AND r.project_generation = c.project_generation
                   AND r.state = 'completed' AND r.completeness = 'complete'
                   AND p.active = 1 AND t.revoked = 0 AND a.revision = b.revision
                   AND (COALESCE(a.authorization, l.authorization) IS NULL
                        OR COALESCE(a.authorization, l.authorization) = p.ref_authorization)
                   AND s.scan_digest = ?6 AND (?7 IS NULL OR (b.job_run = ?7 AND b.evidence_digest = ?8)))",
        )
        .bind(&assessment.id).bind(payload).bind(checksum).bind(&head).bind(&generation)
        .bind(&assessment.scan_evidence.digest)
        .bind(match &assessment.baseline {
            BaselineEvidence::Selected { status: BaselineEvidenceStatus::Ready { recheck_run_id, .. }, .. } =>
                recheck_run_id.as_deref(),
            _ => None,
        })
        .bind(match &assessment.baseline {
            BaselineEvidence::Selected { status: BaselineEvidenceStatus::Ready { scan, .. }, .. } =>
                Some(scan.digest.as_str()),
            _ => None,
        })
        .execute(&mut *tx).await.map_err(|_| FAILED)?.rows_affected();
        if updated == 1 {
            let attempt: Option<i64> = sqlx::query_scalar(
                "SELECT attempt FROM finalized_candidates WHERE run_id = ? AND project_generation = ?",
            ).bind(&head).bind(&generation).fetch_optional(&mut *tx).await.map_err(|_| FAILED)?;
            if let Some(attempt) = attempt {
                baseline::promote_finalized(&mut tx, &head, attempt, &assessment).await?;
            }
        }
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(())
    }

    async fn record_projection_failure(&self, generation: &str, head: &str, reason: &str) -> Result<()> {
        sqlx::query("UPDATE baseline_recheck_candidates SET failure = ?
                     WHERE project_generation = ? AND run_id = ? AND derived_id IS NULL")
            .bind(reason).bind(generation).bind(head)
            .execute(&self.store.pool).await.map_err(|_| FAILED)?;
        Ok(())
    }

    pub(crate) async fn enqueue_baseline_recheck(self: &Arc<Self>) -> Result<()> {
        let limits = &self.config.limits;
        let pending: Option<Pending> = sqlx::query_as(
            "SELECT b.id, b.project_generation, b.snapshot_id, s.digest AS snapshot_digest,
                    p.id AS project, r.id AS head, r.snapshot_id AS head_snapshot_id,
                    r.snapshot_digest AS head_snapshot, b.target_profile,
                    r.frozen_policy AS policy, r.frozen_policy_digest AS policy_digest,
                    r.tools_digest AS tools, r.finding_max_count, r.finding_max_bytes
             FROM baseline_rechecks b JOIN baseline_recheck_candidates c ON c.recheck_id = b.id
             JOIN snapshots s ON s.id = b.snapshot_id AND s.project_generation = b.project_generation
             JOIN runs r ON r.id = c.run_id AND r.project_generation = b.project_generation
             JOIN run_baselines a ON a.run_id = r.id AND a.project_generation = b.project_generation
             LEFT JOIN run_lineage l ON l.run_id = r.id AND l.project_generation = b.project_generation
             JOIN projects p ON p.generation = b.project_generation
             JOIN tokens t ON t.id = r.principal_id AND t.project_generation = b.project_generation
             WHERE b.job_run IS NULL AND b.failure IS NULL AND p.active = 1 AND t.revoked = 0
               AND (COALESCE(a.authorization, l.authorization) IS NULL
                    OR COALESCE(a.authorization, l.authorization) = p.ref_authorization)
               AND (SELECT COUNT(*) FROM runs j
                    WHERE j.state IN ('queued', 'running', 'cancelling')) < ?1
               AND (SELECT COUNT(*) FROM runs j WHERE j.project_generation = b.project_generation
                      AND j.state IN ('queued', 'running', 'cancelling')) < ?2
             ORDER BY r.admission_sequence, r.id LIMIT 1",
        ).bind(limits.jobs_global).bind(limits.jobs_project)
            .fetch_optional(&self.store.pool).await.map_err(|_| FAILED)?;
        let Some(pending) = pending else { return Ok(()); };
        let (policy, scan) = match self.recheck_input(&pending).await {
            Ok(input) => input,
            Err(reason) => {
                sqlx::query("UPDATE baseline_rechecks SET failure = ?, snapshot_id = NULL
                             WHERE id = ? AND job_run IS NULL")
                    .bind(reason.0).bind(pending.id).execute(&self.store.pool).await.map_err(|_| FAILED)?;
                return Ok(());
            }
        };
        let (policy_payload, policy_integrity) = policy.encode()?;
        let scan_json = serde_json::to_string(&scan).map_err(|_| FAILED)?;
        let run = random_id()?;
        let storage = self.clone();
        let available = blocking(move || storage.volume_space()).await;
        let _gate = self.publish.lock().await;
        let mut tx = self.store.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        let reserve = limits.report_bytes;
        let mut reservation = match self.reserve_report(
            &mut tx, &pending.project_generation, reserve, reserve, available,
        ).await {
            Ok(reservation) => reservation,
            Err(Error("storage_quota")) => {
                sqlx::query("UPDATE baseline_rechecks SET failure = 'baseline_recheck_storage_quota', snapshot_id = NULL
                             WHERE id = ? AND job_run IS NULL")
                    .bind(pending.id).execute(&mut *tx).await.map_err(|_| FAILED)?;
                tx.commit().await.map_err(|_| FAILED)?;
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let inserted = sqlx::query(
            "INSERT INTO runs (id, project_generation, principal_id, idempotency_key, request_digest,
               snapshot_id, snapshot_digest, profile_digest, tools_digest, max_attempts, timeout_secs,
               state, report_reserved, scan_key, scan_input_key, scan_components, cache_reason,
               finding_max_count, finding_max_bytes, frozen_policy, frozen_policy_digest, admission_sequence)
             SELECT ?1, b.project_generation, h.principal_id, ?2, b.id, b.snapshot_id, ?3,
               h.profile_digest, h.tools_digest, ?4, ?5, 'queued', ?6, ?7, ?8, ?9,
               'baseline_recheck', h.finding_max_count, h.finding_max_bytes, ?10, ?11,
               (SELECT COALESCE(MAX(admission_sequence), 0) + 1 FROM runs)
             FROM baseline_rechecks b JOIN runs h ON h.id = ?12 AND h.project_generation = b.project_generation
             JOIN baseline_recheck_candidates c ON c.run_id = h.id AND c.recheck_id = b.id
             JOIN run_baselines a ON a.run_id = h.id AND a.project_generation = b.project_generation
             LEFT JOIN run_lineage l ON l.run_id = h.id AND l.project_generation = b.project_generation
             JOIN projects p ON p.generation = b.project_generation
             JOIN tokens t ON t.id = h.principal_id AND t.project_generation = b.project_generation
             WHERE b.id = ?13 AND b.job_run IS NULL AND b.failure IS NULL AND p.active = 1 AND t.revoked = 0
               AND (COALESCE(a.authorization, l.authorization) IS NULL
                    OR COALESCE(a.authorization, l.authorization) = p.ref_authorization)
               AND (SELECT COUNT(*) FROM runs j WHERE j.state IN ('queued', 'running', 'cancelling')) < ?14
               AND (SELECT COUNT(*) FROM runs j WHERE j.project_generation = b.project_generation
                      AND j.state IN ('queued', 'running', 'cancelling')) < ?15",
        ).bind(&run).bind(format!("baseline-recheck\\0{run}")).bind(&pending.snapshot_digest)
            .bind(limits.max_attempts).bind(limits.attempt_timeout_secs).bind(reserve as i64)
            .bind(scan.key()).bind(scan.input_key()).bind(scan_json).bind(policy_payload).bind(policy_integrity)
            .bind(pending.head).bind(&pending.id).bind(limits.jobs_global).bind(limits.jobs_project)
            .execute(&mut *tx).await.map_err(|_| FAILED)?.rows_affected();
        if inserted == 0 {
            return Ok(());
        }
        // The durable job takes the snapshot reference from the pending intent.
        sqlx::query("UPDATE baseline_rechecks SET job_run = ?, snapshot_id = NULL
                     WHERE id = ? AND job_run IS NULL")
            .bind(run).bind(pending.id).execute(&mut *tx).await.map_err(|_| FAILED)?;
        tx.commit().await.map_err(|_| FAILED)?;
        reservation.amount = 0;
        Ok(())
    }

    async fn recheck_input(&self, pending: &Pending) -> Result<(FrozenPolicy, ScanComponents)> {
        let policy = FrozenPolicy::decode(pending.policy.as_deref(), pending.policy_digest.as_deref())
            .map_err(|_| Error("baseline_recheck_identity_changed"))?
            .filter(|policy| policy.scan_digest == pending.target_profile)
            .ok_or(Error("baseline_recheck_identity_changed"))?;
        if pending.tools != remote::frozen_tools() {
            return Err(Error("baseline_recheck_identity_changed"));
        }
        let snapshot = self.header(&SnapshotRecord {
            id: pending.snapshot_id.clone(), digest: pending.snapshot_digest.clone(),
        }).await.map_err(|_| Error("baseline_snapshot_unavailable"))?;
        let head = self.header(&SnapshotRecord {
            id: pending.head_snapshot_id.clone(), digest: pending.head_snapshot.clone(),
        }).await.map_err(|_| Error("baseline_snapshot_unavailable"))?;
        if snapshot.version != head.version {
            return Err(Error("baseline_scope_incompatible"));
        }
        let retention = crate::findings::Retention {
            max_count: pending.finding_max_count as usize,
            max_bytes: pending.finding_max_bytes as usize,
        }.validate().map_err(|_| Error("baseline_recheck_identity_changed"))?;
        let scan = ScanComponents::new(
            &pending.project_generation, &pending.project, &pending.snapshot_digest, retention,
        ).with_policy(Some(&policy));
        Ok((policy, scan))
    }
}
