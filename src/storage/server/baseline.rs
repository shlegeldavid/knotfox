//! Project-scoped baseline history and run-local Git evidence.

use super::*;
use crate::{
    Gate,
    assessment::{BaselineEvidence, BaselineEvidenceStatus, comparison},
    sources::git_lineage::{Evidence, RefRole},
};

const INVALID: Error = Error("baseline_invalid");
const CONFLICT: Error = Error("baseline_revision_conflict");
const MAX_REFS: i64 = 32;

#[derive(Clone, Debug, serde::Serialize, sqlx::FromRow)]
pub(crate) struct Baseline {
    pub(crate) revision: i64,
    pub(crate) run_id: String,
    pub(crate) snapshot_id: String,
    pub(crate) snapshot_digest: String,
    pub(crate) evidence_digest: String,
}

pub(crate) struct SourceProof {
    pub(crate) authorization: i64,
    pub(crate) canonical_scope: String,
    pub(crate) evidence: Evidence,
}

pub(crate) struct ConfirmedBaseline<'a> {
    pub(crate) settings: SettingsVersion<'a>,
    pub(crate) sha: &'a str,
    pub(crate) git_ref: Option<&'a str>,
    pub(crate) assessment: &'a str,
}

impl ServerStore {
    pub(crate) async fn comparison_refs(
        &self, project: &str, change: Option<(&str, bool)>,
    ) -> Result<serde_json::Value> {
        self.comparison_refs_checked(project, change, None).await
    }

    pub(crate) async fn comparison_refs_checked(
        &self, project: &str, change: Option<(&str, bool)>, expected: Option<SettingsVersion<'_>>,
    ) -> Result<serde_json::Value> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        if let Some(expected) = expected {
            expected.check(&mut tx, project).await?;
        }
        let (generation, default, mut authorization): (String, String, i64) = sqlx::query_as(
            "SELECT generation, git_ref, ref_authorization FROM projects WHERE id = ? AND active = 1",
        ).bind(project).fetch_optional(&mut *tx).await.map_err(|_| FAILED)?.ok_or(NOT_FOUND)?;
        if let Some((reference, add)) = change {
            if reference == default || !git_remote::valid_comparison_ref(reference) {
                return Err(Error("invalid_git_ref"));
            }
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM comparison_refs WHERE project_generation = ?1 AND ref <> ?2",
            ).bind(&generation).bind(reference).fetch_one(&mut *tx).await.map_err(|_| FAILED)?;
            if add && count >= MAX_REFS {
                return Err(Error("comparison_ref_limit"));
            }
            let sql = if add {
                "INSERT INTO comparison_refs (project_generation, ref) VALUES (?1, ?2) ON CONFLICT DO NOTHING"
            } else {
                "DELETE FROM comparison_refs WHERE project_generation = ?1 AND ref = ?2"
            };
            let changed = sqlx::query(sql).bind(&generation).bind(reference)
                .execute(&mut *tx).await.map_err(|_| FAILED)?.rows_affected();
            if changed != 0 {
                authorization = sqlx::query_scalar(
                    "UPDATE projects SET ref_authorization = ref_authorization + 1,
                        settings_revision = settings_revision + 1
                     WHERE generation = ? RETURNING ref_authorization",
                ).bind(&generation).fetch_one(&mut *tx).await.map_err(|_| FAILED)?;
            }
        }
        let refs: Vec<String> = sqlx::query_scalar(
            "SELECT ref FROM comparison_refs WHERE project_generation = ? ORDER BY ref",
        ).bind(&generation).fetch_all(&mut *tx).await.map_err(|_| FAILED)?;
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(serde_json::json!({"registration": generation, "authorization": authorization,
            "default_ref": default, "comparison_refs": refs}))
    }

    pub(crate) async fn owner_baseline(
        &self, config: &ServerConfig, project: &str, selection: Option<(&str, Option<u64>)>,
    ) -> Result<serde_json::Value> {
        self.owner_baseline_checked(config, project, selection, None).await
    }

    pub(crate) async fn owner_baseline_checked(
        &self, config: &ServerConfig, project: &str, selection: Option<(&str, Option<u64>)>,
        confirmed: Option<ConfirmedBaseline<'_>>,
    ) -> Result<serde_json::Value> {
        let (generation, default): (String, String) = sqlx::query_as(
            "SELECT generation, git_ref FROM projects WHERE id = ? AND active = 1",
        ).bind(project).fetch_optional(&self.pool).await.map_err(|_| FAILED)?.ok_or(NOT_FOUND)?;
        let observed: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM git_refs WHERE project_generation = ? AND ref = ? AND sha IS NOT NULL)",
        ).bind(&generation).bind(&default).fetch_one(&self.pool).await.map_err(|_| FAILED)?;
        if let Some((run, expected)) = selection {
            if !is_hex(run, 32) {
                return Err(INVALID);
            }
            let (path, digest, bytes, source_run, snapshot, scan): (String, String, i64, String, String, String) =
                sqlx::query_as(
                    "SELECT r.report_path, r.report_digest, r.report_bytes, COALESCE(r.reused_from, r.id),
                            r.snapshot_digest, a.scan_digest
                     FROM runs r JOIN run_assessments a ON a.run_id = r.id AND a.project_generation = r.project_generation
                     WHERE r.id = ?1 AND r.project_generation = ?2 AND r.state = 'completed'
                       AND r.completeness = 'complete' AND r.report_path IS NOT NULL
                       AND NOT EXISTS(SELECT 1 FROM baseline_rechecks b WHERE b.job_run = r.id)",
                ).bind(run).bind(&generation).fetch_optional(&self.pool).await.map_err(|_| FAILED)?.ok_or(INVALID)?;
            if confirmed.as_ref().is_some_and(|confirmed| confirmed.settings.generation != generation) {
                return Err(SETTINGS_CONFLICT);
            }
            let expected_sha = confirmed.as_ref().map(|confirmed| confirmed.sha.to_owned());
            let volume = config.data_dir.clone();
            let asset_project = project.to_owned();
            blocking(move || {
                let asset = ReportAsset { path, digest, bytes };
                let (report, _) = SnapshotStorage::read_report_asset(
                    &volume.join("run-reports"), &asset, &source_run, &asset_project, &snapshot,
                )?;
                let snapshot_dir = volume.join("snapshot-blobs").join(&snapshot);
                Snapshot::reopen(&snapshot_dir, &snapshot).map_err(|_| INVALID)?;
                if report.completeness != "complete" || report.finding_coverage().result_loss
                    || expected_sha.as_ref().is_some_and(|sha| report.base != *sha)
                    || ScanEvidence::identity(&report)?.digest != scan
                {
                    return Err(INVALID);
                }
                Ok(())
            }).await?;
            let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
            if let Some(confirmed) = &confirmed {
                confirmed.settings.check(&mut tx, project).await?;
                let exact: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM runs r JOIN run_assessments a
                       ON (a.run_id, a.project_generation) = (r.id, r.project_generation)
                      WHERE r.id = ?1 AND r.project_generation = ?2 AND r.git_ref IS ?3
                        AND (r.git_sha IS NULL OR r.git_sha = ?4) AND a.assessment_id = ?5)",
                ).bind(run).bind(&generation).bind(confirmed.git_ref).bind(confirmed.sha)
                    .bind(confirmed.assessment).fetch_one(&mut *tx).await.map_err(|_| FAILED)?;
                if !exact {
                    return Err(INVALID);
                }
            }
            let active: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM projects WHERE generation = ? AND active = 1)",
            ).bind(&generation).fetch_one(&mut *tx).await.map_err(|_| FAILED)?;
            if !active {
                return Err(NOT_FOUND);
            }
            let previous = current(&mut *tx, &generation).await?;
            let revision = previous.as_ref().map_or(0, |row| row.revision);
            if expected.is_some_and(|value| i64::try_from(value).ok() != Some(revision))
                || (expected.is_none() && previous.as_ref().is_some_and(|row| row.run_id != run))
            {
                return Err(CONFLICT);
            }
            if previous.as_ref().is_none_or(|row| row.run_id != run) {
                if let Some(confirmed) = &confirmed && revision > 0 {
                    let passing: Option<(i64, String)> = sqlx::query_as(
                        "SELECT r.attempt, a.scan_digest FROM runs r JOIN run_assessments a
                           ON (a.run_id, a.project_generation) = (r.id, r.project_generation)
                         WHERE r.id = ? AND r.gate = 'pass' AND r.git_ref = ? AND r.git_sha = ?",
                    ).bind(run).bind(&default).bind(confirmed.sha)
                        .fetch_optional(&mut *tx).await.map_err(|_| FAILED)?;
                    let Some((attempt, scan)) = passing else { return Err(INVALID) };
                    if !eligible_finalized(&mut tx, run, attempt, &scan, revision).await? {
                        return Err(INVALID);
                    }
                }
                append(&mut tx, &generation, run, revision).await?;
            }
            let result = current(&mut *tx, &generation).await?;
            tx.commit().await.map_err(|_| FAILED)?;
            return Ok(owner_value(result, &generation, &default, observed));
        }
        Ok(owner_value(current(&self.pool, &generation).await?, &generation, &default, observed))
    }
}

fn owner_value(
    baseline: Option<Baseline>, registration: &str, default: &str, observed: bool,
) -> serde_json::Value {
    serde_json::json!({"baseline": baseline, "registration": registration,
        "default_ref": (!default.is_empty()).then_some(default),
        "promotion_unavailable": (!observed).then_some("baseline_default_ref_unverified")})
}

pub(super) async fn current<'a>(
    executor: impl sqlx::SqliteExecutor<'a>, generation: &str,
) -> Result<Option<Baseline>> {
    sqlx::query_as(
        "SELECT h.revision, h.run_id, h.snapshot_id, s.digest AS snapshot_digest, h.evidence_digest
         FROM project_baselines b JOIN project_baseline_history h USING (project_generation, revision)
         JOIN snapshots s ON s.id = h.snapshot_id AND s.project_generation = h.project_generation
         WHERE b.project_generation = ?",
    ).bind(generation).fetch_optional(executor).await.map_err(|_| FAILED)
}

pub(super) async fn append(
    tx: &mut sqlx::SqliteConnection, generation: &str, run: &str, previous: i64,
) -> Result<()> {
    let revision = previous.checked_add(1).ok_or(INVALID)?;
    let inserted = sqlx::query(
        "INSERT INTO project_baseline_history (project_generation, revision, run_id, snapshot_id,
                                               evidence_digest, admission_sequence)
         SELECT r.project_generation, ?1, r.id, r.snapshot_id, a.scan_digest, r.admission_sequence
         FROM runs r JOIN run_assessments a ON a.run_id = r.id AND a.project_generation = r.project_generation
         WHERE r.project_generation = ?2 AND r.id = ?3 AND r.state = 'completed'
           AND r.completeness = 'complete' AND r.report_path IS NOT NULL",
    ).bind(revision).bind(generation).bind(run).execute(&mut *tx).await.map_err(|_| FAILED)?;
    if inserted.rows_affected() != 1 {
        return Err(INVALID);
    }
    let updated = sqlx::query(
        "INSERT INTO project_baselines (project_generation, revision) VALUES (?1, ?2)
         ON CONFLICT(project_generation) DO UPDATE SET revision = excluded.revision
         WHERE project_baselines.revision = ?3",
    ).bind(generation).bind(revision).bind(previous).execute(&mut *tx).await.map_err(|_| FAILED)?;
    if updated.rows_affected() != 1 {
        return Err(CONFLICT);
    }
    sqlx::query("UPDATE projects SET settings_revision = settings_revision + 1 WHERE generation = ?")
        .bind(generation).execute(tx).await.map_err(|_| FAILED)?;
    Ok(())
}

pub(super) async fn for_run<'a>(
    executor: impl sqlx::SqliteExecutor<'a>, generation: &str, run: &str,
) -> Result<Option<Baseline>> {
    sqlx::query_as(
        "SELECT h.revision, h.run_id, h.snapshot_id, s.digest AS snapshot_digest, h.evidence_digest
         FROM run_baselines b JOIN project_baseline_history h USING (project_generation, revision)
         JOIN snapshots s ON s.id = h.snapshot_id AND s.project_generation = h.project_generation
         WHERE b.project_generation = ? AND b.run_id = ?",
    ).bind(generation).bind(run).fetch_optional(executor).await.map_err(|_| FAILED)
}

pub(super) async fn source_lineage<'a>(
    executor: impl sqlx::SqliteExecutor<'a>, generation: &str, run: &str,
) -> Result<Option<Evidence>> {
    let stored: Option<(i64, String, String, String)> = sqlx::query_as(
        "SELECT authorization, ref, role, capsule FROM run_lineage WHERE project_generation = ? AND run_id = ?",
    ).bind(generation).bind(run).fetch_optional(executor).await.map_err(|_| FAILED)?;
    Ok(stored.and_then(|(epoch, reference, role, payload)| {
        let evidence: Evidence = serde_json::from_str(&payload).ok()?;
        let c = &evidence.capsule;
        (evidence.valid() && c.registration == generation && c.git_ref == reference
            && c.ref_authorization == authorization_key(generation, epoch)
            && role == role_name(c.role)).then_some(evidence)
    }))
}

pub(super) async fn run_source_lineage(
    storage: &SnapshotStorage, generation: &str, run: &str,
) -> Result<Option<Evidence>> {
    if let Some(pull) = super::github::pull_baseline(storage, generation, run).await? {
        return Ok(pull.lineage);
    }
    source_lineage(&storage.store.pool, generation, run).await
}

pub(crate) fn authorization_key(generation: &str, epoch: i64) -> String {
    digest_parts(&[b"git-ref-authorization:v1", generation.as_bytes(), &epoch.to_be_bytes()])
}

pub(super) fn role_name(role: RefRole) -> &'static str {
    match role {
        RefRole::Default => "default",
        RefRole::ComparisonOnly => "comparison_only",
    }
}

pub(super) async fn store_proof(
    tx: &mut sqlx::SqliteConnection, generation: &str, run: &str,
    proof: Option<SourceProof>,
) -> Result<()> {
    let Some(proof) = proof else { return Ok(()); };
    let capsule = &proof.evidence.capsule;
    if !proof.evidence.valid() || capsule.registration != generation
        || capsule.ref_authorization != authorization_key(generation, proof.authorization)
    {
        return Err(FAILED);
    }
    let rows = sqlx::query(
        "INSERT INTO run_lineage (run_id, project_generation, authorization, ref, role, canonical_scope, capsule)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
         FROM projects p WHERE p.generation = ?2 AND p.active = 1 AND p.ref_authorization = ?3
           AND ((?5 = 'default' AND p.git_ref = ?4)
             OR (?5 = 'comparison_only' AND p.git_ref <> ?4
               AND EXISTS(SELECT 1 FROM comparison_refs c
                 WHERE c.project_generation = ?2 AND c.ref = ?4)))",
    ).bind(run).bind(generation).bind(proof.authorization).bind(&capsule.git_ref)
        .bind(role_name(capsule.role)).bind(proof.canonical_scope)
        .bind(serde_json::to_string(&proof.evidence).map_err(|_| FAILED)?)
        .execute(tx).await.map_err(|_| FAILED)?;
    if rows.rows_affected() != 1 {
        return Err(Error("git_ref_authorization_changed"));
    }
    Ok(())
}

impl SnapshotStorage {
    pub(super) async fn baseline_report(
        self: &Arc<Self>, auth: &AuthContext, selection: Option<&Baseline>,
    ) -> Result<Option<(RunReport, Option<Evidence>)>> {
        let Some(selection) = selection else { return Ok(None); };
        let report = match self.original_report(auth, &selection.run_id).await {
            Ok(PublishedReport { report, .. }) => report,
            Err(Error("results_busy")) => return Err(Error("results_busy")),
            Err(_) => return Ok(None),
        };
        if report.snapshot_digest != selection.snapshot_digest
            || ScanEvidence::identity(&report)?.digest != selection.evidence_digest
        {
            return Ok(None);
        }
        let lineage = source_lineage(&self.store.pool, &auth.generation, &selection.run_id).await?;
        Ok(Some((report, lineage)))
    }

    pub(crate) async fn assess_attempt(
        self: &Arc<Self>, attempt: &Attempt, mut report: RunReport,
    ) -> Result<RunReport> {
        if let Some(pull) = super::github::pull_baseline(self, &attempt.project_generation, &attempt.id).await? {
            let auth = AuthContext::new(String::new(), attempt.project.clone(), attempt.project_generation.clone(), 0);
            let assessment = self.assess_pull(&auth, &report, pull).await?;
            report.gate = assessment.gate.status;
            report.reason = assessment.gate.reason.clone();
            report.assessment = Some(assessment);
            return Ok(report);
        }
        let Some(selection) = for_run(&self.store.pool, &attempt.project_generation, &attempt.id).await?
        else { return Ok(report); };
        let auth = AuthContext::new(String::new(), attempt.project.clone(),
            attempt.project_generation.clone(), 0);
        let base = match self.baseline_report(&auth, Some(&selection)).await {
            Ok(base) => base,
            Err(Error("results_busy")) => None,
            Err(error) => return Err(error),
        };
        let lineage = source_lineage(&self.store.pool, &attempt.project_generation, &attempt.id).await?;
        let resolved = match self.resolve_baseline(
            &auth, &selection, &report, base, attempt.finding_retention(),
        ).await {
            Err(Error("results_busy")) => recheck::Resolution::Pending,
            result => result?,
        };
        blocking(move || {
            let assessment = assessment(&report, &selection, &resolved, lineage.as_ref())?;
            report.gate = assessment.gate.status;
            report.reason = assessment.gate.reason.clone();
            report.assessment = Some(assessment);
            Ok(report)
        }).await
    }

    pub(super) async fn assess_pull(
        self: &Arc<Self>, auth: &AuthContext, report: &RunReport, pull: super::github::PullBaseline,
    ) -> Result<Assessment> {
        let mut selected = None;
        let mut reason = pull.reason.as_deref().unwrap_or("github_merge_base_scan_unavailable");
        let head_lineage = pull.lineage.as_ref().filter(|proof| proof.capsule.selected == report.base
            && pull.merge_base.as_ref().is_some_and(|base| proof.capsule.commits.contains_key(base)));
        if let Some((base, head_lineage)) = pull.merge_base.as_ref().zip(head_lineage) {
            let candidates: Vec<String> = sqlx::query_scalar(
                "SELECT r.id FROM runs r JOIN run_lineage l ON (l.run_id, l.project_generation) = (r.id, r.project_generation)
                 WHERE r.project_generation = ? AND r.git_sha = ? AND r.state = 'completed'
                   AND r.completeness = 'complete' AND r.report_path IS NOT NULL AND r.id <> ?
                 ORDER BY r.admission_sequence DESC LIMIT 16",
            ).bind(&auth.generation).bind(base).bind(&report.run_id)
                .fetch_all(&self.store.pool).await.map_err(|_| FAILED)?;
            for candidate in candidates {
                let Some(lineage) = source_lineage(&self.store.pool, &auth.generation, &candidate).await? else { continue };
                if lineage.capsule.selected != *base || lineage.capsule.origin != head_lineage.capsule.origin {
                    continue;
                }
                let Ok(PublishedReport { report: base_report, .. }) = self.original_report(auth, &candidate).await else { continue };
                if base_report.base != *base {
                    continue;
                }
                let pair = comparison::compare(&base_report, report, Some(&lineage), Some(head_lineage), 0)?;
                if pair.reason.is_none() && pair.provenance["common_sha"].as_str() == Some(base) {
                    selected = Some((base_report, pair));
                    break;
                }
                reason = "github_merge_base_scan_incompatible";
            }
        } else if pull.merge_base.is_some() {
            reason = "github_merge_base_lineage_unavailable";
        }
        let (run_id, snapshot_digest, status) = match &selected {
            Some((base, _)) => (Some(base.run_id.clone()), Some(base.snapshot_digest.clone()),
                BaselineEvidenceStatus::Ready { scan: ScanEvidence::identity(base)?, recheck_run_id: None }),
            None => (None, None, BaselineEvidenceStatus::Incompatible { reason: reason.into() }),
        };
        let evidence = BaselineEvidence::PullRequest {
            number: pull.number, episode: pull.episode, observation_revision: pull.revision,
            merge_base_sha: pull.merge_base, run_id, snapshot_digest, status,
        };
        Assessment::derive_compared(report, ScanEvidence::identity(report)?, evidence,
            pull.lineage.as_ref().map(|lineage| lineage.digest.as_str()), selected.as_ref().map(|(_, pair)| pair))
    }
}

pub(super) fn assessment(
    report: &RunReport, selected: &Baseline, resolved: &recheck::Resolution,
    head_lineage: Option<&Evidence>,
) -> Result<Assessment> {
    let scan = ScanEvidence::identity(report)?;
    let (pair, status) = match resolved {
        recheck::Resolution::Ready { report: base, lineage, replacement } => (
            Some(comparison::compare(base, report, lineage.as_ref(), head_lineage, 0)?),
            BaselineEvidenceStatus::Ready {
                scan: ScanEvidence::identity(base)?, recheck_run_id: replacement.clone(),
            },
        ),
        recheck::Resolution::Pending => (None, BaselineEvidenceStatus::Pending),
        recheck::Resolution::Unavailable(reason) =>
            (None, BaselineEvidenceStatus::Incompatible { reason: reason.clone() }),
    };
    let selection = BaselineEvidence::Selected {
        revision: selected.revision.try_into().map_err(|_| INVALID)?,
        run_id: selected.run_id.clone(),
        snapshot_digest: selected.snapshot_digest.clone(),
        target_toolchain: report.toolchain_digest.clone(),
        target_profile: report.effective_policy.as_ref().map_or("legacy", |p| &p.scan_digest).into(),
        status,
    };
    Assessment::derive_compared(report, scan, selection,
        head_lineage.map(|value| value.digest.as_str()), pair.as_ref())
}

pub(super) async fn finish_candidate(
    tx: &mut sqlx::SqliteConnection, run: &str, attempt: i64, assessment: &Assessment,
) -> Result<()> {
    let inserted = sqlx::query(
        "INSERT INTO finalized_candidates (run_id, project_generation, attempt, authorization)
         SELECT r.id, r.project_generation, r.attempt, b.authorization
         FROM runs r JOIN run_baselines b ON b.run_id = r.id AND b.project_generation = r.project_generation
         WHERE r.id = ?1 AND r.attempt = ?2 AND r.state = 'completed' AND r.git_ref IS NOT NULL
           AND b.authorization IS NOT NULL",
    ).bind(run).bind(attempt).execute(&mut *tx).await.map_err(|_| FAILED)?;
    if inserted.rows_affected() == 0 {
        return Ok(());
    }
    promote_finalized(tx, run, attempt, assessment).await
}

// 04-12 also uses this fence when a ready recheck yields a new assessment
// of the original run. The recheck itself cannot become a candidate.
pub(crate) async fn promote_finalized(
    tx: &mut sqlx::SqliteConnection, run: &str, attempt: i64, assessment: &Assessment,
) -> Result<()> {
    let (generation, revision, status): (String, Option<i64>, Option<String>) = sqlx::query_as(
        "SELECT f.project_generation, b.revision, f.promotion
         FROM finalized_candidates f JOIN run_baselines b USING (run_id, project_generation)
         WHERE f.run_id = ? AND f.attempt = ?",
    ).bind(run).bind(attempt).fetch_optional(&mut *tx).await.map_err(|_| FAILED)?
        .ok_or(INVALID)?;
    if status.as_deref().is_some_and(|status| status != "baseline_recheck_pending") {
        return Ok(());
    }
    let selected_revision = match &assessment.baseline {
        BaselineEvidence::Absent | BaselineEvidence::PullRequest { .. } => None,
        BaselineEvidence::Selected { revision, .. } => i64::try_from(*revision).ok(),
    };
    if selected_revision != revision {
        return Err(INVALID);
    }
    let status = if revision.is_none() {
        "baseline_unavailable"
    } else if assessment.gate.status != Gate::Pass {
        if matches!(&assessment.baseline, BaselineEvidence::Selected {
            status: BaselineEvidenceStatus::Pending, ..
        }) {
            "baseline_recheck_pending"
        } else {
            "baseline_candidate_not_pass"
        }
    } else if eligible_finalized(tx, run, attempt, &assessment.scan_evidence.digest, revision.ok_or(INVALID)?).await? {
        append(tx, &generation, run, revision.ok_or(INVALID)?).await?;
        "advanced"
    } else {
        "baseline_candidate_stale"
    };
    sqlx::query("UPDATE finalized_candidates SET promotion = ? WHERE run_id = ? AND attempt = ?")
        .bind(status).bind(run).bind(attempt).execute(tx).await.map_err(|_| FAILED)?;
    Ok(())
}

async fn eligible_finalized(
    tx: &mut sqlx::SqliteConnection, run: &str, attempt: i64, scan: &str, revision: i64,
) -> Result<bool> {
    sqlx::query_scalar(
            "SELECT EXISTS(
               SELECT 1 FROM finalized_candidates f
               JOIN runs r ON r.id = f.run_id AND r.project_generation = f.project_generation
               JOIN projects p ON p.generation = r.project_generation
               JOIN tokens t ON t.id = r.principal_id AND t.project_generation = r.project_generation
               JOIN git_refs g ON g.project_generation = r.project_generation AND g.ref = r.git_ref
               JOIN git_current c ON c.project_generation = r.project_generation AND c.ref = r.git_ref
               JOIN project_baselines b ON b.project_generation = r.project_generation
               JOIN project_baseline_history h ON h.project_generation = b.project_generation AND h.revision = b.revision
               JOIN run_assessments a ON a.run_id = r.id AND a.project_generation = r.project_generation
               WHERE r.id = ?1 AND r.attempt = f.attempt AND f.attempt = ?4 AND r.state = 'completed'
                 AND r.completeness = 'complete' AND r.report_path IS NOT NULL AND a.scan_digest = ?2
                 AND p.active = 1 AND p.ref_authorization = f.authorization AND t.revoked = 0
                 AND p.git_ref = r.git_ref AND g.sha = r.git_sha AND g.generation = r.git_generation
                 AND c.run_id = r.id AND c.sha = g.sha AND c.generation = g.generation
                 AND c.admission_sequence = r.admission_sequence
                 AND b.revision = ?3 AND r.admission_sequence > h.admission_sequence
             )",
        ).bind(run).bind(scan).bind(revision).bind(attempt)
            .fetch_one(tx).await.map_err(|_| FAILED)
}
