//! Consistent views of the registered branch and its published assessment.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow)]
pub(crate) struct ProjectObservation {
    pub project: String,
    pub registration: String,
    pub git_ref: String,
    pub generation: Option<i64>,
    pub sha: Option<String>,
    pub observed_at: Option<String>,
}

impl ProjectObservation {
    fn scope(&self) -> AuthContext {
        // This read-only context comes from the active registration, not a project bearer.
        AuthContext::new(String::new(), self.project.clone(), self.registration.clone(), 0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow)]
pub(crate) struct BranchRun {
    pub id: String,
    pub sha: String,
    pub generation: i64,
    pub state: String,
    pub reason: Option<String>,
    pub attempt: i64,
    pub admitted_at: String,
    pub assessment: Option<String>,
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct Publication {
    #[sqlx(flatten)]
    run: BranchRun,
    snapshot_digest: String,
    #[sqlx(flatten)]
    assessment: AssessmentPin,
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
pub(super) struct AssessmentPin {
    pub(super) original: Option<String>,
    pub(super) derived: Option<String>,
    recheck_revision: Option<i64>,
    recheck_run: Option<String>,
    recheck_digest: Option<String>,
    pub(super) coverage_assessment: Option<String>,
    pub(super) coverage_evidence_id: Option<String>,
    pub(super) selection_revision: Option<i64>,
    pub(super) canonical_scope: Option<String>,
}

macro_rules! default_assessment_joins {
    () => {"
    LEFT JOIN run_assessments a ON a.run_id = r.id AND a.project_generation = r.project_generation
    LEFT JOIN assessment_revision_inputs pin ON pin.run_id = r.id AND pin.project_generation = r.project_generation"};
}
pub(super) use default_assessment_joins;

macro_rules! assessment_pin_columns {
    () => {"
    pin.derived, pin.recheck_revision, pin.recheck_run, pin.recheck_digest,
    pin.coverage_assessment, pin.coverage_evidence_id, pin.selection_revision, pin.canonical_scope"};
}
pub(super) use assessment_pin_columns;

pub(crate) fn owner_analysis_path(project: &str, registration: &str, run: &str, assessment: &str) -> String {
    format!("/owner/projects/{project}/generations/{registration}/runs/{run}/assessments/{assessment}")
}

#[derive(Debug, PartialEq, Eq)]
struct BranchSnapshot {
    observation: ProjectObservation,
    publication: Option<Publication>,
    active: Option<BranchRun>,
    recent: Vec<BranchRun>,
}

pub(crate) struct CurrentProjection {
    pub observation: ProjectObservation,
    pub active: Option<BranchRun>,
    pub recent: Vec<BranchRun>,
    pub published: Option<PublishedAssessment>,
}

pub(crate) struct PublishedAssessment {
    pub run: BranchRun,
    pub stale: bool,
    // Retain the report-read permit for the lifetime of the projected report.
    pub report: PublishedReport,
}

#[derive(Debug, sqlx::FromRow)]
pub(crate) struct OwnerRun {
    pub id: String,
    pub state: String,
    pub reason: Option<String>,
    pub attempt: i64,
    pub admitted_at: String,
    pub git_ref: Option<String>,
    pub sha: Option<String>,
    pub git_generation: Option<i64>,
    pub snapshot_digest: String,
    pub original: Option<String>,
}

pub(crate) struct OwnerAssessment {
    pub run: OwnerRun,
    pub report: PublishedReport,
}

impl SnapshotStorage {
    pub(crate) async fn owner_run(
        &self, project: &str, registration: &str, run: &str,
    ) -> Result<OwnerRun> {
        if !is_hex(registration, 32) || !is_hex(run, 32) {
            return Err(RUN_NOT_FOUND);
        }
        sqlx::query_as(
            "SELECT r.id, r.state, r.reason, r.attempt,
                    strftime('%Y-%m-%d %H:%M:%S UTC', r.created_at / 1000.0, 'unixepoch') AS admitted_at,
                    r.git_ref, r.git_sha AS sha, r.git_generation, r.snapshot_digest,
                    a.assessment_id AS original
               FROM projects p JOIN runs r ON r.project_generation = p.generation
               LEFT JOIN run_assessments a ON a.run_id = r.id AND a.project_generation = p.generation
              WHERE p.id = ? AND p.generation = ? AND p.active = 1 AND r.id = ?",
        )
        .bind(project).bind(registration).bind(run)
        .fetch_optional(&self.store.pool).await.map_err(|_| FAILED)?
        .ok_or(RUN_NOT_FOUND)
    }

    pub(crate) async fn owner_assessment(
        self: &Arc<Self>, project: &str, registration: &str, run: &str, assessment: &str,
    ) -> Result<OwnerAssessment> {
        if !is_hex(assessment, 64) {
            return Err(Error("assessment_not_found"));
        }
        let mut identity = self.owner_run(project, registration, run).await?;
        if identity.state != "completed" || identity.original.is_none() {
            return Err(Error("assessment_not_found"));
        }
        let scope = AuthContext::new(String::new(), project.to_owned(), registration.to_owned(), 0);
        let original = self.original_report(&scope, run).await?;
        if original.report.snapshot_digest != identity.snapshot_digest
            || original.report.assessment.as_ref().map(|value| &value.id) != identity.original.as_ref()
            || identity.sha.as_ref().is_some_and(|sha| sha != &original.report.base)
        {
            return Err(Error("assessment_not_found"));
        }
        let report = if identity.original.as_deref() == Some(assessment) {
            self.attach_assessment(original, None).await?
        } else {
            self.derived_assessment(&scope, run, assessment, original).await?
        };
        if identity.git_ref.is_none() {
            let evidence = baseline::source_lineage(&self.store.pool, registration, run).await?;
            identity.git_ref = evidence
                .filter(|lineage| lineage.capsule.selected == report.report.base)
                .map(|lineage| lineage.capsule.git_ref);
        }
        self.store.project(&scope).await?;
        Ok(OwnerAssessment { run: identity, report })
    }

    pub(crate) async fn owner_default_assessment_id(
        self: &Arc<Self>, project: &str, registration: &str, run: &str,
    ) -> Result<Option<String>> {
        let scope = AuthContext::new(String::new(), project.to_owned(), registration.to_owned(), 0);
        let saved = self.report(&scope, run).await?;
        Ok(saved.report.assessment.map(|item| item.id))
    }

    pub(super) async fn owner_comparison_for(
        self: &Arc<Self>, project: &str, registration: &str, head: &RunReport, complete_counts: bool,
    ) -> Result<(String, crate::assessment::comparison::Comparison)> {
        let (base, pair) = self.owner_comparison_evidence(project, registration, head, complete_counts).await?;
        Ok((base.report.base, pair))
    }

    pub(crate) async fn owner_comparison_evidence(
        self: &Arc<Self>, project: &str, registration: &str, head: &RunReport, complete_counts: bool,
    ) -> Result<(PublishedReport, crate::assessment::comparison::Comparison)> {
        use crate::assessment::{BaselineEvidenceStatus, comparison};
        if !matches!(head.assessment.as_ref().and_then(|value| value.baseline.comparison_base()),
            Some((_, _, BaselineEvidenceStatus::Ready { .. }))) {
            return Err(Error("baseline_unavailable"));
        }
        let (selected, replacement) = comparison::baseline_run(head, None)?;
        let base_run = replacement.unwrap_or(selected);
        self.owner_run(project, registration, base_run).await?;
        let scope = AuthContext::new(String::new(), project.to_owned(), registration.to_owned(), 0);
        let mut base = self.original_report(&scope, base_run).await.map_err(|error| match error {
            Error("results_busy") => error,
            _ => Error("comparison_evidence_unavailable"),
        })?;
        if complete_counts && (base.report.finding_coverage().result_loss || head.finding_coverage().result_loss) {
            return Err(Error("comparison_result_loss"));
        }
        let prior_lineage = baseline::source_lineage(&self.store.pool, registration, selected).await?;
        let head_lineage = baseline::run_source_lineage(self, registration, &head.run_id).await?;
        let original = std::mem::replace(&mut base.report.run_id, selected.to_owned());
        let head = head.clone();
        let result = blocking(move || {
            let mut pair = comparison::compare_all(&base.report, &head, prior_lineage.as_ref(), head_lineage.as_ref())?;
            pair.use_selected_assessment(&head)?;
            base.report.run_id = original;
            Ok((base, pair))
        }).await?;
        self.store.project(&scope).await?;
        Ok(result)
    }

    async fn branch_activity_in(
        tx: &mut sqlx::SqliteConnection, project: &str,
    ) -> Result<(ProjectObservation, Option<BranchRun>)> {
        let observation: ProjectObservation = sqlx::query_as(
            "SELECT p.id AS project, p.generation AS registration, p.git_ref, g.generation, g.sha,
                    strftime('%Y-%m-%d %H:%M:%S UTC', g.observed_at / 1000.0, 'unixepoch') AS observed_at
               FROM projects p LEFT JOIN git_refs g
                 ON g.project_generation = p.generation AND g.ref = p.git_ref
              WHERE p.id = ? AND p.active = 1",
        )
        .bind(project)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| FAILED)?
        .ok_or(NOT_FOUND)?;

        let active = sqlx::query_as(
            "SELECT r.id, r.git_sha AS sha, r.git_generation AS generation, r.state, r.reason, r.attempt,
                    strftime('%Y-%m-%d %H:%M:%S UTC', r.created_at / 1000.0, 'unixepoch') AS admitted_at,
                    NULL AS assessment
               FROM runs r LEFT JOIN git_current c
                 ON (c.project_generation, c.ref, c.generation, c.sha) =
                    (r.project_generation, r.git_ref, r.git_generation, r.git_sha)
              WHERE r.project_generation = ? AND r.git_ref = ? AND r.git_generation = ? AND r.git_sha = ?
                AND r.state IN ('queued', 'running', 'cancelling', 'failed', 'cancelled')
                AND r.admission_sequence > COALESCE(c.admission_sequence, 0)
              ORDER BY r.admission_sequence DESC LIMIT 1",
        )
        .bind(&observation.registration)
        .bind(&observation.git_ref)
        .bind(observation.generation)
        .bind(&observation.sha)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| FAILED)?;
        Ok((observation, active))
    }

    pub(crate) async fn branch_activity(
        &self, project: &str,
    ) -> Result<(ProjectObservation, Option<BranchRun>)> {
        let mut tx = self.store.pool.begin().await.map_err(|_| FAILED)?;
        let result = Self::branch_activity_in(&mut tx, project).await?;
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(result)
    }

    async fn branch_snapshot(&self, project: &str) -> Result<BranchSnapshot> {
        let mut tx = self.store.pool.begin().await.map_err(|_| FAILED)?;
        let (observation, active) = Self::branch_activity_in(&mut tx, project).await?;
        let publication = sqlx::query_as(concat!(
            "SELECT r.id, c.sha, c.generation, r.state, r.reason, r.attempt, r.snapshot_digest,
                    strftime('%Y-%m-%d %H:%M:%S UTC', r.created_at / 1000.0, 'unixepoch') AS admitted_at,
                    a.assessment_id AS assessment, a.assessment_id AS original,
            ", assessment_pin_columns!(), " FROM git_current c
               JOIN runs r ON r.id = c.run_id AND r.project_generation = c.project_generation
                 AND r.git_ref = c.ref AND r.git_sha = c.sha AND r.git_generation = c.generation
                 AND r.admission_sequence = c.admission_sequence",
              default_assessment_joins!(),
              " WHERE c.project_generation = ? AND c.ref = ? AND r.state = 'completed'",
        ))
        .bind(&observation.registration)
        .bind(&observation.git_ref)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| FAILED)?;

        let recent = sqlx::query_as(
            "SELECT r.id, r.git_sha AS sha, r.git_generation AS generation, r.state, r.reason, r.attempt,
                    strftime('%Y-%m-%d %H:%M:%S UTC', r.created_at / 1000.0, 'unixepoch') AS admitted_at,
                    a.assessment_id AS assessment
               FROM runs r LEFT JOIN run_assessments a
                 ON a.run_id = r.id AND a.project_generation = r.project_generation
              WHERE r.project_generation = ? AND r.git_ref = ? AND r.git_sha IS NOT NULL
              ORDER BY r.admission_sequence DESC LIMIT 5",
        )
        .bind(&observation.registration)
        .bind(&observation.git_ref)
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| FAILED)?;
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(BranchSnapshot { observation, publication, active, recent })
    }

    pub(crate) async fn current_projection(self: &Arc<Self>, project: &str) -> Result<CurrentProjection> {
        // Publication assets live outside SQLite. Retry once if their selection changes while reading.
        for _ in 0..3 {
            let snapshot = self.branch_snapshot(project).await?;
            let report = match &snapshot.publication {
                Some(pin) => Some(self.published_assessment(&snapshot.observation, pin).await),
                None => None,
            };
            if snapshot != self.branch_snapshot(project).await? {
                continue;
            }
            let published = report.transpose()?;
            let mut recent = snapshot.recent;
            if let Some(result) = &published
                && let Some(run) = recent.iter_mut().find(|run| run.id == result.run.id)
            {
                run.assessment.clone_from(&result.run.assessment);
            }
            return Ok(CurrentProjection {
                observation: snapshot.observation,
                active: snapshot.active,
                recent,
                published,
            });
        }
        Err(Error("current_changed"))
    }

    async fn published_assessment(
        self: &Arc<Self>,
        observation: &ProjectObservation,
        pin: &Publication,
    ) -> Result<PublishedAssessment> {
        let scope = observation.scope();
        let original = self.original_report(&scope, &pin.run.id).await?;
        if original.report.snapshot_digest != pin.snapshot_digest
            || original.report.assessment.as_ref().map(|value| &value.id) != pin.assessment.original.as_ref()
            || original.report.base != pin.run.sha
            || original.report.dirty
        {
            return Err(FAILED);
        }
        let report = self.default_assessment(&scope, &pin.run.id, &pin.assessment, original).await?;
        let stale = observation.generation != Some(pin.run.generation)
            || observation.sha.as_deref() != Some(&pin.run.sha);
        let mut run = pin.run.clone();
        run.assessment = report.report.assessment.as_ref().map(|item| item.id.clone());
        Ok(PublishedAssessment { run, stale, report })
    }

    pub(super) async fn default_assessment(
        self: &Arc<Self>, scope: &AuthContext, run: &str, pin: &AssessmentPin, original: PublishedReport,
    ) -> Result<PublishedReport> {
        if pin.needs_composition()
            && let Some(inputs) = recheck::RevisionInputs::read(&self.store.pool, &scope.generation, run).await?
            && &inputs.pin == pin
        {
            match self.publish_assessment_revision(scope, &original, &inputs).await {
                Ok(_) | Err(Error("assessment_invalid" | "storage_quota" | "report_limit")) => {}
                Err(error) => return Err(error),
            }
        }
        let selected = self.revision_selection(scope, run, &original.report, pin).await?;
        self.attach_assessment(original, selected).await
    }
}

impl AssessmentPin {
    pub(super) fn needs_composition(&self) -> bool {
        self.coverage_assessment.is_none() && self.coverage_evidence_id.is_some()
    }

    pub(super) fn confirmed_coverage(&self, coverage: &TestCoverage) -> bool {
        coverage.measurement.as_ref().is_some_and(|value|
            self.coverage_evidence_id.as_ref() == Some(&value.evidence_id)
                && self.selection_revision == Some(value.selection_revision)
                && self.canonical_scope.as_ref() == Some(&value.canonical_scope))
    }

    pub(super) fn confirmed_recheck(&self, assessment: &Assessment) -> bool {
        use crate::assessment::{BaselineEvidence, BaselineEvidenceStatus};
        matches!(&assessment.baseline, BaselineEvidence::Selected {
            revision, status: BaselineEvidenceStatus::Ready { scan, recheck_run_id }, ..
        } if i64::try_from(*revision).ok() == self.recheck_revision
            && recheck_run_id == &self.recheck_run && Some(&scan.digest) == self.recheck_digest.as_ref())
    }
}
