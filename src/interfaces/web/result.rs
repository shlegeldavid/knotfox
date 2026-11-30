//! Server-rendered Overview and its read-only status projection.

use super::*;
use super::settings::github;
use axum::Json;
use crate::{
    application::remote,
    assessment::CoverageMeasurement,
    storage::server::projection::{BranchRun, ProjectObservation, PublishedAssessment},
};

pub(super) fn routes() -> Router<HttpState> {
    Router::new()
        .route("/owner/projects/{project}", get(owner_overview))
        .route("/owner/projects/{project}/progress", get(owner_progress))
        .route("/owner/projects/{project}/coverage", get(owner_coverage))
        .route("/owner/projects/{project}/delivery", get(owner_delivery))
        .route("/owner/progress.js", get(progress_script))
}

#[derive(Template)]
#[template(path = "overview.html")]
struct OwnerOverview {
    layout: OwnerLayout,
    project: String,
    reference: String,
    observed: bool,
    observed_at: Option<String>,
    sha: Option<String>,
    history: String,
    work: Option<OwnerBranchRun>,
    progress: Option<LiveStatus>,
    result: Option<OwnerOverviewResult>,
    coverage: OwnerTestCoverage,
    delivery: OverviewDeliveries,
    delivery_failed: bool,
    delivery_configured: bool,
    recent: Vec<OwnerBranchRun>,
}

#[derive(Template)]
#[template(path = "test-coverage.html")]
pub(super) struct OwnerTestCoverage {
    compact: bool,
    status: &'static str,
    label: &'static str,
    message: Option<&'static str>,
    scope: Option<String>,
    files: Option<String>,
    axes: Vec<CoverageAxis>,
    selected: Option<SelectedCoverage>,
    evidence: Option<CoverageProvenance>,
    attempt: Option<CoverageAttempt>,
    source_identity: String,
    current_sha: Option<String>,
    previous_sha: Option<String>,
    exact: Option<String>,
    newer: Option<String>,
    instructions: String,
    read_error: bool,
}

struct CoverageAxis {
    label: &'static str,
    percent: Option<String>,
    count: Option<String>,
    reason: &'static str,
    thousandths: u64,
}

impl CoverageAxis {
    fn new(label: &'static str, covered: Option<u64>, total: Option<u64>, reason: &'static str) -> Self {
        let measure = covered.zip(total).filter(|&(covered, total)| total > 0 && covered <= total);
        let thousandths = measure.map_or(0, |(covered, total)| {
            ((u128::from(covered) * 1000 + u128::from(total) / 2) / u128::from(total)) as u64
        });
        Self {
            label, reason, thousandths,
            percent: measure.map(|_| if thousandths % 10 == 0 {
                format!("{}\u{a0}%", thousandths / 10)
            } else {
                format!("{},{}\u{a0}%", thousandths / 10, thousandths % 10)
            }),
            count: measure.map(|(covered, total)| count_pair(covered, total)),
        }
    }
}

fn count_pair(covered: impl ToString, total: impl ToString) -> String {
    fn group(value: impl ToString) -> String {
        let digits = value.to_string();
        let mut grouped = String::new();
        for (index, digit) in digits.chars().enumerate() {
            if index > 0 && (digits.len() - index) % 3 == 0 {
                grouped.push('\u{202f}');
            }
            grouped.push(digit);
        }
        grouped
    }
    format!("{} из {}", group(covered), group(total))
}

struct SelectedCoverage {
    format: String,
    received: String,
    revision: i64,
    producer: Option<String>,
    verified_target: Option<String>,
}

#[derive(sqlx::FromRow)]
struct StoredCoverage {
    format: String,
    received: String,
    receipt: String,
    producer: String,
    producer_version: String,
    payload: Option<String>,
}

struct CoverageProvenance {
    measurement: CoverageMeasurement,
    receipt: String,
    paths: CoveragePaths,
}

impl CoverageProvenance {
    fn proof(&self) -> &'static str {
        match self.measurement.source_proof.kind.as_str() {
            "verified_commit_and_digest" => "Подтверждены коммит и digest снимка",
            "verified_commit" => "Подтверждён коммит",
            _ => "Подтверждён digest снимка",
        }
    }
}

#[derive(serde::Deserialize)]
struct PathSample {
    path: Option<String>,
    reason: String,
}

impl PathSample {
    fn label(&self) -> &'static str {
        if self.reason == "unmatched" { "Не сопоставлено" } else { "Пропущено" }
    }

    fn explanation(&self) -> &'static str {
        match self.reason.as_str() {
            "unmatched" => "Нет в снимке",
            "ambiguous" => "Несколько путей в снимке",
            "excluded" => "Путь исключён из области",
            "duplicate_conflict" => "Повторные записи расходятся",
            "outside_line_bounds" => "Координаты выходят за границы файла",
            _ => "Путь нельзя безопасно сопоставить",
        }
    }

    fn display_path(&self) -> Option<&str> {
        self.path.as_deref().filter(|path| self.reason != "excluded"
            && !path.contains([':', '@'])
            && crate::sources::normalized_path(path.as_bytes()).is_ok()
            && path.split('/').all(|part| {
                let part = part.to_ascii_lowercase();
                !coverage_credential(&part) && !part.starts_with(".env")
                    && !matches!(part.as_str(), ".ssh" | ".aws" | ".netrc" | ".npmrc" | "credentials" | ".git-credentials")
                    && !part.ends_with(".pem") && !part.ends_with(".key")
            }))
    }
}

fn coverage_credential(value: &str) -> bool {
    ["qtk1.", "ghp_", "ghs_", "github_pat_"].iter().any(|prefix| value.contains(prefix))
}

fn producer_label(producer: &str, version: &str) -> Option<String> {
    fn safe(value: &str) -> bool {
        !value.is_empty() && value.len() <= 64 && !coverage_credential(&value.to_ascii_lowercase())
            && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
    }
    safe(producer).then(|| if safe(version) { format!("{producer} {version}") } else { producer.to_owned() })
}

#[derive(serde::Deserialize)]
struct PathEvidence {
    path_diagnostics: CoveragePaths,
}

#[derive(serde::Deserialize)]
struct CoveragePaths {
    samples: Vec<PathSample>,
    unmatched: usize,
    duplicate_aliases: usize,
}

#[derive(sqlx::FromRow)]
struct CoverageAttempt {
    id: String,
    received: String,
    status: String,
    reason: Option<String>,
    format: String,
    declared_scope: String,
    claimed_sha: Option<String>,
    snapshot_digest: Option<String>,
}

impl CoverageAttempt {
    fn explanation(&self) -> &'static str {
        match self.reason.as_deref() {
            Some("coverage_lcov_syntax" | "coverage_encoding") => "Формат отчёта не распознан.",
            Some("coverage_xml_syntax" | "coverage_number" | "coverage_duplicate") => "Отчёт повреждён.",
            Some("coverage_xml_external") => "XML содержит запрещённые конструкции.",
            Some("coverage_too_large" | "coverage_parse_limit") => "Превышен допустимый размер отчёта.",
            Some("coverage_no_mapped_files") => "Нет сопоставленных измерений.",
            Some("coverage_scope_unverified") => "Область отчёта не подтверждена.",
            Some("coverage_source_mismatch") => "Коммит, снимок или область не совпадают.",
            Some("coverage_token_inactive") => "Доступ CI к загрузке отозван.",
            Some("coverage_replacement_required" | "coverage_selection_conflict") => "Версия отчёта изменилась.",
            _ => "Подробности загрузки недоступны.",
        }
    }
}

pub(super) struct CoverageContext<'a> {
    pub project: &'a str,
    pub registration: &'a str,
    pub reference: Option<&'a str>,
    pub sha: Option<&'a str>,
    pub git_generation: Option<i64>,
    pub report: Option<&'a RunReport>,
    pub compact: bool,
}

impl OwnerTestCoverage {
    pub(super) async fn load(state: &HttpState, source: CoverageContext<'_>) -> Self {
        let report = source.report;
        let coverage = report.and_then(|report| report.test_coverage.as_ref());
        let measurement = coverage.and_then(|coverage| coverage.measurement.as_ref());
        let mut view = Self {
            compact: source.compact,
            status: "missing",
            label: "Покрытие не загружено",
            message: Some("Отчёт для этого снимка ещё не поступал. Передайте LCOV или Cobertura из CI."),
            scope: None,
            files: None,
            axes: vec![],
            selected: None,
            evidence: None,
            attempt: None,
            source_identity: digest_parts(&[b"owner-coverage:v1", source.registration.as_bytes(),
                source.reference.unwrap_or_default().as_bytes(), source.sha.unwrap_or_default().as_bytes(),
                report.map_or("", |report| &report.run_id).as_bytes()]),
            current_sha: source.sha.map(str::to_owned),
            previous_sha: None,
            exact: report.and_then(|report| report.assessment.as_ref().map(|item|
                owner_analysis_path(source.project, source.registration, &report.run_id, &item.id))),
            newer: None,
            instructions: format!("/owner/projects/{}/settings#ci-coverage-instructions", source.project),
            read_error: false,
        };
        if report.is_none() {
            view.status = "no_result";
            view.label = "Нет подтверждённого результата для источника";
            view.message = Some("Измерения появятся после проверки снимка и области.");
        } else if coverage.is_none() {
            view.message = Some("Сохранённый результат не содержит сведений о покрытии. Передайте LCOV или Cobertura из CI.");
        }

        // An exact URL always reads its saved measurement. The current pointer is
        // used only to offer a separate link and fence mutable unselected receipts.
        let mut newer_selected = false;
        if !source.compact && let Some(report) = report {
            let newer = sqlx::query_as::<_, (Option<String>, Option<String>)>(
                "SELECT coverage_evidence_id, coverage_assessment FROM assessment_revision_inputs
                  WHERE project = ? AND project_generation = ? AND run_id = ?",
            ).bind(source.project).bind(source.registration).bind(&report.run_id)
                .fetch_optional(&state.store.pool).await;
            match newer {
                Ok(Some((evidence, id))) => {
                    newer_selected = evidence.as_deref().is_some_and(|id|
                        measurement.is_none_or(|value| id != value.evidence_id));
                    if let Some(id) = id.filter(|id| is_hex(id, 64)
                        && report.assessment.as_ref().is_some_and(|current| current.id != *id))
                    {
                        view.newer = Some(owner_analysis_path(source.project, source.registration, &report.run_id, &id));
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    view.read_error = true;
                    newer_selected = true;
                }
            }
        }

        if let Some(value) = measurement {
            view.measure(state, &source, value, coverage.is_some_and(|value| value.status == "partial")).await;
        } else if !newer_selected {
            view.unselected(state, &source).await;
        }
        if source.compact && view.attempt.is_none() && measurement.is_none()
            && let (Some(reference), Some(generation), Some(sha)) =
                (source.reference, source.git_generation, source.sha)
        {
            let previous = sqlx::query_as::<_, (String, String, String)>(
                "SELECT r.git_sha, r.id, a.assessment_id
                   FROM assessment_revisions a JOIN runs r ON r.id = a.run_id AND r.project_generation = a.project_generation
                   JOIN projects p ON p.generation = r.project_generation
                  WHERE p.id = ? AND p.generation = ? AND p.active AND r.git_ref = ?
                    AND r.git_generation < ? AND r.git_sha != ?
                  ORDER BY r.git_generation DESC, r.created_at DESC, a.selection_revision DESC, a.assessment_id
                  LIMIT 1",
            ).bind(source.project).bind(source.registration).bind(reference).bind(generation).bind(sha)
                .fetch_optional(&state.store.pool).await;
            match previous {
                Ok(Some((sha, run, id))) => {
                    view.status = "stale";
                    view.label = "Нет отчёта для текущего SHA";
                    view.message = None;
                    view.previous_sha = Some(sha);
                    view.exact = Some(owner_analysis_path(source.project, source.registration, &run, &id));
                }
                Ok(None) => {}
                Err(_) => view.read_error = true,
            }
        }
        view
    }

    async fn measure(&mut self, state: &HttpState, source: &CoverageContext<'_>, value: &CoverageMeasurement, partial: bool) {
        self.status = if partial { "partial" } else { "available" };
        self.label = if partial { "Частичное покрытие" } else { "Отчёт подтверждён" };
        self.message = None;
        // A display name derived from current configuration is usable only if
        // it reproduces the immutable scope fingerprint of this measurement.
        let root = state.config.coverage_sources.get(source.project)
            .and_then(|scopes| scopes.get(&value.canonical_scope))
            .map_or("", |scope| &scope.repository_root);
        let scope = digest_parts(&[b"coverage-scope:v1", value.canonical_scope.as_bytes(), root.as_bytes(),
            &value.mapping_version.to_le_bytes(), &value.source_proof.manifest_version.to_le_bytes()]);
        self.scope = Some(if scope != value.scope_digest {
            value.canonical_scope.clone()
        } else if root.is_empty() {
            "Корень проекта".into()
        } else {
            format!("{root}/")
        });
        self.files = Some(count_pair(value.files_mapped, value.files_reported));
        self.axes = vec![
            CoverageAxis::new("Строки", value.lines_covered, value.lines_total, "Нет измеряемых строк"),
            CoverageAxis::new("Ветви", value.branches_covered, value.branches_total, match value.branches_reason.as_deref() {
                Some("coverage_branch_incomplete") => "Данные о ветвях противоречат друг другу или неполны",
                _ => "В отчёте нет данных о ветвях",
            }),
        ];
        let selected = sqlx::query_as::<_, StoredCoverage>(
            "SELECT CASE r.format WHEN 'lcov' THEN 'LCOV' ELSE 'Cobertura' END AS format,
                    strftime('%Y-%m-%d %H:%M:%S UTC', r.received_at, 'unixepoch') AS received,
                    r.receipt_id AS receipt, r.producer, r.producer_version,
                    CASE WHEN ? THEN e.payload END AS payload
               FROM coverage_evidence e JOIN coverage_receipts r ON r.receipt_id = e.receipt_id
               JOIN projects p ON p.generation = e.project_generation
              WHERE p.id = ? AND p.active AND e.project_generation = ? AND e.evidence_id = ?
                AND e.snapshot_digest = ? AND e.canonical_scope = ? AND e.selection_revision = ?
                AND r.project_generation = e.project_generation AND r.report_digest = ?
                AND e.input_digest = ? AND r.evidence_id = e.evidence_id",
        ).bind(!source.compact).bind(source.project).bind(source.registration).bind(&value.evidence_id)
            .bind(&value.snapshot_digest).bind(&value.canonical_scope).bind(value.selection_revision)
            .bind(&value.report_digest).bind(&value.input_digest).fetch_one(&state.store.pool).await;
        match selected {
            Ok(selected) => {
                self.selected = Some(SelectedCoverage {
                    format: selected.format, received: selected.received, revision: value.selection_revision,
                    producer: producer_label(&selected.producer, &selected.producer_version),
                    verified_target: value.verified_sha.as_ref().map(|sha| {
                        let sha: String = sha.chars().take(8).collect();
                        match value.source_proof.git_ref.as_deref() {
                            Some(reference) => {
                                let name = reference.strip_prefix("refs/heads/").unwrap_or(reference);
                                format!("{name} / {sha}")
                            }
                            None => sha,
                        }
                    }),
                });
                if !source.compact {
                    let evidence = selected.payload.as_deref().and_then(|payload| {
                        let input = digest_parts(&[b"coverage-input:v1", payload.as_bytes(),
                            value.normalized_digest.as_bytes(), selected.producer.as_bytes(),
                            selected.producer_version.as_bytes()]);
                        if input != value.input_digest { return None; }
                        serde_json::from_str::<PathEvidence>(payload).ok()
                    });
                    match evidence {
                        Some(evidence) => self.evidence = Some(CoverageProvenance {
                            measurement: value.clone(), receipt: selected.receipt, paths: evidence.path_diagnostics,
                        }),
                        None => self.read_error = true,
                    }
                }
            }
            Err(_) => self.read_error = true,
        }
        let replacement = sqlx::query_as::<_, CoverageAttempt>(
            "SELECT r.receipt_id AS id, strftime('%Y-%m-%d %H:%M:%S UTC', r.received_at, 'unixepoch') AS received,
                    r.status, r.reason, r.declared_scope, r.claimed_sha, r.snapshot_digest,
                    CASE r.format WHEN 'lcov' THEN 'LCOV' ELSE 'Cobertura' END AS format
               FROM coverage_receipts r JOIN projects p ON p.generation = r.project_generation
              WHERE p.id = ? AND p.active AND r.project_generation = ? AND r.matched_snapshot_digest = ?
                AND r.canonical_scope = ? AND r.retained_evidence_id = ?
                AND r.status IN ('invalid', 'source_mismatch', 'conflict')
              ORDER BY r.received_at DESC, r.rowid DESC LIMIT 1",
        ).bind(source.project).bind(source.registration).bind(&value.snapshot_digest)
            .bind(&value.canonical_scope).bind(&value.evidence_id).fetch_optional(&state.store.pool).await;
        match replacement {
            Ok(replacement) => self.attempt = replacement,
            Err(_) => self.read_error = true,
        }
    }

    fn omitted(&self) -> usize {
        self.evidence.as_ref().map_or(0, |evidence|
            evidence.measurement.files_reported.saturating_sub(evidence.measurement.files_mapped))
    }

    async fn unselected(&mut self, state: &HttpState, source: &CoverageContext<'_>) {
        let snapshot = source.report.map(|report| report.snapshot_digest.as_str());
        if source.sha.is_none() && snapshot.is_none() { return; }
        let attempt = sqlx::query_as::<_, CoverageAttempt>(
            "SELECT r.receipt_id AS id, strftime('%Y-%m-%d %H:%M:%S UTC', r.received_at, 'unixepoch') AS received,
                    r.status, r.reason, r.declared_scope, r.claimed_sha, r.snapshot_digest,
                    CASE r.format WHEN 'lcov' THEN 'LCOV' ELSE 'Cobertura' END AS format
               FROM coverage_receipts r JOIN projects p ON p.generation = r.project_generation
              WHERE p.id = ?1 AND p.active AND r.project_generation = ?2
                AND r.declared_scope = COALESCE(?3, p.git_ref)
                AND r.retained_evidence_id IS NULL AND r.status IN ('pending','expired','invalid','source_mismatch')
                AND (r.matched_snapshot_digest = ?4
                     OR (r.matched_snapshot_digest IS NULL AND
                         (r.snapshot_digest = ?4 OR (r.claimed_sha = ?5 AND (?4 IS NOT NULL OR r.snapshot_digest IS NULL)))))
              ORDER BY r.received_at DESC, r.rowid DESC LIMIT 1",
        ).bind(source.project).bind(source.registration).bind(source.reference)
            .bind(snapshot).bind(source.sha).fetch_optional(&state.store.pool).await;
        match attempt {
            Ok(Some(attempt)) => {
                (self.status, self.label, self.message) = match attempt.status.as_str() {
                    "pending" => ("pending", "Ожидаем подтверждения", Some("Отчёт получен. Проверяем снимок и область. После подтверждения здесь появятся измерения.")),
                    "expired" => ("expired", "Срок ожидания истёк", Some("Загрузите отчёт из CI после подтверждения источника.")),
                    "source_mismatch" => ("source_mismatch", "Источник не совпадает", Some("Проверьте коммит, снимок и область в CI. Загрузите отчёт для источника этого анализа.")),
                    _ => ("invalid", "Отчёт отклонён", Some("Исправьте отчёт и повторите загрузку из CI.")),
                };
                self.attempt = Some(attempt);
            }
            Ok(None) => {}
            Err(_) => self.read_error = true,
        }
    }
}

async fn overview_coverage(state: &HttpState, observation: &ProjectObservation, result: Option<&PublishedAssessment>) -> OwnerTestCoverage {
    OwnerTestCoverage::load(state, CoverageContext {
        project: &observation.project, registration: &observation.registration,
        reference: Some(&observation.git_ref), sha: observation.sha.as_deref(),
        git_generation: observation.generation, compact: true,
        report: result.filter(|result| !result.stale).map(|result| &result.report.report),
    }).await
}

async fn owner_coverage(
    State(state): State<HttpState>, headers: HeaderMap, Path(project): Path<String>,
) -> Response {
    match owner_session(&state.store, &headers).await {
        Ok(Some(_)) => {}
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    if !owner_project_id(&project) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let projection = match state.snapshots.current_projection(&project).await {
        Ok(value) => value,
        Err(Error("project_not_found")) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let coverage = overview_coverage(&state, &projection.observation, projection.published.as_ref()).await;
    if coverage.read_error { return StatusCode::SERVICE_UNAVAILABLE.into_response(); }
    owner_response(StatusCode::OK, coverage)
}

#[derive(Default, Template)]
#[template(path = "overview-delivery.html")]
struct OverviewDeliveries {
    rows: Vec<OverviewDelivery>,
    repository: Option<String>,
}

struct OverviewDelivery {
    id: String,
    repository: String,
    sha: String,
    short_sha: String,
    contexts: Vec<crate::storage::server::github::checks::CheckDeliveryContext>,
    target: String,
    analysis: String,
    settings: String,
    short_run: String,
    short_assessment: String,
    previous_commit: bool,
    previous_assessment: bool,
    previous_binding: bool,
}

impl OverviewDeliveries {
    async fn load(state: &HttpState, project: &str, generation: &str) -> Result<Self> {
        let Some(app) = &state.config.github else { return Ok(Self::default()) };
        let mut rows = Vec::new();
        for row in state.store.exhausted_check_deliveries(app.app_id, generation).await? {
            let Some(saved) = github::delivery_assessment(state, project, generation, &row).await? else { continue };
            let Some(assessment) = &saved.report.report.assessment else { continue };
            let Some(settings) = github::delivery_path(project, &row) else { continue };
            let contexts = github::delivery_contexts(state, generation, &row).await?;
            rows.push(OverviewDelivery {
                target: github::delivery_target(&row, &contexts),
                short_sha: row.head_sha.chars().take(7).collect(),
                analysis: owner_analysis_path(project, generation, &saved.run.id, &assessment.id),
                settings,
                short_run: saved.run.id.chars().take(8).collect(),
                short_assessment: assessment.id.chars().take(8).collect(),
                previous_commit: github::previous_main(&contexts),
                previous_assessment: row.previous_assessment,
                previous_binding: row.previous_binding,
                contexts, id: row.external_id, repository: row.repository, sha: row.head_sha,
            });
        }
        let repository = rows.first().map(|row| &row.repository)
            .filter(|name| rows.iter().all(|row| &row.repository == *name)).cloned();
        Ok(Self { rows, repository })
    }
}

async fn owner_delivery(
    State(state): State<HttpState>, headers: HeaderMap, Path(project): Path<String>,
) -> Response {
    match owner_session(&state.store, &headers).await {
        Ok(Some(_)) => {}
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(_) => return owner_unavailable(),
    }
    if !owner_project_id(&project) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let generation = match state.store.github_settings(&project).await {
        Ok(saved) => saved.project_generation,
        Err(Error("project_not_found")) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return owner_unavailable(),
    };
    match OverviewDeliveries::load(&state, &project, &generation).await {
        Ok(delivery) => owner_response(StatusCode::OK, delivery),
        Err(_) => owner_unavailable(),
    }
}

#[derive(serde::Serialize)]
pub(super) struct LiveTool {
    pub(super) name: String,
    pub(super) status: &'static str,
    pub(super) label: &'static str,
    pub(super) reason: Option<String>,
}

impl LiveTool {
    fn new(name: String, status: &'static str, code: Option<&str>) -> Self {
        let label = match status {
            "running" => "Выполняется",
            "completed" => "Завершён",
            "not_applicable" => "Неприменим",
            "skipped" => "Пропущен",
            _ => "Не завершён",
        };
        let reason = match code {
            Some(code) => Some(owner_reason(Some(code))),
            None if status == "not_applicable" => Some("Нет применимых файлов".into()),
            None => None,
        };
        Self { name, status, label, reason }
    }
}

struct OwnerBranchRun {
    id: String,
    sha: String,
    admitted_at: String,
    status: &'static str,
    href: String,
    action: &'static str,
}

impl OwnerBranchRun {
    fn new(project: &str, registration: &str, run: BranchRun) -> Self {
        let (href, action) = match run.assessment {
            Some(id) if run.state == "completed" =>
                (owner_analysis_path(project, registration, &run.id, &id), "Итог →"),
            _ => (owner_live_path(project, registration, &run.id, run.attempt), "Ход →"),
        };
        Self {
            id: run.id, sha: run.sha, admitted_at: run.admitted_at,
            status: owner_run_status(&run.state),
            href, action,
        }
    }
}

pub(super) fn owner_run_status(state: &str) -> &'static str {
    match state {
        "queued" => "Запуск в очереди",
        "running" => "Анализ выполняется",
        "cancelling" => "Запуск отменяется",
        "cancelled" => "Запуск отменён",
        "failed" => "Не удалось завершить проверку",
        "completed" => "Анализ завершён",
        _ => "Состояние запуска недоступно",
    }
}

struct OwnerOverviewResult {
    run: String,
    sha: String,
    admitted_at: String,
    stale: bool,
    metrics: OwnerMetrics,
    exact: Option<String>,
    tools: Vec<LiveTool>,
}

impl OwnerOverviewResult {
    fn new(project: &str, registration: &str, value: PublishedAssessment) -> Self {
        let report = &value.report.report;
        let exact = report.assessment.as_ref()
            .map(|assessment| owner_analysis_path(project, registration, &value.run.id, &assessment.id));
        Self {
            run: value.run.id,
            sha: value.run.sha,
            admitted_at: value.run.admitted_at,
            stale: value.stale,
            metrics: OwnerMetrics::from_report(report),
            exact,
            tools: report.tools.iter().map(|tool|
                LiveTool::new(tool.tool.clone(), remote::observed_status(&tool.status), tool.reason.as_deref())
            ).collect(),
        }
    }
}

#[derive(serde::Serialize)]
struct LiveStatus {
    identity: String,
    state: String,
    label: &'static str,
    checked_at: String,
    tools: Vec<LiveTool>,
    summary: String,
}

fn is_active(run: &BranchRun) -> bool {
    matches!(run.state.as_str(), "queued" | "running" | "cancelling")
}

async fn live_status(
    state: &HttpState, observation: &ProjectObservation, run: &BranchRun,
) -> Result<LiveStatus> {
    let tools: Vec<_> = if run.state == "running" {
        observed_tools(state, &observation.project, &observation.registration, &run.id, run.attempt).await?
    } else {
        Vec::new()
    };
    let summary = [
        ("completed", "завершено"),
        ("running", "в работе"),
        ("not_applicable", "неприменимо"),
        ("skipped", "пропущено"),
        ("incomplete", "не завершено"),
    ].into_iter().filter_map(|(status, label)| {
        let count = tools.iter().filter(|tool| tool.status == status).count();
        (count > 0).then(|| format!("{count} {label}"))
    }).collect::<Vec<_>>().join(" · ");
    // The digest fences every field from the trusted branch selection without
    // passing session or lease credentials to the browser.
    let identity = digest_parts(&[
        b"owner-progress:v1", observation.project.as_bytes(), observation.registration.as_bytes(),
        observation.git_ref.as_bytes(), &run.generation.to_le_bytes(), run.sha.as_bytes(),
        run.id.as_bytes(), &run.attempt.to_le_bytes(),
    ]);
    let checked_at = progress_time(state).await?;
    Ok(LiveStatus {
        identity, state: run.state.clone(), label: owner_run_status(&run.state), checked_at, tools, summary,
    })
}

pub(super) async fn observed_tools(
    state: &HttpState, project: &str, registration: &str, run: &str, attempt: i64,
) -> Result<Vec<LiveTool>> {
    Ok(state.progress.read(&state.snapshots, project, registration, run, attempt).await?
        .into_iter().map(|tool| LiveTool::new(tool.name.into(), tool.status, tool.reason.as_deref()))
        .collect())
}

pub(super) async fn progress_time(state: &HttpState) -> Result<String> {
    sqlx::query_scalar("SELECT strftime('%Y-%m-%d %H:%M:%S UTC', 'now')")
        .fetch_one(&state.store.pool).await.map_err(|_| OWNER_STORAGE)
}

async fn owner_progress(
    State(state): State<HttpState>, headers: HeaderMap, Path(project): Path<String>,
) -> Response {
    match owner_session(&state.store, &headers).await {
        Ok(Some(_)) => {}
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    if !owner_project_id(&project) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (observation, active) = match state.snapshots.branch_activity(&project).await {
        Ok(pair) => pair,
        Err(Error("project_not_found")) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let Some(run) = active.filter(is_active) else {
        return Json(Option::<LiveStatus>::None).into_response();
    };
    let status = match live_status(&state, &observation, &run).await {
        Ok(status) => status,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    match state.snapshots.branch_activity(&project).await {
        Ok((current, Some(active))) if current == observation && active == run => Json(Some(status)).into_response(),
        Ok(_) | Err(Error("project_not_found")) => Json(Option::<LiveStatus>::None).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn progress_script() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        include_str!("progress.js"),
    )
}

async fn owner_overview(
    State(state): State<HttpState>, headers: HeaderMap, Path(project): Path<String>,
) -> Response {
    let path = format!("/owner/projects/{project}");
    let session = match owner_session(&state.store, &headers).await {
        Ok(Some(session)) => session,
        Ok(None) => return owner_expired(Some(&path)),
        Err(_) => return owner_unavailable(),
    };
    if !owner_project_id(&project) {
        return owner_notice(StatusCode::NOT_FOUND, "Проект недоступен.");
    }
    let projection = match state.snapshots.current_projection(&project).await {
        Ok(value) => value,
        Err(Error("project_not_found")) => return owner_notice(StatusCode::NOT_FOUND, "Проект недоступен."),
        Err(_) => return owner_unavailable(),
    };
    let observation = projection.observation;
    let coverage = overview_coverage(&state, &observation, projection.published.as_ref()).await;
    let run = |run| OwnerBranchRun::new(&project, &observation.registration, run);
    let progress = if let Some(active) = projection.active.as_ref().filter(|run| is_active(run)) {
        match live_status(&state, &observation, active).await {
            Ok(status) => Some(status),
            Err(_) => return owner_unavailable(),
        }
    } else {
        None
    };
    let work = projection.active.map(run);
    let recent = projection.recent.into_iter().map(run).collect();
    let result = projection.published.map(|value| OwnerOverviewResult::new(&project, &observation.registration, value));
    let history = owner_history_path(&project, &observation.git_ref);
    let exact = result.as_ref().filter(|value| !value.stale).and_then(|value| value.exact.as_deref());
    let work_href = work.as_ref().map(|run| run.href.as_str());
    let analysis = if progress.is_some() { work_href } else { exact.or(work_href) };
    let findings = (analysis == exact).then_some(exact).flatten().map(|url| format!("{url}/findings"));
    let delivery = OverviewDeliveries::load(&state, &project, &observation.registration).await;
    let delivery_failed = delivery.is_err();
    owner_response(StatusCode::OK, OwnerOverview {
        layout: OwnerLayout::new("Обзор", owner_theme(&headers)).owner_page(&state, session, &path)
            .project_navigation(&project, "overview", analysis, findings.as_deref(), Some(&history)),
        project, reference: observation.git_ref, observed: observation.generation.is_some(),
        observed_at: observation.observed_at, sha: observation.sha, history, work, progress, result, coverage, recent,
        delivery: delivery.unwrap_or_default(), delivery_failed, delivery_configured: state.config.github.is_some(),
    })
}
