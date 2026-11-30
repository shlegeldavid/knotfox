//! Owner-only history. Window pins are selected before opening bulky report assets.

use super::{
    baseline,
    projection::{AssessmentPin, assessment_pin_columns, default_assessment_joins},
    *,
};
use crate::sources::git_lineage::Evidence;
use crate::assessment::rating::{Axis, Grade};

const PAGE_SIZE: usize = 12;
const MAX_HISTORY_BATCHES: usize = 8;
pub(crate) const INVALID_HISTORY: Error = Error("invalid_history");
pub(crate) const UNPROVED_BRANCH: Error = Error("history_branch_unproved");
pub(crate) const UNAVAILABLE_ASSESSMENT: Error = Error("history_assessment_unavailable");

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct Branch {
    registration: String,
    git_ref: String,
    git_url: String,
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct HistoryPin {
    id: String,
    observed_at: i64,
    date: String,
    snapshot_digest: String,
    git_ref: Option<String>,
    sha: Option<String>,
    git_generation: Option<i64>,
    #[sqlx(flatten)]
    assessment: AssessmentPin,
}

#[derive(Debug, PartialEq, Eq)]
struct PagePins {
    branch: Branch,
    reference: String,
    ceiling: i64,
    focus: Option<HistoryPin>,
    points: Vec<HistoryPin>,
}

pub(crate) struct HistoryPage {
    pub registration: String,
    pub reference: String,
    pub rows: Vec<HistoryPoint>,
    pub previous: Option<HistoryPoint>,
    pub next: Option<String>,
}

#[derive(Debug)]
pub(crate) struct HistoryPoint {
    pub run: String,
    pub assessment: Option<String>,
    pub time: i64,
    pub date: String,
    pub sha: String,
    pub snapshot: String,
    pub source: &'static str,
    pub metrics: [Sample; Metric::ALL.len()],
    pub reason: Option<&'static str>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Metric {
    Grade, New, Existing, Duplication, Complexity,
    #[serde(alias = "coverage")]
    CoverageLines,
    CoverageBranches,
}

use serde::Deserialize;

impl Metric {
    pub(crate) const ALL: [Self; 7] = [Self::Grade, Self::New, Self::Existing, Self::Duplication,
        Self::Complexity, Self::CoverageLines, Self::CoverageBranches];

    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::Grade => "grade", Self::New => "new", Self::Existing => "existing",
            Self::Duplication => "duplication", Self::Complexity => "complexity",
            Self::CoverageLines => "coverage_lines", Self::CoverageBranches => "coverage_branches",
        }
    }

    pub(crate) fn is_coverage(self) -> bool {
        matches!(self, Self::CoverageLines | Self::CoverageBranches)
    }

    pub(crate) fn sample(self, point: &HistoryPoint) -> &Sample {
        &point.metrics[self as usize]
    }
}

#[derive(Debug, Default)]
pub(crate) struct Sample {
    pub value: Option<u64>,
    pub evidence: String,
    pub scope: String,
    pub reason: &'static str,
    pub compatibility: Option<Compatibility>,
    pub coverage: CoverageSample,
}

#[derive(Debug, Default)]
pub(crate) struct CoverageSample {
    pub numerator: Option<u64>,
    pub denominator: Option<u64>,
    identity: Option<CoverageIdentity>,
}

#[derive(Debug)]
struct CoverageIdentity {
    scope: (String, String, String),
    method: (String, String, String, u32, u32),
    mapping: String,
    lineage: (Option<String>, Option<String>, u32, bool, Option<i64>),
}

impl Sample {
    pub(crate) fn coverage_difference(&self, other: &Self) -> Vec<&'static str> {
        match (&self.coverage.identity, &other.coverage.identity) {
            (Some(before), Some(after)) => {
                let mut reasons = Vec::new();
                if before.scope != after.scope { reasons.push("Смена области"); }
                if before.method != after.method || before.mapping != after.mapping {
                    reasons.push("Смена методики");
                }
                if before.lineage != after.lineage { reasons.push("Смена происхождения источника"); }
                reasons
            }
            _ if self.value.is_some() && other.value.is_some() => vec!["Совместимость не подтверждена"],
            _ => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Compatibility {
    scope: String,
    policy: String,
    tools: Vec<(String, String, String, BTreeMap<String, String>)>,
    baseline: Option<(u64, String)>,
}

impl Compatibility {
    pub(crate) fn difference(&self, other: &Self) -> Vec<&'static str> {
        let mut reasons = Vec::new();
        if self.scope != other.scope { reasons.push("Смена области измерения"); }
        if self.policy != other.policy { reasons.push("Смена политики или метода"); }
        if self.tools != other.tools { reasons.push("Смена инструмента, парсера или данных"); }
        if self.baseline != other.baseline { reasons.push("Смена baseline"); }
        reasons
    }
}

#[derive(Debug)]
pub(crate) struct Ratio {
    pub hundredths: u64,
    pub numerator: u64,
    pub denominator: u64,
    pub scope: String,
    pub unit: String,
    formats: BTreeSet<String>,
}

fn hundredths(numerator: u64, denominator: u64) -> Option<u64> {
    (denominator != 0 && numerator <= denominator).then(|| {
        let denominator = u128::from(denominator);
        ((u128::from(numerator) * 10_000 + denominator / 2) / denominator) as u64
    })
}

fn structural_ratio(report: &RunReport, axis: impl Fn(&crate::assessment::rating::Area) -> &Axis, unit: &str) -> Option<Ratio> {
    let rating = report.maintainability.as_ref()?;
    let mut numerator = 0u64;
    let mut denominator = 0u64;
    let mut formats = BTreeSet::new();
    for name in &rating.rated_scope {
        let axis = axis(rating.areas.get(name)?);
        if axis.reason.is_some() || axis.eligible_files != axis.checked_files || !axis.omitted.is_empty()
            || axis.percent_hundredths? != hundredths(axis.numerator, axis.denominator)?
        {
            return None;
        }
        numerator = numerator.checked_add(axis.numerator)?;
        denominator = denominator.checked_add(axis.denominator)?;
        formats.extend(axis.formats.iter().cloned());
    }
    Some(Ratio {
        hundredths: hundredths(numerator, denominator)?, numerator, denominator, unit: unit.into(), formats,
        scope: format!("Оценённые компоненты · {}", rating.rated_scope.join(", ")),
    })
}

/// The project measurement from jscpd takes precedence over a fully measured
/// structural aggregate, whose components have disjoint physical-line ownership.
pub(crate) fn project_duplication(report: &RunReport) -> Option<Ratio> {
    let project = report.tools.iter().find(|value| value.tool == "jscpd").and_then(|tool| {
        let value = tool.metric.as_ref()?;
        if !value.complete || value.reason.is_some() { return None; }
        let (numerator, denominator) = (value.numerator as u64, value.denominator as u64);
        Some(Ratio {
            hundredths: hundredths(numerator, denominator)?, numerator, denominator, unit: value.unit.clone(),
            scope: "Область проверки jscpd".into(),
            formats: tool.capability_evidence.iter().filter_map(|item| item.format.clone()).collect(),
        })
    });
    project.or_else(|| structural_ratio(report, |area| &area.duplication, "физические строки"))
}

pub(crate) fn format_percent(value: u64) -> String {
    format!("{},{:02} %", value / 100, value % 100)
}

struct Boundary {
    ceiling: i64,
    before_time: i64,
    before_run: String,
}

fn cursor_stamp(branch: &Branch, reference: &str, query_key: &str, boundary: &str) -> String {
    digest_parts(&[
        b"history-window:v1", branch.registration.as_bytes(), reference.as_bytes(),
        query_key.as_bytes(), boundary.as_bytes(),
    ])
}

fn cursor_after(pins: &PagePins, query_key: &str, time: i64, run: &str) -> String {
    let value = format!("{}.{time}.{run}", pins.ceiling);
    let stamp = cursor_stamp(&pins.branch, &pins.reference, query_key, &value);
    format!("{value}.{stamp}")
}

fn read_cursor(branch: &Branch, reference: &str, query_key: &str, cursor: &str) -> Result<Boundary> {
    let (boundary, stamp) = cursor.rsplit_once('.').ok_or(INVALID_HISTORY)?;
    let [ceiling, before_time, before_run] = boundary.split('.').collect::<Vec<_>>()[..] else {
        return Err(INVALID_HISTORY);
    };
    if !is_hex(before_run, 32) || stamp != cursor_stamp(branch, reference, query_key, boundary) {
        return Err(INVALID_HISTORY);
    }
    let ceiling = ceiling.parse::<i64>().map_err(|_| INVALID_HISTORY)?;
    let before_time = before_time.parse::<i64>().map_err(|_| INVALID_HISTORY)?;
    if ceiling <= 0 || before_time < 0 {
        return Err(INVALID_HISTORY);
    }
    Ok(Boundary { ceiling, before_time, before_run: before_run.into() })
}

macro_rules! history_pin_sql {
    ($conditions:literal) => {concat!("
    SELECT r.id, r.created_at AS observed_at, r.snapshot_digest, r.git_ref, r.git_sha AS sha,
           r.git_generation, strftime('%Y-%m-%d %H:%M:%S UTC', r.created_at / 1000.0, 'unixepoch') AS date,
           a.assessment_id AS original, ", assessment_pin_columns!(),
           " FROM runs r", default_assessment_joins!(), $conditions)};
}

impl SnapshotStorage {
    pub(crate) async fn owner_history(
        self: &Arc<Self>, project: &str, reference: Option<&str>, focus: Option<&str>,
        assessment: Option<&str>, cursor: Option<&str>, query_key: &str,
    ) -> Result<HistoryPage> {
        let mut anchor_focus = false;
        'retry: for _ in 0..4 {
            let pins = self.history_pins(project, reference, focus, cursor, query_key, anchor_focus).await?;
            let scope = AuthContext::new(String::new(), project.into(), pins.branch.registration.clone(), 0);
            if let Some(pin) = &pins.focus
                && direct_ref(pin).is_none()
            {
                let proof = baseline::source_lineage(&self.store.pool, &pins.branch.registration, &pin.id).await?;
                let original = self.original_report(&scope, &pin.id).await?;
                if verified_source(&pins.branch, &pins.reference, pin, &original.report, proof).is_none() {
                    return Err(UNPROVED_BRANCH);
                }
            }
            let mut points = Vec::with_capacity(PAGE_SIZE + 1);
            let mut batches = vec![(cursor.map(str::to_owned), pins)];
            for index in 0..MAX_HISTORY_BATCHES {
                let (_, batch) = &batches[index];
                for pin in &batch.points {
                    let exact = assessment.filter(|_| focus == Some(&pin.id));
                    if let Some(point) = self.history_point(&scope, &batch.branch, &batch.reference, pin, exact).await? {
                        points.push(point);
                        if points.len() > PAGE_SIZE {
                            break;
                        }
                    }
                }
                if points.len() > PAGE_SIZE || batch.points.len() <= PAGE_SIZE {
                    break;
                }
                if index + 1 == MAX_HISTORY_BATCHES {
                    return Err(Error("history_window_unavailable"));
                }
                let last = batch.points.last().expect("nonempty history batch");
                let next = cursor_after(batch, query_key, last.observed_at, &last.id);
                let next_batch = self.history_pins(project, reference, focus, Some(&next), query_key, anchor_focus).await?;
                if next_batch.branch != batch.branch || next_batch.focus != batch.focus {
                    continue 'retry;
                }
                batches.push((Some(next), next_batch));
            }
            for (cursor, batch) in &batches {
                if *batch != self.history_pins(project, reference, focus, cursor.as_deref(), query_key, anchor_focus).await? {
                    continue 'retry;
                }
            }
            let (_, pins) = batches.swap_remove(0);
            if let Some(run) = focus.filter(|_| assessment.is_some() && cursor.is_none() && !anchor_focus)
                && !points.iter().take(PAGE_SIZE).any(|point| point.run == run)
            {
                anchor_focus = true;
                continue 'retry;
            }
            if let Some((run, assessment)) = focus.zip(assessment)
                && !points.iter().any(|point| point.run == run && point.assessment.as_deref() == Some(assessment))
            {
                self.owner_assessment(project, &pins.branch.registration, run, assessment)
                    .await.map_err(history_assessment_error)?;
            }
            let previous = if points.len() > PAGE_SIZE { points.pop() } else { None };
            let next = previous.as_ref().map(|_| {
                let point = &points[PAGE_SIZE - 1];
                cursor_after(&pins, query_key, point.time, &point.run)
            });
            return Ok(HistoryPage {
                registration: pins.branch.registration, reference: pins.reference,
                rows: points.into_iter().rev().collect(), previous, next,
            });
        }
        Err(Error("history_changed"))
    }

    async fn history_pins(
        self: &Arc<Self>, project: &str, reference: Option<&str>, focus: Option<&str>,
        cursor: Option<&str>, query_key: &str, anchor_focus: bool,
    ) -> Result<PagePins> {
        let mut tx = self.store.pool.begin().await.map_err(|_| FAILED)?;
        let branch: Branch = sqlx::query_as(
            "SELECT generation AS registration, git_ref, git_url FROM projects WHERE id = ? AND active = 1",
        ).bind(project).fetch_optional(&mut *tx).await.map_err(|_| FAILED)?.ok_or(NOT_FOUND)?;
        let (reference, focus) = match focus {
            Some(run) => {
                let pin: HistoryPin = sqlx::query_as(history_pin_sql!(
                    " WHERE r.project_generation = ? AND r.id = ? AND r.state = 'completed'"
                )).bind(&branch.registration).bind(run)
                    .fetch_optional(&mut *tx).await.map_err(|_| FAILED)?.ok_or(UNPROVED_BRANCH)?;
                let proof = baseline::source_lineage(&mut *tx, &branch.registration, run).await?;
                let proven = direct_ref(&pin).map(str::to_owned)
                    .or_else(|| proof.filter(|value| origin_matches(&branch, value)).map(|value| value.capsule.git_ref))
                    .ok_or(UNPROVED_BRANCH)?;
                if reference.is_some_and(|value| value != proven) {
                    return Err(UNPROVED_BRANCH);
                }
                (proven, Some(pin))
            }
            None if reference.is_none_or(|value| value == branch.git_ref) => (branch.git_ref.clone(), None),
            None => return Err(UNPROVED_BRANCH),
        };
        let boundary = cursor.map(|value| read_cursor(&branch, &reference, query_key, value)).transpose()?;
        let ceiling = match &boundary {
            Some(boundary) => boundary.ceiling,
            None => sqlx::query_scalar("SELECT COALESCE(MAX(admission_sequence), 0) FROM runs WHERE project_generation = ?")
                .bind(&branch.registration).fetch_one(&mut *tx).await.map_err(|_| FAILED)?,
        };
        let anchor = focus.as_ref().filter(|_| anchor_focus && boundary.is_none());
        let points = sqlx::query_as(history_pin_sql!("
             LEFT JOIN run_lineage l ON l.run_id = r.id AND l.project_generation = r.project_generation
            WHERE r.project_generation = ?1 AND r.state = 'completed'
              AND (r.git_ref = ?2 OR (r.git_ref IS NULL AND l.ref = ?2))
              AND r.admission_sequence <= ?3 AND (?4 IS NULL OR (r.created_at, r.id) < (?4, ?5))
              AND (?7 IS NULL OR (r.created_at, r.id) <= (?7, ?8))
              AND NOT EXISTS (SELECT 1 FROM baseline_rechecks j
                  WHERE j.job_run = r.id AND j.project_generation = r.project_generation)
            ORDER BY r.created_at DESC, r.id DESC LIMIT ?6"
        )).bind(&branch.registration).bind(&reference).bind(ceiling)
            .bind(boundary.as_ref().map(|value| value.before_time))
            .bind(boundary.as_ref().map(|value| &value.before_run)).bind(PAGE_SIZE as i64 + 1)
            .bind(anchor.map(|value| value.observed_at)).bind(anchor.map(|value| value.id.as_str()))
            .fetch_all(&mut *tx).await.map_err(|_| FAILED)?;
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(PagePins { branch, reference, ceiling, focus, points })
    }

    async fn history_point(
        self: &Arc<Self>, scope: &AuthContext, branch: &Branch, reference: &str, pin: &HistoryPin,
        exact: Option<&str>,
    ) -> Result<Option<HistoryPoint>> {
        let original = match self.original_report(scope, &pin.id).await {
            Ok(report) => report,
            Err(error @ Error("results_busy")) => return Err(error),
            Err(_) if exact.is_some() => return Err(UNAVAILABLE_ASSESSMENT),
            Err(_) if direct_ref(pin) == Some(reference) => {
                let mut point = HistoryPoint::new(pin, pin.sha.clone().unwrap_or_default(), "Git");
                point.reason = Some("Сохранённый отчёт недоступен");
                return Ok(Some(point));
            }
            Err(_) => return Ok(None),
        };
        let proof = if pin.git_ref.is_none() {
            baseline::source_lineage(&self.store.pool, &branch.registration, &pin.id).await?
        } else {
            None
        };
        let Some(source) = verified_source(branch, reference, pin, &original.report, proof) else {
            return Ok(None);
        };
        let mut point = HistoryPoint::new(pin, original.report.base.clone(), source);
        if original.report.assessment.as_ref().map(|assessment| &assessment.id) != pin.assessment.original.as_ref() {
            if exact.is_some() { return Err(UNAVAILABLE_ASSESSMENT); }
            point.reason = Some("Версия оценки не совпадает с сохранённой");
            return Ok(Some(point));
        }
        let saved = match exact {
            Some(id) if pin.assessment.original.as_deref() == Some(id) => self.attach_assessment(original, None).await?,
            Some(id) => self.derived_assessment(scope, &pin.id, id, original).await.map_err(history_assessment_error)?,
            None => self.default_assessment(scope, &pin.id, &pin.assessment, original).await?,
        };
        let report = &saved.report;
        let Some(assessment) = &report.assessment else {
            point.reason = Some("Версия оценки отсутствует в сохранённом отчёте");
            return Ok(Some(point));
        };
        point.assessment = Some(assessment.id.clone());
        let counts = match self.owner_comparison_for(&scope.project_id, &scope.generation, report, true).await {
            Ok((_, pair)) if pair.reason.is_none() && pair.totals["unknown"] == 0
                 && !report.finding_coverage().result_loss => {
                Ok((pair.totals["new"] as u64, pair.totals["existing"] as u64))
            }
            Ok((_, pair)) => Err(pair.reason.unwrap_or("comparison_evidence_unavailable")),
            Err(error @ Error("results_busy")) => return Err(error),
            Err(error) => Err(error.0),
        };
        let method = if let Some(measurement) = report.test_coverage.as_ref().and_then(|item| item.measurement.as_ref()) {
            sqlx::query_as::<_, (String, String, String)>(
                "SELECT q.format, q.producer, q.producer_version
                   FROM coverage_evidence e JOIN coverage_receipts q ON q.receipt_id = e.receipt_id
                    AND q.project_generation = e.project_generation AND q.evidence_id = e.evidence_id
                  WHERE e.project_generation = ? AND e.evidence_id = ? AND e.input_digest = ?",
            ).bind(&scope.generation).bind(&measurement.evidence_id).bind(&measurement.input_digest)
                .fetch_optional(&self.store.pool).await.map_err(|_| FAILED)?
        } else {
            None
        };
        point.metrics = measurements(report, assessment, counts, method.as_ref());
        Ok(Some(point))
    }
}

fn history_assessment_error(error: Error) -> Error {
    match error {
        Error("assessment_invalid" | "assessment_not_found" | "run_not_found") => UNAVAILABLE_ASSESSMENT,
        other => other,
    }
}

fn direct_ref(pin: &HistoryPin) -> Option<&str> {
    pin.git_ref.as_deref().filter(|reference| history_ref(reference)
        && pin.git_generation.is_some_and(|value| value > 0)
        && pin.sha.as_ref().is_some_and(|value| is_hex(value, 40) || is_hex(value, 64)))
}

pub(crate) fn history_ref(reference: &str) -> bool {
    crate::sources::local_branch_ref(reference) || reference.strip_prefix("refs/pull/")
        .and_then(|value| value.strip_suffix("/head"))
        .is_some_and(|value| value.parse::<i64>().is_ok_and(|number| number > 0 && number.to_string() == value))
}

fn origin_matches(branch: &Branch, proof: &Evidence) -> bool {
    proof.capsule.origin == digest_parts(&[b"git-lineage-origin:v1", branch.git_url.as_bytes()])
}

fn verified_source(
    branch: &Branch, reference: &str, pin: &HistoryPin, report: &RunReport, proof: Option<Evidence>,
) -> Option<&'static str> {
    if report.snapshot_digest != pin.snapshot_digest {
        return None;
    }
    if direct_ref(pin) == Some(reference) && pin.sha.as_deref() == Some(&report.base) && !report.dirty {
        return Some("Git");
    }
    let proof = proof?;
    let capsule = &proof.capsule;
    (origin_matches(branch, &proof) && capsule.git_ref == reference && capsule.selected == report.base
        && report.scope.content_digest(capsule.manifest_version).ok().as_ref() == Some(&capsule.content))
        .then_some(if report.dirty { "Рабочий снимок" } else { "Подтверждённый снимок" })
}

impl HistoryPoint {
    fn new(pin: &HistoryPin, sha: String, source: &'static str) -> Self {
        Self {
            run: pin.id.clone(), assessment: None, time: pin.observed_at, date: pin.date.clone(), sha,
            snapshot: pin.snapshot_digest.clone(), source, metrics: std::array::from_fn(|_| Sample::default()),
            reason: None,
        }
    }
}

fn measurements(
    report: &RunReport, assessment: &Assessment, counts: std::result::Result<(u64, u64), &'static str>,
    coverage_method: Option<&(String, String, String)>,
) -> [Sample; Metric::ALL.len()] {
    use crate::assessment::{BaselineEvidence, BaselineEvidenceStatus};
    let rating = report.maintainability.as_ref();
    let rated_scope = rating.map(|value| value.rated_scope.join(", ")).filter(|value| !value.is_empty());
    let structural = rated_scope.as_deref().map_or("Структурная область".into(), |scope|
        format!("Оценённые компоненты · {scope}"));
    let grade = rating.and_then(|rating| rating.grade).map(|grade| match grade {
        Grade::A => 0, Grade::B => 1, Grade::C => 2, Grade::D => 3, Grade::E => 4,
    });
    let baseline = if let BaselineEvidence::Selected { revision, status, .. } = &assessment.baseline {
        let digest = match status {
            BaselineEvidenceStatus::Ready { scan, .. } => scan.digest.clone(),
            BaselineEvidenceStatus::Pending | BaselineEvidenceStatus::Incompatible { .. } => String::new(),
        };
        Some((*revision, digest))
    } else {
        None
    };
    let dup = project_duplication(report);
    let complexity = structural_ratio(report, |area| &area.complexity, "физические строки");
    Metric::ALL.map(|metric| {
        if metric.is_coverage() {
            return coverage_sample(report, metric, coverage_method);
        }
        let (ratio, selected) = match metric {
            Metric::Duplication => (dup.as_ref(), vec!["jscpd"]),
            Metric::Complexity => (complexity.as_ref(), vec!["lizard"]),
            Metric::Grade => (None, vec!["jscpd", "lizard"]),
            _ => (None, Vec::new()),
        };
        let tools = report.tools.iter().filter(|tool| selected.is_empty() || selected.contains(&tool.tool.as_str()));
        let mut configs: Vec<_> = tools.map(|tool| (
            tool.tool.clone(), tool.version.clone(), tool.parser_version.clone(), tool.provenance.clone(),
        )).collect();
        configs.sort_by(|a, b| a.0.cmp(&b.0));
        let evidence = configs.iter().map(|(name, version, parser, data)| {
            let sources = data.iter().filter(|(key, _)| matches!(key.as_str(),
                "db_version" | "checks_version" | "catalog_version" | "db_digest" | "checks_digest" | "catalog_digest"
            )).map(|(key, value)| format!("{key}: {value}")).collect::<Vec<_>>();
            let label = format!("{name} {version} · {parser}");
            if sources.is_empty() { label } else { format!("{label} · {}", sources.join(" · ")) }
        }).collect::<Vec<_>>().join(", ");
        let formats = rating.map(|value| value.rated_scope.iter().filter_map(|name| {
            value.areas.get(name).map(|area| (name, &area.rated_formats))
        }).collect::<Vec<_>>()).unwrap_or_default();
        let manifest = report.scope.manifest_version;
        let policy = report.effective_policy.as_ref();
        let assess_policy = policy.map_or("legacy", |value| &value.assessment_digest);
        let count = matches!(metric, Metric::New | Metric::Existing);
        let (scope, frozen_scope, value, reason) = match metric {
            Metric::Grade => (structural.clone(), format!("{manifest}:{formats:?}"), grade, "grade_unavailable"),
            Metric::New | Metric::Existing => {
                let formats = report.capability_evidence.iter().map(|cell| (&cell.capability, &cell.format))
                    .collect::<BTreeSet<_>>();
                let value = counts.ok().map(|(new, existing)| if metric == Metric::New { new } else { existing });
                ("Сравнение с выбранным baseline".into(), format!("{manifest}:{formats:?}"), value,
                 counts.err().unwrap_or("comparison_evidence_unavailable"))
            }
            Metric::Duplication | Metric::Complexity => {
                let value = ratio.map(|ratio| ratio.hundredths);
                let axes: Vec<_> = rating.iter().flat_map(|rating| &rating.rated_scope).filter_map(|name| {
                    let area = rating?.areas.get(name)?;
                    Some(if metric == Metric::Duplication { &area.duplication } else { &area.complexity })
                }).collect();
                let metric_formats = axes.iter().flat_map(|axis| axis.formats.iter().cloned()).collect::<BTreeSet<_>>();
                let (label, shape) = ratio.map_or_else(
                    || (structural.clone(), format!("{manifest}:{structural}:физические строки:{metric_formats:?}")),
                    |ratio| (ratio.scope.clone(), format!("{manifest}:{}:{}:{:?}", ratio.scope, ratio.unit, ratio.formats)),
                );
                let reason = if !axes.is_empty() && axes.iter().all(|axis| axis.denominator == 0
                    && matches!(axis.reason.as_deref(), None | Some("zero_denominator")))
                {
                    "zero_denominator"
                } else {
                    "measurement_unavailable"
                };
                (label, shape, value, reason)
            }
            Metric::CoverageLines | Metric::CoverageBranches => unreachable!("coverage samples handled above"),
        };
        let method = if count {
            format!("{}:{}:{assess_policy}", assessment.comparison_version, policy.map_or("legacy", |value| &value.scan_digest))
        } else {
            format!("{}:{assess_policy}", rating.map_or(&assessment.rating_policy, |value| &value.policy))
        };
        let evidence = match ratio {
            Some(ratio) => format!("{} из {} · {} · {evidence}", ratio.numerator, ratio.denominator, ratio.unit),
            None if count => baseline.as_ref().map_or(evidence.clone(), |(revision, _)| format!("Baseline r{revision} · {evidence}")),
            _ => evidence,
        };
        Sample {
            value, reason, scope, evidence,
            compatibility: policy.map(|_| Compatibility {
                scope: frozen_scope, policy: method, tools: configs, baseline: if count { baseline.clone() } else { None },
            }),
            coverage: CoverageSample::default(),
        }
    })
}

fn coverage_sample(report: &RunReport, metric: Metric, method: Option<&(String, String, String)>) -> Sample {
    let coverage = report.test_coverage.as_ref();
    let unavailable = match coverage.map(|value| value.status.as_str()) {
        None | Some("missing" | "unavailable") => "coverage_not_imported",
        Some("stale") => "coverage_stale",
        Some("invalid") => "coverage_invalid",
        Some("source_mismatch") => "coverage_source_mismatch",
        _ => "coverage_unavailable",
    };
    let Some((coverage, measured)) = coverage.and_then(|coverage| {
        let measured = coverage.measurement.as_ref()?;
        (matches!(coverage.status.as_str(), "available" | "partial")
            && measured.snapshot_digest == report.snapshot_digest).then_some((coverage, measured))
    }) else {
        return Sample { reason: unavailable, ..Sample::default() };
    };
    let lines = metric == Metric::CoverageLines;
    let (numerator, denominator, reason) = if lines {
        (measured.lines_covered, measured.lines_total, measured.lines_reason.as_deref())
    } else {
        (measured.branches_covered, measured.branches_total, measured.branches_reason.as_deref())
    };
    let value = numerator.zip(denominator).and_then(|(covered, total)| hundredths(covered, total));
    let (method_label, identity) = method.map_or(("", None), |(format, producer, version)| {
        let source = &measured.source_proof;
        let episode = report.assessment.as_ref().and_then(|item| match &item.baseline {
            crate::assessment::BaselineEvidence::PullRequest { episode, .. } => Some(*episode),
            _ => None,
        });
        (match format.as_str() { "lcov" => "LCOV", "cobertura" => "Cobertura", _ => "" },
            Some(CoverageIdentity {
                scope: (measured.canonical_scope.clone(), measured.scope_digest.clone(), measured.measured_files_digest.clone()),
                method: (format.clone(), producer.clone(), version.clone(), measured.parser_version, measured.mapping_version),
                mapping: measured.mapping_rules_digest.clone(),
                lineage: (source.git_ref.clone(), source.source_role.clone(), source.manifest_version, source.dirty, episode),
            }))
    });
    let mut scope = measured.canonical_scope.clone();
    if !method_label.is_empty() { scope.push_str(&format!(" · {method_label}")); }
    if coverage.status == "partial" {
        scope.push_str(&format!(" · Частичное покрытие · {} из {} файлов", measured.files_mapped, measured.files_reported));
    } else {
        scope.push_str(&format!(" · Файлов измерено: {}", measured.files_mapped));
    }
    Sample {
        value, scope,
        reason: match reason {
            Some("coverage_branch_incomplete") => "coverage_branch_incomplete",
            Some("coverage_no_mapped_files") => "coverage_no_mapped_files",
            _ if lines => "coverage_zero_lines",
            _ => "coverage_zero_branches",
        },
        coverage: CoverageSample { numerator, denominator, identity },
        ..Sample::default()
    }
}
