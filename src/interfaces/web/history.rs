//! Native owner navigation and a bounded view of authorized saved results.

use super::*;
use crate::storage::server::history::{
    HistoryPoint, INVALID_HISTORY, Metric, Sample, UNAVAILABLE_ASSESSMENT, UNPROVED_BRANCH, format_percent, history_ref,
};
use std::collections::BTreeMap;
use serde::Deserialize;

pub(super) fn routes() -> Router<HttpState> {
    Router::new().route("/owner/projects/{project}/history", get(owner_history))
}

pub(super) fn safe_return(target: &str) -> bool {
    let (target_path, query) = target.split_once('?').unwrap_or((target, ""));
    target.len() <= 1500
        && target_path.strip_prefix("/owner/projects/")
            .and_then(|path| path.strip_suffix("/history"))
            .is_some_and(owner_project_id)
        && query.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-._~%&=".contains(&byte))
}

#[derive(Default, Deserialize)]
struct HistoryQuery {
    r#ref: Option<String>,
    run: Option<String>,
    assessment: Option<String>,
    cursor: Option<String>,
    #[serde(default)]
    mode: Mode,
    metric: Option<Metric>,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Mode { #[default] Summary, All, Single }

impl Mode {
    const ALL: [Self; 3] = [Self::Summary, Self::All, Self::Single];

    fn id(self) -> &'static str {
        match self { Self::Summary => "summary", Self::All => "all", Self::Single => "single" }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Summary => "Оценка и находки", Self::All => "Все метрики", Self::Single => "Одна метрика",
        }
    }

    fn columns(self, metric: Metric, rows: &[HistoryPoint]) -> Vec<Metric> {
        match self {
            Self::Summary => vec![Metric::Grade, Metric::New, Metric::Existing],
            Self::Single => vec![metric],
            Self::All => Metric::ALL.into_iter().filter(|metric| *metric != Metric::Complexity
                || rows.iter().any(|row| metric.sample(row).value.is_some())).collect(),
        }
    }
}

fn metric_label(metric: Metric) -> &'static str {
    match metric {
        Metric::Grade => "Сопровождаемость",
        Metric::New => "Новые",
        Metric::Existing => "Существующие",
        Metric::Duplication => "Дублирование",
        Metric::Complexity => "Строки в сложных функциях",
        Metric::CoverageLines => "Покрытие строк",
        Metric::CoverageBranches => "Покрытие ветвей",
    }
}

fn show_value(metric: Metric, value: u64) -> String {
    match metric {
        Metric::Grade => [ "A", "B", "C", "D", "E" ][value.min(4) as usize].into(),
        Metric::New | Metric::Existing => value.to_string(),
        _ => format_percent(value),
    }
}

fn missing_measurement(sample: &Sample) -> &'static str {
    match sample.reason {
        "baseline_unavailable" => "Для сравнения нужен совместимый baseline",
        "baseline_pending" => "Выполняется перепроверка baseline",
        "comparison_result_loss" => "Часть находок отсутствует в сохранённом отчёте",
        "comparison_evidence_unavailable" | "comparison_scan_incomplete" |
        "comparison_profile_changed" => "Недостаточно сопоставимых данных о находках",
        "coverage_not_imported" => "Нет отчёта. Покрытие тестами ещё не импортировано",
        "coverage_unavailable" => "Покрытие тестами недоступно в этом отчёте",
        "coverage_stale" => "Нет отчёта для этого коммита",
        "coverage_invalid" => "Отчёт не прошёл проверку",
        "coverage_source_mismatch" => "Источник отчёта не совпадает со снимком",
        "coverage_zero_lines" => "Нет измеряемых строк",
        "coverage_zero_branches" => "Нет измеряемых ветвей",
        "coverage_branch_incomplete" => "Не удалось однозначно сопоставить данные о ветвях",
        "coverage_no_mapped_files" => "Нет сопоставленных измерений",
        "grade_unavailable" => "В сохранённом отчёте нет структурной оценки",
        "zero_denominator" => "Нет строк, подходящих для измерения",
        _ => "Нет пригодного сохранённого измерения",
    }
}

impl HistoryQuery {
    fn valid(&self) -> bool {
        self.r#ref.as_deref().is_none_or(history_ref)
            && self.run.as_ref().is_none_or(|value| is_hex(value, 32))
            && self.assessment.as_ref().is_none_or(|value| self.run.is_some() && is_hex(value, 64))
            && self.cursor.as_ref().is_none_or(|value| value.len() <= 140
                && value.bytes().all(|byte| byte.is_ascii_hexdigit() || byte == b'.'))
    }

    fn url(&self, project: &str, reference: Option<&str>, cursor: Option<&str>) -> String {
        self.mode_url(project, reference, cursor, self.mode)
    }

    fn mode_url(&self, project: &str, reference: Option<&str>, cursor: Option<&str>, mode: Mode) -> String {
        let mut href = match reference {
            Some(reference) => owner_history_path(project, reference),
            None => format!("/owner/projects/{project}/history"),
        };
        if let Some((run, assessment)) = self.run.as_deref().zip(self.assessment.as_deref()) {
            href = owner_assessment_history_path(project, reference, run, assessment);
        }
        for (key, value) in [
            ("run", self.run.as_deref().filter(|_| self.assessment.is_none())), ("cursor", cursor),
            ("mode", (mode != Mode::Summary).then(|| mode.id())),
            ("metric", (mode == Mode::Single).then(|| self.metric.unwrap_or(Metric::Grade).id())),
        ] {
            if let Some(value) = value {
                href.push(if href.contains('?') { '&' } else { '?' });
                href.push_str(key);
                href.push('=');
                href.push_str(value);
            }
        }
        href
    }
}

#[derive(Template)]
#[template(path = "history.html")]
struct OwnerHistory {
    layout: OwnerLayout,
    project: String,
    reference: Option<String>,
    overview: String,
    analysis: Option<String>,
    rows: Vec<Row>,
    next: Option<String>,
    latest: Option<String>,
    modes: Vec<Link>,
    options: Vec<OptionItem>,
    action: String,
    selection: HistoryQuery,
    single: bool,
    coverage_table: bool,
    columns: Vec<&'static str>,
    charts: Vec<Chart>,
    window: String,
}

struct Link { href: String, label: &'static str, current: bool }
struct OptionItem { value: &'static str, label: &'static str, selected: bool }

struct Row {
    value: HistoryPoint,
    focused: bool,
    exact: Option<String>,
    cells: Vec<Cell>,
    coverage_scope: String,
    coverage_changes: Vec<&'static str>,
}

struct Cell {
    metric: &'static str,
    heading: &'static str,
    exact: Option<u64>,
    display: String,
    scope: String,
    evidence: String,
    missing: &'static str,
    changes: Vec<&'static str>,
    coverage: bool,
}

fn coverage_count(value: u64) -> String {
    let digits = value.to_string();
    let mut grouped = String::with_capacity(digits.len());
    for (index, digit) in digits.bytes().enumerate() {
        if index != 0 && (digits.len() - index).is_multiple_of(3) { grouped.push('\u{202f}'); }
        grouped.push(char::from(digit));
    }
    grouped
}

impl Cell {
    fn new(metric: Metric, value: &HistoryPoint, prior: Option<&HistoryPoint>) -> Self {
        let sample = metric.sample(value);
        let coverage = metric.is_coverage();
        let missing = if sample.value.is_none() {
            value.reason.unwrap_or_else(|| missing_measurement(sample))
        } else { "" };
        let display = match sample.value {
            Some(0) if coverage => "0\u{a0}%".into(),
            Some(value) if coverage => format_percent(value).replace(' ', "\u{a0}"),
            Some(value) => show_value(metric, value),
            None if sample.reason == "coverage_not_imported" => "Нет отчёта".into(),
            None => "Нет измерения".into(),
        };
        Self {
            metric: metric.id(),
            heading: match metric {
                Metric::CoverageLines => "Строки", Metric::CoverageBranches => "Ветви", other => metric_label(other),
            },
            exact: sample.value,
            display,
            scope: sample.scope.clone(),
            evidence: sample.coverage.numerator.zip(sample.coverage.denominator)
                .filter(|_| sample.value.is_some())
                .map_or_else(|| sample.evidence.clone(), |(covered, total)|
                    format!("{} из {}", coverage_count(covered), coverage_count(total))),
            missing,
            changes: prior.map_or_else(Vec::new, |prior| changes(metric, prior, value)),
            coverage,
        }
    }
}

fn changes(metric: Metric, prior: &HistoryPoint, point: &HistoryPoint) -> Vec<&'static str> {
    let (before, after) = (metric.sample(prior), metric.sample(point));
    if metric.is_coverage() { return before.coverage_difference(after); }
    match (&before.compatibility, &after.compatibility) {
        (Some(before), Some(after)) => before.difference(after),
        _ if before.value.is_some() && after.value.is_some() => vec!["Совместимость не подтверждена"],
        _ => Vec::new(),
    }
}

struct Chart {
    id: &'static str,
    title: &'static str,
    unit: &'static str,
    summary: String,
    scope: String,
    lines: Vec<Line>,
    changes: Vec<ChangeMark>,
    ticks: Vec<Tick>,
    time_ticks: Vec<TimeTick>,
    points: Vec<Point>,
    gaps: Vec<ChangeMark>,
    coverage: bool,
}

struct Point { x: i64, y: i64, series: &'static str, value: u64, initial: bool, square: bool }
struct Line { x1: i64, y1: i64, x2: i64, y2: i64, series: &'static str, dotted: bool }
struct ChangeMark { x: i64, date: String, reasons: Vec<String> }
struct Tick { y: i64, label: String }
struct TimeTick { x: i64, label: String }

impl Chart {
    fn new(metrics: &[Metric], rows: &[HistoryPoint], previous: Option<&HistoryPoint>) -> Self {
        let first = metrics[0];
        let coverage = first.is_coverage();
        let common_count = metrics.len() == 2;
        let count = matches!(first, Metric::New | Metric::Existing);
        let range = match (first, count) {
            (Metric::Grade, _) => 4,
            (_, true) => rows.iter().flat_map(|row| metrics.iter().filter_map(|metric| metric.sample(row).value))
                .max().unwrap_or(0).max(1),
            _ => 10_000,
        };
        let y = |value: u64| {
            let offset = (i128::from(value.min(range)) * 124 / i128::from(range)) as i64;
            if first == Metric::Grade { 32 + offset } else { 156 - offset }
        };
        let earliest = rows[0].time;
        let latest = rows[rows.len() - 1].time;
        let x = |time: i64| if earliest == latest { 320 } else {
            let distance = i128::from(time) - i128::from(earliest);
            let width = i128::from(latest) - i128::from(earliest);
            72 + (distance * 496 / width) as i64
        };
        let levels = if first == Metric::Grade { vec![0, 1, 2, 3, 4] }
        else if coverage { vec![0, 2500, 5000, 7500, 10000] } else {
            let mut levels = vec![0, range / 2, range];
            levels.dedup();
            levels
        };
        let ticks = levels.into_iter().map(|value| Tick {
            y: y(value),
            label: if first == Metric::Grade || count { show_value(first, value) } else { format!("{} %", value / 100) },
        }).collect();
        let mut points = Vec::new();
        let mut lines = Vec::new();
        let mut marks = BTreeMap::<i64, ChangeMark>::new();
        let mut gaps = Vec::new();
        for metric in metrics {
            let mut preceding = previous;
            let mut last_measured = previous.filter(|row| metric.sample(row).value.is_some());
            let mut last = None;
            for row in rows {
                let sample = metric.sample(row);
                let comparison = if metric.is_coverage() { last_measured } else { preceding };
                let boundary = comparison.map_or_else(Vec::new, |prior| changes(*metric, prior, row));
                if !boundary.is_empty() {
                    let mark = marks.entry(row.time).or_insert_with(|| ChangeMark {
                        x: x(row.time), date: row.date.clone(), reasons: Vec::new(),
                    });
                    for reason in &boundary {
                        let detail = if common_count {
                            format!("{} · {reason}", metric_label(*metric))
                        } else {
                            (*reason).into()
                        };
                        if !mark.reasons.contains(&detail) {
                            mark.reasons.push(detail);
                        }
                    }
                }
                let trusted_previous = preceding.is_some_and(|prior| metric.sample(prior).value.is_some());
                let current = sample.value.map(|value| (x(row.time), y(value)));
                let square = *metric == Metric::Existing;
                if let Some((x2, y2)) = current {
                    if let Some((x1, y1)) = last.filter(|_| boundary.is_empty()) {
                        lines.push(Line { x1, y1, x2, y2, series: metric.id(), dotted: square });
                    }
                    points.push(Point {
                        x: x2, y: y2, series: metric.id(), value: sample.value.expect("projected value"),
                        initial: !trusted_previous || !boundary.is_empty(), square,
                    });
                    last_measured = Some(row);
                } else if coverage {
                    gaps.push(ChangeMark {
                        x: x(row.time), date: row.date.clone(),
                        reasons: vec![row.reason.unwrap_or_else(|| missing_measurement(sample)).into()],
                    });
                }
                preceding = Some(row);
                last = current;
            }
        }
        let total = rows.len() * metrics.len();
        let summary = if points.is_empty() {
            rows.iter().map(|row| row.reason.unwrap_or_else(|| missing_measurement(first.sample(row))))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter().collect::<Vec<_>>().join(". ")
        } else {
            format!("Измерений: {} из {total}. Точные значения и причины указаны в таблице.", points.len())
        };
        let scope: Vec<_> = rows.iter().map(|row| &first.sample(row).scope).filter(|scope| !scope.is_empty())
            .collect::<std::collections::BTreeSet<_>>().into_iter().collect();
        let scope = match scope.as_slice() {
            [] => String::new(),
            [only] => only.to_string(),
            _ => "Область менялась · точная область указана в таблице".into(),
        };
        let time_ticks = if coverage {
            let step = rows.len().div_ceil(6);
            rows.iter().enumerate().filter(|(index, _)| index % step == 0 || *index + 1 == rows.len())
                .filter_map(|(_, row)| {
                    let (month, day) = row.date.get(5..10)?.split_once('-')?;
                    Some((x(row.time), format!("{day}.{month}")))
                }).collect::<BTreeMap<_, _>>().into_iter().map(|(x, label)| TimeTick { x, label }).collect()
        } else { Vec::new() };
        Self {
            id: if common_count { "findings" } else { first.id() },
            title: if common_count { "Новые и существующие находки" } else { metric_label(first) },
            unit: if count { "Находки" } else if first == Metric::Grade { "Оценка A–E" } else { "%" },
            summary, scope, lines, changes: marks.into_values().collect(), ticks, time_ticks, points, gaps, coverage,
        }
    }
}

async fn owner_history(
    State(state): State<HttpState>, headers: HeaderMap, Path(project): Path<String>,
    params: std::result::Result<Query<HistoryQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    if !owner_project_id(&project) {
        return owner_notice(StatusCode::NOT_FOUND, "Проект недоступен.");
    }
    let initial = format!("/owner/projects/{project}/history");
    let session = match owner_session(&state.store, &headers).await {
        Ok(Some(session)) => session,
        Ok(None) => {
            let resume = params.as_ref().ok().filter(|Query(query)| query.valid()).map_or_else(
                || initial.clone(), |Query(query)| query.url(&project, query.r#ref.as_deref(), query.cursor.as_deref()),
            );
            return owner_expired(Some(&resume));
        }
        Err(_) => return owner_unavailable(),
    };
    let Query(query) = match params {
        Ok(Query(query)) if query.valid() => Query(query),
        _ => return owner_notice(StatusCode::BAD_REQUEST, "Параметры истории недействительны."),
    };
    let metric = query.metric.unwrap_or(Metric::Grade);
    let key = format!("{}:{}:{}:{}", query.mode.id(),
        if query.mode != Mode::Single { "-" } else if metric == Metric::CoverageLines { "coverage" } else { metric.id() },
        query.run.as_deref().unwrap_or(""), query.assessment.as_deref().unwrap_or(""));
    let overview = format!("/owner/projects/{project}");
    let page = state.snapshots.owner_history(
        &project, query.r#ref.as_deref(), query.run.as_deref(), query.assessment.as_deref(), query.cursor.as_deref(), &key,
    ).await;
    let page = match page {
        Ok(page) => page,
        Err(error) if error.0 == UNPROVED_BRANCH.0 => {
            let analysis = if let (Some(run), Some(assessment)) = (&query.run, &query.assessment) {
                state.snapshots.branch_activity(&project).await.ok().map(|(observation, _)|
                    owner_analysis_path(&project, &observation.registration, run, assessment))
            } else { None };
            return owner_response(StatusCode::OK, OwnerHistory {
                layout: OwnerLayout::new("История метрик", owner_theme(&headers)).owner_page(
                    &state, session, &query.url(&project, query.r#ref.as_deref(), None),
                ).project_navigation(&project, "history", None, None, Some(&initial)),
                project, reference: None, overview, analysis, rows: Vec::new(), next: None, latest: None,
                modes: Vec::new(), options: Vec::new(), action: initial, selection: query, single: false,
                coverage_table: false, columns: Vec::new(), charts: Vec::new(), window: String::new(),
            });
        }
        Err(error) if error.0 == INVALID_HISTORY.0 => return owner_notice(StatusCode::BAD_REQUEST, "Страница истории недоступна."),
        Err(error) if error.0 == UNAVAILABLE_ASSESSMENT.0 => {
            return owner_saved_unavailable(&state, &headers, session, &project).await;
        }
        Err(error) if error.0 == crate::storage::server::NOT_FOUND.0 => {
            return owner_notice(StatusCode::NOT_FOUND, "Проект недоступен.");
        }
        Err(_) => {
            let path = query.url(&project, query.r#ref.as_deref(), query.cursor.as_deref());
            return owner_response(StatusCode::SERVICE_UNAVAILABLE, OwnerNotice {
                layout: OwnerLayout::new("История метрик", owner_theme(&headers)).owner_page(&state, session, &path),
                message: "Не удалось загрузить историю. Повторите загрузку",
                href: path, action: "Повторить загрузку",
            });
        }
    };
    let path = query.url(&project, Some(&page.reference), query.cursor.as_deref());
    let next = page.next.as_deref().map(|cursor| query.url(&project, Some(&page.reference), Some(cursor)));
    let latest = query.cursor.as_ref().map(|_| query.url(&project, Some(&page.reference), None));
    let analysis = query.run.as_ref().zip(query.assessment.as_ref()).map(|(run, assessment)|
        owner_analysis_path(&project, &page.registration, run, assessment));
    let chart_metrics = query.mode.columns(metric, &page.rows);
    let window = page.rows.first().zip(page.rows.last()).map_or(String::new(), |(first, last)| {
        if first.time == last.time { first.date.clone() } else { format!("{} — {}", first.date, last.date) }
    });
    let charts = if page.rows.is_empty() {
        Vec::new()
    } else if query.mode == Mode::Summary {
        vec![Chart::new(&[Metric::Grade], &page.rows, page.previous.as_ref()),
             Chart::new(&[Metric::New, Metric::Existing], &page.rows, page.previous.as_ref())]
    } else {
        chart_metrics.iter().map(|metric| Chart::new(&[*metric], &page.rows, page.previous.as_ref())).collect()
    };
    let coverage_table = chart_metrics.iter().any(|metric| metric.is_coverage());
    let columns = if query.mode == Mode::Single && coverage_table {
        vec![Metric::CoverageLines, Metric::CoverageBranches]
    } else { chart_metrics };
    let mut previous = page.previous.as_ref();
    let mut measured = [Metric::CoverageLines, Metric::CoverageBranches]
        .map(|metric| previous.filter(|row| metric.sample(row).value.is_some()));
    let cells: Vec<_> = page.rows.iter().map(|value| {
        let cells = columns.iter().map(|&metric| {
            if !metric.is_coverage() { return Cell::new(metric, value, previous); }
            let slot = &mut measured[usize::from(metric == Metric::CoverageBranches)];
            let cell = Cell::new(metric, value, *slot);
            if metric.sample(value).value.is_some() { *slot = Some(value); }
            cell
        }).collect::<Vec<_>>();
        previous = Some(value);
        cells
    }).collect();
    let rows = page.rows.into_iter().zip(cells).map(|(value, cells)| {
        let coverage_scope = cells.iter().find(|cell| cell.coverage && !cell.scope.is_empty())
            .map_or(String::new(), |cell| cell.scope.clone());
        let coverage_changes = cells.iter().filter(|cell| cell.coverage).flat_map(|cell| cell.changes.iter().copied())
            .collect::<std::collections::BTreeSet<_>>().into_iter().collect();
        Row {
            focused: query.run.as_deref() == Some(&value.run),
            exact: value.assessment.as_ref().map(|assessment|
                owner_analysis_path(&project, &page.registration, &value.run, assessment)),
            value, cells, coverage_scope, coverage_changes,
        }
    }).collect();
    let modes = Mode::ALL.into_iter().map(|mode| Link {
        href: query.mode_url(&project, Some(&page.reference), None, mode),
        label: mode.label(), current: mode == query.mode,
    }).collect();
    let options = Metric::ALL.into_iter().map(|option| OptionItem {
        value: option.id(), label: metric_label(option), selected: option == metric,
    }).collect();
    let single = query.mode == Mode::Single;
    let findings = analysis.as_ref().map(|path| format!("{path}/findings"));
    owner_response(StatusCode::OK, OwnerHistory {
        layout: OwnerLayout::new("История метрик", owner_theme(&headers)).owner_page(&state, session, &path)
            .project_navigation(&project, "history", analysis.as_deref(), findings.as_deref(), Some(&path)),
        project, reference: Some(page.reference), overview, analysis, rows, next, latest,
        modes, options, action: initial, selection: query, single,
        coverage_table,
        columns: columns.into_iter().map(|metric| match metric {
            Metric::CoverageLines => "Строки", Metric::CoverageBranches => "Ветви", other => metric_label(other),
        }).collect(), charts, window,
    })
}
