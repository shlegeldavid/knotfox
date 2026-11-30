//! Native filtered Findings over immutable owner-authorized report evidence.

use super::*;
use crate::{
    Finding, FindingCategory, FindingConfidence, FindingCoverage,
    assessment::comparison::{Change, Comparison, Status},
    findings::order_key,
};
use axum::extract::rejection::QueryRejection;
use serde::Deserialize;
use std::collections::BTreeMap;

const PAGE_SIZE: usize = 25;
const PATH: &str =
    "/owner/projects/{project}/generations/{generation}/runs/{run}/assessments/{assessment}/findings";
type Identity = (String, String, String, String);

pub(super) fn routes() -> Router<HttpState> {
    Router::new().route(PATH, get(owner_findings))
}

pub(super) fn safe_return(target: &str) -> bool {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = path.strip_suffix("/findings").unwrap_or(path);
    target.len() <= 4096
        && query.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-._~%&=+".contains(&byte))
        && matches!(
            path.split('/').collect::<Vec<_>>().as_slice(),
            ["", "owner", "projects", project, "generations", generation, "runs", run,
             "assessments", assessment]
                if owner_project_id(project) && is_hex(generation, 32) && is_hex(run, 32)
                    && is_hex(assessment, 64)
        )
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum Side {
    #[default]
    Head,
    Baseline,
}

impl Side {
    fn id(self) -> &'static str {
        match self { Self::Head => "head", Self::Baseline => "baseline" }
    }

    fn label(self) -> &'static str {
        match self { Self::Head => "Текущий снимок", Self::Baseline => "Сторона baseline" }
    }
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Priority {
    #[default]
    All,
    Blocking,
    Other,
}

impl Priority {
    fn id(self) -> &'static str {
        match self { Self::All => "", Self::Blocking => "blocking", Self::Other => "other" }
    }
}

#[derive(Clone, Default, Deserialize)]
pub(super) struct ListQuery {
    #[serde(default, deserialize_with = "empty_as_none")]
    priority: Option<Priority>,
    #[serde(default, rename = "type", deserialize_with = "empty_as_none")]
    category: Option<FindingCategory>,
    component: Option<String>,
    comparison: Option<String>,
    cursor: Option<String>,
}

#[derive(Default, Deserialize)]
struct FindingQuery {
    #[serde(flatten)]
    list: ListQuery,
    side: Option<Side>,
    finding: Option<String>,
}

fn append(query: &mut String, key: &str, value: &str) {
    if !value.is_empty() {
        query.push(if query.is_empty() { '?' } else { '&' });
        query.push_str(key);
        query.push('=');
        append_query_value(query, value);
    }
}

fn get_url(path: &str, query: &str, fragment: &str) -> String {
    format!("{path}{query}{fragment}")
}

impl ListQuery {
    fn priority(&self) -> Priority {
        self.priority.unwrap_or_default()
    }

    fn filters(&self) -> String {
        let mut query = String::new();
        append(&mut query, "priority", self.priority().id());
        if let Some(category) = self.category {
            append(&mut query, "type", category_id(category));
        }
        if let Some(component) = &self.component {
            append(&mut query, "component", component);
        }
        if let Some(comparison) = self.comparison() {
            append(&mut query, "comparison", comparison);
        }
        query
    }

    fn query_at(&self, cursor: Option<&str>) -> String {
        let mut query = self.filters();
        if let Some(cursor) = cursor {
            append(&mut query, "cursor", cursor);
        }
        query
    }

    fn comparison(&self) -> Option<&str> {
        self.comparison.as_deref().filter(|value| !value.is_empty())
    }

    pub(super) fn valid(&self) -> bool {
        self.component.as_ref().is_none_or(|value| {
            value.len() <= 1024 && !value.chars().any(char::is_control)
        }) && self.comparison().is_none_or(|value| {
            value == "all" || STATUSES.into_iter().any(|status| status.as_str() == value)
        }) && self.cursor.as_ref().is_none_or(|cursor| cursor.len() <= 64)
    }

    pub(super) fn list_url(&self, path: &str) -> String {
        format!("{}#findings-list", self.context_url(path))
    }

    pub(super) fn context_url(&self, path: &str) -> String {
        get_url(path, &self.query_at(self.cursor.as_deref()), "")
    }

    pub(super) fn blocking_url(path: &str) -> String {
        format!("{path}?priority=blocking&comparison=all#findings-list")
    }

    pub(super) fn reason_link(&self, path: &str, id: &str, baseline: bool) -> String {
        let mut state_query = self.query_at(self.cursor.as_deref());
        if state_query.is_empty() {
            append(&mut state_query, "priority", "blocking");
            if baseline {
                append(&mut state_query, "comparison", "unknown");
            }
        }
        detail_link(path, &state_query, if baseline { Side::Baseline } else { Side::Head }, id)
    }

    fn contains(&self, row: &Row<'_>) -> bool {
        (match self.priority() {
            Priority::All => true,
            Priority::Blocking => row.blocking,
            Priority::Other => !row.blocking,
        })
            && self.category.is_none_or(|category| category == row.finding.category)
            && self.component.as_deref().filter(|value| !value.is_empty())
                .is_none_or(|value| match row.component {
                    Some(name) => value.strip_prefix("root:") == Some(name),
                    None => value == "unknown",
                })
            && match self.comparison() {
                Some("all") => true,
                Some(status) => row.change.is_some_and(|change| change.status.as_str() == status),
                None => row.side == Side::Head,
            }
    }
}

// Empty form values are the native “all/current” selections.
fn empty_as_none<'de, D, T>(decoder: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    use serde::de::IntoDeserializer;
    let value = String::deserialize(decoder)?;
    if value.is_empty() {
        Ok(None)
    } else {
        T::deserialize(value.into_deserializer()).map(Some)
    }
}

const CATEGORIES: [FindingCategory; 8] = [
    FindingCategory::Lint, FindingCategory::Unused, FindingCategory::Test, FindingCategory::Duplication,
    FindingCategory::Complexity, FindingCategory::Secret, FindingCategory::Dependency, FindingCategory::Iac,
];

const STATUSES: [Status; 5] = [
    Status::New, Status::Existing, Status::Resolved, Status::BaselineOnly, Status::Unknown,
];

fn category_id(kind: FindingCategory) -> &'static str {
    match kind {
        FindingCategory::Lint => "lint", FindingCategory::Unused => "unused",
        FindingCategory::Test => "test", FindingCategory::Duplication => "duplication",
        FindingCategory::Complexity => "complexity", FindingCategory::Secret => "secret",
        FindingCategory::Dependency => "dependency", FindingCategory::Iac => "iac",
    }
}

fn category_label(kind: FindingCategory) -> &'static str {
    match kind {
        FindingCategory::Lint => "Замечание линтера", FindingCategory::Unused => "Неиспользуемый код",
        FindingCategory::Test => "Тест", FindingCategory::Duplication => "Дубликаты",
        FindingCategory::Complexity => "Сложность", FindingCategory::Secret => "Обнаружен секрет",
        FindingCategory::Dependency => "Зависимость", FindingCategory::Iac => "Конфигурация инфраструктуры",
    }
}

fn status_label(status: Status) -> &'static str {
    match status {
        Status::New => "Новые", Status::Existing => "Существующие", Status::Resolved => "Исправленные",
        Status::BaselineOnly => "Только в baseline", Status::Unknown => "Статус неизвестен",
    }
}

fn component_id(component: Option<&str>) -> String {
    component.map_or_else(|| "unknown".into(), |name| format!("root:{name}"))
}

fn component_label(component: Option<&str>) -> &str {
    match component { Some(".") => "Корень проекта", Some(name) => name, None => "Компонент неизвестен" }
}

fn component<'a>(report: &'a RunReport, path: &str) -> Option<&'a str> {
    let areas = &report.maintainability.as_ref()?.areas;
    let mut path = path;
    while let Some((parent, _)) = path.rsplit_once('/') {
        if let Some((root, _)) = areas.get_key_value(parent) {
            return Some(root);
        }
        path = parent;
    }
    areas.get_key_value(".").map(|(root, _)| root.as_str())
}

struct Row<'a> {
    side: Side,
    finding: &'a Finding,
    component: Option<&'a str>,
    change: Option<&'a Change>,
    blocking: bool,
}

fn make_rows<'a>(
    report: &'a RunReport, side: Side, pair: Option<&'a Comparison>, decision: &crate::assessment::GateDecision,
) -> Vec<Row<'a>> {
    let changes: BTreeMap<_, _> = pair.into_iter().flat_map(|pair| &pair.findings)
        .filter_map(|change| {
            let id = match side { Side::Head => &change.head_id, Side::Baseline => &change.baseline_id };
            Some((id.as_deref()?, change))
        })
        .collect();
    report.findings.iter().filter(|finding| is_hex(&finding.id, 64)).map(|finding| {
        let change = changes.get(finding.id.as_str()).copied();
        let blocking = side == Side::Head && finding.is_confirmed_secret()
            || change.is_some_and(|change| decision.explains_change(change));
        Row { side, finding, component: component(report, &finding.path), change, blocking }
    }).collect()
}

struct FilterOption {
    value: String,
    label: String,
    selected: bool,
}

fn options<'a>(
    selected: Option<&str>, items: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Vec<FilterOption> {
    items.into_iter().map(|(value, label)| FilterOption {
        value: value.into(), label: label.into(), selected: selected.unwrap_or("") == value,
    }).collect()
}

fn row_link(path: &str, state_query: &str, row: &Row<'_>) -> String {
    detail_link(path, state_query, row.side, &row.finding.id)
}

fn detail_link(path: &str, state_query: &str, side: Side, finding: &str) -> String {
    get_url(path, &detail_query(state_query, side, finding), "#finding-detail")
}

fn detail_query(state_query: &str, side: Side, finding: &str) -> String {
    let mut query = state_query.to_owned();
    append(&mut query, "side", side.id());
    append(&mut query, "finding", finding);
    query
}

struct FindingView<'a> {
    row: &'a Row<'a>,
    url: String,
    status: Option<&'static str>,
    category: &'static str,
    component: &'a str,
    severity: &'static str,
    advisory: bool,
    secret: bool,
}

impl<'a> FindingView<'a> {
    fn new(row: &'a Row<'a>, url: String, compared: bool) -> Self {
        Self {
            row, url, status: row.change.filter(|_| compared).map(|change| status_label(change.status)),
            category: category_label(row.finding.category), component: component_label(row.component),
            severity: match row.finding.severity.as_str() {
                "critical" => "Критический", "error" => "Ошибка", "warning" => "Предупреждение",
                "info" => "Информация", _ => "Не указан",
            },
            advisory: row.finding.confidence == FindingConfidence::Advisory,
            secret: row.finding.category == FindingCategory::Secret,
        }
    }
}

#[derive(Template)]
#[template(path = "findings.html")]
struct FindingsPage<'a> {
    layout: OwnerLayout,
    path: String,
    analysis: String,
    run: &'a str,
    sha: &'a str,
    assessment: &'a str,
    priority: Vec<FilterOption>,
    categories: Vec<FilterOption>,
    components: Vec<FilterOption>,
    comparisons: Vec<FilterOption>,
    rows: Vec<FindingView<'a>>,
    count: usize,
    retained: usize,
    observed: usize,
    total: Option<usize>,
    loss_reason: Option<String>,
    baseline_notice: Option<String>,
    comparison_retry: Option<String>,
    baseline_coverage: Option<FindingCoverage>,
    empty_message: Option<&'static str>,
    cursor_invalid: bool,
    first: String,
    previous: Option<String>,
    next: Option<String>,
    detail: Option<Detail<'a>>,
    reset: String,
}

struct Detail<'a> {
    id: &'a str,
    side: Side,
    view: Option<FindingView<'a>>,
    paired: Option<&'a Row<'a>>,
    snapshot: Option<&'a RunReport>,
    hidden: bool,
    close: String,
    jump: Option<String>,
    reason: Option<String>,
    unit: Option<&'a str>,
}

async fn owner_findings(
    State(state): State<HttpState>, headers: HeaderMap,
    Path((project, registration, run, assessment)): Path<Identity>,
    incoming: std::result::Result<Query<FindingQuery>, QueryRejection>,
) -> Response {
    let analysis = owner_analysis_path(&project, &registration, &run, &assessment);
    let path = format!("{analysis}/findings");
    let Query(query) = match incoming {
        Ok(query) => query,
        Err(_) => return owner_notice(StatusCode::BAD_REQUEST, "Не удалось применить фильтры находок."),
    };
    let list = &query.list;
    if !list.valid() || query.finding.as_deref().is_some_and(|id| !is_hex(id, 64)) {
        return owner_notice(StatusCode::BAD_REQUEST, "Не удалось применить фильтры находок.");
    }
    let state_query = list.query_at(list.cursor.as_deref());
    let side = query.side.unwrap_or_default();
    let current_url = get_url(&path, &query.finding.as_ref().map_or_else(
        || state_query.clone(), |id| detail_query(&state_query, side, id),
    ), "");
    let session = match owner_session(&state.store, &headers).await {
        Ok(Some(session)) => session,
        Ok(None) => return owner_expired(Some(&current_url)),
        Err(_) => return owner_unavailable(),
    };
    if !owner_project_id(&project) {
        return owner_notice(StatusCode::NOT_FOUND, "Запуск или оценка недоступны.");
    }
    let saved = match state.snapshots.owner_assessment(&project, &registration, &run, &assessment).await {
        Ok(value) => value,
        Err(Error("results_busy" | "storage_unavailable")) => return owner_unavailable(),
        Err(_) => return owner_saved_unavailable(&state, &headers, session, &project).await,
    };
    let head = &saved.report.report;
    let Some(selected) = &head.assessment else {
        return owner_saved_unavailable(&state, &headers, session, &project).await;
    };
    let compare_list = list.comparison().is_some()
        || matches!(selected.new_issues.reason.as_deref(), Some("new_blocking_findings" | "comparison_blocking_unknown"));
    let (baseline, baseline_reason) = if compare_list || query.finding.is_some() {
        match state.snapshots.owner_comparison_evidence(&project, &registration, head, false).await {
            Ok(value) => (Some(value), None),
            Err(Error("storage_unavailable")) => return owner_unavailable(),
            Err(error) => (None, Some(match (&selected.baseline, error.0) {
                (_, "results_busy") => "results_busy",
                (BaselineEvidence::Absent, _) => "baseline_unavailable",
                (BaselineEvidence::Selected { status: BaselineEvidenceStatus::Pending, .. }, _) => "baseline_pending",
                (BaselineEvidence::Selected { status: BaselineEvidenceStatus::Incompatible { .. }, .. }, _) =>
                    "baseline_incompatible",
                _ => "comparison_evidence_unavailable",
            })),
        }
    } else {
        (None, None)
    };
    let comparison_busy = baseline_reason == Some("results_busy");
    let pair = baseline.as_ref().map(|(_, pair)| pair);
    let mut all = make_rows(head, Side::Head, pair, &selected.new_issues);
    if let Some((base, pair)) = &baseline {
        all.extend(make_rows(&base.report, Side::Baseline, Some(pair), &selected.new_issues));
    }
    // Paired observations have one list row on the head side. Keep both in the
    // evidence set so a deep link can still show the baseline-side location.
    let mut ordered: Vec<_> = all.iter().filter(|row| list.contains(row)
        && (!compare_list || !comparison_busy || list.priority() != Priority::Other) &&
        (row.side == Side::Head || row.change.is_some_and(|change| change.head_id.is_none()))
    ).collect();
    ordered.sort_unstable_by_key(|row| (!row.blocking, order_key(row.finding), row.side));
    let coverage = head.finding_coverage();
    let first = get_url(&path, &list.query_at(None), "#findings-list");
    let cursor_scope = digest_parts(&[
        b"owner-findings:v1", path.as_bytes(), list.filters().as_bytes(), session.id.as_bytes(),
        selected.scan_evidence.digest.as_bytes(),
        pair.filter(|_| compare_list).map_or("", |pair| pair.key.as_str()).as_bytes(),
        baseline_reason.filter(|_| compare_list).unwrap_or_default().as_bytes(),
    ]);
    let (start, previous, next, cursor_invalid) = match pages(&state, list, &cursor_scope, ordered.len()) {
        Ok((start, previous, next)) => (start, previous, next, false),
        Err(Error("invalid_cursor")) => (0, None, None, true),
        Err(_) => return owner_unavailable(),
    };
    let end = (start + PAGE_SIZE).min(ordered.len());
    let rows = ordered[start..end].iter().map(|row| {
        FindingView::new(row, row_link(&path, &state_query, row), list.comparison().is_some())
    }).collect();
    let detail = if let Some(id) = &query.finding {
        let found = all.iter().find(|row| row.side == side && row.finding.id == *id);
        let paired = found.and_then(|row| row.change).and_then(|change| {
            let (side, paired_id) = match side {
                Side::Head => (Side::Baseline, change.baseline_id.as_ref()),
                Side::Baseline => (Side::Head, change.head_id.as_ref()),
            };
            let id = paired_id?;
            all.iter().find(|row| row.side == side && row.finding.id == *id)
        });
        let offset = ordered.iter().position(|row| row.side == side && row.finding.id == *id)
            .or_else(|| paired.filter(|_| side == Side::Baseline).and_then(|head_row| {
                ordered.iter().position(|row| row.side == Side::Head && row.finding.id == head_row.finding.id)
            }));
        let jump = match offset {
            Some(index) if !cursor_invalid && (index < start || index >= end) => {
                let page = index / PAGE_SIZE * PAGE_SIZE;
                let cursor = if page == 0 { None } else {
                    match issue_cursor(&state, &cursor_scope, page) {
                        Ok(value) => Some(value),
                        Err(_) => return owner_unavailable(),
                    }
                };
                let next_query = detail_query(&list.query_at(cursor.as_deref()), side, id);
                Some(get_url(&path, &next_query, "#findings-list"))
            }
            _ => None,
        };
        let snapshot = found.and_then(|row| match row.side {
            Side::Head => Some(head),
            Side::Baseline => baseline.as_ref().map(|(base, _)| &base.report),
        });
        Some(Detail {
            id, side, jump, paired, snapshot,
            hidden: found.is_some() && offset.is_none(),
            close: list.list_url(&path),
            reason: found.and_then(|row| row.change).and_then(|change| change.reason).map(comparison_reason),
            unit: snapshot.zip(found).and_then(|(report, row)| report.tools.iter()
                .find(|tool| tool.tool == row.finding.tool)
                .and_then(|tool| tool.metric.as_ref()).map(|metric| metric.unit.as_str())),
            view: found.map(|row| FindingView::new(row, current_url.clone(), true)),
        })
    } else {
        None
    };
    let mut component_options = BTreeMap::new();
    for row in &all {
        if row.side == Side::Head || list.comparison().is_some() {
            component_options.insert(component_id(row.component), component_label(row.component));
        }
    }
    if let Some(chosen) = list.component.as_ref().filter(|value| !value.is_empty()) {
        component_options.entry(chosen.clone()).or_insert("Компонент отсутствует в отчёте");
    }
    // Revalidate the registration after reading both sides and acquiring cursors.
    if state.snapshots.owner_run(&project, &registration, &run).await.is_err() {
        return owner_saved_unavailable(&state, &headers, session, &project).await;
    }
    let empty_message = if ordered.is_empty() {
        if (list.comparison().is_some_and(|comparison| comparison != "all") && baseline.is_none())
            || cursor_invalid || comparison_busy {
            None
        } else if !list.filters().is_empty() {
            Some("По этим фильтрам ничего не найдено")
        } else if coverage.result_loss {
            Some("Нет сохранённых находок. Результат неполный")
        } else {
            Some("В сохранённом результате нет находок")
        }
    } else {
        None
    };
    let page_link = |cursor: Option<String>| cursor.map(|token| {
        let filter_query = list.query_at(Some(&token));
        let page_query = query.finding.as_ref()
            .map_or_else(|| filter_query.clone(), |id| detail_query(&filter_query, side, id));
        get_url(&path, &page_query, "#findings-list")
    });
    let reset_query = query.finding.as_ref().map_or_else(String::new, |id| detail_query("", side, id));
    let analysis = get_url(&analysis, &state_query, "#decision-heading");
    let history = owner_assessment_history_path(&project, saved.run.git_ref.as_deref(), &run, &assessment);
    owner_response(if cursor_invalid { StatusCode::BAD_REQUEST } else { StatusCode::OK }, FindingsPage {
        layout: OwnerLayout::new("Находки", owner_theme(&headers)).owner_page(&state, session, &current_url)
            .project_navigation(&project, "findings", Some(&analysis), Some(&current_url), Some(&history)),
        analysis,
        path: path.clone(), run: &run, sha: &head.base, assessment: &assessment,
        priority: options(Some(list.priority().id()), [("", "Все приоритеты"), ("blocking", "Блокирующие"), ("other", "Остальные")]),
        categories: options(list.category.map(category_id), std::iter::once(("", "Все типы"))
            .chain(CATEGORIES.into_iter().map(|kind| (category_id(kind), category_label(kind))))),
        components: options(list.component.as_deref(), std::iter::once(("", "Все компоненты"))
            .chain(component_options.iter().map(|(key, label)| (key.as_str(), *label)))),
        comparisons: options(list.comparison(), [("", "Текущий снимок"), ("all", "Оба снимка")].into_iter()
            .chain(STATUSES.into_iter().map(|status| (status.as_str(), status_label(status))))),
        rows, count: ordered.len(), retained: coverage.retained_count, observed: coverage.observed_count,
        total: coverage.total_count, loss_reason: coverage.result_loss_reason,
        baseline_notice: baseline_reason.map(|reason| comparison_reason(reason))
            .or_else(|| pair.and_then(|pair| pair.reason).map(comparison_reason)),
        comparison_retry: comparison_busy.then(|| current_url.clone()),
        baseline_coverage: baseline.as_ref().filter(|_| list.comparison().is_some())
            .map(|(base, _)| base.report.finding_coverage()),
        empty_message, cursor_invalid, first, previous: page_link(previous), next: page_link(next),
        detail, reset: get_url(&path, &reset_query, "#findings-list"),
    })
}

fn comparison_reason(reason: &str) -> String {
    match reason {
        "comparison_evidence_unavailable" => "Сохранённые данные сравнения недоступны".into(),
        "comparison_result_loss" => "В сравнении отсутствует часть сохранённых находок".into(),
        "comparison_profile_changed" => "Профили анализа различаются, часть статусов неизвестна".into(),
        "comparison_scan_incomplete" => "Один из снимков проверен не полностью".into(),
        "results_busy" => "Сравнение временно недоступно. Приоритет показан только там, где его удалось подтвердить.".into(),
        _ => owner_reason(Some(reason)),
    }
}

fn pages(state: &HttpState, list: &ListQuery, scope: &str, count: usize)
    -> Result<(usize, Option<String>, Option<String>)>
{
    let mut cursors = state.comparison_pages.lock().map_err(|_| OWNER_STORAGE)?;
    let start = cursors.offset(scope, list.cursor.as_deref())?;
    if list.cursor.is_some() && (start >= count || start % PAGE_SIZE != 0) {
        return Err(Error("invalid_cursor"));
    }
    let mut issue = |offset| cursors.cursor(scope.to_owned(), offset);
    let previous = (start > 0).then(|| issue(start - PAGE_SIZE)).transpose()?;
    let next = (start + PAGE_SIZE < count).then(|| issue(start + PAGE_SIZE)).transpose()?;
    Ok((start, previous, next))
}

fn issue_cursor(state: &HttpState, scope: &str, offset: usize) -> Result<String> {
    state.comparison_pages.lock().map_err(|_| OWNER_STORAGE)?.cursor(scope.to_owned(), offset)
}
