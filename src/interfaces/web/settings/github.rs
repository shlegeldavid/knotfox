//! Native owner forms over the same verified GitHub settings used by the CLI.

use super::*;
use crate::{
    interfaces::server_config::github::{GitHubAppClient, Installation, Repository},
    storage::server::{
        GitHubBinding, GitHubSettings, GitHubSettingsChange,
        github::checks::{CheckDeliveryContext, CheckDeliveryRow, CheckRetryTarget, check_external_id},
        projection::OwnerAssessment,
    },
};

pub(super) fn routes() -> Router<HttpState> {
    let routes = Router::new()
        .route("/owner/projects/{project}/settings/github", get(review))
        .route("/owner/projects/{project}/settings/github/{action}", post(change));
    #[cfg(feature = "phase02-fixture")]
    let routes = routes.route("/owner/projects/{project}/settings/github/fixture-retry", post(fixture_retry));
    routes
}

#[derive(Deserialize)]
pub(super) struct Retry {
    csrf: String,
    generation: String,
    revision: i64,
    binding_generation: String,
    repository_id: i64,
    head_sha: String,
    run_id: String,
    assessment_id: String,
    desired_revision: i64,
}

#[cfg(feature = "phase02-fixture")]
async fn fixture_retry(
    State(state): State<HttpState>, Path(project): Path<String>, headers: HeaderMap,
    form: std::result::Result<Form<Retry>, FormRejection>,
) -> Response {
    if !owner_project_id(&project) || !state.config.github.as_ref().is_some_and(|app| app.uses_fixture_api()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    retry(State(state), Path(project), headers, form).await
}

pub(super) async fn retry(
    State(state): State<HttpState>, Path(project): Path<String>, headers: HeaderMap,
    form: std::result::Result<Form<Retry>, FormRejection>,
) -> Response {
    if !owner_project_id(&project) {
        return owner_notice(StatusCode::NOT_FOUND, UNAVAILABLE_TRANSITION);
    }
    let owner = match session(&state, &headers, &path(&project)).await {
        Ok(owner) => owner,
        Err(response) => return response,
    };
    let Ok(Form(form)) = form else { return invalid_form() };
    if !csrf(&owner, &form.csrf) || !is_hex(&form.generation, 32) || form.revision < 0
        || !is_hex(&form.binding_generation, 32) || form.repository_id <= 0 || !is_hex(&form.head_sha, 40)
        || !is_hex(&form.run_id, 32) || !is_hex(&form.assessment_id, 64) || form.desired_revision <= 0
    {
        return invalid_form();
    }
    let id = state.config.github.as_ref().map_or_else(String::new, |app| {
        check_external_id(app.app_id, form.repository_id, &form.head_sha)
    });
    let version = SettingsVersion { session: &owner.id, generation: &form.generation, revision: form.revision };
    let pin = delivery_pin(&form.binding_generation, form.desired_revision, &form.run_id, &form.assessment_id);
    let target = CheckRetryTarget { binding_generation: &form.binding_generation, repository_id: form.repository_id,
        head_sha: &form.head_sha, run_id: &form.run_id, assessment_id: &form.assessment_id,
        desired_revision: form.desired_revision };
    let outcome = match state.snapshots.owner_assessment(
        &project, &form.generation, &form.run_id, &form.assessment_id,
    ).await {
        Ok(saved) if saved.run.sha.as_deref() == Some(&form.head_sha)
            && saved.report.report.base == form.head_sha =>
            state.store.retry_delivery(&state.config, &project, version, target).await,
        Err(Error("results_busy" | "storage_unavailable")) => return owner_unavailable(),
        _ => Err(DELIVERY_UNAVAILABLE),
    };
    match outcome {
        Ok(_) => Redirect::to(&format!("{}?saved=github-delivery&delivery={id}&delivery_pin={pin}#github-delivery-{id}", path(&project))).into_response(),
        Err(Error("owner_session_expired")) => owner_expired(Some(&path(&project))),
        Err(Error("settings_conflict" | "github_check_retry_conflict" | "github_check_binding_unavailable" | "github_delivery_unavailable")) =>
            page(&state, &headers, owner, Some(&project), StatusCode::CONFLICT, "",
                Some(SettingsEdits::Delivery(DeliverySelection { id, pin: None, message: UNAVAILABLE_TRANSITION }))).await,
        Err(_) => owner_unavailable(),
    }
}

pub(super) const DELIVERY_UNAVAILABLE: Error = Error("github_delivery_unavailable");
pub(super) const UNAVAILABLE_TRANSITION: &str =
    "Недоступный переход. Цель доставки или настройки изменились. Обновите страницу и проверьте сведения о доставке.";

fn delivery_pin(binding: &str, revision: i64, run: &str, assessment: &str) -> String {
    digest_parts(&[b"owner-check-link:v1", binding.as_bytes(), &revision.to_le_bytes(), run.as_bytes(), assessment.as_bytes()])
}

fn saved_delivery_pin(row: &CheckDeliveryRow) -> Option<String> {
    Some(delivery_pin(&row.binding_generation, row.desired_revision, row.run_id.as_deref()?, row.assessment_id.as_deref()?))
}

pub(in super::super) fn delivery_path(project: &str, row: &CheckDeliveryRow) -> Option<String> {
    let id = &row.external_id;
    let pin = saved_delivery_pin(row)?;
    Some(format!("{}?delivery={id}&delivery_pin={pin}#github-delivery-{id}", path(project)))
}

pub(in super::super) async fn delivery_assessment(
    state: &HttpState, project: &str, generation: &str, row: &CheckDeliveryRow,
) -> Result<Option<OwnerAssessment>> {
    let (Some(run), Some(assessment)) = (&row.run_id, &row.assessment_id) else { return Ok(None) };
    match state.snapshots.owner_assessment(project, generation, run, assessment).await {
        Ok(saved) if saved.run.sha.as_deref() == Some(&row.head_sha)
            && saved.report.report.base == row.head_sha => Ok(Some(saved)),
        Err(error @ Error("results_busy" | "storage_unavailable")) => Err(error),
        _ => Ok(None),
    }
}

pub(in super::super) async fn delivery_contexts(
    state: &HttpState, generation: &str, row: &CheckDeliveryRow,
) -> Result<Vec<CheckDeliveryContext>> {
    state.store.check_delivery_contexts(generation, &row.binding_generation, row.repository_id, &row.head_sha).await
}

pub(in super::super) fn delivery_target(row: &CheckDeliveryRow, contexts: &[CheckDeliveryContext]) -> String {
    match contexts.first().and_then(|context| context.pull_request_number) {
        Some(number) => format!("PR #{number}"),
        None => contexts.first().map_or_else(|| row.default_ref.clone(), |context| context.head_ref.clone())
            .trim_start_matches("refs/heads/").to_owned(),
    }
}

pub(in super::super) fn previous_main(contexts: &[CheckDeliveryContext]) -> bool {
    let mut main = contexts.iter().filter(|context| context.pull_request_number.is_none());
    main.next().is_some_and(|context| !context.current) && main.all(|context| !context.current)
}

fn delivery_reason(code: &str) -> &'static str {
    match code {
        "github_check_target_obsolete" => "Цель вытеснена новым SHA или больше не активна.",
        "github_check_binding_obsolete" => "Это прежняя привязка.",
        "github_check_binding_unavailable" => "Привязка GitHub недоступна.",
        "github_check_cancel_read_only" => "Эта строка описывает отмену проверки.",
        "github_check_assessment_unavailable" => "Сохранённая оценка недоступна.",
        "github_check_target_changing" => "Цель обновляется. Прочитайте её состояние снова.",
        "github_check_identity_conflict" | "github_check_recovery_unconfirmed" =>
            "GitHub не подтвердил точную публикацию.",
        "github_permissions_denied" | "github_request_denied" |
        "github_installation_missing" | "github_installation_suspended" => access_message(code),
        "github_check_retry_deadline" | "github_check_recovery_deadline" => "Истекло часовое окно доставки.",
        "github_check_response_unknown" => "GitHub не подтвердил результат отправки.",
        "github_request_failed" => "GitHub временно недоступен.",
        _ => "GitHub не подтвердил доставку.",
    }
}

struct DeliveryRow {
    key: CheckDeliveryRow,
    contexts: Vec<CheckDeliveryContext>,
    target: String,
    short_sha: String,
    previous_commit: bool,
    assessment: &'static str,
    analysis_href: String,
    attempt_href: String,
    status: &'static str,
    reason: &'static str,
    unavailable: &'static str,
    retry_allowed: bool,
    reading: bool,
}

impl DeliveryRow {
    async fn load(state: &HttpState, project: &str, generation: &str, key: CheckDeliveryRow) -> Result<Self> {
        let contexts = delivery_contexts(state, generation, &key).await?;
        let target = delivery_target(&key, &contexts);
        let previous_commit = previous_main(&contexts);
        let short_sha = key.head_sha.chars().take(7).collect();
        let (saved, reading) = match delivery_assessment(state, project, generation, &key).await {
            Ok(saved) => (saved, false),
            Err(Error("results_busy")) => (None, true),
            Err(error) => return Err(error),
        };
        let (analysis_href, assessment, attempt_href) = match saved {
            Some(saved) => {
                let id = key.assessment_id.as_deref().expect("validated delivery");
                let label = if saved.run.original.as_deref() == Some(id) { "Исходная оценка" } else { "Производная оценка" };
                (owner_analysis_path(project, generation, &saved.run.id, id), label, String::new())
            }
            None => {
                let attempt = if let Some(id) = &key.run_id {
                    state.snapshots.owner_run(project, generation, id).await.ok()
                        .filter(|run| run.sha.as_deref() == Some(&key.head_sha))
                        .map(|run| owner_live_path(project, generation, &run.id, run.attempt)).unwrap_or_default()
                } else { String::new() };
                (String::new(), if reading { "Чтение доставки" } else { "Оценка не сохранена" }, attempt)
            }
        };
        let status = match key.delivery_status.as_str() {
            "applied" => "Доставлено в GitHub",
            "pending" => "Ожидает отправки",
            "sending" => "Отправляем в GitHub",
            "exhausted" => "Повторы исчерпаны",
            "ambiguous" => "Доставка не подтверждена",
            _ => "Ошибка доставки",
        };
        let reason = key.last_reason.as_deref().map_or("", delivery_reason);
        let failed = matches!(key.delivery_status.as_str(), "exhausted" | "ambiguous" | "failed");
        let retry_allowed = failed && key.retry_reason.is_none() && !analysis_href.is_empty();
        let unavailable = if failed && !retry_allowed && !reading {
            if key.next_attempt_at.is_some() || key.retry_reason.as_deref() == Some("github_check_delivery_in_progress") { "" }
            else { delivery_reason(key.retry_reason.as_deref().unwrap_or("github_check_assessment_unavailable")) }
        } else { "" };
        Ok(Self { key, contexts, target, short_sha, previous_commit, assessment, analysis_href, attempt_href,
            status, reason, unavailable, retry_allowed, reading })
    }
}

#[derive(Template)]
#[template(path = "github-binding.html")]
struct GitHubCards<'a> {
    saved: GitHubSettings,
    csrf: &'a str,
    project: &'a str,
    settings_path: String,
    target: String,
    configured: bool,
    owner: String,
    branch: String,
    access: &'static str,
    verified: String,
    boundary: bool,
    boundary_message: &'static str,
    deliveries: Vec<DeliveryRow>,
    delivery_id: Option<&'a str>,
    delivery_message: &'static str,
    delivery_conflict: bool,
}

const BOUNDARY: &str = "Для сторонних PR требуется подтверждённая изоляция. Попросите администратора проверить среду выполнения этой установки KnotFox.";
const UNCONFIGURED: &str = "GitHub App не настроен. Попросите администратора настроить приложение на сервере.";
const CONFLICT: &str = "Настройки GitHub изменились. Обновите страницу и проверьте репозиторий и состояние проверок.";

fn access_message(error: &str) -> &'static str {
    match error {
        "github_app_unconfigured" => UNCONFIGURED,
        "github_permissions_denied" | "github_request_denied" =>
            "У приложения недостаточно прав. Проверьте права GitHub App и обновите доступ.",
        "github_installation_suspended" =>
            "Установка GitHub App приостановлена. Возобновите её в GitHub и обновите доступ.",
        "github_installation_missing" =>
            "Установка GitHub App удалена или недоступна. Выберите доступную установку и заново привяжите репозиторий.",
        "github_repository_mismatch" =>
            "Выбранный репозиторий и его основная ветка должны совпадать с зарегистрированным источником.",
        "github_list_incomplete" => "Список получен не полностью. Обновите список перед привязкой.",
        "github_boundary_unverified" => BOUNDARY,
        _ => "Не удалось получить список с GitHub. Повторите загрузку.",
    }
}

fn binding_access(state: &HttpState, binding: Option<&GitHubBinding>) -> &'static str {
    let Some(config) = &state.config.github else { return UNCONFIGURED };
    binding.map_or("", |binding| {
        if config.app_id != binding.app_id {
            "Привязка принадлежит другому GitHub App. Выберите доступную установку заново."
        } else {
            binding.revoked_reason.as_deref().map_or("", access_message)
        }
    })
}

fn github_path(project: &str) -> String {
    format!("{}/github", path(project))
}

pub(super) async fn cards(
    state: &HttpState, project: &str, csrf: &str, selected: Option<&DeliverySelection>, status: StatusCode,
) -> Result<String> {
    let saved = state.store.github_settings(project).await?;
    let access = binding_access(state, saved.binding.as_ref());
    let mut owner = String::new();
    let mut branch = String::new();
    let mut verified = String::new();
    let mut boundary = false;
    if let Some(binding) = &saved.binding {
        owner = binding.full_name.split('/').next().unwrap_or_default().to_owned();
        branch = binding.default_ref.strip_prefix("refs/heads/").unwrap_or(&binding.default_ref).to_owned();
        verified = sqlx::query_scalar("SELECT strftime('%Y-%m-%d %H:%M UTC', ?, 'unixepoch')")
            .bind(binding.verified_at).fetch_one(&state.store.pool).await.map_err(|_| OWNER_STORAGE)?;
        boundary = binding.boundary_verified(&state.config);
    }
    let delivery_id = selected.map(|selected| selected.id.as_str());
    let delivery_message = selected.map_or("", |selected| selected.message);
    let delivery_conflict = status == StatusCode::CONFLICT && selected.is_some();
    let mut deliveries = Vec::new();
    if let Some(app) = &state.config.github {
        let mut rows = state.store.check_deliveries(app.app_id, &saved.project_generation, None).await?;
        if let Some(id) = delivery_id.filter(|id| !rows.iter().any(|row| row.external_id == *id)) {
            if let Some(row) = state.store.check_deliveries(app.app_id, &saved.project_generation, Some(id)).await?.pop() {
                rows.truncate(63);
                rows.push(row);
            }
        }
        for row in rows {
            deliveries.push(DeliveryRow::load(state, project, &saved.project_generation, row).await?);
        }
    }
    if !delivery_conflict && let Some(selected) = selected {
        let row = deliveries.iter().find(|row| row.key.external_id == selected.id).ok_or(DELIVERY_UNAVAILABLE)?;
        if selected.pin.as_ref().is_some_and(|pin| saved_delivery_pin(&row.key).as_ref() != Some(pin)) {
            return Err(DELIVERY_UNAVAILABLE);
        }
        if row.reading { return Err(Error("results_busy")); }
        if row.analysis_href.is_empty() { return Err(DELIVERY_UNAVAILABLE); }
    }
    GitHubCards {
        saved, csrf, project, settings_path: path(project), target: github_path(project), configured: state.config.github.is_some(),
        owner, branch, access, verified, boundary, boundary_message: BOUNDARY,
        deliveries, delivery_id, delivery_message, delivery_conflict,
    }.render().map_err(|_| OWNER_STORAGE)
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Bind,
    Enable,
    Disable,
    Forks,
}

#[derive(Default, Deserialize)]
struct Choice {
    installation_id: Option<i64>,
    repository_id: Option<i64>,
    confirm: Option<Action>,
}

impl Choice {
    fn retry_query(&self) -> String {
        self.installation_id.map_or_else(String::new, |installation| {
            format!("?installation_id={installation}")
        })
    }
}

enum Step {
    Installations(Vec<Installation>),
    Repositories(Vec<Repository>),
    Repository { repo: Repository, replacing: bool, refreshing: bool },
    Disable,
    Notice,
}

#[derive(Template)]
#[template(ext = "html", source = r#"{% extends "base.html" %}
{% macro version_fields() %}
<input type="hidden" name="csrf" value="{{ csrf }}">
<input type="hidden" name="generation" value="{{ saved.project_generation }}">
<input type="hidden" name="revision" value="{{ saved.settings_revision }}">
{% endmacro %}
{% block main %}
<header class="page-heading"><div><h1>Подключение GitHub</h1><p>Проект <bdi>{{ project }}</bdi></p></div></header>
<div class="settings-sections github-setup">
{% if let Some(binding) = saved.binding %}
<section class="owner-card outlined github-card" aria-label="Сохранённая привязка">
<h2>Сохранённая привязка</h2>
<p class="github-repository"><bdi>{{ binding.full_name }}</bdi></p>
<p>Установка #{{ binding.installation_id }} · <bdi>{{ binding.default_ref }}</bdi></p>
<p>{% if binding.enabled %}Проверки включены{% else %}Проверки выключены{% endif %} · версия настроек {{ saved.settings_revision }}</p>
{% if !access.is_empty() %}<p>{{ access }}</p>{% endif %}
</section>
{% elif conflict %}
<section class="owner-card outlined github-card" aria-label="Сохранённая привязка">
<h2>Сохранённая привязка</h2>
<p>Репозиторий не привязан · версия настроек {{ saved.settings_revision }}</p>
</section>
{% endif %}
<section class="owner-card outlined github-card">
{% if !notice.is_empty() %}
<p id="github-form-message" role="alert" tabindex="-1" autofocus data-settings-error>{{ notice }}</p>
{% if let Some(installation) = choice.installation_id %}
<p>Выбранная установка #{{ installation }}{% if let Some(repo) = choice.repository_id %} · репозиторий #{{ repo }}{% endif %}.</p>
{% endif %}
{% if conflict %}<a class="action-link github-outline" href="{{ settings }}">Обновить настройки GitHub</a>
{% else %}<a class="action-link github-outline" href="{{ retry }}">Повторить загрузку</a>{% endif %}
{% endif %}
{% match step %}
{% when Step::Installations with (rows) %}
<h2>Выбор установки</h2>
{% if saved.binding.is_some() %}<p>Выберите установку GitHub App для новой привязки.</p>
{% else %}<p>Репозиторий не привязан. Выберите установку GitHub App, чтобы получить доступные репозитории.</p>{% endif %}
{% if rows.is_empty() %}<p>У GitHub App пока нет доступных установок. Проверьте установку приложения в GitHub.</p>
<a class="action-link github-outline" href="{{ target }}">Повторить загрузку</a>
{% else %}
<form class="github-chooser" method="get" action="{{ target }}" data-settings-pending="Загружаем репозитории…">
<label for="github-installation">Установка GitHub App</label>
<select id="github-installation" name="installation_id" required>
<option value="">Выберите установку</option>
{% for installation in rows %}<option value="{{ installation.installation_id }}">{{ installation.account }} · #{{ installation.installation_id }}</option>{% endfor %}
</select>
{% if long_values %}<details><summary>Полные названия установок</summary><ul>{% for installation in rows %}<li><bdi>{{ installation.account }}</bdi> · #{{ installation.installation_id }}</li>{% endfor %}</ul></details>{% endif %}
<button class="github-outline" type="submit">Показать репозитории</button>
<span class="github-pending" data-settings-status role="status"></span>
</form>
{% endif %}
{% when Step::Repositories with (rows) %}
<h2>Выбор репозитория</h2>
<p>Установка · <bdi>{{ account }}</bdi></p>
{% if rows.is_empty() %}<p>Нет доступных репозиториев. Проверьте доступ приложения к этому репозиторию в GitHub.</p>
<a class="action-link github-outline" href="{{ retry }}">Повторить загрузку</a>
{% else %}
<form class="github-chooser" method="get" action="{{ target }}" data-settings-pending="Проверяем репозиторий и основную ветку…">
<input type="hidden" name="installation_id" value="{{ choice.installation_id.unwrap_or_default() }}">
<label for="github-repository">Репозиторий</label>
<select id="github-repository" name="repository_id" required>
<option value="">Выберите репозиторий</option>
{% for repo in rows %}<option value="{{ repo.repository_id }}">{{ repo.full_name }}</option>{% endfor %}
</select>
{% if long_values %}<details><summary>Полные названия репозиториев</summary><ul>{% for repo in rows %}<li><bdi>{{ repo.full_name }}</bdi></li>{% endfor %}</ul></details>{% endif %}
<button class="github-outline" type="submit">Проверить доступ</button>
<span class="github-pending" data-settings-status role="status"></span>
</form>
{% endif %}
<p><a class="action-link" href="{{ target }}">Выбрать другую установку</a></p>
{% when Step::Repository { repo, replacing, refreshing } %}
<h2>{% if *replacing %}Подтвердите смену привязки{% elif *refreshing %}Обновить доступ{% else %}Выбор репозитория{% endif %}</h2>
{% if *replacing %}{% if let Some(old) = saved.binding %}
<p>Сменить привязку GitHub с <bdi>{{ old.full_name }}</bdi> (установка #{{ old.installation_id }}) на <bdi>{{ repo.full_name }}</bdi> (установка #{{ choice.installation_id.unwrap_or_default() }})?</p>
<p>Незавершённые автоматические запросы прежней привязки будут отменены. После смены включите автоматические проверки для новой привязки отдельно.</p>
{% endif %}{% endif %}
<p class="github-repository"><bdi>{{ repo.full_name }}</bdi></p>
<p>Установка · <bdi>{{ account }}</bdi></p><p>Основная ветка · <bdi>{{ repo.default_ref }}</bdi></p>
<form class="github-actions" method="post" action="{{ target }}/bind" data-settings-pending="Сохраняем привязку…">
{{ version_fields() }}
<input type="hidden" name="installation_id" value="{{ choice.installation_id.unwrap_or_default() }}">
<input type="hidden" name="repository_id" value="{{ repo.repository_id }}">
<input type="hidden" name="confirmed" value="on">
<button class="{% if *replacing %}github-destructive{% else %}primary{% endif %}" type="submit">{% if *replacing %}Сменить привязку GitHub{% elif *refreshing %}Обновить доступ{% else %}Привязать репозиторий{% endif %}</button>
{% if !*replacing && !*refreshing %}<p>Автоматические проверки можно включить после привязки.</p>{% endif %}
<span class="github-pending" data-settings-status role="status"></span>
</form>
<p><a class="action-link" href="{{ retry }}">Вернуться к списку репозиториев</a></p>
{% when Step::Disable %}
{% if let Some(binding) = saved.binding %}
<h2>Выключить автоматические проверки для <bdi>{{ binding.full_name }}</bdi>?</h2>
<p>Новые события перестанут запускать анализ, незавершённые автоматические запросы будут отменены. Сохранённые результаты и ручные проверки через CLI и MCP останутся доступны.</p>
<form method="post" action="{{ target }}/disable" data-settings-pending="Сохраняем настройки GitHub…">
{{ version_fields() }}
<input type="hidden" name="confirmed" value="on">
<button class="github-destructive" type="submit">Выключить автоматические проверки</button>
<span class="github-pending" data-settings-status role="status"></span>
</form>
{% endif %}
{% when Step::Notice %}{% endmatch %}
<p><a class="action-link" href="{{ settings }}#github">Вернуться к настройкам GitHub</a></p>
</section>
</div>
<script src="/owner/progress.js" defer></script>
{% endblock %}"#)]
struct GitHubPage<'a> {
    layout: OwnerLayout,
    project: &'a str,
    settings: String,
    target: String,
    retry: String,
    csrf: String,
    saved: GitHubSettings,
    choice: Choice,
    account: String,
    step: Step,
    notice: &'static str,
    access: &'static str,
    conflict: bool,
    long_values: bool,
}

impl<'a> GitHubPage<'a> {
    fn new(state: &HttpState, headers: &HeaderMap, owner: OwnerSession,
           project: &'a str, saved: GitHubSettings, choice: Choice) -> Self {
        let csrf = owner.csrf.clone();
        let settings = path(project);
        let target = github_path(project);
        let retry = format!("{target}{}", choice.retry_query());
        let layout = OwnerLayout::new("Подключение GitHub", owner_theme(headers)).owner_page(state, owner, &settings);
        let access = binding_access(state, saved.binding.as_ref());
        Self { layout, project, settings, target, retry, csrf, saved, choice, account: String::new(),
            step: Step::Notice, notice: "", access, conflict: false, long_values: false }
    }

    async fn discover(&mut self, state: &HttpState) -> Result<()> {
        if matches!(self.choice.confirm, Some(Action::Disable)) {
            if self.saved.binding.is_none() {
                return Err(Error("github_binding_missing"));
            }
            self.step = Step::Disable;
            return Ok(());
        }
        let app = GitHubAppClient::new(&state.config)?;
        let installations = app.installations().await?;
        if !installations.complete {
            return Err(Error("github_list_incomplete"));
        }
        let Some(installation) = self.choice.installation_id else {
            self.long_values = installations.items.iter().any(|row| row.account.len() > 20);
            self.step = Step::Installations(installations.items);
            return Ok(());
        };
        let selected = installations.items.into_iter().find(|item| item.installation_id == installation)
            .ok_or(Error("github_installation_missing"))?;
        self.account = selected.account;
        if let Some(repo_id) = self.choice.repository_id {
            let source = load_source(&state.store, self.project).await?;
            if source.settings_revision != self.saved.settings_revision || source.generation != self.saved.project_generation {
                return Err(Error("settings_conflict"));
            }
            let repo = app.select_repository(installation, repo_id, &source.git_url, &source.git_ref).await?;
            let refreshing = self.saved.binding.as_ref().is_some_and(|old| {
                old.app_id == app.app_id() && old.installation_id == installation
                    && old.repository_id == repo.repository_id && old.full_name == repo.full_name
                    && old.default_ref == repo.default_ref
            });
            self.step = Step::Repository { repo, replacing: self.saved.binding.is_some() && !refreshing, refreshing };
        } else {
            let repositories = app.repositories(installation).await?;
            if !repositories.complete {
                return Err(Error("github_list_incomplete"));
            }
            self.long_values = repositories.items.iter().any(|row| row.full_name.len() > 20);
            self.step = Step::Repositories(repositories.items);
        }
        Ok(())
    }
}

async fn review(State(state): State<HttpState>, Path(project): Path<String>, headers: HeaderMap,
                Query(choice): Query<Choice>) -> Response {
    if !owner_project_id(&project) { return StatusCode::NOT_FOUND.into_response(); }
    let owner = match session(&state, &headers, &path(&project)).await {
        Ok(owner) => owner,
        Err(response) => return response,
    };
    let saved = match state.store.github_settings(&project).await {
        Ok(saved) => saved,
        Err(Error("project_not_found")) => return owner_notice(StatusCode::NOT_FOUND, "Проект недоступен."),
        Err(_) => return owner_unavailable(),
    };
    let mut page = GitHubPage::new(&state, &headers, owner, &project, saved, choice);
    if let Err(error) = page.discover(&state).await {
        page.notice = access_message(error.0);
        if error.0 == "settings_conflict" {
            let Ok(saved) = state.store.github_settings(&project).await else { return owner_unavailable() };
            page.saved = saved;
            page.access = binding_access(&state, page.saved.binding.as_ref());
            page.notice = CONFLICT;
            page.conflict = true;
            return owner_response(StatusCode::CONFLICT, page);
        }
    }
    owner_response(StatusCode::OK, page)
}

#[derive(Deserialize)]
struct ChangeForm {
    csrf: String,
    generation: String,
    revision: i64,
    installation_id: Option<i64>,
    repository_id: Option<i64>,
    confirmed: Option<String>,
    enabled: Option<String>,
}

async fn change(State(state): State<HttpState>, Path((project, action)): Path<(String, Action)>,
                headers: HeaderMap, form: std::result::Result<Form<ChangeForm>, FormRejection>) -> Response {
    if !owner_project_id(&project) { return StatusCode::NOT_FOUND.into_response(); }
    let owner = match session(&state, &headers, &path(&project)).await {
        Ok(owner) => owner,
        Err(response) => return response,
    };
    let Ok(Form(form)) = form else { return invalid_form() };
    if !csrf(&owner, &form.csrf) || !is_hex(&form.generation, 32) || form.revision < 0 {
        return invalid_form();
    }
    let saved = match state.store.github_settings(&project).await {
        Ok(saved) => saved,
        Err(Error("project_not_found")) => return owner_notice(StatusCode::NOT_FOUND, "Проект недоступен."),
        Err(_) => return owner_unavailable(),
    };
    let choice = Choice { installation_id: form.installation_id, repository_id: form.repository_id, confirm: None };
    let operation = match action {
        Action::Bind => match (form.installation_id, form.repository_id, form.confirmed.as_deref()) {
            (Some(installation), Some(repository), Some("on")) if installation > 0 && repository > 0 =>
                Some(GitHubSettingsChange::Bind { installation, repository }),
            _ => None,
        },
        Action::Enable => Some(GitHubSettingsChange::Enable),
        Action::Disable if form.confirmed.as_deref() == Some("on") => Some(GitHubSettingsChange::Disable),
        Action::Disable => None,
        Action::Forks => match form.enabled.as_deref() {
            Some("on") => Some(GitHubSettingsChange::Forks(true)),
            Some("off") => Some(GitHubSettingsChange::Forks(false)),
            _ => None,
        },
    };
    let outcome = if form.generation != saved.project_generation || form.revision != saved.settings_revision {
        Err(Error("settings_conflict"))
    } else if let Some(operation) = operation {
        let expected = SettingsVersion { session: &owner.id, generation: &form.generation, revision: form.revision };
        state.store.change_github_settings(&state.config, &project, form.revision, Some(expected), operation).await
    } else {
        Err(Error("github_confirmation_required"))
    };
    match outcome {
        Ok(_) if matches!(action, Action::Bind) && saved.binding.is_none() =>
            Redirect::to(&format!("{}?saved=github-new#github", path(&project))).into_response(),
        Ok(_) => super::saved(&project, if matches!(action, Action::Bind) { "github" } else { "github-automation" }),
        Err(Error("owner_session_expired")) => owner_expired(Some(&path(&project))),
        Err(error) => {
            let Ok(saved) = state.store.github_settings(&project).await else { return owner_unavailable() };
            let mut page = GitHubPage::new(&state, &headers, owner, &project, saved, choice);
            page.conflict = error.0 == "settings_conflict";
            page.notice = match error.0 {
                "settings_conflict" => CONFLICT,
                "github_confirmation_required" => "Подтвердите выбранное действие в настройках GitHub.",
                "github_binding_missing" => "Сначала привяжите репозиторий GitHub.",
                reason if reason.starts_with("github_") => access_message(reason),
                _ => "Не удалось сохранить настройки GitHub. Проверьте сообщение и повторите действие.",
            };
            owner_response(if page.conflict { StatusCode::CONFLICT } else { StatusCode::UNPROCESSABLE_ENTITY }, page)
        }
    }
}
