//! Settings for the authenticated installation owner.

#[path = "badges.rs"]
mod badges;
#[path = "settings/github.rs"]
pub(super) mod github;

use super::*;
use crate::{
    application::auth::{Registration, Scope},
    policy::{self, FrozenPolicy, OwnerSettings, PolicySource},
    sources::git_remote,
    storage::server::{ConfirmedBaseline, NOT_FOUND, SettingsVersion},
};
use serde::Deserialize;
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

const CREATE: &str = "/owner/settings/register";
const INVALID_SOURCE: Error = Error("invalid_git_registration");

pub(super) fn routes() -> Router<HttpState> {
    Router::new()
        .route(CREATE, get(create_page).post(create_project))
        .route("/owner/projects/{project}/settings", get(settings_page))
        .route("/owner/projects/{project}/settings/github/delivery/retry", post(github::retry))
        .route(
            "/owner/projects/{project}/settings/source",
            post(review_source),
        )
        .route(
            "/owner/projects/{project}/settings/source/confirm",
            post(replace_source),
        )
        .route("/owner/projects/{project}/settings/refs", post(add_ref))
        .route(
            "/owner/projects/{project}/settings/refs/remove",
            get(review_ref).post(remove_ref),
        )
        .route(
            "/owner/projects/{project}/settings/baseline",
            get(review_baseline),
        )
        .route(
            "/owner/projects/{project}/settings/baseline/confirm",
            post(set_baseline),
        )
        .route(
            "/owner/projects/{project}/settings/policy",
            post(set_policy),
        )
        .route(
            "/owner/projects/{project}/settings/tokens/prepare",
            post(prepare_token),
        )
        .route(
            "/owner/projects/{project}/settings/tokens/issue",
            post(issue_token),
        )
        .route(
            "/owner/projects/{project}/settings/tokens/revoke",
            get(review_revoke).post(revoke_token),
        )
        .merge(badges::owner_routes())
        .merge(github::routes())
        .layer(DefaultBodyLimit::max(16384))
        .merge(badges::public_routes())
}

#[derive(sqlx::FromRow)]
struct Source {
    generation: String,
    settings_revision: i64,
    git_url: String,
    git_ref: String,
    git_credential_file: Option<String>,
    git_allowed_addresses: String,
    observed: bool,
    observed_sha: Option<String>,
}

async fn load_source(store: &ServerStore, project: &str) -> Result<Source> {
    sqlx::query_as(
        "SELECT p.generation, p.settings_revision, p.git_url, p.git_ref, p.git_credential_file,
                p.git_allowed_addresses, g.project_generation IS NOT NULL AS observed,
                g.sha AS observed_sha
         FROM projects p LEFT JOIN git_refs g ON g.project_generation = p.generation AND g.ref = p.git_ref
         WHERE p.id = ? AND p.active = 1",
    ).bind(project).fetch_optional(&store.pool).await.map_err(|_| OWNER_STORAGE)?.ok_or(NOT_FOUND)
}

fn path(project: &str) -> String {
    format!("/owner/projects/{project}/settings")
}

async fn session(
    state: &HttpState,
    headers: &HeaderMap,
    target: &str,
) -> std::result::Result<OwnerSession, Response> {
    match owner_session(&state.store, headers).await {
        Ok(Some(session)) => Ok(session),
        Ok(None) => Err(owner_expired(Some(target))),
        Err(_) => Err(owner_unavailable()),
    }
}

fn csrf(session: &OwnerSession, token: &str) -> bool {
    bool::from(session.csrf.as_bytes().ct_eq(token.as_bytes()))
}

fn invalid_form() -> Response {
    owner_notice(
        StatusCode::FORBIDDEN,
        "Не удалось проверить форму. Откройте страницу настроек снова.",
    )
}

fn saved(project: &str, group: &str) -> Response {
    Redirect::to(&format!("{}?saved={group}#{group}", path(project))).into_response()
}

#[derive(Default, Deserialize)]
struct SourceForm {
    csrf: String,
    #[serde(default)]
    project: String,
    #[serde(default)]
    generation: String,
    #[serde(default)]
    revision: i64,
    git_url: String,
    git_ref: String,
    #[serde(default)]
    alias: String,
}

impl SourceForm {
    fn version<'a>(&'a self, session: &'a OwnerSession) -> SettingsVersion<'a> {
        SettingsVersion {
            session: &session.id,
            generation: &self.generation,
            revision: self.revision,
        }
    }
}

#[derive(Template)]
#[template(
    ext = "html",
    source = r#"{% extends "base.html" %}
{% block main %}
{% if creating %}
<a href="/owner/projects">К проектам</a>
<h1>Зарегистрировать проект</h1>
{% else %}
<header class="page-heading settings-header">
<div><h1>Настройки</h1>
<p class="desktop-caption">GitHub · подключение, автоматические проверки и доставка</p>
<p class="mobile-caption">GitHub · проект <bdi>{{ project }}</bdi></p></div>
<a class="action-link github-outline refresh" href="{{ settings_path }}" data-settings-delivery-refresh>Обновить</a>
</header>
{% endif %}
{% if !message.is_empty() %}<p role="{% if invalid %}alert{% else %}status{% endif %}">{{ message }}</p>{% endif %}
<div class="settings-sections{% if !creating %} settings-project{% endif %}">
<section class="owner-card" id="source" aria-labelledby="source-title">
<h2 id="source-title">Источник</h2>
{% if !creating %}
<p>Сохранённая регистрация <bdi>{{ generation }}</bdi></p>
{% if let Some(sha) = observed_sha %}<p>Источник подтверждён · <bdi>{{ sha }}</bdi></p>
{% elif observed %}<p>Основная ветка недоступна по последнему наблюдению.</p>
{% else %}<p>Источник ещё не подтверждён анализом.</p>{% endif %}
{% endif %}
<form method="post" action="{{ action }}">
<input type="hidden" name="csrf" value="{{ csrf }}">
<input type="hidden" name="generation" value="{{ generation }}">
<input type="hidden" name="revision" value="{{ revision }}">
{% if creating %}<p><label for="project">Идентификатор проекта</label> <input id="project" name="project" maxlength="64" value="{{ project }}" required></p>{% endif %}
<p><label for="git-url">Git URL (HTTPS)</label> <input id="git-url" name="git_url" type="url" maxlength="2048" value="{{ git_url }}" required></p>
<p><label for="git-ref">Основная ветка</label> <input id="git-ref" name="git_ref" maxlength="255" value="{{ git_ref }}" placeholder="refs/heads/main" required></p>
<p><label for="alias">Git-доступ</label>
<select id="alias" name="alias">
<option value="">Публичный источник</option>
{% for value in aliases %}<option value="{{ value }}"{% if *value == alias %} selected{% endif %}>{{ value }}</option>{% endfor %}
</select></p>
<button type="submit">{% if creating %}Зарегистрировать проект{% else %}Сохранить источник{% endif %}</button>
</form>
</section>
{% if !creating %}
<section class="owner-card" id="refs" aria-labelledby="refs-title">
<h2 id="refs-title">Разрешённые ветки сравнения</h2>
{% if refs.is_empty() %}<p>Разрешённых веток пока нет.</p>{% else %}
<ul>{% for item in refs %}<li><bdi>{{ item.0 }}</bdi> <a href="{{ item.1 }}" aria-label="Удалить ветку {{ item.0 }}">Удалить ветку</a></li>{% endfor %}</ul>
{% endif %}
<form method="post" action="{{ settings_path }}/refs">
<input type="hidden" name="csrf" value="{{ csrf }}">
<input type="hidden" name="generation" value="{{ generation }}">
<input type="hidden" name="revision" value="{{ revision }}">
<p><label for="reference">Ветка сравнения</label> <input id="reference" name="reference" maxlength="255" placeholder="refs/heads/feature" value="{{ comparison_ref }}" required></p>
<button type="submit">Добавить ветку</button>
</form>
</section>
{{ github_cards|safe }}
{% if let Some(analysis) = analysis %}
<section class="owner-card" id="baseline" aria-labelledby="baseline-title">
<h2 id="baseline-title">Baseline</h2>
{% if let Some(current) = analysis.current %}
<p>Ревизия {{ analysis.baseline_revision }} · <a href="{{ current.url }}">Посмотреть сохранённую оценку</a></p>
<p><bdi>{{ current.reference }}</bdi> · <bdi>{{ current.sha }}</bdi></p>
{% else %}
<p>Baseline не выбран. Назначьте пригодный сохранённый запуск.</p>
{% endif %}
{% if analysis.candidates.is_empty() %}
<p>{% if analysis.baseline_revision == 0 %}Нет полных сохранённых результатов для назначения.{% else %}Для продвижения нужен актуальный полный результат основной ветки со статусом «Условия выполнены».{% endif %}</p>
{% else %}
<ul>{% for candidate in analysis.candidates %}
<li><a href="{{ candidate.href }}">{% if analysis.baseline_revision == 0 %}Назначить baseline{% else %}Продвинуть baseline{% endif %} · <bdi>{{ candidate.id }}</bdi></a> · <bdi>{{ candidate.reference }}</bdi></li>
{% endfor %}</ul>
{% endif %}
</section>
<section class="owner-card" id="policy" aria-labelledby="policy-title">
<h2 id="policy-title">Политика анализа</h2>
<p>Настройки применяются к будущим запускам. Обязательный минимум задан установкой. Снимок и запрос могут уточнять параметры проверки в разрешённых пределах.</p>
<details><summary>Эффективные настройки и их источники</summary>
<dl>{% for entry in analysis.effective %}<dt>{{ entry.0 }}</dt><dd>{{ entry.1 }} · {{ entry.2 }}</dd>{% endfor %}</dl>
</details>
<form method="post" action="{{ settings_path }}/policy">
<input type="hidden" name="csrf" value="{{ csrf }}">
<input type="hidden" name="generation" value="{{ generation }}">
<input type="hidden" name="revision" value="{{ revision }}">
<p><label for="required-checks">Дополнительные обязательные анализаторы</label>
<input id="required-checks" name="required_checks" value="{{ analysis.policy.required_checks }}" aria-describedby="required-help">
<small id="required-help">Названия через запятую. Стандартные обязательные проверки сохраняются.</small></p>
<p><label for="extended-tests">Расширенные проверки тестов</label>
<select id="extended-tests" name="extended_tests">
<option value="inherit"{% if analysis.policy.extended_tests == "inherit" %} selected{% endif %}>Наследовать</option>
<option value="on"{% if analysis.policy.extended_tests == "on" %} selected{% endif %}>Включить</option>
<option value="off"{% if analysis.policy.extended_tests == "off" %} selected{% endif %}>Выключить</option>
</select></p>
<p><label for="vulnerability-iac">Уязвимости и IaC</label>
<select id="vulnerability-iac" name="vulnerability_iac">
<option value="inherit"{% if analysis.policy.vulnerability_iac == "inherit" %} selected{% endif %}>Наследовать</option>
<option value="on"{% if analysis.policy.vulnerability_iac == "on" %} selected{% endif %}>Включить</option>
<option value="off"{% if analysis.policy.vulnerability_iac == "off" %} selected{% endif %}>Выключить</option>
</select></p>
<p><label for="component-roots">Корни компонентов</label>
<textarea id="component-roots" name="component_roots" rows="3" aria-describedby="roots-help">{{ analysis.policy.component_roots }}</textarea>
<small id="roots-help">По строке на компонент: src=required или scripts=optional.</small></p>
<p><label for="assessment-exclusions">Исключения из оценки</label>
<textarea id="assessment-exclusions" name="assessment_exclusions" rows="3" aria-describedby="exclusions-help">{{ analysis.policy.assessment_exclusions }}</textarea>
<small id="exclusions-help">По строке на правило: путь=причина.</small></p>
<p><label for="advisory-suppressions">Подавления advisory</label>
<textarea id="advisory-suppressions" name="advisory_suppressions" rows="3" aria-describedby="suppressions-help">{{ analysis.policy.advisory_suppressions }}</textarea>
<small id="suppressions-help">По строке на правило: правило=причина.</small></p>
<button type="submit">Сохранить политику</button>
</form>
</section>
{% endif %}
<section class="owner-card" id="tokens" aria-labelledby="tokens-title">
<h2 id="tokens-title">Токены</h2>
<p>Проектные токены для CLI, MCP и CI.</p>
{% if tokens.is_empty() %}<p>Токенов пока нет.</p>{% else %}
<ul>{% for token in tokens %}
<li><bdi>{{ token.id }}</bdi> · {{ token.role }} · {{ token.scopes }} · {{ token.issued }}
{% if token.revoked %} · Отозван{% else %}
· Действует · <a href="{{ settings_path }}/tokens/revoke?token={{ token.id }}">Отозвать токен {{ token.id }}</a>
{% endif %}</li>
{% endfor %}</ul>
{% endif %}
<form method="post" action="{{ settings_path }}/tokens/prepare">
<input type="hidden" name="csrf" value="{{ csrf }}">
<input type="hidden" name="generation" value="{{ generation }}">
<input type="hidden" name="revision" value="{{ revision }}">
<button type="submit">Новый токен</button>
</form>
</section>
<section class="owner-card" id="badges" aria-labelledby="badges-title">
<h2 id="badges-title">Бейджи</h2>
{% for badge in badges %}
<article id="{{ badge.anchor }}">
<h3>{{ badge.name }}</h3>
<p>{% if badge.enabled %}Опубликован{% else %}Публикация выключена{% endif %}</p>
<p><img src="{{ badge.preview }}" alt="{{ badge.alt }}"></p>
{% include "badge-markdown.html" %}
<p><a href="{{ badge.review }}">{% if badge.enabled %}Снять с публикации{% else %}Опубликовать бейдж{% endif %} · {{ badge.name }}</a></p>
</article>
{% endfor %}
<script src="/owner/badge-copy.js" defer></script>
<script src="/owner/progress.js" defer></script>
</section>
{% endif %}
</div>
{% endblock %}"#
)]
struct SettingsPage {
    layout: OwnerLayout,
    project: String,
    creating: bool,
    generation: String,
    observed: bool,
    observed_sha: Option<String>,
    revision: i64,
    git_url: String,
    git_ref: String,
    alias: String,
    aliases: Vec<String>,
    refs: Vec<(String, String)>,
    csrf: String,
    message: &'static str,
    invalid: bool,
    comparison_ref: String,
    action: String,
    settings_path: String,
    analysis: Option<AnalysisSettings>,
    tokens: Vec<TokenRow>,
    badges: Vec<badges::BadgeRow>,
    github_cards: String,
}

enum SettingsEdits {
    Source(SourceForm),
    Policy(PolicyFields),
    ComparisonRef(String),
    Delivery(DeliverySelection),
}

struct DeliverySelection {
    id: String,
    pin: Option<String>,
    message: &'static str,
}

async fn page(
    state: &HttpState,
    headers: &HeaderMap,
    session: OwnerSession,
    project: Option<&str>,
    status: StatusCode,
    message: &'static str,
    submitted: Option<SettingsEdits>,
) -> Response {
    let current = match project {
        Some(project) => match load_source(&state.store, project).await {
            Ok(current) => Some(current),
            Err(Error("project_not_found")) => {
                if matches!(&submitted, Some(SettingsEdits::Delivery(_))) {
                    let missing = if status == StatusCode::CONFLICT { status } else { StatusCode::NOT_FOUND };
                    return owner_notice(missing, github::UNAVAILABLE_TRANSITION);
                }
                return owner_notice(StatusCode::NOT_FOUND, "Проект недоступен.");
            }
            Err(_) => return owner_unavailable(),
        },
        None => None,
    };
    let target = project.map_or_else(|| CREATE.to_owned(), path);
    let (generation, revision, git_url, git_ref, default_alias) = current.as_ref().map_or_else(
        || {
            (
                String::new(),
                0,
                String::new(),
                "refs/heads/main".into(),
                String::new(),
            )
        },
        |src| {
            (
                src.generation.clone(),
                src.settings_revision,
                src.git_url.clone(),
                src.git_ref.clone(),
                if src.git_credential_file.is_some() || src.git_allowed_addresses != "[]" {
                    "current".into()
                } else {
                    String::new()
                },
            )
        },
    );
    let refs = if current.is_some() {
        let values = sqlx::query_scalar::<_, String>(
            "SELECT ref FROM comparison_refs WHERE project_generation = ? ORDER BY ref",
        )
        .bind(&generation)
        .fetch_all(&state.store.pool)
        .await;
        let Ok(values) = values else {
            return owner_unavailable();
        };
        values
            .into_iter()
            .map(|value| {
                let query = reqwest::Url::parse_with_params(
                    "https://localhost/",
                    [("reference", value.as_str())],
                )
                .expect("fixed URL");
                let href = format!(
                    "{target}/refs/remove?{}",
                    query.query().expect("one query parameter")
                );
                (value, href)
            })
            .collect()
    } else {
        Vec::new()
    };
    let mut aliases: Vec<_> = state.config.git_source_aliases.keys().cloned().collect();
    if !default_alias.is_empty() {
        aliases.insert(0, default_alias.clone());
    }
    let (source_edits, policy_edits, comparison_ref, delivery) = match submitted {
        Some(SettingsEdits::Source(form)) => (Some(form), None, String::new(), None),
        Some(SettingsEdits::Policy(fields)) => (None, Some(fields), String::new(), None),
        Some(SettingsEdits::ComparisonRef(value)) => (None, None, value, None),
        Some(SettingsEdits::Delivery(selected)) => (None, None, String::new(), Some(selected)),
        None => (None, None, String::new(), None),
    };
    let supplied_project = source_edits
        .as_ref()
        .map(|value| value.project.as_str())
        .filter(|value| owner_project_id(value));
    let project_id = project.or(supplied_project).unwrap_or_default().to_owned();
    let (git_url, git_ref, alias) = source_edits
        .map_or((git_url, git_ref, default_alias), |form| {
            (safe_git_url(&form.git_url), form.git_ref, form.alias)
        });
    let analysis = match (&current, project) {
        (Some(current), Some(project)) => {
            match analysis_settings(state, project, &target, current).await {
                Ok(mut value) => {
                    if let Some(fields) = policy_edits {
                        value.policy = fields;
                    }
                    Some(value)
                }
                Err(_) => return owner_unavailable(),
            }
        }
        _ => None,
    };
    let tokens = if current.is_some() {
        match token_rows(&state.store, &generation).await {
            Ok(rows) => rows,
            Err(_) => return owner_unavailable(),
        }
    } else {
        Vec::new()
    };
    let action = if current.is_none() {
        target.clone()
    } else {
        format!("{target}/source")
    };
    let badges = match (project, current.as_ref()) {
        (Some(project), Some(src)) => match badges::rows(state, project, &src.generation).await {
            Ok(rows) => rows,
            Err(_) => return owner_unavailable(),
        },
        _ => Vec::new(),
    };
    let github_cards = if let Some(project) = project {
        match github::cards(state, project, &session.csrf, delivery.as_ref(), status).await {
            Ok(html) => html,
            Err(Error("github_delivery_unavailable")) =>
                return owner_notice(StatusCode::NOT_FOUND, github::UNAVAILABLE_TRANSITION),
            Err(_) => return owner_unavailable(),
        }
    } else {
        String::new()
    };
    let csrf = session.csrf.clone();
    let layout = OwnerLayout::new("Настройки", owner_theme(headers)).owner_page(state, session, &target);
    let layout = match (project, current.as_ref()) {
        (Some(project), Some(src)) => layout.project_navigation(
            project, "settings", None, None, Some(&owner_history_path(project, &src.git_ref)),
        ),
        _ => layout,
    };
    owner_response(
        status,
        SettingsPage {
            layout,
            project: project_id,
            creating: current.is_none(),
            generation,
            revision,
            git_url,
            git_ref,
            alias,
            aliases,
            refs,
            csrf,
            message,
            action,
            settings_path: target,
            analysis,
            tokens,
            badges,
            github_cards,
            invalid: status.is_client_error(),
            comparison_ref,
            observed: current.as_ref().is_some_and(|source| source.observed),
            observed_sha: current.and_then(|source| source.observed_sha),
        },
    )
}

fn safe_git_url(raw: &str) -> String {
    reqwest::Url::parse(raw)
        .ok()
        .filter(|url| {
            raw.len() <= 2048
                && url.scheme() == "https"
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        })
        .map_or_else(String::new, |url| url.to_string())
}

async fn create_page(State(state): State<HttpState>, headers: HeaderMap) -> Response {
    let session = match session(&state, &headers, CREATE).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    page(&state, &headers, session, None, StatusCode::OK, "", None).await
}

#[derive(Default, Deserialize)]
struct Notice {
    saved: Option<String>,
    delivery: Option<String>,
    delivery_pin: Option<String>,
}

async fn settings_page(
    State(state): State<HttpState>,
    Path(project): Path<String>,
    headers: HeaderMap,
    Query(notice): Query<Notice>,
) -> Response {
    if !owner_project_id(&project) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let session = match session(&state, &headers, &path(&project)).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    if notice.delivery.as_deref().is_some_and(|id| !is_hex(id, 64))
        || notice.delivery_pin.as_deref().is_some_and(|pin| notice.delivery.is_none() || !is_hex(pin, 64))
    {
        return owner_notice(StatusCode::NOT_FOUND, github::UNAVAILABLE_TRANSITION);
    }
    let message = match notice.saved.as_deref() {
        Some("source") => "Источник сохранён.",
        Some("refs") => "Разрешённые ветки обновлены.",
        Some("baseline") => "Baseline сохранён.",
        Some("policy") => "Политика для будущих запусков сохранена.",
        Some("token-replay") => "Токен по этой отправке уже выдан. Просмотрите список токенов",
        Some("token-revoked") => "Токен отозван.",
        Some("badges") => "Публикация бейджа обновлена.",
        Some("github") => "Привязка GitHub сохранена.",
        Some("github-new") => "Репозиторий привязан. Автоматические проверки выключены.",
        Some("github-automation") => "Настройки GitHub сохранены.",
        _ => "",
    };
    page(
        &state,
        &headers,
        session,
        Some(&project),
        StatusCode::OK,
        message,
        notice.delivery.map(|id| SettingsEdits::Delivery(DeliverySelection {
            id,
            pin: notice.delivery_pin,
            message: if notice.saved.as_deref() == Some("github-delivery") {
                "Повтор публикации запрошен."
            } else { "" },
        })),
    )
    .await
}

async fn checked_source(
    state: &HttpState,
    project: &str,
    form: &SourceForm,
    current: Option<&Source>,
) -> Result<Registration> {
    let url = reqwest::Url::parse(&form.git_url).map_err(|_| INVALID_SOURCE)?;
    let origin = url.origin().ascii_serialization();
    let (credential_file, allowed_addresses) = match form.alias.as_str() {
        "" => (None, Vec::new()),
        "current" => {
            let current = current.ok_or(INVALID_SOURCE)?;
            let current_url = reqwest::Url::parse(&current.git_url).map_err(|_| INVALID_SOURCE)?;
            if current_url.origin() != url.origin() {
                return Err(INVALID_SOURCE);
            }
            (
                current.git_credential_file.as_ref().map(PathBuf::from),
                serde_json::from_str(&current.git_allowed_addresses).map_err(|_| INVALID_SOURCE)?,
            )
        }
        alias => {
            let grant = state
                .config
                .git_source_aliases
                .get(alias)
                .filter(|grant| grant.origin == origin)
                .ok_or(INVALID_SOURCE)?;
            (
                grant.credential_file.clone(),
                grant.allowed_addresses.clone(),
            )
        }
    };
    if !git_remote::valid_comparison_ref(&form.git_ref) {
        return Err(INVALID_SOURCE);
    }
    let registration = Registration::checked(
        project.to_owned(),
        &form.git_url,
        form.git_ref.clone(),
        credential_file,
        allowed_addresses,
    )?;
    git_remote::resolve(
        &git_remote::Target::registration(&registration),
        Instant::now() + Duration::from_secs(3),
    )
    .await
    .map_err(|_| INVALID_SOURCE)?;
    Ok(registration)
}

const CONFLICT_MESSAGE: &str =
    "Настройки изменились. Обновите страницу и проверьте значения перед сохранением";
const SOURCE_MESSAGE: &str = "Изменения не сохранены. Проверьте отмеченные поля. Укажите разрешённый Git HTTPS URL, точную ветку в формате refs/heads/main и доступ для этого адреса.";

async fn create_project(
    State(state): State<HttpState>,
    headers: HeaderMap,
    form: std::result::Result<Form<SourceForm>, FormRejection>,
) -> Response {
    change_source(&state, &headers, None, form, false).await
}

async fn review_source(
    State(state): State<HttpState>,
    Path(project): Path<String>,
    headers: HeaderMap,
    form: std::result::Result<Form<SourceForm>, FormRejection>,
) -> Response {
    change_source(&state, &headers, Some(&project), form, true).await
}

async fn replace_source(
    State(state): State<HttpState>,
    Path(project): Path<String>,
    headers: HeaderMap,
    form: std::result::Result<Form<SourceForm>, FormRejection>,
) -> Response {
    change_source(&state, &headers, Some(&project), form, false).await
}

async fn change_source(
    state: &HttpState,
    headers: &HeaderMap,
    project: Option<&str>,
    form: std::result::Result<Form<SourceForm>, FormRejection>,
    review: bool,
) -> Response {
    let target = project.map_or_else(|| CREATE.to_owned(), path);
    let session = match session(state, headers, &target).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Ok(Form(mut form)) = form else {
        return invalid_form();
    };
    if !csrf(&session, &form.csrf) {
        return invalid_form();
    }
    let current = if let Some(project) = project {
        match load_source(&state.store, project).await {
            Ok(value)
                if value.generation == form.generation
                    && value.settings_revision == form.revision =>
            {
                Some(value)
            }
            Ok(_) | Err(Error("project_not_found")) => {
                return page(
                    state,
                    headers,
                    session,
                    Some(project),
                    StatusCode::CONFLICT,
                    CONFLICT_MESSAGE,
                    Some(SettingsEdits::Source(form)),
                )
                .await;
            }
            Err(_) => return owner_unavailable(),
        }
    } else {
        form.generation.clear();
        form.revision = 0;
        None
    };
    let project_id = project.unwrap_or(&form.project).to_owned();
    let Ok(registration) = checked_source(state, &project_id, &form, current.as_ref()).await else {
        return page(
            state,
            headers,
            session,
            project,
            StatusCode::UNPROCESSABLE_ENTITY,
            SOURCE_MESSAGE,
            Some(SettingsEdits::Source(form)),
        )
        .await;
    };
    if review {
        return confirm(
            state,
            headers,
            session,
            Confirmation {
                title: format!("Сменить источник проекта {project_id}?"),
                details: format!(
                    "{} · {}. При смене регистрации прежние токены, baseline, разрешения веток и публикации больше не действуют для текущей регистрации.",
                    registration.git_url, registration.git_ref
                ),
                back: format!("{target}#source"),
                return_label: "Вернуться к настройкам источника",
                action: format!("{target}/source/confirm"),
                submit: "Сменить источник",
                fields: vec![
                    ("generation", form.generation),
                    ("revision", form.revision.to_string()),
                    ("git_url", registration.git_url),
                    ("git_ref", registration.git_ref),
                    ("alias", form.alias),
                ],
            },
        );
    }
    match state
        .store
        .register_checked(registration, Some(form.version(&session)))
        .await
    {
        Ok(_) => saved(&project_id, "source"),
        Err(Error("settings_conflict")) => {
            page(
                state,
                headers,
                session,
                project,
                StatusCode::CONFLICT,
                CONFLICT_MESSAGE,
                Some(SettingsEdits::Source(form)),
            )
            .await
        }
        Err(Error("owner_session_expired")) => owner_expired(Some(&target)),
        Err(_) => owner_unavailable(),
    }
}

#[derive(Template)]
#[template(
    ext = "html",
    source = r#"{% extends "base.html" %}
{% block main %}
<section class="owner-card">
<h1>{{ data.title }}</h1>
<p>{{ data.details }}</p>
<p><a href="{{ data.back }}">{{ data.return_label }}</a></p>
<form method="post" action="{{ data.action }}">
<input type="hidden" name="csrf" value="{{ csrf }}">
{% for field in data.fields %}<input type="hidden" name="{{ field.0 }}" value="{{ field.1 }}">{% endfor %}
<button type="submit">{{ data.submit }}</button>
</form>
</section>
{% endblock %}"#
)]
struct ConfirmPage {
    layout: OwnerLayout,
    csrf: String,
    data: Confirmation,
}

struct Confirmation {
    title: String,
    details: String,
    back: String,
    return_label: &'static str,
    action: String,
    submit: &'static str,
    fields: Vec<(&'static str, String)>,
}

fn confirm(
    state: &HttpState,
    headers: &HeaderMap,
    session: OwnerSession,
    data: Confirmation,
) -> Response {
    let target = data.back.split('#').next().unwrap_or(&data.back);
    let csrf = session.csrf.clone();
    let layout =
        OwnerLayout::new("Подтверждение", owner_theme(headers)).owner_page(state, session, target);
    owner_response(StatusCode::OK, ConfirmPage { layout, csrf, data })
}

#[derive(Deserialize)]
struct RefQuery {
    reference: String,
}

async fn review_ref(
    State(state): State<HttpState>,
    Path(project): Path<String>,
    headers: HeaderMap,
    Query(input): Query<RefQuery>,
) -> Response {
    let target = path(&project);
    let session = match session(&state, &headers, &target).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let current = match load_source(&state.store, &project).await {
        Ok(value) => value,
        Err(Error("project_not_found")) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return owner_unavailable(),
    };
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM comparison_refs WHERE project_generation = ? AND ref = ?)",
    )
    .bind(&current.generation)
    .bind(&input.reference)
    .fetch_one(&state.store.pool)
    .await;
    match exists {
        Ok(true) => confirm(
            &state,
            &headers,
            session,
            Confirmation {
                title: format!(
                    "Удалить {} из разрешённых веток сравнения?",
                    input.reference
                ),
                details: "Новые проверки по этой ветке не смогут использовать это разрешение."
                    .into(),
                back: format!("{target}#refs"),
                return_label: "Вернуться к разрешённым веткам",
                action: format!("{target}/refs/remove"),
                submit: "Удалить ветку",
                fields: vec![
                    ("generation", current.generation),
                    ("revision", current.settings_revision.to_string()),
                    ("reference", input.reference),
                ],
            },
        ),
        Ok(false) => owner_notice(StatusCode::NOT_FOUND, "Разрешение ветки недоступно."),
        Err(_) => owner_unavailable(),
    }
}

#[derive(Deserialize)]
struct RefForm {
    csrf: String,
    generation: String,
    revision: i64,
    reference: String,
}

async fn add_ref(
    State(state): State<HttpState>,
    Path(project): Path<String>,
    headers: HeaderMap,
    form: std::result::Result<Form<RefForm>, FormRejection>,
) -> Response {
    change_ref(&state, &headers, &project, form, true).await
}

async fn remove_ref(
    State(state): State<HttpState>,
    Path(project): Path<String>,
    headers: HeaderMap,
    form: std::result::Result<Form<RefForm>, FormRejection>,
) -> Response {
    change_ref(&state, &headers, &project, form, false).await
}

async fn change_ref(
    state: &HttpState,
    headers: &HeaderMap,
    project: &str,
    form: std::result::Result<Form<RefForm>, FormRejection>,
    add: bool,
) -> Response {
    let target = path(project);
    let session = match session(state, headers, &target).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Ok(Form(form)) = form else {
        return invalid_form();
    };
    if !csrf(&session, &form.csrf) || !is_hex(&form.generation, 32) {
        return invalid_form();
    }
    let version = SettingsVersion {
        session: &session.id,
        generation: &form.generation,
        revision: form.revision,
    };
    match state
        .store
        .comparison_refs_checked(project, Some((&form.reference, add)), Some(version))
        .await
    {
        Ok(_) => saved(project, "refs"),
        Err(Error("settings_conflict")) => {
            page(
                state,
                headers,
                session,
                Some(project),
                StatusCode::CONFLICT,
                CONFLICT_MESSAGE,
                None,
            )
            .await
        }
        Err(Error("owner_session_expired")) => owner_expired(Some(&target)),
        Err(Error("storage_unavailable")) => owner_unavailable(),
        Err(_) => {
            page(
                state,
                headers,
                session,
                Some(project),
                StatusCode::UNPROCESSABLE_ENTITY,
                "Изменения не сохранены. Введите разрешённую ветку в формате refs/heads/feature.",
                Some(SettingsEdits::ComparisonRef(form.reference)),
            )
            .await
        }
    }
}

struct AnalysisSettings {
    current: Option<BaselineSummary>,
    baseline_revision: i64,
    candidates: Vec<BaselineCandidate>,
    effective: Vec<(String, String, &'static str)>,
    policy: PolicyFields,
}

struct BaselineSummary {
    url: String,
    reference: String,
    sha: String,
}

struct BaselineCandidate {
    id: String,
    reference: String,
    href: String,
}

async fn analysis_settings(
    state: &HttpState,
    project: &str,
    target: &str,
    source: &Source,
) -> Result<AnalysisSettings> {
    let selection: Option<(i64, String, String)> = sqlx::query_as(
        "SELECT p.revision, h.run_id, a.assessment_id
           FROM project_baselines p JOIN project_baseline_history h USING (project_generation, revision)
           JOIN run_assessments a ON (a.project_generation, a.run_id) = (h.project_generation, h.run_id)
          WHERE p.project_generation = ?",
    ).bind(&source.generation).fetch_optional(&state.store.pool).await.map_err(|_| OWNER_STORAGE)?;
    let revision = selection.as_ref().map_or(0, |(revision, _, _)| *revision);
    let current = if let Some((_, run, assessment)) = selection {
        let exact = state
            .snapshots
            .owner_assessment(project, &source.generation, &run, &assessment)
            .await;
        let (reference, sha) = exact.map_or_else(
            |_| {
                (
                    "Недоступен сохранённый источник".into(),
                    "SHA недоступен".into(),
                )
            },
            |value| {
                (
                    value.run.git_ref.unwrap_or_else(|| "Рабочий снимок".into()),
                    value.report.report.base,
                )
            },
        );
        Some(BaselineSummary {
            url: owner_analysis_path(project, &source.generation, &run, &assessment),
            reference,
            sha,
        })
    } else {
        None
    };
    let candidates: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT r.id, r.git_ref FROM runs r
           JOIN run_assessments a ON (a.run_id, a.project_generation) = (r.id, r.project_generation)
          WHERE r.project_generation = ?1 AND r.state = 'completed'
            AND r.completeness = 'complete' AND r.report_path IS NOT NULL
            AND NOT EXISTS(SELECT 1 FROM baseline_rechecks b WHERE b.job_run = r.id)
            AND (?2 = 0 OR (r.gate = 'pass' AND r.git_ref = ?3 AND EXISTS(
                SELECT 1 FROM git_current c JOIN git_refs g USING (project_generation, ref, generation, sha)
                 WHERE c.project_generation = r.project_generation AND c.run_id = r.id AND c.ref = r.git_ref
                   AND c.sha = r.git_sha AND c.generation = r.git_generation
            ) AND NOT EXISTS(SELECT 1 FROM project_baseline_history h
                WHERE h.project_generation = r.project_generation AND h.revision = ?2 AND h.run_id = r.id)))
          ORDER BY r.admission_sequence DESC LIMIT 32",
    ).bind(&source.generation).bind(revision).bind(&source.git_ref)
        .fetch_all(&state.store.pool).await.map_err(|_| OWNER_STORAGE)?;
    let policy = state.store.owner_policy(&source.generation).await?;
    let effective = policy::trusted(state.config.policy_layers(project, &policy), 0);
    Ok(AnalysisSettings {
        current,
        baseline_revision: revision,
        candidates: candidates
            .into_iter()
            .map(|(id, reference)| BaselineCandidate {
                href: format!("{target}/baseline?run={id}"),
                reference: reference.unwrap_or_else(|| "Рабочий снимок".into()),
                id,
            })
            .collect(),
        effective: policy_rows(effective),
        policy: PolicyFields::from_settings(policy),
    })
}

#[derive(Deserialize)]
struct BaselineQuery {
    run: String,
}

#[derive(Deserialize)]
struct BaselineForm {
    csrf: String,
    generation: String,
    revision: i64,
    baseline_revision: u64,
    run: String,
    sha: String,
    assessment: String,
    #[serde(default)]
    git_ref: String,
}

async fn review_baseline(
    State(state): State<HttpState>,
    Path(project): Path<String>,
    headers: HeaderMap,
    Query(query): Query<BaselineQuery>,
) -> Response {
    let target = path(&project);
    let session = match session(&state, &headers, &target).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let source = match load_source(&state.store, &project).await {
        Ok(source) => source,
        Err(Error("project_not_found")) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return owner_unavailable(),
    };
    let Ok(settings) = analysis_settings(&state, &project, &target, &source).await else {
        return owner_unavailable();
    };
    if !settings
        .candidates
        .iter()
        .any(|candidate| candidate.id == query.run)
    {
        return page(
            &state,
            &headers,
            session,
            Some(&project),
            StatusCode::UNPROCESSABLE_ENTITY,
            BASELINE_ERROR,
            None,
        )
        .await;
    }
    let run = match state
        .snapshots
        .owner_run(&project, &source.generation, &query.run)
        .await
    {
        Ok(value) => value,
        Err(_) => return owner_unavailable(),
    };
    let Some(assessment) = run.original else {
        return owner_unavailable();
    };
    let Ok(exact) = state
        .snapshots
        .owner_assessment(&project, &source.generation, &query.run, &assessment)
        .await
    else {
        return owner_unavailable();
    };
    let git_ref = run.git_ref.unwrap_or_default();
    let sha = exact.report.report.base;
    let reference = if git_ref.is_empty() {
        "Рабочий снимок"
    } else {
        &git_ref
    };
    confirm(
        &state,
        &headers,
        session,
        Confirmation {
            title: "Подтвердить baseline".into(),
            details: format!("Ветка или источник: {reference}. SHA: {sha}. Оценка: {assessment}."),
            back: format!("{target}#baseline"),
            return_label: "Вернуться к настройкам baseline",
            action: format!("{target}/baseline/confirm"),
            submit: "Назначить baseline",
            fields: vec![
                ("generation", source.generation),
                ("revision", source.settings_revision.to_string()),
                ("baseline_revision", settings.baseline_revision.to_string()),
                ("run", query.run),
                ("sha", sha),
                ("git_ref", git_ref),
                ("assessment", assessment),
            ],
        },
    )
}

const BASELINE_ERROR: &str =
    "Baseline не изменён. Выберите подтверждённый полный результат в списке пригодных запусков.";

async fn set_baseline(
    State(state): State<HttpState>,
    Path(project): Path<String>,
    headers: HeaderMap,
    form: std::result::Result<Form<BaselineForm>, FormRejection>,
) -> Response {
    let target = path(&project);
    let session = match session(&state, &headers, &target).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Ok(Form(form)) = form else {
        return invalid_form();
    };
    if !csrf(&session, &form.csrf) || !is_hex(&form.generation, 32) {
        return invalid_form();
    }
    let confirmed = ConfirmedBaseline {
        settings: SettingsVersion {
            session: &session.id,
            generation: &form.generation,
            revision: form.revision,
        },
        sha: &form.sha,
        git_ref: (!form.git_ref.is_empty()).then_some(form.git_ref.as_str()),
        assessment: &form.assessment,
    };
    let result = state
        .store
        .owner_baseline_checked(
            &state.config,
            &project,
            Some((&form.run, Some(form.baseline_revision))),
            Some(confirmed),
        )
        .await;
    let (status, message) = match result {
        Ok(_) => return saved(&project, "baseline"),
        Err(Error("owner_session_expired")) => return owner_expired(Some(&target)),
        Err(Error("storage_unavailable")) => return owner_unavailable(),
        Err(Error("settings_conflict" | "baseline_revision_conflict")) => {
            (StatusCode::CONFLICT, CONFLICT_MESSAGE)
        }
        Err(_) => (StatusCode::UNPROCESSABLE_ENTITY, BASELINE_ERROR),
    };
    page(
        &state,
        &headers,
        session,
        Some(&project),
        status,
        message,
        None,
    )
    .await
}

#[derive(Deserialize)]
struct PolicyForm {
    csrf: String,
    generation: String,
    revision: i64,
    #[serde(flatten)]
    fields: PolicyFields,
}

#[derive(Deserialize)]
struct PolicyFields {
    required_checks: String,
    extended_tests: String,
    vulnerability_iac: String,
    component_roots: String,
    assessment_exclusions: String,
    advisory_suppressions: String,
}

fn switch_name(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "on",
        Some(false) => "off",
        None => "inherit",
    }
}

fn policy_switch(value: &str) -> Option<Option<bool>> {
    match value {
        "on" => Some(Some(true)),
        "off" => Some(Some(false)),
        "inherit" => Some(None),
        _ => None,
    }
}

fn lines<T>(
    value: &str,
    convert: impl Fn(&str) -> Option<T>,
) -> Option<std::collections::BTreeMap<String, T>> {
    let mut rows = std::collections::BTreeMap::new();
    for row in value.lines().filter(|line| !line.trim().is_empty()) {
        let (key, raw) = row.split_once('=')?;
        if rows
            .insert(key.trim().to_owned(), convert(raw.trim())?)
            .is_some()
        {
            return None;
        }
    }
    Some(rows)
}

fn field_lines<T: std::fmt::Display>(rows: std::collections::BTreeMap<String, T>) -> String {
    rows.into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("\n")
}

impl PolicyFields {
    fn from_settings(settings: OwnerSettings) -> Self {
        Self {
            required_checks: settings
                .required_checks
                .into_iter()
                .collect::<Vec<_>>()
                .join(","),
            extended_tests: switch_name(settings.extended_tests).into(),
            vulnerability_iac: switch_name(settings.vulnerability_iac).into(),
            component_roots: field_lines(
                settings
                    .component_roots
                    .into_iter()
                    .map(|(key, value)| (key, if value { "required" } else { "optional" }))
                    .collect(),
            ),
            assessment_exclusions: field_lines(settings.assessment_exclusions),
            advisory_suppressions: field_lines(settings.advisory_suppressions),
        }
    }

    fn parse(&self) -> std::result::Result<OwnerSettings, &'static str> {
        let reason = |value: &str| (!value.is_empty()).then(|| value.to_owned());
        let settings = OwnerSettings {
            required_checks: self
                .required_checks
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect(),
            extended_tests: policy_switch(&self.extended_tests)
                .ok_or("Проверьте значение расширенных проверок тестов.")?,
            vulnerability_iac: policy_switch(&self.vulnerability_iac)
                .ok_or("Проверьте значение профиля уязвимостей и IaC.")?,
            component_roots: lines(&self.component_roots, |v| match v {
                "required" => Some(true),
                "optional" => Some(false),
                _ => None,
            })
            .ok_or("Укажите корни компонентов в формате путь=required или путь=optional.")?,
            assessment_exclusions: lines(&self.assessment_exclusions, reason)
                .ok_or("Укажите путь и непустую причину каждого исключения из оценки.")?,
            advisory_suppressions: lines(&self.advisory_suppressions, reason)
                .ok_or("Укажите правило и непустую причину каждого подавления advisory.")?,
        };
        settings.validate().map_err(|_| "Изменения не сохранены. Проверьте названия анализаторов, относительные пути и причины.")?;
        Ok(settings)
    }
}

fn policy_rows(effective: FrozenPolicy) -> Vec<(String, String, &'static str)> {
    fn source(source: PolicySource) -> &'static str {
        match source {
            PolicySource::Default => "Обязательный минимум KnotFox",
            PolicySource::Server => "Политика установки",
            PolicySource::Project => "Конфигурация проекта на сервере",
            PolicySource::Owner => "Настройки владельца",
            PolicySource::Repository => "Снимок репозитория",
            PolicySource::Request => "Параметры запроса",
        }
    }
    let enabled = |value| {
        if value {
            "Включено".to_owned()
        } else {
            "Выключено".to_owned()
        }
    };
    let mut rows = vec![
        (
            "Расширенные проверки тестов".into(),
            enabled(effective.extended_tests.value),
            source(effective.extended_tests.source),
        ),
        (
            "Уязвимости и IaC".into(),
            enabled(effective.vulnerability_iac.value),
            source(effective.vulnerability_iac.source),
        ),
    ];
    rows.extend(
        effective
            .required_checks
            .into_iter()
            .map(|(key, origin)| (key, "Обязательный анализатор".into(), source(origin))),
    );
    rows.extend(effective.component_roots.into_iter().map(|(key, value)| {
        (
            key,
            if value.value {
                "Обязательный компонент".into()
            } else {
                "Дополнительный компонент".into()
            },
            source(value.source),
        )
    }));
    rows.extend(
        effective
            .assessment_exclusions
            .into_iter()
            .map(|(key, value)| {
                (
                    format!("Исключение: {key}"),
                    value.value,
                    source(value.source),
                )
            }),
    );
    rows.extend(
        effective
            .advisory_suppressions
            .into_iter()
            .map(|(key, value)| {
                (
                    format!("Подавление: {key}"),
                    value.value,
                    source(value.source),
                )
            }),
    );
    rows
}

async fn set_policy(
    State(state): State<HttpState>,
    Path(project): Path<String>,
    headers: HeaderMap,
    form: std::result::Result<Form<PolicyForm>, FormRejection>,
) -> Response {
    let target = path(&project);
    let session = match session(&state, &headers, &target).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Ok(Form(form)) = form else {
        return invalid_form();
    };
    if !csrf(&session, &form.csrf) || !is_hex(&form.generation, 32) {
        return invalid_form();
    }
    let version = SettingsVersion {
        session: &session.id,
        generation: &form.generation,
        revision: form.revision,
    };
    let (status, message) = match form.fields.parse() {
        Err(message) => (StatusCode::UNPROCESSABLE_ENTITY, message),
        Ok(policy) => match state
            .store
            .save_owner_policy(&project, version, policy)
            .await
        {
            Ok(_) => return saved(&project, "policy"),
            Err(Error("owner_session_expired")) => return owner_expired(Some(&target)),
            Err(Error("settings_conflict")) => (StatusCode::CONFLICT, CONFLICT_MESSAGE),
            Err(Error("invalid_policy_settings")) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Сократите список настроек политики.",
            ),
            Err(_) => return owner_unavailable(),
        },
    };
    page(
        &state,
        &headers,
        session,
        Some(&project),
        status,
        message,
        Some(SettingsEdits::Policy(form.fields)),
    )
    .await
}

struct TokenRow {
    id: String,
    role: String,
    scopes: String,
    issued: String,
    revoked: bool,
}

async fn token_rows(store: &ServerStore, generation: &str) -> Result<Vec<TokenRow>> {
    let rows: Vec<(String, String, i64, Option<String>, bool)> = sqlx::query_as(
        "SELECT id, role, scopes, strftime('%Y-%m-%d %H:%M:%S UTC', issued_at, 'unixepoch'), revoked
           FROM tokens WHERE project_generation = ? ORDER BY issued_at DESC, id",
    ).bind(generation).fetch_all(&store.pool).await.map_err(|_| OWNER_STORAGE)?;
    Ok(rows
        .into_iter()
        .map(|(id, role, scopes, issued, revoked)| TokenRow {
            id,
            role,
            scopes: Scope::names(scopes).join(", "),
            issued: issued.unwrap_or_else(|| "Время выдачи не записано".into()),
            revoked,
        })
        .collect())
}

#[derive(Deserialize)]
struct TokenPrepareForm {
    csrf: String,
    generation: String,
    revision: String,
    purpose: Option<TokenPurpose>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum TokenPurpose {
    Coverage,
}

impl TokenPrepareForm {
    fn version<'a>(&'a self, session: &'a OwnerSession) -> Option<SettingsVersion<'a>> {
        if !csrf(session, &self.csrf) || !is_hex(&self.generation, 32) {
            return None;
        }
        Some(SettingsVersion {
            session: &session.id,
            generation: &self.generation,
            revision: self.revision.parse().ok()?,
        })
    }
}

fn checkbox<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<bool, D::Error> {
    let value = String::deserialize(deserializer)?;
    match value.as_str() {
        "true" => Ok(true),
        _ => Err(serde::de::Error::custom("invalid checkbox value")),
    }
}

#[derive(Default, Deserialize)]
struct TokenChoices {
    role: String,
    #[serde(default, deserialize_with = "checkbox")]
    limited: bool,
    #[serde(default, deserialize_with = "checkbox")]
    project_read: bool,
    #[serde(default, deserialize_with = "checkbox")]
    snapshot_write: bool,
    #[serde(default, deserialize_with = "checkbox")]
    run_start: bool,
    #[serde(default, deserialize_with = "checkbox")]
    run_read: bool,
    #[serde(default, deserialize_with = "checkbox")]
    run_cancel: bool,
    #[serde(default, deserialize_with = "checkbox")]
    coverage_write: bool,
}

impl TokenChoices {
    fn requested(&self) -> Result<Option<String>> {
        if self.coverage_write && !self.limited {
            return Err(Error("invalid_token_scope"));
        }
        let values = [
            (self.project_read, "project:read"),
            (self.snapshot_write, "snapshot:write"),
            (self.run_start, "run:start"),
            (self.run_read, "run:read"),
            (self.run_cancel, "run:cancel"),
            (self.coverage_write, "coverage:write"),
        ];
        Ok(self.limited.then(|| {
            values
                .iter()
                .filter_map(|(selected, value)| selected.then_some(*value))
                .collect::<Vec<_>>()
                .join(",")
        }))
    }
}

#[derive(Deserialize)]
struct TokenIssueForm {
    #[serde(flatten)]
    expected: TokenPrepareForm,
    operation: String,
    #[serde(flatten)]
    choices: TokenChoices,
}

#[derive(Template)]
#[template(
    ext = "html",
    source = r#"{% extends "base.html" %}
{% block main %}
<section class="owner-card token-choices">
<h1>Выдать токен для <bdi>{{ project }}</bdi></h1>
{% if invalid %}<p id="token-choice-error" role="alert" tabindex="-1" autofocus data-settings-error>Проверьте роль и разрешения. Импорт покрытия доступен роли ci при явном выборе ограниченных прав. Для CI недоступен run:cancel. При ограничении выберите хотя бы одно разрешение.</p>{% endif %}
<form method="post" action="{{ target }}/tokens/issue">
<input type="hidden" name="csrf" value="{{ csrf }}">
<input type="hidden" name="generation" value="{{ expected.generation }}">
<input type="hidden" name="revision" value="{{ expected.revision }}">
<input type="hidden" name="operation" value="{{ operation }}">
<p><label for="token-role">Роль</label>
<select id="token-role" name="role">
<option value="agent"{% if choices.role != "ci" %} selected{% endif %}>agent</option>
<option value="ci"{% if choices.role == "ci" %} selected{% endif %}>ci</option>
</select></p>
<fieldset{% if invalid %} aria-describedby="token-choice-error"{% endif %}>
<legend>Разрешения</legend>
<p><label><input type="checkbox" name="limited" value="true"{% if choices.limited %} checked{% endif %}> Ограничить разрешения выбранными ниже</label></p>
<ul>
<li><label><input type="checkbox" name="project_read" value="true"{% if choices.project_read %} checked{% endif %}> Читать проект (project:read)</label></li>
<li><label><input type="checkbox" name="snapshot_write" value="true"{% if choices.snapshot_write %} checked{% endif %}> Загружать снимки (snapshot:write)</label></li>
<li><label><input type="checkbox" name="run_start" value="true"{% if choices.run_start %} checked{% endif %}> Запускать анализ (run:start)</label></li>
<li><label><input type="checkbox" name="run_read" value="true"{% if choices.run_read %} checked{% endif %}> Читать анализ (run:read)</label></li>
<li><label><input type="checkbox" name="run_cancel" value="true"{% if choices.run_cancel %} checked{% endif %}> Отменять запуск (run:cancel, только agent)</label></li>
<li><label><input type="checkbox" name="coverage_write" value="true" aria-describedby="coverage-token-help"{% if choices.coverage_write %} checked{% endif %}> Импорт покрытия из CI (coverage:write, только ci)</label>
<small id="coverage-token-help">Токен даёт доступ к загрузке отчётов для этого проекта.</small></li>
</ul>
</fieldset>
<button type="submit">Выдать токен</button>
</form>
<p><a href="{{ target }}#tokens">Вернуться к списку токенов</a></p>
</section>
<script src="/owner/progress.js" defer></script>
{% endblock %}"#
)]
struct TokenIssuePage {
    layout: OwnerLayout,
    project: String,
    target: String,
    csrf: String,
    expected: TokenPrepareForm,
    operation: String,
    choices: TokenChoices,
    invalid: bool,
}

fn token_issue_page(
    state: &HttpState,
    headers: &HeaderMap,
    session: OwnerSession,
    project: &str,
    submission: TokenIssueForm,
    invalid: bool,
) -> Response {
    let target = path(project);
    let csrf = session.csrf.clone();
    let layout =
        OwnerLayout::new("Выдать токен", owner_theme(headers)).owner_page(state, session, &target);
    owner_response(
        if invalid {
            StatusCode::UNPROCESSABLE_ENTITY
        } else {
            StatusCode::OK
        },
        TokenIssuePage {
            layout,
            project: project.into(),
            target,
            csrf,
            expected: submission.expected,
            operation: submission.operation,
            choices: submission.choices,
            invalid,
        },
    )
}

async fn prepare_token(
    State(state): State<HttpState>,
    Path(project): Path<String>,
    headers: HeaderMap,
    form: std::result::Result<Form<TokenPrepareForm>, FormRejection>,
) -> Response {
    let target = path(&project);
    let session = match session(&state, &headers, &target).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Ok(Form(expected)) = form else {
        return invalid_form();
    };
    let Some(version) = expected.version(&session) else {
        return invalid_form();
    };
    let operation = match state.store.prepare_owner_issue(&project, version).await {
        Ok(value) => value,
        Err(error) => return token_error(&state, &headers, session, &project, error).await,
    };
    let choices = if matches!(expected.purpose, Some(TokenPurpose::Coverage)) {
        TokenChoices { role: "ci".into(), limited: true, ..TokenChoices::default() }
    } else {
        TokenChoices::default()
    };
    token_issue_page(
        &state,
        &headers,
        session,
        &project,
        TokenIssueForm {
            expected,
            operation,
            choices,
        },
        false,
    )
}

#[derive(Template)]
#[template(
    ext = "html",
    source = r#"{% extends "base.html" %}
{% block main %}
<section class="owner-card">
<h1>Токен выдан</h1>
<p id="one-time">Сохраните его сейчас. После закрытия страницы значение будет недоступно.</p>
<p><label for="disclosed-token">Значение токена</label>
<textarea id="disclosed-token" rows="3" readonly aria-describedby="one-time" autocomplete="off" spellcheck="false">{{ token }}</textarea></p>
<p><a href="{{ target }}#tokens">Вернуться к списку токенов</a></p>
</section>
{% endblock %}"#
)]
struct TokenDisclosed {
    layout: OwnerLayout,
    token: String,
    target: String,
}

async fn issue_token(
    State(state): State<HttpState>,
    Path(project): Path<String>,
    headers: HeaderMap,
    form: std::result::Result<Form<TokenIssueForm>, FormRejection>,
) -> Response {
    let target = path(&project);
    let session = match session(&state, &headers, &target).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Ok(Form(submission)) = form else {
        return invalid_form();
    };
    let expected = &submission.expected;
    if !is_hex(&submission.operation, 32) {
        return invalid_form();
    }
    let Some(version) = expected.version(&session) else {
        return invalid_form();
    };
    let Ok(scopes) = submission.choices.requested() else {
        return token_issue_page(&state, &headers, session, &project, submission, true);
    };
    match state
        .store
        .issue_once(
            &project,
            version,
            &submission.operation,
            &submission.choices.role,
            scopes.as_deref(),
        )
        .await
    {
        Ok(Some(value)) => {
            let layout = OwnerLayout::new("Токен выдан", owner_theme(&headers))
                .owner_page(&state, session, &target);
            owner_response(
                StatusCode::OK,
                TokenDisclosed {
                    layout,
                    token: value.token,
                    target,
                },
            )
        }
        Ok(None) => Redirect::to(&format!("{target}?saved=token-replay#tokens")).into_response(),
        Err(Error("invalid_token_scope" | "invalid_token_role")) => {
            token_issue_page(&state, &headers, session, &project, submission, true)
        }
        Err(error) => token_error(&state, &headers, session, &project, error).await,
    }
}

async fn token_error(
    state: &HttpState,
    headers: &HeaderMap,
    session: OwnerSession,
    project: &str,
    error: Error,
) -> Response {
    let (status, message) = match error.0 {
        "owner_session_expired" => return owner_expired(Some(&path(project))),
        "settings_conflict" => (StatusCode::CONFLICT, CONFLICT_MESSAGE),
        "invalid_token_operation" => (
            StatusCode::CONFLICT,
            "Форма выдачи больше недоступна. Откройте новую из списка токенов.",
        ),
        "token_operation_limit" => (
            StatusCode::TOO_MANY_REQUESTS,
            "Открыто слишком много форм выдачи. Повторите позже.",
        ),
        "token_not_found" => (
            StatusCode::NOT_FOUND,
            "Токен недоступен в этой регистрации.",
        ),
        _ => return owner_unavailable(),
    };
    page(
        state,
        headers,
        session,
        Some(project),
        status,
        message,
        None,
    )
    .await
}

#[derive(Deserialize)]
struct TokenQuery {
    token: String,
}

async fn review_revoke(
    State(state): State<HttpState>,
    Path(project): Path<String>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Response {
    let target = path(&project);
    let session = match session(&state, &headers, &target).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let source = match load_source(&state.store, &project).await {
        Ok(value) => value,
        Err(Error("project_not_found")) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return owner_unavailable(),
    };
    let exists: std::result::Result<bool, sqlx::Error> = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tokens WHERE id = ? AND project_generation = ? AND revoked = 0)",
    ).bind(&query.token).bind(&source.generation).fetch_one(&state.store.pool).await;
    match exists {
        Ok(true) => confirm(
            &state,
            &headers,
            session,
            Confirmation {
                title: format!("Отозвать токен {}?", query.token),
                details: "Он перестанет действовать со следующего запроса.".into(),
                back: format!("{target}#tokens"),
                return_label: "Вернуться к списку токенов",
                action: format!("{target}/tokens/revoke"),
                submit: "Отозвать токен",
                fields: vec![
                    ("generation", source.generation),
                    ("revision", source.settings_revision.to_string()),
                    ("token", query.token),
                ],
            },
        ),
        Ok(false) => owner_notice(StatusCode::NOT_FOUND, "Токен недоступен."),
        Err(_) => owner_unavailable(),
    }
}

#[derive(Deserialize)]
struct TokenRevokeForm {
    #[serde(flatten)]
    expected: TokenPrepareForm,
    token: String,
}

async fn revoke_token(
    State(state): State<HttpState>,
    Path(project): Path<String>,
    headers: HeaderMap,
    form: std::result::Result<Form<TokenRevokeForm>, FormRejection>,
) -> Response {
    let target = path(&project);
    let session = match session(&state, &headers, &target).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Ok(Form(form)) = form else {
        return invalid_form();
    };
    let expected = &form.expected;
    if !is_hex(&form.token, 32) {
        return invalid_form();
    }
    let Some(version) = expected.version(&session) else {
        return invalid_form();
    };
    match state
        .store
        .revoke_checked(&project, &form.token, Some(version))
        .await
    {
        Ok(_) => Redirect::to(&format!("{target}?saved=token-revoked#tokens")).into_response(),
        Err(error) => token_error(&state, &headers, session, &project, error).await,
    }
}
