//! Server-rendered owner routes. The HTTP ingress boundary remains in http.rs.

#[path = "web/settings.rs"]
mod settings;
#[path = "web/result.rs"]
mod result;
#[path = "web/history.rs"]
mod history;
#[path = "web/findings.rs"]
mod findings;

use result::owner_run_status;

use super::HttpState;
use crate::{
    Error, Result, RunReport, digest_parts, random_id,
    application::auth::is_hex,
    assessment::{BaselineEvidence, BaselineEvidenceStatus},
    storage::server::{ServerStore, projection::{OwnerRun, owner_analysis_path}},
};
use askama::Template;
use hmac::{Hmac, KeyInit, Mac};
use axum::{
    Form, Router,
    extract::{DefaultBodyLimit, Path, Query, State, rejection::FormRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

pub(super) fn routes() -> Router<HttpState> {
    Router::new()
        .merge(settings::routes())
        .merge(result::routes())
        .merge(history::routes())
        .merge(findings::routes())
        .route("/owner/login", get(owner_login).post(owner_login_post)
            // A return URL of up to 4096 bytes can triple in form encoding.
            .layer(DefaultBodyLimit::max(16 * 1024)))
        .route("/owner/projects", get(owner_projects))
        .route("/owner/logout", post(owner_logout).layer(DefaultBodyLimit::max(2048)))
        .route("/owner/theme", post(owner_set_theme).layer(DefaultBodyLimit::max(2048)))
        .route("/owner/style.css", get(owner_style))
        .route("/owner/projects/{project}/generations/{generation}/runs/{run}/assessments/{assessment}",
            get(owner_analysis))
        .route("/owner/projects/{project}/generations/{generation}/runs/{run}/attempts/{attempt}",
            get(owner_attempt))
}

const OWNER_PRE_COOKIE: &str = "__Host-knotfox-pre";
const OWNER_COOKIE: &str = "__Host-knotfox-owner";
const OWNER_THEME_COOKIE: &str = "__Host-knotfox-theme";
const OWNER_SHORT_TTL: i64 = 5 * 60;
const OWNER_SESSION_TTL: i64 = 8 * 60 * 60;
const OWNER_STORAGE: Error = Error("storage_unavailable");
const OWNER_CODE_DOMAIN: &[u8] = b"owner-code:v2";
const OWNER_CODE_ATTEMPTS_DOMAIN: &[u8] = b"owner-code-attempts:v2";

fn owner_verifier(domain: &[u8], secret: &str) -> String {
    digest_parts(&[domain, secret.as_bytes()])
}

fn owner_csrf(secret: &str) -> String {
    owner_verifier(b"owner-csrf:v1", secret)
}

fn owner_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    cookie_value(headers, name)
        .filter(|value| is_hex(value, 32))
        .map(str::to_owned)
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = None;
    for header in headers.get_all(header::COOKIE) {
        for pair in header.to_str().ok()?.split(';') {
            let Some((key, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if key == name {
                if found.is_some() {
                    return None;
                }
                found = Some(value);
            }
        }
    }
    found
}

fn set_owner_cookie(response: &mut Response, name: &str, value: &str, ttl: i64) {
    let cookie = format!("{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={ttl}");
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("fixed cookie attributes and generated secret"),
    );
}

fn owner_response(status: StatusCode, page: impl Template) -> Response {
    let mut response = match page.render() {
        Ok(body) => (status, Html(body)).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    response.headers_mut().insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(
        "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    ));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

struct OwnerLayout {
    title: &'static str,
    theme: &'static str,
    projects: bool,
    return_to: String,
    health: &'static str,
    health_label: &'static str,
    session: Option<OwnerSession>,
    navigation: Option<OwnerNavigation>,
}

struct OwnerNavigation {
    project: String,
    current: &'static str,
    overview: String,
    analysis: Option<String>,
    findings: Option<String>,
    history: String,
    settings: String,
}

impl OwnerLayout {
    fn new(title: &'static str, theme: &'static str) -> Self {
        Self {
            title,
            theme,
            projects: false,
            return_to: "/owner/projects".into(),
            health: "waiting",
            health_label: "Ожидание",
            session: None,
            navigation: None,
        }
    }

    fn owner_page(mut self, state: &HttpState, session: OwnerSession, target: &str) -> Self {
        self.projects = target == "/owner/projects";
        self.return_to = target.to_owned();
        let runtime = super::owner_runtime_status(state);
        (self.health, self.health_label) = if state.snapshots.faulted() {
            ("unavailable", "Недоступен")
        } else {
            match runtime {
                Some(Ok(())) => ("available", "Доступен"),
                Some(Err(_)) => ("unavailable", "Недоступен"),
                None => ("waiting", "Ожидание"),
            }
        };
        self.session = Some(session);
        self
    }

    fn project_navigation(
        mut self, project: &str, current: &'static str, analysis: Option<&str>,
        findings: Option<&str>, history: Option<&str>,
    ) -> Self {
        let overview = format!("/owner/projects/{project}");
        self.navigation = Some(OwnerNavigation {
            current,
            project: project.into(),
            settings: format!("{overview}/settings"),
            history: history.map(str::to_owned).unwrap_or_else(|| format!("{overview}/history")),
            overview,
            analysis: analysis.map(str::to_owned),
            findings: findings.map(str::to_owned),
        });
        self
    }
}

fn owner_theme(headers: &HeaderMap) -> &'static str {
    match cookie_value(headers, OWNER_THEME_COOKIE) {
        Some("light") => "light",
        Some("dark") => "dark",
        _ => "system",
    }
}

async fn owner_style() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/templates/owner.css")),
    )
}
#[derive(Template)]
#[template(
    source = r#"{% extends "base.html" %}
{% block main %}
<h1>Вход владельца</h1>
<section class="owner-card">
    <p>Запросите одноразовый код локально через qtk.</p>
    <form class="owner-form" method="post" action="/owner/login">
        <input type="hidden" name="csrf" value="{{ csrf }}">
        <input type="hidden" name="return_to" value="{{ return_to }}">
        <label for="code">Одноразовый код</label>
        <input id="code" name="code" maxlength="65" autocomplete="one-time-code" required>
        <button class="primary" type="submit">Войти в KnotFox</button>
    </form>
</section>
{% endblock %}"#,
    ext = "html"
)]
struct OwnerLogin {
    layout: OwnerLayout,
    csrf: String,
    return_to: String,
}

#[derive(Template)]
#[template(
    source = r#"{% extends "base.html" %}
{% block main %}
<h1>{{ message }}</h1>
<a href="{{ href }}">{{ action }}</a>
{% endblock %}"#,
    ext = "html"
)]
struct OwnerNotice {
    layout: OwnerLayout,
    message: &'static str,
    href: String,
    action: &'static str,
}

fn owner_notice(status: StatusCode, message: &'static str) -> Response {
    let (href, action) = match status {
        StatusCode::NOT_FOUND => ("/owner/projects", "К проектам"),
        StatusCode::SERVICE_UNAVAILABLE => ("/owner/projects", "Обновить страницу"),
        _ => ("/owner/login", "Войти снова"),
    };
    owner_response(
        status,
        OwnerNotice {
            layout: OwnerLayout::new("Статус", "system"),
            message,
            href: href.into(),
            action,
        },
    )
}

fn owner_unavailable() -> Response {
    owner_notice(
        StatusCode::SERVICE_UNAVAILABLE,
        "Хранилище недоступно. Повторите попытку позже.",
    )
}

pub(crate) async fn issue_owner_code(store: &ServerStore) -> Result<Value> {
    let id = random_id()?;
    let code = format!("{id}.{}", random_id()?);
    let mut tx = store
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| OWNER_STORAGE)?;
    sqlx::query("DELETE FROM owner_login_codes WHERE expires_at <= unixepoch()")
        .execute(&mut *tx)
        .await
        .map_err(|_| OWNER_STORAGE)?;
    let expires_at = login_now() + OWNER_SHORT_TTL;
    let result = sqlx::query(
        "INSERT INTO owner_login_codes (verifier, expires_at)
         SELECT ?, ? WHERE (SELECT count(*) FROM owner_login_codes) < 32",
    )
    .bind(owner_verifier(OWNER_CODE_DOMAIN, &code))
    .bind(expires_at)
    .execute(&mut *tx)
    .await
    .map_err(|_| OWNER_STORAGE)?;
    if result.rows_affected() != 1 {
        return Err(Error("too_many_owner_login_codes"));
    }
    sqlx::query("DELETE FROM owner_pre_sessions WHERE expires_at <= unixepoch()")
        .execute(&mut *tx)
        .await
        .map_err(|_| OWNER_STORAGE)?;
    // Only the trusted CLI reserves attempt state, with the same expiry as the issued code.
    sqlx::query("INSERT INTO owner_pre_sessions (verifier, expires_at) VALUES (?, ?)")
        .bind(owner_verifier(OWNER_CODE_ATTEMPTS_DOMAIN, &id))
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|_| OWNER_STORAGE)?;
    tx.commit().await.map_err(|_| OWNER_STORAGE)?;
    Ok(json!({"code": code, "expires_in": OWNER_SHORT_TTL}))
}

#[derive(serde::Deserialize)]
struct OwnerLoginQuery {
    return_to: Option<String>,
}

fn owner_return(target: Option<&str>) -> &str {
    let target = target.unwrap_or("/owner/projects");
    if target == "/owner/projects" {
        return target;
    }
    if target.strip_prefix("/owner/projects/").is_some_and(owner_project_id) {
        return target;
    }
    if history::safe_return(target) {
        return target;
    }
    if findings::safe_return(target) {
        return target;
    }
    if target == "/owner/settings/register"
        || target.strip_prefix("/owner/projects/")
            .and_then(|path| path.strip_suffix("/settings"))
            .is_some_and(owner_project_id)
    {
        return target;
    }
    if target.len() <= 256
        && let ["", "owner", "projects", project, "generations", generation, "runs", run, leaf, value] =
            target.split('/').collect::<Vec<_>>().as_slice()
        && owner_project_id(project)
        && is_hex(generation, 32)
        && is_hex(run, 32)
        && match *leaf {
            "assessments" => is_hex(value, 64),
            "attempts" => value.bytes().all(|byte| byte.is_ascii_digit()) && value.parse::<i64>().is_ok(),
            _ => false,
        }
    {
        return target;
    }
    "/owner/projects"
}

fn owner_project_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

async fn owner_login(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(query): Query<OwnerLoginQuery>,
) -> Response {
    let Ok(challenge) = random_id() else {
        return owner_unavailable();
    };
    let return_to = owner_return(query.return_to.as_deref());
    let expires_at = login_now() + OWNER_SHORT_TTL;
    let challenge = format!("{challenge}.{expires_at}");
    let mut response = owner_response(
        StatusCode::OK,
        OwnerLogin {
            layout: OwnerLayout::new("Вход владельца", owner_theme(&headers)),
            csrf: login_csrf(&state.owner_login_key, &challenge, return_to),
            return_to: return_to.to_owned(),
        },
    );
    set_owner_cookie(&mut response, OWNER_PRE_COOKIE, &challenge, OWNER_SHORT_TTL);
    response
}

fn login_now() -> i64 {
    std::time::UNIX_EPOCH.elapsed().unwrap_or_default().as_secs() as i64
}

fn login_csrf(key: &[u8; 32], challenge: &str, target: &str) -> String {
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts the generated key");
    mac.update(b"owner-login:v1\0");
    mac.update(challenge.as_bytes());
    mac.update(b"\0");
    mac.update(target.as_bytes());
    crate::hex(&mac.finalize().into_bytes())
}

#[derive(serde::Deserialize)]
struct OwnerLoginForm {
    csrf: String,
    code: String,
    return_to: Option<String>,
}

async fn redeem_owner_code(
    store: &ServerStore,
    challenge: &str,
    expires_at: i64,
    code_id: &str,
    code: &str,
) -> Result<Option<String>> {
    let challenge = owner_verifier(b"owner-pre:v1", challenge);
    let attempts = owner_verifier(OWNER_CODE_ATTEMPTS_DOMAIN, code_id);
    let mut tx = store
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| OWNER_STORAGE)?;
    if expires_at <= login_now() {
        return Ok(None);
    }
    let counted = sqlx::query(
        "UPDATE owner_pre_sessions SET attempts = attempts + 1
         WHERE verifier = ? AND expires_at > unixepoch() AND attempts < 5
         AND NOT EXISTS (
             SELECT 1 FROM owner_pre_sessions WHERE verifier = ? AND expires_at > unixepoch()
         )",
    )
    .bind(&attempts)
    .bind(&challenge)
    .execute(&mut *tx)
    .await
    .map_err(|_| OWNER_STORAGE)?;
    if counted.rows_affected() != 1 {
        return Ok(None);
    }
    let consumed = sqlx::query(
        "DELETE FROM owner_login_codes WHERE verifier = ? AND expires_at > unixepoch()",
    )
    .bind(owner_verifier(OWNER_CODE_DOMAIN, code))
    .execute(&mut *tx)
    .await
    .map_err(|_| OWNER_STORAGE)?;
    if consumed.rows_affected() == 0 {
        tx.commit().await.map_err(|_| OWNER_STORAGE)?;
        return Ok(None);
    }
    sqlx::query("DELETE FROM owner_pre_sessions WHERE verifier = ? OR expires_at <= unixepoch()")
        .bind(&attempts)
        .execute(&mut *tx)
        .await
        .map_err(|_| OWNER_STORAGE)?;
    sqlx::query("INSERT INTO owner_pre_sessions (verifier, expires_at, attempts) VALUES (?, ?, 5)")
        .bind(&challenge)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|_| OWNER_STORAGE)?;
    sqlx::query("DELETE FROM owner_sessions WHERE expires_at <= unixepoch()")
        .execute(&mut *tx)
        .await
        .map_err(|_| OWNER_STORAGE)?;
    let secret = random_id()?;
    sqlx::query(
        "INSERT INTO owner_sessions (id, verifier, expires_at) VALUES (?, ?, unixepoch() + ?)",
    )
    .bind(random_id()?)
    .bind(owner_verifier(b"owner-session:v1", &secret))
    .bind(OWNER_SESSION_TTL)
    .execute(&mut *tx)
    .await
    .map_err(|_| OWNER_STORAGE)?;
    tx.commit().await.map_err(|_| OWNER_STORAGE)?;
    Ok(Some(secret))
}

async fn owner_login_post(
    State(state): State<HttpState>,
    headers: HeaderMap,
    form: std::result::Result<Form<OwnerLoginForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(Form(form)) => form,
        Err(error) => return owner_notice(error.status(), "Не удалось прочитать форму входа."),
    };
    let return_to = owner_return(form.return_to.as_deref());
    let Some(challenge) = cookie_value(&headers, OWNER_PRE_COOKIE) else {
        return owner_login_notice(StatusCode::FORBIDDEN, "Запросите новую форму входа.", return_to);
    };
    let Some(expires_at) = challenge.split_once('.').and_then(|(nonce, expires)| {
        (is_hex(nonce, 32) && expires.len() <= 12).then(|| expires.parse::<i64>().ok()).flatten()
    }) else {
        return owner_login_notice(StatusCode::FORBIDDEN, "Запросите новую форму входа.", return_to);
    };
    if !bool::from(
        login_csrf(&state.owner_login_key, challenge, return_to)
            .as_bytes()
            .ct_eq(form.csrf.as_bytes()),
    ) {
        return owner_login_notice(StatusCode::FORBIDDEN, "Запросите новую форму входа.", return_to);
    }
    let rejected_code = "Не удалось войти. Проверьте код или получите новый код в qtk";
    let Some((code_id, secret)) = form.code.split_once('.') else {
        return owner_login_notice(StatusCode::UNAUTHORIZED, rejected_code, return_to);
    };
    if !is_hex(code_id, 32) || !is_hex(secret, 32) {
        return owner_login_notice(StatusCode::UNAUTHORIZED, rejected_code, return_to);
    }
    match redeem_owner_code(&state.store, challenge, expires_at, code_id, &form.code).await {
        Ok(Some(secret)) => {
            let mut response =
                Redirect::to(return_to).into_response();
            set_owner_cookie(&mut response, OWNER_PRE_COOKIE, "", 0);
            set_owner_cookie(&mut response, OWNER_COOKIE, &secret, OWNER_SESSION_TTL);
            response
        }
        Ok(None) => owner_login_notice(StatusCode::UNAUTHORIZED, rejected_code, return_to),
        Err(_) => owner_unavailable(),
    }
}

struct OwnerSession {
    id: String,
    csrf: String,
}

async fn owner_session(store: &ServerStore, headers: &HeaderMap) -> Result<Option<OwnerSession>> {
    let Some(secret) = owner_cookie(headers, OWNER_COOKIE) else {
        return Ok(None);
    };
    let id: Option<String> = sqlx::query_scalar(
        "SELECT id FROM owner_sessions WHERE verifier = ? AND expires_at > unixepoch()",
    )
    .bind(owner_verifier(b"owner-session:v1", &secret))
    .fetch_optional(&store.pool)
    .await
    .map_err(|_| OWNER_STORAGE)?;
    Ok(id.map(|id| OwnerSession {
        id,
        csrf: owner_csrf(&secret),
    }))
}

fn owner_expired(target: Option<&str>) -> Response {
    owner_login_notice(
        StatusCode::UNAUTHORIZED,
        "Сеанс завершён. Войдите снова, чтобы продолжить",
        owner_return(target),
    )
}

fn owner_login_notice(status: StatusCode, message: &'static str, return_to: &str) -> Response {
    let mut href = "/owner/login?return_to=".to_owned();
    append_query_value(&mut href, return_to);
    owner_response(
        status,
        OwnerNotice {
            layout: OwnerLayout::new("Вход владельца", "system"),
            message,
            href,
            action: "Войти снова",
        },
    )
}

pub(crate) async fn revoke_owner_session(store: &ServerStore, id: &str) -> Result<bool> {
    if !is_hex(id, 32) {
        return Err(Error("invalid_owner_session_id"));
    }
    sqlx::query("DELETE FROM owner_sessions WHERE id = ?")
        .bind(id)
        .execute(&store.pool)
        .await
        .map(|result| result.rows_affected() == 1)
        .map_err(|_| OWNER_STORAGE)
}

#[derive(serde::Deserialize)]
struct OwnerCsrfForm {
    csrf: String,
}

async fn owner_logout(
    State(state): State<HttpState>,
    headers: HeaderMap,
    form: std::result::Result<Form<OwnerCsrfForm>, FormRejection>,
) -> Response {
    let session = match owner_session(&state.store, &headers).await {
        Ok(Some(session)) => session,
        Ok(None) => return owner_expired(None),
        Err(_) => return owner_unavailable(),
    };
    if !form.is_ok_and(|Form(form)| bool::from(session.csrf.as_bytes().ct_eq(form.csrf.as_bytes())))
    {
        return owner_notice(
            StatusCode::FORBIDDEN,
            "Не удалось проверить запрос на выход.",
        );
    }
    if revoke_owner_session(&state.store, &session.id)
        .await
        .is_err()
    {
        return owner_unavailable();
    }
    let mut response = Redirect::to("/owner/login").into_response();
    set_owner_cookie(&mut response, OWNER_COOKIE, "", 0);
    response
}

#[derive(serde::Deserialize)]
struct OwnerThemeForm {
    csrf: String,
    theme: String,
    return_to: Option<String>,
}

async fn owner_set_theme(
    State(state): State<HttpState>,
    headers: HeaderMap,
    form: std::result::Result<Form<OwnerThemeForm>, FormRejection>,
) -> Response {
    let session = match owner_session(&state.store, &headers).await {
        Ok(Some(session)) => session,
        Ok(None) => return owner_expired(None),
        Err(_) => return owner_unavailable(),
    };
    let Ok(Form(form)) = form else {
        return owner_notice(
            StatusCode::BAD_REQUEST,
            "Не удалось прочитать настройку темы.",
        );
    };
    if !bool::from(session.csrf.as_bytes().ct_eq(form.csrf.as_bytes())) {
        return owner_notice(
            StatusCode::FORBIDDEN,
            "Не удалось проверить запрос на смену темы.",
        );
    }
    if !matches!(form.theme.as_str(), "dark" | "light") {
        return owner_notice(StatusCode::BAD_REQUEST, "Выберите светлую или тёмную тему.");
    }
    let mut response = Redirect::to(owner_return(form.return_to.as_deref())).into_response();
    set_owner_cookie(
        &mut response,
        OWNER_THEME_COOKIE,
        &form.theme,
        365 * 24 * 60 * 60,
    );
    response
}

#[derive(Template)]
#[template(
    source = r#"{% extends "base.html" %}
{% block main %}
<h1>Проекты</h1>
<p><a href="/owner/settings/register">Зарегистрировать проект</a></p>
<section class="owner-card">
    {% if projects.is_empty() %}
    <p>Проектов пока нет</p>
    <p>Зарегистрируйте Git-источник и основную ветку.</p>
    {% else %}
    <ul class="project-list">
        {% for project in projects %}
        <li>
            <a href="/owner/projects/{{ project.id }}"><bdi>{{ project.id }}</bdi></a>
            <a href="/owner/projects/{{ project.id }}/settings" aria-label="Настройки проекта {{ project.id }}">Настройки</a>
            <bdi class="metadata">{{ project.git_ref }}</bdi>
            {% if let Some(path) = project.analysis %}
            <a href="{{ path }}">Разобрать причины</a>
            {% endif %}
        </li>
        {% endfor %}
    </ul>
    {% endif %}
</section>
{% endblock %}"#,
    ext = "html"
)]
struct OwnerProjects {
    projects: Vec<OwnerProject>,
    layout: OwnerLayout,
}

struct OwnerProject {
    id: String,
    git_ref: String,
    analysis: Option<String>,
}

async fn owner_projects(State(state): State<HttpState>, headers: HeaderMap) -> Response {
    let session = match owner_session(&state.store, &headers).await {
        Ok(Some(session)) => session,
        Ok(None) => return owner_expired(None),
        Err(_) => return owner_unavailable(),
    };
    let rows = sqlx::query_as::<_, (String, String, String, Option<String>)>(
        "SELECT p.id, p.generation, p.git_ref, a.run_id
         FROM projects p LEFT JOIN run_assessments a ON a.run_id = (
             SELECT r.id FROM runs r JOIN run_assessments x ON x.run_id = r.id
             WHERE r.project_generation = p.generation AND r.state = 'completed'
               AND NOT EXISTS (SELECT 1 FROM baseline_rechecks j
                   WHERE j.job_run = r.id AND j.project_generation = r.project_generation)
             ORDER BY r.created_at DESC, r.id DESC LIMIT 1
         )
         WHERE p.active = 1 ORDER BY p.id",
    )
    .fetch_all(&state.store.pool)
    .await;
    let Ok(rows) = rows else {
        return owner_unavailable();
    };
    let mut projects = Vec::with_capacity(rows.len());
    for (id, generation, git_ref, run) in rows {
        let analysis = if let Some(run) = run {
            match state.snapshots.owner_default_assessment_id(&id, &generation, &run).await {
                Ok(Some(assessment)) => Some(owner_analysis_path(&id, &generation, &run, &assessment)),
                Ok(None) | Err(Error("run_not_found" | "project_not_found" | "storage_unavailable")) => None,
                Err(_) => return owner_unavailable(),
            }
        } else {
            None
        };
        projects.push(OwnerProject { id, git_ref, analysis });
    }
    let layout = OwnerLayout::new("Проекты", owner_theme(&headers)).owner_page(
        &state,
        session,
        "/owner/projects",
    );
    owner_response(StatusCode::OK, OwnerProjects { projects, layout })
}

fn owner_live_path(project: &str, registration: &str, run: &str, attempt: i64) -> String {
    format!("/owner/projects/{project}/generations/{registration}/runs/{run}/attempts/{attempt}")
}

fn owner_history_path(project: &str, git_ref: &str) -> String {
    let mut href = format!("/owner/projects/{project}/history?ref=");
    append_query_value(&mut href, git_ref);
    href
}

fn owner_assessment_history_path(project: &str, reference: Option<&str>, run: &str, assessment: &str) -> String {
    match reference {
        Some(reference) => format!("{}&run={run}&assessment={assessment}", owner_history_path(project, reference)),
        None => format!("/owner/projects/{project}/history?run={run}&assessment={assessment}"),
    }
}

fn append_query_value(query: &mut String, value: &str) {
    use std::fmt::Write;
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            query.push(char::from(byte));
        } else {
            write!(query, "%{byte:02X}").expect("write to String");
        }
    }
}

fn owner_gate(gate: crate::Gate) -> &'static str {
    match gate {
        crate::Gate::Pass => "Условия выполнены",
        crate::Gate::Fail => "Условия нарушены",
        crate::Gate::Incomplete => "Проверка неполная",
    }
}

struct OwnerMetrics {
    gate: &'static str,
    gate_state: &'static str,
    rating: Option<String>,
    scope: String,
    duplication: String,
    duplication_scope: String,
    duplication_method: Option<String>,
    completeness: &'static str,
}

impl OwnerMetrics {
    fn from_report(report: &RunReport) -> Self {
        let (rating, scope) = match &report.maintainability {
            Some(metric) => (
                metric.grade.map(|grade| format!("{grade:?}")),
                if metric.grade.is_some() {
                    let areas = metric
                        .rated_scope
                        .iter()
                        .map(|area| match area.as_str() {
                            "." => "корень проекта",
                            path => path,
                        })
                        .collect::<Vec<_>>();
                    format!("Структурная область: {}", areas.join(", "))
                } else {
                    owner_reason(metric.reason.as_deref())
                },
            ),
            None => (None, "Структурная оценка отсутствует в отчёте".into()),
        };
        let tool = report.tools.iter().find(|outcome| outcome.tool == "jscpd");
        let (duplication, duplication_scope, duplication_method) =
            if let Some(ratio) = crate::storage::server::history::project_duplication(report) {
                let units = match ratio.unit.as_str() {
                    "физические строки" => "физических строк",
                    unit if unit.starts_with("jscpd-") => "строк, учтённых jscpd",
                    _ => "проверенных единиц",
                };
                (
                    crate::storage::server::history::format_percent(ratio.hundredths),
                    format!("{} из {} {} · {}", ratio.numerator, ratio.denominator, units, ratio.scope),
                    Some(ratio.unit),
                )
            } else {
                (
                    "Нет измерения".into(),
                    tool.and_then(|outcome| outcome.metric.as_ref()).map_or(
                        "Данные jscpd отсутствуют".into(), |value| owner_reason(value.reason.as_deref()),
                    ),
                    None,
                )
            };
        Self {
            gate: owner_gate(report.gate),
            gate_state: report.gate.as_str(),
            rating,
            scope,
            duplication,
            duplication_scope,
            duplication_method,
            completeness: if report.completeness == "complete" { "Отчёт полный" } else { "Отчёт неполный" },
        }
    }
}

#[derive(Template)]
#[template(path = "analysis.html")]
struct OwnerAnalysis {
    layout: OwnerLayout,
    project: String,
    overview: String,
    reference: Option<String>,
    history: Option<String>,
    source: &'static str,
    sha: String,
    git_generation: Option<i64>,
    admitted_at: String,
    run: String,
    snapshot: String,
    assessment: String,
    metrics: OwnerMetrics,
    coverage: result::OwnerTestCoverage,
    reason: String,
    code: Option<String>,
    new_status: &'static str,
    new_reason: String,
    new_code: Option<String>,
    baseline: Option<String>,
    baseline_settings: String,
    blocking: Vec<OwnerBlockingFinding>,
    blocker_count: usize,
    has_missing_blockers: bool,
    finding_loss_reason: Option<String>,
    findings: String,
    blocking_list: String,
    tools: Vec<OwnerTool>,
    exclusions: Vec<(String, String)>,
    policy: Option<String>,
    scan_policy: Option<String>,
    assessment_versions: String,
    toolchain: String,
}

struct OwnerBlockingFinding {
    label: String,
    path: String,
    line: Option<u32>,
    href: String,
}

struct OwnerTool {
    name: String,
    status: &'static str,
    reason: Option<String>,
    version: String,
    parser: String,
    data: Vec<(String, String)>,
}

impl From<&crate::ToolOutcome> for OwnerTool {
    fn from(tool: &crate::ToolOutcome) -> Self {
        let status = match tool.status.as_str() {
            "clean" | "findings" => "Завершён",
            "not_applicable" => "Неприменим",
            "skipped" => "Пропущен",
            "error" | "unavailable" => "Ошибка",
            _ => "Состояние не подтверждено",
        };
        Self {
            name: tool.tool.clone(),
            status,
            reason: tool.reason.clone(),
            version: tool.version.clone(),
            parser: tool.parser_version.clone(),
            data: tool.provenance.iter()
                .filter(|(key, _)| matches!(key.as_str(),
                    "db_status" | "db_digest" | "db_version" | "checks_status" | "checks_digest" | "checks_version"
                    | "catalog_digest" | "catalog_version" | "freshness_policy"))
                .map(|(key, value)| (key.clone(), value.clone())).collect(),
        }
    }
}

fn owner_reason(reason: Option<&str>) -> String {
    match reason {
        Some("baseline_unavailable") => "Для сравнения нужен совместимый baseline".into(),
        Some("baseline_pending") => "Подготавливается совместимая проверка baseline".into(),
        Some("new_blocking_findings") => "При сравнении с baseline появились блокирующие находки".into(),
        Some("comparison_blocking_unknown") => "Не удалось подтвердить статус блокирующих находок".into(),
        Some("secret_detected") => "Обнаружен секрет".into(),
        Some("required_scan_incomplete") => "Не все обязательные проверки завершены".into(),
        Some("runtime_unavailable") => "Среда обязательных анализаторов недоступна.".into(),
        Some("zero_denominator") => "Нет строк, подходящих для измерения".into(),
        Some(_) => "Подробности сохранены в коде причины.".into(),
        None => "Дополнительная причина отсутствует.".into(),
    }
}

#[derive(Template)]
#[template(
    source = r#"{% extends "base.html" %}
{% block main %}
<h1>Запуск или оценка недоступны</h1>
<a href="{{ overview }}">Вернуться к обзору</a>
{% endblock %}"#,
    ext = "html"
)]
struct OwnerSavedUnavailable {
    layout: OwnerLayout,
    overview: String,
}

async fn owner_saved_unavailable(
    state: &HttpState, headers: &HeaderMap, session: OwnerSession, project: &str,
) -> Response {
    let active: std::result::Result<bool, _> =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM projects WHERE id = ? AND active = 1)")
            .bind(project).fetch_one(&state.store.pool).await;
    if !matches!(active, Ok(true)) {
        return owner_notice(StatusCode::NOT_FOUND, "Запуск или оценка недоступны.");
    }
    let overview = format!("/owner/projects/{project}");
    owner_response(StatusCode::NOT_FOUND, OwnerSavedUnavailable {
        layout: OwnerLayout::new("Анализ", owner_theme(headers)).owner_page(state, session, &overview),
        overview,
    })
}

#[derive(Template)]
#[template(
    source = r#"{% extends "base.html" %}
{% import "live-tools.html" as progress_ui %}
{% block main %}
<p class="metadata"><a href="/owner/projects">Проекты</a> / <a href="{{ overview }}">{{ project }}</a></p>
<h1>Ход проверки</h1>
<section class="owner-card">
    <h2>{{ status }}</h2>
    <p>Запуск <code>{{ run.id }}</code> · Попытка {{ run.attempt }} · {{ run.admitted_at }}</p>
    {% if let Some(sha) = run.sha %}<p>Коммит <code>{{ sha }}</code></p>{% endif %}
    {% if let Some(reason) = run.reason %}<p><code>{{ reason }}</code></p>{% endif %}
    <p class="metadata">Статус проверен · {{ checked_at }}</p>
    {% if tools.is_empty() %}
    <p>Нет данных о ходе анализа</p>
    {% else %}
    <ul class="project-list analyzer-list" aria-label="Анализаторы">
        {{ progress_ui::analyzer_rows(tools) }}
    </ul>
    {% endif %}
    <a href="{{ layout.return_to }}">Обновить статус</a>
</section>
{% endblock %}"#,
    ext = "html"
)]
struct OwnerAttempt {
    layout: OwnerLayout,
    project: String,
    overview: String,
    run: OwnerRun,
    status: &'static str,
    checked_at: String,
    tools: Vec<result::LiveTool>,
}

async fn owner_attempt(
    State(state): State<HttpState>, headers: HeaderMap,
    Path((project, registration, run, attempt)): Path<(String, String, String, i64)>,
) -> Response {
    let path = owner_live_path(&project, &registration, &run, attempt);
    let session = match owner_session(&state.store, &headers).await {
        Ok(Some(session)) => session,
        Ok(None) => return owner_expired(Some(&path)),
        Err(_) => return owner_unavailable(),
    };
    if !owner_project_id(&project) {
        return owner_notice(StatusCode::NOT_FOUND, "Запуск или оценка недоступны.");
    }
    let current = match state.snapshots.owner_run(&project, &registration, &run).await {
        // Attempt zero is an admitted run which has not started yet.
        Ok(value) if (attempt == 0 && value.attempt <= 1) || value.attempt == attempt => value,
        _ => return owner_saved_unavailable(&state, &headers, session, &project).await,
    };
    if current.state == "completed" && current.original.is_some() {
        match state.snapshots.owner_default_assessment_id(&project, &registration, &run).await {
            Ok(Some(assessment)) => {
                let exact = owner_analysis_path(&project, &registration, &run, &assessment);
                return Redirect::to(&exact).into_response();
            }
            Ok(None) | Err(Error("run_not_found" | "project_not_found")) =>
                return owner_saved_unavailable(&state, &headers, session, &project).await,
            Err(_) => return owner_unavailable(),
        }
    }
    let status = owner_run_status(&current.state);
    let tools = if current.state == "running" {
        match result::observed_tools(&state, &project, &registration, &run, current.attempt).await {
            Ok(tools) => tools,
            Err(_) => return owner_unavailable(),
        }
    } else {
        Vec::new()
    };
    let Ok(checked_at) = result::progress_time(&state).await else {
        return owner_unavailable();
    };
    owner_response(StatusCode::OK, OwnerAttempt {
        layout: OwnerLayout::new("Ход проверки", owner_theme(&headers)).owner_page(&state, session, &path)
            .project_navigation(&project, "analysis", Some(&path), None, None),
        overview: format!("/owner/projects/{project}"),
        project, run: current, status, checked_at, tools,
    })
}

async fn owner_analysis(
    State(state): State<HttpState>, headers: HeaderMap,
    Path((project, registration, run, assessment)): Path<(String, String, String, String)>,
    filters: std::result::Result<Query<findings::ListQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let path = owner_analysis_path(&project, &registration, &run, &assessment);
    let filters = match filters {
        Ok(Query(filters)) if filters.valid() => filters,
        _ => return owner_notice(StatusCode::BAD_REQUEST, "Не удалось применить фильтры находок."),
    };
    let current_url = filters.context_url(&path);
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
        Err(Error("results_busy")) => return owner_unavailable(),
        Err(_) => return owner_saved_unavailable(&state, &headers, session, &project).await,
    };
    let report = &saved.report.report;
    let Some(selected) = &report.assessment else {
        return owner_saved_unavailable(&state, &headers, session, &project).await;
    };
    let code = selected.gate.reason.clone();
    let reason = owner_reason(code.as_deref());
    let new_code = selected.new_issues.reason.as_deref();
    let mut new_reason = owner_reason(new_code);
    let new_blocking = matches!(new_code, Some("new_blocking_findings" | "comparison_blocking_unknown"));
    let secret_count = report.security.as_ref().and_then(|security| security.secret_count)
        .and_then(|count| usize::try_from(count).ok()).unwrap_or(0);
    let findings_path = format!("{path}/findings");
    let mut blocking = Vec::new();
    let mut blocker_count = secret_count;
    let mut blockers_available = 0;
    let mut has_missing_blockers = false;
    if secret_count > 0 {
        let known = report.findings.iter().filter(|finding|
            finding.is_confirmed_secret() && is_hex(&finding.id, 64));
        blockers_available += known.clone().count();
        blocking.extend(known.take(8)
            .map(|finding| OwnerBlockingFinding {
                label: "Обнаружен секрет".into(), path: finding.path.clone(), line: Some(finding.start[0]),
                href: filters.reason_link(&findings_path, &finding.id, false),
            }));
    }
    if new_blocking {
        match state.snapshots.owner_comparison_evidence(&project, &registration, report, false).await {
            Ok((base, pair)) => {
                let relevant = pair.findings.iter().filter(|change| selected.new_issues.explains_change(change));
                let count = relevant.clone().count();
                if new_code == Some("new_blocking_findings") && count > 0 {
                    let sha = &base.report.base;
                    new_reason = format!("После {sha} появились блокирующие находки ({count})");
                }
                has_missing_blockers |= count == 0;
                blocker_count += count;
                blockers_available += relevant.clone().filter(|change| {
                    change.head_id.as_deref().or(change.baseline_id.as_deref())
                        .is_some_and(|id| is_hex(id, 64))
                }).count();
                blocking.extend(relevant.filter_map(|change| {
                    let (source, id, baseline) = match (change.head_id.as_deref(), change.baseline_id.as_deref()) {
                        (Some(id), _) => (report, id, false),
                        (None, Some(id)) => (&base.report, id, true),
                        (None, None) => return None,
                    };
                    let finding = source.findings.iter().find(|finding| finding.id == id && is_hex(id, 64))?;
                    Some(OwnerBlockingFinding {
                        label: format!("{} · {}", finding.tool, finding.rule),
                        path: finding.path.clone(), line: Some(finding.start[0]),
                        href: filters.reason_link(&findings_path, id, baseline),
                    })
                }).take(8));
            }
            Err(_) => has_missing_blockers = true,
        }
    }
    let finding_coverage = report.finding_coverage();
    has_missing_blockers |= blocker_count > blockers_available
        || (secret_count > 0 || new_blocking) && finding_coverage.result_loss;
    let baseline = match &selected.baseline {
        BaselineEvidence::Absent => None,
        BaselineEvidence::PullRequest { merge_base_sha, .. } =>
            merge_base_sha.as_ref().map(|sha| format!("Общий предок PR · {sha}")),
        BaselineEvidence::Selected { revision, run_id, status, .. } => Some(format!(
            "Ревизия {revision} · запуск {run_id} · {}",
            match status {
                BaselineEvidenceStatus::Ready { .. } => "Совместимый baseline",
                BaselineEvidenceStatus::Pending => "Выполняется перепроверка",
                BaselineEvidenceStatus::Incompatible { .. } => "Baseline несовместим",
            },
        )),
    };
    let history = Some(owner_assessment_history_path(&project, saved.run.git_ref.as_deref(), &run, &assessment));
    let findings = filters.list_url(&findings_path);
    // Comparison may have awaited other saved assets after verifying the original report.
    if state.snapshots.owner_run(&project, &registration, &run).await.is_err() {
        return owner_saved_unavailable(&state, &headers, session, &project).await;
    }
    let coverage = result::OwnerTestCoverage::load(&state, result::CoverageContext {
        project: &project, registration: &registration, reference: saved.run.git_ref.as_deref(),
        sha: saved.run.sha.as_deref(), git_generation: saved.run.git_generation,
        report: Some(report), compact: false,
    }).await;
    owner_response(StatusCode::OK, OwnerAnalysis {
        layout: OwnerLayout::new("Анализ", owner_theme(&headers)).owner_page(&state, session, &current_url)
            .project_navigation(&project, "analysis", Some(&current_url), Some(&findings), history.as_deref()),
        overview: format!("/owner/projects/{project}"),
        baseline_settings: format!("/owner/projects/{project}/settings#baseline"),
        reference: saved.run.git_ref,
        history,
        project,
        source: if saved.run.sha.is_some() { "Зарегистрированный Git-источник" } else { "Загруженный снимок" },
        sha: saved.run.sha.unwrap_or_else(|| report.base.clone()),
        git_generation: saved.run.git_generation,
        admitted_at: saved.run.admitted_at,
        run: saved.run.id,
        snapshot: report.snapshot_digest.clone(),
        assessment, metrics: OwnerMetrics::from_report(report), coverage, reason, code,
        new_status: owner_gate(selected.new_issues.status), new_reason,
        new_code: selected.new_issues.reason.clone(), baseline,
        blocking, blocker_count, has_missing_blockers,
        finding_loss_reason: finding_coverage.result_loss_reason,
        blocking_list: findings::ListQuery::blocking_url(&findings_path),
        findings,
        tools: report.tools.iter().map(OwnerTool::from).collect(),
        exclusions: report.maintainability.as_ref().map(|metric| metric.exclusions.iter()
            .filter(|(_, reason)| reason.as_str() != "credential_file").take(50)
            .map(|(path, reason)| (path.clone(), reason.clone())).collect()).unwrap_or_default(),
        policy: report.effective_policy.as_ref().map(|policy| policy.assessment_digest.clone()),
        scan_policy: report.effective_policy.as_ref().map(|policy| policy.scan_digest.clone()),
        assessment_versions: format!("{} · {} · {}", selected.rating_policy, selected.gate_policy, selected.comparison_version),
        toolchain: report.toolchain_digest.clone(),
    })
}
