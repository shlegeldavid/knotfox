//! Settings and SVGs for generation-scoped, opt-in README badges.

use super::*;
use crate::{
    Gate,
    assessment::rating::Grade,
    storage::server::{
        history::{format_percent, project_duplication},
        projection::CurrentProjection,
    },
};

const SETTINGS_BADGE: &str = "/owner/projects/{project}/settings/badges/{kind}";

pub(super) fn owner_routes() -> Router<HttpState> {
    Router::new()
        .route(SETTINGS_BADGE, get(review).post(change))
        .route(
            "/owner/projects/{project}/settings/badges/{kind}/preview",
            get(preview),
        )
        .route("/owner/badge-copy.js", get(copy_script))
}

pub(super) fn public_routes() -> Router<HttpState> {
    Router::new().route("/badges/{handle}/{file}", get(public_badge))
}

#[derive(Clone, Copy)]
enum Kind {
    Gate,
    Maintainability,
    Duplication,
}

impl Kind {
    const ALL: [Self; 3] = [Self::Gate, Self::Maintainability, Self::Duplication];

    fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.key() == value)
    }

    fn key(self) -> &'static str {
        match self {
            Self::Gate => "gate",
            Self::Maintainability => "maintainability",
            Self::Duplication => "duplication",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Gate => "Gate",
            Self::Maintainability => "Сопровождаемость",
            Self::Duplication => "Дублирование",
        }
    }

    fn preview(self, project: &str, generation: &str) -> String {
        format!(
            "{}/badges/{}/preview?generation={generation}",
            path(project),
            self.key()
        )
    }

    fn anchor(self) -> String {
        format!("badge-{}", self.key())
    }
}

#[derive(Template)]
#[template(
    ext = "svg",
    escape = "html",
    source = r##"<svg xmlns="http://www.w3.org/2000/svg" width="{{ width }}" height="24" viewBox="0 0 {{ width }} 24" role="img" aria-labelledby="badge-title">
<title id="badge-title">{{ title }}</title>
<rect width="{{ width }}" height="24" rx="4" fill="#26211c"/>
{% if !stale %}<rect x="{{ split }}" width="{{ tail }}" height="24" rx="4" fill="{{ color }}"/>
<text x="9" y="16" font-family="sans-serif" font-size="12" fill="#fff">{{ label }}</text>
<text x="{{ value_x }}" y="16" text-anchor="middle" font-family="sans-serif" font-size="12" fill="#14120f">{{ value }}</text>
{% else %}<text x="29" y="16" text-anchor="middle" font-family="sans-serif" font-size="12" fill="#fff">stale</text>{% endif %}
</svg>"##
)]
struct BadgeSvg {
    title: String,
    label: &'static str,
    value: String,
    color: &'static str,
    stale: bool,
    width: u16,
    split: u16,
    tail: u16,
    value_x: u16,
}

impl BadgeSvg {
    fn new(kind: Kind, projection: &CurrentProjection) -> Self {
        let mut split = match kind {
            Kind::Gate => 42,
            Kind::Maintainability => 139,
            Kind::Duplication => 103,
        };
        let mut label = kind.name();
        let stale = projection
            .published
            .as_ref()
            .is_some_and(|published| published.stale);
        let (value, color) =
            if stale {
                ("stale".into(), "#aaa49c")
            } else if let Some(published) = &projection.published {
                let report = &published.report.report;
                match kind {
                    Kind::Gate => (
                        report.gate.as_str().into(),
                        match report.gate {
                            Gate::Pass => "#8ac799",
                            Gate::Fail => "#e98484",
                            Gate::Incomplete => "#f0c381",
                        },
                    ),
                    Kind::Maintainability => match report
                        .maintainability
                        .as_ref()
                        .and_then(|rating| rating.grade)
                    {
                        Some(grade) => {
                            label = "Сопровождаемость · Структурная область";
                            split = 258;
                            (
                                format!("{grade:?}"),
                                match grade {
                                    Grade::A => "#8ac799",
                                    Grade::B => "#abc87b",
                                    Grade::C => "#e3cf76",
                                    Grade::D => "#ecb16f",
                                    Grade::E => "#e98484",
                                },
                            )
                        }
                        None => ("incomplete".into(), "#f0c381"),
                    },
                    Kind::Duplication => project_duplication(report).map_or_else(
                        || ("incomplete".into(), "#f0c381"),
                        |ratio| (format_percent(ratio.hundredths), "#f0c381"),
                    ),
                }
            } else if projection.active.as_ref().is_some_and(|run| {
                matches!(run.state.as_str(), "queued" | "running" | "cancelling")
            }) {
                ("pending".into(), "#f0c381")
            } else {
                ("unknown".into(), "#aaa49c")
            };
        let title = if stale {
            "stale".into()
        } else {
            format!("{label} · {value}")
        };
        let tail = 82;
        Self {
            title,
            label,
            value,
            color,
            stale,
            width: if stale { 58 } else { split + tail },
            split,
            tail,
            value_x: split + tail / 2,
        }
    }
}

fn svg(body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; sandbox; frame-ancestors 'none'",
            ),
        ],
        body,
    )
        .into_response()
}

#[derive(PartialEq, Eq, sqlx::FromRow)]
struct Publication {
    project: String,
    generation: String,
    revision: i64,
}

async fn publication(store: &ServerStore, handle: &str, kind: Kind) -> Result<Option<Publication>> {
    sqlx::query_as(
        "SELECT p.id AS project, p.generation, b.revision
           FROM badge_publications b JOIN projects p ON p.generation = b.project_generation
          WHERE b.handle = ? AND b.kind = ? AND b.enabled = 1 AND p.active = 1",
    )
    .bind(handle)
    .bind(kind.key())
    .fetch_optional(&store.pool)
    .await
    .map_err(|_| OWNER_STORAGE)
}

fn etag(
    handle: &str,
    kind: Kind,
    selected: &Publication,
    current: &CurrentProjection,
    body: &str,
) -> String {
    let published = current.published.as_ref();
    let run = published
        .map(|value| &value.run)
        .or(current.active.as_ref());
    let assessment = published.and_then(|value| value.report.report.assessment.as_ref());
    let observation = &current.observation;
    let digest = digest_parts(&[
        b"readme-badge:v1",
        handle.as_bytes(),
        kind.key().as_bytes(),
        selected.generation.as_bytes(),
        &selected.revision.to_be_bytes(),
        observation.git_ref.as_bytes(),
        &observation.generation.unwrap_or_default().to_be_bytes(),
        observation.sha.as_deref().unwrap_or_default().as_bytes(),
        run.map_or("", |run| &run.id).as_bytes(),
        assessment.map_or("", |value| &value.id).as_bytes(),
        &[u8::from(published.is_some_and(|value| value.stale))],
        body.as_bytes(),
    ]);
    format!("\"{digest}\"")
}

fn validator_matches(headers: &HeaderMap, etag: &str) -> bool {
    headers.get_all(header::IF_NONE_MATCH).iter().any(|value| {
        let Ok(value) = value.to_str() else {
            return false;
        };
        let mut rest = value.trim();
        if rest == "*" {
            return true;
        }
        let mut matches = false;
        loop {
            rest = rest.trim_start_matches([',', ' ', '\t']);
            if rest.is_empty() {
                return matches;
            }
            let tag = rest.strip_prefix("W/").unwrap_or(rest);
            let Some((opaque, suffix)) = tag.strip_prefix('"').and_then(|tag| tag.split_once('"'))
            else {
                return false;
            };
            matches |= etag.strip_prefix('"').and_then(|tag| tag.strip_suffix('"')) == Some(opaque);
            rest = suffix.trim_start_matches([' ', '\t']);
            if !rest.is_empty() && !rest.starts_with(',') {
                return false;
            }
        }
    })
}

async fn public_badge(
    State(state): State<HttpState>,
    Path((handle, file)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let missing = || StatusCode::NOT_FOUND.into_response();
    let unavailable = || StatusCode::SERVICE_UNAVAILABLE.into_response();
    let Some(kind) = file.strip_suffix(".svg").and_then(Kind::parse) else {
        return missing();
    };
    if !is_hex(&handle, 32) {
        return missing();
    }
    let selected = match publication(&state.store, &handle, kind).await {
        Ok(Some(selected)) => selected,
        Ok(None) => return missing(),
        Err(_) => return unavailable(),
    };
    let current = state.snapshots.current_projection(&selected.project).await;
    // Bracket the coherent selector with the same active publication revision.
    // An opt-out or generation replacement wins even if reading the asset failed.
    match publication(&state.store, &handle, kind).await {
        Ok(Some(value)) if value == selected => {}
        Ok(_) => return missing(),
        Err(_) => return unavailable(),
    }
    let Ok(current) = current else {
        return unavailable();
    };
    if current.observation.registration != selected.generation {
        return missing();
    }
    let Ok(body) = BadgeSvg::new(kind, &current).render() else {
        return unavailable();
    };
    let etag = etag(&handle, kind, &selected, &current, &body);
    let mut response = if validator_matches(&headers, &etag) {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        svg(body)
    };
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&etag).expect("quoted hexadecimal SHA-256"),
    );
    response
}

async fn copy_script() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        r#"
for (const button of document.querySelectorAll("[data-copy-badge]")) {
    if (typeof navigator.clipboard?.writeText !== "function") break;
    const badge = button.closest("article");
    const markdown = badge.querySelector("textarea");
    const status = badge.querySelector('[role="status"]');
    button.hidden = false;
    button.addEventListener("click", async () => {
        status.textContent = "";
        try {
            await navigator.clipboard.writeText(markdown.value);
            status.textContent = "Markdown скопирован.";
        } catch {
            status.textContent = "Не удалось скопировать. Выделите и скопируйте Markdown вручную.";
        }
    });
}
"#,
    )
}

pub(super) struct BadgeRow {
    pub(super) name: &'static str,
    pub(super) anchor: String,
    pub(super) enabled: bool,
    pub(super) preview: String,
    pub(super) alt: String,
    pub(super) review: String,
    pub(super) markdown: Option<String>,
}

pub(super) async fn rows(
    state: &HttpState,
    project: &str,
    generation: &str,
) -> Result<Vec<BadgeRow>> {
    let enabled: Vec<(String, String)> = sqlx::query_as(
        "SELECT kind, handle FROM badge_publications WHERE project_generation = ? AND enabled = 1",
    )
    .bind(generation)
    .fetch_all(&state.store.pool)
    .await
    .map_err(|_| OWNER_STORAGE)?;
    let projection = state
        .snapshots
        .current_projection(project)
        .await
        .ok()
        .filter(|current| current.observation.registration == generation);
    let origin = state.config.allowed_origins.iter().find(|origin| {
        origin.strip_prefix("https://").is_some_and(|authority| {
            state
                .config
                .allowed_hosts
                .iter()
                .any(|host| host.eq_ignore_ascii_case(authority))
        })
    });
    Ok(Kind::ALL
        .into_iter()
        .map(|kind| {
            let publication = enabled.iter().find(|(key, _)| key == kind.key());
            BadgeRow {
                name: kind.name(),
                anchor: kind.anchor(),
                enabled: publication.is_some(),
                preview: kind.preview(project, generation),
                alt: projection.as_ref().map_or_else(
                    || format!("{} · Предпросмотр недоступен", kind.name()),
                    |current| BadgeSvg::new(kind, current).title,
                ),
                review: format!("{}/badges/{}", path(project), kind.key()),
                markdown: origin.zip(publication).map(|(origin, (_, handle))| {
                    format!(
                        "![KnotFox · {}]({origin}/badges/{handle}/{}.svg)",
                        kind.name(),
                        kind.key()
                    )
                }),
            }
        })
        .collect())
}

#[derive(Deserialize)]
struct PreviewQuery {
    generation: String,
}

async fn preview(
    State(state): State<HttpState>,
    Path((project, kind)): Path<(String, String)>,
    headers: HeaderMap,
    Query(query): Query<PreviewQuery>,
) -> Response {
    let Some(kind) = Kind::parse(&kind) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !owner_project_id(&project) || !is_hex(&query.generation, 32) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Err(response) = session(&state, &headers, &path(&project)).await {
        return response;
    }
    let projection = match state.snapshots.current_projection(&project).await {
        Ok(projection) if projection.observation.registration == query.generation => projection,
        Ok(_) | Err(Error("project_not_found")) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return owner_unavailable(),
    };
    match BadgeSvg::new(kind, &projection).render() {
        Ok(body) => svg(body),
        Err(_) => owner_unavailable(),
    }
}

async fn review(
    State(state): State<HttpState>,
    Path((project, kind)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let Some(kind) = Kind::parse(&kind) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !owner_project_id(&project) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let target = path(&project);
    let session = match session(&state, &headers, &target).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let source = match load_source(&state.store, &project).await {
        Ok(source) => source,
        Err(Error("project_not_found")) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return owner_unavailable(),
    };
    let enabled: std::result::Result<bool, _> = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM badge_publications WHERE project_generation = ? AND kind = ? AND enabled = 1)",
    ).bind(&source.generation).bind(kind.key()).fetch_one(&state.store.pool).await;
    let Ok(enabled) = enabled else {
        return owner_unavailable();
    };
    let (submit, details, back, return_label) = if enabled {
        (
            "Снять с публикации",
            "Публичная ссылка перестанет работать после подтверждения.",
            format!("{target}#{}", kind.anchor()),
            "Вернуться к настройкам бейджа",
        )
    } else {
        (
            "Опубликовать бейдж",
            "Этот SVG будет доступен по публичной ссылке без входа.",
            kind.preview(&project, &source.generation),
            "Вернуться к предпросмотру бейджа",
        )
    };
    confirm(
        &state,
        &headers,
        session,
        Confirmation {
            title: format!("{submit} «{}» для {project}?", kind.name()),
            details: details.into(),
            back,
            return_label,
            action: format!("{target}/badges/{}", kind.key()),
            submit,
            fields: vec![
                ("generation", source.generation),
                ("revision", source.settings_revision.to_string()),
                ("enabled", if enabled { "0" } else { "1" }.into()),
            ],
        },
    )
}

#[derive(Deserialize)]
struct ChangeForm {
    #[serde(flatten)]
    expected: TokenPrepareForm,
    enabled: String,
}

async fn change(
    State(state): State<HttpState>,
    Path((project, kind)): Path<(String, String)>,
    headers: HeaderMap,
    form: std::result::Result<Form<ChangeForm>, FormRejection>,
) -> Response {
    let Some(kind) = Kind::parse(&kind) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !owner_project_id(&project) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let target = path(&project);
    let session = match session(&state, &headers, &target).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let Ok(Form(form)) = form else {
        return invalid_form();
    };
    let Some(version) = form.expected.version(&session) else {
        return invalid_form();
    };
    let enabled = match form.enabled.as_str() {
        "1" => true,
        "0" => false,
        _ => return invalid_form(),
    };
    match state
        .store
        .set_badge_publication(&project, version, kind.key(), enabled)
        .await
    {
        Ok(()) => Redirect::to(&format!("{target}?saved=badges#{}", kind.anchor())).into_response(),
        Err(Error("owner_session_expired")) => owner_expired(Some(&target)),
        Err(Error("settings_conflict")) => {
            page(
                &state,
                &headers,
                session,
                Some(&project),
                StatusCode::CONFLICT,
                CONFLICT_MESSAGE,
                None,
            )
            .await
        }
        Err(_) => owner_unavailable(),
    }
}
