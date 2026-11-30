use super::{remote_mcp::McpEndpoint, server_config::ServerConfig};
use crate::{
    Error, Result, Runtime, Workspace, analyzers,
    application::WorkspaceKey,
    application::auth::{AuthContext, Scope},
    application::remote::{self, StartRun},
    assessment::comparison::Pages as ComparisonPages,
    execution,
    findings::{self, Cursors},
    random_id,
    sources::snapshot_upload::{self, Header, Staged},
    storage::server::{ServerStore, SnapshotRecord, SnapshotStorage, UploadPermit, blocking},
    storage::server::coverage::{self, CoverageStorage},
    storage::server::github::{self, Inbox},
};
use axum::{
    Extension, Json, Router,
    body::{Body, Bytes, HttpBody, to_bytes},
    extract::{Path, RawQuery, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    future::poll_fn,
    io::{self, Read},
    net::SocketAddr,
    path::Path as FilePath,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{Semaphore, mpsc},
    time,
};

#[path = "web.rs"]
mod web;
pub(crate) use web::{issue_owner_code, revoke_owner_session};

const GITHUB_WEBHOOK: &str = "/api/v1/github/webhook";
const GITHUB_BODY_LIMIT: usize = 1024 * 1024;

#[cfg(test)]
#[test]
#[ignore = "starts the local HTTPS fixture"]
fn owner_saved_reason_https() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = std::process::Command::new("python3")
        .args(["-B", "tests/phase05/session.py", "saved-reason"])
        .current_dir(root)
        .output()
        .expect("start HTTPS scenario");
    assert!(
        output.status.success(),
        "owner saved result must be accessible via the HTTPS login: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[derive(Clone)]
pub(crate) struct HttpState {
    pub(crate) config: Arc<ServerConfig>,
    pub(crate) store: ServerStore,
    pub(crate) snapshots: Arc<SnapshotStorage>,
    coverage: CoverageStorage,
    github_inbox: Option<Arc<Inbox>>,
    github_reads: Arc<Semaphore>,
    pub(crate) progress: Arc<remote::ActiveProgress>,
    pub(crate) cursors: Arc<Mutex<Cursors>>,
    comparison_pages: Arc<Mutex<ComparisonPages>>,
    comparison_reads: Arc<Semaphore>,
    pub(crate) stop: Arc<AtomicBool>,
    runtime_ready: Arc<tokio::sync::Mutex<Option<(Instant, Result<()>)>>>,
    owner_login_key: [u8; 32],
}

#[derive(Clone)]
pub(crate) struct RequestId(String);

impl RequestId {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn error(&self, status: StatusCode, code: &'static str) -> Response {
        (status, Json(json!({ "code": code, "request_id": self.0 }))).into_response()
    }

    pub(crate) fn storage_unavailable(&self) -> Response {
        self.error(StatusCode::SERVICE_UNAVAILABLE, "storage_unavailable")
    }
}

pub fn serve(config: &FilePath, stop: &AtomicBool) -> Result<()> {
    let config = Arc::new(ServerConfig::load(config)?);
    let _volume = ServerStore::lock(&config)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error("server_runtime_unavailable"))?;
    runtime.block_on(async {
        let store = ServerStore::open(&config).await?;
        let sqlite_version = store.sqlite_version().await?;
        let mut components = sqlite_version.split('.').map(str::parse::<u32>);
        let (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch)), None) = (
            components.next(),
            components.next(),
            components.next(),
            components.next(),
        ) else {
            return Err(Error("sqlite_version_unsupported"));
        };
        if (major, minor, patch) < (3, 51, 3) {
            return Err(Error("sqlite_version_unsupported"));
        }
        let snapshots = SnapshotStorage::open(config.clone(), store.clone()).await?;
        let coverage = CoverageStorage::open(store.clone(), snapshots.clone(), config.clone()).await?;
        let listener = TcpListener::bind(config.listen)
            .await
            .map_err(|_| Error("server_bind_failed"))?;
        let worker_stop = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(remote::ActiveProgress::default());
        let mut owner_login_key = [0; 32];
        getrandom::fill(&mut owner_login_key).map_err(|_| Error("random_unavailable"))?;
        let mut workers = tokio::spawn(remote::run_workers(
            config.clone(),
            snapshots.clone(),
            worker_stop.clone(),
            progress.clone(),
        ));
        let github_inbox = config.github.as_ref().map(|_| Inbox::new(store.clone(), &config.data_dir));
        if let Some(inbox) = &github_inbox {
            let inbox = inbox.clone();
            let stop = worker_stop.clone();
            tokio::spawn(inbox.run(config.clone(), snapshots.clone(), stop));
        }
        let sweep = coverage.clone();
        tokio::spawn(async move {
            let period = Duration::from_secs(5);
            let mut ticks = time::interval_at(time::Instant::now() + period, period);
            ticks.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                if sweep.sweep().await.is_err() {
                    eprintln!("{{\"event\":\"coverage_sweep_failed\"}}");
                }
            }
        });
        let router = routes(HttpState {
            config,
            store,
            snapshots,
            coverage,
            github_inbox,
            github_reads: Arc::new(Semaphore::new(8)),
            progress,
            cursors: Arc::default(),
            comparison_pages: Arc::default(),
            comparison_reads: Arc::new(Semaphore::new(2)),
            stop: worker_stop.clone(),
            runtime_ready: Arc::default(),
            owner_login_key,
        });
        let connections = Arc::new(Semaphore::new(128));
        let mut stop_check = time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                _ = stop_check.tick() => {
                    if stop.load(Ordering::Relaxed) {
                        worker_stop.store(true, Ordering::Relaxed);
                        drop(listener);
                        return workers.await.map_err(|_| Error("worker_unavailable"))?;
                    }
                }
                result = &mut workers => {
                    return result.map_err(|_| Error("worker_unavailable"))?;
                }
                accepted = listener.accept() => {
                    let (stream, peer) = accepted.map_err(|_| Error("server_accept_failed"))?;
                    let Ok(permit) = connections.clone().try_acquire_owned() else { continue };
                    let service = TowerToHyperService::new(router.clone().layer(Extension(peer)));
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = http1::Builder::new()
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(5))
                            .max_headers(64)
                            .max_buf_size(32 * 1024)
                            .serve_connection(TokioIo::new(stream), service).await;
                    });
                }
            }
        }
    })
}

fn routes(state: HttpState) -> Router {
    let mcp = McpEndpoint::new(state.clone());
    Router::new()
        .merge(web::routes())
        .route("/mcp", axum::routing::any(move |request: Request| async move {
            mcp.handle(request).await
        }))
        .route(
            "/healthz",
            get(|| async { Json(json!({ "status": "live" })) }),
        )
        .route("/readyz", get(ready))
        .route("/api/v1/openapi.json", get(openapi))
        .route(GITHUB_WEBHOOK, post(github_webhook))
        .route("/api/v1/projects", get(projects))
        .route("/api/v1/projects/{project}", get(project))
        .route("/api/v1/projects/{project}/coverage", post(upload_coverage))
        .route("/api/v1/projects/{project}/coverage/{receipt}", get(get_coverage_receipt))
        .route(
            "/api/v1/projects/{project}/snapshots",
            post(upload_snapshot),
        )
        .route(
            "/api/v1/projects/{project}/snapshots/{snapshot}",
            get(get_snapshot),
        )
        .route(
            "/api/v1/projects/{project}/runs",
            post(start_run).get(run_history),
        )
        .route("/api/v1/projects/{project}/runs/{run}", get(get_run))
        .route("/api/v1/projects/{project}/refs/current", get(current_ref))
        .route(
            "/api/v1/projects/{project}/runs/{run}/cancel",
            post(cancel_run),
        )
        .route(
            "/api/v1/projects/{project}/runs/{run}/report",
            get(get_report),
        )
        .route(
            "/api/v1/projects/{project}/runs/{run}/comparison",
            get(get_comparison),
        )
        .route(
            "/api/v1/projects/{project}/runs/{run}/findings",
            get(list_findings),
        )
        .route(
            "/api/v1/projects/{project}/runs/{run}/findings/{finding}",
            get(get_finding),
        )
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .with_state(state.clone())
        .layer(middleware::from_fn_with_state(state, request_boundary))
}

async fn request_boundary(
    State(state): State<HttpState>,
    request: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let Ok(id) = random_id() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let id = RequestId(id);
    let header_value = HeaderValue::from_str(&id.0).expect("request ID is hexadecimal");
    let (mut parts, body) = request.into_parts();
    let mut response = match authorize(&state, &parts, &id).await {
        Ok(auth) => {
            if let Some(auth) = auth {
                parts.extensions.insert(auth);
            }
            if state.stop.load(Ordering::Relaxed) && parts.uri.path() != "/healthz" {
                id.error(StatusCode::SERVICE_UNAVAILABLE, "server_draining")
            } else {
                parts.extensions.insert(id.clone());
                next.run(Request::from_parts(parts, body)).await
            }
        }
        Err(response) => response,
    };
    response.headers_mut().insert("x-request-id", header_value);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    eprintln!(
        "{}",
        json!({"event": "http_finished", "request_id": id.0,
        "status": response.status().as_u16(), "elapsed_ms": started.elapsed().as_millis() as u64})
    );
    response
}

async fn authorize(
    state: &HttpState,
    request: &Parts,
    id: &RequestId,
) -> std::result::Result<Option<AuthContext>, Response> {
    let config = &state.config;
    if !config.trusted_proxy_ips.is_empty()
        && !request
            .extensions
            .get::<SocketAddr>()
            .is_some_and(|peer| config.trusted_proxy_ips.contains(&peer.ip()))
    {
        return Err(id.error(StatusCode::FORBIDDEN, "proxy_required"));
    }
    let headers = &request.headers;
    let host = one_header(headers, header::HOST).ok().flatten();
    let authority = request.uri.authority().map(|authority| authority.as_str());
    if !host.is_some_and(|host| {
        authority.is_none_or(|authority| host.eq_ignore_ascii_case(authority))
            && config
                .allowed_hosts
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(host))
    }) {
        return Err(id.error(StatusCode::BAD_REQUEST, "invalid_host"));
    }
    match one_header(headers, header::ORIGIN) {
        Ok(None) => {}
        Ok(Some(origin))
            if config
                .allowed_origins
                .iter()
                .any(|allowed| allowed == origin) => {}
        _ => return Err(id.error(StatusCode::FORBIDDEN, "invalid_origin")),
    }
    let public_badge = request.uri.path().starts_with("/badges/")
        && matches!(request.method, axum::http::Method::GET | axum::http::Method::HEAD);
    let owner_route = request.uri.path().starts_with("/owner/");
    let webhook = request.uri.path() == GITHUB_WEBHOOK;
    if owner_route || public_badge || webhook {
        let origin = host
            .and_then(|host| reqwest::Url::parse(&format!("https://{host}")).ok())
            .map(|url| url.origin().ascii_serialization());
        if config.trusted_proxy_ips.is_empty()
            || !origin.as_ref().is_some_and(|value| config.allowed_origins.contains(value))
        {
            return Err(id.error(StatusCode::FORBIDDEN, if webhook {
                "github_https_required"
            } else if owner_route {
                "owner_https_required"
            } else {
                "badge_https_required"
            }));
        }
        if owner_route && request.method == axum::http::Method::POST
            && one_header(headers, header::ORIGIN).ok().flatten() != origin.as_deref()
        {
            return Err(id.error(StatusCode::FORBIDDEN, "invalid_origin"));
        }
        return Ok(None);
    }
    if matches!(request.uri.path(), "/healthz" | "/readyz" | "/api/v1/openapi.json") {
        return Ok(None);
    }
    let token = one_header(headers, header::AUTHORIZATION)
        .ok()
        .flatten()
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token);
    if let Some(token) = token {
        match state.store.authenticate(token).await {
            Ok(Some(auth)) => return Ok(Some(auth)),
            Ok(None) => {}
            Err(_) => return Err(id.storage_unavailable()),
        }
    }
    let mut response = id.error(StatusCode::UNAUTHORIZED, "invalid_token");
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    Err(response)
}

fn one_header(headers: &HeaderMap, name: HeaderName) -> std::result::Result<Option<&str>, ()> {
    let mut values = headers.get_all(name).iter();
    let first = values
        .next()
        .map(|value| value.to_str().map_err(|_| ()))
        .transpose()?;
    if values.next().is_some() {
        return Err(());
    }
    Ok(first)
}

async fn github_webhook(
    State(state): State<HttpState>, Extension(id): Extension<RequestId>, request: Request,
) -> Response {
    const INVALID: Error = Error("invalid_github_payload");
    const TOO_LARGE: Error = Error("github_payload_too_large");
    const TIMEOUT: Error = Error("github_payload_timeout");
    const SIGNATURE: Error = Error("invalid_github_signature");

    let (Some(inbox), Some(config)) = (&state.github_inbox, &state.config.github) else {
        return id.error(StatusCode::NOT_FOUND, "github_app_unconfigured");
    };
    let (parts, body) = request.into_parts();
    let field = |name| one_header(&parts.headers, HeaderName::from_static(name)).ok().flatten();
    let event = field("x-github-event").filter(|event| (1..=64).contains(&event.len())
        && event.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'));
    let delivery = field("x-github-delivery").filter(|value| valid_delivery(value));
    let signature = field("x-hub-signature-256").and_then(|value| value.strip_prefix("sha256="))
        .filter(|value| crate::application::auth::is_hex(value, 64));
    let (Some(event), Some(delivery), Some(signature)) = (event, delivery, signature) else {
        return id.error(StatusCode::BAD_REQUEST, "invalid_github_headers");
    };
    if body.size_hint().lower() > GITHUB_BODY_LIMIT as u64 {
        return id.error(StatusCode::PAYLOAD_TOO_LARGE, TOO_LARGE.0);
    }
    let Ok(_body_slot) = state.github_reads.try_acquire() else {
        return id.storage_unavailable();
    };
    let secret_file = config.webhook_secret_file.clone();
    let signature = signature.to_owned();
    let work_event = event.to_owned();
    let received = receive_upload(body, ReceiveLimits {
        max_bytes: GITHUB_BODY_LIMIT, total: Duration::from_secs(15), idle: Duration::from_secs(3),
        invalid: INVALID, too_large: TOO_LARGE, timed_out: TIMEOUT,
    }, move |mut reader, _| {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).map_err(|_| INVALID)?;
        let mut secret = Vec::new();
        super::server_config::private_file(&secret_file).map_err(|_| Error("github_secret_unavailable"))?
            .take(16 * 1024 + 1).read_to_end(&mut secret).map_err(|_| Error("github_secret_unavailable"))?;
        let key = secret.strip_suffix(b"\n").unwrap_or(&secret);
        let key = key.strip_suffix(b"\r").unwrap_or(key);
        if key.is_empty() || key.len() > 16 * 1024 {
            return Err(Error("github_secret_unavailable"));
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC supports variable-length keys");
        mac.update(&bytes);
        let expected = crate::hex(&mac.finalize().into_bytes());
        if !bool::from(expected.as_bytes().ct_eq(signature.as_bytes())) {
            return Err(SIGNATURE);
        }
        Ok((Sha256::digest(&bytes), github::Delivery::normalize(&work_event, &bytes)))
    }).await;
    let (hash, work) = match received {
        Ok(result) => result,
        Err(error) if error.0 == TOO_LARGE.0 => return id.error(StatusCode::PAYLOAD_TOO_LARGE, error.0),
        Err(error) if error.0 == TIMEOUT.0 => return id.error(StatusCode::REQUEST_TIMEOUT, error.0),
        Err(error) if error.0 == INVALID.0 => return id.error(StatusCode::BAD_REQUEST, error.0),
        Err(error) if error.0 == SIGNATURE.0 => return id.error(StatusCode::UNAUTHORIZED, error.0),
        Err(_) => return id.storage_unavailable(),
    };
    match inbox.receive(config.app_id, delivery, event, &hash, work).await {
        Ok(receipt) => StatusCode::from_u16(receipt).expect("stored 2xx status is constrained").into_response(),
        Err(error) if error.0 == github::COLLISION.0 => id.error(StatusCode::CONFLICT, error.0),
        Err(error) if error.0 == github::WORK_TOO_LARGE.0 => id.error(StatusCode::PAYLOAD_TOO_LARGE, error.0),
        Err(error) if error.0 == github::INVALID_PAYLOAD.0 => id.error(StatusCode::BAD_REQUEST, error.0),
        Err(error) if error.0 == github::INBOX_FULL.0 => {
            let mut response = id.error(StatusCode::SERVICE_UNAVAILABLE, error.0);
            response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
            response
        }
        Err(_) => id.storage_unavailable(),
    }
}

fn valid_delivery(value: &str) -> bool {
    value.len() == 36 && value.bytes().enumerate().all(|(index, byte)| {
        if matches!(index, 8 | 13 | 18 | 23) { byte == b'-' }
        else { byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) }
    })
}

async fn openapi() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/json")],
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/openapi.json")),
    )
}

async fn ready(State(state): State<HttpState>, Extension(id): Extension<RequestId>) -> Response {
    let Ok(mut cache) = state.runtime_ready.try_lock() else {
        return id.error(StatusCode::SERVICE_UNAVAILABLE, "runtime_check_busy");
    };
    if state.snapshots.ready().await.is_err() {
        return id.storage_unavailable();
    }
    let runtime = match *cache {
        Some((checked, result)) if checked.elapsed() < Duration::from_secs(1) => result,
        _ => {
            let result = runtime_probe(state.clone()).await;
            *cache = Some((Instant::now(), result));
            result
        }
    };
    if runtime.is_err() {
        return id.error(StatusCode::SERVICE_UNAVAILABLE, "runtime_unavailable");
    }
    Json(json!({ "status": "ready" })).into_response()
}

async fn runtime_probe(state: HttpState) -> Result<()> {
    blocking(move || check_runtime(&state.snapshots, &state.config, &state.stop)).await
}

pub(super) fn owner_runtime_status(state: &HttpState) -> Option<Result<()>> {
    let Ok(mut cache) = state.runtime_ready.clone().try_lock_owned() else {
        return None;
    };
    if let Some((checked, result)) = *cache
        && checked.elapsed() < Duration::from_secs(10)
    {
        return Some(result);
    }
    let state = state.clone();
    tokio::spawn(async move {
        let result = match state.snapshots.ready().await {
            Ok(()) => runtime_probe(state).await,
            Err(error) => Err(error),
        };
        *cache = Some((Instant::now(), result));
    });
    None
}

fn check_runtime(
    storage: &SnapshotStorage,
    config: &ServerConfig,
    stop: &AtomicBool,
) -> Result<()> {
    execution::probe_boundary(&storage.work, stop).inspect_err(|error| {
        eprintln!(
            "{}",
            json!({"event": "runtime_unavailable", "stage": "sandbox", "reason": error.0})
        );
    })?;
    let workspace = Workspace::for_remote(
        "readiness".into(),
        "readiness",
        &storage.work,
        &storage.work,
        &config.tool_dir,
        config.finding_retention,
    )?;
    let runtime = Runtime {
        workspace: &workspace,
        stop,
    };
    let mut outcome = Ok(());
    for (tool, result) in analyzers::check_installation(&runtime) {
        if let Err(error) = result {
            eprintln!(
                "{}",
                json!({"event": "runtime_unavailable", "stage": "tools", "tool_id": tool, "reason": error.0})
            );
            outcome = Err(error);
        }
    }
    outcome
}

async fn start_run(
    State(state): State<HttpState>,
    Extension(auth): Extension<AuthContext>,
    Extension(id): Extension<RequestId>,
    Path(project): Path<String>,
    request: Request,
) -> Response {
    if let Err(response) = scope_for(&auth, &id, &project, Scope::RunStart) {
        return response;
    }
    if one_header(request.headers(), header::CONTENT_TYPE) != Ok(Some("application/json")) {
        return id.error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "run_content_type");
    }
    let Ok(Some(key)) = one_header(
        request.headers(),
        HeaderName::from_static("idempotency-key"),
    ) else {
        return id.error(StatusCode::BAD_REQUEST, "invalid_idempotency_key");
    };
    let key = key.to_owned();
    let body =
        match time::timeout(Duration::from_secs(5), to_bytes(request.into_body(), 8192)).await {
            Ok(Ok(body)) => body,
            Ok(Err(_)) => return id.error(StatusCode::PAYLOAD_TOO_LARGE, "run_body_limit"),
            Err(_) => return id.error(StatusCode::REQUEST_TIMEOUT, "run_body_timed_out"),
        };
    let Ok(start) = serde_json::from_slice::<StartRun>(&body) else {
        return id.error(StatusCode::BAD_REQUEST, "invalid_run_request");
    };
    // A disconnect cannot interrupt the admission transaction after validation.
    let result = tokio::spawn(async move {
        remote::start(
            &state.snapshots,
            state.config,
            state.stop,
            &auth,
            &key,
            &start,
        )
        .await
    })
    .await;
    match result {
        Ok(Ok(run_id)) => {
            let location = format!("/api/v1/projects/{project}/runs/{run_id}");
            (
                StatusCode::ACCEPTED,
                [(header::LOCATION, location)],
                Json(json!({"run_id": run_id})),
            )
                .into_response()
        }
        Ok(Err(error)) => run_error(&id, error),
        Err(_) => id.storage_unavailable(),
    }
}

async fn get_run(
    State(state): State<HttpState>,
    Extension(auth): Extension<AuthContext>,
    Extension(id): Extension<RequestId>,
    Path((project, run)): Path<(String, String)>,
) -> Response {
    if let Err(response) = scope_for(&auth, &id, &project, Scope::RunRead) {
        return response;
    }
    match state.snapshots.run(&auth, &run).await {
        Ok(run) => Json(run).into_response(),
        Err(error) => run_error(&id, error),
    }
}

async fn run_history(
    State(state): State<HttpState>,
    Extension(auth): Extension<AuthContext>,
    Extension(id): Extension<RequestId>,
    Path(project): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    if let Err(response) = scope_for(&auth, &id, &project, Scope::RunRead) {
        return response;
    }
    let parse = || {
        let parameters = query.as_deref()?.trim();
        if parameters.len() > 1024 {
            return None;
        }
        let url = reqwest::Url::parse(&format!("http://localhost/?{parameters}")).ok()?;
        if url.fragment().is_some() {
            return None;
        }
        let (mut git_ref, mut cursor, mut limit) = (None, None, None);
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "ref" if git_ref.is_none() => git_ref = Some(value.into_owned()),
                "cursor" if cursor.is_none() => cursor = Some(value.into_owned()),
                "limit" if limit.is_none() => {
                    limit = Some(
                        value
                            .parse::<usize>()
                            .ok()
                            .filter(|value| (1..=100).contains(value))?,
                    )
                }
                _ => return None,
            }
        }
        Some((git_ref?, cursor, limit.unwrap_or(20)))
    };
    let Some((git_ref, cursor, limit)) = parse() else {
        return id.error(StatusCode::BAD_REQUEST, "invalid_run_history_query");
    };
    match state
        .snapshots
        .run_history(&auth, &git_ref, cursor.as_deref(), limit)
        .await
    {
        Ok((runs, next_cursor)) => {
            Json(json!({"runs": runs, "next_cursor": next_cursor})).into_response()
        }
        Err(error) => run_error(&id, error),
    }
}

async fn current_ref(
    State(state): State<HttpState>,
    Extension(auth): Extension<AuthContext>,
    Extension(id): Extension<RequestId>,
    Path(project): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    if let Err(response) = scope_for(&auth, &id, &project, Scope::RunRead) {
        return response;
    }
    let parse = || {
        let query = query.as_deref().filter(|value| value.len() <= 1024)?;
        let url = reqwest::Url::parse(&format!("http://localhost/?{query}")).ok()?;
        let mut pairs = url.query_pairs();
        let (key, value) = pairs.next()?;
        (key == "ref" && !value.is_empty() && pairs.next().is_none() && url.fragment().is_none())
            .then(|| value.into_owned())
    };
    let Some(git_ref) = parse() else {
        return id.error(StatusCode::BAD_REQUEST, "invalid_current_ref_query");
    };
    match state.snapshots.current_ref(&auth, &git_ref).await {
        Ok(current) => Json(current).into_response(),
        Err(error) => run_error(&id, error),
    }
}

async fn cancel_run(
    State(state): State<HttpState>,
    Extension(auth): Extension<AuthContext>,
    Extension(id): Extension<RequestId>,
    Path((project, run)): Path<(String, String)>,
) -> Response {
    if let Err(response) = scope_for(&auth, &id, &project, Scope::RunCancel) {
        return response;
    }
    match state.snapshots.cancel(&auth, &run).await {
        Ok((run, accepted)) => {
            let status = if accepted {
                StatusCode::ACCEPTED
            } else {
                StatusCode::OK
            };
            eprintln!(
                "{}",
                json!({"event": "cancel_finished", "request_id": id.0,
                "run_id": run.run_id, "state": run.state, "attempt": run.attempt})
            );
            (status, Json(run)).into_response()
        }
        Err(error) => {
            state.snapshots.note_failure(error);
            run_error(&id, error)
        }
    }
}

async fn get_report(
    State(state): State<HttpState>,
    Extension(auth): Extension<AuthContext>,
    Extension(id): Extension<RequestId>,
    Path((project, run)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    if let Err(response) = scope_for(&auth, &id, &project, Scope::RunRead) {
        return response;
    }
    let result = match query.as_deref() {
        None | Some("") => state.snapshots.report(&auth, &run).await,
        Some(query) => match query.strip_prefix("assessment=") {
            Some(assessment) => state.snapshots.report_with_assessment(&auth, &run, assessment).await,
            None => Err(Error("invalid_assessment_id")),
        },
    };
    match result {
        Ok(report) => (
            [(header::CONTENT_TYPE, "application/json")],
            Bytes::from_owner(report.body),
        )
            .into_response(),
        Err(error) => run_error(&id, error),
    }
}

async fn get_comparison(
    State(state): State<HttpState>,
    Extension(auth): Extension<AuthContext>,
    Extension(id): Extension<RequestId>,
    Path((project, run)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    if let Err(response) = scope_for(&auth, &id, &project, Scope::RunRead) {
        return response;
    }
    let parse = || {
        let query = query.as_deref().unwrap_or_default();
        if query.len() > 384 { return None; }
        let url = reqwest::Url::parse(&format!("http://localhost/?{query}")).ok()?;
        if url.fragment().is_some() { return None; }
        let (mut baseline, mut assessment, mut cursor) = (None, None, None);
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "baseline" if baseline.is_none() => baseline = Some(value.into_owned()),
                "assessment" if assessment.is_none() => assessment = Some(value.into_owned()),
                "cursor" if cursor.is_none() => cursor = Some(value.into_owned()),
                _ => return None,
            }
        }
        Some((baseline, assessment, cursor))
    };
    let Some((baseline, assessment, cursor)) = parse() else {
        return run_error(&id, Error("invalid_comparison_query"));
    };
    match comparison_for(&state, &auth, &run, baseline.as_deref(), assessment.as_deref(), cursor.as_deref()).await {
        Ok(page) => Json(page).into_response(),
        Err(error) => run_error(&id, error),
    }
}

pub(crate) async fn comparison_for(
    state: &HttpState, auth: &AuthContext, run: &str, baseline: Option<&str>,
    assessment: Option<&str>, cursor: Option<&str>,
) -> Result<Value> {
    use crate::application::auth::is_hex;
    if !is_hex(run, 32) || baseline.is_some_and(|value| !is_hex(value, 32)) {
        return Err(Error("run_not_found"));
    }
    if assessment.is_some_and(|value| !is_hex(value, 64)) {
        return Err(Error("invalid_assessment_id"));
    }
    let scope = crate::digest_parts(&[auth.generation.as_bytes(), auth.token_id.as_bytes()]);
    let binding = ComparisonPages::binding(&scope, run, baseline, assessment);
    let offset = state.comparison_pages.lock().map_err(|_| Error("storage_unavailable"))?
        .offset(&binding, cursor)?;
    let _permit = state.comparison_reads.try_acquire().map_err(|_| Error("results_busy"))?;
    let pair = state.snapshots.compare_reports(auth, run, baseline, assessment, offset).await?;
    state.comparison_pages.lock().map_err(|_| Error("storage_unavailable"))?
        .page(binding, offset, pair)
}

async fn list_findings(
    State(state): State<HttpState>,
    Extension(auth): Extension<AuthContext>,
    Extension(id): Extension<RequestId>,
    Path((project, run)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    if let Err(response) = scope_for(&auth, &id, &project, Scope::RunRead) {
        return response;
    }
    let (limit, cursor, advisory_only) = match finding_page(query.as_deref()) {
        Ok(paging) => paging,
        Err(error) => return run_error(&id, error),
    };
    match finding_page_for(&state, &auth, &run, limit, cursor, advisory_only).await {
        Ok(page) => Json(page).into_response(),
        Err(error) => run_error(&id, error),
    }
}

pub(crate) async fn finding_page_for(
    state: &HttpState,
    auth: &AuthContext,
    run: &str,
    limit: usize,
    cursor: Option<String>,
    advisory_only: bool,
) -> Result<Value> {
    if cursor.as_ref().is_some_and(|value| !crate::application::auth::is_hex(value, 32)) {
        return Err(Error("invalid_cursor"));
    }
    let report = state.snapshots.report(auth, run).await?;
    let scope = WorkspaceKey::new(&auth.project_id, &auth.generation, &auth.token_id);
    let cursors = state.cursors.clone();
    blocking(move || {
        let report = report;
        cursors
            .lock()
            .map_err(|_| Error("storage_unavailable"))?
            .page_filtered(
                &scope,
                &report.report,
                limit,
                cursor.as_deref(),
                advisory_only,
                finding_fits,
            )
    })
    .await
}

async fn get_finding(
    State(state): State<HttpState>,
    Extension(auth): Extension<AuthContext>,
    Extension(id): Extension<RequestId>,
    Path((project, run, finding)): Path<(String, String, String)>,
) -> Response {
    if let Err(response) = scope_for(&auth, &id, &project, Scope::RunRead) {
        return response;
    }
    match finding_detail_for(&state, &auth, &run, finding).await {
        Ok(detail) => Json(detail).into_response(),
        Err(error) => run_error(&id, error),
    }
}

pub(crate) async fn finding_detail_for(
    state: &HttpState,
    auth: &AuthContext,
    run: &str,
    finding: String,
) -> Result<Value> {
    let report = state.snapshots.report(auth, run).await?;
    blocking(move || {
        let report = report;
        let detail = findings::detail(&report.report, &finding)?;
        if !finding_fits(&detail) {
            return Err(Error("finding_response_too_large"));
        }
        Ok(detail)
    })
    .await
}

fn finding_page(query: Option<&str>) -> Result<(usize, Option<String>, bool)> {
    let mut limit = None;
    let mut cursor = None;
    let mut advisories = None;
    for pair in query
        .filter(|query| !query.is_empty())
        .into_iter()
        .flat_map(|query| query.split('&'))
    {
        let (key, value) = pair.split_once('=').ok_or(Error("invalid_finding_page"))?;
        match key {
            "limit" if limit.is_none() => {
                limit = Some(
                    value
                        .parse::<usize>()
                        .ok()
                        .filter(|n| (1..=findings::MAX_PAGE).contains(n))
                        .ok_or(Error("invalid_limit"))?,
                );
            }
            "cursor" if cursor.is_none() && crate::application::auth::is_hex(value, 32) => {
                cursor = Some(value.to_owned());
            }
            "cursor" => return Err(Error("invalid_cursor")),
            "advisories" if advisories.is_none() => {
                advisories = Some(value.parse::<bool>().map_err(|_| Error("invalid_finding_page"))?);
            }
            _ => return Err(Error("invalid_finding_page")),
        }
    }
    Ok((limit.unwrap_or(findings::DEFAULT_PAGE), cursor, advisories.unwrap_or(false)))
}

fn finding_fits(payload: &serde_json::Value) -> bool {
    // Use the shared wire budget so stdio can relay a whole page with its cursor.
    crate::mcp::fits(payload)
}

fn run_error(id: &RequestId, error: Error) -> Response {
    match error.0 {
        "snapshot_not_found" | "run_not_found" | "finding_not_found" | "project_not_found"
        | "git_ref_not_found" | "assessment_not_found" | "baseline_unavailable" => id.error(StatusCode::NOT_FOUND, error.0),
        "invalid_token" => id.error(StatusCode::UNAUTHORIZED, error.0),
        "invalid_idempotency_key"
        | "invalid_git_ref"
        | "invalid_run_profile"
        | "invalid_run_request"
        | "invalid_repo_policy"
        | "invalid_limit"
        | "invalid_cursor"
        | "invalid_finding_page" | "invalid_assessment_id" | "invalid_comparison_query"
        | "invalid_comparison_offset" => id.error(StatusCode::BAD_REQUEST, error.0),
        "idempotency_conflict" | "result_not_ready" | "finding_retention_mismatch" | "comparison_evidence_unavailable"
        | "baseline_revision_conflict" | "git_ref_authorization_changed" => {
            id.error(StatusCode::CONFLICT, error.0)
        }
        "finding_response_too_large" => id.error(StatusCode::PAYLOAD_TOO_LARGE, error.0),
        "git_source_limit" => id.error(StatusCode::PAYLOAD_TOO_LARGE, error.0),
        "git_fetch_failed" => id.error(StatusCode::BAD_GATEWAY, error.0),
        "git_fetch_timeout" => id.error(StatusCode::GATEWAY_TIMEOUT, error.0),
        "git_destination_denied" => id.error(StatusCode::FORBIDDEN, error.0),
        "queue_full" | "storage_quota" | "results_busy" | "git_acquisition_busy" => (
            [(header::RETRY_AFTER, "5")],
            id.error(StatusCode::TOO_MANY_REQUESTS, error.0),
        )
            .into_response(),
        _ => id.storage_unavailable(),
    }
}

async fn upload_coverage(
    State(state): State<HttpState>,
    Extension(auth): Extension<AuthContext>,
    Extension(id): Extension<RequestId>,
    Path(project): Path<String>,
    request: Request,
) -> Response {
    if let Err(response) = scope_for(&auth, &id, &project, Scope::CoverageWrite) {
        return response;
    }
    let (parts, body) = request.into_parts();
    let (upload, digest) = match coverage_metadata(&parts.headers, &id) {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };
    let permit = match state.coverage.admit(&auth, &upload).await {
        Ok(permit) => permit,
        Err(error) => return coverage_error(&id, error),
    };
    let digest = digest.to_owned();
    let limits = &state.config.limits;
    let staged = receive_upload(body, ReceiveLimits {
        max_bytes: upload.byte_length,
        total: Duration::from_secs(u64::from(limits.upload_timeout_secs)),
        idle: Duration::from_secs(u64::from(limits.upload_idle_secs)),
        invalid: coverage::LENGTH_MISMATCH,
        too_large: coverage::LENGTH_MISMATCH,
        timed_out: coverage::TIMED_OUT,
    }, move |reader, _| permit.stage(reader, &digest)).await;
    let staged = match staged {
        Ok(staged) => staged,
        Err(error) => return coverage_error(&id, error),
    };
    match state.coverage.upload(&auth, upload, staged).await {
        Ok(receipt) => (StatusCode::ACCEPTED, Json(receipt)).into_response(),
        Err(error) => coverage_error(&id, error),
    }
}

async fn get_coverage_receipt(
    State(state): State<HttpState>,
    Extension(auth): Extension<AuthContext>,
    Extension(id): Extension<RequestId>,
    Path((project, receipt)): Path<(String, String)>,
) -> Response {
    if let Err(response) = scope_for(&auth, &id, &project, Scope::CoverageWrite) {
        return response;
    }
    if !crate::application::auth::is_hex(&receipt, 32) {
        return coverage_error(&id, coverage::RECEIPT_NOT_FOUND);
    }
    match state.coverage.receipt(&auth, &receipt).await {
        Ok(receipt) => Json(receipt).into_response(),
        Err(error) => coverage_error(&id, error),
    }
}

fn coverage_metadata<'a>(
    headers: &'a HeaderMap,
    id: &RequestId,
) -> std::result::Result<(coverage::Upload, &'a str), Response> {
    let invalid = || id.error(StatusCode::BAD_REQUEST, "invalid_coverage_metadata");
    let optional = |name| one_header(headers, HeaderName::from_static(name)).map_err(|_| invalid());
    let required = |name, max| {
        optional(name)?.filter(|value| {
            !value.is_empty() && value.len() <= max && value.bytes().all(|b| {
                b.is_ascii_alphanumeric() || b"._-/:+@".contains(&b)
            })
        }).map(str::to_owned).ok_or_else(invalid)
    };
    let format = match optional("content-type")? {
        Some("text/plain") => "lcov",
        Some("application/xml") => "cobertura",
        _ => return Err(id.error(StatusCode::BAD_REQUEST, "invalid_coverage_media_type")),
    };
    if optional("content-encoding")?.is_some() || optional("transfer-encoding")?.is_some() {
        return Err(id.error(StatusCode::BAD_REQUEST, "invalid_coverage_encoding"));
    }
    let byte_length = optional("content-length")?
        .filter(|value| value.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|length| *length > 0)
        .ok_or_else(|| coverage_error(id, coverage::LENGTH_MISMATCH))?;
    if byte_length > coverage::MAX_BYTES {
        return Err(coverage_error(id, coverage::TOO_LARGE));
    }
    let digest = optional("digest")?.and_then(|value| value.strip_prefix("sha-256="))
        .filter(|digest| match digest.as_bytes() {
            [base64 @ .., last, b'='] if base64.len() == 42 => {
                b"AEIMQUYcgkosw048".contains(last)
                    && base64.iter().all(|b| b.is_ascii_alphanumeric() || b"+/".contains(b))
            }
            _ => false,
        }).ok_or_else(|| id.error(StatusCode::BAD_REQUEST, "invalid_coverage_digest"))?;
    let claimed_sha = optional("x-knotfox-sha")?.map(str::to_owned);
    let snapshot_digest = optional("x-knotfox-snapshot-digest")?.map(str::to_owned);
    let is_hex = crate::application::auth::is_hex;
    if (claimed_sha.is_none() && snapshot_digest.is_none())
        || claimed_sha.as_ref().is_some_and(|value| !is_hex(value, 40) && !is_hex(value, 64))
        || snapshot_digest.as_ref().is_some_and(|value| !is_hex(value, 64))
    {
        return Err(id.error(StatusCode::BAD_REQUEST, "invalid_coverage_identity"));
    }
    let expected_revision = optional("x-knotfox-expected-revision")?
        .map(|value| {
            value.parse::<i64>().ok()
                .filter(|revision| *revision > 0 && value.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(invalid)
        })
        .transpose()?;
    let idempotency_key = optional("idempotency-key")?
        .filter(|key| !key.is_empty() && key.len() <= 128 && key.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or_else(invalid)?;
    Ok((coverage::Upload {
        idempotency_key: idempotency_key.to_owned(),
        format,
        byte_length,
        claimed_sha,
        snapshot_digest,
        declared_scope: required("x-knotfox-scope", 128)?,
        producer: required("x-knotfox-producer", 64)?,
        producer_version: required("x-knotfox-producer-version", 64)?,
        ci_ref: required("x-knotfox-ci-ref", 256)?,
        expected_revision,
    }, digest))
}

fn coverage_error(id: &RequestId, error: Error) -> Response {
    let status = match error.0 {
        "invalid_token" => StatusCode::UNAUTHORIZED,
        "coverage_receipt_not_found" => StatusCode::NOT_FOUND,
        "coverage_idempotency_conflict" => StatusCode::CONFLICT,
        "coverage_length_mismatch" | "coverage_upload_timeout" => StatusCode::BAD_REQUEST,
        "coverage_too_large" => StatusCode::PAYLOAD_TOO_LARGE,
        "coverage_digest_mismatch" => StatusCode::UNPROCESSABLE_ENTITY,
        "coverage_upload_busy" | "coverage_quota" => StatusCode::TOO_MANY_REQUESTS,
        _ => return id.storage_unavailable(),
    };
    let mut response = id.error(status, error.0);
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    if status == StatusCode::TOO_MANY_REQUESTS {
        response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    }
    response
}

async fn upload_snapshot(
    State(state): State<HttpState>,
    Extension(auth): Extension<AuthContext>,
    Extension(id): Extension<RequestId>,
    Path(project): Path<String>,
    request: Request,
) -> Response {
    if let Err(response) = scope_for(&auth, &id, &project, Scope::SnapshotWrite) {
        return response;
    }
    if one_header(request.headers(), header::CONTENT_TYPE)
        != Ok(Some(snapshot_upload::CONTENT_TYPE))
    {
        return id.error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "snapshot_content_type");
    }
    if request.body().size_hint().lower() > snapshot_upload::MAX_WIRE as u64 {
        return snapshot_error(&id, snapshot_upload::TOO_LARGE);
    }
    let permit = match state.snapshots.admit(&auth).await {
        Ok(permit) => permit,
        Err(error) => return snapshot_error(&id, error),
    };
    let limits = &state.config.limits;
    let staged = match receive_snapshot(
        state.snapshots.staging.clone(),
        request.into_body(),
        Duration::from_secs(limits.upload_timeout_secs.into()),
        Duration::from_secs(limits.upload_idle_secs.into()),
        permit.clone(),
    )
    .await
    {
        Ok(staged) => staged,
        Err(error) => {
            state.snapshots.note_failure(error);
            return snapshot_error(&id, error);
        }
    };
    let reply = snapshot_meta(None, &staged.header);
    let storage = state.snapshots.clone();
    // Once the complete validated body is available, a disconnected requester cannot cancel publication.
    let result = tokio::spawn(async move {
        let result = storage.publish(permit, staged, auth).await;
        if let Err(error) = result {
            storage.note_failure(error);
        }
        result
    })
    .await;
    match result {
        Ok(Ok(record)) => {
            let mut reply = reply;
            reply["snapshot_id"] = json!(record.id);
            (StatusCode::CREATED, Json(reply)).into_response()
        }
        Ok(Err(error)) => snapshot_error(&id, error),
        Err(_) => id.storage_unavailable(),
    }
}

async fn get_snapshot(
    State(state): State<HttpState>,
    Extension(auth): Extension<AuthContext>,
    Extension(id): Extension<RequestId>,
    Path((project, snapshot)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    if let Err(response) = scope_for(&auth, &id, &project, Scope::ProjectRead) {
        return response;
    }
    let Some((offset, limit)) = snapshot_page(query.as_deref()) else {
        return id.error(StatusCode::BAD_REQUEST, "invalid_page");
    };
    let record = match state.snapshots.snapshot(&auth, &snapshot).await {
        Ok(record) => record,
        Err(error) => return snapshot_error(&id, error),
    };
    let header = match state.snapshots.header(&record).await {
        Ok(header) => header,
        Err(error) => return snapshot_error(&id, error),
    };
    let mut reply = snapshot_meta(Some(&record), &header);
    match state.snapshots.snapshot_proof(&auth, &record).await {
        Ok(Some(proof)) => {
            reply["provenance"]["source_sha"] = json!("verified_for_scope");
            reply["provenance"]["git"] = json!(proof);
        }
        Ok(None) => {}
        Err(error) => return snapshot_error(&id, error),
    }
    let count = header.scope.manifest.len();
    let from = offset.min(count);
    let until = (offset + limit).min(count);
    reply["manifest"] = json!(header.scope.manifest[from..until]);
    reply["next_offset"] = json!((until < count).then_some(until));
    Json(reply).into_response()
}

fn snapshot_page(query: Option<&str>) -> Option<(usize, usize)> {
    let (mut offset, mut limit) = (None, None);
    if let Some(query) = query {
        for pair in query.split('&') {
            let (name, value) = pair.split_once('=')?;
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let value: usize = value.parse().ok()?;
            match name {
                "offset" if offset.is_none() && value <= crate::sources::MAX_PATHS => {
                    offset = Some(value)
                }
                "limit" if limit.is_none() && (1..=100).contains(&value) => limit = Some(value),
                _ => return None,
            }
        }
    }
    Some((offset.unwrap_or(0), limit.unwrap_or(100)))
}

fn snapshot_meta(record: Option<&SnapshotRecord>, header: &Header) -> serde_json::Value {
    json!({
        "snapshot_id": record.map(|record| &record.id),
        "snapshot_digest": header.snapshot_digest,
        "base": header.base,
        "dirty": header.dirty,
        "scope": {
            "language": header.scope.language,
            "analyzed_files": header.scope.analyzed_files,
            "analyzed_bytes": header.scope.analyzed_bytes,
            "exclusions": header.scope.exclusions,
            "manifest_version": header.scope.manifest_version,
        },
        "provenance": {"source": "uploaded_snapshot", "source_sha": "claimed"},
    })
}

fn scope_for(
    auth: &AuthContext,
    id: &RequestId,
    project: &str,
    scope: Scope,
) -> std::result::Result<(), Response> {
    if project != auth.project_id {
        return Err(id.error(StatusCode::NOT_FOUND, "project_not_found"));
    }
    if !auth.permits(scope) {
        return Err(id.error(StatusCode::FORBIDDEN, "scope_required"));
    }
    Ok(())
}

fn snapshot_error(id: &RequestId, error: Error) -> Response {
    match error.0 {
        "invalid_snapshot" | "invalid_snapshot_manifest" => {
            id.error(StatusCode::BAD_REQUEST, "invalid_snapshot")
        }
        "snapshot_limit" => id.error(StatusCode::PAYLOAD_TOO_LARGE, error.0),
        "snapshot_not_found" => id.error(StatusCode::NOT_FOUND, error.0),
        "invalid_token" => id.error(StatusCode::UNAUTHORIZED, error.0),
        "upload_timed_out" => id.error(StatusCode::REQUEST_TIMEOUT, error.0),
        "upload_busy" => {
            let mut reply = id.error(StatusCode::TOO_MANY_REQUESTS, error.0);
            reply
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
            reply
        }
        _ => id.storage_unavailable(),
    }
}

struct BodyReader {
    chunks: mpsc::Receiver<Option<Bytes>>,
    current: Bytes,
    ended: bool,
}

impl Read for BodyReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() || self.ended {
            return Ok(0);
        }
        while self.current.is_empty() {
            match self.chunks.blocking_recv() {
                Some(Some(bytes)) => self.current = bytes,
                Some(None) => {
                    self.ended = true;
                    return Ok(0);
                }
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
        let size = buffer.len().min(self.current.len());
        buffer[..size].copy_from_slice(&self.current.split_to(size));
        Ok(size)
    }
}

async fn receive_snapshot(
    stage: std::path::PathBuf,
    body: Body,
    total: Duration,
    idle: Duration,
    permit: Arc<UploadPermit>,
) -> Result<Staged> {
    receive_upload(body, ReceiveLimits {
        max_bytes: snapshot_upload::MAX_WIRE,
        total,
        idle,
        invalid: snapshot_upload::INVALID,
        too_large: snapshot_upload::TOO_LARGE,
        timed_out: snapshot_upload::TIMED_OUT,
    }, move |reader, deadline| {
        snapshot_upload::stage(&stage, reader, deadline, |entries| permit.reserve_metadata_blocks(entries))
    }).await
}

struct ReceiveLimits {
    max_bytes: usize,
    total: Duration,
    idle: Duration,
    invalid: Error,
    too_large: Error,
    timed_out: Error,
}

async fn receive_upload<T: Send + 'static>(
    mut body: Body,
    limits: ReceiveLimits,
    stage: impl FnOnce(BodyReader, Instant) -> Result<T> + Send + 'static,
) -> Result<T> {
    let (send, chunks) = mpsc::channel(2);
    let started = time::Instant::now();
    let mut prepare = std::pin::pin!(blocking(move || {
        stage(BodyReader { chunks, current: Bytes::new(), ended: false }, (started + limits.total).into_std())
    }));
    let mut progress = started;
    let mut seen = 0;
    let pump = async move {
        loop {
            let deadline = (started + limits.total).min(progress + limits.idle);
            let frame =
                time::timeout_at(deadline, poll_fn(|ctx| Pin::new(&mut body).poll_frame(ctx)))
                    .await
                    .map_err(|_| limits.timed_out)?;
            let Some(frame) = frame else {
                let _ = time::timeout_at(deadline, send.send(None))
                    .await
                    .map_err(|_| limits.timed_out)?;
                return Ok(());
            };
            let frame = frame.map_err(|_| limits.invalid)?;
            let Ok(bytes) = frame.into_data() else {
                return Err(limits.invalid);
            };
            if bytes.is_empty() {
                continue;
            }
            seen += bytes.len();
            if seen > limits.max_bytes {
                return Err(limits.too_large);
            }
            progress = time::Instant::now();
            let next_deadline = (started + limits.total).min(progress + limits.idle);
            if time::timeout_at(next_deadline, send.send(Some(bytes)))
                .await
                .map_err(|_| limits.timed_out)?
                .is_err()
            {
                return Ok(());
            }
        }
    };
    tokio::select! {
        outcome = &mut prepare => outcome,
        received = pump => {
            let outcome = prepare.await;
            received?;
            outcome
        }
    }
}

async fn projects(
    State(state): State<HttpState>,
    Extension(auth): Extension<AuthContext>,
    Extension(id): Extension<RequestId>,
) -> Response {
    match project_for(&state, &auth, &id, None).await {
        Ok(project) => Json(json!({ "projects": [project] })).into_response(),
        Err(response) => response,
    }
}

async fn project(
    State(state): State<HttpState>,
    Extension(auth): Extension<AuthContext>,
    Extension(id): Extension<RequestId>,
    Path(project): Path<String>,
) -> Response {
    match project_for(&state, &auth, &id, Some(&project)).await {
        Ok(project) => Json(project).into_response(),
        Err(response) => response,
    }
}

async fn project_for(
    state: &HttpState,
    auth: &AuthContext,
    id: &RequestId,
    project: Option<&str>,
) -> std::result::Result<crate::application::auth::Project, Response> {
    if project.is_some_and(|project| project != auth.project_id) {
        return Err(id.error(StatusCode::NOT_FOUND, "project_not_found"));
    }
    if !auth.permits(Scope::ProjectRead) {
        return Err(id.error(StatusCode::FORBIDDEN, "scope_required"));
    }
    state
        .store
        .project(auth)
        .await
        .map_err(|error| match error.0 {
            "project_not_found" => id.error(StatusCode::NOT_FOUND, "project_not_found"),
            _ => id.storage_unavailable(),
        })
}

async fn not_found(Extension(id): Extension<RequestId>) -> Response {
    id.error(StatusCode::NOT_FOUND, "not_found")
}

async fn method_not_allowed(Extension(id): Extension<RequestId>) -> Response {
    id.error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed")
}
