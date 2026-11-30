//! Streamable HTTP with project credentials independent of the SDK session ID.

use super::http::{HttpState, RequestId, comparison_for, finding_detail_for, finding_page_for};
use crate::{
    Error, Result as QtkResult,
    application::{
        auth::{AuthContext, Scope},
        capabilities,
        remote::{self, RunSource, StartRun},
    },
    mcp::{AnalysisRead, ComparisonRead},
};
use axum::{
    body::{Body, to_bytes},
    extract::Request,
    http::{HeaderMap, Method, StatusCode, header, request::Parts},
    response::Response,
};
use futures_util::{StreamExt, stream};
use rmcp::{
    ServerHandler,
    handler::server::{common::Extension, router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ProtocolVersion, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService,
        session::{SessionManager, local::LocalSessionManager},
    },
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{borrow::Cow, collections::HashMap, sync::Arc, time::Duration};
use tokio::{
    sync::{Mutex, OwnedSemaphorePermit, Semaphore},
    time::{self, Instant},
};
use tokio_util::sync::CancellationToken;

const SESSION: &str = "mcp-session-id";
const VERSION: &str = "mcp-protocol-version";
const LEGACY: &str = "2025-11-25";
const STATELESS: &str = "2026-07-28";
const MAX_INITIALIZATIONS: usize = 64;
const MAX_REQUEST: usize = 64 * 1024;
const SESSION_LIFETIME: Duration = Duration::from_secs(900);
const REVOCATION_INTERVAL: Duration = Duration::from_millis(250);

type Service = StreamableHttpService<Tools, LocalSessionManager>;

#[derive(Clone)]
pub(crate) struct McpEndpoint {
    state: HttpState,
    stateless: Service,
    sessions: Arc<Mutex<HashMap<String, Arc<Binding>>>>,
    capacity: Arc<Semaphore>,
}

struct Binding {
    auth: AuthContext,
    service: Service,
    manager: Arc<LocalSessionManager>,
    stop: CancellationToken,
    deadline: Instant,
    _permit: OwnedSemaphorePermit,
}

impl McpEndpoint {
    pub(crate) fn new(state: HttpState) -> Self {
        let stateless = sdk(
            &state, Arc::default(), CancellationToken::new(), false,
        );
        Self {
            state,
            stateless,
            sessions: Arc::default(),
            capacity: Arc::new(Semaphore::new(MAX_INITIALIZATIONS)),
        }
    }

    pub(crate) async fn handle(&self, mut request: Request) -> Response {
        let auth = request.extensions().get::<AuthContext>().expect("HTTP authorization").clone();
        let id = request.extensions().get::<RequestId>().expect("HTTP request ID").clone();
        let version = one(request.headers(), VERSION);
        if version.is_err() {
            return id.error(StatusCode::BAD_REQUEST, "invalid_mcp_version");
        }
        let version = version.ok().flatten().map(str::to_owned);
        let session = one(request.headers(), SESSION);
        if session.is_err() {
            return session_not_found(&id);
        }
        let session = session.ok().flatten().map(str::to_owned);
        request.headers_mut().remove(header::AUTHORIZATION);
        if let Some(session) = session {
            let binding = self.sessions.lock().await.get(&session).cloned();
            let Some(binding) = binding.filter(|binding| {
                same_owner(&binding.auth, &auth)
                    && !binding.stop.is_cancelled()
                    && binding.deadline > Instant::now()
            }) else {
                return session_not_found(&id);
            };
            if version.as_deref().is_some_and(|version| version != LEGACY) {
                return id.error(StatusCode::BAD_REQUEST, "invalid_mcp_version");
            }
            let delete = request.method() == Method::DELETE;
            let request = if request.method() == Method::POST {
                match bounded_request(request, &id).await {
                    Ok((request, _)) => request,
                    Err(response) => return response,
                }
            } else {
                request
            };
            let response = binding.service.handle(request).await.map(Body::new);
            if delete && response.status().is_success() {
                self.remove(&session, &binding).await;
                return response;
            }
            return self.protect(response, auth, binding.stop.clone());
        }

        if request.method() != Method::POST {
            return self.stateless.handle(request).await.map(Body::new);
        }
        let (request, bytes) = match bounded_request(request, &id).await {
            Ok(value) => value,
            Err(response) => return response,
        };
        let message = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
        if message["method"] == "initialize" {
            if message["params"]["protocolVersion"] != LEGACY {
                return id.error(StatusCode::BAD_REQUEST, "invalid_mcp_version");
            }
            return self.initialize(request, auth, id).await;
        }
        if version.as_deref().is_some_and(|version| version != STATELESS) {
            return id.error(StatusCode::BAD_REQUEST, "invalid_mcp_version");
        }
        let response = self.stateless.handle(request).await.map(Body::new);
        self.protect(response, auth, CancellationToken::new())
    }

    async fn initialize(&self, request: Request, auth: AuthContext, id: RequestId) -> Response {
        let Ok(permit) = self.capacity.clone().try_acquire_owned() else {
            let mut response = id.error(StatusCode::TOO_MANY_REQUESTS, "mcp_sessions_full");
            response.headers_mut().insert(header::RETRY_AFTER, "5".parse().unwrap());
            return response;
        };
        // Keep one SDK session per manager so collisions cannot close another owner's session.
        let manager = Arc::new(LocalSessionManager::default());
        let stop = CancellationToken::new();
        let pending = stop.clone().drop_guard();
        let service = sdk(&self.state, manager.clone(), stop.clone(), true);
        let response = service.handle(request).await.map(Body::new);
        let Some(session) = response.headers().get(SESSION).and_then(|value| value.to_str().ok())
            .filter(|_| response.status().is_success()).map(str::to_owned) else {
            stop.cancel();
            return response;
        };
        let binding = Arc::new(Binding {
            auth: auth.clone(),
            manager,
            service,
            stop,
            deadline: Instant::now() + SESSION_LIFETIME,
            _permit: permit,
        });
        let authorized = self.state.store.active_token(&auth).await;
        let mut sessions = self.sessions.lock().await;
        if matches!(authorized, Ok(true)) && !sessions.contains_key(&session) {
            sessions.insert(session.clone(), binding.clone());
        } else {
            drop(sessions);
            binding.stop.cancel();
            let _ = binding.manager.close_session(&session.into()).await;
            return match authorized {
                Ok(false) => id.error(StatusCode::UNAUTHORIZED, "invalid_token"),
                _ => id.storage_unavailable(),
            };
        }
        drop(sessions);
        pending.disarm();
        let monitor = self.clone();
        let watched = binding.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = watched.stop.cancelled() => return,
                    _ = time::sleep(REVOCATION_INTERVAL) => {}
                }
                if watched.deadline <= Instant::now()
                    || !current(&monitor.state, &watched.auth).await
                    || !watched.manager.has_session(&session.clone().into()).await.unwrap_or(false)
                {
                    monitor.remove(&session, &watched).await;
                    return;
                }
            }
        });
        self.protect(response, auth, binding.stop.clone())
    }

    async fn remove(&self, session: &str, binding: &Arc<Binding>) {
        let mut sessions = self.sessions.lock().await;
        if sessions.get(session).is_some_and(|live| Arc::ptr_eq(live, binding)) {
            sessions.remove(session);
        }
        drop(sessions);
        binding.stop.cancel();
        let _ = binding.manager.close_session(&session.to_owned().into()).await;
    }

    fn protect(&self, response: Response, auth: AuthContext, stop: CancellationToken) -> Response {
        let (parts, body) = response.into_parts();
        let events = stream::unfold(body.into_data_stream(), {
            let state = self.state.clone();
            move |mut body| {
                let (state, auth, stop) = (state.clone(), auth.clone(), stop.clone());
                async move {
                    let event = tokio::select! {
                        biased;
                        _ = stop.cancelled() => return None,
                        event = body.next() => event?,
                    };
                    if current(&state, &auth).await && !stop.is_cancelled() {
                        Some((event, body))
                    } else {
                        None
                    }
                }
            }
        });
        Response::from_parts(parts, Body::from_stream(events))
    }
}

async fn bounded_request(request: Request, id: &RequestId)
    -> std::result::Result<(Request, axum::body::Bytes), Response> {
    let (parts, body) = request.into_parts();
    let bytes = match time::timeout(Duration::from_secs(5), to_bytes(body, MAX_REQUEST)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => return Err(id.error(StatusCode::PAYLOAD_TOO_LARGE, "mcp_body_limit")),
        Err(_) => return Err(id.error(StatusCode::REQUEST_TIMEOUT, "mcp_body_timed_out")),
    };
    Ok((Request::from_parts(parts, Body::from(bytes.clone())), bytes))
}

fn one<'a>(headers: &'a HeaderMap, name: &'static str) -> std::result::Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let first = values.next().map(|value| value.to_str().map_err(|_| ())).transpose()?;
    if values.next().is_some() { return Err(()); }
    Ok(first)
}

fn session_not_found(id: &RequestId) -> Response {
    id.error(StatusCode::NOT_FOUND, "session_not_found")
}

fn same_owner(left: &AuthContext, right: &AuthContext) -> bool {
    left.token_id == right.token_id
        && left.project_id == right.project_id
        && left.generation == right.generation
}

async fn current(state: &HttpState, auth: &AuthContext) -> bool {
    matches!(time::timeout(Duration::from_secs(1), state.store.active_token(auth)).await, Ok(Ok(true)))
}

fn sdk(
    state: &HttpState,
    manager: Arc<LocalSessionManager>,
    stop: CancellationToken,
    legacy: bool,
) -> Service {
    let tools = Tools {
        state: state.clone(),
        router: Tools::tool_router(),
        legacy,
    };
    let config = StreamableHttpServerConfig::default()
        .disable_allowed_hosts()
        .disable_allowed_origins()
        .with_legacy_session_mode(legacy)
        .with_stateless_protocol_metadata_required(!legacy)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .with_max_request_body_bytes(MAX_REQUEST)
        .with_cancellation_token(stop);
    StreamableHttpService::new(move || Ok(tools.clone()), manager, config)
}

#[derive(Clone)]
struct Tools {
    state: HttpState,
    router: ToolRouter<Self>,
    legacy: bool,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Analyze {
    project: String,
    source: RunSource,
    idempotency_key: String,
    profile: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Run {
    run_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Page {
    run_id: String,
    limit: Option<i64>,
    cursor: Option<String>,
    advisories_only: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Finding {
    run_id: String,
    finding_id: String,
}

#[tool_router]
impl Tools {
    #[tool(description = "Report capabilities of the current KnotFox HTTP connection")]
    async fn get_capabilities(&self, Extension(parts): Extension<Parts>) -> CallToolResult {
        let result = self.auth(&parts, Scope::ProjectRead).await.map(|auth| {
            let mut result = capabilities("streamable_http");
            result["project_id"] = json!(auth.project_id);
            result["sources"] = json!(["registered_git", "uploaded_snapshot"]);
            result
        });
        response(&parts, result)
    }

    #[tool(description = "List the registered project authorized by the current credential")]
    async fn list_projects(&self, Extension(parts): Extension<Parts>) -> CallToolResult {
        let result = async {
            let auth = self.auth(&parts, Scope::ProjectRead).await?;
            let project = self.state.store.project(auth).await?;
            Ok(json!({"schema_version": 1, "projects": [project]}))
        }.await;
        response(&parts, result)
    }

    #[tool(description = "Accept an analysis of a registered Git ref or previously uploaded snapshot")]
    async fn analyze_project(&self, Extension(parts): Extension<Parts>, Parameters(params): Parameters<Analyze>) -> CallToolResult {
        let result = async {
            let auth = self.auth(&parts, Scope::RunStart).await?.clone();
            if auth.project_id != params.project { return Err(Error("project_not_found")); }
            let state = self.state.clone();
            let run_id = tokio::spawn(async move {
                let start = StartRun {
                    source: params.source,
                    profile: params.profile.unwrap_or_else(|| "python".into()),
                    expected_finding_retention: None,
                };
                remote::start(&state.snapshots, state.config, state.stop, &auth, &params.idempotency_key, &start).await
            }).await.map_err(|_| Error("storage_unavailable"))??;
            Ok(json!({"schema_version": 1, "run_id": run_id, "project_id": params.project}))
        }.await;
        response(&parts, result)
    }

    #[tool(description = "Read the authorized run status, snapshot, completeness and metrics")]
    async fn get_analysis(&self, Extension(parts): Extension<Parts>, Parameters(params): Parameters<AnalysisRead>) -> CallToolResult {
        let result = async {
            let auth = self.auth(&parts, Scope::RunRead).await?;
            let run = self.state.snapshots.run(auth, &params.run_id).await?;
            let report = if run.state == "completed" {
                Some(match params.assessment_id.as_deref() {
                    Some(id) => self.state.snapshots.report_with_assessment(auth, &params.run_id, id).await?,
                    None => self.state.snapshots.report(auth, &params.run_id).await?,
                })
            } else {
                if params.assessment_id.is_some() { return Err(Error("results_unavailable")); }
                None
            };
            let mut result = crate::mcp::status_value(
                &run.run_id, &auth.project_id, &run.state, run.reason.as_deref(),
                report.as_ref().map(|published| &published.report),
            );
            result["project_id"] = json!(auth.project_id);
            result["snapshot_id"] = json!(run.snapshot_id);
            result["snapshot_digest"] = json!(run.snapshot_digest);
            result["attempt"] = json!(run.attempt);
            if let Some(git) = run.git { result["git"] = json!(git); }
            if let Some(cache) = run.cache { result["cache"] = json!(cache); }
            if let Some(reassessment) = run.baseline_reassessment {
                result["baseline_reassessment"] = json!(reassessment);
            }
            Ok(result)
        }.await;
        response(&parts, result)
    }

    #[tool(description = "Compare authorized immutable runs or the head run's selected baseline. Use the returned cursor with the same IDs to continue.")]
    async fn compare_analyses(&self, Extension(parts): Extension<Parts>, Parameters(params): Parameters<ComparisonRead>) -> CallToolResult {
        let result = async {
            let auth = self.auth(&parts, Scope::RunRead).await?;
            comparison_for(&self.state, auth, &params.run_id, params.baseline_run_id.as_deref(),
                params.assessment_id.as_deref(), params.cursor.as_deref()).await
        }.await;
        response(&parts, result)
    }

    #[tool(description = "List a bounded page of findings for an authorized run")]
    async fn list_findings(&self, Extension(parts): Extension<Parts>, Parameters(params): Parameters<Page>) -> CallToolResult {
        let result = async {
            let auth = self.auth(&parts, Scope::RunRead).await?;
            let limit = usize::try_from(params.limit.unwrap_or(crate::findings::DEFAULT_PAGE as i64))
                .ok().filter(|limit| (1..=crate::findings::MAX_PAGE).contains(limit))
                .ok_or(Error("invalid_limit"))?;
            finding_page_for(&self.state, auth, &params.run_id, limit, params.cursor,
                params.advisories_only.unwrap_or_default()).await
        }.await;
        response(&parts, result)
    }

    #[tool(description = "Read a finding's rule, reason and relative coordinates")]
    async fn get_finding(&self, Extension(parts): Extension<Parts>, Parameters(params): Parameters<Finding>) -> CallToolResult {
        let result = async {
            let auth = self.auth(&parts, Scope::RunRead).await?;
            finding_detail_for(&self.state, auth, &params.run_id, params.finding_id).await
        }.await;
        response(&parts, result)
    }

    #[tool(description = "Cancel an authorized run, leaving a terminal run unchanged")]
    async fn cancel_analysis(&self, Extension(parts): Extension<Parts>, Parameters(params): Parameters<Run>) -> CallToolResult {
        let result = async {
            let auth = self.auth(&parts, Scope::RunCancel).await?;
            let (run, _) = self.state.snapshots.cancel(auth, &params.run_id).await
                .inspect_err(|error| self.state.snapshots.note_failure(*error))?;
            let mut result = json!(run);
            result["schema_version"] = json!(1);
            result["project_id"] = json!(auth.project_id);
            Ok(result)
        }.await;
        response(&parts, result)
    }
}

impl Tools {
    async fn auth<'a>(&self, parts: &'a Parts, scope: Scope) -> QtkResult<&'a AuthContext> {
        let auth = parts.extensions.get::<AuthContext>().ok_or(Error("invalid_token"))?;
        if !self.state.store.active_token(auth).await? {
            return Err(Error("invalid_token"));
        }
        if !auth.permits(scope) {
            return Err(Error("scope_required"));
        }
        Ok(auth)
    }
}

#[tool_handler(router = self.router)]
impl ServerHandler for Tools {
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        if self.legacy {
            Cow::Borrowed(&[ProtocolVersion::V_2025_11_25])
        } else {
            Cow::Borrowed(&[ProtocolVersion::V_2026_07_28])
        }
    }

    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("knotfox", env!("CARGO_PKG_VERSION")))
    }
}

fn response(parts: &Parts, result: QtkResult<Value>) -> CallToolResult {
    match result {
        Ok(value) if crate::mcp::fits(&value) => CallToolResult::structured(value),
        result => CallToolResult::structured_error(json!({
            "schema_version": 1,
            "code": result.err().unwrap_or(Error("response_too_large")).0,
            "request_id": parts.extensions.get::<RequestId>().map(RequestId::as_str),
        })),
    }
}
