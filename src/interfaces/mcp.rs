//! Stdio tools scoped to the owner-selected workspace for this session.

use crate::{
    Error, Result as QtkResult, RunReport, Runtime, Workspace,
    application::{RunRecord, Supervisor, capabilities},
    assessment::comparison::Pages as ComparisonPages,
    findings::{self, Cursors},
    interfaces::remote_client::{self, Mode, RemoteClient, State, Status},
};
use rmcp::{
    ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct RunId {
    run_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct AnalysisRead {
    pub(crate) run_id: String,
    pub(crate) assessment_id: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComparisonRead {
    pub(crate) run_id: String,
    pub(crate) baseline_run_id: Option<String>,
    pub(crate) assessment_id: Option<String>,
    pub(crate) cursor: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct FindingId {
    run_id: String,
    finding_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Page {
    run_id: String,
    #[schemars(with = "Option<i64>")]
    limit: Option<Value>,
    cursor: Option<String>,
    advisories_only: Option<bool>,
}

#[derive(Clone)]
enum Backend {
    Local(Arc<Supervisor>),
    Remote(RemoteClient),
}

#[derive(Clone)]
struct Qtk {
    backend: Backend,
    workspace: Workspace,
    stop_capture: Arc<AtomicBool>,
    capture: Arc<tokio::sync::Mutex<()>>,
    cursors: Arc<Mutex<Cursors>>,
    comparison_pages: Arc<Mutex<ComparisonPages>>,
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl Qtk {
    #[tool(description = "Report capabilities of the current KnotFox analysis session")]
    fn get_capabilities(&self) -> CallToolResult {
        let mut body = capabilities("stdio");
        if let Backend::Remote(client) = &self.backend {
            body["mode"] = json!("remote");
            body["source"] = json!("uploaded_snapshot");
            body["project_id"] = json!(client.project());
        }
        response(Ok(body))
    }

    #[tool(description = "List the workspace approved by this session's owner")]
    async fn list_projects(&self) -> CallToolResult {
        response(match &self.backend {
            Backend::Local(_) => Ok(json!({"schema_version":1, "projects":[{"id":self.workspace.id}]})),
            Backend::Remote(client) => client.discover().await,
        })
    }

    #[tool(description = "Accept an analysis of the approved workspace and return its run ID")]
    async fn analyze_project(&self) -> CallToolResult {
        response(match &self.backend {
            Backend::Local(supervisor) => supervisor
                .start(self.workspace.key())
                .map(|record| status(record, &self.workspace.id)),
            Backend::Remote(client) => self.start_remote(client).await,
        })
    }

    #[tool(description = "Read the status, snapshot identity and completeness of a run")]
    async fn get_analysis(&self, Parameters(params): Parameters<AnalysisRead>) -> CallToolResult {
        response(match &self.backend {
            Backend::Local(supervisor) => (|| {
                let mut record = supervisor.status(self.workspace.key(), &params.run_id)?;
                if let Some(assessment) = params.assessment_id
                    && record.report.as_ref().and_then(|value| value.assessment.as_ref())
                        .is_none_or(|value| value.id != assessment)
                {
                    let report = crate::application::local_baseline::assessment(&self.workspace, &params.run_id)?;
                    if report.assessment.as_ref().is_none_or(|value| value.id != assessment) {
                        return Err(Error("assessment_not_found"));
                    }
                    record.report = Some(report);
                }
                bounded_status(status(record, &self.workspace.id))
            })(),
            Backend::Remote(client) => self.read_remote(client, &params.run_id, false, params.assessment_id.as_deref()).await,
        })
    }

    #[tool(description = "Compare a run with its selected baseline or an explicit immutable run. Use the returned cursor with the same IDs to continue.")]
    async fn compare_analyses(&self, Parameters(params): Parameters<ComparisonRead>) -> CallToolResult {
        response(match &self.backend {
            Backend::Local(_) => async {
                let workspace = self.workspace.clone();
                let cursors = self.comparison_pages.clone();
                tokio::task::spawn_blocking(move || {
                    let base = params.baseline_run_id.as_deref();
                    let assessment = params.assessment_id.as_deref();
                    let binding = ComparisonPages::binding(workspace.key().storage_namespace(), &params.run_id, base, assessment);
                    let offset = cursors.lock().map_err(|_| Error("results_unavailable"))?
                        .offset(&binding, params.cursor.as_deref())?;
                    let pair = crate::application::compare_assessments(&workspace, base, &params.run_id, assessment, offset)?;
                    cursors.lock().map_err(|_| Error("results_unavailable"))?.page(binding, offset, pair)
                }).await.map_err(|_| Error("results_unavailable"))?
            }.await,
            Backend::Remote(client) => client.comparison(params.baseline_run_id.as_deref(),
                &params.run_id, params.assessment_id.as_deref(), params.cursor.as_deref()).await,
        })
    }

    #[tool(description = "List findings for a completed analysis. Use limit 1–100 (default 20) and the previous next_cursor with the same limit. Invalid limits or cursors return invalid_limit or invalid_cursor.")]
    async fn list_findings(&self, Parameters(params): Parameters<Page>) -> CallToolResult {
        response(match &self.backend {
            Backend::Local(supervisor) => (|| {
                let key = self.workspace.key();
                let record = supervisor.status(key, &params.run_id)?;
                let report = record.report.ok_or(Error("results_unavailable"))?;
                self.cursors.lock().map_err(|_| Error("results_unavailable"))?.page_filtered(
                    key, &report, page_limit(params.limit.as_ref())?, params.cursor.as_deref(),
                    params.advisories_only.unwrap_or_default(), fits,
                )
            })(),
            Backend::Remote(client) => async {
                let limit = page_limit(params.limit.as_ref())?;
                bounded(client.findings(&params.run_id, limit, params.cursor.as_deref(),
                    params.advisories_only.unwrap_or_default()).await?)
            }.await,
        })
    }

    #[tool(description = "Read a specific finding's rule, reason and relative coordinates")]
    async fn get_finding(&self, Parameters(params): Parameters<FindingId>) -> CallToolResult {
        response(match &self.backend {
            Backend::Local(supervisor) => (|| {
                let record = supervisor.status(self.workspace.key(), &params.run_id)?;
                let report = record.report.ok_or(Error("results_unavailable"))?;
                bounded(findings::detail(&report, &params.finding_id)?)
            })(),
            Backend::Remote(client) => client.detail(&params.run_id, &params.finding_id).await.and_then(bounded),
        })
    }

    #[tool(description = "Cancel an accepted analysis, leaving an already terminal run unchanged")]
    async fn cancel_analysis(&self, Parameters(params): Parameters<RunId>) -> CallToolResult {
        response(match &self.backend {
            Backend::Local(supervisor) => supervisor
                .cancel(self.workspace.key(), &params.run_id)
                .map(|record| status(record, &self.workspace.id)),
            Backend::Remote(client) => self.read_remote(client, &params.run_id, true, None).await,
        })
    }
}

impl Qtk {
    async fn start_remote(&self, client: &RemoteClient) -> QtkResult<Value> {
        let permit = self.capture.clone().try_lock_owned().map_err(|_| Error("analysis_busy"))?;
        let workspace = self.workspace.clone();
        let stop = self.stop_capture.clone();
        let (prepared, _permit) = tokio::task::spawn_blocking(move || {
            remote_client::prepare(&Runtime { workspace: &workspace, stop: &stop })
                .map(|prepared| (prepared, permit))
        }).await.map_err(|_| Error("remote_capture_failed"))??;
        let snapshot_digest = prepared.digest.clone();
        let run_id = client.start(prepared).await?;
        let accepted = Status { run_id, state: State::Accepted, reason: None, snapshot_digest, cache: None,
            baseline_reassessment: None };
        Ok(self.remote_status(client, accepted, None))
    }

    async fn read_remote(&self, client: &RemoteClient, id: &str, cancel: bool, assessment: Option<&str>) -> QtkResult<Value> {
        let status = if cancel { client.cancel(id).await? } else { client.status(id).await? };
        let report = if status.state == State::Completed {
            Some(client.report_with_assessment(id, &status.snapshot_digest, assessment).await?)
        } else {
            if assessment.is_some() { return Err(Error("results_unavailable")); }
            None
        };
        bounded_status(self.remote_status(client, status, report.as_ref()))
    }

    fn remote_status(&self, client: &RemoteClient, status: Status, report: Option<&RunReport>) -> Value {
        let mut value = status_value(
            &status.run_id, &self.workspace.id, status.state, status.reason.as_deref(), report,
        );
        value["snapshot_digest"] = json!(status.snapshot_digest);
        value["mode"] = json!("remote");
        value["source"] = json!("uploaded_snapshot");
        value["project_id"] = json!(client.project());
        if let Some(cache) = status.cache {
            value["cache"] = cache;
        }
        if let Some(reassessment) = status.baseline_reassessment {
            value["baseline_reassessment"] = reassessment;
        }
        value
    }
}

fn page_limit(value: Option<&Value>) -> QtkResult<usize> {
    match value {
        None => Ok(findings::DEFAULT_PAGE),
        Some(value) => value.as_u64().and_then(|limit| usize::try_from(limit).ok())
            .filter(|limit| (1..=findings::MAX_PAGE).contains(limit))
            .ok_or(Error("invalid_limit")),
    }
}

fn bounded(value: Value) -> QtkResult<Value> {
    if fits(&value) { Ok(value) } else { Err(Error("finding_response_too_large")) }
}

fn bounded_status(value: Value) -> QtkResult<Value> {
    if fits(&value) { Ok(value) } else { Err(Error("response_too_large")) }
}

pub(crate) fn fits(value: &Value) -> bool {
    // Count the actual tool result, including structuredContent and its legacy text copy.
    serde_json::to_vec(&CallToolResult::structured(value.clone()))
        .is_ok_and(|encoded| encoded.len() <= findings::MAX_RESPONSE)
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for Qtk {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("knotfox", env!("CARGO_PKG_VERSION")))
    }
}

fn response(result: QtkResult<Value>) -> CallToolResult {
    match result {
        Ok(value) => CallToolResult::structured(value),
        Err(error) => {
            let mut body = json!({"schema_version":1, "code":error.0});
            if error.0.starts_with("remote_") {
                body["action"] = json!(remote_client::FALLBACK);
            }
            CallToolResult::structured_error(body)
        }
    }
}

fn status(record: RunRecord, workspace: &str) -> Value {
    status_value(&record.run_id, workspace, record.state, record.reason.as_deref(), record.report.as_ref())
}

pub(crate) fn status_value(
    id: &str, workspace: &str, state: impl serde::Serialize, reason: Option<&str>, report: Option<&RunReport>,
) -> Value {
    let tools = report.map(|report| report.tools.iter().map(|tool| json!({
        "tool": tool.tool, "version": tool.version, "parser_version": tool.parser_version,
        "status": tool.status, "reason": tool.reason, "metric": tool.metric, "provenance": tool.provenance,
        "checked_count": tool.checked_paths.len(), "issue_count": tool.issues.len(),
    })).collect::<Vec<_>>());
    let mut body = json!({"schema_version":1, "run_id":id, "workspace_id":workspace,
        "state":state, "reason":report.and_then(|report| report.reason.as_deref()).or(reason),
        "gate":report.map(|report| report.gate),
        "snapshot_digest":report.map(|report| &report.snapshot_digest),
        "completeness":report.map(|report| &report.completeness),
        "finding_count":report.map(|report| report.finding_count),
        "config_digest":report.map(|report| &report.config_digest),
        "toolchain_digest":report.map(|report| &report.toolchain_digest),
        "tools":tools,
    });
    if let Some(report) = report {
        report.finding_coverage().add_to(&mut body);
        if let Some(assessment) = &report.assessment {
            body["new_issues"] = json!(assessment.new_issues);
            body["assessment_id"] = json!(assessment.id);
            body["used_baseline"] = json!(assessment.baseline);
            body["security"] = json!(report.security);
            body["test_coverage"] = json!(report.test_coverage);
            body["maintainability"] = json!(report.maintainability.as_ref().map(|value| json!({
                "grade":value.grade, "rated_scope":value.rated_scope, "reason":value.reason,
            })));
        }
    }
    body
}

pub fn serve(workspace: Workspace, interrupted: &AtomicBool) -> QtkResult<()> {
    serve_with_mode(workspace, Mode::Auto, interrupted)
}

pub fn serve_with_mode(workspace: Workspace, mode: Mode, interrupted: &AtomicBool) -> QtkResult<()> {
    let backend = match remote_client::resolve(&workspace, mode)? {
        Some(client) => Backend::Remote(client),
        None => Backend::Local(Arc::new(Supervisor::open(workspace.clone())?)),
    };
    let stop_capture = Arc::new(AtomicBool::new(false));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error("mcp_runtime_unavailable"))?;
    let server = Qtk {
        backend: backend.clone(),
        workspace,
        stop_capture: stop_capture.clone(),
        capture: Arc::default(),
        cursors: Arc::default(),
        comparison_pages: Arc::default(),
        tool_router: Qtk::tool_router(),
    };
    let result = runtime.block_on(async {
        let mut interval = tokio::time::interval(Duration::from_millis(10));
        let mut stop = std::pin::pin!(async {
            while !interrupted.load(Ordering::Relaxed) {
                interval.tick().await;
            }
        });
        let service = tokio::select! {
            _ = &mut stop => return Err(Error("cancelled")),
            served = server.serve(rmcp::transport::stdio_pipes()) => match served {
                Ok(service) => service,
                Err(rmcp::service::ServerInitializeError::ConnectionClosed(_)) => return Ok(()),
                Err(_) => return Err(Error("mcp_initialize_failed")),
            }
        };
        let cancel = service.cancellation_token();
        let mut waiting = std::pin::pin!(service.waiting());
        tokio::select! {
            result = &mut waiting => result.map(|_| ()).map_err(|_| Error("mcp_session_failed")),
            _ = &mut stop => {
                cancel.cancel();
                let _ = waiting.await;
                Err(Error("cancelled"))
            }
        }
    });
    stop_capture.store(true, Ordering::Relaxed);
    if let Backend::Local(supervisor) = backend {
        supervisor.shutdown();
    }
    // The SDK's non-pipe fallback can leave a blocking read pending.
    runtime.shutdown_timeout(Duration::from_millis(100));
    result
}
