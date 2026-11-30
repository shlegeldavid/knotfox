//! Owner-approved transport for working-tree analyses, shared by CLI and stdio.

use crate::{
    Error, Result, RunReport, Runtime, Snapshot, Workspace,
    application,
    interfaces::server_config::private_file,
    sources,
};
use reqwest::{Client, Method, Response, StatusCode, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

const CONFIG: Error = Error("remote_config_invalid");
const DISABLED: Error = Error("remote_not_enabled");
const CHANGED: Error = Error("remote_binding_changed");
const NETWORK: Error = Error("remote_transport_failed");
const RESPONSE: Error = Error("remote_response_invalid");
const CREDENTIAL: Error = Error("remote_token_unavailable");
const SMALL_RESPONSE: usize = 64 * 1024;
const REPORT_RESPONSE: usize = 64 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(40);
pub const FALLBACK: &str = "retry explicitly with --mode local";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Auto,
    Local,
    Remote,
}

impl Mode {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "auto" => Ok(Self::Auto),
            "local" => Ok(Self::Local),
            "remote" => Ok(Self::Remote),
            _ => Err(Error("invalid_mode")),
        }
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    registration: String,
    permission: String,
    endpoint: String,
    project: String,
    token_file: PathBuf,
    ca_file: Option<PathBuf>,
}

pub fn enable(
    workspace: &Workspace,
    endpoint: &str,
    project: String,
    token_file: &Path,
    ca_file: Option<&Path>,
) -> Result<Value> {
    let target = origin(endpoint)?;
    if !valid_project(&project) {
        return Err(CONFIG);
    }
    let path = binding_path(workspace)?;
    validate_owner_config(workspace, &path)?;
    let binding = Binding {
        registration: workspace.key().storage_namespace().into(),
        permission: crate::random_id()?,
        endpoint: target.to_string(),
        project,
        token_file: external_file(workspace, token_file)?,
        ca_file: ca_file.map(|path| external_file(workspace, path)).transpose()?,
    };
    token(&binding.token_file)?;
    if let Some(path) = &binding.ca_file {
        certificates(path)?;
    }
    let parent = path.parent().ok_or(CONFIG)?;
    let temporary = parent.join(format!(".qtk-remote-{}", binding.permission));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|_| CONFIG)?;
    let result = (|| {
        serde_json::to_writer(&mut file, &binding).map_err(|_| CONFIG)?;
        file.write_all(b"\n").map_err(|_| CONFIG)?;
        file.sync_all().map_err(|_| CONFIG)?;
        fs::rename(&temporary, &path).map_err(|_| CONFIG)?;
        sync_directory(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result?;
    Ok(json!({
        "workspace_id": workspace.id, "endpoint": binding.endpoint,
        "project": binding.project, "enabled": true,
    }))
}

pub fn disable(workspace: &Workspace) -> Result<Value> {
    let path = binding_path(workspace)?;
    let parent = path.parent().ok_or(CONFIG)?;
    private_directory(parent)?;
    match fs::remove_file(&path) {
        Ok(()) => sync_directory(parent)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(CONFIG),
    }
    Ok(json!({"workspace_id":workspace.id, "enabled":false}))
}

fn sync_directory(path: &Path) -> Result<()> {
    fs::File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|_| CONFIG)
}

fn private_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|_| CONFIG)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(CONFIG);
    }
    Ok(())
}

fn binding_path(workspace: &Workspace) -> Result<PathBuf> {
    let config = workspace.owner_config.as_ref().ok_or(CONFIG)?;
    let mut name = config.file_name().ok_or(CONFIG)?.to_os_string();
    name.push(format!(".remote.{}.json", workspace.id));
    Ok(config.with_file_name(name))
}

fn external_file(workspace: &Workspace, path: &Path) -> Result<PathBuf> {
    // Refuse a symlink at the credential path, including one within the checkout.
    if !fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file()) {
        return Err(CONFIG);
    }
    let path = fs::canonicalize(path).map_err(|_| CONFIG)?;
    if workspace.registered_roots.iter().any(|root| path.starts_with(root))
        || path.starts_with(&workspace.state_dir)
    {
        return Err(CONFIG);
    }
    Ok(path)
}

fn read_binding(workspace: &Workspace) -> Result<Option<Binding>> {
    let path = binding_path(workspace)?;
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(CONFIG),
        Ok(_) => {}
    }
    validate_owner_config(workspace, &path)?;
    let file = private_file(&path).map_err(|_| CONFIG)?;
    let binding: Binding = serde_json::from_reader(file.take(SMALL_RESPONSE as u64 + 1))
        .map_err(|_| CONFIG)?;
    if binding.registration != workspace.key().storage_namespace() {
        return Ok(None);
    }
    if !valid_project(&binding.project) || !application::auth::is_hex(&binding.permission, 32) {
        return Err(CONFIG);
    }
    Ok(Some(binding))
}

fn validate_owner_config(workspace: &Workspace, binding: &Path) -> Result<()> {
    private_directory(binding.parent().ok_or(CONFIG)?)?;
    let config = workspace.owner_config.as_ref().ok_or(CONFIG)?;
    let metadata = fs::symlink_metadata(config).map_err(|_| CONFIG)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(CONFIG);
    }
    Ok(())
}

fn origin(endpoint: &str) -> Result<Url> {
    let authority = endpoint.strip_prefix("https://").ok_or(CONFIG)?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.contains(['@', '/', '\\']) {
        return Err(CONFIG);
    }
    let url = Url::parse(endpoint).map_err(|_| CONFIG)?;
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(CONFIG);
    }
    Ok(url)
}

fn valid_project(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

fn token(path: &Path) -> Result<String> {
    let mut contents = String::new();
    private_file(path)
        .map_err(|_| CREDENTIAL)?
        .take(512)
        .read_to_string(&mut contents)
        .map_err(|_| CREDENTIAL)?;
    let value = contents.trim_end_matches(['\r', '\n']);
    if contents.len() > 256 {
        return Err(CREDENTIAL);
    }
    application::auth::token_id(value).ok_or(CREDENTIAL)?;
    Ok(value.to_owned())
}

fn certificates(path: &Path) -> Result<Vec<reqwest::Certificate>> {
    let mut contents = Vec::new();
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| CONFIG)?;
    if !file.metadata().is_ok_and(|metadata| {
        metadata.is_file() && metadata.mode() & 0o022 == 0
            && (metadata.uid() == 0 || metadata.uid() == unsafe { libc::geteuid() })
            && metadata.len() <= SMALL_RESPONSE as u64
    }) {
        return Err(CONFIG);
    }
    file
        .take(SMALL_RESPONSE as u64 + 1)
        .read_to_end(&mut contents)
        .map_err(|_| CONFIG)?;
    let certs = reqwest::Certificate::from_pem_bundle(&contents).map_err(|_| CONFIG)?;
    if certs.is_empty() || contents.len() > SMALL_RESPONSE {
        return Err(CONFIG);
    }
    Ok(certs)
}

pub fn preview(snapshot: &Snapshot) -> Value {
    json!({"schema_version":1, "snapshot_digest":snapshot.digest, "base":snapshot.base,
        "dirty":snapshot.dirty, "scope":snapshot.scope})
}

pub(crate) struct Prepared {
    pub(crate) digest: String,
    packet: Vec<u8>,
    ref_hint: Option<sources::RefHint>,
}

pub(crate) fn prepare(runtime: &Runtime<'_>) -> Result<Prepared> {
    let snapshot = sources::capture(runtime)?;
    let mut packet = Vec::new();
    sources::snapshot_upload::encode(&snapshot, &mut packet)?;
    let mut stderr = std::io::stderr().lock();
    let failed = Error("remote_preview_failed");
    writeln!(stderr, "snapshot {} ({} files, {} bytes):", snapshot.digest,
        snapshot.scope.analyzed_files, snapshot.scope.analyzed_bytes).map_err(|_| failed)?;
    for entry in &snapshot.scope.manifest {
        let path = entry.path.as_deref().unwrap_or("<unrepresentable path>");
        let status = entry.reason.as_deref().unwrap_or("included");
        writeln!(stderr, "  {status} {path:?}").map_err(|_| failed)?;
    }
    Ok(Prepared { digest: snapshot.digest, packet, ref_hint: snapshot.ref_hint })
}

#[derive(Clone)]
pub struct RemoteClient {
    workspace: Workspace,
    binding: Binding,
    endpoint: Url,
    http: Client,
}

pub fn resolve(workspace: &Workspace, mode: Mode) -> Result<Option<RemoteClient>> {
    if mode == Mode::Local {
        return Ok(None);
    }
    let Some(binding) = read_binding(workspace)? else {
        return match mode {
            Mode::Remote => Err(DISABLED),
            _ => Ok(None),
        };
    };
    let endpoint = origin(&binding.endpoint)?;
    external_file(workspace, &binding.token_file)?;
    let mut builder = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(REQUEST_TIMEOUT);
    if let Some(path) = &binding.ca_file {
        external_file(workspace, path)?;
        builder = builder.tls_certs_only(certificates(path)?);
    }
    let http = builder.build().map_err(|_| CONFIG)?;
    Ok(Some(RemoteClient { workspace: workspace.clone(), binding, endpoint, http }))
}

#[derive(Deserialize)]
struct Uploaded {
    snapshot_id: String,
    snapshot_digest: String,
}

#[derive(Deserialize)]
struct Accepted {
    run_id: String,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum State {
    #[serde(rename(deserialize = "queued", serialize = "accepted"))]
    Accepted,
    Running,
    Cancelling,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Deserialize)]
pub struct Status {
    pub run_id: String,
    pub(crate) state: State,
    pub reason: Option<String>,
    pub snapshot_digest: String,
    pub(crate) cache: Option<Value>,
    pub(crate) baseline_reassessment: Option<Value>,
}

impl Status {
    pub fn cancelled(&self) -> bool {
        self.state == State::Cancelled
    }

    pub fn failure_code(&self) -> &'static str {
        match self.reason.as_deref() {
            Some("cancelled") => "cancelled",
            Some("timed_out") => "timed_out",
            Some("attempts_exhausted") => "attempts_exhausted",
            Some("storage_unavailable") => "storage_unavailable",
            _ => "analysis_failed",
        }
    }
}

pub enum CheckResult {
    Report(Box<RunReport>),
    Terminal(Status),
}

impl RemoteClient {
    pub(crate) fn project(&self) -> &str {
        &self.binding.project
    }

    fn project_path(&self, suffix: &str) -> String {
        format!("/api/v1/projects/{}{suffix}", self.project())
    }

    fn consent(&self) -> Result<()> {
        let current = Workspace::load(
            self.workspace.owner_config.as_ref().ok_or(CHANGED)?,
            &self.workspace.root,
            Some(&self.workspace.id),
        )
        .map_err(|_| CHANGED)?;
        if current.key() != self.workspace.key()
            || read_binding(&current)?.as_ref() != Some(&self.binding)
        {
            return Err(CHANGED);
        }
        external_file(&current, &self.binding.token_file)?;
        Ok(())
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        configure: impl FnOnce(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    ) -> Result<Response> {
        self.consent()?;
        let url = self.endpoint.join(path).map_err(|_| RESPONSE)?;
        if url.origin() != self.endpoint.origin() {
            return Err(RESPONSE);
        }
        let token = token(&self.binding.token_file)?;
        // The bearer is marked sensitive in reqwest and never included in our errors.
        configure(self.http.request(method, url).bearer_auth(token))
            .send()
            .await
            .map_err(|_| NETWORK)
    }

    pub(crate) async fn start(&self, prepared: Prepared) -> Result<String> {
        let key = crate::random_id()?;
        let path = self.project_path("/snapshots");
        let response = self.request(Method::POST, &path, |request| {
            request.header("Content-Type", sources::snapshot_upload::CONTENT_TYPE)
                .body(prepared.packet)
        }).await?;
        let uploaded: Uploaded = decode(response, &[StatusCode::CREATED], SMALL_RESPONSE).await?;
        if uploaded.snapshot_digest != prepared.digest
            || !application::auth::is_hex(&uploaded.snapshot_id, 32)
        {
            return Err(RESPONSE);
        }
        let path = self.project_path("/runs");
        let mut payload = json!({
            "source":{"kind":"snapshot","id":uploaded.snapshot_id},
            "expected_finding_retention": self.workspace.finding_retention(),
        });
        if let Some(hint) = prepared.ref_hint {
            payload["source"]["ref_hint"] = json!({"ref":hint.git_ref, "head_sha":hint.sha});
        }
        if let Some(profile) = self.workspace.requested_profile() {
            payload["profile"] = profile.into();
        }
        let send = || async {
            let response = self.request(Method::POST, &path, |request| {
                request.header("Idempotency-Key", &key).json(&payload)
            }).await?;
            decode::<Accepted>(response, &[StatusCode::ACCEPTED], SMALL_RESPONSE).await
        };
        let accepted = match send().await {
            Err(error) if error.0 == NETWORK.0 => send().await?,
            result => result?,
        };
        if !application::auth::is_hex(&accepted.run_id, 32) {
            return Err(RESPONSE);
        }
        Ok(accepted.run_id)
    }

    pub fn check(&self, runtime: &Runtime<'_>) -> Result<CheckResult> {
        let prepared = prepare(runtime)?;
        let snapshot_digest = prepared.digest.clone();
        let transport = tokio::runtime::Builder::new_current_thread()
            .enable_all().build().map_err(|_| NETWORK)?;
        transport.block_on(async {
            if runtime.stop.load(Ordering::Relaxed) {
                return Err(Error("cancelled"));
            }
            let id = self.start(prepared).await?;
            self.wait(&id, Some(snapshot_digest), runtime.stop).await.map_err(|error| {
                if error.0 != "cancelled" {
                    eprintln!("accepted remote run {id}");
                    eprintln!("resume with qtk result {id} --mode remote using the same owner configuration and workspace");
                }
                error
            })
        })
    }

    pub fn result(&self, id: &str, stop: &AtomicBool) -> Result<CheckResult> {
        let transport = tokio::runtime::Builder::new_current_thread()
            .enable_all().build().map_err(|_| NETWORK)?;
        transport.block_on(self.wait(id, None, stop))
    }

    pub fn assessment_result(&self, id: &str, assessment: &str) -> Result<RunReport> {
        let transport = tokio::runtime::Builder::new_current_thread()
            .enable_all().build().map_err(|_| NETWORK)?;
        transport.block_on(async {
            let status = self.status(id).await?;
            self.report_with_assessment(id, &status.snapshot_digest, Some(assessment)).await
        })
    }

    pub fn compare(&self, base: Option<&str>, head: &str, assessment: Option<&str>, cursor: Option<&str>) -> Result<Value> {
        let transport = tokio::runtime::Builder::new_current_thread()
            .enable_all().build().map_err(|_| NETWORK)?;
        transport.block_on(self.comparison(base, head, assessment, cursor))
    }

    pub(crate) async fn comparison(
        &self, base: Option<&str>, head: &str, assessment: Option<&str>, cursor: Option<&str>,
    ) -> Result<Value> {
        let mut path = self.run_path(head, "/comparison?")?;
        for (key, value, size, error) in [
            ("baseline", base, 32, Error("run_not_found")),
            ("assessment", assessment, 64, Error("invalid_assessment_id")),
            ("cursor", cursor, 32, Error("invalid_cursor")),
        ] {
            if let Some(value) = value {
                if !application::auth::is_hex(value, size) { return Err(error); }
                path.push_str(&format!("{key}={value}&"));
            }
        }
        let comparison = self.get_small(path.trim_end_matches(['&', '?'])).await?;
        if comparison["head_run_id"].as_str() != Some(head)
            || base.is_some_and(|id| comparison["baseline_run_id"].as_str() != Some(id))
        {
            return Err(RESPONSE);
        }
        Ok(comparison)
    }

    async fn wait(&self, id: &str, mut digest: Option<String>, stop: &AtomicBool) -> Result<CheckResult> {
        let cancel_on_interrupt = digest.is_some();
        let mut cancellation_requested = false;
        loop {
            let status = if stop.load(Ordering::Relaxed) && !cancellation_requested {
                if !cancel_on_interrupt {
                    return Err(Error("cancelled"));
                }
                cancellation_requested = true;
                self.cancel(id).await?
            } else {
                self.status(id).await?
            };
            let expected = digest.get_or_insert_with(|| status.snapshot_digest.clone());
            if status.snapshot_digest != *expected {
                return Err(RESPONSE);
            }
            match status.state {
                State::Completed => {
                    let report = self.report(id, expected).await?;
                    return Ok(CheckResult::Report(Box::new(report)));
                }
                State::Cancelled | State::Failed => return Ok(CheckResult::Terminal(status)),
                _ => tokio::time::sleep(Duration::from_millis(200)).await,
            }
        }
    }

    fn run_path(&self, id: &str, suffix: &str) -> Result<String> {
        if !application::auth::is_hex(id, 32) {
            return Err(Error("run_not_found"));
        }
        Ok(self.project_path(&format!("/runs/{id}{suffix}")))
    }

    pub(crate) async fn status(&self, id: &str) -> Result<Status> {
        self.fetch_status(id, Method::GET, "").await
    }

    pub(crate) async fn cancel(&self, id: &str) -> Result<Status> {
        self.fetch_status(id, Method::POST, "/cancel").await
    }

    async fn fetch_status(&self, id: &str, method: Method, suffix: &str) -> Result<Status> {
        let response = self.request(method, &self.run_path(id, suffix)?, |request| request).await?;
        let status: Status = decode(response, &[StatusCode::OK, StatusCode::ACCEPTED], SMALL_RESPONSE).await?;
        if status.run_id != id
            || !application::auth::is_hex(&status.snapshot_digest, 64)
            || status.reason.as_ref().is_some_and(|reason| {
                reason.is_empty() || reason.len() > 64
                    || !reason.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'_')
            })
        {
            return Err(RESPONSE);
        }
        Ok(status)
    }

    pub(crate) async fn report(&self, id: &str, digest: &str) -> Result<RunReport> {
        self.report_with_assessment(id, digest, None).await
    }

    pub(crate) async fn report_with_assessment(&self, id: &str, digest: &str, assessment: Option<&str>) -> Result<RunReport> {
        let suffix = match assessment {
            Some(value) if application::auth::is_hex(value, 64) => format!("/report?assessment={value}"),
            Some(_) => return Err(Error("invalid_assessment_id")),
            None => "/report".into(),
        };
        let response = self.request(Method::GET, &self.run_path(id, &suffix)?, |request| request).await?;
        let report: RunReport = decode(response, &[StatusCode::OK], REPORT_RESPONSE).await?;
        if report.run_id != id || report.snapshot_digest != digest
            || report.schema_version != 1 || report.workspace_id != self.project()
            || report.mode != "remote"
            || !matches!(report.source.as_str(), "uploaded_snapshot" | "registered_git")
            || report.state != "completed"
            || assessment.is_some_and(|id| report.assessment.as_ref().is_none_or(|value| value.id != id))
        {
            return Err(RESPONSE);
        }
        Ok(report)
    }

    pub(crate) async fn discover(&self) -> Result<Value> {
        let path = self.project_path("");
        let result = self.get_small(&path).await?;
        if result.get("id").and_then(Value::as_str) != Some(self.project()) {
            return Err(RESPONSE);
        }
        Ok(json!({"schema_version":1, "projects":[{"id":self.project()}]}))
    }

    pub(crate) async fn findings(&self, id: &str, limit: usize, cursor: Option<&str>, advisory_only: bool) -> Result<Value> {
        let mut path = self.run_path(id, &format!("/findings?limit={limit}"))?;
        if advisory_only { path.push_str("&advisories=true"); }
        if let Some(cursor) = cursor {
            if !application::auth::is_hex(cursor, 32) {
                return Err(Error("invalid_cursor"));
            }
            path.push_str("&cursor=");
            path.push_str(cursor);
        }
        self.get_small(&path).await
    }

    pub(crate) async fn detail(&self, id: &str, finding: &str) -> Result<Value> {
        if !application::auth::is_hex(finding, 64) {
            return Err(Error("finding_not_found"));
        }
        self.get_small(&self.run_path(id, &format!("/findings/{finding}"))?).await
    }

    async fn get_small(&self, path: &str) -> Result<Value> {
        let response = self.request(Method::GET, path, |request| request).await?;
        decode(response, &[StatusCode::OK], SMALL_RESPONSE).await
    }
}

async fn decode<T: DeserializeOwned>(
    mut response: Response,
    expected: &[StatusCode],
    limit: usize,
) -> Result<T> {
    let status = response.status();
    let limit = if expected.contains(&status) { limit } else { SMALL_RESPONSE };
    if response.content_length().is_some_and(|len| len > limit as u64) {
        return Err(RESPONSE);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| NETWORK)? {
        if chunk.len() > limit - bytes.len() {
            return Err(RESPONSE);
        }
        bytes.extend_from_slice(&chunk);
    }
    if expected.contains(&status) {
        serde_json::from_slice(&bytes).map_err(|_| RESPONSE)
    } else {
        let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Err(Error(match value.get("code").and_then(Value::as_str) {
            Some("project_not_found") => "project_not_found",
            Some("run_not_found") => "run_not_found",
            Some("finding_not_found") => "finding_not_found",
            Some("assessment_not_found") => "assessment_not_found",
            Some("baseline_unavailable") => "baseline_unavailable",
            Some("comparison_evidence_unavailable") => "comparison_evidence_unavailable",
            Some("invalid_assessment_id") => "invalid_assessment_id",
            Some("invalid_limit") => "invalid_limit",
            Some("invalid_cursor") => "invalid_cursor",
            Some("result_not_ready") => "results_unavailable",
            Some("scope_required") => "scope_required",
            Some("finding_retention_mismatch") => "remote_finding_retention_mismatch",
            _ if status == StatusCode::UNAUTHORIZED => "remote_unauthorized",
            _ if status.is_redirection() => "remote_redirect_rejected",
            _ if status == StatusCode::TOO_MANY_REQUESTS => "remote_capacity",
            _ => "remote_request_rejected",
        }))
    }
}
