//! Local KnotFox analysis shared by command-line and protocol clients.

mod analyzers;
pub mod application;
pub mod assessment;
mod execution;
mod findings;
mod interfaces;
pub mod policy;
pub mod sources;
mod storage;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    error, fmt,
    fs::{self, File},
    io::Read,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

pub use findings::FindingCoverage;
pub use interfaces::http;
pub use interfaces::mcp;
pub use interfaces::remote_client;
pub use interfaces::server_config;
pub use sources::Snapshot;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy)]
pub struct Error(pub &'static str);

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl error::Error for Error {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerConfig {
    workspaces: BTreeMap<String, Registration>,
    state_dir: PathBuf,
    tool_dir: PathBuf,
    #[serde(default)]
    finding_retention: findings::Retention,
    #[serde(default)]
    policy: policy::OwnerSettings,
    #[serde(default)]
    workspace_policies: BTreeMap<String, policy::OwnerSettings>,
    #[serde(default)]
    baseline_default_refs: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Registration {
    Root(PathBuf),
    Named { root: PathBuf, generation: String },
}

#[derive(Clone, Debug)]
pub struct Workspace {
    pub id: String,
    pub root: PathBuf,
    pub state_dir: PathBuf,
    pub tool_dir: PathBuf,
    root_fd: Arc<File>,
    key: application::WorkspaceKey,
    finding_retention: findings::Retention,
    owner_policy: policy::OwnerSettings,
    project_policy: Option<policy::OwnerSettings>,
    requested_extended_tests: Option<bool>,
    pub(crate) owner_config: Option<PathBuf>,
    pub(crate) owner_config_digest: Option<String>,
    pub(crate) baseline_default_ref: Option<String>,
    pub(crate) registered_roots: Vec<PathBuf>,
}

impl Workspace {
    pub fn load(config: &Path, cwd: &Path, id: Option<&str>) -> Result<Self> {
        const LIMIT: u64 = 64 * 1024;
        let config_path =
            fs::canonicalize(config).map_err(|_| Error("owner_config_unavailable"))?;
        let file = File::open(&config_path).map_err(|_| Error("owner_config_unavailable"))?;
        if !file
            .metadata()
            .is_ok_and(|metadata| metadata.is_file() && metadata.len() <= LIMIT)
        {
            return Err(Error("invalid_owner_config"));
        }
        let mut owner_bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut owner_bytes)
            .map_err(|_| Error("invalid_owner_config"))?;
        if owner_bytes.len() > LIMIT as usize {
            return Err(Error("invalid_owner_config"));
        }
        let owner_digest = digest_parts(&[b"owner-config:v1", &owner_bytes]);
        let config: OwnerConfig = serde_json::from_slice(&owner_bytes)
            .map_err(|_| Error("invalid_owner_config"))?;
        let finding_retention = config.finding_retention.validate()?;
        config.policy.validate().map_err(|_| Error("invalid_owner_config"))?;
        for (id, settings) in &config.workspace_policies {
            if !config.workspaces.contains_key(id) || settings.validate().is_err() {
                return Err(Error("invalid_owner_config"));
            }
        }
        if !config.baseline_default_refs.iter().all(|(id, git_ref)| {
            config.workspaces.contains_key(id) && sources::local_branch_ref(git_ref)
        }) {
            return Err(Error("invalid_owner_config"));
        }
        let state = canonical_or_new(&config.state_dir)?;
        let tools = canonical_or_new(&config.tool_dir)?;
        if overlap(&state, &tools) {
            return Err(Error("overlapping_roots"));
        }
        let cwd = fs::canonicalize(cwd).map_err(|_| Error("invalid_workspace"))?;
        let mut selected = None;
        let mut registered_roots = Vec::new();
        for (key, registration) in config.workspaces {
            let (path, generation) = match registration {
                Registration::Root(path) => (path, None),
                Registration::Named { root, generation }
                    if !generation.is_empty() && generation.len() <= 128 =>
                {
                    (root, Some(generation))
                }
                Registration::Named { .. } => return Err(Error("invalid_workspace")),
            };
            if key.is_empty()
                || key.len() > 64
                || !key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
                || !path.is_absolute()
            {
                return Err(Error("invalid_workspace"));
            }
            let root = fs::canonicalize(path).map_err(|_| Error("invalid_workspace"))?;
            if !root.is_dir()
                || overlap(&root, &state)
                || overlap(&root, &tools)
                || config_path.starts_with(&root)
            {
                return Err(Error("overlapping_roots"));
            }
            registered_roots.push(root.clone());
            if id.map_or_else(|| cwd.starts_with(&root), |requested| key == requested) {
                if selected.is_some() {
                    return Err(Error("ambiguous_workspace"));
                }
                let root_fd = sources::pin_root(&root)?;
                let metadata = root_fd.metadata().map_err(|_| Error("invalid_workspace"))?;
                let opened_root = digest_parts(&[
                    root.as_os_str().as_bytes(),
                    &metadata.dev().to_le_bytes(),
                    &metadata.ino().to_le_bytes(),
                    format!("{:?}", metadata.created().ok()).as_bytes(),
                ]);
                let generation = generation.as_deref().unwrap_or(&opened_root);
                let workspace_key = application::WorkspaceKey::new(&key, generation, &opened_root);
                let project_policy = config.workspace_policies.get(&key).cloned();
                let baseline_default_ref = config.baseline_default_refs.get(&key).cloned();
                selected = Some(Self {
                    id: key,
                    root,
                    state_dir: state.clone(),
                    tool_dir: tools.clone(),
                    root_fd: Arc::new(root_fd),
                    key: workspace_key,
                    finding_retention,
                    owner_policy: config.policy.clone(),
                    project_policy,
                    requested_extended_tests: None,
                    owner_config: Some(config_path.clone()),
                    owner_config_digest: Some(owner_digest.clone()),
                    baseline_default_ref,
                    registered_roots: Vec::new(),
                });
            }
        }
        let mut selected = selected.ok_or(Error("workspace_not_allowed"))?;
        selected.registered_roots = registered_roots;
        execution::ensure_private_directory(&selected.state_dir)?;
        Ok(selected)
    }

    pub fn key(&self) -> &application::WorkspaceKey {
        &self.key
    }

    pub fn with_requested_profile(mut self, profile: &str) -> Result<Self> {
        self.requested_extended_tests = policy::requested_profile(profile)?;
        Ok(self)
    }

    pub(crate) fn requested_profile(&self) -> Option<&'static str> {
        self.requested_extended_tests.map(|selected| if selected { "extended" } else { "standard" })
    }

    pub(crate) fn finding_retention(&self) -> findings::Retention {
        self.finding_retention
    }

    pub(crate) fn for_remote(
        id: String,
        generation: &str,
        root: &Path,
        state_dir: &Path,
        tool_dir: &Path,
        finding_retention: findings::Retention,
    ) -> Result<Self> {
        let root_fd = sources::pin_root(root)?;
        let key = application::WorkspaceKey::new(&id, generation, "server:v1");
        Ok(Self {
            id,
            root: root.to_path_buf(),
            state_dir: state_dir.to_path_buf(),
            tool_dir: tool_dir.to_path_buf(),
            root_fd: Arc::new(root_fd),
            key,
            finding_retention,
            owner_policy: policy::OwnerSettings::default(),
            project_policy: None,
            requested_extended_tests: None,
            owner_config: None,
            owner_config_digest: None,
            baseline_default_ref: None,
            registered_roots: Vec::new(),
        })
    }
}

fn canonical_or_new(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Error("invalid_owner_config"));
    }
    match fs::canonicalize(path) {
        Ok(canonical) => Ok(canonical),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .and_then(|parent| fs::canonicalize(parent).ok());
            let name = path.file_name().ok_or(Error("invalid_owner_config"))?;
            Ok(parent.ok_or(Error("invalid_owner_config"))?.join(name))
        }
        Err(_) => Err(Error("invalid_owner_config")),
    }
}

fn overlap(first: &Path, second: &Path) -> bool {
    first.starts_with(second) || second.starts_with(first)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub id: String,
    pub fingerprint: String,
    pub fingerprint_version: u32,
    pub tool: String,
    pub rule: String,
    pub reason: String,
    pub severity: String,
    pub raw_severity: Option<String>,
    pub severity_reason: String,
    #[serde(default)]
    pub category: FindingCategory,
    #[serde(default)]
    pub confidence: FindingConfidence,
    pub path: String,
    pub start: [u32; 2],
    pub end: [u32; 2],
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<Location>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub measurements: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<FindingProvenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency: Option<DependencyEvidence>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DependencyEvidence {
    pub name: String,
    pub installed_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    #[default]
    Lint,
    Unused,
    Test,
    Duplication,
    Complexity,
    Secret,
    Dependency,
    Iac,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum FindingConfidence {
    #[default]
    Confirmed,
    Advisory,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Location {
    pub path: String,
    pub start: [u32; 2],
    pub end: [u32; 2],
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FindingProvenance {
    pub version: String,
    pub parser_version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Measurement {
    pub unit: String,
    pub numerator: usize,
    pub denominator: usize,
    pub complete: bool,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionMeasurement {
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub ccn: u32,
    pub raw_nloc: u32,
    pub nloc: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEvidence {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub line_sets: BTreeMap<String, Vec<u32>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub units: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityEvidence {
    pub capability: String,
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    pub status: String,
    pub reason: Option<String>,
    pub eligible: usize,
    pub checked: usize,
    pub omitted: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, FileEvidence>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hard_facts: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolOutcome {
    pub tool: String,
    pub version: String,
    pub parser_version: String,
    pub status: String,
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<Measurement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checked_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub issues: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub provenance: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<FunctionMeasurement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capability_evidence: Vec<CapabilityEvidence>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Gate {
    Pass,
    Fail,
    Incomplete,
}

impl Gate {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Incomplete => "incomplete",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunReport {
    pub schema_version: u32,
    pub run_id: String,
    pub workspace_id: String,
    pub snapshot_digest: String,
    pub source: String,
    pub mode: String,
    pub base: String,
    pub dirty: bool,
    pub scope: sources::Scope,
    pub config_digest: String,
    pub toolchain_digest: String,
    pub state: String,
    pub completeness: String,
    pub gate: Gate,
    pub reason: Option<String>,
    pub finding_count: usize,
    #[serde(flatten, deserialize_with = "findings::decode_coverage")]
    finding_coverage: Option<FindingCoverage>,
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub comparison_anchors: BTreeMap<String, String>,
    pub tools: Vec<ToolOutcome>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capability_evidence: Vec<CapabilityEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_policy: Option<policy::FrozenPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintainability: Option<assessment::rating::Maintainability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<assessment::Security>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_coverage: Option<assessment::TestCoverage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assessment: Option<assessment::Assessment>,
}

impl RunReport {
    pub fn finding_coverage(&self) -> FindingCoverage {
        self.finding_coverage
            .clone()
            .unwrap_or_else(|| FindingCoverage::from_legacy(self))
    }

    pub fn exit_code(&self) -> u8 {
        if self.state == "cancelled" {
            return 130;
        }
        match self.gate {
            Gate::Pass => 0,
            Gate::Fail => 1,
            Gate::Incomplete => 2,
        }
    }

    pub(crate) fn freeze_assessment(&mut self) {
        let assessment = assessment::ScanEvidence::identity(self).and_then(|scan|
            assessment::Assessment::derive(self, scan, assessment::BaselineEvidence::Absent, None));
        match assessment {
            Ok(assessment) => {
                self.gate = assessment.gate.status;
                self.reason = assessment.gate.reason.clone();
                self.assessment = Some(assessment);
            }
            Err(error) => {
                self.gate = Gate::Incomplete;
                self.reason.get_or_insert_with(|| error.0.into());
                self.assessment = None;
            }
        }
    }
}

pub struct Runtime<'a> {
    pub workspace: &'a Workspace,
    pub stop: &'a AtomicBool,
}

pub fn check(runtime: &Runtime<'_>) -> Result<RunReport> {
    application::Supervisor::open(runtime.workspace.clone())?.foreground(runtime.stop)
}

pub fn analyze(snapshot: &Snapshot, runtime: &Runtime<'_>, run_id: String) -> RunReport {
    analyze_with_policy(snapshot, runtime, run_id, policy::now_ms())
}

pub(crate) fn analyze_with_policy(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    run_id: String,
    admitted_at: Result<i64>,
) -> RunReport {
    let workspace = runtime.workspace;
    let policy = admitted_at.and_then(|admitted_at| policy::resolve(
        snapshot.stage(), &snapshot.scope, &workspace.owner_policy, policy::PolicySource::Owner,
        workspace.project_policy.as_ref(), workspace.requested_extended_tests, admitted_at,
    )).map(|policy| policy.bind_security_data(&workspace.tool_dir));
    analyze_materialized(snapshot, runtime, run_id, "git_working_tree", "local", policy.map(Some))
}

pub(crate) fn analyze_materialized(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    run_id: String,
    source: &str,
    mode: &str,
    effective_policy: Result<Option<policy::FrozenPolicy>>,
) -> RunReport {
    analyze_observed(snapshot, runtime, run_id, source, mode, effective_policy, &|_, _| {})
}

pub(crate) fn analyze_observed(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    run_id: String,
    source: &str,
    mode: &str,
    effective_policy: Result<Option<policy::FrozenPolicy>>,
    observer: analyzers::Observer<'_>,
) -> RunReport {
    let limits = runtime.workspace.finding_retention;
    let mut retained = findings::RetainedFindings::new(&run_id, limits);
    let (effective_policy, policy_error) = match effective_policy {
        Ok(policy) => (policy, None),
        Err(error) => (None, Some(error.0)),
    };
    let structural = sources::components::StructuralScope::discover(snapshot, effective_policy.as_ref());
    let tools = if policy_error.is_some() {
        Vec::new()
    } else {
        analyzers::run(snapshot, runtime, &mut retained, effective_policy.as_ref(), &structural, observer)
    };
    let capability_evidence = tools.iter()
        .flat_map(|tool| &tool.capability_evidence)
        .map(|cell| CapabilityEvidence { files: BTreeMap::new(), ..cell.clone() })
        .collect();
    let cancelled = runtime.stop.load(Ordering::Relaxed);
    let missing = policy_error.or_else(|| tools.iter().find_map(|tool| tool.reason.as_deref()));
    let (findings, coverage) = retained.finish(missing);
    let reason = if cancelled {
        Some("cancelled".into())
    } else {
        missing.map(str::to_owned).or_else(|| {
            coverage.required_loss(&findings).then(|| coverage.result_loss_reason.clone()).flatten()
        })
    };
    let completeness = if reason.is_some() { "incomplete" } else { "complete" };
    let maintainability = assessment::rating::Maintainability::evaluate(snapshot, &structural, &tools);
    let security = assessment::Security::from_tools(&tools);
    let comparison_anchors = if security.secret_count == Some(0) {
        analyzers::comparison_anchors(snapshot, &findings)
    } else {
        BTreeMap::new()
    };
    let mut report = RunReport {
        schema_version: 1,
        run_id,
        workspace_id: runtime.workspace.id.clone(),
        snapshot_digest: snapshot.digest.clone(),
        source: source.into(),
        mode: mode.into(),
        base: snapshot.base.clone(),
        dirty: snapshot.dirty,
        scope: snapshot.scope.clone(),
        config_digest: {
            let legacy = analyzers::profile_digest(&runtime.workspace.id, limits);
            match &effective_policy {
                Some(policy) => policy.identity(&legacy),
                None => legacy,
            }
        },
        toolchain_digest: analyzers::toolchain_digest(&tools),
        state: if cancelled { "cancelled" } else { "completed" }.into(),
        completeness: completeness.into(),
        gate: Gate::Incomplete,
        reason,
        finding_count: findings.len(),
        finding_coverage: Some(coverage),
        findings,
        comparison_anchors,
        tools,
        capability_evidence,
        effective_policy,
        maintainability: Some(maintainability),
        security: Some(security),
        test_coverage: Some(assessment::TestCoverage::default()),
        assessment: None,
    };
    report.freeze_assessment();
    report
}

pub fn random_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| Error("random_unavailable"))?;
    Ok(hex(&bytes))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[(byte >> 4) as usize]));
        text.push(char::from(DIGITS[(byte & 15) as usize]));
    }
    text
}

pub(crate) fn digest_parts(parts: &[&[u8]]) -> String {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update((part.len() as u64).to_le_bytes());
        digest.update(part);
    }
    hex(&digest.finalize())
}

#[cfg(feature = "phase02-fixture")]
pub mod fixture {
    use super::{Error, Result};
    use std::{
        io::{ErrorKind, Read, Write},
        os::fd::FromRawFd,
        os::unix::net::UnixStream,
        sync::{
            Mutex, OnceLock,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };

    struct Checkpoint {
        name: String,
        stream: UnixStream,
        wait: Duration,
    }

    static CHANNEL: OnceLock<Mutex<Option<Checkpoint>>> = OnceLock::new();
    const LIMIT: Duration = Duration::from_secs(10);

    pub fn init(stop: &AtomicBool) -> Result<()> {
        let Some(value) = std::env::var_os("QTK_PHASE02_FIXTURE_FD") else {
            return Ok(());
        };
        let fd = value
            .to_str()
            .and_then(|text| text.parse::<i32>().ok())
            .filter(|fd| *fd > 2)
            .ok_or(Error("fixture_channel"))?;
        // This descriptor is supplied by the trusted fixture parent at startup.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(Error("fixture_channel"));
        }
        let mut stream = unsafe { UnixStream::from_raw_fd(fd) };
        stream.peer_addr().map_err(|_| Error("fixture_channel"))?;
        stream
            .set_read_timeout(Some(Duration::from_millis(20)))
            .map_err(|_| Error("fixture_channel"))?;
        stream
            .set_write_timeout(Some(LIMIT))
            .map_err(|_| Error("fixture_channel"))?;
        let name = read_line(&mut stream, stop, LIMIT)?;
        let (name, wait) = if name == "manual_analyzer_jscpd" {
            ("analyzer_jscpd".into(), Duration::from_secs(900))
        } else {
            (name, LIMIT)
        };
        CHANNEL
            .set(Mutex::new(Some(Checkpoint { name, stream, wait })))
            .map_err(|_| Error("fixture_channel"))
    }

    pub fn checkpoint(name: &str, stop: &AtomicBool) -> Result<()> {
        let Some(channel) = CHANNEL.get() else {
            return Ok(());
        };
        let mut slot = channel.lock().map_err(|_| Error("fixture_channel"))?;
        if !slot.as_ref().is_some_and(|selected| selected.name == name) {
            return Ok(());
        }
        let Checkpoint { mut stream, wait, .. } = slot.take().ok_or(Error("fixture_channel"))?;
        drop(slot);
        stream
            .write_all(b"ready\n")
            .map_err(|_| Error("fixture_channel"))?;
        if read_line(&mut stream, stop, wait)? != "release" {
            return Err(Error("fixture_channel"));
        }
        Ok(())
    }

    pub(crate) fn selected(name: &str) -> bool {
        CHANNEL.get().is_some_and(|channel| {
            channel.lock().is_ok_and(|slot| {
                slot.as_ref().is_some_and(|selected| selected.name == name)
            })
        })
    }

    fn read_line(stream: &mut UnixStream, stop: &AtomicBool, wait: Duration) -> Result<String> {
        let deadline = Instant::now() + wait;
        let mut text = String::new();
        while text.len() < 64 && Instant::now() < deadline {
            if stop.load(Ordering::Relaxed) {
                return Err(Error("cancelled"));
            }
            let mut byte = [0];
            match stream.read(&mut byte) {
                Ok(1) if byte[0] == b'\n' => return Ok(text),
                Ok(1) if byte[0].is_ascii_lowercase() || byte[0] == b'_' => {
                    text.push(byte[0].into())
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) => {}
                _ => break,
            }
        }
        Err(Error("fixture_channel"))
    }
}

#[cfg(not(feature = "phase02-fixture"))]
pub mod fixture {
    use super::{AtomicBool, Result};

    pub fn init(_stop: &AtomicBool) -> Result<()> {
        Ok(())
    }

    pub fn checkpoint(_name: &str, _stop: &AtomicBool) -> Result<()> {
        Ok(())
    }
}
