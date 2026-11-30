//! One local executor, independently owned by the CLI invocation or stdio session.

pub mod auth;
pub mod local_baseline;
pub(crate) mod remote;

use crate::{
    Error, Gate, Result, RunReport, Runtime, Workspace, analyzers, digest_parts, execution,
    findings, fixture, random_id, sources,
    storage::{self, Store},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::File,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceKey(String);

impl WorkspaceKey {
    pub(crate) fn new(id: &str, generation: &str, root_identity: &str) -> Self {
        Self(digest_parts(&[
            b"workspace:v1",
            id.as_bytes(),
            generation.as_bytes(),
            root_identity.as_bytes(),
        ]))
    }

    pub(crate) fn storage_namespace(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Accepted,
    Running,
    Cancelling,
    Completed,
    Cancelled,
    Failed,
}

impl RunState {
    pub(crate) fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Cancelled | Self::Failed)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunRecord {
    pub run_id: String,
    pub state: RunState,
    pub reason: Option<String>,
    pub report: Option<RunReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) lineage: Option<sources::git_lineage::Evidence>,
    #[serde(skip)]
    error: Option<Error>,
}

struct Progress {
    record: Mutex<RunRecord>,
    stop: AtomicBool,
}

impl Progress {
    fn record(&self) -> MutexGuard<'_, RunRecord> {
        self.record
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn cancel(&self) -> RunRecord {
        let mut record = self.record();
        if !record.state.is_terminal() {
            self.stop.store(true, Ordering::Relaxed);
            record.state = RunState::Cancelling;
        }
        record.clone()
    }
}

struct Job {
    key: WorkspaceKey,
    progress: Arc<Progress>,
    worker: JoinHandle<()>,
}

pub struct Supervisor {
    workspace: Workspace,
    store: Store,
    active: Mutex<Option<Job>>,
    closed: AtomicBool,
    _lock: File,
}

impl Supervisor {
    pub fn open(workspace: Workspace) -> Result<Self> {
        let lock = storage::lock(&workspace.state_dir)?;
        let store = Store::new(&workspace.state_dir)?;
        store.recover(workspace.key())?;
        Ok(Self {
            workspace,
            store,
            active: Mutex::new(None),
            closed: AtomicBool::new(false),
            _lock: lock,
        })
    }

    pub fn workspace(&self) -> &Workspace {
        &self.workspace
    }

    fn scope(&self, key: &WorkspaceKey) -> Result<()> {
        if key != self.workspace.key() {
            return Err(Error("run_not_found"));
        }
        Ok(())
    }

    pub fn start(&self, key: &WorkspaceKey) -> Result<RunRecord> {
        self.scope(key)?;
        let mut slot = self
            .active
            .lock()
            .map_err(|_| Error("executor_unavailable"))?;
        if self.closed.load(Ordering::Relaxed) {
            return Err(Error("executor_unavailable"));
        }
        if let Some(job) = slot.as_ref() {
            if !job.progress.record().state.is_terminal() {
                return Err(Error("analysis_busy"));
            }
            if let Some(job) = slot.take() {
                job.worker
                    .join()
                    .map_err(|_| Error("executor_unavailable"))?;
            }
        }
        let record = RunRecord {
            run_id: random_id()?,
            state: RunState::Accepted,
            reason: None,
            report: None,
            lineage: None,
            error: None,
        };
        let admitted_at = crate::policy::now_ms()?;
        let (admission, baseline) = local_baseline::admit(&self.store, &self.workspace)?;
        let progress = Arc::new(Progress {
            record: Mutex::new(record.clone()),
            stop: AtomicBool::new(false),
        });
        let worker_progress = Arc::clone(&progress);
        let workspace = self.workspace.clone();
        let store = self.store.clone();
        let worker = thread::Builder::new()
            .name("qtk-analysis".into())
            .spawn(move || execute(&workspace, &store, &worker_progress, admitted_at, admission, baseline))
            .map_err(|_| Error("executor_unavailable"))?;
        *slot = Some(Job {
            key: key.clone(),
            progress,
            worker,
        });
        Ok(record)
    }

    pub fn status(&self, key: &WorkspaceKey, id: &str) -> Result<RunRecord> {
        self.access(key, id, |progress| progress.record().clone())
    }

    pub fn cancel(&self, key: &WorkspaceKey, id: &str) -> Result<RunRecord> {
        self.access(key, id, Progress::cancel)
    }

    fn access(
        &self,
        key: &WorkspaceKey,
        id: &str,
        current: impl FnOnce(&Progress) -> RunRecord,
    ) -> Result<RunRecord> {
        self.scope(key)?;
        if !storage::valid_run_id(id) {
            return Err(Error("run_not_found"));
        }
        let slot = self
            .active
            .lock()
            .map_err(|_| Error("executor_unavailable"))?;
        if let Some(job) = slot
            .as_ref()
            .filter(|job| &job.key == key && job.progress.record().run_id == id)
        {
            return Ok(current(&job.progress));
        }
        drop(slot);
        self.store.load(&self.workspace, id)
    }

    pub fn foreground(&self, interrupted: &AtomicBool) -> Result<RunReport> {
        let key = self.workspace.key();
        let started = self.start(key)?;
        loop {
            if interrupted.load(Ordering::Relaxed) {
                self.cancel(key, &started.run_id)?;
            }
            let record = self.status(key, &started.run_id)?;
            if record.state.is_terminal() {
                return record
                    .report
                    .ok_or(record.error.unwrap_or(Error("analysis_failed")));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    pub(crate) fn shutdown(&self) {
        let mut slot = self
            .active
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.closed.store(true, Ordering::Relaxed);
        if let Some(job) = slot.take() {
            job.progress.cancel();
            let _ = job.worker.join();
        }
    }
}

pub fn read_history(workspace: &Workspace, id: &str) -> Result<RunRecord> {
    if !storage::valid_run_id(id) {
        return Err(Error("run_not_found"));
    }
    Store::new(&workspace.state_dir)?.load(workspace, id)
}

pub fn compare_history(workspace: &Workspace, base: &str, head: &str, offset: usize)
    -> Result<crate::assessment::comparison::Comparison>
{
    compare_assessments(workspace, Some(base), head, None, offset)
}

pub fn compare_assessments(
    workspace: &Workspace, base_id: Option<&str>, head_id: &str, assessment: Option<&str>, offset: usize,
) -> Result<crate::assessment::comparison::Comparison> {
    use crate::assessment::comparison;
    let store = Store::new(&workspace.state_dir)?;
    let head = store.load(workspace, head_id)?;
    let original = head.report.as_ref().ok_or(Error("comparison_unavailable"))?;
    let derived;
    let report = if let Some(id) = assessment
        && original.assessment.as_ref().is_none_or(|value| value.id != id)
    {
        derived = local_baseline::assessment(workspace, head_id)?;
        if derived.assessment.as_ref().is_none_or(|value| value.id != id) {
            return Err(Error("assessment_not_found"));
        }
        &derived
    } else {
        original
    };
    let (logical, replacement) = comparison::baseline_run(report, base_id)?;
    let base = store.load(workspace, replacement.unwrap_or(logical))?;
    let mut base_report = base.report.ok_or(Error("comparison_unavailable"))?;
    base_report.run_id = logical.to_owned();
    let mut pair = comparison::compare(&base_report, report, base.lineage.as_ref(), head.lineage.as_ref(), offset)?;
    pair.use_selected_assessment(report)?;
    Ok(pair)
}

pub fn capabilities(transport: &str) -> Value {
    let tools: Vec<_> = analyzers::TOOL_VERSIONS
        .iter()
        .map(|(tool, version, parser_version)| {
            json!({"tool":tool, "version":version, "parser_version":parser_version})
        })
        .collect();
    json!({
        "schema_version": 1,
        "mode": "local",
        "transport": transport,
        "language": "python",
        "source": "git_working_tree",
        "tools": tools,
        "matrix": analyzers::registry::matrix(),
        "limits": {
            "tool_timeout_seconds": execution::DEFAULT_TIMEOUT.as_secs(),
            "capture_timeout_seconds": sources::CAPTURE_TIMEOUT.as_secs(),
            "max_tool_output_bytes": execution::MAX_OUTPUT,
            "max_sandbox_tmp_bytes": execution::MAX_SANDBOX_TMP,
            "max_user_processes": execution::MAX_USER_PROCESSES,
            "max_source_file_bytes": sources::MAX_FILE,
            "max_source_total_bytes": sources::MAX_BYTES,
            "max_source_paths": sources::MAX_PATHS,
            "max_record_bytes": storage::MAX_RECORD,
            "max_retained_findings": findings::MAX_RETAINED_COUNT,
            "max_retained_finding_bytes": findings::MAX_RETAINED_BYTES,
            "max_finding_page_size": findings::MAX_PAGE,
            "max_finding_response_bytes": findings::MAX_RESPONSE,
        },
    })
}

#[derive(Serialize)]
pub struct Diagnostic {
    pub component: &'static str,
    pub status: &'static str,
    pub reason: Option<&'static str>,
    pub action: Option<&'static str>,
}

impl Diagnostic {
    fn check(component: &'static str, result: Result<()>, action: &'static str) -> Self {
        let reason = result.err().map(|error| error.0);
        Self {
            component,
            status: if reason.is_some() {
                "unavailable"
            } else {
                "ready"
            },
            reason,
            action: reason.map(|_| action),
        }
    }
}

#[derive(Serialize)]
pub struct DoctorReport {
    schema_version: u32,
    pub status: &'static str,
    pub checks: Vec<Diagnostic>,
    capabilities: Value,
}

pub fn doctor(workspace: Result<Workspace>, stop: &AtomicBool) -> DoctorReport {
    let mut checks = vec![Diagnostic::check(
        "workspace",
        workspace.as_ref().map(|_| ()).map_err(|error| *error),
        "Select an approved workspace and check owner.json and its private state directory.",
    )];
    if let Ok(workspace) = workspace {
        let runtime = Runtime {
            workspace: &workspace,
            stop,
        };
        let boundary = execution::probe_boundary(&workspace.state_dir, stop);
        checks.push(Diagnostic::check(
            "boundary",
            boundary,
            "Check that Linux user namespaces and bubblewrap are available.",
        ));
        if boundary.is_ok() {
            checks.push(Diagnostic::check(
                "git",
                sources::probe_git(&runtime),
                "Check Git and use an approved working tree with a local .git directory.",
            ));
            checks.extend(analyzers::check_installation(&runtime).map(|(tool, result)| {
                Diagnostic::check(
                    tool,
                    result,
                    "Check the pinned tool installation and its required runtime.",
                )
            }));
        }
    }
    DoctorReport {
        schema_version: 1,
        status: if checks.iter().all(|check| check.reason.is_none()) {
            "ready"
        } else {
            "unavailable"
        },
        checks,
        capabilities: capabilities("cli"),
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn execute(
    workspace: &Workspace, store: &Store, progress: &Progress, admitted_at: i64, admission: u64,
    baseline: Option<local_baseline::Baseline>,
) {
    let runtime = Runtime {
        workspace,
        stop: &progress.stop,
    };
    let run_id = progress.record().run_id.clone();
    let outcome = (|| {
        fixture::checkpoint("run_accepted", &progress.stop)?;
        {
            let mut record = progress.record();
            if record.state == RunState::Cancelling {
                return Err(Error("cancelled"));
            }
            record.state = RunState::Running;
        }
        let snapshot = sources::capture(&runtime)?;
        let lineage = sources::local_lineage(&snapshot, &runtime).ok();
        let promotion = baseline.as_ref()
            .and_then(|_| local_baseline::PromotionFence::capture(&snapshot, &runtime));
        let mut report = crate::analyze_with_policy(&snapshot, &runtime, run_id, Ok(admitted_at));
        // The replay store holds exact source bytes. Keep confirmed secrets out
        // of it even when the redacted scan can serve as an explicit baseline.
        let saved = report.completeness == "complete"
            && report.security.as_ref().and_then(|security| security.secret_count) == Some(0)
            && store.save_local_snapshot(workspace.key(), snapshot,
                baseline.as_ref().map(|baseline| baseline.snapshot_digest.as_str())).is_ok();
        let mut finalize = None;
        if let Some(baseline) = &baseline {
            finalize = local_baseline::prepare(store, workspace, baseline, &mut report,
                lineage.as_ref(), admission, if saved { promotion } else { None })?;
        }
        Ok((report, lineage, finalize))
    })();
    let mut record = progress.record();
    let mut finalization = None;
    match outcome {
        Ok((report, lineage, finalize)) => {
            record.report = Some(report);
            record.lineage = lineage;
            finalization = finalize;
        }
        Err(error) => {
            record.reason = Some(error.0.into());
            record.error = Some(error);
        }
    }
    if progress.stop.load(Ordering::Relaxed) {
        finalization = None;
        record.state = RunState::Cancelled;
        record.reason = Some("cancelled".into());
        record.error = Some(Error("cancelled"));
        if let Some(report) = &mut record.report {
            report.state = "cancelled".into();
            report.completeness = "incomplete".into();
            report.gate = Gate::Incomplete;
            report.reason = Some("cancelled".into());
            report.freeze_assessment();
        }
    } else if let Some(report) = &record.report {
        record.reason = report.reason.clone();
        record.state = RunState::Completed;
    } else {
        record.state = RunState::Failed;
    }
    let publication = (|| {
        if let Some(finalize) = &finalization {
            finalize.record(store, workspace)?;
        }
        store.publish(workspace.key(), &record)
    })();
    if publication.is_err() {
        record.state = RunState::Failed;
        record.report = None;
        record.reason = Some("run_store_failed".into());
        record.error = Some(Error("run_store_failed"));
    } else if finalization.is_some() {
        drop(record);
        // Readers still see the original immutable assessment during a recheck.
        // The durable intent is left for the next admission on interruption.
        let _ = fixture::checkpoint("local_baseline_pending", &progress.stop)
            .and_then(|()| local_baseline::recover(store, &runtime));
    }
}
