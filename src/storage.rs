//! Private, immutable terminal runs scoped by trusted registration.

pub(crate) mod server;

use crate::{
    Error, Result, Workspace,
    application::{RunRecord, RunState, WorkspaceKey, local_baseline::Baseline},
    execution, fixture,
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

pub(crate) const MAX_RECORD: u64 = 64 * 1024 * 1024;
const FAILED: Error = Error("run_store_failed");
const NOT_FOUND: Error = Error("run_not_found");
const FORMAT: u32 = 1;
const VERSION_DIR: &str = "v1";
const PENDING: &str = ".pending";

pub(crate) fn lock(state: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .mode(0o600)
        .open(state.join("executor.lock"))
        .map_err(|_| Error("executor_unavailable"))?;
    if !file.metadata().is_ok_and(|metadata| {
        metadata.is_file()
            && metadata.mode() & 0o077 == 0
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.nlink() == 1
    }) {
        return Err(Error("executor_unavailable"));
    }
    file.try_lock().map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => Error("executor_busy"),
        std::fs::TryLockError::Error(_) => Error("executor_unavailable"),
    })?;
    Ok(file)
}

#[derive(Clone)]
pub(crate) struct Store(PathBuf);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredRun<T> {
    format_version: u32,
    workspace_binding: String,
    record: T,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    assessment_integrity: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LocalValue<T> {
    value: T,
    integrity: String,
}

fn local_integrity(key: &WorkspaceKey, name: &str, value: &impl Serialize) -> Result<String> {
    let encoded = serde_json::to_vec(value).map_err(|_| FAILED)?;
    Ok(crate::digest_parts(&[
        b"local-baseline-storage:v1", key.storage_namespace().as_bytes(), name.as_bytes(), &encoded,
    ]))
}

impl Store {
    pub(crate) fn new(state: &Path) -> Result<Self> {
        let path = state.join("runs");
        execution::ensure_private_directory(&path)?;
        Ok(Self(path))
    }

    pub(crate) fn baseline(&self, key: &WorkspaceKey) -> Result<Option<Baseline>> {
        self.local_value(key, "selection")
    }

    pub(crate) fn local_value<T: serde::de::DeserializeOwned + Serialize>(
        &self, key: &WorkspaceKey, name: &str,
    ) -> Result<Option<T>> {
        let version = match self.local_namespace(key, false) {
            Ok(version) => version,
            Err(error) if error.0 == NOT_FOUND.0 => return Ok(None),
            Err(error) => return Err(error),
        };
        match record_file(&fd_path(&version).join(name)) {
            Ok(file) => {
                let stored: LocalValue<T> = decode(file)?;
                if stored.integrity != local_integrity(key, name, &stored.value)? {
                    return Err(FAILED);
                }
                Ok(Some(stored.value))
            }
            Err(error) if error.0 == NOT_FOUND.0 => Ok(None),
            Err(error) => Err(error),
        }
    }

    // Callers hold the workspace executor lock. The referenced immutable run
    // must have been published before the selection becomes visible.
    pub(crate) fn set_baseline(&self, key: &WorkspaceKey, baseline: &Baseline) -> Result<()> {
        self.set_local_value(key, "selection", baseline)
    }

    pub(crate) fn set_local_value(
        &self, key: &WorkspaceKey, name: &str, value: &impl Serialize,
    ) -> Result<()> {
        let version = self.local_namespace(key, true)?;
        let root = fd_path(&version);
        // All local metadata is written under the workspace executor lock.
        let temporary = root.join(".metadata.pending");
        remove_pending(&temporary)?;
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|_| FAILED)?;
        let result = (|| {
            let mut writer = LimitedWriter { file: &mut file, remaining: MAX_RECORD };
            serde_json::to_writer(&mut writer, &LocalValue {
                value, integrity: local_integrity(key, name, value)?,
            }).map_err(|_| FAILED)?;
            file.sync_all().map_err(|_| FAILED)?;
            fs::rename(&temporary, root.join(name)).map_err(|_| FAILED)?;
            version.sync_all().map_err(|_| FAILED)
        })();
        let _ = fs::remove_file(temporary);
        result
    }

    pub(crate) fn clear_local_value(&self, key: &WorkspaceKey, name: &str) -> Result<()> {
        let version = self.local_namespace(key, false)?;
        remove_pending(&fd_path(&version).join(name))?;
        version.sync_all().map_err(|_| FAILED)
    }

    fn local_namespace(&self, key: &WorkspaceKey, create: bool) -> Result<File> {
        let namespace = directory(&self.0.join(key.storage_namespace()))?;
        let path = fd_path(&namespace).join("baseline-v1");
        if create {
            execution::ensure_private_directory(&path)?;
            namespace.sync_all().map_err(|_| FAILED)?;
        }
        directory(&path)
    }

    pub(crate) fn save_local_snapshot(
        &self, key: &WorkspaceKey, snapshot: crate::Snapshot, pinned: Option<&str>,
    ) -> Result<()> {
        const SNAPSHOTS: usize = 8;
        let version = self.local_namespace(key, true)?;
        let path = fd_path(&version).join("snapshots");
        execution::ensure_private_directory(&path)?;
        version.sync_all().map_err(|_| FAILED)?;
        let parent = directory(&path)?;
        let root = fd_path(&parent);
        let destination = root.join(&snapshot.digest);
        if directory(&destination).is_ok() {
            return Ok(());
        }
        let mut saved = Vec::new();
        for entry in fs::read_dir(&root).map_err(|_| FAILED)? {
            let entry = entry.map_err(|_| FAILED)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if valid_run_id(name) {
                // A capture interrupted before its digest name was published.
                fs::remove_dir_all(entry.path()).map_err(|_| FAILED)?;
            } else if valid_digest(name) && Some(name) != pinned {
                saved.push((entry.metadata().map_err(|_| FAILED)?.modified().map_err(|_| FAILED)?, entry.path()));
            }
        }
        saved.sort_unstable();
        let discard = saved.len().saturating_sub(SNAPSHOTS - 1);
        for (_, path) in saved.into_iter().take(discard) {
            fs::remove_dir_all(path).map_err(|_| FAILED)?;
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        let staged = crate::sources::snapshot_upload::stage_captured(&root, snapshot, deadline)?;
        fs::rename(&staged.path, destination).map_err(|_| FAILED)?;
        parent.sync_all().map_err(|_| FAILED)
    }

    pub(crate) fn local_snapshot(&self, key: &WorkspaceKey, digest: &str) -> Result<crate::Snapshot> {
        if !valid_digest(digest) {
            return Err(FAILED);
        }
        let version = self.local_namespace(key, false)?;
        let snapshots = directory(&fd_path(&version).join("snapshots"))?;
        let path = fs::read_link(fd_path(&snapshots)).map_err(|_| FAILED)?;
        crate::Snapshot::reopen(&path.join(digest), digest)
    }

    // Called with the stable executor lock held. Readers never recover pending data.
    pub(crate) fn recover(&self, key: &WorkspaceKey) -> Result<()> {
        let root = directory(&self.0)?;
        let namespace_path = fd_path(&root).join(key.storage_namespace());
        execution::ensure_private_directory(&namespace_path)?;
        let namespace = directory(&namespace_path)?;
        let version_path = fd_path(&namespace).join(VERSION_DIR);
        execution::ensure_private_directory(&version_path)?;
        let version = directory(&version_path)?;
        // Record publication also depends on durable links to its directories.
        for parent in [
            &namespace,
            &root,
            &directory(self.0.parent().ok_or(FAILED)?)?,
        ] {
            parent.sync_all().map_err(|_| FAILED)?;
        }
        let root = fd_path(&version);
        remove_pending(&root.join(PENDING))?;
        version.sync_all().map_err(|_| FAILED)
    }

    pub(crate) fn publish(&self, key: &WorkspaceKey, record: &RunRecord) -> Result<()> {
        if !valid_run_id(&record.run_id) || !record.state.is_terminal() {
            return Err(FAILED);
        }
        let namespace = directory(&self.0.join(key.storage_namespace()))?;
        let root = fd_path(&namespace);
        match fs::symlink_metadata(root.join(&record.run_id)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => return Err(FAILED),
        }
        let version = directory(&root.join(VERSION_DIR))?;
        let temporary = fd_path(&version).join(PENDING);
        let final_path = fd_path(&version).join(&record.run_id);
        let destination = CString::new(record.run_id.as_str()).map_err(|_| FAILED)?;
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|_| FAILED)?;
        let result = (|| {
            let mut writer = io::BufWriter::new(LimitedWriter {
                file: &mut file,
                remaining: MAX_RECORD,
            });
            serde_json::to_writer(
                &mut writer,
                &StoredRun {
                    format_version: FORMAT,
                    workspace_binding: key.storage_namespace().into(),
                    record,
                    assessment_integrity: assessment_integrity(record)?,
                },
            )
            .map_err(|_| FAILED)?;
            writer.flush().map_err(|_| FAILED)?;
            drop(writer);
            file.sync_all().map_err(|_| FAILED)?;
            fixture::checkpoint("before_run_publish", &AtomicBool::new(false)).map_err(|_| FAILED)?;
            // Readers see neither a partial file nor a failed directory sync.
            version.lock().map_err(|_| FAILED)?;
            let fd = version.as_raw_fd();
            // Both paths are a single component in the same open, private directory.
            if unsafe {
                libc::renameat2(
                    fd,
                    c".pending".as_ptr(),
                    fd,
                    destination.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            } == -1 {
                return Err(FAILED);
            }
            let synced = fixture::checkpoint("await_run_sync", &AtomicBool::new(false))
                .map_err(|_| FAILED)
                .and_then(|()| version.sync_all().map_err(|_| FAILED));
            if synced.is_err() {
                let _ = fs::remove_file(final_path);
                let _ = version.sync_all();
            }
            synced
        })();
        let _ = fs::remove_file(temporary);
        result
    }

    pub(crate) fn load(&self, workspace: &Workspace, id: &str) -> Result<RunRecord> {
        if !valid_run_id(id) {
            return Err(NOT_FOUND);
        }
        let binding = workspace.key().storage_namespace();
        let namespace = directory(&self.0.join(binding))?;
        let root = fd_path(&namespace);
        let current = (|| {
            let version = directory(&root.join(VERSION_DIR))?;
            version.lock_shared().map_err(|_| FAILED)?;
            let file = record_file(&fd_path(&version).join(id))?;
            // The opened file is immutable. Release the publication lock before decoding.
            drop(version);
            let envelope: StoredRun<RunRecord> = decode(file)?;
            if envelope.format_version != FORMAT || envelope.workspace_binding != binding
                || assessment_integrity(&envelope.record)? != envelope.assessment_integrity
            {
                return Err(FAILED);
            }
            Ok(envelope.record)
        })();
        let mut record = match current {
            // Earlier releases kept an unversioned record in the same private registration namespace.
            Err(error) if error.0 == NOT_FOUND.0 => decode(record_file(&root.join(id))?)?,
            other => other?,
        };
        if record.run_id != id
            || !record.state.is_terminal()
            || (record.state == RunState::Completed && record.report.is_none())
            || (record.state == RunState::Failed && record.report.is_some())
            || record.reason.as_ref().is_some_and(|reason| !valid_reason(reason))
            || record.report.as_ref().is_some_and(|report| {
                let coverage = report.finding_coverage();
                report.schema_version != 1
                    || report.run_id != id
                    || report.workspace_id != workspace.id
                    || report.finding_count != report.findings.len()
                    || !coverage.matches(report)
                    || coverage.result_loss_reason.as_deref().is_some_and(|reason| !valid_reason(reason))
                    || report.reason != record.reason
                    || report.state != if record.state == RunState::Cancelled { "cancelled" } else { "completed" }
            })
        {
            return Err(FAILED);
        }
        if let Some(report) = &mut record.report {
            report.finding_coverage = Some(report.finding_coverage());
        }
        Ok(record)
    }
}

fn remove_pending(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(FAILED),
    }
}

fn assessment_integrity(record: &RunRecord) -> Result<Option<String>> {
    let Some(report) = &record.report else {
        return Ok(None);
    };
    let Some(assessment) = &report.assessment else {
        return Ok(None);
    };
    if !assessment.bound_to(report).map_err(|_| FAILED)? {
        return Err(FAILED);
    }
    let bytes = serde_json::to_vec(&(
        assessment, &report.maintainability, &report.security, &report.test_coverage,
        report.gate, &report.reason, &report.effective_policy,
    )).map_err(|_| FAILED)?;
    let digest = if let Some(lineage) = &record.lineage {
        if !lineage.valid()
            || lineage.capsule.selected != report.base
            || report.scope.content_digest(lineage.capsule.manifest_version).ok().as_deref()
                != Some(&lineage.capsule.content)
        {
            return Err(FAILED);
        }
        crate::digest_parts(&[b"stored-assessment-lineage:v1", &bytes, lineage.digest.as_bytes()])
    } else {
        crate::digest_parts(&[b"stored-assessment:v1", &bytes])
    };
    Ok(Some(digest))
}

pub(crate) fn valid_run_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_digest(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_reason(reason: &str) -> bool {
    !reason.is_empty()
        && reason.len() <= 64
        && reason.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}

fn fd_path(directory: &File) -> PathBuf {
    Path::new("/proc/self/fd").join(directory.as_raw_fd().to_string())
}

fn open_error(error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::NotFound {
        NOT_FOUND
    } else {
        FAILED
    }
}

fn directory(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
        .map_err(open_error)?;
    if !file.metadata().is_ok_and(|metadata| {
        metadata.mode() & 0o077 == 0 && metadata.uid() == unsafe { libc::geteuid() }
    }) {
        return Err(FAILED);
    }
    Ok(file)
}

fn record_file(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(open_error)?;
    if !file.metadata().is_ok_and(|metadata| {
        metadata.is_file()
            && metadata.len() <= MAX_RECORD
            && metadata.nlink() == 1
            && metadata.mode() & 0o077 == 0
            && metadata.uid() == unsafe { libc::geteuid() }
    }) {
        return Err(FAILED);
    }
    Ok(file)
}

fn decode<T: serde::de::DeserializeOwned>(file: File) -> Result<T> {
    serde_json::from_reader(io::BufReader::new(file.take(MAX_RECORD + 1))).map_err(|_| FAILED)
}

struct LimitedWriter<'a> {
    file: &'a mut File,
    remaining: u64,
}

impl Write for LimitedWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(io::Error::other("record limit"));
        }
        let written = self.file.write(bytes)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
