use super::lock;
mod baseline;
pub(crate) mod coverage;
pub(crate) mod github;
pub(crate) mod history;
pub(crate) mod projection;
mod recheck;
pub(crate) use baseline::{ConfirmedBaseline, SourceProof, authorization_key};
use crate::{
    Error, Result, RunReport, Runtime, Snapshot, Workspace, analyzers, digest_parts,
    application::auth::{
        AuthContext, IssuedToken, Project, Registration, Scope, is_hex, token_id, verifier,
    },
    application::remote::{
        self, BaselineReassessment, CacheStatus, CurrentRef, CurrentReport, GitProvenance, RemoteRun, ScanComponents,
        SnapshotProof, StartRun,
    },
    assessment::{Assessment, Projection, ScanEvidence, TestCoverage},
    execution::Scratch,
    hex,
    interfaces::server_config::{
        ServerConfig, github::{GitHubAppClient, REPOSITORY_MISMATCH, Repository},
    },
    policy::{self, FrozenPolicy, OwnerSettings},
    random_id,
    sources::{
        git_remote,
        snapshot_upload::{self, Header, MAX_WIRE, Staged},
    },
};
use sha2::{Digest, Sha256};
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const FAILED: Error = Error("storage_unavailable");
pub(crate) const NOT_FOUND: Error = Error("project_not_found");
pub(crate) const SNAPSHOT_NOT_FOUND: Error = Error("snapshot_not_found");
pub(crate) const UPLOAD_BUSY: Error = Error("upload_busy");
pub(crate) const RUN_NOT_FOUND: Error = Error("run_not_found");
pub(crate) const RUN_QUEUE_FULL: Error = Error("queue_full");
pub(crate) const RUN_STORAGE_FULL: Error = Error("storage_quota");
pub(crate) const RESULT_NOT_READY: Error = Error("result_not_ready");
const PROBE: &str = ".snapshot-write-probe";
const REPORT_LIMIT: i64 = 64 * 1024 * 1024;

#[derive(Clone)]
pub(crate) struct ServerStore {
    pub(crate) pool: SqlitePool,
}

pub(crate) const SETTINGS_CONFLICT: Error = Error("settings_conflict");
pub(crate) const OWNER_SESSION_EXPIRED: Error = Error("owner_session_expired");

#[derive(Clone, Copy)]
pub(crate) struct SettingsVersion<'a> {
    pub(crate) session: &'a str,
    pub(crate) generation: &'a str,
    pub(crate) revision: i64,
}

impl SettingsVersion<'_> {
    async fn check_session(&self, tx: &mut sqlx::SqliteConnection) -> Result<()> {
        let session_live: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM owner_sessions WHERE id = ? AND expires_at > unixepoch())",
        ).bind(self.session).fetch_one(&mut *tx).await.map_err(|_| FAILED)?;
        if !session_live {
            return Err(OWNER_SESSION_EXPIRED);
        }
        Ok(())
    }

    async fn check(&self, tx: &mut sqlx::SqliteConnection, project: &str) -> Result<()> {
        self.check_session(tx).await?;
        Self::check_registration(tx, project, self.generation, self.revision).await
    }

    async fn check_registration(
        tx: &mut sqlx::SqliteConnection, project: &str, generation: &str, revision: i64,
    ) -> Result<()> {
        let current: Option<(String, i64)> = sqlx::query_as(
            "SELECT generation, settings_revision FROM projects WHERE id = ? AND active = 1",
        ).bind(project).fetch_optional(tx).await.map_err(|_| FAILED)?;
        if current.as_ref().map(|(generation, revision)| (generation.as_str(), *revision))
            != (!generation.is_empty()).then_some((generation, revision))
        {
            return Err(SETTINGS_CONFLICT);
        }
        Ok(())
    }
}

#[derive(Clone, serde::Serialize, sqlx::FromRow)]
pub(crate) struct GitHubBinding {
    pub(crate) project_generation: String,
    pub(crate) binding_generation: String,
    pub(crate) settings_revision: i64,
    pub(crate) app_id: i64,
    pub(crate) installation_id: i64,
    pub(crate) repository_id: i64,
    pub(crate) full_name: String,
    pub(crate) default_ref: String,
    pub(crate) enabled: bool,
    pub(crate) forks_enabled: bool,
    pub(crate) boundary_proof: Option<String>,
    pub(crate) revoked_reason: Option<String>,
    pub(crate) verified_at: i64,
}

#[derive(serde::Serialize)]
pub(crate) struct GitHubSettings {
    pub(crate) project_generation: String,
    pub(crate) settings_revision: i64,
    pub(crate) binding: Option<GitHubBinding>,
    #[serde(skip)]
    git_url: String,
    #[serde(skip)]
    git_ref: String,
}

#[derive(Clone, Copy)]
pub(crate) enum GitHubSettingsChange {
    Bind { installation: i64, repository: i64 },
    Enable,
    Disable,
    Forks(bool),
    VerifyBoundary,
}

const GITHUB_UNBOUND: Error = Error("github_binding_missing");
const GITHUB_BOUNDARY_UNVERIFIED: Error = Error("github_boundary_unverified");

impl GitHubBinding {
    fn matches(&self, app: i64, installation: i64, repository: &Repository) -> bool {
        self.app_id == app && self.installation_id == installation
            && self.repository_id == repository.repository_id && self.full_name == repository.full_name
            && self.default_ref == repository.default_ref
    }

    pub(crate) fn boundary_verified(&self, config: &ServerConfig) -> bool {
        boundary_proof_valid(config, self.boundary_proof.as_deref())
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct GitHubBoundaryProof {
    version: u32,
    runtime_digest: String,
    checked_at: i64,
    checks: crate::execution::ForkBoundaryChecks,
}

pub(crate) fn boundary_proof_valid(config: &ServerConfig, proof: Option<&str>) -> bool {
    proof.and_then(|recorded| serde_json::from_str::<GitHubBoundaryProof>(recorded).ok())
        .is_some_and(|proof| proof.version == 1 && proof.checked_at > 0 && proof.checks.valid()
            && github_boundary_identity(config).is_ok_and(|current| current == proof.runtime_digest))
}

fn github_boundary_identity(config: &ServerConfig) -> Result<String> {
    let boot = fs::read("/proc/sys/kernel/random/boot_id").map_err(|_| GITHUB_BOUNDARY_UNVERIFIED)?;
    let mut runtime = Vec::new();
    for path in [Path::new("/proc/self/exe"), Path::new("/usr/bin/bwrap"), Path::new("/usr/bin/git"), &config.tool_dir] {
        let metadata = fs::metadata(path).map_err(|_| GITHUB_BOUNDARY_UNVERIFIED)?;
        for part in [metadata.dev().to_le_bytes(), metadata.ino().to_le_bytes(),
            metadata.mtime().to_le_bytes(), metadata.mtime_nsec().to_le_bytes()] {
            runtime.extend_from_slice(&part);
        }
    }
    let configuration = serde_json::to_vec(&(&config.data_dir, &config.tool_dir, &config.git_ca_file,
        &config.limits, &config.finding_retention, &config.policy, &config.project_policies))
        .map_err(|_| GITHUB_BOUNDARY_UNVERIFIED)?;
    Ok(digest_parts(&[
        b"github-fork-boundary:v2", &boot, &configuration, &runtime,
    ]))
}

/// Owns upload admission, durable input paths, and startup recovery under the service lock.
pub(crate) struct SnapshotStorage {
    pub(crate) staging: PathBuf,
    blobs: PathBuf,
    reports: PathBuf,
    report_reads: Arc<Semaphore>,
    installation_checks: Arc<Semaphore>,
    pub(crate) work: PathBuf,
    pub(crate) git_staging: PathBuf,
    store: ServerStore,
    config: Arc<ServerConfig>,
    // Serialize quota reads with the moment a reservation becomes a published reference.
    publish: tokio::sync::Mutex<()>,
    state: Mutex<UploadState>,
    faulted: AtomicBool,
    assessment_cursor: std::sync::atomic::AtomicI64,
}

#[derive(Default)]
struct UploadState {
    total: u32,
    projects: BTreeMap<String, u32>,
    overhead: u128,
    report_reserved: u128,
    git_active: BTreeMap<String, u64>,
}

pub(crate) struct GitPermit {
    storage: Arc<SnapshotStorage>,
    generation: String,
    physical: u128,
}

impl GitPermit {
    pub(crate) fn release_staging(&mut self) {
        let mut state = self.storage.state.lock().expect("upload state lock");
        state.overhead -= self.physical;
        self.physical = 0;
        *state
            .git_active
            .get_mut(&self.generation)
            .expect("active Git acquisition") = 0;
    }
}

impl Drop for GitPermit {
    fn drop(&mut self) {
        self.release_staging();
        self.storage
            .state
            .lock()
            .expect("upload state lock")
            .git_active
            .remove(&self.generation);
    }
}

struct PendingReport<'a> {
    storage: &'a SnapshotStorage,
    amount: u128,
}

impl Drop for PendingReport<'_> {
    fn drop(&mut self) {
        self.storage
            .state
            .lock()
            .expect("upload state lock")
            .report_reserved -= self.amount;
    }
}

pub(crate) struct UploadPermit {
    storage: Arc<SnapshotStorage>,
    generation: String,
    overhead: AtomicU64,
}

impl UploadPermit {
    pub(crate) fn reserve_metadata_blocks(&self, entries: usize) -> Result<()> {
        let (free, block) = self.storage.volume_space()?;
        // Storage blocks also cover the directory entries and partial blocks at file ends.
        let overhead = (entries as u64).saturating_mul(block).saturating_mul(2);
        let mut state = self.storage.state.lock().expect("upload state lock");
        if !self.storage.space_sufficient(
            free,
            state.total,
            state.overhead + state.report_reserved + u128::from(overhead),
        ) {
            return Err(FAILED);
        }
        state.overhead += u128::from(overhead);
        self.overhead.store(overhead, Ordering::Relaxed);
        Ok(())
    }
}

impl Drop for UploadPermit {
    fn drop(&mut self) {
        let mut state = self.storage.state.lock().expect("upload state lock");
        state.total -= 1;
        state.overhead -= u128::from(self.overhead.load(Ordering::Relaxed));
        if let Some(count) = state.projects.get_mut(&self.generation) {
            *count -= 1;
            if *count == 0 {
                state.projects.remove(&self.generation);
            }
        }
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct SnapshotRecord {
    pub(crate) id: String,
    pub(crate) digest: String,
}

pub(crate) enum RunInput {
    Snapshot(SnapshotRecord, Option<SourceProof>),
    Git {
        staged: Staged,
        provenance: GitProvenance,
        permit: GitPermit,
        authorization: i64,
    },
}

#[derive(Clone, Copy)]
pub(crate) enum RunActor<'a> {
    Token(&'a AuthContext),
    GitHub(&'a github::MainAdmission<'a>),
}

impl RunActor<'_> {
    fn principal(&self) -> &str {
        match self { Self::Token(auth) => &auth.token_id, Self::GitHub(run) => &run.binding.generation }
    }

    fn generation(&self) -> &str {
        match self { Self::Token(auth) => &auth.generation, Self::GitHub(run) => &run.binding.registration }
    }

    fn project(&self) -> &str {
        match self { Self::Token(auth) => &auth.project_id, Self::GitHub(run) => &run.binding.project }
    }
}

#[derive(Clone, sqlx::FromRow)]
pub(crate) struct Attempt {
    pub(crate) id: String,
    pub(crate) project: String,
    pub(crate) project_generation: String,
    pub(crate) snapshot_digest: String,
    pub(crate) profile_digest: String,
    frozen_policy: Option<String>,
    frozen_policy_digest: Option<String>,
    finding_max_count: u32,
    finding_max_bytes: u32,
    pub(crate) tools_digest: String,
    pub(crate) scan_input_key: Option<String>,
    pub(crate) scan_installation: Option<String>,
    pub(crate) attempt: i64,
    pub(crate) owner: String,
    pub(crate) timeout_secs: u32,
    pub(crate) reserved: i64,
    pub(crate) queued_ms: i64,
    pub(crate) queue_depth: i64,
    pub(crate) git_source: bool,
    pub(crate) baseline_recheck: bool,
}

impl Attempt {
    pub(crate) fn frozen_policy(&self) -> Result<Option<FrozenPolicy>> {
        FrozenPolicy::decode(self.frozen_policy.as_deref(), self.frozen_policy_digest.as_deref())
    }

    pub(crate) fn finding_retention(&self) -> crate::findings::Retention {
        crate::findings::Retention {
            max_count: self.finding_max_count as usize,
            max_bytes: self.finding_max_bytes as usize,
        }
    }
}

#[derive(sqlx::FromRow)]
struct ReportAsset {
    path: String,
    digest: String,
    bytes: i64,
}

#[derive(sqlx::FromRow)]
struct CachedRun {
    source_run: String,
    #[sqlx(flatten)]
    asset: ReportAsset,
    scan_digest: String,
    scan_bytes: i64,
    scan_key: String,
    #[sqlx(skip)]
    assessment: Option<(Assessment, (String, String))>,
}

pub(crate) struct PublishedReport {
    pub(crate) report: RunReport,
    pub(crate) body: ReportBody,
}

pub(crate) struct ReportBody {
    bytes: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for ReportBody {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl SnapshotStorage {
    pub(crate) async fn open(config: Arc<ServerConfig>, store: ServerStore) -> Result<Arc<Self>> {
        let storage = Arc::new(Self {
            staging: config.data_dir.join("snapshot-staging"),
            blobs: config.data_dir.join("snapshot-blobs"),
            reports: config.data_dir.join("run-reports"),
            report_reads: Arc::new(Semaphore::new(2)),
            installation_checks: Arc::new(Semaphore::new(2)),
            work: config.data_dir.join("run-work"),
            git_staging: config.data_dir.join("git-staging"),
            store,
            config,
            publish: tokio::sync::Mutex::new(()),
            state: Mutex::default(),
            faulted: AtomicBool::new(false),
            assessment_cursor: std::sync::atomic::AtomicI64::new(0),
        });
        let pool = &storage.store.pool;
        github::invalidate_fork_proofs(&storage).await?;
        let digests: Vec<String> = sqlx::query_scalar("SELECT digest FROM snapshot_blobs")
            .fetch_all(pool)
            .await
            .map_err(|_| FAILED)?;
        // Exclusive volume ownership ensures no prior process can still own an attempt.
        sqlx::query(
            "UPDATE runs SET state = CASE WHEN state = 'cancelling' THEN 'cancelled'
                    WHEN attempt >= max_attempts THEN 'failed' ELSE 'queued' END,
                reason = CASE WHEN state = 'cancelling' THEN 'cancelled'
                    WHEN attempt >= max_attempts THEN 'attempts_exhausted' ELSE NULL END,
                report_reserved = CASE WHEN state = 'cancelling' OR attempt >= max_attempts
                    THEN 0 ELSE report_reserved END,
                owner = NULL, lease_until = NULL WHERE state IN ('running', 'cancelling')",
        )
        .execute(pool)
        .await
        .map_err(|_| FAILED)?;
        let reports: Vec<ReportAsset> = sqlx::query_as(
            "SELECT DISTINCT report_path AS path, report_digest AS digest, report_bytes AS bytes
             FROM runs WHERE report_path IS NOT NULL",
        )
        .fetch_all(pool)
        .await
        .map_err(|_| FAILED)?;
        let report_reserved: i64 =
            sqlx::query_scalar("SELECT COALESCE(SUM(report_reserved), 0) FROM runs")
                .fetch_one(pool)
                .await
                .map_err(|_| FAILED)?;
        storage
            .state
            .lock()
            .expect("upload state lock")
            .report_reserved = report_reserved as u128;
        let setup = storage.clone();
        blocking(move || setup.recover(digests, reports)).await?;
        Ok(storage)
    }

    fn recover(&self, digests: Vec<String>, reports: Vec<ReportAsset>) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(30);
        ensure_directory(&self.staging)?;
        ensure_directory(&self.blobs)?;
        ensure_directory(&self.reports)?;
        ensure_directory(&self.work)?;
        ensure_directory(&self.git_staging)?;
        let mut live = BTreeSet::new();
        for digest in digests {
            if Instant::now() >= deadline || !is_hex(&digest, 64) {
                return Err(FAILED);
            }
            let path = self.blobs.join(&digest);
            let header = snapshot_upload::load(&path)?;
            if header.snapshot_digest != digest {
                return Err(FAILED);
            }
            snapshot_upload::confirm_tree(&path, &header, false)?;
            live.insert(digest);
        }
        clean_namespace(&self.staging, "", 32, &BTreeSet::new(), deadline)?;
        clean_namespace(&self.blobs, "", 64, &live, deadline)?;
        clean_namespace(&self.work, "scratch-", 32, &BTreeSet::new(), deadline)?;
        clean_namespace(
            &self.git_staging,
            "scratch-",
            32,
            &BTreeSet::new(),
            deadline,
        )?;
        let mut live_reports = BTreeSet::new();
        for asset in reports {
            if Instant::now() >= deadline || !is_hex(&asset.digest, 64) {
                return Err(FAILED);
            }
            if !is_hex(&asset.path, 32) || !(1..=REPORT_LIMIT).contains(&asset.bytes) {
                return Err(FAILED);
            }
            live_reports.insert(asset.path);
        }
        clean_namespace(&self.reports, "", 32, &live_reports, deadline)?;
        let probe = self.config.data_dir.join(PROBE);
        if probe.symlink_metadata().is_ok() {
            fs::remove_file(probe).map_err(|_| FAILED)?;
        }
        snapshot_upload::directory(&self.config.data_dir)?
            .sync_all()
            .map_err(|_| FAILED)?;
        if let Err(error) = self.probe_write() {
            self.note_failure(error);
        }
        Ok(())
    }

    pub(crate) async fn admit(self: &Arc<Self>, auth: &AuthContext) -> Result<Arc<UploadPermit>> {
        let _gate = self.publish.lock().await;
        let generation = auth.generation.clone();
        let limits = &self.config.limits;
        let (total, project) = {
            let state = self.state.lock().expect("upload state lock");
            (state.total, *state.projects.get(&generation).unwrap_or(&0))
        };
        if total >= limits.upload_global || project >= limits.upload_project {
            return Err(UPLOAD_BUSY);
        }
        let (global_bytes, project_bytes) = storage_usage(&self.store.pool, &generation).await?;
        let reserved = u64::from(total + 1) * MAX_WIRE as u64;
        let project_reserved = u64::from(project + 1) * MAX_WIRE as u64;
        let storage = self.clone();
        let space = blocking(move || storage.volume_space()).await;
        let mut state = self.state.lock().expect("upload state lock");
        let (git_global, git_own) = git_reservations(&state, &generation);
        if (global_bytes as u64)
            .saturating_add(reserved)
            .saturating_add(git_global)
            > limits.storage_global_bytes
            || (project_bytes as u64)
                .saturating_add(project_reserved)
                .saturating_add(git_own)
                > limits.storage_project_bytes
        {
            return Err(UPLOAD_BUSY);
        }
        if !space.is_ok_and(|(free, _)| {
            self.space_sufficient(
                free,
                state.total + 1,
                state.overhead + state.report_reserved,
            )
        }) || self.faulted.load(Ordering::Relaxed)
        {
            self.note_failure(FAILED);
            return Err(FAILED);
        }
        state.total += 1;
        *state.projects.entry(generation.clone()).or_default() += 1;
        Ok(Arc::new(UploadPermit {
            storage: self.clone(),
            generation,
            overhead: AtomicU64::new(0),
        }))
    }

    pub(crate) fn note_failure(&self, error: Error) {
        if error.0 == FAILED.0 && !self.faulted.swap(true, Ordering::Relaxed) {
            eprintln!("{{\"event\":\"storage_degraded\",\"reason\":\"storage_unavailable\"}}");
        }
    }

    pub(crate) fn faulted(&self) -> bool {
        self.faulted.load(Ordering::Relaxed)
    }

    pub(crate) async fn ready(self: &Arc<Self>) -> Result<()> {
        let _gate = self.publish.lock().await;
        let outcome = self.write_probe().await;
        if let Err(error) = outcome {
            self.note_failure(error);
        } else if self.faulted.swap(false, Ordering::Relaxed) {
            eprintln!("{{\"event\":\"storage_recovered\"}}");
        }
        outcome
    }

    async fn write_probe(self: &Arc<Self>) -> Result<()> {
        let storage = self.clone();
        blocking(move || storage.probe_write()).await?;
        let mut tx = self
            .store
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|_| FAILED)?;
        // An actual write also probes the WAL while the filesystem probe checks the volume.
        sqlx::query(
            "UPDATE _sqlx_migrations SET success = success WHERE version = 1 AND success = 1",
        )
        .execute(&mut *tx)
        .await
        .map_err(|_| FAILED)?;
        tx.commit().await.map_err(|_| FAILED)
    }

    fn probe_write(&self) -> Result<()> {
        let (free, _) = self.volume_space()?;
        {
            let state = self.state.lock().expect("upload state lock");
            if !self.space_sufficient(free, state.total, state.overhead + state.report_reserved) {
                return Err(FAILED);
            }
        }
        for path in [&self.staging, &self.blobs, &self.reports, &self.work] {
            let dir = snapshot_upload::directory(path)?;
            if unsafe {
                libc::faccessat(dir.as_raw_fd(), c".".as_ptr(), libc::W_OK, libc::AT_EACCESS)
            } < 0
            {
                return Err(FAILED);
            }
        }
        let path = self.config.data_dir.join(PROBE);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| FAILED)?;
        let result = file.write_all(b"probe\n").and_then(|()| file.sync_all());
        let cleanup = fs::remove_file(path);
        result.and(cleanup).map_err(|_| FAILED)?;
        snapshot_upload::directory(&self.config.data_dir)?
            .sync_all()
            .map_err(|_| FAILED)
    }

    fn volume_space(&self) -> Result<(u128, u64)> {
        volume_space(&self.config.data_dir)
    }

    fn space_sufficient(&self, available: u128, slots: u32, overhead: u128) -> bool {
        available
            >= u128::from(self.config.limits.storage_reserve_bytes)
                + u128::from(slots) * MAX_WIRE as u128
                + overhead
    }

    pub(crate) async fn publish(
        self: &Arc<Self>,
        permit: Arc<UploadPermit>,
        staged: Staged,
        auth: AuthContext,
    ) -> Result<SnapshotRecord> {
        let result = self.publish_staged(staged, &auth).await;
        drop(permit);
        result
    }

    async fn publish_staged(
        self: &Arc<Self>,
        staged: Staged,
        auth: &AuthContext,
    ) -> Result<SnapshotRecord> {
        let _gate = self.publish.lock().await;
        let digest = staged.header.snapshot_digest.clone();
        let count = (staged.metadata_bytes + staged.header.scope.analyzed_bytes) as i64;
        let storage = self.clone();
        let result = async {
            blocking(move || storage.publish_blob(&staged)).await?;
            self.record_snapshot(&auth.generation, &auth.token_id, &digest, count)
                .await
        }
        .await;
        let id = match result {
            Ok(id) => id,
            Err(error) => {
                self.remove_unreferenced(&digest).await?;
                return Err(error);
            }
        };
        blocking(|| {
            crate::fixture::checkpoint("snapshot_upload_committed", &AtomicBool::new(false))
        })
        .await?;
        Ok(SnapshotRecord { id, digest })
    }

    pub(crate) async fn git_target(&self, auth: &AuthContext) -> Result<git_remote::Target> {
        sqlx::query_as(
            "SELECT p.git_url, p.git_ref, p.git_credential_file, p.git_allowed_addresses
             FROM projects p JOIN tokens t ON p.generation = t.project_generation
             WHERE p.generation = ? AND p.active = 1 AND t.id = ? AND t.revoked = 0",
        )
        .bind(&auth.generation)
        .bind(&auth.token_id)
        .fetch_optional(&self.store.pool)
        .await
        .map_err(|_| FAILED)?
        .ok_or(NOT_FOUND)
    }

    pub(crate) async fn git_permission(
        &self, auth: &AuthContext, reference: &str,
    ) -> Result<Option<(i64, crate::sources::git_lineage::RefRole)>> {
        use crate::sources::git_lineage::RefRole;
        let entry: Option<(i64, bool)> = sqlx::query_as(
            "SELECT p.ref_authorization, p.git_ref = ?3 FROM projects p
             JOIN tokens t ON t.project_generation = p.generation
             WHERE p.generation = ?1 AND t.id = ?2 AND t.revoked = 0 AND p.active = 1
               AND (p.git_ref = ?3 OR EXISTS(SELECT 1 FROM comparison_refs
                    WHERE project_generation = p.generation AND ref = ?3))",
        ).bind(&auth.generation).bind(&auth.token_id).bind(reference)
            .fetch_optional(&self.store.pool).await.map_err(|_| FAILED)?;
        Ok(entry.map(|(epoch, default)| (epoch, if default { RefRole::Default } else { RefRole::ComparisonOnly })))
    }

    pub(crate) async fn admit_git(self: &Arc<Self>, auth: &AuthContext) -> Result<GitPermit> {
        self.reserve_git(&auth.generation).await
    }

    pub(crate) async fn reserve_git(self: &Arc<Self>, generation: &str) -> Result<GitPermit> {
        let _gate = self.publish.lock().await;
        let limits = &self.config.limits;
        let amount = limits.git_staging_bytes.saturating_add(MAX_WIRE as u64);
        let (used_global, used_own) = storage_usage(&self.store.pool, generation).await?;
        let storage = self.clone();
        let space = blocking(move || storage.volume_space()).await;
        let mut state = self.state.lock().expect("upload state lock");
        // A registration has exactly one ref, so its in-flight observation is exclusive.
        if state.git_active.len() >= limits.git_global as usize
            || state.git_active.contains_key(generation)
        {
            return Err(Error("git_acquisition_busy"));
        }
        let (git_global, _) = git_reservations(&state, generation);
        if (used_global as u64)
            .saturating_add(u64::from(state.total) * MAX_WIRE as u64)
            .saturating_add(git_global)
            .saturating_add(amount)
            > limits.storage_global_bytes
            || (used_own as u64)
                .saturating_add(
                    u64::from(*state.projects.get(generation).unwrap_or(&0))
                        * MAX_WIRE as u64,
                )
                .saturating_add(amount)
                > limits.storage_project_bytes
        {
            return Err(RUN_STORAGE_FULL);
        }
        // Include an upper bound for blocks left partially occupied by materialized files.
        let physical = space.as_ref().map_or(0, |(_, block)| {
            u128::from(amount) + u128::from(*block) * (crate::sources::MAX_PATHS as u128 * 2 + 4)
        });
        if !space.is_ok_and(|(free, _)| {
            self.space_sufficient(
                free,
                state.total,
                state.overhead + state.report_reserved + physical,
            )
        }) || self.faulted()
        {
            self.note_failure(FAILED);
            return Err(FAILED);
        }
        state.overhead += physical;
        state.git_active.insert(generation.to_owned(), amount);
        Ok(GitPermit {
            storage: self.clone(),
            generation: generation.to_owned(),
            physical,
        })
    }

    pub(crate) async fn existing_start(
        &self,
        auth: &AuthContext,
        key: &str,
        request: &StartRun,
    ) -> Result<Option<String>> {
        existing_run(&self.store.pool, RunActor::Token(auth), key, &request.request_digest()).await
    }

    pub(crate) async fn observe_git(
        &self,
        auth: &AuthContext,
        git_ref: &str,
        sha: Option<&str>,
    ) -> Result<i64> {
        sqlx::query_scalar(
            "INSERT INTO git_refs (project_generation, ref, sha, generation, observed_at)
             SELECT ?1, ?2, ?3, 1, CAST(unixepoch('subsec') * 1000 AS INTEGER) WHERE EXISTS (
                SELECT 1 FROM projects p JOIN tokens t ON p.generation = t.project_generation
                WHERE p.active = 1 AND p.generation = ?1 AND p.git_ref = ?2
                  AND t.id = ?4 AND t.revoked = 0
             )
             ON CONFLICT(project_generation, ref) DO UPDATE
             SET generation = git_refs.generation + (git_refs.sha IS NOT excluded.sha),
                 sha = excluded.sha, observed_at = excluded.observed_at
             RETURNING generation",
        )
        .bind(&auth.generation)
        .bind(git_ref)
        .bind(sha)
        .bind(&auth.token_id)
        .fetch_optional(&self.store.pool)
        .await
        .map_err(|_| FAILED)?
        .ok_or(Error("invalid_token"))
    }

    async fn record_snapshot(
        &self,
        generation: &str,
        token_id: &str,
        digest: &str,
        count: i64,
    ) -> Result<String> {
        // Keep the SQLite writer lock out of file publication and directory syncs.
        let mut tx = self
            .store
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|_| FAILED)?;
        let authorized: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM tokens t JOIN projects p ON p.generation = t.project_generation
                          WHERE t.id = ? AND t.project_generation = ? AND t.revoked = 0 AND p.active = 1)",
        ).bind(token_id).bind(generation).fetch_one(&mut *tx).await.map_err(|_| FAILED)?;
        if !authorized {
            return Err(Error("invalid_token"));
        }
        let id = Self::insert_snapshot(&mut tx, generation, digest, count).await?;
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(id)
    }

    async fn insert_snapshot(
        tx: &mut sqlx::SqliteConnection,
        generation: &str,
        digest: &str,
        count: i64,
    ) -> Result<String> {
        let stored: (i64,) = sqlx::query_as(
            "INSERT INTO snapshot_blobs (digest, bytes) VALUES (?, ?)
             ON CONFLICT(digest) DO UPDATE SET digest = excluded.digest RETURNING bytes",
        )
        .bind(digest)
        .bind(count)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| FAILED)?;
        if stored.0 != count {
            return Err(FAILED);
        }
        sqlx::query_scalar(
            "INSERT INTO snapshots (id, project_generation, digest) VALUES (?, ?, ?)
             ON CONFLICT(project_generation, digest) DO UPDATE SET digest = excluded.digest RETURNING id",
        ).bind(random_id()?).bind(generation).bind(digest).fetch_one(&mut *tx).await.map_err(|_| FAILED)
    }

    async fn remove_unreferenced(&self, digest: &str) -> Result<()> {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM snapshot_blobs WHERE digest = ?)")
                .bind(digest)
                .fetch_one(&self.store.pool)
                .await
                .map_err(|_| FAILED)?;
        if exists {
            return Ok(());
        }
        let blobs = self.blobs.clone();
        let path = blobs.join(digest);
        blocking(move || match fs::remove_dir_all(path) {
            Ok(()) => snapshot_upload::directory(&blobs)?
                .sync_all()
                .map_err(|_| FAILED),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(FAILED),
        })
        .await
    }

    fn publish_blob(&self, staged: &Staged) -> Result<()> {
        let before = snapshot_upload::directory(&self.staging)?;
        let after = snapshot_upload::directory(&self.blobs)?;
        let old_name = staged
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(FAILED)?;
        let old_name = CString::new(old_name).map_err(|_| FAILED)?;
        let digest = CString::new(staged.header.snapshot_digest.as_str()).map_err(|_| FAILED)?;
        let stop = AtomicBool::new(false);
        crate::fixture::checkpoint("snapshot_upload_staged", &stop)?;
        if unsafe {
            libc::renameat2(
                before.as_raw_fd(),
                old_name.as_ptr(),
                after.as_raw_fd(),
                digest.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } < 0
        {
            if io::Error::last_os_error().kind() != io::ErrorKind::AlreadyExists {
                return Err(FAILED);
            }
            let path = self.blobs.join(&staged.header.snapshot_digest);
            if snapshot_upload::load(&path)?.snapshot_digest != staged.header.snapshot_digest {
                return Err(FAILED);
            }
            snapshot_upload::confirm_tree(&path, &staged.header, true)?;
        }
        before
            .sync_all()
            .and_then(|()| after.sync_all())
            .map_err(|_| FAILED)?;
        crate::fixture::checkpoint("snapshot_upload_renamed", &stop)
    }

    pub(crate) async fn snapshot(&self, auth: &AuthContext, id: &str) -> Result<SnapshotRecord> {
        if !is_hex(id, 32) {
            return Err(SNAPSHOT_NOT_FOUND);
        }
        sqlx::query_as("SELECT id, digest FROM snapshots WHERE project_generation = ? AND id = ?")
            .bind(&auth.generation)
            .bind(id)
            .fetch_optional(&self.store.pool)
            .await
            .map_err(|_| FAILED)?
            .ok_or(SNAPSHOT_NOT_FOUND)
    }

    pub(crate) async fn header(&self, record: &SnapshotRecord) -> Result<Header> {
        if !is_hex(&record.digest, 64) {
            return Err(FAILED);
        }
        let digest = record.digest.clone();
        let path = self.blobs.join(&digest);
        blocking(move || {
            let header = snapshot_upload::load(&path)?;
            if header.snapshot_digest != digest {
                return Err(FAILED);
            }
            Ok(header)
        })
        .await
    }

    pub(crate) async fn coverage_snapshot(&self, record: &SnapshotRecord) -> Result<(Header, File)> {
        let header = self.header(record).await?;
        let root = self.blobs.join(&record.digest);
        blocking(move || {
            header.validate()?;
            Ok((header, snapshot_upload::directory(&root.join("tree"))?))
        })
        .await
    }

    pub(crate) async fn snapshot_proof(
        &self,
        auth: &AuthContext,
        snapshot: &SnapshotRecord,
    ) -> Result<Option<SnapshotProof>> {
        sqlx::query_as(
            "SELECT s.project_generation AS registration, p.ref AS git_ref, p.sha,
                    p.verified_scope, p.profile_digest
             FROM snapshot_git_proofs p JOIN snapshots s ON s.id = p.snapshot_id
             WHERE s.id = ? AND s.project_generation = ?",
        )
        .bind(&snapshot.id)
        .bind(&auth.generation)
        .fetch_optional(&self.store.pool)
        .await
        .map_err(|_| FAILED)
    }

    pub(crate) async fn write_snapshot_proof(
        &self,
        auth: &AuthContext,
        snapshot: &SnapshotRecord,
        proof: &SnapshotProof,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO snapshot_git_proofs (snapshot_id, ref, sha, verified_scope, profile_digest)
             SELECT s.id, p.git_ref, ?4, ?5, ?6
             FROM snapshots s JOIN projects p ON p.generation = s.project_generation
                  JOIN tokens t ON t.project_generation = s.project_generation
             WHERE s.id = ?1 AND s.project_generation = ?2 AND t.id = ?3 AND t.revoked = 0
               AND p.active = 1 AND p.git_ref = ?7
             ON CONFLICT (snapshot_id) DO NOTHING",
        )
        .bind(&snapshot.id).bind(&auth.generation).bind(&auth.token_id)
        .bind(&proof.sha).bind(&proof.verified_scope).bind(&proof.profile_digest).bind(&proof.git_ref)
        .execute(&self.store.pool).await.map_err(|_| FAILED)?;
        Ok(())
    }

    pub(crate) async fn run_history(
        &self,
        auth: &AuthContext,
        git_ref: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<RemoteRun>, Option<String>)> {
        let target = self.git_target(auth).await?;
        if target.git_ref != git_ref {
            return Err(Error("invalid_git_ref"));
        }
        let boundary: Option<(i64, String)> = match cursor {
            Some(id) if is_hex(id, 32) => Some(sqlx::query_as(
                "SELECT created_at, id FROM runs WHERE id = ? AND git_ref = ? AND project_generation = ?",
            )
            .bind(id).bind(git_ref).bind(&auth.generation).fetch_optional(&self.store.pool)
            .await.map_err(|_| FAILED)?.ok_or(Error("invalid_cursor"))?),
            Some(_) => return Err(Error("invalid_cursor")),
            None => None,
        };
        let mut rows: Vec<RemoteRun> = sqlx::query_as(
            "SELECT id AS run_id, state, reason, snapshot_id, snapshot_digest, attempt
             FROM runs WHERE project_generation = ?1 AND git_ref = ?2
               AND (?3 IS NULL OR (created_at, id) < (?3, ?4))
             ORDER BY created_at DESC, id DESC LIMIT ?5",
        )
        .bind(&auth.generation)
        .bind(git_ref)
        .bind(boundary.as_ref().map(|value| value.0))
        .bind(boundary.as_ref().map(|value| &value.1))
        .bind(limit as i64 + 1)
        .fetch_all(&self.store.pool)
        .await
        .map_err(|_| FAILED)?;
        let next = if rows.len() > limit {
            rows.pop();
            rows.last().map(|row| row.run_id.clone())
        } else {
            None
        };
        for row in &mut rows {
            row.git = self.run_git(auth, &row.run_id).await?;
            row.cache = self.run_cache(auth, &row.run_id).await?;
        }
        Ok((rows, next))
    }

    pub(crate) async fn current_ref(&self, auth: &AuthContext, git_ref: &str) -> Result<CurrentRef> {
        let (registered, generation, sha, run_id, completeness, gate): (
            String,
            Option<i64>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT p.git_ref, g.generation, g.sha, r.id, r.completeness, r.gate
             FROM projects p JOIN tokens t ON t.project_generation = p.generation
             LEFT JOIN git_refs g ON g.project_generation = p.generation AND g.ref = p.git_ref
             LEFT JOIN git_current c ON (c.project_generation, c.ref, c.generation, c.sha)
                   = (g.project_generation, g.ref, g.generation, g.sha)
             LEFT JOIN runs r ON r.id = c.run_id AND r.project_generation = p.generation
             WHERE p.active = 1 AND p.generation = ? AND t.id = ? AND t.revoked = 0",
        )
        .bind(&auth.generation)
        .bind(&auth.token_id)
        .fetch_optional(&self.store.pool)
        .await
        .map_err(|_| FAILED)?
        .ok_or(Error("invalid_token"))?;
        if registered != git_ref {
            return Err(Error("invalid_git_ref"));
        }
        let current = match (run_id, completeness, gate) {
            (Some(run_id), Some(completeness), Some(gate)) => Some(CurrentReport {
                run_id,
                completeness,
                gate,
            }),
            (None, None, None) => None,
            _ => return Err(FAILED),
        };
        Ok(CurrentRef {
            git_ref: registered,
            generation,
            sha,
            current,
        })
    }

    pub(crate) async fn admit_run(
        self: &Arc<Self>,
        actor: RunActor<'_>,
        key: &str,
        request: &StartRun,
        input: RunInput,
    ) -> Result<String> {
        let digest = request.request_digest();
        if let Some(id) = existing_run(&self.store.pool, actor, key, &digest).await? {
            return Ok(id);
        }
        let snapshot_digest = match &input {
            RunInput::Snapshot(record, _) => &record.digest,
            RunInput::Git { staged, .. } => &staged.header.snapshot_digest,
        };
        let (tree, scope) = match &input {
            RunInput::Snapshot(record, _) => {
                let header = self.header(record).await?;
                (self.blobs.join(&record.digest).join("tree"), header.scope)
            }
            RunInput::Git { staged, .. } => (staged.path.join("tree"), staged.header.scope.clone()),
        };
        let request_profile = policy::requested_profile(&request.profile)?;
        let admitted_at = policy::now_ms()?;
        let config = self.config.clone();
        let overlay = self.store.owner_policy(actor.generation()).await?;
        let project = actor.project().to_owned();
        let policy = blocking(move || policy::resolve_layers(
            &tree, &scope, config.policy_layers(&project, &overlay),
            request_profile, admitted_at,
        ).map(|policy| policy.bind_security_data(&config.tool_dir))).await?;
        let mut scan = ScanComponents::new(
            actor.generation(), actor.project(), snapshot_digest, self.config.finding_retention,
        ).with_policy(Some(&policy));
        let id = random_id()?;
        let baseline = if matches!(actor, RunActor::GitHub(run) if run.pull.is_some()) {
            None
        } else {
            baseline::current(&self.store.pool, actor.generation()).await?
        };
        let lineage = match &input {
            RunInput::Snapshot(_, proof) => proof.as_ref().map(|proof| &proof.evidence),
            RunInput::Git { staged, .. } => staged.lineage.as_ref(),
        };
        let (cached, cache_reason) = self.cached_run(
            actor, snapshot_digest, &mut scan, &policy, &id, baseline.as_ref(), lineage,
        ).await?;
        let _gate = self.publish.lock().await;
        let (snapshot, new_snapshot, git, _permit, proof, authorization) = match input {
            RunInput::Snapshot(snapshot, proof) => (Some(snapshot), None, None, None, proof, None),
            RunInput::Git {
                mut staged,
                provenance,
                mut permit,
                authorization,
            } => {
                let digest = staged.header.snapshot_digest.clone();
                let count = (staged.metadata_bytes + staged.header.scope.analyzed_bytes) as i64;
                let proof = staged.lineage.take().map(|evidence| SourceProof {
                    authorization,
                    canonical_scope: evidence.capsule.content.clone(),
                    evidence,
                });
                let storage = self.clone();
                if let Err(error) = blocking(move || storage.publish_blob(&staged)).await {
                    self.note_failure(error);
                    self.remove_unreferenced(&digest).await?;
                    return Err(error);
                }
                permit.release_staging();
                (None, Some((digest, count)), Some(provenance), Some(permit), proof, Some(authorization))
            }
        };
        let result = self
            .commit_run(
                actor,
                key,
                id,
                digest,
                snapshot,
                new_snapshot.as_ref(),
                git.as_ref(),
                scan,
                &policy,
                cached.as_ref(),
                cache_reason,
                baseline.as_ref(),
                proof,
                authorization,
            )
            .await;
        if result.is_err()
            && let Some((digest, _)) = new_snapshot
        {
            self.remove_unreferenced(&digest).await?;
        }
        result
    }

    async fn cached_run(
        self: &Arc<Self>,
        actor: RunActor<'_>,
        snapshot: &str,
        scan: &mut ScanComponents,
        policy: &FrozenPolicy,
        run_id: &str,
        baseline: Option<&baseline::Baseline>,
        lineage: Option<&crate::sources::git_lineage::Evidence>,
    ) -> Result<(Option<CachedRun>, &'static str)> {
        let candidate: Option<CachedRun> = sqlx::query_as(
            "SELECT r.id AS source_run, r.report_path AS path, r.report_digest AS digest,
                    r.report_bytes AS bytes, e.digest AS scan_digest, e.bytes AS scan_bytes, e.scan_key
             FROM scan_evidence e JOIN runs r ON (r.id, r.project_generation)
                  = (e.source_run, e.project_generation)
             WHERE e.project_generation = ? AND e.input_key = ? AND r.state = 'completed'
               AND r.completeness = 'complete' AND r.snapshot_digest = ? AND r.reused_from IS NULL
             ORDER BY r.admission_sequence DESC LIMIT 1",
        )
        .bind(actor.generation())
        .bind(scan.input_key())
        .bind(snapshot)
        .fetch_optional(&self.store.pool)
        .await
        .map_err(|_| FAILED)?;
        let Some(cached) = candidate else {
            return Ok((None, "no_matching_scan"));
        };
        let internal;
        let report_reader = match actor {
            RunActor::Token(auth) => auth,
            RunActor::GitHub(_) => {
                internal = AuthContext::new(String::new(), actor.project().into(), actor.generation().into(), 0);
                &internal
            }
        };
        let base = match self.baseline_report(report_reader, baseline).await {
            Ok(base) => base,
            Err(Error("results_busy")) => return Ok((None, "baseline_read_busy")),
            Err(error) => return Err(error),
        };
        let baseline = baseline.cloned();
        let lineage = lineage.cloned();
        let Ok(check) = self.installation_checks.clone().try_acquire_owned() else {
            return Ok((None, "cache_check_busy"));
        };
        let Ok(permit) = self.report_reads.clone().try_acquire_owned() else {
            return Ok((None, "cache_check_busy"));
        };
        let store = self.clone();
        let snapshot = snapshot.to_owned();
        let project = actor.project().to_owned();
        let generation = actor.generation().to_owned();
        let policy = policy.clone();
        let run_id = run_id.to_owned();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let checked = blocking(move || {
            let (_permit, _check) = (permit, check);
            let (mut report, _) = Self::read_report_asset(
                &store.reports, &cached.asset, &cached.source_run, &project, &snapshot,
            )?;
            let installation = cache_installation(&report).ok_or(FAILED)?;
            let evidence = ScanEvidence::identity(&report)?;
            if evidence.digest != cached.scan_digest || evidence.bytes as i64 != cached.scan_bytes
                || report.assessment.as_ref().map(|item| &item.scan_evidence) != Some(&evidence)
            {
                return Err(FAILED);
            }
            let snapshot = Snapshot::reopen(&store.blobs.join(&snapshot), &snapshot)?;
            let workspace = Workspace::for_remote(
                project, &generation, &store.work, &store.work, &store.config.tool_dir,
                store.config.finding_retention,
            )?;
            analyzers::verify_cached_installation(
                &report.tools, &policy, &Runtime { workspace: &workspace, stop: &worker_stop },
            )?;
            let projection = Projection::warm(&mut report, &snapshot, &policy, run_id)?;
            Ok((cached, installation, report, projection))
        });
        let deadline = Duration::from_secs(u64::from(self.config.limits.attempt_timeout_secs));
        let verified = match tokio::time::timeout(deadline, checked).await {
            Ok(verified) => verified,
            Err(_) => {
                stop.store(true, Ordering::Relaxed);
                return Ok((None, "cache_check_timeout"));
            }
        };
        match verified {
            Ok((mut cached, installation, report, mut projection)) => {
                scan.installation = Some(installation);
                if scan.key() == cached.scan_key {
                    if let Some(pull) = match actor {
                        RunActor::GitHub(admission) => admission.pull_baseline(),
                        _ => None,
                    } {
                        projection.assessment = self.assess_pull(report_reader, &report, pull).await?;
                    } else if let Some(selected) = baseline {
                        let resolved = match self.resolve_baseline(
                            report_reader, &selected, &report, base, self.config.finding_retention,
                        ).await {
                            Err(Error("results_busy")) => {
                                scan.installation = None;
                                return Ok((None, "baseline_read_busy"));
                            }
                            result => result?,
                        };
                        let assessment = blocking(move || {
                            baseline::assessment(&report, &selected, &resolved, lineage.as_ref())
                        }).await;
                        match assessment {
                            Ok(value) => projection.assessment = value,
                            Err(_) => {
                                scan.installation = None;
                                return Ok((None, "cached_evidence_unavailable"));
                            }
                        }
                    }
                    let Ok(payload) = projection.encode() else {
                        scan.installation = None;
                        return Ok((None, "cached_evidence_unavailable"));
                    };
                    if (cached.asset.bytes as u64).saturating_add(payload.0.len() as u64)
                        > self.config.limits.report_bytes.min(REPORT_LIMIT as u64)
                    {
                        scan.installation = None;
                        return Ok((None, "cached_evidence_unavailable"));
                    }
                    cached.assessment = Some((projection.assessment, payload));
                    Ok((Some(cached), "complete_scan_reused"))
                } else {
                    scan.installation = None;
                    Ok((None, "installation_changed"))
                }
            }
            Err(Error("security_data_outside_validity")) => Ok((None, "security_data_outside_validity")),
            Err(Error("security_data_changed")) => Ok((None, "security_data_changed")),
            Err(Error("tool_unavailable" | "tool_integrity" | "tool_version_mismatch"
                | "runtime_unavailable" | "security_data_integrity" | "security_data_unavailable")) =>
                Ok((None, "installation_unverified")),
            Err(_) => Ok((None, "cached_evidence_unavailable")),
        }
    }

    async fn commit_run(
        self: &Arc<Self>,
        actor: RunActor<'_>,
        key: &str,
        id: String,
        digest: String,
        snapshot: Option<SnapshotRecord>,
        new_snapshot: Option<&(String, i64)>,
        git: Option<&GitProvenance>,
        scan: ScanComponents,
        policy: &FrozenPolicy,
        cached: Option<&CachedRun>,
        cache_reason: &str,
        baseline: Option<&baseline::Baseline>,
        proof: Option<SourceProof>,
        authorization: Option<i64>,
    ) -> Result<String> {
        let assessment = cached.map(|item| item.assessment.as_ref().ok_or(FAILED)).transpose()?;
        let storage = self.clone();
        let available = blocking(move || storage.volume_space()).await;
        let mut tx = self
            .store
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|_| FAILED)?;
        match actor {
            RunActor::Token(auth) => active_run_token(&mut tx, auth).await?,
            RunActor::GitHub(run) => {
                run.check(&mut tx).await?;
                if !git.is_some_and(|git| git.git_ref == run.reference
                    && git.generation == run.git_generation && git.sha == run.sha)
                {
                    return Err(github::STALE);
                }
            }
        }
        if let Some(id) = existing_run(&mut *tx, actor, key, &digest).await? {
            return Ok(id);
        }
        if !matches!(actor, RunActor::GitHub(run) if run.pull.is_some()) {
            let current = baseline::current(&mut *tx, actor.generation()).await?;
            if current.as_ref().map(|row| row.revision) != baseline.map(|row| row.revision) {
                return Err(Error("baseline_revision_conflict"));
            }
        }
        let limits = &self.config.limits;
        if cached.is_none() {
            let (global, project): (i64, i64) = sqlx::query_as(
                "SELECT COUNT(*), COUNT(CASE WHEN project_generation = ? THEN 1 END)
                  FROM runs WHERE state IN ('queued', 'running', 'cancelling')",
            )
            .bind(actor.generation())
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| FAILED)?;
            if global >= i64::from(limits.jobs_global) || project >= i64::from(limits.jobs_project) {
                return Err(RUN_QUEUE_FULL);
            }
        }
        let snapshot = match (snapshot, new_snapshot) {
            (Some(snapshot), None) => snapshot,
            (None, Some((digest, count))) => SnapshotRecord {
                id: Self::insert_snapshot(&mut tx, actor.generation(), digest, *count).await?,
                digest: digest.clone(),
            },
            _ => return Err(FAILED),
        };
        let reserve = if cached.is_some() { 0 } else { limits.report_bytes };
        let capsule_bytes = proof.as_ref().map(|proof| {
            serde_json::to_vec(&proof.evidence).map(|data| data.len() as u64).map_err(|_| FAILED)
        }).transpose()?.unwrap_or(0);
        let additional = reserve + assessment.map_or(0, |(_, (json, _))| json.len() as u64)
            + capsule_bytes;
        let mut reservation = self.reserve_report(&mut tx, actor.generation(), reserve, additional, available).await?;
        let (policy_payload, policy_integrity) = policy.encode()?;
        sqlx::query(
            "INSERT INTO runs (id, project_generation, principal_id, idempotency_key,
             request_digest, snapshot_id, snapshot_digest, profile_digest, tools_digest,
             max_attempts, timeout_secs, state, report_reserved, git_ref, git_sha, git_generation, git_depth,
             scan_key, scan_input_key, scan_components, cache_reason, reused_from, report_path, report_digest, report_bytes,
             completeness, gate, finding_max_count, finding_max_bytes, frozen_policy, frozen_policy_digest,
             admission_sequence)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                     ?, ?, ?, ?,
                     (SELECT COALESCE(MAX(admission_sequence), 0) + 1 FROM runs))",
        )
        .bind(&id)
        .bind(actor.generation())
        .bind(actor.principal())
        .bind(key)
        .bind(digest)
        .bind(&snapshot.id)
        .bind(&snapshot.digest)
        .bind(policy.identity(&remote::frozen_profile(actor.project(), self.config.finding_retention)))
        .bind(remote::frozen_tools())
        .bind(limits.max_attempts)
        .bind(limits.attempt_timeout_secs)
        .bind(if cached.is_some() { "completed" } else { "queued" })
        .bind(reserve as i64)
        .bind(git.map(|git| git.git_ref.as_str()))
        .bind(git.map(|git| git.sha.as_str()))
        .bind(git.map(|git| git.generation))
        .bind(git.map(|git| git.depth))
        .bind(scan.key())
        .bind(scan.input_key())
        .bind(serde_json::to_string(&scan).map_err(|_| FAILED)?)
        .bind(cache_reason)
        .bind(cached.map(|cached| &cached.source_run))
        .bind(cached.map(|cached| &cached.asset.path))
        .bind(cached.map(|cached| &cached.asset.digest))
        .bind(cached.map_or(0, |cached| cached.asset.bytes))
        .bind(cached.map(|_| "complete"))
        .bind(assessment.map(|(item, _)| item.gate.status.as_str()))
        .bind(self.config.finding_retention.max_count as u32)
        .bind(self.config.finding_retention.max_bytes as u32)
        .bind(policy_payload)
        .bind(policy_integrity)
        .execute(&mut *tx)
        .await
        .map_err(|_| FAILED)?;
        sqlx::query(
            "INSERT INTO run_baselines (run_id, project_generation, revision, authorization)
             VALUES (?, ?, ?, ?)",
        ).bind(&id).bind(actor.generation()).bind(baseline.map(|row| row.revision)).bind(authorization)
            .execute(&mut *tx).await.map_err(|_| FAILED)?;
        if let RunActor::GitHub(run) = actor {
            run.own(&mut tx, &id).await?;
        }
        baseline::store_proof(&mut tx, actor.generation(), &id, proof).await?;
        if let Some((assessment, projection)) = assessment {
            insert_assessment(&mut tx, &id, actor.generation(), assessment, Some(projection)).await?;
            recheck::track(&mut tx, actor.generation(), &id, assessment).await?;
        }
        if cached.is_some() && git.is_some() {
            update_current(&mut tx, &id).await?;
            if let Some((selected, _)) = assessment {
                baseline::finish_candidate(&mut tx, &id, 0, selected).await?;
            }
        }
        blocking(|| {
            crate::fixture::checkpoint("run_enqueue_before_commit", &AtomicBool::new(false))
        })
        .await?;
        tx.commit().await.map_err(|_| FAILED)?;
        reservation.amount = 0;
        blocking(|| crate::fixture::checkpoint("run_enqueue_committed", &AtomicBool::new(false)))
            .await?;
        Ok(id)
    }

    async fn reserve_report(
        &self, tx: &mut sqlx::SqliteConnection, generation: &str, reserve: u64,
        additional: u64, available: Result<(u128, u64)>,
    ) -> Result<PendingReport<'_>> {
        let limits = &self.config.limits;
        let (global, project) = storage_usage(tx, generation).await?;
        Ok({
            let mut state = self.state.lock().expect("upload state lock");
            let total = u64::from(state.total) * MAX_WIRE as u64;
            let own =
                u64::from(*state.projects.get(generation).unwrap_or(&0)) * MAX_WIRE as u64;
            let (git_global, git_own) = git_reservations(&state, generation);
            if (global as u64)
                .saturating_add(total)
                .saturating_add(git_global)
                .saturating_add(additional)
                > limits.storage_global_bytes
                || (project as u64)
                    .saturating_add(own)
                    .saturating_add(git_own)
                    .saturating_add(additional)
                    > limits.storage_project_bytes
            {
                return Err(RUN_STORAGE_FULL);
            }
            let amount = u128::from(reserve);
            if !available.is_ok_and(|(free, _)| {
                self.space_sufficient(
                    free,
                    state.total,
                    state.overhead + state.report_reserved + u128::from(additional),
                )
            }) || self.faulted.load(Ordering::Relaxed)
            {
                self.note_failure(FAILED);
                return Err(FAILED);
            }
            state.report_reserved += amount;
            PendingReport {
                storage: self,
                amount,
            }
        })
    }

    pub(crate) async fn run(&self, auth: &AuthContext, id: &str) -> Result<RemoteRun> {
        if !is_hex(id, 32) {
            return Err(RUN_NOT_FOUND);
        }
        let mut run: RemoteRun = sqlx::query_as(
            "SELECT id AS run_id, state, reason, snapshot_id, snapshot_digest, attempt
             FROM runs WHERE project_generation = ? AND id = ?",
        )
        .bind(&auth.generation)
        .bind(id)
        .fetch_optional(&self.store.pool)
        .await
        .map_err(|_| FAILED)?
        .ok_or(RUN_NOT_FOUND)?;
        run.git = self.run_git(auth, id).await?;
        run.cache = self.run_cache(auth, id).await?;
        run.baseline_promotion = sqlx::query_scalar(
            "SELECT promotion FROM finalized_candidates WHERE run_id = ? AND project_generation = ?",
        ).bind(id).bind(&auth.generation).fetch_optional(&self.store.pool).await
            .map_err(|_| FAILED)?.flatten();
        run.baseline_reassessment = sqlx::query_as::<_, BaselineReassessment>(
            "SELECT b.job_run AS recheck_run_id, c.derived_id AS assessment_id,
               CASE WHEN c.derived_id IS NULL AND (t.revoked = 1 OR p.active = 0
                 OR COALESCE(a.authorization, l.authorization, p.ref_authorization) <> p.ref_authorization)
               THEN 'baseline_recheck_authorization_changed' ELSE COALESCE(c.failure, b.failure) END AS failure
             FROM baseline_recheck_candidates c JOIN baseline_rechecks b
               ON b.id = c.recheck_id AND b.project_generation = c.project_generation
             JOIN runs r ON r.id = c.run_id AND r.project_generation = c.project_generation
             JOIN tokens t ON t.id = r.principal_id AND t.project_generation = c.project_generation
             JOIN projects p ON p.generation = c.project_generation
             JOIN run_baselines a ON a.run_id = r.id AND a.project_generation = c.project_generation
             LEFT JOIN run_lineage l ON l.run_id = r.id AND l.project_generation = c.project_generation
             WHERE c.run_id = ? AND c.project_generation = ?",
        ).bind(id).bind(&auth.generation).fetch_optional(&self.store.pool).await.map_err(|_| FAILED)?;
        if self.faulted() && matches!(run.state.as_str(), "queued" | "running" | "cancelling") {
            run.reason = Some(FAILED.0.into());
        }
        Ok(run)
    }

    async fn run_git(&self, auth: &AuthContext, id: &str) -> Result<Option<GitProvenance>> {
        sqlx::query_as(
            "SELECT git_ref, git_sha AS sha, git_generation AS generation, git_depth AS depth
             FROM runs WHERE project_generation = ? AND id = ? AND git_sha IS NOT NULL",
        )
        .bind(&auth.generation)
        .bind(id)
        .fetch_optional(&self.store.pool)
        .await
        .map_err(|_| FAILED)
    }

    async fn run_cache(&self, auth: &AuthContext, id: &str) -> Result<Option<CacheStatus>> {
        let row: Option<(String, String, String, Option<String>)> = sqlx::query_as(
            "SELECT scan_key, scan_components, cache_reason, reused_from
             FROM runs WHERE project_generation = ? AND id = ? AND scan_key IS NOT NULL",
        )
        .bind(&auth.generation)
        .bind(id)
        .fetch_optional(&self.store.pool)
        .await
        .map_err(|_| FAILED)?;
        row.map(|(scan_key, components, reason, reused_from)| {
            Ok(CacheStatus {
                status: if reused_from.is_some() { "hit" } else { "miss" },
                reason,
                scan_key,
                components: serde_json::from_str(&components).map_err(|_| FAILED)?,
                reused_from,
            })
        }).transpose()
    }

    pub(crate) async fn claim(&self, owner: &str) -> Result<Option<Attempt>> {
        let limits = &self.config.limits;
        let mut tx = self
            .store
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|_| FAILED)?;
        let id: Option<String> = sqlx::query_scalar(
            "UPDATE runs SET state = 'running', attempt = attempt + 1, owner = ?1,
                lease_until = CAST(unixepoch('subsec') * 1000 AS INTEGER) + ?2
             WHERE id = (
                SELECT pending.id FROM runs pending
                WHERE pending.state = 'queued' AND pending.attempt < pending.max_attempts
                  AND NOT EXISTS (SELECT 1 FROM retired_github_principals p WHERE p.id = pending.principal_id)
                  AND NOT EXISTS (SELECT 1 FROM obsolete_github_runs g WHERE g.id = pending.id)
                  AND (SELECT COUNT(*) FROM runs WHERE state IN ('running', 'cancelling')) < ?3
                  AND (SELECT COUNT(*) FROM runs active WHERE active.state IN ('running', 'cancelling')
                       AND active.project_generation = pending.project_generation) < ?4
                ORDER BY pending.created_at, pending.id LIMIT 1
             ) RETURNING id",
        )
        .bind(owner).bind(i64::from(limits.lease_secs) * 1000)
        .bind(limits.workers_global).bind(limits.workers_project)
        .fetch_optional(&mut *tx).await.map_err(|_| FAILED)?;
        let attempt = if let Some(id) = id {
            sqlx::query_as(
                "SELECT r.id, p.id AS project, r.project_generation, r.snapshot_digest,
                        r.profile_digest, r.frozen_policy, r.frozen_policy_digest,
                        r.finding_max_count, r.finding_max_bytes,
                        r.tools_digest, r.attempt, r.owner, r.scan_input_key,
                        json_extract(r.scan_components, '$.installation') AS scan_installation,
                        r.timeout_secs, r.report_reserved AS reserved,
                        MAX(0, CAST(unixepoch('subsec') * 1000 AS INTEGER) - r.created_at) AS queued_ms,
                        (SELECT COUNT(*) FROM runs WHERE state = 'queued') AS queue_depth,
                        r.git_sha IS NOT NULL AS git_source,
                        EXISTS(SELECT 1 FROM baseline_rechecks b WHERE b.job_run = r.id) AS baseline_recheck
                 FROM runs r JOIN projects p ON r.project_generation = p.generation WHERE r.id = ?",
            )
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| FAILED)?
        } else {
            None
        };
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(attempt)
    }

    pub(crate) fn input(&self, attempt: &Attempt) -> Result<Snapshot> {
        if !is_hex(&attempt.snapshot_digest, 64) {
            return Err(FAILED);
        }
        Snapshot::reopen(
            &self.blobs.join(&attempt.snapshot_digest),
            &attempt.snapshot_digest,
        )
    }

    pub(crate) async fn heartbeat(&self, attempt: &Attempt) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE runs SET lease_until = CAST(unixepoch('subsec') * 1000 AS INTEGER) + ?
             WHERE id = ? AND attempt = ? AND owner = ? AND state = 'running'
               AND NOT EXISTS (SELECT 1 FROM retired_github_principals p WHERE p.id = runs.principal_id)
               AND NOT EXISTS (SELECT 1 FROM obsolete_github_runs g WHERE g.id = runs.id)
               AND lease_until > CAST(unixepoch('subsec') * 1000 AS INTEGER)",
        )
        .bind(i64::from(self.config.limits.lease_secs) * 1000)
        .bind(&attempt.id)
        .bind(attempt.attempt)
        .bind(&attempt.owner)
        .execute(&self.store.pool)
        .await
        .map_err(|_| FAILED)?;
        Ok(result.rows_affected() == 1)
    }

    pub(crate) async fn owns_attempt(&self, attempt: &Attempt) -> Result<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM runs
             WHERE id = ? AND attempt = ? AND owner = ? AND state = 'running'
               AND NOT EXISTS (SELECT 1 FROM retired_github_principals p WHERE p.id = runs.principal_id)
               AND NOT EXISTS (SELECT 1 FROM obsolete_github_runs g WHERE g.id = runs.id)
               AND lease_until > CAST(unixepoch('subsec') * 1000 AS INTEGER))",
        )
        .bind(&attempt.id)
        .bind(attempt.attempt)
        .bind(&attempt.owner)
        .fetch_one(&self.store.pool)
        .await
        .map_err(|_| FAILED)
    }

    // Only the owning worker calls this after it has stopped and reaped its processes.
    pub(crate) async fn settle_interrupted(
        &self,
        attempt: &Attempt,
        timed_out: bool,
    ) -> Result<()> {
        let _gate = self.publish.lock().await;
        let (state, reason, released) = sqlx::query_as::<_, (String, Option<String>, i64)>(
            "WITH transition AS MATERIALIZED (
                SELECT CASE WHEN state = 'cancelling' OR EXISTS (SELECT 1 FROM retired_github_principals p
                         WHERE p.id = runs.principal_id) THEN 'cancelled'
                     WHEN ?4 AND lease_until > CAST(unixepoch('subsec') * 1000 AS INTEGER) THEN 'timed_out'
                     WHEN attempt >= max_attempts THEN 'attempts_exhausted' END AS reason,
                     report_reserved AS reserved
                FROM runs WHERE id = ?1 AND attempt = ?2 AND owner = ?3
                  AND state IN ('running', 'cancelling')
             ) UPDATE runs SET state = CASE (SELECT reason FROM transition)
                    WHEN 'cancelled' THEN 'cancelled' WHEN 'timed_out' THEN 'failed'
                    WHEN 'attempts_exhausted' THEN 'failed' ELSE 'queued' END,
                reason = (SELECT reason FROM transition), owner = NULL, lease_until = NULL,
                report_reserved = CASE WHEN (SELECT reason FROM transition) IS NULL
                    THEN report_reserved ELSE 0 END
             WHERE id = ?1 AND EXISTS (SELECT 1 FROM transition)
             RETURNING state, reason, CASE WHEN reason IS NULL THEN 0
                ELSE (SELECT reserved FROM transition) END",
        )
        .bind(&attempt.id).bind(attempt.attempt).bind(&attempt.owner).bind(timed_out)
        .fetch_optional(&self.store.pool).await.map_err(|_| FAILED)?
        .unwrap_or_else(|| (String::new(), None, 0));
        self.release_report_reservation(released);
        if !state.is_empty() {
            remote::log_run("run_settled", attempt, &state, reason.as_deref(), None);
        }
        Ok(())
    }

    pub(crate) async fn cancel(&self, auth: &AuthContext, id: &str) -> Result<(RemoteRun, bool)> {
        if !is_hex(id, 32) {
            return Err(RUN_NOT_FOUND);
        }
        let _gate = self.publish.lock().await;
        let mut tx = self
            .store
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|_| FAILED)?;
        active_run_token(&mut tx, auth).await?;
        let (mut run, reserved): (RemoteRun, i64) = {
            let row: (String, String, Option<String>, String, String, i64, i64) = sqlx::query_as(
                "SELECT r.id, r.state, r.reason, r.snapshot_id, r.snapshot_digest, r.attempt, r.report_reserved
                 FROM runs r JOIN run_principals p ON p.id = r.principal_id
                 WHERE r.project_generation = ? AND r.id = ? AND p.kind = 'token'",
            )
            .bind(&auth.generation)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| FAILED)?
            .ok_or(RUN_NOT_FOUND)?;
            (
                RemoteRun {
                    run_id: row.0,
                    state: row.1,
                    reason: row.2,
                    snapshot_id: row.3,
                    snapshot_digest: row.4,
                    attempt: row.5,
                    git: None,
                    cache: None,
                    baseline_promotion: None,
                    baseline_reassessment: None,
                },
                row.6,
            )
        };
        let accepted = run.state == "running";
        let mut released = 0;
        if matches!(run.state.as_str(), "queued" | "running") {
            let (state, reason, bytes) = transition_cancel(&mut tx, id, &auth.generation,
                &run.state, run.attempt, reserved).await?;
            released = bytes;
            run.state = state.into();
            run.reason = Some(reason.into());
        }
        tx.commit().await.map_err(|_| FAILED)?;
        self.release_report_reservation(released);
        run.git = self.run_git(auth, id).await?;
        run.cache = self.run_cache(auth, id).await?;
        Ok((run, accepted))
    }

    fn release_report_reservation(&self, released: i64) {
        self.state
            .lock()
            .expect("upload state lock")
            .report_reserved -= released as u128;
    }

    pub(crate) async fn finish(
        self: &Arc<Self>,
        attempt: &Attempt,
        result: Result<RunReport>,
        stop: Arc<AtomicBool>,
        started: Instant,
    ) -> Result<bool> {
        let completeness = result.as_ref().ok().map(|report| report.completeness.clone());
        let gate = result.as_ref().ok().map(|report| report.gate.as_str());
        let assessment = result.as_ref().ok().and_then(|report| report.assessment.clone());
        let completed_scan = result.as_ref().ok().and_then(|report| {
            let mut scan = ScanComponents::new(
                &attempt.project_generation,
                &attempt.project,
                &attempt.snapshot_digest,
                attempt.finding_retention(),
            ).with_policy(report.effective_policy.as_ref());
            scan.installation = Some(cache_installation(report)?);
            Some(scan)
        });
        let (report, reason) = match result {
            Ok(report) => {
                let store = self.clone();
                let maximum = attempt.reserved;
                match blocking(move || store.publish_report(report, maximum)).await {
                    Ok(asset) => (Some(asset), None),
                    Err(Error("report_limit")) => (None, Some("report_limit")),
                    Err(error) => {
                        self.note_failure(error);
                        return Err(error);
                    }
                }
            }
            Err(error) => (None, Some(error.0)),
        };
        let interrupted = if report.is_some() && !stop.load(Ordering::Relaxed) {
            let stop = stop.clone();
            blocking(move || crate::fixture::checkpoint("run_report_published", &stop))
                .await
                .is_err()
        } else {
            false
        };
        let _gate = self.publish.lock().await;
        let state = if report.is_some() {
            "completed"
        } else {
            "failed"
        };
        let result = if interrupted || stop.load(Ordering::Relaxed) {
            Ok(false)
        } else {
            let mut tx = self.store.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
            let cache = report.as_ref().and(completed_scan.as_ref());
            let update = sqlx::query(
                "UPDATE runs SET state = ?, reason = ?, report_path = ?, report_digest = ?, report_bytes = ?,
                report_reserved = 0, owner = NULL, lease_until = NULL, completeness = ?, gate = ?,
                scan_key = COALESCE(?, scan_key), scan_input_key = COALESCE(?, scan_input_key),
                scan_components = COALESCE(?, scan_components), cache_reason = COALESCE(cache_reason, ?)
             WHERE id = ? AND attempt = ? AND owner = ? AND state = 'running'
               AND NOT EXISTS (SELECT 1 FROM retired_github_principals p WHERE p.id = runs.principal_id)
               AND NOT EXISTS (SELECT 1 FROM obsolete_github_runs g WHERE g.id = runs.id)
               AND lease_until > CAST(unixepoch('subsec') * 1000 AS INTEGER)",
            )
            .bind(state)
            .bind(reason)
            .bind(report.as_ref().map(|asset| &asset.path))
            .bind(report.as_ref().map(|asset| &asset.digest))
            .bind(report.as_ref().map_or(0, |asset| asset.bytes))
            .bind(report.as_ref().and(completeness.as_deref()))
            .bind(report.as_ref().and(gate))
            .bind(cache.map(ScanComponents::key))
            .bind(cache.map(ScanComponents::input_key))
            .bind(cache.map(serde_json::to_string).transpose().map_err(|_| FAILED)?)
            .bind(cache.map(|_| "previously_admitted"))
            .bind(&attempt.id)
            .bind(attempt.attempt)
            .bind(&attempt.owner)
            .execute(&mut *tx)
            .await
            .map_err(|_| FAILED)?;
            let finished = update.rows_affected() == 1;
            if let Some(assessment) = assessment.as_ref().filter(|_| finished && report.is_some()) {
                insert_assessment(&mut tx, &attempt.id, &attempt.project_generation, assessment, None)
                    .await?;
                recheck::track(&mut tx, &attempt.project_generation, &attempt.id, assessment).await?;
            }
            if finished && attempt.baseline_recheck {
                recheck::finish_job(&mut tx, &attempt.id,
                    cache.zip(assessment.as_ref()).map(|(_, a)| a.scan_evidence.digest.as_str()), reason,
                ).await?;
            }
            if let Some((scan, assessment)) = cache.zip(assessment.as_ref()).filter(|_| finished) {
                sqlx::query(
                    "INSERT INTO scan_evidence (project_generation, input_key, scan_key, source_run, digest, bytes)
                     VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(project_generation, scan_key, digest)
                     DO UPDATE SET source_run = excluded.source_run",
                )
                .bind(&attempt.project_generation)
                .bind(scan.input_key())
                .bind(scan.key())
                .bind(&attempt.id)
                .bind(&assessment.scan_evidence.digest)
                .bind(assessment.scan_evidence.bytes as i64)
                .execute(&mut *tx)
                .await
                .map_err(|_| FAILED)?;
            }
            if finished && report.is_some() && attempt.git_source {
                update_current(&mut tx, &attempt.id).await?;
                if let Some(assessment) = &assessment {
                    baseline::finish_candidate(&mut tx, &attempt.id, attempt.attempt, assessment).await?;
                }
            }
            tx.commit().await.map(|()| finished)
        };
        match result {
            Ok(true) => {
                self.release_report_reservation(attempt.reserved);
                remote::log_run("run_finished", attempt, state, reason, Some(started));
                Ok(true)
            }
            Ok(_) => {
                if let Some(asset) = report {
                    let store = self.clone();
                    blocking(move || {
                        fs::remove_dir_all(store.reports.join(asset.path)).map_err(|_| FAILED)?;
                        snapshot_upload::directory(&store.reports)?
                            .sync_all()
                            .map_err(|_| FAILED)
                    })
                    .await?;
                }
                Ok(false)
            }
            Err(_) => {
                // A commit error can have an ambiguous outcome; recovery determines whether the asset is live.
                self.note_failure(FAILED);
                Err(FAILED)
            }
        }
    }

    fn publish_report(&self, report: RunReport, maximum: i64) -> Result<ReportAsset> {
        let staging = Scratch::new(&self.work).map_err(|_| FAILED)?;
        let mut output = ReportWriter {
            file: OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(staging.path().join("report.json"))
                .map_err(|_| FAILED)?,
            written: 0,
            maximum: maximum.min(REPORT_LIMIT) as usize,
            hash: Sha256::new(),
            limit_reached: false,
        };
        serde_json::to_writer(&mut output, &report).map_err(|_| {
            if output.limit_reached {
                Error("report_limit")
            } else {
                FAILED
            }
        })?;
        output.file.sync_all().map_err(|_| FAILED)?;
        snapshot_upload::directory(staging.path())?
            .sync_all()
            .map_err(|_| FAILED)?;
        let start = snapshot_upload::directory(&self.work)?;
        let end = snapshot_upload::directory(&self.reports)?;
        let path = random_id()?;
        let source = CString::new(
            staging
                .path()
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(FAILED)?,
        )
        .map_err(|_| FAILED)?;
        let target = CString::new(path.as_str()).map_err(|_| FAILED)?;
        if unsafe {
            libc::renameat2(
                start.as_raw_fd(),
                source.as_ptr(),
                end.as_raw_fd(),
                target.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } < 0
        {
            return Err(FAILED);
        }
        if start.sync_all().and_then(|()| end.sync_all()).is_err() {
            // The database never saw this reference. Startup also removes it if cleanup fails.
            let _ = fs::remove_dir_all(self.reports.join(&path));
            return Err(FAILED);
        }
        Ok(ReportAsset {
            path,
            digest: hex(&output.hash.finalize()),
            bytes: output.written as i64,
        })
    }

    fn report_file(reports: &Path, asset: &ReportAsset) -> Result<File> {
        if !is_hex(&asset.path, 32) || !(1..=REPORT_LIMIT).contains(&asset.bytes) {
            return Err(FAILED);
        }
        let dir = snapshot_upload::directory(&reports.join(&asset.path))?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(format!("/proc/self/fd/{}/report.json", dir.as_raw_fd()))
            .map_err(|_| FAILED)?;
        if !file.metadata().is_ok_and(|meta| {
            meta.is_file()
                && meta.nlink() == 1
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.mode() & 0o077 == 0
                && meta.len() == asset.bytes as u64
        }) {
            return Err(FAILED);
        }
        Ok(file)
    }

    fn read_report_asset(
        reports: &Path,
        asset: &ReportAsset,
        origin: &str,
        project: &str,
        snapshot: &str,
    ) -> Result<(RunReport, Vec<u8>)> {
        let file = Self::report_file(reports, asset)?;
        let mut data = Vec::with_capacity(asset.bytes as usize + 1);
        file.take(asset.bytes as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|_| FAILED)?;
        if data.len() != asset.bytes as usize || hex(&Sha256::digest(&data)) != asset.digest {
            return Err(FAILED);
        }
        let report: RunReport = serde_json::from_slice(&data).map_err(|_| FAILED)?;
        if report.schema_version != 1
            || report.run_id != origin
            || report.workspace_id != project
            || report.snapshot_digest != snapshot
            || !report.finding_coverage().matches(&report)
            || report.assessment.as_ref().is_some_and(|assessment| !assessment.bound_to(&report).unwrap_or(false))
        {
            return Err(FAILED);
        }
        Ok((report, data))
    }

    pub(super) async fn original_report(
        self: &Arc<Self>,
        auth: &AuthContext,
        id: &str,
    ) -> Result<PublishedReport> {
        let run = self.run(auth, id).await?;
        if run.state != "completed" {
            return Err(RESULT_NOT_READY);
        }
        let permit = self
            .report_reads
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error("results_busy"))?;
        let (path, digest, bytes, policy_payload, policy_digest, config_digest, indexed_id, indexed_scan):
            (String, String, i64, Option<String>, Option<String>, String, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT r.report_path, r.report_digest, r.report_bytes, r.frozen_policy, r.frozen_policy_digest,
                    r.profile_digest, a.assessment_id, a.scan_digest FROM runs r
             JOIN projects p ON p.generation = r.project_generation AND p.id = ? AND p.active = 1
             LEFT JOIN run_assessments a ON a.run_id = r.id AND a.project_generation = r.project_generation
             WHERE r.id = ? AND r.project_generation = ? AND r.state = 'completed'",
        )
        .bind(&auth.project_id)
        .bind(id)
        .bind(&auth.generation)
        .fetch_optional(&self.store.pool)
        .await
        .map_err(|_| FAILED)?
        .ok_or(RUN_NOT_FOUND)?;
        let asset = ReportAsset { path, digest, bytes };
        let projection: Option<(String, String, String)> = sqlx::query_as(
            "SELECT projection, projection_digest, assessment_id FROM run_assessments
             WHERE run_id = ? AND project_generation = ? AND projection IS NOT NULL",
        )
        .bind(id)
        .bind(&auth.generation)
        .fetch_optional(&self.store.pool).await.map_err(|_| FAILED)?;
        let store = self.clone();
        let project = auth.project_id.clone();
        blocking(move || {
            let reused_from = run.cache.as_ref().and_then(|cache| cache.reused_from.as_deref());
            let (mut report, mut data) = Self::read_report_asset(
                &store.reports, &asset, reused_from.unwrap_or(&run.run_id), &project, &run.snapshot_digest,
            )?;
            if reused_from.is_some() {
                report.run_id = run.run_id;
                report.source = if run.git.is_some() { "registered_git" } else { "uploaded_snapshot" }.into();
                report.effective_policy = FrozenPolicy::decode(policy_payload.as_deref(), policy_digest.as_deref())?;
                report.config_digest = config_digest;
                if let Some((payload, digest, expected)) = projection {
                    let projection = Projection::decode(&payload, &digest)?;
                    if projection.assessment.id != expected || !projection.assessment.bound_to(&report)? {
                        return Err(FAILED);
                    }
                    projection.apply(&mut report);
                } else if report.assessment.is_some() {
                    return Err(FAILED);
                }
                for (index, finding) in report.findings.iter_mut().enumerate() {
                    finding.id = digest_parts(&[b"reused-finding:v1", report.run_id.as_bytes(),
                        finding.fingerprint.as_bytes(), &(index as u64).to_le_bytes()]);
                }
                data = serde_json::to_vec(&report).map_err(|_| FAILED)?;
            }
            if let Some(expected) = indexed_id
                && report.assessment.as_ref().is_none_or(|assessment|
                    assessment.id != expected || Some(&assessment.scan_evidence.digest) != indexed_scan.as_ref())
            {
                return Err(FAILED);
            }
            Ok(PublishedReport {
                report,
                body: ReportBody {
                    bytes: data,
                    _permit: permit,
                },
            })
        })
        .await
    }

    pub(crate) async fn report(self: &Arc<Self>, auth: &AuthContext, run: &str) -> Result<PublishedReport> {
        for _ in 0..3 {
            let inputs = recheck::RevisionInputs::read(&self.store.pool, &auth.generation, run).await?;
            let original = self.original_report(auth, run).await?;
            let report = match &inputs {
                Some(inputs) => self.default_assessment(auth, run, &inputs.pin, original).await?,
                None => self.attach_assessment(original, None).await?,
            };
            if inputs != recheck::RevisionInputs::read(&self.store.pool, &auth.generation, run).await? {
                continue;
            }
            self.store.project(auth).await?;
            if !auth.token_id.is_empty() && !self.store.active_token(auth).await? {
                return Err(Error("invalid_token"));
            }
            return Ok(report);
        }
        Err(Error("current_changed"))
    }

    async fn revision_selection(
        &self, auth: &AuthContext, run: &str, original: &RunReport, pin: &projection::AssessmentPin,
    ) -> Result<Option<(Assessment, Option<TestCoverage>)>> {
        if let Some(id) = &pin.coverage_assessment {
            match self.read_assessment_revision(auth, id, original).await {
                Ok(Some(revision)) if pin.confirmed_coverage(&revision.coverage) =>
                    return Ok(Some((revision.assessment, Some(revision.coverage)))),
                Ok(_) | Err(Error("assessment_invalid" | "assessment_not_found")) => {},
                Err(error) => return Err(error),
            }
        }
        if let Some(id) = &pin.derived {
            match self.read_derived_assessment(auth, run, id, original).await {
                Ok(assessment) if pin.confirmed_recheck(&assessment) => return Ok(Some((assessment, None))),
                Ok(_) | Err(Error("assessment_invalid" | "assessment_not_found")) => {},
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    pub(crate) async fn report_with_assessment(
        self: &Arc<Self>, auth: &AuthContext, run: &str, assessment: &str,
    ) -> Result<PublishedReport> {
        if !is_hex(assessment, 64) {
            return Err(Error("invalid_assessment_id"));
        }
        if !self.store.active_token(auth).await? {
            return Err(Error("invalid_token"));
        }
        let original = self.original_report(auth, run).await?;
        let exact = if original.report.assessment.as_ref().is_some_and(|item| item.id == assessment) {
            self.attach_assessment(original, None).await?
        } else {
            self.derived_assessment(auth, run, assessment, original).await.map_err(|error| {
                if error.0 == "assessment_invalid" { FAILED } else { error }
            })?
        };
        if !self.store.active_token(auth).await? { return Err(Error("invalid_token")); }
        Ok(exact)
    }

    async fn derived_assessment(
        self: &Arc<Self>,
        auth: &AuthContext,
        run: &str,
        assessment: &str,
        original: PublishedReport,
    ) -> Result<PublishedReport> {
        if let Some(revision) = self.read_assessment_revision(auth, assessment, &original.report).await? {
            return self.attach_assessment(original, Some((revision.assessment, Some(revision.coverage)))).await;
        }
        let derived = self.read_derived_assessment(auth, run, assessment, &original.report).await?;
        self.attach_assessment(original, Some((derived, None))).await
    }

    async fn read_derived_assessment(
        &self,
        auth: &AuthContext,
        run: &str,
        assessment: &str,
        original: &RunReport,
    ) -> Result<Assessment> {
        let (payload, checksum): (String, String) = sqlx::query_as(
            "SELECT payload, payload_digest FROM baseline_recheck_candidates
             WHERE run_id = ? AND project_generation = ? AND derived_id = ?",
        ).bind(run).bind(&auth.generation).bind(assessment)
            .fetch_optional(&self.store.pool).await.map_err(|_| FAILED)?
            .ok_or(Error("assessment_not_found"))?;
        let derived = blocking(move || {
            if payload.len() > 8 << 20
                || digest_parts(&[b"server-baseline-assessment:v1", payload.as_bytes()]) != checksum
            {
                return Err(Error("assessment_invalid"));
            }
            serde_json::from_str::<Assessment>(&payload).map_err(|_| Error("assessment_invalid"))
        }).await?;
        if derived.id != assessment || !derived.bound_to(original)? {
            return Err(Error("assessment_invalid"));
        }
        Ok(derived)
    }

    async fn attach_assessment(
        &self,
        mut original: PublishedReport,
        selection: Option<(Assessment, Option<TestCoverage>)>,
    ) -> Result<PublishedReport> {
        let legacy_coverage = original.report.test_coverage.as_ref().is_none_or(|coverage|
            coverage.measurement.is_none() && coverage.status == "unavailable");
        if selection.is_none() && !legacy_coverage { return Ok(original); }
        let limit = self.config.limits.report_bytes.min(REPORT_LIMIT as u64);
        blocking(move || {
            if legacy_coverage {
                original.report.test_coverage = Some(TestCoverage::default());
            }
            if let Some((assessment, coverage)) = selection {
                original.report.gate = assessment.gate.status;
                original.report.reason = assessment.gate.reason.clone();
                original.report.assessment = Some(assessment);
                if let Some(coverage) = coverage {
                    original.report.test_coverage = Some(coverage);
                }
            }
            original.body.bytes = serde_json::to_vec(&original.report).map_err(|_| FAILED)?;
            if original.body.bytes.len() as u64 > limit {
                return Err(Error("report_limit"));
            }
            Ok(original)
        }).await
    }

    pub(crate) async fn compare_reports(
        self: &Arc<Self>, auth: &AuthContext, head_id: &str, base_id: Option<&str>,
        assessment: Option<&str>, offset: usize,
    ) -> Result<crate::assessment::comparison::Comparison> {
        if !auth.permits(crate::application::auth::Scope::RunRead) || !self.store.active_token(auth).await? {
            return Err(Error("invalid_token"));
        }
        self.run(auth, head_id).await?;
        if let Some(base) = base_id {
            self.run(auth, base).await?;
        }
        let PublishedReport { report: head, .. } = match assessment {
            Some(id) => self.report_with_assessment(auth, head_id, id).await?,
            None => self.report(auth, head_id).await?,
        };
        use crate::assessment::comparison;
        let (selected, replacement) = comparison::baseline_run(&head, base_id)?;
        let PublishedReport { report: mut base, .. } = self.original_report(auth, replacement.unwrap_or(selected)).await?;
        let base_lineage = baseline::source_lineage(&self.store.pool, &auth.generation, selected).await?;
        let head_lineage = baseline::run_source_lineage(self, &auth.generation, head_id).await?;
        if !self.store.active_token(auth).await? {
            return Err(Error("invalid_token"));
        }
        // The baseline's logical run stays stable when a trusted recheck supplies its scan evidence.
        base.run_id = selected.to_owned();
        blocking(move || {
            let mut pair = comparison::compare(&base, &head, base_lineage.as_ref(), head_lineage.as_ref(), offset)?;
            pair.use_selected_assessment(&head)?;
            Ok(pair)
        }).await
    }
}

async fn insert_assessment(
    connection: &mut sqlx::SqliteConnection, run: &str, registration: &str,
    assessment: &Assessment, projection: Option<&(String, String)>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO run_assessments (run_id, project_generation, assessment_id, input_key,
                                      scan_digest, projection, projection_digest)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(run)
    .bind(registration)
    .bind(&assessment.id)
    .bind(&assessment.input_key)
    .bind(&assessment.scan_evidence.digest)
    .bind(projection.map(|(value, _)| value))
    .bind(projection.map(|(_, digest)| digest))
    .execute(connection).await.map_err(|_| FAILED)?;
    Ok(())
}

async fn update_current(connection: &mut sqlx::SqliteConnection, run_id: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO git_current (project_generation, ref, generation, sha, admission_sequence, run_id)
         SELECT r.project_generation, r.git_ref, r.git_generation, r.git_sha, r.admission_sequence, r.id
         FROM runs r JOIN git_refs g ON (g.project_generation, g.ref, g.generation, g.sha)
              = (r.project_generation, r.git_ref, r.git_generation, r.git_sha)
              JOIN projects p ON p.generation = r.project_generation
         WHERE r.id = ? AND p.active = 1 AND r.state = 'completed' AND r.report_path IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM retired_github_principals retired WHERE retired.id = r.principal_id)
         ON CONFLICT(project_generation, ref) DO UPDATE
         SET generation = excluded.generation, sha = excluded.sha,
             admission_sequence = excluded.admission_sequence, run_id = excluded.run_id
         WHERE (git_current.generation, git_current.admission_sequence)
             < (excluded.generation, excluded.admission_sequence)",
    )
    .bind(run_id)
    .execute(connection)
    .await
    .map_err(|_| FAILED)?;
    Ok(())
}

fn cache_installation(report: &RunReport) -> Option<String> {
    (report.state == "completed"
        && report.completeness == "complete"
        && !report.finding_coverage().result_loss)
    .then(|| analyzers::cache_installation(&report.tools))
    .flatten()
}

struct ReportWriter {
    file: File,
    written: usize,
    maximum: usize,
    hash: Sha256,
    limit_reached: bool,
}

impl Write for ReportWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.maximum - self.written {
            self.limit_reached = true;
            return Err(io::Error::other("report size limit"));
        }
        let count = self.file.write(bytes)?;
        self.written += count;
        self.hash.update(&bytes[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

async fn storage_usage<'a>(
    executor: impl sqlx::SqliteExecutor<'a>,
    generation: &str,
) -> Result<(i64, i64)> {
    sqlx::query_as(
        "SELECT COALESCE((SELECT SUM(bytes) FROM snapshot_blobs), 0)
                   + COALESCE((SELECT SUM(report_reserved) FROM runs), 0)
                   + COALESCE((SELECT SUM(bytes) FROM (SELECT MAX(report_bytes) AS bytes FROM runs
                       WHERE report_path IS NOT NULL GROUP BY report_path)), 0)
                   + COALESCE((SELECT SUM(length(CAST(projection AS BLOB))) FROM run_assessments), 0)
                   + COALESCE((SELECT SUM(length(CAST(payload AS BLOB))) FROM baseline_recheck_candidates), 0)
                   + COALESCE((SELECT SUM(length(CAST(payload AS BLOB))) FROM assessment_revisions), 0)
                   + COALESCE((SELECT SUM(length(CAST(capsule AS BLOB))) FROM run_lineage), 0)
                   + COALESCE((SELECT SUM(byte_length) FROM coverage_receipts WHERE status = 'pending'), 0)
                   + COALESCE((SELECT SUM(length(CAST(attempt_measurement AS BLOB))) FROM coverage_receipts
                       WHERE attempt_measurement IS NOT NULL), 0)
                   + COALESCE((SELECT SUM(length(CAST(payload AS BLOB))) FROM coverage_evidence), 0)
                   + COALESCE((SELECT SUM(length(payload)) FROM coverage_normalized_evidence), 0),
                COALESCE((SELECT SUM(b.bytes) FROM snapshots s JOIN snapshot_blobs b
                    ON s.digest = b.digest WHERE s.project_generation = ?1), 0)
                   + COALESCE((SELECT SUM(report_reserved) FROM runs WHERE project_generation = ?1), 0)
                   + COALESCE((SELECT SUM(bytes) FROM (SELECT MAX(report_bytes) AS bytes FROM runs
                       WHERE project_generation = ?1 AND report_path IS NOT NULL GROUP BY report_path)), 0)
                   + COALESCE((SELECT SUM(length(CAST(projection AS BLOB))) FROM run_assessments
                       WHERE project_generation = ?1), 0)
                   + COALESCE((SELECT SUM(length(CAST(payload AS BLOB))) FROM baseline_recheck_candidates
                       WHERE project_generation = ?1), 0)
                   + COALESCE((SELECT SUM(length(CAST(payload AS BLOB))) FROM assessment_revisions
                       WHERE project_generation = ?1), 0)
                   + COALESCE((SELECT SUM(length(CAST(capsule AS BLOB))) FROM run_lineage
                       WHERE project_generation = ?1), 0)
                   + COALESCE((SELECT SUM(byte_length) FROM coverage_receipts
                       WHERE project_generation = ?1 AND status = 'pending'), 0)
                   + COALESCE((SELECT SUM(length(CAST(attempt_measurement AS BLOB))) FROM coverage_receipts
                       WHERE project_generation = ?1 AND attempt_measurement IS NOT NULL), 0)
                   + COALESCE((SELECT SUM(length(CAST(payload AS BLOB))) FROM coverage_evidence
                       WHERE project_generation = ?1), 0)
                   + COALESCE((SELECT SUM(length(payload)) FROM coverage_normalized_evidence n
                       WHERE n.digest IN (SELECT normalized_digest FROM coverage_evidence
                                          WHERE project_generation = ?1)), 0)",
    )
    .bind(generation)
    .fetch_one(executor)
    .await
    .map_err(|_| FAILED)
}

fn git_reservations(state: &UploadState, generation: &str) -> (u64, u64) {
    (
        state
            .git_active
            .values()
            .copied()
            .fold(0, u64::saturating_add),
        state.git_active.get(generation).copied().unwrap_or(0),
    )
}

async fn existing_run<'a>(
    executor: impl sqlx::SqliteExecutor<'a>,
    actor: RunActor<'_>,
    key: &str,
    digest: &str,
) -> Result<Option<String>> {
    let existing: Option<(String, String)> = sqlx::query_as(
        "SELECT id, request_digest FROM runs
         WHERE principal_id = ? AND project_generation = ? AND idempotency_key = ?",
    )
    .bind(actor.principal())
    .bind(actor.generation())
    .bind(key)
    .fetch_optional(executor)
    .await
    .map_err(|_| FAILED)?;
    match existing {
        None => Ok(None),
        Some((id, matched)) if matched == digest => Ok(Some(id)),
        Some(_) => Err(Error("idempotency_conflict")),
    }
}

async fn active_run_token(tx: &mut sqlx::SqliteConnection, auth: &AuthContext) -> Result<()> {
    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM tokens t JOIN projects p ON p.generation = t.project_generation
         JOIN run_principals actor ON actor.token_id = t.id AND actor.project_generation = p.generation
         WHERE t.id = ? AND t.project_generation = ? AND t.revoked = 0 AND p.active = 1 AND actor.kind = 'token')",
    ).bind(&auth.token_id).bind(&auth.generation).fetch_one(tx).await.map_err(|_| FAILED)?;
    if active { Ok(()) } else { Err(Error("invalid_token")) }
}

async fn transition_cancel(
    tx: &mut sqlx::SqliteConnection, id: &str, generation: &str, state: &str, attempt: i64, reserved: i64,
) -> Result<(&'static str, &'static str, i64)> {
    let (next, reason) = remote::cancel_transition(state).ok_or(FAILED)?;
    let released = if state == "queued" { reserved } else { 0 };
    let changed = sqlx::query(
        "UPDATE runs SET state = ?, reason = ?, report_reserved = ?
         WHERE id = ? AND project_generation = ? AND state = ? AND attempt = ?",
    ).bind(next).bind(reason).bind(reserved - released).bind(id).bind(generation).bind(state).bind(attempt)
        .execute(tx).await.map_err(|_| FAILED)?;
    if changed.rows_affected() == 1 { Ok((next, reason, released)) } else { Err(FAILED) }
}

pub(crate) async fn blocking<T: Send + 'static>(
    action: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(action)
        .await
        .map_err(|_| FAILED)?
}

fn ensure_directory(path: &Path) -> Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(FAILED),
    }
    if !snapshot_upload::directory(path)?
        .metadata()
        .is_ok_and(|metadata| {
            metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o077 == 0
        })
    {
        return Err(FAILED);
    }
    Ok(())
}

fn clean_namespace(
    path: &Path,
    prefix: &str,
    id_length: usize,
    live: &BTreeSet<String>,
    deadline: Instant,
) -> Result<()> {
    for (index, entry) in fs::read_dir(path).map_err(|_| FAILED)?.enumerate() {
        if index >= 50_000 || Instant::now() >= deadline {
            return Err(FAILED);
        }
        let entry = entry.map_err(|_| FAILED)?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .filter(|name| {
                name.strip_prefix(prefix)
                    .is_some_and(|id| is_hex(id, id_length))
            })
            .ok_or(FAILED)?;
        if !entry.file_type().map_err(|_| FAILED)?.is_dir() {
            return Err(FAILED);
        }
        if !live.contains(name) {
            fs::remove_dir_all(entry.path()).map_err(|_| FAILED)?;
        }
    }
    snapshot_upload::directory(path)?
        .sync_all()
        .map_err(|_| FAILED)
}

fn volume_space(path: &Path) -> Result<(u128, u64)> {
    let dir = snapshot_upload::directory(path)?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(dir.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(FAILED);
    }
    let stat = unsafe { stat.assume_init() };
    Ok((
        (stat.f_bavail as u128) * (stat.f_frsize as u128),
        stat.f_frsize,
    ))
}

impl ServerStore {
    pub(crate) async fn github_settings(&self, project: &str) -> Result<GitHubSettings> {
        let mut tx = self.pool.begin().await.map_err(|_| FAILED)?;
        let (project_generation, settings_revision, git_url, git_ref) = sqlx::query_as(
            "SELECT generation, settings_revision, git_url, git_ref FROM projects WHERE id = ? AND active = 1",
        ).bind(project).fetch_optional(&mut *tx).await.map_err(|_| FAILED)?.ok_or(NOT_FOUND)?;
        let binding = sqlx::query_as(
            "SELECT b.project_generation, b.binding_generation, b.settings_revision, b.app_id, b.installation_id,
                    b.repository_id, b.full_name, b.default_ref, b.enabled, b.forks_enabled, b.boundary_proof, b.verified_at,
                    CASE WHEN b.default_ref <> ?2 THEN 'github_repository_mismatch' ELSE r.revoked_reason END AS revoked_reason
             FROM github_bindings b LEFT JOIN github_reconciliation r USING (binding_generation)
             WHERE b.project_generation = ?1 AND b.retired_at IS NULL",
        ).bind(&project_generation).bind(&git_ref).fetch_optional(&mut *tx).await.map_err(|_| FAILED)?;
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(GitHubSettings { project_generation, settings_revision, binding, git_url, git_ref })
    }

    pub(crate) async fn change_github_settings(
        &self, config: &ServerConfig, project: &str, expected_revision: i64,
        owner: Option<SettingsVersion<'_>>, change: GitHubSettingsChange,
    ) -> Result<GitHubSettings> {
        let mut state = self.github_settings(project).await?;
        if state.settings_revision != expected_revision || owner.is_some_and(|owner| {
            owner.generation != state.project_generation || owner.revision != expected_revision
        }) {
            return Err(SETTINGS_CONFLICT);
        }

        let previous = state.binding.take();
        let mut binding = match change {
            GitHubSettingsChange::Bind { installation, repository } => {
                let app = GitHubAppClient::new(config)?;
                let verified = app.select_repository(installation, repository, &state.git_url, &state.git_ref).await?;
                match previous.as_ref().filter(|old| old.matches(app.app_id(), installation, &verified)) {
                    Some(old) => old.clone(),
                    None => GitHubBinding {
                        project_generation: state.project_generation.clone(), binding_generation: random_id()?,
                        settings_revision: expected_revision, app_id: app.app_id(), installation_id: installation,
                        repository_id: verified.repository_id, full_name: verified.full_name,
                        default_ref: verified.default_ref, enabled: false, forks_enabled: false,
                        boundary_proof: None, revoked_reason: None, verified_at: 0,
                    },
                }
            }
            action => {
                let mut current = previous.clone().ok_or(GITHUB_UNBOUND)?;
                if matches!(action, GitHubSettingsChange::Enable | GitHubSettingsChange::Forks(true)) {
                    if (current.forks_enabled || matches!(action, GitHubSettingsChange::Forks(true)))
                        && !current.boundary_verified(config) {
                        return Err(GITHUB_BOUNDARY_UNVERIFIED);
                    }
                    let app = GitHubAppClient::new(config)?;
                    if app.app_id() != current.app_id {
                        return Err(REPOSITORY_MISMATCH);
                    }
                    let (repo, _) = app.verify_repository(current.installation_id, current.repository_id,
                        &state.git_url, &state.git_ref).await?;
                    if !current.matches(app.app_id(), current.installation_id, &repo) {
                        return Err(REPOSITORY_MISMATCH);
                    }
                }
                match action {
                    GitHubSettingsChange::Enable => current.enabled = true,
                    GitHubSettingsChange::Disable => {
                        if current.enabled {
                            current.binding_generation = random_id()?;
                        }
                        current.enabled = false;
                    }
                    GitHubSettingsChange::Forks(enabled) => current.forks_enabled = enabled,
                    GitHubSettingsChange::VerifyBoundary => {
                        if !current.boundary_verified(config) {
                            current.forks_enabled = false;
                        }
                        let runtime_digest = github_boundary_identity(config)?;
                        let path = config.data_dir.clone();
                        let checks = blocking(move || crate::execution::probe_fork_boundary(&path, &AtomicBool::new(false)))
                            .await.map_err(|_| GITHUB_BOUNDARY_UNVERIFIED)?;
                        let proof = GitHubBoundaryProof { version: 1, runtime_digest,
                            checked_at: crate::policy::now_ms()?, checks };
                        current.boundary_proof = Some(serde_json::to_string(&proof).map_err(|_| FAILED)?);
                    }
                    GitHubSettingsChange::Bind { .. } => unreachable!(),
                }
                current
            }
        };

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        if let Some(owner) = owner {
            owner.check_session(&mut tx).await?;
        }
        SettingsVersion::check_registration(&mut tx, project, &state.project_generation, expected_revision).await?;
        if matches!(change, GitHubSettingsChange::Forks(true) | GitHubSettingsChange::VerifyBoundary)
            && !binding.boundary_verified(config) {
            return Err(GITHUB_BOUNDARY_UNVERIFIED);
        }
        let revision = expected_revision.checked_add(1).ok_or(FAILED)?;
        binding.settings_revision = revision;
        if matches!(change, GitHubSettingsChange::Bind { .. } | GitHubSettingsChange::Enable | GitHubSettingsChange::Forks(true)) {
            binding.verified_at = sqlx::query_scalar("SELECT unixepoch()").fetch_one(&mut *tx).await.map_err(|_| FAILED)?;
            binding.revoked_reason = None;
        }
        if let Some(old) = previous.as_ref().filter(|old| old.binding_generation != binding.binding_generation) {
            sqlx::query(
                "UPDATE github_bindings SET retired_at = unixepoch(), enabled = 0, forks_enabled = 0
                 WHERE binding_generation = ? AND retired_at IS NULL",
            ).bind(&old.binding_generation).execute(&mut *tx).await.map_err(|_| FAILED)?;
        }
        sqlx::query(
            "INSERT INTO github_bindings (project_generation, binding_generation, settings_revision, app_id,
                                         installation_id, repository_id, full_name, default_ref, enabled,
                                         forks_enabled, boundary_proof, verified_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(binding_generation) DO UPDATE SET settings_revision = excluded.settings_revision,
                 enabled = excluded.enabled, forks_enabled = excluded.forks_enabled,
                 boundary_proof = excluded.boundary_proof, verified_at = excluded.verified_at",
        ).bind(&binding.project_generation).bind(&binding.binding_generation).bind(binding.settings_revision)
            .bind(binding.app_id).bind(binding.installation_id).bind(binding.repository_id).bind(&binding.full_name)
            .bind(&binding.default_ref).bind(binding.enabled).bind(binding.forks_enabled)
            .bind(&binding.boundary_proof).bind(binding.verified_at).execute(&mut *tx).await.map_err(|_| FAILED)?;
        if matches!(change, GitHubSettingsChange::Bind { .. } | GitHubSettingsChange::Enable | GitHubSettingsChange::Forks(true)) {
            sqlx::query("UPDATE github_reconciliation SET revoked_reason = NULL WHERE binding_generation = ?")
                .bind(&binding.binding_generation).execute(&mut *tx).await.map_err(|_| FAILED)?;
        }
        sqlx::query("UPDATE projects SET settings_revision = ? WHERE generation = ?")
            .bind(revision).bind(&state.project_generation).execute(&mut *tx).await.map_err(|_| FAILED)?;
        if matches!(change, GitHubSettingsChange::Disable)
            && let Some(old) = previous.as_ref().filter(|old| old.enabled)
        {
            github::schedule_disable_cancel(&mut tx, &config.data_dir, old, &binding).await?;
        }
        tx.commit().await.map_err(|_| FAILED)?;
        state.settings_revision = revision;
        state.binding = Some(binding);
        Ok(state)
    }

    pub(crate) async fn diagnostics(&self, config: &ServerConfig) -> Result<serde_json::Value> {
        let sqlite_version = self.sqlite_version().await?;
        let schema_version: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(version), 0) FROM _sqlx_migrations WHERE success = 1",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|_| FAILED)?;
        let (queued, running, cancelling): (i64, i64, i64) = sqlx::query_as(
            "SELECT COUNT(CASE WHEN state = 'queued' THEN 1 END),
                    COUNT(CASE WHEN state = 'running' THEN 1 END),
                    COUNT(CASE WHEN state = 'cancelling' THEN 1 END) FROM runs",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|_| FAILED)?;
        let (free, _) = volume_space(&config.data_dir)?;
        Ok(
            serde_json::json!({ "sqlite_version": sqlite_version, "schema_version": schema_version,
            "limits": config.limits, "finding_retention": config.finding_retention,
            "queue": {"queued": queued, "running": running, "cancelling": cancelling},
            "volume_free_bytes": u64::try_from(free).unwrap_or(u64::MAX) }),
        )
    }

    pub(crate) fn lock(config: &ServerConfig) -> Result<File> {
        lock(&config.data_dir)
    }

    pub(crate) async fn open(config: &ServerConfig) -> Result<Self> {
        let database = config.data_dir.join("knotfox.sqlite");
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&database)
            .map_err(|_| FAILED)?;
        if !file.metadata().is_ok_and(|meta| {
            meta.is_file()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.mode() & 0o077 == 0
                && meta.nlink() == 1
        }) {
            return Err(FAILED);
        }
        let opts = SqliteConnectOptions::new()
            .filename(database)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .busy_timeout(Duration::from_secs(2));
        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .acquire_timeout(Duration::from_secs(3))
            .connect_with(opts)
            .await
            .map_err(|_| FAILED)?;
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|_| FAILED)?;
        Ok(Self { pool })
    }

    pub(crate) async fn sqlite_version(&self) -> Result<String> {
        sqlx::query_scalar("SELECT sqlite_version()")
            .fetch_one(&self.pool)
            .await
            .map_err(|_| FAILED)
    }

    pub(crate) async fn owner_policy(&self, generation: &str) -> Result<OwnerSettings> {
        let json: String = sqlx::query_scalar(
            "SELECT owner_policy FROM projects WHERE generation = ? AND active = 1",
        ).bind(generation).fetch_optional(&self.pool).await.map_err(|_| FAILED)?.ok_or(NOT_FOUND)?;
        let policy: OwnerSettings = serde_json::from_str(&json).map_err(|_| FAILED)?;
        policy.validate()?;
        Ok(policy)
    }

    pub(crate) async fn save_owner_policy(
        &self, project: &str, expected: SettingsVersion<'_>, policy: OwnerSettings,
    ) -> Result<()> {
        policy.validate()?;
        let body = serde_json::to_string(&policy).map_err(|_| FAILED)?;
        if body.len() > policy::MAX_FROZEN_POLICY {
            return Err(Error("invalid_policy_settings"));
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        expected.check(&mut tx, project).await?;
        sqlx::query("UPDATE projects SET owner_policy = ?, settings_revision = settings_revision + 1 WHERE generation = ?")
            .bind(body).bind(expected.generation).execute(&mut *tx).await.map_err(|_| FAILED)?;
        tx.commit().await.map_err(|_| FAILED)
    }

    pub(crate) async fn set_badge_publication(
        &self, project: &str, expected: SettingsVersion<'_>, kind: &str, enabled: bool,
    ) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        expected.check(&mut tx, project).await?;
        let affected = if enabled {
            sqlx::query(
                "INSERT INTO badge_publications (project_generation, kind, handle, enabled)
                 VALUES (?, ?, ?, 1)
                 ON CONFLICT(project_generation, kind) DO UPDATE
                 SET enabled = 1, revision = revision + 1 WHERE enabled = 0",
            )
            .bind(expected.generation).bind(kind).bind(random_id()?)
            .execute(&mut *tx).await.map_err(|_| FAILED)?.rows_affected()
        } else {
            sqlx::query(
                "UPDATE badge_publications SET enabled = 0, revision = revision + 1
                 WHERE project_generation = ? AND kind = ? AND enabled = 1",
            )
            .bind(expected.generation).bind(kind)
            .execute(&mut *tx).await.map_err(|_| FAILED)?.rows_affected()
        };
        if affected != 1 {
            return Err(SETTINGS_CONFLICT);
        }
        sqlx::query("UPDATE projects SET settings_revision = settings_revision + 1 WHERE generation = ?")
            .bind(expected.generation).execute(&mut *tx).await.map_err(|_| FAILED)?;
        tx.commit().await.map_err(|_| FAILED)
    }

    pub(crate) async fn register(&self, registration: Registration) -> Result<Project> {
        self.register_checked(registration, None).await
    }

    pub(crate) async fn register_checked(
        &self, registration: Registration, expected: Option<SettingsVersion<'_>>,
    ) -> Result<Project> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|_| FAILED)?;
        if let Some(expected) = expected {
            expected.check(&mut tx, &registration.id).await?;
        }
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT generation FROM projects WHERE active = 1 AND id = ? AND git_url = ?
             AND git_ref = ? AND git_credential_file IS ? AND git_allowed_addresses = ?",
        )
        .bind(&registration.id)
        .bind(&registration.git_url)
        .bind(&registration.git_ref)
        .bind(&registration.git_credential_file)
        .bind(&registration.git_allowed_addresses)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| FAILED)?;
        let generation = match existing {
            Some(generation) => generation,
            None => {
                let generation = random_id()?;
                sqlx::query("UPDATE projects SET active = 0 WHERE id = ? AND active = 1")
                    .bind(&registration.id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| FAILED)?;
                sqlx::query(
                    "INSERT INTO projects (generation, id, active, git_url, git_ref, git_credential_file,
                                          git_allowed_addresses, settings_revision)
                     SELECT ?1, ?2, 1, ?3, ?4, ?5, ?6, COALESCE(MAX(settings_revision) + 1, 0)
                     FROM projects WHERE id = ?2",
                ).bind(&generation).bind(&registration.id).bind(&registration.git_url)
                    .bind(&registration.git_ref).bind(&registration.git_credential_file)
                    .bind(&registration.git_allowed_addresses).execute(&mut *tx).await.map_err(|_| FAILED)?;
                generation
            }
        };
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(Project {
            id: registration.id,
            generation,
        })
    }

    pub(crate) async fn issue(
        &self,
        project: &str,
        role: &str,
        scopes: Option<&str>,
    ) -> Result<IssuedToken> {
        let scopes = Scope::grant(role, scopes)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        let generation: String = sqlx::query_scalar("SELECT generation FROM projects WHERE id = ? AND active = 1")
            .bind(project).fetch_optional(&mut *tx).await.map_err(|_| FAILED)?.ok_or(NOT_FOUND)?;
        let issued = Self::insert_token(&mut tx, &generation, role, scopes).await?;
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(issued)
    }

    async fn insert_token(
        tx: &mut sqlx::SqliteConnection, generation: &str, role: &str, scopes: i64,
    ) -> Result<IssuedToken> {
        let issued = IssuedToken::new(scopes)?;
        sqlx::query(
            "INSERT INTO tokens (id, project_generation, verifier, role, scopes, issued_at)
             VALUES (?, ?, ?, ?, ?, unixepoch())",
        ).bind(&issued.id).bind(generation).bind(verifier(&issued.token).to_vec()).bind(role).bind(scopes)
            .execute(&mut *tx).await.map_err(|_| FAILED)?;
        sqlx::query("UPDATE projects SET settings_revision = settings_revision + 1 WHERE generation = ?")
            .bind(generation).execute(tx).await.map_err(|_| FAILED)?;
        Ok(issued)
    }

    pub(crate) async fn prepare_owner_issue(&self, project: &str, expected: SettingsVersion<'_>) -> Result<String> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        expected.check(&mut tx, project).await?;
        sqlx::query("DELETE FROM owner_issue_operations WHERE session_id = ? AND expires_at <= unixepoch()")
            .bind(expected.session).execute(&mut *tx).await.map_err(|_| FAILED)?;
        let id = random_id()?;
        let added = sqlx::query(
            "INSERT INTO owner_issue_operations (id, session_id, project_generation, expires_at)
             SELECT ?1, ?2, ?3, MIN(expires_at, unixepoch() + 900) FROM owner_sessions
              WHERE id = ?2 AND expires_at > unixepoch()
                AND (SELECT COUNT(*) FROM owner_issue_operations WHERE session_id = ?2) < 64",
        ).bind(&id).bind(expected.session).bind(expected.generation).execute(&mut *tx).await.map_err(|_| FAILED)?;
        if added.rows_affected() != 1 {
            return Err(Error("token_operation_limit"));
        }
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(id)
    }

    pub(crate) async fn issue_once(
        &self, project: &str, expected: SettingsVersion<'_>, operation: &str, role: &str, scopes: Option<&str>,
    ) -> Result<Option<IssuedToken>> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        expected.check_session(&mut tx).await?;
        let previous: Option<String> = sqlx::query_scalar(
            "SELECT o.token_id FROM owner_issue_operations o JOIN projects p ON p.generation = o.project_generation
              WHERE o.id = ? AND o.session_id = ? AND o.project_generation = ? AND p.id = ? AND p.active = 1
                AND o.expires_at > unixepoch()",
        ).bind(operation).bind(expected.session).bind(expected.generation).bind(project)
            .fetch_optional(&mut *tx).await.map_err(|_| FAILED)?.ok_or(Error("invalid_token_operation"))?;
        if previous.is_some() {
            tx.commit().await.map_err(|_| FAILED)?;
            return Ok(None);
        }
        expected.check(&mut tx, project).await?;
        let scopes = Scope::grant(role, scopes)?;
        let issued = Self::insert_token(&mut tx, expected.generation, role, scopes).await?;
        sqlx::query("UPDATE owner_issue_operations SET token_id = ? WHERE id = ?")
            .bind(&issued.id).bind(operation).execute(&mut *tx).await.map_err(|_| FAILED)?;
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(Some(issued))
    }

    pub(crate) async fn revoke(&self, project: &str, id: &str) -> Result<()> {
        self.revoke_checked(project, id, None).await
    }

    pub(crate) async fn revoke_checked(
        &self, project: &str, id: &str, expected: Option<SettingsVersion<'_>>,
    ) -> Result<()> {
        if !is_hex(id, 32) {
            return Err(Error("token_not_found"));
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        if let Some(expected) = expected {
            expected.check(&mut tx, project).await?;
        }
        let generation: String = sqlx::query_scalar(
            "UPDATE tokens SET revoked = 1 WHERE id = ?1 AND project_generation IN
               (SELECT generation FROM projects WHERE id = ?2 AND (?3 IS NULL OR generation = ?3))
               RETURNING project_generation",
        )
        .bind(id)
        .bind(project)
        .bind(expected.map(|value| value.generation))
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| FAILED)?.ok_or(Error("token_not_found"))?;
        sqlx::query("UPDATE projects SET settings_revision = settings_revision + 1 WHERE generation = ?")
            .bind(generation).execute(&mut *tx).await.map_err(|_| FAILED)?;
        tx.commit().await.map_err(|_| FAILED)
    }

    pub(crate) async fn authenticate(&self, token: &str) -> Result<Option<AuthContext>> {
        let Some(id) = token_id(token) else {
            return Ok(None);
        };
        let row: Option<(Vec<u8>, String, String, i64)> = sqlx::query_as(
            "SELECT t.verifier, p.id, p.generation, t.scopes FROM tokens t
             INNER JOIN projects p ON p.generation = t.project_generation
             WHERE t.id = ? AND t.revoked = 0 AND p.active = 1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| FAILED)?;
        Ok(row.and_then(|(expected, project_id, generation, scopes)| {
            bool::from(verifier(token).as_slice().ct_eq(&expected))
                .then(|| AuthContext::new(id.into(), project_id, generation, scopes))
        }))
    }

    pub(crate) async fn project(&self, auth: &AuthContext) -> Result<Project> {
        sqlx::query_as("SELECT id, generation FROM projects WHERE active = 1 AND generation = ?")
            .bind(&auth.generation)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| FAILED)?
            .ok_or(NOT_FOUND)
    }

    pub(crate) async fn active_token(&self, auth: &AuthContext) -> Result<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tokens t JOIN projects p ON p.generation = t.project_generation
             WHERE t.id = ? AND p.id = ? AND p.generation = ? AND t.revoked = 0 AND p.active = 1)",
        )
        .bind(&auth.token_id)
        .bind(&auth.project_id)
        .bind(&auth.generation)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| FAILED)
    }
}
