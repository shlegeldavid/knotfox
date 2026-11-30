mod cobertura;
mod lcov;
mod mapping;

pub(crate) use mapping::{CoverageEvidence, validate_sources};

use super::{
    FAILED, ServerStore, SnapshotRecord, SnapshotStorage, blocking, clean_namespace, ensure_directory,
    storage_usage, volume_space,
};
use mapping::SourceProof;
use crate::{
    Error, Result,
    application::auth::{AuthContext, Scope, is_hex},
    digest_parts,
    execution::Scratch,
    hex,
    interfaces::server_config::ServerConfig,
    random_id,
    sources::snapshot_upload,
};
use serde::{Serialize, Serializer, ser::Error as _};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) const MAX_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const DIGEST_MISMATCH: Error = Error("coverage_digest_mismatch");
pub(crate) const LENGTH_MISMATCH: Error = Error("coverage_length_mismatch");
pub(crate) const TOO_LARGE: Error = Error("coverage_too_large");
pub(crate) const TIMED_OUT: Error = Error("coverage_upload_timeout");
pub(crate) const BUSY: Error = Error("coverage_upload_busy");
pub(crate) const QUOTA: Error = Error("coverage_quota");
pub(crate) const RECEIPT_NOT_FOUND: Error = Error("coverage_receipt_not_found");
pub(crate) const INVALID_TOKEN: Error = Error("invalid_token");
pub(crate) const CONFLICT: Error = Error("coverage_idempotency_conflict");

const PARSER_VERSION: u32 = 1;
const PROOF_PENDING: &str = "source_proof_pending";
const MAX_TOKEN: usize = 32 * 1024;
const MAX_FILES: usize = 4096;
const MAX_PATH_BYTES: usize = 4095;
const MAX_RECORDS: usize = 250_000;
const PARSE_LIMIT: Error = Error("coverage_parse_limit");
const ENCODING: Error = Error("coverage_encoding");
const NUMBER: Error = Error("coverage_number");
const DUPLICATE: Error = Error("coverage_duplicate");
macro_rules! receipt_context {
    ($filter:literal) => {
        concat!("SELECT r.receipt_id, p.generation, p.id AS project, p.git_ref AS registered_ref,
            r.token_id, r.report_digest, r.format, r.byte_length, r.claimed_sha, r.snapshot_digest,
            r.declared_scope, r.producer, r.producer_version, r.expected_revision,
            (p.active = 1 AND t.revoked = 0 AND t.role = 'ci' AND (t.scopes & ?1) != 0) AS token_active
       FROM coverage_receipts r JOIN projects p ON p.generation = r.project_generation
            JOIN tokens t ON t.id = r.token_id AND t.project_generation = p.generation ", $filter)
    };
}

#[derive(serde::Deserialize, Serialize)]
pub(super) struct NormalizedCoverage {
    pub report_digest: String,
    pub format: String,
    pub parser_version: u32,
    pub source_roots: Vec<String>,
    pub files: Vec<MeasuredFile>,
    pub lines: Option<Counts>,
    pub branches: Option<Counts>,
    pub diagnostics: Vec<String>,
}

#[derive(serde::Deserialize, Serialize)]
pub(super) struct MeasuredFile {
    pub path: String,
    pub lines: Vec<(u32, bool)>,
    pub branches: Vec<(u32, u32, BranchId, bool)>,
    pub branch_aggregates: Vec<(u32, Counts)>,
    pub unmeasured_branches: Vec<u32>,
}

#[derive(Eq, Ord, PartialEq, PartialOrd, serde::Deserialize, Serialize)]
#[serde(untagged)]
pub(super) enum BranchId {
    Index(u32),
    Expression(String),
}

impl MeasuredFile {
    fn new(path: String) -> Self {
        Self {
            path,
            lines: Vec::new(),
            branches: Vec::new(),
            branch_aggregates: Vec::new(),
            unmeasured_branches: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Default, Eq, PartialEq, serde::Deserialize, Serialize)]
pub(super) struct Counts {
    pub covered: u64,
    pub total: u64,
}

impl Counts {
    fn add(&mut self, covered: u64, total: u64) -> Result<()> {
        if covered > total {
            return Err(NUMBER);
        }
        self.covered = self.covered.checked_add(covered).ok_or(NUMBER)?;
        self.total = self.total.checked_add(total).ok_or(NUMBER)?;
        Ok(())
    }

    fn measured(self) -> Option<Self> {
        (self.total != 0).then_some(self)
    }
}

impl NormalizedCoverage {
    fn new(report_digest: String, format: &str, files: Vec<MeasuredFile>) -> Result<Self> {
        let mut lines = Counts::default();
        let mut branches = Counts::default();
        let mut incomplete = false;
        for file in &files {
            for &(_, covered) in &file.lines {
                lines.add(u64::from(covered), 1)?;
            }
            for (_, _, _, covered) in &file.branches {
                branches.add(u64::from(*covered), 1)?;
            }
            for &(_, counts) in &file.branch_aggregates {
                branches.add(counts.covered, counts.total)?;
            }
            incomplete |= !file.unmeasured_branches.is_empty();
        }
        Ok(Self {
            report_digest,
            format: format.to_owned(),
            parser_version: PARSER_VERSION,
            source_roots: Vec::new(),
            files,
            lines: lines.measured(),
            branches: if incomplete { None } else { branches.measured() },
            diagnostics: if incomplete {
                vec!["coverage_branch_incomplete".to_owned()]
            } else {
                Vec::new()
            },
        })
    }
}

fn number<T: std::str::FromStr>(value: &str) -> Result<T> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(NUMBER);
    }
    value.parse().map_err(|_| NUMBER)
}

fn line_number(value: &str) -> Result<u32> {
    let line = number(value)?;
    if line == 0 { Err(NUMBER) } else { Ok(line) }
}

fn source_path(path: &str) -> Result<()> {
    // The mapper validates path segments against a verified manifest and trusted roots.
    if path.is_empty() || path.chars().any(char::is_control) {
        return Err(ENCODING);
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(PARSE_LIMIT);
    }
    Ok(())
}

fn normalized_limit(raw_bytes: usize) -> usize {
    // Includes JSON structure for small reports and escaped paths.
    raw_bytes * 5 + 512
}

#[derive(Serialize)]
pub(crate) struct Upload {
    pub idempotency_key: String,
    pub format: &'static str,
    pub byte_length: usize,
    pub claimed_sha: Option<String>,
    pub snapshot_digest: Option<String>,
    pub declared_scope: String,
    pub producer: String,
    pub producer_version: String,
    pub ci_ref: String,
    pub expected_revision: Option<i64>,
}

#[derive(Serialize, sqlx::FromRow)]
pub(crate) struct Receipt {
    pub receipt_id: String,
    pub report_digest: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection_revision: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retained_evidence_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "serialize_measurement")]
    attempt_measurement: Option<String>,
}

fn serialize_measurement<S: Serializer>(
    payload: &Option<String>, serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    payload.as_deref().map(serde_json::from_str::<serde_json::Value>)
        .transpose().map_err(S::Error::custom)?.serialize(serializer)
}

#[derive(sqlx::FromRow)]
struct PendingReceipt {
    receipt_id: String,
    generation: String,
    project: String,
    registered_ref: String,
    token_id: String,
    report_digest: String,
    format: String,
    byte_length: i64,
    claimed_sha: Option<String>,
    snapshot_digest: Option<String>,
    declared_scope: String,
    producer: String,
    producer_version: String,
    expected_revision: Option<i64>,
    token_active: bool,
}

#[derive(Debug, Eq, PartialEq, sqlx::FromRow)]
struct CandidateSource {
    id: String,
    digest: String,
    git_scope: Option<String>,
    confirmed_commit: bool,
}

#[derive(Clone)]
pub(crate) struct CoverageStorage {
    store: ServerStore,
    snapshots: Arc<SnapshotStorage>,
    config: Arc<ServerConfig>,
    staging: PathBuf,
    blobs: PathBuf,
    normalized: PathBuf,
    slots: Arc<Semaphore>,
    reserved: Arc<Mutex<BTreeMap<String, (u32, u64)>>>,
    sweep_cursor: Arc<Mutex<String>>,
}

pub(crate) struct Permit {
    staging: PathBuf,
    generation: String,
    byte_length: usize,
    reserved_bytes: u64,
    reserved: Arc<Mutex<BTreeMap<String, (u32, u64)>>>,
    _slot: OwnedSemaphorePermit,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut reserved = self.reserved.lock().expect("coverage reservation lock");
        let (count, bytes) = reserved
            .get_mut(&self.generation)
            .expect("coverage reservation");
        *count -= 1;
        *bytes -= self.reserved_bytes;
        if *count == 0 {
            reserved.remove(&self.generation);
        }
    }
}

pub(crate) struct Staged {
    scratch: Scratch,
    report_digest: String,
    _permit: Permit,
}

impl Permit {
    pub(crate) fn stage(self, mut reader: impl Read, expected_digest: &str) -> Result<Staged> {
        let scratch = Scratch::new(&self.staging).map_err(|_| FAILED)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(scratch.path().join("report"))
            .map_err(|_| FAILED)?;
        let mut digest = Sha256::new();
        let mut remaining = self.byte_length;
        let mut buffer = [0; 16 * 1024];
        loop {
            let size = reader.read(&mut buffer).map_err(|_| LENGTH_MISMATCH)?;
            if size == 0 {
                break;
            }
            remaining = remaining.checked_sub(size).ok_or(LENGTH_MISMATCH)?;
            digest.update(&buffer[..size]);
            file.write_all(&buffer[..size]).map_err(|_| FAILED)?;
        }
        if remaining != 0 {
            return Err(LENGTH_MISMATCH);
        }
        let digest: [u8; 32] = digest.finalize().into();
        if !matches_digest(&digest, expected_digest) {
            return Err(DIGEST_MISMATCH);
        }
        file.sync_all().map_err(|_| FAILED)?;
        Ok(Staged {
            scratch,
            report_digest: hex(&digest),
            _permit: self,
        })
    }
}

impl CoverageStorage {
    pub(crate) async fn open(
        store: ServerStore,
        snapshots: Arc<SnapshotStorage>,
        config: Arc<ServerConfig>,
    ) -> Result<Self> {
        let root = &config.data_dir;
        let staging = root.join("coverage-staging");
        let blobs = root.join("coverage-blobs");
        let normalized = root.join("coverage-normalized");
        ensure_directory(&staging)?;
        ensure_directory(&blobs)?;
        ensure_directory(&normalized)?;
        snapshot_upload::directory(root)?
            .sync_all()
            .map_err(|_| FAILED)?;
        let old_spool = staging.clone();
        blocking(move || {
            clean_namespace(
                &old_spool,
                "scratch-",
                32,
                &BTreeSet::new(),
                Instant::now() + Duration::from_secs(10),
            )
        })
        .await?;
        let slots = Arc::new(Semaphore::new(config.limits.upload_global as usize));
        let storage = Self {
            store,
            snapshots,
            config,
            staging,
            blobs,
            normalized,
            slots,
            reserved: Arc::default(),
            sweep_cursor: Arc::default(),
        };
        storage.sweep().await?;
        Ok(storage)
    }

    pub(crate) async fn admit(&self, auth: &AuthContext, upload: &Upload) -> Result<Permit> {
        let slot = self.slots.clone().try_acquire_owned().map_err(|_| BUSY)?;
        let replay: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM coverage_receipts
              WHERE project_generation = ? AND token_id = ? AND idempotency_key = ?)",
        )
        .bind(&auth.generation)
        .bind(&auth.token_id)
        .bind(&upload.idempotency_key)
        .fetch_one(&self.store.pool)
        .await
        .map_err(|_| FAILED)?;
        if !replay {
            self.check_quota(&self.store.pool, &auth.generation, upload.byte_length)
                .await?;
        }
        let staging = self.staging.clone();
        let (free, block) = blocking(move || volume_space(&staging)).await?;
        if block == 0 {
            return Err(FAILED);
        }
        let limits = &self.config.limits;
        let bytes = ((upload.byte_length as u64).div_ceil(block)
            + (normalized_limit(upload.byte_length) as u64).div_ceil(block)
            + 1)
            * block;
        let mut reserved = self.reserved.lock().expect("coverage reservation lock");
        let inflight = reserved
            .values()
            .map(|(_, bytes)| u128::from(*bytes))
            .sum::<u128>();
        if free < u128::from(limits.storage_reserve_bytes) + inflight + u128::from(bytes) {
            return Err(QUOTA);
        }
        let entry = reserved.entry(auth.generation.clone()).or_default();
        if entry.0 >= limits.upload_project {
            return Err(BUSY);
        }
        entry.0 += 1;
        entry.1 += bytes;
        Ok(Permit {
            staging: self.staging.clone(),
            generation: auth.generation.clone(),
            byte_length: upload.byte_length,
            reserved_bytes: bytes,
            reserved: self.reserved.clone(),
            _slot: slot,
        })
    }

    async fn check_quota<'a>(
        &self,
        executor: impl sqlx::SqliteExecutor<'a>,
        generation: &str,
        requested: usize,
    ) -> Result<()> {
        let (global, project) = storage_usage(executor, generation).await?;
        let size = requested as u64;
        let limits = &self.config.limits;
        if (global as u64).saturating_add(size) > limits.storage_global_bytes
            || (project as u64).saturating_add(size) > limits.storage_project_bytes
        {
            return Err(QUOTA);
        }
        Ok(())
    }

    pub(crate) async fn upload(
        &self,
        auth: &AuthContext,
        upload: Upload,
        staged: Staged,
    ) -> Result<Receipt> {
        let report_digest = staged.report_digest.clone();
        let metadata = serde_json::to_vec(&upload).map_err(|_| FAILED)?;
        let request_hash =
            digest_parts(&[b"coverage-upload-v1", report_digest.as_bytes(), &metadata]);
        let format = upload.format;
        let object_digest = report_digest.clone();
        let (staged, parse_failure) = blocking(move || {
            // Keep the scratch directory and its admission slot through cancellation.
            let scratch = staged.scratch.path();
            let raw = fs::read(scratch.join("report")).map_err(|_| FAILED)?;
            let deadline = Instant::now() + Duration::from_secs(3);
            let result = match format {
                "lcov" => lcov::parse(&raw, deadline)
                    .and_then(|files| NormalizedCoverage::new(object_digest, format, files)),
                "cobertura" => cobertura::parse(&raw, deadline, object_digest),
                _ => return Err(FAILED),
            };
            let normalized = match result {
                Ok(normalized) => normalized,
                Err(error) => return Ok((staged, Some(error.0))),
            };
            let data = serde_json::to_vec(&normalized).map_err(|_| FAILED)?;
            if data.len() > normalized_limit(raw.len()) || Instant::now() >= deadline {
                return Ok((staged, Some(PARSE_LIMIT.0)));
            }
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(scratch.join("normalized"))
                .map_err(|_| FAILED)?;
            file.write_all(&data).and_then(|()| file.sync_all()).map_err(|_| FAILED)?;
            Ok((staged, None))
        })
        .await?;

        let mut tx = self
            .store
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|_| FAILED)?;
        check_token(&mut tx, auth).await?;
        let previous: Option<String> = sqlx::query_scalar(
            "SELECT request_hash FROM coverage_receipts
              WHERE project_generation = ? AND token_id = ? AND idempotency_key = ?",
        )
        .bind(&auth.generation)
        .bind(&auth.token_id)
        .bind(&upload.idempotency_key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| FAILED)?;
        if let Some(hash) = previous {
            if hash != request_hash {
                return Err(CONFLICT);
            }
            return sqlx::query_as(
                "SELECT receipt_id, report_digest, status, reason, evidence_id, selection_revision,
                        retained_evidence_id, attempt_measurement,
                        CASE WHEN status != 'expired' THEN resolved_at END AS resolved_at
                   FROM coverage_receipts
                  WHERE project_generation = ? AND token_id = ? AND idempotency_key = ?",
            ).bind(&auth.generation).bind(&auth.token_id).bind(&upload.idempotency_key)
                .fetch_one(&mut *tx).await.map_err(|_| FAILED);
        }
        let (status, reason) = if let Some(reason) = parse_failure {
            ("invalid", Some(reason))
        } else {
            self.check_quota(&mut *tx, &auth.generation, upload.byte_length)
                .await?;
            let blobs = self.blobs.clone();
            let normalized = self.normalized.clone();
            let digest = report_digest.clone();
            blocking(move || {
                let scratch = staged.scratch.path();
                fs::rename(scratch.join("report"), blobs.join(&digest)).map_err(|_| FAILED)?;
                snapshot_upload::directory(&blobs)?.sync_all().map_err(|_| FAILED)?;
                let object = normalized.join(format!("{digest}.{format}"));
                fs::rename(scratch.join("normalized"), object).map_err(|_| FAILED)?;
                snapshot_upload::directory(&normalized)?.sync_all().map_err(|_| FAILED)?;
                Ok(())
            })
            .await?;
            ("pending", Some(PROOF_PENDING))
        };

        let mut receipt: Receipt = sqlx::query_as(
            "INSERT INTO coverage_receipts (receipt_id, project_generation, token_id, idempotency_key,
                request_hash, report_digest, format, byte_length, claimed_sha, snapshot_digest, declared_scope,
                producer, producer_version, ci_ref, expected_revision, status, reason, resolved_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                     CASE WHEN ? IS NOT NULL THEN unixepoch() END)
             RETURNING receipt_id, report_digest, status, reason, evidence_id, selection_revision,
                       retained_evidence_id, attempt_measurement, resolved_at",
        ).bind(random_id()?).bind(&auth.generation).bind(&auth.token_id).bind(upload.idempotency_key)
            .bind(request_hash).bind(report_digest).bind(upload.format).bind(upload.byte_length as i64)
            .bind(upload.claimed_sha).bind(upload.snapshot_digest).bind(upload.declared_scope)
        .bind(upload.producer).bind(upload.producer_version).bind(upload.ci_ref).bind(upload.expected_revision)
        .bind(status).bind(reason).bind(parse_failure)
            .fetch_one(&mut *tx).await.map_err(|_| FAILED)?;
        if parse_failure.is_some() {
            let pending: PendingReceipt = sqlx::query_as(receipt_context!("WHERE r.receipt_id = ?2"))
                .bind(Scope::CoverageWrite as i64).bind(&receipt.receipt_id)
                .fetch_one(&mut *tx).await.map_err(|_| FAILED)?;
            if self.scope(&pending).is_some()
                && let Some(source) = candidate_in(&mut tx, &pending).await?
                && (pending.snapshot_digest.is_some() || source.confirmed_commit)
            {
                let previous = selected(&mut tx, &pending, &source.digest).await?;
                receipt.retained_evidence_id = previous.map(|(id, _)| id);
                sqlx::query(
                    "UPDATE coverage_receipts SET retained_evidence_id = ?, matched_snapshot_digest = ?,
                                canonical_scope = ? WHERE receipt_id = ?",
                ).bind(&receipt.retained_evidence_id).bind(&source.digest)
                    .bind(&pending.declared_scope).bind(&receipt.receipt_id)
                    .execute(&mut *tx).await.map_err(|_| FAILED)?;
            }
        }
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(receipt)
    }

    pub(crate) async fn receipt(&self, auth: &AuthContext, id: &str) -> Result<Receipt> {
        let mut tx = self.store.pool.begin().await.map_err(|_| FAILED)?;
        check_token(&mut tx, auth).await?;
        sqlx::query_as(
            "SELECT receipt_id, report_digest, status, reason, evidence_id, selection_revision,
                    retained_evidence_id, attempt_measurement,
                    CASE WHEN status != 'expired' THEN resolved_at END AS resolved_at
               FROM coverage_receipts
              WHERE receipt_id = ? AND project_generation = ? AND token_id = ?",
        )
        .bind(id)
        .bind(&auth.generation)
        .bind(&auth.token_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| FAILED)?
        .ok_or(RECEIPT_NOT_FOUND)
    }

    async fn match_pending(&self) -> Result<()> {
        let cursor = self.sweep_cursor.lock().expect("coverage sweep cursor").clone();
        let pending = sqlx::query_as::<_, PendingReceipt>(receipt_context!(
            "WHERE r.status = 'pending' AND r.reason = ?2 AND r.receipt_id > ?3
             ORDER BY r.receipt_id LIMIT 16"
        ))
            .bind(Scope::CoverageWrite as i64).bind(PROOF_PENDING).bind(cursor)
            .fetch_all(&self.store.pool).await.map_err(|_| FAILED)?;
        *self.sweep_cursor.lock().expect("coverage sweep cursor") = if pending.len() == 16 {
            pending.last().expect("nonempty coverage batch").receipt_id.clone()
        } else {
            String::new()
        };
        for receipt in pending {
            self.match_receipt(receipt).await?;
        }
        Ok(())
    }

    async fn match_receipt(&self, pending: PendingReceipt) -> Result<()> {
        if !pending.token_active {
            return self.reject_pending(&pending, "invalid", "coverage_token_inactive", None).await;
        }
        let git_ref = pending.source_ref();
        let Some(scope) = self.scope(&pending) else {
            return self.reject_pending(&pending, "source_mismatch", "coverage_scope_unverified", None).await;
        };
        let candidate = self.candidate(&pending).await?;
        let Some(candidate) = candidate else { return Ok(()) };
        let record = SnapshotRecord { id: candidate.id.clone(), digest: candidate.digest.clone() };
        let (header, tree) = self.snapshots.coverage_snapshot(&record).await?;
        let verified_scope = header.scope.content_digest(header.version)?;
        if let Some(sha) = &pending.claimed_sha {
            if header.dirty || sha != &header.base
                || candidate.git_scope.as_ref().is_some_and(|scope| scope != &verified_scope)
            {
                return self.reject_pending(
                    &pending, "source_mismatch", "coverage_source_mismatch", Some(&candidate.digest),
                ).await;
            }
            if !candidate.confirmed_commit {
                return Ok(());
            }
        }

        let proof = SourceProof {
            kind: match (pending.claimed_sha.is_some(), pending.snapshot_digest.is_some()) {
                (true, true) => "verified_commit_and_digest",
                (true, false) => "verified_commit",
                _ => "verified_digest",
            }.to_owned(),
            snapshot_id: candidate.id.clone(),
            git_ref: candidate.confirmed_commit.then(|| git_ref.to_owned()),
            source_role: candidate.confirmed_commit.then(|| {
                if git_ref == pending.registered_ref { "registered_ref" } else { "pull_request_head" }
                    .to_owned()
            }),
            manifest_version: header.version,
            verified_scope,
            dirty: header.dirty,
        };
        let file = self.normalized.join(format!("{}.{}", pending.report_digest, pending.format));
        let limit = normalized_limit(pending.byte_length as usize);
        let digest = pending.report_digest.clone();
        let format = pending.format.clone();
        let generation = pending.generation.clone();
        let label = pending.declared_scope.clone();
        let sha = pending.claimed_sha.clone();
        let (payload, normalized) = blocking(move || {
            let raw = read_normalized(&file, limit)?;
            let normalized: NormalizedCoverage = serde_json::from_slice(&raw).map_err(|_| FAILED)?;
            if normalized.parser_version != PARSER_VERSION || normalized.report_digest != digest
                || normalized.format != format
            {
                return Err(FAILED);
            }
            let evidence = CoverageEvidence::map(generation, label, &scope,
                &header, &tree, proof, sha, &normalized)?;
            Ok((evidence, raw))
        }).await?;
        self.promote(&pending, &candidate, payload, normalized).await
    }

    async fn candidate(&self, pending: &PendingReceipt) -> Result<Option<CandidateSource>> {
        let mut connection = self.store.pool.acquire().await.map_err(|_| FAILED)?;
        candidate_in(&mut connection, pending).await
    }

    fn scope(&self, pending: &PendingReceipt) -> Option<crate::interfaces::server_config::CoverageScope> {
        let label = &pending.declared_scope;
        if label.starts_with("refs/") && label != pending.source_ref() {
            return None;
        }
        self.config.coverage_sources.get(&pending.project)
            .and_then(|scopes| scopes.get(label)).cloned()
            .or_else(|| (label == pending.source_ref()).then(Default::default))
    }

    async fn reject_pending(
        &self, pending: &PendingReceipt, status: &str, reason: &str, target: Option<&str>,
    ) -> Result<()> {
        let mut tx = self.store.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        let retained = match target {
            Some(digest) => selected(&mut tx, pending, digest).await?,
            None => None,
        };
        if settle(&mut tx, pending, target, status, Some(reason), None,
            retained.as_ref().map(|(id, _)| id.as_str()), None).await?
        {
            tx.commit().await.map_err(|_| FAILED)?;
        }
        Ok(())
    }

    async fn promote(
        &self,
        pending: &PendingReceipt,
        candidate: &CandidateSource,
        evidence: CoverageEvidence,
        normalized: Vec<u8>,
    ) -> Result<()> {
        let normalized_digest = digest_parts(&[b"coverage-normalized:v1", &normalized]);
        let payload = serde_json::to_string(&evidence).map_err(|_| FAILED)?;
        let input = digest_parts(&[b"coverage-input:v1", payload.as_bytes(), normalized_digest.as_bytes(),
            pending.producer.as_bytes(), pending.producer_version.as_bytes()]);
        let mut tx = self.store.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        let authorized: Option<bool> = sqlx::query_scalar(
            "SELECT p.active = 1 AND t.revoked = 0 AND t.role = 'ci' AND (t.scopes & ?1) != 0
               FROM coverage_receipts r JOIN projects p ON p.generation = r.project_generation
               JOIN tokens t ON t.id = r.token_id AND t.project_generation = p.generation
              WHERE r.receipt_id = ?2 AND r.status = 'pending' AND r.expires_at > unixepoch()",
        ).bind(Scope::CoverageWrite as i64).bind(&pending.receipt_id)
            .fetch_optional(&mut *tx).await.map_err(|_| FAILED)?;
        let Some(authorized) = authorized else { return Ok(()) };
        if !authorized {
            if settle(&mut tx, pending, None, "invalid", Some("coverage_token_inactive"), None, None, None).await? {
                tx.commit().await.map_err(|_| FAILED)?;
            }
            return Ok(());
        }
        if candidate_in(&mut tx, pending).await?.as_ref() != Some(candidate) {
            return Ok(());
        }
        let target = &evidence.snapshot_digest;
        let previous = selected(&mut tx, pending, target).await?;
        let expected = previous.as_ref().map(|(_, revision)| *revision);
        let retained = previous.as_ref().map(|(id, _)| id.as_str());
        let committed = if let Some(reason) = evidence.reason() {
            let status = if evidence.files_mapped == 0 { "source_mismatch" } else { "invalid" };
            let extra = payload.len().saturating_sub(pending.byte_length as usize);
            let measurement = match self.check_quota(&mut *tx, &pending.generation, extra).await {
                Ok(()) => Some(payload.as_str()),
                Err(Error("coverage_quota")) => None,
                Err(error) => return Err(error),
            };
            settle(&mut tx, pending, Some(target), status, Some(reason), None, retained, measurement).await?
        } else if let Some((id, revision, status)) = sqlx::query_as::<_, (String, i64, String)>(
            "SELECT evidence_id, selection_revision, json_extract(payload, '$.status')
               FROM coverage_evidence WHERE project_generation = ? AND snapshot_digest = ?
                    AND canonical_scope = ? AND input_digest = ?",
        ).bind(&pending.generation).bind(target).bind(&pending.declared_scope).bind(&input)
            .fetch_optional(&mut *tx).await.map_err(|_| FAILED)?
        {
            settle(&mut tx, pending, Some(target), &status, None, Some((&id, revision)), None, None).await?
        } else if pending.expected_revision != expected {
            let reason = if pending.expected_revision.is_none() {
                "coverage_replacement_required"
            } else {
                "coverage_selection_conflict"
            };
            settle(&mut tx, pending, Some(target), "conflict", Some(reason), None, retained, None).await?
        } else {
            let extra = (payload.len() + normalized.len()).saturating_sub(pending.byte_length as usize);
            if let Err(error) = self.check_quota(&mut *tx, &pending.generation, extra).await {
                if error.0 != QUOTA.0 {
                    return Err(error);
                }
                if settle(&mut tx, pending, Some(target), "invalid", Some(QUOTA.0), None, retained, None).await? {
                    tx.commit().await.map_err(|_| FAILED)?;
                }
                return Ok(());
            }
            let revision = expected.unwrap_or_default().checked_add(1).ok_or(FAILED)?;
            let id = digest_parts(&[b"coverage-evidence:v1", input.as_bytes(),
                pending.receipt_id.as_bytes(), pending.token_id.as_bytes()]);
            sqlx::query(
                "INSERT INTO coverage_normalized_evidence (digest, payload) VALUES (?, ?)
                  ON CONFLICT (digest) DO NOTHING",
            ).bind(&normalized_digest).bind(normalized).execute(&mut *tx).await.map_err(|_| FAILED)?;
            sqlx::query(
                "INSERT INTO coverage_evidence (evidence_id, project_generation, snapshot_digest,
                      canonical_scope, receipt_id, normalized_digest, input_digest, selection_revision, payload)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ).bind(&id).bind(&pending.generation).bind(target).bind(&pending.declared_scope)
                .bind(&pending.receipt_id).bind(&normalized_digest).bind(&input).bind(revision)
                .bind(&payload).execute(&mut *tx).await.map_err(|_| FAILED)?;
            let updated = sqlx::query(
                "INSERT INTO coverage_selection (project_generation, snapshot_digest, canonical_scope,
                       selection_revision, evidence_id) VALUES (?, ?, ?, ?, ?)
                 ON CONFLICT (project_generation, snapshot_digest, canonical_scope) DO UPDATE SET
                       selection_revision = excluded.selection_revision, evidence_id = excluded.evidence_id
                 WHERE coverage_selection.selection_revision = ?",
            ).bind(&pending.generation).bind(target).bind(&pending.declared_scope)
                .bind(revision).bind(&id).bind(expected).execute(&mut *tx).await.map_err(|_| FAILED)?;
            if updated.rows_affected() != 1 {
                return Err(FAILED);
            }
            settle(&mut tx, pending, Some(target), &evidence.status, None,
                Some((&id, revision)), None, None).await?
        };
        if committed {
            tx.commit().await.map_err(|_| FAILED)?;
        }
        Ok(())
    }

    pub(crate) async fn sweep(&self) -> Result<()> {
        // Commit terminal receipt states before deleting bytes so a crash can only leave an orphan.
        sqlx::query(
            "UPDATE coverage_receipts SET status = 'expired', reason = 'source_proof_expired',
                        resolved_at = unixepoch()
                     WHERE status = 'pending' AND expires_at <= unixepoch()",
        )
        .execute(&self.store.pool)
        .await
        .map_err(|_| FAILED)?;
        self.match_pending().await?;
        let mut tx = self
            .store
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|_| FAILED)?;
        let live = sqlx::query_as::<_, (String, String, i64, bool)>(
            "SELECT report_digest, format, MAX(byte_length), MAX(reason IS ?)
               FROM coverage_receipts WHERE status = 'pending' GROUP BY report_digest, format",
        )
        .bind(PROOF_PENDING)
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| FAILED)?;
        let mut raw = BTreeMap::new();
        let mut parsed = BTreeMap::new();
        for (digest, format, size, has_normalized) in live {
            if has_normalized {
                parsed.insert(format!("{digest}.{format}"), normalized_limit(size as usize) as u64);
            }
            raw.insert(digest, size as u64);
        }
        let blobs = self.blobs.clone();
        let normalized = self.normalized.clone();
        blocking(move || {
            clean_blobs(&blobs, raw, false)?;
            clean_blobs(&normalized, parsed, true)
        })
        .await?;
        tx.commit().await.map_err(|_| FAILED)
    }
}

impl PendingReceipt {
    fn source_ref(&self) -> &str {
        let pull = self.declared_scope.strip_prefix("refs/pull/")
            .and_then(|value| value.strip_suffix("/head"))
            .and_then(|value| number::<i64>(value).ok().filter(|number| {
                *number > 0 && !value.starts_with('0')
            }));
        if pull.is_some() { &self.declared_scope } else { &self.registered_ref }
    }
}

async fn candidate_in(
    connection: &mut sqlx::SqliteConnection, pending: &PendingReceipt,
) -> Result<Option<CandidateSource>> {
    let mut candidates = if let Some(sha) = &pending.claimed_sha {
        sqlx::query_as::<_, CandidateSource>(
            "WITH confirmed AS (
                SELECT DISTINCT s.id, s.digest, NULL AS git_scope, 1 AS priority
                  FROM runs r JOIN snapshots s ON s.id = r.snapshot_id
                 WHERE r.project_generation = ?1 AND s.project_generation = ?1
                   AND r.snapshot_digest = s.digest AND r.git_ref = ?2 AND r.git_sha = ?3
                   AND (?4 IS NULL OR s.digest = ?4)
                UNION ALL
                SELECT s.id, s.digest, p.verified_scope AS git_scope, 2 AS priority
                  FROM snapshot_git_proofs p JOIN snapshots s ON s.id = p.snapshot_id
                 WHERE s.project_generation = ?1 AND p.ref = ?2 AND p.sha = ?3
                   AND (?4 IS NULL OR s.digest = ?4)
             )
             SELECT id, digest, git_scope, 1 AS confirmed_commit FROM confirmed
              WHERE priority = (SELECT MIN(priority) FROM confirmed)
              ORDER BY digest LIMIT 2",
        ).bind(&pending.generation).bind(pending.source_ref()).bind(sha).bind(&pending.snapshot_digest)
            .fetch_all(&mut *connection).await.map_err(|_| FAILED)?
    } else {
        Vec::new()
    };
    if candidates.len() > 1 {
        return Ok(None);
    }
    if let Some(candidate) = candidates.pop() {
        return Ok(Some(candidate));
    }
    sqlx::query_as(
        "SELECT id, digest, NULL AS git_scope, 0 AS confirmed_commit FROM snapshots
          WHERE project_generation = ? AND digest = ?",
    ).bind(&pending.generation).bind(&pending.snapshot_digest)
        .fetch_optional(connection).await.map_err(|_| FAILED)
}

async fn selected(
    connection: &mut sqlx::SqliteConnection, pending: &PendingReceipt, digest: &str,
) -> Result<Option<(String, i64)>> {
    sqlx::query_as(
        "SELECT evidence_id, selection_revision FROM coverage_selection WHERE project_generation = ?
                                  AND snapshot_digest = ? AND canonical_scope = ?",
    ).bind(&pending.generation).bind(digest).bind(&pending.declared_scope)
        .fetch_optional(connection).await.map_err(|_| FAILED)
}

async fn settle(
    connection: &mut sqlx::SqliteConnection, pending: &PendingReceipt, digest: Option<&str>,
    status: &str, reason: Option<&str>, selection: Option<(&str, i64)>,
    retained: Option<&str>, measurement: Option<&str>,
) -> Result<bool> {
    let record = sqlx::query(
        "UPDATE coverage_receipts SET status = ?, reason = ?, evidence_id = ?, selection_revision = ?,
                    retained_evidence_id = ?, resolved_at = unixepoch(), matched_snapshot_digest = ?,
                    canonical_scope = ?, attempt_measurement = ?
          WHERE receipt_id = ? AND status = 'pending' AND expires_at > unixepoch()",
    ).bind(status).bind(reason).bind(selection.map(|(id, _)| id))
        .bind(selection.map(|(_, revision)| revision)).bind(retained).bind(digest)
        .bind(digest.map(|_| pending.declared_scope.as_str())).bind(measurement).bind(&pending.receipt_id)
        .execute(connection).await.map_err(|_| FAILED)?;
    Ok(record.rows_affected() == 1)
}

fn read_normalized(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path).map_err(|_| FAILED)?;
    let meta = file.metadata().map_err(|_| FAILED)?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.nlink() != 1
        || meta.uid() != unsafe { libc::geteuid() } || meta.len() == 0 || meta.len() > limit as u64
    {
        return Err(FAILED);
    }
    let mut raw = Vec::with_capacity(meta.len() as usize);
    file.take(limit as u64 + 1).read_to_end(&mut raw).map_err(|_| FAILED)?;
    if raw.len() as u64 != meta.len() {
        return Err(FAILED);
    }
    Ok(raw)
}

fn clean_blobs(blobs: &Path, mut live: BTreeMap<String, u64>, normalized: bool) -> Result<()> {
    let mut removed = false;
    for entry in fs::read_dir(blobs).map_err(|_| FAILED)? {
        let entry = entry.map_err(|_| FAILED)?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .filter(|name| {
                if normalized {
                    name.split_once('.').is_some_and(|(digest, format)| {
                        is_hex(digest, 64) && matches!(format, "lcov" | "cobertura")
                    })
                } else {
                    is_hex(name, 64)
                }
            })
            .ok_or(FAILED)?;
        if !entry.file_type().map_err(|_| FAILED)?.is_file() {
            return Err(FAILED);
        }
        if let Some(size) = live.remove(name) {
            let file = entry.metadata().map_err(|_| FAILED)?;
            if (if normalized { file.len() == 0 || file.len() > size } else { file.len() != size })
                || file.mode() & 0o077 != 0
                || file.uid() != unsafe { libc::geteuid() }
                || file.nlink() != 1
            {
                return Err(FAILED);
            }
        } else {
            fs::remove_file(entry.path()).map_err(|_| FAILED)?;
            removed = true;
        }
    }
    if removed {
        snapshot_upload::directory(blobs)?
            .sync_all()
            .map_err(|_| FAILED)?;
    }
    if live.is_empty() { Ok(()) } else { Err(FAILED) }
}

async fn check_token(tx: &mut sqlx::SqliteConnection, auth: &AuthContext) -> Result<()> {
    let live: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM tokens t JOIN projects p ON p.generation = t.project_generation
          WHERE t.id = ? AND p.generation = ? AND p.id = ? AND p.active = 1 AND t.revoked = 0
            AND t.role = 'ci' AND (t.scopes & ?) != 0)",
    ).bind(&auth.token_id).bind(&auth.generation).bind(&auth.project_id).bind(Scope::CoverageWrite as i64)
        .fetch_one(tx).await.map_err(|_| FAILED)?;
    if live { Ok(()) } else { Err(INVALID_TOKEN) }
}

fn matches_digest(sha256: &[u8; 32], expected: &str) -> bool {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let encoded = sha256.chunks(3).flat_map(|chunk| {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or_default();
        let c = chunk.get(2).copied().unwrap_or_default();
        [
            ALPHABET[usize::from(a >> 2)],
            ALPHABET[usize::from(((a & 3) << 4) | (b >> 4))],
            ALPHABET[usize::from(((b & 15) << 2) | (c >> 6))],
            if chunk.len() == 3 {
                ALPHABET[usize::from(c & 63)]
            } else {
                b'='
            },
        ]
    });
    encoded.eq(expected.bytes())
}
