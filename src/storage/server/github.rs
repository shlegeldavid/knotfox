//! GitHub transport receipts and bounded, restartable work.

pub(crate) mod checks;

pub(super) use checks::schedule_disable_cancel;

use super::{FAILED, ServerStore, SnapshotStorage, transition_cancel};
use crate::{Error, Result, application::{auth::is_hex, remote},
    interfaces::server_config::{ServerConfig, github::PullRequest}, random_id,
    sources::git_lineage::Evidence};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::{AtomicBool, Ordering}},
    time::Duration,
};
use tokio::{sync::Notify, task::JoinSet, time};

pub(crate) const COLLISION: Error = Error("github_delivery_collision");
pub(crate) const INBOX_FULL: Error = Error("github_inbox_full");
pub(crate) const INVALID_PAYLOAD: Error = Error("invalid_github_payload");
pub(crate) const WORK_TOO_LARGE: Error = Error("github_work_too_large");
const WORK_TTL_MS: i64 = 86_400_000;
const KEY_TTL_MS: i64 = 259_200_000;
const BUCKET_LIMIT: i64 = 1024;
const GLOBAL_LIMIT: i64 = 16_384;
const UNBOUND: &str = "unbound";
pub(crate) const STALE: Error = Error("github_main_stale");
const SUPERSEDED_RECEIPT: Error = Error("github_newer_delivery_pending");
const RECONCILE_MS: i64 = 60_000;

#[derive(Deserialize)]
struct Identity { id: i64 }

#[derive(Deserialize)]
struct Envelope {
    installation: Option<Identity>,
    repository: Option<Identity>,
    #[serde(rename = "ref")]
    reference: Option<String>,
    after: Option<String>,
    action: Option<String>,
    number: Option<i64>,
    pull_request: Option<Identity>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Work {
    pub(crate) installation_id: i64,
    pub(crate) repository_id: i64,
    pub(crate) trigger_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) claimed_head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) pull_request_id: Option<i64>,
}

pub(crate) struct Delivery {
    target: Option<(i64, i64)>,
    reconcile: Option<(i64, Option<i64>)>,
    work: Option<Work>,
}

impl Delivery {
    pub(crate) fn normalize(event: &str, bytes: &[u8]) -> Result<Self> {
        if !bytes.trim_ascii_start().starts_with(b"{") {
            return Err(INVALID_PAYLOAD);
        }
        let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| INVALID_PAYLOAD)?;
        if [envelope.installation.as_ref(), envelope.repository.as_ref(), envelope.pull_request.as_ref()].into_iter()
            .flatten().any(|identity| identity.id <= 0) || envelope.number.is_some_and(|number| number <= 0)
        {
            return Err(INVALID_PAYLOAD);
        }
        let installation = envelope.installation.map(|value| value.id);
        let repository = envelope.repository.map(|value| value.id);
        let target = installation.zip(repository);
        let reconcile = match (event, envelope.action.as_deref()) {
            ("installation", Some("deleted" | "suspend" | "unsuspend" | "created" | "new_permissions_accepted"))
            | ("installation_repositories", Some("added" | "removed")) => installation.map(|id| (id, None)),
            ("repository", Some("renamed" | "transferred" | "edited" | "deleted" | "archived" | "unarchived")) =>
                target.map(|(id, repo)| (id, Some(repo))),
            _ => None,
        };
        let (trigger_key, claimed_head, action) = match event {
            "push" => {
                let reference = envelope.reference.filter(|value| {
                    value.starts_with("refs/") && value.chars().all(|ch| !ch.is_control())
                }).ok_or(INVALID_PAYLOAD)?;
                let head = envelope.after.filter(|value| is_hex(value, 40)).ok_or(INVALID_PAYLOAD)?;
                (reference, Some(head), None)
            }
            "pull_request" => {
                let number = envelope.number.ok_or(INVALID_PAYLOAD)?;
                let action = envelope.action.filter(|value| {
                    !value.is_empty() && value.bytes().all(|ch| ch.is_ascii_lowercase() || ch == b'_')
                }).ok_or(INVALID_PAYLOAD)?;
                (number.to_string(), None, Some(action))
            }
            _ => return Ok(Self { target, reconcile, work: None }),
        };
        let Some((installation_id, repository_id)) = target else {
            return Err(INVALID_PAYLOAD);
        };
        let pull_request_id = envelope.pull_request.filter(|_| event == "pull_request").map(|item| item.id);
        Ok(Self { target, reconcile, work: Some(Work { installation_id, repository_id, trigger_key,
            claimed_head, action, pull_request_id }) })
    }
}

impl Work {
    fn encode(&self) -> Result<String> {
        let serialized = serde_json::to_string(self).map_err(|_| INVALID_PAYLOAD)?;
        if serialized.len() > 1024 {
            return Err(WORK_TOO_LARGE);
        }
        Ok(serialized)
    }
}

pub(crate) struct Inbox {
    store: ServerStore,
    volume: PathBuf,
    wake: Notify,
}

#[derive(sqlx::FromRow)]
struct LeasedRow {
    sequence: i64,
    app_id: i64,
    delivery_guid: String,
    lease_owner: String,
    work: String,
}

pub(crate) struct Lease {
    row: Option<LeasedRow>,
    pub(crate) work: Work,
}

impl Lease {
    pub(crate) fn reconciled(&self) -> bool { self.row.is_none() }
}

#[derive(sqlx::FromRow)]
pub(crate) struct MainBinding {
    pub(crate) generation: String,
    pub(crate) registration: String,
    pub(crate) project: String,
    pub(crate) git_url: String,
    pub(crate) git_ref: String,
    pub(crate) git_allowed_addresses: String,
    pub(crate) authorization: i64,
    pub(crate) settings_revision: i64,
    pub(crate) installation_id: i64,
    pub(crate) repository_id: i64,
    pub(crate) forks_enabled: bool,
    pub(crate) boundary_proof: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ReconcileBinding {
    #[sqlx(flatten)]
    binding: MainBinding,
    stage: i64,
    tracked_after: i64,
    open_page: i64,
}

pub(crate) struct MainAdmission<'a> {
    pub(crate) inbox: &'a Inbox,
    pub(crate) lease: &'a Lease,
    pub(crate) binding: &'a MainBinding,
    pub(crate) git_generation: i64,
    pub(crate) revision: i64,
    pub(crate) reference: String,
    pub(crate) sha: String,
    pub(crate) pull: Option<&'a PullEvidence>,
}

pub(crate) struct PullEvidence {
    pub(crate) merge_base: Option<String>,
    pub(crate) comparison_reason: Option<&'static str>,
    pub(crate) lineage: Option<Evidence>,
    pub(crate) check_diff: Option<String>,
}

pub(super) struct PullBaseline {
    pub(super) number: i64,
    pub(super) episode: i64,
    pub(super) revision: i64,
    pub(super) merge_base: Option<String>,
    pub(super) reason: Option<String>,
    pub(super) lineage: Option<Evidence>,
}

pub(super) async fn pull_baseline(storage: &SnapshotStorage, generation: &str, run: &str) -> Result<Option<PullBaseline>> {
    let stored: Option<(String, i64, i64, Option<String>, Option<String>, Option<String>, String, String)> =
        sqlx::query_as("SELECT i.trigger_key, i.episode, i.observation_revision, i.merge_base_sha,
            i.comparison_reason, i.lineage, r.git_sha, r.git_ref FROM github_intents i
            JOIN runs r ON (r.id, r.project_generation) = (i.owned_run_id, i.project_generation)
            WHERE i.owned_run_id = ? AND i.project_generation = ? AND i.pull_request_id IS NOT NULL")
            .bind(run).bind(generation).fetch_optional(&storage.store.pool).await.map_err(|_| FAILED)?;
    stored.map(|(key, episode, revision, merge_base, reason, lineage, sha, reference)| {
        let number: i64 = key.parse().map_err(|_| FAILED)?;
        if reference != format!("refs/pull/{number}/head") {
            return Err(FAILED);
        }
        let lineage = lineage.and_then(|value| serde_json::from_str::<Evidence>(&value).ok()).filter(|value|
            value.valid() && value.capsule.registration == generation && value.capsule.git_ref == reference
                && value.capsule.selected == sha);
        Ok(PullBaseline { number, episode, revision, merge_base, reason, lineage })
    }).transpose()
}

#[derive(sqlx::FromRow)]
struct PullObservation {
    episode: i64,
    observation_revision: i64,
    pull_request_id: Option<i64>,
    head_repo_id: Option<i64>,
    head_ref: String,
    head_sha: Option<String>,
    base_ref: Option<String>,
    base_sha: Option<String>,
    merge_base_sha: Option<String>,
    comparison_reason: Option<String>,
    owned_run_id: Option<String>,
    state: String,
}

#[derive(sqlx::FromRow)]
struct MainObservation {
    sha: Option<String>,
    git_generation: i64,
    revision: i64,
    owned_run_id: Option<String>,
}

impl Inbox {
    pub(crate) fn new(store: ServerStore, volume: &Path) -> Arc<Self> {
        Arc::new(Self { store, volume: volume.into(), wake: Notify::new() })
    }

    fn now(&self) -> Result<i64> {
        outbox_now(&self.volume)
    }

    fn check_jitter(&self) -> Result<u64> {
        #[cfg(feature = "phase02-fixture")]
        match std::fs::read_to_string(self.volume.join("fixture-github-jitter")) {
            Ok(value) => return value.trim().parse().map_err(|_| FAILED),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(FAILED),
        }
        u64::from_str_radix(&random_id()?[..16], 16).map_err(|_| FAILED)
    }

    fn reconcile_enabled(&self) -> bool {
        #[cfg(feature = "phase02-fixture")]
        if self.volume.join("fixture-github-manual-poll").exists() {
            return false;
        }
        true
    }

    pub(crate) async fn receive(
        &self, app: i64, delivery: &str, event: &str, hash: &[u8], normalized: Result<Delivery>,
    ) -> Result<u16> {
        let mut tx = self.store.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        let now = self.now()?;
        let existing: Option<(String, Vec<u8>, u16)> = sqlx::query_as(
            "SELECT event, request_hash, receipt_status FROM github_inbox
             WHERE app_id = ? AND delivery_guid = ? AND key_expires_at > ?",
        ).bind(app).bind(delivery).bind(now).fetch_optional(&mut *tx).await.map_err(|_| FAILED)?;
        if let Some((recorded_event, recorded_hash, receipt)) = existing {
            return if recorded_event == event && recorded_hash == hash { Ok(receipt) } else { Err(COLLISION) };
        }

        let Delivery { target, reconcile, work } = normalized?;
        let encoded = work.as_ref().map(Work::encode).transpose()?;
        let matches = match target {
            Some((installation, repository)) => sqlx::query_as::<_, (String, String)>(
                "SELECT b.binding_generation, b.default_ref FROM github_bindings b
                 JOIN projects p ON p.generation = b.project_generation AND p.active = 1
                 WHERE b.app_id = ? AND b.installation_id = ? AND b.repository_id = ?
                   AND b.retired_at IS NULL AND b.enabled = 1 ORDER BY b.binding_generation",
            ).bind(app).bind(installation).bind(repository)
                .fetch_all(&mut *tx).await.map_err(|_| FAILED)?,
            None => Vec::new(),
        };
        let pending = work.as_ref().is_some_and(|work| matches.iter()
            .any(|(_, default_ref)| event != "push" || *default_ref == work.trigger_key));
        let mut buckets: Vec<_> = matches.into_iter().map(|(bucket, _)| bucket).collect();
        if buckets.is_empty() {
            buckets.push(UNBOUND.into());
        }
        delete_expired_keys(&mut tx, now).await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM github_inbox")
            .fetch_one(&mut *tx).await.map_err(|_| FAILED)?;
        if count >= GLOBAL_LIMIT {
            return Err(INBOX_FULL);
        }
        for bucket in &buckets {
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM github_inbox_buckets WHERE bucket = ?")
                .bind(bucket).fetch_one(&mut *tx).await.map_err(|_| FAILED)?;
            if count >= BUCKET_LIMIT {
                return Err(INBOX_FULL);
            }
        }

        const ACCEPTED: u16 = 202;
        let committed_at = self.now()?;
        sqlx::query(
            "INSERT INTO github_inbox (app_id, delivery_guid, event, request_hash, receipt_status, bucket,
             first_committed_at, key_expires_at, work_expires_at, status, work)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ).bind(app).bind(delivery).bind(event).bind(hash).bind(ACCEPTED).bind(&buckets[0])
            .bind(committed_at).bind(committed_at + KEY_TTL_MS).bind(committed_at + WORK_TTL_MS)
            .bind(if pending { "pending" } else { "ignored" }).bind(encoded.filter(|_| pending))
            .execute(&mut *tx).await.map_err(|_| FAILED)?;
        for bucket in buckets {
            sqlx::query("INSERT INTO github_inbox_buckets (app_id, delivery_guid, bucket) VALUES (?, ?, ?)")
                .bind(app).bind(delivery).bind(bucket).execute(&mut *tx).await.map_err(|_| FAILED)?;
        }
        if let Some((installation, repository)) = reconcile {
            // An authentic notice wakes REST validation. Its payload cannot disable a target.
            sqlx::query("INSERT INTO github_reconciliation (binding_generation, next_at)
                SELECT b.binding_generation, ?1 FROM github_bindings b
                WHERE b.app_id = ?2 AND b.installation_id = ?3 AND (?4 IS NULL OR b.repository_id = ?4)
                  AND b.enabled = 1 AND b.retired_at IS NULL
                ON CONFLICT(binding_generation) DO UPDATE SET next_at = excluded.next_at, stage = 0")
                .bind(now).bind(app).bind(installation).bind(repository).execute(&mut *tx).await.map_err(|_| FAILED)?;
        }
        fixture_barrier("github_inbox_before_commit").await?;
        tx.commit().await.map_err(|_| FAILED)?;
        self.wake.notify_one();
        fixture_barrier("github_inbox_committed").await?;
        Ok(ACCEPTED)
    }

    async fn sweep(&self) -> Result<()> {
        let mut tx = self.store.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        let now = self.now()?;
        sqlx::query(
            "UPDATE github_inbox SET status = 'expired', work = NULL, lease_until = NULL, lease_owner = NULL
             WHERE status IN ('pending', 'leased') AND work_expires_at <= ?",
        ).bind(now).execute(&mut *tx).await.map_err(|_| FAILED)?;
        delete_expired_keys(&mut tx, now).await?;
        tx.commit().await.map_err(|_| FAILED)
    }

    async fn claim(&self, app: i64, lease_ms: i64) -> Result<Option<Lease>> {
        let now = self.now()?;
        let owner = random_id()?;
        let row = sqlx::query_as::<_, LeasedRow>(
            "UPDATE github_inbox SET status = 'leased', lease_owner = ?1,
                lease_until = MIN(work_expires_at, ?2 + ?3)
             WHERE rowid = (SELECT rowid FROM github_inbox WHERE app_id = ?4
                 AND (event = 'push' OR (event = 'pull_request'
                     AND json_extract(work, '$.pull_request_id') IS NOT NULL
                     AND json_extract(work, '$.action') IN ('opened', 'synchronize', 'reopened',
                         'ready_for_review', 'edited', 'closed', 'converted_to_draft')))
                 AND work_expires_at > ?2 AND (status = 'pending' OR (status = 'leased' AND lease_until <= ?2))
                 ORDER BY rowid LIMIT 1)
             RETURNING rowid AS sequence, app_id, delivery_guid, lease_owner, work",
        ).bind(owner).bind(now).bind(lease_ms).bind(app).fetch_optional(&self.store.pool).await.map_err(|_| FAILED)?;
        row.map(|row| {
            let work = serde_json::from_str(&row.work).map_err(|_| FAILED)?;
            Ok(Lease { row: Some(row), work })
        }).transpose()
    }

    async fn candidates(&self, lease: &Lease) -> Result<Vec<MainBinding>> {
        let row = lease.row.as_ref().ok_or(FAILED)?;
        sqlx::query_as(
            "SELECT b.binding_generation AS generation, p.generation AS registration, p.id AS project,
                p.git_url, p.git_ref, p.git_allowed_addresses, p.ref_authorization AS authorization,
                b.settings_revision, b.installation_id, b.repository_id, b.forks_enabled, b.boundary_proof
             FROM github_inbox_buckets k JOIN github_bindings b ON b.binding_generation = k.bucket
             JOIN projects p ON p.generation = b.project_generation
             WHERE k.app_id = ? AND k.delivery_guid = ? AND b.enabled = 1 AND b.retired_at IS NULL
               AND p.active = 1 AND b.default_ref = p.git_ref AND (? OR p.git_ref = ?)
               AND b.app_id = k.app_id AND b.installation_id = ? AND b.repository_id = ?
             ORDER BY b.binding_generation",
        ).bind(row.app_id).bind(&row.delivery_guid).bind(lease.work.action.is_some()).bind(&lease.work.trigger_key)
            .bind(lease.work.installation_id).bind(lease.work.repository_id)
            .fetch_all(&self.store.pool).await.map_err(|_| FAILED)
    }

    async fn check_binding(
        &self, tx: &mut sqlx::SqliteConnection, lease: &Lease, binding: &MainBinding,
    ) -> Result<()> {
        self.check_registration(tx, binding).await?;
        let now = self.now()?;
        let Some(row) = &lease.row else {
            let pending: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM github_inbox_buckets k
                JOIN github_inbox i USING (app_id, delivery_guid)
                WHERE k.bucket = ? AND i.trigger_key = ? AND i.work_expires_at > ?
                    AND i.status IN ('pending', 'leased')
                    AND (i.event = 'push' OR (i.event = 'pull_request'
                        AND json_extract(i.work, '$.pull_request_id') IS NOT NULL
                        AND json_extract(i.work, '$.action') IN ('opened', 'synchronize', 'reopened',
                            'ready_for_review', 'edited', 'closed', 'converted_to_draft'))))")
                .bind(&binding.generation).bind(&lease.work.trigger_key).bind(now)
                .fetch_one(tx).await.map_err(|_| FAILED)?;
            return if pending { Err(SUPERSEDED_RECEIPT) } else { Ok(()) };
        };
        let valid: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM github_inbox i JOIN github_inbox_buckets k USING (app_id, delivery_guid)
             JOIN github_bindings b ON b.binding_generation = k.bucket
             JOIN projects p ON p.generation = b.project_generation
             WHERE i.rowid = ? AND i.app_id = ? AND i.delivery_guid = ? AND i.status = 'leased'
               AND i.lease_owner = ? AND i.lease_until > ? AND i.work_expires_at > ?
               AND b.binding_generation = ? AND b.enabled = 1 AND b.retired_at IS NULL
               AND b.app_id = i.app_id AND b.installation_id = i.installation_id AND b.repository_id = i.repository_id
               AND p.active = 1 AND p.generation = ? AND p.git_url = ? AND p.git_ref = ?
               AND b.default_ref = p.git_ref AND p.ref_authorization = ? AND b.settings_revision = ?
               AND (i.event = 'pull_request' OR p.git_ref = i.trigger_key))",
        ).bind(row.sequence).bind(row.app_id).bind(&row.delivery_guid)
            .bind(&row.lease_owner).bind(now).bind(now).bind(&binding.generation)
            .bind(&binding.registration).bind(&binding.git_url).bind(&binding.git_ref)
            .bind(binding.authorization).bind(binding.settings_revision)
            .fetch_one(&mut *tx).await.map_err(|_| FAILED)?;
        if !valid {
            return Err(STALE);
        }
        // Yield to another pending delivery that arrived during the network proof.
        // If that delivery is stale, the current one can retry after it settles.
        let newer: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM github_inbox_buckets k JOIN github_inbox i USING (app_id, delivery_guid)
             WHERE k.bucket = ? AND i.rowid > ? AND i.event = ? AND i.trigger_key = ?
               AND i.work_expires_at > ? AND i.status IN ('pending', 'leased')
               AND (i.event = 'push' OR (json_extract(i.work, '$.pull_request_id') IS NOT NULL
                   AND json_extract(i.work, '$.action') IN ('opened', 'synchronize', 'reopened',
                       'ready_for_review', 'edited', 'closed', 'converted_to_draft'))))",
        ).bind(&binding.generation).bind(row.sequence)
            .bind(if lease.work.action.is_some() { "pull_request" } else { "push" })
            .bind(&lease.work.trigger_key).bind(now)
            .fetch_one(tx).await.map_err(|_| FAILED)?;
        if newer { Err(SUPERSEDED_RECEIPT) } else { Ok(()) }
    }

    async fn check_registration(&self, tx: &mut sqlx::SqliteConnection, binding: &MainBinding) -> Result<()> {
        let current: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM github_bindings b
            JOIN projects p ON p.generation = b.project_generation
            WHERE b.binding_generation = ? AND b.installation_id = ? AND b.repository_id = ?
              AND b.enabled = 1 AND b.retired_at IS NULL AND b.settings_revision = ?
              AND p.active = 1 AND p.generation = ? AND p.ref_authorization = ?
              AND p.git_url = ? AND p.git_ref = b.default_ref AND b.default_ref = ?)")
            .bind(&binding.generation).bind(binding.installation_id).bind(binding.repository_id)
            .bind(binding.settings_revision).bind(&binding.registration).bind(binding.authorization)
            .bind(&binding.git_url).bind(&binding.git_ref).fetch_one(tx).await.map_err(|_| FAILED)?;
        if current { Ok(()) } else { Err(STALE) }
    }

    pub(crate) async fn observe<'a>(
        &'a self, storage: &SnapshotStorage, lease: &'a Lease, binding: &'a MainBinding, sha: Option<&str>,
    ) -> Result<Option<MainAdmission<'a>>> {
        let _gate = storage.publish.lock().await;
        let mut tx = self.store.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        self.check_binding(&mut tx, lease, binding).await?;
        let previous = sqlx::query_as::<_, MainObservation>(
            "SELECT sha, git_generation, revision, owned_run_id FROM github_main_observations
             WHERE binding_generation = ? AND project_generation = ? AND ref = ?",
        ).bind(&binding.generation).bind(&binding.registration).bind(&binding.git_ref)
            .fetch_optional(&mut *tx).await.map_err(|_| FAILED)?;
        let git_generation: i64 = sqlx::query_scalar(
            "INSERT INTO git_refs (project_generation, ref, sha, generation, observed_at)
             VALUES (?, ?, ?, 1, CAST(unixepoch('subsec') * 1000 AS INTEGER))
             ON CONFLICT(project_generation, ref) DO UPDATE SET
                 generation = git_refs.generation + (git_refs.sha IS NOT excluded.sha),
                 sha = excluded.sha, observed_at = excluded.observed_at RETURNING generation",
        ).bind(&binding.registration).bind(&binding.git_ref).bind(sha)
            .fetch_one(&mut *tx).await.map_err(|_| FAILED)?;
        let unchanged = previous.as_ref().filter(|row| row.sha.as_deref() == sha && row.git_generation == git_generation);
        let mut released = 0;
        let (revision, needs_run) = if let Some(row) = unchanged {
            (row.revision, sha.is_some() && row.owned_run_id.is_none())
        } else {
            let mut revision = 1;
            if let Some(previous) = previous {
                if let Some(run) = previous.owned_run_id {
                    released = cancel_owned_run(&mut tx, &binding.generation, previous.revision, &run).await?;
                }
                revision = previous.revision.checked_add(1).ok_or(FAILED)?;
            }
            sqlx::query(
                "INSERT INTO github_main_observations (binding_generation, project_generation, ref, sha, git_generation, revision)
                 VALUES (?, ?, ?, ?, ?, ?)
                 ON CONFLICT(binding_generation) DO UPDATE SET sha = excluded.sha, git_generation = excluded.git_generation,
                    revision = excluded.revision, owned_run_id = NULL",
            ).bind(&binding.generation).bind(&binding.registration).bind(&binding.git_ref).bind(sha)
                .bind(git_generation).bind(revision).execute(&mut *tx).await.map_err(|_| FAILED)?;
            sqlx::query("UPDATE github_intents SET current = 0,
                state = CASE WHEN state = 'active' THEN 'superseded' ELSE state END
                WHERE binding_generation = ? AND trigger_key = ? AND current = 1")
                .bind(&binding.generation).bind(&binding.git_ref).execute(&mut *tx).await.map_err(|_| FAILED)?;
            sqlx::query("INSERT INTO github_intents(project_generation, binding_generation, trigger_key, episode,
                observation_revision, repository_id, head_repo_id, head_ref, head_sha, state, current)
                VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?5, ?3, ?6, ?7, 1)")
                .bind(&binding.registration).bind(&binding.generation).bind(&binding.git_ref).bind(revision)
                .bind(binding.repository_id).bind(sha).bind(if sha.is_some() { "active" } else { "head_unverified" })
                .execute(&mut *tx).await.map_err(|_| FAILED)?;
            (revision, sha.is_some())
        };
        tx.commit().await.map_err(|_| FAILED)?;
        storage.release_report_reservation(released);
        Ok(sha.filter(|_| needs_run).map(|sha| MainAdmission {
            inbox: self, lease, binding, revision, git_generation,
            reference: binding.git_ref.clone(), sha: sha.into(), pull: None,
        }))
    }

    pub(crate) async fn observe_pull<'a>(
        &'a self, storage: &SnapshotStorage, lease: &'a Lease, binding: &'a MainBinding, reference: String,
        pull: Option<&PullRequest>, state: &'static str, evidence: &'a PullEvidence,
    ) -> Result<Option<MainAdmission<'a>>> {
        let _gate = storage.publish.lock().await;
        let mut tx = self.store.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        self.check_binding(&mut tx, lease, binding).await?;
        let key = &lease.work.trigger_key;
        let previous: Option<PullObservation> = sqlx::query_as(
            "SELECT episode, observation_revision, pull_request_id, head_repo_id, head_ref, head_sha,
                base_ref, base_sha, merge_base_sha, comparison_reason, owned_run_id, state
             FROM github_intents WHERE binding_generation = ? AND trigger_key = ? AND current = 1",
        ).bind(&binding.generation).bind(key).fetch_optional(&mut *tx).await.map_err(|_| FAILED)?;
        let head_repo = pull.and_then(|pull| pull.head.repository_id());
        let head = pull.map(|pull| pull.head.sha.as_str());
        let source_ref = pull.map_or_else(|| reference.clone(), |pull| pull.head.branch());
        let base_ref = pull.map(|pull| pull.base.branch());
        let base_sha = pull.map(|pull| pull.base.sha.as_str());
        let synthetic = pull.and_then(|pull| pull.merge_commit_sha.as_deref());
        let pr_id = pull.map(|pull| pull.id).or(lease.work.pull_request_id);
        let unchanged = previous.as_ref().filter(|old| old.state == state && old.pull_request_id == pr_id
            && old.head_repo_id == head_repo && old.head_ref == source_ref && old.head_sha.as_deref() == head
            && old.base_ref == base_ref && old.base_sha.as_deref() == base_sha
            && old.merge_base_sha == evidence.merge_base && old.comparison_reason.as_deref() == evidence.comparison_reason);
        let mut released = 0;
        let (revision, episode, needs_run) = if let Some(old) = unchanged {
            if let Some(diff) = &evidence.check_diff {
                sqlx::query("UPDATE github_intents SET check_diff = ?1 WHERE binding_generation = ?2
                    AND trigger_key = ?3 AND observation_revision = ?4 AND check_diff IS NOT ?1")
                    .bind(diff).bind(&binding.generation).bind(key).bind(old.observation_revision)
                    .execute(&mut *tx).await.map_err(|_| FAILED)?;
            }
            (old.observation_revision, old.episode, state == "active" && old.owned_run_id.is_none())
        } else {
            let mut revision = 1;
            let mut episode = 1;
            if let Some(old) = previous {
                revision = old.observation_revision.checked_add(1).ok_or(FAILED)?;
                episode = old.episode.checked_add(i64::from(state == "active"
                    && (old.state != "active" || old.head_repo_id != head_repo || old.head_sha.as_deref() != head)))
                    .ok_or(FAILED)?;
                if let Some(run) = old.owned_run_id {
                    released = cancel_pull_run(&mut tx, &binding.generation, key, old.observation_revision, &run).await?;
                }
                sqlx::query("UPDATE github_intents SET current = 0,
                    state = CASE WHEN state = 'active' THEN 'superseded' ELSE state END
                    WHERE binding_generation = ? AND trigger_key = ? AND observation_revision = ?")
                    .bind(&binding.generation).bind(key).bind(old.observation_revision)
                    .execute(&mut *tx).await.map_err(|_| FAILED)?;
            }
            let lineage = evidence.lineage.as_ref().map(serde_json::to_string).transpose().map_err(|_| FAILED)?;
            sqlx::query("INSERT INTO github_intents (project_generation, binding_generation, trigger_key,
                    episode, observation_revision, repository_id, pull_request_id, head_repo_id, head_ref, head_sha,
                    base_ref, base_sha, merge_base_sha, synthetic_sha, comparison_reason, lineage, check_diff, state, current)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)")
                .bind(&binding.registration).bind(&binding.generation).bind(key).bind(episode).bind(revision)
                .bind(lease.work.repository_id).bind(pr_id).bind(head_repo).bind(source_ref).bind(head)
                .bind(base_ref).bind(base_sha).bind(&evidence.merge_base).bind(synthetic)
                .bind(evidence.comparison_reason).bind(lineage).bind(&evidence.check_diff).bind(state)
                .execute(&mut *tx).await.map_err(|_| FAILED)?;
            (revision, episode, state == "active")
        };
        tx.commit().await.map_err(|_| FAILED)?;
        storage.release_report_reservation(released);
        Ok(head.filter(|_| needs_run).map(|sha| MainAdmission {
            inbox: self, lease, binding, revision, git_generation: episode, reference, sha: sha.into(), pull: Some(evidence),
        }))
    }

    async fn process(
        &self, config: Arc<ServerConfig>, storage: Arc<SnapshotStorage>, stop: Arc<AtomicBool>, lease: Lease,
    ) -> Result<()> {
        let mut processed = false;
        let mut retry = false;
        for binding in self.candidates(&lease).await? {
            match self.process_binding(&storage, config.clone(), stop.clone(), &lease, &binding).await {
                Ok(()) => processed = true,
                Err(Error("github_main_stale" | "git_destination_denied")) => {}
                Err(_) => retry = true,
            }
        }
        let row = lease.row.ok_or(FAILED)?;
        let now = self.now()?;
        sqlx::query(
            "UPDATE github_inbox SET status = ?1,
                work = CASE WHEN ?1 = 'leased' THEN work END,
                lease_owner = CASE WHEN ?1 = 'leased' THEN lease_owner END,
                lease_until = CASE WHEN ?1 = 'leased' THEN MIN(work_expires_at, ?2 + 1000) END
             WHERE rowid = ?3 AND app_id = ?4 AND delivery_guid = ?5 AND lease_owner = ?6
                AND status = 'leased' AND lease_until > ?2 AND work_expires_at > ?2",
        ).bind(if retry { "leased" } else if processed { "processed" } else { "ignored" }).bind(now)
            .bind(row.sequence).bind(row.app_id).bind(row.delivery_guid).bind(row.lease_owner)
            .execute(&self.store.pool).await.map_err(|_| FAILED)?;
        Ok(())
    }

    async fn process_binding(
        &self, storage: &Arc<SnapshotStorage>, config: Arc<ServerConfig>, stop: Arc<AtomicBool>,
        lease: &Lease, binding: &MainBinding,
    ) -> Result<()> {
        let result = if lease.work.action.is_some() {
            remote::start_github_pull(storage, config, stop, self, lease, binding).await
        } else {
            remote::start_github(storage, config, stop, self, lease, binding).await
        };
        match result {
            Err(error) if revoked_error(error) => {
                self.revoke_access(storage, binding, error.0).await?;
                Err(STALE)
            }
            result => result,
        }
    }

    pub(crate) async fn confirm_access(&self, binding: &MainBinding) -> Result<()> {
        let mut tx = self.store.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        self.check_registration(&mut tx, binding).await?;
        sqlx::query("UPDATE github_reconciliation SET revoked_reason = NULL WHERE binding_generation = ?
            AND revoked_reason IS NOT NULL")
            .bind(&binding.generation).execute(&mut *tx).await.map_err(|_| FAILED)?;
        tx.commit().await.map_err(|_| FAILED)
    }

    async fn revoke_access(&self, storage: &SnapshotStorage, binding: &MainBinding, reason: &str) -> Result<()> {
        let _gate = storage.publish.lock().await;
        let mut tx = self.store.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        self.check_registration(&mut tx, binding).await?;
        sqlx::query("INSERT INTO github_reconciliation(binding_generation, next_at, revoked_reason) VALUES (?, ?, ?)
            ON CONFLICT(binding_generation) DO UPDATE SET revoked_reason = excluded.revoked_reason")
            .bind(&binding.generation).bind(self.now()? + RECONCILE_MS).bind(reason)
            .execute(&mut *tx).await.map_err(|_| FAILED)?;
        sqlx::query("UPDATE github_intents SET state = 'revoked' WHERE binding_generation = ? AND current = 1
            AND state = 'active'").bind(&binding.generation).execute(&mut *tx).await.map_err(|_| FAILED)?;
        sqlx::query("UPDATE github_main_observations SET sha = NULL WHERE binding_generation = ?")
            .bind(&binding.generation).execute(&mut *tx).await.map_err(|_| FAILED)?;
        sqlx::query("DELETE FROM git_current WHERE run_id IN (SELECT owned_run_id FROM github_intents
            WHERE binding_generation = ?)").bind(&binding.generation).execute(&mut *tx).await.map_err(|_| FAILED)?;
        let released = cancel_inactive(&mut tx, Some(&binding.generation)).await?;
        tx.commit().await.map_err(|_| FAILED)?;
        storage.release_report_reservation(released);
        Ok(())
    }

    async fn next_reconciliation(&self, app: i64) -> Result<Option<ReconcileBinding>> {
        if !self.reconcile_enabled() {
            return Ok(None);
        }
        let now = self.now()?;
        sqlx::query("INSERT INTO github_reconciliation(binding_generation, next_at)
            SELECT binding_generation, ?1 FROM github_bindings WHERE app_id = ?2
                AND enabled = 1 AND retired_at IS NULL ON CONFLICT(binding_generation) DO NOTHING")
            .bind(now + RECONCILE_MS).bind(app).execute(&self.store.pool).await.map_err(|_| FAILED)?;
        sqlx::query_as("SELECT b.binding_generation AS generation, p.generation AS registration, p.id AS project,
                p.git_url, p.git_ref, p.git_allowed_addresses, p.ref_authorization AS authorization,
                b.settings_revision, b.installation_id, b.repository_id, b.forks_enabled, b.boundary_proof,
                r.stage, r.tracked_after, r.open_page
            FROM github_reconciliation r JOIN github_bindings b USING (binding_generation)
            JOIN projects p ON p.generation = b.project_generation
            WHERE b.app_id = ? AND b.enabled = 1 AND b.retired_at IS NULL AND p.active = 1
                AND p.git_ref = b.default_ref AND r.next_at <= ?
            ORDER BY r.next_at, b.binding_generation LIMIT 1")
            .bind(app).bind(now).fetch_optional(&self.store.pool).await.map_err(|_| FAILED)
    }

    async fn reconcile(
        &self, storage: Arc<SnapshotStorage>, config: Arc<ServerConfig>, stop: Arc<AtomicBool>, mut work: ReconcileBinding,
    ) -> Result<()> {
        let binding = &work.binding;
        let mut outcome = Ok(());
        let selected = match work.stage {
            0 => Some((binding.git_ref.clone(), None, None)),
            1 => {
                let tracked: Option<(i64, i64)> = sqlx::query_as("SELECT CAST(trigger_key AS INTEGER), pull_request_id
                    FROM github_intents WHERE binding_generation = ? AND pull_request_id IS NOT NULL
                      AND current = 1 AND state = 'active' AND CAST(trigger_key AS INTEGER) > ?
                    ORDER BY CAST(trigger_key AS INTEGER) LIMIT 1")
                    .bind(&binding.generation).bind(work.tracked_after)
                    .fetch_optional(&self.store.pool).await.map_err(|_| FAILED)?;
                work.tracked_after = tracked.map_or(0, |(number, _)| number);
                tracked.map(|(number, id)| (number.to_string(), Some("reconcile".into()), Some(id)))
            }
            _ => {
                let api = crate::interfaces::server_config::github::GitHubAppClient::new(&config)?;
                let page = async {
                    let (repository, token) = api.verify_target(binding.installation_id, binding.repository_id,
                        &binding.git_url, &binding.git_ref).await?;
                    api.open_pull_page(&repository, &token, work.open_page).await
                }.await;
                match page {
                    Ok((entry, next)) => {
                        work.open_page = next.unwrap_or(1);
                        entry.map(|(number, id)| (number.to_string(), Some("reconcile".into()), Some(id)))
                    }
                    Err(error) => {
                        if revoked_error(error) {
                            self.revoke_access(&storage, binding, error.0).await?;
                        } else {
                            outcome = Err(error);
                        }
                        None
                    }
                }
            }
        };
        if let Some((trigger_key, action, pull_request_id)) = selected {
            let lease = Lease { row: None, work: Work { installation_id: binding.installation_id,
                repository_id: binding.repository_id, trigger_key, claimed_head: None, action, pull_request_id } };
            outcome = self.process_binding(&storage, config, stop, &lease, binding).await;
        }
        let now = self.now()?;
        let stage = (work.stage + 1) % 3;
        sqlx::query("UPDATE github_reconciliation SET next_at = ?, stage = ?, tracked_after = ?, open_page = ?
            WHERE binding_generation = ? AND stage = ?")
            .bind(if stage == 0 { now + RECONCILE_MS } else { now })
            .bind(stage).bind(work.tracked_after).bind(work.open_page).bind(&binding.generation).bind(work.stage)
            .execute(&self.store.pool).await.map_err(|_| FAILED)?;
        outcome.or_else(|error| if matches!(error.0, "github_main_stale" | "github_newer_delivery_pending") {
            Ok(())
        } else {
            Err(error)
        })
    }

    async fn recover(&self) -> Result<()> {
        // The serving process holds the exclusive volume lock. Old leases have no live owner after startup.
        sqlx::query("UPDATE github_inbox SET status = 'pending', lease_owner = NULL, lease_until = NULL
                     WHERE status = 'leased' AND event IN ('push', 'pull_request') AND work_expires_at > ?")
            .bind(self.now()?).execute(&self.store.pool).await.map_err(|_| FAILED)?;
        Ok(())
    }

    pub(crate) async fn run(self: Arc<Self>, config: Arc<ServerConfig>, storage: Arc<SnapshotStorage>, stop: Arc<AtomicBool>) {
        let Some(app) = config.github.as_ref().map(|app| app.app_id) else { return };
        if self.recover().await.is_err() {
            eprintln!("{{\"event\":\"github_inbox_recovery_failed\"}}");
        }
        if checks::recover(&self, app).await.is_err() {
            eprintln!("{{\"event\":\"github_checks_recovery_failed\"}}");
        }
        let mut worker = JoinSet::new();
        let mut checks_projection = JoinSet::new();
        let mut checks_worker = JoinSet::new();
        let mut ticks = time::interval(Duration::from_secs(1));
        ticks.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        let lease_ms = (i64::from(config.limits.git_timeout_secs) + 120) * 1000;
        let mut deliveries = 0;
        loop {
            tokio::select! {
                _ = ticks.tick() => {},
                _ = self.wake.notified() => {},
                finished = worker.join_next(), if !worker.is_empty() => {
                    if !matches!(finished, Some(Ok(Ok(())))) {
                        eprintln!("{{\"event\":\"github_inbox_work_failed\"}}");
                    }
                }
                finished = checks_worker.join_next(), if !checks_worker.is_empty() => {
                    if !matches!(finished, Some(Ok(Ok(())))) {
                        eprintln!("{{\"event\":\"github_checks_work_failed\"}}");
                    }
                    continue;
                }
                finished = checks_projection.join_next(), if !checks_projection.is_empty() => {
                    if !matches!(finished, Some(Ok(Ok(())))) {
                        eprintln!("{{\"event\":\"github_checks_projection_failed\"}}");
                    }
                    continue;
                }
            }
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if self.sweep().await.is_err() || cancel_retired(&storage).await.is_err() {
                eprintln!("{{\"event\":\"github_inbox_sweep_failed\"}}");
            }
            if checks_projection.is_empty() {
                let inbox = self.clone();
                let config = config.clone();
                let storage = storage.clone();
                checks_projection.spawn(async move { checks::prepare(&inbox, &config, &storage, app).await });
            }
            if checks_worker.is_empty() {
                let inbox = self.clone();
                let config = config.clone();
                checks_worker.spawn(async move { checks::deliver(&inbox, &config, app).await });
            }
            if worker.is_empty() {
                if deliveries >= 8 {
                    deliveries = 0;
                    match self.next_reconciliation(app).await {
                        Ok(Some(work)) => {
                            let inbox = self.clone();
                            let config = config.clone();
                            let stop = stop.clone();
                            let storage = storage.clone();
                            worker.spawn(async move { inbox.reconcile(storage, config, stop, work).await });
                            continue;
                        }
                        Ok(None) => {}
                        Err(_) => eprintln!("{{\"event\":\"github_reconciliation_claim_failed\"}}"),
                    }
                }
                match self.claim(app, lease_ms).await {
                    Ok(Some(lease)) => {
                        deliveries += 1;
                        let inbox = self.clone();
                        let config = config.clone();
                        let stop = stop.clone();
                        let storage = storage.clone();
                        worker.spawn(async move { inbox.process(config, storage, stop, lease).await });
                    }
                    Ok(None) => match self.next_reconciliation(app).await {
                        Ok(Some(work)) => {
                            let inbox = self.clone();
                            let config = config.clone();
                            let stop = stop.clone();
                            let storage = storage.clone();
                            worker.spawn(async move { inbox.reconcile(storage, config, stop, work).await });
                        }
                        Ok(None) => {}
                        Err(_) => eprintln!("{{\"event\":\"github_reconciliation_claim_failed\"}}"),
                    },
                    Err(_) => eprintln!("{{\"event\":\"github_inbox_claim_failed\"}}"),
                }
            }
        }
    }
}

fn outbox_now(volume: &Path) -> Result<i64> {
    #[cfg(feature = "phase02-fixture")]
    match std::fs::read_to_string(volume.join("fixture-github-clock")) {
        Ok(value) => return value.trim().parse().ok().filter(|now: &i64| *now >= 0
            && *now <= i64::MAX - KEY_TTL_MS).ok_or(FAILED),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(FAILED),
    }
    let _ = volume;
    crate::policy::now_ms()
}

pub(super) async fn invalidate_fork_proofs(storage: &SnapshotStorage) -> Result<()> {
    let bindings: Vec<(String, Option<String>)> = sqlx::query_as("SELECT b.binding_generation, b.boundary_proof
        FROM github_bindings b WHERE b.forks_enabled = 1 AND b.retired_at IS NULL
          AND EXISTS (SELECT 1 FROM github_intents i WHERE i.binding_generation = b.binding_generation
                AND i.state = 'active' AND i.current = 1 AND i.head_repo_id <> i.repository_id)")
        .fetch_all(&storage.store.pool).await.map_err(|_| FAILED)?;
    for (binding, proof) in bindings {
        if !super::boundary_proof_valid(&storage.config, proof.as_deref()) {
            sqlx::query("UPDATE github_intents SET state = 'revoked' WHERE binding_generation = ?
                AND current = 1 AND state = 'active' AND head_repo_id <> repository_id")
                .bind(binding).execute(&storage.store.pool).await.map_err(|_| FAILED)?;
        }
    }
    Ok(())
}

impl MainAdmission<'_> {
    pub(super) fn pull_baseline(&self) -> Option<PullBaseline> {
        let proof = self.pull?;
        Some(PullBaseline { number: self.lease.work.trigger_key.parse().ok()?,
            episode: self.git_generation, revision: self.revision, merge_base: proof.merge_base.clone(),
            reason: proof.comparison_reason.map(str::to_owned), lineage: proof.lineage.clone() })
    }

    pub(super) async fn check(&self, tx: &mut sqlx::SqliteConnection) -> Result<()> {
        self.inbox.check_binding(tx, self.lease, self.binding).await?;
        if self.pull.is_some() {
            let current: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM github_intents
                WHERE binding_generation = ? AND project_generation = ? AND trigger_key = ?
                  AND observation_revision = ? AND episode = ? AND head_sha = ?
                  AND state = 'active' AND current = 1 AND owned_run_id IS NULL)")
                .bind(&self.binding.generation).bind(&self.binding.registration).bind(&self.lease.work.trigger_key)
                .bind(self.revision).bind(self.git_generation).bind(&self.sha)
                .fetch_one(tx).await.map_err(|_| FAILED)?;
            return if current { Ok(()) } else { Err(STALE) };
        }
        let current: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM github_main_observations m JOIN git_refs g
                ON (g.project_generation, g.ref, g.generation, g.sha) = (m.project_generation, m.ref, m.git_generation, m.sha)
             WHERE m.binding_generation = ? AND m.project_generation = ? AND m.revision = ?
               AND m.git_generation = ? AND m.sha = ? AND m.owned_run_id IS NULL)",
        ).bind(&self.binding.generation).bind(&self.binding.registration).bind(self.revision)
            .bind(self.git_generation).bind(&self.sha)
            .fetch_one(tx).await.map_err(|_| FAILED)?;
        if current { Ok(()) } else { Err(STALE) }
    }

    pub(super) async fn own(&self, tx: &mut sqlx::SqliteConnection, run_id: &str) -> Result<()> {
        if self.pull.is_some() {
            let updated = sqlx::query("UPDATE github_intents SET owned_run_id = ?
                WHERE binding_generation = ? AND trigger_key = ? AND observation_revision = ?
                  AND current = 1 AND owned_run_id IS NULL")
                .bind(run_id).bind(&self.binding.generation).bind(&self.lease.work.trigger_key)
                .bind(self.revision).execute(tx).await.map_err(|_| FAILED)?;
            return if updated.rows_affected() == 1 { Ok(()) } else { Err(STALE) };
        }
        let updated = sqlx::query(
            "UPDATE github_main_observations SET owned_run_id = ?
             WHERE binding_generation = ? AND revision = ? AND owned_run_id IS NULL",
        ).bind(run_id).bind(&self.binding.generation).bind(self.revision).execute(&mut *tx).await.map_err(|_| FAILED)?;
        if updated.rows_affected() != 1 { return Err(STALE); }
        let mirrored = sqlx::query("UPDATE github_intents SET owned_run_id = ?
            WHERE binding_generation = ? AND trigger_key = ? AND observation_revision = ?
                AND current = 1 AND owned_run_id IS NULL")
            .bind(run_id).bind(&self.binding.generation).bind(&self.binding.git_ref).bind(self.revision)
            .execute(tx).await.map_err(|_| FAILED)?;
        if mirrored.rows_affected() == 1 { Ok(()) } else { Err(STALE) }
    }
}

async fn cancel_pull_run(tx: &mut sqlx::SqliteConnection, binding: &str, key: &str, revision: i64, run: &str) -> Result<i64> {
    let candidate: Option<(String, String, i64, i64)> = sqlx::query_as(
        "SELECT r.project_generation, r.state, r.attempt, r.report_reserved
         FROM github_intents i JOIN runs r ON (r.id, r.project_generation) = (i.owned_run_id, i.project_generation)
         JOIN run_principals p ON p.id = r.principal_id AND p.binding_generation = i.binding_generation
         WHERE i.binding_generation = ? AND i.trigger_key = ? AND i.observation_revision = ? AND i.owned_run_id = ?
           AND p.kind = 'github_binding' AND r.state IN ('queued', 'running')",
    ).bind(binding).bind(key).bind(revision).bind(run).fetch_optional(&mut *tx).await.map_err(|_| FAILED)?;
    if let Some((project, state, attempt, reserved)) = candidate {
        let (_, _, released) = transition_cancel(tx, run, &project, &state, attempt, reserved).await?;
        return Ok(released);
    }
    Ok(0)
}

async fn cancel_owned_run(tx: &mut sqlx::SqliteConnection, binding: &str, revision: i64, run: &str) -> Result<i64> {
    let candidate: Option<(String, String, i64, i64)> = sqlx::query_as(
        "SELECT r.project_generation, r.state, r.attempt, r.report_reserved
         FROM github_main_observations m JOIN runs r ON (r.id, r.project_generation) = (m.owned_run_id, m.project_generation)
         JOIN run_principals p ON p.id = r.principal_id AND p.binding_generation = m.binding_generation
         WHERE m.binding_generation = ? AND m.revision = ? AND m.owned_run_id = ?
           AND p.kind = 'github_binding' AND r.state IN ('queued', 'running')",
    ).bind(binding).bind(revision).bind(run).fetch_optional(&mut *tx).await.map_err(|_| FAILED)?;
    if let Some((project, state, attempt, reserved)) = candidate {
        let (_, _, released) = transition_cancel(tx, run, &project, &state, attempt, reserved).await?;
        return Ok(released);
    }
    Ok(0)
}

async fn cancel_retired(storage: &SnapshotStorage) -> Result<()> {
    let _gate = storage.publish.lock().await;
    let mut tx = storage.store.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
    sqlx::query("UPDATE github_intents SET state = 'revoked' WHERE current = 1 AND state = 'active'
        AND binding_generation IN (SELECT id FROM retired_github_principals)")
        .execute(&mut *tx).await.map_err(|_| FAILED)?;
    let released = cancel_inactive(&mut tx, None).await?;
    tx.commit().await.map_err(|_| FAILED)?;
    storage.release_report_reservation(released);
    Ok(())
}

async fn cancel_inactive(tx: &mut sqlx::SqliteConnection, binding: Option<&str>) -> Result<i64> {
    let runs: Vec<(String, String, i64, String)> = sqlx::query_as(
        "SELECT i.binding_generation, i.trigger_key, i.observation_revision, r.id FROM github_intents i
         JOIN runs r ON (r.id, r.project_generation) = (i.owned_run_id, i.project_generation)
         WHERE i.state = 'revoked' AND r.state IN ('queued', 'running')
           AND (?1 IS NULL OR i.binding_generation = ?1)",
    ).bind(binding).fetch_all(&mut *tx).await.map_err(|_| FAILED)?;
    let mut released = 0;
    for (binding, key, revision, run) in runs {
        released += cancel_pull_run(tx, &binding, &key, revision, &run).await?;
    }
    Ok(released)
}

fn revoked_error(error: Error) -> bool {
    matches!(error.0, "github_repository_mismatch" | "github_installation_missing"
        | "github_installation_suspended" | "github_permissions_denied" | "github_authentication_denied")
}

async fn delete_expired_keys(tx: &mut sqlx::SqliteConnection, now: i64) -> Result<()> {
    sqlx::query("DELETE FROM github_inbox WHERE key_expires_at <= ?").bind(now)
        .execute(tx).await.map_err(|_| FAILED)?;
    Ok(())
}

pub(crate) async fn fixture_barrier(label: &'static str) -> Result<()> {
    #[cfg(feature = "phase02-fixture")]
    if crate::fixture::selected(label) {
        return super::blocking(move || crate::fixture::checkpoint(label, &AtomicBool::new(false))).await;
    }
    let _ = label;
    Ok(())
}
