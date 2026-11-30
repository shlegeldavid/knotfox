//! A Check is shared by the verified intents for an App, repository and SHA.

use super::{Inbox, ServerStore, SnapshotStorage, FAILED, fixture_barrier, outbox_now};
use crate::{
    Error, Finding, FindingConfidence, Gate, Result, RunReport, application::auth::AuthContext, digest_parts,
    assessment::comparison::Status,
    findings::order_key,
    interfaces::server_config::{ServerConfig, github::{
        CheckDisposition, CheckFailure, CheckResult, GitHubAppClient, InstallationToken, Repository,
    }},
    random_id,
    sources::{git_remote::ChangedLines, normalized_path, snapshot_upload},
    storage::server::{GitHubBinding, SettingsVersion, blocking, projection::owner_analysis_path},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{SqliteConnection, SqlitePool};
use std::{collections::{BTreeMap, BTreeSet}, path::Path, sync::Arc};

const SUMMARY_BYTES: usize = 8192;
const INTENT_LIMIT: usize = 128;
const ANNOTATION_LIMIT: usize = 50;
const SEND_LEASE_MS: i64 = 60_000;
const DELIVERY_WINDOW_MS: i64 = 3_600_000;
const SEND_ATTEMPTS: i64 = 5;
const BACKOFF_START_MS: i64 = 30_000;
const BACKOFF_CAP_MS: i64 = 300_000;
const UNAVAILABLE: Error = Error("github_check_binding_unavailable");
const UNKNOWN: Error = Error("github_check_response_unknown");
const IDENTITY_CONFLICT: Error = Error("github_check_identity_conflict");
pub(crate) const DELIVERY_CONFLICT: Error = Error("github_check_retry_conflict");

pub(crate) struct CheckRetryTarget<'a> {
    pub(crate) binding_generation: &'a str,
    pub(crate) repository_id: i64,
    pub(crate) head_sha: &'a str,
    pub(crate) run_id: &'a str,
    pub(crate) assessment_id: &'a str,
    pub(crate) desired_revision: i64,
}

#[derive(sqlx::FromRow)]
pub(crate) struct CheckDeliveryContext {
    pub(crate) head_ref: String,
    pub(crate) pull_request_number: Option<i64>,
    pub(crate) current: bool,
}

#[derive(sqlx::FromRow)]
pub(crate) struct CheckDeliveryRow {
    pub(crate) external_id: String,
    pub(crate) binding_generation: String,
    pub(crate) repository_id: i64,
    pub(crate) head_sha: String,
    pub(crate) run_id: Option<String>,
    pub(crate) assessment_id: Option<String>,
    pub(crate) desired_revision: i64,
    pub(crate) delivery_status: String,
    pub(crate) attempt_count: i64,
    pub(crate) next_attempt_at: Option<i64>,
    pub(crate) next_attempt_label: Option<String>,
    pub(crate) last_reason: Option<String>,
    pub(crate) retry_reason: Option<String>,
    pub(crate) queued_at: String,
    pub(crate) repository: String,
    pub(crate) default_ref: String,
    pub(crate) previous_binding: bool,
    pub(crate) previous_assessment: bool,
}

pub(crate) fn check_external_id(app: i64, repository: i64, sha: &str) -> String {
    digest_parts(&[b"github-check:v1", &app.to_le_bytes(), &repository.to_le_bytes(), sha.as_bytes()])
}

macro_rules! delivery_rows {
    () => {"
        SELECT c.external_id, c.binding_generation, c.repository_id, c.head_sha, c.run_id, c.assessment_id,
          c.desired_revision, c.delivery_status, c.attempt_count, c.next_attempt_at,
          strftime('%Y-%m-%d %H:%M UTC', c.next_attempt_at / 1000, 'unixepoch') AS next_attempt_label,
          strftime('%Y-%m-%d %H:%M UTC', c.desired_queued_at / 1000, 'unixepoch') AS queued_at,
          c.last_reason, b.full_name AS repository, b.default_ref, b.retired_at IS NOT NULL AS previous_binding,
          EXISTS (SELECT 1 FROM assessment_revision_inputs pin
            WHERE (pin.project_generation, pin.run_id) = (p.generation, c.run_id)
              AND (pin.coverage_evidence_id IS NULL OR pin.coverage_assessment IS NOT NULL)
              AND COALESCE(pin.coverage_assessment, pin.derived, pin.original) <> c.assessment_id) AS previous_assessment,
          CASE
            WHEN c.disable_successor IS NOT NULL THEN 'github_check_cancel_read_only'
            WHEN b.retired_at IS NOT NULL THEN 'github_check_binding_obsolete'
            WHEN b.enabled = 0 OR p.git_ref <> b.default_ref OR b.binding_generation IN (SELECT id FROM retired_github_principals)
              THEN 'github_check_binding_unavailable'
            WHEN NOT EXISTS (SELECT 1 FROM github_intents i JOIN runs r ON r.id = i.owned_run_id
              WHERE i.binding_generation = c.binding_generation AND i.project_generation = p.generation
                AND i.repository_id = c.repository_id AND i.head_sha = c.head_sha AND i.owned_run_id = c.run_id
                AND i.current = 1 AND i.state = 'active' AND r.state = 'completed' AND r.git_sha = c.head_sha)
              THEN 'github_check_target_obsolete'
            WHEN c.assessment_id IS NULL THEN 'github_check_assessment_unavailable'
            WHEN c.last_reason = 'github_check_identity_conflict' THEN c.last_reason
            WHEN c.delivery_status IN ('pending','sending') OR c.next_attempt_at IS NOT NULL
              THEN 'github_check_delivery_in_progress'
            WHEN c.delivery_status = 'applied' THEN 'github_check_delivery_applied'
            WHEN EXISTS (SELECT 1 FROM github_check_reconcile q WHERE q.app_id = c.app_id
              AND q.repository_id = c.repository_id AND q.head_sha = c.head_sha) THEN 'github_check_target_changing'
          END AS retry_reason
        FROM github_checks c JOIN github_bindings b USING (binding_generation)
        JOIN projects p ON p.generation = b.project_generation
        WHERE p.active = 1 AND p.generation = ? AND c.app_id = ?
          AND NOT EXISTS (SELECT 1 FROM github_reconciliation q
            WHERE q.binding_generation = b.binding_generation AND q.revoked_reason IS NOT NULL)
          AND NOT EXISTS (SELECT 1 FROM github_intents i WHERE (i.project_generation, i.binding_generation,
            i.repository_id, i.head_sha, i.owned_run_id) =
            (p.generation, b.binding_generation, c.repository_id, c.head_sha, c.run_id)
            AND i.state = 'revoked' AND b.retired_at IS NULL)"
    };
}

impl ServerStore {
    pub(crate) async fn check_deliveries(
        &self, app: i64, project_generation: &str, external_id: Option<&str>,
    ) -> Result<Vec<CheckDeliveryRow>> {
        sqlx::query_as(concat!(delivery_rows!(), "
          AND (? IS NULL OR c.external_id = ?)
          ORDER BY EXISTS (SELECT 1 FROM github_intents i WHERE i.binding_generation = b.binding_generation
            AND i.head_sha = c.head_sha AND i.current = 1 AND i.state = 'active' AND i.pull_request_id IS NULL) DESC,
            c.desired_queued_at DESC, c.repository_id, c.head_sha LIMIT 64"))
            .bind(project_generation).bind(app).bind(external_id).bind(external_id)
            .fetch_all(&self.pool).await.map_err(|_| FAILED)
    }

    pub(crate) async fn check_delivery_contexts(
        &self, project_generation: &str, binding_generation: &str, repository_id: i64, head_sha: &str,
    ) -> Result<Vec<CheckDeliveryContext>> {
        sqlx::query_as("SELECT i.head_ref,
               CASE WHEN i.pull_request_id IS NOT NULL THEN CAST(i.trigger_key AS INTEGER) END AS pull_request_number,
               max(i.current = 1 AND i.state = 'active') AS current
           FROM github_intents i JOIN projects p ON p.generation = i.project_generation
           WHERE p.active = 1 AND p.generation = ? AND i.binding_generation = ?
             AND i.repository_id = ? AND i.head_sha = ?
           GROUP BY i.head_ref, pull_request_number ORDER BY current DESC, pull_request_number, i.head_ref LIMIT 64")
            .bind(project_generation).bind(binding_generation).bind(repository_id).bind(head_sha)
            .fetch_all(&self.pool).await.map_err(|_| FAILED)
    }

    pub(crate) async fn exhausted_check_deliveries(
        &self, app: i64, project_generation: &str,
    ) -> Result<Vec<CheckDeliveryRow>> {
        sqlx::query_as(concat!(delivery_rows!(), "
          AND c.delivery_status = 'exhausted' AND c.assessment_id IS NOT NULL
          AND c.disable_successor IS NULL
          ORDER BY c.desired_queued_at DESC, c.repository_id, c.head_sha LIMIT 64"))
            .bind(project_generation).bind(app).fetch_all(&self.pool).await.map_err(|_| FAILED)
    }

    pub(crate) async fn retry_delivery(
        &self, config: &ServerConfig, project: &str, owner: SettingsVersion<'_>, key: CheckRetryTarget<'_>,
    ) -> Result<bool> {
        let app = config.github.as_ref().ok_or(UNAVAILABLE)?.app_id;
        let now = outbox_now(&config.data_dir)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        owner.check(&mut tx, project).await?;
        let row = sqlx::query_as::<_, CheckDeliveryRow>(concat!(delivery_rows!(), "
            AND c.binding_generation = ? AND c.repository_id = ? AND c.head_sha = ? AND c.run_id = ?
              AND c.assessment_id = ? AND c.desired_revision = ?"))
            .bind(owner.generation).bind(app).bind(key.binding_generation).bind(key.repository_id).bind(key.head_sha)
            .bind(key.run_id).bind(key.assessment_id).bind(key.desired_revision)
            .fetch_optional(&mut *tx).await.map_err(|_| FAILED)?.ok_or(DELIVERY_CONFLICT)?;
        if row.retry_reason.as_deref() == Some("github_check_delivery_in_progress") {
            return Ok(false);
        }
        if row.retry_reason.is_some() {
            return Err(DELIVERY_CONFLICT);
        }
        // The version and saved body stay pinned. An explicit replay gets its own bounded window.
        let queued = sqlx::query("UPDATE github_checks SET
            delivery_status = CASE WHEN send_phase = 'idle' THEN 'pending' ELSE 'ambiguous' END,
            last_reason = CASE WHEN send_phase <> 'idle' THEN 'github_check_response_unknown' END,
            attempt_count = 0, next_attempt_at = CASE WHEN server_not_before > ? THEN server_not_before END,
            retry_queued_at = ?, token_refreshed = 0
            WHERE external_id = ? AND desired_revision = ? AND binding_generation = ?
              AND lease_token IS NULL AND delivery_status IN ('failed','exhausted','ambiguous')")
            .bind(now).bind(now).bind(&row.external_id).bind(key.desired_revision).bind(key.binding_generation)
            .execute(&mut *tx).await.map_err(|_| FAILED)?.rows_affected();
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(queued == 1)
    }
}

pub(in crate::storage::server) async fn schedule_disable_cancel(
    tx: &mut SqliteConnection, volume: &Path, previous: &GitHubBinding, successor: &GitHubBinding,
) -> Result<()> {
    let now = outbox_now(volume)?;
    sqlx::query("UPDATE github_checks SET desired_revision = desired_revision + 1, desired_queued_at = ?,
        desired_hash = lower(hex(randomblob(32))), disable_successor = ?, assessment_id = NULL,
        desired_payload = json_object('status', 'completed', 'conclusion', 'cancelled',
          'output', json_object('title', 'Проверка отменена', 'summary',
            'SHA: `' || head_sha || '`' || char(10) || char(10) || 'Автоматические проверки отключены владельцем.')),
        delivery_status = CASE WHEN send_phase = 'idle' THEN 'pending' ELSE delivery_status END,
        last_reason = CASE WHEN send_phase <> 'idle' THEN last_reason END,
        next_attempt_at = CASE WHEN send_phase <> 'idle' THEN next_attempt_at END,
        attempt_count = 0, token_refreshed = 0, retry_queued_at = NULL
        WHERE binding_generation = ? AND (check_run_id IS NOT NULL OR send_phase = 'post')
          AND applied_assessment_id IS NULL
          AND json_extract(desired_payload, '$.status') IN ('queued', 'in_progress')
          AND NOT EXISTS (SELECT 1 FROM github_intents i JOIN github_bindings a USING (binding_generation)
              WHERE a.app_id = github_checks.app_id AND a.repository_id = github_checks.repository_id
                AND i.head_sha = github_checks.head_sha AND i.current = 1 AND i.state = 'active'
                AND a.binding_generation NOT IN (SELECT id FROM retired_github_principals))")
        .bind(now).bind(&successor.binding_generation).bind(&previous.binding_generation)
        .execute(tx).await.map_err(|_| FAILED)?;
    Ok(())
}

// The current registration and exact repository are verified again before each
// HTTP write. The view also rejects retired credentials and revoked access.
macro_rules! authorized_binding {
    () => {"
    JOIN github_bindings b USING (binding_generation)
    JOIN projects p ON p.generation = b.project_generation
    WHERE b.enabled = 1 AND b.retired_at IS NULL AND p.active = 1
      AND p.git_ref = b.default_ref AND NOT EXISTS (
          SELECT 1 FROM retired_github_principals x WHERE x.id = b.binding_generation)"};
}

#[derive(sqlx::FromRow)]
struct Pending {
    repository_id: i64,
    head_sha: String,
    nonce: Vec<u8>,
}

#[derive(sqlx::FromRow)]
struct Intent {
    binding_generation: String,
    project: String,
    project_generation: String,
    run_id: Option<String>,
    snapshot_id: Option<String>,
    state: Option<String>,
    reason: Option<String>,
    active: bool,
    pull_request_id: Option<i64>,
    check_diff: Option<String>,
}

#[derive(sqlx::FromRow)]
struct Delivery {
    repository_id: i64,
    head_sha: String,
    external_id: String,
    check_run_id: Option<i64>,
    binding_generation: String,
    desired_revision: i64,
    desired_hash: String,
    desired_payload: String,
    assessment_id: Option<String>,
    applied_assessment_id: Option<String>,
    annotation_manifest: Option<String>,
    annotation_repair: Option<String>,
    attempt_count: i64,
    queued_at: i64,
    disable_successor: Option<String>,
    token_refreshed: bool,
}

#[derive(sqlx::FromRow)]
struct Uncertain {
    #[sqlx(flatten)]
    delivery: Delivery,
    send_phase: String,
    sending_revision: i64,
    sending_payload: String,
    sending_closed_count: Option<i64>,
    recovery_queued_at: i64,
}

#[derive(PartialEq, Eq, sqlx::FromRow)]
struct Target {
    installation_id: i64,
    git_url: String,
    git_ref: String,
    authorization: i64,
    settings_revision: i64,
}

#[derive(Serialize)]
struct Payload {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    conclusion: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details_url: Option<String>,
    output: Output,
    #[serde(skip_serializing_if = "Option::is_none")]
    candidate_annotations: Option<Vec<ManifestItem>>,
}

#[derive(Serialize)]
struct Output {
    title: &'static str,
    summary: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct Annotation {
    path: String,
    start_line: u32,
    end_line: u32,
    annotation_level: String,
    title: String,
    message: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct ManifestItem {
    fingerprint: String,
    #[serde(flatten)]
    annotation: Annotation,
}

pub(super) async fn recover(inbox: &Inbox, app: i64) -> Result<()> {
    // The process holds the volume lock. A crash cannot prove a remote write
    // failed, so keep its frozen request for the recovery protocol.
    sqlx::query("UPDATE github_checks SET delivery_status = 'ambiguous', lease_token = NULL, lease_until = NULL,
        last_reason = 'github_check_response_unknown' WHERE app_id = ? AND delivery_status = 'sending'")
        .bind(app).execute(&inbox.store.pool).await.map_err(|_| FAILED)?;
    Ok(())
}

pub(super) async fn prepare(
    inbox: &Inbox, config: &ServerConfig, storage: &Arc<SnapshotStorage>, app: i64,
) -> Result<()> {
    reconcile(inbox, config, storage, app).await
}

pub(super) async fn deliver(inbox: &Inbox, config: &ServerConfig, app: i64) -> Result<()> {
    // This worker is the only writer, so no preceding request remains in flight here.
    sqlx::query("UPDATE github_checks SET delivery_status = 'ambiguous', lease_token = NULL, lease_until = NULL,
        next_attempt_at = NULL, last_reason = 'github_check_response_unknown'
        WHERE app_id = ? AND delivery_status = 'sending' AND lease_until <= ?")
        .bind(app).bind(inbox.now()?).execute(&inbox.store.pool).await.map_err(|_| FAILED)?;
    // An unrelated busy report must not delay a ready delivery.
    let recovery = recover_send(inbox, config, app).await;
    let sending = send(inbox, config, app).await;
    recovery.and(sending)
}

async fn recover_send(inbox: &Inbox, config: &ServerConfig, app: i64) -> Result<()> {
    let pool = &inbox.store.pool;
    let now = inbox.now()?;
    let Some(send) = sqlx::query_as::<_, Uncertain>(
        "SELECT *, COALESCE(retry_queued_at, desired_queued_at) AS queued_at,
            COALESCE(retry_queued_at, sending_queued_at, desired_queued_at) AS recovery_queued_at
         FROM github_checks WHERE app_id = ? AND send_phase <> 'idle' AND lease_token IS NULL
           AND delivery_status = 'ambiguous'
           AND (next_attempt_at <= ? OR (next_attempt_at IS NULL AND last_reason = 'github_check_response_unknown'))
         ORDER BY desired_queued_at, rowid LIMIT 1",
    ).bind(app).bind(now).fetch_optional(pool).await.map_err(|_| FAILED)?
    else { return Ok(()) };
    let row = &send.delivery;
    let deadline = send.recovery_queued_at + DELIVERY_WINDOW_MS;
    let payload: Value = serde_json::from_str(&send.sending_payload).map_err(|_| FAILED)?;
    let observed = if now >= deadline {
        Err(Error("github_check_recovery_deadline").into())
    } else {
        observe_send(pool, config, app, &send, &payload).await
    };
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
    let (id, binding, missing) = match observed {
        Ok(value) => value,
        Err(failure) => {
            let now = inbox.now()?;
            let next = (now + BACKOFF_START_MS).max(failure.not_before(now));
            let (reason, next) = match failure.reason {
                error @ Error("github_check_identity_conflict" | "github_check_binding_unavailable"
                    | "github_permissions_denied" | "github_installation_missing"
                    | "github_installation_suspended" | "github_repository_mismatch") => (error, None),
                _ if next >= deadline => (Error("github_check_recovery_deadline"), None),
                error => (error, Some(next)),
            };
            sqlx::query("UPDATE github_checks SET last_reason = ?, next_attempt_at = ?,
                server_not_before = MAX(COALESCE(server_not_before, 0), ?)
                WHERE app_id = ? AND repository_id = ? AND head_sha = ? AND send_phase = ? AND sending_revision = ?
                  AND desired_revision = ? AND lease_token IS NULL AND delivery_status = 'ambiguous'")
                .bind(reason.0).bind(next).bind(failure.not_before(now)).bind(app).bind(row.repository_id).bind(&row.head_sha)
                .bind(&send.send_phase).bind(send.sending_revision).bind(row.desired_revision)
                .execute(&mut *tx).await.map_err(|_| FAILED)?;
            return tx.commit().await.map_err(|_| FAILED);
        }
    };
    if target(&mut tx, app, row).await?.as_ref() != Some(&binding) {
        return Ok(());
    }
    let pending_annotations = send.send_phase == "post"
        && serde_json::from_str::<Value>(&row.desired_payload).map_err(|_| FAILED)?
            ["candidate_annotations"].as_array().is_some_and(|items| !items.is_empty());
    let applied = send.sending_revision == row.desired_revision && !pending_annotations && missing.is_empty();
    let repair = (!missing.is_empty()).then(|| serde_json::to_string(&missing)).transpose().map_err(|_| FAILED)?;
    sqlx::query("UPDATE github_checks SET check_run_id = ?, send_phase = 'idle',
        sending_revision = NULL, sending_payload = NULL, sending_queued_at = NULL, sending_closed_count = NULL,
        annotation_repair = ?,
        delivery_status = ?, last_reason = NULL, next_attempt_at = NULL,
        applied_revision = CASE WHEN ? THEN desired_revision ELSE applied_revision END,
        applied_assessment_id = CASE WHEN ? THEN assessment_id ELSE applied_assessment_id END,
        annotation_manifest = CASE WHEN ? THEN COALESCE(annotation_manifest, '[]') ELSE annotation_manifest END
        WHERE app_id = ? AND repository_id = ? AND head_sha = ? AND send_phase = ? AND sending_revision = ?
          AND desired_revision = ? AND lease_token IS NULL AND delivery_status = 'ambiguous'")
        .bind(id).bind(repair).bind(if applied { "applied" } else { "pending" }).bind(applied).bind(applied)
        .bind(applied && payload["status"] == "completed")
        .bind(app).bind(row.repository_id).bind(&row.head_sha).bind(&send.send_phase)
        .bind(send.sending_revision).bind(row.desired_revision)
        .execute(&mut *tx).await.map_err(|_| FAILED)?;
    tx.commit().await.map_err(|_| FAILED)
}

async fn observe_send(
    pool: &SqlitePool, config: &ServerConfig, app: i64, send: &Uncertain, payload: &Value,
) -> CheckResult<(i64, Target, Vec<Annotation>)> {
    let row = &send.delivery;
    let (binding, client, repository, token) = authorize(pool, config, app, row).await?;
    let id = match row.check_run_id {
        Some(id) => id,
        None => client.find_check(&repository, &token, &row.head_sha, &row.external_id).await?,
    };
    let observed = client.read_check(&repository, &token, id, &row.head_sha, &row.external_id).await?;
    let count = observed["output"]["annotations_count"].as_u64().filter(|&count| count <= ANNOTATION_LIMIT as u64)
        .ok_or(Error("github_check_annotations_incomplete"))? as usize;
    let annotations = client.check_annotations(&repository, &token, id, count).await?;
    let mut actual = annotations.into_iter().map(|item| {
        if !item["start_column"].is_null() || !item["end_column"].is_null()
            || (!item["raw_details"].is_null() && item["raw_details"].as_str() != Some(""))
        {
            return Err(IDENTITY_CONFLICT);
        }
        serde_json::from_value::<Annotation>(item).map_err(|_| UNKNOWN)
    }).collect::<Result<Vec<_>>>()?;
    let mut expected = if send.send_phase == "post" { Vec::new() } else {
        serde_json::from_str::<Vec<ManifestItem>>(row.annotation_manifest.as_deref().unwrap_or("[]"))
            .map_err(|_| FAILED)?.into_iter().map(|item| item.annotation).collect()
    };
    actual.sort_unstable();
    expected.sort_unstable();
    let confirmed = client.read_check(&repository, &token, id, &row.head_sha, &row.external_id).await?;
    if !matches_payload(payload, &observed) || !matches_payload(payload, &confirmed)
        || observed["output"]["annotations_count"] != confirmed["output"]["annotations_count"]
    {
        return Err(Error("github_check_recovery_unconfirmed").into());
    }
    if actual == expected {
        return Ok((id, binding, Vec::new()));
    }
    // Only a confirmed, closed append and a complete multiset can authorize a repair.
    if send.sending_closed_count == Some(count as i64)
        && row.disable_successor.is_none()
        && payload["output"]["annotations"].as_array().is_some_and(|items| !items.is_empty())
        && let Some(missing) = missing_annotations(expected, actual)
    {
        return Ok((id, binding, missing));
    }
    Err(Error("github_check_recovery_unconfirmed").into())
}

fn missing_annotations(expected: Vec<Annotation>, actual: Vec<Annotation>) -> Option<Vec<Annotation>> {
    let mut actual = actual.into_iter().peekable();
    let missing = expected.into_iter().filter(|expected| {
        if actual.peek() == Some(expected) {
            actual.next();
            false
        } else {
            true
        }
    }).collect();
    actual.next().is_none().then_some(missing)
}

fn matches_payload(expected: &Value, remote: &Value) -> bool {
    ["status", "conclusion", "details_url"].iter().all(|key| expected[key] == remote[key])
        && ["summary", "title"].iter().all(|key| expected["output"][key] == remote["output"][key])
}

async fn reconcile(inbox: &Inbox, config: &ServerConfig, storage: &Arc<SnapshotStorage>, app: i64) -> Result<()> {
    let pool = &inbox.store.pool;
    let Some(pending) = sqlx::query_as::<_, Pending>("SELECT repository_id, head_sha, nonce FROM github_check_reconcile
        WHERE app_id = ? AND probe_after <= unixepoch('subsec') * 1000 ORDER BY rowid LIMIT 1")
        .bind(app).fetch_optional(pool).await.map_err(|_| FAILED)?
    else { return Ok(()) };
    let previous: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT run_id, annotation_manifest FROM github_checks WHERE app_id = ? AND repository_id = ? AND head_sha = ?",
    ).bind(app).bind(pending.repository_id).bind(&pending.head_sha)
        .fetch_optional(pool).await.map_err(|_| FAILED)?;
    let mut intents: Vec<Intent> = sqlx::query_as(concat!("SELECT i.binding_generation,
            p.id AS project, p.generation AS project_generation, r.id AS run_id, r.snapshot_id, r.state, r.reason,
            i.pull_request_id, i.check_diff,
            i.current = 1 AND i.state = 'active' AS active
        FROM github_intents i
        LEFT JOIN runs r ON r.id = i.owned_run_id AND r.project_generation = i.project_generation
            AND r.principal_id = i.binding_generation AND r.git_sha = i.head_sha
        ", authorized_binding!(), "
          AND b.app_id = ? AND b.repository_id = ? AND i.repository_id = b.repository_id AND i.head_sha = ?
          AND (i.current = 1 AND i.state = 'active' OR r.id IS NOT NULL)
        ORDER BY active DESC, r.id IS ? DESC, i.trigger_key, r.admission_sequence DESC, i.binding_generation
        LIMIT ?")).bind(app).bind(pending.repository_id).bind(&pending.head_sha)
        .bind(previous.as_ref().and_then(|(run, _)| run.as_ref()))
        .bind(INTENT_LIMIT as i64 + 1).fetch_all(pool).await.map_err(|_| FAILED)?;
    let active = intents.iter().take_while(|i| i.active).count();
    intents.truncate(active.max(1));
    let target = if intents.is_empty() {
        None
    } else {
        match project(storage, config, &pending.head_sha, &intents, active > INTENT_LIMIT,
            previous.as_ref().and_then(|(_, manifest)| manifest.as_deref())).await {
            Ok(target) => Some(target),
            Err(error) => {
                sqlx::query("UPDATE github_check_reconcile SET probe_after = unixepoch('subsec') * 1000 + 1000
                    WHERE app_id = ? AND repository_id = ? AND head_sha = ? AND nonce = ?")
                    .bind(app).bind(pending.repository_id).bind(&pending.head_sha).bind(pending.nonce)
                    .execute(pool).await.map_err(|_| FAILED)?;
                return Err(error);
            }
        }
    };

    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
    let consumed = sqlx::query("DELETE FROM github_check_reconcile WHERE app_id = ? AND repository_id = ?
        AND head_sha = ? AND nonce = ?").bind(app).bind(pending.repository_id).bind(&pending.head_sha)
        .bind(pending.nonce).execute(&mut *tx).await.map_err(|_| FAILED)?.rows_affected();
    if consumed == 1 && let Some((intent, assessment, payload)) = target {
        let payload = serde_json::to_string(&payload).map_err(|_| FAILED)?;
        let hash = digest_parts(&[b"github-check-desired:v1", intent.binding_generation.as_bytes(),
            intent.run_id.as_deref().unwrap_or_default().as_bytes(), payload.as_bytes()]);
        let external = check_external_id(app, pending.repository_id, &pending.head_sha);
        sqlx::query("INSERT INTO github_checks(app_id, repository_id, head_sha, external_id, binding_generation,
            desired_revision, desired_queued_at, desired_hash, desired_payload, run_id, assessment_id)
          VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
          ON CONFLICT (app_id, repository_id, head_sha) DO UPDATE SET
            binding_generation = excluded.binding_generation, desired_revision = github_checks.desired_revision + 1,
            desired_queued_at = excluded.desired_queued_at, desired_hash = excluded.desired_hash,
            desired_payload = excluded.desired_payload, run_id = excluded.run_id, assessment_id = excluded.assessment_id,
            delivery_status = CASE WHEN github_checks.send_phase = 'idle' THEN 'pending' ELSE github_checks.delivery_status END,
            last_reason = CASE WHEN github_checks.send_phase <> 'idle' THEN github_checks.last_reason END,
            next_attempt_at = CASE WHEN github_checks.send_phase <> 'idle' THEN github_checks.next_attempt_at
                WHEN github_checks.server_not_before > excluded.desired_queued_at THEN github_checks.server_not_before END,
            attempt_count = 0, token_refreshed = 0, retry_queued_at = NULL, disable_successor = NULL
          WHERE github_checks.desired_hash <> excluded.desired_hash")
            .bind(app).bind(pending.repository_id).bind(&pending.head_sha).bind(external)
            .bind(&intent.binding_generation).bind(inbox.now()?).bind(hash).bind(payload)
            .bind(&intent.run_id).bind(assessment).execute(&mut *tx).await.map_err(|_| FAILED)?;
    }
    tx.commit().await.map_err(|_| FAILED)
}

async fn project<'a>(
    storage: &Arc<SnapshotStorage>, config: &ServerConfig, sha: &str, intents: &'a [Intent], overflow: bool,
    frozen_manifest: Option<&str>,
) -> Result<(&'a Intent, Option<String>, Payload)> {
    let open = intents[0].active;
    let unfinished = |i: &&Intent| matches!(i.state.as_deref(), None | Some("queued" | "running" | "cancelling"));
    if open && let Some(waiting) = intents.iter().find(unfinished) {
        let running = intents.iter().any(|i| matches!(i.state.as_deref(), Some("running" | "cancelling")));
        let (status, title) = if running { ("in_progress", "Проверка выполняется") }
            else { ("queued", "Проверка ожидает запуска") };
        return Ok((waiting, None, Payload { status, conclusion: None, details_url: None, candidate_annotations: None,
            output: Output { title, summary: format!("SHA: `{sha}`") } }));
    }
    if !open && intents[0].state.as_deref() != Some("completed") {
        let intent = &intents[0];
        return Ok((intent, None, terminal(sha, 0, intent.reason.as_deref().or(Some("github_intent_closed")), None, None)));
    }

    let mut chosen = None;
    let mut incompatible = overflow;
    let mut equivalence = None;
    let mut candidates = BTreeMap::new();
    for intent in intents {
        let mut saved = None;
        if intent.state.as_deref() == Some("completed") && let Some(run) = &intent.run_id {
            let auth = AuthContext::new(String::new(), intent.project.clone(), intent.project_generation.clone(), 0);
            let loaded = match storage.report(&auth, run).await {
                Ok(published) => Some(published.report),
                Err(error @ Error("results_busy" | "current_changed")) => return Err(error),
                Err(_) => None,
            };
            if let Some(report) = loaded.filter(|r| r.base == sha && r.run_id == *run && r.assessment.is_some()) {
                incompatible |= equivalence.as_ref().is_some_and(|old: &(String, String, String)|
                    old.0 != report.config_digest || old.1 != report.toolchain_digest || old.2 != report.snapshot_digest);
                equivalence.get_or_insert_with(|| (report.config_digest.clone(), report.toolchain_digest.clone(),
                    report.snapshot_digest.clone()));
                collect_candidates(storage, intent, &report, &mut candidates).await?;
                saved = Some(report);
            }
        }
        let rank = match saved.as_ref().map(|r| (r.completeness.as_str(), r.gate)) {
            Some(("complete", Gate::Pass)) => 1,
            Some(("complete", Gate::Fail)) => 2,
            _ => 3,
        };
        if chosen.as_ref().is_none_or(|(worst, _, _)| rank > *worst) {
            chosen = Some((rank, intent, saved));
        }
    }
    let (mut rank, intent, report) = chosen.ok_or(FAILED)?;
    let mut reason = report.as_ref().and_then(|saved| saved.reason.as_deref()).or(intent.reason.as_deref());
    if incompatible {
        rank = 3;
        reason = Some("github_check_intents_incompatible");
    }
    let assessment = report.as_ref().and_then(|saved| saved.assessment.as_ref()).map(|value| value.id.clone());
    let details_url = assessment.as_ref().and_then(|assessment| {
        let path = owner_analysis_path(&intent.project, &intent.project_generation, intent.run_id.as_deref()?, assessment);
        Some(format!("{}{}", config.github.as_ref()?.owner_origin, path))
    });
    let mut payload = terminal(sha, rank, reason, report.as_ref(), details_url);
    if let Some(report) = report.as_ref() {
        let selected = match intent.snapshot_id.as_deref() {
            Some(id) => line_counts(storage, intent, id, report, &candidates).await,
            None => BTreeMap::new(),
        };
        let diffs: Option<Vec<ChangedLines>> = intents.iter().filter(|basis| basis.pull_request_id.is_some())
            .map(|basis| serde_json::from_str(basis.check_diff.as_deref()?).ok()).collect();
        let result = select_annotations(candidates.into_values().collect(), &selected,
            if incompatible { None } else { diffs.as_deref() })?;
        payload.output.summary.push_str(&result.summary);
        if let Some(raw) = frozen_manifest {
            let previous: Vec<ManifestItem> = serde_json::from_str(raw).map_err(|_| FAILED)?;
            if previous != result.manifest {
                payload.output.summary.push_str("\n\nНабор аннотаций закреплён для предыдущей оценки.");
            }
        }
        payload.candidate_annotations = Some(result.manifest);
    }
    Ok((intent, assessment, payload))
}

fn terminal(sha: &str, rank: u8, reason: Option<&str>, report: Option<&RunReport>, details_url: Option<String>) -> Payload {
    let (conclusion, title) = match rank {
        0 => ("cancelled", "Проверка отменена"),
        1 => ("success", "Условия выполнены"),
        2 => ("failure", "Условия не выполнены"),
        _ => ("failure", "Проверка неполная"),
    };
    let mut summary = format!("SHA: `{sha}`\n\n**{title}**");
    if rank != 1 {
        summary.push_str(&format!(" — {}.", public_reason(reason, rank)));
    }
    if let Some(url) = &details_url {
        summary.push_str(&format!("\n\n[Открыть полный анализ в KnotFox]({url}) · Требуется вход владельца"));
    }
    if let Some(report) = report {
        if let Some(metric) = report.maintainability.as_ref().and_then(|value| value.grade) {
            summary.push_str(&format!("\n\nСопровождаемость: {metric:?}"));
        }
        let findings = report.finding_coverage();
        summary.push_str(&format!("\nПроверено файлов: {}", report.scope.analyzed_files));
        summary.push_str(&format!("\nПодтверждённые находки: {}",
            findings.confirmed_count.map_or_else(|| "нет точного числа".into(), |count| count.to_string())));
        summary.push_str("\n\n**Покрытие из CI**");
        if let Some(coverage) = report.test_coverage.as_ref().and_then(|value| value.measurement.as_ref()) {
            let scope = escape(&coverage.canonical_scope, 400);
            summary.push_str(&format!(" · {scope}\n\nСопоставлено файлов: {} из {}.",
                coverage.files_mapped, coverage.files_reported));
            if coverage.files_mapped < coverage.files_reported {
                summary.push_str(" Частичное покрытие.");
            }
            for (label, covered, total) in [("Строки", coverage.lines_covered, coverage.lines_total),
                ("Ветви", coverage.branches_covered, coverage.branches_total)] {
                summary.push_str(&format!("\n{label}: {}", coverage_ratio(covered, total)));
            }
        } else {
            summary.push_str(" · Нет подтверждённого отчёта.");
        }
    }
    Payload { status: "completed", conclusion: Some(conclusion), details_url, candidate_annotations: None,
        output: Output { title, summary } }
}

fn coverage_ratio(covered: Option<u64>, total: Option<u64>) -> String {
    match (covered, total) {
        (Some(covered), Some(total)) if total > 0 && covered <= total => {
            let percent = format!("{:.1}", covered as f64 * 100.0 / total as f64).replace('.', ",");
            format!("{percent} % · {covered} из {total}")
        }
        _ => "Нет измерения".into(),
    }
}

fn public_reason(reason: Option<&str>, rank: u8) -> &'static str {
    match reason {
        Some("baseline_unavailable") => "Для сравнения нужен совместимый baseline",
        Some("baseline_pending") => "Подтверждение baseline ожидается",
        Some("comparison_unavailable") => "Сравнение с baseline недоступно",
        Some("comparison_blocking_unknown") => "Не удалось подтвердить статус блокирующих находок",
        Some("new_blocking_findings") => "Обнаружены новые блокирующие находки",
        Some("secret_detected") => "Обнаружен секрет",
        Some("runtime_unavailable") => "Среда обязательных анализаторов недоступна",
        Some("tool_unavailable") => "Обязательный анализатор недоступен",
        Some("finding_retention_limit") => "Лимит хранения не позволил сохранить все находки",
        Some("report_limit" | "storage_quota") => "Сохранение точного отчёта ограничено квотой",
        Some("report_not_saved") => "Точный отчёт не сохранён",
        Some("lease_lost") => "Срок владения попыткой анализа истёк",
        Some("github_check_intents_incompatible") => "Действующие основания проверки несопоставимы",
        Some("analysis_timeout" | "run_timeout" | "timed_out") => "Истёк срок анализа",
        _ if rank == 0 => "Последнее действующее основание проверки прекращено",
        _ if rank == 2 => "Условие проверки нарушено",
        _ => "Не подтверждена полнота обязательных проверок",
    }
}

fn escape(value: &str, limit: usize) -> String {
    let mut escaped = String::new();
    for character in value.chars() {
        let character = if character.is_control() { ' ' } else { character };
        let markdown = character.is_ascii_punctuation();
        if escaped.len() + character.len_utf8() + usize::from(markdown) > limit {
            break;
        }
        if markdown { escaped.push('\\'); }
        escaped.push(character);
    }
    escaped
}

struct Candidate {
    finding: Finding,
    blocker: bool,
}

async fn collect_candidates(
    storage: &Arc<SnapshotStorage>, intent: &Intent, report: &RunReport,
    candidates: &mut BTreeMap<String, Candidate>,
) -> Result<()> {
    let assessment = report.assessment.as_ref().ok_or(FAILED)?;
    let comparison = match storage.owner_comparison_evidence(&intent.project, &intent.project_generation, report, false).await {
        Ok((_, comparison)) => Some(comparison),
        Err(error @ Error("results_busy" | "current_changed")) => return Err(error),
        Err(_) => None,
    };
    let changes: BTreeMap<_, _> = comparison.as_ref().into_iter().flat_map(|comparison| &comparison.findings)
        .filter_map(|change| Some((change.head_id.as_deref()?, change))).collect();
    for finding in &report.findings {
        if finding.confidence != FindingConfidence::Confirmed { continue }
        let change = changes.get(finding.id.as_str());
        let blocker = finding.is_confirmed_secret()
            || change.is_some_and(|change| assessment.gate.explains_change(change)
                || assessment.new_issues.explains_change(change));
        if blocker || change.is_some_and(|change| change.status == Status::New) {
            candidates.entry(finding.fingerprint.clone()).and_modify(|candidate| {
                candidate.blocker |= blocker;
                if finding.id < candidate.finding.id { candidate.finding = finding.clone(); }
            }).or_insert_with(|| Candidate { finding: finding.clone(), blocker });
        }
    }
    Ok(())
}

async fn line_counts(
    storage: &Arc<SnapshotStorage>, intent: &Intent, snapshot: &str, report: &RunReport,
    candidates: &BTreeMap<String, Candidate>,
) -> BTreeMap<String, usize> {
    if candidates.is_empty() { return BTreeMap::new() }
    let auth = AuthContext::new(String::new(), intent.project.clone(), intent.project_generation.clone(), 0);
    let Ok(record) = storage.snapshot(&auth, snapshot).await else { return BTreeMap::new() };
    let Ok((header, root)) = storage.coverage_snapshot(&record).await else { return BTreeMap::new() };
    if header.base != report.base || header.snapshot_digest != report.snapshot_digest || header.dirty {
        return BTreeMap::new();
    }
    let paths: BTreeSet<_> = candidates.values().map(|c| c.finding.path.clone()).collect();
    blocking(move || Ok(header.scope.manifest.iter()
        .filter(|entry| entry.origin == "tracked" && entry.reason.is_none())
        .filter_map(|entry| {
            let path = entry.path.as_ref().filter(|path| paths.contains(*path))?;
            let lines = snapshot_upload::verified_source_lines(&root, entry).ok()?;
            Some((path.clone(), lines))
        }).collect())).await.unwrap_or_default()
}

struct AnnotationSelection {
    manifest: Vec<ManifestItem>,
    summary: String,
}

fn select_annotations(
    mut candidates: Vec<Candidate>, counts: &BTreeMap<String, usize>, diffs: Option<&[ChangedLines]>,
) -> Result<AnnotationSelection> {
    candidates.sort_by(|a, b| {
        let (a_kind, a_priority, a_path, a_start, _, _, a_id) = order_key(&a.finding);
        let (b_kind, b_priority, b_path, b_start, _, _, b_id) = order_key(&b.finding);
        (!a.blocker, a_kind, a_priority, a_path, a_start, a.finding.end, a_id)
            .cmp(&(!b.blocker, b_kind, b_priority, b_path, b_start, b.finding.end, b_id))
    });
    let mut manifest = Vec::new();
    let mut seen = BTreeSet::new();
    let (mut invalid, mut overflow, mut outside) = (0, 0, 0);
    let mut examples = Vec::new();
    let mut outside_examples = Vec::new();
    for candidate in &candidates {
        let finding = &candidate.finding;
        let (start, end) = (finding.start[0], finding.end[0]);
        let located = normalized_path(finding.path.as_bytes()).is_ok()
            && counts.get(&finding.path).is_some_and(|&lines| valid_span(start, end, lines));
        if examples.len() < 5 { examples.push(finding_example(candidate, located)); }
        if !located {
            invalid += 1;
            continue;
        }
        if !candidate.blocker && !diffs.is_some_and(|diffs| diffs.iter().all(|diff|
            diff.get(&finding.path).is_some_and(|ranges| ranges.iter().any(|range| range[0] <= start && end <= range[1]))))
        {
            outside += 1;
            if outside_examples.len() < 3 { outside_examples.push(finding_example(candidate, true)); }
            continue;
        }
        let annotation = Annotation {
            path: finding.path.clone(),
            start_line: start,
            end_line: end,
            annotation_level: if candidate.blocker { "failure" } else { "warning" }.into(),
            title: public_rule(finding),
            message: if finding.is_confirmed_secret() { "Обнаружен секрет. Подробности в KnotFox." }
                else if candidate.blocker { "Блокирующая находка. Подробности в KnotFox." }
                else { "Новая подтверждённая находка. Подробности в KnotFox." }.into(),
        };
        let encoded = serde_json::to_vec(&annotation).map_err(|_| FAILED)?;
        let fingerprint = digest_parts(&[b"github-check-annotation:v1", &encoded]);
        if !seen.insert(fingerprint.clone()) { continue }
        if manifest.len() == ANNOTATION_LIMIT {
            overflow += 1;
        } else {
            manifest.push(ManifestItem { fingerprint, annotation });
        }
    }
    let mut summary = String::new();
    if invalid > 0 { summary.push_str(&format!("\n\nНе удалось указать проверенное место — {invalid}.")); }
    if overflow > 0 { summary.push_str(&format!("\n\nНе вошло в аннотации из-за лимита — {overflow}.")); }
    if diffs.is_none() { summary.push_str("\n\nНе удалось подтвердить общий diff. Аннотации ограничены блокирующими находками."); }
    if outside > 0 { summary.push_str(&format!("\n\nВне подтверждённого diff — {outside}.{}", outside_examples.join(""))); }
    if !examples.is_empty() {
        let blockers = candidates.iter().filter(|candidate| candidate.blocker).count();
        summary.push_str(&format!("\n\n**Главные находки** · блокирующих: {blockers}{}", examples.join("")));
    }
    Ok(AnnotationSelection { manifest, summary })
}

fn valid_span(start: u32, end: u32, lines: usize) -> bool {
    start != 0 && start <= end && end <= i32::MAX as u32 && end as usize <= lines
}

fn public_rule(finding: &Finding) -> String {
    let identifier = |value: &str| !value.is_empty() && value.len() <= 64
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_./".contains(&byte));
    if identifier(&finding.tool) && identifier(&finding.rule) {
        format!("{} / {}", finding.tool, finding.rule)
    } else {
        "Правило KnotFox".into()
    }
}

fn finding_example(candidate: &Candidate, located: bool) -> String {
    let finding = &candidate.finding;
    let kind = if candidate.blocker { "Блокирующая" } else { "Новая" };
    let rule = escape(&public_rule(finding), 180);
    if !located {
        return format!("\n- {kind} · {rule}");
    }
    format!("\n- {kind} · {rule} · {}:{}", escape(&finding.path, 450), finding.start[0])
}

async fn target(connection: &mut SqliteConnection, app: i64, delivery: &Delivery) -> Result<Option<Target>> {
    if let Some(successor) = &delivery.disable_successor {
        return sqlx::query_as("SELECT b.installation_id, p.git_url, p.git_ref,
            p.ref_authorization AS authorization, n.settings_revision FROM github_checks c
            JOIN github_bindings b USING (binding_generation)
            JOIN github_bindings n ON n.binding_generation = c.disable_successor
            JOIN projects p ON p.generation = b.project_generation
            WHERE c.app_id = ? AND c.repository_id = ? AND c.head_sha = ? AND c.binding_generation = ?
              AND c.disable_successor = ?
              AND b.retired_at IS NOT NULL AND n.retired_at IS NULL AND n.enabled = 0 AND p.active = 1
              AND p.git_ref = b.default_ref AND n.default_ref = b.default_ref AND p.settings_revision = n.settings_revision
              AND n.settings_revision > b.settings_revision AND b.app_id = n.app_id AND b.app_id = c.app_id
              AND b.repository_id = n.repository_id AND b.repository_id = c.repository_id
              AND b.installation_id = n.installation_id AND b.project_generation = n.project_generation
              AND NOT EXISTS (SELECT 1 FROM github_reconciliation r WHERE r.binding_generation = b.binding_generation
                  AND r.revoked_reason IS NOT NULL)
              AND NOT EXISTS (SELECT 1 FROM github_intents i JOIN github_bindings a USING (binding_generation)
                  WHERE a.app_id = c.app_id AND a.repository_id = c.repository_id AND i.head_sha = c.head_sha
                    AND i.current = 1 AND i.state = 'active'
                    AND a.binding_generation NOT IN (SELECT id FROM retired_github_principals))")
            .bind(app).bind(delivery.repository_id).bind(&delivery.head_sha).bind(&delivery.binding_generation)
            .bind(successor).fetch_optional(connection).await.map_err(|_| FAILED);
    }
    sqlx::query_as(concat!("SELECT b.installation_id, p.git_url, p.git_ref,
        p.ref_authorization AS authorization, b.settings_revision FROM github_checks c
        ", authorized_binding!(), "
        AND c.app_id = ? AND c.repository_id = ? AND c.head_sha = ? AND c.binding_generation = ?
        AND b.app_id = c.app_id AND b.repository_id = c.repository_id"))
        .bind(app).bind(delivery.repository_id).bind(&delivery.head_sha).bind(&delivery.binding_generation)
        .fetch_optional(connection).await.map_err(|_| FAILED)
}

fn backoff_ms(attempt: i64, jitter: u64) -> i64 {
    let base = (BACKOFF_START_MS << (attempt.saturating_sub(1).clamp(0, 4))).min(BACKOFF_CAP_MS);
    let slack = (base / 5).min(BACKOFF_CAP_MS - base);
    base + (jitter % (slack as u64 + 1)) as i64
}

fn retry_state(
    inbox: &Inbox, delivery: &Delivery, attempt: i64, failure: CheckFailure,
) -> Result<(&'static str, &'static str, Option<i64>)> {
    if delivery.disable_successor.is_some() || matches!(failure.disposition, CheckDisposition::Terminal) {
        return Ok(("failed", failure.reason.0, None));
    }
    let now = inbox.now()?;
    let jitter = inbox.check_jitter()?;
    let next = (now + backoff_ms(attempt, jitter)).max(failure.not_before(now));
    if attempt >= SEND_ATTEMPTS {
        Ok(("exhausted", "github_check_attempts_exhausted", None))
    } else if next >= delivery.queued_at + DELIVERY_WINDOW_MS {
        Ok(("exhausted", "github_check_retry_deadline", None))
    } else {
        Ok(("pending", failure.reason.0, Some(next)))
    }
}

async fn send(inbox: &Inbox, config: &ServerConfig, app: i64) -> Result<()> {
    let pool = &inbox.store.pool;
    let now = inbox.now()?;
    sqlx::query("UPDATE github_checks SET delivery_status = 'exhausted', next_attempt_at = NULL,
          last_reason = CASE WHEN attempt_count >= ? THEN 'github_check_attempts_exhausted'
            ELSE 'github_check_retry_deadline' END
        WHERE app_id = ? AND delivery_status = 'pending' AND send_phase = 'idle'
          AND (attempt_count >= ? OR COALESCE(retry_queued_at, desired_queued_at) + ? <=
            MAX(?, COALESCE(next_attempt_at, 0)))")
        .bind(SEND_ATTEMPTS).bind(app).bind(SEND_ATTEMPTS).bind(DELIVERY_WINDOW_MS).bind(now)
        .execute(pool).await.map_err(|_| FAILED)?;
    let Some(delivery) = sqlx::query_as::<_, Delivery>(
        "SELECT *, COALESCE(retry_queued_at, desired_queued_at) AS queued_at FROM github_checks c
         WHERE app_id = ? AND delivery_status = 'pending' AND send_phase = 'idle'
           AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
           AND NOT EXISTS (SELECT 1 FROM github_check_reconcile q
               WHERE q.app_id = c.app_id AND q.repository_id = c.repository_id AND q.head_sha = c.head_sha)
         ORDER BY desired_queued_at, rowid LIMIT 1",
    ).bind(app).bind(now).fetch_optional(pool).await.map_err(|_| FAILED)?
    else { return Ok(()) };
    let authorized = async {
        let (binding, client, repository, token) = authorize(pool, config, app, &delivery).await?;
        if delivery.disable_successor.is_some() {
            let id = delivery.check_run_id.ok_or(UNAVAILABLE)?;
            let current = client.read_check(&repository, &token, id, &delivery.head_sha, &delivery.external_id).await?;
            if !matches!(current["status"].as_str(), Some("queued" | "in_progress")) {
                return Err(CheckFailure::from(Error("github_check_cancel_not_pending")));
            }
        }
        Ok((binding, client, repository, token))
    }.await;
    let (binding, client, repository, token) = match authorized {
        Ok(value) => value,
        Err(failure) => {
            let (status, reason, next) = retry_state(inbox, &delivery, delivery.attempt_count, failure.before_write())?;
            sqlx::query("UPDATE github_checks SET delivery_status = ?, last_reason = ?, next_attempt_at = ?,
                    server_not_before = MAX(COALESCE(server_not_before, 0), ?)
                WHERE app_id = ? AND repository_id = ? AND head_sha = ? AND desired_revision = ? AND desired_hash = ?
                    AND delivery_status = 'pending' AND send_phase = 'idle'")
                .bind(status).bind(reason).bind(next).bind(failure.not_before(inbox.now()?))
                .bind(app).bind(delivery.repository_id).bind(&delivery.head_sha)
                .bind(delivery.desired_revision).bind(&delivery.desired_hash).execute(pool).await.map_err(|_| FAILED)?;
            return Ok(());
        }
    };
    let mut payload: Value = serde_json::from_str(&delivery.desired_payload).map_err(|_| FAILED)?;
    if payload["output"]["summary"].as_str().is_none_or(|summary| summary.len() > SUMMARY_BYTES) {
        return Err(FAILED);
    }
    let candidates = payload.as_object_mut().ok_or(FAILED)?.remove("candidate_annotations");
    let first_batch: Option<Vec<ManifestItem>> = candidates.filter(|_| delivery.annotation_manifest.is_none())
        .map(serde_json::from_value).transpose().map_err(|_| FAILED)?;
    let nonempty = first_batch.as_ref().is_some_and(|items| !items.is_empty());
    if first_batch.as_ref().is_some_and(|items| items.len() > ANNOTATION_LIMIT) { return Err(FAILED) }
    let expected_count = if delivery.check_run_id.is_some() {
        match delivery.annotation_manifest.as_deref() {
            Some(frozen) => serde_json::from_str::<Vec<ManifestItem>>(frozen).map_err(|_| FAILED)?.len(),
            None => first_batch.as_ref().map_or(0, Vec::len),
        }
    } else { 0 };
    let (phase, freeze, empty_post) = match delivery.check_run_id {
        Some(_) => {
            if delivery.assessment_id.is_none() && delivery.applied_assessment_id.is_some() {
                let origin = &config.github.as_ref().ok_or(FAILED)?.owner_origin;
                payload["details_url"] = format!("{origin}/owner/projects").into();
            }
            if delivery.disable_successor.is_none() && let Some(missing) = &delivery.annotation_repair {
                payload["output"]["annotations"] = serde_json::from_str(missing).map_err(|_| FAILED)?;
            } else if let Some(items) = first_batch.as_ref().filter(|items| !items.is_empty()) {
                payload["output"]["annotations"] = serde_json::to_value(items.iter().map(|item| &item.annotation)
                    .collect::<Vec<_>>()).map_err(|_| FAILED)?;
            }
            ("patch", first_batch.as_ref().map(serde_json::to_string).transpose().map_err(|_| FAILED)?, None)
        }
        None => {
            payload["name"] = "KnotFox".into();
            payload["head_sha"] = delivery.head_sha.as_str().into();
            payload["external_id"] = delivery.external_id.as_str().into();
            ("post", None, first_batch.as_ref().filter(|items| items.is_empty()).map(|_| "[]"))
        }
    };
    let request = serde_json::to_string(&payload).map_err(|_| FAILED)?;
    let lease = random_id()?;
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
    if target(&mut tx, app, &delivery).await?.as_ref() != Some(&binding) {
        return Ok(());
    }
    let claimed = sqlx::query("UPDATE github_checks AS c SET delivery_status = 'sending', send_phase = ?,
        sending_revision = desired_revision, sending_payload = ?, sending_queued_at = ?,
        sending_closed_count = NULL, lease_token = ?, lease_until = ?,
        annotation_manifest = COALESCE(annotation_manifest, ?)
        WHERE app_id = ? AND repository_id = ? AND head_sha = ? AND desired_revision = ? AND desired_hash = ?
          AND check_run_id IS ? AND delivery_status = 'pending' AND send_phase = 'idle'
          AND COALESCE(retry_queued_at, desired_queued_at) = ? AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
          AND NOT EXISTS (SELECT 1 FROM github_check_reconcile q
            WHERE q.app_id = c.app_id AND q.repository_id = c.repository_id AND q.head_sha = c.head_sha)")
        .bind(phase).bind(request).bind(delivery.queued_at).bind(&lease).bind(inbox.now()? + SEND_LEASE_MS)
        .bind(&freeze)
        .bind(app).bind(delivery.repository_id).bind(&delivery.head_sha).bind(delivery.desired_revision)
        .bind(&delivery.desired_hash).bind(delivery.check_run_id).bind(delivery.queued_at).bind(inbox.now()?)
        .execute(&mut *tx).await.map_err(|_| FAILED)?.rows_affected();
    tx.commit().await.map_err(|_| FAILED)?;
    if claimed == 0 { return Ok(()) }

    fixture_barrier("github_check_before_write").await?;
    let pending = LeasedDelivery { inbox, app, row: &delivery, lease: &lease, binding: &binding };
    let mut attempts = delivery.attempt_count;
    let mut result = if let Some(count) = pending.count_attempt(false).await? {
        attempts = count;
        client.write_check(&repository, &token, delivery.check_run_id, &delivery.head_sha,
            &delivery.external_id, payload.clone()).await
    } else {
        Err(Error("github_check_send_no_longer_current").into())
    };
    if delivery.disable_successor.is_none() && !delivery.token_refreshed && attempts < SEND_ATTEMPTS
        && result.as_ref().is_err_and(|error| error.reason.0 == "github_authentication_denied")
        && pending.mark_token_refresh().await?
    {
        result = match client.refresh_check_token(binding.installation_id, delivery.repository_id).await {
            Ok(token) => match pending.count_attempt(true).await? {
                Some(count) => {
                    attempts = count;
                    client.write_check(&repository, &token, delivery.check_run_id, &delivery.head_sha,
                        &delivery.external_id, payload).await
                }
                None => Err(Error("github_check_send_no_longer_current").into()),
            },
            Err(error) => Err(error.before_write()),
        };
    }
    fixture_barrier("github_check_before_ack").await?;
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
    let current_target = target(&mut tx, app, &delivery).await?.as_ref() == Some(&binding);
    let now = inbox.now()?;
    let current: Option<(i64, i64)> = sqlx::query_as("SELECT desired_revision, lease_until FROM github_checks
        WHERE app_id = ? AND repository_id = ? AND head_sha = ? AND lease_token = ? AND sending_revision = ?")
        .bind(app).bind(delivery.repository_id).bind(&delivery.head_sha).bind(&lease).bind(delivery.desired_revision)
        .fetch_optional(&mut *tx).await.map_err(|_| FAILED)?;
    let Some((revision, lease_until)) = current else { return Ok(()) };
    let stale = !current_target || revision != delivery.desired_revision || lease_until <= now;
    let intent_changed: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM github_check_reconcile
        WHERE app_id = ? AND repository_id = ? AND head_sha = ?)")
        .bind(app).bind(delivery.repository_id).bind(&delivery.head_sha).fetch_one(&mut *tx).await.map_err(|_| FAILED)?;
    let closed_count = result.as_ref().ok().and_then(|receipt| receipt.annotation_count())
        .filter(|&count| count != expected_count).map(|count| i64::try_from(count).unwrap_or(i64::MAX));
    let not_before = result.as_ref().err().map_or(now, |failure| failure.not_before(now));
    let (check_id, status, reason, ambiguous, next) = match result {
        Ok(_) if stale || closed_count.is_some() => (None, "ambiguous", Some(UNKNOWN.0), true, None),
        Ok(receipt) if intent_changed || (phase == "post" && nonempty) => (Some(receipt.id()), "pending", None, false, None),
        Ok(receipt) => (Some(receipt.id()), "applied", None, false, None),
        Err(error) if matches!(error.disposition, CheckDisposition::Uncertain) => {
            let next = error.not_before(now);
            if next >= delivery.queued_at + DELIVERY_WINDOW_MS {
                (None, "ambiguous", Some("github_check_recovery_deadline"), true, None)
            } else {
                (None, "ambiguous", Some(UNKNOWN.0), true, (next > now).then_some(next))
            }
        }
        Err(_) if revision != delivery.desired_revision =>
            (None, "pending", None, false, (not_before > now).then_some(not_before)),
        Err(_) if !current_target => (None, "failed", Some(UNAVAILABLE.0), false, None),
        Err(error) if error.reason.0 == "github_check_send_no_longer_current"
            && (intent_changed || now < delivery.queued_at + DELIVERY_WINDOW_MS) => (None, "pending", None, false, None),
        Err(error) if error.reason.0 == "github_check_send_no_longer_current" =>
            (None, "exhausted", Some("github_check_retry_deadline"), false, None),
        Err(error) => {
            let (status, reason, next) = retry_state(inbox, &delivery, attempts, error)?;
            (None, status, Some(reason), false, next)
        }
    };
    // Remote success from a stale lease enters recovery before a newer write.
    sqlx::query("UPDATE github_checks SET check_run_id = COALESCE(?, check_run_id),
        applied_revision = CASE WHEN ? = 'applied' THEN sending_revision ELSE applied_revision END,
        applied_assessment_id = CASE WHEN ? = 'applied' THEN assessment_id ELSE applied_assessment_id END,
        annotation_manifest = CASE WHEN ? THEN NULL ELSE COALESCE(annotation_manifest, ?) END,
        send_phase = CASE WHEN ? THEN send_phase ELSE 'idle' END,
        sending_revision = CASE WHEN ? THEN sending_revision END,
        sending_payload = CASE WHEN ? THEN sending_payload END,
        sending_queued_at = CASE WHEN ? THEN sending_queued_at END,
        sending_closed_count = ?, annotation_repair = CASE WHEN ? IS NULL THEN annotation_repair END,
        delivery_status = ?, last_reason = ?, next_attempt_at = ?, lease_token = NULL, lease_until = NULL,
        server_not_before = MAX(COALESCE(server_not_before, 0), ?)
        WHERE app_id = ? AND repository_id = ? AND head_sha = ? AND lease_token = ?
          AND sending_revision = ?")
        .bind(check_id).bind(status).bind(status)
        .bind(freeze.is_some() && check_id.is_none() && !ambiguous)
        .bind(empty_post.filter(|_| check_id.is_some()))
        .bind(ambiguous).bind(ambiguous).bind(ambiguous).bind(ambiguous).bind(closed_count).bind(check_id)
        .bind(status).bind(reason).bind(next).bind(not_before).bind(app).bind(delivery.repository_id).bind(&delivery.head_sha)
        .bind(lease).bind(delivery.desired_revision)
        .execute(&mut *tx).await.map_err(|_| FAILED)?;
    tx.commit().await.map_err(|_| FAILED)
}

struct LeasedDelivery<'a> {
    inbox: &'a Inbox,
    app: i64,
    row: &'a Delivery,
    lease: &'a str,
    binding: &'a Target,
}

impl LeasedDelivery<'_> {
    async fn count_attempt(&self, refreshed: bool) -> Result<Option<i64>> {
        let mut tx = self.inbox.store.pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| FAILED)?;
        let now = self.inbox.now()?;
        let row = self.row;
        if now >= row.queued_at + DELIVERY_WINDOW_MS || target(&mut tx, self.app, row).await?.as_ref() != Some(self.binding) {
            return Ok(None);
        }
        let count = sqlx::query_scalar("UPDATE github_checks AS c SET attempt_count = attempt_count + 1
            WHERE app_id = ? AND repository_id = ? AND head_sha = ? AND lease_token = ? AND lease_until > ?
              AND sending_revision = desired_revision AND desired_revision = ? AND attempt_count < ?
              AND (NOT ? OR token_refreshed = 1)
              AND NOT EXISTS (SELECT 1 FROM github_check_reconcile q
                WHERE q.app_id = c.app_id AND q.repository_id = c.repository_id AND q.head_sha = c.head_sha)
            RETURNING attempt_count")
            .bind(self.app).bind(row.repository_id).bind(&row.head_sha).bind(self.lease).bind(now)
            .bind(row.desired_revision).bind(SEND_ATTEMPTS).bind(refreshed)
            .fetch_optional(&mut *tx).await.map_err(|_| FAILED)?;
        tx.commit().await.map_err(|_| FAILED)?;
        Ok(count)
    }

    async fn mark_token_refresh(&self) -> Result<bool> {
        let row = self.row;
        let now = self.inbox.now()?;
        if now >= row.queued_at + DELIVERY_WINDOW_MS { return Ok(false) }
        let changed = sqlx::query("UPDATE github_checks SET token_refreshed = 1
            WHERE app_id = ? AND repository_id = ? AND head_sha = ? AND lease_token = ? AND lease_until > ?
              AND sending_revision = desired_revision AND desired_revision = ? AND token_refreshed = 0")
            .bind(self.app).bind(row.repository_id).bind(&row.head_sha).bind(self.lease).bind(now).bind(row.desired_revision)
            .execute(&self.inbox.store.pool).await.map_err(|_| FAILED)?.rows_affected();
        Ok(changed == 1)
    }
}

async fn authorize(
    pool: &SqlitePool, config: &ServerConfig, app: i64, delivery: &Delivery,
) -> CheckResult<(Target, GitHubAppClient, Repository, InstallationToken)> {
    let binding = {
        let mut connection = pool.acquire().await.map_err(|_| FAILED)?;
        target(&mut connection, app, delivery).await?.ok_or(UNAVAILABLE)?
    };
    let client = GitHubAppClient::new(config)?;
    let (repository, token) = client.verify_check_target(binding.installation_id, delivery.repository_id,
        &binding.git_url, &binding.git_ref).await?;
    Ok((binding, client, repository, token))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(id: &str, start: u32, end: u32, blocker: bool) -> Candidate {
        let finding = serde_json::from_value(serde_json::json!({
            "id": id, "fingerprint": id, "fingerprint_version": 1, "tool": "ruff",
            "rule": "F401", "reason": "PRIVATE_SOURCE_FRAGMENT", "severity": "warning",
            "severity_reason": "PRIVATE_INTERNAL_DETAIL", "path": "sample.py",
            "start": [start, 1], "end": [end, 9],
        })).unwrap();
        Candidate { finding, blocker }
    }

    #[test]
    fn check_backoff_doubles_and_bounds_jitter_at_the_cap() {
        assert_eq!(backoff_ms(1, 0), 30_000);
        assert_eq!(backoff_ms(1, 6_000), 36_000);
        assert_eq!(backoff_ms(2, 0), 60_000);
        assert_eq!(backoff_ms(3, 0), 120_000);
        assert_eq!(backoff_ms(4, 48_000), 288_000);
        assert_eq!(backoff_ms(5, u64::MAX), 300_000);
        assert_eq!(backoff_ms(i64::MAX, 37), 300_000);
    }

    #[test]
    fn invalid_locators_and_unknown_diff_keep_blocking_reasons() {
        let counts = BTreeMap::from([("sample.py".into(), 20)]);
        let selected = select_annotations(vec![
            candidate("a", 0, 1, true), candidate("b", 3, 2, true),
            candidate("c", 2, u32::MAX, true), candidate("d", 21, 21, true),
            candidate("e", 2, 2, true), candidate("f", 3, 3, false),
        ], &counts, None).unwrap();
        assert_eq!(selected.manifest.len(), 1);
        assert_eq!(selected.manifest[0].annotation.start_line, 2);
        assert!(selected.summary.contains("Не удалось указать проверенное место — 4"));
        assert!(selected.summary.contains("блокирующих: 5"));
        assert!(selected.summary.contains("Вне подтверждённого diff — 1"));
        assert!(!selected.summary.contains("PRIVATE"));
        assert!(!valid_span(1, u32::MAX, usize::MAX));
    }

    #[test]
    fn common_intervals_and_order_are_independent_of_input_order() {
        let candidates = || vec![candidate("a", 3, 3, true), candidate("z", 1, 1, false),
            candidate("m", 2, 2, false), candidate("b", 1, 1, false)];
        let counts = BTreeMap::from([("sample.py".into(), 3)]);
        let diffs = [BTreeMap::from([("sample.py".into(), vec![[1, 3]])]),
            BTreeMap::from([("sample.py".into(), vec![[1, 1]])])];
        let first = select_annotations(candidates(), &counts, Some(&diffs)).unwrap();
        let second = select_annotations(candidates().into_iter().rev().collect(), &counts, Some(&diffs)).unwrap();
        assert!(first.manifest == second.manifest);
        assert_eq!(first.summary, second.summary);
        assert_eq!(first.manifest.iter().map(|item| item.annotation.start_line).collect::<Vec<_>>(), [3, 1]);
    }
}
