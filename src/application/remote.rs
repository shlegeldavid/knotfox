//! Durable run commands shared by remote transports.

use crate::{
    Error, Result, RunReport, Runtime, ToolOutcome, Workspace, analyze_observed, analyzers, digest_parts,
    findings::Retention,
    interfaces::server_config::{ServerConfig, github::GitHubAppClient},
    policy::{self, FrozenPolicy},
    random_id,
    sources::{git_remote, snapshot_upload},
    storage::server::{Attempt, RunActor, RunInput, SnapshotRecord, SnapshotStorage, SourceProof, authorization_key, blocking,
        github::{self, Inbox, Lease, MainBinding, PullEvidence}},
    sources::git_lineage::RefRole,
};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{task::JoinSet, time};

const PROFILE: &str = "python";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartRun {
    pub(crate) source: RunSource,
    #[serde(default = "profile")]
    pub(crate) profile: String,
    pub(crate) expected_finding_retention: Option<Retention>,
}

fn profile() -> String {
    PROFILE.into()
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum RunSource {
    Snapshot { id: String, ref_hint: Option<RefHint> },
    Git { r#ref: String },
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RefHint {
    r#ref: String,
    head_sha: String,
}

impl StartRun {
    pub(crate) fn validate(&self, key: &str) -> Result<()> {
        if key.is_empty() || key.len() > 128 || !key.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(Error("invalid_idempotency_key"));
        }
        policy::requested_profile(&self.profile)?;
        if let RunSource::Snapshot { ref_hint: Some(hint), .. } = &self.source
            && (!crate::sources::local_branch_ref(&hint.r#ref) || hint.r#ref.len() > 255
                || !matches!(hint.head_sha.len(), 40 | 64)
                || !super::auth::is_hex(&hint.head_sha, hint.head_sha.len()))
        {
            return Err(Error("invalid_git_ref"));
        }
        if let Some(retention) = self.expected_finding_retention {
            retention.validate().map_err(|_| Error("invalid_run_request"))?;
        }
        Ok(())
    }

    pub(crate) fn request_digest(&self) -> String {
        let (kind, selector) = match &self.source {
            RunSource::Snapshot { id, .. } => (b"snapshot".as_slice(), id),
            RunSource::Git { r#ref } => (b"git".as_slice(), r#ref),
        };
        let mut base = digest_parts(&[
            b"run-request:v1",
            kind,
            selector.as_bytes(),
            self.profile.as_bytes(),
        ]);
        if let RunSource::Snapshot { ref_hint: Some(hint), .. } = &self.source {
            base = digest_parts(&[b"snapshot-ref-hint:v1", base.as_bytes(),
                hint.r#ref.as_bytes(), hint.head_sha.as_bytes()]);
        }
        match self.expected_finding_retention {
            Some(retention) => digest_parts(&[
                b"retention-checked-run-request:v1",
                base.as_bytes(),
                &(retention.max_count as u64).to_be_bytes(),
                &(retention.max_bytes as u64).to_be_bytes(),
            ]),
            None => base,
        }
    }
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub(crate) struct RemoteRun {
    pub(crate) run_id: String,
    pub(crate) state: String,
    pub(crate) reason: Option<String>,
    pub(crate) snapshot_id: String,
    pub(crate) snapshot_digest: String,
    pub(crate) attempt: i64,
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) git: Option<GitProvenance>,
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) cache: Option<CacheStatus>,
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) baseline_promotion: Option<String>,
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) baseline_reassessment: Option<BaselineReassessment>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub(crate) struct BaselineReassessment {
    recheck_run_id: Option<String>,
    assessment_id: Option<String>,
    failure: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ScanComponents {
    registration: String,
    snapshot: String,
    profile: String,
    tools: String,
    parsers_and_schema: String,
    data: String,
    pub(crate) installation: Option<String>,
}

impl ScanComponents {
    pub(crate) fn new(registration: &str, project: &str, snapshot: &str, retention: Retention) -> Self {
        Self {
            registration: registration.into(),
            snapshot: snapshot.into(),
            profile: analyzers::scan_policy_digest(&frozen_profile(project, retention)),
            tools: frozen_tools(),
            parsers_and_schema: analyzers::parser_digest(),
            data: "none".into(),
            installation: None,
        }
    }

    pub(crate) fn input_key(&self) -> String {
        digest_parts(&[
            b"remote-scan-input:v1",
            self.registration.as_bytes(),
            self.snapshot.as_bytes(),
            self.profile.as_bytes(),
            self.tools.as_bytes(),
            self.parsers_and_schema.as_bytes(),
            self.data.as_bytes(),
        ])
    }

    pub(crate) fn with_policy(mut self, policy: Option<&FrozenPolicy>) -> Self {
        if let Some(policy) = policy {
            self.profile = digest_parts(&[
                b"remote-scan-policy:v2", self.profile.as_bytes(), policy.scan_digest.as_bytes(),
            ]);
            if policy.vulnerability_iac.value {
                self.data = policy.security_data_identity().unwrap_or_else(analyzers::cache_data_identity);
            }
        }
        self
    }

    pub(crate) fn key(&self) -> String {
        digest_parts(&[
            b"remote-scan:v1",
            self.input_key().as_bytes(),
            self.installation
                .as_deref()
                .unwrap_or("unavailable")
                .as_bytes(),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::{Retention, ScanComponents};

    #[test]
    fn each_effective_scan_component_invalidates_reuse_independently() {
        let baseline = ScanComponents::new("registration", "project", "snapshot", Retention::default());
        let key = baseline.key();
        let encoded = serde_json::to_value(&baseline).unwrap();
        for field in [
            "registration", "snapshot", "profile", "tools", "parsers_and_schema", "data",
            "installation",
        ] {
            let mut changed = encoded.clone();
            changed[field] = "different".into();
            let changed: ScanComponents = serde_json::from_value(changed).unwrap();
            assert_ne!(changed.key(), key, "{field}");
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct CacheStatus {
    pub(crate) status: &'static str,
    pub(crate) reason: String,
    pub(crate) scan_key: String,
    pub(crate) components: ScanComponents,
    pub(crate) reused_from: Option<String>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub(crate) struct GitProvenance {
    #[serde(rename = "ref")]
    pub(crate) git_ref: String,
    pub(crate) sha: String,
    pub(crate) generation: i64,
    pub(crate) depth: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct CurrentRef {
    #[serde(rename = "ref")]
    pub(crate) git_ref: String,
    // These fields describe the last server-side observation of the registered ref.
    pub(crate) generation: Option<i64>,
    pub(crate) sha: Option<String>,
    pub(crate) current: Option<CurrentReport>,
}

#[derive(Debug, Serialize)]
pub(crate) struct CurrentReport {
    pub(crate) run_id: String,
    pub(crate) completeness: String,
    pub(crate) gate: String,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub(crate) struct SnapshotProof {
    pub(crate) registration: String,
    #[serde(rename = "ref")]
    pub(crate) git_ref: String,
    pub(crate) sha: String,
    pub(crate) verified_scope: String,
    pub(crate) profile_digest: String,
    #[serde(skip)]
    #[sqlx(skip)]
    pub(crate) lineage: Option<crate::sources::git_lineage::Evidence>,
}

pub(crate) fn frozen_profile(project: &str, retention: Retention) -> String {
    analyzers::profile_digest(project, retention)
}

pub(crate) fn frozen_tools() -> String {
    analyzers::pinned_identity()
}

pub(crate) async fn start(
    storage: &Arc<SnapshotStorage>,
    config: Arc<ServerConfig>,
    stop: Arc<AtomicBool>,
    auth: &super::auth::AuthContext,
    key: &str,
    request: &StartRun,
) -> Result<String> {
    request.validate(key)?;
    if let Some(id) = storage.existing_start(auth, key, request).await? {
        return Ok(id);
    }
    if request.expected_finding_retention.is_some_and(|expected| expected != config.finding_retention) {
        return Err(Error("finding_retention_mismatch"));
    }
    let RunSource::Git { r#ref } = &request.source else {
        let RunSource::Snapshot { id, ref_hint } = &request.source else {
            unreachable!()
        };
        let snapshot = storage.snapshot(auth, id).await?;
        let header = storage.header(&snapshot).await?;
        header.validate()?;
        let proof = if let Some(hint) = ref_hint {
            if header.base == hint.head_sha {
                try_snapshot_proof(storage, config, stop, auth, &snapshot, header, Some(&hint.r#ref)).await?
            } else {
                None
            }
        } else if !header.dirty && storage.snapshot_proof(auth, &snapshot).await?.is_none() {
            try_snapshot_proof(storage, config, stop, auth, &snapshot, header, None).await?
        } else {
            None
        };
        return storage
            .admit_run(RunActor::Token(auth), key, request, RunInput::Snapshot(snapshot, proof))
            .await;
    };
    let target = storage.git_target(auth).await?;
    if *r#ref != target.git_ref {
        return Err(Error("invalid_git_ref"));
    }
    let (authorization, role) = storage.git_permission(auth, r#ref).await?
        .ok_or(Error("invalid_git_ref"))?;
    let permit = storage.admit_git(auth).await?;
    if let Some(id) = storage.existing_start(auth, key, request).await? {
        return Ok(id);
    }
    let depth = i64::from(config.limits.git_depth);
    let timeout = Duration::from_secs(config.limits.git_timeout_secs.into());
    let staging = storage.clone();
    let registration = auth.generation.clone();
    let policy = frozen_profile(&auth.project_id, config.finding_retention);
    let staged = with_git(
        storage,
        config,
        stop,
        target,
        timeout,
        move |repo, target, deadline| {
            let tip = repo.tip()?;
            stage_git(&staging, repo, target, deadline, tip, &registration, &policy, authorization, role)
        },
    )
    .await;
    let staged = match staged {
        Err(error) if error.0 == git_remote::REF_MISSING.0 => {
            storage.observe_git(auth, r#ref, None).await?;
            return Err(error);
        }
        Err(error) => {
            storage.note_failure(error);
            return Err(error);
        }
        Ok(staged) => staged,
    };
    let sha = staged.header.base.clone();
    let generation = storage.observe_git(auth, r#ref, Some(&sha)).await?;
    storage
        .admit_run(
            RunActor::Token(auth),
            key,
            request,
            RunInput::Git {
                staged,
                permit,
                authorization,
                provenance: GitProvenance {
                    git_ref: r#ref.clone(),
                    sha,
                    generation,
                    depth,
                },
            },
        )
        .await
}

pub(crate) async fn start_github(
    storage: &Arc<SnapshotStorage>, config: Arc<ServerConfig>, stop: Arc<AtomicBool>, inbox: &Inbox,
    lease: &Lease, binding: &MainBinding,
) -> Result<()> {
    let client = GitHubAppClient::new(&config)?;
    let (_, token, first_tip) = client.observe_repository(
        lease.work.installation_id, lease.work.repository_id, &binding.git_url, &binding.git_ref,
    ).await?;
    inbox.confirm_access(binding).await?;
    let expected = if lease.reconciled() {
        first_tip.as_deref()
    } else {
        let claimed = lease.work.claimed_head.as_deref().ok_or(github::STALE)?;
        (claimed != "0000000000000000000000000000000000000000").then_some(claimed)
    };
    if first_tip.as_deref() != expected {
        return Err(github::STALE);
    }
    let target = git_remote::Target::github(
        &binding.git_url, &binding.git_ref, binding.git_allowed_addresses.clone(), token, &client,
    )?;
    let permit = storage.reserve_git(&binding.registration).await?;
    let settings = frozen_profile(&binding.project, config.finding_retention);
    let staging = storage.clone();
    let registration = binding.registration.clone();
    let authorization = binding.authorization;
    let timeout = Duration::from_secs(config.limits.git_timeout_secs.into());
    let depth = i64::from(config.limits.git_depth);
    let required = expected.map(str::to_owned);
    let acquisition = with_git(storage, config, stop, target, timeout, move |repo, target, deadline| {
        let tip = repo.tip()?;
        if required.as_ref() != Some(&tip) {
            return Err(github::STALE);
        }
        stage_git(&staging, repo, target, deadline, tip, &registration, &settings, authorization, RefRole::Default)
    }).await;
    let staged = match acquisition {
        Ok(staged) => Some(staged),
        Err(Error("git_ref_not_found")) if expected.is_none() => None,
        Err(Error("git_ref_not_found")) => return Err(github::STALE),
        Err(error) => return Err(error),
    };
    // A slow fetch may overlap a force-push, ref rename or lost installation.
    // Confirm the same REST identity and ref again before the SQLite CAS.
    let (_, _, final_tip) = client.observe_repository(
        lease.work.installation_id, lease.work.repository_id, &binding.git_url, &binding.git_ref,
    ).await?;
    if final_tip.as_deref() != expected {
        return Err(github::STALE);
    }
    github::fixture_barrier("github_main_before_observation").await?;
    let Some(admission) = inbox.observe(storage, lease, binding, final_tip.as_deref()).await? else { return Ok(()) };
    let (Some(staged), Some(sha)) = (staged, final_tip) else { return Err(github::STALE) };
    let request = StartRun { source: RunSource::Git { r#ref: binding.git_ref.clone() },
        profile: profile(), expected_finding_retention: None };
    let key = format!("github-main:{}", admission.revision);
    let provenance = GitProvenance { git_ref: binding.git_ref.clone(), sha, generation: admission.git_generation, depth };
    storage.admit_run(RunActor::GitHub(&admission), &key, &request,
        RunInput::Git { staged, permit, authorization, provenance }).await?;
    Ok(())
}

pub(crate) async fn start_github_pull(
    storage: &Arc<SnapshotStorage>, config: Arc<ServerConfig>, stop: Arc<AtomicBool>, inbox: &Inbox,
    lease: &Lease, binding: &MainBinding,
) -> Result<()> {
    let number: i64 = lease.work.trigger_key.parse().ok().filter(|&n| n > 0).ok_or(github::STALE)?;
    let client = GitHubAppClient::new(&config)?;
    let identity = (lease.work.installation_id, lease.work.repository_id, &binding.git_url, &binding.git_ref);
    let (repository, token) = client.verify_target(identity.0, identity.1, identity.2, identity.3).await?;
    inbox.confirm_access(binding).await?;
    let pull = client.observe_pull(&repository, &token, number).await?;
    if pull.as_ref().is_some_and(|p| lease.work.pull_request_id != Some(p.id)) {
        return Err(github::STALE);
    }
    let reference = format!("refs/pull/{number}/head");
    let mut evidence = PullEvidence { merge_base: None, comparison_reason: None, lineage: None, check_diff: None };
    let admissible = |p: &crate::interfaces::server_config::github::PullRequest| {
        p.head.repository_id().is_some_and(|source| source == lease.work.repository_id
            || (binding.forks_enabled && crate::storage::server::boundary_proof_valid(&config, binding.boundary_proof.as_deref())))
    };
    let Some(open) = pull.as_ref().filter(|p| p.open() && !p.draft && admissible(p))
    else {
        let state = match &pull {
            None => "closed",
            Some(pull) if !pull.open() => "closed",
            Some(pull) if pull.draft => "draft",
            Some(_) => "fork_denied",
        };
        inbox.observe_pull(storage, lease, binding, reference, pull.as_ref(), state, &evidence).await?;
        return Ok(());
    };
    let mut target = git_remote::Target::github(
        &binding.git_url, &reference, binding.git_allowed_addresses.clone(), token, &client,
    )?;
    target.comparison_ref = Some(open.base.branch());
    let permit = storage.reserve_git(&binding.registration).await?;
    let policy = frozen_profile(&binding.project, config.finding_retention);
    let registration = binding.registration.clone();
    let authorization = binding.authorization;
    let staging = storage.clone();
    let timeout = Duration::from_secs(config.limits.git_timeout_secs.into());
    let depth = i64::from(config.limits.git_depth);
    let (expected_head, expected_base) = (open.head.sha.clone(), open.base.sha.clone());
    let acquisition = with_git(storage, config.clone(), stop, target, timeout, move |repo, target, deadline| {
        let tip = repo.tip()?;
        if tip != expected_head {
            return Err(git_remote::REF_MISSING);
        }
        let base = repo.pull_merge_base(&tip, &expected_base);
        let staged = stage_git(&staging, repo, target, deadline, tip, &registration, &policy,
            authorization, RefRole::ComparisonOnly)?;
        // An unavailable diff limits only annotations. The exact captured
        // snapshot and the independently verified merge base remain usable.
        let check_diff = base.as_ref().ok().and_then(|base| repo.pull_changed_lines(base, &expected_head).ok())
            .and_then(|ranges| serde_json::to_string(&ranges).ok())
            .filter(|encoded| encoded.len() <= git_remote::CHECK_DIFF_BYTES);
        Ok((staged, base, check_diff))
    }).await;
    // Use a fresh repository/installation proof after the potentially slow Git acquisition.
    let (repository, token) = client.verify_target(identity.0, identity.1, identity.2, identity.3).await?;
    let final_pull = client.observe_pull(&repository, &token, number).await?;
    if final_pull != pull {
        return Err(Error("github_pull_observation_changed"));
    }
    if final_pull.as_ref().is_none_or(|p| !admissible(p)) {
        return Err(github::STALE);
    }
    github::fixture_barrier("github_pull_before_observation").await?;
    let (mut staged, base, check_diff) = match acquisition {
        Ok(result) => result,
        Err(error) if error.0 == git_remote::REF_MISSING.0 => {
            inbox.observe_pull(storage, lease, binding, reference, pull.as_ref(), "head_unverified", &evidence).await?;
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    evidence.check_diff = check_diff;
    match base {
        Ok(sha) => evidence.merge_base = Some(sha),
        Err(error) => evidence.comparison_reason = Some(error.0),
    }
    evidence.lineage = staged.lineage.take();
    let Some(admission) = inbox.observe_pull(storage, lease, binding, reference, pull.as_ref(), "active",
        &evidence).await? else { return Ok(()) };
    let request = StartRun { source: RunSource::Git { r#ref: admission.reference.clone() },
        profile: profile(), expected_finding_retention: None };
    let key = format!("github-pr:{number}:{}", admission.revision);
    let provenance = GitProvenance { git_ref: admission.reference.clone(), sha: admission.sha.clone(),
        generation: admission.git_generation, depth };
    storage.admit_run(RunActor::GitHub(&admission), &key, &request,
        RunInput::Git { staged, permit, authorization, provenance }).await?;
    Ok(())
}

fn stage_git(
    storage: &SnapshotStorage, repo: &git_remote::Repository<'_>, target: &git_remote::Target,
    deadline: Instant, tip: String, registration: &str, policy: &str, authorization: i64, role: RefRole,
) -> Result<snapshot_upload::Staged> {
    let snapshot = repo.materialize(&storage.git_staging, tip.clone())?;
    let mut staged = snapshot_upload::stage_captured(&storage.staging, snapshot, deadline).map_err(|error| match error.0 {
        "upload_timed_out" => git_remote::TIMEOUT,
        "snapshot_limit" => git_remote::LIMIT,
        _ => error,
    })?;
    let content = staged.header.scope.content_digest(staged.header.version)?;
    staged.lineage = collect_lineage(repo, target, registration, policy, authorization, role, tip,
        staged.header.base.clone(), content);
    Ok(staged)
}

pub(crate) fn cancel_transition(state: &str) -> Option<(&'static str, &'static str)> {
    match state {
        "queued" => Some(("cancelled", "cancelled")),
        "running" => Some(("cancelling", "cancel_requested")),
        _ => None,
    }
}

async fn with_git<T: Send + 'static>(
    storage: &Arc<SnapshotStorage>,
    config: Arc<ServerConfig>,
    stop: Arc<AtomicBool>,
    target: git_remote::Target,
    timeout: Duration,
    work: impl FnOnce(&git_remote::Repository<'_>, &git_remote::Target, Instant) -> Result<T>
        + Send + 'static,
) -> Result<T> {
    let deadline = Instant::now() + timeout;
    let resolve = git_remote::resolve(&target, deadline).await?;
    let staging = storage.git_staging.clone();
    blocking(move || {
        let repository = git_remote::Repository::fetch(
            &staging,
            &target,
            &resolve,
            config.git_ca_file.as_deref(),
            &config.limits,
            deadline,
            &stop,
        )?;
        work(&repository, &target, deadline)
    })
    .await
}

fn collect_lineage(
    repo: &git_remote::Repository<'_>,
    target: &git_remote::Target,
    registration: &str,
    policy: &str,
    authorization: i64,
    role: RefRole,
    tip: String,
    selected: String,
    content: String,
) -> Option<crate::sources::git_lineage::Evidence> {
    use crate::sources::git_lineage::Capsule;

    repo.lineage(Capsule {
        version: 1,
        manifest_version: crate::sources::TEXT_MANIFEST_VERSION,
        registration: registration.into(),
        origin: target.lineage_origin(),
        scope_policy: policy.into(),
        ref_authorization: authorization_key(registration, authorization),
        git_ref: target.git_ref.clone(),
        tip,
        selected,
        role,
        content,
        commits: Default::default(),
        cutoffs: Default::default(),
    }).ok()
}

async fn try_snapshot_proof(
    storage: &Arc<SnapshotStorage>,
    config: Arc<ServerConfig>,
    stop: Arc<AtomicBool>,
    auth: &super::auth::AuthContext,
    snapshot: &SnapshotRecord,
    header: snapshot_upload::Header,
    reference: Option<&str>,
) -> Result<Option<SourceProof>> {
    let Ok(mut target) = storage.git_target(auth).await else {
        return Ok(None);
    };
    let requested = reference.unwrap_or(&target.git_ref).to_owned();
    let Some((authorization, role)) = storage.git_permission(auth, &requested).await? else {
        return Ok(None);
    };
    target.git_ref = requested;
    let Ok(_permit) = storage.admit_git(auth).await else {
        return Ok(None);
    };
    if storage.git_permission(auth, &target.git_ref).await? != Some((authorization, role)) {
        return Ok(None);
    }
    let git_ref = target.git_ref.clone();
    let sha = header.base.clone();
    let staging = storage.git_staging.clone();
    // An optional proof may add provenance to an upload, but a slow origin must
    // never consume the normal client's whole run-admission request budget.
    let timeout = Duration::from_secs(u64::from(config.limits.git_timeout_secs.min(5)));
    let retention = config.finding_retention;
    let registration = auth.generation.clone();
    let policy = frozen_profile(&auth.project_id, retention);
    let explicit = reference.is_some();
    let dirty = header.dirty;
    let proof = with_git(storage, config, stop, target, timeout, move |repo, target, _| {
        let tip = repo.tip()?;
        if !repo.ancestor(&header.base, &tip)? {
            return Ok(None);
        }
        let canonical = repo.materialize(&staging, header.base.clone())?;
        let canonical = canonical.scope.content_digest(header.version)?;
        let claimed = header.scope.content_digest(header.version)?;
        if canonical != claimed && !header.dirty {
            return Ok(None);
        }
        let lineage = (explicit && header.version != 1).then(|| {
            collect_lineage(repo, target, &registration, &policy, authorization, role, tip,
                header.base.clone(), claimed)
        }).flatten();
        Ok(Some((canonical, lineage)))
    })
    .await;
    match proof {
        Ok(Some((verified_scope, lineage))) => {
            let proof = SnapshotProof {
                registration: auth.generation.clone(),
                git_ref,
                sha,
                verified_scope,
                profile_digest: frozen_profile(&auth.project_id, retention),
                lineage,
            };
            if role == RefRole::Default && !dirty {
                storage.write_snapshot_proof(auth, snapshot, &proof).await?;
            }
            Ok(proof.lineage.map(|evidence| SourceProof {
                authorization, canonical_scope: proof.verified_scope, evidence,
            }))
        }
        Ok(None) => Ok(None),
        Err(error) => {
            storage.note_failure(error);
            Ok(None)
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ObservedTool {
    pub(crate) name: &'static str,
    pub(crate) status: &'static str,
    pub(crate) reason: Option<String>,
}

impl ObservedTool {
    fn new(name: &'static str, tool: Option<&ToolOutcome>) -> Self {
        Self {
            name,
            status: tool.map_or("running", |tool| observed_status(&tool.status)),
            reason: tool.and_then(|tool| tool.reason.as_ref()).filter(|reason| {
                reason.len() <= 96 && reason.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'_')
            }).cloned(),
        }
    }
}

pub(crate) fn observed_status(status: &str) -> &'static str {
    match status {
        "clean" | "findings" => "completed",
        "not_applicable" => "not_applicable",
        "disabled" | "skipped" => "skipped",
        _ => "incomplete",
    }
}

struct AttemptEvents {
    attempt: Arc<Attempt>,
    stopped: Arc<AtomicBool>,
    tools: Vec<ObservedTool>,
}

/// Bounded by worker slots. Entries live only as long as their owned worker.
#[derive(Default)]
pub(crate) struct ActiveProgress(Mutex<BTreeMap<String, AttemptEvents>>);

impl ActiveProgress {
    fn track(
        self: &Arc<Self>, attempt: &Arc<Attempt>, stopped: &Arc<AtomicBool>,
    ) -> TrackedAttempt {
        self.0.lock().expect("progress lock").insert(attempt.id.clone(), AttemptEvents {
            attempt: attempt.clone(), stopped: stopped.clone(), tools: Vec::new(),
        });
        TrackedAttempt { progress: self.clone(), attempt: attempt.clone() }
    }

    pub(crate) async fn read(
        &self, storage: &SnapshotStorage, project: &str, registration: &str, run: &str, attempt: i64,
    ) -> Result<Vec<ObservedTool>> {
        let Some((owner, stopped, tools)) = self.0.lock().expect("progress lock").get(run)
            .filter(|row| row.attempt.attempt == attempt && row.attempt.project == project
                && row.attempt.project_generation == registration)
            .map(|row| (row.attempt.clone(), row.stopped.clone(), row.tools.clone()))
        else {
            return Ok(Vec::new());
        };
        if storage.owns_attempt(&owner).await? && !stopped.load(Ordering::Relaxed) {
            Ok(tools)
        } else {
            Ok(Vec::new())
        }
    }
}

struct TrackedAttempt {
    progress: Arc<ActiveProgress>,
    attempt: Arc<Attempt>,
}

impl TrackedAttempt {
    fn observe(&self, name: &'static str, tool: Option<&ToolOutcome>) {
        let mut rows = self.progress.0.lock().expect("progress lock");
        if let Some(row) = rows.get_mut(&self.attempt.id)
            && Arc::ptr_eq(&row.attempt, &self.attempt)
        {
            let observation = ObservedTool::new(name, tool);
            if let Some(existing) = row.tools.iter_mut().find(|item| item.name == name) {
                *existing = observation;
            } else {
                row.tools.push(observation);
            }
        }
    }
}

impl Drop for TrackedAttempt {
    fn drop(&mut self) {
        let mut rows = self.progress.0.lock().expect("progress lock");
        if rows.get(&self.attempt.id).is_some_and(|row| Arc::ptr_eq(&row.attempt, &self.attempt)) {
            rows.remove(&self.attempt.id);
        }
    }
}

pub(crate) async fn run_workers(
    config: Arc<ServerConfig>,
    storage: Arc<SnapshotStorage>,
    stop: Arc<AtomicBool>,
    progress: Arc<ActiveProgress>,
) -> Result<()> {
    let owner = random_id()?;
    let mut tick = time::interval(Duration::from_millis(200));
    tick.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
    let mut attempts = JoinSet::new();
    let mut result = Ok(());
    loop {
        tick.tick().await;
        if stop.load(Ordering::Relaxed) {
            break;
        }
        while let Some(joined) = attempts.try_join_next() {
            if joined.is_err() {
                // An unobserved worker failure cannot safely free its durable ownership.
                stop.store(true, Ordering::Relaxed);
                result = Err(Error("worker_unavailable"));
            }
        }
        if result.is_err() {
            break;
        }
        if storage.faulted() && storage.ready().await.is_err() {
            continue;
        }
        if let Err(error) = storage.publish_baseline_reassessment(&stop).await {
            storage.note_failure(error);
        }
        // The operator can restore a missing tool installation without losing queued work.
        if !config.tool_dir.join("ruff").is_file() {
            continue;
        }
        if let Err(error) = storage.enqueue_baseline_recheck().await {
            storage.note_failure(error);
        }
        while attempts.len() < config.limits.workers_global as usize {
            match storage.claim(&owner).await {
                Ok(Some(attempt)) => {
                    log_run("run_claimed", &attempt, "running", None, None);
                    attempts.spawn(run_attempt(
                        config.clone(),
                        storage.clone(),
                        attempt,
                        stop.clone(),
                        progress.clone(),
                    ));
                }
                Ok(None) => break,
                Err(error) => {
                    storage.note_failure(error);
                    break;
                }
            }
        }
    }
    while let Some(joined) = attempts.join_next().await {
        if joined.is_err() {
            result = Err(Error("worker_unavailable"));
        }
    }
    result
}

async fn run_attempt(
    config: Arc<ServerConfig>,
    storage: Arc<SnapshotStorage>,
    attempt: Attempt,
    stop: Arc<AtomicBool>,
    progress: Arc<ActiveProgress>,
) {
    let analysis_stop = Arc::new(AtomicBool::new(false));
    let attempt = Arc::new(attempt);
    let tracked = Arc::new(progress.track(&attempt, &analysis_stop));
    let started = Instant::now();
    let heartbeat_delay = Duration::from_secs(config.limits.heartbeat_secs.into());
    let work = async {
        let outcome = blocking({
            let storage = storage.clone();
            let attempt = attempt.clone();
            let flag = analysis_stop.clone();
            let tracked = tracked.clone();
            move || {
                crate::fixture::checkpoint("run_claimed", &flag)?;
                if attempt.baseline_recheck {
                    crate::fixture::checkpoint("baseline_recheck_claimed", &flag)?;
                }
                let observer = |name: &'static str, tool: Option<&ToolOutcome>| {
                    if !flag.load(Ordering::Relaxed) {
                        tracked.observe(name, tool);
                        if tool.is_none() {
                            if let Some(checkpoint) = match name {
                                "jscpd" => Some("analyzer_jscpd"),
                                "shellcheck" => Some("analyzer_shellcheck"),
                                _ => None,
                            } {
                                let _ = crate::fixture::checkpoint(checkpoint, &flag);
                            }
                        }
                    }
                };
                analyze_attempt(&config, &storage, &attempt, &flag, &observer)
            }
        })
        .await;
        let outcome = match outcome {
            Ok(report) => storage.assess_attempt(&attempt, report).await,
            Err(error) => Err(error),
        };
        if analysis_stop.load(Ordering::Relaxed) {
            return Ok(false);
        }
        if let Ok(report) = &outcome {
            for tool in &report.tools {
                eprintln!(
                    "{}",
                    serde_json::json!({"event": "tool_finished", "run_id": attempt.id,
                    "attempt": attempt.attempt, "tool_id": tool.tool, "status": tool.status})
                );
            }
        }
        storage
            .finish(&attempt, outcome, analysis_stop.clone(), started)
            .await
    };
    tokio::pin!(work);
    let deadline = time::sleep(Duration::from_secs(attempt.timeout_secs.into()));
    tokio::pin!(deadline);
    let mut heartbeat = time::interval_at(time::Instant::now() + heartbeat_delay, heartbeat_delay);
    heartbeat.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
    let mut check_stop = time::interval(Duration::from_millis(100));
    let (result, timed_out) = loop {
        tokio::select! {
            result = &mut work => {
                break (result, false);
            }
            _ = &mut deadline => {
                analysis_stop.store(true, Ordering::Relaxed);
                break (work.await, true);
            }
            _ = check_stop.tick() => {
                if stop.load(Ordering::Relaxed) || !still_owned(&storage, storage.owns_attempt(&attempt).await) {
                    analysis_stop.store(true, Ordering::Relaxed);
                    break (work.await, false);
                }
            }
            _ = heartbeat.tick() => {
                if !still_owned(&storage, storage.heartbeat(&attempt).await) {
                    analysis_stop.store(true, Ordering::Relaxed);
                    break (work.await, false);
                }
            }
        }
    };
    if still_owned(&storage, result) {
        return;
    }
    let fixture_stop = stop.clone();
    let _ =
        blocking(move || crate::fixture::checkpoint("run_interrupt_before_settle", &fixture_stop))
            .await;
    // A stopped attempt remains charged to its slot until its process and staging are gone.
    while !stop.load(Ordering::Relaxed) {
        if !storage.faulted() || storage.ready().await.is_ok() {
            match storage.settle_interrupted(&attempt, timed_out).await {
                Ok(()) => break,
                Err(error) => storage.note_failure(error),
            }
        }
        time::sleep(Duration::from_millis(200)).await;
    }
}

fn still_owned(storage: &SnapshotStorage, outcome: Result<bool>) -> bool {
    outcome.unwrap_or_else(|error| {
        storage.note_failure(error);
        false
    })
}

pub(crate) fn log_run(
    event: &str,
    attempt: &Attempt,
    state: &str,
    reason: Option<&str>,
    began: Option<Instant>,
) {
    eprintln!(
        "{}",
        serde_json::json!({
            "event": event, "run_id": attempt.id, "attempt": attempt.attempt,
            "state": state, "reason": reason, "queued_ms": attempt.queued_ms,
            "elapsed_ms": began.map(|start| start.elapsed().as_millis() as u64),
            "queue_depth_at_claim": attempt.queue_depth,
        })
    );
}

fn analyze_attempt(
    config: &ServerConfig,
    storage: &SnapshotStorage,
    attempt: &Attempt,
    stop: &AtomicBool,
    observer: analyzers::Observer<'_>,
) -> Result<RunReport> {
    let retention = attempt.finding_retention().validate()?;
    let policy = attempt.frozen_policy()?;
    let legacy = frozen_profile(&attempt.project, retention);
    let expected = policy.as_ref().map_or_else(|| legacy.clone(), |policy| policy.identity(&legacy));
    if attempt.profile_digest != expected
        || attempt.tools_digest != frozen_tools()
        || attempt.scan_input_key.as_ref().is_some_and(|before| {
            *before != ScanComponents::new(
                &attempt.project_generation,
                &attempt.project,
                &attempt.snapshot_digest,
                retention,
            ).with_policy(policy.as_ref()).input_key()
        })
    {
        return Err(Error("analysis_identity_changed"));
    }
    let snapshot = storage.input(attempt).map_err(|error| {
        if attempt.baseline_recheck { Error("baseline_snapshot_unavailable") } else { error }
    })?;
    let workspace = Workspace::for_remote(
        attempt.project.clone(),
        &attempt.project_generation,
        snapshot.stage(),
        &storage.work,
        &config.tool_dir,
        retention,
    )?;
    let runtime = Runtime {
        workspace: &workspace,
        stop,
    };
    let report = analyze_observed(
        &snapshot,
        &runtime,
        attempt.id.clone(),
        if attempt.baseline_recheck {
            "remote_baseline_recheck"
        } else if attempt.git_source {
            "registered_git"
        } else {
            "uploaded_snapshot"
        },
        "remote",
        Ok(policy),
        observer,
    );
    if matches!((&attempt.scan_installation, analyzers::cache_installation(&report.tools)),
        (Some(frozen), Some(observed)) if *frozen != observed)
    {
        return Err(Error("analysis_identity_changed"));
    }
    Ok(report)
}
