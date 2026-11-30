//! GitHub App authentication and discovery. All authenticated requests go to one HTTPS origin.

use super::{INVALID, MAX_CONFIG, ServerConfig, private_file};
use crate::{Error, Result, sources::local_branch_ref};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Client, Method, Response, Url, header::HeaderMap};
use rustls::{SignatureScheme, pki_types::{PrivateKeyDer, pem::PemObject}, sign::SigningKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet}, io::Read, path::PathBuf, sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const APP_ORIGIN: &str = "https://api.github.com";
const API_VERSION: &str = "2026-03-10";
const UNAVAILABLE: Error = Error("github_unavailable");
const INVALID_RESPONSE: Error = Error("github_invalid_response");
const ORIGIN_DENIED: Error = Error("github_origin_denied");
const PERMISSIONS_DENIED: Error = Error("github_permissions_denied");
const INSTALLATION_MISSING: Error = Error("github_installation_missing");
const TOKEN_EXPIRED: Error = Error("github_token_expired");
pub(crate) const REPOSITORY_MISMATCH: Error = Error("github_repository_mismatch");
const MAX_PAGES: usize = 50;
const MAX_RESPONSE: usize = 2 * 1024 * 1024;

type Permissions = BTreeMap<String, String>;

fn permissions(repository: bool) -> Permissions {
    let mut permissions = Permissions::from([("metadata".into(), "read".into())]);
    if repository {
        permissions.extend([
            ("contents".into(), "read".into()),
            ("pull_requests".into(), "read".into()),
            ("checks".into(), "write".into()),
        ]);
    }
    permissions
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GitHubAppConfig {
    pub(crate) app_id: i64,
    client_id: String,
    private_key_file: PathBuf,
    pub(crate) webhook_secret_file: PathBuf,
    pub(crate) owner_origin: String,
    #[cfg(feature = "phase02-fixture")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fixture_api_origin: Option<String>,
    #[cfg(feature = "phase02-fixture")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fixture_ca_file: Option<PathBuf>,
}

fn https_origin(raw: &str) -> Result<Url> {
    Url::parse(raw).ok().filter(|url| {
        raw.len() <= 512 && url.scheme() == "https" && url.port() != Some(0)
            && url.origin().ascii_serialization() == raw
    }).ok_or(INVALID)
}

impl GitHubAppConfig {
    #[cfg(feature = "phase02-fixture")]
    pub(crate) fn uses_fixture_api(&self) -> bool { self.fixture_api_origin.is_some() }

    pub(super) fn validate(&self) -> Result<()> {
        https_origin(&self.owner_origin)?;
        if self.app_id <= 0 || self.client_id.is_empty() || self.client_id.len() > 128
            || !self.client_id.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            || !self.private_key_file.is_absolute() || !self.webhook_secret_file.is_absolute()
        {
            return Err(INVALID);
        }
        #[cfg(feature = "phase02-fixture")]
        match (&self.fixture_api_origin, &self.fixture_ca_file) {
            (None, None) => {}
            (Some(origin), Some(ca)) if ca.is_absolute() => {
                let url = https_origin(origin)?;
                if !matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")) {
                    return Err(INVALID);
                }
            }
            _ => return Err(INVALID),
        }
        Ok(())
    }
}

pub(crate) struct GitHubAppClient {
    app_id: i64,
    client_id: String,
    key: Arc<dyn SigningKey>,
    origin: Url,
    http: Client,
}

#[derive(Deserialize)]
struct Account { login: String }

#[derive(Deserialize)]
struct InstallationResponse {
    id: i64,
    app_id: i64,
    account: Account,
    permissions: Permissions,
    suspended_at: serde_json::Value,
}

#[derive(Serialize)]
pub(crate) struct Installation {
    pub(crate) installation_id: i64,
    pub(crate) app_id: i64,
    pub(crate) account: String,
    permissions: Permissions,
    suspended: bool,
}

#[derive(Deserialize)]
struct RepositoryResponse {
    id: i64,
    full_name: String,
    default_branch: String,
}

#[derive(Serialize)]
pub(crate) struct Repository {
    pub(crate) repository_id: i64,
    pub(crate) full_name: String,
    pub(crate) default_ref: String,
}

fn valid_full_name(full_name: &str) -> bool {
    let safe_name = |part: &str| {
        !part.is_empty() && part.len() <= 100 && part != "." && part != ".."
            && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    };
    full_name.split_once('/').is_some_and(|(owner, name)| safe_name(owner) && safe_name(name))
}

fn source_name(git_url: &str) -> Result<String> {
    let url = Url::parse(git_url).map_err(|_| REPOSITORY_MISMATCH)?;
    let path = url.path().strip_prefix('/').ok_or(REPOSITORY_MISMATCH)?;
    let name = path.strip_suffix(".git").unwrap_or(path);
    if url.origin().ascii_serialization() != "https://github.com" || !url.username().is_empty()
        || url.password().is_some() || url.query().is_some() || url.fragment().is_some()
        || !valid_full_name(name)
    {
        return Err(REPOSITORY_MISMATCH);
    }
    Ok(name.to_owned())
}

impl TryFrom<RepositoryResponse> for Repository {
    type Error = Error;

    fn try_from(repo: RepositoryResponse) -> Result<Self> {
        let default_ref = format!("refs/heads/{}", repo.default_branch);
        if repo.id <= 0 || !valid_full_name(&repo.full_name) || !local_branch_ref(&default_ref) {
            return Err(INVALID_RESPONSE);
        }
        Ok(Self { repository_id: repo.id, full_name: repo.full_name, default_ref })
    }
}

#[derive(Serialize)]
pub(crate) struct Discovery<T> {
    pub(crate) items: Vec<T>,
    pub(crate) complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

#[derive(Deserialize)]
struct RepositoryPage { total_count: usize, repositories: Vec<RepositoryResponse> }

#[derive(Deserialize)]
struct TokenRepository { id: i64 }

#[derive(Deserialize)]
struct TokenResponse {
    token: String,
    expires_at: String,
    permissions: Permissions,
    repositories: Option<Vec<TokenRepository>>,
}

#[derive(Deserialize)]
struct RefResponse {
    #[serde(rename = "ref")]
    name: String,
    object: RefObject,
}

#[derive(Deserialize)]
struct RefObject {
    #[serde(rename = "type")]
    kind: String,
    sha: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct PullRequest {
    pub(crate) id: i64,
    pub(crate) number: i64,
    state: String,
    pub(crate) draft: bool,
    pub(crate) head: PullRef,
    pub(crate) base: PullRef,
    pub(crate) merge_commit_sha: Option<String>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct PullRef {
    pub(crate) repo: Option<PullRepository>,
    #[serde(rename = "ref")]
    pub(crate) reference: String,
    pub(crate) sha: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct PullRepository { id: i64 }

impl PullRef {
    pub(crate) fn repository_id(&self) -> Option<i64> {
        self.repo.as_ref().map(|repo| repo.id)
    }

    pub(crate) fn branch(&self) -> String {
        format!("refs/heads/{}", self.reference)
    }
}

impl PullRequest {
    pub(crate) fn open(&self) -> bool {
        self.state == "open"
    }

    fn verified(&self, repository: i64, number: i64) -> bool {
        let oid = |sha: &str| crate::application::auth::is_hex(sha, 40)
            && sha != "0000000000000000000000000000000000000000";
        self.id > 0 && self.number == number && matches!(self.state.as_str(), "open" | "closed")
            && self.base.repository_id() == Some(repository)
            && self.head.repository_id().is_none_or(|id| id > 0)
            && self.merge_commit_sha.as_deref().is_none_or(oid)
            && [&self.head, &self.base].into_iter().all(|reference| {
                oid(&reference.sha) && crate::sources::git_remote::valid_comparison_ref(&reference.branch())
            })
    }
}

pub(crate) struct InstallationToken {
    token: String,
    expires_at: u64,
}

impl InstallationToken {
    pub(crate) fn bearer(&self) -> Result<&str> {
        if unix_now()? >= self.expires_at {
            return Err(TOKEN_EXPIRED);
        }
        Ok(&self.token)
    }
}

#[derive(Deserialize)]
struct CheckIdentity {
    id: i64,
    name: String,
    head_sha: String,
    external_id: Option<String>,
    app: Option<CheckApp>,
}

#[derive(Deserialize)]
struct CheckApp {
    id: i64,
}

#[derive(Deserialize)]
struct CheckPage {
    total_count: usize,
    check_runs: Vec<CheckIdentity>,
}

#[derive(Deserialize)]
pub(crate) struct CheckWrite {
    #[serde(flatten)]
    identity: CheckIdentity,
    output: Option<CheckWriteOutput>,
}

#[derive(Deserialize)]
struct CheckWriteOutput {
    annotations_count: Option<usize>,
}

impl CheckWrite {
    pub(crate) fn id(&self) -> i64 { self.identity.id }

    pub(crate) fn annotation_count(&self) -> Option<usize> {
        self.output.as_ref()?.annotations_count
    }
}

pub(crate) type CheckResult<T> = std::result::Result<T, CheckFailure>;

#[derive(Clone, Copy)]
pub(crate) enum CheckDisposition { Terminal, Retry, Uncertain }

#[derive(Clone, Copy)]
pub(crate) struct CheckFailure {
    pub(crate) reason: Error,
    pub(crate) disposition: CheckDisposition,
    delay_ms: i64,
    reset_at: i64,
}

impl CheckFailure {
    pub(crate) fn not_before(self, now: i64) -> i64 {
        now.saturating_add(self.delay_ms).max(self.reset_at)
    }

    pub(crate) fn before_write(mut self) -> Self {
        if matches!(self.disposition, CheckDisposition::Uncertain) {
            self.disposition = CheckDisposition::Retry;
        }
        self
    }

    fn response(reason: Error, disposition: CheckDisposition, headers: &HeaderMap) -> Self {
        let retry = headers.get(reqwest::header::RETRY_AFTER).and_then(|value| value.to_str().ok());
        let delay_ms = retry.and_then(milliseconds).unwrap_or_default();
        let retry_date = retry.and_then(http_time).unwrap_or_default();
        let reset_at = headers.get("X-RateLimit-Reset").and_then(|value| value.to_str().ok())
            .and_then(milliseconds).unwrap_or_default().max(retry_date);
        Self { reason, disposition, delay_ms, reset_at }
    }
}

impl From<Error> for CheckFailure {
    fn from(reason: Error) -> Self {
        let disposition = if reason.0 == UNAVAILABLE.0 { CheckDisposition::Retry } else { CheckDisposition::Terminal };
        Self { reason, disposition, delay_ms: 0, reset_at: 0 }
    }
}

impl From<CheckFailure> for Error {
    fn from(failure: CheckFailure) -> Self { failure.reason }
}

impl CheckIdentity {
    fn matches(&self, app: i64, head: &str, external: &str) -> bool {
        self.id > 0 && self.app.as_ref().is_some_and(|value| value.id == app)
            && self.name == "KnotFox" && self.head_sha == head
            && self.external_id.as_deref() == Some(external)
    }
}

impl GitHubAppClient {
    pub(crate) fn new(config: &ServerConfig) -> Result<Self> {
        let config = config.github.as_ref().ok_or(Error("github_app_unconfigured"))?;
        let mut pem = Vec::new();
        private_file(&config.private_key_file)?.take(MAX_CONFIG).read_to_end(&mut pem).map_err(|_| INVALID)?;
        private_file(&config.webhook_secret_file)?;
        let der = PrivateKeyDer::from_pem_slice(&pem).map_err(|_| INVALID)?;
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&der).map_err(|_| INVALID)?;
        if key.choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256]).is_none() {
            return Err(INVALID);
        }
        let http = Client::builder().https_only(true).no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(4)).timeout(Duration::from_secs(8))
            .retry(reqwest::retry::never())
            .user_agent("knotfox");
        let origin = https_origin(APP_ORIGIN)?;
        #[cfg(feature = "phase02-fixture")]
        let (origin, http) = if let (Some(origin), Some(ca)) = (&config.fixture_api_origin, &config.fixture_ca_file) {
            let mut pem = Vec::new();
            private_file(ca)?.take(MAX_CONFIG).read_to_end(&mut pem).map_err(|_| INVALID)?;
            let ca = reqwest::Certificate::from_pem(&pem).map_err(|_| INVALID)?;
            (https_origin(origin)?, http.tls_certs_only([ca]))
        } else { (origin, http) };
        Ok(Self { app_id: config.app_id, client_id: config.client_id.clone(), key, origin,
            http: http.build().map_err(|_| UNAVAILABLE)? })
    }

    pub(crate) fn app_id(&self) -> i64 {
        self.app_id
    }

    fn jwt(&self) -> Result<String> {
        let now = unix_now()?;
        let claims = serde_json::json!({"iss": self.client_id, "iat": now.saturating_sub(60), "exp": now + 480});
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let message = format!("{header}.{}", URL_SAFE_NO_PAD.encode(claims.to_string()));
        let signer = self.key.choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256]).ok_or(INVALID)?;
        let signature = signer.sign(message.as_bytes()).map_err(|_| INVALID)?;
        Ok(format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }

    fn endpoint(&self, path: &str) -> Result<Url> {
        self.origin.join(path).map_err(|_| ORIGIN_DENIED)
    }

    fn check_origin(&self, url: &Url) -> Result<()> {
        if url.origin() != self.origin.origin() || !url.username().is_empty()
            || url.password().is_some() || url.fragment().is_some() {
            return Err(ORIGIN_DENIED);
        }
        Ok(())
    }

    async fn request(&self, method: Method, url: Url, bearer: &str, body: Option<serde_json::Value>) -> Result<Response> {
        self.request_with_outcome(method, url, bearer, body).await.map_err(Error::from)
    }

    async fn request_with_outcome(
        &self, method: Method, url: Url, bearer: &str, body: Option<Value>,
    ) -> CheckResult<Response> {
        self.check_origin(&url)?;
        let mut request = self.http.request(method, url).bearer_auth(bearer)
            .header("Accept", "application/vnd.github+json").header("X-GitHub-Api-Version", API_VERSION);
        if let Some(body) = body {
            request = request.json(&body);
        }
        // GitHub error bodies may contain request or credential details.
        let response = request.send().await.map_err(|error| CheckFailure {
            disposition: if error.is_connect() { CheckDisposition::Retry } else { CheckDisposition::Uncertain },
            ..UNAVAILABLE.into()
        })?;
        let headers = response.headers();
        match response.status().as_u16() {
            200 | 201 => Ok(response),
            300..=399 => Err(ORIGIN_DENIED.into()),
            401 => Err(Error("github_authentication_denied").into()),
            403 if headers.get("X-RateLimit-Remaining").is_some_and(|left| left == "0")
                || headers.contains_key(reqwest::header::RETRY_AFTER) =>
                Err(CheckFailure::response(UNAVAILABLE, CheckDisposition::Retry, headers)),
            403 => Err(PERMISSIONS_DENIED.into()),
            404 => Err(INSTALLATION_MISSING.into()),
            422 => Err(Error("github_request_denied").into()),
            429 => Err(CheckFailure::response(UNAVAILABLE, CheckDisposition::Retry, headers)),
            _ => Err(CheckFailure::response(UNAVAILABLE, CheckDisposition::Uncertain, headers)),
        }
    }

    fn installation(&self, response: InstallationResponse) -> Result<Installation> {
        if response.app_id != self.app_id || response.id <= 0 {
            return Err(INSTALLATION_MISSING);
        }
        let suspended = match response.suspended_at {
            serde_json::Value::Null => false,
            serde_json::Value::String(value) if !value.is_empty() => true,
            _ => return Err(INVALID_RESPONSE),
        };
        Ok(Installation { installation_id: response.id, app_id: response.app_id,
            account: response.account.login, permissions: response.permissions, suspended })
    }

    pub(crate) async fn installations(&self) -> Result<Discovery<Installation>> {
        self.pages("/app/installations", &[], || self.jwt(), |body| {
            let rows: Vec<InstallationResponse> = decode(body)?;
            rows.into_iter().map(|row| self.installation(row))
                .collect::<Result<Vec<_>>>().map(|items| (items, None))
        }, |item| Some(item.installation_id)).await.map_err(Error::from)
    }

    pub(crate) async fn repositories(&self, id: i64) -> Result<Discovery<Repository>> {
        let path = format!("/app/installations/{id}");
        let response = self.request(Method::GET, self.endpoint(&path)?, &self.jwt()?, None).await?;
        self.check_installation(self.installation(decode(&read(response).await?)?)?, id)?;
        // The list endpoint needs only Metadata. Repository operations use a different token.
        let token = self.installation_token(id, None).await?;
        self.pages("/installation/repositories", &[], || token.bearer().map(str::to_owned), |body| {
            let page: RepositoryPage = decode(body)?;
            page.repositories.into_iter().map(Repository::try_from)
                .collect::<Result<Vec<_>>>().map(|items| (items, Some(page.total_count)))
        }, |item| Some(item.repository_id)).await.map_err(Error::from)
    }

    pub(crate) async fn select_repository(
        &self, installation: i64, repository: i64, git_url: &str, git_ref: &str,
    ) -> Result<Repository> {
        let name = source_name(git_url)?;
        let installations = self.installations().await?;
        if !installations.complete {
            return Err(Error("github_list_incomplete"));
        }
        let selected = installations.items.into_iter().find(|item| item.installation_id == installation)
            .ok_or(INSTALLATION_MISSING)?;
        self.check_installation(selected, installation)?;
        let discovered = self.repositories(installation).await?;
        if !discovered.complete {
            return Err(Error("github_list_incomplete"));
        }
        if !discovered.items.iter().any(|item| {
            item.repository_id == repository && item.full_name.eq_ignore_ascii_case(&name)
                && item.default_ref == git_ref
        }) {
            return Err(REPOSITORY_MISMATCH);
        }
        let (confirmed, _) = self.verify_repository(installation, repository, git_url, git_ref).await?;
        Ok(confirmed)
    }

    pub(crate) async fn verify_repository(
        &self, installation: i64, repository: i64, git_url: &str, git_ref: &str,
    ) -> Result<(Repository, InstallationToken)> {
        let (repository, token, tip) = self.observe_repository(installation, repository, git_url, git_ref).await?;
        if tip.is_none() {
            return Err(REPOSITORY_MISMATCH);
        }
        Ok((repository, token))
    }

    pub(crate) async fn observe_repository(
        &self, installation: i64, repository: i64, git_url: &str, git_ref: &str,
    ) -> Result<(Repository, InstallationToken, Option<String>)> {
        let name = source_name(git_url)?;
        if !local_branch_ref(git_ref) {
            return Err(REPOSITORY_MISMATCH);
        }
        let reference = git_ref.strip_prefix("refs/").ok_or(REPOSITORY_MISMATCH)?;
        let path = format!("/repos/{name}");
        let (confirmed, token) = self.verify_target(installation, repository, git_url, git_ref).await?;
        let mut ref_url = self.endpoint(&format!("{path}/git/ref"))?;
        ref_url.path_segments_mut().map_err(|_| REPOSITORY_MISMATCH)?.extend(reference.split('/'));
        let response = match self.request(Method::GET, ref_url, token.bearer()?, None).await {
            Ok(response) => response,
            Err(Error("github_installation_missing")) => {
                token.bearer()?;
                return Ok((confirmed, token, None));
            }
            Err(error) => return Err(repository_error(error)),
        };
        let observed: RefResponse = decode(&read(response).await?)?;
        if observed.name != git_ref || observed.object.kind != "commit"
            || !crate::application::auth::is_hex(&observed.object.sha, 40)
            || observed.object.sha == "0000000000000000000000000000000000000000"
        {
            return Err(REPOSITORY_MISMATCH);
        }
        token.bearer()?;
        Ok((confirmed, token, Some(observed.object.sha)))
    }

    pub(crate) async fn verify_target(
        &self, installation: i64, repository: i64, git_url: &str, git_ref: &str,
    ) -> Result<(Repository, InstallationToken)> {
        self.verify_check_target(installation, repository, git_url, git_ref).await.map_err(Error::from)
    }

    pub(crate) async fn verify_check_target(
        &self, installation: i64, repository: i64, git_url: &str, git_ref: &str,
    ) -> CheckResult<(Repository, InstallationToken)> {
        let name = source_name(git_url)?;
        let path = format!("/repos/{name}");
        let response = self.request_with_outcome(Method::GET, self.endpoint(&format!("{path}/installation"))?,
            &self.jwt()?, None).await?;
        self.check_installation(self.installation(decode(&read(response).await?)?)?, installation)?;
        let token = self.installation_token(installation, Some(repository)).await?;
        let response = self.request_with_outcome(Method::GET, self.endpoint(&path)?, token.bearer()?, None)
            .await.map_err(|failure| CheckFailure { reason: repository_error(failure.reason), ..failure })?;
        let confirmed = Repository::try_from(decode::<RepositoryResponse>(&read(response).await?)?)?;
        if confirmed.repository_id != repository || !confirmed.full_name.eq_ignore_ascii_case(&name)
            || confirmed.default_ref != git_ref {
            return Err(REPOSITORY_MISMATCH.into());
        }
        token.bearer()?;
        Ok((confirmed, token))
    }

    pub(crate) async fn observe_pull(
        &self, repository: &Repository, token: &InstallationToken, number: i64,
    ) -> Result<Option<PullRequest>> {
        let path = format!("/repos/{}/pulls/{number}", repository.full_name);
        let response = match self.request(Method::GET, self.endpoint(&path)?, token.bearer()?, None).await {
            Ok(response) => response,
            Err(Error("github_installation_missing")) => return Ok(None),
            Err(error) => return Err(repository_error(error)),
        };
        let pull: PullRequest = decode(&read(response).await?)?;
        if !pull.verified(repository.repository_id, number) {
            return Err(INVALID_RESPONSE);
        }
        Ok(Some(pull))
    }

    pub(crate) async fn write_check(
        &self, repository: &Repository, token: &InstallationToken, check: Option<i64>,
        head: &str, external: &str, payload: serde_json::Value,
    ) -> CheckResult<CheckWrite> {
        let path = format!("/repos/{}/check-runs", repository.full_name);
        let (method, endpoint) = match check {
            Some(id) => (Method::PATCH, self.endpoint(&format!("{path}/{id}"))?),
            None => (Method::POST, self.endpoint(&path)?),
        };
        let response = self.request_with_outcome(method, endpoint, token.bearer()?, Some(payload)).await?;
        let unknown = |reason| CheckFailure { reason, disposition: CheckDisposition::Uncertain, ..reason.into() };
        let received: CheckWrite = decode(&read(response).await.map_err(unknown)?).map_err(unknown)?;
        if !received.identity.matches(self.app_id, head, external) || check.is_some_and(|id| received.id() != id)
        {
            return Err(unknown(INVALID_RESPONSE));
        }
        Ok(received)
    }

    pub(crate) async fn find_check(
        &self, repository: &Repository, token: &InstallationToken, head: &str, external: &str,
    ) -> CheckResult<i64> {
        if !crate::application::auth::is_hex(head, 40) { return Err(INVALID_RESPONSE.into()); }
        let path = format!("/repos/{}/commits/{head}/check-runs", repository.full_name);
        let listing = self.pages(&path, &[("filter", "all")], || token.bearer().map(str::to_owned), |body| {
            let page: CheckPage = decode(body)?;
            Ok((page.check_runs, Some(page.total_count)))
        }, |row| Some(row.id)).await?;
        if !listing.complete {
            return Err(Error("github_check_list_incomplete").into());
        }
        let mut matching = listing.items.iter().filter(|row| row.matches(self.app_id, head, external));
        let id = matching.next().ok_or(Error("github_check_not_visible"))?.id;
        if matching.next().is_some() {
            return Err(Error("github_check_identity_conflict").into());
        }
        Ok(id)
    }

    pub(crate) async fn read_check(
        &self, repository: &Repository, token: &InstallationToken, id: i64, head: &str, external: &str,
    ) -> CheckResult<Value> {
        let path = format!("/repos/{}/check-runs/{id}", repository.full_name);
        let response = self.request_with_outcome(Method::GET, self.endpoint(&path)?, token.bearer()?, None).await?;
        let raw = read(response).await?;
        let identity: CheckIdentity = decode(&raw)?;
        if identity.id != id || !identity.matches(self.app_id, head, external) {
            return Err(Error("github_check_identity_conflict").into());
        }
        // The path and scoped token bind the read to the verified repository.
        // GitHub's canonical URL, when present, must attest to the same row.
        let value: Value = decode(&raw)?;
        if let Some(url) = value.get("url") {
            let url = url.as_str().and_then(|url| Url::parse(url).ok()).ok_or(INVALID_RESPONSE)?;
            self.check_origin(&url)?;
            if !url.path().eq_ignore_ascii_case(&path) || url.query().is_some() {
                return Err(Error("github_check_identity_conflict").into());
            }
        }
        Ok(value)
    }

    pub(crate) async fn check_annotations(
        &self, repository: &Repository, token: &InstallationToken, id: i64, count: usize,
    ) -> CheckResult<Vec<Value>> {
        let path = format!("/repos/{}/check-runs/{id}/annotations", repository.full_name);
        let listing = self.pages(&path, &[], || token.bearer().map(str::to_owned), |body| {
            Ok((decode(body)?, Some(count)))
        }, |_| None).await?;
        if !listing.complete {
            return Err(Error("github_check_annotations_incomplete").into());
        }
        Ok(listing.items)
    }

    pub(crate) async fn open_pull_page(
        &self, repository: &Repository, token: &InstallationToken, page: i64,
    ) -> Result<(Option<(i64, i64)>, Option<i64>)> {
        #[derive(Deserialize)]
        struct Entry { number: i64, id: i64 }
        let mut url = self.endpoint(&format!("/repos/{}/pulls", repository.full_name))?;
        url.query_pairs_mut().append_pair("state", "open").append_pair("sort", "created")
            .append_pair("direction", "asc").append_pair("per_page", "1").append_pair("page", &page.to_string());
        let response = self.request(Method::GET, url.clone(), token.bearer()?, None).await.map_err(repository_error)?;
        let next = next_page(response.headers(), &url)?;
        let next = next.map(|next| {
            self.check_origin(&next)?;
            // Construct every page ourselves. A malformed link retries discovery without affecting tracked PRs.
            let next_page = page.checked_add(1).ok_or(INVALID_RESPONSE)?;
            let by_id = format!("/repositories/{}/pulls", repository.repository_id);
            if (next.path() != url.path() && next.path() != by_id)
                || !next.query_pairs().any(|(key, value)| key == "page" && value == next_page.to_string()) {
                return Err(INVALID_RESPONSE);
            }
            Ok(next_page)
        }).transpose()?;
        let rows: Vec<Entry> = decode(&read(response).await?)?;
        match rows.as_slice() {
            [] if next.is_none() => Ok((None, None)),
            [entry] if entry.number > 0 && entry.id > 0 => Ok((Some((entry.number, entry.id)), next)),
            _ => Err(INVALID_RESPONSE),
        }
    }

    #[cfg(feature = "phase02-fixture")]
    pub(crate) fn git_fixture_origin(&self) -> Option<&Url> {
        (self.origin.as_str().trim_end_matches('/') != APP_ORIGIN).then_some(&self.origin)
    }

    fn check_installation(&self, installation: Installation, id: i64) -> Result<()> {
        if installation.installation_id != id {
            return Err(INSTALLATION_MISSING);
        }
        if installation.suspended {
            return Err(Error("github_installation_suspended"));
        }
        if installation.permissions != permissions(true) {
            return Err(PERMISSIONS_DENIED);
        }
        Ok(())
    }

    pub(crate) async fn refresh_check_token(&self, installation: i64, repository: i64) -> CheckResult<InstallationToken> {
        self.installation_token(installation, Some(repository)).await
    }

    async fn installation_token(&self, installation: i64, repository: Option<i64>) -> CheckResult<InstallationToken> {
        let required = permissions(repository.is_some());
        let mut body = serde_json::json!({ "permissions": required });
        if let Some(repository) = repository {
            body["repository_ids"] = serde_json::json!([repository]);
        }
        let path = format!("/app/installations/{installation}/access_tokens");
        let response = self.request_with_outcome(Method::POST, self.endpoint(&path)?, &self.jwt()?, Some(body)).await?;
        let response: TokenResponse = decode(&read(response).await?)?;
        if response.permissions != required || repository.is_some_and(|id| {
            !matches!(response.repositories.as_deref(), Some([repo]) if repo.id == id)
        }) {
            return Err(PERMISSIONS_DENIED.into());
        }
        if response.token.is_empty() || response.token.len() > 16 * 1024
            || !response.token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(INVALID_RESPONSE.into());
        }
        let expires_at = utc_timestamp(&response.expires_at).ok_or(INVALID_RESPONSE)?;
        if expires_at > unix_now()? + 3660 {
            return Err(INVALID_RESPONSE.into());
        }
        let token = InstallationToken { token: response.token, expires_at };
        token.bearer()?;
        Ok(token)
    }

    async fn pages<T>(
        &self, path: &str, selectors: &[(&str, &str)], bearer: impl Fn() -> Result<String>,
        parse: impl Fn(&[u8]) -> Result<(Vec<T>, Option<usize>)>, id: impl Fn(&T) -> Option<i64>,
    ) -> CheckResult<Discovery<T>> {
        let mut url = self.endpoint(path)?;
        url.query_pairs_mut().append_pair("per_page", "100").extend_pairs(selectors);
        let mut items = Vec::new();
        let mut seen = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut total = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(18);
        for index in 0..MAX_PAGES {
            if url.path() != path || !seen.insert(url.clone()) || self.check_origin(&url).is_err() {
                break;
            }
            let exact = !selectors.is_empty() || path.ends_with("/annotations");
            if exact {
                let values = |name| url.query_pairs().filter(move |(key, _)| key == name).map(|(_, value)| value);
                if values("per_page").ne(["100"]) || selectors.iter().any(|(key, value)| values(key).ne([*value])) {
                    break;
                }
                let page = (index + 1).to_string();
                if index > 0 && values("page").ne([page.as_str()]) { break; }
            }
            let page = tokio::time::timeout_at(deadline, async {
                let response = self.request_with_outcome(Method::GET, url.clone(), &bearer()?, None).await?;
                let next = next_page(response.headers(), &url);
                let (rows, total) = parse(&read(response).await?)?;
                Ok((rows, total, next))
            }).await.unwrap_or(Err(UNAVAILABLE.into()));
            let (rows, count, next) = match page {
                Ok(page) => page,
                Err(error) if index == 0 || exact => return Err(error),
                Err(_) => break,
            };
            if rows.len() > 100 || (index > 0 && count != total)
                || rows.iter().filter_map(&id).any(|id| id <= 0 || !ids.insert(id)) {
                break;
            }
            total = count;
            items.extend(rows);
            match next {
                Ok(Some(next)) => url = next,
                Ok(None) if total.is_none_or(|total| total == items.len()) => {
                    return Ok(Discovery { items, complete: true, reason: None });
                }
                _ => break,
            }
        }
        Ok(Discovery { items, complete: false, reason: Some("github_list_incomplete") })
    }
}

fn repository_error(error: Error) -> Error {
    if matches!(error.0, "github_installation_missing" | "github_origin_denied") { REPOSITORY_MISMATCH } else { error }
}

async fn read(mut response: Response) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| UNAVAILABLE)? {
        if body.len() + chunk.len() > MAX_RESPONSE {
            return Err(INVALID_RESPONSE);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|_| INVALID_RESPONSE)
}

fn next_page(headers: &HeaderMap, current: &Url) -> Result<Option<Url>> {
    let mut next = None;
    for header in headers.get_all(reqwest::header::LINK) {
        let header = header.to_str().map_err(|_| INVALID_RESPONSE)?;
        for link in header.split(',') {
            let (target, parameters) = link.trim().strip_prefix('<')
                .and_then(|link| link.split_once('>')).ok_or(INVALID_RESPONSE)?;
            let relation = parameters.trim().strip_prefix(';')
                .and_then(|value| value.trim().strip_prefix("rel="))
                .and_then(|value| value.strip_prefix('"')?.strip_suffix('"')).ok_or(INVALID_RESPONSE)?;
            if relation == "next" && next.replace(current.join(target).map_err(|_| ORIGIN_DENIED)?).is_some() {
                return Err(INVALID_RESPONSE);
            }
        }
    }
    Ok(next)
}

fn unix_now() -> Result<u64> {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|time| time.as_secs()).map_err(|_| UNAVAILABLE)
}

fn milliseconds(value: &str) -> Option<i64> {
    value.parse::<u64>().ok().map(|seconds| {
        i64::try_from(seconds.saturating_mul(1000)).unwrap_or(i64::MAX)
    })
}

fn http_time(value: &str) -> Option<i64> {
    let (_, date) = value.split_once(", ")?;
    let mut parts = date.split_ascii_whitespace();
    let day = parts.next()?;
    let month = parts.next()?;
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        .iter().position(|&name| name == month)? + 1;
    let year = parts.next()?;
    let time = parts.next()?;
    if parts.next() != Some("GMT") || parts.next().is_some() { return None; }
    i64::try_from(utc_timestamp(&format!("{year}-{month:02}-{day}T{time}Z"))?).ok()?.checked_mul(1000)
}

// GitHub emits whole UTC seconds in YYYY-MM-DDTHH:MM:SSZ form.
fn utc_timestamp(value: &str) -> Option<u64> {
    let bytes = value.as_bytes();
    if bytes.len() != 20 || [bytes[4], bytes[7], bytes[10], bytes[13], bytes[16], bytes[19]] != *b"--T::Z" {
        return None;
    }
    let field = |start, end| -> Option<u64> {
        let field: &str = value.get(start..end)?;
        field.bytes().all(|byte| byte.is_ascii_digit()).then(|| field.parse().ok()).flatten()
    };
    let (year, month, day, hour, minute, second) = (field(0, 4)?, field(5, 7)?, field(8, 10)?,
        field(11, 13)?, field(14, 16)?, field(17, 19)?);
    if year < 1970 || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let leap = |year: u64| year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let leap_days = |year: u64| year / 4 - year / 100 + year / 400;
    let month_days = [31, 28 + u64::from(leap(year)), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let month = (month - 1) as usize;
    if day == 0 || day > month_days[month] {
        return None;
    }
    let days = (year - 1970) * 365 + leap_days(year - 1) - leap_days(1969)
        + month_days[..month].iter().sum::<u64>() + day - 1;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}
