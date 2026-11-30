pub(crate) mod github;

use crate::{
    Error, Result, application::auth::Registration,
    storage::server::{GitHubSettingsChange, ServerStore},
};
use axum::http::uri::Authority;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    net::{IpAddr, SocketAddr},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const INVALID: Error = Error("invalid_server_config");
const MAX_CONFIG: u64 = 64 * 1024;
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub upload_global: u32,
    pub upload_project: u32,
    pub upload_timeout_secs: u32,
    pub upload_idle_secs: u32,
    pub git_global: u32,
    pub git_project: u32,
    pub git_timeout_secs: u32,
    pub git_depth: u32,
    pub git_staging_bytes: u64,
    pub git_pack_bytes: u64,
    pub git_objects: u32,
    pub git_output_bytes: u64,
    pub storage_global_bytes: u64,
    pub storage_project_bytes: u64,
    pub storage_reserve_bytes: u64,
    pub report_bytes: u64,
    pub jobs_global: u32,
    pub jobs_project: u32,
    pub workers_global: u32,
    pub workers_project: u32,
    pub heartbeat_secs: u32,
    pub lease_secs: u32,
    pub max_attempts: u32,
    pub attempt_timeout_secs: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            upload_global: 4,
            upload_project: 2,
            upload_timeout_secs: 30,
            upload_idle_secs: 5,
            git_global: 2,
            git_project: 1,
            git_timeout_secs: 60,
            git_depth: 32,
            git_staging_bytes: 192 * MIB,
            git_pack_bytes: 128 * MIB,
            git_objects: 50_000,
            git_output_bytes: 8 * MIB,
            storage_global_bytes: 4 * GIB,
            storage_project_bytes: GIB,
            storage_reserve_bytes: 256 * MIB,
            report_bytes: 64 * MIB,
            jobs_global: 32,
            jobs_project: 8,
            workers_global: 2,
            workers_project: 1,
            heartbeat_secs: 5,
            lease_secs: 30,
            max_attempts: 3,
            attempt_timeout_secs: 120,
        }
    }
}

impl Limits {
    fn validate(&self) -> Result<()> {
        if [
            self.upload_global,
            self.upload_project,
            self.upload_timeout_secs,
            self.upload_idle_secs,
            self.git_global,
            self.git_project,
            self.git_timeout_secs,
            self.git_depth,
            self.git_objects,
            self.jobs_global,
            self.jobs_project,
            self.workers_global,
            self.workers_project,
            self.heartbeat_secs,
            self.lease_secs,
            self.max_attempts,
            self.attempt_timeout_secs,
        ]
        .contains(&0)
            || [
                self.git_staging_bytes,
                self.git_pack_bytes,
                self.git_output_bytes,
                self.storage_global_bytes,
                self.storage_project_bytes,
                self.storage_reserve_bytes,
                self.report_bytes,
            ]
            .iter()
            .any(|bytes| *bytes == 0 || *bytes > i64::MAX as u64)
            || self.upload_project > self.upload_global
            || self.upload_idle_secs > self.upload_timeout_secs
            || self.git_project > self.git_global
            || self.git_pack_bytes > self.git_staging_bytes
            || self.storage_project_bytes > self.storage_global_bytes
            || self.report_bytes > 64 * MIB
            || self.jobs_project > self.jobs_global
            || self.workers_project > self.workers_global
            || self.workers_global > self.jobs_global
            || self.workers_project > self.jobs_project
            || self.heartbeat_secs >= self.lease_secs
        {
            return Err(INVALID);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub data_dir: PathBuf,
    pub tool_dir: PathBuf,
    pub listen: SocketAddr,
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_ca_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) git_source_aliases: BTreeMap<String, GitSourceAlias>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) github: Option<github::GitHubAppConfig>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub(crate) finding_retention: crate::findings::Retention,
    #[serde(default)]
    pub(crate) policy: crate::policy::OwnerSettings,
    #[serde(default)]
    pub(crate) project_policies: BTreeMap<String, crate::policy::OwnerSettings>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) coverage_sources: BTreeMap<String, BTreeMap<String, CoverageScope>>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CoverageScope {
    #[serde(default)]
    pub(crate) repository_root: String,
    #[serde(default)]
    pub(crate) source_roots: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GitSourceAlias {
    pub(crate) origin: String,
    #[serde(default)]
    pub(crate) credential_file: Option<PathBuf>,
    #[serde(default)]
    pub(crate) allowed_addresses: Vec<String>,
}

impl ServerConfig {
    pub(crate) fn policy_layers<'a>(
        &'a self, project: &str, overlay: &'a crate::policy::OwnerSettings,
    ) -> impl Iterator<Item = (&'a crate::policy::OwnerSettings, crate::policy::PolicySource)> {
        use crate::policy::PolicySource;
        std::iter::once((&self.policy, PolicySource::Server))
            .chain(self.project_policies.get(project).map(|settings| (settings, PolicySource::Project)))
            .chain(std::iter::once((overlay, PolicySource::Owner)))
    }

    pub fn initialize(config: &Path, data_dir: &Path) -> Result<Self> {
        let data_dir = std::path::absolute(data_dir).map_err(|_| INVALID)?;
        match DirBuilder::new().mode(0o700).create(&data_dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(INVALID),
        }
        let value = Self {
            data_dir,
            tool_dir: "/opt/knotfox/tools".into(),
            listen: SocketAddr::from(([127, 0, 0, 1], 8731)),
            allowed_hosts: vec!["127.0.0.1:8731".into(), "localhost:8731".into()],
            allowed_origins: Vec::new(),
            trusted_proxy_ips: Vec::new(),
            git_ca_file: None,
            git_source_aliases: BTreeMap::new(),
            github: None,
            limits: Limits::default(),
            finding_retention: crate::findings::Retention::default(),
            policy: crate::policy::OwnerSettings::default(),
            project_policies: BTreeMap::new(),
            coverage_sources: BTreeMap::new(),
        };
        value.validate()?;
        if config.symlink_metadata().is_ok() {
            return Err(Error("server_config_exists"));
        }
        Ok(value)
    }

    pub fn publish(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let staged = parent.join(format!(".knotfox-config-{}", crate::random_id()?));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged)
            .map_err(|_| INVALID)?;
        let result = (|| {
            serde_json::to_writer_pretty(&mut file, self).map_err(|_| INVALID)?;
            file.write_all(b"\n")
                .and_then(|()| file.sync_all())
                .map_err(|_| INVALID)?;
            fs::hard_link(&staged, path).map_err(|error| match error.kind() {
                std::io::ErrorKind::AlreadyExists => Error("server_config_exists"),
                _ => INVALID,
            })?;
            File::open(parent)
                .and_then(|dir| dir.sync_all())
                .map_err(|_| INVALID)
        })();
        let _ = fs::remove_file(staged);
        result
    }

    pub fn load(path: &Path) -> Result<Self> {
        let file = private_file(path).map_err(|_| INVALID)?;
        let value: Self =
            serde_json::from_reader(file.take(MAX_CONFIG + 1)).map_err(|_| INVALID)?;
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<()> {
        if !self.data_dir.is_absolute()
            || !self.tool_dir.is_absolute()
            || self
                .git_ca_file
                .as_ref()
                .is_some_and(|path| !path.is_absolute() || private_file(path).is_err())
            || !fs::symlink_metadata(&self.data_dir).is_ok_and(|meta| {
                meta.is_dir()
                    && meta.uid() == unsafe { libc::geteuid() }
                    && meta.mode() & 0o077 == 0
            })
            || self.listen.port() == 0
            || (!self.listen.ip().is_loopback()
                && (!private_ip(self.listen.ip()) || self.trusted_proxy_ips.is_empty()))
            || self.trusted_proxy_ips.iter().any(|ip| !private_ip(*ip))
            || self.allowed_hosts.is_empty()
            || self.allowed_hosts.len() > 32
            || self.allowed_hosts.iter().any(|host| {
                host.len() > 255 || host.contains('@') || host.parse::<Authority>().is_err()
            })
            || self.allowed_origins.len() > 32
            || self.allowed_origins.iter().any(|origin| {
                origin.len() > 512
                    || !reqwest::Url::parse(origin).is_ok_and(|url| {
                        url.scheme() == "https" && url.origin().ascii_serialization() == *origin
                    })
            })
        {
            return Err(INVALID);
        }
        self.finding_retention.validate().map_err(|_| INVALID)?;
        self.policy.validate().map_err(|_| INVALID)?;
        if let Some(github) = &self.github {
            github.validate()?;
        }
        if self.git_source_aliases.len() > 32 || self.git_source_aliases.iter().any(|(alias, source)| {
            alias == "current" || !reqwest::Url::parse(&source.origin).is_ok_and(|url| {
                url.scheme() == "https" && url.origin().ascii_serialization() == source.origin
            }) || source.credential_file.as_ref().is_some_and(|path| !path.is_absolute())
                || Registration::checked(alias.clone(), &format!("{}/validation", source.origin),
                    "refs/heads/main".into(), source.credential_file.clone(), source.allowed_addresses.clone()).is_err()
        }) {
            return Err(INVALID);
        }
        if self.project_policies.iter().any(|(project, settings)| {
            project.is_empty() || project.len() > 64
                || !project.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
                || settings.validate().is_err()
        }) {
            return Err(INVALID);
        }
        crate::storage::server::coverage::validate_sources(&self.coverage_sources)
            .map_err(|_| INVALID)?;
        self.limits.validate()
    }
}

fn private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback(),
    }
}

pub(crate) fn private_file(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| INVALID)?;
    if !file.metadata().is_ok_and(|meta| {
        meta.is_file()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o077 == 0
            && meta.nlink() == 1
            && meta.len() <= MAX_CONFIG
    }) {
        return Err(INVALID);
    }
    Ok(file)
}

pub fn owner_command(mut args: impl Iterator<Item = OsString>) -> Result<serde_json::Value> {
    let command = args
        .next()
        .and_then(|value| value.into_string().ok())
        .ok_or(INVALID)?;
    let mut action = args
        .next()
        .and_then(|value| value.into_string().ok())
        .ok_or(INVALID)?;
    if command == "project" && matches!(action.as_str(), "baseline" | "compare-ref") {
        let subcommand = args.next().and_then(|value| value.into_string().ok()).ok_or(INVALID)?;
        action = format!("{action} {subcommand}");
    }
    let mut arguments = BTreeMap::new();
    let mut addresses = Vec::new();
    while let Some(flag) = args.next() {
        let flag = flag.into_string().map_err(|_| INVALID)?;
        let value = args.next().ok_or(INVALID)?;
        if flag == "--allow-git-address" && command == "project" && action == "register" {
            addresses.push(value.into_string().map_err(|_| INVALID)?);
        } else if !flag.starts_with("--") || arguments.insert(flag, value).is_some() {
            return Err(INVALID);
        }
    }
    let config = PathBuf::from(arguments.remove("--config").ok_or(INVALID)?);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error("server_runtime_unavailable"))?;
    runtime.block_on(async {
        let take_string = |arguments: &mut BTreeMap<String, OsString>, flag| {
            arguments
                .remove(flag)
                .ok_or(INVALID)?
                .into_string()
                .map_err(|_| INVALID)
        };
        let unknown = |arguments: &BTreeMap<String, OsString>| {
            if arguments.is_empty() {
                Ok(())
            } else {
                Err(INVALID)
            }
        };
        let github_id = |arguments: &mut BTreeMap<String, OsString>, flag| {
            take_string(arguments, flag)?.parse::<i64>().ok().filter(|id| *id > 0).ok_or(INVALID)
        };
        let json = match (command.as_str(), action.as_str()) {
            ("server", "init") => {
                let data_dir = PathBuf::from(arguments.remove("--data-dir").ok_or(INVALID)?);
                unknown(&arguments)?;
                let config_value = ServerConfig::initialize(&config, &data_dir)?;
                let store = ServerStore::open(&config_value).await?;
                let sqlite_version = store.sqlite_version().await?;
                config_value.publish(&config)?;
                serde_json::json!({ "sqlite_version": sqlite_version })
            }
            ("server", "diagnostics") => {
                unknown(&arguments)?;
                let config = ServerConfig::load(&config)?;
                ServerStore::open(&config).await?.diagnostics(&config).await?
            }
            ("server", "login-code") => {
                unknown(&arguments)?;
                let config = ServerConfig::load(&config)?;
                let store = ServerStore::open(&config).await?;
                super::http::issue_owner_code(&store).await?
            }
            ("server", "revoke-session") => {
                let id = take_string(&mut arguments, "--id")?;
                unknown(&arguments)?;
                let config = ServerConfig::load(&config)?;
                let revoked = super::http::revoke_owner_session(&ServerStore::open(&config).await?, &id).await?;
                serde_json::json!({"id": id, "revoked": revoked})
            }
            ("project", "register") => {
                let id = take_string(&mut arguments, "--id")?;
                let url = take_string(&mut arguments, "--git-url")?;
                let reference = take_string(&mut arguments, "--ref")?;
                let credential = arguments.remove("--git-credential-file").map(PathBuf::from);
                unknown(&arguments)?;
                let registration =
                    Registration::checked(id, &url, reference, credential, addresses)?;
                let project = ServerStore::open(&ServerConfig::load(&config)?)
                    .await?
                    .register(registration)
                    .await?;
                serde_json::to_value(project).map_err(|_| Error("output_failed"))?
            }
            ("project", "github-installations" | "github-repositories") => {
                let project = take_string(&mut arguments, "--project")?;
                let installation = if action == "github-repositories" {
                    Some(github_id(&mut arguments, "--installation")?)
                } else {
                    None
                };
                unknown(&arguments)?;
                let config = ServerConfig::load(&config)?;
                let store = ServerStore::open(&config).await?;
                store.github_settings(&project).await?;
                let github = github::GitHubAppClient::new(&config)?;
                match installation {
                    Some(id) => serde_json::to_value(github.repositories(id).await?),
                    None => serde_json::to_value(github.installations().await?),
                }.map_err(|_| Error("output_failed"))?
            }
            ("project", "github-show") => {
                let project = take_string(&mut arguments, "--project")?;
                unknown(&arguments)?;
                let config = ServerConfig::load(&config)?;
                let store = ServerStore::open(&config).await?;
                serde_json::to_value(store.github_settings(&project).await?).map_err(|_| Error("output_failed"))?
            }
            ("project", "github-bind" | "github-enable" | "github-disable" | "github-forks" | "github-boundary-verify") => {
                let project = take_string(&mut arguments, "--project")?;
                let revision = take_string(&mut arguments, "--expected-revision")?.parse::<i64>()
                    .ok().filter(|revision| *revision >= 0).ok_or(INVALID)?;
                let change = match action.as_str() {
                    "github-bind" => GitHubSettingsChange::Bind {
                        installation: github_id(&mut arguments, "--installation")?,
                        repository: github_id(&mut arguments, "--repository-id")?,
                    },
                    "github-enable" => GitHubSettingsChange::Enable,
                    "github-disable" => GitHubSettingsChange::Disable,
                    "github-boundary-verify" => GitHubSettingsChange::VerifyBoundary,
                    "github-forks" => GitHubSettingsChange::Forks(
                        take_string(&mut arguments, "--enabled")?.parse().map_err(|_| INVALID)?,
                    ),
                    _ => unreachable!(),
                };
                unknown(&arguments)?;
                let config = ServerConfig::load(&config)?;
                let store = ServerStore::open(&config).await?;
                let settings = store.change_github_settings(&config, &project, revision, None, change).await?;
                serde_json::to_value(settings).map_err(|_| Error("output_failed"))?
            }
            ("project", "baseline show" | "baseline set") => {
                let project = take_string(&mut arguments, "--project")?;
                let selection = if action == "baseline set" {
                    let run = take_string(&mut arguments, "--run")?;
                    let expected = arguments.remove("--expect-revision").map(|value| {
                        value.to_str().and_then(|value| value.parse::<u64>().ok()).ok_or(INVALID)
                    }).transpose()?;
                    Some((run, expected))
                } else {
                    None
                };
                unknown(&arguments)?;
                let config = ServerConfig::load(&config)?;
                let store = ServerStore::open(&config).await?;
                store.owner_baseline(&config, &project, selection.as_ref()
                    .map(|(run, revision)| (run.as_str(), *revision))).await?
            }
            ("project", "compare-ref add" | "compare-ref remove" | "compare-ref list") => {
                let project = take_string(&mut arguments, "--project")?;
                let change = if action == "compare-ref list" {
                    None
                } else {
                    Some((take_string(&mut arguments, "--ref")?, action == "compare-ref add"))
                };
                unknown(&arguments)?;
                ServerStore::open(&ServerConfig::load(&config)?).await?.comparison_refs(
                    &project, change.as_ref().map(|(reference, add)| (reference.as_str(), *add)),
                ).await?
            }
            ("token", "issue") => {
                let project = take_string(&mut arguments, "--project")?;
                let role = take_string(&mut arguments, "--role")?;
                let scopes = arguments
                    .remove("--scopes")
                    .map(OsString::into_string)
                    .transpose()
                    .map_err(|_| INVALID)?;
                unknown(&arguments)?;
                let issued = ServerStore::open(&ServerConfig::load(&config)?)
                    .await?
                    .issue(&project, &role, scopes.as_deref())
                    .await?;
                serde_json::to_value(issued).map_err(|_| Error("output_failed"))?
            }
            ("token", "revoke") => {
                let project = take_string(&mut arguments, "--project")?;
                let id = take_string(&mut arguments, "--id")?;
                unknown(&arguments)?;
                ServerStore::open(&ServerConfig::load(&config)?)
                    .await?
                    .revoke(&project, &id)
                    .await?;
                serde_json::json!({ "id": id, "revoked": true })
            }
            _ => return Err(INVALID),
        };
        Ok(json)
    })
}
