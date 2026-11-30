use crate::{Error, Result, hex, interfaces::server_config::private_file, random_id};
use ipnet::IpNet;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{net::IpAddr, path::PathBuf};

#[derive(Clone, Copy)]
pub enum Scope {
    ProjectRead = 1,
    SnapshotWrite = 2,
    RunStart = 4,
    RunRead = 8,
    RunCancel = 16,
    CoverageWrite = 32,
}

impl Scope {
    const ALL: [(Self, &'static str); 6] = [
        (Self::ProjectRead, "project:read"),
        (Self::SnapshotWrite, "snapshot:write"),
        (Self::RunStart, "run:start"),
        (Self::RunRead, "run:read"),
        (Self::RunCancel, "run:cancel"),
        (Self::CoverageWrite, "coverage:write"),
    ];

    pub fn grant(role: &str, requested: Option<&str>) -> Result<i64> {
        let default = match role {
            "agent" => 31,
            "ci" => 15,
            _ => return Err(Error("invalid_token_role")),
        };
        let Some(requested) = requested else {
            return Ok(default);
        };
        let eligible = if role == "ci" { default | Self::CoverageWrite as i64 } else { default };
        requested.split(',').try_fold(0, |granted, name| {
            let scope = Self::ALL
                .iter()
                .find(|(_, known)| *known == name)
                .map(|(scope, _)| *scope as i64)
                .filter(|scope| eligible & scope != 0)
                .ok_or(Error("invalid_token_scope"))?;
            Ok(granted | scope)
        })
    }

    pub fn names(mask: i64) -> Vec<&'static str> {
        Self::ALL
            .iter()
            .filter_map(|(scope, name)| (mask & *scope as i64 != 0).then_some(*name))
            .collect()
    }
}

#[derive(Clone)]
pub struct AuthContext {
    pub token_id: String,
    pub project_id: String,
    pub generation: String,
    scopes: i64,
}

impl AuthContext {
    pub(crate) fn new(
        token_id: String,
        project_id: String,
        generation: String,
        scopes: i64,
    ) -> Self {
        Self {
            token_id,
            project_id,
            generation,
            scopes,
        }
    }

    pub fn permits(&self, scope: Scope) -> bool {
        self.scopes & scope as i64 != 0
    }
}

#[derive(Clone, Debug, Serialize, sqlx::FromRow)]
pub struct Project {
    pub id: String,
    pub generation: String,
}

pub struct Registration {
    pub id: String,
    pub git_url: String,
    pub git_ref: String,
    pub git_credential_file: Option<String>,
    pub git_allowed_addresses: String,
}

impl Registration {
    pub fn checked(
        id: String,
        url: &str,
        git_ref: String,
        credential: Option<PathBuf>,
        addresses: Vec<String>,
    ) -> Result<Self> {
        let invalid = Error("invalid_git_registration");
        let branch = git_ref.strip_prefix("refs/heads/").ok_or(invalid)?;
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
            || url.len() > 2048
            || git_ref.len() > 255
            || branch.starts_with('-')
            || branch.ends_with('.')
            || branch.contains("..")
            || !branch
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_./@".contains(&byte))
            || branch
                .split('/')
                .any(|part| part.is_empty() || part.starts_with('.') || part.ends_with(".lock"))
        {
            return Err(invalid);
        }
        let url = reqwest::Url::parse(url).map_err(|_| invalid)?;
        if url.scheme() != "https"
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() == "/"
            || url.port() == Some(0)
        {
            return Err(invalid);
        }
        let git_credential_file = credential
            .map(|path| {
                private_file(&path).map_err(|_| invalid)?;
                let path = std::path::absolute(path).map_err(|_| invalid)?;
                path.into_os_string().into_string().map_err(|_| invalid)
            })
            .transpose()?;
        if addresses.len() > 16 {
            return Err(invalid);
        }
        let mut addresses = addresses
            .into_iter()
            .map(|address| {
                address
                    .parse::<IpNet>()
                    .ok()
                    .or_else(|| address.parse::<IpAddr>().ok().map(IpNet::from))
                    .filter(|network| match network {
                        IpNet::V4(network) => network.prefix_len() >= 24,
                        IpNet::V6(network) => network.prefix_len() >= 64,
                    })
                    .map(|network| network.trunc().to_string())
                    .ok_or(invalid)
            })
            .collect::<Result<Vec<_>>>()?;
        addresses.sort_unstable();
        addresses.dedup();
        let git_allowed_addresses = serde_json::to_string(&addresses).map_err(|_| invalid)?;
        Ok(Self {
            id,
            git_url: url.to_string(),
            git_ref,
            git_credential_file,
            git_allowed_addresses,
        })
    }
}

#[derive(Serialize)]
pub struct IssuedToken {
    pub id: String,
    pub token: String,
    pub scopes: Vec<&'static str>,
}

impl IssuedToken {
    pub(crate) fn new(scopes: i64) -> Result<Self> {
        let id = random_id()?;
        let mut secret = [0; 32];
        getrandom::fill(&mut secret).map_err(|_| Error("random_unavailable"))?;
        Ok(Self {
            token: format!("qtk1.{id}.{}", hex(&secret)),
            id,
            scopes: Scope::names(scopes),
        })
    }
}

pub(crate) fn token_id(token: &str) -> Option<&str> {
    let (id, secret) = token.strip_prefix("qtk1.")?.split_once('.')?;
    (is_hex(id, 32) && is_hex(secret, 64)).then_some(id)
}

pub(crate) fn is_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

pub(crate) fn verifier(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}
