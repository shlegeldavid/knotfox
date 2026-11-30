//! Resolve untrusted selections inside the trusted policy floor.

use crate::{Error, Result, digest_parts, sources::Scope};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::{Component, Path},
    time::{SystemTime, UNIX_EPOCH},
};

const REPO_FILE: &str = ".knotfox.json";
const MAX_REPO_POLICY: usize = 4096;
pub(crate) const MAX_FROZEN_POLICY: usize = 16 * 1024;
const VERSION: u32 = 1;
const FRESHNESS_VERSION: &str = "phase04-fixture-v1";
const DEFAULT_REQUIRED: &[&str] = &["ruff", "jscpd", "lizard", "eslint", "shellcheck", "hadolint", "gitleaks"];
const INVALID_REPO: Error = Error("invalid_repo_policy");
const INVALID_OWNER: Error = Error("invalid_policy_settings");
const INVALID_FROZEN: Error = Error("analysis_identity_changed");

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct OwnerSettings {
    pub(crate) required_checks: BTreeSet<String>,
    pub(crate) extended_tests: Option<bool>,
    pub(crate) vulnerability_iac: Option<bool>,
    pub(crate) component_roots: BTreeMap<String, bool>,
    pub(crate) assessment_exclusions: BTreeMap<String, String>,
    pub(crate) advisory_suppressions: BTreeMap<String, String>,
}

impl OwnerSettings {
    pub(crate) fn validate(&self) -> Result<()> {
        if !self.required_checks.iter().all(|name| {
            DEFAULT_REQUIRED.contains(&name.as_str()) || name == "trivy"
        }) || self.component_roots.len() > 32
            || !self.component_roots.keys().all(|key| key == "." || relative_path(key))
            || self.assessment_exclusions.len() > 32
            || !self.assessment_exclusions.iter().all(|(key, reason)| {
                relative_path(key) && bounded_text(reason, 160)
            })
            || self.advisory_suppressions.len() > 32
            || !self.advisory_suppressions.iter().all(|(key, reason)| {
                !key.is_empty() && key.len() <= 64
                    && key.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-./".contains(&byte))
                    && bounded_text(reason, 160)
            })
        {
            return Err(INVALID_OWNER);
        }
        Ok(())
    }
}

fn bounded_text(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

fn relative_path(value: &str) -> bool {
    bounded_text(value, 160)
        && !value.split('/').any(|part| part.is_empty() || matches!(part, "." | ".."))
        && Path::new(value).components().all(|part| matches!(part, Component::Normal(_)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    Default,
    Owner,
    Server,
    Project,
    Repository,
    Request,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision<T> {
    pub value: T,
    pub source: PolicySource,
}

fn decision<T>(value: T, source: PolicySource) -> Decision<T> {
    Decision { value, source }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenPolicy {
    pub version: u32,
    pub scan_digest: String,
    pub assessment_digest: String,
    pub admitted_at_ms: i64,
    pub freshness_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_data: Option<BTreeMap<String, String>>,
    pub required_checks: BTreeMap<String, PolicySource>,
    pub extended_tests: Decision<bool>,
    pub vulnerability_iac: Decision<bool>,
    pub component_roots: BTreeMap<String, Decision<bool>>,
    pub assessment_exclusions: BTreeMap<String, Decision<String>>,
    pub advisory_suppressions: BTreeMap<String, Decision<String>>,
}

impl FrozenPolicy {
    pub(crate) fn bind_security_data(mut self, tool_dir: &Path) -> Self {
        if self.vulnerability_iac.value {
            self.security_data = Some(crate::analyzers::security_data_pins(tool_dir));
            if let Some(data) = self.security_data_identity() {
                self.scan_digest = digest_parts(&[
                    b"scan-policy-with-security-data:v1", self.scan_digest.as_bytes(), data.as_bytes(),
                ]);
            }
        }
        self
    }

    pub(crate) fn security_data_identity(&self) -> Option<String> {
        self.security_data.as_ref().map(|pins| {
            let mut parts = vec![b"admitted-security-data:v1".as_slice()];
            parts.extend(pins.iter().flat_map(|(key, value)| [key.as_bytes(), value.as_bytes()]));
            digest_parts(&parts)
        })
    }

    pub(crate) fn identity(&self, context: &str) -> String {
        digest_parts(&[b"effective-policy:v1", context.as_bytes(), self.scan_digest.as_bytes(),
            self.assessment_digest.as_bytes()])
    }

    pub(crate) fn encode(&self) -> Result<(String, String)> {
        let serialized = serde_json::to_string(self).map_err(|_| INVALID_FROZEN)?;
        if serialized.len() > MAX_FROZEN_POLICY {
            return Err(INVALID_OWNER);
        }
        let digest = digest_parts(&[b"frozen-policy:v1", serialized.as_bytes()]);
        Ok((serialized, digest))
    }

    pub(crate) fn decode(payload: Option<&str>, digest: Option<&str>) -> Result<Option<Self>> {
        let (payload, digest) = match (payload, digest) {
            (Some(payload), Some(digest)) => (payload, digest),
            (None, None) => return Ok(None),
            _ => return Err(INVALID_FROZEN),
        };
        if payload.len() > MAX_FROZEN_POLICY
            || digest_parts(&[b"frozen-policy:v1", payload.as_bytes()]) != digest
        {
            return Err(INVALID_FROZEN);
        }
        let policy: Self = serde_json::from_str(payload).map_err(|_| INVALID_FROZEN)?;
        if policy.version != VERSION || policy.admitted_at_ms < 0 {
            return Err(INVALID_FROZEN);
        }
        Ok(Some(policy))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoOptions {
    extended_tests: Option<bool>,
}

fn repo_options(tree: &Path, scope: &Scope) -> Result<Option<bool>> {
    let Some(entry) = scope.manifest.iter().find(|entry| {
        entry.path.as_deref() == Some(REPO_FILE) && entry.reason.is_none()
    }) else {
        return Ok(None);
    };
    if entry.size.is_none_or(|size| size > MAX_REPO_POLICY) {
        return Err(INVALID_REPO);
    }
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(tree.join(REPO_FILE)).map_err(|_| INVALID_REPO)?;
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return Err(INVALID_REPO);
    }
    let mut bytes = Vec::new();
    file.take((MAX_REPO_POLICY + 1) as u64).read_to_end(&mut bytes).map_err(|_| INVALID_REPO)?;
    if entry.size != Some(bytes.len())
        || entry.sha256.as_deref() != Some(crate::hex(&Sha256::digest(&bytes)).as_str())
    {
        return Err(INVALID_REPO);
    }
    serde_json::from_slice::<RepoOptions>(&bytes)
        .map(|options| options.extended_tests).map_err(|_| INVALID_REPO)
}

pub(crate) fn now_ms() -> Result<i64> {
    #[cfg(feature = "phase02-fixture")]
    if let Some(value) = std::env::var_os("QTK_PHASE04_FIXTURE_ADMISSION_MS") {
        return value.to_str().and_then(|value| value.parse().ok())
            .filter(|value| *value >= 0).ok_or(Error("fixture_clock"));
    }
    SystemTime::now().duration_since(UNIX_EPOCH).ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .ok_or(Error("clock_unavailable"))
}

pub(crate) fn requested_profile(profile: &str) -> Result<Option<bool>> {
    match profile {
        "python" | "default" => Ok(None),
        "standard" => Ok(Some(false)),
        "extended" => Ok(Some(true)),
        _ => Err(Error("invalid_run_profile")),
    }
}

pub(crate) fn resolve(
    tree: &Path,
    scope: &Scope,
    floor: &OwnerSettings,
    floor_source: PolicySource,
    project: Option<&OwnerSettings>,
    request: Option<bool>,
    admitted_at_ms: i64,
) -> Result<FrozenPolicy> {
    resolve_layers(tree, scope, std::iter::once((floor, floor_source))
        .chain(project.map(|settings| (settings, PolicySource::Project))), request, admitted_at_ms)
}

pub(crate) fn resolve_layers<'a>(
    tree: &Path, scope: &Scope,
    layers: impl IntoIterator<Item = (&'a OwnerSettings, PolicySource)>,
    request: Option<bool>, admitted_at_ms: i64,
) -> Result<FrozenPolicy> {
    let mut effective = trusted(layers, admitted_at_ms);
    let repository = repo_options(tree, scope)?;
    if !effective.extended_tests.value {
        if let Some(value) = repository {
            effective.extended_tests = decision(value, PolicySource::Repository);
        }
        if let Some(value) = request {
            effective.extended_tests = decision(value, PolicySource::Request);
        }
    }
    let scan = serde_json::to_vec(&(
        &effective.required_checks, &effective.extended_tests, &effective.vulnerability_iac,
        &effective.freshness_policy, &effective.advisory_suppressions,
    )).map_err(|_| INVALID_FROZEN)?;
    let assessment = serde_json::to_vec(&(
        &effective.component_roots, &effective.assessment_exclusions, &effective.advisory_suppressions,
    )).map_err(|_| INVALID_FROZEN)?;
    effective.scan_digest = digest_parts(&[b"scan-policy:v1", &scan]);
    effective.assessment_digest = digest_parts(&[b"assessment-policy:v1", &assessment]);
    Ok(effective)
}

pub(crate) fn trusted<'a>(
    layers: impl IntoIterator<Item = (&'a OwnerSettings, PolicySource)>, admitted_at_ms: i64,
) -> FrozenPolicy {
    let mut effective = FrozenPolicy {
        version: VERSION,
        scan_digest: String::new(),
        assessment_digest: String::new(),
        admitted_at_ms,
        freshness_policy: FRESHNESS_VERSION.into(),
        security_data: None,
        required_checks: DEFAULT_REQUIRED.iter().map(|&name| (name.into(), PolicySource::Default)).collect(),
        extended_tests: decision(false, PolicySource::Default),
        vulnerability_iac: decision(false, PolicySource::Default),
        component_roots: BTreeMap::new(),
        assessment_exclusions: BTreeMap::new(),
        advisory_suppressions: BTreeMap::new(),
    };
    for (settings, source) in layers {
        for check in &settings.required_checks {
            effective.required_checks.entry(check.clone()).or_insert(source);
        }
        if !effective.extended_tests.value && let Some(value) = settings.extended_tests {
            effective.extended_tests = decision(value, source);
        }
        if settings.vulnerability_iac == Some(true) || settings.required_checks.contains("trivy") {
            effective.vulnerability_iac = decision(true, source);
        } else if settings.vulnerability_iac == Some(false) && !effective.vulnerability_iac.value {
            effective.vulnerability_iac = decision(false, source);
        }
        for (root, &required) in &settings.component_roots {
            if required || !effective.component_roots.get(root).is_some_and(|item| item.value) {
                effective.component_roots.insert(root.clone(), decision(required, source));
            }
        }
        effective.assessment_exclusions.extend(settings.assessment_exclusions.iter()
            .map(|(key, value)| (key.clone(), decision(value.clone(), source))));
        effective.advisory_suppressions.extend(settings.advisory_suppressions.iter()
            .map(|(key, value)| (key.clone(), decision(value.clone(), source))));
    }
    effective
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freeze_keeps_floor_and_proves_exact_admission_time() {
        let floor = OwnerSettings {
            required_checks: BTreeSet::from(["trivy".into()]),
            extended_tests: Some(true),
            vulnerability_iac: Some(true),
            component_roots: BTreeMap::from([("trusted".into(), true)]),
            ..Default::default()
        };
        let project = OwnerSettings {
            extended_tests: Some(false),
            vulnerability_iac: Some(false),
            component_roots: BTreeMap::from([("trusted".into(), false)]),
            ..Default::default()
        };
        let scope = Scope {
            language: "mixed".into(),
            analyzed_files: 0,
            analyzed_bytes: 0,
            exclusions: BTreeMap::new(),
            manifest_version: 2,
            manifest: Vec::new(),
        };
        let at = |time| resolve(
            Path::new("/"), &scope, &floor, PolicySource::Server, Some(&project), Some(false), time,
        ).unwrap();
        let before = at(100);
        let after = at(200);
        assert!(before.vulnerability_iac.value);
        assert_eq!(before.required_checks["trivy"], PolicySource::Server);
        assert_eq!(before.component_roots["trusted"], decision(true, PolicySource::Server));
        assert_eq!(before.extended_tests, decision(true, PolicySource::Server));
        assert_eq!(before.identity("same workspace"), after.identity("same workspace"));
        let (payload, digest) = before.encode().unwrap();
        assert_eq!(FrozenPolicy::decode(Some(&payload), Some(&digest)).unwrap(), Some(before));
        assert!(FrozenPolicy::decode(Some(&after.encode().unwrap().0), Some(&digest)).is_err());
        assert!(FrozenPolicy::decode(Some(&payload), None).is_err());
        assert_eq!(FrozenPolicy::decode(None, None).unwrap(), None);
    }
}
