//! Project only safe evidence from pinned, network-isolated security scanners.

use super::{outcome, structural_finding, verify_copy, verify_sized_copy};
use crate::{
    CapabilityEvidence, DependencyEvidence, Error, Finding, FindingCategory, Location, Result, Runtime, Snapshot,
    ToolOutcome,
    execution::{self, Scratch},
    findings::RetainedFindings, policy::FrozenPolicy,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const GITLEAKS_SHA: &str = "88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509";
// Byte positions in the exact pinned Linux binary and its embedded upstream policy.
const GITLEAKS_EMBED_OFFSET: u64 = 10_880_384;
const GITLEAKS_EMBED_LENGTH: usize = 97_731;
const GITLEAKS_EMBED_SHA: &str = "e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf";
const GITLEAKS_GLOBAL_PATHS: std::ops::Range<usize> = 959..2_325;
const GITLEAKS_POLICY_SHA: &str = "9e66540bf992931a74bf926200494b6b9ac333b6b7d4e1abe71f2e529422d97a";
const TRIVY_SHA: &str = "6a972c69606c7b3ea4c6bdcc6fc9332ea9ad38381624310c1e85cc77345909f3";
const TRIVY_CONFIG: &[u8] = b"{}\n";
const DB_FILE_SHA: &str = "f4bd5852164d046530373ad0b66a42c447f9e9393adaa6e7b75fa432b863f889";
const DB_METADATA_SHA: &str = "c01dbc73ed3836d52e232bfe4f86f1fa4b9e34cdbd42ee4961f55ffd1a59d19f";
const FRESHNESS_POLICY: &str = "phase04-fixture-v1";
const DATA_UNAVAILABLE: Error = Error("security_data_unavailable");
const DATA_INTEGRITY: Error = Error("security_data_integrity");
const DATA_EXPIRED: Error = Error("security_data_outside_validity");
const DATA_CHANGED: Error = Error("security_data_changed");
const DATA_UNSUPPORTED: Error = Error("security_scope_unverified");
const SECRET_UNSUPPORTED: Error = Error("secret_scope_unverified");
const INVALID: Error = Error("invalid_analyzer_output");
const EXECUTION: Error = Error("analyzer_execution_failed");
pub(super) const VERSIONS: [(&str, &str, &str); 2] = [
    ("gitleaks", "8.30.1", "gitleaks-json/2"),
    ("trivy", "0.76.2", "trivy-json/2"),
];
pub(super) const ARTIFACT_IDENTITY: [&[u8]; 4] = [
    GITLEAKS_SHA.as_bytes(), GITLEAKS_POLICY_SHA.as_bytes(), TRIVY_SHA.as_bytes(), TRIVY_CONFIG,
];

#[derive(Clone, Copy)]
pub(super) struct Dataset {
    key: &'static str,
    capability: &'static str,
    format: &'static str,
    scanner: &'static str,
    class: &'static str,
    report_type: &'static str,
    pub(super) manifest: &'static str,
    layer: &'static str,
    source: &'static str,
    as_of: &'static str,
    valid_from_ms: i64,
    max_age_seconds: i64,
}

pub(super) const DB: Dataset = Dataset {
    key: "db", capability: "dependency", format: "nodejs", scanner: "vuln",
    class: "lang-pkgs", report_type: "npm",
    manifest: "8574c52f3682a2c39abe5f706e4e5d4d5a0d4e084746777b882c2239c6e82d61",
    layer: "46d3d658f12e2294c3ea9280368be03bab98b620b98aa8dab910e403a24e0350",
    source: "ghcr.io/aquasecurity/trivy-db",
    as_of: "2026-11-23T07:04:04.632673631Z", valid_from_ms: 1_795_417_444_633,
    max_age_seconds: 172_800,
};

pub(super) const CHECKS: Dataset = Dataset {
    key: "checks", capability: "iac", format: "iac", scanner: "misconfig",
    class: "config", report_type: "kubernetes",
    manifest: "b0e12d009b01dcc8ca2ebbc199b9caf3922491978d21c17b61c1d7f6dc75220b",
    layer: "4bf8ba41d342b378e63707561806d7784373ddd6cc04fdaf085ec7f38a19ec9d",
    source: "ghcr.io/aquasecurity/trivy-checks",
    as_of: "2026-10-14T08:54:44Z", valid_from_ms: 1_791_968_084_000,
    max_age_seconds: 7_776_000,
};

pub(super) fn cache_data_identity() -> String {
    crate::digest_parts(&[
        b"trivy-datasets:v1", DB.manifest.as_bytes(), DB.layer.as_bytes(),
        DB_FILE_SHA.as_bytes(), DB_METADATA_SHA.as_bytes(), CHECKS.manifest.as_bytes(),
        CHECKS.layer.as_bytes(), FRESHNESS_POLICY.as_bytes(),
    ])
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DatasetPins {
    manifest_sha256: String,
    layer_sha256: String,
    as_of: String,
    valid_from_ms: i64,
    db_file_sha256: Option<String>,
    db_metadata_sha256: Option<String>,
}

fn sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte|
        byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl DatasetPins {
    fn identity(&self) -> String {
        crate::digest_parts(&[
            b"trivy-dataset-pins:v1", self.manifest_sha256.as_bytes(), self.layer_sha256.as_bytes(),
            self.as_of.as_bytes(), &self.valid_from_ms.to_le_bytes(),
            self.db_file_sha256.as_deref().unwrap_or("").as_bytes(),
            self.db_metadata_sha256.as_deref().unwrap_or("").as_bytes(),
        ])
    }
}

pub(super) fn data_pins(tool_dir: &Path) -> BTreeMap<String, String> {
    let installation = tool_dir.join("security");
    [DB, CHECKS].into_iter().map(|data| {
        let identity = match data.installed_pins(&installation) {
            Ok(pins) => pins.identity(),
            Err(error) if error.0 == DATA_UNAVAILABLE.0 => "unavailable".into(),
            Err(_) => "integrity_failed".into(),
        };
        (data.key.into(), identity)
    }).collect()
}

pub(super) fn verify_cached_installation(
    tool: &ToolOutcome, policy: &FrozenPolicy, runtime: &Runtime<'_>,
) -> Result<()> {
    for data in [DB, CHECKS] {
        let applicable = tool.capability_evidence.iter().any(|cell|
            cell.capability == data.capability && cell.eligible != 0);
        if !applicable {
            continue;
        }
        let installation = runtime.workspace.tool_dir.join("security");
        let pins = data.admitted_pins(&installation, policy)?;
        if !data.fresh(&pins, policy) {
            return Err(DATA_EXPIRED);
        }
        let mut expected = outcome(VERSIONS[1].0, VERSIONS[1].1, VERSIONS[1].2);
        data.provenance(&mut expected, Some(&pins), "verified");
        if !expected.provenance.iter().all(|(key, value)| tool.provenance.get(key) == Some(value)) {
            return Err(DATA_INTEGRITY);
        }
        let bundle = installation.join("bundles").join(data.key);
        let verify = |path: &Path, digest, limit| {
            super::verify_file(path, digest, runtime.stop, limit, std::io::sink()).map_err(data_error)
        };
        verify(&installation.join("trivy"), TRIVY_SHA, 256 << 20)?;
        verify(&bundle.join("manifest.json"), &pins.manifest_sha256, 1 << 20)?;
        if let (Some(meta), Some(db)) = (&pins.db_metadata_sha256, &pins.db_file_sha256) {
            verify(&bundle.join("db/metadata.json"), meta, 1 << 20)?;
            verify(&bundle.join("db/trivy.db"), db, 2 << 30)?;
        } else {
            verify(&bundle.join("layer.tar.gz"), &pins.layer_sha256, 32 << 20)?;
        }
    }
    Ok(())
}

impl Dataset {
    fn fixture_pins(self) -> DatasetPins {
        DatasetPins {
            manifest_sha256: self.manifest.into(),
            layer_sha256: self.layer.into(),
            as_of: self.as_of.into(),
            valid_from_ms: self.valid_from_ms,
            db_file_sha256: (self.key == "db").then(|| DB_FILE_SHA.into()),
            db_metadata_sha256: (self.key == "db").then(|| DB_METADATA_SHA.into()),
        }
    }

    fn installed_pins(self, installation: &Path) -> Result<DatasetPins> {
        let bundle = installation.join("bundles").join(self.key);
        let metadata = fs::symlink_metadata(bundle.join("manifest.json")).map_err(|_| DATA_UNAVAILABLE)?;
        if !metadata.is_file() || metadata.len() > 1 << 20 { return Err(DATA_INTEGRITY); }
        let file = match OpenOptions::new().read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(bundle.join("dataset.json"))
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(self.fixture_pins()),
            Err(_) => return Err(DATA_INTEGRITY),
        };
        let metadata = file.metadata().map_err(|_| DATA_INTEGRITY)?;
        if !metadata.is_file() || metadata.len() > 4_096 { return Err(DATA_INTEGRITY); }
        let mut bytes = Vec::new();
        file.take(4_097).read_to_end(&mut bytes).map_err(|_| DATA_INTEGRITY)?;
        if bytes.len() > 4_096 { return Err(DATA_INTEGRITY); }
        let pins: DatasetPins = serde_json::from_slice(&bytes).map_err(|_| DATA_INTEGRITY)?;
        let db_pins_valid = match (&pins.db_file_sha256, &pins.db_metadata_sha256) {
            (Some(db), Some(metadata)) => self.key == "db" && sha256(db) && sha256(metadata),
            (None, None) => self.key == "checks",
            _ => false,
        };
        if !db_pins_valid || !sha256(&pins.manifest_sha256) || !sha256(&pins.layer_sha256)
            || !(0..=253_402_214_400_000).contains(&pins.valid_from_ms)
            || !(20..=35).contains(&pins.as_of.len()) || !pins.as_of.ends_with('Z')
            || !pins.as_of.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'-' | b'T' | b':' | b'.' | b'Z'))
        {
            return Err(DATA_INTEGRITY);
        }
        Ok(pins)
    }

    fn admitted_pins(self, installation: &Path, policy: &FrozenPolicy) -> Result<DatasetPins> {
        let expected = match &policy.security_data {
            Some(pins) => match pins.get(self.key).map(String::as_str) {
                Some("unavailable") => return Err(DATA_UNAVAILABLE),
                Some("integrity_failed") | None => return Err(DATA_INTEGRITY),
                Some(identity) => identity.to_owned(),
            },
            None => self.fixture_pins().identity(),
        };
        let pins = self.installed_pins(installation)?;
        if pins.identity() != expected { return Err(DATA_CHANGED); }
        Ok(pins)
    }

    fn expires_at_ms(self, pins: &DatasetPins) -> i64 {
        pins.valid_from_ms + self.max_age_seconds * 1_000
    }

    fn fresh(self, pins: &DatasetPins, policy: &FrozenPolicy) -> bool {
        policy.freshness_policy == FRESHNESS_POLICY
            && (pins.valid_from_ms..self.expires_at_ms(pins)).contains(&policy.admitted_at_ms)
    }

    fn admits(self, path: &str) -> bool {
        let name = path.rsplit('/').next().unwrap_or(path);
        if self.key == "db" {
            name == "package-lock.json"
        } else {
            !name.starts_with('.')
                && Path::new(name).extension().is_some_and(|extension| extension == "yaml" || extension == "yml")
        }
    }

    fn provenance(self, tool: &mut ToolOutcome, pins: Option<&DatasetPins>, status: &str) {
        tool.provenance.insert(format!("{}_status", self.key), status.into());
        let Some(pins) = pins else { return };
        for (field, value) in [
            ("manifest_sha256", pins.manifest_sha256.clone()),
            ("layer_sha256", pins.layer_sha256.clone()),
            ("source", self.source.into()),
            ("as_of", pins.as_of.clone()),
            ("valid_from_ms", pins.valid_from_ms.to_string()),
            ("expires_at_ms", self.expires_at_ms(pins).to_string()),
            ("installation_sha256", pins.identity()),
        ] {
            tool.provenance.insert(format!("{}_{field}", self.key), value);
        }
    }
}

pub(super) fn check_gitleaks(runtime: &Runtime<'_>) -> Result<()> {
    let scratch = Scratch::new(&runtime.workspace.state_dir)?;
    let binary = scratch.path().join("gitleaks");
    gitleaks_binary(&binary, runtime)?;
    gitleaks_policy(&binary).map(drop)
}

fn gitleaks_binary(destination: &Path, runtime: &Runtime<'_>) -> Result<()> {
    verify_copy(
        &runtime.workspace.tool_dir.join("gitleaks"), destination,
        GITLEAKS_SHA, true, runtime.stop,
    )
}

fn gitleaks_policy(binary: &Path) -> Result<Vec<u8>> {
    let mut file = File::open(binary).map_err(|_| Error("tool_integrity"))?;
    let mut upstream = vec![0; GITLEAKS_EMBED_LENGTH];
    file.seek(SeekFrom::Start(GITLEAKS_EMBED_OFFSET))
        .and_then(|_| file.read_exact(&mut upstream))
        .map_err(|_| Error("tool_integrity"))?;
    if crate::hex(&Sha256::digest(&upstream)) != GITLEAKS_EMBED_SHA {
        return Err(Error("tool_integrity"));
    }
    // Preserve every rule and content allowlist. The global path list prevents
    // the pinned scanner from reading files the snapshot explicitly admitted.
    upstream.drain(GITLEAKS_GLOBAL_PATHS);
    if crate::hex(&Sha256::digest(&upstream)) != GITLEAKS_POLICY_SHA {
        return Err(Error("tool_integrity"));
    }
    Ok(upstream)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Leak {
    #[serde(rename = "RuleID")]
    rule: String,
    file: String,
    start_line: u32,
    start_column: u32,
    end_line: u32,
    end_column: u32,
}

fn admitted_paths(snapshot: &Snapshot) -> impl Iterator<Item = &str> {
    snapshot.scope.manifest.iter()
        .filter(|entry| entry.reason.is_none())
        .filter_map(|entry| entry.path.as_deref())
}

pub(super) fn secrets(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    retained: &mut RetainedFindings<'_>,
) -> (ToolOutcome, BTreeSet<String>) {
    let (name, version, parser) = VERSIONS[0];
    let mut tool = outcome(name, version, parser);
    let paths: BTreeSet<_> = admitted_paths(snapshot).collect();
    let report = if paths.is_empty() {
        tool.status = "not_applicable".into();
        Ok((Vec::new(), BTreeSet::new()))
    } else {
        tool.provenance.extend([
            ("binary_sha256".into(), GITLEAKS_SHA.into()),
            ("config_sha256".into(), GITLEAKS_POLICY_SHA.into()),
        ]);
        run_gitleaks(snapshot.stage(), runtime, &tool, &paths)
    };
    let mut evidence = cell("secret", name, None, paths.len());
    let mut verified_clean = BTreeSet::new();
    match report {
        Ok((rows, checked)) => {
            evidence.hard_facts.insert("secret_count".into(), rows.len() as u64);
            if !paths.is_empty() {
                tool.status = if rows.is_empty() { "clean" } else { "findings" }.into();
                tool.checked_paths.extend(checked.iter().cloned());
                evidence.status = "completed".into();
                evidence.checked = tool.checked_paths.len();
                evidence.omitted -= evidence.checked;
                if evidence.omitted != 0 {
                    evidence.status = if evidence.checked == 0 { "unavailable" } else { "partial" }.into();
                    evidence.reason = Some(SECRET_UNSUPPORTED.0.into());
                    tool.status = "incomplete".into();
                    tool.reason = evidence.reason.clone();
                    tool.issues.extend(paths.into_iter().filter(|path| !checked.contains(*path))
                        .map(|path| (path.to_owned(), SECRET_UNSUPPORTED.0.into())));
                }
            }
            verified_clean = checked;
            for row in rows {
                verified_clean.remove(&row.path);
                retained.push(row);
            }
        }
        Err(error) => {
            evidence.status = error_status(error).into();
            evidence.reason = Some(error.0.into());
            tool.reason = evidence.reason.clone();
        }
    }
    tool.capability_evidence.push(evidence);
    (tool, verified_clean)
}

fn cell(capability: &str, tool: &str, format: Option<&str>, eligible: usize) -> CapabilityEvidence {
    CapabilityEvidence {
        capability: capability.into(),
        tool: tool.into(),
        format: format.map(str::to_owned),
        status: "not_applicable".into(),
        reason: None,
        eligible,
        checked: 0,
        omitted: eligible,
        files: BTreeMap::new(),
        hard_facts: BTreeMap::new(),
    }
}

fn error_status(error: Error) -> &'static str {
    match error.0 {
        "cancelled" => "cancelled",
        "tool_timeout" => "timed_out",
        "tool_unavailable" | "tool_integrity" | "boundary_unavailable"
        | "security_data_unavailable" | "security_data_integrity" | "security_data_outside_validity"
        | "security_data_changed" => {
            "unavailable"
        }
        _ => "failed",
    }
}

fn run_gitleaks(
    stage: &Path,
    runtime: &Runtime<'_>,
    tool: &ToolOutcome,
    paths: &BTreeSet<&str>,
) -> Result<(Vec<Finding>, BTreeSet<String>)> {
    let scratch = Scratch::new(&runtime.workspace.state_dir)?;
    let binary = scratch.path().join("gitleaks");
    gitleaks_binary(&binary, runtime)?;
    let config = scratch.path().join("trusted.toml");
    let ignore = scratch.path().join("empty.ignore");
    fs::write(&config, gitleaks_policy(&binary)?).map_err(|_| Error("scratch_unavailable"))?;
    fs::write(&ignore, []).map_err(|_| Error("scratch_unavailable"))?;
    let has_ignore = paths.contains(".gitleaksignore");
    let scan = |target| {
        let mut command = execution::sandbox();
        command.args(["--ro-bind"]).arg(&binary).arg("/tool/gitleaks")
            .args(["--ro-bind"]).arg(&config).arg("/tool/trusted.toml")
            .args(["--ro-bind"]).arg(&ignore).arg("/tool/empty.ignore")
            .args(["--ro-bind"]).arg(stage).arg("/snapshot");
        // Directory mode also loads the source's ignore file despite an explicit
        // ignore flag. Scan its actual bytes separately as a file, never as policy.
        if target == "." && has_ignore {
            command.args(["--ro-bind"]).arg(&ignore).arg("/snapshot/.gitleaksignore");
        }
        command.args([
            "--chdir", "/snapshot", "--", "/tool/gitleaks", "dir",
            "--config", "/tool/trusted.toml", "--gitleaks-ignore-path", "/tool/empty.ignore",
            "--ignore-gitleaks-allow", "--redact=100", "--exit-code=10",
            "--report-format=json", "--report-path=-", "--no-banner", "--no-color",
            "--log-level", "trace", target,
        ]);
        let output = execution::run_tool(command, &[], runtime.stop)?;
        let Some(code @ (0 | 10)) = output.status.code() else { return Err(EXECUTION) };
        let rows: Vec<Leak> = serde_json::from_slice(&output.stdout).map_err(|_| INVALID)?;
        if (code == 0) != rows.is_empty() {
            return Err(INVALID);
        }
        Ok((normalize_secrets(rows, tool, paths)?, gitleaks_checked(&output.stderr, paths)?))
    };
    let (mut rows, mut checked) = scan(".")?;
    if has_ignore && let Ok((ignored, observed)) = scan(".gitleaksignore") {
        rows.extend(ignored);
        checked.extend(observed);
    }
    Ok((rows, checked))
}

fn gitleaks_checked(stderr: &[u8], paths: &BTreeSet<&str>) -> Result<BTreeSet<String>> {
    let stderr = std::str::from_utf8(stderr).map_err(|_| INVALID)?;
    let mut scanned = BTreeSet::new();
    let mut skipped = BTreeSet::new();
    for line in stderr.lines() {
        // The pinned scanner emits one trace entry before opening each input,
        // then an explicit skip for file-format, archive and open failures.
        let Some((_, event)) = line.split_once(' ') else { continue };
        let (level, event) = event.split_once(' ').unwrap_or((event, ""));
        if level == "WRN" && event.strip_prefix("leaks found: ").is_some_and(|count|
            !count.is_empty() && count.bytes().all(|byte| byte.is_ascii_digit()))
        {
            continue;
        }
        let Some((message, raw_path)) = event.split_once(" path=") else {
            if matches!(level, "WRN" | "ERR" | "FTL") { return Err(EXECUTION); }
            continue;
        };
        let observed = level == "TRC" && message == "scanning path";
        let omitted = message.starts_with("skipping file") || message.starts_with("skipping archive")
            || message.starts_with("skipping binary file") || matches!(level, "WRN" | "ERR" | "FTL");
        if !observed && !omitted { continue; }
        let path = if raw_path.starts_with('"') {
            serde_json::from_str::<String>(raw_path).map_err(|_| INVALID)?
        } else {
            raw_path.to_owned()
        };
        let path = path.strip_prefix("./").unwrap_or(&path);
        if !paths.contains(path) {
            continue;
        }
        if observed {
            scanned.insert(path.to_owned());
        } else {
            skipped.insert(path.to_owned());
        }
    }
    scanned.retain(|path| !skipped.contains(path));
    Ok(scanned)
}

fn normalize_secrets(
    rows: Vec<Leak>,
    tool: &ToolOutcome,
    paths: &BTreeSet<&str>,
) -> Result<Vec<Finding>> {
    // Gitleaks redacts its own output as well. Only these fields cross the adapter.
    rows.into_iter()
        .map(|row| {
            let path = row.file.strip_prefix("./").unwrap_or(&row.file);
            let start = [row.start_line, row.start_column];
            let end = [row.end_line, row.end_column];
            if !paths.contains(path) || !rule_id(&row.rule) || start.contains(&0)
                || end.contains(&0) || end < start
            {
                return Err(INVALID);
            }
            let mut finding = structural_finding(
                tool, &row.rule, "A pinned secret rule matched this location.".into(),
                Location { path: path.into(), start, end }, Vec::new(), BTreeMap::new(),
            );
            finding.category = FindingCategory::Secret;
            finding.severity = "critical".into();
            finding.severity_reason = "Secret matches are security blockers.".into();
            Ok(finding)
        })
        .collect()
}

fn rule_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 96
        && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

pub(super) fn trivy(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    retained: &mut RetainedFindings<'_>,
    policy: Option<&FrozenPolicy>,
    public_dependency_paths: &BTreeSet<String>,
) -> ToolOutcome {
    let (name, version, parser) = VERSIONS[1];
    let mut tool = outcome(name, version, parser);
    let enabled = policy.filter(|policy| policy.vulnerability_iac.value);
    let mut found = false;
    let mut incomplete = false;
    for data in [DB, CHECKS] {
        let paths: BTreeSet<_> = admitted_paths(snapshot).filter(|path| data.admits(path)).collect();
        let mut evidence = cell(data.capability, name, Some(data.format), paths.len());
        if let Some(policy) = enabled {
            if !paths.is_empty() {
                tool.provenance.extend([
                    ("binary_sha256".into(), TRIVY_SHA.into()),
                    ("freshness_policy".into(), FRESHNESS_POLICY.into()),
                    ("signature_status".into(), "not_verified".into()),
                ]);
                let scan = scan_trivy(snapshot, runtime, &tool, &paths, data, policy, public_dependency_paths);
                data.provenance(&mut tool, scan.pins.as_ref(), scan.data_status);
                let (checked, rows, reason) = match scan.result {
                    Ok((checked, rows, identities_withheld)) => {
                        let reason = if identities_withheld { Some(Error("dependency_identity_unverified")) }
                            else { (checked.len() != paths.len()).then_some(DATA_UNSUPPORTED) };
                        (checked, rows, reason)
                    }
                    Err(error) => (BTreeSet::new(), Vec::new(), Some(error)),
                };
                found |= !rows.is_empty();
                evidence.checked = checked.len();
                evidence.omitted -= evidence.checked;
                tool.checked_paths.extend(checked);
                for row in rows {
                    retained.push(row);
                }
                if let Some(error) = reason {
                    incomplete = true;
                    evidence.status = if evidence.checked == 0 { error_status(error) } else { "partial" }.into();
                    evidence.reason = Some(error.0.into());
                    if policy.required_checks.contains_key(name) && tool.reason.is_none() {
                        tool.reason = evidence.reason.clone();
                    }
                } else {
                    evidence.status = "completed".into();
                }
            }
        } else {
            evidence.status = "disabled".into();
        }
        tool.capability_evidence.push(evidence);
    }
    tool.status = if enabled.is_none() { "disabled" }
    else if incomplete { "incomplete" }
    else if tool.checked_paths.is_empty() { "not_applicable" }
    else if found { "findings" }
    else { "clean" }.into();
    tool
}

type TrivyEvidence = (BTreeSet<String>, Vec<Finding>, bool);

struct TrivyScan {
    data_status: &'static str,
    pins: Option<DatasetPins>,
    result: Result<TrivyEvidence>,
}

fn scan_trivy(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    tool: &ToolOutcome,
    paths: &BTreeSet<&str>,
    data: Dataset,
    policy: &FrozenPolicy,
    public_dependency_paths: &BTreeSet<String>,
) -> TrivyScan {
    let mut data_status = "unverified";
    let mut pins = None;
    let result = (|| {
        let installation = runtime.workspace.tool_dir.join("security");
        let installed = pins.insert(data.admitted_pins(&installation, policy)?);
        if !data.fresh(installed, policy) {
            data_status = "outside_validity";
            return Err(DATA_EXPIRED);
        }
        let scratch = Scratch::new(&runtime.workspace.state_dir)?;
        let binary = scratch.path().join("trivy");
        verify_sized_copy(
            &installation.join("trivy"), &binary, TRIVY_SHA, true, runtime.stop, 256 << 20,
        ).map_err(data_error)?;
        let cache = scratch.path().join("cache");
        fs::create_dir(&cache).map_err(|_| Error("scratch_unavailable"))?;
        prepare_data(&installation, &cache, &scratch, runtime, data, installed)?;
        data_status = "verified";
        let source = scratch.path().join("source");
        for path in paths {
            let target = source.join(path);
            fs::create_dir_all(target.parent().ok_or(INVALID)?).map_err(|_| Error("scratch_unavailable"))?;
            fs::copy(snapshot.stage().join(path), &target).map_err(|_| Error("scratch_unavailable"))?;
        }
        let config = scratch.path().join("trusted.yaml");
        fs::write(&config, TRIVY_CONFIG).map_err(|_| Error("scratch_unavailable"))?;
        let mut command = execution::sandbox();
        command.args(["--ro-bind"]).arg(binary).arg("/tool/trivy")
            .args(["--ro-bind"]).arg(config).arg("/tool/trusted.yaml")
            .args(["--ro-bind"]).arg(source).arg("/snapshot")
            .args(["--bind"]).arg(cache).arg("/cache")
            .args([
                "--chdir", "/snapshot", "--", "/tool/trivy", "--cache-dir", "/cache",
                "--config", "/tool/trusted.yaml", "--debug", "fs", "--scanners", data.scanner,
                "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
                "--skip-vex-repo-update", "--offline-scan", "--disable-telemetry",
                "--skip-version-check", "--no-progress", "--ignorefile", "",
                "--format", "json", "--exit-code", "10",
            ]);
        if data.key == "db" {
            command.arg("--list-all-pkgs");
        } else {
            command.args(["--misconfig-scanners", "kubernetes", "--include-non-failures"]);
        }
        command.arg(".");
        let output = execution::run_tool(command, &[], runtime.stop)?;
        let Some(code @ (0 | 10)) = output.status.code() else { return Err(EXECUTION) };
        if data.key == "checks" && (!contains(&output.stderr, b"Checks successfully loaded from disk")
            || contains(&output.stderr, b"Falling back to embedded checks"))
        {
            data_status = "unverified";
            return Err(DATA_INTEGRITY);
        }
        let evidence = parse_trivy(&output.stdout, tool, paths, data, public_dependency_paths)?;
        if (code == 0) != evidence.1.is_empty() {
            return Err(INVALID);
        }
        Ok(evidence)
    })();
    if let Err(error) = result {
        if data_status == "unverified" {
            data_status = match error.0 {
                "security_data_unavailable" => "unavailable",
                "security_data_integrity" => "integrity_failed",
                "security_data_changed" => "changed",
                _ => data_status,
            };
        }
    }
    TrivyScan { data_status, pins, result }
}

fn data_error(error: Error) -> Error {
    match error.0 {
        "tool_unavailable" => DATA_UNAVAILABLE,
        "tool_integrity" => DATA_INTEGRITY,
        _ => error,
    }
}

fn prepare_data(
    installation: &Path,
    cache: &Path,
    scratch: &Scratch,
    runtime: &Runtime<'_>,
    data: Dataset,
    pins: &DatasetPins,
) -> Result<()> {
    let bundle = installation.join("bundles").join(data.key);
    verify_sized_copy(
        &bundle.join("manifest.json"), &scratch.path().join("manifest.json"),
        &pins.manifest_sha256, false, runtime.stop, 1 << 20,
    ).map_err(data_error)?;
    if let (Some(meta), Some(db_hash)) = (&pins.db_metadata_sha256, &pins.db_file_sha256) {
        let db = cache.join("db");
        fs::create_dir(&db).map_err(|_| Error("scratch_unavailable"))?;
        for (name, sha, size) in [
            ("metadata.json", meta, 1 << 20),
            ("trivy.db", db_hash, 2 << 30),
        ] {
            verify_sized_copy(
                &bundle.join("db").join(name), &db.join(name), sha, false, runtime.stop, size,
            ).map_err(data_error)?;
        }
        return Ok(());
    }
    let archive = scratch.path().join("layer.tar.gz");
    verify_sized_copy(
        &bundle.join("layer.tar.gz"), &archive, &pins.layer_sha256, false, runtime.stop, 32 << 20,
    ).map_err(data_error)?;
    let policy = cache.join("policy/content");
    fs::create_dir_all(&policy).map_err(|_| Error("scratch_unavailable"))?;
    let tar = Path::new("/usr/bin/tar");
    let gzip = Path::new("/usr/bin/gzip");
    let mut command = execution::sandbox();
    execution::mount_runtime(&mut command, &[tar, gzip], runtime.stop)?;
    command.args(["--ro-bind", "/usr/bin/tar", "/usr/bin/tar", "--ro-bind", "/usr/bin/gzip", "/usr/bin/gzip"])
        .arg("--ro-bind").arg(archive).arg("/bundle")
        .arg("--bind").arg(policy).arg("/policy")
        .args(["--", "/usr/bin/tar", "--extract", "--gzip", "--file", "/bundle",
               "--directory", "/policy", "--no-same-owner", "--no-same-permissions"]);
    let output = execution::run_tool(command, &[], runtime.stop)?;
    if !output.status.success() { return Err(DATA_INTEGRITY); }
    Ok(())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|part| part == needle)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyReport {
    schema_version: u32,
    artifact_type: String,
    results: Option<Vec<TrivyTarget>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyTarget {
    target: String,
    class: String,
    #[serde(rename = "Type")]
    report_type: String,
    vulnerabilities: Option<Vec<Vulnerability>>,
    misconfigurations: Option<Vec<Misconfiguration>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Vulnerability {
    #[serde(rename = "VulnerabilityID")]
    id: String,
    severity: String,
    pkg_name: String,
    installed_version: String,
    #[serde(default)]
    fixed_version: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Misconfiguration {
    #[serde(rename = "ID")]
    id: String,
    severity: String,
    status: String,
    cause_metadata: Option<Cause>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Cause {
    start_line: u32,
    end_line: u32,
}

fn parse_trivy(
    output: &[u8],
    tool: &ToolOutcome,
    paths: &BTreeSet<&str>,
    data: Dataset,
    public_dependency_paths: &BTreeSet<String>,
) -> Result<TrivyEvidence> {
    let report: TrivyReport = serde_json::from_slice(output).map_err(|_| INVALID)?;
    if report.schema_version != 2 || report.artifact_type != "filesystem" {
        return Err(INVALID);
    }
    let mut checked = BTreeSet::new();
    let mut findings = Vec::new();
    let mut identities_withheld = false;
    for target in report.results.unwrap_or_default() {
        let path = target.target.strip_prefix("./").unwrap_or(&target.target);
        if !paths.contains(path) || target.class != data.class || target.report_type != data.report_type
            || !checked.insert(path.into())
        {
            return Err(INVALID);
        }
        let mut withheld_rules = BTreeSet::new();
        let mut dependency_fingerprints = BTreeSet::new();
        for row in target.vulnerabilities.unwrap_or_default() {
            if data.key != "db" || !vulnerability_id(&row.id) { return Err(INVALID); }
            let mut finding = security_finding(
                tool, &row.id, &row.severity, path, FindingCategory::Dependency, None,
            )?;
            if !public_dependency_paths.contains(path) {
                identities_withheld = true;
                if withheld_rules.insert(row.id) { findings.push(finding); }
                continue;
            }
            if !package_name(&row.pkg_name) || !package_version(&row.installed_version) {
                return Err(INVALID);
            }
            let fixed_version = (!row.fixed_version.is_empty()
                && row.fixed_version.split(", ").all(package_version)
                && row.fixed_version.len() <= 256).then_some(row.fixed_version);
            finding.fingerprint = crate::digest_parts(&[
                b"dependency-finding:v2", row.id.as_bytes(), path.as_bytes(),
                row.pkg_name.as_bytes(), row.installed_version.as_bytes(),
            ]);
            finding.fingerprint_version = 2;
            finding.dependency = Some(DependencyEvidence {
                name: row.pkg_name, installed_version: row.installed_version, fixed_version,
            });
            if dependency_fingerprints.insert(finding.fingerprint.clone()) {
                findings.push(finding);
            }
        }
        if !withheld_rules.is_empty() { checked.remove(path); }
        for row in target.misconfigurations.unwrap_or_default() {
            if data.key != "checks" { return Err(INVALID); }
            match row.status.as_str() {
                "PASS" => {}
                "FAIL" if row.id.strip_prefix("KSV-").or_else(|| row.id.strip_prefix("KCV-")).is_some_and(|number| {
                    number.len() == 4 && number.bytes().all(|byte| byte.is_ascii_digit())
                }) => findings.push(security_finding(
                    tool, &row.id, &row.severity, path, FindingCategory::Iac, row.cause_metadata,
                )?),
                _ => return Err(INVALID),
            }
        }
    }
    Ok((checked, findings, identities_withheld))
}

fn package_name(value: &str) -> bool {
    let name = |part: &str| !part.is_empty() && part.bytes().all(|byte|
        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'~'));
    !value.is_empty() && value.len() <= 214 && if let Some(scope) = value.strip_prefix('@') {
        scope.split_once('/').is_some_and(|(scope, package)| name(scope) && name(package))
    } else { name(value) }
}

fn package_version(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128
        && value.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'))
}

fn vulnerability_id(id: &str) -> bool {
    if let Some((year, number)) = id.strip_prefix("CVE-").and_then(|id| id.split_once('-')) {
        return year.len() == 4 && (4..=10).contains(&number.len())
            && year.bytes().chain(number.bytes()).all(|byte| byte.is_ascii_digit());
    }
    id.strip_prefix("GHSA-").is_some_and(|id| {
        let parts: Vec<_> = id.split('-').collect();
        parts.len() == 3 && parts.iter().all(|part| {
            part.len() == 4 && part.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
    })
}

fn security_finding(
    tool: &ToolOutcome,
    id: &str,
    severity: &str,
    path: &str,
    category: FindingCategory,
    cause: Option<Cause>,
) -> Result<Finding> {
    let severity = match severity {
        "CRITICAL" => "critical",
        "HIGH" => "error",
        "MEDIUM" => "warning",
        "LOW" | "UNKNOWN" => "info",
        _ => return Err(INVALID),
    };
    let (start, end) = cause.filter(|cause| cause.start_line > 0 && cause.end_line >= cause.start_line)
        .map_or((1, 1), |cause| (cause.start_line, cause.end_line));
    let reason = match category {
        FindingCategory::Dependency => "The pinned vulnerability database matched a dependency in this lockfile. Location is file-level.",
        _ => "A pinned Kubernetes configuration check failed.",
    };
    let mut finding = structural_finding(
        tool, id, reason.into(),
        Location { path: path.into(), start: [start, 1], end: [end, 1] },
        Vec::new(), BTreeMap::new(),
    );
    finding.category = category;
    finding.severity = severity.into();
    finding.severity_reason = "Normalized severity from the pinned offline scanner.".into();
    Ok(finding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn one_advisory_in_different_packages_keeps_distinct_evidence() {
        let entry = |package: &str, version: &str| json!({
            "VulnerabilityID": "CVE-2000-1234", "Severity": "HIGH",
            "PkgName": package, "InstalledVersion": version, "FixedVersion": "2.0.0",
        });
        let parse = |second: serde_json::Value, publish_identity| {
            let report = json!({
                "SchemaVersion": 2, "ArtifactType": "filesystem",
                "Results": [{"Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm",
                    "Vulnerabilities": [entry("@scope/first", "1.0.0"), second]}],
            });
            let tool = outcome("trivy", VERSIONS[1].1, VERSIONS[1].2);
            let public_paths = if publish_identity { BTreeSet::from(["package-lock.json".into()]) }
                else { BTreeSet::new() };
            parse_trivy(&serde_json::to_vec(&report).unwrap(), &tool, &BTreeSet::from(["package-lock.json"]), DB,
                &public_paths)
        };
        let (_, original, _) = parse(entry("second", "1.0.0"), true).unwrap();
        let (_, updated, _) = parse(entry("different", "1.0.0"), true).unwrap();
        assert_ne!(original[0].fingerprint, original[1].fingerprint);
        assert_eq!(original[0].fingerprint, updated[0].fingerprint);
        assert_ne!(original[1].fingerprint, updated[1].fingerprint);
        let package = original[0].dependency.as_ref().unwrap();
        assert_eq!(package.name, "@scope/first");
        assert_eq!(package.installed_version, "1.0.0");
        assert_eq!(package.fixed_version.as_deref(), Some("2.0.0"));
        assert!(parse(entry("https://private.example@another.example/package", "1.0.0"), true).is_err());
        let (checked, withheld, identity_withheld) = parse(entry("second", "1.0.0"), false).unwrap();
        assert!(identity_withheld && checked.is_empty());
        assert_eq!(withheld.len(), 1);
        assert!(withheld[0].dependency.is_none());
    }

    #[test]
    fn gitleaks_trace_preserves_path_identity_and_marks_post_open_omissions() {
        let trace = concat!(
            "2:15AM TRC scanning path path=package-lock.json\n",
            "2:15AM TRC scanning path path=\"dir/my path=note.txt\"\n",
            "2:15AM TRC scanning path path=model.zip\n",
            "2:15AM TRC skipping archive: exceeds max archive depth max_archive_depth=0 path=model.zip\n",
            "2:15AM DBG skipping file: global allowlist path=go.sum\n",
        );
        let paths = BTreeSet::from(["package-lock.json", "dir/my path=note.txt", "model.zip", "go.sum"]);
        assert_eq!(gitleaks_checked(trace.as_bytes(), &paths).unwrap(),
            BTreeSet::from(["dir/my path=note.txt".into(), "package-lock.json".into()]));
    }
}
