//! Map a trusted analyzer's output to safe and stable findings.

mod advisories;
mod clones;
mod complexity;
mod lint;
pub(crate) mod registry;
mod security;

use crate::{
    Error, Finding, FindingCategory, FindingConfidence, FindingProvenance, Location, Result,
    Runtime, Snapshot, ToolOutcome,
    digest_parts,
    execution::{self, Scratch},
    findings::{RetainedFindings, Retention},
    hex,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

pub(crate) const RUFF_SHA256: &str =
    "8fb6a01bcc4c3e610aeb445642d4dbd928889bb0aee66aad50bbf9606414757d";
const RUFF_VERSION: &str = "0.17.6";
const PARSER_VERSION: &str = "ruff-json/1";
const MAX_BINARY: u64 = 128 * 1024 * 1024;
const RUFF_ARGS: &[&str] = &[
    "check", "--isolated", "--no-cache", "--output-format", "json", "--select",
    "F401,F841,F631", "--target-version", "py311", "--ignore-noqa", "--",
];

pub(crate) type Observer<'a> = &'a dyn Fn(&'static str, Option<&ToolOutcome>);

fn observed<T>(
    observer: Observer<'_>, name: &'static str, analyze: impl FnOnce() -> T,
    tool: impl FnOnce(&T) -> &ToolOutcome,
) -> T {
    observer(name, None);
    let result = analyze();
    observer(name, Some(tool(&result)));
    result
}

pub(crate) fn run(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    findings: &mut RetainedFindings<'_>,
    policy: Option<&crate::policy::FrozenPolicy>,
    structural: &crate::sources::components::StructuralScope,
    observer: Observer<'_>,
) -> Vec<ToolOutcome> {
    let mut tools = vec![
        observed(observer, "ruff", || ruff(snapshot, runtime, findings), |tool| tool),
        observed(observer, "jscpd", || clones::analyze(snapshot, runtime, findings, structural), |tool| tool),
        observed(observer, "lizard", || complexity::analyze(snapshot, runtime, findings, structural), |tool| tool),
    ];
    tools.extend(lint::analyze(snapshot, runtime, findings, observer));
    let (secret, public_dependency_paths) = observed(
        observer, "gitleaks", || security::secrets(snapshot, runtime, findings), |result| &result.0,
    );
    tools.push(secret);
    tools.push(observed(observer, "trivy",
        || security::trivy(snapshot, runtime, findings, policy, &public_dependency_paths), |tool| tool));
    tools.push(observed(observer, "knotfox-advisories",
        || advisories::scan(snapshot, runtime, findings, policy), |tool| tool));
    for tool in &mut tools {
        if tool.capability_evidence.is_empty() {
            tool.capability_evidence = registry::evidence(tool, snapshot);
        }
    }
    tools
}

pub(crate) const TOOL_VERSIONS: [(&str, &str, &str); 3] = [
    ("ruff", RUFF_VERSION, PARSER_VERSION),
    ("jscpd", clones::VERSION, clones::PARSER),
    ("lizard", complexity::VERSION, complexity::PARSER),
];

fn tool_versions() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
    TOOL_VERSIONS.into_iter().chain(lint::VERSIONS).chain(security::VERSIONS)
        .chain([advisories::VERSION])
}

pub(crate) fn pinned_identity() -> String {
    let mut parts = vec![
        b"pinned-python-toolchain:v1".as_slice(),
        RUFF_SHA256.as_bytes(),
    ];
    for (tool, version, parser) in tool_versions() {
        parts.extend([tool.as_bytes(), version.as_bytes(), parser.as_bytes()]);
    }
    parts.extend(clones::ARTIFACT_IDENTITY);
    parts.extend(complexity::ARTIFACT_IDENTITY);
    parts.extend(lint::ARTIFACT_IDENTITY);
    parts.extend(security::ARTIFACT_IDENTITY);
    digest_parts(&parts)
}

pub(crate) fn check_installation(runtime: &Runtime<'_>) -> [(&'static str, Result<()>); 3] {
    [
        ("ruff", check_ruff(runtime)),
        ("jscpd", clones::check_installation(runtime).map(drop)),
        ("lizard", complexity::check_installation(runtime).map(drop)),
    ]
}

fn check_ruff(runtime: &Runtime<'_>) -> Result<()> {
    let scratch = Scratch::new(&runtime.workspace.state_dir)?;
    let binary = scratch.path().join("ruff");
    verify_copy(
        &runtime.workspace.tool_dir.join("ruff"),
        &binary,
        RUFF_SHA256,
        true,
        runtime.stop,
    )?;
    probe_version(&binary, RUFF_VERSION, runtime.stop)
}

pub(crate) fn cache_data_identity() -> String {
    security::cache_data_identity()
}

pub(crate) fn security_data_pins(tool_dir: &Path) -> BTreeMap<String, String> {
    security::data_pins(tool_dir)
}

pub(crate) fn cache_installation(tools: &[ToolOutcome]) -> Option<String> {
    if !tool_versions().all(|(name, _, _)| tools.iter().any(|tool| tool.tool == name))
        || !tools.iter().all(|tool| tool.reason.is_none()
            && matches!(tool.status.as_str(), "clean" | "findings" | "not_applicable" | "disabled")
            && tool_versions().any(|(name, version, parser)| (name, version, parser)
                == (tool.tool.as_str(), tool.version.as_str(), tool.parser_version.as_str())))
    {
        return None;
    }
    let identities: Vec<_> = tools.iter().map(|tool| (
        &tool.tool, &tool.version, &tool.parser_version, &tool.provenance,
    )).collect();
    let bytes = serde_json::to_vec(&identities).ok()?;
    Some(digest_parts(&[b"verified-tool-installation:v3", &bytes]))
}

pub(crate) fn verify_cached_installation(
    tools: &[ToolOutcome], policy: &crate::policy::FrozenPolicy, runtime: &Runtime<'_>,
) -> Result<()> {
    const INTEGRITY: Error = Error("tool_integrity");
    for tool in tools {
        if matches!(tool.status.as_str(), "not_applicable" | "disabled") {
            continue;
        }
        match tool.tool.as_str() {
            "ruff" => check_ruff(runtime)?,
            "jscpd" => {
                let digest = clones::check_installation(runtime)?;
                if tool.provenance.get("adapter_binary_sha256") != Some(&digest) {
                    return Err(INTEGRITY);
                }
            }
            "lizard" => {
                let version = complexity::check_installation(runtime)?;
                if tool.provenance.get("python_version") != Some(&version) {
                    return Err(INTEGRITY);
                }
                if tool.provenance.contains_key("node_sha256") {
                    let scratch = Scratch::new(&runtime.workspace.state_dir)?;
                    complexity::verify_javascript_assets(runtime, scratch.path())?;
                }
            }
            "eslint" | "shellcheck" | "hadolint" => lint::verify_cached_installation(tool, runtime)?,
            "gitleaks" => security::check_gitleaks(runtime)?,
            "trivy" => security::verify_cached_installation(tool, policy, runtime)?,
            "knotfox-advisories" => {}
            _ => return Err(INTEGRITY),
        }
    }
    Ok(())
}

pub(crate) fn parser_digest() -> String {
    let mut parts = vec![b"python-parser/report-schema:v1".as_slice()];
    for (tool, _, parser) in tool_versions() {
        parts.extend([tool.as_bytes(), parser.as_bytes()]);
    }
    digest_parts(&parts)
}

pub(crate) fn same_configuration(base: &ToolOutcome, head: &ToolOutcome) -> bool {
    if (&base.tool, &base.version, &base.parser_version)
        != (&head.tool, &head.version, &head.parser_version)
    {
        return false;
    }
    if [base, head].iter().any(|tool| tool.status == "not_applicable" && tool.checked_paths.is_empty()) {
        return true;
    }
    if base.provenance == head.provenance {
        return true;
    }
    // Lizard records the pinned Node parser only when the scope includes JS/TS.
    let js_assets = ["node_sha256", "typescript_sha256", "typescript_observer_sha256"];
    let js_active = |tool: &ToolOutcome| js_assets.iter().any(|key| tool.provenance.contains_key(*key));
    let omit_js = base.tool == "lizard" && js_active(base) != js_active(head);
    omit_js && base.provenance.iter()
        .filter(|(key, _)| !js_assets.contains(&key.as_str()))
        .eq(head.provenance.iter().filter(|(key, _)| !js_assets.contains(&key.as_str())))
}

fn probe_version(binary: &Path, expected: &str, stop: &AtomicBool) -> Result<()> {
    let output = probe_binary(binary, &["--version"], stop)?;
    let version = std::str::from_utf8(&output.stdout).map_err(|_| Error("tool_version_mismatch"))?;
    if !output.status.success() || !version.split_whitespace().any(|part| part == expected) {
        return Err(Error("tool_version_mismatch"));
    }
    Ok(())
}

fn probe_binary(binary: &Path, args: &[&str], stop: &AtomicBool) -> Result<execution::Output> {
    const TOOL: &str = "/tool/program";
    let mut command = execution::sandbox();
    execution::mount_runtime(&mut command, &[binary], stop)?;
    command
        .arg("--ro-bind")
        .arg(binary)
        .args([TOOL, "--", TOOL])
        .args(args);
    execution::run_probe(command, stop)
}

pub(crate) fn profile_digest(workspace_id: &str, limits: Retention) -> String {
    digest_parts(&[
        b"local-python:v3",
        workspace_id.as_bytes(),
        clones::CONFIG,
        complexity::POLICY,
        &(limits.max_count as u64).to_le_bytes(),
        &(limits.max_bytes as u64).to_le_bytes(),
    ])
}

pub(crate) fn toolchain_digest(tools: &[ToolOutcome]) -> String {
    let mut parts = Vec::new();
    for outcome in tools {
        parts.extend([
            outcome.tool.as_bytes(),
            outcome.version.as_bytes(),
            outcome.parser_version.as_bytes(),
        ]);
        for (key, value) in &outcome.provenance {
            parts.extend([key.as_bytes(), value.as_bytes()]);
        }
    }
    digest_parts(&parts)
}

pub(crate) fn scan_policy_digest(profile: &str) -> String {
    let mut parts = vec![b"python-scan-policy:v1".as_slice(), profile.as_bytes()];
    parts.extend(RUFF_ARGS.iter().map(|argument| argument.as_bytes()));
    parts.extend(security::ARTIFACT_IDENTITY);
    digest_parts(&parts)
}

fn outcome(tool: &str, version: &str, parser: &str) -> ToolOutcome {
    ToolOutcome {
        tool: tool.into(),
        version: version.into(),
        parser_version: parser.into(),
        status: "incomplete".into(),
        reason: None,
        metric: None,
        checked_paths: Vec::new(),
        issues: BTreeMap::new(),
        provenance: BTreeMap::new(),
        functions: Vec::new(),
        capability_evidence: Vec::new(),
    }
}

fn structural_finding(
    outcome: &ToolOutcome,
    rule: &str,
    reason: String,
    first: Location,
    related: Vec<Location>,
    measurements: BTreeMap<String, u32>,
) -> Finding {
    let locations: Vec<Vec<u8>> = std::iter::once(&first)
        .chain(&related)
        .flat_map(|side| {
            [
                side.path.as_bytes().to_vec(),
                side.start[0].to_le_bytes().to_vec(),
                side.start[1].to_le_bytes().to_vec(),
                side.end[0].to_le_bytes().to_vec(),
                side.end[1].to_le_bytes().to_vec(),
            ]
        })
        .collect();
    let mut fingerprint_parts = vec![&b"finding:v1"[..], outcome.tool.as_bytes(), rule.as_bytes()];
    fingerprint_parts.extend(locations.iter().map(Vec::as_slice));
    Finding {
        id: String::new(),
        fingerprint: digest_parts(&fingerprint_parts),
        fingerprint_version: 1,
        tool: outcome.tool.clone(),
        rule: rule.into(),
        reason,
        severity: "warning".into(),
        raw_severity: None,
        severity_reason: "Structural analysis policy.".into(),
        category: match outcome.tool.as_str() {
            "jscpd" => FindingCategory::Duplication,
            "lizard" => FindingCategory::Complexity,
            _ => FindingCategory::Lint,
        },
        confidence: FindingConfidence::Confirmed,
        path: first.path,
        start: first.start,
        end: first.end,
        related,
        measurements,
        dependency: None,
        provenance: Some(FindingProvenance {
            version: outcome.version.clone(),
            parser_version: outcome.parser_version.clone(),
        }),
    }
}

#[derive(Deserialize)]
struct RawFinding {
    code: String,
    filename: PathBuf,
    location: Coordinate,
    end_location: Coordinate,
}

#[derive(Deserialize)]
struct Coordinate {
    row: u32,
    column: u32,
}

struct RuffMetadata<'a> {
    path: &'a str,
    start: [u32; 2],
    end: [u32; 2],
    reason: Option<&'static str>,
}

impl RawFinding {
    fn metadata(&self, snapshot: &Snapshot) -> Result<RuffMetadata<'_>> {
        let path = source_path(&self.filename)?;
        let start = [self.location.row, self.location.column];
        let end = [self.end_location.row, self.end_location.column];
        if snapshot.paths.binary_search_by(|name| name.as_str().cmp(path)).is_err()
            || start.contains(&0)
            || end.contains(&0)
            || start > end
            || (start == end && self.code != "invalid-syntax")
        {
            return Err(Error("invalid_analyzer_output"));
        }
        let reason = match self.code.as_str() {
            "F401" => Some("Imported name is unused."),
            "F841" => Some("Local assignment is unused."),
            "F631" => Some("A nonempty tuple makes this assertion always true."),
            "invalid-syntax" => None,
            _ => return Err(Error("invalid_analyzer_output")),
        };
        Ok(RuffMetadata { path, start, end, reason })
    }
}

fn ruff(snapshot: &Snapshot, runtime: &Runtime<'_>, findings: &mut RetainedFindings<'_>) -> ToolOutcome {
    let mut tool = outcome("ruff", RUFF_VERSION, PARSER_VERSION);
    tool.provenance
        .insert("binary_sha256".into(), RUFF_SHA256.into());
    let before = findings.observed();
    let (status, reason) = match run_ruff(snapshot, runtime, findings) {
        Ok(invalid) => {
            tool.checked_paths.extend(
                snapshot
                    .paths
                    .iter()
                    .filter(|path| !invalid.contains(*path))
                    .cloned(),
            );
            if invalid.is_empty() {
                (if findings.observed() == before { "clean" } else { "findings" }, None)
            } else {
                tool.issues.extend(
                    invalid
                        .into_iter()
                        .map(|path| (path, "invalid_syntax".into())),
                );
                ("incomplete", Some("invalid_syntax"))
            }
        }
        Err(error) => ("incomplete", Some(error.0)),
    };
    tool.status = status.into();
    tool.reason = reason.map(str::to_owned);
    tool
}

fn run_ruff(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    findings: &mut RetainedFindings<'_>,
) -> Result<BTreeSet<String>> {
    if snapshot.paths.is_empty() {
        return Err(Error("empty_scope"));
    }
    let scratch = Scratch::new(&runtime.workspace.state_dir)?;
    let ruff = scratch.path().join("ruff");
    verify_copy(
        &runtime.workspace.tool_dir.join("ruff"),
        &ruff,
        RUFF_SHA256,
        true,
        runtime.stop,
    )?;
    let mut command = execution::sandbox();
    execution::mount_runtime(&mut command, &[&ruff], runtime.stop)?;
    command
        .arg("--ro-bind")
        .arg(&ruff)
        .arg("/tool/ruff")
        .arg("--ro-bind")
        .arg(snapshot.stage())
        .arg("/snapshot")
        .args(["--chdir", "/snapshot", "--", "/tool/ruff"])
        .args(RUFF_ARGS)
        .args(
            snapshot
                .paths
                .iter()
                .map(|path| Path::new("/snapshot").join(path)),
        );
    let output = execution::run_tool(command, &[], runtime.stop)?;
    match output.status.code() {
        Some(0 | 1) => {}
        _ => return Err(Error("analyzer_execution_failed")),
    }
    let raw: Vec<RawFinding> =
        serde_json::from_slice(&output.stdout).map_err(|_| Error("invalid_analyzer_output"))?;
    let has_raw_findings = !raw.is_empty();
    if output.status.success() == has_raw_findings {
        return Err(Error("invalid_analyzer_output"));
    }
    // Validate the entire bounded response before admitting any findings from it.
    for finding in &raw {
        finding.metadata(snapshot)?;
    }
    let mut invalid_syntax = BTreeSet::new();
    for finding in &raw {
        let RuffMetadata { path, start, end, reason } = finding.metadata(snapshot)?;
        let Some(reason) = reason else {
            invalid_syntax.insert(path.to_owned());
            continue;
        };
        let fingerprint = digest_parts(&[
            b"finding:v1",
            b"ruff",
            finding.code.as_bytes(),
            path.as_bytes(),
            &start[0].to_le_bytes(),
            &start[1].to_le_bytes(),
            &end[0].to_le_bytes(),
            &end[1].to_le_bytes(),
        ]);
        findings.push(Finding {
            id: String::new(),
            fingerprint,
            fingerprint_version: 1,
            tool: "ruff".into(),
            rule: finding.code.clone(),
            reason: reason.into(),
            severity: "warning".into(),
            raw_severity: None,
            severity_reason: "Ruff JSON has no native severity for these rules.".into(),
            category: if finding.code == "F631" { FindingCategory::Test } else { FindingCategory::Unused },
            confidence: FindingConfidence::Confirmed,
            path: path.into(),
            start,
            end,
            related: Vec::new(),
            measurements: BTreeMap::new(),
            dependency: None,
            provenance: Some(FindingProvenance {
                version: RUFF_VERSION.into(),
                parser_version: PARSER_VERSION.into(),
            }),
        });
    }
    Ok(invalid_syntax)
}

/// Store only a digest of bounded span evidence. The caller disables this
/// collection when a secret was found or the secret scan was inconclusive.
pub(crate) fn comparison_anchors(snapshot: &Snapshot, findings: &[Finding]) -> BTreeMap<String, String> {
    const MAX_SPAN: usize = 64 * 1024;
    let mut anchors = BTreeMap::new();
    let mut by_path = BTreeMap::<&str, Vec<&Finding>>::new();
    for finding in findings.iter().filter(|finding| finding.related.is_empty()
        && finding.category != FindingCategory::Secret)
    {
        by_path.entry(&finding.path).or_default().push(finding);
    }
    for (path, group) in by_path {
        if !snapshot.scope.manifest.iter().any(|entry| entry.path.as_deref() == Some(path)
            && entry.reason.is_none())
        {
            continue;
        }
        let Ok(source) = fs::read(snapshot.stage().join(path)) else { continue };
        let lines: Vec<_> = source.split(|byte| *byte == b'\n').collect();
        for finding in group {
            if let Some(dependency) = &finding.dependency {
                anchors.insert(finding.fingerprint.clone(), digest_parts(&[
                    b"dependency-anchor:v1", dependency.name.as_bytes(),
                    dependency.installed_version.as_bytes(),
                ]));
                continue;
            }
            let first = finding.start[0].saturating_sub(1) as usize;
            let last = finding.end[0].saturating_sub(1) as usize;
            let Some(span) = lines.get(first..=last) else { continue };
            if span.iter().map(|line| line.len()).sum::<usize>() > MAX_SPAN {
                continue;
            }
            let span: Vec<_> = span.iter().map(|line| line.trim_ascii()).collect();
            if span.iter().all(|line| line.is_empty()) {
                continue;
            }
            anchors.insert(finding.fingerprint.clone(), digest_parts(&span));
        }
    }
    anchors
}

fn verify_copy(
    original: &Path,
    destination: &Path,
    expected: &str,
    executable: bool,
    stop: &AtomicBool,
) -> Result<()> {
    verify_sized_copy(original, destination, expected, executable, stop, MAX_BINARY)
}

fn verify_sized_copy(
    original: &Path,
    destination: &Path,
    expected: &str,
    executable: bool,
    stop: &AtomicBool,
    max_bytes: u64,
) -> Result<()> {
    let mut output = File::create_new(destination).map_err(|_| Error("scratch_unavailable"))?;
    verify_file(original, expected, stop, max_bytes, &mut output)?;
    drop(output);
    let mode = if executable { 0o500 } else { 0o400 };
    fs::set_permissions(destination, fs::Permissions::from_mode(mode))
        .map_err(|_| Error("scratch_unavailable"))
}

fn verify_file(
    original: &Path,
    expected: &str,
    stop: &AtomicBool,
    max_bytes: u64,
    mut output: impl Write,
) -> Result<()> {
    if stop.load(Ordering::Relaxed) {
        return Err(Error("cancelled"));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(original)
        .map_err(|_| Error("tool_unavailable"))?;
    let metadata = file.metadata().map_err(|_| Error("tool_integrity"))?;
    if !metadata.is_file() || metadata.len() > max_bytes {
        return Err(Error("tool_integrity"));
    }
    let mut input = file.take(max_bytes + 1);
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err(Error("cancelled"));
        }
        let count = input
            .read(&mut buffer)
            .map_err(|_| Error("tool_integrity"))?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
        output
            .write_all(&buffer[..count])
            .map_err(|_| Error("scratch_unavailable"))?;
    }
    if hex(&digest.finalize()) != expected {
        return Err(Error("tool_integrity"));
    }
    Ok(())
}

fn read_bounded(
    path: &Path,
    limit: u64,
    failure: &'static str,
    oversized: &'static str,
) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error(failure))?;
    let metadata = file.metadata().map_err(|_| Error(failure))?;
    if !metadata.is_file() {
        return Err(Error(failure));
    }
    if metadata.len() >= limit {
        return Err(Error(oversized));
    }
    let mut bytes = Vec::new();
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| Error(failure))?;
    if bytes.len() as u64 >= limit {
        return Err(Error(oversized));
    }
    Ok(bytes)
}

fn source_path(path: &Path) -> Result<&str> {
    const INVALID: Error = Error("invalid_analyzer_output");
    let name = path
        .strip_prefix("/snapshot")
        .ok()
        .and_then(Path::to_str)
        .ok_or(INVALID)?;
    if Path::new("/snapshot").join(name).as_os_str() != path.as_os_str() {
        return Err(INVALID);
    }
    Ok(name)
}
