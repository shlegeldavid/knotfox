//! Read exact jscpd pairs and count the union of their eligible physical lines.

use super::{outcome, read_bounded, source_path, structural_finding, verify_copy};
use crate::{
    CapabilityEvidence, Error, FileEvidence, Location, Measurement, Result, Runtime, Snapshot, ToolOutcome,
    execution::{self, Scratch},
    findings::RetainedFindings,
    hex,
    sources::{Kind, ManifestEntry},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::Command,
};

pub(super) const VERSION: &str = "5.4.3";
pub(super) const PARSER: &str = "jscpd-cpd-physical-lines/2";
const UNIT: &str = "jscpd-5.4.3-weak-detection-token-lines-v2";
const BIN_SHA: &str = "8fb77187f871c40563389f69dc3c957c35756db69dcd5640ebe445b88d0f53be";
const SOURCE_SHA: &str = "6d16e30a0e5380cd10bdee1a57d4b6dd1a99db8570ad103a5d07d8eb2c008565";
const SOURCE_REVISION: &str = "b82d84186389590fed0813d005391f3b8147dcfa";
const LOCK_SHA: &str = "f56e1c93dadbcd829b5efcbee399429f9075f8d13a24c16c74603b48472bc607";
const ADAPTER_SOURCE_SHA: &str = "8403831141d057d1dc741a241b3087385e0290d249c21a6675a3a1678f692211";
pub(super) const ARTIFACT_IDENTITY: [&[u8]; 5] = [
    BIN_SHA.as_bytes(),
    SOURCE_SHA.as_bytes(),
    SOURCE_REVISION.as_bytes(),
    LOCK_SHA.as_bytes(),
    ADAPTER_SOURCE_SHA.as_bytes(),
];
const MAX_BYTES: usize = 1 << 20;
const MAX_LINES: usize = 5_000;
const INVALID: Error = Error("invalid_analyzer_output");

pub(super) const CONFIG: &[u8] = br#"{
    "kind":["exact"], "mode":"weak",
    "format":["python","javascript","jsx","typescript","tsx","bash","docker","go","rust","c","c-header","cpp","cpp-header"],
    "formatsExts":{"bash":["dash"],"cpp":["C"],"cpp-header":["H"]},
    "minTokens":8, "minLines":6, "maxLines":5000, "maxSize":"1048576",
    "noGitignore":true, "failOnEmpty":true, "noColors":true, "reporters":["json"]
}"#;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildReceipt {
    sha256: String,
    source_sha256: String,
    upstream_cargo_lock_sha256: String,
    rust: String,
}

#[derive(Default, Deserialize, PartialEq, Eq)]
struct Totals {
    sources: usize,
    lines: usize,
    tokens: usize,
}

#[derive(Deserialize)]
struct Statistics {
    total: Totals,
    formats: BTreeMap<String, Totals>,
}

#[derive(Deserialize)]
struct RawReport {
    statistics: Statistics,
    duplicates: Vec<Pair>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pair {
    kind: String,
    format: String,
    tokens: u32,
    first_file: Side,
    second_file: Side,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Side {
    name: PathBuf,
    start: u32,
    end: u32,
    start_loc: Position,
    end_loc: Position,
}

#[derive(Deserialize)]
struct Position {
    line: u32,
    column: u32,
    position: usize,
}

struct SourceBounds {
    bytes: usize,
    widths: Vec<usize>,
    format: &'static str,
}

type Eligible = BTreeMap<String, BTreeSet<u32>>;
type Pairs = BTreeMap<(Location, Location), u32>;

pub(super) fn source_format(entry: &ManifestEntry) -> Option<(&str, &'static str)> {
    let path = entry.path.as_deref()?;
    if entry.reason.is_some() {
        return None;
    }
    let extension = Path::new(path).extension().and_then(|part| part.to_str());
    let format = match entry.kind {
        // Phase 3 legacy uploads have no kind field.
        None if extension == Some("py") => "python",
        Some(Kind::Python) => "python",
        Some(Kind::JavaScript) if extension == Some("jsx") => "jsx",
        Some(Kind::JavaScript) => "javascript",
        Some(Kind::TypeScript) if extension == Some("tsx") => "tsx",
        Some(Kind::TypeScript) => "typescript",
        Some(Kind::Shell) => "bash",
        Some(Kind::Dockerfile) => "docker",
        Some(Kind::Go) => "go",
        Some(Kind::Rust) => "rust",
        Some(Kind::C) if extension == Some("h") => "c-header",
        Some(Kind::C) => "c",
        Some(Kind::Cpp) if matches!(extension, Some("H" | "hpp" | "hh" | "hxx")) => "cpp-header",
        Some(Kind::Cpp) => "cpp",
        _ => return None,
    };
    Some((path, format))
}

pub(super) fn language(format: &'static str) -> &'static str {
    match format {
        "jsx" => "javascript",
        "tsx" => "typescript",
        "bash" => "shell",
        "docker" => "dockerfile",
        "c-header" => "c",
        "cpp-header" => "cpp",
        _ => format,
    }
}

pub(super) fn evidence(
    tool: &ToolOutcome,
    capability: &str,
    inputs: &BTreeMap<&str, &'static str>,
    mut files: BTreeMap<String, FileEvidence>,
    numerator: &str,
    denominator: &str,
) -> Vec<CapabilityEvidence> {
    let mut formats = BTreeMap::new();
    for (&path, &format) in inputs {
        let format = language(format);
        let cell = formats.entry(format).or_insert_with(|| CapabilityEvidence {
            capability: capability.into(),
            tool: tool.tool.clone(),
            format: Some(format.into()),
            status: String::new(),
            reason: None,
            eligible: 0,
            checked: 0,
            omitted: 0,
            files: BTreeMap::new(),
            hard_facts: BTreeMap::from([("numerator".into(), 0), ("denominator".into(), 0)]),
        });
        cell.eligible += 1;
        if let Some(file) = files.remove(path) {
            cell.checked += 1;
            *cell.hard_facts.get_mut("numerator").expect("initialized") += file.units[numerator];
            *cell.hard_facts.get_mut("denominator").expect("initialized") += file.units[denominator];
            cell.files.insert(path.into(), file);
        } else {
            cell.omitted += 1;
            if cell.reason.is_none() {
                cell.reason = tool.issues.get(path).cloned().or_else(|| tool.reason.clone());
            }
        }
    }
    formats.into_values().map(|mut cell| {
        cell.status = if cell.omitted == 0 {
            if cell.hard_facts["denominator"] == 0 {
                cell.reason = Some("zero_denominator".into());
                "not_applicable"
            } else {
                "completed"
            }
        } else if cell.checked != 0 {
            "partial"
        } else {
            match cell.reason.as_deref() {
                Some("cancelled") => "cancelled",
                Some("tool_timeout") => "timed_out",
                Some("tool_unavailable" | "boundary_unavailable" | "tool_integrity"
                    | "runtime_unavailable" | "tool_version_mismatch") => "unavailable",
                _ => "failed",
            }
        }.into();
        cell
    }).collect()
}

pub(super) fn analyze(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    findings: &mut RetainedFindings<'_>,
    structural: &crate::sources::components::StructuralScope,
) -> ToolOutcome {
    let mut tool = outcome("jscpd", VERSION, PARSER);
    tool.provenance = BTreeMap::from([
        ("binary_sha256".into(), BIN_SHA.into()),
        ("adapter_revision".into(), SOURCE_REVISION.into()),
        ("adapter_archive_sha256".into(), SOURCE_SHA.into()),
        ("adapter_recipe_sha256".into(), ADAPTER_SOURCE_SHA.into()),
        ("adapter_lock_sha256".into(), LOCK_SHA.into()),
        ("config_sha256".into(), hex(&Sha256::digest(CONFIG))),
    ]);
    let inputs = snapshot.scope.manifest.iter().filter_map(source_format)
        .filter(|(path, _)| !structural.exclusions.contains_key(*path))
        .collect();
    let mut files = BTreeMap::new();
    let (numerator, denominator, found, reason) = match scan(snapshot, runtime, &mut tool, &inputs) {
        Ok((eligible, pairs)) => {
            let mut covered = covered_lines(&eligible, &pairs);
            let denominator = eligible.values().map(BTreeSet::len).sum();
            let numerator = covered.values().map(BTreeSet::len).sum();
            for (path, lines) in &eligible {
                let duplicated = covered.remove(path.as_str()).unwrap_or_default();
                files.insert(path.clone(), FileEvidence {
                    units: BTreeMap::from([
                        ("duplicated".into(), duplicated.len() as u64),
                        ("eligible".into(), lines.len() as u64),
                    ]),
                    line_sets: BTreeMap::from([
                        ("duplicated".into(), duplicated.into_iter().collect()),
                        ("eligible".into(), lines.iter().copied().collect()),
                    ]),
                });
            }
            let found = !pairs.is_empty();
            for ((first, second), tokens) in pairs {
                let mut reason = format!("Exact duplicate of {tokens} detection tokens.");
                if Path::new(&first.path).parent() != Path::new(&second.path).parent() {
                    reason.push_str(" Consider a shared module and imports if these locations share a responsibility and their dependency boundaries permit it.");
                }
                findings.push(structural_finding(
                    &tool,
                    "exact_clone",
                    reason,
                    first,
                    vec![second],
                    BTreeMap::from([("tokens".into(), tokens)]),
                ));
            }
            let reason = if tool.issues.values().any(|reason| reason == "input_limit") {
                Some("input_limit")
            } else if !tool.issues.is_empty() {
                Some("omitted_input")
            } else {
                None
            };
            (numerator, denominator, found, reason)
        }
        Err(error) => (0, 0, false, Some(error.0)),
    };
    let metric_reason = reason.or_else(|| (denominator == 0).then_some("zero_denominator"));
    tool.metric = Some(Measurement {
        unit: UNIT.into(),
        numerator,
        denominator,
        complete: metric_reason.is_none(),
        reason: metric_reason.map(str::to_owned),
    });
    tool.reason = metric_reason.map(str::to_owned);
    if reason.is_none() {
        tool.status = if denominator == 0 {
            "not_applicable"
        } else if found {
            "findings"
        } else {
            "clean"
        }.into();
    }
    tool.capability_evidence = evidence(&tool, "duplication", &inputs, files, "duplicated", "eligible");
    tool
}

fn scan(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    tool: &mut ToolOutcome,
    inputs: &BTreeMap<&str, &'static str>,
) -> Result<(Eligible, Pairs)> {
    if inputs.is_empty() {
        return Err(Error("empty_scope"));
    }
    let mut sources = BTreeMap::new();
    for (&path, &format) in inputs {
        if runtime.stop.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(Error("cancelled"));
        }
        let data =
            fs::read(snapshot.stage().join(path)).map_err(|_| Error("snapshot_read_failed"))?;
        let text = match std::str::from_utf8(&data) {
            Ok(text) => text,
            Err(_) => {
                tool.issues.insert(path.into(), "invalid_utf8".into());
                continue;
            }
        };
        let widths: Vec<_> = text
            .split_terminator('\n')
            .map(str::len)
            .take(MAX_LINES + 1)
            .collect();
        if data.len() > MAX_BYTES || widths.len() > MAX_LINES {
            tool.issues.insert(path.into(), "input_limit".into());
            continue;
        }
        // The upstream custom map uses separators even when supplied as JSON.
        if format == "docker" && path.rsplit('/').next().is_some_and(|name| {
            name.contains([',', ';', ':']) || name.trim() != name
        }) {
            tool.issues.insert(path.into(), "unsupported_filename".into());
            continue;
        }
        sources.insert(
            path.to_owned(),
            SourceBounds {
                bytes: data.len(),
                widths,
                format,
            },
        );
    }
    if sources.is_empty() {
        return Ok((BTreeMap::new(), BTreeMap::new()));
    }

    let scratch = Scratch::new(&runtime.workspace.state_dir)?;
    let adapter_sha = verify_assets(scratch.path(), runtime)?;
    let binary = scratch.path().join("jscpd");
    let adapter = scratch.path().join("knotfox_lines");
    tool.provenance
        .insert("adapter_binary_sha256".into(), adapter_sha);

    // Candidate thresholds limit pairs only. Short files still occupy measured token lines.
    let (eligible, _) = prepared(snapshot, runtime, &adapter, &sources, "0", "0")?;
    for path in sources.keys().filter(|path| !eligible.contains_key(*path)) {
        tool.issues.insert(path.clone(), "omitted_input".into());
    }
    let (candidates, expected) = prepared(snapshot, runtime, &adapter, &sources, "8", "6")?;
    if candidates.iter().any(|(path, lines)| eligible.get(path) != Some(lines)) {
        return Err(Error("analyzer_scope_mismatch"));
    }
    if candidates.is_empty() {
        tool.checked_paths.extend(eligible.keys().cloned());
        return Ok((eligible, BTreeMap::new()));
    }

    let config = scratch.path().join("jscpd.json");
    let reports = scratch.path().join("reports");
    let mut settings: serde_json::Value = serde_json::from_slice(CONFIG).map_err(|_| INVALID)?;
    let docker_names: BTreeSet<_> = candidates.keys().filter(|path| sources[*path].format == "docker")
        .filter_map(|path| path.rsplit('/').next()).collect();
    settings["formatsNames"] = serde_json::json!({"docker": docker_names});
    fs::write(&config, serde_json::to_vec(&settings).map_err(|_| INVALID)?)
        .map_err(|_| Error("scratch_unavailable"))?;
    execution::ensure_private_directory(&reports)?;
    let mut command = tool_command(snapshot, runtime, &binary, "/tool/jscpd")?;
    command
        .arg("--ro-bind")
        .arg(config)
        .arg("/tool/jscpd.json")
        .arg("--bind")
        .arg(&reports)
        .arg("/reports")
        .args([
            "--",
            "/tool/jscpd",
            "--config",
            "/tool/jscpd.json",
            "--kind",
            "exact",
            "--no-gitignore",
            "--fail-on-empty",
            "--no-colors",
            "--absolute",
            "--output",
            "/reports",
            "--",
        ]);
    command.args(
        candidates
            .keys()
            .map(|path| Path::new("/snapshot").join(path)),
    );
    let output = execution::run_tool(command, &[], runtime.stop)?;
    let bytes = read_report(&reports.join("jscpd-report.json"));
    if !output.status.success() && !matches!(bytes, Err(Error("report_limit"))) {
        return Err(Error("analyzer_execution_failed"));
    }
    let raw: RawReport = serde_json::from_slice(&bytes?).map_err(|_| INVALID)?;
    let mut total = Totals::default();
    for counts in expected.values() {
        add_totals(&mut total, counts)?;
    }
    if raw.statistics.total != total || raw.statistics.formats != expected {
        return Err(Error("analyzer_scope_mismatch"));
    }
    let mut pairs = BTreeMap::new();
    for row in raw.duplicates {
        if row.kind != "exact" || row.tokens < 8 {
            return Err(INVALID);
        }
        let mut first = location(row.first_file, &sources, &candidates)?;
        let mut second = location(row.second_file, &sources, &candidates)?;
        if first == second || sources[&first.path].format != row.format
            || sources[&second.path].format != row.format {
            return Err(INVALID);
        }
        if first > second {
            std::mem::swap(&mut first, &mut second);
        }
        if pairs
            .insert((first, second), row.tokens)
            .is_some_and(|old| old != row.tokens)
        {
            return Err(INVALID);
        }
    }
    tool.checked_paths.extend(eligible.keys().cloned());
    Ok((eligible, pairs))
}

pub(super) fn check_installation(runtime: &Runtime<'_>) -> Result<String> {
    let scratch = Scratch::new(&runtime.workspace.state_dir)?;
    let digest = verify_assets(scratch.path(), runtime)?;
    super::probe_version(&scratch.path().join("jscpd"), VERSION, runtime.stop)?;
    let adapter = super::probe_binary(
        &scratch.path().join("knotfox_lines"),
        &["8", "6", "5000"],
        runtime.stop,
    )?;
    if !adapter.status.success() || !adapter.stdout.is_empty() {
        return Err(Error("runtime_unavailable"));
    }
    Ok(digest)
}

fn verify_assets(scratch: &Path, runtime: &Runtime<'_>) -> Result<String> {
    // A locally built adapter's digest depends on the build path. Trust its receipt
    // only from the owner's private installation and verify both executable copies.
    let installed = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(&runtime.workspace.tool_dir)
        .map_err(|_| Error("tool_unavailable"))?;
    let metadata = installed.metadata().map_err(|_| Error("tool_integrity"))?;
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
        return Err(Error("tool_integrity"));
    }
    let tools = Path::new("/proc/self/fd").join(installed.as_raw_fd().to_string());
    let receipt = read_bounded(
        &tools.join("adapter.json"),
        4096,
        "tool_unavailable",
        "tool_integrity",
    )?;
    let receipt: BuildReceipt =
        serde_json::from_slice(&receipt).map_err(|_| Error("tool_integrity"))?;
    if receipt.source_sha256 != ADAPTER_SOURCE_SHA
        || receipt.upstream_cargo_lock_sha256 != LOCK_SHA
        || receipt.rust != "1.100.0"
        || receipt.sha256.len() != 64
        || !receipt
            .sha256
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Error("tool_integrity"));
    }
    verify_copy(&tools.join("jscpd"), &scratch.join("jscpd"), BIN_SHA, true, runtime.stop)?;
    verify_copy(
        &tools.join("knotfox_lines"),
        &scratch.join("knotfox_lines"),
        &receipt.sha256,
        true,
        runtime.stop,
    )?;
    Ok(receipt.sha256)
}

fn tool_command(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    executable: &Path,
    target: &str,
) -> Result<Command> {
    let mut command = execution::sandbox();
    execution::mount_runtime(&mut command, &[executable], runtime.stop)?;
    command
        .arg("--ro-bind")
        .arg(executable)
        .arg(target)
        .arg("--ro-bind")
        .arg(snapshot.stage())
        .args(["/snapshot", "--chdir", "/snapshot"]);
    Ok(command)
}

fn read_report(path: &Path) -> Result<Vec<u8>> {
    // The runner applies the same file size ceiling while the reporter is writing.
    read_bounded(
        path,
        execution::MAX_OUTPUT as u64,
        "missing_analyzer_output",
        "report_limit",
    )
}

fn prepared(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    adapter: &Path,
    sources: &BTreeMap<String, SourceBounds>,
    min_tokens: &str,
    min_lines: &str,
) -> Result<(Eligible, BTreeMap<String, Totals>)> {
    let mut command = tool_command(snapshot, runtime, adapter, "/tool/lines")?;
    command.args(["--", "/tool/lines", min_tokens, min_lines, "5000"]);
    for (path, bounds) in sources {
        command.arg(bounds.format).arg(Path::new("/snapshot").join(path));
    }
    let output = execution::run_tool(command, &[], runtime.stop)?;
    if !output.status.success() {
        return Err(Error("analyzer_execution_failed"));
    }
    adapter_lines(&output.stdout, sources)
}

fn add_totals(total: &mut Totals, counts: &Totals) -> Result<()> {
    total.sources = total.sources.checked_add(counts.sources).ok_or(INVALID)?;
    total.tokens = total.tokens.checked_add(counts.tokens).ok_or(INVALID)?;
    total.lines = total.lines.checked_add(counts.lines).ok_or(INVALID)?;
    Ok(())
}

fn adapter_lines(
    output: &[u8],
    sources: &BTreeMap<String, SourceBounds>,
) -> Result<(Eligible, BTreeMap<String, Totals>)> {
    let mut totals = BTreeMap::new();
    let mut eligible = BTreeMap::new();
    let mut described = BTreeSet::new();
    for row in std::str::from_utf8(output).map_err(|_| INVALID)?.lines() {
        let mut fields = row.split('\t');
        let path = source_path(Path::new(fields.next().ok_or(INVALID)?))?;
        let bounds = sources.get(path).ok_or(INVALID)?;
        if !described.insert(path) {
            return Err(INVALID);
        }
        let (tokens, lines): (usize, usize) = (
            fields.next().ok_or(INVALID)?.parse().map_err(|_| INVALID)?,
            fields.next().ok_or(INVALID)?.parse().map_err(|_| INVALID)?,
        );
        let mut coordinates = BTreeSet::new();
        let mut previous = 0;
        for line in fields {
            let number: u32 = line.parse().map_err(|_| INVALID)?;
            if number <= previous || number as usize > bounds.widths.len() {
                return Err(INVALID);
            }
            coordinates.insert(number);
            previous = number;
        }
        if (tokens == 0 && !coordinates.is_empty()) || lines > bounds.widths.len() {
            return Err(INVALID);
        }
        eligible.insert(path.into(), coordinates);
        add_totals(totals.entry(bounds.format.into()).or_default(), &Totals {
            sources: 1, tokens, lines,
        })?;
    }
    Ok((eligible, totals))
}

fn location(
    side: Side,
    sources: &BTreeMap<String, SourceBounds>,
    eligible: &Eligible,
) -> Result<Location> {
    let path = source_path(&side.name)?;
    let bounds = sources
        .get(path)
        .filter(|_| eligible.contains_key(path))
        .ok_or(INVALID)?;
    if side.start == 0
        || side.start > side.end
        || side.end as usize > bounds.widths.len()
        || side.start != side.start_loc.line
        || side.end != side.end_loc.line
        || side.start_loc.position > side.end_loc.position
        || side.end_loc.position > bounds.bytes
        || side.start_loc.column as usize > bounds.widths[(side.start - 1) as usize]
        || side.end_loc.column as usize > bounds.widths[(side.end - 1) as usize]
    {
        return Err(INVALID);
    }
    let start = [
        side.start,
        side.start_loc.column.checked_add(1).ok_or(INVALID)?,
    ];
    let end = [side.end, side.end_loc.column.checked_add(1).ok_or(INVALID)?];
    if start >= end {
        return Err(INVALID);
    }
    Ok(Location {
        path: path.into(),
        start,
        end,
    })
}

fn covered_lines<'a>(eligible: &Eligible, pairs: &'a Pairs) -> BTreeMap<&'a str, BTreeSet<u32>> {
    let mut covered = BTreeMap::<&str, BTreeSet<u32>>::new();
    for (first, second) in pairs.keys() {
        for side in [first, second] {
            covered
                .entry(&side.path)
                .or_default()
                .extend(eligible[&side.path].range(side.start[0]..=side.end[0]));
        }
    }
    covered
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clone_union_counts_overlapping_and_repeated_sides_once() {
        let main = |start, end| Location {
            path: "main.py".into(),
            start: [start, 1],
            end: [end, 1],
        };
        let same = |start, end| Location {
            path: "same.py".into(),
            start: [start, 1],
            end: [end, 1],
        };
        let eligible = BTreeMap::from([
            ("main.py".into(), BTreeSet::from([1, 2, 5, 6, 7, 8, 9])),
            ("same.py".into(), BTreeSet::from([1, 2, 5, 6, 7, 8, 16, 18])),
            ("unique.py".into(), BTreeSet::from([1])),
        ]);
        let pairs = BTreeMap::from([
            ((main(1, 6), same(1, 6)), 8),
            ((same(5, 8), same(15, 18)), 8),
            ((same(1, 6), main(1, 6)), 8),
        ]);
        assert_eq!(covered_lines(&eligible, &pairs).values().map(BTreeSet::len).sum::<usize>(), 12);
    }

    #[test]
    fn clone_report_limit_is_checked_before_read() {
        let parent =
            std::env::temp_dir().join(format!("qtk-clone-report-{}", crate::random_id().unwrap()));
        fs::create_dir(&parent).unwrap();
        let scratch = Scratch::new(&parent).unwrap();
        let path = scratch.path().join("jscpd-report.json");
        fs::File::create(&path)
            .unwrap()
            .set_len(execution::MAX_OUTPUT as u64)
            .unwrap();
        assert!(matches!(read_report(&path), Err(Error("report_limit"))));
        drop(scratch);
        fs::remove_dir(parent).unwrap();
    }
}
