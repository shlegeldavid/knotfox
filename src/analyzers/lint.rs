//! Run pinned source-only linters and normalize only known tool fields.

use super::{clones, outcome, structural_finding, verify_copy, verify_sized_copy};
use crate::{
    CapabilityEvidence, Error, FindingCategory, Location, Result, Runtime, Snapshot, ToolOutcome,
    execution::{self, Scratch},
    findings::RetainedFindings,
    hex,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{OpenOptionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::Ordering,
};

const NODE_SHA: &str = "d931c649850ffa7155b8ceffb400dc916ef325866e509cc52ae36e33e8fbb9a9";
const JS_TREE_SHA: &str = "6f8d4f974128ce092f3497c8cf66837328c82e23c09fd33369cb288bcc33a9f4";
const SHELLCHECK_SHA: &str = "4da528ddb3a4d1b7b24a59d4e16eb2f5fd960f4bd9a3708a15baddbdf1d5a55b";
const HADOLINT_SHA: &str = "c7187db94eeeeca956519a6af171adc31453941a1e777961f6e680f697c8c507";
const ESLINT_CONFIG: &[u8] = include_bytes!("../../toolchain/eslint.config.mjs");
const HADOLINT_CONFIG: &[u8] = b"{}\n";
const SHELL_POLICY: &[u8] = b"json;norc;source-path=/dev/null;directives-omitted";
const INVALID: Error = Error("invalid_analyzer_output");
const EXECUTION: Error = Error("analyzer_execution_failed");

pub(super) const VERSIONS: [(&str, &str, &str); 3] = [
    ("eslint", "10.15.0", "eslint-json/1"),
    ("shellcheck", "0.11.0", "shellcheck-json/1"),
    ("hadolint", "2.15.1", "hadolint-json/1"),
];
pub(super) const ARTIFACT_IDENTITY: [&[u8]; 7] = [
    NODE_SHA.as_bytes(),
    JS_TREE_SHA.as_bytes(),
    SHELLCHECK_SHA.as_bytes(),
    HADOLINT_SHA.as_bytes(),
    ESLINT_CONFIG,
    HADOLINT_CONFIG,
    SHELL_POLICY,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Linter {
    Eslint,
    Shellcheck,
    Hadolint,
}

impl Linter {
    fn formats(self) -> &'static [&'static str] {
        match self {
            Self::Eslint => &["javascript", "typescript"],
            Self::Shellcheck => &["shell"],
            Self::Hadolint => &["dockerfile"],
        }
    }

    fn parts(self) -> (&'static str, &'static str, &'static str) {
        VERSIONS[self as usize]
    }
}

type Inputs<'a> = BTreeMap<&'a str, &'static str>;

pub(super) fn verify_cached_installation(tool: &ToolOutcome, runtime: &Runtime<'_>) -> Result<()> {
    let linter = match tool.tool.as_str() {
        "eslint" => Linter::Eslint,
        "shellcheck" => Linter::Shellcheck,
        "hadolint" => Linter::Hadolint,
        _ => return Err(Error("tool_integrity")),
    };
    let (name, version, parser) = linter.parts();
    let scratch = Scratch::new(&runtime.workspace.state_dir)?;
    let mut verified = outcome(name, version, parser);
    install(linter, scratch.path(), runtime, &mut verified)?;
    if verified.provenance.iter().all(|(key, value)| tool.provenance.get(key) == Some(value)) {
        Ok(())
    } else {
        Err(Error("tool_integrity"))
    }
}

pub(super) fn analyze(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    findings: &mut RetainedFindings<'_>,
    observer: super::Observer<'_>,
) -> Vec<ToolOutcome> {
    [Linter::Eslint, Linter::Shellcheck, Linter::Hadolint]
        .into_iter()
        .map(|linter| super::observed(observer, linter.parts().0, || {
            let files: Inputs<'_> = snapshot
                .scope
                .manifest
                .iter()
                .filter_map(clones::source_format)
                .map(|(path, format)| (path, clones::language(format)))
                .filter(|(_, format)| linter.formats().contains(format))
                .collect();
            let (name, version, parser) = linter.parts();
            let mut tool = outcome(name, version, parser);
            if files.is_empty() {
                tool.status = "not_applicable".into();
                tool.capability_evidence = evidence(&tool, &files, linter);
                return tool;
            }
            let result = scan(linter, &files, snapshot, runtime, &mut tool);
            let reason = match result {
                Ok(diagnostics) => {
                    let found = !diagnostics.is_empty();
                    for diagnostic in diagnostics {
                        let mut finding = structural_finding(
                            &tool,
                            &diagnostic.rule,
                            diagnostic.reason,
                            diagnostic.location,
                            Vec::new(),
                            BTreeMap::new(),
                        );
                        finding.severity = diagnostic.severity.to_owned();
                        finding.raw_severity = Some(finding.severity.clone());
                        finding.severity_reason = "Verified linter severity.".into();
                        finding.category = match finding.rule.as_str() {
                            "knotfox/assert-always-true" => FindingCategory::Test,
                            "no-unused-vars" | "@typescript-eslint/no-unused-vars" => {
                                FindingCategory::Unused
                            }
                            _ => FindingCategory::Lint,
                        };
                        findings.push(finding);
                    }
                    tool.status = if found { "findings" } else { "clean" }.into();
                    (!tool.issues.is_empty()).then_some("incomplete_lint_scope")
                }
                Err(error) => Some(error.0),
            };
            if let Some(reason) = reason {
                tool.status = "incomplete".into();
                tool.reason = Some(reason.into());
            }
            tool.capability_evidence = evidence(&tool, &files, linter);
            tool
        }, |tool| tool))
        .collect()
}

fn evidence(tool: &ToolOutcome, files: &Inputs<'_>, linter: Linter) -> Vec<CapabilityEvidence> {
    let formats: BTreeSet<_> = if files.is_empty() {
        linter.formats().iter().copied().collect()
    } else {
        files.values().copied().collect()
    };
    formats
        .into_iter()
        .flat_map(|format| {
            let eligible = files
                .values()
                .filter(|&&candidate| candidate == format)
                .count();
            let checked = tool
                .checked_paths
                .iter()
                .filter(|path| files.get(path.as_str()) == Some(&format))
                .count();
            let status = match tool.reason.as_deref() {
                _ if eligible == 0 => "not_applicable",
                _ if checked == eligible => "completed",
                Some("cancelled") => "cancelled",
                Some("tool_timeout") => "timed_out",
                Some(
                    "tool_unavailable"
                    | "tool_integrity"
                    | "runtime_unavailable"
                    | "boundary_unavailable",
                ) => "unavailable",
                _ if checked == 0 => "failed",
                _ => "partial",
            };
            let checks: &[&str] = if linter == Linter::Eslint {
                &["lint", "unused", "test"]
            } else {
                &["lint"]
            };
            checks.iter().map(move |&capability| CapabilityEvidence {
                capability: capability.into(),
                tool: tool.tool.clone(),
                format: Some(format.into()),
                status: status.into(),
                reason: (checked < eligible).then(|| tool.reason.clone()).flatten(),
                eligible,
                checked,
                omitted: eligible - checked,
                files: BTreeMap::new(),
                hard_facts: BTreeMap::new(),
            })
        })
        .collect()
}

struct Diagnostic {
    rule: String,
    severity: &'static str,
    reason: String,
    location: Location,
}

fn scan(
    linter: Linter,
    files: &Inputs<'_>,
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    tool: &mut ToolOutcome,
) -> Result<Vec<Diagnostic>> {
    let scratch = Scratch::new(&runtime.workspace.state_dir)?;
    let installation = scratch.path().join("program");
    let inputs = scratch.path().join("inputs");
    fs::create_dir(&installation).map_err(|_| Error("scratch_unavailable"))?;
    fs::create_dir(&inputs).map_err(|_| Error("scratch_unavailable"))?;
    let mut aliases = BTreeMap::new();
    for (index, &path) in files.keys().enumerate() {
        if runtime.stop.load(Ordering::Relaxed) {
            return Err(Error("cancelled"));
        }
        let file = snapshot.stage().join(path);
        let bytes = super::read_bounded(
            &file,
            crate::sources::MAX_FILE as u64 + 1,
            "snapshot_input_unavailable",
            "input_limit",
        )?;
        // ShellCheck has no switch for disabling inline directives. Omit a
        // potentially directed input rather than reporting a false clean result.
        if linter == Linter::Shellcheck && bytes.windows(10).any(|word| word == b"shellcheck") {
            tool.issues
                .insert(path.into(), "untrusted_shell_directive".into());
            continue;
        }
        let extension = Path::new(path).extension().and_then(|part| part.to_str());
        let name = match linter {
            Linter::Hadolint => format!("Dockerfile.{index}"),
            _ => format!("input-{index}.{}", extension.ok_or(INVALID)?),
        };
        fs::write(inputs.join(&name), bytes).map_err(|_| Error("scratch_unavailable"))?;
        aliases.insert(Path::new("/input").join(name), path);
    }
    if aliases.is_empty() {
        return Ok(Vec::new());
    }
    let node_or_binary = install(linter, &installation, runtime, tool)?;
    let mut command = execution::sandbox();
    // The two other verified executables are statically linked.
    if linter == Linter::Eslint {
        execution::mount_runtime(&mut command, &[&node_or_binary], runtime.stop)?;
    }
    command
        .arg("--ro-bind")
        .arg(&installation)
        .arg("/tool")
        .arg("--ro-bind")
        .arg(&inputs)
        .args(["/input", "--chdir", "/input", "--"]);
    command_args(linter, &mut command);
    command.args(aliases.keys());
    let output = execution::run_tool(command, &[], runtime.stop)?;
    if !matches!(output.status.code(), Some(0 | 1)) {
        return Err(EXECUTION);
    }

    let mut parsed = match linter {
        Linter::Eslint => eslint_result(&output.stdout, &aliases, output.status.success()),
        Linter::Shellcheck => shell_result(&output.stdout, &aliases, output.status.success()),
        Linter::Hadolint => docker_result(&output.stdout, &aliases, output.status.success()),
    }?;
    tool.checked_paths.extend(
        aliases
            .values()
            .filter(|path| !parsed.invalid.contains(*path))
            .map(|path| (*path).to_owned()),
    );
    tool.checked_paths.sort_unstable();
    tool.issues.extend(
        parsed
            .invalid
            .iter()
            .map(|path| ((*path).to_owned(), "invalid_syntax".into())),
    );
    parsed
        .findings
        .retain(|finding| !parsed.invalid.contains(finding.location.path.as_str()));
    Ok(parsed.findings)
}

fn command_args(linter: Linter, command: &mut Command) {
    match linter {
        Linter::Eslint => command.args([
            "/tool/node",
            "--no-global-search-paths",
            "/tool/node_modules/eslint/bin/eslint.js",
            "--no-config-lookup",
            "--config",
            "/tool/eslint.config.mjs",
            "--no-ignore",
            "--no-inline-config",
            "--no-warn-ignored",
            "--format",
            "json",
            "--",
        ]),
        Linter::Shellcheck => command.args([
            "/tool/shellcheck",
            "--norc",
            "--source-path=/dev/null",
            "--format=json",
            "--",
        ]),
        Linter::Hadolint => command.args([
            "/tool/hadolint",
            "--disable-ignore-pragma",
            "--config",
            "/tool/hadolint.yaml",
            "--format",
            "json",
            "--failure-threshold",
            "style",
            "--",
        ]),
    };
}

fn install(
    linter: Linter,
    stage: &Path,
    runtime: &Runtime<'_>,
    tool: &mut ToolOutcome,
) -> Result<PathBuf> {
    let name = tool.tool.as_str();
    let tools = &runtime.workspace.tool_dir;
    let executable = stage.join(if linter == Linter::Eslint {
        "node"
    } else {
        name
    });
    if linter == Linter::Eslint {
        verify_sized_copy(
            &tools.join("node"),
            &executable,
            NODE_SHA,
            true,
            runtime.stop,
            160 << 20,
        )?;
        let mut tree = JsBundle::default();
        tree.copy(
            &tools.join("node_modules"),
            &stage.join("node_modules"),
            "",
            runtime,
        )?;
        let canonical = serde_json::to_vec(&tree.entries).map_err(|_| Error("tool_integrity"))?;
        if hex(&Sha256::digest(canonical)) != JS_TREE_SHA {
            return Err(Error("tool_integrity"));
        }
        fs::write(stage.join("eslint.config.mjs"), ESLINT_CONFIG)
            .map_err(|_| Error("scratch_unavailable"))?;
        tool.provenance.extend([
            ("node_sha256".into(), NODE_SHA.into()),
            ("javascript_tree_sha256".into(), JS_TREE_SHA.into()),
            ("config_sha256".into(), hex(&Sha256::digest(ESLINT_CONFIG))),
        ]);
    } else {
        let (sha, config) = if linter == Linter::Shellcheck {
            (SHELLCHECK_SHA, SHELL_POLICY)
        } else {
            fs::write(stage.join("hadolint.yaml"), HADOLINT_CONFIG)
                .map_err(|_| Error("scratch_unavailable"))?;
            (HADOLINT_SHA, HADOLINT_CONFIG)
        };
        verify_copy(&tools.join(name), &executable, sha, true, runtime.stop)?;
        tool.provenance.extend([
            ("binary_sha256".into(), sha.into()),
            ("config_sha256".into(), hex(&Sha256::digest(config))),
        ]);
    }
    Ok(executable)
}

#[derive(Default)]
struct JsBundle {
    entries: BTreeSet<(String, &'static str, String)>,
    bytes: u64,
}

impl JsBundle {
    fn copy(&mut self, from: &Path, to: &Path, parent: &str, runtime: &Runtime<'_>) -> Result<()> {
        // The lock describes a small, shallow tree. Never follow dependency links
        // or allow an unverified installation to consume unbounded resources.
        const INTEGRITY: Error = Error("tool_integrity");
        if parent.split('/').count() > 32
            || !from
                .symlink_metadata()
                .map_err(|_| Error("tool_unavailable"))?
                .is_dir()
        {
            return Err(INTEGRITY);
        }
        fs::create_dir(to).map_err(|_| Error("scratch_unavailable"))?;
        for entry in from.read_dir().map_err(|_| INTEGRITY)? {
            if runtime.stop.load(Ordering::Relaxed) {
                return Err(Error("cancelled"));
            }
            if self.entries.len() >= 20000 {
                return Err(INTEGRITY);
            }
            let entry = entry.map_err(|_| INTEGRITY)?;
            let name = entry.file_name().into_string().map_err(|_| INTEGRITY)?;
            let relative = if parent.is_empty() {
                name.clone()
            } else {
                format!("{parent}/{name}")
            };
            let original = entry.path();
            let destination = to.join(name);
            let kind = entry.file_type().map_err(|_| INTEGRITY)?;
            let (kind, value) = if kind.is_dir() {
                self.entries
                    .insert((relative.clone(), "dir", String::new()));
                self.copy(&original, &destination, &relative, runtime)?;
                continue;
            } else if kind.is_symlink() {
                let link = fs::read_link(original).map_err(|_| INTEGRITY)?;
                let value = link.to_str().ok_or(INTEGRITY)?.to_owned();
                symlink(link, destination).map_err(|_| Error("scratch_unavailable"))?;
                ("link", value)
            } else if kind.is_file() {
                let room = (128u64 << 20).checked_sub(self.bytes).ok_or(INTEGRITY)?;
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(original)
                    .map_err(|_| INTEGRITY)?;
                if !file.metadata().map_err(|_| INTEGRITY)?.is_file() {
                    return Err(INTEGRITY);
                }
                let mut bytes = Vec::new();
                file.take(room + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|_| INTEGRITY)?;
                if bytes.len() as u64 > room {
                    return Err(INTEGRITY);
                }
                self.bytes += bytes.len() as u64;
                fs::write(destination, &bytes).map_err(|_| Error("scratch_unavailable"))?;
                ("file", hex(&Sha256::digest(bytes)))
            } else {
                return Err(INTEGRITY);
            };
            self.entries.insert((relative, kind, value));
        }
        Ok(())
    }
}

#[derive(Default)]
struct Parsed<'a> {
    invalid: BTreeSet<&'a str>,
    findings: Vec<Diagnostic>,
}

impl Parsed<'_> {
    fn add(
        &mut self,
        path: &str,
        rule: String,
        severity: &'static str,
        reason: String,
        start: [u32; 2],
        end: [u32; 2],
    ) -> Result<()> {
        if start.contains(&0) || end.contains(&0) || start > end {
            return Err(INVALID);
        }
        self.findings.push(Diagnostic {
            rule,
            severity,
            reason,
            location: Location {
                path: path.into(),
                start,
                end,
            },
        });
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EslintFile {
    file_path: PathBuf,
    messages: Vec<EslintMessage>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EslintMessage {
    rule_id: Option<String>,
    severity: u8,
    #[serde(default)]
    fatal: bool,
    line: Option<u32>,
    column: Option<u32>,
    end_line: Option<u32>,
    end_column: Option<u32>,
}

fn eslint_result<'a>(
    data: &[u8],
    aliases: &BTreeMap<PathBuf, &'a str>,
    success: bool,
) -> Result<Parsed<'a>> {
    let rows: Vec<EslintFile> = serde_json::from_slice(data).map_err(|_| INVALID)?;
    let mut seen = BTreeSet::new();
    let mut parsed = Parsed::default();
    let mut has_errors = false;
    for file in rows {
        let path = *aliases.get(&file.file_path).ok_or(INVALID)?;
        if !seen.insert(path) {
            return Err(INVALID);
        }
        for row in file.messages {
            has_errors |= row.severity == 2;
            if row.fatal && row.rule_id.is_none() && row.severity == 2 {
                parsed.invalid.insert(path);
                continue;
            }
            let Some(rule) = row.rule_id else {
                // ESLint can emit a rule-less warning for an inline directive
                // explicitly disabled by --no-inline-config.
                if row.severity == 1 && row.line.is_some() && row.column.is_some() {
                    continue;
                }
                return Err(INVALID);
            };
            let reason = match rule.as_str() {
                "no-unused-vars" | "@typescript-eslint/no-unused-vars" => {
                    "A local binding has no use."
                }
                "knotfox/assert-always-true" => {
                    "The imported Node assertion checks the literal true."
                }
                _ => return Err(INVALID),
            };
            let start = [row.line.ok_or(INVALID)?, row.column.ok_or(INVALID)?];
            let end = [
                row.end_line.unwrap_or(start[0]),
                row.end_column.unwrap_or(start[1]),
            ];
            let severity = match row.severity {
                1 => "warning",
                2 => "error",
                _ => return Err(INVALID),
            };
            parsed.add(path, rule, severity, reason.into(), start, end)?;
        }
    }
    if seen.len() != aliases.len() || success == has_errors {
        return Err(INVALID);
    }
    Ok(parsed)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShellRow {
    file: PathBuf,
    code: u16,
    level: String,
    line: u32,
    column: u32,
    end_line: u32,
    end_column: u32,
}

fn shell_result<'a>(
    data: &[u8],
    aliases: &BTreeMap<PathBuf, &'a str>,
    success: bool,
) -> Result<Parsed<'a>> {
    let rows: Vec<ShellRow> = serde_json::from_slice(data).map_err(|_| INVALID)?;
    if success != rows.is_empty() {
        return Err(INVALID);
    }
    let mut parsed = Parsed::default();
    for row in rows {
        let path = *aliases.get(&row.file).ok_or(INVALID)?;
        if (1000..=1079).contains(&row.code) && row.level == "error" {
            parsed.invalid.insert(path);
            continue;
        }
        if !(1000..=9999).contains(&row.code) {
            return Err(INVALID);
        }
        let rule = format!("SC{}", row.code);
        let reason = match row.code {
            2086 => {
                "Quote the expansion to prevent unwanted word splitting and globbing.".to_owned()
            }
            _ => format!("ShellCheck reported {rule} for this shell expression."),
        };
        parsed.add(
            path,
            rule,
            severity(&row.level)?,
            reason,
            [row.line, row.column],
            [row.end_line, row.end_column],
        )?;
    }
    Ok(parsed)
}

#[derive(Deserialize)]
struct DockerRow {
    file: PathBuf,
    code: String,
    level: String,
    line: u32,
    column: u32,
}

fn docker_result<'a>(
    data: &[u8],
    aliases: &BTreeMap<PathBuf, &'a str>,
    success: bool,
) -> Result<Parsed<'a>> {
    let rows: Vec<DockerRow> = serde_json::from_slice(data).map_err(|_| INVALID)?;
    if success != rows.is_empty() {
        return Err(INVALID);
    }
    let mut parsed = Parsed::default();
    for row in rows {
        let path = *aliases.get(&row.file).ok_or(INVALID)?;
        if row.code == "DL1000" {
            parsed.invalid.insert(path);
            continue;
        }
        let code = row.code.as_bytes();
        if code.len() != 6
            || !matches!(&code[..2], b"DL" | b"SC")
            || !code[2..].iter().all(u8::is_ascii_digit)
        {
            return Err(INVALID);
        }
        let reason = if row.code == "DL3006" {
            "Specify an explicit base image tag.".to_owned()
        } else {
            format!(
                "Hadolint reported {} for this Dockerfile instruction.",
                row.code
            )
        };
        let start = [row.line, row.column];
        parsed.add(path, row.code, severity(&row.level)?, reason, start, start)?;
    }
    Ok(parsed)
}

fn severity(level: &str) -> Result<&'static str> {
    match level {
        "error" => Ok("error"),
        "warning" => Ok("warning"),
        "info" | "style" => Ok("info"),
        _ => Err(INVALID),
    }
}
