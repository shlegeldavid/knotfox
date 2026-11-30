//! Verify Lizard signatures and independently parsed function-owned lines.

use super::{clones, outcome, source_path, structural_finding, verify_copy};
use crate::{
    Error, FileEvidence, FunctionMeasurement, Location, Measurement, Result, Runtime, Snapshot,
    ToolOutcome,
    execution::{self, Scratch},
    findings::RetainedFindings,
    hex,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::Ordering,
};

pub(super) const VERSION: &str = "1.26.0";
pub(super) const PARSER: &str = "lizard-csv-ast-ownership/2";
const UNIT: &str = "lizard-1.26.0-unique-function-line-owner-v2";
const CCN: u32 = 15;
const NLOC: u32 = 60;
const OBSERVER: &str = "lizard_observer.py";
const OBSERVER_BYTES: &[u8] = include_bytes!("../../toolchain/lizard_observer.py");
const JS_OBSERVER: &str = "typescript_structure.cjs";
const JS_OBSERVER_BYTES: &[u8] = include_bytes!("../../toolchain/typescript_structure.cjs");
const NODE_SHA: &str = "d931c649850ffa7155b8ceffb400dc916ef325866e509cc52ae36e33e8fbb9a9";
const TYPESCRIPT: &str = "node_modules/typescript/lib/typescript.js";
const TYPESCRIPT_SHA: &str = "569177652966bd528c319171c7dd22860dbf72bde116cbc4f644f1d02bb12e39";
const PYTHON: &str = "/usr/bin/python3.14";
const STDLIB: &str = "/usr/lib/python3.14";
const ZLIB: &str = "/usr/lib/python3.14/lib-dynload/zlib.cpython-314-x86_64-linux-gnu.so";
const WHEELS: [(&str, &str); 3] = [
    (
        "lizard-1.26.0-py2.py3-none-any.whl",
        "c4eae51e93de48df7d5316d7dc79d7f5936521f1efc996a798c03ea861c78bd0",
    ),
    (
        "pygments-2.21.0-py3-none-any.whl",
        "2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9",
    ),
    (
        "pathspec-1.1.1-py3-none-any.whl",
        "a00ce642f577bf7f473932318056212bc4f8bfdf53128c78bbd5af0b9b20b189",
    ),
];
pub(super) const ARTIFACT_IDENTITY: [&[u8]; 8] = [
    PYTHON.as_bytes(),
    OBSERVER_BYTES,
    WHEELS[0].1.as_bytes(),
    WHEELS[1].1.as_bytes(),
    WHEELS[2].1.as_bytes(),
    NODE_SHA.as_bytes(),
    TYPESCRIPT_SHA.as_bytes(),
    JS_OBSERVER_BYTES,
];
const INVALID: Error = Error("invalid_analyzer_output");
const OWNERSHIP: Error = Error("unverified_line_owners");

pub(super) const POLICY: &[u8] =
    b"python314;node26.13.1;typescript6.0.3;lizard-csv-observer-v2;ccn>15;nloc>60;unique-physical-lines";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportRow {
    path: PathBuf,
    issue: Option<String>,
    file_nloc: Option<u32>,
    functions: Option<Vec<ObservedFunction>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedFunction {
    signature: (String, u32, u32, Option<u32>, u32),
    scope: [u32; 2],
    depth: u32,
    credited: Vec<u32>,
}

type Inputs<'a> = BTreeMap<&'a str, &'static str>;

pub(super) fn analyze(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    findings: &mut RetainedFindings<'_>,
    structural: &crate::sources::components::StructuralScope,
) -> ToolOutcome {
    let mut tool = outcome("lizard", VERSION, PARSER);
    let observer_sha = hex(&Sha256::digest(OBSERVER_BYTES));
    tool.provenance
        .insert("launcher_observer_sha256".into(), observer_sha.clone());
    tool.provenance
        .extend(WHEELS.map(|(name, sha)| (name.into(), sha.into())));
    let inputs = snapshot.scope.manifest.iter().filter_map(clones::source_format)
        .filter(|(path, format)| !structural.exclusions.contains_key(*path)
            && matches!(clones::language(format), "python" | "javascript" | "typescript"))
        .collect();
    let mut files = BTreeMap::new();
    let result = scan(snapshot, runtime, &mut tool, &observer_sha, &inputs, &mut files);
    let issue = result
        .err()
        .map(|error| error.0)
        .or_else(|| (!tool.issues.is_empty()).then_some("unverified_function_scope"));
    let before = findings.observed();
    let mut denominator = 0;
    let mut numerator = 0;
    for row in &tool.functions {
        denominator += row.nloc as usize;
        if row.ccn > CCN || row.nloc > NLOC {
            numerator += row.nloc as usize;
            let reason = match (row.ccn > CCN, row.nloc > NLOC) {
                (true, true) => format!(
                    "CCN {} exceeds {CCN} and NLOC {} exceeds {NLOC} physical lines.",
                    row.ccn, row.nloc
                ),
                (true, false) => format!("CCN {} exceeds {CCN}.", row.ccn),
                _ => format!("NLOC {} exceeds {NLOC} physical lines.", row.nloc),
            };
            findings.push(structural_finding(
                &tool,
                "complex_function",
                reason,
                Location {
                    path: row.path.clone(),
                    start: [row.start_line, 1],
                    end: [row.end_line, 1],
                },
                Vec::new(),
                BTreeMap::from([
                    (String::from("ccn"), row.ccn),
                    (String::from("nloc"), row.nloc),
                    (String::from("raw_nloc"), row.raw_nloc),
                ]),
            ));
        }
    }
    let metric_reason = issue.or_else(|| {
        (denominator == 0).then_some(if tool.functions.is_empty() {
            "no_functions"
        } else {
            "zero_denominator"
        })
    });
    tool.reason = metric_reason
        .filter(|reason| *reason != "no_functions")
        .map(str::to_owned);
    tool.metric = Some(Measurement {
        unit: UNIT.into(),
        numerator,
        denominator,
        complete: metric_reason.is_none(),
        reason: metric_reason.map(str::to_owned),
    });
    if tool.reason.is_none() {
        tool.status = if metric_reason == Some("no_functions") {
            "not_applicable"
        } else if findings.observed() == before {
            "clean"
        } else {
            "findings"
        }
        .into();
    }
    tool.capability_evidence = clones::evidence(&tool, "complexity", &inputs, files, "risky", "owned");
    tool
}

fn scan(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    tool: &mut ToolOutcome,
    observer_sha: &str,
    inputs: &Inputs<'_>,
    files: &mut BTreeMap<String, FileEvidence>,
) -> Result<()> {
    if inputs.is_empty() {
        return Err(Error("empty_scope"));
    }
    if runtime.stop.load(Ordering::Relaxed) {
        return Err(Error("cancelled"));
    }
    let scratch = Scratch::new(&runtime.workspace.state_dir)?;
    verify_assets(scratch.path(), runtime, observer_sha)?;
    let mut observed = inputs.clone();
    let javascript: Vec<_> = inputs.iter().filter(|(_, format)| **format != "python")
        .map(|(&path, _)| path).collect();
    let metadata = if javascript.is_empty() {
        "-"
    } else {
        match javascript_structure(runtime, snapshot, scratch.path(), &javascript, tool) {
            Ok(()) => "/tool/js-structure.jsonl",
            Err(error) => {
                for path in javascript {
                    tool.issues.insert(path.into(), error.0.into());
                    observed.remove(path);
                }
                if observed.is_empty() {
                    return Err(error);
                }
                "-"
            }
        }
    };
    let mut command = python_sandbox(runtime, scratch.path())?;
    command
        .arg("--ro-bind")
        .arg(snapshot.stage())
        .args(["/snapshot", "--chdir", "/snapshot"]);
    python_args(&mut command);
    #[cfg(feature = "phase02-fixture")]
    let fault = FIXTURE_FAULTS
        .iter()
        .find(|(point, _)| crate::fixture::selected(point));
    #[cfg(feature = "phase02-fixture")]
    if let Some((point, script)) = fault {
        command.args(["-c", script]);
        let output = execution::run_fixture_tool(command, runtime.stop, point)?;
        return observe(snapshot, tool, output, &observed, files);
    }
    observer_args(&mut command).arg(metadata)
        .args(observed.keys().map(|name| Path::new("/snapshot").join(name)));
    let output = execution::run_tool(command, &[], runtime.stop)?;
    observe(snapshot, tool, output, &observed, files)
}

pub(super) fn check_installation(runtime: &Runtime<'_>) -> Result<String> {
    let scratch = Scratch::new(&runtime.workspace.state_dir)?;
    let observer_sha = hex(&Sha256::digest(OBSERVER_BYTES));
    verify_assets(scratch.path(), runtime, &observer_sha)?;
    let mut command = python_sandbox(runtime, scratch.path())?;
    command.args(["--chdir", "/tmp"]);
    python_args(&mut command);
    observer_args(&mut command).arg("-");
    let output = execution::run_probe(command, runtime.stop)?;
    let version: [u32; 3] =
        serde_json::from_slice(&output.stdout).map_err(|_| Error("runtime_unavailable"))?;
    if !output.status.success() || version[..2] != [3, 14] {
        return Err(Error("runtime_unavailable"));
    }
    let [major, minor, patch] = version;
    Ok(format!("{major}.{minor}.{patch}"))
}

fn javascript_structure(
    runtime: &Runtime<'_>,
    snapshot: &Snapshot,
    scratch: &Path,
    paths: &[&str],
    tool: &mut ToolOutcome,
) -> Result<()> {
    let node = verify_javascript_assets(runtime, scratch)?;
    fs::write(scratch.join(JS_OBSERVER), JS_OBSERVER_BYTES).map_err(|_| Error("scratch_unavailable"))?;
    let mut command = execution::sandbox();
    execution::mount_runtime(&mut command, &[&node], runtime.stop)?;
    command.arg("--ro-bind").arg(scratch).arg("/tool")
        .arg("--ro-bind").arg(snapshot.stage()).arg("/snapshot")
        .args(["--chdir", "/tmp", "--", "/tool/node", "--no-global-search-paths", "/tool/typescript_structure.cjs"])
        .args(paths.iter().map(|path| Path::new("/snapshot").join(path)));
    let output = execution::run_tool(command, &[], runtime.stop)?;
    if !output.status.success() || !output.stderr.is_empty() {
        return Err(Error("analyzer_execution_failed"));
    }
    fs::write(scratch.join("js-structure.jsonl"), output.stdout)
        .map_err(|_| Error("scratch_unavailable"))?;
    tool.provenance.extend([
        ("node_sha256".into(), NODE_SHA.into()),
        ("typescript_sha256".into(), TYPESCRIPT_SHA.into()),
        ("typescript_observer_sha256".into(), hex(&Sha256::digest(JS_OBSERVER_BYTES))),
    ]);
    Ok(())
}

pub(super) fn verify_javascript_assets(runtime: &Runtime<'_>, scratch: &Path) -> Result<PathBuf> {
    let node = scratch.join("node");
    let tools = &runtime.workspace.tool_dir;
    super::verify_sized_copy(&tools.join("node"), &node, NODE_SHA, true, runtime.stop, 160 << 20)?;
    verify_copy(&tools.join(TYPESCRIPT), &scratch.join("typescript.js"), TYPESCRIPT_SHA, false, runtime.stop)?;
    Ok(node)
}

fn verify_assets(scratch: &Path, runtime: &Runtime<'_>, observer_sha: &str) -> Result<()> {
    let tools = &runtime.workspace.tool_dir;
    verify_copy(&tools.join(OBSERVER), &scratch.join(OBSERVER), observer_sha, false, runtime.stop)?;
    for (filename, sha) in WHEELS {
        verify_copy(&tools.join(filename), &scratch.join(filename), sha, false, runtime.stop)?;
    }
    Ok(())
}

fn python_sandbox(runtime: &Runtime<'_>, scratch: &Path) -> Result<Command> {
    let mut command = execution::sandbox();
    // When zlib is built into Python, its libraries are already in Python's dependency list.
    let mut executables = vec![Path::new(PYTHON)];
    if Path::new(ZLIB)
        .try_exists()
        .map_err(|_| Error("runtime_unavailable"))?
    {
        executables.push(Path::new(ZLIB));
    }
    execution::mount_runtime(&mut command, &executables, runtime.stop)?;
    command
        .args(["--ro-bind", PYTHON, PYTHON, "--ro-bind", STDLIB, STDLIB, "--ro-bind"])
        .arg(scratch)
        .arg("/tool");
    Ok(command)
}

fn python_args(command: &mut Command) {
    command.args(["--", PYTHON, "-I", "-B", "-S"]);
}

fn observer_args(command: &mut Command) -> &mut Command {
    command
        .arg("/tool/lizard_observer.py")
        .args(WHEELS.map(|(name, _)| Path::new("/tool").join(name)))
}

#[cfg(feature = "phase02-fixture")]
const FIXTURE_FAULTS: [(&str, &str); 5] = [
    ("lizard_crash", "import os; os.kill(os.getpid(), 9)"),
    ("lizard_malformed", "print('malformed synthetic output')"),
    ("lizard_overflow", r#"
import os
for fd in (1, 2):
    for _ in range(5):
        os.write(fd, b'x' * 1048576)
"#),
    ("lizard_timeout", r#"
import os, signal, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
os.fork()
os.close(1)
os.close(2)
time.sleep(60)
"#),
    ("lizard_boundary", r#"
import errno, os, resource
assert {line.split(':')[0].strip() for line in open('/proc/net/dev').readlines()[2:]} == {'lo'}
assert 'QTK_SYNTHETIC_CREDENTIAL' not in os.environ
assert 'QTK_PHASE02_FIXTURE_FD' not in os.environ
for fd in os.listdir('/proc/self/fd'):
    try:
        target = os.readlink('/proc/self/fd/' + fd)
    except FileNotFoundError:
        continue
    assert int(fd) <= 2 and 'qtk-private-fd-canary' not in target
try:
    os.close(os.open('/snapshot/ruff_case.py', os.O_WRONLY))
except OSError as error:
    assert error.errno == errno.EROFS
else:
    raise AssertionError('snapshot is writable')
assert resource.getrlimit(resource.RLIMIT_NPROC)[1] <= 1024
assert resource.getrlimit(resource.RLIMIT_FSIZE)[1] <= 8 * 1024 * 1024
assert os.statvfs('/tmp').f_blocks * os.statvfs('/tmp').f_frsize <= 16 * 1024 * 1024
print('malformed synthetic output after successful boundary checks')
"#),
];

fn observe(
    snapshot: &Snapshot,
    tool: &mut ToolOutcome,
    output: execution::Output,
    inputs: &Inputs<'_>,
    files: &mut BTreeMap<String, FileEvidence>,
) -> Result<()> {
    if !output.status.success() {
        return Err(Error("analyzer_execution_failed"));
    }

    let mut rows = std::str::from_utf8(&output.stdout)
        .map_err(|_| INVALID)?
        .lines();
    let [major, minor, patch]: [u32; 3] =
        serde_json::from_str(rows.next().ok_or(INVALID)?).map_err(|_| INVALID)?;
    if (major, minor) != (3, 14) {
        return Err(Error("runtime_unavailable"));
    }
    tool.provenance
        .insert("python_version".into(), format!("{major}.{minor}.{patch}"));
    let mut verified = BTreeMap::new();
    let mut verified_files = BTreeMap::new();
    let mut issues = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for item in rows {
        let row: ReportRow = serde_json::from_str(item).map_err(|_| INVALID)?;
        let path = source_path(&row.path)?;
        if !inputs.contains_key(path) || !seen.insert(path.to_owned()) {
            return Err(INVALID);
        }
        match (row.issue, row.file_nloc, row.functions) {
            (None, Some(file_nloc), Some(functions)) => {
                let source = fs::read(snapshot.stage().join(path))
                    .map_err(|_| Error("snapshot_read_failed"))?;
                let physical = physical_lines(&source);
                match verify_functions(path, physical, file_nloc, &functions) {
                    Ok((rows, evidence)) => {
                        verified.insert(path.to_owned(), rows);
                        verified_files.insert(path.to_owned(), evidence);
                    }
                    Err(error) => {
                        issues.insert(path.to_owned(), error.0.to_owned());
                    }
                }
            }
            (Some(issue), None, None)
                if matches!(
                    issue.as_str(),
                    "invalid_syntax"
                        | "invalid_utf8"
                        | "parser_limit"
                        | "lizard_source_directive"
                        | "csv_observer_mismatch"
                        | "unverified_function_scope"
                        | "omitted_input"
                ) =>
            {
                issues.insert(path.to_owned(), issue);
            }
            _ => return Err(INVALID),
        }
    }
    for &path in inputs.keys().filter(|path| !seen.contains(**path)) {
        issues.insert(path.into(), "omitted_input".into());
    }
    tool.checked_paths.extend(verified.keys().cloned());
    tool.functions.extend(verified.into_values().flatten());
    tool.functions.sort_by(|left, right| {
        (&left.path, left.start_line, left.end_line).cmp(&(
            &right.path,
            right.start_line,
            right.end_line,
        ))
    });
    tool.issues.extend(issues);
    files.extend(verified_files);
    Ok(())
}

fn physical_lines(source: &[u8]) -> usize {
    // Python text input recognizes LF and CRLF as well as standalone CR.
    source
        .iter()
        .enumerate()
        .filter(|&(offset, &byte)| {
            byte == b'\n' || (byte == b'\r' && source.get(offset + 1) != Some(&b'\n'))
        })
        .count()
        + usize::from(
            source
                .last()
                .is_some_and(|byte| !matches!(byte, b'\n' | b'\r')),
        )
}

fn verify_functions(
    path: &str,
    physical: usize,
    file_nloc: u32,
    functions: &[ObservedFunction],
) -> Result<(Vec<FunctionMeasurement>, FileEvidence)> {
    if file_nloc as usize > physical {
        return Err(OWNERSHIP);
    }
    let mut owners = BTreeMap::<u32, usize>::new();
    for (index, function) in functions.iter().enumerate() {
        let (name, start, end, raw_nloc, ccn) = &function.signature;
        let [first, last] = function.scope;
        if name.len() != 64
            || !name.bytes().all(|byte| byte.is_ascii_hexdigit())
            || first == 0
            || first > *start
            || start > end
            || *end != last
            || last as usize > physical
            || *ccn == 0
            || raw_nloc.is_none() && *ccn != 1
            || !function.credited.windows(2).all(|lines| lines[0] < lines[1])
            || !function
                .credited
                .iter()
                .all(|line| (first..=last).contains(line))
        {
            return Err(OWNERSHIP);
        }
        for &line in &function.credited {
            let owner = owners.entry(line).or_insert(index);
            let current = &functions[*owner];
            let [other_start, other_end] = current.scope;
            if function.depth > current.depth && other_start <= first && last <= other_end {
                *owner = index;
            } else if *owner != index && !(current.depth > function.depth
                && first <= other_start && other_end <= last) {
                return Err(OWNERSHIP);
            }
        }
    }
    if owners.len() > file_nloc as usize {
        return Err(OWNERSHIP);
    }
    let mut owned = vec![0u32; functions.len()];
    for &index in owners.values() {
        owned[index] += 1;
    }
    let result: Vec<_> = functions
        .iter()
        .zip(owned)
        .map(|(function, nloc)| {
            let (_, _, _, raw_nloc, ccn) = function.signature;
            let [start_line, end_line] = function.scope;
            FunctionMeasurement {
                path: path.into(),
                start_line,
                end_line,
                ccn,
                raw_nloc: raw_nloc.unwrap_or(0),
                nloc,
            }
        })
        .collect();
    let risky: Vec<_> = owners.iter().filter(|(_, index)| {
        let row = &result[**index];
        row.ccn > CCN || row.nloc > NLOC
    }).map(|(&line, _)| line).collect();
    let owned: Vec<_> = owners.into_keys().collect();
    let mut units = BTreeMap::from([
        ("owned".into(), owned.len() as u64),
        ("risky".into(), risky.len() as u64),
    ]);
    let parser_only = functions.iter().filter(|row| row.signature.3.is_none()).count();
    if parser_only != 0 {
        units.insert("parser_only_functions".into(), parser_only as u64);
    }
    Ok((result, FileEvidence {
        units,
        line_sets: BTreeMap::from([("owned".into(), owned), ("risky".into(), risky)]),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_crossing_owners_of_the_same_physical_line() {
        let observed = |start, end| ObservedFunction {
            signature: ("a".repeat(64), start, end, Some(1), 1),
            scope: [start, end],
            depth: 0,
            credited: vec![3],
        };
        let functions = [observed(1, 4), observed(2, 5)];
        assert!(matches!(
            verify_functions("example.py", 5, 5, &functions),
            Err(Error("unverified_line_owners"))
        ));
    }
}
