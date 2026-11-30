//! Bounded source-only suggestions for Python, independent of the gate.

use super::{outcome, read_bounded, structural_finding};
use crate::{
    CapabilityEvidence, FindingCategory, FindingConfidence, Location, Runtime, Snapshot,
    ToolOutcome, findings::RetainedFindings,
    policy::FrozenPolicy,
};
use std::{collections::BTreeMap, sync::atomic::Ordering};

pub(super) const VERSION: (&str, &str, &str) =
    ("knotfox-advisories", env!("CARGO_PKG_VERSION"), "python-advisory-tokens/2");
const UNUSED: &str = "possibly_unused_function";
const NO_ASSERT: &str = "no_visible_assertion";
const MAX_NAMES: usize = 8192;

pub(super) fn scan(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    findings: &mut RetainedFindings<'_>,
    policy: Option<&FrozenPolicy>,
) -> ToolOutcome {
    let extension_enabled = policy.is_some_and(|policy| policy.extended_tests.value);
    let enabled =
        |rule| !policy.is_some_and(|policy| policy.advisory_suppressions.contains_key(rule));
    let unused_enabled = enabled(UNUSED);
    let tests_enabled = extension_enabled && enabled(NO_ASSERT);
    let (name, version, parser) = VERSION;
    let mut tool = outcome(name, version, parser);
    let eligible = snapshot.paths.len();
    let before = findings.observed();
    let (status, reason) = if !unused_enabled && !tests_enabled {
        ("disabled", None)
    } else if eligible == 0 {
        ("not_applicable", None)
    } else {
        match observe(snapshot, runtime, findings, &tool, unused_enabled, tests_enabled) {
            Ok(()) => {
                tool.checked_paths.clone_from(&snapshot.paths);
                (if findings.observed() == before { "clean" } else { "findings" }, None)
            }
            Err("cancelled") => ("cancelled", Some("cancelled")),
            Err(reason) => ("partial", Some(reason)),
        }
    };
    tool.status = status.into();
    // Advisory limitations must not turn a required scan into an incomplete one.
    for (capability, active) in [("unused", unused_enabled), ("test", tests_enabled)] {
        let checked = if active { tool.checked_paths.len() } else { 0 };
        tool.capability_evidence.push(CapabilityEvidence {
            capability: capability.into(),
            tool: name.into(),
            format: Some("python".into()),
            status: match (active, status) {
                (false, _) => "disabled",
                (_, "clean" | "findings") => "completed",
                (_, status) => status,
            }.into(),
            reason: if active { reason.map(str::to_owned) } else { None },
            eligible: if active { eligible } else { 0 },
            checked,
            omitted: if active { eligible - checked } else { 0 },
            files: BTreeMap::new(),
            hard_facts: BTreeMap::new(),
        });
    }
    tool
}

fn observe(
    snapshot: &Snapshot,
    runtime: &Runtime<'_>,
    findings: &mut RetainedFindings<'_>,
    tool: &ToolOutcome,
    mut unused_enabled: bool,
    tests_enabled: bool,
) -> Result<(), &'static str> {
    let mut sources = Vec::new();
    for path in &snapshot.paths {
        if runtime.stop.load(Ordering::Relaxed) {
            return Err("cancelled");
        }
        let bytes = read_bounded(
            &snapshot.stage().join(path),
            crate::sources::MAX_FILE as u64 + 1,
            "snapshot_input_unavailable",
            "input_limit",
        ).map_err(|error| error.0)?;
        let source = String::from_utf8(bytes).map_err(|_| "unsupported_source_encoding")?;
        sources.push((path.as_str(), source));
    }
    let mut definitions = BTreeMap::new();
    let mut limit_reached = false;
    for (path, source) in &sources {
        let lines: Vec<_> = source.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            if runtime.stop.load(Ordering::Relaxed) {
                return Err("cancelled");
            }
            let Some((name, column)) = definition(line) else {
                continue;
            };
            let location = || Location {
                path: (*path).to_owned(),
                start: [index as u32 + 1, column as u32 + 1],
                end: [index as u32 + 1, (column + name.len()) as u32 + 1],
            };
            if unused_enabled && name.starts_with('_') && !name.starts_with("__") {
                if definitions.len() == MAX_NAMES {
                    // Thousands of private names are beyond this advisory scope.
                    unused_enabled = false;
                    limit_reached = true;
                    definitions.clear();
                } else {
                    definitions.entry(name).or_insert_with(|| (location(), 0u8));
                }
            }
            if tests_enabled
                && name.starts_with("test_")
                && !assertion_visible(&lines[index + 1..])
            {
                push(
                    findings,
                    tool,
                    NO_ASSERT,
                    FindingCategory::Test,
                    location(),
                    "No visible assertion in the test body. A helper or test framework may perform the check.",
                );
            }
        }
    }
    if definitions.is_empty() {
        return if limit_reached { Err("advisory_scope_limit") } else { Ok(()) };
    }
    for (_, source) in &sources {
        for line in source.lines() {
            if runtime.stop.load(Ordering::Relaxed) {
                return Err("cancelled");
            }
            for token in line.split(|ch: char| !identifier_char(ch)) {
                if let Some((_, count)) = definitions.get_mut(token) {
                    *count = count.saturating_add(1);
                }
            }
        }
    }
    for (location, occurrences) in definitions.into_values() {
        if occurrences == 1 {
            push(
                findings,
                tool,
                UNUSED,
                FindingCategory::Unused,
                location,
                "Only the definition token is visible in admitted Python files. Framework registration or dynamic calls may use it.",
            );
        }
    }
    Ok(())
}

fn definition(line: &str) -> Option<(&str, usize)> {
    let rest = line
        .strip_prefix("def ")
        .or_else(|| line.strip_prefix("async def "))?;
    let name = rest.split(|ch: char| !identifier_char(ch)).next()?;
    let tail = rest[name.len()..].trim_start();
    if name.is_empty() || !name.is_ascii() || !tail.starts_with('(') || !tail.ends_with(':') {
        return None;
    }
    Some((name, line.len() - rest.len()))
}

fn identifier_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn assertion_visible(lines: &[&str]) -> bool {
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with([' ', '\t']) {
            break;
        }
        if line.split(|ch: char| !identifier_char(ch)).any(|token| {
            token == "assert" || token.starts_with("assert_") || token.starts_with("assertEqual")
        }) {
            return true;
        }
    }
    false
}

fn push(
    findings: &mut RetainedFindings<'_>,
    tool: &ToolOutcome,
    rule: &str,
    category: FindingCategory,
    location: Location,
    reason: &str,
) {
    let mut finding = structural_finding(
        tool,
        rule,
        reason.into(),
        location,
        Vec::new(),
        BTreeMap::new(),
    );
    finding.category = category;
    finding.confidence = FindingConfidence::Advisory;
    finding.severity = "info".into();
    finding.severity_reason = "Source-only advisory policy.".into();
    findings.push(finding);
}
