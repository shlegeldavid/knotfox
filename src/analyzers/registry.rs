//! Capability declarations and coverage from the adapters that actually ran.

use crate::{CapabilityEvidence, Snapshot, ToolOutcome};
use serde::Serialize;

const FORMATS: &[&str] = &[
    "python", "javascript", "typescript", "nodejs", "shell", "dockerfile", "iac", "go",
    "rust", "c", "cpp",
];
const CAPABILITIES: &[&str] = &[
    "lint", "unused", "test", "duplication", "complexity", "secret", "dependency", "iac",
];

struct Adapter {
    tool: &'static str,
    formats: &'static [&'static str],
    checks: &'static [&'static str],
    scope: &'static str,
    limitation: &'static str,
}

// An installed binary alone does not prove any capability.
const ADAPTERS: &[Adapter] = &[
    Adapter {
        tool: "ruff",
        formats: &["python"],
        checks: &["lint", "unused", "test"],
        scope: "python_py_files",
        limitation: "F401, F841 and F631; token-only private function advisories and optional top-level test advisory",
    },
    Adapter {
        tool: "jscpd",
        formats: &["python", "javascript", "typescript", "shell", "dockerfile", "go", "rust", "c", "cpp"],
        checks: &["duplication"],
        scope: "admitted_structural_source",
        limitation: "exact token pairs only; unsupported names and oversized files are reported as omitted",
    },
    Adapter {
        tool: "lizard",
        formats: &["python", "javascript", "typescript"],
        checks: &["complexity"],
        scope: "admitted_python_javascript_typescript",
        limitation: "functions matched to parser evidence; unsupported syntax or ownership is reported",
    },
    Adapter {
        tool: "eslint",
        formats: &["javascript", "typescript"],
        checks: &["lint", "unused", "test"],
        scope: "admitted_javascript_typescript_source",
        limitation: "source-only local bindings and imported Node asserts of literal true; no project build or type resolution",
    },
    Adapter {
        tool: "shellcheck",
        formats: &["shell"],
        checks: &["lint"],
        scope: "admitted_shell_source",
        limitation: "external sources are unavailable; potential inline directives make the file incomplete",
    },
    Adapter {
        tool: "hadolint",
        formats: &["dockerfile"],
        checks: &["lint"],
        scope: "admitted_dockerfile_source",
        limitation: "static instructions only; inline ignores are disabled",
    },
    Adapter {
        tool: "gitleaks",
        formats: FORMATS,
        checks: &["secret"],
        scope: "admitted_regular_text",
        limitation: "pinned rules and built-in allowlists; source values and scanner text are discarded",
    },
    Adapter {
        tool: "trivy",
        formats: &["nodejs"],
        checks: &["dependency"],
        scope: "admitted_npm_lockfiles",
        limitation: "opt-in, npm package-lock only, with separate pinned offline vulnerability data",
    },
    Adapter {
        tool: "trivy",
        formats: &["iac"],
        checks: &["iac"],
        scope: "admitted_kubernetes_yaml",
        limitation: "opt-in, Kubernetes YAML only, with separate pinned offline checks",
    },
];

#[derive(Serialize)]
pub(crate) struct Cell {
    format: &'static str,
    capability: &'static str,
    support: &'static str,
    tool: Option<&'static str>,
    version: Option<&'static str>,
    parser_version: Option<&'static str>,
    data_version: Option<&'static str>,
    scope: Option<&'static str>,
    source_only: bool,
    limitation: &'static str,
}

pub(crate) fn matrix() -> Vec<Cell> {
    FORMATS.iter().flat_map(|&format| {
        CAPABILITIES.iter().map(move |&capability| {
            let adapter = ADAPTERS.iter().find(|adapter| {
                adapter.formats.contains(&format) && adapter.checks.contains(&capability)
            });
            let versions = adapter.and_then(|adapter| {
                super::TOOL_VERSIONS.iter().chain(&super::lint::VERSIONS).chain(&super::security::VERSIONS)
                    .find(|(tool, _, _)| *tool == adapter.tool)
            });
            let support = match (adapter, capability) {
                (Some(_), "unused" | "test" | "dependency" | "iac") => "partial",
                (Some(_), _) => "supported",
                (None, "complexity" | "duplication" | "unused" | "test")
                    if matches!(format, "nodejs" | "iac" | "dockerfile") => "not_applicable",
                _ => "unsupported",
            };
            Cell {
                format,
                capability,
                support,
                tool: adapter.map(|adapter| adapter.tool),
                version: versions.map(|(_, version, _)| *version),
                parser_version: versions.map(|(_, _, parser)| *parser),
                data_version: match capability {
                    "dependency" if adapter.is_some() => Some(super::security::DB.manifest),
                    "iac" if adapter.is_some() => Some(super::security::CHECKS.manifest),
                    _ => None,
                },
                scope: adapter.map(|adapter| adapter.scope),
                source_only: true,
                limitation: match (adapter, support) {
                    (Some(adapter), _) => adapter.limitation,
                    (None, "not_applicable") => "this check does not apply to this format",
                    _ => "no verified adapter for this format",
                },
            }
        })
    }).collect()
}

pub(super) fn evidence(tool: &ToolOutcome, snapshot: &Snapshot) -> Vec<CapabilityEvidence> {
    let Some(adapter) = ADAPTERS.iter().find(|adapter| adapter.tool == tool.tool) else {
        return Vec::new();
    };
    let eligible = snapshot.paths.len();
    let checked = tool.checked_paths.len();
    let omitted = eligible.saturating_sub(checked);
    let reason = tool.reason.as_deref().or_else(|| {
        tool.metric.as_ref().and_then(|metric| metric.reason.as_deref())
    });
    let status = match (tool.status.as_str(), reason) {
        ("disabled", _) => "disabled",
        ("unavailable", _) => "unavailable",
        (_, Some("cancelled")) => "cancelled",
        (_, Some("tool_timeout")) => "timed_out",
        (_, Some("tool_unavailable" | "boundary_unavailable" | "tool_version_mismatch" |
                "tool_integrity")) => "unavailable",
        (_, Some("empty_scope")) | ("not_applicable", _) => "not_applicable",
        ("clean" | "findings", _) => "completed",
        (_, _) if checked > 0 => "partial",
        _ => "failed",
    };
    adapter.checks.iter().map(|&capability| CapabilityEvidence {
        capability: capability.into(),
        tool: tool.tool.clone(),
        format: Some("python".into()),
        status: status.into(),
        reason: reason.map(str::to_owned),
        eligible,
        checked,
        omitted,
        files: Default::default(),
        hard_facts: Default::default(),
    }).collect()
}
