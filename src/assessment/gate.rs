//! Versioned default gate for required observations and blocking rules.

use super::GateDecision;
use super::comparison::{Change, Status};
use crate::{Finding, FindingCategory, FindingConfidence, Gate, RunReport};

pub(super) const VERSION: &str = "quality-gate-v2";

pub(super) fn blocks(finding: &Finding) -> bool {
    finding.confidence == FindingConfidence::Confirmed
        && finding.category == FindingCategory::Test
        && matches!((finding.tool.as_str(), finding.rule.as_str()),
            ("ruff", "F631") | ("eslint", "knotfox/assert-always-true"))
}

impl Finding {
    pub(crate) fn is_confirmed_secret(&self) -> bool {
        self.category == FindingCategory::Secret && self.confidence == FindingConfidence::Confirmed
    }
}

impl GateDecision {
    pub(crate) fn explains_change(&self, change: &Change) -> bool {
        change.is_blocking() && matches!(
            (self.status, self.reason.as_deref(), change.status),
            (Gate::Fail, Some("new_blocking_findings"), Status::New)
                | (Gate::Incomplete, Some("comparison_blocking_unknown"), Status::Unknown)
        )
    }
}

pub(super) fn new_issues(reason: Option<&str>, new_blocker: bool, unknown_blocker: bool) -> GateDecision {
    match (reason, new_blocker, unknown_blocker) {
        (Some(reason), _, _) => decision(Gate::Incomplete, Some(reason)),
        (_, true, _) => decision(Gate::Fail, Some("new_blocking_findings")),
        (_, _, true) => decision(Gate::Incomplete, Some("comparison_blocking_unknown")),
        _ => decision(Gate::Pass, None),
    }
}

pub(super) fn has_secret(report: &RunReport) -> bool {
    report.security.as_ref().and_then(|security| security.secret_count).unwrap_or(0) > 0
}

pub(super) fn overall(report: &RunReport, new_issues: &GateDecision) -> GateDecision {
    if report.completeness != "complete" {
        return GateDecision {
            status: Gate::Incomplete,
            reason: report.reason.clone().or_else(|| Some("required_scan_incomplete".into())),
        };
    }
    if has_secret(report) {
        return decision(Gate::Fail, Some("secret_detected"));
    }
    new_issues.clone()
}

fn decision(status: Gate, reason: Option<&str>) -> GateDecision {
    GateDecision { status, reason: reason.map(str::to_owned) }
}
