//! Compare immutable observations with conservative evidence requirements.

use super::{BaselineEvidence, GateDecision, ScanEvidence, ScanIdentity, gate, rating::{Axis, Grade}};
use crate::{Error, Finding, FindingCategory, FindingConfidence, Result, RunReport, ToolOutcome, digest_parts,
    sources::git_lineage::Evidence};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub(crate) const VERSION: &str = "finding-comparison-v3";
pub const PAGE_SIZE: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status { New, Existing, Resolved, BaselineOnly, Unknown }

impl Status {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::New => "new", Self::Existing => "existing", Self::Resolved => "resolved",
            Self::BaselineOnly => "baseline_only", Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Change {
    pub status: Status,
    pub tool: String,
    pub rule: String,
    pub category: FindingCategory,
    pub confidence: FindingConfidence,
    pub path: String,
    pub baseline_id: Option<String>,
    pub head_id: Option<String>,
    pub reason: Option<&'static str>,
    #[serde(skip)]
    blocking: bool,
}

impl Change {
    pub(crate) fn is_blocking(&self) -> bool {
        self.blocking
    }
}

#[derive(Debug, Serialize)]
pub struct MetricDelta {
    pub unit: &'static str,
    pub before: Option<u64>,
    pub after: Option<u64>,
    pub delta: Option<i64>,
    pub reason: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Comparison {
    pub schema_version: u32,
    pub key: String,
    pub version: &'static str,
    pub baseline_run_id: String,
    pub head_run_id: String,
    pub totals: BTreeMap<&'static str, usize>,
    pub next_offset: Option<usize>,
    pub findings: Vec<Change>,
    pub metrics: BTreeMap<String, MetricDelta>,
    pub reason: Option<&'static str>,
    pub gate: GateDecision,
    pub new_issues: GateDecision,
    pub hard_reasons: Vec<&'static str>,
    pub maintainability_grade: Option<Grade>,
    pub rated_scope: Vec<String>,
    pub assessment_id: Option<String>,
    pub used_baseline: BaselineEvidence,
    pub provenance: Value,
    #[serde(skip)]
    pub(super) baseline_scan: ScanIdentity,
    #[serde(skip)]
    pub(super) baseline_snapshot: String,
    #[serde(skip)]
    pub(super) head_scan: ScanIdentity,
}

/// Session-local continuation tokens. Bind every token to its reader and query.
#[derive(Default)]
pub(crate) struct Pages(VecDeque<(String, String, usize)>);

impl Pages {
    pub(crate) fn binding(scope: &str, head: &str, base: Option<&str>, assessment: Option<&str>) -> String {
        digest_parts(&[scope.as_bytes(), head.as_bytes(), base.unwrap_or("").as_bytes(),
            assessment.unwrap_or("").as_bytes()])
    }

    pub(crate) fn offset(&self, binding: &str, token: Option<&str>) -> Result<usize> {
        match token {
            None => Ok(0),
            Some(token) if crate::application::auth::is_hex(token, 32) => self.0.iter()
                .find(|(candidate, scope, _)| candidate == token && scope == binding)
                .map(|entry| entry.2).ok_or(Error("invalid_cursor")),
            Some(_) => Err(Error("invalid_cursor")),
        }
    }

    pub(crate) fn page(&mut self, binding: String, offset: usize, mut pair: Comparison) -> Result<Value> {
        // Bound both HTTP and doubled MCP serialization, including long paths.
        loop {
            let mut value = serde_json::to_value(&pair).map_err(|_| Error("assessment_failed"))?;
            value["next_cursor"] = json!(if pair.next_offset.is_some() { Some("0".repeat(32)) } else { None });
            if crate::mcp::fits(&value) {
                if let Some(next) = pair.next_offset {
                    value["next_cursor"] = json!(self.cursor(binding, next)?);
                }
                value.as_object_mut().expect("comparison object").remove("next_offset");
                return Ok(value);
            }
            if pair.findings.len() <= 1 { return Err(Error("finding_response_too_large")); }
            pair.findings.truncate(pair.findings.len() / 2);
            pair.next_offset = Some(offset + pair.findings.len());
        }
    }

    pub(crate) fn cursor(&mut self, binding: String, offset: usize) -> Result<String> {
        let token = crate::random_id()?;
        if self.0.len() == 4096 { self.0.pop_front(); }
        self.0.push_back((token.clone(), binding, offset));
        Ok(token)
    }
}

pub(crate) fn baseline_run<'a>(head: &'a RunReport, requested: Option<&'a str>) -> Result<(&'a str, Option<&'a str>)> {
    use super::BaselineEvidenceStatus;
    match head.assessment.as_ref().and_then(|value| value.baseline.comparison_base()) {
        Some((run_id, _, status)) if requested.is_none_or(|id| id == run_id) => {
            let replacement = match status {
                BaselineEvidenceStatus::Ready { recheck_run_id, .. } => recheck_run_id.as_deref(),
                _ => None,
            };
            Ok((run_id, replacement))
        }
        _ => Ok((requested.ok_or(Error("baseline_unavailable"))?, None)),
    }
}

impl Comparison {
    pub(crate) fn use_selected_assessment(&mut self, head: &RunReport) -> Result<()> {
        use super::BaselineEvidenceStatus;
        let Some(assessment) = &head.assessment else { return Ok(()); };
        let Some((run_id, snapshot_digest, status)) = assessment.baseline.comparison_base() else {
            return Ok(());
        };
        if run_id != self.baseline_run_id { return Ok(()); }
        if snapshot_digest != self.baseline_snapshot {
            return Err(Error("comparison_evidence_unavailable"));
        }
        self.key.clone_from(&assessment.comparison_key);
        self.gate.clone_from(&assessment.gate);
        self.new_issues.clone_from(&assessment.new_issues);
        let reason = match status {
            BaselineEvidenceStatus::Ready { scan, .. } if scan == &self.baseline_scan => return Ok(()),
            BaselineEvidenceStatus::Ready { .. } => return Err(Error("comparison_evidence_unavailable")),
            BaselineEvidenceStatus::Pending => "baseline_pending",
            BaselineEvidenceStatus::Incompatible { .. } => "baseline_incompatible",
        };
        self.reason = Some(reason);
        let count = self.totals.values().sum();
        for (name, total) in &mut self.totals {
            *total = if *name == "unknown" { count } else { 0 };
        }
        for change in &mut self.findings {
            change.status = Status::Unknown;
            change.reason = Some(reason);
        }
        self.metrics.clear();
        Ok(())
    }
}

type Group<'a> = (&'a str, &'a str, &'a str);

pub(crate) fn compare(
    base: &RunReport, head: &RunReport, base_lineage: Option<&Evidence>,
    head_lineage: Option<&Evidence>, offset: usize,
) -> Result<Comparison> {
    compare_window(base, head, base_lineage, head_lineage, offset, PAGE_SIZE)
}

pub(crate) fn compare_all(
    base: &RunReport, head: &RunReport, base_lineage: Option<&Evidence>, head_lineage: Option<&Evidence>,
) -> Result<Comparison> {
    compare_window(base, head, base_lineage, head_lineage, 0, usize::MAX)
}

fn compare_window(
    base: &RunReport, head: &RunReport, base_lineage: Option<&Evidence>,
    head_lineage: Option<&Evidence>, offset: usize, limit: usize,
) -> Result<Comparison> {
    if base.workspace_id != head.workspace_id {
        return Err(Error("run_not_found"));
    }
    let base_scan = ScanEvidence::identity(base)?;
    let head_scan = ScanEvidence::identity(head)?;
    let base_lineage = verified(base, base_lineage);
    let head_lineage = verified(head, head_lineage);
    let key = digest_parts(&[
        VERSION.as_bytes(), base.run_id.as_bytes(), head.run_id.as_bytes(),
        base_scan.digest.as_bytes(), head_scan.digest.as_bytes(),
        assessment_profile(base).as_bytes(), assessment_profile(head).as_bytes(),
        base_lineage.map_or(b"", |value| value.digest.as_bytes()),
        head_lineage.map_or(b"", |value| value.digest.as_bytes()),
    ]);
    let common = history(base_lineage, head_lineage);
    let provenance = |lineage: Option<&Evidence>| lineage.map(|value| json!({
        "ref":value.capsule.git_ref, "sha":value.capsule.selected, "role":value.capsule.role,
        "digest":value.digest,
    }));
    let mut groups = BTreeMap::<Group<'_>, (Vec<&Finding>, Vec<&Finding>)>::new();
    for finding in &base.findings {
        groups.entry(group(finding)).or_default().0.push(finding);
    }
    for finding in &head.findings {
        groups.entry(group(finding)).or_default().1.push(finding);
    }
    let profile = |report: &RunReport| report.effective_policy.as_ref().map(|policy| policy.scan_digest.clone());
    let base_coverage = base.finding_coverage();
    let head_coverage = head.finding_coverage();
    let reason = if base.assessment.is_none() || head.assessment.is_none()
        || base.scope.manifest_version != head.scope.manifest_version
    {
        Some("comparison_evidence_unavailable")
    } else if profile(base) != profile(head) {
        Some("comparison_profile_changed")
    } else if base_coverage.required_loss(&base.findings) || head_coverage.required_loss(&head.findings) {
        Some("comparison_result_loss")
    } else if base.completeness != "complete" || head.completeness != "complete" {
        Some("comparison_scan_incomplete")
    } else {
        None
    };
    let advisory_loss = base_coverage.result_loss || head_coverage.result_loss;
    let mut rows = Vec::new();
    for ((tool, _, path), (old, new)) in groups {
        let before = outcome(base, tool);
        let after = outcome(head, tool);
        let incompatible = reason.or_else(|| {
            if old.iter().chain(&new).all(|finding| finding.confidence == FindingConfidence::Advisory) {
                if advisory_loss {
                    return Some("comparison_advisory_result_loss");
                }
                if [before, after].into_iter().flatten().any(|tool|
                    !matches!(tool.status.as_str(), "clean" | "findings" | "not_applicable"))
                {
                    return Some("comparison_advisory_scan_incomplete");
                }
            }
            (!compatible(before, after)).then_some("comparison_tool_changed")
        });
        if let Some(reason) = incompatible {
            rows.extend(old.iter().map(|finding| change(Some(finding), None, Status::Unknown, Some(reason))));
            rows.extend(new.iter().map(|finding| change(None, Some(finding), Status::Unknown, Some(reason))));
            continue;
        }
        let unchanged = file_digest(base, path).zip(file_digest(head, path)).is_some_and(|(a, b)| a == b);
        let anchors = |report: &RunReport, set: &[&Finding]| {
            set.iter().map(|finding| {
                if unchanged && finding.related.iter().all(|related| file_digest(base, &related.path)
                    .zip(file_digest(head, &related.path)).is_some_and(|(a, b)| a == b))
                {
                    Some(finding.fingerprint.clone())
                } else {
                    report.comparison_anchors.get(&finding.fingerprint).cloned()
                }
            }).collect::<Vec<_>>()
        };
        let (a, b) = (anchors(base, &old), anchors(head, &new));
        let mut paired = BTreeSet::new();
        for (i, finding) in old.iter().enumerate() {
            let unique = a[i].as_ref().filter(|anchor|
                a.iter().filter(|value| value.as_ref() == Some(anchor)).count() == 1);
            let candidate = unique.and_then(|anchor| {
                let mut matches = b.iter().enumerate().filter(|(_, value)| value.as_ref() == Some(anchor));
                let index = matches.next()?.0;
                matches.next().is_none().then_some(index)
            });
            if let Some(index) = candidate {
                paired.insert(index);
                rows.push(change(Some(finding), Some(new[index]), Status::Existing, None));
                continue;
            }
            let ambiguous = !new.is_empty() && (unique.is_none() || b.iter().any(Option::is_none)
                || b.iter().any(|anchor| anchor == &a[i]));
            let (status, why) = if ambiguous {
                (Status::Unknown, Some("comparison_ambiguous_anchor"))
            } else if covered(head, after, finding) {
                (Status::Resolved, None)
            } else if absent(head, path) && possible_relocation(base, head, finding) {
                (Status::Unknown, Some("comparison_possible_relocation"))
            } else if absent(head, path) {
                match &common {
                    Some(history) if history.only_baseline(path) =>
                        (Status::BaselineOnly, Some("comparison_branch_diverged")),
                    Some(history) if history.head_descends || history.common_has(path) => (Status::Resolved, None),
                    _ if base.base == head.base => (Status::Resolved, None),
                    _ => (Status::Unknown, Some("comparison_lineage_unavailable")),
                }
            } else {
                (Status::Unknown, Some("comparison_path_not_checked"))
            };
            rows.push(change(Some(finding), None, status, why));
        }
        for (i, finding) in new.iter().enumerate().filter(|(i, _)| !paired.contains(i)) {
            let ambiguous = !old.is_empty() && (b[i].is_none()
                || b.iter().filter(|anchor| *anchor == &b[i]).count() != 1
                || a.iter().any(|anchor| anchor.is_none() || anchor == &b[i]));
            let (status, why) = if ambiguous {
                (Status::Unknown, Some("comparison_ambiguous_anchor"))
            } else if absent(base, path) && possible_relocation(head, base, finding) {
                (Status::Unknown, Some("comparison_possible_relocation"))
            } else if covered(base, before, finding) || (absent(base, path)
                && (base.base == head.base || common.is_some()))
            {
                (Status::New, None)
            } else {
                (Status::Unknown, Some("comparison_path_not_checked"))
            };
            rows.push(change(None, Some(finding), status, why));
        }
    }
    let mut totals = [Status::New, Status::Existing, Status::Resolved, Status::BaselineOnly, Status::Unknown]
        .into_iter().map(|status| (status.as_str(), 0)).collect::<BTreeMap<_, _>>();
    for row in &rows {
        *totals.get_mut(row.status.as_str()).expect("all statuses") += 1;
    }
    if offset > rows.len() {
        return Err(Error("invalid_comparison_offset"));
    }
    let next_offset = (rows.len() - offset > limit).then(|| offset + limit);
    let new_issues = gate::new_issues(
        reason,
        rows.iter().any(|row| row.blocking && row.status == Status::New),
        rows.iter().any(|row| row.blocking && row.status == Status::Unknown),
    );
    Ok(Comparison {
        schema_version: 1, key, version: VERSION, baseline_run_id: base.run_id.clone(), head_run_id: head.run_id.clone(),
        totals, next_offset, findings: rows.into_iter().skip(offset).take(limit).collect(),
        metrics: metrics(base, head), reason,
        gate: gate::overall(head, &new_issues), new_issues,
        hard_reasons: if gate::has_secret(head) { vec!["secret_detected"] } else { Vec::new() },
        maintainability_grade: head.maintainability.as_ref().and_then(|rating| rating.grade),
        rated_scope: head.maintainability.as_ref().map(|rating| rating.rated_scope.clone()).unwrap_or_default(),
        assessment_id: head.assessment.as_ref().map(|assessment| assessment.id.clone()),
        used_baseline: head.assessment.as_ref().map(|assessment| assessment.baseline.clone()).unwrap_or_default(),
        provenance: json!({"baseline":provenance(base_lineage), "head":provenance(head_lineage),
            "common_sha":common.as_ref().map(|history| history.fork)}),
        baseline_scan: base_scan,
        baseline_snapshot: base.snapshot_digest.clone(),
        head_scan,
    })
}

fn group(finding: &Finding) -> Group<'_> {
    (&finding.tool, &finding.rule, &finding.path)
}

fn change(base: Option<&Finding>, head: Option<&Finding>, status: Status, reason: Option<&'static str>) -> Change {
    let finding = head.or(base).expect("one observation exists");
    Change {
        status, reason, tool: finding.tool.clone(), rule: finding.rule.clone(), path: finding.path.clone(),
        category: finding.category, confidence: finding.confidence,
        blocking: gate::blocks(finding),
        baseline_id: base.map(|value| value.id.clone()), head_id: head.map(|value| value.id.clone()),
    }
}

fn outcome<'a>(report: &'a RunReport, tool: &str) -> Option<&'a ToolOutcome> {
    report.tools.iter().find(|value| value.tool == tool)
}

fn compatible(base: Option<&ToolOutcome>, head: Option<&ToolOutcome>) -> bool {
    base.zip(head).is_some_and(|(base, head)| crate::analyzers::same_configuration(base, head))
}

fn file_digest<'a>(report: &'a RunReport, path: &str) -> Option<&'a str> {
    report.scope.manifest.iter().find(|row| row.path.as_deref() == Some(path)
        && row.reason.is_none()).and_then(|row| row.sha256.as_deref())
}

fn absent(report: &RunReport, path: &str) -> bool {
    report.scope.manifest.iter().find(|row| row.path.as_deref() == Some(path))
        .is_none_or(|row| row.reason.as_deref() == Some("deleted"))
}

fn possible_relocation(from: &RunReport, to: &RunReport, finding: &Finding) -> bool {
    let digest = file_digest(from, &finding.path);
    let anchor = from.comparison_anchors.get(&finding.fingerprint);
    digest.is_some_and(|digest| to.scope.manifest.iter().any(|row| row.reason.is_none()
        && row.path.as_ref().is_some_and(|path| path != &finding.path)
        && row.sha256.as_deref() == Some(digest)))
        || anchor.is_some_and(|anchor| to.findings.iter().any(|other|
            other.path != finding.path && other.tool == finding.tool && other.rule == finding.rule
                && to.comparison_anchors.get(&other.fingerprint) == Some(anchor)))
}

fn assessment_profile(report: &RunReport) -> &str {
    report.effective_policy.as_ref().map_or("legacy", |policy| policy.assessment_digest.as_str())
}

fn covered(report: &RunReport, tool: Option<&ToolOutcome>, finding: &Finding) -> bool {
    let path_supported = |path: &str| {
        if report.scope.manifest.iter().any(|row| row.path.as_deref() == Some(path)
            && row.size == Some(0) && row.reason.as_deref() == Some("empty_file"))
        {
            return true;
        }
        file_digest(report, path).is_some() && tool.is_some_and(|tool|
            tool.checked_paths.iter().any(|checked| checked == path) && !tool.issues.contains_key(path))
    };
    path_supported(&finding.path) && finding.related.iter().all(|row| path_supported(&row.path))
}

fn verified<'a>(report: &RunReport, evidence: Option<&'a Evidence>) -> Option<&'a Evidence> {
    evidence.filter(|value| value.valid() && value.capsule.selected == report.base
        && report.scope.content_digest(value.capsule.manifest_version).ok().as_deref() == Some(&value.capsule.content))
}

struct History<'a> {
    base: &'a Evidence,
    head: &'a Evidence,
    fork: &'a str,
    base_prefix: BTreeSet<&'a str>,
    head_prefix: BTreeSet<&'a str>,
    head_descends: bool,
}

impl History<'_> {
    fn common_has(&self, path: &str) -> bool {
        self.base.capsule.commits[self.fork].paths.contains(path)
    }

    fn only_baseline(&self, path: &str) -> bool {
        !self.common_has(path) && !self.base_prefix.is_empty()
            && self.base.capsule.commits[&self.base.capsule.selected].paths.contains(path)
            && self.head_prefix.iter().all(|id| !self.head.capsule.commits[*id].paths.contains(path))
    }
}

fn ancestors<'a>(evidence: &'a Evidence, start: &'a str, stop: Option<&str>) -> (BTreeSet<&'a str>, bool) {
    let mut ancestors = BTreeSet::new();
    let mut pending = vec![start];
    let mut full = true;
    while let Some(id) = pending.pop() {
        if Some(id) == stop || !ancestors.insert(id) {
            continue;
        }
        match evidence.capsule.commits.get(id) {
            Some(commit) => pending.extend(commit.parents.iter().map(String::as_str)),
            None => full = false,
        }
    }
    (ancestors, full)
}

fn history<'a>(base: Option<&'a Evidence>, head: Option<&'a Evidence>) -> Option<History<'a>> {
    let (base, head) = base.zip(head)?;
    if base.capsule.registration != head.capsule.registration
        || base.capsule.origin != head.capsule.origin
        || base.capsule.scope_policy != head.capsule.scope_policy
        || base.capsule.manifest_version != head.capsule.manifest_version
    {
        return None;
    }
    let common: BTreeSet<_> = ancestors(base, &base.capsule.selected, None).0
        .intersection(&ancestors(head, &head.capsule.selected, None).0).copied()
        .filter(|id| base.capsule.commits.contains_key(*id) && head.capsule.commits.contains_key(*id))
        .collect();
    let mut older = BTreeSet::new();
    for id in &common {
        older.extend(ancestors(base, id, None).0.into_iter().filter(|older| older != id));
    }
    let mut forks = common.difference(&older).copied();
    let fork = forks.next()?;
    if forks.next().is_some() || base.capsule.commits[fork].paths != head.capsule.commits[fork].paths {
        return None;
    }
    let (base_prefix, base_full) = ancestors(base, &base.capsule.selected, Some(fork));
    let (head_prefix, head_full) = ancestors(head, &head.capsule.selected, Some(fork));
    (base_full && head_full).then_some(History {
        base, head, fork, base_prefix, head_prefix, head_descends: fork == base.capsule.selected,
    })
}

fn metrics(base: &RunReport, head: &RunReport) -> BTreeMap<String, MetricDelta> {
    let versions = (
        compatible(outcome(base, "jscpd"), outcome(head, "jscpd")),
        compatible(outcome(base, "lizard"), outcome(head, "lizard")),
    );
    let policy_matches = base.effective_policy.as_ref().zip(head.effective_policy.as_ref())
        .is_some_and(|(base, head)| base.assessment_digest == head.assessment_digest);
    let (Some(base), Some(head)) = (&base.maintainability, &head.maintainability) else {
        return BTreeMap::new();
    };
    let names = base.areas.keys().chain(head.areas.keys()).collect::<BTreeSet<_>>();
    let mut result = BTreeMap::new();
    for name in names {
        for axis in ["duplication", "complexity"] {
            let index = |rating: &super::rating::Maintainability| -> Option<Axis> {
                rating.areas.get(name).map(|area| if axis == "duplication" {
                    area.duplication.clone()
                } else { area.complexity.clone() })
            };
            let (a, b) = (index(base), index(head));
            let scope_matches = policy_matches && base.policy == head.policy && base.rated_scope == head.rated_scope
                && a.as_ref().zip(b.as_ref()).is_some_and(|(a, b)| a.formats == b.formats);
            let version_matches = if axis == "duplication" { versions.0 } else { versions.1 };
            let before = a.and_then(|axis| axis.percent_hundredths);
            let after = b.and_then(|axis| axis.percent_hundredths);
            let delta = before.zip(after).filter(|_| scope_matches && version_matches)
                .map(|(a, b)| b as i64 - a as i64);
            result.insert(format!("{name}/{axis}"), MetricDelta {
                unit: "percentage_point_hundredths", before, after, delta,
                reason: delta.is_none().then_some(if !scope_matches {
                    "metric_scope_changed"
                } else if !version_matches {
                    "metric_tool_changed"
                } else {
                    "metric_incomplete"
                }),
            });
        }
    }
    result
}
