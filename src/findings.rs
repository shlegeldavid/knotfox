//! Stable, workspace-scoped views of the findings in a terminal run.

use crate::{
    Error, Finding, FindingConfidence, Gate, Result, RunReport, application::WorkspaceKey,
    digest_parts, random_id,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    cmp::Ordering,
    collections::{BTreeSet, VecDeque},
};

pub(crate) const DEFAULT_PAGE: usize = 20;
pub(crate) const MAX_PAGE: usize = 100;
pub(crate) const MAX_RESPONSE: usize = 64 * 1024;
const MAX_CURSORS: usize = 4096;
const ORDER_VERSION: u32 = 1;
const TOKEN_WIDTH_SAMPLE: &str = "00000000000000000000000000000000";
const INVALID_CURSOR: Error = Error("invalid_cursor");
const TOO_LARGE: Error = Error("finding_response_too_large");
pub(crate) const MAX_RETAINED_COUNT: usize = 2048;
pub(crate) const MAX_RETAINED_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const RETENTION_LIMIT: &str = "finding_retention_limit";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Retention {
    pub(crate) max_count: usize,
    pub(crate) max_bytes: usize,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            max_count: MAX_RETAINED_COUNT,
            max_bytes: MAX_RETAINED_BYTES,
        }
    }
}

impl Retention {
    pub(crate) fn validate(self) -> Result<Self> {
        if (1..=MAX_RETAINED_COUNT).contains(&self.max_count)
            && (1..=MAX_RETAINED_BYTES).contains(&self.max_bytes)
        {
            Ok(self)
        } else {
            Err(Error("invalid_owner_config"))
        }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct FindingCoverage {
    pub observed_count: usize,
    pub retained_count: usize,
    pub total_count: Option<usize>,
    pub result_loss: bool,
    pub result_loss_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmed_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advisory_count: Option<usize>,
}

pub(crate) fn decode_coverage<'de, D>(
    decoder: D,
) -> std::result::Result<Option<FindingCoverage>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct Fields {
        #[serde(default, deserialize_with = "present")]
        observed_count: Option<usize>,
        #[serde(default, deserialize_with = "present")]
        retained_count: Option<usize>,
        #[serde(default, deserialize_with = "present")]
        result_loss: Option<bool>,
        total_count: Option<usize>,
        result_loss_reason: Option<String>,
        confirmed_count: Option<usize>,
        advisory_count: Option<usize>,
    }

    fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
        decoder: D,
    ) -> std::result::Result<Option<T>, D::Error> {
        T::deserialize(decoder).map(Some)
    }

    let fields = Fields::deserialize(decoder)?;
    match (fields.observed_count, fields.retained_count, fields.result_loss) {
        (Some(observed_count), Some(retained_count), Some(result_loss)) => Ok(Some(FindingCoverage {
            observed_count,
            retained_count,
            total_count: fields.total_count,
            result_loss,
            result_loss_reason: fields.result_loss_reason,
            confirmed_count: fields.confirmed_count,
            advisory_count: fields.advisory_count,
        })),
        (None, None, None) if fields.total_count.is_none() && fields.result_loss_reason.is_none()
            && fields.confirmed_count.is_none() && fields.advisory_count.is_none() => {
            Ok(None)
        }
        _ => Err(serde::de::Error::custom("partial finding coverage")),
    }
}

impl FindingCoverage {
    fn new(observed: usize, retained: usize, advisories: usize, missing: Option<&str>) -> Self {
        let reason = if retained < observed {
            Some(RETENTION_LIMIT)
        } else {
            missing
        };
        Self {
            observed_count: observed,
            retained_count: retained,
            total_count: missing.is_none().then_some(observed),
            result_loss: reason.is_some(),
            result_loss_reason: reason.map(str::to_owned),
            confirmed_count: (advisories > 0).then_some(observed - advisories),
            advisory_count: (advisories > 0).then_some(advisories),
        }
    }

    pub(crate) fn from_legacy(report: &RunReport) -> Self {
        let missing = (report.gate == Gate::Incomplete)
            .then_some(report.reason.as_deref().unwrap_or("analysis_incomplete"));
        Self::new(report.findings.len(), report.findings.len(), 0, missing)
    }

    pub(crate) fn confirmed(&self) -> usize {
        self.confirmed_count.unwrap_or(self.observed_count)
    }

    pub(crate) fn required_loss(&self, findings: &[Finding]) -> bool {
        self.total_count.is_none() || self.confirmed() > findings.iter()
            .filter(|item| item.confidence == FindingConfidence::Confirmed).count()
    }

    pub(crate) fn matches(&self, report: &RunReport) -> bool {
        let advisories = report.findings.iter()
            .filter(|item| item.confidence == FindingConfidence::Advisory).count();
        let observed_advisories = self.advisory_count.unwrap_or_default();
        self.retained_count == report.findings.len()
            && self.observed_count >= self.retained_count
            && self.total_count.is_none_or(|total| total == self.observed_count)
            && self.result_loss
                == (self.total_count.is_none() || self.retained_count < self.observed_count)
            && self.result_loss == self.result_loss_reason.is_some()
            && self.confirmed_count.is_some() == self.advisory_count.is_some()
            && self.confirmed().checked_add(observed_advisories) == Some(self.observed_count)
            && observed_advisories >= advisories
            && self.confirmed() >= self.retained_count.saturating_sub(advisories)
            && (!self.required_loss(&report.findings) || report.gate == Gate::Incomplete)
    }

    pub(crate) fn add_to(&self, body: &mut Value) {
        body["observed_count"] = json!(self.observed_count);
        body["retained_count"] = json!(self.retained_count);
        body["total_count"] = json!(self.total_count);
        body["result_loss"] = json!(self.result_loss);
        body["result_loss_reason"] = json!(self.result_loss_reason);
        if let Some(advisories) = self.advisory_count {
            body["advisory_count"] = json!(advisories);
            body["confirmed_count"] = json!(self.confirmed());
        }
    }
}

struct RankedFinding(Finding, usize);

impl Ord for RankedFinding {
    fn cmp(&self, other: &Self) -> Ordering {
        order_key(&self.0).cmp(&order_key(&other.0))
    }
}

impl PartialOrd for RankedFinding {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for RankedFinding {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for RankedFinding {}

pub(crate) struct RetainedFindings<'a> {
    run_id: &'a str,
    limits: Retention,
    observed: usize,
    advisories: usize,
    bytes: usize,
    entries: BTreeSet<RankedFinding>,
    first_discarded: Option<RankedFinding>,
}

impl<'a> RetainedFindings<'a> {
    pub(crate) fn new(run_id: &'a str, limits: Retention) -> Self {
        Self {
            run_id,
            limits,
            observed: 0,
            advisories: 0,
            bytes: 0,
            entries: BTreeSet::new(),
            first_discarded: None,
        }
    }

    pub(crate) fn observed(&self) -> usize {
        self.observed
    }

    pub(crate) fn push(&mut self, mut finding: Finding) {
        self.observed += 1;
        self.advisories += usize::from(finding.confidence == FindingConfidence::Advisory);
        finding.id = digest_parts(&[
            self.run_id.as_bytes(),
            finding.fingerprint.as_bytes(),
            &(self.observed as u64).to_le_bytes(),
        ]);
        let mut entry = RankedFinding(finding, 0);
        if self.first_discarded.as_ref().is_some_and(|discarded| &entry >= discarded) {
            return;
        }
        // Include one byte per record for its delimiter in the stored findings list.
        entry.1 = serde_json::to_vec(&entry.0).expect("finding fields serialize to JSON").len() + 1;
        // Preserve an ordered prefix even when a later, higher-priority record changes its end.
        self.bytes += entry.1;
        self.entries.insert(entry);
        while self.entries.len() > self.limits.max_count || self.bytes > self.limits.max_bytes {
            let discarded = self.entries.pop_last().expect("the over-budget entry exists");
            self.bytes -= discarded.1;
            self.first_discarded = Some(discarded);
        }
    }

    pub(crate) fn finish(self, missing: Option<&str>) -> (Vec<Finding>, FindingCoverage) {
        let coverage = FindingCoverage::new(self.observed, self.entries.len(), self.advisories, missing);
        let findings = self.entries.into_iter().map(|entry| entry.0).collect();
        (findings, coverage)
    }
}

#[derive(PartialEq, Eq)]
struct Position {
    workspace: WorkspaceKey,
    run_id: String,
    limit: usize,
    order_version: u32,
    advisory_only: bool,
    index: usize,
}

#[derive(Default)]
pub(crate) struct Cursors(VecDeque<(String, Position)>);

impl Cursors {
    pub(crate) fn page_filtered(
        &mut self,
        workspace: &WorkspaceKey,
        report: &RunReport,
        limit: usize,
        cursor: Option<&str>,
        advisory_only: bool,
        fits: impl Fn(&Value) -> bool,
    ) -> Result<Value> {
        let mut position = Position {
            workspace: workspace.clone(),
            run_id: report.run_id.clone(),
            limit,
            order_version: ORDER_VERSION,
            advisory_only,
            index: 0,
        };
        if let Some(cursor) = cursor {
            let (_, saved) = self.0.iter().find(|(token, _)| token == cursor).ok_or(INVALID_CURSOR)?;
            position.index = saved.index;
            if *saved != position || position.index >= report.findings.len() {
                return Err(INVALID_CURSOR);
            }
        }

        let mut ordered: Vec<_> = report.findings.iter()
            .filter(|finding| !advisory_only || finding.confidence == FindingConfidence::Advisory)
            .collect();
        ordered.sort_unstable_by_key(|finding| order_key(finding));
        let start = position.index;
        let end = (start + limit).min(ordered.len());
        let candidates: Vec<_> = ordered[start..end]
            .iter()
            .map(|finding| projection(finding))
            .collect();
        let coverage = report.finding_coverage();
        let page = |size, cursor| {
            let mut value = json!({
                "schema_version": 1, "run_id": report.run_id, "finding_count": report.finding_count,
                "gate": report.gate, "completeness": report.completeness,
                "findings": &candidates[..size], "next_cursor": cursor,
            });
            coverage.add_to(&mut value);
            value
        };

        let mut left = usize::from(end > start);
        let mut right = end - start;
        let mut accepted = None;
        while left <= right {
            let size = left + (right - left) / 2;
            let next = start + size;
            // Tokens contain the same number of ASCII bytes as this sample.
            let cursor = (next < ordered.len()).then_some(TOKEN_WIDTH_SAMPLE);
            let value = page(size, cursor);
            if fits(&value) {
                accepted = Some((next, value));
                left = size + 1;
            } else if size > 0 {
                right = size - 1;
            } else {
                break;
            }
        }
        let (next, mut value) = accepted.ok_or(TOO_LARGE)?;
        if next < ordered.len() {
            position.index = next;
            value["next_cursor"] = self.token(position)?.into();
        }
        Ok(value)
    }

    fn token(&mut self, position: Position) -> Result<String> {
        if let Some((token, _)) = self.0.iter().find(|(_, saved)| *saved == position) {
            return Ok(token.clone());
        }
        let mut token = random_id()?;
        while self.0.iter().any(|(existing, _)| *existing == token) {
            token = random_id()?;
        }
        if self.0.len() == MAX_CURSORS {
            self.0.pop_front();
        }
        self.0.push_back((token.clone(), position));
        Ok(token)
    }
}

pub(crate) fn order_key(finding: &Finding) -> (FindingConfidence, u8, &str, [u32; 2], &str, &str, &str) {
    let priority = match finding.severity.as_str() {
        "critical" => 0,
        "error" => 1,
        "warning" => 2,
        "info" => 3,
        _ => 4,
    };
    (finding.confidence, priority, &finding.path, finding.start, &finding.tool, &finding.rule, &finding.id)
}

pub(crate) fn detail(report: &RunReport, id: &str) -> Result<Value> {
    let finding = report.findings.iter().find(|finding| finding.id == id)
        .ok_or(Error("finding_not_found"))?;
    let metric = report.tools.iter().find(|tool| tool.tool == finding.tool)
        .and_then(|tool| tool.metric.as_ref());
    let mut value = json!({
        "schema_version": 1,
        "run_id": report.run_id,
        "finding_count": report.finding_count,
        "gate": report.gate,
        "completeness": report.completeness,
        "finding": projection(finding),
        "config_digest": report.config_digest,
        "toolchain_digest": report.toolchain_digest,
        "evidence_unit": metric.map(|metric| &metric.unit),
        "scope": {
            "language": report.scope.language,
            "analyzed_files": report.scope.analyzed_files,
            "analyzed_bytes": report.scope.analyzed_bytes,
        },
    });
    report.finding_coverage().add_to(&mut value);
    Ok(value)
}

fn projection(finding: &Finding) -> Value {
    let mut value = json!({
        "id": finding.id, "fingerprint": finding.fingerprint,
        "fingerprint_version": finding.fingerprint_version,
        "tool": finding.tool, "rule": finding.rule, "reason": finding.reason,
        "severity": finding.severity, "raw_severity": finding.raw_severity,
        "severity_reason": finding.severity_reason,
        "category": finding.category, "confidence": finding.confidence,
        "path": finding.path, "start": finding.start, "end": finding.end,
    });
    if !finding.related.is_empty() {
        value["related"] = json!(finding.related);
    }
    if !finding.measurements.is_empty() {
        value["measurements"] = json!(finding.measurements);
    }
    if let Some(provenance) = &finding.provenance {
        value["provenance"] = json!({"version": provenance.version, "parser_version": provenance.parser_version});
    }
    if let Some(dependency) = &finding.dependency {
        value["dependency"] = json!(dependency);
    }
    value
}
