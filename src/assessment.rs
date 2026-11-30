//! User-facing assessments derived from verified scan evidence.

pub mod rating;
pub mod comparison;
mod gate;

use crate::{CapabilityEvidence, Error, Finding, FindingCoverage, Gate, Result, RunReport, Snapshot,
    ToolOutcome, digest_parts, hex, policy::FrozenPolicy, sources::{Scope, components::StructuralScope}};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, io};

const SCAN_VERSION: u32 = 1;
const ASSESSMENT_VERSION: u32 = 1;

/// The reusable scanner payload. Run-local finding IDs and assessment policy
/// are deliberately excluded from its identity.
#[derive(Serialize)]
pub(crate) struct ScanEvidence<'a> {
    version: u32,
    snapshot: &'a str,
    scope: &'a Scope,
    scanner_policy: Option<&'a str>,
    toolchain: &'a str,
    completeness: &'a str,
    reason: Option<&'a str>,
    finding_coverage: FindingCoverage,
    findings: Vec<Finding>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    anchors: &'a BTreeMap<String, String>,
    tools: &'a [ToolOutcome],
    capabilities: &'a [CapabilityEvidence],
}

impl<'a> ScanEvidence<'a> {
    fn from_report(report: &'a RunReport) -> Self {
        let mut findings = report.findings.clone();
        for finding in &mut findings {
            finding.id.clear();
        }
        Self {
            version: SCAN_VERSION,
            snapshot: &report.snapshot_digest,
            scope: &report.scope,
            scanner_policy: report.effective_policy.as_ref().map(|policy| policy.scan_digest.as_str()),
            toolchain: &report.toolchain_digest,
            completeness: &report.completeness,
            reason: (report.completeness != "complete").then_some(report.reason.as_deref()).flatten(),
            finding_coverage: report.finding_coverage(),
            findings,
            anchors: &report.comparison_anchors,
            tools: &report.tools,
            capabilities: &report.capability_evidence,
        }
    }

    pub(crate) fn identity(report: &'a RunReport) -> Result<ScanIdentity> {
        let mut digest = EvidenceDigest { hash: Sha256::new(), bytes: 0 };
        serde_json::to_writer(&mut digest, &Self::from_report(report))
            .map_err(|_| Error("assessment_failed"))?;
        Ok(ScanIdentity { digest: hex(&digest.hash.finalize()), bytes: digest.bytes })
    }
}

struct EvidenceDigest {
    hash: Sha256,
    bytes: u64,
}

impl io::Write for EvidenceDigest {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.hash.update(bytes);
        self.bytes += bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanIdentity {
    pub digest: String,
    pub bytes: u64,
}

/// The exact evidence used by a comparison, including rechecks at the same
/// logical baseline revision.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BaselineEvidence {
    #[default]
    Absent,
    Selected {
        revision: u64,
        run_id: String,
        snapshot_digest: String,
        target_toolchain: String,
        target_profile: String,
        #[serde(flatten)]
        status: BaselineEvidenceStatus,
    },
    PullRequest {
        number: i64,
        episode: i64,
        observation_revision: i64,
        merge_base_sha: Option<String>,
        run_id: Option<String>,
        snapshot_digest: Option<String>,
        #[serde(flatten)]
        status: BaselineEvidenceStatus,
    },
}

impl BaselineEvidence {
    pub(crate) fn comparison_base(&self) -> Option<(&str, &str, &BaselineEvidenceStatus)> {
        match self {
            Self::Selected { run_id, snapshot_digest, status, .. } => Some((run_id, snapshot_digest, status)),
            Self::PullRequest { run_id: Some(run_id), snapshot_digest: Some(snapshot_digest), status, .. } =>
                Some((run_id, snapshot_digest, status)),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "selection", rename_all = "snake_case")]
pub enum BaselineEvidenceStatus {
    Pending,
    Incompatible { reason: String },
    Ready {
        scan: ScanIdentity,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recheck_run_id: Option<String>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GateDecision {
    pub status: Gate,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Assessment {
    pub schema_version: u32,
    pub id: String,
    pub input_key: String,
    pub comparison_key: String,
    pub scan_evidence: ScanIdentity,
    pub baseline: BaselineEvidence,
    pub rating_policy: String,
    pub gate_policy: String,
    pub comparison_version: String,
    pub freshness: BTreeMap<String, String>,
    pub new_issues: GateDecision,
    pub gate: GateDecision,
}

impl Assessment {
    pub(crate) fn derive(
        report: &RunReport, scan: ScanIdentity, baseline: BaselineEvidence, lineage: Option<&str>,
    ) -> Result<Self> {
        Self::derive_compared(report, scan, baseline, lineage, None)
    }

    /// Persist a separate assessment after a trusted selector has chosen both
    /// immutable scan observations. Older assessments stay attached to their run.
    pub(crate) fn derive_compared(
        report: &RunReport, scan: ScanIdentity, baseline: BaselineEvidence, lineage: Option<&str>,
        compared: Option<&comparison::Comparison>,
    ) -> Result<Self> {
        let compared = compared.filter(|pair| pair.head_scan == scan && pair.head_run_id == report.run_id
            && matches!(baseline.comparison_base(),
                Some((run_id, snapshot, BaselineEvidenceStatus::Ready { scan, recheck_run_id }))
                    if (run_id == pair.baseline_run_id || recheck_run_id.as_deref() == Some(&pair.baseline_run_id))
                        && snapshot == pair.baseline_snapshot && scan == &pair.baseline_scan));
        let new_issues = compared.map_or_else(|| gate::new_issues(Some(match &baseline {
                BaselineEvidence::Absent => "baseline_unavailable",
                BaselineEvidence::Selected { status: BaselineEvidenceStatus::Pending, .. }
                | BaselineEvidence::PullRequest { status: BaselineEvidenceStatus::Pending, .. } =>
                    "baseline_pending",
                BaselineEvidence::Selected { status: BaselineEvidenceStatus::Incompatible { reason }, .. }
                | BaselineEvidence::PullRequest { status: BaselineEvidenceStatus::Incompatible { reason }, .. } =>
                    reason,
                BaselineEvidence::Selected { status: BaselineEvidenceStatus::Ready { .. }, .. }
                | BaselineEvidence::PullRequest { status: BaselineEvidenceStatus::Ready { .. }, .. } =>
                    "comparison_unavailable",
            }), false, false), |pair| pair.new_issues.clone());
        let gate = gate::overall(report, &new_issues);
        let rating_policy = "rating-policy-v1";
        let assessment_policy = report.effective_policy.as_ref()
            .map(|policy| policy.assessment_digest.as_str()).unwrap_or("legacy");
        let freshness = report.tools.iter().find(|tool| tool.tool == "trivy")
            .map(|tool| tool.provenance.iter()
                .filter(|(key, _)| matches!(key.as_str(), "db_status" | "checks_status" | "freshness_policy"))
                .map(|(key, status)| (key.clone(), status.clone())).collect())
            .unwrap_or_default();
        let selection = comparison_key(&scan, &baseline, lineage)?;
        let comparison_key = compared.map_or_else(|| selection.clone(), |pair|
            digest_parts(&[b"assessed-pair:v1", selection.as_bytes(), pair.key.as_bytes()]));
        let inputs = serde_json::to_vec(&(&report.test_coverage, &freshness))
            .map_err(|_| Error("assessment_failed"))?;
        let input_key = digest_parts(&[
            b"assessment-input:v1", comparison_key.as_bytes(), assessment_policy.as_bytes(),
            rating_policy.as_bytes(), gate::VERSION.as_bytes(), &inputs,
        ]);
        let id = digest_parts(&[b"assessment:v1", report.run_id.as_bytes(), input_key.as_bytes()]);
        Ok(Self {
            schema_version: ASSESSMENT_VERSION, id, input_key, comparison_key,
            scan_evidence: scan, baseline, rating_policy: rating_policy.into(),
            gate_policy: gate::VERSION.into(), comparison_version: comparison::VERSION.into(),
            freshness, new_issues, gate,
        })
    }

    pub(crate) fn bound_to(&self, report: &RunReport) -> Result<bool> {
        let id = digest_parts(&[b"assessment:v1", report.run_id.as_bytes(), self.input_key.as_bytes()]);
        Ok(self.schema_version == ASSESSMENT_VERSION && self.id == id
            && self.scan_evidence == ScanEvidence::identity(report)?)
    }

    pub(crate) fn with_coverage(mut self, run: &str, coverage: &TestCoverage) -> Result<Self> {
        let evidence = coverage.measurement.as_ref().ok_or(Error("assessment_failed"))?;
        self.input_key = digest_parts(&[
            b"assessment-coverage:v1", self.input_key.as_bytes(), evidence.input_digest.as_bytes(),
            evidence.canonical_scope.as_bytes(), evidence.scope_digest.as_bytes(),
            &evidence.parser_version.to_le_bytes(), &evidence.mapping_version.to_le_bytes(),
            evidence.mapping_rules_digest.as_bytes(),
        ]);
        self.id = digest_parts(&[b"assessment:v1", run.as_bytes(), self.input_key.as_bytes()]);
        Ok(self)
    }
}

fn comparison_key(scan: &ScanIdentity, baseline: &BaselineEvidence, lineage: Option<&str>) -> Result<String> {
    let baseline_bytes = serde_json::to_vec(baseline).map_err(|_| Error("assessment_failed"))?;
    Ok(digest_parts(&[
        b"comparison:v1", scan.digest.as_bytes(), &baseline_bytes,
        comparison::VERSION.as_bytes(), lineage.unwrap_or("unverified").as_bytes(),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_compatible_baseline_evidence_changes_comparison_key_at_same_revision() {
        let head = ScanIdentity { digest: "head".into(), bytes: 100 };
        let baseline = |status| BaselineEvidence::Selected {
            revision: 4, run_id: "baseline".into(), snapshot_digest: "snapshot".into(),
            target_toolchain: "toolchain".into(), target_profile: "profile".into(), status,
        };
        let pending = baseline(BaselineEvidenceStatus::Pending);
        let ready = |digest: &str| baseline(BaselineEvidenceStatus::Ready {
            scan: ScanIdentity { digest: digest.into(), bytes: 50 },
            recheck_run_id: None,
        });
        let key = |selection: &BaselineEvidence, lineage| comparison_key(&head, selection, lineage).unwrap();
        assert_ne!(key(&pending, None), key(&ready("one"), None));
        assert_ne!(key(&ready("one"), None), key(&ready("two"), None));
        assert_ne!(key(&ready("one"), None), key(&ready("one"), Some("verified")));
        assert_eq!(key(&ready("one"), None), key(&ready("one"), None));
    }
}

// Warm reports share the verified original scanner payload. Persist precisely
// the derived fields and public gate for this logical run.
#[derive(Serialize, Deserialize)]
pub(crate) struct Projection {
    pub assessment: Assessment,
    maintainability: rating::Maintainability,
    security: Security,
    test_coverage: TestCoverage,
}

impl Projection {
    pub(crate) fn warm(
        report: &mut RunReport, snapshot: &Snapshot, policy: &FrozenPolicy, run_id: String,
    ) -> Result<Self> {
        let scan = ScanEvidence::identity(report)?;
        report.run_id = run_id;
        report.effective_policy = Some(policy.clone());
        report.reason = None;
        let scope = StructuralScope::discover(snapshot, Some(policy));
        let maintainability = rating::Maintainability::evaluate(snapshot, &scope, &report.tools);
        let security = Security::from_tools(&report.tools);
        let test_coverage = TestCoverage::default();
        report.security = Some(security.clone());
        report.test_coverage = Some(test_coverage.clone());
        let assessment = Assessment::derive(report, scan, BaselineEvidence::Absent, None)?;
        Ok(Self { assessment, maintainability, security, test_coverage })
    }

    pub(crate) fn apply(self, report: &mut RunReport) {
        report.maintainability = Some(self.maintainability);
        report.security = Some(self.security);
        report.test_coverage = Some(self.test_coverage);
        report.gate = self.assessment.gate.status;
        report.reason = self.assessment.gate.reason.clone();
        report.assessment = Some(self.assessment);
    }

    pub(crate) fn encode(&self) -> Result<(String, String)> {
        let json = serde_json::to_string(self).map_err(|_| Error("assessment_failed"))?;
        if json.len() > 8 << 20 {
            return Err(Error("report_limit"));
        }
        let digest = digest_parts(&[b"assessment-projection:v1", json.as_bytes()]);
        Ok((json, digest))
    }

    pub(crate) fn decode(json: &str, digest: &str) -> Result<Self> {
        if json.len() > 8 << 20
            || digest_parts(&[b"assessment-projection:v1", json.as_bytes()]) != digest
        {
            return Err(Error("assessment_failed"));
        }
        serde_json::from_str(json).map_err(|_| Error("assessment_failed"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Security {
    pub checks: BTreeMap<String, String>,
    pub secret_count: Option<u64>,
}

impl Security {
    pub(crate) fn from_tools(tools: &[ToolOutcome]) -> Self {
        let mut checks = BTreeMap::new();
        let mut secret_count = None;
        for cell in tools.iter().flat_map(|tool| &tool.capability_evidence) {
            if matches!(cell.capability.as_str(), "secret" | "dependency" | "iac") {
                checks.insert(cell.capability.clone(), cell.status.clone());
                if cell.capability == "secret" {
                    secret_count = cell.hard_facts.get("secret_count").copied();
                }
            }
        }
        Self {
            checks,
            secret_count,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestCoverage {
    pub status: String,
    pub reason: String,
    #[serde(default, flatten, skip_serializing_if = "Option::is_none")]
    pub measurement: Option<CoverageMeasurement>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoverageMeasurement {
    pub evidence_id: String,
    pub input_digest: String,
    pub normalized_digest: String,
    pub report_digest: String,
    pub selection_revision: i64,
    pub canonical_scope: String,
    pub scope_digest: String,
    pub measured_files_digest: String,
    pub mapping_rules_digest: String,
    pub files_mapped: usize,
    pub files_reported: usize,
    pub lines_covered: Option<u64>,
    pub lines_total: Option<u64>,
    pub lines_reason: Option<String>,
    pub branches_covered: Option<u64>,
    pub branches_total: Option<u64>,
    pub branches_reason: Option<String>,
    pub verified_sha: Option<String>,
    pub snapshot_digest: String,
    pub source_proof: CoverageSource,
    pub parser_version: u32,
    pub mapping_version: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoverageSource {
    pub kind: String,
    pub snapshot_id: String,
    pub git_ref: Option<String>,
    pub source_role: Option<String>,
    pub manifest_version: u32,
    pub verified_scope: String,
    pub dirty: bool,
}

impl Default for TestCoverage {
    fn default() -> Self {
        Self {
            status: "missing".into(),
            reason: "coverage_not_imported".into(),
            measurement: None,
        }
    }
}
