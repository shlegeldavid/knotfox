//! A workspace-owned pointer to an immutable terminal run.

use crate::{
    Error, Gate, Result, RunReport, Runtime, Snapshot, Workspace, analyze_materialized, digest_parts, fixture,
    assessment::{Assessment, BaselineEvidence, BaselineEvidenceStatus, ScanEvidence, ScanIdentity, comparison},
    sources::{self, git_lineage::Evidence},
    storage::{self, Store},
};
use serde::{Deserialize, Serialize};
use std::{fs, os::unix::fs::MetadataExt, sync::atomic::{AtomicBool, Ordering}};

use super::{RunRecord, RunState};

const INVALID: Error = Error("baseline_ineligible");
const FINALIZATION: &str = "finalization";
const ADMISSION: &str = "admission";

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    version: u32,
    pub revision: u64,
    pub run_id: String,
    pub snapshot_digest: String,
    pub scan_evidence: ScanIdentity,
    pub target_toolchain: String,
    pub target_profile: String,
    #[serde(default)]
    admission: u64,
}

impl Baseline {
    fn from_run(record: &RunRecord, revision: u64) -> Result<Self> {
        let report = record.report.as_ref().filter(|report| {
            record.state == RunState::Completed && report.completeness == "complete"
                && report.source == "git_working_tree" && !report.finding_coverage().result_loss
        }).ok_or(INVALID)?;
        let assessment = report.assessment.as_ref().ok_or(INVALID)?;
        let policy = report.effective_policy.as_ref().ok_or(INVALID)?;
        Ok(Self {
            version: 1,
            revision,
            run_id: record.run_id.clone(),
            snapshot_digest: report.snapshot_digest.clone(),
            scan_evidence: assessment.scan_evidence.clone(),
            target_toolchain: report.toolchain_digest.clone(),
            target_profile: policy.scan_digest.clone(),
            admission: 0,
        })
    }

    fn load_run(&self, store: &Store, workspace: &Workspace) -> Result<RunRecord> {
        let record = store.load(workspace, &self.run_id)?;
        let expected = Self::from_run(&record, self.revision)?;
        if self.version != expected.version || self.revision == 0
            || self.snapshot_digest != expected.snapshot_digest
            || self.scan_evidence != expected.scan_evidence
            || self.target_toolchain != expected.target_toolchain
            || self.target_profile != expected.target_profile
        {
            return Err(Error("baseline_invalid"));
        }
        Ok(record)
    }

    fn selection(&self, report: &RunReport, status: BaselineEvidenceStatus) -> BaselineEvidence {
        BaselineEvidence::Selected {
            revision: self.revision,
            run_id: self.run_id.clone(),
            snapshot_digest: self.snapshot_digest.clone(),
            target_toolchain: report.toolchain_digest.clone(),
            target_profile: report.effective_policy.as_ref()
                .map_or("legacy", |policy| &policy.scan_digest).into(),
            status,
        }
    }
}

pub fn show(workspace: &Workspace) -> Result<Option<Baseline>> {
    let store = Store::new(&workspace.state_dir)?;
    let baseline = match store.baseline(workspace.key()) {
        Ok(baseline) => baseline,
        Err(error) if error.0 == "run_not_found" => None,
        Err(error) => return Err(error),
    };
    if let Some(baseline) = &baseline {
        baseline.load_run(&store, workspace)?;
    }
    Ok(baseline)
}

fn owner_config(workspace: &Workspace) -> Result<&std::path::Path> {
    let owner = workspace.owner_config.as_ref().ok_or(Error("baseline_owner_required"))?;
    if !fs::symlink_metadata(owner).is_ok_and(|metadata| {
        metadata.is_file() && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o022 == 0
    }) {
        return Err(Error("baseline_owner_required"));
    }
    Ok(owner)
}

pub fn set(workspace: &Workspace, run: &str, expected: Option<u64>) -> Result<Baseline> {
    owner_config(workspace)?;
    let _lock = storage::lock(&workspace.state_dir)?;
    let owner = owner_config(workspace)?;
    let fresh = Workspace::load(owner, &workspace.root, Some(&workspace.id))?;
    if fresh.key() != workspace.key() || fresh.owner_config_digest != workspace.owner_config_digest {
        return Err(Error("baseline_owner_changed"));
    }
    let store = Store::new(&workspace.state_dir)?;
    store.recover(workspace.key())?;
    let current = store.baseline(workspace.key())?;
    if let Some(current) = &current {
        current.load_run(&store, workspace)?;
    }
    let revision = current.as_ref().map_or(0, |baseline| baseline.revision);
    if expected.unwrap_or(0) != revision {
        return Err(Error("baseline_revision_conflict"));
    }
    let record = store.load(workspace, run)?;
    let selected = Baseline::from_run(&record, revision.checked_add(1).ok_or(INVALID)?)?;
    store.set_baseline(workspace.key(), &selected)?;
    Ok(selected)
}

pub(crate) fn compatible(base: &RunReport, head: &RunReport) -> bool {
    base.scope.manifest_version == head.scope.manifest_version
        && base.effective_policy.as_ref().map(|policy| &policy.scan_digest)
            == head.effective_policy.as_ref().map(|policy| &policy.scan_digest)
        && base.tools.len() == head.tools.len()
        && base.tools.iter().zip(&head.tools)
            .all(|(base, head)| crate::analyzers::same_configuration(base, head))
}

fn assess(
    baseline: &Baseline, report: &mut RunReport, lineage: Option<&Evidence>,
    base: Option<&RunRecord>, unavailable: BaselineEvidenceStatus,
) -> Result<()> {
    let (pair, status) = match base {
        Some(record) => {
            let base = record.report.as_ref().ok_or(INVALID)?;
            let pair = comparison::compare(base, report, record.lineage.as_ref(), lineage, 0)?;
            (Some(pair), BaselineEvidenceStatus::Ready {
                scan: ScanEvidence::identity(base)?,
                recheck_run_id: (base.source == "local_baseline_recheck").then(|| base.run_id.clone()),
            })
        }
        None => (None, unavailable),
    };
    let assessment = Assessment::derive_compared(
        report, ScanEvidence::identity(report)?, baseline.selection(report, status),
        lineage.map(|lineage| lineage.digest.as_str()), pair.as_ref(),
    )?;
    apply_assessment(report, assessment);
    Ok(())
}

fn apply_assessment(report: &mut RunReport, assessment: Assessment) {
    report.gate = assessment.gate.status;
    report.reason.clone_from(&assessment.gate.reason);
    report.assessment = Some(assessment);
}

fn unavailable(reason: &str) -> BaselineEvidenceStatus {
    BaselineEvidenceStatus::Incompatible { reason: reason.into() }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PromotionFence {
    owner_digest: String,
    ref_generation: String,
}

impl PromotionFence {
    pub(super) fn capture(snapshot: &Snapshot, runtime: &Runtime<'_>) -> Option<Self> {
        let workspace = runtime.workspace;
        owner_config(workspace).ok()?;
        let git_ref = workspace.baseline_default_ref.as_ref()?;
        if snapshot.dirty || snapshot.ref_hint.as_ref().map(|hint| &hint.git_ref) != Some(git_ref) {
            return None;
        }
        Some(Self {
            owner_digest: workspace.owner_config_digest.clone()?,
            ref_generation: sources::local_ref_generation(snapshot, runtime).ok()?,
        })
    }

    fn confirms(&self, head: &RunReport, runtime: &Runtime<'_>) -> bool {
        let workspace = runtime.workspace;
        let Ok(config) = owner_config(workspace) else { return false };
        let Ok(fresh) = Workspace::load(config, &workspace.root, Some(&workspace.id)) else { return false };
        if fresh.key() != workspace.key()
            || fresh.owner_config_digest.as_deref() != Some(&self.owner_digest)
        {
            return false;
        }
        let fresh_runtime = Runtime { workspace: &fresh, stop: runtime.stop };
        let same_ref = sources::capture(&fresh_runtime).is_ok_and(|snapshot| {
            snapshot.digest == head.snapshot_digest
                && Self::capture(&snapshot, &fresh_runtime)
                    .is_some_and(|proof| proof.ref_generation == self.ref_generation)
        });
        same_ref && Workspace::load(config, &workspace.root, Some(&workspace.id)).is_ok_and(|after| {
            after.key() == workspace.key()
                && after.owner_config_digest.as_deref() == Some(&self.owner_digest)
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Finalization {
    run_id: String,
    admission: u64,
    baseline: Baseline,
    promotion: Option<PromotionFence>,
    replacement: Option<String>,
}

pub(super) fn admit(store: &Store, workspace: &Workspace) -> Result<(u64, Option<Baseline>)> {
    let stop = AtomicBool::new(false);
    let runtime = Runtime { workspace, stop: &stop };
    recover(store, &runtime)?;
    let key = workspace.key();
    let previous: u64 = store.local_value(key, ADMISSION)?.unwrap_or(0);
    let current = previous.checked_add(1).ok_or(Error("admission_exhausted"))?;
    store.set_local_value(key, ADMISSION, &current)?;
    Ok((current, store.baseline(key)?))
}

pub(super) fn prepare(
    store: &Store, workspace: &Workspace, baseline: &Baseline, report: &mut RunReport,
    lineage: Option<&Evidence>, admission: u64, promotion: Option<PromotionFence>,
) -> Result<Option<Finalization>> {
    let Ok(base) = baseline.load_run(store, workspace) else {
        assess(baseline, report, lineage, None, unavailable("baseline_evidence_unavailable"))?;
        return Ok(None);
    };
    let base_report = base.report.as_ref().ok_or(INVALID)?;
    let mut replacement = None;
    if compatible(base_report, report) {
        assess(baseline, report, lineage, Some(&base), BaselineEvidenceStatus::Pending)?;
    } else if report.completeness != "complete" || report.effective_policy.is_none() {
        assess(baseline, report, lineage, None, unavailable("baseline_incompatible"))?;
    } else {
        let target = &report.effective_policy.as_ref().ok_or(INVALID)?.scan_digest;
        let revision = baseline.revision.to_le_bytes();
        let identity = digest_parts(&[
            b"local-baseline-recheck:v1", workspace.key().storage_namespace().as_bytes(),
            &revision, baseline.run_id.as_bytes(), baseline.snapshot_digest.as_bytes(),
            report.toolchain_digest.as_bytes(), target.as_bytes(),
        ]);
        let id = &identity[..32];
        if let Some(ready) = replacement_record(store, workspace, baseline, report, id)? {
            assess(baseline, report, lineage, Some(&ready), BaselineEvidenceStatus::Pending)?;
        } else {
            assess(baseline, report, lineage, None, BaselineEvidenceStatus::Pending)?;
            replacement = Some(id.into());
        }
    }
    let promotion = promotion.filter(|_| {
        baseline.snapshot_digest != report.snapshot_digest
            && admission > baseline.admission
            && (report.gate == Gate::Pass || replacement.is_some())
    });
    Ok((promotion.is_some() || replacement.is_some()).then(|| Finalization {
        run_id: report.run_id.clone(), admission, baseline: baseline.clone(), promotion, replacement,
    }))
}

impl Finalization {
    pub(super) fn record(&self, store: &Store, workspace: &Workspace) -> Result<()> {
        store.set_local_value(workspace.key(), FINALIZATION, self)
    }
}

fn replacement_record(
    store: &Store, workspace: &Workspace, baseline: &Baseline, head: &RunReport, id: &str,
) -> Result<Option<RunRecord>> {
    match store.load(workspace, id) {
        Ok(record) => {
            let report = record.report.as_ref().ok_or(INVALID)?;
            if report.snapshot_digest != baseline.snapshot_digest || report.source != "local_baseline_recheck" {
                return Err(INVALID);
            }
            Ok((report.completeness == "complete" && compatible(report, head)).then_some(record))
        }
        Err(error) if error.0 == "run_not_found" => Ok(None),
        Err(error) => Err(error),
    }
}

fn recheck(
    store: &Store, runtime: &Runtime<'_>, baseline: &Baseline, head: &RunReport, id: &str,
) -> Result<RunRecord> {
    let workspace = runtime.workspace;
    if let Some(record) = replacement_record(store, workspace, baseline, head, id)? {
        return Ok(record);
    }
    let original = baseline.load_run(store, workspace)?;
    let snapshot = store.local_snapshot(workspace.key(), &baseline.snapshot_digest)
        .map_err(|_| Error("baseline_snapshot_unavailable"))?;
    let target = head.effective_policy.clone().ok_or(INVALID)?;
    let report = analyze_materialized(&snapshot, runtime, id.into(), "local_baseline_recheck", "local", Ok(Some(target)));
    if runtime.stop.load(Ordering::Relaxed) {
        return Err(Error("cancelled"));
    }
    if report.completeness != "complete" || !compatible(&report, head) {
        return Err(Error("baseline_recheck_incomplete"));
    }
    let record = RunRecord {
        run_id: id.into(), state: RunState::Completed, reason: report.reason.clone(),
        report: Some(report), lineage: original.lineage, error: None,
    };
    store.publish(workspace.key(), &record)?;
    Ok(record)
}

pub(super) fn recover(store: &Store, runtime: &Runtime<'_>) -> Result<()> {
    let workspace = runtime.workspace;
    let key = workspace.key();
    let Some(intent): Option<Finalization> = store.local_value(key, FINALIZATION)? else {
        return Ok(());
    };
    let mut original = match store.load(workspace, &intent.run_id) {
        Ok(original) if original.state == RunState::Completed => original,
        Ok(_) => return store.clear_local_value(key, FINALIZATION),
        Err(error) if error.0 == "run_not_found" => return store.clear_local_value(key, FINALIZATION),
        Err(error) => return Err(error),
    };
    let head = original.report.as_mut().ok_or(INVALID)?;
    if let Some(id) = &intent.replacement {
        let name = format!("assessment-{}", original.run_id);
        if let Some(existing) = store.local_value::<Assessment>(key, &name)? {
            if !existing.bound_to(head)? {
                return Err(Error("baseline_assessment_invalid"));
            }
            apply_assessment(head, existing);
        } else {
            let replayed = recheck(store, runtime, &intent.baseline, head, id);
            let (base, status) = match &replayed {
                Ok(replayed) => (Some(replayed), BaselineEvidenceStatus::Pending),
                Err(error) if error.0 == "cancelled" => return Err(*error),
                Err(error) => (None, unavailable(error.0)),
            };
            assess(&intent.baseline, head, original.lineage.as_ref(), base, status)?;
            store.set_local_value(key, &name, head.assessment.as_ref().ok_or(INVALID)?)?;
        }
    }
    if head.gate == Gate::Pass && let Some(fence) = &intent.promotion {
        fixture::checkpoint("before_local_baseline_promotion", runtime.stop)?;
        if store.baseline(key)?.as_ref() == Some(&intent.baseline)
            && store.local_value::<u64>(key, ADMISSION)? == Some(intent.admission)
            && intent.admission > intent.baseline.admission
            && fence.confirms(head, runtime)
        {
            let revision = intent.baseline.revision.checked_add(1).ok_or(INVALID)?;
            let mut selected = Baseline::from_run(&original, revision)?;
            selected.admission = intent.admission;
            store.set_baseline(key, &selected)?;
        }
    }
    store.clear_local_value(key, FINALIZATION)
}

pub fn assessment(workspace: &Workspace, run_id: &str) -> Result<RunReport> {
    let store = Store::new(&workspace.state_dir)?;
    let mut report = store.load(workspace, run_id)?.report.ok_or(INVALID)?;
    let latest: Assessment = store.local_value(workspace.key(), &format!("assessment-{run_id}"))?
        .ok_or(Error("baseline_assessment_unavailable"))?;
    if !latest.bound_to(&report)? {
        return Err(Error("baseline_assessment_invalid"));
    }
    apply_assessment(&mut report, latest);
    Ok(report)
}
