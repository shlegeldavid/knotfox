use super::{Counts, FAILED, MeasuredFile, NormalizedCoverage};
use crate::{
    Result, digest_parts,
    interfaces::server_config::CoverageScope,
    sources::{ManifestEntry, normalized_path, snapshot_upload::{Header, verified_source_lines}},
};
use serde::{Deserialize, Serialize};
use std::{collections::{BTreeMap, BTreeSet}, fs::File};

pub(crate) const MAPPING_VERSION: u32 = 1;
pub(crate) const EVIDENCE_SCHEMA: u32 = 1;

pub(crate) fn validate_sources(
    sources: &BTreeMap<String, BTreeMap<String, CoverageScope>>,
) -> Result<()> {
    for (project, scopes) in sources {
        if project.is_empty() || project.len() > 64
            || !project.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
            || scopes.len() > 32
        {
            return Err(FAILED);
        }
        for (label, scope) in scopes {
            if label.is_empty() || label.len() > 128
                || !label.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-/:+@".contains(&byte))
                || !root_valid(&scope.repository_root)
                || scope.source_roots.len() > 32
                || scope.source_roots.iter().any(|(source, destination)| {
                    !absolute(source) || !valid_locator(source) || !root_valid(destination)
                        || !within(destination, &scope.repository_root)
                })
            {
                return Err(FAILED);
            }
        }
    }
    Ok(())
}

fn root_valid(root: &str) -> bool {
    root.is_empty() || (!absolute(root) && valid_locator(root))
}

fn drive_absolute(path: &str) -> bool {
    matches!(path.as_bytes(), [drive, b':', b'/', ..] if drive.is_ascii_alphabetic())
}

fn absolute(path: &str) -> bool {
    path.starts_with('/') || drive_absolute(path)
}

fn valid_locator(path: &str) -> bool {
    let relative = if drive_absolute(path) {
        &path[3..]
    } else {
        path.strip_prefix('/').unwrap_or(path)
    };
    path.len() <= super::MAX_PATH_BYTES
        && !path.chars().any(char::is_control)
        && !matches!(relative.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
        && normalized_path(relative.as_bytes()).is_ok()
}

fn within(path: &str, prefix: &str) -> bool {
    prefix.is_empty() || path == prefix || suffix(path, prefix).is_some()
}

fn suffix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    path.strip_prefix(prefix)?.strip_prefix('/')
}

fn join(root: &str, path: &str) -> String {
    if root.is_empty() { path.to_owned() } else { format!("{root}/{path}") }
}

fn map_root(path: &str, scope: &CoverageScope, candidates: &mut BTreeSet<String>) {
    for (root, destination) in &scope.source_roots {
        if let Some(relative) = suffix(path, root) {
            candidates.insert(join(destination, relative));
        }
    }
}

fn locator(path: &str) -> Option<String> {
    let path = if matches!(path.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic()) {
        path.replace('\\', "/")
    } else {
        path.to_owned()
    };
    valid_locator(&path).then_some(path)
}

fn candidates(path: &str, destinations: &BTreeSet<&str>, scope: &CoverageScope) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    if absolute(path) {
        map_root(path, scope, &mut candidates);
    } else {
        candidates.insert(path.to_owned());
        for destination in destinations {
            candidates.insert(join(destination, path));
        }
    }
    candidates.retain(|path| valid_locator(path));
    candidates
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct SourceProof {
    pub(crate) kind: String,
    pub(crate) snapshot_id: String,
    pub(crate) git_ref: Option<String>,
    pub(crate) source_role: Option<String>,
    pub(crate) manifest_version: u32,
    pub(crate) verified_scope: String,
    pub(crate) dirty: bool,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct CoverageEvidence {
    pub(crate) project_generation: String,
    pub(crate) snapshot_digest: String,
    pub(crate) verified_sha: Option<String>,
    pub(crate) canonical_scope: String,
    pub(crate) scope_digest: String,
    pub(crate) measured_files_digest: String,
    pub(crate) parser_version: u32,
    pub(crate) mapping_version: u32,
    pub(crate) mapping_rules_digest: String,
    pub(crate) schema_version: u32,
    pub(crate) report_digest: String,
    pub(crate) files_mapped: usize,
    pub(crate) files_reported: usize,
    pub(crate) lines_covered: Option<u64>,
    pub(crate) lines_total: Option<u64>,
    pub(crate) lines_reason: Option<String>,
    pub(crate) branches_covered: Option<u64>,
    pub(crate) branches_total: Option<u64>,
    pub(crate) branches_reason: Option<String>,
    pub(crate) path_diagnostics: PathDiagnostics,
    pub(crate) source_proof: SourceProof,
    pub(crate) status: String,
}

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct PathDiagnostics {
    #[serde(rename = "unsafe")]
    unsafe_paths: usize,
    unmatched: usize,
    ambiguous: usize,
    excluded: usize,
    duplicate_conflicts: usize,
    duplicate_aliases: usize,
    outside_line_bounds: usize,
    samples: Vec<PathDiagnostic>,
}

#[derive(Deserialize, Serialize)]
struct PathDiagnostic {
    reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    locator_digest: String,
}

enum Omission {
    Unsafe,
    Unmatched,
    Ambiguous,
    Excluded,
    DuplicateConflict,
    OutsideLineBounds,
}

impl PathDiagnostics {
    fn record(&mut self, omission: Omission, reported_path: &str, safe_path: Option<&str>) {
        let (count, reason) = match omission {
            Omission::Unsafe => (&mut self.unsafe_paths, "unsafe"),
            Omission::Unmatched => (&mut self.unmatched, "unmatched"),
            Omission::Ambiguous => (&mut self.ambiguous, "ambiguous"),
            Omission::Excluded => (&mut self.excluded, "excluded"),
            Omission::DuplicateConflict => (&mut self.duplicate_conflicts, "duplicate_conflict"),
            Omission::OutsideLineBounds => (&mut self.outside_line_bounds, "outside_line_bounds"),
        };
        *count += 1;
        if self.samples.len() < 16 {
            self.samples.push(PathDiagnostic {
                reason: reason.to_owned(),
                path: safe_path.filter(|path| path.len() <= 192).map(str::to_owned),
                locator_digest: digest_parts(&[b"coverage-path:v1", reported_path.as_bytes()]),
            });
        }
    }
}

fn measurements_match(left: &MeasuredFile, right: &MeasuredFile) -> bool {
    left.lines == right.lines && left.branches == right.branches
        && left.branch_aggregates == right.branch_aggregates
        && left.unmeasured_branches == right.unmeasured_branches
}

fn line_bounds(file: &MeasuredFile, maximum: usize) -> bool {
    file.lines.iter().map(|&(line, _)| line)
        .chain(file.branches.iter().map(|&(line, ..)| line))
        .chain(file.branch_aggregates.iter().map(|&(line, _)| line))
        .chain(file.unmeasured_branches.iter().copied())
        .all(|line| line != 0 && line as usize <= maximum)
}

impl CoverageEvidence {
    pub(super) fn map(
        project_generation: String,
        label: String,
        rules: &CoverageScope,
        header: &Header,
        tree: &File,
        source_proof: SourceProof,
        verified_sha: Option<String>,
        normalized: &NormalizedCoverage,
    ) -> Result<Self> {
        let manifest: BTreeMap<&str, &ManifestEntry> = header.scope.manifest.iter()
            .filter_map(|entry| Some((entry.path.as_deref()?, entry))).collect();
        let mut diagnostics = PathDiagnostics::default();
        let mut resolved = BTreeMap::<&str, (&ManifestEntry, Vec<&MeasuredFile>)>::new();
        let destinations: BTreeSet<&str> = normalized.source_roots.iter()
            .filter_map(|root| rules.source_roots.get(&locator(root)?).map(String::as_str)).collect();
        for file in &normalized.files {
            let Some(path) = locator(&file.path) else {
                diagnostics.record(Omission::Unsafe, &file.path, None);
                continue;
            };
            let candidates = candidates(&path, &destinations, rules);
            let mut hits = candidates.iter().filter_map(|path| manifest.get_key_value(path.as_str()));
            let Some((&name, &entry)) = hits.next() else {
                let safe = (!absolute(&path)).then_some(path.as_str());
                diagnostics.record(Omission::Unmatched, &file.path, safe);
                continue;
            };
            if hits.next().is_some() {
                diagnostics.record(Omission::Ambiguous, &file.path, None);
            } else if entry.reason.is_some() || !within(name, &rules.repository_root) {
                diagnostics.record(Omission::Excluded, &file.path, Some(name));
            } else {
                resolved.entry(name).or_insert_with(|| (entry, Vec::new())).1.push(file);
            }
        }

        let mut lines = Counts::default();
        let mut branches = Counts::default();
        let mut incomplete_branches = false;
        let mut measured = Vec::new();
        for (path, (entry, files)) in resolved {
            let first = files[0];
            if files.iter().any(|file| !measurements_match(first, file)) {
                for file in files {
                    diagnostics.record(Omission::DuplicateConflict, &file.path, Some(path));
                }
                continue;
            }
            if !line_bounds(first, verified_source_lines(tree, entry)?) {
                for file in files {
                    diagnostics.record(Omission::OutsideLineBounds, &file.path, Some(path));
                }
                continue;
            }
            measured.push(path);
            diagnostics.duplicate_aliases += files.len() - 1;
            for &(_, covered) in &first.lines {
                lines.add(u64::from(covered), 1)?;
            }
            for (_, _, _, covered) in &first.branches {
                branches.add(u64::from(*covered), 1)?;
            }
            for &(_, counts) in &first.branch_aggregates {
                branches.add(counts.covered, counts.total)?;
            }
            incomplete_branches |= !first.unmeasured_branches.is_empty();
        }

        let files_reported = normalized.files.len() - diagnostics.duplicate_aliases;
        let files_mapped = measured.len();
        let lines = lines.measured();
        let branches = (!incomplete_branches).then(|| branches.measured()).flatten();
        let empty_reason = if files_mapped == 0 { "coverage_no_mapped_files" } else { "coverage_zero_denominator" };
        let version = MAPPING_VERSION.to_le_bytes();
        let scope_digest = digest_parts(&[b"coverage-scope:v1", label.as_bytes(),
            rules.repository_root.as_bytes(), &version, &header.version.to_le_bytes()]);
        let files = serde_json::to_vec(&measured).map_err(|_| FAILED)?;
        let rules = serde_json::to_vec(rules).map_err(|_| FAILED)?;
        Ok(Self {
            project_generation,
            snapshot_digest: header.snapshot_digest.clone(),
            verified_sha,
            canonical_scope: label,
            scope_digest,
            measured_files_digest: digest_parts(&[b"coverage-measured-files:v1", &files]),
            parser_version: normalized.parser_version,
            mapping_version: MAPPING_VERSION,
            mapping_rules_digest: digest_parts(&[b"coverage-mapping-rules:v1", &rules]),
            schema_version: EVIDENCE_SCHEMA,
            report_digest: normalized.report_digest.clone(),
            files_mapped,
            files_reported,
            lines_covered: lines.map(|counts| counts.covered),
            lines_total: lines.map(|counts| counts.total),
            lines_reason: lines.is_none().then(|| empty_reason.to_owned()),
            branches_covered: branches.map(|counts| counts.covered),
            branches_total: branches.map(|counts| counts.total),
            branches_reason: branches.is_none().then(|| {
                if incomplete_branches { "coverage_branch_incomplete" } else { empty_reason }.to_owned()
            }),
            path_diagnostics: diagnostics,
            source_proof,
            status: if files_mapped == 0 { "source_mismatch" } else if files_mapped < files_reported {
                "partial"
            } else {
                "available"
            }.to_owned(),
        })
    }

    pub(super) fn reason(&self) -> Option<&'static str> {
        if self.files_mapped == 0 { Some("coverage_no_mapped_files") }
        else if self.lines_total.is_none() && self.branches_total.is_none() {
            Some("coverage_zero_denominator")
        } else { None }
    }
}
