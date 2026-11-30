//! Rating policy v1 uses checked physical lines and exact ratios.

use crate::{
    FileEvidence, Snapshot, ToolOutcome,
    sources::{
        Kind,
        components::{StructuralScope, format, source_kind},
    },
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const VERSION: &str = "rating-policy-v1";
pub const DUPLICATION_BOUNDS: [u64; 4] = [3, 6, 10, 20];
pub const COMPLEXITY_BOUNDS: [u64; 4] = [5, 10, 20, 35];

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Grade {
    A,
    B,
    C,
    D,
    E,
}

fn grade(numerator: u64, denominator: u64, bounds: [u64; 4]) -> Option<Grade> {
    if denominator == 0 || numerator > denominator {
        return None;
    }
    Some(
        bounds
            .into_iter()
            .zip([Grade::A, Grade::B, Grade::C, Grade::D])
            .find(|(bound, _)| {
                u128::from(numerator) * 100 <= u128::from(*bound) * u128::from(denominator)
            })
            .map_or(Grade::E, |(_, grade)| grade),
    )
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Axis {
    pub numerator: u64,
    pub denominator: u64,
    pub eligible_files: usize,
    pub checked_files: usize,
    pub formats: BTreeSet<String>,
    pub omitted: BTreeMap<String, String>,
    pub percent_hundredths: Option<u64>,
    pub grade: Option<Grade>,
    pub reason: Option<String>,
}

impl Axis {
    fn observe(&mut self, source: &Source<'_>, index: &Evidence<'_>) {
        self.eligible_files += 1;
        self.formats.insert(format(source.kind).into());
        if let Some(reason) = source.omission {
            self.omitted.insert(source.path.into(), reason.into());
            return;
        }
        if source.empty {
            self.checked_files += 1;
            return;
        }
        let file = index.files.get(source.path);
        let measured = file.and_then(|file| {
            let numerator = *file.units.get(index.numerator)?;
            let denominator = *file.units.get(index.denominator)?;
            let valid = [
                (index.numerator, numerator),
                (index.denominator, denominator),
            ]
            .iter()
            .all(|(key, count)| {
                file.line_sets.get(*key).is_some_and(|lines| {
                    lines.len() as u64 == *count
                        && lines.first() != Some(&0)
                        && lines.windows(2).all(|pair| pair[0] < pair[1])
                })
            });
            let subset = valid
                && file.line_sets[index.numerator].iter().all(|line| {
                    file.line_sets[index.denominator]
                        .binary_search(line)
                        .is_ok()
                });
            subset.then_some((numerator, denominator))
        });
        if let Some((numerator, denominator)) = measured {
            self.checked_files += 1;
            self.numerator += numerator;
            self.denominator += denominator;
        } else {
            let reason = if file.is_some() {
                "invalid_measurement"
            } else {
                index
                    .tool
                    .and_then(|tool| {
                        tool.issues
                            .get(source.path)
                            .map(String::as_str)
                            .or(tool.reason.as_deref())
                    })
                    .unwrap_or("measurement_unavailable")
            };
            self.omitted.insert(source.path.into(), reason.into());
        }
    }

    fn finalize(&mut self, bounds: [u64; 4]) {
        self.reason = if self.eligible_files == 0 {
            Some("not_applicable".into())
        } else if !self.omitted.is_empty() {
            Some("partial_scope".into())
        } else if self.denominator == 0 {
            Some("zero_denominator".into())
        } else {
            self.grade = grade(self.numerator, self.denominator, bounds);
            if self.grade.is_some() {
                let numerator = u128::from(self.numerator) * 10_000;
                let denominator = u128::from(self.denominator);
                self.percent_hundredths =
                    Some(((numerator + denominator / 2) / denominator) as u64);
            }
            None
        };
    }
}

#[derive(Clone, Copy)]
struct Source<'a> {
    path: &'a str,
    kind: Kind,
    empty: bool,
    omission: Option<&'a str>,
}

struct Evidence<'a> {
    tool: Option<&'a ToolOutcome>,
    files: BTreeMap<&'a str, &'a FileEvidence>,
    numerator: &'static str,
    denominator: &'static str,
}

impl<'a> Evidence<'a> {
    fn new(
        tools: &'a [ToolOutcome],
        name: &str,
        capability: &str,
        numerator: &'static str,
        denominator: &'static str,
    ) -> Self {
        let tool = tools.iter().find(|tool| tool.tool == name);
        let files = tool
            .iter()
            .flat_map(|tool| &tool.capability_evidence)
            .filter(|cell| cell.capability == capability)
            .flat_map(|cell| {
                cell.files
                    .iter()
                    .map(|(path, evidence)| (path.as_str(), evidence))
            })
            .collect();
        Self {
            tool,
            files,
            numerator,
            denominator,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Area {
    pub required: bool,
    pub grade: Option<Grade>,
    pub reason: Option<String>,
    pub source_formats: BTreeMap<String, usize>,
    pub rated_formats: BTreeSet<String>,
    pub worst_axes: Vec<String>,
    pub duplication: Axis,
    pub complexity: Axis,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Maintainability {
    pub policy: String,
    pub grade: Option<Grade>,
    pub reason: Option<String>,
    pub rated_scope: Vec<String>,
    pub areas: BTreeMap<String, Area>,
    pub exclusions: BTreeMap<String, String>,
    pub unidentified_entries: usize,
}

impl Maintainability {
    pub(crate) fn evaluate(
        snapshot: &Snapshot,
        scope: &StructuralScope,
        tools: &[ToolOutcome],
    ) -> Self {
        let mut exclusions = scope.exclusions.clone();
        exclusions.extend(scope.owner_exclusions.clone());
        let mut sources_by_area: BTreeMap<&str, Vec<Source<'_>>> = scope
            .roots
            .keys()
            .map(|root| (root.as_str(), Vec::new()))
            .collect();
        let mut unidentified_entries = 0;
        for entry in &snapshot.scope.manifest {
            let Some(path) = entry.path.as_deref() else {
                unidentified_entries += 1;
                continue;
            };
            let Some(kind) = source_kind(entry, path) else {
                continue;
            };
            if exclusions.contains_key(path) {
                continue;
            }
            let reason = entry.reason.as_deref();
            if let Some(
                reason @ ("deleted" | "git_ignored" | "excluded_scope" | "credential_file"
                | "vcs_metadata"),
            ) = reason
            {
                exclusions.insert(path.into(), reason.into());
                continue;
            }
            let empty = reason == Some("empty_file");
            let omission = if scope.unreadable.contains(path) {
                Some("source_unreadable")
            } else {
                reason.filter(|_| !empty)
            };
            sources_by_area
                .get_mut(scope.component(path))
                .expect("known component")
                .push(Source {
                    path,
                    kind,
                    empty,
                    omission,
                });
        }
        let duplicate_evidence =
            Evidence::new(tools, "jscpd", "duplication", "duplicated", "eligible");
        let function_evidence = Evidence::new(tools, "lizard", "complexity", "risky", "owned");
        let areas: BTreeMap<_, _> = sources_by_area
            .into_iter()
            .map(|(root, sources)| {
                (
                    root.to_owned(),
                    area(
                        &sources,
                        scope.roots[root],
                        &duplicate_evidence,
                        &function_evidence,
                    ),
                )
            })
            .collect();
        let mut rated_scope = Vec::new();
        let mut grade = None;
        let mut missing = false;
        for (root, area) in &areas {
            if area.required {
                rated_scope.push(root.clone());
                missing |= area.grade.is_none();
                grade = grade.max(area.grade);
            }
        }
        let reason = if unidentified_entries != 0 {
            grade = None;
            Some("unidentified_source_scope".into())
        } else if missing {
            grade = None;
            Some("required_scope_unrated".into())
        } else if grade.is_none() {
            Some(
                if areas.values().all(|area| area.source_formats.is_empty()) {
                    "empty_scope"
                } else if areas.values().any(|area| !area.rated_formats.is_empty()) {
                    "no_required_scope"
                } else {
                    "unsupported_structural_scope"
                }
                .into(),
            )
        } else {
            None
        };
        Self {
            policy: VERSION.into(),
            grade,
            reason,
            rated_scope,
            areas,
            exclusions,
            unidentified_entries,
        }
    }
}

fn full_support(kind: Kind) -> bool {
    matches!(kind, Kind::Python | Kind::JavaScript | Kind::TypeScript)
}

fn area(
    sources: &[Source<'_>],
    override_required: Option<bool>,
    duplicate_evidence: &Evidence<'_>,
    function_evidence: &Evidence<'_>,
) -> Area {
    let mut source_formats = BTreeMap::new();
    let mut duplication = Axis::default();
    let mut complexity = Axis::default();
    let supported = sources.iter().any(|source| full_support(source.kind));
    let required = override_required.unwrap_or(supported);
    for source in sources {
        *source_formats
            .entry(format(source.kind).into())
            .or_default() += 1;
        if full_support(source.kind) || !supported {
            duplication.observe(source, duplicate_evidence);
        }
        if full_support(source.kind) {
            complexity.observe(source, function_evidence);
        }
    }
    duplication.finalize(DUPLICATION_BOUNDS);
    complexity.finalize(COMPLEXITY_BOUNDS);
    let reason = if sources.is_empty() {
        Some("empty_scope")
    } else if !supported
        || (override_required == Some(true) && source_formats.len() > complexity.formats.len())
    {
        Some("unsupported_structural_scope")
    } else if !duplication.omitted.is_empty() || !complexity.omitted.is_empty() {
        Some("partial_scope")
    } else if duplication.denominator == 0 || complexity.denominator == 0 {
        Some("zero_denominator")
    } else {
        None
    };
    let grade = if reason.is_none() {
        duplication
            .grade
            .zip(complexity.grade)
            .map(|(d, f)| d.max(f))
    } else {
        None
    };
    let worst_axes = [
        ("duplication", duplication.grade),
        ("complexity", complexity.grade),
    ]
    .into_iter()
    .filter(|(_, axis)| grade.is_some() && *axis == grade)
    .map(|(name, _)| name.to_owned())
    .collect();
    Area {
        required,
        grade,
        reason: reason.map(str::to_owned),
        source_formats,
        rated_formats: complexity.formats.clone(),
        worst_axes,
        duplication,
        complexity,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_inclusive_boundaries_and_zero_denominator() {
        for bounds in [DUPLICATION_BOUNDS, COMPLEXITY_BOUNDS] {
            for ((bound, expected), worse) in bounds
                .into_iter()
                .zip([Grade::A, Grade::B, Grade::C, Grade::D])
                .zip([Grade::B, Grade::C, Grade::D, Grade::E])
            {
                assert_eq!(grade(bound, 100, bounds), Some(expected));
                assert_eq!(grade(bound * 1000 + 1, 100_000, bounds), Some(worse));
            }
            assert_eq!(grade(0, 0, bounds), None);
            assert_eq!(grade(2, 1, bounds), None);
        }
        assert_eq!(grade(11, 200, DUPLICATION_BOUNDS), Some(Grade::B));
        assert_eq!(grade(11, 200, [3, 5, 10, 20]), Some(Grade::C));
    }
}
