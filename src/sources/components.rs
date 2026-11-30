//! Discover structural scopes from the captured inventory and trusted policy.

use crate::policy::FrozenPolicy;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, BufRead, BufReader, Read},
    os::fd::AsRawFd,
    path::Path,
};

use super::{Kind, MAX_FILE, ManifestEntry, Snapshot, inventory, open_beneath, pin_root, reopen};

#[derive(Default)]
pub(crate) struct StructuralScope {
    pub(crate) roots: BTreeMap<String, Option<bool>>,
    pub(crate) exclusions: BTreeMap<String, String>,
    pub(crate) owner_exclusions: BTreeMap<String, String>,
    pub(crate) unreadable: BTreeSet<String>,
}

impl StructuralScope {
    pub(crate) fn discover(snapshot: &Snapshot, policy: Option<&FrozenPolicy>) -> Self {
        let mut scope = Self::default();
        scope.roots.insert(".".into(), None);
        let snapshot_root = pin_root(snapshot.stage());
        for entry in &snapshot.scope.manifest {
            let Some(path) = entry.path.as_deref() else {
                continue;
            };
            let (parent, file) = path.rsplit_once('/').unwrap_or((".", path));
            if matches!(entry.reason.as_deref(), None | Some("empty_file"))
                && matches!(
                    file,
                    "pyproject.toml" | "package.json" | "Cargo.toml" | "go.mod"
                )
                && declared_exclusion(path).is_none()
            {
                scope.roots.entry(parent.into()).or_insert(None);
            }
            if source_kind(entry, path).is_none() {
                continue;
            }
            if let Some(reason) = declared_exclusion(path) {
                scope.exclusions.insert(path.into(), reason.into());
            } else if entry.reason.is_none() {
                let generated = snapshot_root
                    .as_ref()
                    .map_err(|_| io::Error::other("snapshot root"))
                    .and_then(|root| open_beneath(root.as_raw_fd(), Path::new(path), false, true))
                    .and_then(generated_header);
                match generated {
                    Ok(true) => {
                        scope
                            .exclusions
                            .insert(path.into(), "generated_header".into());
                    }
                    Ok(false) => {}
                    Err(_) => {
                        scope.unreadable.insert(path.into());
                    }
                }
            }
        }
        if let Some(policy) = policy {
            for (root, required) in &policy.component_roots {
                scope.roots.insert(root.clone(), Some(required.value));
            }
            for entry in &snapshot.scope.manifest {
                let Some(path) = entry.path.as_deref() else {
                    continue;
                };
                if source_kind(entry, path).is_some()
                    && !scope.exclusions.contains_key(path)
                    && let Some((_, decision)) = policy
                        .assessment_exclusions
                        .iter()
                        .filter(|(prefix, _)| Path::new(path).starts_with(prefix))
                        .max_by_key(|(prefix, _)| prefix.len())
                {
                    scope
                        .owner_exclusions
                        .insert(path.into(), decision.value.clone());
                }
            }
        }
        scope
    }

    pub(crate) fn component(&self, path: &str) -> &str {
        let mut parent = path;
        while let Some((candidate, _)) = parent.rsplit_once('/') {
            if let Some((root, _)) = self.roots.get_key_value(candidate) {
                return root;
            }
            parent = candidate;
        }
        "."
    }
}

pub(crate) fn source_kind(entry: &ManifestEntry, path: &str) -> Option<Kind> {
    let kind = entry.kind.unwrap_or_else(|| inventory::kind(path));
    (!matches!(kind, Kind::Manifest | Kind::PlainText)).then_some(kind)
}

pub(crate) fn format(kind: Kind) -> &'static str {
    match kind {
        Kind::Python => "python",
        Kind::JavaScript => "javascript",
        Kind::TypeScript => "typescript",
        Kind::Shell => "shell",
        Kind::Dockerfile => "dockerfile",
        Kind::Go => "go",
        Kind::Rust => "rust",
        Kind::C => "c",
        Kind::Cpp => "cpp",
        Kind::Manifest | Kind::PlainText => "text",
    }
}

fn declared_exclusion(path: &str) -> Option<&'static str> {
    let mut parts = path.rsplit('/');
    let file = parts.next()?;
    for part in parts {
        let reason = match part {
            "test" | "tests" | "__tests__" | "fixtures" | "__fixtures__" => "test",
            "benchmark" | "benchmarks" => "benchmark",
            "vendor" | "vendors" | "third_party" | "node_modules" => "vendor",
            "generated" | "__generated__" => "generated",
            _ => continue,
        };
        return Some(reason);
    }
    let name = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
    (matches!(file, "test.ts" | "test.tp.ts" | "test.py")
        || name.starts_with("test_")
        || [".test", ".spec", "_test"]
            .iter()
            .any(|suffix| name.ends_with(suffix)))
    .then_some("test")
}

fn generated_header(file: std::fs::File) -> io::Result<bool> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_FILE as u64 {
        return Err(io::Error::other("invalid snapshot file"));
    }
    for line in BufReader::new(reopen(&file)?.take(MAX_FILE as u64))
        .lines()
        .take(10)
    {
        let line = line?;
        if [
            "// This file is generated automatically",
            "// @generated",
            "# @generated",
        ]
        .iter()
        .any(|prefix| line.trim_start().starts_with(prefix))
        {
            return Ok(true);
        }
    }
    Ok(false)
}
