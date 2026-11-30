//! Capture approved Git working bytes before invoking analyzers.

use crate::{
    Error, Result, Runtime, digest_parts,
    execution::{self, Scratch},
    fixture,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString},
    fs::{self, File},
    io::{self, Read, Seek, Write},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

pub(crate) mod git_remote;
pub(crate) mod git_lineage;
pub(crate) mod components;
mod inventory;
pub mod snapshot_upload;
pub use inventory::Kind;
pub(crate) use inventory::VERSION as TEXT_MANIFEST_VERSION;

const GIT: &str = "/usr/bin/git";
const SHELL: &str = "/usr/bin/sh";
pub(crate) const MAX_FILE: usize = 2 * 1024 * 1024;
pub(crate) const MAX_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_PATHS: usize = 5000;
const MAX_ARGUMENT_BYTES: usize = 1024 * 1024;
const MAX_CONFIG: usize = 64 * 1024;
const MAX_DEPTH: usize = 64;
pub(crate) const CAPTURE_TIMEOUT: Duration = Duration::from_secs(30);

// Git starts only after rejecting nested mounts in both FD-bound source trees.
const GIT_ENTRY: &str = r#"
while IFS=' ' read -r id parent device root target rest; do
    case "$target" in
        /git/objects/info) ;;
        /work/*|/git/refs/*|/git/objects/*) exit 125 ;;
    esac
done </proc/self/mountinfo || exit 125
exec "$@"
"#;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub language: String,
    pub analyzed_files: usize,
    pub analyzed_bytes: usize,
    pub exclusions: BTreeMap<String, usize>,
    #[serde(default)]
    pub manifest_version: u32,
    #[serde(default)]
    pub manifest: Vec<ManifestEntry>,
}

impl Scope {
    pub(crate) fn content_digest(&self, manifest_version: u32) -> Result<String> {
        let domain: &[u8] = match manifest_version {
            1 => b"git-python-proof-scope:v1",
            inventory::VERSION if self.manifest_version == inventory::VERSION => {
                b"git-text-proof-scope:v2"
            }
            _ => return Err(Error("invalid_snapshot_manifest")),
        };
        let content = self.manifest.iter()
            .filter(|entry| entry.reason.is_none())
            .filter_map(|entry| {
                let path = entry.path.as_deref()?;
                (manifest_version != 1 || inventory::python_path(path))
                    .then_some((path, entry.size?, entry.sha256.as_deref()?))
            })
            .collect::<Vec<_>>();
        let payload = serde_json::to_vec(&content).map_err(|_| Error("invalid_snapshot_manifest"))?;
        Ok(digest_parts(&[domain, &payload]))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestEntry {
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub invalid_path_digest: Option<String>,
    pub origin: String,
    pub reason: Option<String>,
    pub index_changed: bool,
    pub worktree_changed: Option<bool>,
    pub base_oid: Option<String>,
    pub index_oid: Option<String>,
    pub size: Option<usize>,
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<Kind>,
}

pub struct Snapshot {
    stage: SnapshotStage,
    // The Phase 2 adapters still share this Python-only path list.
    pub paths: Vec<String>,
    pub base: String,
    pub dirty: bool,
    pub digest: String,
    pub scope: Scope,
    pub ref_hint: Option<RefHint>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefHint {
    pub git_ref: String,
    pub sha: String,
}

enum SnapshotStage {
    Captured(Scratch),
    Published { root: PathBuf, _pinned: File },
}

impl Snapshot {
    pub fn stage(&self) -> &Path {
        match &self.stage {
            SnapshotStage::Captured(scratch) => scratch.path(),
            SnapshotStage::Published { root, .. } => root,
        }
    }

    pub(crate) fn reopen(path: &Path, digest: &str) -> Result<Self> {
        let header = snapshot_upload::load(path)?;
        if header.snapshot_digest != digest {
            return Err(Error("storage_unavailable"));
        }
        header.validate()?;
        snapshot_upload::confirm_tree(path, &header, true)?;
        let root = path.join("tree");
        let pinned = snapshot_upload::directory(&root)?;
        let paths = header
            .scope
            .manifest
            .iter()
            .filter(|entry| entry.reason.is_none())
            .filter_map(|entry| entry.path.as_ref().filter(|path| inventory::python_path(path)).cloned())
            .collect();
        Ok(Self {
            stage: SnapshotStage::Published {
                root,
                _pinned: pinned,
            },
            paths,
            base: header.base,
            dirty: header.dirty,
            digest: header.snapshot_digest,
            scope: header.scope,
            ref_hint: None,
        })
    }
}

pub(crate) fn pin_root(path: &Path) -> Result<File> {
    let filesystem = File::open("/").map_err(|_| Error("invalid_workspace"))?;
    let path = path
        .strip_prefix("/")
        .map_err(|_| Error("invalid_workspace"))?;
    open_beneath(filesystem.as_raw_fd(), path, true, false).map_err(|error| {
        match error.raw_os_error() {
            Some(libc::ENOSYS | libc::EINVAL) => Error("source_boundary_unavailable"),
            _ => Error("invalid_workspace"),
        }
    })
}

#[derive(Debug, PartialEq, Eq)]
struct GitObject {
    mode: String,
    oid: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct GitPath {
    base: Option<GitObject>,
    index: Option<GitObject>,
    untracked: bool,
    ignored: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct Inventory {
    base: String,
    files: BTreeMap<Vec<u8>, GitPath>,
}

impl Inventory {
    fn read(git: &GitCapture<'_>) -> Result<Self> {
        let head = git.run(&["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])?;
        let base = std::str::from_utf8(&head)
            .map_err(|_| Error("invalid_git_head"))?
            .trim()
            .to_owned();
        if !valid_oid(&base, git.oid_len) {
            return Err(Error("invalid_git_head"));
        }

        let mut files: BTreeMap<Vec<u8>, GitPath> = BTreeMap::new();
        let index = git.run(&["ls-files", "--stage", "-z"])?;
        for row in git_rows(&index) {
            let (fields, path) = object_row(row)?;
            let [mode, oid, stage] = fields.as_slice() else {
                return Err(Error("invalid_git_inventory"));
            };
            if *stage != "0" {
                return Err(Error("unmerged_git_index"));
            }
            let slot = inventory_path(&mut files, path)?;
            if slot.index.replace(git.object(mode, oid)?).is_some() {
                return Err(Error("invalid_git_inventory"));
            }
        }
        let tree = git.run(&["ls-tree", "-r", "-z", &base])?;
        for row in git_rows(&tree) {
            let (fields, path) = object_row(row)?;
            let [mode, _, oid] = fields.as_slice() else {
                return Err(Error("invalid_git_inventory"));
            };
            let slot = inventory_path(&mut files, path)?;
            if slot.base.replace(git.object(mode, oid)?).is_some() {
                return Err(Error("invalid_git_inventory"));
            }
        }
        let untracked = git.run(&["ls-files", "--others", "--exclude-standard", "-z"])?;
        for path in git_rows(&untracked) {
            inventory_path(&mut files, path)?.untracked = true;
        }
        let ignored = git.run(&[
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "-z",
        ])?;
        for path in git_rows(&ignored) {
            inventory_path(&mut files, path)?.ignored = true;
        }
        Ok(Self { base, files })
    }
}

fn git_rows(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes.split(|byte| *byte == 0).filter(|row| !row.is_empty())
}

fn inventory_path<'a>(
    files: &'a mut BTreeMap<Vec<u8>, GitPath>,
    path: &[u8],
) -> Result<&'a mut GitPath> {
    if files.len() == MAX_PATHS && !files.contains_key(path) {
        return Err(Error("snapshot_path_limit"));
    }
    Ok(files.entry(path.to_vec()).or_default())
}

fn object_row(row: &[u8]) -> Result<(Vec<&str>, &[u8])> {
    let tab = row
        .iter()
        .position(|byte| *byte == b'\t')
        .ok_or(Error("invalid_git_inventory"))?;
    let metadata =
        std::str::from_utf8(&row[..tab]).map_err(|_| Error("invalid_git_inventory"))?;
    Ok((metadata.split(' ').collect(), &row[tab + 1..]))
}

fn valid_oid(oid: &str, length: usize) -> bool {
    oid.len() == length && oid.bytes().all(|byte| byte.is_ascii_hexdigit())
}

struct CaptureBudget<'a> {
    stop: &'a AtomicBool,
    deadline: Instant,
}

impl CaptureBudget<'_> {
    fn check(&self) -> Result<()> {
        if self.stop.load(Ordering::Relaxed) {
            return Err(Error("cancelled"));
        }
        if Instant::now() >= self.deadline {
            return Err(Error("snapshot_timeout"));
        }
        Ok(())
    }
}

pub(crate) fn probe_git(runtime: &Runtime<'_>) -> Result<()> {
    let budget = CaptureBudget {
        stop: runtime.stop,
        deadline: Instant::now() + CAPTURE_TIMEOUT,
    };
    let git = GitCapture::open(&runtime.workspace.root_fd, &budget)?;
    let object_format = git.run(&["rev-parse", "--show-object-format"])?;
    if !matches!(object_format.as_slice(), b"sha1\n" | b"sha256\n") {
        return Err(Error("unsupported_git_metadata"));
    }
    Ok(())
}

pub fn capture(runtime: &Runtime<'_>) -> Result<Snapshot> {
    let budget = CaptureBudget {
        stop: runtime.stop,
        deadline: Instant::now() + CAPTURE_TIMEOUT,
    };
    let root = &runtime.workspace.root_fd;
    let git = GitCapture::open(root, &budget)?;
    fixture::checkpoint("git_metadata_ready", runtime.stop)?;
    git.require_same_metadata(&GitCapture::reopen(root, &budget)?)?;
    let inventory = Inventory::read(&git);
    let after_inventory = GitCapture::reopen(root, &budget)?;
    git.require_same_metadata(&after_inventory)?;
    let inventory = inventory?;
    let first_ref = git.ref_hint(&inventory.base)?;

    let stage = Scratch::new(&runtime.workspace.state_dir)?;
    let mut paths = Vec::new();
    let mut analyzed_bytes = 0;
    let mut excluded_bytes = 0;
    let mut inventory_bytes = 0;
    let mut exclusions = BTreeMap::new();
    let mut observed = Vec::with_capacity(inventory.files.len());
    for (raw, source) in &inventory.files {
        inventory_bytes += raw.len() + "/snapshot/".len() + 1;
        if inventory_bytes > MAX_ARGUMENT_BYTES {
            return Err(Error("snapshot_path_limit"));
        }
        let path = observe_path(
            root,
            raw,
            source,
            Some(stage.path()),
            RemainingBytes {
                staging: MAX_BYTES - analyzed_bytes,
                comparison: MAX_BYTES - excluded_bytes,
            },
            &budget,
        )?;
        let row = &path.entry;
        excluded_bytes += path.excluded_bytes.as_ref().map_or(0, Vec::len);
        if let Some(reason) = &row.reason {
            *exclusions.entry(reason.to_owned()).or_insert(0) += 1;
        } else if let (Some(path), Some(size)) = (&row.path, row.size) {
            analyzed_bytes += size;
            if inventory::python_path(path) {
                paths.push(path.clone());
            }
        }
        observed.push(path);
    }
    fixture::checkpoint("snapshot_staged", runtime.stop)?;
    // Validate the copied content and membership without consulting the staged copy.
    let verified_git = GitCapture::reopen(root, &budget)?;
    git.require_same_metadata(&verified_git)?;
    for ((raw, source), expected) in inventory.files.iter().zip(&observed) {
        let actual = observe_path(
            root,
            raw,
            source,
            None,
            RemainingBytes {
                staging: expected.entry.size.unwrap_or(MAX_FILE),
                comparison: expected.excluded_bytes.as_ref().map_or(0, Vec::len),
            },
            &budget,
        )
        .map_err(changed_during_validation)?;
        if actual != *expected {
            return Err(Error("source_changed"));
        }
    }
    if Inventory::read(&verified_git).map_err(changed_during_validation)? != inventory {
        return Err(Error("source_changed"));
    }
    let final_git = GitCapture::reopen(root, &budget)?;
    git.require_same_metadata(&final_git)?;
    let ref_hint = first_ref.filter(|hint| {
        final_git.ref_hint(&inventory.base).is_ok_and(|final_ref| final_ref.as_ref() == Some(hint))
    });
    git.require_same_metadata(&GitCapture::reopen(root, &budget)?)?;
    set_worktree_changes(&git, stage.path(), &mut observed)?;
    let manifest: Vec<_> = observed.into_iter().map(|path| path.entry).collect();
    budget.check()?;
    let dirty = manifest.iter().any(|row| {
        row.index_changed || row.origin == "untracked" || row.worktree_changed == Some(true)
    });
    let scope = Scope {
        language: inventory::LANGUAGE.into(),
        analyzed_files: manifest.iter().filter(|entry| entry.reason.is_none()).count(),
        analyzed_bytes,
        exclusions,
        manifest_version: inventory::VERSION,
        manifest,
    };
    let digest = snapshot_digest(&inventory.base, dirty, &scope)?;
    Ok(Snapshot {
        stage: SnapshotStage::Captured(stage),
        paths,
        base: inventory.base,
        dirty,
        digest,
        scope,
        ref_hint,
    })
}

pub(crate) fn local_lineage(snapshot: &Snapshot, runtime: &Runtime<'_>) -> Result<git_lineage::Evidence> {
    let unavailable = Error("git_lineage_unavailable");
    let hint = snapshot.ref_hint.as_ref().ok_or(unavailable)?;
    let budget = CaptureBudget { stop: runtime.stop, deadline: Instant::now() + CAPTURE_TIMEOUT };
    let root = &runtime.workspace.root_fd;
    let git = GitCapture::open(root, &budget)?;
    if git.ref_hint(&snapshot.base)?.as_ref() != Some(hint) {
        return Err(unavailable);
    }
    let limit = format!("--max-count={}", git_lineage::MAX_COMMITS);
    let raw = git.run(&["rev-list", &limit, &snapshot.base, "--"])?;
    let mut commits = BTreeMap::new();
    let mut total = 0;
    for id in std::str::from_utf8(&raw).map_err(|_| unavailable)?.lines() {
        if !valid_oid(id, git.oid_len) || commits.len() == git_lineage::MAX_COMMITS {
            return Err(unavailable);
        }
        let commit = git.run(&["cat-file", "commit", id])?;
        let tree = git.run(&["ls-tree", "-r", "-z", "--name-only", "--full-tree", id])?;
        total += commit.len() + tree.len();
        if total > git_lineage::MAX_BYTES {
            return Err(unavailable);
        }
        if commits.insert(id.to_owned(), git_lineage::Commit::parse(&commit, &tree, id.len())?).is_some() {
            return Err(unavailable);
        }
    }
    let cutoffs = commits.values().flat_map(|commit| &commit.parents)
        .filter(|parent| !commits.contains_key(*parent)).cloned().collect();
    let final_git = GitCapture::reopen(root, &budget)?;
    git.require_same_metadata(&final_git)?;
    if final_git.ref_hint(&snapshot.base)?.as_ref() != Some(hint) {
        return Err(unavailable);
    }
    let registration = runtime.workspace.key().storage_namespace().to_owned();
    git_lineage::Evidence::new(git_lineage::Capsule {
        version: 1, manifest_version: snapshot.scope.manifest_version, origin: registration.clone(),
        registration, scope_policy: "local-working-tree:v2".into(),
        ref_authorization: "local-owner-registration:v1".into(), git_ref: hint.git_ref.clone(),
        tip: hint.sha.clone(), selected: hint.sha.clone(), role: git_lineage::RefRole::ComparisonOnly,
        content: snapshot.scope.content_digest(snapshot.scope.manifest_version)?,
        commits, cutoffs,
    })
}

/// Local Git metadata is evidence for this exact observation, never authority
/// to select a default branch. The owner registration supplies that authority.
pub(crate) fn local_ref_generation(snapshot: &Snapshot, runtime: &Runtime<'_>) -> Result<String> {
    let unavailable = Error("default_ref_unavailable");
    let hint = snapshot.ref_hint.as_ref().ok_or(unavailable)?;
    let budget = CaptureBudget { stop: runtime.stop, deadline: Instant::now() + CAPTURE_TIMEOUT };
    let root = &runtime.workspace.root_fd;
    let git = GitCapture::open(root, &budget)?;
    if git.ref_hint(&snapshot.base)?.as_ref() != Some(hint) {
        return Err(unavailable);
    }
    git.require_same_metadata(&GitCapture::reopen(root, &budget)?)?;
    let metadata: Vec<_> = git.metadata.iter().filter(|(name, _)| {
        name == "HEAD" || name == "packed-refs" || name == &hint.git_ref
    }).collect();
    let bytes = serde_json::to_vec(&metadata).map_err(|_| unavailable)?;
    Ok(digest_parts(&[b"local-ref-generation:v1", hint.git_ref.as_bytes(), hint.sha.as_bytes(), &bytes]))
}

fn snapshot_digest(base: &str, dirty: bool, scope: &Scope) -> Result<String> {
    // Fixed struct field order and sorted byte paths define each encoding.
    let canonical = serde_json::to_vec(&(base, dirty, scope))
        .map_err(|_| Error("invalid_snapshot_manifest"))?;
    let domain: &[u8] = match scope.manifest_version {
        1 => b"git-python-working-tree-v1",
        inventory::VERSION => b"git-text-working-tree-v2",
        _ => return Err(Error("invalid_snapshot_manifest")),
    };
    Ok(digest_parts(&[domain, &canonical]))
}

fn changed_during_validation(error: Error) -> Error {
    match error.0 {
        "cancelled" | "snapshot_timeout" | "git_boundary_unavailable" | "source_boundary_unavailable"
        | "runtime_unavailable" | "tool_timeout" => error,
        _ => Error("source_changed"),
    }
}

pub(crate) fn normalized_path(raw: &[u8]) -> std::result::Result<&str, &'static str> {
    let name = std::str::from_utf8(raw).map_err(|_| "invalid_path")?;
    if name.len() > 4095
        || name.bytes().any(|byte| byte.is_ascii_control() || byte == b'\\')
        || name.split('/').any(|part| matches!(part, "" | "." | ".." | ".git") || part.len() > 255)
    {
        return Err("unsafe_path");
    }
    Ok(name)
}

fn policy_exclusion(name: &str) -> Option<&'static str> {
    if name.split('/').count() > MAX_DEPTH {
        return Some("path_depth_limit");
    }
    if name.split('/').any(|part| {
        let part = part.to_ascii_lowercase();
        part.starts_with(".env")
            || part.ends_with(".pem")
            || part.ends_with(".key")
            || part.ends_with(".p12")
            || part.ends_with(".pfx")
            || matches!(
                part.as_str(),
                ".ssh"
                    | ".aws"
                    | ".docker"
                    | ".netrc"
                    | "netrc"
                    | ".git-credentials"
                    | "id_rsa"
                    | "id_dsa"
                    | "id_ecdsa"
                    | "id_ed25519"
            )
    }) {
        return Some("credential_file");
    }
    if name.split('/').any(|part| {
        matches!(
            part,
            ".venv" | "venv" | "vendor" | "__pycache__" | "node_modules" | ".cache"
        )
    }) {
        return Some("excluded_scope");
    }
    None
}

#[derive(PartialEq, Eq)]
struct ObservedPath {
    entry: ManifestEntry,
    identity: Option<FileIdentity>,
    excluded_bytes: Option<Vec<u8>>,
}

struct RemainingBytes {
    staging: usize,
    comparison: usize,
}

fn observe_path(
    root: &File,
    raw: &[u8],
    source: &GitPath,
    stage: Option<&Path>,
    remaining: RemainingBytes,
    budget: &CaptureBudget<'_>,
) -> Result<ObservedPath> {
    budget.check()?;
    let normalized = normalized_path(raw);
    let mut observed = ObservedPath {
        identity: None,
        excluded_bytes: None,
        entry: ManifestEntry {
            path: normalized.ok().map(str::to_owned),
            invalid_path_digest: normalized.is_err().then(|| crate::hex(&Sha256::digest(raw))),
            origin: if source.index.is_some() {
                "tracked"
            } else if source.untracked {
                "untracked"
            } else if source.ignored {
                "ignored"
            } else {
                "base"
            }
            .into(),
            reason: None,
            index_changed: source.index != source.base,
            worktree_changed: None,
            base_oid: source.base.as_ref().map(|object| object.oid.clone()),
            index_oid: source.index.as_ref().map(|object| object.oid.clone()),
            size: None,
            sha256: None,
            kind: None,
        },
    };
    let reason = match normalized {
        Ok(name) => stage_path(root, name, source, stage, remaining, &mut observed, budget)?,
        Err(reason) => Some(reason),
    };
    observed.entry.reason = reason.map(str::to_owned);
    Ok(observed)
}

fn stage_path(
    root: &File,
    name: &str,
    source: &GitPath,
    stage: Option<&Path>,
    remaining: RemainingBytes,
    observed: &mut ObservedPath,
    budget: &CaptureBudget<'_>,
) -> Result<Option<&'static str>> {
    let row = &mut observed.entry;
    let excluded = inventory::path_exclusion(name);
    if let Some(reason) = excluded
        && (source.index.is_none() || matches!(reason, "path_depth_limit" | "credential_file"))
    {
        return Ok(Some(reason));
    }
    if source.ignored && source.index.is_none() {
        return Ok(Some("git_ignored"));
    }
    if source
        .index
        .as_ref()
        .is_some_and(|object| object.mode == "160000")
    {
        return Ok(excluded.or(Some("unsupported_type")));
    }
    let path = Path::new(name);
    let file = match open_beneath(root.as_raw_fd(), path, false, true) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            row.worktree_changed = Some(source.index.is_some());
            return Ok(excluded.or(Some("deleted")));
        }
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ELOOP | libc::EXDEV | libc::ENOTDIR)
            ) =>
        {
            if source.index.as_ref().is_some_and(|object| object.mode.starts_with("100")) {
                row.worktree_changed = Some(true);
            }
            return Ok(excluded.or(Some("unsafe_path")));
        }
        Err(error) if error.raw_os_error() == Some(libc::EAGAIN) => {
            return Err(Error("source_changed"));
        }
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL)) => {
            return Err(Error("source_boundary_unavailable"));
        }
        Err(_) => return Err(Error("source_unreadable")),
    };
    let before = file.metadata().map_err(|_| Error("source_unreadable"))?;
    observed.identity = Some(identity(&before));
    if !before.is_file() {
        row.worktree_changed = source.index.as_ref().map(|_| true);
        return Ok(excluded.or(Some("unsupported_type")));
    }
    if before.nlink() != 1 {
        row.worktree_changed = source.index.as_ref().map(|_| true);
        return Ok(excluded.or(Some("unsafe_path")));
    }
    if before.len() > MAX_FILE as u64 {
        return Err(Error("snapshot_byte_limit"));
    }
    let mut bytes = Vec::with_capacity(before.len() as usize);
    let reader = reopen(&file).map_err(|_| Error("source_unreadable"))?;
    let mut reader = reader.take(MAX_FILE as u64 + 1);
    let mut chunk = [0; 16 * 1024];
    loop {
        budget.check()?;
        let count = reader
            .read(&mut chunk)
            .map_err(|_| Error("source_unreadable"))?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
    let after = file.metadata().map_err(|_| Error("source_unreadable"))?;
    if bytes.len() as u64 != before.len() || identity(&before) != identity(&after) {
        return Err(Error("source_changed"));
    }
    row.worktree_changed = Some(source.index.as_ref().is_none_or(|index| {
        index.mode != if before.mode() & 0o100 == 0 { "100644" } else { "100755" }
    }));
    if let Some(reason) = excluded.or_else(|| (!inventory::text(&bytes)).then_some("binary_file")) {
        if source.index.is_some() {
            if bytes.len() > remaining.comparison {
                return Err(Error("snapshot_byte_limit"));
            }
            observed.excluded_bytes = Some(bytes);
        }
        return Ok(Some(reason));
    }
    if bytes.len() > remaining.staging {
        return Err(Error("snapshot_byte_limit"));
    }
    if let Some(stage) = stage {
        let destination = stage.join(path);
        fs::create_dir_all(destination.parent().ok_or(Error("scratch_unavailable"))?)
            .map_err(|_| Error("scratch_unavailable"))?;
        fs::write(destination, &bytes).map_err(|_| Error("scratch_unavailable"))?;
    }
    row.size = Some(bytes.len());
    row.sha256 = Some(crate::hex(&Sha256::digest(&bytes)));
    row.kind = Some(inventory::kind(name));
    Ok(bytes.is_empty().then_some("empty_file"))
}

fn set_worktree_changes(
    git: &GitCapture<'_>,
    stage: &Path,
    paths: &mut [ObservedPath],
) -> Result<()> {
    let mut tracked: Vec<_> = paths
        .iter_mut()
        .filter(|path| {
            path.entry.index_oid.is_some()
                && (path.entry.size.is_some() || path.excluded_bytes.is_some())
        })
        .collect();
    for batch in tracked.chunks_mut(100) {
        git.budget.check()?;
        let mut excluded = Vec::new();
        let mut mounted_paths = Vec::with_capacity(batch.len());
        for path in batch.iter_mut() {
            if let Some(bytes) = path.excluded_bytes.take() {
                // Excluded bytes are only visible to this isolated Git comparison.
                mounted_paths.push(format!("/comparison/{}", excluded.len()));
                excluded.push(anonymous_git_input(c"qtk-git-comparison", &bytes)?);
            } else {
                let name = path.entry.path.as_ref().ok_or(Error("invalid_snapshot_manifest"))?;
                mounted_paths.push(format!("/snapshot/{name}"));
            }
        }
        let mut args = vec!["hash-object", "--no-filters", "--"];
        args.extend(mounted_paths.iter().map(String::as_str));
        let output = git.run_with(&args, Some((stage, &excluded)))?;
        let output = std::str::from_utf8(&output).map_err(|_| Error("invalid_git_inventory"))?;
        let ids: Vec<_> = output.lines().collect();
        if ids.len() != batch.len() || ids.iter().any(|id| !valid_oid(id, git.oid_len)) {
            return Err(Error("invalid_git_inventory"));
        }
        for (path, oid) in batch.iter_mut().zip(ids) {
            let row = &mut path.entry;
            row.worktree_changed =
                Some(row.worktree_changed == Some(true) || row.index_oid.as_deref() != Some(oid));
        }
    }
    Ok(())
}

fn anonymous_git_input(name: &CStr, bytes: &[u8]) -> Result<File> {
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(Error("git_boundary_unavailable"));
    }
    let mut input = unsafe { File::from_raw_fd(fd) };
    input
        .write_all(bytes)
        .and_then(|_| input.rewind())
        .map_err(|_| Error("git_boundary_unavailable"))?;
    Ok(input)
}

type FileIdentity = (u64, u64, u64, i64, i64, i64, i64);

fn identity(metadata: &fs::Metadata) -> FileIdentity {
    (
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

fn open_beneath(root: RawFd, path: &Path, directory: bool, same_mount: bool) -> io::Result<File> {
    let path =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    if directory {
        how.flags |= libc::O_DIRECTORY as u64;
    }
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
    if same_mount {
        how.resolve |= libc::RESOLVE_NO_XDEV;
    }
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root,
            path.as_ptr(),
            &how,
            size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd as RawFd) })
}

fn reopen(file: &File) -> io::Result<File> {
    // The descriptor still owns the same inode after validation, even if renamed.
    File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

struct GitCapture<'a> {
    root: &'a File,
    budget: &'a CaptureBudget<'a>,
    _directory: File,
    config: String,
    oid_len: usize,
    mounts: Vec<(&'static str, File)>,
    metadata: Vec<(String, FileIdentity)>,
}

impl<'a> GitCapture<'a> {
    fn ref_hint(&self, base: &str) -> Result<Option<RefHint>> {
        let head = self.mounts.iter().find(|(target, _)| *target == "/git/HEAD")
            .ok_or(Error("unsupported_git_metadata"))?;
        let value = read_ref(&head.1)?;
        let Some(git_ref) = value.trim_end_matches('\n').strip_prefix("ref: ") else {
            return Ok(None);
        };
        if !local_branch_ref(git_ref) {
            return Ok(None);
        }
        let symbolic = self.run(&["symbolic-ref", "HEAD"])?;
        if std::str::from_utf8(&symbolic).ok().map(str::trim_end) != Some(git_ref) {
            return Ok(None);
        }
        let sha = self.run(&["rev-parse", "--verify", "HEAD"])?;
        Ok((std::str::from_utf8(&sha).ok().map(str::trim_end) == Some(base)).then(|| RefHint {
            git_ref: git_ref.to_owned(),
            sha: base.to_owned(),
        }))
    }

    fn reopen(root: &'a File, budget: &'a CaptureBudget<'a>) -> Result<Self> {
        Self::open(root, budget).map_err(changed_during_validation)
    }

    fn require_same_metadata(&self, other: &Self) -> Result<()> {
        if self.metadata != other.metadata || self.config != other.config {
            return Err(Error("source_changed"));
        }
        Ok(())
    }

    fn open(root: &'a File, budget: &'a CaptureBudget<'a>) -> Result<Self> {
        budget.check()?;
        let git =
            open_beneath(root.as_raw_fd(), Path::new(".git"), true, true).map_err(|error| {
                match error.raw_os_error() {
                    Some(libc::ENOSYS | libc::EINVAL) => Error("source_boundary_unavailable"),
                    Some(libc::EAGAIN) => Error("source_changed"),
                    _ => Error("unsupported_git_dir"),
                }
            })?;
        let git_fd = git.as_raw_fd();
        let mut metadata = vec![(".".into(), git_identity(&git)?)];
        for name in [
            "commondir",
            "config.worktree",
            "objects/info/alternates",
            "objects/info/http-alternates",
        ] {
            match open_beneath(git_fd, Path::new(name), false, true) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                _ => return Err(Error("unsupported_git_metadata")),
            }
        }
        let config = open_beneath(git_fd, Path::new("config"), false, true)
            .map_err(|_| Error("unsupported_git_metadata"))?;
        metadata.push(("config".into(), git_identity(&config)?));
        let (config, oid_len) = trusted_git_config(config)?;
        let mut mounts = Vec::new();
        for (name, target, directory, required) in [
            ("HEAD", "/git/HEAD", false, true),
            ("objects", "/git/objects", true, true),
            ("refs", "/git/refs", true, true),
            ("index", "/git/index", false, false),
            ("packed-refs", "/git/packed-refs", false, false),
            ("shallow", "/git/shallow", false, false),
            ("info/exclude", "/git/info/exclude", false, false),
        ] {
            match open_beneath(git_fd, Path::new(name), directory, true) {
                Ok(file)
                    if directory
                        || file
                            .metadata()
                            .is_ok_and(|metadata| metadata.is_file() && metadata.nlink() == 1) =>
                {
                    metadata.push((name.into(), git_identity(&file)?));
                    if name == "HEAD" {
                        inspect_loose_refs(git_fd, &file, &mut metadata, budget)?;
                    }
                    mounts.push((target, file));
                }
                Err(error) if !required && error.kind() == io::ErrorKind::NotFound => {}
                _ => return Err(Error("unsupported_git_metadata")),
            }
        }
        Ok(Self {
            root,
            budget,
            _directory: git,
            config,
            oid_len,
            mounts,
            metadata,
        })
    }

    fn object(&self, mode: &str, oid: &str) -> Result<GitObject> {
        if !matches!(mode, "100644" | "100755" | "120000" | "160000")
            || !valid_oid(oid, self.oid_len)
        {
            return Err(Error("invalid_git_inventory"));
        }
        Ok(GitObject {
            mode: mode.into(),
            oid: oid.into(),
        })
    }

    fn run(&self, arguments: &[&str]) -> Result<Vec<u8>> {
        self.run_with(arguments, None)
    }

    fn run_with(&self, arguments: &[&str], private: Option<(&Path, &[File])>) -> Result<Vec<u8>> {
        self.budget.check()?;
        let config = anonymous_git_input(c"qtk-git-config", self.config.as_bytes())?;
        let mut command = execution::sandbox();
        execution::mount_runtime(
            &mut command,
            &[Path::new(GIT), Path::new(SHELL)],
            self.budget.stop,
        )?;
        self.budget.check()?;
        command.args([
            "--ro-bind",
            GIT,
            GIT,
            "--ro-bind",
            SHELL,
            SHELL,
            "--dir",
            "/git",
        ]);
        let mut descriptors = Vec::with_capacity(self.mounts.len() + 2);
        descriptors.push(config.as_raw_fd());
        let stage = private
            .map(|(path, _)| File::open(path).map_err(|_| Error("scratch_unavailable")))
            .transpose()?;
        if let Some(stage) = &stage {
            command.args(["--dir", "/work"]);
            execution::bind_fd(&mut command, stage, "/snapshot");
            descriptors.push(stage.as_raw_fd());
        } else {
            execution::bind_fd(&mut command, self.root, "/work");
            descriptors.push(self.root.as_raw_fd());
        }
        if let Some((_, comparisons)) = private {
            for (index, file) in comparisons.iter().enumerate() {
                command
                    .arg("--ro-bind-data")
                    .arg(file.as_raw_fd().to_string())
                    .arg(format!("/comparison/{index}"));
                descriptors.push(file.as_raw_fd());
            }
        }
        for (name, file) in &self.mounts {
            execution::bind_fd(&mut command, file, name);
            descriptors.push(file.as_raw_fd());
        }
        command
            .args([
                "--size",
                "65536",
                "--tmpfs",
                "/git/objects/info",
                "--ro-bind-data",
            ])
            .arg(config.as_raw_fd().to_string())
            .args([
                "/git/config",
                "--chdir",
                "/work",
                "--setenv",
                "GIT_CONFIG_NOSYSTEM",
                "1",
                "--setenv",
                "GIT_CONFIG_GLOBAL",
                "/dev/null",
                "--setenv",
                "GIT_NO_REPLACE_OBJECTS",
                "1",
                "--setenv",
                "GIT_OPTIONAL_LOCKS",
                "0",
                "--setenv",
                "GIT_TERMINAL_PROMPT",
                "0",
                "--setenv",
                "GIT_NO_LAZY_FETCH",
                "1",
                "--",
                SHELL,
                "-c",
                GIT_ENTRY,
                "qtk-git",
                GIT,
                "--no-pager",
                "-c",
                "safe.directory=/work",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.untrackedCache=false",
                "-c",
                "core.excludesFile=/dev/null",
                "-c",
                "core.hooksPath=/dev/null",
                "--git-dir=/git",
                "--work-tree=/work",
            ])
            .args(arguments);
        let output = execution::run_tool(command, &descriptors, self.budget.stop)?;
        self.budget.check()?;
        if arguments.first() == Some(&"rev-parse") && output.status.code() == Some(1) {
            return Err(Error("git_head_unavailable"));
        }
        if !output.status.success() {
            return Err(Error("git_capture_failed"));
        }
        Ok(output.stdout)
    }
}

pub(crate) fn local_branch_ref(git_ref: &str) -> bool {
    git_ref.strip_prefix("refs/heads/").is_some_and(|name| {
        !name.is_empty() && name.len() <= 255
            && !name.contains("..") && !name.contains("@{")
            && !name.ends_with('.')
            && name.split('/').all(|part| {
                !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock")
            })
            && name.bytes().all(|byte| {
                byte.is_ascii_graphic() && !b"~^:?*[\\".contains(&byte)
            })
    })
}

fn git_identity(file: &File) -> Result<FileIdentity> {
    file.metadata()
        .map(|metadata| identity(&metadata))
        .map_err(|_| Error("unsupported_git_metadata"))
}

fn inspect_loose_refs(
    git: RawFd,
    head: &File,
    metadata: &mut Vec<(String, FileIdentity)>,
    budget: &CaptureBudget<'_>,
) -> Result<()> {
    let mut value = read_ref(head)?;
    for _ in 0..5 {
        budget.check()?;
        let Some(target) = value.trim_end_matches('\n').strip_prefix("ref: ") else {
            return Ok(());
        };
        let target = normalized_path(target.as_bytes())
            .ok()
            .filter(|path| path.starts_with("refs/"))
            .ok_or(Error("unsupported_git_metadata"))?;
        let reference = match open_beneath(git, Path::new(target), false, true) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(Error("unsupported_git_metadata")),
        };
        metadata.push((target.to_owned(), git_identity(&reference)?));
        value = read_ref(&reference)?;
    }
    Err(Error("unsupported_git_metadata"))
}

fn read_ref(file: &File) -> Result<String> {
    const MAX_REF: usize = 4096;
    let stat = file
        .metadata()
        .map_err(|_| Error("unsupported_git_metadata"))?;
    if !stat.is_file() || stat.nlink() != 1 || stat.len() > MAX_REF as u64 {
        return Err(Error("unsupported_git_metadata"));
    }
    let mut text = String::new();
    reopen(file)
        .and_then(|reader| reader.take(MAX_REF as u64 + 1).read_to_string(&mut text))
        .map_err(|_| Error("unsupported_git_metadata"))?;
    if text.len() > MAX_REF || identity(&stat) != git_identity(file)? {
        return Err(Error("source_changed"));
    }
    Ok(text)
}

fn trusted_git_config(file: File) -> Result<(String, usize)> {
    let metadata = file
        .metadata()
        .map_err(|_| Error("unsupported_git_metadata"))?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > MAX_CONFIG as u64 {
        return Err(Error("unsupported_git_metadata"));
    }
    let mut source = String::new();
    reopen(&file)
        .and_then(|reader| {
            reader
                .take(MAX_CONFIG as u64 + 1)
                .read_to_string(&mut source)
        })
        .map_err(|_| Error("unsupported_git_metadata"))?;
    if source.len() > MAX_CONFIG || source.contains('\0') {
        return Err(Error("unsupported_git_metadata"));
    }
    let mut section = String::new();
    let mut hash = "sha1";
    let mut version = "0";
    for line in source
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with(['#', ';']))
    {
        if line.starts_with('[') {
            let header = line
                .strip_prefix('[')
                .and_then(|tail| tail.split_once(']'))
                .map(|(section, _)| section)
                .ok_or(Error("unsupported_git_metadata"))?;
            section = header.trim().to_ascii_lowercase();
            if section.starts_with("extensions ") || section.starts_with("extensions.") {
                return Err(Error("unsupported_git_metadata"));
            }
            continue;
        }
        let (key, value) = line.split_once('=').unwrap_or((line, ""));
        let value = value.trim().trim_matches('"');
        if section == "extensions" {
            // Git may interpret unknown extensions as changes in its on-disk format.
            if !key.trim().eq_ignore_ascii_case("objectformat")
                || !matches!(value, "sha1" | "sha256")
            {
                return Err(Error("unsupported_git_metadata"));
            }
            hash = value;
        } else if section == "core" && key.trim().eq_ignore_ascii_case("repositoryformatversion") {
            if !matches!(value, "0" | "1") {
                return Err(Error("unsupported_git_metadata"));
            }
            version = value;
        }
    }
    if hash == "sha256" && version != "1" {
        return Err(Error("unsupported_git_metadata"));
    }
    let mut config = format!("[core]\n\trepositoryFormatVersion = {version}\n\tbare = false\n");
    if version == "1" {
        config.push_str(&format!("[extensions]\n\tobjectFormat = {hash}\n"));
    }
    Ok((config, if hash == "sha256" { 64 } else { 40 }))
}
