//! Canonical, bounded transport for a materialized snapshot.

use super::{
    MAX_ARGUMENT_BYTES, MAX_BYTES, MAX_FILE, MAX_PATHS, Scope, Snapshot, inventory, normalized_path,
    policy_exclusion, snapshot_digest, valid_oid,
};
use crate::{Error, Result, hex, random_id};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    time::Instant,
};

// Existing endpoint media type. The magic and manifest version select the wire format.
pub const CONTENT_TYPE: &str = "application/vnd.knotfox.snapshot.v1";
const MAGIC_V1: &[u8; 8] = b"KFOXSN01";
const MAGIC_V2: &[u8; 8] = b"KFOXSN02";
pub(crate) const MAX_MANIFEST: usize = 8 * 1024 * 1024;
pub(crate) const MAX_WIRE: usize = 12 + MAX_MANIFEST + MAX_BYTES;
pub(crate) const INVALID: Error = Error("invalid_snapshot");
pub(crate) const TOO_LARGE: Error = Error("snapshot_limit");
const STORAGE: Error = Error("storage_unavailable");
pub(crate) const TIMED_OUT: Error = Error("upload_timed_out");

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub version: u32,
    pub base: String,
    pub dirty: bool,
    pub scope: Scope,
    pub snapshot_digest: String,
}

impl Header {
    pub(crate) fn validate(&self) -> Result<()> {
        self.validate_manifest(true)
    }

    fn validate_manifest(&self, check_claims: bool) -> Result<()> {
        let oid_len = self.base.len();
        let language = match self.version {
            1 => "python",
            inventory::VERSION => inventory::LANGUAGE,
            _ => return Err(INVALID),
        };
        let legacy = self.version == 1;
        if self.scope.manifest_version != self.version
            || self.scope.language != language
            || !matches!(oid_len, 40 | 64)
            || !valid_oid(&self.base, oid_len)
            || !valid_oid(&self.snapshot_digest, 64)
        {
            return Err(INVALID);
        }
        if self.scope.manifest.len() > MAX_PATHS {
            return Err(TOO_LARGE);
        }
        let mut previous = None;
        let mut included = BTreeSet::new();
        let mut invalid = BTreeSet::new();
        let mut exclusions = BTreeMap::new();
        let mut bytes = 0usize;
        let mut path_bytes = 0usize;
        let mut dirty = false;
        for entry in &self.scope.manifest {
            let reason = entry.reason.as_deref();
            if !matches!(
                entry.origin.as_str(),
                "tracked" | "untracked" | "ignored" | "base"
            ) || ![&entry.base_oid, &entry.index_oid]
                .into_iter()
                .all(|oid| oid.as_ref().is_none_or(|oid| valid_oid(oid, oid_len)))
                || (entry.origin == "tracked") != entry.index_oid.is_some()
            {
                return Err(INVALID);
            }
            dirty |= entry.index_changed
                || entry.origin == "untracked"
                || entry.worktree_changed == Some(true);
            if let Some(reason) = reason {
                *exclusions.entry(reason.to_owned()).or_insert(0) += 1;
            }
            let Some(path) = entry.path.as_deref() else {
                if !matches!(reason, Some("invalid_path" | "unsafe_path"))
                    || entry.size.is_some()
                    || entry.sha256.is_some()
                    || entry.kind.is_some()
                    || !entry
                        .invalid_path_digest
                        .as_ref()
                        .is_some_and(|digest| valid_oid(digest, 64) && invalid.insert(digest))
                {
                    return Err(INVALID);
                }
                continue;
            };
            if entry.invalid_path_digest.is_some()
                || normalized_path(path.as_bytes()).is_err()
                || previous.is_some_and(|previous| previous >= path)
            {
                return Err(INVALID);
            }
            previous = Some(path);
            path_bytes += path.len() + "/snapshot/".len() + 1;
            if path_bytes > MAX_ARGUMENT_BYTES {
                return Err(TOO_LARGE);
            }
            let policy = if legacy { policy_exclusion(path) } else { inventory::path_exclusion(path) };
            if policy.is_some_and(|expected| reason != Some(expected))
                || (check_claims && !valid_exclusion(path, &entry.origin, reason, policy, legacy))
            {
                return Err(INVALID);
            }
            let expected_kind = (!legacy && matches!(reason, None | Some("empty_file")))
                .then(|| inventory::kind(path));
            if entry.kind != expected_kind {
                return Err(INVALID);
            }
            match reason {
                None => {
                    let size = entry.size.ok_or(INVALID)?;
                    if size > MAX_FILE || bytes + size > MAX_BYTES {
                        return Err(TOO_LARGE);
                    }
                    if size == 0
                        || entry.origin == "ignored"
                        || (legacy && !inventory::python_path(path))
                        || !entry
                            .sha256
                            .as_ref()
                            .is_some_and(|hash| valid_oid(hash, 64))
                        || path
                            .match_indices('/')
                            .any(|(end, _)| included.contains(&path[..end]))
                    {
                        return Err(INVALID);
                    }
                    bytes += size;
                    included.insert(path);
                }
                Some("empty_file")
                    if (!legacy || inventory::python_path(path))
                        && entry.size == Some(0)
                        && entry.sha256.as_deref()
                            == Some(
                                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                            ) => {}
                Some(
                    "credential_file" | "path_depth_limit" | "excluded_scope" | "git_ignored"
                    | "unsupported_type" | "unsafe_path" | "deleted",
                ) if entry.size.is_none() && entry.sha256.is_none() => {}
                Some("non_python")
                    if legacy && entry.size.is_none() && entry.sha256.is_none() => {}
                Some("binary_file" | "vcs_metadata")
                    if !legacy && entry.size.is_none() && entry.sha256.is_none() => {}
                _ => return Err(INVALID),
            }
        }
        if included.len() != self.scope.analyzed_files
            || bytes != self.scope.analyzed_bytes
            || exclusions != self.scope.exclusions
            || dirty != self.dirty
            || snapshot_digest(&self.base, self.dirty, &self.scope)? != self.snapshot_digest
        {
            return Err(INVALID);
        }
        Ok(())
    }

    fn included(&self) -> impl Iterator<Item = (&str, usize, &str)> {
        self.scope
            .manifest
            .iter()
            .filter(|entry| entry.reason.is_none())
            .filter_map(|entry| {
                Some((
                    entry.path.as_deref()?,
                    entry.size?,
                    entry.sha256.as_deref()?,
                ))
            })
    }
}

fn magic(version: u32) -> Result<&'static [u8; 8]> {
    match version {
        1 => Ok(MAGIC_V1),
        inventory::VERSION => Ok(MAGIC_V2),
        _ => Err(INVALID),
    }
}

fn valid_exclusion(
    path: &str,
    origin: &str,
    reason: Option<&str>,
    policy: Option<&str>,
    legacy: bool,
) -> bool {
    if let Some(expected) = policy {
        return reason == Some(expected);
    }
    match reason {
        Some("credential_file" | "path_depth_limit" | "excluded_scope" | "vcs_metadata") => false,
        Some("git_ignored") => origin == "ignored",
        Some("non_python") => legacy && origin != "ignored" && !inventory::python_path(path),
        _ => origin != "ignored",
    }
}

#[cfg(test)]
mod exclusion_tests {
    use super::{policy_exclusion, valid_exclusion};

    #[test]
    fn exclusion_reasons_follow_path_policy_and_inventory() {
        for (path, origin, reason, expected) in [
            ("settings.toml", "tracked", Some("non_python"), true),
            ("main.py", "tracked", None, true),
            ("main.py", "tracked", Some("non_python"), false),
            ("main.py", "tracked", Some("excluded_scope"), false),
            ("vendor/module.py", "tracked", Some("excluded_scope"), true),
            ("credentials.pem", "ignored", Some("credential_file"), true),
            ("main.py", "ignored", Some("git_ignored"), true),
            ("main.py", "tracked", Some("git_ignored"), false),
            ("main.py", "tracked", Some("deleted"), true),
        ] {
            assert_eq!(valid_exclusion(path, origin, reason, policy_exclusion(path), true), expected, "{path}: {reason:?}");
        }
    }
}

/// Stream an already captured snapshot. A caller must discard an incomplete body on error.
pub fn encode(snapshot: &Snapshot, mut output: impl Write) -> Result<()> {
    let header = Header {
        version: snapshot.scope.manifest_version,
        base: snapshot.base.clone(),
        dirty: snapshot.dirty,
        scope: snapshot.scope.clone(),
        snapshot_digest: snapshot.digest.clone(),
    };
    header.validate()?;
    let manifest = serde_json::to_vec(&header).map_err(|_| INVALID)?;
    if manifest.len() > MAX_MANIFEST {
        return Err(TOO_LARGE);
    }
    output
        .write_all(magic(header.version)?)
        .and_then(|()| output.write_all(&(manifest.len() as u32).to_be_bytes()))
        .and_then(|()| output.write_all(&manifest))
        .map_err(|_| STORAGE)?;
    let root = directory(snapshot.stage())?;
    for (path, size, digest) in header.included() {
        let input = open_staged(&root, path)?;
        copy_entry(input, &mut output, size, digest, STORAGE, header.version != 1)?;
    }
    Ok(())
}

pub(crate) struct Staged {
    pub(crate) path: PathBuf,
    pub(crate) header: Header,
    pub(crate) metadata_bytes: usize,
    pub(crate) lineage: Option<super::git_lineage::Evidence>,
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Persist a scratch tree made by the trusted Git materializer on this volume.
pub(crate) fn stage_captured(
    parent: &Path,
    snapshot: Snapshot,
    deadline: Instant,
) -> Result<Staged> {
    let header = Header {
        version: snapshot.scope.manifest_version,
        base: snapshot.base.clone(),
        dirty: snapshot.dirty,
        scope: snapshot.scope.clone(),
        snapshot_digest: snapshot.digest.clone(),
    };
    header.validate()?;
    let manifest = serde_json::to_vec(&header).map_err(|_| INVALID)?;
    if manifest.len() > MAX_MANIFEST {
        return Err(TOO_LARGE);
    }
    let path = parent.join(random_id()?);
    DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|_| STORAGE)?;
    let staged = Staged {
        path,
        header,
        metadata_bytes: manifest.len(),
        lineage: None,
    };
    let tree_path = staged.path.join("tree");
    fs::rename(snapshot.stage(), &tree_path).map_err(|_| STORAGE)?;
    let tree = directory(&tree_path)?;
    let mut directories = BTreeSet::new();
    for (path, _, _) in staged.header.included() {
        check_deadline(deadline)?;
        open_staged(&tree, path)?.sync_all().map_err(|_| STORAGE)?;
        directories.extend(path.match_indices('/').map(|(end, _)| &path[..end]));
    }
    for path in directories.into_iter().rev() {
        check_deadline(deadline)?;
        let dir = super::open_beneath(tree.as_raw_fd(), Path::new(path), true, true)
            .map_err(|_| STORAGE)?;
        super::reopen(&dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| STORAGE)?;
    }
    let root = directory(&staged.path)?;
    let mut output = new_file(&root, "manifest.json")?;
    output
        .write_all(&manifest)
        .and_then(|()| output.sync_all())
        .and_then(|()| tree.sync_all())
        .and_then(|()| root.sync_all())
        .map_err(|_| STORAGE)?;
    Ok(staged)
}

pub(crate) fn stage(
    parent: &Path,
    mut input: impl Read,
    deadline: Instant,
    reserve_metadata: impl FnOnce(usize) -> Result<()>,
) -> Result<Staged> {
    let mut prefix = [0; 12];
    input.read_exact(&mut prefix).map_err(|_| INVALID)?;
    if &prefix[..8] != MAGIC_V1 && &prefix[..8] != MAGIC_V2 {
        return Err(INVALID);
    }
    let size = u32::from_be_bytes(prefix[8..].try_into().expect("prefix size")) as usize;
    if size > MAX_MANIFEST {
        return Err(TOO_LARGE);
    }
    let mut wire = vec![0; size];
    input.read_exact(&mut wire).map_err(|_| INVALID)?;
    let header: Header = serde_json::from_slice(&wire).map_err(|_| INVALID)?;
    if &prefix[..8] != magic(header.version)? {
        return Err(INVALID);
    }
    header.validate()?;
    let manifest = serde_json::to_vec(&header).map_err(|_| INVALID)?;
    if manifest.len() > MAX_MANIFEST {
        return Err(TOO_LARGE);
    }
    let directories: BTreeSet<_> = header
        .included()
        .flat_map(|(path, _, _)| path.match_indices('/').map(move |(end, _)| &path[..end]))
        .collect();
    reserve_metadata(directories.len() + header.scope.analyzed_files + 3)?;
    let path = parent.join(random_id()?);
    DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|_| STORAGE)?;
    let staged = Staged {
        path,
        header: header.clone(),
        metadata_bytes: manifest.len(),
        lineage: None,
    };
    let root = directory(&staged.path)?;
    let tree = child_directory(&root, "tree")?;
    for (path, size, digest) in staged.header.included() {
        check_deadline(deadline)?;
        let (name, parents) = create_parents(&tree, path)?;
        let parent = parents.last().unwrap_or(&tree);
        let mut output = new_file(parent, name)?;
        // The entry length is authoritative only after exact-copy and digest validation.
        copy_contents(
            (&mut input).take(size as u64),
            &mut output,
            size,
            digest,
            INVALID,
            staged.header.version != 1,
        )?;
        output.sync_all().map_err(|_| STORAGE)?;
    }
    if input.read(&mut [0]).map_err(|_| INVALID)? != 0 {
        return Err(INVALID);
    }
    let mut output = new_file(&root, "manifest.json")?;
    output
        .write_all(&manifest)
        .and_then(|()| output.sync_all())
        .map_err(|_| STORAGE)?;
    for path in directories.into_iter().rev() {
        check_deadline(deadline)?;
        let dir = super::open_beneath(tree.as_raw_fd(), Path::new(path), true, true)
            .map_err(|_| STORAGE)?;
        super::reopen(&dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| STORAGE)?;
    }
    tree.sync_all()
        .and_then(|()| root.sync_all())
        .map_err(|_| STORAGE)?;
    Ok(staged)
}

fn check_deadline(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        Err(TIMED_OUT)
    } else {
        Ok(())
    }
}

pub(crate) fn load(path: &Path) -> Result<Header> {
    let root = directory(path)?;
    let manifest = open_staged(&root, "manifest.json")?;
    let mut data = Vec::new();
    manifest
        .take((MAX_MANIFEST + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| STORAGE)?;
    if data.len() > MAX_MANIFEST {
        return Err(STORAGE);
    }
    let header: Header = serde_json::from_slice(&data).map_err(|_| STORAGE)?;
    // Recovery still recognizes existing immutable objects admitted with the
    // earlier claim rules. Admission and analysis validate claims afresh.
    header.validate_manifest(false).map_err(|_| STORAGE)?;
    Ok(header)
}

pub(crate) fn confirm_tree(path: &Path, header: &Header, verify_content: bool) -> Result<()> {
    let root = directory(&path.join("tree"))?;
    for (name, size, digest) in header.included() {
        let input = open_staged(&root, name)?;
        if verify_content {
            copy_entry(input, io::sink(), size, digest, STORAGE, header.version != 1)?;
        } else if input.metadata().map_err(|_| STORAGE)?.len() != size as u64 {
            return Err(STORAGE);
        }
    }
    Ok(())
}

pub(crate) fn verified_source_lines(root: &File, entry: &super::ManifestEntry) -> Result<usize> {
    let name = entry.path.as_deref().ok_or(STORAGE)?;
    let size = entry.size.ok_or(STORAGE)?;
    let digest = entry.sha256.as_deref().ok_or(STORAGE)?;
    let mut bytes = Vec::with_capacity(size);
    copy_entry(open_staged(root, name)?, &mut bytes, size, digest, STORAGE, false)?;
    Ok(bytes.iter().filter(|&&byte| byte == b'\n').count()
        + usize::from(bytes.last().is_some_and(|&byte| byte != b'\n')))
}

fn copy_entry(
    input: File,
    output: impl Write,
    size: usize,
    digest: &str,
    bad_input: Error,
    require_text: bool,
) -> Result<()> {
    let metadata = input.metadata().map_err(|_| bad_input)?;
    if metadata.len() != size as u64 || metadata.nlink() != 1 || !metadata.is_file() {
        return Err(bad_input);
    }
    copy_contents(input.take(size as u64 + 1), output, size, digest, bad_input, require_text)
}

fn copy_contents(
    mut input: impl Read,
    mut output: impl Write,
    size: usize,
    digest: &str,
    bad_input: Error,
    require_text: bool,
) -> Result<()> {
    let mut buffer = [0; 16 * 1024];
    let mut read = 0;
    let mut hash = Sha256::new();
    let mut text = require_text.then(|| Vec::with_capacity(size));
    loop {
        let count = input.read(&mut buffer).map_err(|_| bad_input)?;
        if count == 0 {
            break;
        }
        read += count;
        if read > size {
            return Err(bad_input);
        }
        hash.update(&buffer[..count]);
        if let Some(text) = &mut text {
            text.extend_from_slice(&buffer[..count]);
        }
        output.write_all(&buffer[..count]).map_err(|_| STORAGE)?;
    }
    if read != size || hex(&hash.finalize()) != digest
        || text.is_some_and(|bytes| !inventory::text(&bytes))
    {
        return Err(bad_input);
    }
    Ok(())
}

pub(crate) fn directory(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| STORAGE)
}

fn create_parents<'a>(root: &File, path: &'a str) -> Result<(&'a str, Vec<File>)> {
    let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
    let mut dirs = Vec::new();
    if !parent.is_empty() {
        for component in parent.split('/') {
            dirs.push(child_directory(dirs.last().unwrap_or(root), component)?);
        }
    }
    Ok((name, dirs))
}

fn child_directory(parent: &File, name: &str) -> Result<File> {
    let name = CString::new(name).map_err(|_| STORAGE)?;
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } < 0
        && io::Error::last_os_error().kind() != io::ErrorKind::AlreadyExists
    {
        return Err(STORAGE);
    }
    at(parent, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0)
}

fn new_file(parent: &File, name: &str) -> Result<File> {
    let name = CString::new(name).map_err(|_| STORAGE)?;
    at(
        parent,
        &name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )
}

fn at(parent: &File, name: &std::ffi::CStr, flags: i32, mode: libc::mode_t) -> Result<File> {
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        return Err(STORAGE);
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn open_staged(root: &File, path: &str) -> Result<File> {
    // Resolve the whole path under the pinned tree before opening for reads.
    let file =
        super::open_beneath(root.as_raw_fd(), Path::new(path), false, true).map_err(|_| STORAGE)?;
    if !file
        .metadata()
        .is_ok_and(|meta| meta.is_file() && meta.nlink() == 1)
    {
        return Err(STORAGE);
    }
    super::reopen(&file).map_err(|_| STORAGE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{execution::Scratch, sources::ManifestEntry};
    use std::time::Duration;

    #[test]
    fn encoder_preserves_captured_bytes_and_metadata() {
        let content = b"value = 2\n";
        let work = Scratch::new(&std::env::temp_dir()).unwrap();
        let captured = Scratch::new(work.path()).unwrap();
        let path = "pkg/pkg2/fixture.py";
        fs::create_dir_all(captured.path().join("pkg/pkg2")).unwrap();
        fs::write(captured.path().join(path), content).unwrap();
        let base = "a".repeat(40);
        let scope = Scope {
            language: "python".into(),
            analyzed_files: 1,
            analyzed_bytes: content.len(),
            exclusions: BTreeMap::new(),
            manifest_version: 1,
            manifest: vec![ManifestEntry {
                path: Some(path.into()),
                invalid_path_digest: None,
                origin: "untracked".into(),
                reason: None,
                index_changed: false,
                worktree_changed: Some(true),
                base_oid: None,
                index_oid: None,
                size: Some(content.len()),
                sha256: Some(hex(&Sha256::digest(content))),
                kind: None,
            }],
        };
        let digest = snapshot_digest(&base, true, &scope).unwrap();
        let snapshot = Snapshot {
            stage: crate::sources::SnapshotStage::Captured(captured),
            paths: vec![path.into()],
            base,
            dirty: true,
            digest,
            scope,
            ref_hint: None,
        };
        let mut packet = Vec::new();
        encode(&snapshot, &mut packet).unwrap();
        let received = stage(
            work.path(),
            packet.as_slice(),
            Instant::now() + Duration::from_secs(10),
            |entries| {
                assert_eq!(entries, 6);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(received.header.snapshot_digest, snapshot.digest);
        assert_eq!(received.header.scope, snapshot.scope);
        assert_eq!(
            fs::read(received.path.join("tree").join(path)).unwrap(),
            content
        );
        confirm_tree(&received.path, &received.header, true).unwrap();
    }
}
