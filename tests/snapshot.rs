use knotfox::{Runtime, Workspace, sources::capture};
use serde_json::Value;
use std::{
    ffi::CString,
    fs,
    os::unix::{ffi::OsStrExt, fs::symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::AtomicBool,
};

struct Repo {
    temp: PathBuf,
    root: PathBuf,
}

impl Repo {
    fn new() -> Self {
        Self::with_object_format("sha1")
    }

    fn with_object_format(object_format: &str) -> Self {
        let temp = std::env::temp_dir().join(format!(
            "qtk-snapshot-test-{:016x}",
            getrandom::u64().unwrap()
        ));
        let root = temp.join("repo");
        fs::create_dir(&temp).unwrap();
        fs::create_dir(&root).unwrap();
        let repo = Self { temp, root };
        repo.git(&[
            "init",
            "--initial-branch=main",
            &format!("--object-format={object_format}"),
        ]);
        repo
    }

    fn git(&self, args: &[&str]) {
        let output = self.git_output(args);
        assert!(output.status.success(), "{args:?}: {:?}", output.stderr);
    }

    fn git_output(&self, args: &[&str]) -> Output {
        Command::new("/usr/bin/git")
            .args(["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid"])
            .args(args)
            .current_dir(&self.root)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.temp)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap()
    }

    fn put(&self, path: &str, bytes: &[u8]) {
        let path = self.root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn workspace(&self, state: &str) -> Workspace {
        let config = self.temp.join("owner.json");
        fs::write(
            &config,
            serde_json::to_vec(&serde_json::json!({
                "workspaces": {"fixture": self.root},
                "state_dir": self.temp.join(state),
                "tool_dir": self.temp.join("tools"),
            }))
            .unwrap(),
        )
        .unwrap();
        Workspace::load(&config, &self.root, Some("fixture")).unwrap()
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.temp).unwrap();
    }
}

fn entry<'a>(scope: &'a Value, path: &str) -> &'a Value {
    scope["manifest"]
        .as_array()
        .expect("versioned source manifest")
        .iter()
        .find(|row| row["path"] == path)
        .unwrap_or_else(|| panic!("missing manifest path {path}"))
}

fn bytes_under(root: &Path, path: &str) -> Vec<u8> {
    fs::read(root.join(path)).unwrap()
}

#[test]
fn inventory_uses_working_bytes_and_tracks_deletions() {
    let repo = Repo::new();
    for path in ["changed.py", "deleted.py", "recreated.py", "keep.py"] {
        repo.put(path, b"base = True\n");
    }
    repo.git(&["add", "."]);
    repo.git(&["commit", "-qm", "base"]);
    repo.put("changed.py", b"index = True\n");
    repo.git(&["add", "--", "changed.py"]);
    repo.put("changed.py", b"work = True\n");
    fs::remove_file(repo.root.join("deleted.py")).unwrap();
    repo.git(&["rm", "--", "recreated.py"]);
    repo.put("recreated.py", b"recreated = True\n");
    repo.put(".gitignore", b"ignored.py\nkeep.py\n");
    repo.put("ignored.py", b"ignored = True\n");
    repo.put("local.py", b"local = True\n");
    repo.put("vendor/generated.py", b"vendor = True\n");
    repo.put("empty.py", b"");
    repo.put("notes.txt", b"outside profile\n");
    fs::write(repo.temp.join("global-ignore"), "local.py\n").unwrap();
    repo.git(&[
        "config",
        "--global",
        "core.excludesFile",
        repo.temp.join("global-ignore").to_str().unwrap(),
    ]);
    let workspace = repo.workspace("state");
    let stop = AtomicBool::new(false);
    let runtime = Runtime { workspace: &workspace, stop: &stop };
    let first = capture(&runtime).unwrap();
    assert!(first.dirty);
    assert_eq!(first.paths, ["changed.py", "keep.py", "local.py", "recreated.py"]);
    for path in &first.paths {
        assert_eq!(bytes_under(first.stage(), path), bytes_under(&repo.root, path));
    }
    let scope = serde_json::to_value(&first.scope).unwrap();
    assert_eq!(scope["manifest_version"], 2);
    assert_eq!(first.ref_hint.as_ref().unwrap().git_ref, "refs/heads/main");
    assert_eq!(first.ref_hint.as_ref().unwrap().sha, first.base);
    assert_eq!(entry(&scope, "changed.py")["origin"], "tracked");
    assert_eq!(entry(&scope, "changed.py")["index_changed"], true);
    assert_eq!(entry(&scope, "changed.py")["worktree_changed"], true);
    assert_eq!(entry(&scope, "keep.py")["origin"], "tracked");
    assert_eq!(entry(&scope, "keep.py")["worktree_changed"], false);
    assert_eq!(entry(&scope, "recreated.py")["origin"], "untracked");
    assert_eq!(entry(&scope, "recreated.py")["index_changed"], true);
    assert_eq!(entry(&scope, "deleted.py")["reason"], "deleted");
    assert_eq!(entry(&scope, "ignored.py")["reason"], "git_ignored");
    assert_eq!(entry(&scope, "vendor/generated.py")["reason"], "excluded_scope");
    assert_eq!(entry(&scope, "empty.py")["reason"], "empty_file");
    assert!(entry(&scope, "notes.txt")["reason"].is_null());
    assert_eq!(entry(&scope, "notes.txt")["kind"], "plain_text");
    assert_eq!(bytes_under(first.stage(), "notes.txt"), b"outside profile\n");
    let sibling = repo.workspace("other-state");
    let again = capture(&Runtime { workspace: &sibling, stop: &stop }).unwrap();
    assert_ne!(first.stage(), again.stage());
    assert_eq!(first.digest, again.digest);
    repo.put("changed.py", b"edit = True\n");
    let edited = capture(&runtime).unwrap();
    assert_ne!(first.digest, edited.digest);
    repo.put("local.py", b"other = True\n");
    assert_ne!(edited.digest, capture(&runtime).unwrap().digest);
    assert_eq!(bytes_under(first.stage(), "changed.py"), b"work = True\n");
}

#[test]
fn inventory_reports_unborn_head() {
    let repo = Repo::new();
    repo.put("first.py", b"first = True\n");
    repo.git(&["add", "--", "first.py"]);
    let workspace = repo.workspace("state");
    let runtime = Runtime { workspace: &workspace, stop: &AtomicBool::new(false) };
    match capture(&runtime) {
        Err(error) => assert_eq!(error.0, "git_head_unavailable"),
        Ok(_) => panic!("unborn repository unexpectedly captured"),
    }
}

#[test]
fn inventory_uses_raw_bytes_with_sha256_git_objects() {
    let repo = Repo::with_object_format("sha256");
    repo.put(".gitattributes", b"*.py text eol=lf\n");
    repo.put("raw.py", b"original = True\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-qm", "base"]);
    let workspace = repo.workspace("state");
    let stop = AtomicBool::new(false);
    let runtime = Runtime { workspace: &workspace, stop: &stop };
    let clean = capture(&runtime).unwrap();
    assert_eq!(clean.base.len(), 64);
    assert!(!clean.dirty);
    assert!(!clean.stage().join(".gitattributes").exists());
    let clean_scope = serde_json::to_value(&clean.scope).unwrap();
    assert_eq!(entry(&clean_scope, ".gitattributes")["worktree_changed"], false);
    repo.put(".gitattributes", b"*.py text eol=crlf\n");
    let excluded_edit = capture(&runtime).unwrap();
    assert!(excluded_edit.dirty);
    assert_ne!(clean.digest, excluded_edit.digest);
    assert!(!excluded_edit.stage().join(".gitattributes").exists());
    let excluded_scope = serde_json::to_value(&excluded_edit.scope).unwrap();
    assert_eq!(entry(&excluded_scope, ".gitattributes")["worktree_changed"], true);
    repo.put(".gitattributes", b"*.py text eol=lf\n");
    repo.put("raw.py", b"original = True\r\n");
    let changed = capture(&runtime).unwrap();
    assert!(changed.dirty);
    assert_ne!(clean.digest, changed.digest);
    assert_eq!(bytes_under(changed.stage(), "raw.py"), b"original = True\r\n");
    let scope = serde_json::to_value(&changed.scope).unwrap();
    assert_eq!(entry(&scope, "raw.py")["worktree_changed"], true);
}

#[test]
fn inventory_rejects_an_unmerged_index() {
    let repo = Repo::new();
    repo.put("shared.py", b"base = True\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-qm", "base"]);
    repo.git(&["branch", "alternate"]);
    repo.put("shared.py", b"main = True\n");
    repo.git(&["commit", "-qam", "main"]);
    repo.git(&["switch", "alternate"]);
    repo.put("shared.py", b"alternate = True\n");
    repo.git(&["commit", "-qam", "alternate"]);
    repo.git(&["switch", "main"]);
    let merge = repo.git_output(&["merge", "--no-edit", "alternate"]);
    assert_eq!(merge.status.code(), Some(1), "{merge:?}");
    let workspace = repo.workspace("state");
    let runtime = Runtime {
        workspace: &workspace,
        stop: &AtomicBool::new(false),
    };
    let error = capture(&runtime).err().expect("unmerged index must fail");
    assert_eq!(error.0, "unmerged_git_index");
    assert_eq!(fs::read_dir(&workspace.state_dir).unwrap().count(), 0);
}

#[test]
fn snapshot_limits_and_protected_file_types() {
    let repo = Repo::new();
    for path in ["ok.py", "fifo.py", "link.py", "hard.py"] {
        repo.put(path, b"original = True\n");
    }
    repo.git(&["add", "."]);
    repo.git(&["commit", "-qm", "base"]);
    let marker = repo.temp.join("external.py");
    fs::write(&marker, b"external_canary = True\n").unwrap();
    for path in ["fifo.py", "link.py", "hard.py"] {
        fs::remove_file(repo.root.join(path)).unwrap();
    }
    let fifo = CString::new(repo.root.join("fifo.py").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    symlink(&marker, repo.root.join("link.py")).unwrap();
    fs::hard_link(&marker, repo.root.join("hard.py")).unwrap();
    let deep_path = format!("{}too_deep.py", "d/".repeat(65));
    repo.put(&deep_path, b"deep = True\n");
    let workspace = repo.workspace("state");
    let stop = AtomicBool::new(false);
    let runtime = Runtime { workspace: &workspace, stop: &stop };
    let snapshot = capture(&runtime).unwrap();
    assert_eq!(snapshot.paths, ["ok.py"]);
    let scope = serde_json::to_value(&snapshot.scope).unwrap();
    assert_eq!(entry(&scope, "fifo.py")["reason"], "unsupported_type");
    assert_eq!(entry(&scope, "link.py")["reason"], "unsafe_path");
    assert_eq!(entry(&scope, "hard.py")["reason"], "unsafe_path");
    assert_eq!(entry(&scope, &deep_path)["reason"], "path_depth_limit");
    assert_eq!(fs::read(&marker).unwrap(), b"external_canary = True\n");
    drop(snapshot);
    let big = fs::File::create(repo.root.join("over_limit.py")).unwrap();
    big.set_len(2 * 1024 * 1024 + 1).unwrap();
    let error = capture(&runtime).err().expect("oversize source must fail");
    assert_eq!(error.0, "snapshot_byte_limit");
    assert_eq!(fs::read_dir(&workspace.state_dir).unwrap().count(), 0);
}
