use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

struct Repo {
    base: PathBuf,
    root: PathBuf,
}

impl Repo {
    fn new() -> Self {
        let base = std::env::temp_dir().join(format!(
            "qtk-analysis-test-{:016x}",
            getrandom::u64().unwrap()
        ));
        let root = base.join("repo");
        fs::create_dir_all(&root).unwrap();
        let repo = Self { base, root };
        let preparation = Command::new("/usr/bin/python3")
            .arg("-B")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/phase02/env.py"))
            .arg("install-tools")
            .arg(repo.base.join("tools"))
            .output()
            .unwrap();
        assert!(
            preparation.status.success(),
            "{}",
            String::from_utf8_lossy(&preparation.stderr)
        );
        fs::write(
            repo.base.join("owner.json"),
            serde_json::json!({
                "workspaces": {"fixture": repo.root},
                "state_dir": repo.base.join("state"),
                "tool_dir": repo.base.join("tools"),
            })
            .to_string(),
        )
        .unwrap();
        repo.git(&["init", "--initial-branch=main"]);
        repo
    }

    fn git(&self, args: &[&str]) {
        let output = Command::new("/usr/bin/git")
            .args([
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
            ])
            .args(args)
            .current_dir(&self.root)
            .env_clear()
            .env("HOME", &self.base)
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn put(&self, name: &str, contents: &str) {
        let path = self.root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn commit(&self) {
        self.git(&["add", "."]);
        self.git(&["commit", "-qm", "initial fixture"]);
    }

    fn check(&self, exit: i32) -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_qtk"))
            .arg("--config")
            .arg(self.base.join("owner.json"))
            .args(["check", "--json"])
            .current_dir(&self.root)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(exit),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.base).unwrap();
    }
}

fn fixtures() -> Value {
    serde_json::from_str(include_str!("../spikes/phase-01/fixtures/structure.json")).unwrap()
}

fn tool<'a>(report: &'a Value, name: &str) -> &'a Value {
    report["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["tool"] == name)
        .unwrap_or_else(|| panic!("{name} missing from report"))
}

fn unseeded(report: &Value) {
    assert_eq!(report["gate"], "incomplete");
    assert_eq!(report["reason"], "baseline_unavailable");
    assert_eq!(report["completeness"], "complete");
}

#[test]
fn excluded_tracked_edits_change_the_snapshot_dirty_state() {
    let fixtures = fixtures();
    let repo = Repo::new();
    repo.put(
        "unique.py",
        fixtures["clones"]["sources"]["unique.py"].as_str().unwrap(),
    );
    repo.put("notes.md", "first\n");
    repo.put("vendor/ignored.py", "first\n");
    repo.commit();

    let clean = repo.check(2);
    unseeded(&clean);
    assert_eq!(clean["dirty"], false);
    for (path, reason) in [
        ("notes.md", Value::Null),
        ("vendor/ignored.py", Value::from("excluded_scope")),
    ] {
        repo.put(path, "first\n");
        let touched = repo.check(2);
        unseeded(&touched);
        assert_eq!(touched["dirty"], false, "{path}");
        assert_eq!(touched["snapshot_digest"], clean["snapshot_digest"]);

        repo.put(path, "other\n");
        let edited = repo.check(2);
        unseeded(&edited);
        assert_eq!(edited["dirty"], true, "{path}");
        assert_ne!(edited["snapshot_digest"], clean["snapshot_digest"]);
        assert_eq!(edited["scope"]["manifest_version"], 2);
        assert_eq!(edited["scope"]["analyzed_files"], 2);
        let row = edited["scope"]["manifest"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["path"] == path)
            .unwrap();
        assert_eq!(row["worktree_changed"], true);
        assert_eq!(row["reason"], reason);
        if reason.is_null() {
            assert_eq!(row["kind"], "plain_text");
            assert_eq!(row["size"], 6);
            assert_eq!(row["sha256"].as_str().unwrap().len(), 64);
        } else {
            assert!(row["sha256"].is_null() && row["size"].is_null());
        }
        repo.put(path, "first\n");
    }
}

#[test]
fn clone_both_sides_on_the_same_working_scope_before_and_after_edit() {
    let fixtures = fixtures();
    let sources = &fixtures["clones"]["sources"];
    let block = sources["py"].as_str().unwrap();
    let repo = Repo::new();
    repo.put("left/copy.py", block);
    repo.put("right/copy.py", "right = True\n");
    repo.put("unique.py", sources["unique.py"].as_str().unwrap());
    repo.commit();
    repo.put("right/copy.py", block);

    let before = repo.check(2);
    unseeded(&before);
    let clone = &before["findings"][0];
    assert_eq!(before["finding_count"], 1);
    assert_eq!(clone["rule"], "exact_clone");
    assert_eq!(clone["path"], "left/copy.py");
    assert_eq!(clone["related"][0]["path"], "right/copy.py");
    for side in [clone, &clone["related"][0]] {
        assert_eq!(
            (side["start"][0].as_u64(), side["end"][0].as_u64()),
            (Some(1), Some(8))
        );
    }
    let metric = &tool(&before, "jscpd")["metric"];
    assert_eq!(
        (metric["numerator"].as_u64(), metric["denominator"].as_u64()),
        (Some(12), Some(13))
    );
    assert_eq!(metric["complete"], true);
    assert!(clone["reason"].as_str().unwrap().contains("Exact"));
    assert!(!before.to_string().contains("trailing comment"));

    repo.put("right/copy.py", "other = (109 * 37) + 47\n\n\n\n\n\n");
    let after = repo.check(2);
    unseeded(&after);
    assert_ne!(before["snapshot_digest"], after["snapshot_digest"]);
    assert_eq!(before["config_digest"], after["config_digest"]);
    assert_eq!(before["toolchain_digest"], after["toolchain_digest"]);
    assert_eq!(
        tool(&before, "jscpd")["checked_paths"],
        tool(&after, "jscpd")["checked_paths"]
    );
    assert_eq!(tool(&after, "jscpd")["metric"]["numerator"], 0);
    assert_eq!(tool(&after, "jscpd")["metric"]["denominator"], 8);
}

#[test]
fn clone_incomplete_scope_and_limits_preserve_other_findings() {
    let repo = Repo::new();
    repo.put("lint.py", "import os\nprobe = (101 * 39) + 71\n\n\n\n\n");
    repo.commit();
    repo.put("skipped.py", &"x = 1\n".repeat(5_001));
    let incomplete = repo.check(2);
    let duplication = tool(&incomplete, "jscpd");
    assert_eq!(duplication["reason"], "input_limit");
    assert_eq!(duplication["metric"]["complete"], false);
    assert_eq!(duplication["checked_paths"], serde_json::json!(["lint.py"]));
    assert_eq!(incomplete["findings"][0]["rule"], "F401");

    fs::remove_file(repo.root.join("skipped.py")).unwrap();
    fs::remove_file(repo.root.join("lint.py")).unwrap();
    assert_eq!(tool(&repo.check(2), "jscpd")["reason"], "empty_scope");

    repo.put("comments.py", "# just a comment\n");
    let skipped = repo.check(2);
    let duplication = tool(&skipped, "jscpd");
    assert_eq!(duplication["reason"], "zero_denominator");
    assert_eq!(duplication["checked_paths"], serde_json::json!(["comments.py"]));
    assert_eq!(duplication["metric"]["complete"], false);
}

#[test]
fn complexity_reports_verified_thresholds_and_nested_line_ownership() {
    let fixtures = fixtures();
    let reference = &fixtures["functions"];
    let repo = Repo::new();
    for row in reference["boundaries"].as_array().unwrap() {
        let name = row["name"].as_str().unwrap();
        if !matches!(name, "ccn15.py" | "ccn16.py" | "nloc60.py" | "nloc61.py") {
            continue;
        }
        let source = format!(
            "{}{}{}",
            row["prefix"].as_str().unwrap(),
            row["line"]
                .as_str()
                .unwrap()
                .repeat(row["repeat"].as_u64().unwrap() as usize),
            row["suffix"].as_str().unwrap()
        );
        repo.put(name, &source);
    }
    repo.put(
        "nested.py",
        reference["sources"]["nested.py"].as_str().unwrap(),
    );
    repo.commit();
    let report = repo.check(2);
    unseeded(&report);
    let complexity = tool(&report, "lizard");
    let rows = complexity["functions"].as_array().unwrap();
    for (path, ccn, nloc) in [
        ("ccn15.py", 15, 16),
        ("ccn16.py", 16, 17),
        ("nloc60.py", 1, 60),
        ("nloc61.py", 1, 61),
    ] {
        let row = rows.iter().find(|row| row["path"] == path).unwrap();
        assert_eq!(
            (
                row["ccn"].as_u64(),
                row["nloc"].as_u64(),
                row["raw_nloc"].as_u64()
            ),
            (Some(ccn), Some(nloc), Some(nloc))
        );
        assert_eq!(row["start_line"], 1);
        assert_eq!(row["end_line"], nloc);
    }
    let nested: Vec<_> = rows
        .iter()
        .filter(|row| row["path"] == "nested.py")
        .collect();
    assert_eq!(nested.len(), 2);
    assert_eq!(nested[0]["raw_nloc"], 4);
    assert_eq!(nested[0]["nloc"], 3);
    assert_eq!(nested[1]["nloc"], 4);
    let findings: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["tool"] == "lizard")
        .collect();
    assert_eq!(findings.len(), 2);
    let ccn = findings
        .iter()
        .find(|row| row["path"] == "ccn16.py")
        .unwrap();
    assert_eq!(ccn["rule"], "complex_function");
    assert_eq!(ccn["start"], serde_json::json!([1, 1]));
    assert_eq!(ccn["end"], serde_json::json!([17, 1]));
    assert_eq!(ccn["measurements"]["ccn"], 16);
    assert_eq!(ccn["measurements"]["nloc"], 17);
    assert!(
        ccn["reason"]
            .as_str()
            .unwrap()
            .contains("CCN 16 exceeds 15")
    );
    assert!(findings.iter().any(|row| {
        row["path"] == "nloc61.py"
            && row["reason"]
                .as_str()
                .unwrap()
                .contains("NLOC 61 exceeds 60")
    }));
    assert_eq!(complexity["metric"]["numerator"], 78);
    assert_eq!(complexity["metric"]["denominator"], 161);
    assert_eq!(complexity["metric"]["complete"], true);
    assert!(!report.to_string().contains("return x"));
}

#[test]
fn complexity_protects_incomplete_results_and_verified_other_tools() {
    let repo = Repo::new();
    repo.put("lint.py", "import os\nprobe = (101 * 39) + 71\n\n\n\n\n");
    let cases = fixtures();
    let block = cases["clones"]["sources"]["py"].as_str().unwrap();
    repo.put("left.py", block);
    repo.put("right.py", block);
    repo.commit();
    let clean_scope = repo.check(2);
    unseeded(&clean_scope);
    assert_eq!(tool(&clean_scope, "lizard")["status"], "not_applicable");
    assert_eq!(
        tool(&clean_scope, "lizard")["metric"]["reason"],
        "no_functions"
    );

    repo.put(
        "omitted.py",
        "# GENERATED CODE\ndef synthetic_marker(x):\n    return x + 1\n\n\n\n",
    );
    let incomplete = repo.check(2);
    let lizard = tool(&incomplete, "lizard");
    assert_eq!(lizard["issues"]["omitted.py"], "lizard_source_directive");
    assert_eq!(lizard["metric"]["complete"], false);
    assert!(!incomplete.to_string().contains("synthetic_marker"));
    for rule in ["F401", "exact_clone"] {
        assert!(
            incomplete["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["rule"] == rule)
        );
    }
    repo.put(
        "omitted.py",
        "def synthetic_marker(:\n    return 1\n\n\n\n\n",
    );
    let invalid = repo.check(2);
    assert_eq!(
        tool(&invalid, "lizard")["issues"]["omitted.py"],
        "invalid_syntax"
    );

    fs::remove_file(repo.root.join("omitted.py")).unwrap();
    for filename in [
        "knotfox_lines",
        "lizard_observer.py",
        "lizard-1.26.0-py2.py3-none-any.whl",
    ] {
        let path = repo.base.join("tools").join(filename);
        let original = path.with_extension("held");
        fs::rename(&path, &original).unwrap();
        fs::write(&path, b"synthetic integrity control").unwrap();
        let refused = repo.check(2);
        let tool_name = if filename == "knotfox_lines" {
            "jscpd"
        } else {
            "lizard"
        };
        assert_eq!(tool(&refused, tool_name)["reason"], "tool_integrity");
        assert!(
            refused["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["rule"] == "F401")
        );
        fs::rename(original, path).unwrap();
    }
}
