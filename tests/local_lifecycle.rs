use std::{path::Path, process::Command};

fn run(case: &str) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/phase02/lifecycle.py");
    let result = Command::new("/usr/bin/python3")
        .arg("-B")
        .arg(script)
        .args(["--case", case, "--qtk", env!("CARGO_BIN_EXE_qtk")])
        .output()
        .expect("run the public CLI/stdio lifecycle fixture");
    assert!(
        result.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn failure_preserves_confirmed_findings() {
    run("failure");
}

#[test]
fn cleanup_reaps_children_and_releases_executor() {
    run("cleanup");
}

#[test]
fn storage_keeps_scope_and_atomic_history() {
    run("storage");
}

#[test]
fn diagnostics_reports_checked_runtime_and_cli_exit_codes() {
    run("diagnostics");
}
