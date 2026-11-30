use std::{path::Path, process::Command};

#[test]
fn modern_stdio_workspace_scope_and_terminal_cancellation() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/phase02/opencode_fixture.py");
    let result = Command::new("/usr/bin/python3")
        .args(["-B"])
        .arg(script)
        .args(["--case", "direct", "--qtk", env!("CARGO_BIN_EXE_qtk")])
        .output()
        .expect("run the real stdio fixture against the ordinary qtk binary");
    assert!(
        result.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn pagination() {
    findings_fixture("pagination");
}

#[test]
fn result_loss() {
    findings_fixture("result_loss");
}

#[test]
fn syntax_error_preserves_ruff_findings_from_other_files() {
    findings_fixture("invalid_syntax");
}

fn findings_fixture(case: &str) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/phase02/findings.py");
    let result = Command::new("/usr/bin/python3")
        .arg("-B")
        .arg(script)
        .args([case, env!("CARGO_BIN_EXE_qtk")])
        .output()
        .expect("run findings tests against ordinary qtk stdio");
    assert!(
        result.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}
