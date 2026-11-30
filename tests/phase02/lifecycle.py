"""Check lifecycle behavior through the public CLI and stdio MCP entry points."""

import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import signal
import socket
import subprocess
import tempfile

import env
from opencode_fixture import Peer, await_status, descendants, process_start, wait_for
from smoke import RUFF_MODULE_TAIL, Workspace, report


def setup(base):
    workspace = Workspace.create(base)
    cases = json.loads((env.SPIKE / "fixtures/structure.json").read_text())
    duplicate = cases["clones"]["sources"]["py"]
    (workspace.repo / "left.py").write_text(duplicate)
    (workspace.repo / "right.py").write_text(duplicate)
    (workspace.repo / "ruff.toml").write_text('[lint]\nignore = ["F401"]\n')
    (workspace.repo / "marker.txt").write_text("source-preservation-marker\n")
    return workspace


def hashes(workspace):
    return {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in workspace.repo.iterdir() if path.is_file()}


def lizard(result):
    return next(tool for tool in result["tools"] if tool["tool"] == "lizard")


def incomplete(result, reason):
    assert result["gate"] == "incomplete" and result["completeness"] == "incomplete", result
    tool = lizard(result)
    assert tool["reason"] == reason and tool["metric"]["complete"] is False, tool
    assert tool["metric"]["reason"] == reason and tool["metric"]["denominator"] == 0, tool
    assert {finding["rule"] for finding in result["findings"]} == {"F401", "exact_clone"}, result


@contextmanager
def foreground(workspace, binary, point, extra_fd=None):
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        parent, child = socket.socketpair()
        with parent, child:
            parent.settimeout(15)
            parent.sendall(point.encode() + b"\n")
            environment = workspace.environment() | {
                "QTK_PHASE02_FIXTURE_FD": str(child.fileno()),
                "QTK_SYNTHETIC_CREDENTIAL": "local-synthetic-credential",
            }
            descriptors = (child.fileno(),) if extra_fd is None else (child.fileno(), extra_fd)
            process = subprocess.Popen(workspace.command(binary, "--json"), cwd=workspace.repo,
                                       env=environment, pass_fds=descriptors,
                                       stdout=stdout, stderr=stderr)
            child.close()
            try:
                ready = parent.recv(32)
                assert ready == b"ready\n", (point, ready, process.poll())
                yield process, parent
            finally:
                if process.poll() is None:
                    process.send_signal(signal.SIGINT)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise
            stdout.seek(0)
            stderr.seek(0)
            process.stdout_bytes = stdout.read()
            process.stderr_bytes = stderr.read()


def assert_no_scratch(workspace):
    assert not list((workspace.base / "state").glob("scratch-*")), "scratch leaked"


def failure(binary, base):
    workspace = setup(base / "workspace")
    before = hashes(workspace)
    asset = workspace.tools / "lizard_observer.py"
    approved = asset.read_bytes()
    asset.unlink()
    incomplete(report(workspace.run(binary, "--json"), 2), "tool_unavailable")
    asset.write_text("unapproved observer fixture\n")
    incomplete(report(workspace.run(binary, "--json"), 2), "tool_integrity")
    asset.write_bytes(approved)
    assert {finding["rule"] for finding in report(workspace.run(binary, "--json"), 2)["findings"]} == {
        "F401", "exact_clone",
    }
    ruff = workspace.tools / "ruff"
    held = workspace.tools / "held-ruff"
    ruff.rename(held)
    try:
        partial = report(workspace.run(binary, "--json"), 2)
        assert partial["gate"] == "incomplete" and partial["reason"] == "tool_unavailable"
        assert [finding["rule"] for finding in partial["findings"]] == ["exact_clone"]
    finally:
        held.rename(ruff)
    fixture = env.fixture_build(base / "fixture-target")
    marker = base / "qtk-private-fd-canary"
    marker.write_text("synthetic credential marker\n")
    for mode, reason in {
        "lizard_crash": "analyzer_execution_failed",
        "lizard_malformed": "invalid_analyzer_output",
        "lizard_overflow": "tool_output_limit",
        "lizard_boundary": "invalid_analyzer_output",
    }.items():
        with marker.open("rb") as descriptor:
            with foreground(workspace, fixture, mode, descriptor.fileno()) as (process, control):
                control.sendall(b"release\n")
                assert process.wait(timeout=10) == 2
        incomplete(json.loads(process.stdout_bytes), reason)
        assert b"synthetic-credential" not in process.stdout_bytes + process.stderr_bytes
        assert_no_scratch(workspace)
    assert hashes(workspace) == before


def handles(process, minimum):
    def children():
        found = {}
        for pid in descendants(process.pid):
            try:
                found[pid] = process_start(pid)
            except FileNotFoundError:
                continue
        return found if len(found) >= minimum else None

    result = wait_for(children)
    assert result, "expected tool descendants were never observed"
    return result


def assert_reaped(children):
    for pid, start in children.items():
        try:
            assert process_start(pid) != start, f"child {pid} remained after cleanup"
        except FileNotFoundError:
            pass


def cleanup(binary, base):
    workspace = setup(base / "workspace")
    before = hashes(workspace)
    fixture = env.fixture_build(base / "fixture-target")
    with foreground(workspace, fixture, "lizard_timeout") as (process, control):
        children = handles(process, 4)
        control.sendall(b"release\n")
        assert process.wait(timeout=10) == 2
    incomplete(json.loads(process.stdout_bytes), "tool_timeout")
    assert_reaped(children)
    assert_no_scratch(workspace)
    for end in ("cancel", "eof"):
        parent, child = socket.socketpair()
        with parent, child:
            parent.settimeout(15)
            parent.sendall(b"lizard_timeout\n")
            with Peer(fixture, workspace.config, "scratch", descriptor=child) as peer:
                child.close()
                peer.initialize()
                run_id = peer.call("analyze_project")["run_id"]
                assert parent.recv(32) == b"ready\n"
                children = handles(peer.process, 4)
                if end == "cancel":
                    cancelled = peer.call("cancel_analysis", run_id=run_id)
                    assert cancelled["state"] in ("cancelling", "cancelled"), cancelled
                    final = await_status(peer, run_id, ("cancelled",))
                    assert final["gate"] == "incomplete" and final["reason"] == "cancelled"
                    assert_reaped(children)
                    assert_no_scratch(workspace)
                else:
                    peer.close()
                    assert peer.process.returncode == 0
                assert_reaped(children)
                assert_no_scratch(workspace)
        with Peer(binary, workspace.config, "scratch") as peer:
            peer.initialize()
            assert peer.call("get_analysis", run_id=run_id)["state"] == "cancelled"
    with Peer(binary, workspace.config, "scratch") as peer:
        peer.initialize()
        repeated = peer.call("analyze_project")["run_id"]
        # Other lifecycle tests may be compiling cold fixture binaries during this analysis.
        status = await_status(peer, repeated, ("completed",), seconds=30)
        assert status["gate"] == "incomplete" and status["reason"] == "baseline_unavailable"
        assert status["completeness"] == "complete"
        page = peer.call("list_findings", run_id=repeated)
        assert {finding["rule"] for finding in page["findings"]} == {"F401", "exact_clone"}
    assert workspace.run(binary).returncode == 2
    assert hashes(workspace) == before


def cli(workspace, binary, *args, cwd=None):
    return subprocess.run([binary, "--config", workspace.config, *args],
                          cwd=cwd or workspace.repo, env=workspace.environment(),
                          capture_output=True, check=False, timeout=30)


def read_result(workspace, binary, run_id, explicit=None):
    selector = ["--workspace", explicit] if explicit else []
    return cli(workspace, binary, "result", run_id, *selector, "--json")


def storage(binary, base):
    workspace = setup(base / "workspace")
    earlier = report(workspace.run(binary, "--json"), 2)
    assert earlier["gate"] == "incomplete" and earlier["completeness"] == "complete"
    assert earlier["reason"] == "baseline_unavailable"
    earlier_id = earlier["run_id"]
    assert report(read_result(workspace, binary, earlier_id), 2) == earlier
    with Peer(binary, workspace.config, "scratch") as peer:
        peer.initialize()
        busy = workspace.run(binary, "--json")
        assert (busy.returncode, busy.stdout, busy.stderr) == (2, b"", b"qtk: executor_busy\n")
        contenders = subprocess.run([binary, "--config", workspace.config, "mcp", "serve",
                                     "--workspace", "scratch"], input=b"", capture_output=True,
                                    check=False, timeout=8)
        assert (contenders.returncode, contenders.stdout, contenders.stderr) == (
            2, b"", b"qtk: executor_busy\n",
        )
        assert report(read_result(workspace, binary, earlier_id), 2) == earlier
    fixture = env.fixture_build(base / "fixture-target")
    state = workspace.base / "state"
    record = next((state / "runs").glob(f"*/v1/{earlier_id}"))
    assert record.stat().st_mode & 0o777 == 0o600
    pending = record.parent / ".pending"
    with foreground(workspace, fixture, "before_run_publish") as (process, control):
        staged = json.loads(pending.read_text())
        new_id = staged["record"]["run_id"]
        assert new_id != earlier_id and staged["workspace_binding"] == record.parent.parent.name
        before_commit = read_result(workspace, binary, new_id)
        assert (before_commit.returncode, before_commit.stdout, before_commit.stderr) == (
            2, b"", b"qtk: run_not_found\n",
        )
        assert report(read_result(workspace, binary, earlier_id), 2) == earlier
        # A collision must fail the real atomic publish and leave its prior bytes intact.
        collision = record.parent / new_id
        collision.write_bytes(b"sentinel")
        collision.chmod(0o600)
        control.sendall(b"release\n")
        assert process.wait(timeout=8) == 2
        assert collision.read_bytes() == b"sentinel"
    assert process.stdout_bytes == b"" and process.stderr_bytes == b"qtk: run_store_failed\n"
    assert not pending.exists()
    with foreground(workspace, fixture, "await_run_sync") as (process, control):
        speculative = set(record.parent.iterdir()) - {record, collision}
        (candidate,) = speculative
        with subprocess.Popen([binary, "--config", workspace.config, "result", candidate.name, "--json"],
                              cwd=workspace.repo, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as reader:
            try:
                reader.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                pass
            else:
                raise AssertionError("reader saw a record before the directory sync")
            control.sendall(b"fail\n")
            assert process.wait(timeout=8) == 2
            output, error = reader.communicate(timeout=8)
            assert (reader.returncode, output, error) == (2, b"", b"qtk: run_not_found\n")
    assert process.stdout_bytes == b"" and process.stderr_bytes == b"qtk: run_store_failed\n"
    assert not candidate.exists() and not pending.exists()
    pending.write_bytes(b"abandoned partial record")
    pending.chmod(0o600)
    assert report(read_result(workspace, binary, earlier_id), 2) == earlier
    assert pending.exists(), "history reader tried to recover an executor's scratch"
    latest = report(workspace.run(binary, "--json"), 2)
    assert latest["run_id"] != earlier_id and not pending.exists()
    assert report(read_result(workspace, binary, earlier_id), 2) == earlier
    assert report(read_result(workspace, binary, latest["run_id"]), 2) == latest
    legacy = json.loads(record.read_text())["record"]
    legacy_id = "a" * 32
    legacy["run_id"] = legacy_id
    legacy["report"]["run_id"] = legacy_id
    legacy["report"].pop("assessment")
    legacy["report"]["gate"] = "fail"
    legacy["report"]["reason"] = None
    legacy["reason"] = None
    old = record.parent.parent / legacy_id
    old.write_text(json.dumps(legacy))
    old.chmod(0o600)
    assert report(read_result(workspace, binary, legacy_id), 1) == legacy["report"]
    storage_workspace(binary, workspace, earlier, record, base)


def storage_workspace(binary, workspace, earlier, record_a, base):
    other = Workspace.create(base / "other")
    settings = json.loads(workspace.config.read_text())
    settings["workspaces"]["other"] = {"root": str(other.repo), "generation": "original"}
    workspace.config.write_text(json.dumps(settings))
    result_b = report(cli(workspace, binary, "check", "--workspace", "other", "--json"), 2)
    run_a, run_b = earlier["run_id"], result_b["run_id"]
    unknown = "0" * 32
    lookup = [read_result(workspace, binary, value) for value in (run_b, unknown, "../invalid")]
    assert all((run.returncode, run.stdout, run.stderr) == (2, b"", b"qtk: run_not_found\n")
               for run in lookup)
    with Peer(binary, workspace.config, "scratch") as peer:
        peer.initialize()
        assert peer.call("get_analysis", run_id=run_a)["snapshot_digest"] == earlier["snapshot_digest"]
        own = peer.call("list_findings", run_id=run_a)
        assert peer.call("get_finding", run_id=run_a, finding_id=own["findings"][0]["id"])
        for tool in ("get_analysis", "list_findings", "get_finding", "cancel_analysis"):
            args = {"finding_id": result_b["findings"][0]["id"]} if tool == "get_finding" else {}
            assert peer.call(tool, run_id=run_b, **args) == peer.call(tool, run_id=unknown, **args) == {
                "schema_version": 1, "code": "run_not_found",
            }
    runs = workspace.base / "state" / "runs"
    record_b = next(runs.glob(f"*/v1/{run_b}"))
    copied = record_a.parent / run_b
    copied.write_bytes(record_b.read_bytes())
    copied.chmod(0o600)
    corrupt = read_result(workspace, binary, run_b)
    assert (corrupt.returncode, corrupt.stdout, corrupt.stderr) == (2, b"", b"qtk: run_store_failed\n")
    copied.unlink()
    rebound = Workspace.create(base / "rebound")
    settings["workspaces"]["other"] = {"root": str(rebound.repo), "generation": "original"}
    workspace.config.write_text(json.dumps(settings))
    with Peer(binary, workspace.config, "other") as peer:
        peer.initialize()
        assert peer.call("get_analysis", run_id=run_b)["code"] == "run_not_found"
    assert read_result(workspace, binary, run_b, "other").stderr == b"qtk: run_not_found\n"
    settings["workspaces"]["other"] = {"root": str(other.repo), "generation": "next"}
    workspace.config.write_text(json.dumps(settings))
    assert read_result(workspace, binary, run_b, "other").stderr == b"qtk: run_not_found\n"
    settings["workspaces"]["other"]["generation"] = "original"
    workspace.config.write_text(json.dumps(settings))
    assert report(read_result(workspace, binary, run_b, "other"), 2) == result_b
    with Peer(binary, workspace.config, "other") as peer:
        peer.initialize()
        assert peer.call("get_analysis", run_id=run_b)["snapshot_digest"] == result_b["snapshot_digest"]


def diagnostics(binary, base):
    workspace = Workspace.create(base / "workspace")
    capabilities = report(cli(workspace, binary, "capabilities", "--json"), 0)
    assert capabilities["mode"] == "local" and capabilities["language"] == "python"
    assert capabilities["transport"] == "cli"
    assert {tool["tool"]: tool["version"] for tool in capabilities["tools"]} == {
        "ruff": "0.17.6", "jscpd": "5.4.3", "lizard": "1.26.0",
    }
    assert all(tool["parser_version"] for tool in capabilities["tools"])
    matrix = {(item["format"], item["capability"]): item for item in capabilities["matrix"]}
    assert matrix["python", "lint"]["version"] == "0.17.6"
    assert matrix["python", "duplication"]["version"] == "5.4.3"
    assert matrix["python", "complexity"]["version"] == "1.26.0"
    assert matrix["rust", "lint"]["support"] == "unsupported"
    limits = capabilities["limits"]
    assert limits["tool_timeout_seconds"] == 20 and limits["max_tool_output_bytes"] == 8 * 1024 * 1024
    with Peer(binary, workspace.config, "scratch") as peer:
        peer.initialize()
        assert peer.call("get_capabilities") == capabilities | {"transport": "stdio"}
    checked = report(cli(workspace, binary, "doctor", "--json"), 0)
    assert checked["status"] == "ready" and checked["capabilities"] == capabilities
    checks = {item["component"]: item for item in checked["checks"]}
    assert set(checks) == {"workspace", "boundary", "git", "ruff", "jscpd", "lizard"}
    assert all(item["status"] == "ready" for item in checks.values())
    text = cli(workspace, binary, "doctor")
    assert text.returncode == 0 and b"ready" in text.stdout and not text.stderr

    missing_workspace = report(cli(workspace, binary, "doctor", "--json", cwd=base), 2)
    assert missing_workspace["status"] == "unavailable"
    assert missing_workspace["checks"][0]["reason"] == "workspace_not_allowed"
    assert missing_workspace["checks"][0]["action"]
    git = workspace.repo / ".git"
    held_git = workspace.repo / "held-git"
    git.rename(held_git)
    try:
        unsupported_git = report(cli(workspace, binary, "doctor", "--json"), 2)
        assert next(check for check in unsupported_git["checks"] if check["component"] == "git")[
            "reason"
        ] == "unsupported_git_dir"
    finally:
        held_git.rename(git)
    observer = workspace.tools / "lizard_observer.py"
    content = observer.read_bytes()
    observer.unlink()
    missing = report(cli(workspace, binary, "doctor", "--json"), 2)
    missing_lizard = next(check for check in missing["checks"] if check["component"] == "lizard")
    assert missing["status"] == "unavailable" and missing_lizard["reason"] == "tool_unavailable"
    assert missing_lizard["action"] and str(workspace.repo) not in json.dumps(missing)
    incomplete_report = report(workspace.run(binary, "--json"), 2)
    assert incomplete_report["gate"] == "incomplete" and incomplete_report["reason"] == "tool_unavailable"
    observer.write_bytes(content)

    original = report(workspace.run(binary, "--json"), 2)
    result = cli(workspace, binary, "result", original["run_id"])
    assert result.returncode == 2 and result.stdout == b"incomplete (1 finding): baseline_unavailable\n"
    source = workspace.repo / "ruff_case.py"
    source.write_text("import os\nos.getcwd()\n" + RUFF_MODULE_TAIL)
    clean = report(workspace.run(binary, "--json"), 2)
    assert clean["gate"] == "incomplete" and clean["reason"] == "baseline_unavailable"
    assert clean["completeness"] == "complete" and clean["findings"] == []
    assert report(read_result(workspace, binary, original["run_id"]), 2) == original
    assert report(read_result(workspace, binary, clean["run_id"]), 2) == clean
    assert lizard(clean)["status"] == "not_applicable"
    source.unlink()
    empty = report(workspace.run(binary, "--json"), 2)
    assert empty["reason"] == "empty_scope"
    invalid = workspace.run(binary, "--unknown-option")
    assert (invalid.returncode, invalid.stdout, invalid.stderr) == (2, b"", b"qtk: invalid_check_argument\n")

    source.write_text("import os\n" + RUFF_MODULE_TAIL)
    fixture = env.fixture_build(base / "fixture-target")
    with foreground(workspace, fixture, "lizard_timeout") as (process, _):
        active = handles(process, 4)
        busy = workspace.run(binary)
        assert (busy.returncode, busy.stdout, busy.stderr) == (2, b"", b"qtk: executor_busy\n")
        process.send_signal(signal.SIGINT)
        assert process.wait(timeout=10) == 130
    assert_reaped(active)
    assert_no_scratch(workspace)
    cancelled = json.loads(process.stdout_bytes)
    assert cancelled["state"] == "cancelled" and cancelled["gate"] == "incomplete"
    assert report(read_result(workspace, binary, cancelled["run_id"]), 130) == cancelled
    assert workspace.run(binary).returncode == 2


def main():
    parser = argparse.ArgumentParser()
    cases = {"failure": failure, "cleanup": cleanup, "storage": storage, "diagnostics": diagnostics}
    parser.add_argument("--case", required=True, choices=cases)
    parser.add_argument("--qtk", required=True, type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qtk-lifecycle-") as path:
        cases[options.case](options.qtk.resolve(), Path(path))


if __name__ == "__main__":
    main()
