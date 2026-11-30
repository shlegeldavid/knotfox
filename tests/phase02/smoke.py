"""Exercise the public CLI with harmless scratch repositories and pinned Ruff."""

import argparse
import ctypes
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile

import env


def coverage_environment():
    # Keep LLVM's test profiles out of disposable source worktrees.
    profile = os.environ.get("LLVM_PROFILE_FILE")
    return {"LLVM_PROFILE_FILE": profile} if profile and Path(profile).is_absolute() else {}


RUFF_MODULE_TAIL = "fixture_case = (1723 * 3) + 371\n\n\n\n\n"
SCOPE_MODULE_TAIL = "scope_case = (499 * 11) - 233\n\n\n\n\n"

@dataclass
class Workspace:
    base: Path
    repo: Path
    config: Path
    tools: Path

    @classmethod
    def create(cls, base):
        base.mkdir(parents=True, exist_ok=True)
        repo = base / "repo"
        tools = base / "tools"
        config = base / "owner.json"
        repo.mkdir()
        tools.mkdir()
        env.install_tools(tools)
        config.write_text(json.dumps({
            "workspaces": {"scratch": str(repo)}, "state_dir": str(base / "state"),
            "tool_dir": str(tools),
        }))
        workspace = cls(base, repo, config, tools)
        workspace.git("init", "--initial-branch=main")
        (repo / "ruff_case.py").write_text("import os\n" + RUFF_MODULE_TAIL)
        workspace.git("add", "--", "ruff_case.py")
        workspace.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture")
        return workspace

    def environment(self):
        return {"HOME": str(self.base), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "GIT_CONFIG_NOSYSTEM": "1",
                **coverage_environment()}

    def git(self, *args):
        return subprocess.check_output(["/usr/bin/git", *args], cwd=self.repo, env=self.environment())

    def command(self, binary, *flags):
        return [binary, "--config", self.config, "check", *flags]

    def run(self, binary, *flags):
        if not binary.is_file():
            raise AssertionError("qtk binary missing")
        return subprocess.run(self.command(binary, *flags), cwd=self.repo, env=self.environment(),
                              capture_output=True, check=False, timeout=30)


def report(process, expected):
    assert process.returncode == expected, (process.returncode, process.stdout, process.stderr)
    result = json.loads(process.stdout)
    assert result["schema_version"] == 1
    return result


def check_f401(process):
    result = report(process, 2)
    assert result["gate"] == "incomplete" and result["reason"] == "baseline_unavailable"
    assert result["completeness"] == "complete"
    (finding,) = result["findings"]
    assert finding["rule"] == "F401" and finding["tool"] == "ruff" and finding["reason"]
    assert finding["path"] == "ruff_case.py"
    assert finding["start"] == [1, 8] and finding["end"] == [1, 10]
    return result


def case_ruff(workspace, binary):
    first = check_f401(workspace.run(binary, "--json"))
    other = check_f401(workspace.run(binary, "--workspace", "scratch", "--json"))
    assert first["snapshot_digest"] == other["snapshot_digest"] and first["run_id"] != other["run_id"]


def monitor_open(path):
    in_open = 0x20
    inotify = ctypes.CDLL(None, use_errno=True)
    fd = inotify.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    if fd == -1:
        raise OSError(ctypes.get_errno(), "inotify_init1 failed")
    if inotify.inotify_add_watch(fd, os.fsencode(path), in_open) == -1:
        os.close(fd)
        raise OSError(ctypes.get_errno(), "inotify_add_watch failed")
    return fd


def opened(fd):
    try:
        return bool(os.read(fd, 4096))
    except BlockingIOError:
        return False


def case_git_boundary(workspace, binary):
    check_f401(workspace.run(binary, "--json"))
    external = workspace.base / "external-config"
    external.write_text("[core]\n\tbare = false\n")
    fd = monitor_open(external)
    try:
        external.read_text()
        assert opened(fd), "inotify positive control"
        git_dir = workspace.repo / ".git"
        config = git_dir / "config"
        with config.open("a") as stream:
            stream.write(f"\n[include]\n\tpath = {external}\n")
        process = workspace.run(binary, "--json")
        assert process.returncode == 2, process.stderr
        if process.stdout:
            check_f401(process)
        assert not opened(fd), "Git opened the synthetic external marker"
        outside_git = workspace.base / "external-git"
        git_dir.rename(outside_git)
        git_dir.write_text(f"gitdir: {outside_git}\n")
        assert workspace.run(binary, "--json").returncode == 2
        git_dir.unlink()
        git_dir.symlink_to(outside_git, target_is_directory=True)
        assert workspace.run(binary, "--json").returncode == 2
        assert not opened(fd)
    finally:
        os.close(fd)


def fixture_at(workspace, binary, mode):
    parent, child = socket.socketpair()
    with parent, child:
        parent.settimeout(15)
        environment = workspace.environment() | {"QTK_PHASE02_FIXTURE_FD": str(child.fileno())}
        if mode != "regular":
            parent.sendall(b"git_metadata_ready\n")
        with subprocess.Popen(workspace.command(binary, "--json"), cwd=workspace.repo, env=environment,
                              pass_fds=(child.fileno(),), stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            child.close()
            if mode == "regular":
                assert parent.recv(32) == b""
            else:
                assert parent.recv(32) == b"ready\n"
                assert process.poll() is None
                if mode == "release":
                    parent.sendall(b"release\n")
                else:
                    parent.close()
            output, diagnostic = process.communicate(timeout=15)
            result = subprocess.CompletedProcess(process.args, process.returncode, output, diagnostic)
            if mode == "closed":
                assert result.returncode in (2, 130), diagnostic
            else:
                check_f401(result)


def case_fixture_channel(workspace, binary):
    fixture = env.fixture_build(workspace.base / "fixture-build")
    for mode in ("release", "closed"):
        fixture_at(workspace, fixture, mode)
    fixture_at(workspace, binary, "regular")


def capture_at(workspace, binary, checkpoint, action):
    parent, child = socket.socketpair()
    with parent, child:
        parent.settimeout(15)
        parent.sendall(checkpoint.encode() + b"\n")
        environment = workspace.environment() | {"QTK_PHASE02_FIXTURE_FD": str(child.fileno())}
        with subprocess.Popen(workspace.command(binary, "--json"), cwd=workspace.repo, env=environment,
                              pass_fds=(child.fileno(),), stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            child.close()
            with parent.makefile("rb") as channel:
                assert channel.readline(64) == b"ready\n", f"capture never reached {checkpoint}"
            if action(process):
                parent.sendall(b"release\n")
            output, diagnostic = process.communicate(timeout=30)
            return subprocess.CompletedProcess(process.args, process.returncode, output, diagnostic)


def assert_no_stage(workspace):
    assert not list((workspace.base / "state").glob("scratch-*")), "capture scratch survived"


def case_metadata_swap(workspace, binary):
    fixture = env.fixture_build(workspace.base / "metadata-fixture-build")
    case_git_boundary(Workspace.create(workspace.base / "ordinary-boundary"), binary)
    canary = workspace.base / "code.py"
    marker = b"synthetic_canary = True\n"
    canary.write_bytes(marker)
    watch = monitor_open(canary)
    try:
        def replace_head(_):
            head = workspace.repo / ".git/HEAD"
            replacement = head.with_name("synthetic-replacement")
            replacement.symlink_to(canary)
            replacement.replace(head)
            return True

        changed = capture_at(workspace, fixture, "git_metadata_ready", replace_head)
        assert changed.returncode == 2 and not changed.stdout and b"source_changed" in changed.stderr, changed
        assert not opened(watch), "capture opened synthetic external metadata"
        assert_no_stage(workspace)
        canary.read_bytes()
        assert opened(watch), "inotify positive control"
    finally:
        os.close(watch)

    for metadata in ("index", "refs/heads/main"):
        candidate = Workspace.create(workspace.base / ("same-" + Path(metadata).name))

        def replace_equal_bytes(_):
            current = candidate.repo / ".git" / metadata
            replacement = current.with_name(current.name + ".new")
            replacement.write_bytes(current.read_bytes())
            replacement.replace(current)
            return True

        result = capture_at(candidate, fixture, "git_metadata_ready", replace_equal_bytes)
        assert result.returncode == 2 and not result.stdout and b"source_changed" in result.stderr, result
        assert_no_stage(candidate)

    alternate = Workspace.create(workspace.base / "unsupported-alternate")
    path = alternate.repo / ".git/objects/info/alternates"
    path.write_text(str(workspace.repo / ".git/objects") + "\n")
    refused = alternate.run(binary, "--json")
    assert refused.returncode == 2 and not refused.stdout and b"unsupported_git_metadata" in refused.stderr, refused
    assert_no_stage(alternate)

    excludes = Workspace.create(workspace.base / "global-excludes")
    (excludes.repo / "local.py").write_text("local = True\n" + SCOPE_MODULE_TAIL)
    before = check_f401(excludes.run(binary, "--json"))
    pattern = excludes.base / "global-ignore"
    pattern.write_text("local.py\n")
    excludes.git("config", "--global", "core.excludesFile", str(pattern))
    assert b"local.py" not in excludes.git("ls-files", "--others", "--exclude-standard")
    after = check_f401(excludes.run(binary, "--json"))
    assert before["snapshot_digest"] == after["snapshot_digest"]
    assert any(row["path"] == "local.py" and not row["reason"] for row in after["scope"]["manifest"])

    for scenario in ("bytes", "excluded_bytes", "untracked", "ancestor", "cancel", "immutable"):
        candidate = Workspace.create(workspace.base / scenario)
        folder = candidate.repo / "nested"
        folder.mkdir()
        source = folder / "code.py"
        excluded = folder / "notes.md"
        source.write_text("original = True\n" + SCOPE_MODULE_TAIL)
        excluded.write_text("first\n")
        original = hashlib.sha256(source.read_bytes()).hexdigest()
        candidate.git("add", "--", "nested/code.py", "nested/notes.md")
        watch = monitor_open(canary)
        try:
            def alter_capture(process):
                assert list((candidate.base / "state").glob("scratch-*")), "no staged bytes at barrier"
                if scenario == "bytes":
                    source.write_text("changed_ = True\n")
                elif scenario == "excluded_bytes":
                    excluded.write_text("other\n")
                elif scenario == "untracked":
                    (candidate.repo / "late.py").write_text("late = True\n")
                elif scenario == "ancestor":
                    folder.rename(candidate.base / "held")
                    folder.symlink_to(workspace.base, target_is_directory=True)
                elif scenario == "cancel":
                    process.send_signal(signal.SIGINT)
                    return False
                return True

            result = capture_at(candidate, fixture, "snapshot_staged", alter_capture)
            assert not opened(watch), f"{scenario}: capture opened synthetic external bytes"
            assert marker not in result.stdout + result.stderr
            if scenario == "cancel":
                assert result.returncode == 130 and not result.stdout and b"cancelled" in result.stderr, result
            elif scenario == "immutable":
                value = check_f401(result)
                row = next(row for row in value["scope"]["manifest"] if row["path"] == "nested/code.py")
                assert row["sha256"] == original == hashlib.sha256(source.read_bytes()).hexdigest()
                assert row["size"] == source.stat().st_size
                notes = next(row for row in value["scope"]["manifest"] if row["path"] == "nested/notes.md")
                assert notes["reason"] is None and notes["kind"] == "plain_text"
                assert notes["worktree_changed"] is False
            else:
                assert result.returncode == 2 and not result.stdout and b"source_changed" in result.stderr, result
            assert_no_stage(candidate)
        finally:
            os.close(watch)


def case_output(workspace, binary):
    initial = check_f401(workspace.run(binary, "--json"))
    repeat = check_f401(workspace.run(binary, "--json"))
    summary = workspace.run(binary)
    assert summary.returncode == 2 and summary.stdout == b"incomplete (1 finding): baseline_unavailable\n"
    assert initial["findings"][0]["fingerprint_version"] == 1
    assert initial["findings"][0]["fingerprint"] == repeat["findings"][0]["fingerprint"]
    assert initial["findings"][0]["id"] != repeat["findings"][0]["id"]
    assert b"import os" not in summary.stdout and b"import os" not in summary.stderr
    denied = workspace.run(binary, "--workspace", "unregistered", "--json")
    assert denied.returncode == 2 and denied.stdout == b"" and b"workspace_not_allowed" in denied.stderr
    (workspace.repo / "malformed.py").write_text("def synthetic_broken(:\n    pass\n")
    malformed = report(workspace.run(binary, "--json"), 2)
    assert malformed["gate"] == "incomplete" and malformed["reason"] == "invalid_syntax"
    assert [item["rule"] for item in malformed["findings"]] == ["F401"]
    assert b"synthetic_broken" not in json.dumps(malformed).encode()
    (workspace.repo / "malformed.py").unlink()
    (workspace.repo / "ruff_case.py").write_text("import os\nos.getcwd()\n" + RUFF_MODULE_TAIL)
    clean = report(workspace.run(binary, "--json"), 2)
    assert clean["gate"] == "incomplete" and clean["reason"] == "baseline_unavailable"
    assert clean["completeness"] == "complete" and clean["findings"] == []
    assert clean["snapshot_digest"] != initial["snapshot_digest"]
    ruff = workspace.tools / "ruff"
    ruff.rename(workspace.tools / "held")
    ruff.write_bytes(b"unapproved tool fixture")
    unverified = report(workspace.run(binary, "--json"), 2)
    assert unverified["gate"] == "incomplete" and unverified["tools"][0]["reason"] == "tool_integrity"
    ruff.unlink()
    missing = report(workspace.run(binary, "--json"), 2)
    assert missing["gate"] == "incomplete" and missing["tools"][0]["reason"] == "tool_unavailable"
    (workspace.tools / "held").rename(ruff)
    (workspace.repo / "ruff_case.py").unlink()
    empty = report(workspace.run(binary, "--json"), 2)
    assert empty["gate"] == "incomplete" and empty["reason"] == "empty_scope"
    for value in (initial, clean, unverified, missing, empty):
        encoded = json.dumps(value)
        assert all(word not in encoded for word in ("import os", "/snapshot/", '"fix"', str(workspace.repo)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=("ruff", "git-boundary", "fixture-channel", "metadata-swap", "output"),
                        default="ruff")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--qtk", type=Path, default=env.TARGET / "debug/qtk")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="knotfox-phase02-smoke-") as scratch:
        workspace = Workspace.create(Path(scratch))
        if args.selftest:
            try:
                case_ruff(workspace, workspace.base / "missing-qtk")
            except AssertionError as error:
                assert str(error) == "qtk binary missing"
                print(f"RED control: {error}")
                return
            raise AssertionError("missing qtk binary incorrectly passed")
        check = {"ruff": case_ruff, "git-boundary": case_git_boundary,
                 "fixture-channel": case_fixture_channel, "metadata-swap": case_metadata_swap, "output": case_output}
        check[args.case](workspace, args.qtk.resolve())
        print(f"Phase 2 smoke: {args.case} passed")


if __name__ == "__main__":
    main()
