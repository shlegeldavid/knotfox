"""Repeat the phase-one Ruff experiment and check its safe evidence."""

import json
import argparse
from io import BytesIO
import os
import platform
from pathlib import Path
import re
import shutil
import sys
import tarfile
import tempfile
from urllib.request import urlopen
from unittest.mock import patch

sys.dont_write_bytecode = True
from runner import (
    CACHE, EVIDENCE, ROOT, bwrap_args, bwrap_recipe, loopback_only, recipe_sha256, run,
    sha256, write_json,
)


MANIFEST = ROOT / "tools/ruff.json"
TRUST_CONTROLS = (
    "trusted_finding", "config_control", "parent_env_hidden", "snapshot_unchanged",
    "snapshot_write_erofs", "tmp_write", "uid_matches", "loopback_exchange",
    "routes_loopback_only", "timeout", "overflow", "outside_path_rejected",
    "empty_input_rejected", "relative_argv_rejected",
)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def check_tracer(report, manifest):
    case_keys = ("path", "status", "exit", "files", "findings")
    expected = [{key: case[key] for key in case_keys} for case in manifest["cases"]]
    if report["cases"] != expected:
        raise ValueError("Ruff results differ from the fixture oracle")
    if report["argument_error"] != {"status": "argument_error", "exit": 2, "files": 0}:
        raise ValueError("Ruff argument error did not remain distinct")
    if report["offline_repeat_matches"] is not True:
        raise ValueError("Ruff offline repeat differs")
    provenance = {
        "version": manifest["version"], "archive_sha256": manifest["archive_sha256"],
        "binary_sha256": manifest["binary_sha256"], "manifest_sha256": sha256(MANIFEST),
    }
    if any(report[key] != value for key, value in provenance.items()):
        raise ValueError("Ruff evidence provenance differs from the manifest")
    if report["fixture_sha256"] != {case["path"]: fixture_digest(case) for case in manifest["cases"]}:
        raise ValueError("Ruff evidence fixture digests differ from the fixtures")


def check_trust(report):
    for name in TRUST_CONTROLS:
        if report["controls"].get(name) is not True:
            raise ValueError(f"Isolation control failed: {name}")
    if report["isolation"]["status"] != "pass":
        raise ValueError("Isolation did not pass")
    if (
        report["isolation"]["recipe_sha256"] != recipe_sha256()
        or report["isolation"]["argv"] != bwrap_recipe()
        or report["isolation"]["primitive"] != "bubblewrap"
        or not re.fullmatch(r"bubblewrap [\d.]+", report["isolation"]["version"])
    ):
        raise ValueError("Isolation recipe digest changed")
    if (
        not loopback_only(report["interfaces"], report["routes"])
        or report["snapshot_write_errno"] != "EROFS"
        or report["before_sha256"] != report["after_sha256"]
        or report["parent_uid"] != report["sandbox_uid"] or report["parent_uid"] == 0
    ):
        raise ValueError("Isolation observations do not support pass")


def cache_entry(manifest):
    return CACHE / "ruff" / manifest["archive_sha256"]


def verified_file(path, digest):
    if path.is_symlink() or not path.is_file() or sha256(path) != digest:
        raise ValueError(f"Missing or unverified Ruff cache file {path.name}")
    return path


def fetch(url, path, digest, max_bytes):
    with urlopen(url, timeout=20) as response:
        content = response.read(max_bytes + 1)
    if len(content) > max_bytes:
        raise ValueError("Ruff artifact exceeds the download limit")
    path.write_bytes(content)
    verified_file(path, digest)
    return content


def prepare(manifest):
    if f"{platform.system().lower()}-{platform.machine()}" != manifest["platform"]:
        raise ValueError("Ruff artifact does not match this platform")
    entry = cache_entry(manifest)
    entry.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not entry.exists():
        with tempfile.TemporaryDirectory(prefix="prepare-", dir=entry.parent) as scratch:
            staged = Path(scratch) / "ready"
            staged.mkdir()
            archive = fetch(
                manifest["url"], staged / "ruff.tar.gz", manifest["archive_sha256"], 32 << 20,
            )
            with tarfile.open(fileobj=BytesIO(archive), mode="r:gz") as tar:
                member = tar.getmember(manifest["binary_member"])
                if not member.isfile() or member.size > (80 << 20):
                    raise ValueError("Unexpected Ruff archive member")
                binary = staged / "ruff"
                with tar.extractfile(member) as source:
                    binary.write_bytes(source.read())
                verified_file(binary, manifest["binary_sha256"])
                binary.chmod(0o555)
            license = manifest["license"]
            fetch(license["url"], staged / license["cache_path"], license["sha256"], 1 << 20)
            try:
                staged.rename(entry)
            except OSError:
                if not entry.is_dir():
                    raise
    verified_file(entry / "ruff.tar.gz", manifest["archive_sha256"])
    verified_file(entry / manifest["license"]["cache_path"], manifest["license"]["sha256"])
    return verified_file(entry / "ruff", manifest["binary_sha256"])


def fixture_bytes(case):
    if "fixture" in case:
        return verified_file(ROOT / case["fixture"], case["fixture_sha256"]).read_bytes()
    return case["source"].encode()


def fixture_digest(case):
    from hashlib import sha256 as hash_bytes
    return hash_bytes(fixture_bytes(case)).hexdigest()


def run_ruff(manifest, snapshot, name, *, options=None):
    entry = cache_entry(manifest)
    verified_file(entry / "ruff", manifest["binary_sha256"])
    args = manifest["argv"] if options is None else options
    argv = bwrap_args(snapshot, entry, ["/toolchain/ruff", *args, f"/snapshot/{name}"])
    allowed = {case["path"] for case in manifest["cases"]}
    result = run(argv, cwd=snapshot, inputs=[name], allowed=allowed)
    if result.status != "exited" or result.exit not in {0, 1}:
        raise ValueError(f"Ruff run failed: {result.status}, exit {result.exit}")
    raw = json.loads(result.stdout)
    if not isinstance(raw, list) or bool(raw) != (result.exit == 1):
        raise ValueError("Unexpected Ruff JSON shape or exit code")
    findings = []
    for item in raw:
        if item["filename"] != f"/snapshot/{name}":
            raise ValueError("Ruff reported a path outside its scope")
        findings.append({
            "rule": item["code"], "path": name,
            "start": [item["location"]["row"], item["location"]["column"]],
            "end": [item["end_location"]["row"], item["end_location"]["column"]],
        })
    status = "finding" if findings else "clean"
    if any(item["rule"] == "invalid-syntax" for item in findings):
        status = "parser_error"
    return {"path": name, "status": status, "exit": result.exit, "files": 1, "findings": findings}


def run_tracer(manifest):
    entry = cache_entry(manifest)
    with tempfile.TemporaryDirectory(prefix="knotfox-ruff-input-") as scratch:
        snapshot = Path(scratch)
        for case in manifest["cases"]:
            (snapshot / case["path"]).write_bytes(fixture_bytes(case))
        version = run(bwrap_args(snapshot, entry, ["/toolchain/ruff", "--version"]), cwd=snapshot)
        if version.stdout.decode().strip() != f"ruff {manifest['version']}":
            raise ValueError("Unexpected Ruff CLI version")
        attempts = [
            [run_ruff(manifest, snapshot, case["path"]) for case in manifest["cases"]]
            for _ in range(2)
        ]
        bad_args = run(
            bwrap_args(snapshot, entry, ["/toolchain/ruff", "check", "--not-a-ruff-argument"]),
            cwd=snapshot,
        )
        if bad_args.exit != 2 or b"unexpected argument" not in bad_args.stderr:
            raise ValueError("Missing native Ruff argument-error control")
    return {
        "version": manifest["version"], "archive_sha256": manifest["archive_sha256"],
        "binary_sha256": manifest["binary_sha256"], "manifest_sha256": sha256(MANIFEST),
        "fixture_sha256": {case["path"]: fixture_digest(case) for case in manifest["cases"]},
        "argv": manifest["argv"], "format": manifest["output"]["format"],
        "archive_contains_license": manifest["license"]["archive_contains_license"],
        "license": manifest["license"], "cache_entry": str(entry.relative_to(CACHE)),
        "cases": attempts[0], "offline_repeat_matches": attempts[0] == attempts[1],
        "isolation": "bubblewrap --unshare-net",
        "argument_error": {"status": "argument_error", "exit": bad_args.exit, "files": 0},
    }


def rejected(operation, *args, **kwargs):
    try:
        operation(*args, **kwargs)
    except ValueError:
        return True
    return False


def run_trust(manifest):
    executable = shutil.which("bwrap")
    isolation = {
        "primitive": "bubblewrap", "version": None, "argv": bwrap_recipe(),
        "recipe_sha256": recipe_sha256(), "status": "missing" if not executable else "failed",
    }
    report = {"isolation": isolation, "controls": dict.fromkeys(TRUST_CONTROLS, False)}
    if not executable:
        isolation["reason"] = "bubblewrap executable unavailable"
        return report
    entry = cache_entry(manifest)
    python = str(Path(sys.executable).resolve())
    with tempfile.TemporaryDirectory(prefix="knotfox-trust-") as scratch:
        snapshot = Path(scratch)
        name = manifest["cases"][0]["path"]
        path = snapshot / name
        path.write_bytes(fixture_bytes(manifest["cases"][0]))
        (snapshot / "ruff.toml").write_text(
            '[lint.per-file-ignores]\n"ruff_case.py" = ["F401"]\n', encoding="utf-8",
        )
        before = {file.name: sha256(file) for file in snapshot.iterdir()}
        version = run([executable, "--version"], cwd=snapshot)
        isolation["version"] = version.stdout.decode().strip()
        with patch.dict(os.environ, {"KNOTFOX_PARENT_CANARY": "synthetic-parent-only"}):
            preflight = run(bwrap_args(snapshot, entry, [python, "-I", "/runner.py"]), cwd=snapshot)
        if preflight.status != "exited" or preflight.exit != 0:
            stderr = preflight.stderr.lower()
            if b"bwrap:" in stderr and any(
                reason in stderr for reason in (
                    b"permission denied", b"operation not permitted", b"namespace failed",
                )
            ):
                isolation.update(status="unsupported", reason="kernel rejected namespace setup")
            else:
                isolation["reason"] = "sandbox preflight process failed"
            return report
        observed = json.loads(preflight.stdout)
        trusted = run_ruff(manifest, snapshot, name)
        deliberate_config = [
            arg for arg in manifest["argv"][:-1] if arg != "--isolated"
        ] + ["--config", "/snapshot/ruff.toml", "--"]
        deliberate = run_ruff(manifest, snapshot, name, options=deliberate_config)
        timeout_cmd = bwrap_args(snapshot, entry, [python, "-I", "-c", "import time; time.sleep(4)"])
        overflow_cmd = bwrap_args(snapshot, entry, [python, "-I", "-c", "print('x' * 32768)"])
        after = {file.name: sha256(file) for file in snapshot.iterdir()}
        empty_snapshot = snapshot / "empty"
        empty_snapshot.mkdir()
        (empty_snapshot / name).touch()
        report.update(
            before_sha256=before, after_sha256=after, interfaces=observed["interfaces"],
            routes=observed["routes"], snapshot_write_errno=observed["snapshot_write_errno"],
            parent_uid=os.getuid(), sandbox_uid=observed["uid"],
            config_observation={"normal": trusted, "intentional": deliberate},
            controls={
                "trusted_finding": trusted["findings"] == manifest["cases"][0]["findings"],
                "config_control": deliberate["status"] == "clean",
                "parent_env_hidden": observed["parent_env_hidden"],
                "snapshot_unchanged": before == after,
                "snapshot_write_erofs": observed["snapshot_write_errno"] == "EROFS",
                "tmp_write": observed["tmp_write"],
                "uid_matches": observed["uid"] == os.getuid() and os.getuid() != 0,
                "loopback_exchange": observed["loopback_exchange"],
                "routes_loopback_only": loopback_only(observed["interfaces"], observed["routes"]),
                "timeout": run(timeout_cmd, cwd=snapshot, timeout=0.2).status == "timeout",
                "overflow": run(overflow_cmd, cwd=snapshot, limit=1024).status == "output_limit",
                "outside_path_rejected": rejected(run_ruff, manifest, snapshot, f"../{name}"),
                "empty_input_rejected": rejected(run_ruff, manifest, empty_snapshot, name),
                "relative_argv_rejected": rejected(run, ["ruff"], cwd=snapshot),
            },
        )
        if all(report["controls"].values()):
            isolation["status"] = "pass"
        else:
            isolation["reason"] = "one or more isolation controls failed"
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["prepare", "run", "check"])
    parser.add_argument("experiment", choices=["tracer", "trust"], nargs="?", default="tracer")
    args = parser.parse_args()
    manifest = read_json(MANIFEST)
    evidence = EVIDENCE / "ruff.json"
    if args.command == "prepare":
        prepare(manifest)
    elif args.experiment == "trust" and args.command == "run":
        path = EVIDENCE / "trust.json"
        report = run_trust(manifest)
        write_json(path, report)
        check_trust(report)
    elif args.experiment == "trust" and args.command == "check":
        check_trust(read_json(EVIDENCE / "trust.json"))
    elif args.command == "run":
        report = run_tracer(manifest)
        check_tracer(report, manifest)
        write_json(evidence, report)
    else:
        check_tracer(read_json(evidence), manifest)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"Ruff experiment failed ({type(error).__name__})")
