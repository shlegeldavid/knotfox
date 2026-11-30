"""Reproduce pinned baseline analyzer outcomes on local synthetic inputs."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
from urllib.request import Request, urlopen

import runner


ROOT = runner.ROOT
CACHE = runner.CACHE
EVIDENCE = runner.EVIDENCE
TS_LOCK = ROOT / "tools" / "package-lock.json"
TS_MANIFEST = ROOT / "tools" / "package.json"
LINT_FIXTURE = ROOT / "fixtures" / "baseline.json"
SECURITY_FIXTURE = ROOT / "fixtures" / "security.json"
FALLBACKS = ROOT / "tools" / "baseline-fallbacks.json"
ESLINT_FALLBACK = ROOT / "tools" / "eslint-fallback"
GITLEAKS_OPTIONS = [
    "dir", "--config", "{config}", "--gitleaks-ignore-path", "{ignore}",
    "--ignore-gitleaks-allow", "--redact=100", "--exit-code=10",
    "--report-format=json", "--report-path=-", "--no-banner", "--no-color", ".",
]
TRIVY_OPTIONS = [
    "--cache-dir", "{cache}", "--config", "{config}", "--debug", "fs",
    "--scanners", "{scanner}", "--skip-db-update", "--skip-java-db-update",
    "--skip-check-update", "--skip-vex-repo-update", "--offline-scan",
    "--disable-telemetry", "--skip-version-check", "--no-progress", "--list-all-pkgs",
    "--format", "json", "--exit-code", "10", ".",
]
LINT_OPTIONS = {
    "eslint": ["--no-config-lookup", "--config", "{config}", "--no-inline-config", "--format", "json"],
    "shellcheck": ["--norc", "--format=json1"],
    "hadolint": [
        "--config", "{config}", "--disable-ignore-pragma", "--format", "json",
        "--failure-threshold", "info",
    ],
}
LINT_FORMATS = {"eslint": "json", "shellcheck": "json1", "hadolint": "json"}
LINT_SCOPES = {
    "eslint": ["JavaScript", "TypeScript (syntax only, without projects or project services)"],
    "shellcheck": ["POSIX shell fixture (no external source reads; inline directives can suppress findings)"],
    "hadolint": ["Dockerfile (static parse without build; ignore pragmas disabled)"],
}
LINT_RULES = {
    "eslint": {"parse", "no-unused-vars", "@typescript-eslint/no-unused-vars"},
    "shellcheck": {"SC1072", "SC1073", "SC1091", "SC2086"},
    "hadolint": {"DL1000", "DL3006"},
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verified(path, expected):
    require(path.is_file() and not path.is_symlink() and runner.sha256(path) == expected,
            f"Absent or unverified cache file {path.name}")
    return path


def download(url, path, expected, limit, *, headers=None):
    request = Request(url, headers={"User-Agent": "KnotFox-phase-01"})
    for name, value in (headers or {}).items():
        request.add_unredirected_header(name, value)
    with urlopen(request, timeout=65) as response, path.open("wb") as out:
        total = 0
        while chunk := response.read(1 << 20):
            total += len(chunk)
            require(total <= limit, "Download exceeds its size limit")
            out.write(chunk)
    return verified(path, expected)


def extract_member(archive, member, destination, limit):
    with tarfile.open(archive, "r:*") as tar:
        info = tar.getmember(member)
        require(info.isfile() and not info.issparse() and info.size <= limit,
                "Unexpected archive member")
        with tar.extractfile(info) as source, destination.open("wb") as out:
            shutil.copyfileobj(source, out, 1 << 20)


def cache_entry(tool, artifact):
    return CACHE / "baseline" / tool / artifact["asset_sha256"]


def checked_binary(tool, artifact, entry=None):
    entry = entry if entry is not None else cache_entry(tool, artifact)
    verified(entry / "release-asset", artifact["asset_sha256"])
    for license_doc in artifact["licenses"]:
        verified(entry / license_doc["path"], license_doc["sha256"])
    return verified(entry / tool, artifact["binary_sha256"])


def prepare_binary(tool, artifact):
    entry = cache_entry(tool, artifact)
    if not entry.exists():
        entry.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="prepare-", dir=entry.parent) as scratch:
            stage = Path(scratch) / "ready"
            stage.mkdir(mode=0o700)
            archive = download(artifact["asset_url"], stage / "release-asset",
                               artifact["asset_sha256"], 100 << 20)
            binary = stage / tool
            if artifact["binary_member"]:
                extract_member(archive, artifact["binary_member"], binary, 220 << 20)
            else:
                binary.hardlink_to(archive)
            binary.chmod(0o555)
            for doc in artifact["licenses"]:
                path = stage / doc["path"]
                if "member" in doc:
                    extract_member(archive, doc["member"], path, 1 << 20)
                else:
                    download(doc["url"], path, doc["sha256"], 1 << 20)
            checked_binary(tool, artifact, stage)
            try:
                stage.rename(entry)
            except OSError:
                if not entry.is_dir():
                    raise
    checked_binary(tool, artifact)


def platform_check(fixture):
    observed = f"{platform.system().lower()}-{platform.machine()}"
    require(observed == fixture["platform"], "The artifact does not match this platform")


def tool_version(tool, binary, artifact, scratch):
    flag = "version" if tool == "gitleaks" else "--version"
    result = runner.run([str(binary), flag], cwd=scratch)
    version = artifact["version"].encode("ascii")
    require(result.exit == 0 and re.search(rb"(?<![\d.])" + re.escape(version) + rb"(?![\d.])",
                                          result.stdout),
            f"{tool} version does not match the pin")
    return artifact["version"]


def typescript_toolchain(scratch, *, cache=CACHE, lock_path=TS_LOCK, fallback=False):
    node = Path(shutil.which("node") or "/usr/bin/node").resolve()
    verify = subprocess.run(
        [str(node), str(runner.ROOT / "ts_probe.cjs"), "verify", *(["fallback"] if fallback else [])], cwd=scratch,
        env={"HOME": str(scratch), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
             "KNOTFOX_PHASE01_CACHE": str(cache)},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
    )
    require(verify.returncode == 0, "Shared TypeScript executable tree failed integrity verification")
    if fallback:
        report = json.loads(verify.stdout)
        expected_lock = ESLINT_FALLBACK / "package-lock.json" if lock_path == TS_LOCK else lock_path
        require(runner.sha256(expected_lock) == report["lock_sha256"], "Fallback ESLint lock differs")
        return (node, cache / report["cache_entry"], cache / report["eslint_cli"],
                cache / report["resolved_parser"], report)
    manifest = load(TS_MANIFEST)
    report = load(EVIDENCE / "ts-parser.json")
    lock = runner.sha256(lock_path)
    node_version = manifest["engines"]["node"]
    relative_entry = Path("typescript") / f"linux-x64-node{node_version}-{lock}"
    require(report["lock_sha256"] == lock and report["versions"] == manifest["dependencies"]
            and report["node"] == node_version and report["cache_entry"] == str(relative_entry),
            "Shared TypeScript evidence does not match the pinned lock")
    entry = cache / relative_entry
    verified(entry / "package-lock.json", lock)
    preparation = load(entry / "prepare.json")
    require(preparation["lock_sha256"] == lock and preparation["node"] == node_version
            and preparation["offline_install"] is True,
            "Shared TypeScript preparation does not match the pinned lock")
    paths = {}
    for package, version in manifest["dependencies"].items():
        package_path = entry / "node_modules" / package
        meta = load(package_path / "package.json")
        require(meta["version"] == version and meta["name"] == package
                and package_path.resolve().is_relative_to(entry)
                and not package_path.stat().st_mode & 0o222,
                "Shared TypeScript package is unverified or writable")
        if package == "eslint":
            paths["eslint_cli"] = package_path / meta["bin"]["eslint"]
        elif package == "@typescript-eslint/parser":
            paths["resolved_parser"] = package_path / meta["exports"]["."]["default"]
    for name, path in paths.items():
        require(path.is_file() and path.resolve().is_relative_to(entry)
                and str(path.relative_to(cache)) == report[name]
                and not path.stat().st_mode & 0o222,
                "Shared TypeScript tool path is unresolved or writable")
    require(not entry.stat().st_mode & 0o222, "Shared TypeScript cache is writable")
    version = runner.run([str(node), "--version"], cwd=scratch)
    require(version.exit == 0 and version.stdout.strip() == f"v{node_version}".encode(),
            "Node version does not match the pinned TypeScript toolchain")
    return node, entry, paths["eslint_cli"], paths["resolved_parser"], {
        "node": node_version, "versions": manifest["dependencies"], "lock_sha256": lock,
        "cache_entry": str(relative_entry), "resolved_parser": report["resolved_parser"],
        "eslint_cli": report["eslint_cli"], "read_only_tree": True,
    }


def eslint_config(*, enable_rules=True):
    # The config obtains the parser/plugin from the same read-only tree as the CLI.
    # The process also proves its resolved parser path matches the parent's bound value.
    js_rule = json.dumps("error" if enable_rules else "off")
    return f"""import {{ createRequire }} from 'node:module';
const fromToolchain = createRequire(process.env.KNOTFOX_TS_MANIFEST);
const parserPath = fromToolchain.resolve('@typescript-eslint/parser');
if (parserPath !== process.env.KNOTFOX_TS_PARSER) {{
  throw new Error('Pinned TypeScript parser mismatch');
}}
const parser = fromToolchain(parserPath);
const typescript = fromToolchain('@typescript-eslint/eslint-plugin');
export default [
  {{files: ['**/*.js'], rules: {{'no-unused-vars': {js_rule}}}}},
  {{files: ['**/*.ts'], languageOptions: {{
      parser, parserOptions: {{project: false, projectService: false}}
    }}, plugins: {{'@typescript-eslint': typescript}},
    rules: {{'@typescript-eslint/no-unused-vars': {js_rule}}}
  }}
];
"""


def lint_config(tool, fixture, case):
    if tool == "eslint":
        if case == "invalid-config":
            return "export default [\n"
        return eslint_config(enable_rules=case != "repo-config-selected")
    if tool == "hadolint":
        return "[\n" if case == "invalid-config" else fixture["hadolint_config"]
    return "no-rc,no-external-sources"


def lint_context(row, source, config, result, stdout_class, stderr_class, status, findings):
    was_checked = status in {"clean", "finding"}
    return {
        "id": row["id"], "path": row["path"], "input_sha256": digest(source) if source else None,
        "configuration_sha256": digest(config.encode()),
        "exit": result.exit, "runner_status": result.status,
        "stdout_class": stdout_class, "stderr_class": stderr_class, "status": status,
        "scope": {"requested": 1, "present": int(source is not None), "checked": int(was_checked),
                  "allowlisted": [row["path"]], "complete": was_checked},
        "findings": findings,
    }


def coordinate(value):
    require(type(value) is int and value > 0, "Invalid finding coordinate")
    return value


def lint_finding(tool, target, raw):
    if tool == "eslint":
        reported = target.name
        rule = "parse" if raw.get("fatal") is True else raw["ruleId"]
        level = {1: "warning", 2: "error"}[raw["severity"]]
    else:
        reported = raw["file"]
        rule = f"SC{raw['code']}" if tool == "shellcheck" else raw["code"]
        level = raw["level"]
    require(reported in {target.name, str(target)} and rule in LINT_RULES[tool]
            and level in {"style", "info", "warning", "error"},
            "Unexpected rule, level or path in analyzer result")
    start = [coordinate(raw["line"]), coordinate(raw["column"])]
    end = [coordinate(raw.get("endLine", start[0])), coordinate(raw.get("endColumn", start[1]))]
    require(start <= end, "Reversed finding range")
    return {"rule": rule, "path": target.name, "level": level, "start": start, "end": end}


def read_lint_output(tool, target, result):
    if result.status != "exited":
        return "not-complete", "bounded-runner", "tool-error", []
    if tool == "hadolint" and b"Error parsing your config file" in result.stderr:
        require(json.loads(result.stdout) == [], "Bad Hadolint config returned unexpected output")
        return "array", "invalid-config", "tool-error", []
    if tool == "eslint" and result.exit == 2:
        require(not result.stdout.strip() and b"SyntaxError:" in result.stderr,
                "ESLint did not report a configuration syntax error")
        return "no-report", "invalid-config", "tool-error", []
    if tool == "shellcheck" and result.exit == 2:
        require(json.loads(result.stdout) == {"comments": []}
                and b"does not exist" in result.stderr and target.name.encode() in result.stderr,
                "ShellCheck did not report its missing input")
        return "comments", "input-error", "tool-error", []
    require(not result.stderr and result.exit in {0, 1}, "Unexpected lint exit or stderr")
    output = json.loads(result.stdout)
    if tool == "shellcheck":
        raw_findings = output["comments"]
        schema = "comments"
    elif tool == "eslint":
        require(isinstance(output, list) and len(output) == 1
                and output[0]["filePath"] == str(target), "ESLint did not report its exact input")
        raw_findings = output[0]["messages"]
        schema = "file-messages"
    else:
        raw_findings = output
        schema = "array"
    require(isinstance(raw_findings, list), "Lint report has no findings array")
    findings = [lint_finding(tool, target, item) for item in raw_findings]
    rules = {finding["rule"] for finding in findings}
    require((result.exit == 0) == (not findings), "Lint exit and findings disagree")
    parse = rules & {"parse", "SC1072", "SC1073", "DL1000"}
    status = "parse-error" if parse else "finding" if findings else "clean"
    return schema, "none", status, findings


def lint_case(tool, row, config, command, work):
    work.mkdir()
    snapshot = work / "snapshot"
    snapshot.mkdir()
    target = snapshot / row["path"]
    require(target.parent == snapshot and not target.exists(), "Unexpected fixture path")
    source = row["source"].encode() if row["source"] is not None else None
    if source is not None:
        require(bool(source), "Empty lint fixture")
        target.write_bytes(source)
    argv = command(work, snapshot, row["id"], config)
    inputs = (target.name,) if source is not None else ()
    result = runner.run([*argv, target.name], cwd=snapshot, inputs=inputs, allowed=inputs)
    context = read_lint_output(tool, target, result)
    return lint_context(row, source, config, result, *context)


def eslint_argv(toolchain, work, snapshot, case, data):
    node, entry, cli, parser, _ = toolchain
    trusted = work / "trusted.mjs"
    repo = snapshot / "eslint.config.mjs"
    repo.write_text(eslint_config(enable_rules=False), encoding="utf-8")
    trusted.write_text(data, encoding="utf-8")
    config = repo if case == "repo-config-selected" else trusted
    return ["/usr/bin/env", f"KNOTFOX_TS_MANIFEST={entry / 'package.json'}",
            f"KNOTFOX_TS_PARSER={parser}", str(node), str(cli),
            *(flag.replace("{config}", str(config)) for flag in LINT_OPTIONS["eslint"])]


def lint_metadata(tool, fixture, toolchain=None, *, fallback=False):
    if tool == "eslint":
        return {
            "version": toolchain["versions"]["eslint"],
            "source": "tools/eslint-fallback/package-lock.json" if fallback else "shared npm lock from 01-01-03",
            "license": "MIT", "parser": "@typescript-eslint/parser",
            "license_inventory": "verified fallback npm preparation" if fallback else "ts-parser.json",
            "toolchain": toolchain,
            "parser_options": {"project": False, "projectService": False},
            "configuration_sha256": digest(eslint_config().encode()),
            "argv": ["node", toolchain["eslint_cli"], *LINT_OPTIONS[tool], "{file}"],
            "format": LINT_FORMATS[tool], "formats_in_scope": LINT_SCOPES[tool],
        }
    artifact = load(FALLBACKS)[tool] if fallback else fixture["artifacts"][tool]
    return {
        **artifact, "cache_entry": str(cache_entry(tool, artifact).relative_to(CACHE)),
        "argv": [tool, *LINT_OPTIONS[tool], "{file}"], "format": LINT_FORMATS[tool],
        "formats_in_scope": LINT_SCOPES[tool],
        "configuration_sha256": digest(
            (fixture["hadolint_config"] if tool == "hadolint" else "no-rc,no-external-sources").encode()
        ),
    }


def lint_runner(tool, fixture, scratch, *, fallback):
    if tool == "eslint":
        toolchain = typescript_toolchain(scratch, fallback=fallback)
        version = runner.run([str(toolchain[0]), str(toolchain[2]), "--version"], cwd=scratch)
        require(version.exit == 0 and version.stdout.strip() ==
                f"v{toolchain[-1]['versions']['eslint']}".encode(),
                "ESLint version does not match the pinned TypeScript toolchain")
        return lint_metadata(tool, fixture, toolchain[-1], fallback=fallback), (
            lambda *args: eslint_argv(toolchain, *args)
        )
    artifact = load(FALLBACKS)[tool] if fallback else fixture["artifacts"][tool]
    binary = checked_binary(tool, artifact)
    tool_version(tool, binary, artifact, scratch)

    def command(work, snapshot, case, data):
        if tool == "shellcheck":
            (snapshot / ".shellcheckrc").write_text(fixture["shellcheck_rc"])
            if case == "external-source":
                (snapshot / "helper.sh").write_text("#!/bin/sh\ntrue\n")
            return [str(binary), *LINT_OPTIONS[tool]]
        config = work / "trusted.yaml"
        config.write_text(data)
        (snapshot / ".hadolint.yaml").write_text("ignored: [DL3006]\n")
        return [str(binary), *(flag.replace("{config}", str(config)) for flag in LINT_OPTIONS[tool])]

    return lint_metadata(tool, fixture, fallback=fallback), command


def run_lint_case(tool, fixture, row, command, scratch, *, fallback):
    case = row["id"]
    config = lint_config(tool, fixture, case)
    if case not in {"unavailable-parser", "mismatched-lock"}:
        return lint_case(tool, row, config, command, scratch / case)
    options = {"cache": scratch / "missing-cache"}
    if case == "mismatched-lock":
        locked = ESLINT_FALLBACK / "package-lock.json" if fallback else TS_LOCK
        changed_lock = scratch / "changed-lock.json"
        changed_lock.write_bytes(locked.read_bytes() + b"\n")
        options = {"lock_path": changed_lock}
    try:
        typescript_toolchain(scratch, fallback=fallback, **options)
    except (ValueError, OSError):
        result = runner.RunResult(None, b"", b"", "not-started")
        return lint_context(row, row["source"].encode(), config, result,
                            "no-report", "unverified-toolchain", "tool-error", [])
    raise ValueError("Unverified TypeScript parser was accepted")


def check_lint_case(tool, fixture, expected, observed):
    source = expected["source"].encode() if expected["source"] is not None else None
    status = expected["status"]
    case = expected["id"]
    stderr_class = {
        "invalid-config": "invalid-config", "missing-input": "input-error",
        "unavailable-parser": "unverified-toolchain", "mismatched-lock": "unverified-toolchain",
    }.get(case, "none")
    stdout_class = {"eslint": "file-messages", "shellcheck": "comments", "hadolint": "array"}[tool]
    if tool == "eslint" and status == "tool-error":
        stdout_class = "no-report"
    findings = observed["findings"]
    require([[finding["rule"], finding["start"], finding["end"]] for finding in findings]
            == expected["findings"], f"{tool}/{case} findings differ from oracle")
    for finding in findings:
        require(set(finding) == {"rule", "path", "level", "start", "end"}
                and finding["path"] == expected["path"]
                and finding["level"] in {"style", "info", "warning", "error"}
                and len(finding["start"]) == len(finding["end"]) == 2
                and all(type(n) is int and n > 0 for n in finding["start"] + finding["end"])
                and finding["start"] <= finding["end"], f"{tool}/{case} findings are invalid")
    result = runner.RunResult(expected["exit"], b"", b"",
                              "not-started" if expected["exit"] is None else "exited")
    require(observed == lint_context(expected, source, lint_config(tool, fixture, case), result,
                                    stdout_class, stderr_class, status, findings),
            f"{tool}/{case} differs from the lint outcome oracle")


def checked_lint_metadata(tool, fixture, scratch, *, fallback):
    if tool == "eslint":
        toolchain = typescript_toolchain(scratch, fallback=fallback)[-1]
        return lint_metadata(tool, fixture, toolchain, fallback=fallback)
    artifact = load(FALLBACKS)[tool] if fallback else fixture["artifacts"][tool]
    checked_binary(tool, artifact)
    return lint_metadata(tool, fixture, fallback=fallback)


def candidate_pin(tool, fixture, fallback):
    if tool == "eslint":
        package = ESLINT_FALLBACK / "package.json" if fallback else TS_MANIFEST
        return {"version": load(package)["dependencies"][tool],
                "lock_sha256": runner.sha256(package.with_name("package-lock.json"))}
    return load(FALLBACKS)[tool] if fallback else fixture["artifacts"][tool]


OBSERVATION_ERRORS = (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError)


def run_with_fallback(tool, fixture, scratch, cases, setup, run_case, check_case):
    def attempt(fallback):
        work = scratch / f"{tool}-{'fallback' if fallback else 'primary'}"
        work.mkdir()
        try:
            metadata, command = setup(work, fallback)
        except OBSERVATION_ERRORS:
            return {"metadata": candidate_pin(tool, fixture, fallback), "status": "unavailable",
                    "cases": [], "reason": "candidate unavailable or unverified"}
        rows = []
        for case in cases:
            try:
                observed = run_case(case, command, work, fallback)
            except OBSERVATION_ERRORS:
                rows.append({"id": case["id"], "error": "unusable-observation"})
                continue
            try:
                check_case(case, observed, fallback)
            except OBSERVATION_ERRORS:
                rows.append({"id": case["id"], "error": "oracle-mismatch",
                             "observed_status": observed["status"], "exit": observed["exit"]})
            else:
                rows.append(observed)
        status = "failed" if any("error" in row for row in rows) else "pass"
        return {"metadata": metadata, "status": status, "cases": rows}

    primary = attempt(False)
    if primary["status"] == "pass":
        return {"metadata": primary["metadata"], "status": "pass",
                "fallback": "not-required", "cases": primary["cases"]}
    alternate = attempt(True)
    return primary | {
        "primary_status": primary["status"], "fallback": alternate,
        "status": "fallback-pass" if alternate["status"] == "pass" else "no-go",
    }


def check_with_fallback(report, tool, fixture, cases, checked_metadata, check_case):
    def check_attempt(attempt, fallback):
        status = attempt["status"]
        if status == "unavailable":
            require(attempt == {"status": status, "metadata": candidate_pin(tool, fixture, fallback),
                                "cases": [], "reason": "candidate unavailable or unverified"},
                    f"{tool} unavailable attempt is incomplete")
            return
        require(set(attempt) == {"status", "metadata", "cases"}
                and attempt["metadata"] == checked_metadata(fallback)
                and len(attempt["cases"]) == len(cases), f"{tool} tool or case set is unverified")
        failed = False
        for expected, observed in zip(cases, attempt["cases"], strict=True):
            if "error" not in observed:
                check_case(expected, observed, fallback)
                continue
            failed = True
            require(observed.get("id") == expected["id"], f"{tool} failed case ID differs")
            if observed["error"] == "unusable-observation":
                require(set(observed) == {"id", "error"}, f"{tool} unsafe observation error")
                continue
            require(set(observed) == {"id", "error", "observed_status", "exit"}
                    and observed["error"] == "oracle-mismatch"
                    and observed["observed_status"] in {"clean", "finding", "parse-error", "tool-error"}
                    and (observed["exit"] is None or type(observed["exit"]) is int),
                    f"{tool} unsafe oracle mismatch")
        require(status == ("failed" if failed else "pass"), f"{tool} attempt has inconsistent status")

    primary = {key: value for key, value in report.items() if key not in {"fallback", "primary_status"}}
    if report["fallback"] == "not-required":
        require("primary_status" not in report and primary["status"] == "pass",
                f"{tool} primary failure has no fallback")
        check_attempt(primary, False)
        return
    require(report["primary_status"] in {"unavailable", "failed"}, f"{tool} unexpected fallback")
    check_attempt(primary | {"status": report["primary_status"]}, False)
    check_attempt(report["fallback"], True)
    expected = "fallback-pass" if report["fallback"]["status"] == "pass" else "no-go"
    require(report["status"] == expected, f"{tool} fallback selection contradicts its observations")


def run_lint(fixture):
    platform_check(fixture)
    tools = {}
    with tempfile.TemporaryDirectory(prefix="knotfox-baseline-") as scratch_name:
        scratch = Path(scratch_name)
        for tool, cases in fixture["cases"].items():
            tools[tool] = run_with_fallback(
                tool, fixture, scratch, cases,
                lambda work, fallback: lint_runner(tool, fixture, work, fallback=fallback),
                lambda case, command, work, fallback: run_lint_case(
                    tool, fixture, case, command, work, fallback=fallback),
                lambda expected, observed, _: check_lint_case(tool, fixture, expected, observed),
            )
    return {"schema": 1, "platform": fixture["platform"], "fixture_sha256": runner.sha256(LINT_FIXTURE),
            "tools": tools}


def check_lint(report, fixture):
    platform_check(fixture)
    require(set(report) == {"schema", "platform", "fixture_sha256", "tools"}
            and report["schema"] == 1 and report["platform"] == fixture["platform"]
            and report["fixture_sha256"] == runner.sha256(LINT_FIXTURE)
            and set(report["tools"]) == set(fixture["cases"]), "Incomplete lint evidence")
    with tempfile.TemporaryDirectory(prefix="knotfox-lint-check-") as scratch_name:
        scratch = Path(scratch_name)
        for tool, cases in fixture["cases"].items():
            check_with_fallback(
                report["tools"][tool], tool, fixture, cases,
                lambda fallback: checked_lint_metadata(tool, fixture, scratch, fallback=fallback),
                lambda expected, observed, _: check_lint_case(tool, fixture, expected, observed),
            )


def synthetic_marker():
    return ("KNOTFOX_" + "MARKER_" + digest(b"KnotFox phase-01 synthetic scan only")[:32]).encode()


def gitleaks_metadata(artifact):
    return {
        **artifact, "cache_entry": str(cache_entry("gitleaks", artifact).relative_to(CACHE)),
        "argv": ["gitleaks", *GITLEAKS_OPTIONS], "format": "json",
        "regex_engine": "go-re2", "formats_in_scope": ["regular text file in directory mode"],
    }


def gitleaks_input(fixture, case, *, fallback=False):
    name = fixture["path"]
    source = case["body"].encode().replace(b"{marker}", synthetic_marker())
    files = {name: source}
    if case["id"] == "finding":
        files[".gitleaks.toml"] = fixture["ignored_repo_config"].encode()
    config = fixture["invalid_config"] if case["id"] == "tool-error" else fixture["config"]
    if fallback and case["id"] != "tool-error":
        config = config.replace("minVersion = '8.30.1'", "minVersion = '8.30.0'")
    return files, config.encode()


def gitleaks_case(case, files, config, result, report_kind, stderr_class, scanned, findings):
    complete = scanned is not None
    return {
        "id": case["id"], "exit": result.exit, "runner_status": result.status,
        "stdout_class": report_kind, "stderr_class": stderr_class,
        "status": ("finding" if findings else "clean") if complete else "tool-error",
        "fixture_sha256": {name: digest(data) for name, data in files.items()},
        "configuration_sha256": digest(config), "ignore_sha256": digest(b""),
        "scope": {"allowlisted": sorted(files), "requested": len(files),
                  "checked": len(files) if complete else 0, "scanned_bytes": scanned,
                  "complete": complete},
        "raw_marker_in_stdout": False, "raw_marker_in_stderr": False, "findings": findings,
    }


def run_gitleaks_case(fixture, case, binary, scratch, *, fallback):
    work = scratch / case["id"]
    snapshot = work / "snapshot"
    snapshot.mkdir(parents=True)
    input_files, config = gitleaks_input(fixture, case, fallback=fallback)
    for name, data in input_files.items():
        require(Path(name).name == name and data, "Invalid secret fixture path or content")
        (snapshot / name).write_bytes(data)
    (work / "trusted.toml").write_bytes(config)
    (work / "empty.ignore").touch()
    argv = [part.replace("{config}", str(work / "trusted.toml"))
            .replace("{ignore}", str(work / "empty.ignore")) for part in GITLEAKS_OPTIONS]
    names = tuple(input_files)
    result = runner.run([str(binary), *argv], cwd=snapshot, inputs=names, allowed=names)
    marker = synthetic_marker()
    require(marker not in result.stdout and marker not in result.stderr,
            "Unredacted synthetic value detected in scanner output")
    require(result.status == "exited", "Secret scan stopped before completion")
    count = re.search(rb"scanned ~[^\r\n]*?\((\d+) bytes\)", result.stderr)
    if case["id"] == "tool-error":
        require(result.exit not in {0, 10, None} and not result.stdout.strip() and not count
                and b"unable to load gitleaks config" in result.stderr.lower(),
                "Invalid secret-scanner config did not stop the scan")
        return gitleaks_case(case, input_files, config, result, "no-report", "invalid-config", None, [])
    require(count is not None and int(count[1]) == sum(map(len, input_files.values())),
            "Secret scan did not observe the exact requested byte scope")
    output = json.loads(result.stdout)
    require(isinstance(output, list), "Secret scan did not emit a JSON array")
    findings = []
    for raw in output:
        require(raw["RuleID"] == "knotfox-control" and raw["File"] == fixture["path"],
                "Unexpected rule or path in secret scan")
        findings.append({
            "rule": raw["RuleID"], "path": raw["File"],
            "start": [coordinate(raw["StartLine"]), coordinate(raw["StartColumn"])],
            "end": [coordinate(raw["EndLine"]), coordinate(raw["EndColumn"])],
        })
    require(result.exit == (10 if findings else 0), "Secret scan exit and result disagree")
    return gitleaks_case(case, input_files, config, result, "array", "scan-summary", int(count[1]), findings)


def bundle_entry(bundle):
    return CACHE / "baseline" / "trivy-data" / bundle["manifest_sha256"]


def checked_bundle(bundle, entry=None):
    entry = entry if entry is not None else bundle_entry(bundle)
    info = load(verified(entry / "manifest.json", bundle["manifest_sha256"]))
    layer, = info["layers"]
    annotations = info["annotations"]
    require(layer["digest"] == "sha256:" + bundle["layer_sha256"]
            and layer["size"] == bundle["layer_bytes"]
            and layer["mediaType"] == bundle["media_type"]
            and annotations["org.opencontainers.image.created"] == bundle["created_at"],
            "OCI layer or creation date does not match its manifest")
    if "revision" in bundle:
        require(annotations["org.opencontainers.image.revision"] == bundle["revision"]
                and annotations["org.opencontainers.image.version"] == bundle["version"],
                "Checks bundle version or revision differs from its manifest")
    archive = verified(entry / "layer.tar.gz", bundle["layer_sha256"])
    require(archive.stat().st_size == bundle["layer_bytes"], "OCI layer size differs from its manifest")
    for doc in bundle["licenses"]:
        verified(entry / doc["path"], doc["sha256"])
    if "members" in bundle:
        for name, sha in bundle["members"].items():
            verified(entry / "db" / name, sha)
        metadata = load(entry / "db" / "metadata.json")
        require(metadata["Version"] == bundle["schema_version"]
                and metadata["UpdatedAt"] == bundle["updated_at"],
                "DB version or update date differs from the pin")
    return entry


def prepare_bundle(bundle):
    entry = bundle_entry(bundle)
    if not entry.exists():
        entry.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        repo = bundle["repository"]
        auth = f"https://ghcr.io/token?scope=repository:{repo}:pull"
        with urlopen(auth, timeout=25) as response:
            token = json.loads(response.read(64 << 10))["token"]
        base = f"https://ghcr.io/v2/{repo}"
        with tempfile.TemporaryDirectory(prefix="prepare-", dir=entry.parent) as scratch:
            stage = Path(scratch) / "ready"
            stage.mkdir(mode=0o700)
            headers = {"Authorization": "Bearer " + token}
            download(f"{base}/manifests/sha256:{bundle['manifest_sha256']}", stage / "manifest.json",
                     bundle["manifest_sha256"], 1 << 20,
                     headers={**headers, "Accept": "application/vnd.oci.image.manifest.v1+json"})
            archive = download(f"{base}/blobs/sha256:{bundle['layer_sha256']}", stage / "layer.tar.gz",
                               bundle["layer_sha256"], bundle["layer_bytes"], headers=headers)
            for doc in bundle["licenses"]:
                download(doc["url"], stage / doc["path"], doc["sha256"], 1 << 20)
            if "members" in bundle:
                db = stage / "db"
                db.mkdir()
                for name in bundle["members"]:
                    extract_member(archive, name, db / name, 2 << 30)
                    (db / name).chmod(0o444)
            checked_bundle(bundle, stage)
            try:
                stage.rename(entry)
            except OSError:
                if not entry.is_dir():
                    raise
    return checked_bundle(bundle)


def trivy_cache(fixture):
    present = {}
    for name, bundle in fixture["bundles"].items():
        try:
            present[name] = checked_bundle(bundle)
        except (ValueError, OSError, KeyError):
            continue
    return present


def trivy_metadata(artifact, fixture, cache):
    bundles = {}
    for name, bundle in fixture["bundles"].items():
        base = f"https://ghcr.io/v2/{bundle['repository']}"
        bundles[name] = {
            **bundle, "manifest_url": f"{base}/manifests/sha256:{bundle['manifest_sha256']}",
            "layer_url": f"{base}/blobs/sha256:{bundle['layer_sha256']}",
            "cache_entry": str(bundle_entry(bundle).relative_to(CACHE)),
            "verified_cache": name in cache,
        }
    return {
        **artifact, "argv": ["trivy", *TRIVY_OPTIONS], "format": "json",
        "cache_entry": str(cache_entry("trivy", artifact).relative_to(CACHE)),
        "bundles": bundles, "configuration_sha256": digest(fixture["config"].encode()),
        "formats_in_scope": ["npm package-lock v3", "Kubernetes YAML"],
    }


def unpack_checks(path, directory):
    directory.mkdir(parents=True)
    with tarfile.open(path, "r:gz") as tar:
        size = 0
        for member in tar:
            size += member.size
            require(member.isfile() and not member.issparse() and size <= 16 << 20
                    and Path(member.name).parts
                    and Path(member.name).parts[0] in {"policies", "commands", "specs"},
                    "Unexpected checks bundle member")
            tar.extract(member, directory, filter="data")


def run_trivy_case(binary, fixture, kind, work, bundle):
    row = fixture[kind]
    snapshot = work / "snapshot"
    snapshot.mkdir(parents=True)
    target = snapshot / row["path"]
    require(target.parent == snapshot and row["body"], "Invalid Trivy fixture")
    target.write_text(row["body"])
    config = work / "trusted.yaml"
    config.write_text(fixture["config"])
    cache = work / "cache"
    cache.mkdir()
    if bundle is not None:
        if kind == "dependency":
            (cache / "db").symlink_to(bundle / "db", target_is_directory=True)
        else:
            unpack_checks(bundle / "layer.tar.gz", cache / "policy" / "content")
    scanner = "vuln" if kind == "dependency" else "misconfig"
    options = {"{cache}": str(cache), "{config}": str(config), "{scanner}": scanner}
    result = runner.run([str(binary), *(options.get(part, part) for part in TRIVY_OPTIONS)],
                        cwd=snapshot, timeout=30, limit=2 << 20, inputs=(target.name,),
                        allowed=(target.name,))
    require(result.status == "exited", "Optional Trivy scan stopped prematurely")
    observed = {"path": target.name, "input_sha256": runner.sha256(target), "exit": result.exit}
    if bundle is None and kind == "dependency":
        require(result.exit == 1 and not result.stdout
                and b"The first run cannot skip downloading DB" in result.stderr,
                "Missing Trivy DB did not stop the dependency scan")
        return {**observed, "status": "optional/unavailable", "stdout_class": "no-report",
                "stderr_class": "missing-db", "scope_complete": False}
    report = json.loads(result.stdout)
    require(report["SchemaVersion"] == 2 and report["ArtifactType"] == "filesystem",
            "Unexpected Trivy report schema")
    found, = report["Results"]
    require(found["Target"] == target.name and found["Type"] == row["type"],
            "Trivy did not observe its exact fixture and format")
    observed.update(stdout_class="result", type=row["type"], schema=2)
    if kind == "dependency":
        packages = [[pkg["Name"], pkg["Version"]] for pkg in found["Packages"]]
        require(found["Class"] == "lang-pkgs" and result.exit == 0
                and packages == row["packages"] and not found.get("Vulnerabilities"),
                "Trivy did not return the expected dependency result")
        return {**observed, "status": "clean", "stderr_class": "scanner-summary",
                "scope_complete": True, "packages": packages, "vulnerabilities": 0}
    require(found["Class"] == "config" and result.exit == 10,
            "Trivy did not report the expected IaC finding")
    if bundle is None:
        require(b"Falling back to embedded checks" in result.stderr,
                "Missing checks bundle was not distinguished from pinned data")
        return {**observed, "status": "optional/unavailable",
                "stderr_class": "embedded-fallback", "scope_complete": False}
    require(b"Checks successfully loaded from disk" in result.stderr
            and b"Falling back to embedded checks" not in result.stderr,
            "Trivy did not use the pinned checks bundle")
    rules = sorted(item["ID"] for item in found["Misconfigurations"])
    require(all(re.fullmatch(r"KSV-\d{4}", rule) for rule in rules)
            and set(row["required_rules"]).issubset(rules)
            and len(rules) == found["MisconfSummary"]["Failures"],
            "Unexpected or incomplete IaC findings")
    return {**observed, "status": "finding", "stderr_class": "pinned-checks",
            "scope_complete": True, "rules": rules}


def optional_binary(artifact):
    try:
        return checked_binary("trivy", artifact)
    except (ValueError, OSError):
        return None


def run_trivy(artifact, fixture, scratch):
    cache = trivy_cache(fixture)
    metadata = trivy_metadata(artifact, fixture, cache)
    binary = optional_binary(artifact)
    if binary is None:
        return {"status": "optional/unavailable", "metadata": metadata,
                "reason": "missing-or-unverified-cli", "cases": {}}
    tool_version("trivy", binary, artifact, scratch)
    cases = {}
    for kind, name in (("dependency", "db"), ("iac", "checks")):
        if name in cache:
            cases[kind] = run_trivy_case(binary, fixture, kind, scratch / kind, cache[name])
        cases[f"missing-{name}"] = run_trivy_case(
            binary, fixture, kind, scratch / f"missing-{name}", None,
        )
    return {"status": "pass" if set(cache) == {"db", "checks"} else "optional/unavailable",
            "metadata": metadata, "reason": None if len(cache) == 2 else "missing-or-unverified-data",
            "cases": cases}


def check_trivy(report, artifact, fixture):
    cache = trivy_cache(fixture)
    binary = optional_binary(artifact)
    require(set(report) == {"status", "metadata", "reason", "cases"}
            and report["metadata"] == trivy_metadata(artifact, fixture, cache),
            "Trivy metadata differs from verified tools or pinned data")
    if binary is None:
        require(report["status"] == "optional/unavailable"
                and report["reason"] == "missing-or-unverified-cli" and report["cases"] == {},
                "Absent Trivy CLI has invalid evidence")
        return
    ready = len(cache) == 2
    require(report["status"] == ("pass" if ready else "optional/unavailable")
            and report["reason"] == (None if ready else "missing-or-unverified-data"),
            "Optional scan readiness disagrees with the verified cache")
    expected = {}
    for kind, name in (("dependency", "db"), ("iac", "checks")):
        row = fixture[kind]
        source = {"path": row["path"], "input_sha256": digest(row["body"].encode())}
        missing = {**source, "status": "optional/unavailable", "scope_complete": False}
        shape = {"stdout_class": "result", "type": row["type"], "schema": 2}
        if kind == "dependency":
            expected["missing-db"] = {**missing, "exit": 1, "stdout_class": "no-report",
                                      "stderr_class": "missing-db"}
            if name in cache:
                expected[kind] = {**source, **shape, "exit": 0, "status": "clean",
                                  "stderr_class": "scanner-summary", "scope_complete": True,
                                  "packages": row["packages"], "vulnerabilities": 0}
        else:
            expected["missing-checks"] = {**missing, **shape, "exit": 10,
                                          "stderr_class": "embedded-fallback"}
            if name in cache:
                rules = report["cases"][kind]["rules"]
                require(all(re.fullmatch(r"KSV-\d{4}", rule) for rule in rules)
                        and rules == sorted(set(rules)) and set(row["required_rules"]).issubset(rules),
                        "Incomplete or unsafe IaC findings")
                expected[kind] = {**source, **shape, "exit": 10, "status": "finding",
                                  "stderr_class": "pinned-checks", "scope_complete": True,
                                  "rules": rules}
    require(report["cases"] == expected, "Trivy outcomes differ from the expected cases")


def run_security(fixture):
    with tempfile.TemporaryDirectory(prefix="knotfox-security-") as scratch_name:
        scratch = Path(scratch_name)
        report = run_with_fallback(
            "gitleaks", fixture, scratch, fixture["gitleaks"]["cases"],
            lambda work, fallback: gitleaks_runner(fixture, work, fallback),
            lambda case, binary, work, fallback: run_gitleaks_case(
                fixture["gitleaks"], case, binary, work, fallback=fallback),
            lambda case, observed, fallback: check_gitleaks_case(fixture["gitleaks"], case, observed, fallback),
        )
        return {
            "schema": 1, "platform": fixture["platform"],
            "fixture_sha256": runner.sha256(SECURITY_FIXTURE),
            "gitleaks": report,
            "trivy": run_trivy(fixture["artifacts"]["trivy"], fixture["trivy"], scratch),
        }


def gitleaks_runner(fixture, scratch, fallback):
    artifact = candidate_pin("gitleaks", fixture, fallback)
    binary = checked_binary("gitleaks", artifact)
    tool_version("gitleaks", binary, artifact, scratch)
    return gitleaks_metadata(artifact), binary


def checked_gitleaks_metadata(fixture, fallback):
    artifact = candidate_pin("gitleaks", fixture, fallback)
    checked_binary("gitleaks", artifact)
    return gitleaks_metadata(artifact)


def check_gitleaks_case(fixture, case, observed, fallback):
    inputs, config = gitleaks_input(fixture, case, fallback=fallback)
    result = runner.RunResult(case["exit"], b"", b"", "exited")
    failure = case["status"] == "tool-error"
    expected = gitleaks_case(
        case, inputs, config, result, "no-report" if failure else "array",
        "invalid-config" if failure else "scan-summary",
        None if failure else sum(map(len, inputs.values())), case["findings"],
    )
    require(observed == expected, f"Gitleaks {case['id']} differs from the outcome oracle")


def check_security(report, fixture):
    require(synthetic_marker() not in json.dumps(report).encode()
            and set(report) == {"schema", "platform", "fixture_sha256", "gitleaks", "trivy"}
            and report["schema"] == 1 and report["platform"] == fixture["platform"]
            and report["fixture_sha256"] == runner.sha256(SECURITY_FIXTURE),
            "Missing or unsafe security evidence")
    check_with_fallback(
        report["gitleaks"], "gitleaks", fixture, fixture["gitleaks"]["cases"],
        lambda fallback: checked_gitleaks_metadata(fixture, fallback),
        lambda case, observed, fallback: check_gitleaks_case(fixture["gitleaks"], case, observed, fallback),
    )
    check_trivy(report["trivy"], fixture["artifacts"]["trivy"], fixture["trivy"])


def prepare_fixture(probe, fixture):
    fallbacks = load(FALLBACKS)
    for tool, artifact in fixture["artifacts"].items():
        if tool == "trivy":
            continue
        for candidate in (artifact, fallbacks[tool]):
            try:
                prepare_binary(tool, candidate)
            except (ValueError, OSError, tarfile.TarError):
                print(f"{tool} {candidate['version']} unavailable from verified prepare")
    if probe == "lint":
        with tempfile.TemporaryDirectory(prefix="knotfox-eslint-fallback-") as directory:
            try:
                subprocess.run(
                    ["/usr/bin/node", str(ROOT / "ts_probe.cjs"), "prepare", "fallback"],
                    cwd=directory, env={"HOME": directory, "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                                        "KNOTFOX_PHASE01_CACHE": str(CACHE)},
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    timeout=180, check=True,
                )
            except (OSError, subprocess.SubprocessError):
                print("ESLint fallback unavailable from verified prepare")
    if probe == "security":
        try:
            prepare_binary("trivy", fixture["artifacts"]["trivy"])
        except (ValueError, OSError, tarfile.TarError):
            print("Trivy optional CLI unavailable from verified prepare")
        else:
            for name, bundle in fixture["trivy"]["bundles"].items():
                try:
                    prepare_bundle(bundle)
                except (ValueError, OSError, KeyError, tarfile.TarError):
                    print(f"Trivy optional {name} bundle unavailable from verified prepare")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "run", "check"])
    parser.add_argument("probe", nargs="?", choices=["lint", "security"])
    args = parser.parse_args()
    paths = {"lint": LINT_FIXTURE, "security": SECURITY_FIXTURE}
    operations = {"lint": (run_lint, check_lint), "security": (run_security, check_security)}
    if not args.probe and args.action != "prepare":
        parser.error("run and check require lint or security")
    try:
        if args.action == "prepare":
            for probe in ([args.probe] if args.probe else paths):
                fixture = load(paths[probe])
                platform_check(fixture)
                prepare_fixture(probe, fixture)
        else:
            fixture = load(paths[args.probe])
            platform_check(fixture)
            run, check = operations[args.probe]
            output = EVIDENCE / f"{args.probe}.json"
            if args.action == "run":
                report = run(fixture)
                check(report, fixture)
                runner.write_json(output, report)
            else:
                check(load(output), fixture)
    except (KeyError, OSError, TypeError, ValueError, tarfile.TarError) as error:
        # A scanner can fail before redacting. Emit only fixed diagnostics for this probe.
        if args.probe == "security":
            detail = str(error) if type(error) is ValueError else type(error).__name__
            if synthetic_marker().decode() in detail:
                detail = "unsafe scanner output was discarded"
        else:
            detail = str(error)
        parser.exit(1, f"baseline {args.probe or 'prepare'}: {detail}\n")


if __name__ == "__main__":
    main()
