#!/bin/sh
set +x
set -eu
exec python3 -I - "$0" "$@" <<'PYTHON'
import argparse
import base64
from contextlib import closing
from hashlib import file_digest, sha256
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import tempfile
import tomllib
from urllib.parse import urlsplit


MAX_REPORT = 8 * 1024 * 1024
EXPORTER = ("cargo-llvm-cov", "0.9.2")
MEDIA = {"lcov": "text/plain", "cobertura": "application/xml"}
COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
DIGEST = re.compile(r"[0-9a-f]{64}")
STATUSES = {"pending", "available", "partial", "expired", "invalid", "source_mismatch", "conflict"}


class PublishError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise PublishError(message)


def git(*args):
    env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    return subprocess.check_output(["git", "-c", "core.fsmonitor=false", *args],
                                   env=env, stderr=subprocess.DEVNULL, text=True, timeout=20).strip()


def checkout(args):
    if os.getenv("GITHUB_ACTIONS") == "true":
        event = os.getenv("GITHUB_EVENT_NAME")
        ref, expected = os.getenv("GITHUB_REF", ""), os.getenv("GITHUB_SHA", "")
        require(event in {"push", "workflow_dispatch"} and ref.startswith("refs/heads/"),
                "GitHub event must be a trusted branch push or dispatch")
    else:
        require(os.getenv("KNOTFOX_COVERAGE_TRUSTED") == "1", "trusted CI event required")
        ref = os.getenv("KNOTFOX_COVERAGE_CHECKOUT_REF", "")
        expected = os.getenv("KNOTFOX_COVERAGE_CHECKOUT_SHA", "")
        require(re.fullmatch(r"refs/(?:heads/[^\s]+|pull/[1-9][0-9]*/head)", ref),
                "trusted CI must attest an exact branch or pull request head")
    head = git("rev-parse", "--verify", "HEAD")
    require(COMMIT.fullmatch(expected) and head == expected and (args.sha is None or args.sha == head),
            "actual checkout HEAD does not match the trusted CI SHA")
    if args.scope.startswith("refs/"):
        require(args.scope == ref, "declared Git scope does not match the trusted CI ref")
    return head


def read_file(path, limit, *, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode), "expected a regular file")
        if private:
            require(metadata.st_uid == os.geteuid() and metadata.st_mode & 0o077 == 0,
                    "bearer file must be owned by the runner and private")
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit, "file size outside accepted bounds")
    return data


def export(args, script, head):
    root = Path(git("rev-parse", "--show-toplevel"))
    require(root == script.resolve().parent.parent and Path.cwd() == root,
            "KnotFox export must run at the root containing this publisher")
    require(not git("status", "--porcelain", "--untracked-files=all"), "KnotFox checkout must be clean")
    with (root / "Cargo.toml").open("rb") as manifest:
        require(tomllib.load(manifest)["package"]["name"] == "knotfox" and (root / "Cargo.lock").is_file(),
                "KnotFox manifest and lockfile required")
    tool = Path(os.environ["KNOTFOX_COVERAGE_LLVMCOV"])
    checksum = os.environ["KNOTFOX_COVERAGE_LLVMCOV_SHA256"]
    require(tool.is_absolute() and DIGEST.fullmatch(checksum), "absolute exporter path and SHA-256 required")
    with tool.open("rb") as stream:
        require(file_digest(stream, "sha256").hexdigest() == checksum,
                "cargo-llvm-cov checksum mismatch")
    env = {name: value for name, value in os.environ.items()
           if name not in {"KNOTFOX_COVERAGE_TOKEN_FILE", "KNOTFOX_COVERAGE_URL"}}
    with (root / "rust-toolchain.toml").open("rb") as toolchain:
        channel = tomllib.load(toolchain)["toolchain"]["channel"]
    for name, executable in (("cargo", env.get("CARGO", "cargo")), ("rustc", env.get("RUSTC", "rustc"))):
        fields = subprocess.check_output([executable, "--version"], env=env, text=True,
                                         stderr=subprocess.DEVNULL, timeout=10).split()
        require(fields[:2] == [name, channel], "KnotFox export requires its pinned Rust toolchain")
    env["CARGO_LLVM_COV_SETUP"] = "none"
    version = subprocess.check_output([tool, "llvm-cov", "--version"], env=env, text=True,
                                      stderr=subprocess.DEVNULL, timeout=10).strip()
    require(version == " ".join(EXPORTER), "unexpected cargo-llvm-cov version")
    with tempfile.TemporaryDirectory(prefix="knotfox-lcov-") as work:
        output = Path(work) / "report.lcov"
        result = subprocess.run([tool, "llvm-cov", "--locked", "--offline", "--lcov",
                                 "--output-path", output, "--", "--test-threads=1"],
                                env=env, stdout=sys.stderr, check=False, timeout=1800)
        require(result.returncode == 0, "KnotFox tests or LCOV export failed")
        data = read_file(output, MAX_REPORT)
    require(git("rev-parse", "--verify", "HEAD") == head
            and not git("status", "--porcelain", "--untracked-files=all"),
            "KnotFox checkout changed during coverage export")
    if args.report is not None:
        try:
            with os.fdopen(os.open(args.report, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as saved:
                saved.write(data)
        except FileExistsError:
            raise PublishError("export report path already exists")
    return data


def receipt(connection, method, path, metadata, digest, report=None):
    connection.request(method, path, body=report, headers=metadata)
    with connection.getresponse() as response:
        require(response.status == (202 if method == "POST" else 200),
                f"coverage receipt {method} returned HTTP {response.status}")
        body = json.loads(response.read(64 * 1024 + 1))
    require(isinstance(body, dict) and isinstance(body.get("receipt_id"), str)
            and re.fullmatch(r"[0-9a-f]{32}", body["receipt_id"])
            and body.get("report_digest") == digest and isinstance(body.get("status"), str)
            and body["status"] in STATUSES, "coverage receipt identity or status is invalid")
    if body["status"] in {"available", "partial"}:
        require(type(body.get("selection_revision")) is int and body["selection_revision"] >= 1,
                "settled coverage receipt has no selection revision")
    return body


def publish(args, data):
    url = urlsplit(os.environ["KNOTFOX_COVERAGE_URL"])
    require(url.scheme == "https" and url.hostname and url.username is None and url.password is None
            and not url.query and not url.fragment
            and re.fullmatch(r"/api/v1/projects/[a-zA-Z0-9_-]+/coverage", url.path),
            "coverage URL must be an exact HTTPS upload endpoint")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    token = read_file(os.environ["KNOTFOX_COVERAGE_TOKEN_FILE"], 128, private=True).rstrip(b"\r\n")
    require(re.fullmatch(rb"qtk1\.[0-9a-f]{32}\.[0-9a-f]{64}", token), "invalid CI bearer file")
    digest = sha256(data)
    metadata = {"Content-Type": MEDIA[args.format], "Content-Length": str(len(data)),
                "Digest": "sha-256=" + base64.b64encode(digest.digest()).decode("ascii"),
                "X-KnotFox-Scope": args.scope, "X-KnotFox-Producer": args.producer,
                "X-KnotFox-Producer-Version": args.producer_version, "X-KnotFox-CI-Ref": args.ci_ref}
    for key, value in (("SHA", args.sha), ("Snapshot-Digest", args.snapshot_digest),
                       ("Expected-Revision", args.expected_revision)):
        if value is not None:
            metadata["X-KnotFox-" + key] = str(value)
    replay_key = json.dumps(metadata, sort_keys=True).encode("ascii")
    metadata["Idempotency-Key"] = "knotfox-ci-" + sha256(replay_key).hexdigest()
    auth = {"Authorization": "Bearer " + token.decode("ascii"), "Connection": "close"}
    with closing(http.client.HTTPSConnection(url.hostname, url.port, context=context, timeout=45)) as conn:
        posted = receipt(conn, "POST", url.path, metadata | auth, digest.hexdigest(), data)
        path = url.path + "/" + posted["receipt_id"]
        confirmed = receipt(conn, "GET", path, auth, digest.hexdigest())
    require(confirmed["receipt_id"] == posted["receipt_id"], "coverage receipt changed between POST and GET")
    print(json.dumps({key: confirmed[key] for key in ("receipt_id", "report_digest", "status")}))
    return int(confirmed["status"] not in {"available", "partial", "pending"})


def main():
    parser = argparse.ArgumentParser(description="Publish trusted CI coverage to KnotFox")
    parser.add_argument("--export-knotfox", action="store_true")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--format", choices=MEDIA, required=True)
    parser.add_argument("--scope", required=True)
    parser.add_argument("--producer", required=True)
    parser.add_argument("--producer-version", required=True)
    parser.add_argument("--ci-ref", required=True)
    parser.add_argument("--sha")
    parser.add_argument("--snapshot-digest")
    parser.add_argument("--expected-revision", type=int)
    args = parser.parse_args(sys.argv[2:])
    require(args.sha or args.snapshot_digest, "checkout SHA or confirmed snapshot digest is required")
    require(args.sha is None or COMMIT.fullmatch(args.sha), "invalid checkout SHA")
    require(args.snapshot_digest is None or DIGEST.fullmatch(args.snapshot_digest), "invalid snapshot digest")
    require(args.expected_revision is None or 0 < args.expected_revision < 2**63,
            "expected revision must be a positive int64")
    for value, limit in ((args.scope, 128), (args.producer, 64),
                         (args.producer_version, 64), (args.ci_ref, 256)):
        require(len(value) <= limit and re.fullmatch(r"[A-Za-z0-9._/:+@-]+", value),
                "invalid scope or producer metadata")
    head = checkout(args)
    if args.export_knotfox:
        require(args.sha is not None and args.format == "lcov"
                and (args.producer, args.producer_version) == EXPORTER,
                "KnotFox export requires SHA and cargo-llvm-cov 0.9.2 LCOV metadata")
        data = export(args, Path(sys.argv[1]), head)
    else:
        require(args.report is not None, "existing report path required")
        data = read_file(args.report, MAX_REPORT)
    require(git("rev-parse", "--verify", "HEAD") == head, "checkout HEAD changed before upload")
    return publish(args, data)


try:
    sys.exit(main())
except PublishError as error:
    sys.exit(f"KnotFox coverage: {error}")
except (OSError, KeyError, ValueError, http.client.HTTPException,
        subprocess.SubprocessError):
    sys.exit("KnotFox coverage: check the runner configuration, files and HTTPS connection")
PYTHON
