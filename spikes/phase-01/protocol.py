"""Reproduce the phase 1 MCP and SQLite experiments on the prepared toolchain."""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import secrets
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import tomllib
from urllib.request import Request, urlopen
from urllib.parse import urlsplit

sys.dont_write_bytecode = True
import runner
import structural


APP = runner.ROOT / "mcp"
LOCK = APP / "Cargo.lock"
CACHE = runner.CACHE / "protocol"
TARGET = "x86_64-unknown-linux-gnu"
PYTHON = str(Path(sys.executable).resolve())
MODERN = "2026-07-28"
LEGACY = "2025-11-25"
UNKNOWN = "1900-01-01"
META_VERSION = "io.modelcontextprotocol/protocolVersion"
META = {
    "io.modelcontextprotocol/clientInfo": {"name": "knotfox-probe", "version": "0.1.0"},
    "io.modelcontextprotocol/clientCapabilities": {},
}
DIRECT = {
    "axum": "0.8.9", "axum-server": "0.8.0", "libsqlite3-sys": "0.40.0",
    "reqwest": "0.13.4", "rmcp": "3.11.0", "rustls": "0.23.38",
    "sqlx": "0.9.1", "tokio": "1.54.1",
}
RUST_STABLE = "1.100.0"
RUST_MINIMUM = "1.94.0"
RUST_PREVIOUS = "1.93.0"
OLD_RUST = {
    RUST_MINIMUM: ("2026-03-05", (
        "31a0d3ac9383dfdeb4fce86eeed5ade3230131c635264c0eab7252dbf235f28e",
        "8e17624f3de39e079845bfb25ed15a042f4b50ceca78e37c56c4b9b15949b9f7",
        "dd33653107c36e040082050d9e547e64dac5b456ba74069430d838c00c189a05",
    )),
    RUST_PREVIOUS: ("2026-01-22", (
        "00c6e6740ea6a795e33568cd7514855d58408a1180cd820284a7bbf7c46af715",
        "c23de3ae709ff33eed5e4ae59d1f9bcd75fa4dbaa9fb92f7b06bfb534b8db880",
        "a849a418d0f27e69573e41763c395e924a0b98c16fcdc55599c1c79c27c1c777",
    )),
}
METHODS = {"server/discover", "initialize", "notifications/initialized", "tools/list", "tools/call"}
REVISION = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
OPENCODE_VERSION = "1.19.6"
SDK_VERSION = "1.29.0"
OPENCODE = {
    "source": "https://github.com/anomalyco/opencode/releases/download/v1.19.6/opencode-linux-x64-baseline.tar.gz",
    "sha256": "8443113b3f3dfebf8b0fa91c4377e5519a62b9231732d9344a5df001e4a852b3",
    "binary_sha256": "aab0a58cd7fc5a1f17495b76c08e79989d331653d8b63156aca2f6e9e36d1173",
    "license": "MIT",
    "license_source": "https://raw.githubusercontent.com/anomalyco/opencode/v1.19.6/LICENSE",
    "license_sha256": "625f0f619133f89bbbb2abe37369613dfa1885eba1e50d02170deb62bb42cb6b",
}
JS_SDK = {
    "source": "https://registry.npmjs.org/@modelcontextprotocol/sdk/-/sdk-1.29.0.tgz",
    "sha256": "1c51470eca288ae744a5d8bb48e217d3eab5869eb2cbaf587fc29f336d6b096c",
    "license": "MIT", "license_path": "package/LICENSE",
    "license_sha256": "5e13dbbc1d120fc2a03cecde7c91424ae2d7de11b63d58ded2f4431e261ee50d",
    "bundle_version_source": "https://github.com/anomalyco/opencode/blob/v1.19.6/packages/opencode/package.json",
}


def require(condition, description):
    if not condition:
        raise ValueError(description)


def rust_manifest(version):
    if version == RUST_STABLE:
        return structural.read_json(structural.TOOLS / "clones.json")["rust"]
    date, digests = OLD_RUST[version]
    names = (f"{name}-{version}-{TARGET}.tar.xz" for name in ("rustc", "cargo", "rust-std"))
    return {
        "version": version, "archives": dict(zip(names, digests, strict=True)),
        "release": f"https://static.rust-lang.org/dist/channel-rust-{version}.toml",
        "archive_base": f"https://static.rust-lang.org/dist/{date}/",
    }


def clean_env(work):
    return {"HOME": str(work), "TMPDIR": str(work), "LANG": "C.UTF-8", "PATH": "/usr/bin:/bin"}


def command(argv, work, *, env=None, timeout=90):
    return subprocess.run(
        list(map(str, argv)), cwd=work, env=env or clean_env(work), stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False,
    )


def cargo(work, cargo_home, version, *args, timeout=180):
    prefix = runner.CACHE / f"rust-{version}"
    env = clean_env(work) | {
        "PATH": f"{prefix / 'bin'}:/usr/bin:/bin", "RUSTC": str(prefix / "bin/rustc"),
        "CARGO_HOME": str(cargo_home), "CARGO_TARGET_DIR": str(work / f"target-{version}"),
    }
    return command([prefix / "bin/cargo", *args, "--manifest-path", APP / "Cargo.toml"],
                   work, env=env, timeout=timeout)


def license_files(archive, root):
    entries = []
    for item in archive:
        member = PurePosixPath(item.name)
        if not item.isfile() or not member.is_relative_to(root):
            continue
        if member.name.lower().startswith(("license", "licence", "copying", "notice", "copyright")):
            if item.size > 1 << 20:
                continue
            with archive.extractfile(item) as data:
                entries.append({"path": str(member.relative_to(root)), "sha256": hashlib.file_digest(data, "sha256").hexdigest()})
    return sorted(entries, key=lambda entry: entry["path"])


def registry_inventory(cargo_home):
    packages = tomllib.loads(LOCK.read_text())["package"]
    entries = []
    for package in packages:
        if package["name"] == "knotfox-mcp-probe":
            continue
        require(package["source"] == "registry+https://github.com/rust-lang/crates.io-index", "unexpected crate registry")
        name, version = package["name"], package["version"]
        basename = f"{name}-{version}"
        matches = list((cargo_home / "registry/cache").glob(f"*/{basename}.crate"))
        require(len(matches) == 1, f"missing or ambiguous crate: {basename}")
        structural.verified(matches[0], package["checksum"])
        with tarfile.open(matches[0], mode="r:gz") as archive:
            manifest = tomllib.loads(archive.extractfile(f"{basename}/Cargo.toml").read().decode())["package"]
            require((manifest["name"], manifest["version"]) == (name, version), "crate manifest mismatch")
            entries.append({
                "name": name, "version": version, "sha256": package["checksum"],
                "source": f"https://static.crates.io/crates/{name}/{basename}.crate",
                "license": manifest.get("license"), "license_file": manifest.get("license-file"),
                "materials": license_files(archive, PurePosixPath(basename)),
            })
    return entries


def prepare_stack(work):
    for version in (RUST_STABLE, RUST_MINIMUM, RUST_PREVIOUS):
        with tempfile.TemporaryDirectory(dir=work) as scratch:
            structural.rust_prefix({"rust": rust_manifest(version)}, Path(scratch))
    cargo_home = CACHE / "cargo"
    result = cargo(work, cargo_home, RUST_STABLE, "fetch", "--locked")
    require(result.returncode == 0, "locked crate fetch failed")
    registry_inventory(cargo_home)


def download_pin(url, digest, destination, limit):
    with urlopen(Request(url, headers={"User-Agent": "knotfox-phase-01"}), timeout=30) as source, destination.open("wb") as output:
        while chunk := source.read(1 << 20):
            limit -= len(chunk)
            require(limit >= 0, "protocol artifact exceeds download limit")
            output.write(chunk)
    structural.verified(destination, digest)


def inspect_opencode(cache):
    structural.verified(cache / "opencode.tar.gz", OPENCODE["sha256"])
    structural.verified(cache / "opencode.LICENSE", OPENCODE["license_sha256"])
    binary = structural.verified(cache / "opencode", OPENCODE["binary_sha256"])
    sdk = structural.verified(cache / "sdk.tgz", JS_SDK["sha256"])
    with tarfile.open(sdk) as archive:
        package = json.load(archive.extractfile("package/package.json"))
        require((package["name"], package["version"], package["license"]) ==
                ("@modelcontextprotocol/sdk", SDK_VERSION, JS_SDK["license"]), "wrong JS SDK manifest")
        types = archive.extractfile("package/dist/esm/types.js").read().decode()
        match = re.search(r"export const LATEST_PROTOCOL_VERSION = '([^']+)';", types)
        require(match and match[1] == LEGACY, "unexpected pinned JS protocol support")
        require(hashlib.file_digest(archive.extractfile(JS_SDK["license_path"]), "sha256").hexdigest()
                == JS_SDK["license_sha256"], "JS SDK license digest differs")
    return binary


def prepare_clients():
    CACHE.mkdir(parents=True, exist_ok=True)
    destination = CACHE / "opencode"
    if not destination.exists():
        with tempfile.TemporaryDirectory(dir=CACHE, prefix="assets-") as directory:
            stage = Path(directory) / "prepared"
            stage.mkdir()
            download_pin(OPENCODE["source"], OPENCODE["sha256"], stage / "opencode.tar.gz", 96 << 20)
            download_pin(OPENCODE["license_source"], OPENCODE["license_sha256"], stage / "opencode.LICENSE", 1 << 20)
            download_pin(JS_SDK["source"], JS_SDK["sha256"], stage / "sdk.tgz", 8 << 20)
            with tarfile.open(stage / "opencode.tar.gz") as archive:
                entry = archive.getmember("opencode")
                require(entry.isfile() and entry.size < 256 << 20, "invalid OpenCode archive")
                with archive.extractfile(entry) as data, (stage / "opencode").open("wb") as output:
                    shutil.copyfileobj(data, output)
            (stage / "opencode").chmod(0o555)
            inspect_opencode(stage)
            stage.rename(destination)
    inspect_opencode(destination)


def build(work):
    registry = CACHE / "cargo/registry"
    cargo_home = work / "cargo"
    for name in ("index", "cache"):
        shutil.copytree(registry / name, cargo_home / "registry" / name)
    inventory = registry_inventory(cargo_home)
    result = cargo(work, cargo_home, RUST_STABLE, "metadata", "--locked", "--offline",
                   "--filter-platform", TARGET, "--format-version", "1")
    require(result.returncode == 0, "locked offline cargo metadata failed")
    metadata = json.loads(result.stdout)
    nodes = {node["id"]: node["features"] for node in metadata["resolve"]["nodes"]}
    selected = {package["name"]: {"version": package["version"], "features": sorted(nodes[package["id"]])}
                for package in metadata["packages"] if package["name"] in DIRECT and package["id"] in nodes}
    require({name: row["version"] for name, row in selected.items()} == DIRECT, "Cargo graph changed")
    require("bundled" in selected["libsqlite3-sys"]["features"], "linked SQLite is not configured as bundled")
    observed = cargo(work, cargo_home, RUST_STABLE, "build", "--locked", "--offline", "-j", "6")
    require(observed.returncode == 0, "locked offline Rust 1.100.0 build failed")
    return work / f"target-{RUST_STABLE}/debug/knotfox-mcp-probe", cargo_home, selected, inventory


def measure_msrv(work, cargo_home):
    results = []
    for version in (RUST_STABLE, RUST_MINIMUM, RUST_PREVIOUS):
        prefix = runner.CACHE / f"rust-{version}"
        compiler = command([prefix / "bin/rustc", "-Vv"], work)
        lines = dict(line.split(": ", 1) for line in compiler.stdout.decode().splitlines() if ": " in line)
        require(compiler.returncode == 0 and lines["release"] == version and lines["host"] == TARGET,
                "Rust compiler version or target mismatch")
        result = None if version == RUST_STABLE else cargo(work, cargo_home, version, "build", "--locked", "--offline", "-j", "6")
        code = 0 if result is None else result.returncode
        reason = None
        if code != 0:
            require(version == RUST_PREVIOUS and b"requires rustc 1.94.0" in result.stderr,
                    "previous compiler did not produce the expected MSRV refusal")
            reason = "locked dependency requires 1.94.0"
        require((code == 0) == (version != RUST_PREVIOUS), "unexpected MSRV build result")
        results.append({"release": version, "commit": lines["commit-hash"], "host": lines["host"],
                        "exit": code, "reason": reason, "artifact": rust_manifest(version)})
    return results


def revision(value):
    return value if isinstance(value, str) and REVISION.fullmatch(value) else None


def wire_request(message):
    method = message.get("method")
    require(method in METHODS, "unexpected MCP probe method")
    params = message.get("params") or {}
    declared = params.get("protocolVersion") if method == "initialize" else params.get("_meta", {}).get(META_VERSION)
    return {"method": method, "revision": revision(declared)}


def wire_reply(message):
    result = message.get("result") or {}
    error = message.get("error") or {}
    return {"negotiated": revision(result.get("protocolVersion")),
            "error_code": error.get("code") if isinstance(error.get("code"), int) else None}


def trace_stdio(binary, path):
    with path.open("x", encoding="utf-8") as log:
        lock = threading.Lock()
        pending = {}
        process = subprocess.Popen([binary, "server-stdio"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

        def record(direction, line):
            require(len(line) <= 65536, "MCP line exceeds probe limit")
            message = json.loads(line)
            require(message.get("jsonrpc") == "2.0", "invalid MCP stdio framing")
            with lock:
                if direction == "request":
                    row = wire_request(message)
                    if "id" in message:
                        pending[message["id"]] = row["method"]
                else:
                    row = {"method": pending.pop(message["id"]), **wire_reply(message)}
                log.write(json.dumps({"direction": direction, **row}) + "\n")
                log.flush()

        def forward():
            try:
                for line in sys.stdin.buffer:
                    record("request", line)
                    process.stdin.write(line)
                    process.stdin.flush()
            except (OSError, ValueError, KeyError):
                os._exit(2)
            finally:
                process.stdin.close()

        threading.Thread(target=forward, daemon=True).start()
        try:
            for line in process.stdout:
                record("response", line)
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=5)


def probe_stdout(binary, work, *args, tokens=()):
    result = runner.run([str(binary), *map(str, args)], cwd=work, timeout=30)
    require(result.exit == 0 and result.status == "exited", "probe process did not complete")
    require(all(token.encode() not in result.stdout + result.stderr for token in tokens), "unsafe SDK output")
    return json.loads(result.stdout)


def version_control(binary, work):
    request = {"id": 1, "jsonrpc": "2.0", "method": "tools/list",
               "params": {"_meta": META | {META_VERSION: UNKNOWN}}}
    process = subprocess.Popen([binary, "server-stdio"], cwd=work, env=clean_env(work),
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        process.stdin.write(json.dumps(request).encode() + b"\n")
        process.stdin.flush()
        require(select.select([process.stdout], [], [], 10)[0], "no unsupported revision response")
        reply = json.loads(process.stdout.readline(65537))
        require(reply["id"] == 1 and reply["jsonrpc"] == "2.0", "invalid negative-control reply")
        error = reply["error"]
        return {"requested": UNKNOWN, "code": error["code"], "supported": error["data"]["supported"]}
    finally:
        process.kill()
        process.communicate(timeout=5)


def run_stack(work):
    binary, cargo_home, selected, inventory = build(work)
    versions = measure_msrv(work, cargo_home)
    link = command(["/usr/bin/readelf", "-d", binary], work)
    require(link.returncode == 0 and b"libsqlite3.so" not in link.stdout, "runtime depends on system SQLite")
    trace = work / "stdio.jsonl"
    sqlite = probe_stdout(binary, work, "sqlite")
    client = probe_stdout(binary, work, "client-stdio", PYTHON, Path(__file__).resolve(), binary, trace)
    return {"probe": "stdio", "build": {
                "target": TARGET, "edition": 2024, "lock_sha256": runner.sha256(LOCK), "offline": True,
                "minimum": RUST_MINIMUM, "compilers": versions, "crates": selected, "registry": inventory,
            }, "sqlite": sqlite | {"source": "bundled", "query": "SELECT sqlite_version()", "system_needed": False,
                "wal_reference": "https://www.sqlite.org/wal.html#the_wal_reset_bug"},
            "client": client, "wire": read_trace(trace), "unsupported": version_control(binary, work)}


def read_trace(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def check_client(client):
    require(client == {"tool": "echo", "schema_required": ["message"], "schema_type": "string",
                       "output_required": ["echo"], "result": {"echo": "knotfox-probe"},
                       "peer_revision": MODERN, "result_type": "complete"}, "SDK tool contract differs")


def check_stack(report):
    build_report = report["build"]
    require(report["probe"] == "stdio" and build_report["target"] == TARGET and build_report["edition"] == 2024
            and build_report["lock_sha256"] == runner.sha256(LOCK) and build_report["offline"] is True,
            "stdlib build provenance differs")
    require({key: row["version"] for key, row in build_report["crates"].items()} == DIRECT
            and "bundled" in build_report["crates"]["libsqlite3-sys"]["features"], "missing pinned toolkit")
    expected = [(p["name"], p["version"], p["checksum"]) for p in tomllib.loads(LOCK.read_text())["package"] if "source" in p]
    require([(p["name"], p["version"], p["sha256"]) for p in build_report["registry"]] == expected,
            "incomplete crate inventory")
    require([(c["release"], c["exit"]) for c in build_report["compilers"]]
            == [(RUST_STABLE, 0), (RUST_MINIMUM, 0), (RUST_PREVIOUS, 101)]
            and build_report["minimum"] == RUST_MINIMUM, "missing measured MSRV")
    sqlite = report["sqlite"]
    require(sqlite["source"] == "bundled" and sqlite["query"] == "SELECT sqlite_version()"
            and sqlite["system_needed"] is False and tuple(map(int, sqlite["version"].split("."))) >= (3, 51, 3)
            and len(sqlite["source_id"].split()[-1]) == 64, "SQLite runtime result is invalid")
    check_client(report["client"])
    calls = [(row["method"], row["revision"]) for row in report["wire"] if row["direction"] == "request"]
    require(calls == [(method, MODERN) for method in ("server/discover", "tools/list", "tools/call")],
            "modern stdio requests did not use per-request version")
    replies = [row for row in report["wire"] if row["direction"] == "response"]
    require([row["method"] for row in replies] == [method for method, _ in calls]
            and all(row["error_code"] is None for row in replies), "missing successful JSON-RPC response")
    require(report["unsupported"]["requested"] == UNKNOWN and report["unsupported"]["code"] == -32022
            and MODERN in report["unsupported"]["supported"], "unsupported version did not fail closed")


def tls_fixture(work):
    ca, cert, key = (work / name for name in ("ca.pem", "server.pem", "server.key"))
    base = ["/usr/bin/openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-noenc", "-config", "/dev/null"]
    extensions = work / "server.ext"
    extensions.write_text(
        "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
    )
    commands = [
        base + ["-x509", "-days", "1", "-subj", "/CN=KnotFox probe ca",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-addext", "subjectKeyIdentifier=hash", "-keyout", "ca.key", "-out", ca],
        base + ["-subj", "/CN=127.0.0.1", "-keyout", key, "-out", "server.csr"],
        ["/usr/bin/openssl", "x509", "-req", "-in", "server.csr", "-days", "1", "-CA", ca, "-CAkey", "ca.key",
         "-CAcreateserial", "-extfile", extensions, "-out", cert],
    ]
    for argv in commands:
        require(command(argv, work).returncode == 0, "local CA fixture setup failed")
    return ca, cert, key


def opencode_env(work):
    return clean_env(work) | {
        "TERM": "dumb", "NO_COLOR": "1", "CI": "1", "OPENCODE_DISABLE_AUTOUPDATE": "true",
        "OPENCODE_DISABLE_MODELS_FETCH": "true", "OPENCODE_DISABLE_PROJECT_CONFIG": "true",
        "XDG_CONFIG_HOME": str(work / "config"), "XDG_DATA_HOME": str(work / "data"),
        "XDG_CACHE_HOME": str(work / "cache"), "XDG_STATE_HOME": str(work / "state"),
    }


def opencode_list(opencode, work, mcp, tokens, ca=None):
    work.mkdir(mode=0o700)
    config = work / "opencode.json"
    runner.write_json(config, {"mcp": {"knotfox-probe": mcp}})
    env = opencode_env(work) | {"OPENCODE_CONFIG": str(config)}
    if ca is not None:
        env["NODE_EXTRA_CA_CERTS"] = str(ca)
    result = command([opencode, "mcp", "list"], work, env=env, timeout=45)
    output = result.stdout + result.stderr
    require(len(output) < 128 << 10 and all(token.encode() not in output for token in tokens), "unsafe OpenCode output")
    clean = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", output).decode(errors="replace")
    if re.search(r"knotfox-probe\s+connected\b", clean):
        state = "connected"
    elif re.search(r"knotfox-probe\s+(?:failed|error)\b", clean):
        state = "failed"
    elif re.search(r"knotfox-probe\s+needs authentication\b", clean):
        state = "needs-authentication"
    else:
        state = "unrecognized"
    return {"exit": result.returncode, "state": state}


def opencode_row(row_id, cli, wire, *, auth, transport):
    stdio = transport == "stdio"
    if stdio:
        initialize = next((row for row in wire if row["direction"] == "response" and row["method"] == "initialize"), {})
        requested = next((row.get("revision") for row in wire if row["direction"] == "request" and row["method"] == "initialize"), None)
        negotiated = initialize.get("negotiated")
        tool_list = any(row["direction"] == "response" and row["method"] == "tools/list" and row["error_code"] is None for row in wire)
        called = any(row["direction"] == "request" and row["method"] == "tools/call" for row in wire)
    else:
        initialize = next((row for row in wire if row.get("rpc") == "initialize"), {})
        requested = initialize.get("body_revision")
        negotiated = initialize.get("response", {}).get("revision")
        tool_list = any(row.get("rpc") == "tools/list" and row.get("response", {}).get("list_echo") is True for row in wire)
        called = any(row.get("rpc") == "tools/call" for row in wire)
    connected = cli == {"exit": 0, "state": "connected"}
    passed = connected and requested == LEGACY and negotiated == LEGACY and tool_list
    return {"id": row_id, "client": "OpenCode", "version": OPENCODE_VERSION, "sdk": SDK_VERSION,
            "transport": transport, "auth": auth, "status": "pass" if passed else "incompatible",
            "requested_revision": requested, "revision": negotiated, "connect": connected,
            "list": tool_list, "call": called, "cli": cli, "wire": wire}


def connect_tls(port, *, ca=None, host="127.0.0.1"):
    context = (ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT) if ca is None
               else ssl.create_default_context(cafile=ca))
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        try:
            with context.wrap_socket(raw, server_hostname=host) as connection:
                return {"verified": True, "version": connection.version()}
        except ssl.SSLCertVerificationError as error:
            return {"verified": False, "verify_code": error.verify_code}


def http_call(port, ca, token, *, body_revision=MODERN, header_revision=MODERN):
    connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=10, context=ssl.create_default_context(cafile=ca))
    body = {"jsonrpc": "2.0", "method": "tools/call", "id": 1,
            "params": {"name": "echo", "arguments": {"message": "knotfox-probe"},
                       "_meta": META | {META_VERSION: body_revision}}}
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": header_revision, "Mcp-Method": "tools/call", "Mcp-Name": "echo"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    try:
        connection.request("POST", "/mcp", body=json.dumps(body), headers=headers)
        response = connection.getresponse()
        payload = response.read(65537)
        require(len(payload) <= 65536, "HTTP probe response exceeded limit")
        message = json.loads(payload) if response.getheader("Content-Type", "").startswith("application/json") else {}
        return {"http_status": response.status, "code": message.get("error", {}).get("code"),
                "echo": message.get("result", {}).get("structuredContent") == {"echo": "knotfox-probe"}}
    finally:
        connection.close()


def http_events(trace, offset, tokens):
    with trace.open("rb") as handle:
        handle.seek(offset)
        data = handle.read((128 << 10) + 1)
    require(len(data) <= 128 << 10 and all(token.encode() not in data for token in tokens), "unsafe HTTP probe output")
    rows = [json.loads(line) for line in data.splitlines()]
    dispatch = sum(row == {"dispatch": "echo"} for row in rows)
    return [row for row in rows if "http" in row], dispatch


def network_boundary(work):
    interfaces = sorted(name for _, name in socket.if_nameindex())
    routes = {}
    for family, option in (("ipv4", "-4"), ("ipv6", "-6")):
        result = command(["/usr/bin/ip", option, "-j", "route", "show", "table", "all"], work)
        require(result.returncode == 0, "failed to observe route table")
        routes[family] = [{"interface": row.get("dev"), "destination": row.get("dst", "default")}
                          for row in json.loads(result.stdout)]
    require(runner.loopback_only(interfaces, routes), "HTTPS probe requires a loopback-only network namespace")
    return {"bind": "127.0.0.1", "interfaces": interfaces, "routes": routes,
            "recipe_sha256": runner.recipe_sha256(), "external_network": False}


def bridge_stdio(uri, ca, token_file):
    """Forward legacy stdio requests to the local authenticated HTTPS endpoint."""
    parsed = urlsplit(uri)
    require(parsed.scheme == "https" and parsed.hostname == "127.0.0.1"
            and parsed.path == "/mcp" and not parsed.query and not parsed.fragment,
            "bridge endpoint must be local HTTPS")
    context = ssl.create_default_context(cafile=ca)
    token = Path(token_file).read_text(encoding="utf-8").strip()
    require(bool(token) and "\n" not in token and "\r" not in token, "invalid bridge credential")
    session = None
    revision = None
    while line := sys.stdin.buffer.readline(65537):
        require(len(line) <= 65536, "bridge request exceeds limit")
        message = json.loads(line)
        require(message.get("jsonrpc") == "2.0" and message.get("method") in METHODS,
                "unsupported bridge request")
        if message["method"] == "initialize":
            revision = message.get("params", {}).get("protocolVersion")
            require(revision == LEGACY, "unsupported bridge revision")
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        if session:
            headers["Mcp-Session-Id"] = session
        if revision and message["method"] != "initialize":
            headers["MCP-Protocol-Version"] = revision
        connection = http.client.HTTPSConnection(parsed.hostname, parsed.port, timeout=10, context=context)
        try:
            connection.request("POST", parsed.path, body=line, headers=headers)
            response = connection.getresponse()
            body = response.read(65537)
            require(len(body) <= 65536 and response.status in (200, 202), "bridge HTTP request failed")
            session = response.getheader("Mcp-Session-Id") or session
            if "id" in message:
                if response.getheader("Content-Type", "").startswith("text/event-stream"):
                    body = b"\n".join(part[5:].strip() for part in body.splitlines() if part.startswith(b"data:"))
                reply = json.loads(body)
                require(reply.get("id") == message["id"], "bridge response ID differs")
                sys.stdout.buffer.write(json.dumps(reply).encode() + b"\n")
                sys.stdout.buffer.flush()
        finally:
            connection.close()


def bridge_controls(work, uri, ca, tokens, trace):
    scoped, insufficient, wrong = tokens
    other = work / "other-ca"
    other.mkdir()
    other_ca, _, _ = tls_fixture(other)
    request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                          "params": {"protocolVersion": LEGACY, "capabilities": {},
                                     "clientInfo": {"name": "control", "version": "1"}}}).encode() + b"\n"
    results = {}
    for name, token, trusted_ca in (("missing", "", ca), ("wrong", wrong, ca), ("insufficient", insufficient, ca),
                                    ("untrusted_ca", scoped, other_ca)):
        token_path = work / f"bridge-{name}.token"
        token_path.touch(mode=0o600)
        token_path.write_text(token)
        offset = trace.stat().st_size
        process = subprocess.run([PYTHON, "-B", str(Path(__file__).resolve()), "bridge", uri,
                                  str(trusted_ca), str(token_path)], input=request, cwd=work,
                                 env=clean_env(work), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 timeout=15, check=False)
        require(all(value.encode() not in process.stdout + process.stderr for value in tokens),
                "bridge control exposed a credential")
        events, dispatch = http_events(trace, offset, tokens)
        results[name] = {"rejected": process.returncode != 0, "dispatch": dispatch,
                         "http_status": events[0]["status"] if events else None}
    return results


def run_clients(work, *, direct_unavailable=False):
    boundary = network_boundary(work)
    binary, _, _, _ = build(work)
    opencode = inspect_opencode(CACHE / "opencode")
    release = command([opencode, "--version"], work, env=opencode_env(work))
    require(release.returncode == 0 and release.stdout.decode().strip() == OPENCODE_VERSION, "OpenCode executable version differs")
    traced = work / "opencode-stdio.jsonl"
    config = {"type": "local", "command": [PYTHON, "-B", str(Path(__file__).resolve()), "trace", str(binary), str(traced)],
              "enabled": True, "timeout": 6000}
    cli = opencode_list(opencode, work / "opencode-stdio", config, ())
    stdio = opencode_row("opencode-stdio", cli, read_trace(traced) if traced.is_file() else [], auth="local", transport="stdio")
    ca, cert, key = tls_fixture(work)
    scoped, insufficient, wrong = (secrets.token_urlsafe(24) for _ in range(3))
    values = (scoped, insufficient, wrong)
    server_tokens = work / "server-tokens.json"
    runner.write_json(server_tokens, {"scoped": scoped, "insufficient": insufficient})
    client_token = work / "client.token"
    client_token.touch(mode=0o600)
    client_token.write_text(scoped)
    trace = work / "server.jsonl"
    with trace.open("xb") as output:
        server = subprocess.Popen([binary, "server-https", cert, key, server_tokens], cwd=work, env=clean_env(work),
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=output)
        try:
            require(select.select([server.stdout], [], [], 10)[0], "HTTPS probe did not start")
            port = int(server.stdout.readline(16))
            uri = f"https://127.0.0.1:{port}/mcp"
            tls = {"trusted": connect_tls(port, ca=ca), "unknown_ca": connect_tls(port),
                   "hostname": connect_tls(port, ca=ca, host="wrong.knotfox.invalid")}
            remote = {"type": "remote", "url": uri, "headers": {"Authorization": "Bearer " + scoped},
                      "oauth": False, "enabled": True, "timeout": 6000}
            offset = trace.stat().st_size
            direct_remote = remote | ({"url": "https://127.0.0.1:1/mcp"} if direct_unavailable else {})
            cli = opencode_list(opencode, work / "opencode-direct", direct_remote, values, ca)
            wire, _ = http_events(trace, offset, values)
            direct = opencode_row("opencode-https-direct", cli, wire, auth="scoped-bearer+trusted-ca", transport="streamable-https")
            if direct["status"] == "pass":
                bridge = {"id": "opencode-https-bridge", "client": "OpenCode", "version": OPENCODE_VERSION, "sdk": SDK_VERSION,
                          "transport": "stdio-to-streamable-https", "auth": "scoped-bearer+trusted-ca",
                          "status": "not-required", "reason": "verified direct HTTPS"}
            else:
                bridge_config = {"type": "local", "command": [PYTHON, "-B", str(Path(__file__).resolve()),
                                 "bridge", uri, str(ca), str(client_token)], "enabled": True, "timeout": 6000}
                offset = trace.stat().st_size
                bridge_cli = opencode_list(opencode, work / "opencode-bridge", bridge_config, values)
                bridge_wire, _ = http_events(trace, offset, values)
                bridge = opencode_row("opencode-https-bridge", bridge_cli, bridge_wire,
                                      auth="scoped-bearer+trusted-ca", transport="stdio-to-streamable-https")
                bridge["controls"] = bridge_controls(work, uri, ca, values, trace)
            offset = trace.stat().st_size
            rejected = opencode_list(opencode, work / "opencode-untrusted", remote, values)
            rejected_events, rejected_dispatch = http_events(trace, offset, values)
            tls["opencode_unknown_ca"] = rejected | {"http_events": len(rejected_events), "dispatch": rejected_dispatch}
            offset = trace.stat().st_size
            modern = probe_stdout(binary, work, "client-https", uri, ca, client_token, tokens=values)
            wire, dispatch = http_events(trace, offset, values)
            sdk = {"id": "rmcp-https", "client": "rmcp", "version": DIRECT["rmcp"], "transport": "streamable-https",
                   "auth": "scoped-bearer+trusted-ca", "revision": modern["peer_revision"], "connect": True,
                   "list": True, "call": True, "dispatch": dispatch, "status": "pass", "result": modern, "wire": wire}
            auth = {}
            for name, token in (("scoped", scoped), ("missing", None), ("wrong", wrong), ("insufficient", insufficient)):
                offset = trace.stat().st_size
                result = http_call(port, ca, token)
                events, dispatch = http_events(trace, offset, values)
                auth[name] = result | {"dispatch": dispatch, "wire": events}
            offset = trace.stat().st_size
            mismatch = http_call(port, ca, scoped, header_revision=LEGACY)
            events, dispatch = http_events(trace, offset, values)
            mismatch |= {"dispatch": dispatch, "wire": events}
        finally:
            server.kill()
            server.communicate(timeout=5)
    report = {"probe": "clients", "matrix": [stdio, direct, bridge, sdk], "auth": auth, "tls": tls,
              "mismatch": mismatch, "copies": {"opencode": OPENCODE, "js_sdk": JS_SDK},
              "boundary": boundary}
    serialized = json.dumps(report).encode()
    require(all(token.encode() not in serialized for token in values), "credential appeared in matrix")
    return report


def check_clients(report):
    require(set(report) == {"probe", "matrix", "auth", "tls", "mismatch", "copies", "boundary"}
            and report["probe"] == "clients", "wrong matrix")
    require(report["copies"] == {"opencode": OPENCODE, "js_sdk": JS_SDK}, "wrong client artifact pin")
    boundary = report["boundary"]
    require(set(boundary) == {"bind", "interfaces", "routes", "recipe_sha256", "external_network"}
            and boundary["bind"] == "127.0.0.1" and boundary["external_network"] is False
            and boundary["recipe_sha256"] == runner.recipe_sha256()
            and runner.loopback_only(boundary["interfaces"], boundary["routes"]), "missing local network observation")
    rows = {row["id"]: row for row in report["matrix"]}
    require(len(report["matrix"]) == 4 and set(rows) == {
        "opencode-stdio", "opencode-https-direct", "opencode-https-bridge", "rmcp-https"}, "missing client row")
    local = rows["opencode-stdio"]
    direct = rows["opencode-https-direct"]
    for row, transport, auth in ((local, "stdio", "local"), (direct, "streamable-https", "scoped-bearer+trusted-ca")):
        require(row == opencode_row(row["id"], row["cli"], row["wire"], auth=auth, transport=transport)
                and row["call"] is False,
                "OpenCode result differs from the observed initialize/list exchange")
    require(local["status"] == "pass", "OpenCode stdio did not pass")
    require([(row["direction"], row["method"]) for row in local["wire"]] == [
        ("request", "initialize"), ("response", "initialize"), ("request", "notifications/initialized"),
        ("request", "tools/list"), ("response", "tools/list")], "missing OpenCode stdio messages")
    require(all(set(row) == ({"direction", "method", "revision"} if row["direction"] == "request" else
                            {"direction", "method", "negotiated", "error_code"}) for row in local["wire"]),
            "unexpected stdio trace field")
    bridge = rows["opencode-https-bridge"]
    if direct["status"] == "pass":
        require(bridge == {"id": "opencode-https-bridge", "client": "OpenCode",
                "version": OPENCODE_VERSION, "sdk": SDK_VERSION, "transport": "stdio-to-streamable-https",
                "auth": "scoped-bearer+trusted-ca", "status": "not-required", "reason": "verified direct HTTPS"},
                "bridge condition is inconsistent")
        effective = direct
    else:
        controls = bridge.get("controls")
        require({key: value for key, value in bridge.items() if key != "controls"}
                == opencode_row(bridge["id"], bridge["cli"], bridge["wire"],
                                auth="scoped-bearer+trusted-ca", transport="stdio-to-streamable-https"),
                "bridge result differs from observations")
        require(controls == {"missing": {"rejected": True, "dispatch": 0, "http_status": None},
                             "wrong": {"rejected": True, "dispatch": 0, "http_status": 401},
                             "insufficient": {"rejected": True, "dispatch": 0, "http_status": 403},
                             "untrusted_ca": {"rejected": True, "dispatch": 0, "http_status": None}},
                "bridge authentication or TLS controls differ")
        effective = bridge
    if effective["status"] == "pass":
        posts = [row for row in effective["wire"] if row["http"] == "streamable-post"]
        require([(row["rpc"], row["status"]) for row in posts] == [
            ("initialize", 200), ("notifications/initialized", 202), ("tools/list", 200)]
            and all(row["auth"] == "scoped" for row in effective["wire"])
            and all(row["http"] != "sse-attempt" for row in effective["wire"])
            and posts[-1]["session"] and posts[-1]["header_revision"] == LEGACY,
            "OpenCode did not observe authorized Streamable HTTPS")
    sdk = rows["rmcp-https"]
    require(sdk | {"wire": None, "result": None} == {
        "id": "rmcp-https", "client": "rmcp", "version": DIRECT["rmcp"], "transport": "streamable-https",
        "auth": "scoped-bearer+trusted-ca", "revision": MODERN, "connect": True, "list": True, "call": True,
        "dispatch": 1, "status": "pass", "result": None, "wire": None}, "missing actual modern SDK call")
    check_client(sdk["result"])
    require([row["rpc"] for row in sdk["wire"]] == ["server/discover", "tools/list", "tools/call"]
            and all(row["body_revision"] == row["header_revision"] == MODERN and row["status"] == 200
                    and row["auth"] == "scoped" and row["session"] is False for row in sdk["wire"])
            and sdk["wire"][1]["response"]["list_echo"] is True and sdk["wire"][2]["response"]["call_echo"] is True,
            "modern HTTP request version or result was not observed")
    require(report["tls"] == {
        "trusted": {"verified": True, "version": "TLSv1.3"},
        "unknown_ca": {"verified": False, "verify_code": 20},
        "hostname": {"verified": False, "verify_code": 62},
        "opencode_unknown_ca": {"exit": 0, "state": "failed", "http_events": 0, "dispatch": 0},
    }, "missing X.509 CA and hostname controls")
    require(set(report["auth"]) == {"scoped", "missing", "wrong", "insufficient"}, "missing authorization case")
    cases = [(case, report["auth"][case], status, int(case == "scoped"), None)
             for case, status in (("scoped", 200), ("missing", 401), ("wrong", 401), ("insufficient", 403))]
    cases.append(("scoped", report["mismatch"], 400, 0, -32020))
    all_events = direct["wire"] + sdk["wire"] + (bridge.get("wire") or [])
    for auth, row, status, dispatch, code in cases:
        require(set(row) == {"http_status", "code", "echo", "dispatch", "wire"} and
                (row["http_status"], row["code"], row["echo"], row["dispatch"]) == (status, code, bool(dispatch), dispatch),
                "HTTP control status or pre-dispatch result differs")
        require(len(row["wire"]) == 1, "HTTP control requires one observed request")
        [event] = row["wire"]
        require((event["status"], event["auth"], event["http"]) == (status, auth, "streamable-post"), "invalid HTTP control wire")
        if status == 400:
            require((event["body_revision"], event["header_revision"], event["response"]["error"]) ==
                    (MODERN, LEGACY, code), "missing header/body mismatch observation")
        if status in (401, 403):
            require("rpc" not in event and "response" not in event, "denied request reached method decoding")
        all_events += row["wire"]
    for event in all_events:
        require(set(event) <= {"http", "auth", "header_revision", "session", "rpc", "body_revision", "status", "response"}
                and ("response" not in event or set(event["response"]) == {"revision", "error", "list_echo", "call_echo"}),
                "unexpected HTTP observation field")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "run", "check"))
    parser.add_argument("probe", nargs="?", choices=("stdio", "clients"))
    args = parser.parse_args()
    require((platform.system(), platform.machine()) == ("Linux", "x86_64"), "probe requires Linux x86_64")
    require(args.probe is not None or args.action == "prepare", "select an MCP probe")
    evidence = runner.EVIDENCE / ("stack.json" if args.probe == "stdio" else "mcp.json")
    if args.action == "check":
        (check_stack if args.probe == "stdio" else check_clients)(json.loads(evidence.read_text()))
        return
    with tempfile.TemporaryDirectory(prefix="knotfox-mcp-") as directory:
        work = Path(directory)
        if args.action == "prepare":
            runner.CACHE.mkdir(parents=True, exist_ok=True)
            prepare_stack(work)
            if args.probe != "stdio":
                prepare_clients()
        elif args.probe == "clients":
            argv = runner.bwrap_args(runner.ROOT.parents[1], runner.CACHE,
                ["/usr/bin/env", "KNOTFOX_PHASE01_CACHE=/toolchain", "/usr/bin/python3", "-B",
                 "/snapshot/spikes/phase-01/protocol.py", "measure-clients"])
            result = runner.run(argv, cwd=work, timeout=240, limit=128 << 10)
            require(result.exit == 0 and result.status == "exited", "local HTTPS/client replay failed")
            report = json.loads(result.stdout)
            check_clients(report)
            runner.write_json(evidence, report)
        else:
            report = run_stack(work)
            check_stack(report)
            runner.write_json(evidence, report)


if __name__ == "__main__":
    try:
        if len(sys.argv) == 4 and sys.argv[1] == "trace":
            trace_stdio(*map(Path, sys.argv[2:]))
        elif len(sys.argv) == 5 and sys.argv[1] == "bridge":
            bridge_stdio(sys.argv[2], *map(Path, sys.argv[3:]))
        elif sys.argv[1:] == ["measure-clients-bridge-control"]:
            with tempfile.TemporaryDirectory(prefix="knotfox-mcp-") as scratch:
                report = run_clients(Path(scratch), direct_unavailable=True)
                check_clients(report)
                print(json.dumps(report))
        elif sys.argv[1:] == ["measure-clients"]:
            with tempfile.TemporaryDirectory(prefix="knotfox-mcp-") as scratch:
                print(json.dumps(run_clients(Path(scratch))))
        else:
            main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"MCP probe failed: {error}")
