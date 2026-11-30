"""Acquire and install the pinned Linux x86_64 analyzer toolchain."""

import argparse
import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlparse


ROOT = Path(__file__).resolve().parents[1]
SPIKE = ROOT / "spikes/phase-01"
MANIFEST = ROOT / "toolchain/phase04.json"
sys.path.insert(0, str(SPIKE))
import baseline
import structural


def checked(path, expected):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing regular artifact: {path.name}")
    with path.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != expected:
            raise ValueError(f"checksum mismatch: {path.name}")
    return path


def pins():
    manifest = baseline.load(MANIFEST)
    baseline.platform_check(manifest)
    documents = {
        name: baseline.load(checked(SPIKE / name, sha))
        for name, sha in manifest["phase01_pins"].items()
    }
    return manifest, documents


@contextmanager
def publish(destination):
    destination = Path(destination).absolute()
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if destination.is_symlink() or destination.exists():
        raise ValueError(f"installation already exists: {destination.name}")
    with tempfile.TemporaryDirectory(prefix="knotfox-prepare-", dir=destination.parent) as scratch:
        stage = Path(scratch) / "ready"
        stage.mkdir(mode=0o700)
        yield stage
        stage.rename(destination)


def copy(source, destination, mode=0o444):
    shutil.copyfile(source, destination)
    destination.chmod(mode)


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def binary_pins(documents):
    security = documents["fixtures/security.json"]["artifacts"]
    return {**documents["fixtures/baseline.json"]["artifacts"], "gitleaks": security["gitleaks"]}


def node_cache(node):
    return baseline.CACHE / "phase04" / f"node-{node['asset_sha256']}"


def javascript_cache(manifest):
    return baseline.CACHE / "phase04" / f"js-{manifest['javascript']['tree_sha256']}"


def tree_digest(root):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("missing JavaScript dependency tree")
    entries = []
    for directory, directories, files in os.walk(root, followlinks=False):
        for name in directories + files:
            path = Path(directory) / name
            mode = path.lstat().st_mode
            relative = str(path.relative_to(root))
            if stat.S_ISLNK(mode):
                value = os.readlink(path)
                if not path.resolve().is_relative_to(root.resolve()):
                    raise ValueError("JavaScript dependency link escapes the bundle")
                kind = "link"
            elif stat.S_ISDIR(mode):
                kind, value = "dir", ""
            elif stat.S_ISREG(mode):
                kind, value = "file", baseline.runner.sha256(path)
            else:
                raise ValueError("unexpected JavaScript dependency entry")
            entries.append([relative, kind, value])
    canonical = json.dumps(sorted(entries), ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def verify_javascript(bundle, manifest):
    lock = manifest["phase01_pins"]["tools/package-lock.json"]
    checked(bundle / "package-lock.json", lock)
    checked(bundle / "package.json", manifest["phase01_pins"]["tools/package.json"])
    expected = manifest["javascript"]["tree_sha256"]
    if tree_digest(bundle / "node_modules") != expected:
        raise ValueError("JavaScript dependency tree differs from the pinned installation")
    for name, record in manifest["javascript_notices"].items():
        checked(bundle / "license-sources" / name, record["sha256"])


def prepare_default(manifest, documents):
    node = manifest["node"]
    location = node_cache(node)
    if not location.exists():
        with publish(location) as stage:
            archive = baseline.download(node["asset_url"], stage / "archive.tar.xz",
                                        node["asset_sha256"], 80 << 20)
            prefix = f"node-v{node['version']}-linux-x64"
            baseline.extract_member(archive, f"{prefix}/bin/node", stage / "node", 160 << 20)
            baseline.extract_member(archive, f"{prefix}/LICENSE", stage / "LICENSE", 1 << 20)
            checked(stage / "node", node["binary_sha256"]).chmod(0o555)
            checked(stage / "LICENSE", node["license_sha256"]).chmod(0o444)
            archive.unlink()
    checked(location / "node", node["binary_sha256"])
    checked(location / "LICENSE", node["license_sha256"])
    for name, artifact in binary_pins(documents).items():
        baseline.prepare_binary(name, artifact)

    javascript = javascript_cache(manifest)
    if not javascript.exists():
        lock = manifest["phase01_pins"]["tools/package-lock.json"]
        earlier = baseline.CACHE / "typescript" / f"linux-x64-node{node['version']}-{lock}"
        with publish(javascript) as stage:
            if earlier.is_dir():
                verify_javascript(earlier, manifest)
                copy_javascript(earlier, stage, manifest)
            else:
                acquire_javascript(location / "node", stage, manifest)
            verify_javascript(stage, manifest)
    verify_javascript(javascript, manifest)


def acquire_javascript(node, stage, manifest):
    npm = manifest["npm"]
    with tempfile.TemporaryDirectory(prefix="knotfox-npm-", dir=stage.parent) as scratch:
        work = Path(scratch)
        archive = baseline.download(npm["asset_url"], work / "npm.tgz", npm["asset_sha256"], 12 << 20)
        with archive.open("rb") as source:
            actual = base64.b64encode(hashlib.file_digest(source, "sha512").digest()).decode()
        if npm["integrity"] != f"sha512-{actual}":
            raise ValueError("npm registry integrity mismatch")
        with tarfile.open(archive, "r:gz") as compressed:
            compressed.extractall(work, filter="data")
        for name in ("package.json", "package-lock.json"):
            copy(SPIKE / "tools" / name, stage / name)
        user_config = work / "user.npmrc"
        global_config = work / "global.npmrc"
        user_config.touch()
        global_config.touch()
        flags = ["ci", "--ignore-scripts", "--no-audit", "--no-fund", "--registry=https://registry.npmjs.org/"]
        subprocess.run(
            [node, work / "package/bin/npm-cli.js", *flags, "--cache", work / "cache"],
            cwd=stage, env={"PATH": "/usr/bin:/bin", "HOME": str(work), "LANG": "C.UTF-8",
                            "NPM_CONFIG_USERCONFIG": str(user_config),
                            "NPM_CONFIG_GLOBALCONFIG": str(global_config)},
            check=True, timeout=150, stdout=subprocess.DEVNULL,
        )
    notices = stage / "license-sources"
    notices.mkdir()
    for name, record in manifest["javascript_notices"].items():
        baseline.download(record["url"], notices / name, record["sha256"], 64 << 10)


def copy_javascript(source, target, manifest):
    for name in ("package.json", "package-lock.json"):
        copy(source / name, target / name)
    shutil.copytree(source / "node_modules", target / "node_modules", symlinks=True)
    notices = target / "license-sources"
    notices.mkdir()
    for name in manifest["javascript_notices"]:
        copy(source / "license-sources" / name, notices / name)


def stage_default(destination):
    """Add Phase 4 tooling to the caller's unpublished owner installation."""
    manifest, documents = pins()
    node = manifest["node"]
    location = node_cache(node)
    javascript = javascript_cache(manifest)
    verify_javascript(javascript, manifest)
    copy_javascript(javascript, destination, manifest)
    # The owner needs to replace the bundle. Analysis receives a read-only mount.
    for name in ("node_modules", "license-sources"):
        for directory, _, _ in os.walk(destination / name, followlinks=False):
            Path(directory).chmod(0o700)
    copy(checked(location / "node", node["binary_sha256"]), destination / "node", 0o555)
    notices = destination / "phase04-notices"
    notices.mkdir()
    copy(checked(location / "LICENSE", node["license_sha256"]), notices / "Node-LICENSE")
    for name, artifact in binary_pins(documents).items():
        source = baseline.checked_binary(name, artifact)
        copy(source, destination / name, 0o555)
        for license in artifact["licenses"]:
            copy(source.parent / license["path"], notices / f"{name}-{license['path']}")
        (notices / f"{name}.json").write_bytes(json_bytes(artifact))
    copy(MANIFEST, notices / "phase04.json")
    return verify_default(destination, manifest, documents)


def verify_default(destination, manifest, documents):
    node = manifest["node"]
    verify_javascript(destination, manifest)
    checked(destination / "node", node["binary_sha256"])
    notices = destination / "phase04-notices"
    checked(notices / "Node-LICENSE", node["license_sha256"])
    checked(notices / "phase04.json", baseline.runner.sha256(MANIFEST))
    tools = {"node": {"version": node["version"], "sha256": node["binary_sha256"]}}
    for name, artifact in binary_pins(documents).items():
        sha = artifact["binary_sha256"]
        checked(destination / name, sha)
        checked(notices / f"{name}.json", hashlib.sha256(json_bytes(artifact)).hexdigest())
        for license in artifact["licenses"]:
            checked(notices / f"{name}-{license['path']}", license["sha256"])
        tools[name] = {"version": artifact["version"], "sha256": sha}
    tree = manifest["javascript"]["tree_sha256"]
    for name, version in manifest["javascript"].items():
        if name != "tree_sha256":
            tools[name] = {"version": version, "tree_sha256": tree}
    for name in ("ruff", "clones"):
        artifact = documents[f"tools/{name}.json"]
        binary = "jscpd" if name == "clones" else name
        sha = artifact["binary_sha256"]
        checked(destination / binary, sha)
        tools[binary] = {"version": artifact["version"], "sha256": sha}
    functions = documents["tools/functions.json"]
    wheels = {}
    for artifact in functions["wheelhouse"]:
        checked(destination / artifact["file"], artifact["sha256"])
        wheels[artifact["package"]] = artifact["sha256"]
    tools["lizard"] = {"version": functions["version"], "wheel_sha256": wheels}
    receipt = baseline.load(destination / "adapter.json")
    expected = hashlib.sha256(structural.CPD_ADAPTER.encode()).hexdigest()
    clones = documents["tools/clones.json"]
    if (receipt["source_sha256"] != expected
            or receipt["upstream_cargo_lock_sha256"] != clones["adapter_source"]["cargo_lock_sha256"]
            or receipt["rust"] != clones["rust"]["version"]):
        raise ValueError("Cpd adapter receipt disagrees with the pinned recipe")
    checked(destination / "knotfox_lines", receipt["sha256"])
    tools["knotfox_lines"] = {"sha256": receipt["sha256"], "source_sha256": expected}
    observer = baseline.runner.sha256(ROOT / "toolchain/lizard_observer.py")
    checked(destination / "lizard_observer.py", observer)
    tools["lizard"]["observer_sha256"] = observer
    return {"platform": manifest["platform"], "tools": tools, "security_data": {"status": "disabled"}}


def security_pins(documents, owner_pins=None):
    fixture = documents["fixtures/security.json"]
    bundles = fixture["trivy"]["bundles"]
    if owner_pins is not None:
        if owner_pins.is_symlink() or not owner_pins.is_file() or owner_pins.stat().st_size > 32 << 10:
            raise ValueError("security pins must be a small regular owner file")
        overrides = baseline.load(owner_pins)
        if not isinstance(overrides, dict) or not overrides or not set(overrides) <= bundles.keys():
            raise ValueError("security pins must contain db and/or checks records")
        bundles = bundles | overrides
    for name, bundle in bundles.items():
        validate_bundle(name, bundle)
    return fixture["artifacts"]["trivy"], bundles


def validate_bundle(name, bundle):
    repository, media_type, max_size, license_paths = {
        "db": ("aquasecurity/trivy-db", "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip",
               512 << 20, {"LICENSE", "NOTICE"}),
        "checks": ("aquasecurity/trivy-checks", "application/vnd.cncf.openpolicyagent.layer.v1.tar+gzip",
                   32 << 20, {"LICENSE"}),
    }[name]
    fields = {"repository", "manifest_sha256", "layer_sha256", "layer_bytes",
              "media_type", "created_at", "licenses"}
    fields |= {"schema_version", "updated_at", "members"} if name == "db" else {"version", "revision"}
    if not isinstance(bundle, dict) or not fields <= bundle.keys() or not bundle.keys() <= fields | {"distribution"}:
        raise ValueError(f"{name} bundle pin fields do not match the OCI receipt schema")
    if bundle["repository"] != repository or bundle["media_type"] != media_type:
        raise ValueError(f"{name} requires the official OCI repository and layer type")
    if type(bundle["layer_bytes"]) is not int or not 0 < bundle["layer_bytes"] <= max_size:
        raise ValueError(f"{name} OCI layer exceeds installed bounds")
    for field in ("created_at", "updated_at") if name == "db" else ("created_at",):
        date = bundle[field]
        if not isinstance(date, str) or not date.endswith("Z") or not 20 <= len(date) <= 35:
            raise ValueError(f"{name} needs a bounded UTC timestamp")
        parse_time(date)
    digests = [bundle["manifest_sha256"], bundle["layer_sha256"]]
    if name == "db":
        members = bundle["members"]
        if (bundle["schema_version"] != 2 or not isinstance(members, dict)
                or members.keys() != {"metadata.json", "trivy.db"}):
            raise ValueError("db requires the Trivy 2 database and metadata members")
        digests.extend(members.values())
    elif "members" in bundle:
        raise ValueError("the checks bundle is an OCI archive, not database members")
    license_records = bundle["licenses"]
    if (not isinstance(license_records, list) or len(license_records) != len(license_paths)
            or any(not isinstance(record, dict) or record.keys() != {"path", "sha256", "spdx", "url"}
                   for record in license_records)
            or not all(isinstance(record["path"], str) and isinstance(record["url"], str)
                       for record in license_records)
            or {record["path"] for record in license_records} != license_paths):
        raise ValueError(f"{name} requires exact license and notice filenames")
    for record in license_records:
        url = urlparse(record["url"])
        parts = url.path.strip("/").split("/")
        if (url.scheme != "https" or url.netloc != "raw.githubusercontent.com" or url.query or url.fragment
                or len(parts) != 4 or "/".join(parts[:2]) != repository or parts[3] != record["path"]
                or len(parts[2]) != 40 or any(char not in "0123456789abcdef" for char in parts[2])):
            raise ValueError(f"{name} license URL must refer to an exact upstream commit")
        digests.append(record["sha256"])
    if any(not isinstance(digest, str) or len(digest) != 64
           or any(char not in "0123456789abcdef" for char in digest) for digest in digests):
        raise ValueError(f"{name} requires exact lowercase SHA-256 pins")


def dataset_descriptor(bundle):
    timestamp = bundle.get("updated_at", bundle["created_at"])
    since_epoch = parse_time(timestamp) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    milliseconds = (since_epoch // timedelta(microseconds=1) + 999) // 1000
    members = bundle.get("members", {})
    return json_bytes({
        "manifest_sha256": bundle["manifest_sha256"],
        "layer_sha256": bundle["layer_sha256"],
        "as_of": timestamp,
        "valid_from_ms": milliseconds,
        "db_file_sha256": members.get("trivy.db"),
        "db_metadata_sha256": members.get("metadata.json"),
    })


def prepare_security(documents, owner_pins=None):
    artifact, bundles = security_pins(documents, owner_pins)
    baseline.prepare_binary("trivy", artifact)
    for bundle in bundles.values():
        baseline.prepare_bundle(bundle)


def install_security(destination, manifest, documents, owner_pins=None):
    artifact, bundles = security_pins(documents, owner_pins)
    with publish(destination) as stage:
        binary = baseline.checked_binary("trivy", artifact)
        copy(binary, stage / "trivy", 0o555)
        notices = stage / "notices"
        notices.mkdir()
        for record in artifact["licenses"]:
            copy(binary.parent / record["path"], notices / record["path"])
        for name, bundle in bundles.items():
            source = baseline.checked_bundle(bundle)
            target = stage / "bundles" / name
            target.mkdir(mode=0o700, parents=True)
            for filename in ("manifest.json", "layer.tar.gz", *(record["path"] for record in bundle["licenses"])):
                copy(source / filename, target / filename)
            if members := bundle.get("members"):
                (target / "db").mkdir(mode=0o700)
                for filename in members:
                    copy(source / "db" / filename, target / "db" / filename)
            (target / "dataset.json").write_bytes(dataset_descriptor(bundle))
            (target / "dataset.json").chmod(0o444)
        (stage / "provenance.json").write_bytes(
            json_bytes({"trivy": artifact, "bundles": bundles, **manifest["security_data"]})
        )
        evidence = verify_security(stage, manifest, documents, datetime.now(timezone.utc), owner_pins)
    return evidence


def parse_time(value):
    result = datetime.fromisoformat(value)
    if result.tzinfo is None:
        raise ValueError("timestamp must include a time zone")
    return result


def verify_security(destination, manifest, documents, at, owner_pins=None):
    artifact, bundles = security_pins(documents, owner_pins)
    checked(destination / "trivy", artifact["binary_sha256"])
    for record in artifact["licenses"]:
        checked(destination / "notices" / record["path"], record["sha256"])
    settings = manifest["security_data"]
    provenance = json_bytes({"trivy": artifact, "bundles": bundles, **settings})
    checked(destination / "provenance.json", hashlib.sha256(provenance).hexdigest())
    policy = settings["freshness_policy"]
    fixture_bundles = documents["fixtures/security.json"]["trivy"]["bundles"]
    observed = {}
    for name, bundle in bundles.items():
        try:
            path = destination / "bundles" / name
            receipt = path / "dataset.json"
            descriptor = dataset_descriptor(bundle)
            if receipt.exists() or receipt.is_symlink() or descriptor != dataset_descriptor(fixture_bundles[name]):
                checked(receipt, hashlib.sha256(descriptor).hexdigest())
            if members := bundle.get("members"):
                db = path / "db"
                if db.is_symlink() or {entry.name for entry in db.iterdir()} != set(members):
                    raise ValueError("unexpected files in the verified database directory")
            baseline.checked_bundle(bundle, path)
        except (OSError, ValueError, KeyError) as error:
            raise ValueError(f"{name} bundle unavailable: {error}") from error
        as_of = parse_time(bundle.get("updated_at", bundle["created_at"]))
        expires = as_of + timedelta(seconds=policy[f"{name}_max_age_seconds"])
        observed[name] = {
            **bundle,
            "manifest_url": f"https://ghcr.io/v2/{bundle['repository']}/manifests/sha256:{bundle['manifest_sha256']}",
            "layer_url": f"https://ghcr.io/v2/{bundle['repository']}/blobs/sha256:{bundle['layer_sha256']}",
            "as_of": as_of.isoformat(),
            "expires_at": expires.isoformat(),
            "status": "verified" if as_of <= at < expires else "outside_validity",
        }
    return {
        **settings,
        "status": "verified" if all(record["status"] == "verified" for record in observed.values())
        else "outside_validity",
        "trivy": {"version": artifact["version"], "sha256": artifact["binary_sha256"]},
        "evaluated_at": at.isoformat(),
        "bundles": observed,
    }


def selftest(manifest, documents):
    with tempfile.TemporaryDirectory(prefix="knotfox-security-") as directory:
        work = Path(directory)
        security = work / "security"
        install_security(security, manifest, documents)
        fixture = documents["fixtures/security.json"]["trivy"]
        binary = security / "trivy"
        outcomes = {}
        for kind, bundle in (("dependency", "db"), ("iac", "checks"), ("dependency", None)):
            case = kind if bundle else "missing-db"
            data = security / "bundles" / bundle if bundle else None
            result = baseline.run_trivy_case(binary, fixture, kind, work / case, data)
            outcomes[case] = result["status"]
        if outcomes != {"dependency": "clean", "iac": "finding", "missing-db": "optional/unavailable"}:
            raise ValueError("unexpected security fixture outcomes")
        _, bundles = security_pins(documents)
        for name, bundle in bundles.items():
            as_of = parse_time(bundle.get("updated_at", bundle["created_at"]))
            policy = manifest["security_data"]["freshness_policy"]
            expires = as_of + timedelta(seconds=policy[f"{name}_max_age_seconds"])
            before = verify_security(security, manifest, documents, expires - timedelta(seconds=1))
            after = verify_security(security, manifest, documents, expires)
            if (before["bundles"][name]["status"] != "verified"
                    or after["bundles"][name]["status"] != "outside_validity"
                    or before["bundles"][name]["manifest_sha256"] != after["bundles"][name]["manifest_sha256"]):
                raise ValueError(f"{name} validity boundary did not match the policy")
        corrupted = security / "bundles/db/db/trivy.db"
        corrupted.unlink()
        corrupted.write_bytes(b"invalid database fixture")
        try:
            verify_security(security, manifest, documents, datetime.now(timezone.utc))
        except ValueError as error:
            if not str(error).startswith("db bundle unavailable:"):
                raise
        else:
            raise ValueError("altered database passed verification")
        print(json.dumps(outcomes, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("prepare", help="acquire the default CLI, npm tree and legacy analyzer assets")
    install = commands.add_parser("install", help="install from a prepared cache without network access")
    install.add_argument("destination", type=Path)
    verify = commands.add_parser("verify", help="verify an installed bundle without network access")
    verify.add_argument("destination", type=Path, nargs="?")
    verify.add_argument("--selftest", action="store_true", help="verify real offline Trivy fixtures")
    security_prepare = commands.add_parser("prepare-security", help="acquire the opt-in Trivy CLI and both pinned OCI bundles")
    security_install = commands.add_parser("install-security", help="install opt-in data from the prepared cache")
    security_install.add_argument("destination", type=Path)
    security_verify = commands.add_parser("verify-security", help="verify the separately provisioned owner bundle")
    security_verify.add_argument("destination", type=Path)
    security_verify.add_argument("--at", type=parse_time, help="check validity at the stated ISO timestamp")
    for command in (security_prepare, security_install, security_verify):
        command.add_argument("--pins", type=Path, help="owner-reviewed JSON with exact replacement OCI bundle pins")
    args = parser.parse_args()
    manifest, documents = pins()
    if args.command in {"prepare", "install"}:
        sys.path.insert(0, str(ROOT / "tests/phase02"))
        import env
    if args.command == "prepare":
        env.prepare()
    elif args.command == "install":
        env.install_tools(args.destination)
    elif args.command == "prepare-security":
        prepare_security(documents, args.pins)
    elif args.command == "install-security":
        print(json.dumps(install_security(args.destination, manifest, documents, args.pins), sort_keys=True))
    elif args.command == "verify-security":
        at = args.at if args.at is not None else datetime.now(timezone.utc)
        evidence = verify_security(args.destination, manifest, documents, at, args.pins)
        print(json.dumps(evidence, sort_keys=True))
        return int(evidence["status"] != "verified")
    elif args.selftest and args.destination is None:
        selftest(manifest, documents)
    elif not args.selftest and args.destination is not None:
        print(json.dumps(verify_default(args.destination, manifest, documents), sort_keys=True))
    else:
        verify.error("specify the destination or --selftest")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"Phase 4 toolchain preparation failed: {error}")
