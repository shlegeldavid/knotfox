"""Prepare approved dependencies separately from the offline Phase 2 commands."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[2]
SPIKE = ROOT / "spikes/phase-01"
sys.path.insert(0, str(SPIKE))
import protocol
import ruff_probe
import runner
import structural

sys.path.insert(0, str(ROOT / "toolchain"))
import prepare_phase04


TARGET = (ROOT / "target").resolve()
CARGO_HOME = TARGET / "phase02-cargo"
RUST_VERSION = protocol.RUST_STABLE
MSRV = protocol.RUST_MINIMUM
RUST_BIN_SHA256 = {
    RUST_VERSION: (
        "84d55d77232a921da96bcf2e1f78532ef5c5221803aae4448d9e220d48ebd808",
        "5073422953727c9427a76b7fce03aa9404da46315e5a1e4965389512a41e8db0",
    ),
    MSRV: (
        "77f14b761b02b47e6747473f556b3bc9f98f7e4525b7c3b8d74898ff816e4636",
        "103b60e1b1339968c1d74202ea1d45686037e82c4ea3e0569de24b18a1e6836a",
    ),
}


def toolchain_cache():
    return runner.CACHE


def ruff_binary():
    manifest = structural.read_json(SPIKE / "tools/ruff.json")
    return structural.verified(
        toolchain_cache() / "ruff" / manifest["archive_sha256"] / "ruff",
        manifest["binary_sha256"],
    )


def clone_assets():
    manifest = structural.read_json(SPIKE / "tools/clones.json")
    jscpd, adapter, receipt = structural.check_clone_cache(manifest)
    if (receipt["upstream_cargo_lock_sha256"] != manifest["adapter_source"]["cargo_lock_sha256"]
            or receipt["rust"] != manifest["rust"]["version"]):
        raise ValueError("Cpd build receipt disagrees with the pinned recipe")
    return [jscpd, adapter, adapter.with_name("adapter.json")]


def function_assets():
    manifest = structural.read_json(SPIKE / "tools/functions.json")
    return [*map(Path, structural.check_functions_cache(manifest)), ROOT / "toolchain/lizard_observer.py"]


def install_tools(destination):
    destination = Path(destination).absolute()
    assets = [ruff_binary(), *clone_assets(), *function_assets()]
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="knotfox-install-", dir=destination.parent) as directory:
        staged = Path(directory) / "tools"
        staged.mkdir(mode=0o700)
        for source in assets:
            shutil.copy2(source, staged / source.name)
            (staged / source.name).chmod(source.stat().st_mode & 0o700)
        prepare_phase04.stage_default(staged)
        # Rename publishes the bundle at once and refuses to replace a nonempty installation.
        staged.rename(destination)


def verify_tools(destination):
    return prepare_phase04.verify_default(Path(destination), *prepare_phase04.pins())


def cargo_paths(version):
    bin_dir = toolchain_cache() / f"rust-{version}" / "bin"
    paths = [bin_dir / "cargo", bin_dir / "rustc"]
    for path, digest in zip(paths, RUST_BIN_SHA256[version], strict=True):
        if not path.is_file():
            raise ValueError(f"missing {path.name} {version}, run env.py prepare")
        structural.verified(path, digest)
        result = subprocess.check_output(
            [path, "--version"], env={"PATH": "/usr/bin:/bin", "HOME": "/tmp", "LANG": "C"}, text=True,
        )
        if result.split()[1] != version:
            raise ValueError(f"unexpected {path.name} version, required {version}")
    return paths


def cargo_environment(version, target_dir):
    cargo, rustc = cargo_paths(version)
    home = TARGET / "phase02-home"
    home.mkdir(parents=True, exist_ok=True)
    environment = {
        "PATH": f"{cargo.parent}:/usr/bin:/bin",
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "CARGO_HOME": str(CARGO_HOME),
        "CARGO_NET_OFFLINE": "true",
        "CARGO_TARGET_DIR": str(target_dir.resolve()),
        "RUSTC": str(rustc),
    }
    if "TMPDIR" in os.environ:
        environment["TMPDIR"] = str(Path(os.environ["TMPDIR"]).resolve(strict=True))
    return cargo, environment


def registry_source():
    return toolchain_cache() / "protocol/cargo/registry"


def registry_packages():
    return (pkg for pkg in tomllib.loads((ROOT / "Cargo.lock").read_text())["package"] if "source" in pkg)


def verify_registry(registry):
    for package in registry_packages():
        if package["source"] != "registry+https://github.com/rust-lang/crates.io-index":
            raise ValueError("unexpected crate source in Cargo.lock")
        name = f"{package['name']}-{package['version']}.crate"
        matches = list((registry / "cache").glob(f"*/{name}"))
        if len(matches) != 1:
            raise ValueError(f"missing or ambiguous {name}, run env.py prepare")
        with matches[0].open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != package["checksum"]:
                raise ValueError(f"checksum mismatch for {name}")


def sync_registry():
    source = registry_source()
    verify_registry(source)
    dest = CARGO_HOME / "registry"
    shutil.copytree(source / "index", dest / "index", dirs_exist_ok=True)
    for package in registry_packages():
        name = f"{package['name']}-{package['version']}.crate"
        (archive,) = (source / "cache").glob(f"*/{name}")
        target = dest / archive.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(archive, target)
    verify_registry(dest)


def prepare():
    with tempfile.TemporaryDirectory(prefix="knotfox-phase02-prepare-") as work:
        for version in (RUST_VERSION, MSRV):
            with tempfile.TemporaryDirectory(dir=work) as scratch:
                structural.rust_prefix({"rust": protocol.rust_manifest(version)}, Path(scratch))
        ruff_probe.prepare(structural.read_json(SPIKE / "tools/ruff.json"))
        structural.prepare_clones(structural.read_json(SPIKE / "tools/clones.json"))
        structural.prepare_functions(structural.read_json(SPIKE / "tools/functions.json"))
        if any(not list((registry_source() / "cache").glob(f"*/{pkg['name']}-{pkg['version']}.crate"))
               for pkg in registry_packages()):
            executable, environment = cargo_environment(RUST_VERSION, Path(work) / "target")
            environment["CARGO_HOME"] = str(registry_source().parent)
            environment["CARGO_NET_OFFLINE"] = "false"
            result = subprocess.run([executable, "fetch", "--locked"], cwd=ROOT, env=environment,
                                    check=False, timeout=180)
            if result.returncode:
                raise ValueError("could not prepare the Phase 1 crate cache")
    ruff_binary()
    clone_assets()
    function_assets()
    sync_registry()
    prepare_phase04.prepare_default(*prepare_phase04.pins())


def cargo(args, *, version=RUST_VERSION, target_dir=TARGET):
    verify_registry(CARGO_HOME / "registry")
    executable, environment = cargo_environment(version, target_dir)
    return subprocess.run([executable, *args], cwd=ROOT, env=environment, check=False).returncode


def fixture_build(target_dir):
    target_dir = Path(target_dir).resolve()
    if target_dir == TARGET:
        raise ValueError("fixture binary needs a separate target directory")
    if cargo(["build", "--offline", "--locked", "--bin", "qtk", "--features", "phase02-fixture"],
             target_dir=target_dir):
        raise ValueError("fixture build failed")
    binary = target_dir / "debug/qtk"
    if not binary.is_file():
        raise ValueError("fixture binary missing")
    return binary


def selftest():
    ruff_binary()
    clone_assets()
    function_assets()
    cargo_paths(MSRV)
    verify_registry(CARGO_HOME / "registry")
    executable, environment = cargo_environment(RUST_VERSION, TARGET)
    probe = (
        "import socket, subprocess, sys; "
        "assert [name for _, name in socket.if_nameindex()] == ['lo']; "
        "subprocess.run([sys.argv[1], 'metadata', '--no-deps', '--offline', '--locked', "
        "'--format-version', '1'], stdout=subprocess.DEVNULL, check=True)"
    )
    subprocess.run([
        "/usr/bin/bwrap", "--unshare-user", "--unshare-pid", "--unshare-net", "--die-with-parent",
        "--ro-bind", "/usr", "/usr", "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64", "--dev", "/dev", "--proc", "/proc",
        "--ro-bind", ROOT, ROOT, "--ro-bind", toolchain_cache(), toolchain_cache(), "--chdir", ROOT,
        "/usr/bin/python3", "-B", "-c", probe, executable,
    ], env=environment, check=True)
    print("Phase 2: Rust 1.100.0/1.94.0, locked registry, pinned analyzers, loopback-only build probe")


def main(args):
    match args:
        case ["prepare"]:
            prepare()
        case ["cargo", "--msrv", *command]:
            return cargo(command, version=MSRV, target_dir=TARGET / "phase02-msrv")
        case ["cargo", *command]:
            return cargo(command)
        case ["fixture-build", target_dir]:
            print(fixture_build(target_dir))
        case ["install-tools", destination]:
            install_tools(destination)
        case ["selftest"]:
            selftest()
        case _:
            raise ValueError("usage: env.py prepare | cargo [--msrv] ARGS | fixture-build DIR | install-tools DIR | selftest")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Phase 2 preparation failed: {error}")
