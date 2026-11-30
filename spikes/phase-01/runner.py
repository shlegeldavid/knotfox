"""Run trusted local tools without inheriting the repository or host environment."""

from dataclasses import dataclass
import errno
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import resource
import selectors
import shutil
import signal
import socket
import subprocess
import tempfile
from time import monotonic


ROOT = Path(__file__).resolve().parent
CACHE = Path(os.environ.get("KNOTFOX_PHASE01_CACHE", f"/tmp/knotfox-phase01-{os.getuid()}")).resolve()
EVIDENCE = Path(os.environ.get("KNOTFOX_PHASE01_EVIDENCE", ROOT / "evidence")).resolve()


def sha256(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False
    ) as output:
        temp = Path(output.name)
        try:
            output.write(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
            output.close()
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


@dataclass
class RunResult:
    exit: int | None
    stdout: bytes
    stderr: bytes
    status: str


def run(argv, *, cwd, timeout=10, limit=128 * 1024, inputs=(), allowed=(), file_limit=None):
    """Bound both pipes and terminate the full process group on timeout or overflow."""
    if not argv or not Path(argv[0]).is_absolute():
        raise ValueError("The trusted executable path must be absolute")
    for name in inputs:
        path = Path(cwd) / name
        if (
            name not in allowed or path.parent != Path(cwd)
            or path.is_symlink() or not path.is_file() or path.stat().st_size == 0
        ):
            raise ValueError("The input must be an allowed nonempty regular file")
    with tempfile.TemporaryDirectory(prefix="knotfox-run-") as home:
        env = {"HOME": home, "TMPDIR": home, "LANG": "C.UTF-8", "PATH": "/usr/bin:/bin"}
        def limit_files():
            resource.setrlimit(resource.RLIMIT_FSIZE, (file_limit, file_limit))

        with subprocess.Popen(
            argv, cwd=cwd, env=env, start_new_session=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            preexec_fn=limit_files if file_limit is not None else None,
        ) as process, selectors.DefaultSelector() as selector:
            streams = {"stdout": bytearray(), "stderr": bytearray()}
            for name, data in streams.items():
                selector.register(getattr(process, name), selectors.EVENT_READ, data)
            deadline = monotonic() + timeout
            size = 0
            try:
                while selector.get_map():
                    events = selector.select(max(0, deadline - monotonic()))
                    if not events:
                        raise subprocess.TimeoutExpired(argv, timeout)
                    for key, _ in events:
                        chunk = os.read(key.fd, min(8192, limit - size + 1))
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        size += len(chunk)
                        if size > limit:
                            raise OverflowError
                        key.data.extend(chunk)
                exit_code = process.wait(timeout=max(0, deadline - monotonic()))
                status = "exited"
            except (OverflowError, subprocess.TimeoutExpired) as error:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
                exit_code = None
                status = "output_limit" if isinstance(error, OverflowError) else "timeout"
        return RunResult(exit_code, bytes(streams["stdout"]), bytes(streams["stderr"]), status)


def bwrap_recipe():
    return [
        "--unshare-user", "--unshare-net", "--unshare-pid", "--unshare-ipc",
        "--unshare-uts", "--die-with-parent", "--new-session",
        "--clearenv", "--setenv", "HOME", "/tmp/home", "--setenv", "TMPDIR", "/tmp",
        "--setenv", "LANG", "C.UTF-8", "--setenv", "PATH", "/usr/bin:/usr/sbin:/bin",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind-try", "/bin", "/bin", "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--dir", "/tmp/home",
        "--ro-bind", "{snapshot}", "/snapshot",
        "--ro-bind", "{toolchain}", "/toolchain",
        "--ro-bind", "{runner}", "/runner.py", "--chdir", "/tmp", "--",
    ]


def bwrap_args(snapshot, toolchain, argv):
    executable = shutil.which("bwrap")
    if not executable:
        raise ValueError("bubblewrap is unavailable")
    bindings = {
        "{snapshot}": str(snapshot), "{toolchain}": str(toolchain),
        "{runner}": str(Path(__file__).resolve()),
    }
    return [executable, *(bindings.get(arg, arg) for arg in bwrap_recipe()), *argv]


def run_isolated(argv, *, cwd, readonly=(), writable=(), **options):
    """Run an analyzer with a read-only snapshot and toolchain in a network namespace."""
    executable = shutil.which("bwrap")
    if not executable:
        raise ValueError("bubblewrap is unavailable")
    mounts = [(Path(cwd).resolve(), "--ro-bind"),
              (ROOT.resolve(), "--ro-bind"), (CACHE.resolve(), "--ro-bind")]
    mounts += [(Path(path).resolve(), "--ro-bind") for path in readonly]
    mounts += [(Path(path).resolve(), "--bind") for path in writable]
    if any(not path.exists() for path, _ in mounts):
        raise ValueError("A required sandbox mount is unavailable")
    parents = set()
    for path, _ in mounts:
        for parent in path.parents:
            if parent == Path("/"):
                break
            if parent not in (Path("/tmp"), Path("/usr"), Path("/bin"),
                              Path("/lib"), Path("/lib64")):
                parents.add(parent)
    args = [executable, "--unshare-user", "--unshare-net", "--unshare-pid", "--unshare-ipc",
            "--unshare-uts", "--die-with-parent", "--new-session", "--clearenv",
            "--setenv", "HOME", "/tmp/home", "--setenv", "TMPDIR", "/tmp",
            "--setenv", "LANG", "C.UTF-8", "--setenv", "PATH", "/usr/bin:/bin",
            "--ro-bind", "/usr", "/usr", "--ro-bind-try", "/bin", "/bin",
            "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
            "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--dir", "/tmp/home"]
    for parent in sorted(parents, key=lambda path: (len(path.parts), str(path))):
        args += ["--dir", str(parent)]
    for source, kind in mounts:
        args += [kind, str(source), str(source)]
    args += ["--chdir", str(Path(cwd).resolve()), "--", *map(str, argv)]
    return run(args, cwd=cwd, **options)


def recipe_sha256():
    return hashlib.sha256(json.dumps(bwrap_recipe(), separators=(",", ":")).encode()).hexdigest()


def loopback_only(interfaces, routes):
    if interfaces != ["lo"] or set(routes) != {"ipv4", "ipv6"}:
        return False
    for family, allowed in (("ipv4", "127.0.0.0/8"), ("ipv6", "::1/128")):
        for route in routes[family]:
            if route["interface"] != "lo" or route["destination"] == "default":
                return False
            if not ipaddress.ip_network(route["destination"], strict=False).subnet_of(
                ipaddress.ip_network(allowed)
            ):
                return False
    return True


def sandbox_controls():
    """Run in the same bwrap recipe and uid used for the Ruff child."""
    snapshot_file = Path("/snapshot/ruff_case.py")
    try:
        # Open the file writable without changing its contents if the mount is faulty.
        with snapshot_file.open("r+b"):
            write_errno = None
    except OSError as error:
        write_errno = errno.errorcode.get(error.errno)

    scratch = Path("/tmp/runner-canary")
    scratch.write_bytes(b"scratch-control")
    tmp_writable = scratch.read_bytes() == b"scratch-control"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(2)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        address = listener.getsockname()
        with socket.create_connection(address, timeout=2) as client:
            token = os.urandom(16)
            client.sendall(token)
            client.shutdown(socket.SHUT_WR)
            connection, _ = listener.accept()
            with connection, connection.makefile("rb") as exchange:
                loopback_exchange = exchange.read(17) == token

    interfaces = sorted(name for _, name in socket.if_nameindex())
    ip = shutil.which("ip")
    if not ip:
        raise RuntimeError("iproute2 is required to measure both route tables")
    routes = {}
    for family, option in (("ipv4", "-4"), ("ipv6", "-6")):
        native = subprocess.check_output([ip, option, "-j", "route", "show", "table", "all"])
        routes[family] = [
            {"interface": row.get("dev"), "destination": row.get("dst", "default")}
            for row in json.loads(native)
        ]
    return {
        "uid": os.getuid(), "interfaces": interfaces, "routes": routes,
        "snapshot_write_errno": write_errno, "tmp_write": tmp_writable,
        "loopback_exchange": loopback_exchange,
        "parent_env_hidden": "KNOTFOX_PARENT_CANARY" not in os.environ,
    }


if __name__ == "__main__":
    print(json.dumps(sandbox_controls()))
