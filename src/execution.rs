//! Bounded Linux subprocess execution and private staging.

use crate::{Error, Result, fixture, random_id};
use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder, File},
    io::{self, Read},
    os::{
        fd::{AsRawFd, RawFd},
        unix::{
            fs::{DirBuilderExt, MetadataExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

pub(crate) const MAX_OUTPUT: usize = 8 * 1024 * 1024;
pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) const MAX_SANDBOX_TMP: u64 = 16 * 1024 * 1024;
pub(crate) const MAX_USER_PROCESSES: u64 = 1024;
pub(crate) const BLOCK_GIT_HOOKS: &str = "core.hooksPath=/dev/null";
const TERMINATION_GRACE: Duration = Duration::from_millis(50);

pub(crate) fn ensure_private_directory(path: &Path) -> Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(Error("state_unavailable")),
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| Error("state_unavailable"))?;
    if !metadata.is_dir()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(Error("state_not_private"));
    }
    Ok(())
}

pub(crate) struct Scratch(PathBuf);

impl Scratch {
    pub(crate) fn new(state_dir: &Path) -> Result<Self> {
        let path = state_dir.join(format!("scratch-{}", random_id()?));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| Error("scratch_unavailable"))?;
        Ok(Self(path))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn sandbox() -> Command {
    sandbox_command(false)
}

pub(crate) fn git_sandbox() -> Command {
    sandbox_command(true)
}

fn sandbox_command(network: bool) -> Command {
    let mut command = Command::new("/usr/bin/bwrap");
    if !network {
        command.arg("--unshare-net");
    }
    command
        .env_clear()
        .args([
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--disable-userns",
            "--die-with-parent",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--setenv",
            "HOME",
            "/tmp/home",
            "--setenv",
            "LANG",
            "C",
            "--setenv",
            "TMPDIR",
            "/tmp",
            "--setenv",
            "PATH",
            "/usr/bin",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--size",
        ])
        .arg(MAX_SANDBOX_TMP.to_string())
        .args(["--tmpfs", "/tmp", "--dir", "/tmp/home"]);
    command
}

pub(crate) fn probe_boundary(state: &Path, stop: &AtomicBool) -> Result<()> {
    const SHELL: &str = "/usr/bin/sh";
    const CHECK: &str = r#"
test -r /probe && ( : >> /probe ) 2>/dev/null && exit 1
test -r /probe && test "${HOME-}" = /tmp/home || exit 1
{
    read -r header && read -r header || exit 1
    read -r interface remaining && test "$interface" = lo: || exit 1
    if read -r interface remaining; then exit 1; fi
} </proc/net/dev
"#;
    let scratch = Scratch::new(state)?;
    let probe = scratch.path().join("probe");
    File::create_new(&probe).map_err(|_| Error("scratch_unavailable"))?;
    let mut command = sandbox();
    mount_runtime(&mut command, &[Path::new(SHELL)], stop)?;
    command
        .args(["--ro-bind", SHELL, SHELL, "--ro-bind"])
        .arg(probe)
        .args(["/probe", "--", SHELL, "-c", CHECK]);
    let output = bounded_output(
        command,
        &[],
        stop,
        DEFAULT_TIMEOUT,
        64 * 1024,
        MAX_OUTPUT as u64,
        None,
    )
    .map_err(|error| {
        if error.0 == "cancelled" {
            error
        } else {
            Error("boundary_unavailable")
        }
    })?;
    if !output.status.success() {
        return Err(Error("boundary_unavailable"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct CgroupLimits {
    pids: u64,
    memory_bytes: Option<u64>,
}

pub(crate) fn cgroup_limits() -> Result<CgroupLimits> {
    let group = fs::read_to_string("/proc/self/cgroup").map_err(|_| Error("boundary_unavailable"))?;
    let group = group.lines().find_map(|line| line.strip_prefix("0::")).ok_or(Error("boundary_unavailable"))?;
    let path = Path::new(group);
    if !path.is_absolute() || path.components().any(|part| matches!(part, std::path::Component::ParentDir)) {
        return Err(Error("boundary_unavailable"));
    }
    let root = Path::new("/sys/fs/cgroup");
    let ceiling = |name: &str| path.ancestors().filter_map(|parent| {
        let relative = parent.strip_prefix("/").ok()?;
        fs::read_to_string(root.join(relative).join(name)).ok()?.trim().parse::<u64>().ok()
    }).min();
    Ok(CgroupLimits { pids: ceiling("pids.max").filter(|&value| value > 0).ok_or(Error("boundary_unavailable"))?,
        memory_bytes: ceiling("memory.max") })
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct ForkBoundaryChecks {
    read_only: bool,
    offline: bool,
    hooks_blocked: bool,
    cpu_seconds: u64,
    file_bytes: u64,
    processes: u64,
    cgroup: CgroupLimits,
}

impl ForkBoundaryChecks {
    pub(crate) fn valid(&self) -> bool {
        self.read_only && self.offline && self.hooks_blocked
            && (1..=DEFAULT_TIMEOUT.as_secs()).contains(&self.cpu_seconds)
            && (1..=MAX_OUTPUT as u64).contains(&self.file_bytes)
            && (1..=MAX_USER_PROCESSES).contains(&self.processes)
            && cgroup_limits().is_ok_and(|current| current == self.cgroup)
    }
}

pub(crate) fn probe_fork_boundary(state: &Path, stop: &AtomicBool) -> Result<ForkBoundaryChecks> {
    const GIT: &str = "/usr/bin/git";
    const READLINK: &str = "/usr/bin/readlink";
    const SHELL: &str = "/usr/bin/sh";
    const CHECK: &str = r#"
set -eu
test -r /probe
if ( : >> /probe ) 2>/dev/null; then exit 1; fi
test "$HOME" = /tmp/home && test -z "${GITHUB_TOKEN-}${SSH_AUTH_SOCK-}"
test "$(readlink /proc/self/ns/pid)" != "$2"
{
    read -r header && read -r header
    read -r interface remaining && test "$interface" = lo:
    if read -r interface remaining; then exit 1; fi
} </proc/net/dev
git init --quiet --bare --template= /tmp/repo
git --git-dir=/tmp/repo config core.hooksPath "$HOME/hooks"
object="$(printf 'fixture\n' | git --git-dir=/tmp/repo hash-object -w --stdin)"
git --git-dir=/tmp/repo -c "$1" update-ref refs/tags/probe "$object"
test ! -e /tmp/hook-ran
git --git-dir=/tmp/repo update-ref refs/tags/control "$object"
test -f /tmp/hook-ran
while IFS= read -r line; do printf '%s\n' "$line"; done < "/proc/$$/limits"
"#;
    const HOOK: &[u8] = b"#!/usr/bin/sh\n: > /tmp/hook-ran\n";
    let scratch = Scratch::new(state)?;
    let probe = scratch.path().join("reference-transaction");
    fs::write(&probe, HOOK).map_err(|_| Error("boundary_unavailable"))?;
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o700)).map_err(|_| Error("boundary_unavailable"))?;
    let mut command = sandbox();
    let outer_pid = fs::read_link("/proc/self/ns/pid").map_err(|_| Error("boundary_unavailable"))?;
    mount_runtime(&mut command, &[Path::new(SHELL), Path::new(GIT), Path::new(READLINK)], stop)?;
    command.args(["--ro-bind", SHELL, SHELL, "--ro-bind", GIT, GIT, "--ro-bind", READLINK, READLINK, "--ro-bind"])
        .arg(&probe).args(["/probe", "--ro-bind"]).arg(&probe)
        .args(["/tmp/home/hooks/reference-transaction", "--", SHELL, "-c", CHECK, "boundary-probe", BLOCK_GIT_HOOKS])
        .arg(outer_pid);
    let output = run_probe(command, stop).map_err(|_| Error("boundary_unavailable"))?;
    if !output.status.success() {
        return Err(Error("boundary_unavailable"));
    }
    let limits = std::str::from_utf8(&output.stdout).map_err(|_| Error("boundary_unavailable"))?;
    let hard_limit = |name: &str| limits.lines().find_map(|line| {
        line.strip_prefix(name)?.split_whitespace().nth(1)?.parse().ok()
    }).ok_or(Error("boundary_unavailable"));
    let verified = ForkBoundaryChecks { read_only: true, offline: true, hooks_blocked: true,
        cpu_seconds: hard_limit("Max cpu time")?, file_bytes: hard_limit("Max file size")?,
        processes: hard_limit("Max processes")?, cgroup: cgroup_limits()? };
    if verified.valid() { Ok(verified) } else { Err(Error("boundary_unavailable")) }
}

pub(crate) fn bind_fd(command: &mut Command, file: &File, target: impl AsRef<Path>) {
    command
        .arg("--ro-bind-fd")
        .arg(file.as_raw_fd().to_string())
        .arg(target.as_ref());
}

pub(crate) fn mount_runtime(
    command: &mut Command,
    executables: &[&Path],
    stop: &AtomicBool,
) -> Result<()> {
    mount_runtime_inner(command, executables, stop, None)
}

pub(crate) fn mount_runtime_before(
    command: &mut Command,
    executables: &[&Path],
    stop: &AtomicBool,
    deadline: Instant,
) -> Result<()> {
    mount_runtime_inner(command, executables, stop, Some(deadline))
}

fn mount_runtime_inner(
    command: &mut Command,
    executables: &[&Path],
    stop: &AtomicBool,
    deadline: Option<Instant>,
) -> Result<()> {
    let mut libraries = BTreeSet::new();
    for &executable in executables {
        // The executable is either a fixed system path or a private copy checked against a pin.
        let mut inspect = Command::new("/usr/bin/ldd");
        inspect
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C")
            .arg(executable);
        let timeout = deadline.map_or(DEFAULT_TIMEOUT, |end| {
            DEFAULT_TIMEOUT.min(end.saturating_duration_since(Instant::now()))
        });
        if timeout.is_zero() {
            return Err(Error("tool_timeout"));
        }
        let output = bounded_output(
            inspect,
            &[],
            stop,
            timeout,
            64 * 1024,
            MAX_OUTPUT as u64,
            None,
        )
        .map_err(|error| {
            if error.0 == "cancelled" || deadline.is_some() && error.0 == "tool_timeout" {
                error
            } else {
                Error("runtime_unavailable")
            }
        })?;
        if !output.status.success() {
            return Err(Error("runtime_unavailable"));
        }
        let output =
            std::str::from_utf8(&output.stdout).map_err(|_| Error("runtime_unavailable"))?;
        for line in output.lines() {
            let Some(path) = line.split_whitespace().find(|word| word.starts_with('/')) else {
                continue;
            };
            let original = Path::new(path);
            if !system_library(original) {
                return Err(Error("runtime_unavailable"));
            }
            libraries.insert(original.to_path_buf());
            // ldd may report /usr/lib where a merged-/usr system's loader also searches /lib.
            if let Ok(relative) = original.strip_prefix("/usr/lib") {
                let alias = Path::new("/lib").join(relative);
                if alias.is_file() {
                    libraries.insert(alias);
                }
            }
        }
    }
    for path in libraries {
        command.arg("--ro-bind").arg(&path).arg(&path);
    }
    Ok(())
}

fn system_library(path: &Path) -> bool {
    ["/usr/lib", "/usr/lib64", "/lib", "/lib64"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
        && fs::canonicalize(path).is_ok_and(|canonical| {
            ["/usr/lib", "/usr/lib64", "/lib", "/lib64"]
                .iter()
                .any(|prefix| canonical.starts_with(prefix))
        })
}

pub(crate) struct Output {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

pub(crate) fn run_tool(command: Command, inherited: &[RawFd], stop: &AtomicBool) -> Result<Output> {
    // Git plumbing carries mount descriptors. This barrier observes the analyzer child.
    let barrier = inherited.is_empty().then_some("tool_spawned");
    bounded_output(
        command,
        inherited,
        stop,
        DEFAULT_TIMEOUT,
        MAX_OUTPUT,
        MAX_OUTPUT as u64,
        barrier,
    )
}

pub(crate) fn run_probe(command: Command, stop: &AtomicBool) -> Result<Output> {
    bounded_output(
        command,
        &[],
        stop,
        DEFAULT_TIMEOUT,
        MAX_OUTPUT,
        MAX_OUTPUT as u64,
        None,
    )
}

pub(crate) fn run_git(
    command: Command,
    inherited: &[RawFd],
    stop: &AtomicBool,
    deadline: Instant,
    output_limit: usize,
    file_limit: u64,
) -> Result<Output> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(Error("tool_timeout"));
    }
    bounded_output(
        command,
        inherited,
        stop,
        remaining,
        output_limit,
        file_limit,
        None,
    )
}

#[cfg(feature = "phase02-fixture")]
pub(crate) fn run_fixture_tool(command: Command, stop: &AtomicBool, point: &str) -> Result<Output> {
    let deadline = if point == "lizard_timeout" {
        Duration::from_secs(2)
    } else {
        DEFAULT_TIMEOUT
    };
    bounded_output(
        command,
        &[],
        stop,
        deadline,
        MAX_OUTPUT,
        MAX_OUTPUT as u64,
        Some(point),
    )
}

fn bounded_output(
    mut command: Command,
    inherited: &[RawFd],
    stop: &AtomicBool,
    timeout: Duration,
    limit: usize,
    file_limit: u64,
    barrier: Option<&str>,
) -> Result<Output> {
    if stop.load(Ordering::Relaxed) {
        return Err(Error("cancelled"));
    }
    let inherited = inherited.to_vec();
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    // Between fork and exec only async-signal-safe syscalls are used. Mount descriptors
    // are passed to bwrap for setup; everything else stays closed across exec.
    unsafe {
        command.pre_exec(move || {
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) == -1
            {
                return Err(io::Error::last_os_error());
            }
            for &fd in &inherited {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
            }
            for (resource, ceiling) in [
                (libc::RLIMIT_FSIZE, file_limit),
                (libc::RLIMIT_NPROC, MAX_USER_PROCESSES),
                (libc::RLIMIT_CPU, DEFAULT_TIMEOUT.as_secs()),
                (libc::RLIMIT_CORE, 0),
            ] {
                let mut limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(resource, &mut limit) == -1 {
                    return Err(io::Error::last_os_error());
                }
                limit.rlim_cur = limit.rlim_cur.min(ceiling);
                limit.rlim_max = limit.rlim_max.min(ceiling);
                if libc::setrlimit(resource, &limit) == -1 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|_| Error("tool_spawn"))?;
    let pid = child.id() as libc::pid_t;
    let result = (|| {
        if let Some(barrier) = barrier {
            fixture::checkpoint(barrier, stop)?;
        }
        let mut stdout = child.stdout.take().ok_or(Error("tool_pipe"))?;
        let mut stderr = child.stderr.take().ok_or(Error("tool_pipe"))?;
        set_nonblocking(stdout.as_raw_fd())?;
        set_nonblocking(stderr.as_raw_fd())?;
        let deadline = Instant::now() + timeout;
        let mut stdout_open = true;
        let mut stderr_open = true;
        let mut total = 0;
        let mut output = Vec::new();
        let mut errors = Vec::new();
        let mut buffer = [0u8; 8192];

        loop {
            if stop.load(Ordering::Relaxed) {
                return Err(Error("cancelled"));
            }
            if Instant::now() >= deadline {
                return Err(Error("tool_timeout"));
            }
            let mut ready = false;
            for (reader, open, retain) in [
                (&mut stdout as &mut dyn Read, &mut stdout_open, true),
                (&mut stderr as &mut dyn Read, &mut stderr_open, false),
            ] {
                if !*open {
                    continue;
                }
                match reader.read(&mut buffer) {
                    Ok(0) => *open = false,
                    Ok(count) => {
                        ready = true;
                        total += count;
                        if total > limit {
                            return Err(Error("tool_output_limit"));
                        }
                        if retain {
                            output.extend_from_slice(&buffer[..count]);
                        } else {
                            errors.extend_from_slice(&buffer[..count]);
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(_) => return Err(Error("tool_pipe")),
                }
            }
            if !stdout_open
                && !stderr_open
                && let Some(status) = child.try_wait().map_err(|_| Error("tool_wait"))?
            {
                return Ok(Output {
                    status,
                    stdout: output,
                    stderr: errors,
                });
            }
            if !ready {
                thread::sleep(Duration::from_millis(5));
            }
        }
    })();
    if result.is_err() {
        // The process is the process group leader. The PID namespace also reaps its
        // descendants if a child changes groups before the wrapper is terminated.
        unsafe { libc::kill(-pid, libc::SIGTERM) };
        thread::sleep(TERMINATION_GRACE);
        unsafe { libc::kill(-pid, libc::SIGKILL) };
        let _ = child.wait();
    }
    result
}

fn set_nonblocking(fd: RawFd) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(Error("tool_pipe"));
    }
    Ok(())
}
