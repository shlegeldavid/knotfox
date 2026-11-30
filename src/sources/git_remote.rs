//! Acquire one owner-approved HTTPS ref, then read its objects without networking.

use super::{
    MAX_ARGUMENT_BYTES, MAX_BYTES, MAX_FILE, MAX_PATHS, ManifestEntry, Scope, Snapshot,
    SnapshotStage, anonymous_git_input, git_lineage, git_rows, inventory, normalized_path, object_row,
    snapshot_digest, valid_oid,
};
use crate::{
    Error, Result, digest_parts,
    execution::{self, Scratch},
    hex,
    interfaces::server_config::{Limits, github::{GitHubAppClient, InstallationToken}, private_file},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ipnet::IpNet;
use reqwest::Url;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File},
    io::Read,
    net::{IpAddr, Ipv4Addr},
    os::fd::AsRawFd,
    path::Path,
    process::Command,
    sync::atomic::AtomicBool,
    time::Instant,
};

pub(crate) const LIMIT: Error = Error("git_source_limit");
pub(crate) const TIMEOUT: Error = Error("git_fetch_timeout");
pub(crate) const REF_MISSING: Error = Error("git_ref_not_found");
const FETCH: Error = Error("git_fetch_failed");
const DESTINATION: Error = Error("git_destination_denied");
const STORAGE: Error = Error("storage_unavailable");
const GIT: &str = "/usr/bin/git";
const SHELL: &str = "/usr/bin/sh";
const COPY: &str = "/usr/bin/cp";
const PRLIMIT: &str = "/usr/bin/prlimit";
const HTTPS: &str = "/usr/lib/git-core/git-remote-https";
const CA_PATH: &str = "/etc/ssl/certs/ca-certificates.crt";
const CHECK_DIFF_PATHS: usize = 128;
pub(crate) const CHECK_DIFF_BYTES: usize = 128 * 1024;
pub(crate) type ChangedLines = BTreeMap<String, Vec<[u32; 2]>>;

// Only this registered ref can be fetched. No repo-provided configuration or hooks
// are loaded. The capped tmpfs bounds all Git files even before Git returns.
const ACQUIRE: &str = r#"
git init --quiet --bare --template= /git-stage/repo ||
    { printf 'limit\n'; exit 1; }
cd /git-stage/repo || exit 1
fetch_ref() {
    prlimit --fsize="$6:$6" --as=536870912:536870912 -- \
        git -c http.followRedirects=false -c http.proxy= -c credential.helper= \
        -c http.sslVerify=true -c "http.curloptResolve=$1" -c fetch.unpackLimit=1 \
        -c transfer.unpackLimit=1 -c fetch.fsckObjects=true -c "$8" \
        -c gc.auto=0 -c maintenance.auto=false -c pack.threads=2 -c protocol.version=2 fetch --quiet \
        --depth="$2" --no-tags --no-recurse-submodules --no-write-fetch-head \
        --no-auto-maintenance -- "$3" "$7"
}
fetch_ref "$1" "$2" "$3" "$4" "$5" "$6" "+$4:refs/heads/knotfox-input" "$8" || exit 1
if [ -n "$7" ]; then
    # A missing or inaccessible base must never turn a verified head into an unverified head.
    fetch_ref "$1" "$2" "$3" "$4" "$5" "$6" "+$7:refs/heads/knotfox-base" "$8" || :
fi
git count-objects -v >/tmp/git-count || exit 1
packed=0
loose=0
while IFS=' ' read -r label count rest; do
    case "$label" in
        count:) loose=$count ;;
        in-pack:) packed=$count ;;
    esac
done </tmp/git-count
if [ "$((packed + loose))" -gt "$5" ]; then
    printf 'limit\n'; exit 1
fi
cp -R /git-stage/repo /export/repo ||
    { printf 'storage\n'; exit 1; }
"#;

#[derive(sqlx::FromRow)]
pub(crate) struct Target {
    pub(crate) git_url: String,
    pub(crate) git_ref: String,
    git_credential_file: Option<String>,
    git_allowed_addresses: String,
    #[sqlx(skip)]
    github_token: Option<InstallationToken>,
    #[sqlx(skip)]
    pub(crate) comparison_ref: Option<String>,
}

impl Target {
    pub(crate) fn registration(source: &crate::application::auth::Registration) -> Self {
        Self {
            git_url: source.git_url.clone(),
            git_ref: source.git_ref.clone(),
            git_credential_file: source.git_credential_file.clone(),
            git_allowed_addresses: source.git_allowed_addresses.clone(),
            github_token: None,
            comparison_ref: None,
        }
    }

    pub(crate) fn github(
        url: &str, reference: &str, allowed_addresses: String, token: InstallationToken, client: &GitHubAppClient,
    ) -> Result<Self> {
        let source = Url::parse(url).map_err(|_| DESTINATION)?;
        if source.origin().ascii_serialization() != "https://github.com" || !source.username().is_empty()
            || source.password().is_some() || source.query().is_some() || source.fragment().is_some()
        {
            return Err(DESTINATION);
        }
        #[cfg(feature = "phase02-fixture")]
        let source = if let Some(origin) = client.git_fixture_origin() {
            let mut destination = origin.clone();
            destination.set_path(source.path());
            destination
        } else { source };
        let _ = client;
        Ok(Self { git_url: source.into(), git_ref: reference.into(), git_credential_file: None,
            git_allowed_addresses: allowed_addresses, github_token: Some(token), comparison_ref: None })
    }

    pub(crate) fn lineage_origin(&self) -> String {
        digest_parts(&[b"git-lineage-origin:v1", self.git_url.as_bytes()])
    }
}

pub(crate) fn pull_head_ref(reference: &str) -> bool {
    reference.strip_prefix("refs/pull/").and_then(|s| s.strip_suffix("/head"))
        .and_then(|n| n.parse::<i64>().ok().filter(|&value| value > 0 && value.to_string() == n))
        .is_some()
}

pub(crate) fn valid_comparison_ref(reference: &str) -> bool {
    super::local_branch_ref(reference) && reference.len() <= 255
        && Command::new(GIT)
            .args(["check-ref-format", reference])
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
}

pub(crate) async fn resolve(target: &Target, deadline: Instant) -> Result<String> {
    let url = Url::parse(&target.git_url).map_err(|_| DESTINATION)?;
    let host = url.host_str().ok_or(DESTINATION)?;
    let name = host.trim_start_matches('[').trim_end_matches(']');
    let port = url.port_or_known_default().ok_or(DESTINATION)?;
    let approved: Vec<IpNet> = serde_json::from_str::<Vec<String>>(&target.git_allowed_addresses)
        .map_err(|_| DESTINATION)?
        .into_iter()
        .map(|network| network.parse().map_err(|_| DESTINATION))
        .collect::<Result<_>>()?;
    let addresses = tokio::time::timeout_at(deadline.into(), tokio::net::lookup_host((name, port)))
        .await
        .map_err(|_| TIMEOUT)?
        .map_err(|_| FETCH)?
        .map(|socket| socket.ip())
        .collect::<BTreeSet<_>>();
    if addresses.is_empty()
        || addresses.len() > 16
        || addresses.iter().any(|ip| {
            let ip = ip.to_canonical();
            ip.is_unspecified()
                || ip.is_multicast()
                || if approved.is_empty() {
                    !routable(ip)
                } else {
                    !approved.iter().any(|network| network.contains(&ip))
                }
        })
    {
        return Err(DESTINATION);
    }
    if name.parse::<IpAddr>().is_ok() {
        return Ok(String::new());
    }
    let address = addresses.first().ok_or(DESTINATION)?.to_canonical();
    let address = match address {
        IpAddr::V4(value) => value.to_string(),
        IpAddr::V6(value) => format!("[{value}]"),
    };
    Ok(format!("{host}:{port}:{address}"))
}

fn routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [first, second, third, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && first > 0
                && first < 224
                && !(first == 100 && (64..128).contains(&second))
                && !(first == 198 && matches!(second, 18 | 19))
                && !(first == 192 && (second == 0 && third == 0 || second == 88 && third == 99))
                && ip != Ipv4Addr::BROADCAST
        }
        IpAddr::V6(ip) => {
            let [first, second, ..] = ip.segments();
            first & 0xe000 == 0x2000
                && first != 0x2002
                && !(first == 0x2001 && (second < 0x0200 || second == 0x0db8))
                && first != 0x3fff
        }
    }
}

pub(crate) struct Repository<'a> {
    _scratch: Scratch,
    offline_args: Vec<OsString>,
    limits: &'a Limits,
    deadline: Instant,
    stop: &'a AtomicBool,
}

impl<'a> Repository<'a> {
    pub(crate) fn fetch(
        staging: &Path,
        target: &Target,
        resolve: &str,
        private_ca: Option<&Path>,
        limits: &'a Limits,
        deadline: Instant,
        stop: &'a AtomicBool,
    ) -> Result<Self> {
        let scratch = Scratch::new(staging).map_err(|_| STORAGE)?;
        let secret = if let Some(token) = &target.github_token {
            let basic = STANDARD.encode(format!("x-access-token:{}", token.bearer()?));
            let config = format!("[http]\n\textraHeader = Authorization: Basic {basic}\n");
            Some(anonymous_git_input(c"knotfox-git-auth", config.as_bytes()).map_err(|_| FETCH)?)
        } else {
            target.git_credential_file.as_deref().map(|path| credential(Path::new(path))).transpose()?
        };
        let ca = match private_ca {
            Some(path) => private_file(path),
            None => File::open(CA_PATH).map_err(|_| FETCH),
        }
        .map_err(|_| FETCH)?;
        let mut command = execution::git_sandbox();
        let binaries = [
            Path::new(GIT),
            Path::new(HTTPS),
            Path::new(SHELL),
            Path::new(COPY),
            Path::new(PRLIMIT),
        ];
        execution::mount_runtime_before(&mut command, &binaries, stop, deadline)
            .map_err(map_process)?;
        for binary in binaries {
            command.arg("--ro-bind").arg(binary).arg(binary);
        }
        command.args(["--ro-bind", SHELL, "/bin/sh"]);
        execution::bind_fd(&mut command, &ca, "/git-ca");
        let mut fds = vec![ca.as_raw_fd()];
        if let Some(file) = &secret {
            command
                .arg("--ro-bind-data")
                .arg(file.as_raw_fd().to_string())
                .arg("/git-auth");
            fds.push(file.as_raw_fd());
        }
        git_environment(
            &mut command,
            if secret.is_some() {
                "/git-auth"
            } else {
                "/dev/null"
            },
        );
        command
            .args([
                "--setenv",
                "GIT_ALLOW_PROTOCOL",
                "https",
                "--setenv",
                "GIT_SSL_CAINFO",
                "/git-ca",
                "--size",
            ])
            .arg(limits.git_staging_bytes.to_string())
            .args(["--tmpfs", "/git-stage", "--bind"])
            .arg(scratch.path())
            .args(["/export", "--", SHELL, "-c", ACQUIRE, "git-acquire"])
            .arg(resolve)
            .arg(limits.git_depth.to_string())
            .arg(&target.git_url)
            .arg(&target.git_ref)
            .arg(limits.git_objects.to_string())
            .arg(limits.git_pack_bytes.to_string())
            .arg(target.comparison_ref.as_deref().unwrap_or(""))
            .arg(execution::BLOCK_GIT_HOOKS);
        let output = execution::run_git(
            command,
            &fds,
            stop,
            deadline,
            output_limit(limits),
            limits.git_staging_bytes.max(execution::MAX_OUTPUT as u64),
        )
        .map_err(map_process)?;
        if !output.status.success() {
            return Err(match output.stdout.as_slice() {
                b"limit\n" => LIMIT,
                b"storage\n" => STORAGE,
                _ => fetch_reason(&output.stderr, &target.git_ref),
            });
        }
        let mut offline = execution::sandbox();
        execution::mount_runtime_before(&mut offline, &[Path::new(GIT)], stop, deadline)
            .map_err(map_process)?;
        offline
            .args(["--ro-bind", GIT, GIT, "--ro-bind"])
            .arg(scratch.path().join("repo"))
            .args(["/repo", "--setenv", "GIT_ALLOW_PROTOCOL", ""]);
        git_environment(&mut offline, "/dev/null");
        offline.args(["--", GIT, "--git-dir=/repo"]);
        Ok(Self {
            offline_args: offline.get_args().map(OsString::from).collect(),
            _scratch: scratch,
            limits,
            deadline,
            stop,
        })
    }

    pub(crate) fn tip(&self) -> Result<String> {
        self.commit_at("refs/heads/knotfox-input^{commit}")
    }

    fn commit_at(&self, reference: &str) -> Result<String> {
        let raw = self.read(&["rev-parse", "--verify", reference], 256)?;
        let oid = std::str::from_utf8(&raw).map_err(|_| FETCH)?.trim_end();
        if !matches!(oid.len(), 40 | 64) || !valid_oid(oid, oid.len()) {
            return Err(FETCH);
        }
        Ok(oid.to_owned())
    }

    pub(crate) fn pull_merge_base(&self, head: &str, expected_base: &str) -> Result<String> {
        let base = self.commit_at("refs/heads/knotfox-base^{commit}")
            .map_err(|_| Error("github_base_unverified"))?;
        if base != expected_base {
            return Err(Error("github_base_unverified"));
        }
        let raw = self.read(&["merge-base", "--all", head, &base], 1024)
            .map_err(|_| Error("github_merge_base_unavailable"))?;
        let merge = std::str::from_utf8(&raw).map_err(|_| FETCH)?.trim_end();
        if !valid_oid(merge, head.len()) {
            return Err(Error("github_merge_base_ambiguous"));
        }
        // Any shallow boundary above the candidate can hide another merge base.
        let shallow = self.read(&["rev-parse", "--is-shallow-repository"], 32)?;
        if shallow == b"true\n" {
            let frontier = fs::read_to_string(self._scratch.path().join("repo/shallow")).map_err(|_| FETCH)?;
            let frontier: BTreeSet<_> = frontier.lines().collect();
            let above = self.read(&["rev-list", &format!("--max-count={}", self.limits.git_objects + 1),
                head, &base, &format!("^{merge}"), "--"], output_limit(self.limits))?;
            if std::str::from_utf8(&above).map_err(|_| FETCH)?.lines().any(|id| frontier.contains(id)) {
                return Err(Error("github_merge_base_history_limited"));
            }
        }
        Ok(merge.to_owned())
    }

    pub(crate) fn pull_changed_lines(&self, merge_base: &str, head: &str) -> Result<ChangedLines> {
        if !valid_oid(merge_base, 40) || !valid_oid(head, 40) {
            return Err(FETCH);
        }
        let names = self.read(&["diff", "--name-only", "-z", "--no-renames", "--no-textconv",
            "--no-ext-diff", merge_base, head, "--"], CHECK_DIFF_BYTES)?;
        if names.iter().filter(|&&byte| byte == 0).count() > CHECK_DIFF_PATHS {
            return Err(LIMIT);
        }
        let patch = self.read(&["-c", "core.quotePath=false", "diff", "--patch", "--no-color",
            "--no-ext-diff", "--no-textconv", "--find-renames", "-l128", "--unified=0",
            "--inter-hunk-context=0", "--no-relative", "--src-prefix=a/", "--dst-prefix=b/",
            merge_base, head, "--"], 4 * CHECK_DIFF_BYTES)?;
        changed_lines(&patch)
    }

    pub(crate) fn ancestor(&self, oid: &str, tip: &str) -> Result<bool> {
        if !crate::application::auth::is_hex(oid, tip.len()) {
            return Ok(false);
        }
        let output = self.git(&["merge-base", "--is-ancestor", oid, tip], 1024)?;
        Ok(output.status.success())
    }

    pub(crate) fn materialize(&self, staging: &Path, base: String) -> Result<Snapshot> {
        let rows = self.read(
            &["ls-tree", "-rz", "-l", "--full-tree", &base],
            output_limit(self.limits),
        )?;
        let stage = Scratch::new(staging).map_err(|_| STORAGE)?;
        let mut entries = BTreeMap::new();
        let mut unrepresentable = Vec::new();
        let mut paths = Vec::new();
        let mut exclusions = BTreeMap::new();
        let mut bytes = 0;
        let mut excluded_bytes = 0;
        let mut inventory_bytes = 0;
        for (index, row) in git_rows(&rows).enumerate() {
            if index >= MAX_PATHS {
                return Err(LIMIT);
            }
            let (fields, path) = object_row(row).map_err(|_| FETCH)?;
            let fields: Vec<_> = fields
                .into_iter()
                .filter(|field| !field.is_empty())
                .collect();
            inventory_bytes += path.len() + "/snapshot/".len() + 1;
            if fields.len() != 4 || inventory_bytes > MAX_ARGUMENT_BYTES {
                return Err(LIMIT);
            }
            let oid = fields[2];
            if !valid_oid(oid, base.len()) {
                return Err(FETCH);
            }
            let mut entry = ManifestEntry {
                path: None,
                invalid_path_digest: None,
                origin: "tracked".into(),
                reason: None,
                index_changed: false,
                worktree_changed: None,
                base_oid: Some(oid.into()),
                index_oid: Some(oid.into()),
                size: None,
                sha256: None,
                kind: None,
            };
            let reason = match normalized_path(path) {
                Err(reason) => {
                    entry.invalid_path_digest = Some(hex(&Sha256::digest(path)));
                    Some(reason)
                }
                Ok(path) => {
                    entry.path = Some(path.into());
                    if let Some(reason) = inventory::path_exclusion(path) {
                        Some(reason)
                    } else if !matches!(fields[0], "100644" | "100755") || fields[1] != "blob" {
                        Some("unsupported_type")
                    } else {
                        let size: usize = fields[3].trim().parse().map_err(|_| FETCH)?;
                        if size > MAX_FILE {
                            return Err(LIMIT);
                        }
                        let data = self.read(&["cat-file", "blob", oid], size + 1)?;
                        if data.len() != size {
                            return Err(FETCH);
                        }
                        if !inventory::text(&data) {
                            excluded_bytes += size;
                            if excluded_bytes > MAX_BYTES {
                                return Err(LIMIT);
                            }
                            Some("binary_file")
                        } else {
                            entry.size = Some(size);
                            entry.sha256 = Some(hex(&Sha256::digest(&data)));
                            entry.worktree_changed = Some(false);
                            entry.kind = Some(inventory::kind(path));
                            if size == 0 {
                                Some("empty_file")
                            } else {
                                if bytes + size > MAX_BYTES {
                                    return Err(LIMIT);
                                }
                                let file = stage.path().join(path);
                                fs::create_dir_all(file.parent().ok_or(STORAGE)?)
                                    .map_err(|_| STORAGE)?;
                                fs::write(file, data).map_err(|_| STORAGE)?;
                                bytes += size;
                                if inventory::python_path(path) {
                                    paths.push(path.to_owned());
                                }
                                None
                            }
                        }
                    }
                }
            };
            if let Some(reason) = reason {
                entry.reason = Some(reason.into());
                *exclusions.entry(reason.into()).or_insert(0) += 1;
            }
            if let Some(path) = &entry.path {
                if entries.insert(path.clone(), entry).is_some() {
                    return Err(FETCH);
                }
            } else {
                unrepresentable.push(entry);
            }
        }
        paths.sort_unstable();
        let scope = Scope {
            language: inventory::LANGUAGE.into(),
            analyzed_files: entries.values().filter(|entry| entry.reason.is_none()).count(),
            analyzed_bytes: bytes,
            exclusions,
            manifest_version: inventory::VERSION,
            manifest: unrepresentable
                .into_iter()
                .chain(entries.into_values())
                .collect(),
        };
        Ok(Snapshot {
            stage: SnapshotStage::Captured(stage),
            paths,
            dirty: false,
            digest: snapshot_digest(&base, false, &scope)?,
            base,
            scope,
            ref_hint: None,
        })
    }

    pub(crate) fn lineage(&self, mut capsule: git_lineage::Capsule) -> Result<git_lineage::Evidence> {
        let maximum = self.limits.git_depth.min(git_lineage::MAX_COMMITS as u32) + 1;
        if !self.ancestor(&capsule.selected, &capsule.tip)? {
            return Err(FETCH);
        }
        let raw = self.read(
            &["rev-list", &format!("--max-count={maximum}"), &capsule.selected, "--"],
            git_lineage::MAX_COMMITS * 65 + 65,
        )?;
        let ids = std::str::from_utf8(&raw).map_err(|_| FETCH)?;
        let mut total = 0usize;
        for id in ids.lines().take(maximum as usize - 1) {
            if !valid_oid(id, capsule.selected.len()) {
                return Err(FETCH);
            }
            let commit = self.read(&["cat-file", "commit", id], 64 * 1024)?;
            let tree = self.read(
                &["ls-tree", "-r", "-z", "--name-only", "--full-tree", id],
                (git_lineage::MAX_BYTES - total).min(MAX_ARGUMENT_BYTES),
            )?;
            total += tree.len();
            let parsed = git_lineage::Commit::parse(&commit, &tree, id.len())?;
            if capsule.commits.insert(id.to_owned(), parsed).is_some() {
                return Err(FETCH);
            }
        }
        for commit in capsule.commits.values() {
            for parent in &commit.parents {
                if !capsule.commits.contains_key(parent) {
                    capsule.cutoffs.insert(parent.clone());
                }
            }
        }
        git_lineage::Evidence::new(capsule)
    }

    fn read(&self, args: &[&str], output: usize) -> Result<Vec<u8>> {
        let output = self.git(args, output)?;
        if output.status.success() {
            Ok(output.stdout)
        } else {
            Err(FETCH)
        }
    }

    fn git(&self, args: &[&str], output: usize) -> Result<execution::Output> {
        let mut command = Command::new("/usr/bin/bwrap");
        command.env_clear().args(&self.offline_args).args(args);
        execution::run_git(
            command,
            &[],
            self.stop,
            self.deadline,
            output.min(output_limit(self.limits)),
            0,
        )
        .map_err(map_process)
    }
}

fn changed_lines(patch: &[u8]) -> Result<ChangedLines> {
    let mut changed = ChangedLines::new();
    let (mut old_left, mut new_left, mut new_line) = (0_u32, 0_u32, 0_u32);
    let mut path = None;
    for line in patch.split(|&byte| byte == b'\n') {
        if line == b"\\ No newline at end of file" { continue }
        if old_left != 0 || new_left != 0 {
            let kind = line.first().ok_or(FETCH)?;
            if matches!(kind, b'-' | b' ') {
                old_left = old_left.checked_sub(1).ok_or(FETCH)?;
            }
            if matches!(kind, b'+' | b' ') {
                new_left = new_left.checked_sub(1).ok_or(FETCH)?;
                if *kind == b'+' && let Some(file) = &path {
                    let ranges: &mut Vec<[u32; 2]> = changed.entry(String::clone(file)).or_default();
                    if let Some(last) = ranges.last_mut().filter(|last| last[1].checked_add(1) == Some(new_line)) {
                        last[1] = new_line;
                    } else {
                        ranges.push([new_line, new_line]);
                    }
                }
                new_line = new_line.checked_add(1).ok_or(FETCH)?;
            }
            if !matches!(kind, b'+' | b'-' | b' ') { return Err(FETCH) }
        } else if line.starts_with(b"diff --git ") {
            path = None;
        } else if let Some(raw) = line.strip_prefix(b"+++ ") {
            path = diff_path(raw)?;
        } else if line.starts_with(b"@@ ") {
            let header = std::str::from_utf8(line.splitn(4, |&byte| byte == b' ')
                .nth(1).ok_or(FETCH)?).map_err(|_| FETCH)?;
            old_left = diff_range(header, '-')?.1;
            let header = std::str::from_utf8(line.splitn(4, |&byte| byte == b' ')
                .nth(2).ok_or(FETCH)?).map_err(|_| FETCH)?;
            (new_line, new_left) = diff_range(header, '+')?;
        }
    }
    if old_left != 0 || new_left != 0 { return Err(FETCH) }
    Ok(changed)
}

fn diff_range(value: &str, sign: char) -> Result<(u32, u32)> {
    let value = value.strip_prefix(sign).ok_or(FETCH)?;
    let (start, count) = value.split_once(',').unwrap_or((value, "1"));
    let (start, count): (u32, u32) = (start.parse().map_err(|_| FETCH)?, count.parse().map_err(|_| FETCH)?);
    if count > 0 && (start == 0 || start.checked_add(count).is_none()) { return Err(FETCH) }
    Ok((start, count))
}

fn diff_path(raw: &[u8]) -> Result<Option<String>> {
    let raw = raw.strip_suffix(b"\t").unwrap_or(raw);
    if raw == b"/dev/null" { return Ok(None) }
    let mut decoded = Vec::new();
    let path = if let Some(quoted) = raw.strip_prefix(b"\"") {
        let mut quoted = quoted.strip_suffix(b"\"").ok_or(FETCH)?.iter().copied();
        while let Some(mut byte) = quoted.next() {
            if byte == b'\\' {
                byte = match quoted.next().ok_or(FETCH)? {
                    byte @ (b'\\' | b'"') => byte,
                    first @ b'0'..=b'3' => {
                        let second = quoted.next().filter(|byte| matches!(byte, b'0'..=b'7')).ok_or(FETCH)?;
                        let third = quoted.next().filter(|byte| matches!(byte, b'0'..=b'7')).ok_or(FETCH)?;
                        (first - b'0') * 64 + (second - b'0') * 8 + (third - b'0')
                    }
                    // Git C-escapes control characters, which cannot be published paths.
                    b'a' | b'b' | b'f' | b'n' | b'r' | b't' | b'v' => return Ok(None),
                    _ => return Err(FETCH),
                };
            }
            decoded.push(byte);
        }
        &decoded
    } else {
        raw
    };
    Ok(normalized_path(path.strip_prefix(b"b/").ok_or(FETCH)?).ok().map(str::to_owned))
}

#[cfg(test)]
mod check_diff_tests {
    use super::*;

    #[test]
    fn only_added_lines_follow_the_rename_target() {
        let patch = b"diff --git a/old.py b/new.py\nrename from old.py\nrename to new.py\n\
            --- a/old.py\n+++ b/new.py\n@@ -2 +2,2 @@\n-old\n+new\n+++ b/forged.py\n\
            @@ -5 +6 @@\n-old\n+different\n\
            diff --git a/deleted.py b/deleted.py\n--- a/deleted.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n";
        let ranges = changed_lines(patch).unwrap();
        assert_eq!(ranges, BTreeMap::from([("new.py".into(), vec![[2, 3], [6, 6]])]));
        assert!(changed_lines(b"@@ -2 +2,2 @@\n-old\n+truncated\n").is_err());
        assert_eq!(diff_path(b"\"b/a\\\"b.py\"").unwrap().as_deref(), Some("a\"b.py"));
    }
}

fn git_environment(command: &mut Command, global_config: &str) {
    command.args([
        "--setenv",
        "GIT_CONFIG_NOSYSTEM",
        "1",
        "--setenv",
        "GIT_CONFIG_GLOBAL",
        global_config,
        "--setenv",
        "GIT_TERMINAL_PROMPT",
        "0",
        "--setenv",
        "GIT_EXEC_PATH",
        "/usr/lib/git-core",
    ]);
}

fn credential(path: &Path) -> Result<File> {
    let mut secret = String::new();
    private_file(path)
        .and_then(|mut file| file.read_to_string(&mut secret).map_err(|_| FETCH))
        .map_err(|_| FETCH)?;
    let secret = secret.strip_suffix('\n').unwrap_or(&secret);
    if secret.is_empty()
        || secret.len() > 4096
        || !secret.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'+' | b'/' | b'=')
        })
    {
        return Err(FETCH);
    }
    let config = format!("[http]\n\textraHeader = Authorization: Bearer {secret}\n");
    anonymous_git_input(c"knotfox-git-auth", config.as_bytes()).map_err(|_| FETCH)
}

fn output_limit(limits: &Limits) -> usize {
    usize::try_from(limits.git_output_bytes)
        .unwrap_or(usize::MAX)
        .min(execution::MAX_OUTPUT)
}

fn map_process(error: Error) -> Error {
    match error.0 {
        "tool_timeout" | "cancelled" => TIMEOUT,
        "tool_output_limit" => LIMIT,
        _ => FETCH,
    }
}

fn fetch_reason(stderr: &[u8], git_ref: &str) -> Error {
    // Git's remote may send arbitrary sideband text. Only accept diagnostics
    // emitted as local Git fatal lines, and never forward their text to clients.
    let stderr = String::from_utf8_lossy(stderr);
    let missing = format!("fatal: couldn't find remote ref {git_ref}");
    if stderr.lines().any(|line| line == missing) {
        return REF_MISSING;
    }
    if stderr.lines().any(|line| {
        (line.starts_with("fatal: ") || line.starts_with("error: "))
            && [
                "File size limit exceeded",
                "No space left on device",
                "index-pack died",
                "invalid index-pack output",
                "out of memory",
            ]
            .iter()
            .any(|reason| line.contains(reason))
    }) {
        return LIMIT;
    }
    FETCH
}
