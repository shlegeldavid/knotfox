"""Reproduce the structural analyzer experiments on explicit source manifests."""

import argparse
import ast
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
import xml.etree.ElementTree as ET
from zipfile import ZipFile

import runner


FIXTURE = runner.ROOT / "fixtures/structure.json"
TOOLS = runner.ROOT / "tools"
PYTHON = str(Path(sys.executable).resolve())
FORMATS = {
    ".py": "python", ".js": "javascript", ".ts": "typescript",
    ".go": "go", ".rs": "rust", ".c": "c", ".cpp": "cpp",
}
CPD_ADAPTER = r'''
use cpd_finder::orchestrate::{FilePreparer, RunConfig};
use cpd_tokenizer::tokenizer::Mode;
use std::{collections::BTreeSet, env, fs};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let config = RunConfig {
        mode: Mode::Weak,
        min_tokens: args.next().ok_or("missing min tokens")?.parse()?,
        min_lines: args.next().ok_or("missing min lines")?.parse()?,
        max_lines: Some(args.next().ok_or("missing max lines")?.parse()?),
        ..RunConfig::default()
    };
    let preparer = FilePreparer::new(&config);
    while let Some(format) = args.next() {
        let name = args.next().ok_or("missing input path")?;
        let content = fs::read_to_string(&name)?;
        let Some(result) = preparer.prepare(name.clone(), String::new(), &format, &content) else {
            continue;
        };
        if let ([source], [prepared]) = (&result.sources[..], &result.prepared[..]) {
            let lines: BTreeSet<_> = prepared.spans.iter()
                .flat_map(|(start, end)| start.line..=end.line).collect();
            print!("{name}\t{}\t{}", source.tokens.len(), source.line_count());
            for line in lines {
                print!("\t{line}");
            }
            println!();
        }
    }
    Ok(())
}
'''
LIZARD_ENVIRONMENT = """
import importlib.util, os, sys
wheel = sys.argv[1]
files = sys.argv[4:]
sys.path[:0] = sys.argv[1:4]
# Lizard takes dirname(argv[0]) as an import directory. Keep it in the verified wheel.
entry = os.path.join(wheel, 'lizard.py')
sys.argv = [entry, *files]
if not sys.flags.isolated or os.getcwd() in sys.path or importlib.util.find_spec('lizard').origin != entry:
    raise SystemExit('Lizard import is outside the trusted wheel')
import lizard
if os.getcwd() in sys.path or lizard.__file__ != entry:
    raise SystemExit('Lizard added the source directory to its import path')
"""
LIZARD_LAUNCHER = LIZARD_ENVIRONMENT + """
raise SystemExit(lizard.main())
"""
LIZARD_OBSERVER = LIZARD_ENVIRONMENT + """
import json
import lizard_core.file_analyzer as engine

class Observer(engine.FileInfoBuilder):
    def try_new_function(self, name):
        super().try_new_function(name)
        function = self.current_function
        function.credited = [self.current_line]
        self.function_order = getattr(self, 'function_order', 0) + 1
        function.order = self.function_order

    def add_nloc(self, count):
        function = self.current_function
        if count and hasattr(function, 'credited'):
            function.credited.extend(range(self.current_line - count + 1, self.current_line + 1))
        super().add_nloc(count)

engine.FileInfoBuilder = Observer
analyze = lizard.FileAnalyzer(lizard.get_extensions([]))
for name in files:
    result = analyze(name)
    functions = [
        {'name': f.name, 'raw_nloc': f.nloc, 'ccn': f.cyclomatic_complexity,
         'start': f.start_line, 'end': f.end_line, 'order': f.order, 'credited': f.credited}
        for f in result.function_list
    ]
    print(json.dumps({'path': name, 'file_nloc': result.nloc, 'functions': functions},
          ensure_ascii=True))
"""


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def fixture_sha256(fixture):
    return hashlib.sha256(json.dumps(fixture, sort_keys=True).encode()).hexdigest()


def verified(path, digest):
    if path.is_symlink() or not path.is_file() or runner.sha256(path) != digest:
        raise ValueError(f"Missing or unverified artifact {path.name}")
    return path


def download(artifact, root, max_bytes):
    target = root / artifact["file"]
    url = urlsplit(artifact["url"])
    if url.scheme != "https" or url.hostname not in {
        "github.com", "codeload.github.com", "files.pythonhosted.org", "static.rust-lang.org",
        "www.apache.org",
    }:
        raise ValueError("Artifact host is outside the trusted registry set")
    with urlopen(Request(url.geturl(), headers={"User-Agent": "knotfox-phase-01"}), timeout=40) as response:
        with target.open("wb") as output:
            remaining = max_bytes
            while chunk := response.read(1 << 20):
                remaining -= len(chunk)
                if remaining < 0:
                    raise ValueError("Artifact exceeds the download limit")
                output.write(chunk)
    return verified(target, artifact["sha256"])


def rust_prefix(manifest, scratch):
    rust = manifest["rust"]
    prefix = runner.CACHE / f"rust-{rust['version']}"
    if not (prefix / "bin/rustc").is_file():
        with tempfile.TemporaryDirectory(dir=runner.CACHE, prefix="structural-rust-") as directory:
            staged = Path(directory) / "install"
            staged.mkdir()
            for name, digest in rust["archives"].items():
                archive = download({"file": name, "url": rust["archive_base"] + name, "sha256": digest},
                                   scratch, 192 << 20)
                with tarfile.open(archive) as tar:
                    tar.extractall(scratch, filter="data")
                install = scratch / name.removesuffix(".tar.xz") / "install.sh"
                subprocess.run([str(install), f"--prefix={staged}", "--disable-ldconfig"], check=True,
                               stdout=subprocess.DEVNULL, cwd=scratch, timeout=180)
            staged.rename(prefix)
    version = subprocess.check_output([str(prefix / "bin/rustc"), "--version"], cwd=scratch, timeout=15)
    if version.decode().split()[1] != rust["version"]:
        raise ValueError("The Rust toolchain does not match the pinned version")
    return prefix


def clone_entry(manifest):
    return runner.CACHE / "structural" / manifest["archive"]["sha256"]


def check_clone_cache(manifest):
    entry = clone_entry(manifest)
    archive, source = manifest["archive"], manifest["adapter_source"]
    verified(entry / archive["file"], archive["sha256"])
    verified(entry / source["file"], source["sha256"])
    verified(entry / "Cargo.lock", source["cargo_lock_sha256"])
    binary = verified(entry / "jscpd", manifest["binary_sha256"])
    for name, digest in manifest["notices"].items():
        verified(entry / name, digest)
    prepared = read_json(entry / "adapter.json")
    if prepared["source_sha256"] != hashlib.sha256(CPD_ADAPTER.encode()).hexdigest():
        raise ValueError("Cpd adapter recipe changed; recreate the prepared cache")
    return binary, verified(entry / "knotfox_lines", prepared["sha256"]), prepared


def prepare_clones(manifest):
    entry = clone_entry(manifest)
    entry.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
    if entry.exists():
        check_clone_cache(manifest)
        return
    with tempfile.TemporaryDirectory(prefix="prepare-clones-", dir=entry.parent) as directory:
        scratch = Path(directory)
        staged = scratch / "ready"
        staged.mkdir()
        prefix = rust_prefix(manifest, scratch)
        archive = download(manifest["archive"], staged, 32 << 20)
        with tarfile.open(archive) as tar:
            for name in ("jscpd", *manifest["notices"]):
                if not tar.getmember(name).isfile():
                    raise ValueError("Unexpected release archive member")
                tar.extract(name, staged, filter="data")
        verified(staged / "jscpd", manifest["binary_sha256"]).chmod(0o555)
        source = manifest["adapter_source"]
        source_archive = download(source, staged, 16 << 20)
        with tarfile.open(source_archive) as tar:
            tar.extractall(scratch, filter="data")
        workspace = scratch / f"jscpd-{source['commit']}" / "rust"
        lock = verified(workspace / "Cargo.lock", source["cargo_lock_sha256"])
        shutil.copyfile(lock, staged / "Cargo.lock")
        adapter_source = workspace / "crates/cpd-finder/examples/knotfox_lines.rs"
        adapter_source.parent.mkdir(exist_ok=True)
        adapter_source.write_text(CPD_ADAPTER, encoding="utf-8")
        cargo = str(prefix / "bin/cargo")
        env = {
            "HOME": str(scratch), "CARGO_HOME": str(scratch / "cargo-home"),
            "RUSTC": str(prefix / "bin/rustc"), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
            "CARGO_PROFILE_DEV_DEBUG": "0",
        }
        common = {"cwd": workspace, "env": env, "check": True, "timeout": 600}
        subprocess.run([cargo, "fetch", "--locked"], **common)
        subprocess.run([cargo, "build", "--offline", "--locked", "-p", "cpd-finder", "--example",
                        "knotfox_lines", "-j", "4"], **common)
        shutil.copyfile(workspace / "target/debug/examples/knotfox_lines", staged / "knotfox_lines")
        (staged / "knotfox_lines").chmod(0o555)
        runner.write_json(staged / "adapter.json", {
            "sha256": runner.sha256(staged / "knotfox_lines"),
            "source_sha256": runner.sha256(adapter_source),
            "upstream_cargo_lock_sha256": runner.sha256(lock),
            "rust": manifest["rust"]["version"],
        })
        staged.rename(entry)
    check_clone_cache(manifest)


def functions_entry(manifest):
    return runner.CACHE / "structural" / manifest["wheelhouse"][0]["sha256"]


def check_functions_cache(manifest, root=None):
    root = functions_entry(manifest) if root is None else root
    required = (TOOLS / "lizard-requirements.txt").read_text(encoding="utf-8").splitlines()
    exact = [
        f"{row['package']}=={row['version']} --hash=sha256:{row['sha256']}"
        for row in manifest["wheelhouse"]
    ]
    if required != exact:
        raise ValueError("Lizard requirement pins do not match the manifest")
    wheels = []
    for artifact in manifest["wheelhouse"]:
        wheel = verified(root / artifact["file"], artifact["sha256"])
        with ZipFile(wheel) as archive:
            for name, digest in artifact["materials"].items():
                if hashlib.sha256(archive.read(name)).hexdigest() != digest:
                    raise ValueError("Unexpected wheel license material")
        wheels.append(str(wheel))
    notice = manifest["extra_notice"]
    verified(root / notice["file"], notice["sha256"])
    return wheels


def prepare_functions(manifest):
    entry = functions_entry(manifest)
    entry.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not entry.exists():
        with tempfile.TemporaryDirectory(prefix="prepare-functions-", dir=entry.parent) as directory:
            staged = Path(directory) / "ready"
            staged.mkdir()
            for artifact in manifest["wheelhouse"]:
                wheel = download(artifact, staged, 16 << 20)
                wheel.chmod(0o444)
            download(manifest["extra_notice"], staged, 1 << 20).chmod(0o444)
            check_functions_cache(manifest, staged)
            staged.rename(entry)
    check_functions_cache(manifest)


def source_manifest(files):
    return [
        {"path": name, "language": FORMATS.get(PurePosixPath(name).suffix),
         "sha256": hashlib.sha256(content).hexdigest()}
        for name, content in sorted(files.items())
    ]


def stage(snapshot, manifest, output, *, limit):
    """Copy only verified ordinary inputs. Reports identify the original relative names."""
    snapshot = Path(snapshot).resolve()
    rows = {}
    for entry in manifest:
        name = entry["path"]
        relative = PurePosixPath(name)
        if (relative.is_absolute() or name != relative.as_posix() or ".." in relative.parts
                or not name or any(ord(char) < 32 or char == "\\" for char in name)):
            raise ValueError("Invalid snapshot path")
        if name in rows:
            raise ValueError("Duplicate snapshot path")
        language = FORMATS.get(relative.suffix)
        if language != entry["language"]:
            raise ValueError("Manifest language disagrees with the pinned extension map")
        path = snapshot / name
        row = rows[name] = {**entry, "status": "ready"}
        if not path.exists():
            row["status"] = "missing"
            continue
        if path.resolve() != path or not path.is_file():
            row["status"] = "unsafe_path"
            continue
        if language is None:
            row["status"] = "unsupported"
            continue
        if path.stat().st_size > limit:
            row["status"] = "oversize"
            continue
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            row["status"] = "digest_mismatch"
            continue
        if not data:
            row["status"] = "empty"
            continue
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            row["status"] = "invalid_utf8"
            continue
        target = output / name
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_bytes(data)
        target.chmod(0o444)
    return rows


TS_LAUNCHER = """
import os, sys
node, probe, cache, name = sys.argv[1:]
with open(name, 'rb') as data:
    os.dup2(data.fileno(), 0)
    os.execve(node, [node, probe, 'parse'], {**os.environ, 'KNOTFOX_PHASE01_CACHE': cache})
"""


def parser_registration():
    report = read_json(runner.EVIDENCE / "ts-parser.json")
    lock = runner.sha256(TOOLS / "package-lock.json")
    dependencies = read_json(TOOLS / "package.json")["dependencies"]
    if report["lock_sha256"] != lock or report["versions"] != dependencies:
        raise ValueError("The shared TypeScript parser lock is unverified")
    return {"lock_sha256": lock, "version": report["versions"]["@typescript-eslint/parser"],
            "resolved_parser": report["resolved_parser"]}


def syntax(name, language, work, cache, ts_info):
    if language == "python":
        try:
            ast.parse((work / name).read_bytes(), filename=name)
        except SyntaxError as error:
            return {"status": "syntax_error", "line": error.lineno, "column": error.offset}
        return {"status": "valid"}
    if language not in {"javascript", "typescript"}:
        return {"status": "not_checked"}
    node = shutil.which("node", path="/usr/bin:/bin")
    if not node or not ts_info:
        return {"status": "tool_error"}
    parsed = runner.run([node, "--version"], cwd=work)
    if parsed.exit != 0 or parsed.stdout.strip() != b"v26.13.1":
        return {"status": "tool_error"}
    probe = runner.run_isolated([PYTHON, "-I", "-B", "-c", TS_LAUNCHER, node,
                                 str(runner.ROOT / "ts_probe.cjs"), str(cache), name], cwd=work)
    if probe.status != "exited" or probe.exit not in {0, 1}:
        return {"status": "tool_error", "exit": probe.exit}
    data = json.loads(probe.stdout)
    if (probe.exit, data.get("status")) == (0, "valid"):
        return {"status": "valid", "exit": 0}
    if (probe.exit, data.get("status")) == (1, "syntax_error"):
        return {"status": "syntax_error", "exit": 1, "line": data["line"], "column": data["column"]}
    return {"status": "tool_error", "exit": probe.exit}


def syntax_for_scope(rows, work, cache):
    required = any(row["language"] in {"javascript", "typescript"} for row in rows.values())
    try:
        ts_info = parser_registration() if required else None
    except (OSError, ValueError, KeyError):
        ts_info = None
    for name, row in rows.items():
        if row["status"] != "ready":
            continue
        row["syntax"] = syntax(name, row["language"], work, cache, ts_info)
        if row["syntax"]["status"] not in {"valid", "not_checked"}:
            row["status"] = row["syntax"]["status"]
    return ts_info


def line_union(eligible, pairs):
    covered = {name: set() for name in eligible}
    for pair in pairs:
        for name, first, last in pair:
            if name not in eligible or not 0 < first <= last:
                raise ValueError("Clone coordinates disagree with the analyzed input scope")
            covered[name].update(line for line in eligible[name] if first <= line <= last)
    return {name: sorted(lines) for name, lines in covered.items()}


def scan_cli(binary, work, scratch, names, config, *, invalid=False):
    config_path = scratch / "trusted-jscpd.json"
    runner.write_json(config_path, {**config, "noColors": True})
    if invalid:
        config_path.write_text("{", encoding="utf-8")
    output = scratch / "report"
    output.mkdir()
    result = runner.run_isolated([str(binary), "--config", str(config_path), "--kind", "exact",
                         "--no-gitignore", "--fail-on-empty", "--no-colors", "--absolute",
                         "--output", str(output), "--", *(names or ["."])],
                        cwd=work, readonly=[config_path], writable=[output],
                        timeout=80, limit=2 << 20, file_limit=80 << 20)
    result_path = output / "jscpd-report.json"
    data = None
    if result_path.is_file() and result.exit == 0:
        if result_path.stat().st_size > 80 << 20:
            raise ValueError("jscpd report exceeds the bounded spike input")
        data = read_json(result_path)
    return result.exit, result.status, data


def adapter_lines(adapter, work, names, rows, config):
    args = [arg for name in names for arg in (rows[name]["language"], name)]
    result = runner.run_isolated([str(adapter), str(config["minTokens"]), str(config["minLines"]),
                         str(config["maxLines"]), *args], cwd=work, timeout=90, limit=24 << 20)
    if result.exit != 0:
        raise ValueError("Cpd API file preparation failed")
    eligible, described = {}, {}
    for line in result.stdout.decode().splitlines():
        name, tokens, reported_lines, *coords = line.split("\t")
        if name not in names or name in eligible:
            raise ValueError("Unexpected Cpd API source identity")
        physical_lines = len((work / name).read_bytes().split(b"\n"))
        integers = [int(item) for item in coords]
        if not integers or sorted(set(integers)) != integers or not 0 < integers[0] <= integers[-1] <= physical_lines:
            raise ValueError("Unexpected Cpd API line coordinates")
        eligible[name] = integers
        described[name] = {"display_tokens": int(tokens), "cli_lines": int(reported_lines)}
    return eligible, described


def clone_side(raw, work, eligible):
    # Relative jscpd reports can shorten distinct nested files to the same basename.
    reported = Path(raw["name"])
    if not reported.is_absolute() or not reported.is_relative_to(work):
        raise ValueError("Clone side is outside the trusted staged snapshot")
    name = reported.relative_to(work).as_posix()
    if name not in eligible:
        raise ValueError("Unexpected clone side path")
    first, last = raw["start"], raw["end"]
    if not 0 < first <= last <= len((work / name).read_bytes().split(b"\n")):
        raise ValueError("Clone side extends outside the source")
    result = {"path": name, "start": first, "end": last}
    for key, line in (("startLoc", first), ("endLoc", last)):
        location = {part: raw[key][part] for part in ("line", "column", "position")}
        if location["line"] != line or any(type(value) is not int or value < 0 for value in location.values()):
            raise ValueError("Invalid clone side location")
        result[key] = location
    return result


def metric(numerator, denominator, complete):
    return {"numerator": numerator, "denominator": denominator,
            "complete": bool(complete and denominator > 0)}


def measure_clones(snapshot, manifest, *, invalid_config=False):
    """Return D, exact pair coordinates, and per-file scope for a verified source manifest."""
    tool = read_json(TOOLS / "clones.json")
    binary, adapter, _ = check_clone_cache(tool)
    config = tool["config"]
    with tempfile.TemporaryDirectory(prefix="knotfox-clones-") as directory:
        scratch = Path(directory)
        work = scratch / "snapshot"
        work.mkdir()
        rows = stage(snapshot, manifest, work, limit=1 << 20)
        ts_info = syntax_for_scope(rows, work, runner.CACHE)
        names = [name for name, row in rows.items() if row["status"] == "ready"]
        # Only staged candidates with trusted syntax may reach the scanner.
        for name, row in rows.items():
            if row["status"] != "ready":
                (work / name).unlink(missing_ok=True)
        exit_code, process, raw = scan_cli(binary, work, scratch, names, config, invalid=invalid_config)
        eligible, counts = adapter_lines(adapter, work, names, rows, config)
        stats = None
        pairs = []
        observed_coverage = False
        if raw is not None and exit_code == 0:
            totals = raw["statistics"]["total"]
            stats = {key: totals[key] for key in ("sources", "lines", "tokens", "clones", "duplicatedLines")}
            by_format = {}
            for name, count in counts.items():
                scope = by_format.setdefault(rows[name]["language"], Counter())
                scope.update({"sources": 1, "lines": count["cli_lines"], "tokens": count["display_tokens"]})
            expected = {fmt: {key: row[key] for key in ("sources", "lines", "tokens")}
                        for fmt, row in raw["statistics"]["formats"].items()}
            observed_coverage = by_format == expected and stats["sources"] == len(eligible) > 0
            for pair in raw["duplicates"]:
                if pair["kind"] != "exact":
                    raise ValueError("Non-exact output from the exact-only run")
                pairs.append({
                    "firstFile": clone_side(pair["firstFile"], work, eligible),
                    "secondFile": clone_side(pair["secondFile"], work, eligible),
                    "format": pair["format"], "kind": pair["kind"], "tokens": pair["tokens"],
                })
        pairs.sort(key=lambda row: (row["firstFile"]["path"], row["firstFile"]["start"],
                                   row["secondFile"]["path"], row["secondFile"]["start"]))
        coordinates = [
            [(side["path"], side["start"], side["end"]) for side in (pair["firstFile"], pair["secondFile"])]
            for pair in pairs
        ]
        duplicated = line_union(eligible, coordinates)
        for name in names:
            rows[name]["status"] = "analyzed" if name in eligible and observed_coverage else "excluded_by_cpd"
        ratio = metric(sum(map(len, duplicated.values())), sum(map(len, eligible.values())),
                       observed_coverage and len(eligible) == len(rows))
        classification = "incomplete"
        if ratio["complete"]:
            classification = "finding" if pairs else "clean"
        elif invalid_config or (names and (process != "exited" or (exit_code != 0 and eligible))):
            classification = "tool_error"
        return {"status": classification, "scope": list(rows.values()), "exit": exit_code,
                "process": process, "eligible": eligible, "duplicated": duplicated,
                "pairs": pairs, "cli_statistics": stats, "cli_api_coverage_match": observed_coverage,
                "D": ratio, "parser": ts_info}


def fixture_scan(files, operation, **options):
    with tempfile.TemporaryDirectory(prefix="knotfox-structure-fixture-") as directory:
        root = Path(directory)
        contents = {name: source.encode("utf-8") for name, source in files.items()}
        for name, data in contents.items():
            if data != b"<missing>":
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
        return operation(root, source_manifest(contents), **options)


def run_clones(fixture):
    tool = read_json(TOOLS / "clones.json")
    _, _, adapter = check_clone_cache(tool)
    manual, sources = fixture["manual"], fixture["sources"]
    eligible, pairs = manual["union_eligible"], manual["union_pairs"]
    union = {"duplicated": line_union(eligible, pairs),
             "reordered": line_union(eligible, [list(reversed(pair)) for pair in reversed(pairs)]),
             "without_repeat": line_union(eligible, pairs[:-1])}
    cases = {}
    for language in ("py", "ts", "js"):
        duplicate = sources[language]
        a, b, unique = f"a.{language}", f"b.{language}", f"unique.{language}"
        pair = {a: duplicate, b: duplicate, unique: sources[unique]}
        variants = {
            "pair": pair, "clean": {unique: sources[unique]},
            "missing": {**pair, f"missing.{language}": "<missing>"},
            "malformed": {f"bad.{language}": sources[f"bad.{language}"]},
            "repeated": {**pair, f"c.{language}": duplicate},
            "shift": {**pair, b: "\n" + duplicate},
            "crlf": {**pair, b: duplicate.replace("\n", "\r\n")},
            "self": {a: duplicate + "\n" + duplicate, unique: sources[unique]},
        }
        for label, files in variants.items():
            cases[f"{language}-{label}"] = fixture_scan(files, measure_clones)
    cases["ts-nested-identical-basename"] = fixture_scan({
        "a/index.ts": sources["ts"], "b/index.ts": sources["ts"], "c/index.ts": sources["unique.ts"],
    }, measure_clones)
    cases["other_formats"] = fixture_scan({path: sources[path] for path in (
        "sample.go", "sample.rs", "sample.c", "sample.cpp")}, measure_clones)
    cases["empty"] = fixture_scan({}, measure_clones)
    cases["unsupported"] = fixture_scan({"unsupported.txt": sources["unsupported.txt"]}, measure_clones)
    cases["bad_config"] = fixture_scan({"a.py": sources["py"]}, measure_clones, invalid_config=True)
    return {"schema": 1, "unit": tool["coverage"]["unit"], "config": tool["config"],
            "fixture_sha256": fixture_sha256(fixture),
            "candidate": {"status": "no_go", "reason": "CLI statistics have no per-file token lines and count the first side"},
            "alternative": {"status": "go", "method": "pinned Cpd FilePreparer coordinates plus exact CLI pairs",
                            "build": adapter, "upstream_commit": tool["adapter_source"]["commit"]},
            "controls": {"overlap": union}, "cases": cases}


def check_clones(report, fixture):
    tool = read_json(TOOLS / "clones.json")
    if (
        report["fixture_sha256"] != fixture_sha256(fixture) or report["config"] != tool["config"]
        or report["unit"] != tool["coverage"]["unit"]
        or report["candidate"]["status"] != "no_go" or report["alternative"]["status"] != "go"
        or report["alternative"]["build"] != check_clone_cache(tool)[2]
    ):
        raise ValueError("Clone report does not describe the verified experiment")
    manual = fixture["manual"]
    if any(lines != manual["union_expected"] for lines in report["controls"]["overlap"].values()):
        raise ValueError("Overlapping sides did not match the manual line union")
    cases = report["cases"]
    for name, case in cases.items():
        eligible = case["eligible"]
        pairs = [
            [(side["path"], side["start"], side["end"]) for side in (pair["firstFile"], pair["secondFile"])]
            for pair in case["pairs"]
        ]
        actual = line_union(eligible, pairs)
        if actual != case["duplicated"] or case["D"] != metric(
            sum(map(len, actual.values())), sum(map(len, eligible.values())),
            case["cli_api_coverage_match"] and len(eligible) == len(case["scope"]) and case["exit"] == 0,
        ):
            raise ValueError(f"{name}: invalid line membership or D completeness")
    for language in ("py", "ts", "js"):
        lines = manual["javascript_lines"] if language == "js" else manual["block_lines"]
        shifted = [line + 1 for line in lines] if language == "js" else manual["shifted_lines"]
        a, b, unique = f"a.{language}", f"b.{language}", f"unique.{language}"
        expected = {a: lines, b: lines, unique: manual["eligible_unique_lines"]}
        for label in ("pair", "crlf", "shift", "repeated"):
            result = cases[f"{language}-{label}"]
            wanted = dict(expected)
            if label == "shift":
                wanted[b] = shifted
            if label == "repeated":
                wanted[f"c.{language}"] = lines
            duplicate = {**wanted, unique: []}
            if result["status"] != "finding" or result["eligible"] != wanted or result["duplicated"] != duplicate:
                raise ValueError(f"{language}-{label}: token scope or slice union differs from manual expectations")
            if not any(
                {side["path"]: (side["start"], side["end"])
                 for side in (pair["firstFile"], pair["secondFile"])}
                == {a: (1, lines[-1]), b: (wanted[b][0], wanted[b][-1])}
                for pair in result["pairs"]
            ):
                raise ValueError(f"{language}-{label}: reported clone coordinates differ")
            if result["D"] != metric(sum(map(len, duplicate.values())), sum(map(len, wanted.values())), True):
                raise ValueError(f"{language}-{label}: D differs")
        clean = cases[f"{language}-clean"]
        if clean["status"] != "clean" or clean["D"] != metric(0, 1, True):
            raise ValueError(f"{language}: a scanned file with no clones must count in E")
        for label, status in (("missing", "missing"), ("malformed", "syntax_error")):
            case = cases[f"{language}-{label}"]
            if case["D"]["complete"] or status not in {row["status"] for row in case["scope"]}:
                raise ValueError(f"{language}-{label}: the required scope was incorrectly declared complete")
        own = cases[f"{language}-self"]
        own_lines = (manual["self_duplicate_lines"] if language != "js" else
                     lines + [line + 8 for line in lines])
        if own["duplicated"] != {a: own_lines, unique: []} or not own["D"]["complete"]:
            raise ValueError(f"{language}: same-file duplicate line ownership differs")
    if cases["other_formats"]["status"] != "clean" or len(cases["other_formats"]["eligible"]) != 4:
        raise ValueError("Go, Rust, C and C++ format smoke tests did not prove coverage")
    nested = cases["ts-nested-identical-basename"]
    if (nested["D"] != metric(12, 13, True) or len(nested["pairs"]) != 1
            or {nested["pairs"][0][side]["path"] for side in ("firstFile", "secondFile")}
            != {"a/index.ts", "b/index.ts"} or nested["duplicated"].get("c/index.ts") != []):
        raise ValueError("Identical basenames lost their scoped clone path identity")
    if any(cases[case]["D"]["complete"] for case in ("empty", "unsupported", "bad_config")):
        raise ValueError("Empty, unsupported or failed scope cannot produce a complete fraction")
    if cases["bad_config"]["status"] != "tool_error":
        raise ValueError("Invalid trusted configuration was not an error")


def lizard_call(launcher, wheels, args, work):
    return runner.run_isolated([PYTHON, "-I", "-B", "-c", launcher, *wheels, *args],
                               cwd=work, timeout=80, limit=32 << 20)


def csv_rows(stdout, allowed):
    rows = {}
    for fields in csv.reader(stdout.decode().splitlines()):
        nloc, ccn, _, _, _, _, path, name, _, start, end = fields
        if path not in allowed:
            raise ValueError("Unexpected source identity in Lizard CSV")
        rows.setdefault(path, Counter())[(name, int(start), int(end), int(nloc), int(ccn))] += 1
    return rows


def xml_rows(stdout, allowed):
    root = ET.fromstring(stdout)
    if root.tag != "cppncss":
        raise ValueError("Unexpected Lizard XML root")
    files = {}
    for node in root.findall("./measure[@type='File']/item"):
        path = node.attrib["name"]
        _, nloc, _, functions = [int(value.text) for value in node.findall("value")]
        if path not in allowed or path in files:
            raise ValueError("Unexpected source identity in Lizard XML")
        files[path] = (nloc, functions)
    functions = Counter()
    for node in root.findall("./measure[@type='Function']/item"):
        _, nloc, ccn = [int(value.text) for value in node.findall("value")]
        functions[(node.attrib["name"], nloc, ccn)] += 1
    return files, functions


def owned_function_lines(path, raw, physical_lines):
    owners = {}
    for function in raw:
        start, end, ccn = function["start"], function["end"], function["ccn"]
        credited = function["credited"]
        if not (
            0 < start <= end <= physical_lines and ccn >= 1
            and len(credited) == function["raw_nloc"]
            and all(start <= line <= end for line in credited)
        ):
            raise ValueError("Lizard event counts or physical line bounds differ")
        rank = (start, -end, function["order"])
        for line in credited:
            if line not in owners or rank > owners[line][0]:
                owners[line] = (rank, function["order"])
    assigned = {}
    for line, (_, order) in sorted(owners.items()):
        assigned.setdefault(order, []).append(line)
    results = []
    for function in raw:
        owned = assigned.get(function["order"], [])
        length, ccn = len(owned), function["ccn"]
        name = function["name"]
        if len(name) > 512 or any(ord(character) < 32 for character in name):
            name = f"sha256:{hashlib.sha256(name.encode()).hexdigest()}"
        results.append({
            **{key: function[key] for key in ("start", "end", "raw_nloc", "ccn")},
            "name": name, "path": path, "credited": sorted(function["credited"]), "owned": owned, "nloc": length,
            "primary_reasons": (["CCN>15"] if ccn > 15 else []) + (["NLOC>60"] if length > 60 else []),
            "sensitivity_reasons": (["CCN>10"] if ccn > 10 else []) + (["NLOC>60"] if length > 60 else []),
        })
    return sorted(results, key=lambda row: (row["start"], row["end"], row["name"]))


def measure_functions(snapshot, manifest, *, syntax_cache=None, verify_xml=False):
    """Return F/F10, unique line owners, and verified per-file coverage."""
    tool = read_json(TOOLS / "functions.json")
    wheels = check_functions_cache(tool)
    cache = runner.CACHE if syntax_cache is None else syntax_cache
    with tempfile.TemporaryDirectory(prefix="knotfox-functions-") as directory:
        work = Path(directory)
        rows = stage(snapshot, manifest, work, limit=1 << 20)
        ts_info = syntax_for_scope(rows, work, cache)
        for name, row in rows.items():
            if row["status"] == "ready" and any(
                directive in (work / name).read_bytes()
                for directive in (b"#lizard forgive", b"GENERATED CODE")
            ):
                row["status"] = "lizard_source_directive"
        names = [name for name, row in rows.items() if row["status"] == "ready"]
        formats, functions, measurements = {}, [], {}
        if names:
            observed = lizard_call(LIZARD_OBSERVER, wheels, names, work)
            result = lizard_call(LIZARD_LAUNCHER, wheels, ["--csv", "--", *names], work)
            formats["csv"] = {"exit": result.exit, "status": result.status}
            formats["adapter"] = {"exit": observed.exit, "status": observed.status}
            if result.exit == 0 and observed.exit == 0 and not (result.stderr or observed.stderr):
                raw_csv = csv_rows(result.stdout, names)
                for line in observed.stdout.decode().splitlines():
                    observed_file = json.loads(line)
                    name = observed_file["path"]
                    if name not in names or name in measurements:
                        raise ValueError("Unexpected adapter source identity")
                    raw = observed_file["functions"]
                    signature = Counter(
                        (row["name"], row["start"], row["end"], row["raw_nloc"], row["ccn"]) for row in raw
                    )
                    physical_lines = len((work / name).read_bytes().splitlines())
                    if signature != raw_csv.get(name, Counter()):
                        rows[name]["status"] = "csv_adapter_mismatch"
                        continue
                    try:
                        owned = owned_function_lines(name, raw, physical_lines)
                    except ValueError:
                        rows[name]["status"] = "unverified_line_owners"
                        continue
                    functions.extend(owned)
                    row = rows[name]
                    row["status"] = "analyzed" if raw else "analyzed_no_functions"
                    row["file_nloc"] = observed_file["file_nloc"]
                    row["functions"] = len(raw)
                    row["function_nloc"] = sum(func["nloc"] for func in owned)
                    if row["file_nloc"] < row["function_nloc"]:
                        row["status"] = "unverified_line_owners"
                    measurements[name] = observed_file
            if verify_xml:
                xml = lizard_call(LIZARD_LAUNCHER, wheels, ["--xml", "--", *names], work)
                formats["xml"] = {"exit": xml.exit, "status": xml.status, "matches": False}
                if xml.exit == 0 and not xml.stderr:
                    xml_files, xml_functions = xml_rows(xml.stdout, names)
                    expected_files = {name: (row["file_nloc"], len(row["functions"]))
                                      for name, row in measurements.items()}
                    expected_functions = Counter(
                        (f"{func['name']}(...) at {row['path']}:{func['start']}", func["raw_nloc"], func["ccn"])
                        for row in measurements.values() for func in row["functions"]
                    )
                    formats["xml"]["matches"] = ((xml_files, xml_functions) ==
                                                 (expected_files, expected_functions))
        for row in rows.values():
            if row["status"] == "ready":
                row["status"] = "lizard_tool_error"
        complete = all(row["status"] in {"analyzed", "analyzed_no_functions"} for row in rows.values())
        complete = complete and (not verify_xml or formats.get("xml", {}).get("matches"))
        denominator = sum(row["nloc"] for row in functions)
        primary = sum(row["nloc"] for row in functions if row["primary_reasons"])
        sensitive = sum(row["nloc"] for row in functions if row["sensitivity_reasons"])
        result = metric(primary, denominator, complete)
        status = ("finding" if primary else "clean") if result["complete"] else "incomplete"
        return {"status": status, "scope": list(rows.values()), "functions": functions,
                "formats": formats, "parser": ts_info, "F": result,
                "F10": metric(sensitive, denominator, complete)}


def observe_lizard_error(name, content, *, flags=()):
    tool = read_json(TOOLS / "functions.json")
    wheels = check_functions_cache(tool)
    with tempfile.TemporaryDirectory(prefix="knotfox-lizard-error-") as directory:
        work = Path(directory)
        (work / name).write_text(content, encoding="utf-8")
        result = lizard_call(LIZARD_LAUNCHER, wheels, ["--csv", *flags, "--", name], work)
        return {"exit": result.exit, "status": result.status, "diagnostic_present": bool(result.stderr),
                "reported_functions": sum(map(sum, (
                    rows.values() for rows in csv_rows(result.stdout, [name]).values()
                ))) if result.exit == 0 else None}


def observe_lizard_import(tool):
    probe = LIZARD_ENVIRONMENT + """
import json
print(json.dumps({'python_isolated': bool(sys.flags.isolated),
                  'snapshot_on_sys_path': os.getcwd() in sys.path,
                  'wheel_origin_verified': lizard.__file__ == entry}))
"""
    with tempfile.TemporaryDirectory(prefix="knotfox-lizard-import-") as directory:
        result = lizard_call(probe, check_functions_cache(tool), [], Path(directory))
    if result.exit != 0 or result.stderr:
        raise ValueError("Could not verify the source-only Lizard import boundary")
    return json.loads(result.stdout)


def run_functions(fixture):
    tool = read_json(TOOLS / "functions.json")
    sources = fixture["sources"]
    cases = {}
    for name, source in sources.items():
        case = {"nested.py": "nested-python", "nested.ts": "nested-typescript",
                "nested.js": "nested-javascript"}.get(name, name)
        cases[case] = fixture_scan({name: source}, measure_functions, verify_xml=True)
        if name.startswith("invalid."):
            cases[case]["raw_without_preflight"] = observe_lizard_error(name, source)
    for oracle in fixture["boundaries"]:
        name = oracle["name"]
        source = oracle["prefix"] + oracle["line"] * oracle["repeat"] + oracle["suffix"]
        cases[name] = fixture_scan({name: source}, measure_functions, verify_xml=True)
    with tempfile.TemporaryDirectory(prefix="knotfox-parser-unavailable-") as empty:
        cases["missing-parser"] = fixture_scan({"valid.ts": sources["valid.ts"]}, measure_functions,
                                               syntax_cache=Path(empty), verify_xml=True)
    cases["missing-file"] = fixture_scan({"missing.py": "<missing>"}, measure_functions, verify_xml=True)
    cases["unsupported"] = fixture_scan({"file.txt": "unrecognized language\n"}, measure_functions,
                                        verify_xml=True)
    cases["empty"] = fixture_scan({}, measure_functions, verify_xml=True)
    control = observe_lizard_error("valid.py", sources["valid.py"], flags=("--no-such-option",))
    return {"schema": 1, "unit": tool["coverage"]["unit"], "fixture_sha256": fixture_sha256(fixture),
            "candidate": {"status": "no_go", "reason": "Raw CSV adds a nested header to two NLOC values"},
            "alternative": {"status": "go", "method": "Pinned Lizard line events with unique owners checked against CSV/XML"},
            "parser": parser_registration(), "wheelhouse": tool["wheelhouse"], "cases": cases,
            "invalid_argument": control, "launch_boundary": observe_lizard_import(tool)}


def check_functions(report, fixture):
    tool = read_json(TOOLS / "functions.json")
    check_functions_cache(tool)
    if (
        report["fixture_sha256"] != fixture_sha256(fixture) or report["wheelhouse"] != tool["wheelhouse"]
        or report["unit"] != tool["coverage"]["unit"]
        or report["candidate"]["status"] != "no_go" or report["alternative"]["status"] != "go"
    ):
        raise ValueError("Function report does not describe the verified experiment")
    if report["launch_boundary"] != {
        "python_isolated": True, "snapshot_on_sys_path": False, "wheel_origin_verified": True,
    }:
        raise ValueError("Function report lacks the verified Lizard import boundary")
    cases = report["cases"]
    aliases = {**fixture["manual_nested"], "javascript": fixture["manual_nested"]["typescript"]}
    for name, wanted in aliases.items():
        nested = cases[f"nested-{name}"]
        actual = {
            row["name"]: {key: row[key] for key in ("raw_nloc", "ccn", "start", "end", "owned")}
            for row in nested["functions"]
        }
        if actual != wanted:
            raise ValueError(f"Nested {name} ownership differs from the manual oracle")
        nloc = sum(len(function["owned"]) for function in wanted.values())
        if nested["F"] != metric(0, nloc, True):
            raise ValueError(f"Nested {name} denominator differs")
    for oracle in fixture["boundaries"]:
        case = cases[oracle["name"]]
        if len(case["functions"]) != 1:
            raise ValueError(f"One boundary function was expected for {oracle['name']}")
        function = case["functions"][0]
        if (function["ccn"], function["nloc"], function["owned"]) != (
            oracle["ccn"], oracle["nloc"], list(range(1, oracle["nloc"] + 1))
        ):
            raise ValueError(f"Raw function metrics differ at {oracle['name']}")
        if case["F"] != metric(oracle["primary"], oracle["nloc"], True):
            raise ValueError(f"Primary F differs at {oracle['name']}")
        if case["F10"] != metric(oracle["sensitive"], oracle["nloc"], True):
            raise ValueError(f"Sensitivity F differs at {oracle['name']}")
    for language in ("py", "ts", "js"):
        invalid = cases[f"invalid.{language}"]
        expected_column = {"py": 13, "ts": 42, "js": 26}[language]
        if invalid["F"]["complete"] or invalid["scope"][0]["status"] != "syntax_error":
            raise ValueError(f"Malformed {language} received a complete F")
        syntax_result = invalid["scope"][0]["syntax"]
        if (syntax_result["line"], syntax_result["column"]) != (1, expected_column):
            raise ValueError(f"Malformed {language} lacks the expected parser location")
        valid = cases[f"valid.{language}"]
        if (len(valid["functions"]) != 1 or valid["status"] != "clean"
                or valid["F"] != metric(0, 2 if language == "py" else 1, True)):
            raise ValueError(f"Valid {language} has no confirmed clean denominator")
    if cases["missing-parser"]["scope"][0]["status"] != "tool_error":
        raise ValueError("Missing TypeScript parser did not fail closed")
    if report["parser"] != parser_registration():
        raise ValueError("TypeScript parser provenance differs from the shared lock")
    for name, case in cases.items():
        seen = set()
        for row in case["functions"]:
            if row["raw_nloc"] != len(row["credited"]) or row["nloc"] != len(row["owned"]):
                raise ValueError(f"{name}: inconsistent function line counts")
            for line in row["owned"]:
                key = (row["path"], line)
                if key in seen or line not in row["credited"] or not row["start"] <= line <= row["end"]:
                    raise ValueError(f"{name}: an owned line is counted twice or outside its function")
                seen.add(key)
        denominator = len(seen)
        for key, reasons in (("F", "primary_reasons"), ("F10", "sensitivity_reasons")):
            expected = metric(sum(row["nloc"] for row in case["functions"] if row[reasons]),
                              denominator, case[key]["complete"])
            if case[key] != expected:
                raise ValueError(f"{name}: inconsistent {key} fraction")
        if case["F"]["complete"] and not case["formats"]["xml"]["matches"]:
            raise ValueError(f"{name}: XML and CSV do not describe the same scope")
    for name in ("sample.go", "sample.rs", "sample.c", "sample.cpp"):
        if cases[name]["F"] != metric(0, 3, True):
            raise ValueError(f"{name}: format smoke test did not measure the expected function")
    for name in ("missing-parser", "missing-file", "unsupported", "empty", "zero.ts"):
        if cases[name]["F"]["complete"]:
            raise ValueError(f"{name}: missing or empty scope cannot be rated")
    if cases["zero.ts"]["scope"][0]["status"] != "analyzed_no_functions":
        raise ValueError("Valid zero-function scope was not distinguished")
    if report["invalid_argument"]["exit"] != 2 or not report["invalid_argument"]["diagnostic_present"]:
        raise ValueError("CLI configuration error did not return a distinct outcome")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "run", "check"))
    parser.add_argument("experiment", nargs="?", choices=("clones", "functions"))
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            if args.experiment in (None, "clones"):
                prepare_clones(read_json(TOOLS / "clones.json"))
            if args.experiment in (None, "functions"):
                prepare_functions(read_json(TOOLS / "functions.json"))
        else:
            if args.experiment is None:
                parser.error("choose clones or functions")
            fixture = read_json(FIXTURE)[args.experiment]
            evidence = runner.EVIDENCE / f"{args.experiment}.json"
            if args.experiment == "functions":
                run, check = run_functions, check_functions
            else:
                run, check = run_clones, check_clones
            report = run(fixture) if args.command == "run" else read_json(evidence)
            check(report, fixture)
            if args.command == "run":
                runner.write_json(evidence, report)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(f"Structural {args.command} failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
