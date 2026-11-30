use knotfox::{
    Error, FindingConfidence, Result, RunReport, Runtime, Workspace, application, check, fixture, mcp,
    remote_client::{self, CheckResult, Mode},
};
use std::{
    env,
    ffi::OsString,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
};

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_signal: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

struct Options {
    config: Option<PathBuf>,
    workspace: Option<String>,
    json: bool,
    advisories: bool,
    mode: Mode,
    profile: Option<String>,
    assessment: Option<String>,
    cursor: Option<String>,
    command: Command,
}

enum Command {
    Check,
    Result(String),
    Compare { base: Option<String>, head: String, offset: Option<usize> },
    BaselineSet { run: String, expected: Option<u64> },
    BaselineShow,
    BaselineAssessment(String),
    Capabilities,
    Doctor,
    McpServe,
    SnapshotPreview,
    RemoteEnable(RemoteOptions),
    RemoteDisable,
}

impl Command {
    fn invalid_argument(&self) -> Error {
        Error(match self {
            Self::McpServe => "invalid_mcp_argument",
            Self::Check => "invalid_check_argument",
            Self::Result(_) => "invalid_result_argument",
            Self::Compare { .. } => "invalid_compare_argument",
            Self::BaselineSet { .. } | Self::BaselineShow | Self::BaselineAssessment(_) => "invalid_baseline_argument",
            Self::Capabilities => "invalid_capabilities_argument",
            Self::Doctor => "invalid_doctor_argument",
            Self::SnapshotPreview => "invalid_snapshot_argument",
            Self::RemoteEnable(_) | Self::RemoteDisable => "invalid_remote_argument",
        })
    }
}

#[derive(Default)]
struct RemoteOptions {
    endpoint: Option<String>,
    project: Option<String>,
    token_file: Option<PathBuf>,
    ca_file: Option<PathBuf>,
}

impl Options {
    fn parse(args: impl Iterator<Item = OsString>) -> Result<Self> {
        let mut args = args.peekable();
        let config = if args.next_if(|arg| arg == "--config").is_some() {
            Some(PathBuf::from(args.next().ok_or(Error("missing_config_path"))?))
        } else {
            None
        };
        let command = match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
            Some("check") => Command::Check,
            Some("result") => Command::Result(
                args.next()
                    .and_then(|id| id.into_string().ok())
                    .ok_or(Error("run_not_found"))?,
            ),
            Some("compare") => {
                let first = args.next().and_then(|id| id.into_string().ok())
                    .filter(|id| !id.starts_with("--")).ok_or(Error("run_not_found"))?;
                let second = args.next_if(|id| !id.to_string_lossy().starts_with("--"));
                match second {
                    Some(id) => Command::Compare { base: Some(first),
                        head: id.into_string().map_err(|_| Error("run_not_found"))?, offset: None },
                    None => Command::Compare { base: None, head: first, offset: None },
                }
            }
            Some("baseline") => match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
                Some("set") => Command::BaselineSet {
                    run: args.next().and_then(|id| id.into_string().ok())
                        .ok_or(Error("run_not_found"))?,
                    expected: None,
                },
                Some("show") => Command::BaselineShow,
                Some("assessment") => Command::BaselineAssessment(args.next()
                    .and_then(|id| id.into_string().ok()).ok_or(Error("run_not_found"))?),
                _ => return Err(Error("invalid_baseline_argument")),
            },
            Some("capabilities") => Command::Capabilities,
            Some("doctor") => Command::Doctor,
            Some("mcp") if args.next().is_some_and(|arg| arg == "serve") => Command::McpServe,
            Some("snapshot") if args.next().is_some_and(|arg| arg == "preview") => {
                Command::SnapshotPreview
            }
            Some("remote") => match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
                Some("enable") => Command::RemoteEnable(RemoteOptions::default()),
                Some("disable") => Command::RemoteDisable,
                _ => return Err(Error("invalid_remote_argument")),
            },
            _ => {
                return Err(Error(
                    "usage: qtk [--config PATH] check [--workspace ID] [--mode auto|local|remote] [--profile default|standard|extended] [--json] | result RUN_ID [--mode auto|local|remote] [--assessment ID] [--advisories] | compare [BASE_RUN] HEAD_RUN [--mode auto|local|remote] [--assessment ID] [--offset N|--cursor TOKEN] [--json] | baseline set RUN [--expect-revision N] | baseline show | baseline assessment RUN | doctor | capabilities | mcp serve --workspace ID | snapshot preview --workspace ID | remote enable|disable --workspace ID",
                ));
            }
        };
        let mut command = command;
        let mcp = matches!(command, Command::McpServe);
        let mut workspace = None;
        let mut json = false;
        let mut advisories = false;
        let mut mode = None;
        let mut profile = None;
        let mut assessment = None;
        let mut cursor = None;
        while let Some(arg) = args.next() {
            match arg.to_str() {
                Some("--json") if !mcp && !json => json = true,
                Some("--advisories") if !advisories && matches!(command, Command::Result(_)) => {
                    advisories = true;
                }
                Some("--workspace")
                    if workspace.is_none() && !matches!(command, Command::Capabilities) =>
                {
                    workspace = Some(
                        args.next()
                            .and_then(|id| id.into_string().ok())
                            .ok_or(Error("invalid_workspace"))?,
                    );
                }
                Some("--mode")
                    if mode.is_none() && (mcp || matches!(command, Command::Check | Command::Result(_) | Command::Compare { .. })) =>
                {
                    let value = args.next().and_then(|value| value.into_string().ok())
                        .ok_or(Error("invalid_mode"))?;
                    mode = Some(Mode::parse(&value)?);
                }
                Some("--offset") => {
                    let Command::Compare { offset, .. } = &mut command else {
                        return Err(command.invalid_argument());
                    };
                    if offset.is_some() {
                        return Err(Error("invalid_comparison_offset"));
                    }
                    *offset = Some(args.next().and_then(|value| value.into_string().ok())
                        .and_then(|value| value.parse().ok()).ok_or(Error("invalid_comparison_offset"))?);
                }
                Some("--assessment") if assessment.is_none() && matches!(command, Command::Result(_) | Command::Compare { .. }) => {
                    assessment = Some(args.next().and_then(|id| id.into_string().ok())
                        .filter(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
                        .ok_or(Error("invalid_assessment_id"))?);
                }
                Some("--cursor") if cursor.is_none() && matches!(command, Command::Compare { .. }) => {
                    cursor = Some(args.next().and_then(|id| id.into_string().ok())
                        .ok_or(Error("invalid_cursor"))?);
                }
                Some("--expect-revision") => {
                    let Command::BaselineSet { expected, .. } = &mut command else {
                        return Err(command.invalid_argument());
                    };
                    if expected.is_some() {
                        return Err(Error("invalid_baseline_revision"));
                    }
                    *expected = Some(args.next().and_then(|value| value.into_string().ok())
                        .and_then(|value| value.parse().ok()).ok_or(Error("invalid_baseline_revision"))?);
                }
                Some("--profile") if profile.is_none() && matches!(command, Command::Check) => {
                    profile = Some(args.next().and_then(|value| value.into_string().ok())
                        .ok_or(Error("invalid_run_profile"))?);
                }
                Some(flag @ ("--endpoint" | "--project" | "--token-file" | "--ca-file")) => {
                    let Command::RemoteEnable(remote) = &mut command else {
                        return Err(command.invalid_argument());
                    };
                    let value = args.next().ok_or(Error("invalid_remote_argument"))?;
                    match flag {
                        "--endpoint" if remote.endpoint.is_none() => {
                            remote.endpoint = Some(value.into_string().map_err(|_| Error("invalid_remote_argument"))?);
                        }
                        "--project" if remote.project.is_none() => {
                            remote.project = Some(value.into_string().map_err(|_| Error("invalid_remote_argument"))?);
                        }
                        "--token-file" if remote.token_file.is_none() => remote.token_file = Some(value.into()),
                        "--ca-file" if remote.ca_file.is_none() => remote.ca_file = Some(value.into()),
                        _ => return Err(Error("invalid_remote_argument")),
                    }
                }
                _ => return Err(command.invalid_argument()),
            }
        }
        if workspace.is_none() && (mcp || matches!(command, Command::RemoteEnable(_) | Command::RemoteDisable | Command::SnapshotPreview)) {
            return Err(Error("missing_workspace"));
        }
        let mode = mode.unwrap_or_else(|| {
            if matches!(command, Command::Result(_) | Command::Compare { .. }) {
                Mode::Local
            } else {
                Mode::default()
            }
        });
        Ok(Self {
            config,
            workspace,
            json,
            advisories,
            mode,
            assessment,
            cursor,
            profile,
            command,
        })
    }
}

fn default_config() -> Result<PathBuf> {
    if let Some(path) = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        return Ok(path.join("knotfox/owner.json"));
    }
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .map(|home| home.join(".config/knotfox/owner.json"))
        .ok_or(Error("owner_config_unavailable"))
}

fn print_json(value: &impl serde::Serialize) -> Result<()> {
    let stdout = io::stdout();
    let mut output = stdout.lock();
    serde_json::to_writer(&mut output, value).map_err(|_| Error("output_failed"))?;
    writeln!(output).map_err(|_| Error("output_failed"))
}

fn print_report(report: &RunReport, json: bool, advisories_only: bool) -> Result<()> {
    let coverage = report.finding_coverage();
    if advisories_only {
        let findings: Vec<_> = report.findings.iter()
            .filter(|item| item.confidence == FindingConfidence::Advisory).collect();
        return print_json(&serde_json::json!({
            "schema_version": 1, "run_id": report.run_id, "findings": findings,
            "advisory_count": coverage.advisory_count.unwrap_or_default(),
            "result_loss": coverage.result_loss, "result_loss_reason": coverage.result_loss_reason,
        }));
    }
    if json {
        return print_json(report);
    }
    let stdout = io::stdout();
    let mut output = stdout.lock();
    let retained = report.findings.iter()
        .filter(|item| item.confidence == FindingConfidence::Confirmed).count();
    let observed = coverage.confirmed_count.unwrap_or(coverage.observed_count);
    let noun = if retained == 1 {
        "finding"
    } else {
        "findings"
    };
    write!(output, "{} ({retained} {noun}", report.gate.as_str())
        .map_err(|_| Error("output_failed"))?;
    if retained < observed {
        write!(output, " retained, {observed} observed")
            .map_err(|_| Error("output_failed"))?;
    }
    if let Some(advisories) = coverage.advisory_count {
        let label = if advisories == 1 { "advisory" } else { "advisories" };
        write!(output, ", {advisories} {label}").map_err(|_| Error("output_failed"))?;
    }
    write!(output, ")").map_err(|_| Error("output_failed"))?;
    if let Some(reason) = &report.reason {
        write!(output, ": {reason}").map_err(|_| Error("output_failed"))?;
    }
    writeln!(output).map_err(|_| Error("output_failed"))
}

fn run() -> Result<u8> {
    let mut args = env::args_os().skip(1).peekable();
    if args.next_if(|command| command == "serve").is_some() {
        if !args.next().is_some_and(|flag| flag == "--config") {
            return Err(Error("invalid_server_config"));
        }
        let config = PathBuf::from(args.next().ok_or(Error("invalid_server_config"))?);
        if args.next().is_some() {
            return Err(Error("invalid_server_config"));
        }
        unsafe { libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t) };
        knotfox::http::serve(&config, &STOP)?;
        return Ok(0);
    }
    if args.peek().is_some_and(|command| {
        ["server", "project", "token"]
            .iter()
            .any(|name| command == *name)
    }) {
        let result = knotfox::server_config::owner_command(args)?;
        print_json(&result)?;
        return Ok(0);
    }
    let options = Options::parse(args)?;
    let workspace = || {
        let config = options.config.map_or_else(default_config, Ok)?;
        let cwd = env::current_dir().map_err(|_| Error("invalid_workspace"))?;
        Workspace::load(&config, &cwd, options.workspace.as_deref())
    };
    match options.command {
        Command::Check => {
            let mut workspace = workspace()?;
            if let Some(profile) = &options.profile {
                workspace = workspace.with_requested_profile(profile)?;
            }
            let runtime = Runtime {
                workspace: &workspace,
                stop: &STOP,
            };
            if let Some(remote) = remote_client::resolve(&workspace, options.mode)? {
                return print_remote_result(remote.check(&runtime)?, options.json, false);
            }
            let report = check(&runtime)?;
            print_report(&report, options.json, false)?;
            Ok(report.exit_code())
        }
        Command::Result(run_id) => {
            let workspace = workspace()?;
            if let Some(remote) = remote_client::resolve(&workspace, options.mode)? {
                if let Some(id) = options.assessment.as_deref() {
                    let report = remote.assessment_result(&run_id, id)?;
                    print_report(&report, options.json, options.advisories)?;
                    return Ok(report.exit_code());
                }
                return print_remote_result(remote.result(&run_id, &STOP)?, options.json, options.advisories);
            }
            let record = application::read_history(&workspace, &run_id)?;
            if let Some(report) = &record.report {
                let derived;
                let report = if let Some(id) = options.assessment.as_deref()
                    && report.assessment.as_ref().is_none_or(|value| value.id != id)
                {
                    derived = application::local_baseline::assessment(&workspace, &run_id)?;
                    if derived.assessment.as_ref().is_none_or(|value| value.id != id) {
                        return Err(Error("assessment_not_found"));
                    }
                    &derived
                } else {
                    report
                };
                print_report(report, options.json, options.advisories)?;
                return Ok(report.exit_code());
            }
            let reason = record.reason.as_deref().unwrap_or("analysis_failed");
            print_terminal(&record.run_id, record.state, reason, options.json)
        }
        Command::Compare { base, head, offset } => {
            let workspace = workspace()?;
            let base = base.as_deref();
            let assessment = options.assessment.as_deref();
            let comparison = if let Some(remote) = remote_client::resolve(&workspace, options.mode)? {
                if offset.is_some() { return Err(Error("invalid_comparison_offset")); }
                remote.compare(base, &head, assessment, options.cursor.as_deref())?
            } else {
                if options.cursor.is_some() { return Err(Error("invalid_cursor")); }
                serde_json::to_value(application::compare_assessments(
                    &workspace, base, &head, assessment, offset.unwrap_or(0),
                )?).map_err(|_| Error("output_failed"))?
            };
            let gate = comparison["gate"]["status"].as_str().ok_or(Error("invalid_comparison_result"))?;
            if options.json {
                print_json(&comparison)?;
            } else {
                let mut output = io::stdout().lock();
                let base = comparison["baseline_run_id"].as_str().unwrap_or_default();
                writeln!(output, "{base} -> {head}").map_err(|_| Error("output_failed"))?;
                writeln!(output, "gate {gate}").map_err(|_| Error("output_failed"))?;
                if let Some(totals) = comparison["totals"].as_object() {
                    for (status, count) in totals {
                        writeln!(output, "{status} {count}").map_err(|_| Error("output_failed"))?;
                    }
                }
                if let Some(reason) = comparison["reason"].as_str() {
                    writeln!(output, "{reason}").map_err(|_| Error("output_failed"))?;
                }
            }
            Ok(match gate {
                "pass" => 0,
                "fail" => 1,
                "incomplete" => 2,
                _ => return Err(Error("invalid_comparison_result")),
            })
        }
        Command::BaselineSet { run, expected } => {
            print_json(&application::local_baseline::set(&workspace()?, &run, expected)?)?;
            Ok(0)
        }
        Command::BaselineShow => {
            print_json(&application::local_baseline::show(&workspace()?)?)?;
            Ok(0)
        }
        Command::BaselineAssessment(run) => {
            let report = application::local_baseline::assessment(&workspace()?, &run)?;
            print_report(&report, options.json, false)?;
            Ok(report.exit_code())
        }
        Command::Capabilities => {
            let value = application::capabilities("cli");
            if options.json {
                print_json(&value)?;
            } else {
                let mut output = io::stdout().lock();
                writeln!(output, "local analysis capabilities (Git working tree)")
                    .map_err(|_| Error("output_failed"))?;
                for tool in value["tools"].as_array().into_iter().flatten() {
                    let name = tool["tool"].as_str().unwrap_or_default();
                    let version = tool["version"].as_str().unwrap_or_default();
                    writeln!(output, "{name} {version}").map_err(|_| Error("output_failed"))?;
                }
            }
            Ok(0)
        }
        Command::Doctor => {
            let report = application::doctor(workspace(), &STOP);
            if options.json {
                print_json(&report)?;
            } else {
                let mut output = io::stdout().lock();
                writeln!(output, "{}", report.status).map_err(|_| Error("output_failed"))?;
                for check in &report.checks {
                    let component = check.component;
                    if let (Some(reason), Some(action)) = (check.reason, check.action) {
                        writeln!(output, "{component} {reason}. {action}")
                    } else {
                        writeln!(output, "{component} {}", check.status)
                    }
                    .map_err(|_| Error("output_failed"))?;
                }
            }
            Ok(if STOP.load(Ordering::Relaxed) {
                130
            } else if report.status == "ready" {
                0
            } else {
                2
            })
        }
        Command::McpServe => {
            mcp::serve_with_mode(workspace()?, options.mode, &STOP)?;
            Ok(0)
        }
        Command::SnapshotPreview => {
            let workspace = workspace()?;
            let snapshot = knotfox::sources::capture(&Runtime { workspace: &workspace, stop: &STOP })?;
            print_json(&remote_client::preview(&snapshot))?;
            Ok(0)
        }
        Command::RemoteEnable(remote) => {
            let missing = Error("invalid_remote_argument");
            print_json(&remote_client::enable(
                &workspace()?,
                remote.endpoint.as_deref().ok_or(missing)?,
                remote.project.ok_or(missing)?,
                remote.token_file.as_deref().ok_or(missing)?,
                remote.ca_file.as_deref(),
            )?)?;
            Ok(0)
        }
        Command::RemoteDisable => {
            print_json(&remote_client::disable(&workspace()?)?)?;
            Ok(0)
        }
    }
}

fn print_remote_result(result: CheckResult, json: bool, advisories: bool) -> Result<u8> {
    match result {
        CheckResult::Report(report) => {
            print_report(&report, json, advisories)?;
            Ok(report.exit_code())
        }
        CheckResult::Terminal(status) => print_terminal(
            &status.run_id,
            if status.cancelled() {
                application::RunState::Cancelled
            } else {
                application::RunState::Failed
            },
            status.failure_code(),
            json,
        ),
    }
}

fn print_terminal(run_id: &str, state: application::RunState, reason: &str, json: bool) -> Result<u8> {
    if json {
        print_json(&serde_json::json!({
            "schema_version": 1, "run_id": run_id, "state": state,
            "reason": reason, "report": null,
        }))?;
    } else {
        writeln!(io::stdout().lock(), "{reason}").map_err(|_| Error("output_failed"))?;
    }
    Ok(if state == application::RunState::Cancelled { 130 } else { 2 })
}

fn main() -> ExitCode {
    // The handler only updates the shared cancellation flag.
    unsafe { libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t) };
    match fixture::init(&STOP).and_then(|()| run()) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            if error.0.starts_with("remote_") {
                eprintln!("qtk: {error}. {}", remote_client::FALLBACK);
            } else {
                eprintln!("qtk: {error}");
            }
            ExitCode::from(if STOP.load(Ordering::Relaxed) { 130 } else { 2 })
        }
    }
}
