//! Headless Pylora CLI entry point.
//!
//! Subcommands stay deliberately thin: every piece of behaviour lives in the
//! headless library crates, so the desktop app and the CLI cannot drift.
//! `askpass` is the self-invoked `SSH_ASKPASS` helper (secret over a local
//! socket, token over the environment, never `argv`), `discover` and `status`
//! are read-only probes, and `record` runs a child inside a recorded PTY,
//! echoing its output to this terminal and to the session log writer.

#![deny(unsafe_code)]

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode};

use pylora_core::{DeviceDiscovery, ProtocolKind};
use pylora_launcher::SshConfigDiscovery;
use pylora_logging::{LogFolderLayout, PtyRecordConfig, SessionLogStore, run_pty_recorded};
use pylora_secrets::{OnePasswordProvider, ProviderStatus, SshAgentProvider};
use uuid::Uuid;

#[cfg(unix)]
use std::path::Path;

#[cfg(unix)]
use secrecy::ExposeSecret;

const USAGE: &str = "\
Pylora — Git-driven remote connection manager (headless CLI)

Usage:
  pylora --version                  Print the CLI version
  pylora info                       Print build and vault-format information
  pylora askpass                    SSH_ASKPASS helper mode (self-invoked)
  pylora discover                   List SSH hosts found in ~/.ssh/config
  pylora status                     Probe the external secret providers
  pylora record --vault-root <path> --vault-id <uuid> --session-id <id>
                [--layout <year-month|flat>] [--log-dir <path>] [--cast] [--no-redact]
                [--no-raw] [--no-clean]
                -- <cmd> [args...]
                                    Record a command's output into session logs
  pylora exec [--hold-on-error] -- <cmd> [args...]
                                    Run a command in this TTY, optionally keeping the
                                    tab open on failure so its output can be copied
  pylora --help                     Show this help";

#[cfg(unix)]
const ASKPASS_SOCKET_ENV: &str = "PYLORA_ASKPASS_SOCK";
#[cfg(unix)]
const ASKPASS_TOKEN_ENV: &str = "PYLORA_ASKPASS_TOKEN";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);

    match args.next().as_deref() {
        Some("-V" | "--version") => {
            println!("pylora {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("info") => {
            println!("pylora {} (headless core)", env!("CARGO_PKG_VERSION"));
            println!("Vault format: canonical JSON, one entity per file, schema v1");
            println!("Logging: lossless raw PTY capture plus VT100 clean transcript");
            ExitCode::SUCCESS
        }
        Some("askpass") => run_askpass(),
        Some("discover") => run_discover(),
        Some("status") => run_status(),
        Some("record") => run_record(args),
        Some("exec") => run_exec(args),
        Some("-h" | "--help") | None => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(unknown) => {
            eprintln!("error: unknown command '{unknown}'\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// `pylora askpass`: fetch the secret from the parent's local socket and write
/// it to stdout for SSH. Nothing is ever written to stderr on success.
#[cfg(unix)]
fn run_askpass() -> ExitCode {
    let Some(socket) = std::env::var_os(ASKPASS_SOCKET_ENV) else {
        eprintln!("pylora askpass: {ASKPASS_SOCKET_ENV} is not set");
        return ExitCode::FAILURE;
    };
    let Ok(token) = std::env::var(ASKPASS_TOKEN_ENV) else {
        eprintln!("pylora askpass: {ASKPASS_TOKEN_ENV} is not set or is not valid UTF-8");
        return ExitCode::FAILURE;
    };

    let mut stdout = std::io::stdout();
    match write_askpass_secret(Path::new(&socket), &token, &mut stdout) {
        Ok(()) => ExitCode::SUCCESS,
        // The message never carries the token or the secret.
        Err(message) => {
            eprintln!("pylora askpass: {message}");
            ExitCode::FAILURE
        }
    }
}

/// `pylora askpass` on platforms without the Unix-socket handoff.
#[cfg(not(unix))]
fn run_askpass() -> ExitCode {
    eprintln!("pylora askpass: SSH_ASKPASS helper mode is only supported on Unix platforms");
    ExitCode::FAILURE
}

/// Fetch one secret and write it, newline-terminated, to `out`.
#[cfg(unix)]
fn write_askpass_secret(socket: &Path, token: &str, out: &mut impl Write) -> Result<(), String> {
    let secret = pylora_launcher::fetch_askpass_secret(socket, token)
        .map_err(|error| format!("secret handoff failed: {error}"))?;
    writeln!(out, "{}", secret.expose_secret())
        .and_then(|()| out.flush())
        .map_err(|error| format!("failed to write secret to stdout: {error}"))
}

/// `pylora discover`: list `~/.ssh/config` hosts as `label\tprotocol\tendpoint`.
fn run_discover() -> ExitCode {
    match SshConfigDiscovery::default().discover() {
        Ok(devices) if devices.is_empty() => {
            println!("No SSH config hosts discovered.");
            ExitCode::SUCCESS
        }
        Ok(devices) => {
            for device in devices {
                println!(
                    "{}\t{}\t{}",
                    device.label,
                    protocol_name(&device.protocol),
                    device.endpoint
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("pylora discover: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Lowercase wire name of a protocol for tabular output.
fn protocol_name(protocol: &ProtocolKind) -> &str {
    match protocol {
        ProtocolKind::Ssh => "ssh",
        ProtocolKind::Rdp => "rdp",
        ProtocolKind::Vnc => "vnc",
        ProtocolKind::Custom(name) => name,
    }
}

/// `pylora status`: probe the external secret providers, never their secrets.
fn run_status() -> ExitCode {
    println!(
        "1Password (op): {}",
        status_text(&OnePasswordProvider::default().status())
    );
    println!(
        "SSH agent: {}",
        status_text(&SshAgentProvider::default().status())
    );
    ExitCode::SUCCESS
}

/// Human-readable, secret-free rendering of a [`ProviderStatus`].
fn status_text(status: &ProviderStatus) -> String {
    match status {
        ProviderStatus::Connected { detail } => format!("connected ({detail})"),
        ProviderStatus::Locked => "locked — sign in or unlock required".to_owned(),
        ProviderStatus::CliMissing { binary } => format!("CLI '{binary}' not found"),
        ProviderStatus::Unavailable(reason) => format!("unavailable ({reason})"),
    }
}

/// Parsed `pylora record` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordArgs {
    vault_root: PathBuf,
    vault_id: Uuid,
    session_id: String,
    layout: LogFolderLayout,
    log_dir: Option<PathBuf>,
    cast: bool,
    store_raw: bool,
    store_clean: bool,
    no_redact: bool,
    command: Vec<String>,
}

/// `pylora record`: parse the flags, then run the recording loop.
fn run_record(args: impl Iterator<Item = String>) -> ExitCode {
    let parsed = match parse_record_args(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("pylora record: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    match record_session(&parsed) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("pylora record: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Parse `record` flags and the `--` command, never reordering or guessing.
///
/// # Errors
///
/// Returns a short message for an unknown option, a dangling flag, a missing
/// required flag, an invalid UUID, or an empty command.
fn parse_record_args(mut args: impl Iterator<Item = String>) -> Result<RecordArgs, String> {
    let mut vault_root = None;
    let mut vault_id = None;
    let mut session_id = None;
    let mut layout = LogFolderLayout::default();
    let mut log_dir = None;
    let mut cast = false;
    let mut no_raw = false;
    let mut no_clean = false;
    let mut no_redact = false;
    let mut command = Vec::new();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vault-root" => {
                vault_root = Some(PathBuf::from(take_value(&mut args, "--vault-root")?));
            }
            "--vault-id" => {
                let raw = take_value(&mut args, "--vault-id")?;
                vault_id = Some(Uuid::parse_str(&raw).map_err(|_| {
                    format!("invalid --vault-id '{raw}' (expected a UUID such as 018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f)")
                })?);
            }
            "--session-id" => session_id = Some(take_value(&mut args, "--session-id")?),
            "--layout" => {
                let raw = take_value(&mut args, "--layout")?;
                layout = parse_log_layout(&raw)?;
            }
            "--log-dir" => {
                log_dir = Some(PathBuf::from(take_value(&mut args, "--log-dir")?));
            }
            "--cast" => cast = true,
            "--no-raw" => no_raw = true,
            "--no-clean" => no_clean = true,
            "--no-redact" => no_redact = true,
            "--" => {
                command.extend(args);
                break;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => {
                return Err(format!(
                    "unexpected argument '{other}' (did you forget the '--' separator?)"
                ));
            }
        }
    }

    if command.is_empty() {
        return Err("missing command after '--'".to_owned());
    }
    if no_raw && no_clean && !cast {
        return Err("at least one log format (.raw, .log, or .cast) must be enabled".to_owned());
    }

    Ok(RecordArgs {
        vault_root: vault_root.ok_or_else(|| "missing required --vault-root".to_owned())?,
        vault_id: vault_id.ok_or_else(|| "missing required --vault-id".to_owned())?,
        session_id: session_id.ok_or_else(|| "missing required --session-id".to_owned())?,
        layout,
        log_dir,
        cast,
        store_raw: !no_raw,
        store_clean: !no_clean,
        no_redact,
        command,
    })
}

/// Parse a `--layout` value, rejecting anything but the two known layouts.
///
/// # Errors
///
/// Returns a short message naming the accepted values for an unknown layout.
fn parse_log_layout(raw: &str) -> Result<LogFolderLayout, String> {
    match raw {
        "year-month" => Ok(LogFolderLayout::YearMonth),
        "flat" => Ok(LogFolderLayout::Flat),
        other => Err(format!(
            "invalid --layout '{other}' (expected 'year-month' or 'flat')"
        )),
    }
}

/// Parsed `pylora exec` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExecArgs {
    hold_on_error: bool,
    command: Vec<String>,
}

/// `pylora exec`: run the command in this TTY, inheriting stdio.
fn run_exec(args: impl Iterator<Item = String>) -> ExitCode {
    let parsed = match parse_exec_args(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("pylora exec: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let program = &parsed.command[0];
    // Inherited stdio, no shell and no pipes: the child owns the real TTY.
    let status = match Command::new(program).args(&parsed.command[1..]).status() {
        Ok(status) => status,
        Err(error) => {
            eprintln!("pylora exec: failed to spawn '{program}': {error}");
            if parsed.hold_on_error {
                hold_on_error(-1);
            }
            return ExitCode::FAILURE;
        }
    };

    if !status.success() && parsed.hold_on_error {
        hold_on_error(status.code().unwrap_or(-1));
    }
    exit_code(status)
}

/// Parse `exec` flags and the `--` command, never reordering or guessing.
///
/// # Errors
///
/// Returns a short message for an unknown option, a stray argument, or an empty
/// command.
fn parse_exec_args(mut args: impl Iterator<Item = String>) -> Result<ExecArgs, String> {
    let mut hold_on_error = false;
    let mut command = Vec::new();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--hold-on-error" => hold_on_error = true,
            "--" => {
                command.extend(args);
                break;
            }
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            other => {
                return Err(format!(
                    "unexpected argument '{other}' (did you forget the '--' separator?)"
                ));
            }
        }
    }

    if command.is_empty() {
        return Err("missing command after '--'".to_owned());
    }

    Ok(ExecArgs {
        hold_on_error,
        command,
    })
}

/// Keep the terminal tab open after a failure until the user acknowledges it.
fn hold_on_error(code: i32) {
    eprintln!("\n[pylora] Command exited with status {code}. Press Enter to close...");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}

/// Value following a flag, or an error naming the flag (never its value).
fn take_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

/// Run the recorded command inside a PTY, echoing its output while capturing it.
fn record_session(args: &RecordArgs) -> Result<ExitCode, String> {
    let store = match &args.log_dir {
        Some(dir) => SessionLogStore::new(dir),
        None => SessionLogStore::default_xdg().map_err(|error| error.to_string())?,
    };
    let (cols, rows) = terminal_size();
    let mut writer = store
        .create_session_with_options(
            &args.vault_root,
            args.vault_id,
            &args.session_id,
            args.layout,
            args.store_raw,
            args.store_clean,
            args.cast,
            cols,
            rows,
        )
        .map_err(|error| error.to_string())?;
    if args.no_redact {
        writer.set_redaction_enabled(false);
    }

    let config = PtyRecordConfig {
        program: args.command[0].clone(),
        args: args.command[1..].to_vec(),
        cols,
        rows,
    };
    let outcome = run_pty_recorded(&config, writer, true).map_err(|error| error.to_string())?;

    if let Some(raw_path) = &outcome.paths.raw_path {
        eprintln!("raw log: {}", raw_path.display());
    }
    if let Some(clean_path) = &outcome.paths.clean_path {
        eprintln!("clean log: {}", clean_path.display());
    }
    if let Some(cast_path) = &outcome.paths.cast_path {
        eprintln!("cast log: {}", cast_path.display());
    }

    Ok(recorded_exit_code(outcome.exit_code))
}

/// Terminal size: the real TTY size first, then `COLUMNS` / `LINES`, then 80x24.
fn terminal_size() -> (u16, u16) {
    if std::io::stdin().is_terminal()
        && let Some(size) = pylora_logging::pty::query_terminal_size()
    {
        return size;
    }
    let dimension = |key: &str, default: u16| {
        std::env::var(key)
            .ok()
            .and_then(|value| value.parse().ok())
            .filter(|value| *value > 0)
            .unwrap_or(default)
    };
    (dimension("COLUMNS", 80), dimension("LINES", 24))
}

/// Map a recorded PTY child's exit code onto ours, out-of-range meaning failure.
fn recorded_exit_code(code: u32) -> ExitCode {
    u8::try_from(code).map_or(ExitCode::FAILURE, ExitCode::from)
}

/// Map the child's exit status onto ours, treating signal death as failure.
fn exit_code(status: std::process::ExitStatus) -> ExitCode {
    status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .map_or(ExitCode::FAILURE, ExitCode::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> std::vec::IntoIter<String> {
        values
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn parses_record_flags_in_any_order() {
        let parsed = parse_record_args(args(&[
            "--session-id",
            "sess-1",
            "--cast",
            "--vault-id",
            "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
            "--vault-root",
            "/tmp/vault",
            "--",
            "ssh",
            "--",
            "-p",
            "2222",
            "alice@example.com",
        ]))
        .expect("parse");

        assert_eq!(parsed.vault_root, PathBuf::from("/tmp/vault"));
        assert_eq!(
            parsed.vault_id,
            Uuid::parse_str("018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f").expect("uuid")
        );
        assert_eq!(parsed.session_id, "sess-1");
        assert!(parsed.cast);
        // Everything after the first `--` belongs to the child, verbatim.
        assert_eq!(
            parsed.command,
            ["ssh", "--", "-p", "2222", "alice@example.com"].map(str::to_owned)
        );
    }

    #[test]
    fn cast_defaults_to_off() {
        let parsed = parse_record_args(args(&[
            "--vault-root",
            "/tmp/vault",
            "--vault-id",
            "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
            "--session-id",
            "sess-1",
            "--",
            "true",
        ]))
        .expect("parse");
        assert!(!parsed.cast);
        assert!(parsed.store_raw);
        assert!(parsed.store_clean);
        assert_eq!(parsed.layout, LogFolderLayout::YearMonth);
        assert!(parsed.log_dir.is_none());
        assert!(!parsed.no_redact);
        assert_eq!(parsed.command, ["true".to_owned()]);
    }

    #[test]
    fn rejects_record_with_every_log_format_disabled() {
        let error = parse_record_args(args(&[
            "--vault-root",
            "/tmp/vault",
            "--vault-id",
            "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
            "--session-id",
            "sess-1",
            "--no-raw",
            "--no-clean",
            "--",
            "true",
        ]))
        .expect_err("no sinks enabled");
        assert_eq!(
            error,
            "at least one log format (.raw, .log, or .cast) must be enabled"
        );

        // `.cast` alone keeps the recording valid.
        let parsed = parse_record_args(args(&[
            "--vault-root",
            "/tmp/vault",
            "--vault-id",
            "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
            "--session-id",
            "sess-1",
            "--no-raw",
            "--no-clean",
            "--cast",
            "--",
            "true",
        ]))
        .expect("cast-only recording");
        assert!(!parsed.store_raw);
        assert!(!parsed.store_clean);
        assert!(parsed.cast);
    }

    #[test]
    fn parses_record_logging_flags() {
        let parsed = parse_record_args(args(&[
            "--log-dir",
            "/var/log/pylora",
            "--layout",
            "flat",
            "--no-redact",
            "--vault-root",
            "/tmp/vault",
            "--vault-id",
            "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
            "--session-id",
            "sess-1",
            "--",
            "ssh",
            "host",
        ]))
        .expect("parse");

        assert_eq!(parsed.layout, LogFolderLayout::Flat);
        assert_eq!(parsed.log_dir, Some(PathBuf::from("/var/log/pylora")));
        assert!(parsed.no_redact);
    }

    #[test]
    fn parses_record_sink_flags() {
        let parsed = parse_record_args(args(&[
            "--no-raw",
            "--vault-root",
            "/tmp/vault",
            "--vault-id",
            "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
            "--session-id",
            "sess-1",
            "--",
            "true",
        ]))
        .expect("parse");
        assert!(!parsed.store_raw);
        assert!(parsed.store_clean);

        let parsed = parse_record_args(args(&[
            "--no-clean",
            "--vault-root",
            "/tmp/vault",
            "--vault-id",
            "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
            "--session-id",
            "sess-1",
            "--",
            "true",
        ]))
        .expect("parse");
        assert!(parsed.store_raw);
        assert!(!parsed.store_clean);
    }

    #[test]
    fn rejects_invalid_record_layout() {
        let error = parse_record_args(args(&[
            "--vault-root",
            "/tmp/vault",
            "--vault-id",
            "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
            "--session-id",
            "sess-1",
            "--layout",
            "weekly",
            "--",
            "true",
        ]))
        .expect_err("invalid layout");
        assert_eq!(
            error,
            "invalid --layout 'weekly' (expected 'year-month' or 'flat')"
        );
    }

    #[test]
    fn rejects_missing_required_flags() {
        let error = parse_record_args(args(&[])).expect_err("empty");
        assert!(error.contains("--"), "{error}");

        let error = parse_record_args(args(&[
            "--vault-root",
            "/tmp/vault",
            "--session-id",
            "sess-1",
            "--",
            "true",
        ]))
        .expect_err("missing vault id");
        assert_eq!(error, "missing required --vault-id");

        let error = parse_record_args(args(&[
            "--vault-root",
            "/tmp/vault",
            "--vault-id",
            "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
            "--session-id",
            "sess-1",
        ]))
        .expect_err("missing command separator");
        assert_eq!(error, "missing command after '--'");
    }

    #[test]
    fn rejects_bad_values_and_unknown_options() {
        let error = parse_record_args(args(&["--vault-id", "not-a-uuid", "--", "true"]))
            .expect_err("invalid uuid");
        assert!(
            error.starts_with("invalid --vault-id 'not-a-uuid'"),
            "{error}"
        );

        let error = parse_record_args(args(&["--vault-root"])).expect_err("dangling flag");
        assert_eq!(error, "missing value for --vault-root");

        let error = parse_record_args(args(&["--turbo", "--", "true"])).expect_err("unknown");
        assert_eq!(error, "unknown option '--turbo'");

        let error = parse_record_args(args(&["stray", "--", "true"])).expect_err("stray");
        assert!(error.contains("unexpected argument 'stray'"), "{error}");
    }

    #[test]
    fn parses_exec_flags_and_command() {
        let parsed = parse_exec_args(args(&[
            "--hold-on-error",
            "--",
            "ssh",
            "--",
            "-p",
            "2222",
            "alice@example.com",
        ]))
        .expect("parse");

        assert!(parsed.hold_on_error);
        // Everything after the first `--` belongs to the child, verbatim.
        assert_eq!(
            parsed.command,
            ["ssh", "--", "-p", "2222", "alice@example.com"].map(str::to_owned)
        );

        let plain = parse_exec_args(args(&["--", "true"])).expect("parse");
        assert!(!plain.hold_on_error);
        assert_eq!(plain.command, ["true".to_owned()]);
    }

    #[test]
    fn rejects_bad_exec_invocations() {
        let error = parse_exec_args(args(&[])).expect_err("empty");
        assert_eq!(error, "missing command after '--'");

        let error = parse_exec_args(args(&["--hold-on-error"])).expect_err("dangling flag");
        assert_eq!(error, "missing command after '--'");

        let error = parse_exec_args(args(&["--turbo", "--", "true"])).expect_err("unknown");
        assert_eq!(error, "unknown option '--turbo'");

        let error = parse_exec_args(args(&["stray", "--", "true"])).expect_err("stray");
        assert!(error.contains("unexpected argument 'stray'"), "{error}");
    }

    #[test]
    fn names_protocols_in_lowercase() {
        assert_eq!(protocol_name(&ProtocolKind::Ssh), "ssh");
        assert_eq!(protocol_name(&ProtocolKind::Rdp), "rdp");
        assert_eq!(protocol_name(&ProtocolKind::Vnc), "vnc");
        assert_eq!(
            protocol_name(&ProtocolKind::Custom("serial".to_owned())),
            "serial"
        );
    }

    #[test]
    fn renders_every_status_without_secrets() {
        assert_eq!(
            status_text(&ProviderStatus::Connected {
                detail: "1 key(s) loaded".to_owned()
            }),
            "connected (1 key(s) loaded)"
        );
        assert_eq!(
            status_text(&ProviderStatus::Locked),
            "locked — sign in or unlock required"
        );
        assert_eq!(
            status_text(&ProviderStatus::CliMissing {
                binary: "op".to_owned()
            }),
            "CLI 'op' not found"
        );
        assert_eq!(
            status_text(&ProviderStatus::Unavailable(
                "SSH_AUTH_SOCK is not set".to_owned()
            )),
            "unavailable (SSH_AUTH_SOCK is not set)"
        );
    }

    #[cfg(unix)]
    #[test]
    fn askpass_round_trip_writes_only_the_secret() {
        let mut server =
            pylora_launcher::AskpassServer::new(secrecy::SecretString::from("hunter2".to_owned()))
                .expect("server");
        let socket = server.socket_path().to_path_buf();
        let token = server.token().as_str().to_owned();

        let handle = std::thread::spawn(move || server.serve_once());
        let mut out = Vec::new();
        write_askpass_secret(&socket, &token, &mut out).expect("handoff");
        handle.join().expect("join server thread").expect("serve");

        assert_eq!(out, b"hunter2\n");
    }

    #[cfg(unix)]
    #[test]
    fn askpass_failure_is_redacted() {
        let socket = std::env::temp_dir().join("pylora-cli-askpass-does-not-exist.sock");
        let mut out = Vec::new();
        let error = write_askpass_secret(&socket, "super-secret-token", &mut out)
            .expect_err("missing socket");

        assert!(!error.contains("super-secret-token"), "{error}");
        assert!(out.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn exit_code_maps_signal_death_to_failure() {
        let status = Command::new("true").status().expect("true");
        assert_eq!(exit_code(status), ExitCode::SUCCESS);

        let status = Command::new("false").status().expect("false");
        assert_eq!(exit_code(status), ExitCode::FAILURE);
    }
}
