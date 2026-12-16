//! Headless Pylora CLI entry point.
//!
//! Subcommands stay deliberately thin: every piece of behaviour lives in the
//! headless library crates, so the desktop app and the CLI cannot drift.
//! `askpass` is the self-invoked `SSH_ASKPASS` helper (secret over a local
//! socket, token over the environment, never `argv`), `discover` and `status`
//! are read-only probes, and `record` runs a child inside a recorded PTY,
//! echoing its output to this terminal and to the session log writer.

#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use pylora_core::{
    ConnectionEntry, CoreError, DeviceDiscovery, LaunchSpec, ProtocolAdapter, ProtocolKind,
    VariableLayers,
};
use pylora_launcher::{
    ASKPASS_HANDOFF_FLAG, AuthReply, RdpProtocolAdapter, SESSION_BROKER_FLAG, SessionClient,
    SessionState, SshConfigDiscovery, SshProtocolAdapter, VncProtocolAdapter, spawn_launch_spec,
};
use pylora_logging::{
    LogFolderLayout, PostSessionAction, PtyRecordConfig, SessionLogStore, read_post_session_key,
    read_post_session_key_with_wake, run_pty_recorded,
};
use pylora_secrets::{
    BitwardenProvider, DashlaneProvider, DopplerProvider, InfisicalProvider, KeePassXcProvider,
    KeeperProvider, KeychainProvider, OnePasswordProvider, PassProvider, ProtonPassProvider,
    ProviderStatus, SshAgentProvider,
};
use pylora_vault::{
    ImportReport, OverlayStore, VaultCatalog, VaultRegistry, VaultRepository, export_to_csv,
    export_to_json, import_into_vault, parse_import_csv, parse_import_json,
};
use uuid::Uuid;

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
                [--no-raw] [--no-clean] [--askpass-handoff <path>]
                -- <cmd> [args...]
                                    Record a command's output into session logs
  pylora exec [--hold-on-error] [--askpass-handoff <path>] [--session-broker <path>]
                -- <cmd> [args...]
                                    Run a command in this TTY, optionally keeping the
                                    tab open on failure: Enter reconnects and Esc
                                    closes, with the old session output still above;
                                    --askpass-handoff consumes a one-shot SSH_ASKPASS
                                    handoff file (never the secret itself);
                                    --session-broker claims a GUI session so a
                                    relaunch can focus/reconnect this tab and
                                    re-resolve credentials on reconnect
  pylora connect [--vault <path>] [--dry-run] <query>
  pylora launch  [--vault <path>] [--dry-run] <query>
                                    Launch the vault connection matching <query> (a
                                    UUID, an exact name, or a unique host), or
                                    print its argv with --dry-run
  pylora export --format <json|csv> [--vault <path>] [--output <file>]
                                    Export folders and connections without any
                                    secrets or secret references (stdout by
                                    default, otherwise an owner-only file)
  pylora import --format <json|csv> [--vault <path>] <file>
                                    Import folders and connections into a vault
  pylora --help                     Show this help";

const ASKPASS_SOCKET_ENV: &str = "PYLORA_ASKPASS_SOCK";
const ASKPASS_TOKEN_ENV: &str = "PYLORA_ASKPASS_TOKEN";
const ASKPASS_HELPER_ENV: &str = "PYLORA_ASKPASS_HELPER";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let first = args.next();

    // Only an explicit `pylora askpass`, or the askpass helper environment
    // (`PYLORA_ASKPASS_HELPER=1`, alongside the socket/token variables that
    // `run_askpass` validates), may dispatch helper mode. When the helper
    // flag is set it always wins — before any subcommand matching — so even
    // `argv[1] = "discover"` (a prompt that happens to look like a
    // subcommand) runs askpass and never the CLI subcommand.
    if is_askpass_dispatch(first.as_deref(), askpass_helper_requested()) {
        // Explicit `pylora askpass [prompt]` takes the prompt from the next
        // argument; the helper-environment form takes it from `argv[1]`.
        let prompt = if first.as_deref() == Some("askpass") {
            args.next()
        } else {
            first.clone()
        };
        return run_askpass(prompt.as_deref());
    }

    match first.as_deref() {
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
        Some("discover") => run_discover(),
        Some("status") => run_status(),
        Some("record") => run_record(args),
        Some("exec") => run_exec(args),
        Some("connect" | "launch") => run_connect(args),
        Some("export") => run_export(args),
        Some("import") => run_import(args),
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

/// Whether this invocation must run askpass helper mode rather than a CLI
/// subcommand: an explicit `askpass` subcommand, or `PYLORA_ASKPASS_HELPER=1`
/// in the environment (the socket/token variables are validated by
/// [`run_askpass`]). There is deliberately no prompt-shape guessing.
fn is_askpass_dispatch(first_arg: Option<&str>, helper_requested: bool) -> bool {
    first_arg == Some("askpass") || helper_requested
}

/// Whether `PYLORA_ASKPASS_HELPER=1` is set in this process.
fn askpass_helper_requested() -> bool {
    std::env::var(ASKPASS_HELPER_ENV).as_deref() == Ok("1")
}

/// `pylora askpass`: fetch the secret from the parent's local socket and write
/// it to stdout for SSH. Nothing is ever written to stderr on success.
#[cfg(unix)]
fn run_askpass(prompt: Option<&str>) -> ExitCode {
    let Some(socket) = std::env::var_os(ASKPASS_SOCKET_ENV) else {
        eprintln!("pylora askpass: {ASKPASS_SOCKET_ENV} is not set");
        return ExitCode::FAILURE;
    };
    let Ok(token) = std::env::var(ASKPASS_TOKEN_ENV) else {
        eprintln!("pylora askpass: {ASKPASS_TOKEN_ENV} is not set or is not valid UTF-8");
        return ExitCode::FAILURE;
    };

    let mut stdout = std::io::stdout();
    match write_askpass_secret(Path::new(&socket), &token, prompt, &mut stdout) {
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
fn run_askpass(_prompt: Option<&str>) -> ExitCode {
    eprintln!("pylora askpass: SSH_ASKPASS helper mode is only supported on Unix platforms");
    ExitCode::FAILURE
}

/// Fetch one secret and write it, newline-terminated, to `out`.
#[cfg(unix)]
fn write_askpass_secret(
    socket: &Path,
    token: &str,
    prompt: Option<&str>,
    out: &mut impl Write,
) -> Result<(), String> {
    let secret = pylora_launcher::fetch_askpass_secret_for_prompt(socket, token, prompt)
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
        ProtocolKind::Serial => "serial",
        ProtocolKind::Custom(name) => name,
    }
}

/// `pylora status`: probe the external secret providers, never their secrets.
fn run_status() -> ExitCode {
    for (name, status) in [
        ("OS keychain", KeychainProvider::default().status()),
        ("1Password (op)", OnePasswordProvider::default().status()),
        ("Bitwarden (bw)", BitwardenProvider::default().status()),
        (
            "KeePassXC (keepassxc-cli)",
            KeePassXcProvider::default().status(),
        ),
        ("pass", PassProvider::default().status()),
        ("Keeper (keeper)", KeeperProvider::default().status()),
        (
            "Proton Pass (pass-cli)",
            ProtonPassProvider::default().status(),
        ),
        ("Dashlane (dcli)", DashlaneProvider::default().status()),
        ("Doppler (doppler)", DopplerProvider::default().status()),
        (
            "Infisical (infisical)",
            InfisicalProvider::default().status(),
        ),
        ("SSH agent", SshAgentProvider::default().status()),
    ] {
        println!("{name}: {}", status_text(&status));
    }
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
    askpass_handoff: Option<PathBuf>,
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
    let mut askpass_handoff = None;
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
            "--askpass-handoff" => {
                askpass_handoff = Some(PathBuf::from(take_value(&mut args, ASKPASS_HANDOFF_FLAG)?));
            }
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
        askpass_handoff,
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
    askpass_handoff: Option<PathBuf>,
    session_broker: Option<PathBuf>,
    command: Vec<String>,
}

/// `pylora exec`: run the command in this TTY, inheriting stdio.
///
/// With `--hold-on-error` an interactive session never drops its output when the
/// child fails (an SSH remote disconnect, a timeout, a broken pipe): the exit
/// code and every line above stay on screen while Enter re-runs the same command
/// and Esc closes the tab.
fn run_exec(args: impl Iterator<Item = String>) -> ExitCode {
    let parsed = match parse_exec_args(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("pylora exec: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let program = &parsed.command[0];
    // Consume the one-shot handoff exactly once, before the loop: the file is
    // wiped and unlinked, so only the first child can ever see the askpass
    // variables. Retries deliberately run without them.
    let askpass_env = match askpass_handoff_env(parsed.askpass_handoff.as_deref()) {
        Ok(env) => env,
        Err(message) => {
            eprintln!("pylora exec: {message}");
            return ExitCode::FAILURE;
        }
    };

    // Only an interactive, held session may prompt: a piped or headless run must
    // never wait for a key it cannot receive.
    // Claim the GUI session broker, if any. The handoff file is wiped and
    // unlinked by the connect; failure only loses focus/reconnect reuse, so
    // the session still runs (and still holds the tab on error).
    let broker_client: Option<SessionClient> = match &parsed.session_broker {
        Some(path) => match SessionClient::connect_from_handoff(path) {
            Ok(client) => Some(client),
            Err(error) => {
                eprintln!("[pylora] session broker unavailable ({error}) — continuing without it");
                None
            }
        },
        None => None,
    };
    let mut pending_handoff_path: Option<PathBuf> = None;

    let interactive = parsed.hold_on_error && std::io::stdin().is_terminal();
    let mut child_args = parsed.command[1..].to_vec();
    let mut first_attempt = true;

    loop {
        if let Some(client) = &broker_client {
            client.notify_state(SessionState::Running);
        }
        // Inherited stdio, no shell and no pipes: the child owns the real TTY.
        let mut command = Command::new(program);
        let mut attempt_args = child_args.clone();
        if first_attempt {
            command.envs(&askpass_env);
        } else if let Some(handoff_path) = pending_handoff_path.take() {
            // Reconnect credentials minted by the GUI for exactly this retry.
            // A `pylora record` child must receive them as its own
            // `--askpass-handoff` argv (never the helper env, which would
            // dispatch record into askpass helper mode); a direct client
            // consumes the handoff here and gets the variables itself.
            if attempt_args.first().map(String::as_str) == Some("record") {
                inject_askpass_handoff_arg(&mut attempt_args, &handoff_path);
            } else {
                match askpass_handoff_env(Some(&handoff_path)) {
                    Ok(env) => {
                        command.envs(&env);
                    }
                    Err(message) => {
                        eprintln!(
                            "[pylora] reconnect handoff unusable ({message}) — continuing with manual prompt"
                        );
                    }
                }
            }
        }
        command.args(&attempt_args);
        first_attempt = false;

        let status = command.status();
        if let Err(error) = &status {
            // Reported, but a held tab still offers the reconnect prompt so the
            // error stays readable above it.
            eprintln!("pylora exec: failed to spawn '{program}': {error}");
        }

        // A clean exit, an unheld session, or a non-interactive stdin: close the
        // tab exactly like a normal command.
        if status.as_ref().is_ok_and(std::process::ExitStatus::success) || !interactive {
            return status.map_or(ExitCode::FAILURE, exit_code);
        }

        let code = status
            .as_ref()
            .map_or(-1, |status| status.code().unwrap_or(-1));
        if let Some(client) = &broker_client {
            client.notify_state(SessionState::Waiting);
        }
        // No screen clearing: everything the session printed stays above this.
        eprint!(
            "\r\n[pylora] Session ended (exit {code}) — press Enter to reconnect, or Esc to close... "
        );
        let _ = std::io::stderr().flush();

        let action = match &broker_client {
            Some(client) => {
                let wake = client.wake_flag();
                read_post_session_key_with_wake(&wake)
            }
            None => read_post_session_key(),
        };
        match action {
            PostSessionAction::Reconnect => {
                eprint!("\r\n[pylora] Reconnecting...\r\n");
                let _ = std::io::stderr().flush();
                child_args = strip_one_shot_flags_for_retry(&child_args);
                // The broker still sees `Waiting` here (the next loop turn
                // reports Running), so this re-resolution is state-gated on.
                if let Some(client) = &broker_client {
                    match client.request_auth() {
                        AuthReply::Handoff(path) => pending_handoff_path = Some(path),
                        AuthReply::None => {}
                        AuthReply::Error(reason) => {
                            eprint!(
                                "[pylora] Could not re-resolve credentials ({reason}) — continuing with manual prompt...\r\n"
                            );
                            let _ = std::io::stderr().flush();
                        }
                    }
                }
            }
            PostSessionAction::Close => {
                eprint!("\r\n");
                let _ = std::io::stderr().flush();
                return status.map_or(ExitCode::FAILURE, exit_code);
            }
        }
    }
}

/// Prepare a child argv for a reconnect retry.
///
/// A `pylora record` wrapper is rewritten so the retry neither re-reads the
/// already-unlinked one-shot handoff nor overwrites the previous transcript:
/// `--askpass-handoff <path>` is dropped and `--session-id` is bumped (`sess-1`
/// → `sess-1-r2` → `sess-1-r3`). Everything after the `--` terminator is the
/// child's own argv and stays verbatim; non-`record` commands are unchanged.
/// Insert `--askpass-handoff <path>` into a `pylora record` child argv right
/// before its `--` terminator (or append it when there is none).
///
/// The handoff travels in argv for record children only: putting
/// `PYLORA_ASKPASS_HELPER=1` into record's environment would dispatch it
/// into `run_askpass` instead of recording. The file holds a socket path
/// and token, never the secret.
fn inject_askpass_handoff_arg(args: &mut Vec<String>, handoff_path: &Path) {
    let insert_at = args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(args.len());
    args.insert(insert_at, handoff_path.display().to_string());
    args.insert(insert_at, ASKPASS_HANDOFF_FLAG.to_owned());
}

fn strip_one_shot_flags_for_retry(args: &[String]) -> Vec<String> {
    if args.first().map(String::as_str) != Some("record") {
        return args.to_vec();
    }

    let terminator = args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(args.len());
    let mut retried = Vec::with_capacity(args.len());
    let mut index = 0;
    while index < terminator {
        match args[index].as_str() {
            "--askpass-handoff" if index + 1 < terminator => index += 2,
            "--session-id" if index + 1 < terminator => {
                retried.push(args[index].clone());
                retried.push(bump_session_id(&args[index + 1]));
                index += 2;
            }
            other => {
                retried.push(other.to_owned());
                index += 1;
            }
        }
    }
    retried.extend(args[terminator..].iter().cloned());
    retried
}

/// Suffix a session id with its next retry number, or advance an existing one.
fn bump_session_id(session_id: &str) -> String {
    if let Some((base, attempt)) = session_id.rsplit_once("-r")
        && !base.is_empty()
        && let Ok(attempt) = attempt.parse::<u32>()
        && attempt >= 2
    {
        return format!("{base}-r{}", attempt + 1);
    }
    format!("{session_id}-r2")
}

/// Parse `exec` flags and the `--` command, never reordering or guessing.
///
/// # Errors
///
/// Returns a short message for an unknown option, a stray argument, or an empty
/// command.
fn parse_exec_args(mut args: impl Iterator<Item = String>) -> Result<ExecArgs, String> {
    let mut hold_on_error = false;
    let mut askpass_handoff = None;
    let mut session_broker = None;
    let mut command = Vec::new();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--hold-on-error" => hold_on_error = true,
            "--askpass-handoff" => {
                askpass_handoff = Some(PathBuf::from(take_value(&mut args, ASKPASS_HANDOFF_FLAG)?));
            }
            SESSION_BROKER_FLAG => {
                session_broker = Some(PathBuf::from(take_value(&mut args, SESSION_BROKER_FLAG)?));
            }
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
        askpass_handoff,
        session_broker,
        command,
    })
}

/// Parsed `pylora connect` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConnectArgs {
    vault: Option<PathBuf>,
    dry_run: bool,
    query: String,
}

/// `pylora connect`: load the vault, then launch or print the matching argv.
fn run_connect(args: impl Iterator<Item = String>) -> ExitCode {
    let parsed = match parse_connect_args(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("pylora connect: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    match connect(&parsed) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("pylora connect: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Parse `connect` flags and its single `<query>` argument.
///
/// # Errors
///
/// Returns a short message for an unknown option, a dangling flag, a missing
/// query, or more than one positional argument.
fn parse_connect_args(mut args: impl Iterator<Item = String>) -> Result<ConnectArgs, String> {
    let mut vault = None;
    let mut dry_run = false;
    let mut query = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vault" => vault = Some(PathBuf::from(take_value(&mut args, "--vault")?)),
            "--dry-run" => dry_run = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => {
                if query.is_some() {
                    return Err(format!("unexpected argument '{other}' (one query only)"));
                }
                query = Some(other.to_owned());
            }
        }
    }

    Ok(ConnectArgs {
        vault,
        dry_run,
        query: query.ok_or_else(|| "missing <query> (a UUID, name, or host)".to_owned())?,
    })
}

/// Load the vault, resolve one connection, and launch (or print) its argv.
fn connect(args: &ConnectArgs) -> Result<ExitCode, String> {
    let spec = load_launch_spec(args)?;

    if args.dry_run {
        println!("{}", format_argv(&spec));
        return Ok(ExitCode::SUCCESS);
    }

    let mut child =
        spawn_launch_spec(&spec).map_err(|error| format!("failed to launch: {error}"))?;
    let status = child
        .wait()
        .map_err(|error| format!("failed to wait for '{}': {error}", spec.program))?;
    Ok(exit_code(status))
}

/// Export/import format selected with `--format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransferFormat {
    Json,
    Csv,
}

impl TransferFormat {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "json" => Ok(Self::Json),
            "csv" => Ok(Self::Csv),
            other => Err(format!(
                "invalid --format '{other}' (expected 'json' or 'csv')"
            )),
        }
    }
}

/// Parsed `pylora export` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExportArgs {
    format: TransferFormat,
    vault: Option<PathBuf>,
    output: Option<PathBuf>,
}

/// Parsed `pylora import` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ImportArgs {
    format: TransferFormat,
    vault: Option<PathBuf>,
    file: PathBuf,
}

/// `pylora export`: write a zero-secret JSON or CSV bundle to stdout or a file.
fn run_export(args: impl Iterator<Item = String>) -> ExitCode {
    let parsed = match parse_export_args(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("pylora export: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    match export_vault(&parsed) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("pylora export: {message}");
            ExitCode::FAILURE
        }
    }
}

/// `pylora import`: read a bundle and add its folders and connections.
fn run_import(args: impl Iterator<Item = String>) -> ExitCode {
    let parsed = match parse_import_args(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("pylora import: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    match import_vault(&parsed) {
        Ok(report) => {
            print_import_report(&report);
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("pylora import: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Parse `export` flags; every argument must be an option with a value.
///
/// # Errors
///
/// Returns a short message for an unknown option, a dangling flag, or a
/// missing/invalid `--format`.
fn parse_export_args(mut args: impl Iterator<Item = String>) -> Result<ExportArgs, String> {
    let mut format = None;
    let mut vault = None;
    let mut output = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--format" => {
                format = Some(TransferFormat::parse(&take_value(&mut args, "--format")?)?)
            }
            "--vault" => vault = Some(PathBuf::from(take_value(&mut args, "--vault")?)),
            "--output" => output = Some(PathBuf::from(take_value(&mut args, "--output")?)),
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }

    Ok(ExportArgs {
        format: format.ok_or_else(|| "missing --format <json|csv>".to_owned())?,
        vault,
        output,
    })
}

/// Parse `import` flags and its single `<file>` argument.
///
/// # Errors
///
/// Returns a short message for an unknown option, a dangling flag, a
/// missing/invalid `--format`, a missing `<file>`, or more than one positional
/// argument.
fn parse_import_args(mut args: impl Iterator<Item = String>) -> Result<ImportArgs, String> {
    let mut format = None;
    let mut vault = None;
    let mut file = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--format" => {
                format = Some(TransferFormat::parse(&take_value(&mut args, "--format")?)?)
            }
            "--vault" => vault = Some(PathBuf::from(take_value(&mut args, "--vault")?)),
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => {
                if file.is_some() {
                    return Err(format!("unexpected argument '{other}' (one file only)"));
                }
                file = Some(PathBuf::from(other));
            }
        }
    }

    Ok(ImportArgs {
        format: format.ok_or_else(|| "missing --format <json|csv>".to_owned())?,
        vault,
        file: file.ok_or_else(|| "missing <file>".to_owned())?,
    })
}

/// Open the plaintext vault selected by `--vault`, or the default one.
fn open_transfer_vault(vault: Option<&Path>) -> Result<VaultRepository, String> {
    let root = match vault {
        Some(path) => path.to_path_buf(),
        None => default_vault_root()?,
    };
    if !root.join("vault.json").is_file() {
        return Err(format!(
            "no vault at '{}' — create one in the Pylora app, or pass --vault <path>",
            root.display()
        ));
    }

    let repository = VaultRepository::open(&root).map_err(|error| error.to_string())?;
    if repository.manifest().encrypted {
        return Err(format!(
            "vault '{}' at '{}' is encrypted and locked — unlock it in the app, or pass an unencrypted vault with --vault <path>",
            repository.manifest().name,
            root.display()
        ));
    }
    Ok(repository)
}

/// Export the selected vault as JSON or CSV, never including secrets.
fn export_vault(args: &ExportArgs) -> Result<(), String> {
    let repository = open_transfer_vault(args.vault.as_deref())?;
    let catalog = repository
        .load_all(None)
        .map_err(|error| error.to_string())?;
    let contents = match args.format {
        TransferFormat::Json => export_to_json(&catalog.folders, &catalog.connections)
            .map_err(|error| error.to_string())?,
        TransferFormat::Csv => export_to_csv(&catalog.folders, &catalog.connections),
    };

    match &args.output {
        Some(path) => write_private_output(path, contents.as_bytes())
            .map_err(|error| format!("failed to write '{}': {error}", path.display())),
        None => {
            print!("{contents}");
            std::io::stdout()
                .flush()
                .map_err(|error| format!("failed to write to stdout: {error}"))
        }
    }
}

/// Import a JSON or CSV bundle into the selected vault.
fn import_vault(args: &ImportArgs) -> Result<ImportReport, String> {
    let repository = open_transfer_vault(args.vault.as_deref())?;
    let raw = std::fs::read_to_string(&args.file)
        .map_err(|error| format!("failed to read '{}': {error}", args.file.display()))?;
    let bundle = match args.format {
        TransferFormat::Json => parse_import_json(&raw),
        TransferFormat::Csv => parse_import_csv(&raw),
    }
    .map_err(|error| error.to_string())?;

    import_into_vault(&repository, None, &bundle).map_err(|error| error.to_string())
}

/// Print the secret-free one-line import summary.
fn print_import_report(report: &ImportReport) {
    println!(
        "Imported {} connections, created {} folders, skipped {} duplicates",
        report.connections_imported, report.folders_created, report.connections_skipped
    );
}

/// Write `contents` to `path` with owner-only permissions on Unix.
///
/// Symlinked targets are refused (via `symlink_metadata`), the payload goes
/// to a fresh `create_new(true)` `0600` temp sibling in the same directory,
/// the target is re-checked for symlinks after the flush, and the temp file
/// is atomically renamed over the target.
fn write_private_output(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    reject_symlink(path)?;

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("output");
    let temp_path = parent.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        Uuid::new_v4().simple()
    ));

    let result = write_private_temp(&temp_path, contents);
    if let Err(error) = result {
        let _ = std::fs::remove_file(&temp_path);
        return Err(error);
    }

    // Re-check the target right before the rename: a symlink swapped in
    // while writing must never be followed or replaced through its target.
    if let Err(error) = reject_symlink(path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(error);
    }
    if let Err(error) = std::fs::rename(&temp_path, path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(error);
    }
    Ok(())
}

/// Write `contents` to a fresh owner-only temp `path` and flush it to disk.
fn write_private_temp(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.flush()?;
    file.sync_all()
}

/// Reject `path` when it exists as a symlink.
fn reject_symlink(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to follow symlinked output path '{}'",
                path.display()
            ),
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Resolve `<query>` in the selected vault into a validated client argv.
fn load_launch_spec(args: &ConnectArgs) -> Result<LaunchSpec, String> {
    let root = match &args.vault {
        Some(path) => path.clone(),
        None => default_vault_root()?,
    };
    if !root.join("vault.json").is_file() {
        return Err(format!(
            "no vault at '{}' — create one in the Pylora app, or pass --vault <path>",
            root.display()
        ));
    }

    let repository = VaultRepository::open(&root).map_err(|error| error.to_string())?;
    if repository.manifest().encrypted {
        return Err(format!(
            "vault '{}' at '{}' is encrypted and locked — unlock it in the app, or pass an unencrypted vault with --vault <path>",
            repository.manifest().name,
            root.display()
        ));
    }

    let catalog = repository
        .load_all(None)
        .map_err(|error| error.to_string())?;
    let connection = select_connection(&catalog.connections, &args.query)?;
    let layers = variable_layers(&root, &catalog, connection)?;
    build_launch_spec(connection, &layers).map_err(|error| error.to_string())
}

/// Pick exactly one connection by UUID, exact (case-insensitive) name, or host.
fn select_connection<'a>(
    connections: &'a [ConnectionEntry],
    query: &str,
) -> Result<&'a ConnectionEntry, String> {
    if let Ok(id) = Uuid::parse_str(query) {
        return connections
            .iter()
            .find(|connection| connection.id == id)
            .ok_or_else(|| format!("no connection with id '{query}'"));
    }

    if let Some(connection) = connections
        .iter()
        .find(|connection| connection.name.eq_ignore_ascii_case(query))
    {
        return Ok(connection);
    }

    let hosts: Vec<&ConnectionEntry> = connections
        .iter()
        .filter(|connection| connection.host.eq_ignore_ascii_case(query))
        .collect();
    match hosts.as_slice() {
        [only] => Ok(*only),
        [] => Err(format!(
            "no connection matches '{query}' (expected a UUID, name, or host)"
        )),
        many => {
            let names: Vec<&str> = many
                .iter()
                .map(|connection| connection.name.as_str())
                .collect();
            Err(format!(
                "'{query}' matches {} connections: {}",
                many.len(),
                names.join(", ")
            ))
        }
    }
}

/// Build the protocol client argv, using the same adapters as the desktop app.
fn build_launch_spec(
    connection: &ConnectionEntry,
    layers: &VariableLayers,
) -> Result<LaunchSpec, CoreError> {
    match &connection.protocol {
        ProtocolKind::Ssh => SshProtocolAdapter.build_launch_spec(connection, layers),
        ProtocolKind::Rdp => RdpProtocolAdapter::detect().build_launch_spec(connection, layers),
        ProtocolKind::Vnc => VncProtocolAdapter::detect().build_launch_spec(connection, layers),
        ProtocolKind::Serial => Err(CoreError::Adapter(
            "serial protocol launch is not wired into the CLI yet".to_owned(),
        )),
        ProtocolKind::Custom(name) => Err(CoreError::Adapter(format!(
            "no launcher adapter for custom protocol '{name}'"
        ))),
    }
}

/// Verify `vault_root`/`vault_id` against the per-user vault registry.
///
/// When the registry is available (`VaultRegistry::default_xdg`), the root
/// is verified (and pinned on first sight) via
/// [`VaultRegistry::verify_or_register`]: a root pinned to a different
/// `vault_id`, a different root claiming this `vault_id`, or an
/// encrypted-to-plaintext downgrade is an error. When no registry is
/// available the check is skipped, but a registry file that exists on disk
/// and fails to load is a hard error (fail closed): a corrupt or symlinked
/// registry must never silently disable pin verification.
///
/// # Errors
///
/// Returns a message on a registry conflict, downgrade, persist failure, or
/// an existing registry file that cannot be loaded.
fn verify_vault_registry(vault_root: &Path, catalog: &VaultCatalog) -> Result<(), String> {
    verify_vault_registry_at(
        vault_root,
        catalog,
        default_vault_registry_path().as_deref(),
    )
}

/// [`verify_vault_registry`] against an explicit registry path.
///
/// `None` (no config directory could be resolved) skips the check, as does
/// a load failure for a registry file that does not exist. An existing file
/// that fails to load is an error.
fn verify_vault_registry_at(
    vault_root: &Path,
    catalog: &VaultCatalog,
    registry_path: Option<&Path>,
) -> Result<(), String> {
    let Some(registry_path) = registry_path else {
        return Ok(());
    };
    let mut registry = match VaultRegistry::load(registry_path) {
        Ok(registry) => registry,
        Err(error) if registry_path.symlink_metadata().is_ok() => {
            return Err(format!(
                "cannot load vault registry '{}' for '{}': {error}",
                registry_path.display(),
                vault_root.display()
            ));
        }
        Err(_) => return Ok(()),
    };
    registry
        .verify_or_register(
            vault_root,
            catalog.manifest.vault_id,
            catalog.manifest.encrypted,
        )
        .map_err(|error| {
            format!(
                "vault registry verification failed for '{}': {error}",
                vault_root.display()
            )
        })
}

/// Platform default location of `vault-registry.json`, mirroring
/// `VaultRegistry::default_xdg`'s resolution.
fn default_vault_registry_path() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        let config_dir = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;
        Some(config_dir.join("pylora").join("vault-registry.json"))
    }
    #[cfg(windows)]
    {
        let app_data = std::env::var_os("APPDATA")?;
        Some(
            PathBuf::from(app_data)
                .join("pylora")
                .join("vault-registry.json"),
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// Four-layer variable resolution: folder defaults plus this user's local overlay.
fn variable_layers(
    vault_root: &Path,
    catalog: &VaultCatalog,
    connection: &ConnectionEntry,
) -> Result<VariableLayers, String> {
    let mut folder_chain = Vec::new();
    let mut cursor = connection.folder_id;
    while let Some(folder_id) = cursor {
        if folder_chain.contains(&folder_id) {
            break;
        }
        let Some(folder) = catalog.folders.iter().find(|folder| folder.id == folder_id) else {
            break;
        };
        folder_chain.push(folder.id);
        cursor = folder.parent_id;
    }
    folder_chain.reverse();

    let mut shared_defaults = BTreeMap::new();
    for folder_id in &folder_chain {
        if let Some(folder) = catalog
            .folders
            .iter()
            .find(|folder| folder.id == *folder_id)
        {
            shared_defaults.extend(folder.defaults.clone());
        }
    }

    // Verify the root/vault_id against the local registry before the
    // per-vault overlay is loaded by vault_id.
    verify_vault_registry(vault_root, catalog)?;

    let overlay = OverlayStore::default_xdg()
        .ok()
        .and_then(|store| store.load(catalog.manifest.vault_id).ok().flatten())
        .unwrap_or_default();
    Ok(overlay.to_variable_layers(
        shared_defaults,
        &folder_chain,
        &connection.tags,
        connection.id,
        BTreeMap::new(),
    ))
}

/// Default vault root shared with the desktop app.
///
/// Fails closed when no data directory can be resolved: there is deliberately
/// no `std::env::temp_dir()` fallback, which could silently point at a
/// world-accessible shared temp vault.
///
/// # Errors
///
/// Returns a message when `XDG_DATA_HOME`, `HOME`, and `LOCALAPPDATA` are all
/// unset (or `XDG_DATA_HOME` is not absolute).
fn default_vault_root() -> Result<PathBuf, String> {
    let data_dir = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("share"))
        })
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
        .ok_or_else(|| {
            "cannot resolve the default vault location: XDG_DATA_HOME, HOME, and LOCALAPPDATA are unset"
                .to_owned()
        })?;
    Ok(data_dir.join("pylora").join("vaults").join("default"))
}

/// Render an argv array for `--dry-run`, quoting only what needs it.
fn format_argv(spec: &LaunchSpec) -> String {
    std::iter::once(spec.program.as_str())
        .chain(spec.args.iter().map(String::as_str))
        .map(shell_quote)
        .collect::<Vec<_>>()
        .join(" ")
}

/// POSIX-safe quoting for display only; the real launch never uses a shell.
fn shell_quote(argument: &str) -> String {
    let safe = !argument.is_empty()
        && argument
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "-_./:=@+,".contains(ch));
    if safe {
        argument.to_owned()
    } else {
        format!("'{}'", argument.replace('\'', "'\\''"))
    }
}

/// Value following a flag, or an error naming the flag (never its value).
fn take_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

/// Run the recorded command inside a PTY, echoing its output while capturing it.
fn record_session(args: &RecordArgs) -> Result<ExitCode, String> {
    // When the vault root holds a manifest, the `--vault-id` the caller
    // claims for this session must match the vault actually on disk;
    // otherwise logs could be filed under another vault's identity.
    if args.vault_root.join("vault.json").is_file() {
        let repository =
            VaultRepository::open(&args.vault_root).map_err(|error| error.to_string())?;
        if repository.manifest().vault_id != args.vault_id {
            return Err(format!(
                "--vault-id {} does not match the vault at '{}' (vault_id {})",
                args.vault_id,
                args.vault_root.display(),
                repository.manifest().vault_id
            ));
        }
    }

    // Consume the one-shot handoff first: it is wiped and unlinked, and only the
    // recorded child ever sees the askpass variables.
    let extra_env = askpass_handoff_env(args.askpass_handoff.as_deref())?;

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
        extra_env,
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

/// Environment for the child named by a `--askpass-handoff` file.
///
/// The handoff holds only the helper path, socket path and one-time token; the
/// wrapper wipes and unlinks it before returning, so the token is never left on
/// disk and the variables reach the spawned client only.
///
/// # Errors
///
/// Returns a short message when the handoff cannot be read, is malformed, or is
/// passed on a platform without the Unix-socket handoff.
#[cfg(unix)]
fn askpass_handoff_env(path: Option<&Path>) -> Result<BTreeMap<String, String>, String> {
    match path {
        Some(path) => {
            pylora_launcher::read_and_unlink_handoff_file(path).map_err(|error| error.to_string())
        }
        None => Ok(BTreeMap::new()),
    }
}

/// `--askpass-handoff` needs the Unix-socket askpass handoff.
///
/// # Errors
///
/// Always returns a message when a handoff path was given.
#[cfg(not(unix))]
fn askpass_handoff_env(path: Option<&Path>) -> Result<BTreeMap<String, String>, String> {
    match path {
        Some(_) => Err(format!(
            "{ASKPASS_HANDOFF_FLAG} is only supported on Unix platforms"
        )),
        None => Ok(BTreeMap::new()),
    }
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
    use pylora_core::FolderEntry;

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
    fn parses_record_askpass_handoff_before_the_separator() {
        let parsed = parse_record_args(args(&[
            "--vault-root",
            "/tmp/vault",
            "--vault-id",
            "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
            "--session-id",
            "sess-1",
            "--askpass-handoff",
            "/run/user/1000/pa-0123456789ab/h",
            "--",
            "ssh",
            "--",
            "alice@example.com",
        ]))
        .expect("parse");

        assert_eq!(
            parsed.askpass_handoff,
            Some(PathBuf::from("/run/user/1000/pa-0123456789ab/h"))
        );
        // The handoff flag is consumed; the child argv stays verbatim.
        assert_eq!(
            parsed.command,
            ["ssh", "--", "alice@example.com"].map(str::to_owned)
        );

        let plain = parse_record_args(args(&[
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
        assert!(plain.askpass_handoff.is_none());

        let error = parse_record_args(args(&["--vault-root", "/tmp/vault", "--askpass-handoff"]))
            .expect_err("dangling handoff flag");
        assert_eq!(error, "missing value for --askpass-handoff");
    }

    #[test]
    fn parses_exec_askpass_handoff_before_the_separator() {
        let parsed = parse_exec_args(args(&[
            "--hold-on-error",
            "--askpass-handoff",
            "/run/user/1000/pa-0123456789ab/h",
            "--",
            "ssh",
            "--askpass-handoff",
            "--",
            "alice@example.com",
        ]))
        .expect("parse");

        assert!(parsed.hold_on_error);
        assert_eq!(
            parsed.askpass_handoff,
            Some(PathBuf::from("/run/user/1000/pa-0123456789ab/h"))
        );
        // Anything after the first `--` belongs to the child, including a flag
        // that looks like ours.
        assert_eq!(
            parsed.command,
            ["ssh", "--askpass-handoff", "--", "alice@example.com"].map(str::to_owned)
        );

        let plain = parse_exec_args(args(&["--", "true"])).expect("parse");
        assert!(plain.askpass_handoff.is_none());

        let error = parse_exec_args(args(&["--askpass-handoff"])).expect_err("dangling flag");
        assert_eq!(error, "missing value for --askpass-handoff");
    }

    #[test]
    fn parses_exec_session_broker_before_the_separator() {
        let parsed = parse_exec_args(args(&[
            "--hold-on-error",
            "--session-broker",
            "/run/user/1000/ps-0123456789ab/h-0123456789ab",
            "--",
            "ssh",
            "--session-broker",
            "--",
            "alice@example.com",
        ]))
        .expect("parse");

        assert_eq!(
            parsed.session_broker,
            Some(PathBuf::from(
                "/run/user/1000/ps-0123456789ab/h-0123456789ab"
            ))
        );
        // Anything after the first `--` belongs to the child, verbatim.
        assert_eq!(
            parsed.command,
            ["ssh", "--session-broker", "--", "alice@example.com"].map(str::to_owned)
        );

        let plain = parse_exec_args(args(&["--", "true"])).expect("parse");
        assert!(plain.session_broker.is_none());

        let error = parse_exec_args(args(&["--session-broker"])).expect_err("dangling flag");
        assert_eq!(error, "missing value for --session-broker");
    }

    #[test]
    fn reconnect_injects_the_askpass_handoff_into_record_argv_before_separator() {
        let mut record = [
            "record",
            "--vault-root",
            "/tmp/vault",
            "--vault-id",
            "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
            "--session-id",
            "sess-1-r2",
            "--",
            "ssh",
            "--",
            "alice@example.com",
        ]
        .map(str::to_owned)
        .to_vec();

        inject_askpass_handoff_arg(&mut record, Path::new("/run/user/1000/pa-0123456789ab/h"));

        // The flag pair lands before record's `--`, so record parses it as its
        // own one-shot handoff — never via PYLORA_ASKPASS_HELPER in the env,
        // which would dispatch record into askpass helper mode.
        assert_eq!(
            record,
            [
                "record",
                "--vault-root",
                "/tmp/vault",
                "--vault-id",
                "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
                "--session-id",
                "sess-1-r2",
                "--askpass-handoff",
                "/run/user/1000/pa-0123456789ab/h",
                "--",
                "ssh",
                "--",
                "alice@example.com",
            ]
            .map(str::to_owned)
        );
        // And record's parser consumes exactly that pair.
        let parsed = parse_record_args(record.iter().skip(1).cloned()).expect("record parse");
        assert_eq!(
            parsed.askpass_handoff,
            Some(PathBuf::from("/run/user/1000/pa-0123456789ab/h"))
        );
    }

    #[test]
    fn retry_drops_the_one_shot_handoff_from_record_args() {
        let record = [
            "record",
            "--vault-root",
            "/tmp/vault",
            "--session-id",
            "sess-1",
            "--askpass-handoff",
            "/tmp/pa-123/h",
            "--",
            "ssh",
            "--askpass-handoff",
            "--",
            "alice@example.com",
        ]
        .map(str::to_owned);

        let retried = strip_one_shot_flags_for_retry(&record);
        assert_eq!(
            retried,
            [
                "record",
                "--vault-root",
                "/tmp/vault",
                "--session-id",
                "sess-1-r2",
                "--",
                "ssh",
                // The handoff flag after the `--` belongs to the child.
                "--askpass-handoff",
                "--",
                "alice@example.com",
            ]
            .map(str::to_owned)
        );
    }

    #[test]
    fn retry_bumps_the_session_id_so_logs_are_never_overwritten() {
        let record = ["record", "--session-id", "sess-1", "--", "ssh", "host"].map(str::to_owned);

        let second = strip_one_shot_flags_for_retry(&record);
        assert_eq!(
            second,
            ["record", "--session-id", "sess-1-r2", "--", "ssh", "host"].map(str::to_owned)
        );

        let third = strip_one_shot_flags_for_retry(&second);
        assert_eq!(
            third,
            ["record", "--session-id", "sess-1-r3", "--", "ssh", "host"].map(str::to_owned)
        );
    }

    #[test]
    fn retry_leaves_non_record_commands_untouched() {
        let ssh = [
            "ssh",
            "--askpass-handoff",
            "/tmp/pa-123/h",
            "--",
            "alice@example.com",
        ]
        .map(str::to_owned);
        assert_eq!(strip_one_shot_flags_for_retry(&ssh), ssh);

        let record_after_the_terminator = ["sh", "-c", "pylora record --session-id sess-1"];
        let command = record_after_the_terminator.map(str::to_owned);
        assert_eq!(strip_one_shot_flags_for_retry(&command), command);
    }

    #[test]
    fn parses_connect_flags_and_query() {
        let parsed = parse_connect_args(args(&[
            "--vault",
            "/tmp/vault",
            "--dry-run",
            "prod-bastion-1",
        ]))
        .expect("parse");
        assert_eq!(parsed.vault, Some(PathBuf::from("/tmp/vault")));
        assert!(parsed.dry_run);
        assert_eq!(parsed.query, "prod-bastion-1");

        let plain =
            parse_connect_args(args(&["018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f"])).expect("parse");
        assert!(plain.vault.is_none());
        assert!(!plain.dry_run);
        assert_eq!(plain.query, "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f");
    }

    #[test]
    fn rejects_bad_connect_invocations() {
        let error = parse_connect_args(args(&[])).expect_err("no query");
        assert_eq!(error, "missing <query> (a UUID, name, or host)");

        let error = parse_connect_args(args(&["--vault"])).expect_err("dangling flag");
        assert_eq!(error, "missing value for --vault");

        let error = parse_connect_args(args(&["--turbo", "host"])).expect_err("unknown");
        assert_eq!(error, "unknown option '--turbo'");

        let error = parse_connect_args(args(&["first", "second"])).expect_err("two queries");
        assert!(error.contains("unexpected argument 'second'"), "{error}");
    }

    fn vault_connection(name: &str, host: &str) -> ConnectionEntry {
        ConnectionEntry {
            id: Uuid::new_v4(),
            name: name.to_owned(),
            folder_id: None,
            protocol: ProtocolKind::Ssh,
            host: host.to_owned(),
            port: None,
            username: None,
            secret_ref: None,
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: Vec::new(),
            logging_enabled: false,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            extra: BTreeMap::new(),
        }
    }

    fn temp_vault(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "pylora-cli-{label}-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ))
    }

    #[test]
    fn dry_run_resolves_jump_host_and_identity_file_from_a_vault() {
        let root = temp_vault("connect");
        let repository = VaultRepository::init_plaintext(&root, "team").expect("init vault");
        let folder = FolderEntry {
            id: Uuid::new_v4(),
            name: "prod".to_owned(),
            parent_id: None,
            sort_order: 0,
            defaults: BTreeMap::from([
                (
                    "bastion".to_owned(),
                    "ops@bastion.example.com:2222".to_owned(),
                ),
                ("ssh_key".to_owned(), "~/.ssh/id_ed25519".to_owned()),
            ]),
        };
        repository.save_folder(&folder, None).expect("save folder");

        let mut connection = vault_connection("prod-web", "web.example.com");
        connection.folder_id = Some(folder.id);
        connection.username = Some("alice".to_owned());
        connection.jump_host = Some("{{ var.bastion }}".to_owned());
        connection.identity_file = Some("{{ var.ssh_key }}".to_owned());
        repository
            .save_connection(&connection, None)
            .expect("save connection");

        let spec = load_launch_spec(&ConnectArgs {
            vault: Some(root.clone()),
            dry_run: true,
            query: "PROD-WEB".to_owned(),
        })
        .expect("launch spec");

        assert_eq!(spec.program, "ssh");
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-J", "ops@bastion.example.com:2222"]),
            "missing -J in {:?}",
            spec.args
        );
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-i", "~/.ssh/id_ed25519"]),
            "missing -i in {:?}",
            spec.args
        );
        assert_eq!(
            spec.args.last().map(String::as_str),
            Some("alice@web.example.com")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn connect_errors_clearly_for_missing_and_locked_vaults() {
        let missing = temp_vault("missing");
        let error = load_launch_spec(&ConnectArgs {
            vault: Some(missing),
            dry_run: true,
            query: "anything".to_owned(),
        })
        .expect_err("missing vault");
        assert!(error.contains("no vault at"), "{error}");

        // A locked vault never touches the entity files.
        let root = temp_vault("locked");
        std::fs::create_dir_all(&root).expect("temp dir");
        std::fs::write(
            root.join("vault.json"),
            r#"{"vault_id":"018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f","name":"team","schema_version":1,"encrypted":true}"#,
        )
        .expect("manifest");
        std::fs::write(root.join("vault.key.json"), "{}").expect("keyring");

        let error = load_launch_spec(&ConnectArgs {
            vault: Some(root.clone()),
            dry_run: true,
            query: "anything".to_owned(),
        })
        .expect_err("locked vault");
        assert!(error.contains("encrypted and locked"), "{error}");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupt_vault_registry_fails_closed() {
        let root = temp_vault("registry");
        let repository = VaultRepository::init_plaintext(&root, "team").expect("init vault");
        let catalog = repository.load_all(None).expect("catalog");

        // A missing registry is fine: the vault is pinned on first sight.
        let registry_path = root.join("vault-registry.json");
        verify_vault_registry_at(&root, &catalog, Some(&registry_path))
            .expect("first-sight registration");
        assert!(registry_path.is_file(), "pin must be persisted");

        // A corrupt existing registry must fail closed, not be ignored.
        std::fs::write(&registry_path, "{ not json").expect("corrupt registry");
        let error = verify_vault_registry_at(&root, &catalog, Some(&registry_path))
            .expect_err("corrupt registry must be rejected");
        assert!(error.contains("cannot load vault registry"), "{error}");

        // No resolvable registry location skips the check entirely.
        verify_vault_registry_at(&root, &catalog, None).expect("no registry path");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn selects_connection_by_id_name_or_unique_host() {
        let bastion = vault_connection("prod-bastion-1", "bastion.example.com");
        let shared = vault_connection("shared-a", "shared.example.com");
        let shared_b = vault_connection("shared-b", "shared.example.com");
        let connections = vec![bastion.clone(), shared, shared_b];

        assert_eq!(
            select_connection(&connections, &bastion.id.to_string()).expect("uuid"),
            &bastion
        );
        assert_eq!(
            select_connection(&connections, "PROD-BASTION-1").expect("name"),
            &bastion
        );
        assert_eq!(
            select_connection(&connections, "bastion.example.com").expect("host"),
            &bastion
        );

        let error = select_connection(&connections, "shared.example.com").expect_err("ambiguous");
        assert!(error.contains("matches 2 connections"), "{error}");
        let error = select_connection(&connections, "nope").expect_err("unknown");
        assert!(error.contains("no connection matches 'nope'"), "{error}");
    }

    #[test]
    fn renders_dry_run_argv_without_a_shell() {
        let spec = LaunchSpec {
            program: "ssh".to_owned(),
            args: vec![
                "-J".to_owned(),
                "ops@bastion:2222".to_owned(),
                "-i".to_owned(),
                "/home/alice/.ssh/id ed25519".to_owned(),
                "--".to_owned(),
                "alice@example.com".to_owned(),
            ],
            env: BTreeMap::new(),
        };
        assert_eq!(
            format_argv(&spec),
            "ssh -J ops@bastion:2222 -i '/home/alice/.ssh/id ed25519' -- alice@example.com"
        );
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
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

    #[test]
    fn askpass_dispatch_requires_the_helper_flag_or_explicit_subcommand() {
        // Explicit `pylora askpass` always dispatches.
        assert!(is_askpass_dispatch(Some("askpass"), false));
        assert!(is_askpass_dispatch(Some("askpass"), true));

        // With PYLORA_ASKPASS_HELPER=1 every first argument is a prompt,
        // including ones that look exactly like subcommands.
        for first in ["discover", "status", "record", "exec", "--version"] {
            assert!(
                is_askpass_dispatch(Some(first), true),
                "'{first}' with the helper flag must run askpass, never the subcommand"
            );
        }
        assert!(is_askpass_dispatch(Some("alice@prod's password: "), true));
        assert!(is_askpass_dispatch(None, true));

        // Without the helper flag there is no prompt guessing at all:
        // prompts and subcommands alike fall through to normal dispatch.
        assert!(!is_askpass_dispatch(Some("alice@prod's password: "), false));
        assert!(!is_askpass_dispatch(Some("discover"), false));
        assert!(!is_askpass_dispatch(None, false));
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
        write_askpass_secret(&socket, &token, Some("alice@prod's password: "), &mut out)
            .expect("handoff");
        handle.join().expect("join server thread").expect("serve");

        assert_eq!(out, b"hunter2\n");
    }

    #[cfg(unix)]
    #[test]
    fn askpass_failure_is_redacted() {
        let socket = std::env::temp_dir().join("pylora-cli-askpass-does-not-exist.sock");
        let mut out = Vec::new();
        let error = write_askpass_secret(&socket, "super-secret-token", None, &mut out)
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

    #[test]
    fn parses_export_flags() {
        let parsed = parse_export_args(args(&[
            "--format",
            "csv",
            "--vault",
            "/tmp/vault",
            "--output",
            "/tmp/out.csv",
        ]))
        .expect("parse");
        assert_eq!(
            parsed,
            ExportArgs {
                format: TransferFormat::Csv,
                vault: Some(PathBuf::from("/tmp/vault")),
                output: Some(PathBuf::from("/tmp/out.csv")),
            }
        );

        let parsed = parse_export_args(args(&["--format", "json"])).expect("parse");
        assert_eq!(parsed.format, TransferFormat::Json);
        assert!(parsed.vault.is_none());
        assert!(parsed.output.is_none());
    }

    #[test]
    fn parses_import_flags() {
        let parsed = parse_import_args(args(&[
            "--format",
            "json",
            "/tmp/bundle.json",
            "--vault",
            "/tmp/vault",
        ]))
        .expect("parse");
        assert_eq!(
            parsed,
            ImportArgs {
                format: TransferFormat::Json,
                vault: Some(PathBuf::from("/tmp/vault")),
                file: PathBuf::from("/tmp/bundle.json"),
            }
        );
    }

    #[test]
    fn rejects_bad_export_and_import_invocations() {
        assert_eq!(
            parse_export_args(args(&[])).expect_err("missing format"),
            "missing --format <json|csv>"
        );
        assert_eq!(
            parse_export_args(args(&["--format", "xml"])).expect_err("bad format"),
            "invalid --format 'xml' (expected 'json' or 'csv')"
        );
        assert_eq!(
            parse_export_args(args(&["--format"])).expect_err("dangling"),
            "missing value for --format"
        );
        assert_eq!(
            parse_export_args(args(&["--turbo"])).expect_err("unknown"),
            "unknown option '--turbo'"
        );
        assert_eq!(
            parse_export_args(args(&["extra"])).expect_err("positional"),
            "unexpected argument 'extra'"
        );

        assert_eq!(
            parse_import_args(args(&["--format", "csv"])).expect_err("missing file"),
            "missing <file>"
        );
        assert_eq!(
            parse_import_args(args(&["a.csv", "b.csv", "--format", "csv"])).expect_err("two files"),
            "unexpected argument 'b.csv' (one file only)"
        );
        assert_eq!(
            parse_import_args(args(&["bundle.csv"])).expect_err("missing format"),
            "missing --format <json|csv>"
        );
        assert_eq!(
            parse_import_args(args(&["--vault"])).expect_err("dangling"),
            "missing value for --vault"
        );
    }

    #[test]
    fn export_and_import_round_trip_between_vaults() {
        let source_root = temp_vault("transfer-source");
        let source = VaultRepository::init_plaintext(&source_root, "source").expect("init source");
        let folder = FolderEntry {
            id: Uuid::new_v4(),
            name: "prod".to_owned(),
            parent_id: None,
            sort_order: 0,
            defaults: BTreeMap::new(),
        };
        source.save_folder(&folder, None).expect("save folder");
        let mut connection = vault_connection("prod-web", "web.example.com");
        connection.folder_id = Some(folder.id);
        connection.secret_ref = Some(pylora_core::SecretRef::OnePassword(
            "Team/Prod/password".to_owned(),
        ));
        connection.tags = vec!["prod".to_owned()];
        source
            .save_connection(&connection, None)
            .expect("save connection");

        for format in [TransferFormat::Json, TransferFormat::Csv] {
            let extension = match format {
                TransferFormat::Json => "json",
                TransferFormat::Csv => "csv",
            };
            let export_path = source_root.join(format!("bundle.{extension}"));
            export_vault(&ExportArgs {
                format,
                vault: Some(source_root.clone()),
                output: Some(export_path.clone()),
            })
            .expect("export vault");

            let raw = std::fs::read_to_string(&export_path).expect("read export");
            assert!(raw.contains("prod-web"), "{raw}");
            assert!(!raw.contains("op://"), "{raw}");
            assert!(!raw.contains("secret_ref"), "{raw}");

            let target_root = temp_vault("transfer-target");
            let target =
                VaultRepository::init_plaintext(&target_root, "target").expect("init target");
            let report = import_vault(&ImportArgs {
                format,
                vault: Some(target_root.clone()),
                file: export_path,
            })
            .expect("import vault");
            assert_eq!(
                report,
                ImportReport {
                    folders_created: 1,
                    connections_imported: 1,
                    connections_skipped: 0,
                }
            );

            let catalog = target.load_all(None).expect("load target");
            assert_eq!(catalog.folders.len(), 1);
            assert_eq!(catalog.connections.len(), 1);
            assert_eq!(catalog.connections[0].host, "web.example.com");
            assert_eq!(
                catalog.connections[0].folder_id,
                Some(catalog.folders[0].id)
            );
            assert_eq!(catalog.connections[0].secret_ref, None);

            std::fs::remove_dir_all(&target_root).expect("cleanup target");
        }

        std::fs::remove_dir_all(&source_root).expect("cleanup source");
    }

    #[cfg(unix)]
    #[test]
    fn export_output_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let root = temp_vault("transfer-permissions");
        VaultRepository::init_plaintext(&root, "perms").expect("init vault");
        let output = root.join("bundle.json");
        std::fs::write(&output, "{}").expect("pre-create file");
        std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o644))
            .expect("loosen permissions");

        export_vault(&ExportArgs {
            format: TransferFormat::Json,
            vault: Some(root.clone()),
            output: Some(output.clone()),
        })
        .expect("export vault");

        let mode = std::fs::metadata(&output)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        std::fs::remove_dir_all(&root).expect("cleanup");
    }
}
