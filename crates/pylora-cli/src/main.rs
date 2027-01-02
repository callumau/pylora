//! Headless Pylora CLI entry point.
//!
//! Subcommands stay deliberately thin: every piece of behaviour lives in the
//! headless library crates, so the desktop app and the CLI cannot drift.
//! `askpass` is the self-invoked `SSH_ASKPASS` helper (secret over a local
//! socket, token over the environment, never `argv`), `discover` and `status`
//! are read-only probes, and `record` runs a child inside a recorded PTY,
//! echoing its output to this terminal and to the session log writer.

#![deny(unsafe_code)]

mod key_files;
mod release;

use std::collections::BTreeMap;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use pylora_core::SecretString;
use pylora_core::Uuid;
#[cfg(unix)]
use pylora_core::{AuthMethod, resolve_template};
use pylora_core::{
    ConnectionEntry, CoreError, DeviceDiscovery, LaunchContext, LaunchSpec, ProtocolAdapter,
    ProtocolKind, RdpClientKind, SecretProvider, SecretRef, TrustedCommandKind,
    TrustedCommandRequest, VariableLayers, resolved_command_payload,
};
use pylora_launcher::{
    ASKPASS_HANDOFF_FLAG, AuthReply, CustomProtocolAdapter, RdpProtocolAdapter,
    SESSION_BROKER_FLAG, SerialProtocolAdapter, SessionClient, SessionState, SshConfigDiscovery,
    SshProtocolAdapter, VncProtocolAdapter, discover_serial_ports, enable_rdp_stdin_password,
    is_freerdp_spec, spawn_launch_spec, spawn_vnc_with_secret, spawn_with_stdin_secret,
};
#[cfg(unix)]
use pylora_launcher::{AskpassExpectation, attach_ssh_askpass_with_expectation};
use pylora_logging::{
    DEFAULT_FILENAME_TEMPLATE, LogFolderLayout, PostSessionAction, PtyKeepaliveConfig,
    PtyRecordConfig, SessionLogStore, format_session_id_now, read_post_session_key,
    read_post_session_key_with_wake, run_pty_passthrough, run_pty_recorded,
};
use pylora_secrets::{
    BitwardenProvider, CompositeSecretProvider, DashlaneProvider, DopplerProvider,
    InfisicalProvider, KeePassXcProvider, KeeperProvider, KeychainProvider, OnePasswordProvider,
    PassProvider, ProtonPassProvider, ProviderStatus, SshAgentProvider,
};
use pylora_vault::crypto::{VaultMasterKey, recipient_key_fingerprint, verifying_key_fingerprint};
use pylora_vault::{
    ImportReport, LocalOverlay, ManifestSignatureFile, ManifestSignatureStatus, OverlayStore,
    VaultCatalog, VaultRegistry, VaultRepository, export_to_csv, export_to_json, import_into_vault,
    parse_import_csv, parse_import_json, to_canonical_json,
};
use zeroize::Zeroizing;

#[cfg(unix)]
use pylora_core::ExposeSecret;

const USAGE: &str = "\
Pylora — Git-driven remote connection manager (headless CLI)

Usage:
  pylora --version                  Print the CLI version
  pylora info                       Print build and vault-format information
  pylora askpass                    SSH_ASKPASS helper mode (self-invoked)
  pylora discover                   List SSH hosts found in ~/.ssh/config (or serial ports with --serial)
  pylora status                     Probe the external secret providers
  pylora vault init <path> [--name <name>] [--encrypted] [--passphrase-stdin]
  pylora vault verify <path>        Verify the persisted manifest signature
  pylora vault sign <path> --signer-id <id> --key <keypair.json>
  pylora vault recipients list|add|remove <path> ...
                                    Manage hybrid PQC team recipients
  pylora release keygen --signer-id <id> --out <secret-key.json> [--pub-out <pubkey.json>] [--force]
  pylora release sign --version <X.Y.Z> --key <secret-key.json>
                --artifacts-dir <dir> --out-dir <dir> [--channel stable|prerelease]
                [--changelog <CHANGELOG.md>] [--valid-days <n>]
                [--url-prefix <https://...>] [--minisign-sig <target=file>]...
  pylora release verify --manifest <file> --sig <file> --pubkey <file>
                --current-version <X.Y.Z> [--artifacts-dir <dir>]
                [--url-prefix <https://...>]...
                                    Sign and verify offline hybrid PQC update manifests
  pylora record --vault-root <path> --vault-id <uuid> --session-id <id>
                [--layout <year-month|flat>] [--log-dir <path>] [--cast] [--no-redact]
                [--no-raw] [--no-clean] [--askpass-handoff <path>]
                [--keepalive-secs <0|5..300>] [--keepalive-max-idle-mins <0..1440>]
                -- <cmd> [args...]
                                    Record a command's output into session logs
  pylora exec [--hold-on-error] [--askpass-handoff <path>] [--session-broker <path>]
                [--keepalive-secs <0|5..300>] [--keepalive-max-idle-mins <0..1440>]
                -- <cmd> [args...]
                                    Run a command in this TTY, optionally keeping the
                                    tab open on failure: Enter reconnects and Esc
                                    closes, with the old session output still above;
                                    --askpass-handoff consumes a one-shot SSH_ASKPASS
                                    handoff file (never the secret itself);
                                    --session-broker claims a GUI session so a
                                    relaunch can focus/reconnect this tab and
                                    re-resolve credentials on reconnect
  pylora connect [--vault <path>] [--dry-run] [--passphrase-stdin]
                 [--recipient-key <path>] [--var KEY=VALUE]...
                 [--baud <u32>] [--device <path>]
                 [--rdp-client auto|freerdp|mstsc|remmina]
                 [--approve-command] [--auto-login] [--approve-secret-host]
                 [--record] [--log-dir <path>] <query>
  pylora launch  [--vault <path>] [--dry-run] [--passphrase-stdin]
                 [--recipient-key <path>] [--var KEY=VALUE]...
                 [--baud <u32>] [--device <path>]
                 [--rdp-client auto|freerdp|mstsc|remmina]
                 [--approve-command] [--auto-login] [--approve-secret-host]
                 [--record] [--log-dir <path>] <query>
                                    Launch the vault connection matching <query> (a
                                    UUID, an exact name, or a unique host), or
                                    print its argv with --dry-run
  pylora mcp [--vault <path>] [--recipient-key <path>] [--passphrase-stdin]
             [--enable] [--allow-write] [--allow-ssh] [--ssh-mode <network-read-only|read-only|full>]
             [--allow-tag <tag>]... [--allow-folder <folder>]...
             [--allow-vault <uuid>]... [--allow-connection <uuid>]...
             [--log-dir <path>]
                                    Serve Pylora tools over MCP (stdio JSON-RPC;
                                    disabled by default unless settings enable it
                                    or --enable is passed)
  pylora export --format <json|csv> [--vault <path>] [--output <file>]
                [--passphrase-stdin] [--recipient-key <path>]
                                    Export folders and connections without any
                                    secrets or secret references (stdout by
                                    default, otherwise an owner-only file)
  pylora import --format <json|csv> [--vault <path>]
                [--passphrase-stdin] [--recipient-key <path>] <file>
                                    Import folders and connections into a vault
  pylora --help                     Show this help";

#[cfg(unix)]
const ASKPASS_SOCKET_ENV: &str = "PYLORA_ASKPASS_SOCK";
#[cfg(unix)]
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
        Some("discover") => run_discover(args),
        Some("status") => run_status(),
        Some("vault") => run_vault(args),
        Some("release") => release::run_release(args),
        Some("record") => run_record(args),
        Some("exec") => run_exec(args),
        Some("connect" | "launch") => run_connect(args),
        Some("mcp") => run_mcp(args),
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

/// `pylora discover`: list SSH config hosts, or local serial ports with
/// `--serial`. Serial ports print `label\tserial\tdevice`.
fn run_discover(args: impl Iterator<Item = String>) -> ExitCode {
    let parsed = match parse_discover_args(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("pylora discover: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    if parsed.serial {
        let ports = discover_serial_ports(parsed.all);
        if ports.is_empty() {
            println!("No serial ports discovered.");
            return ExitCode::SUCCESS;
        }
        for port in ports {
            println!("{}\tserial\t{}", port.label, port.device);
        }
        return ExitCode::SUCCESS;
    }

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

/// Parsed `pylora discover` flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct DiscoverArgs {
    serial: bool,
    all: bool,
}

fn parse_discover_args(args: impl Iterator<Item = String>) -> Result<DiscoverArgs, String> {
    let mut parsed = DiscoverArgs::default();
    for arg in args {
        match arg.as_str() {
            "--serial" => parsed.serial = true,
            "--all" => parsed.all = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => {
                return Err(format!("unexpected argument '{other}'"));
            }
        }
    }
    if parsed.all && !parsed.serial {
        return Err("--all requires --serial".to_owned());
    }
    Ok(parsed)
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
    keepalive_secs: u16,
    keepalive_max_idle_mins: u32,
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
    let mut keepalive_secs = 0_u16;
    let mut keepalive_max_idle_mins = 0_u32;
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
            "--keepalive-secs" => {
                let raw = take_value(&mut args, "--keepalive-secs")?;
                keepalive_secs = parse_keepalive_secs(&raw)?;
            }
            "--keepalive-max-idle-mins" => {
                let raw = take_value(&mut args, "--keepalive-max-idle-mins")?;
                keepalive_max_idle_mins = parse_keepalive_max_idle_mins(&raw)?;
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
        keepalive_secs,
        keepalive_max_idle_mins,
        command,
    })
}

fn parse_keepalive_secs(raw: &str) -> Result<u16, String> {
    let secs = raw.parse::<u16>().map_err(|_| {
        format!("invalid --keepalive-secs '{raw}' (expected 0 or an integer 5..=300)")
    })?;
    if secs != 0 && !(5..=300).contains(&secs) {
        return Err(format!(
            "invalid --keepalive-secs '{raw}' (expected 0 or an integer 5..=300)"
        ));
    }
    Ok(secs)
}

fn parse_keepalive_max_idle_mins(raw: &str) -> Result<u32, String> {
    let mins = raw.parse::<u32>().map_err(|_| {
        format!("invalid --keepalive-max-idle-mins '{raw}' (expected an integer 0..=1440)")
    })?;
    if mins > 1440 {
        return Err(format!(
            "invalid --keepalive-max-idle-mins '{raw}' (expected an integer 0..=1440)"
        ));
    }
    Ok(mins)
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
    keepalive_secs: u16,
    keepalive_max_idle_mins: u32,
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
        let mut attempt_args = child_args.clone();
        let mut extra_env = BTreeMap::new();
        if first_attempt {
            extra_env.extend(askpass_env.clone());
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
                        extra_env.extend(env);
                    }
                    Err(message) => {
                        eprintln!(
                            "[pylora] reconnect handoff unusable ({message}) — continuing with manual prompt"
                        );
                    }
                }
            }
        }
        first_attempt = false;

        let status: Result<(bool, Option<i32>), String> = if parsed.keepalive_secs > 0 {
            let (cols, rows) = terminal_size();
            let config = PtyRecordConfig {
                program: program.clone(),
                args: attempt_args,
                cols,
                rows,
                extra_env,
                keepalive: PtyKeepaliveConfig {
                    interval_secs: parsed.keepalive_secs,
                    max_idle_secs: u64::from(parsed.keepalive_max_idle_mins) * 60,
                },
            };
            run_pty_passthrough(&config)
                .map(|code| (code == 0, i32::try_from(code).ok()))
                .map_err(|error| format!("failed to spawn '{program}': {error}"))
        } else {
            // Inherited stdio, no shell and no pipes: the child owns the real TTY.
            let mut command = Command::new(program);
            // Never leak the vault passphrase into spawned child processes.
            command.env_remove("PYLORA_VAULT_PASSPHRASE");
            command.envs(&extra_env);
            command.args(&attempt_args);
            command
                .status()
                .map(|status| (status.success(), status.code()))
                .map_err(|error| format!("failed to spawn '{program}': {error}"))
        };
        if let Err(error) = &status {
            // Reported, but a held tab still offers the reconnect prompt so the
            // error stays readable above it.
            eprintln!("pylora exec: {error}");
        }

        let exit = match &status {
            Ok((_, Some(code))) => u8::try_from(*code).map_or(ExitCode::FAILURE, ExitCode::from),
            _ => ExitCode::FAILURE,
        };
        // A clean exit, an unheld session, or a non-interactive stdin: close the
        // tab exactly like a normal command.
        if status.as_ref().is_ok_and(|(success, _)| *success) || !interactive {
            return exit;
        }

        let code = status
            .as_ref()
            .ok()
            .and_then(|(_, code)| *code)
            .unwrap_or(-1);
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
                return exit;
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
    let mut keepalive_secs = 0_u16;
    let mut keepalive_max_idle_mins = 0_u32;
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
            "--keepalive-secs" => {
                let raw = take_value(&mut args, "--keepalive-secs")?;
                keepalive_secs = parse_keepalive_secs(&raw)?;
            }
            "--keepalive-max-idle-mins" => {
                let raw = take_value(&mut args, "--keepalive-max-idle-mins")?;
                keepalive_max_idle_mins = parse_keepalive_max_idle_mins(&raw)?;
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
        keepalive_secs,
        keepalive_max_idle_mins,
        command,
    })
}

/// Parsed `pylora connect` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConnectArgs {
    vault: Option<PathBuf>,
    dry_run: bool,
    query: String,
    unlock: UnlockArgs,
    runtime_vars: BTreeMap<String, String>,
    baud: Option<u32>,
    device: Option<String>,
    rdp_client: Option<RdpClientKind>,
    approve_command: bool,
    auto_login: bool,
    approve_secret_host: bool,
    record: bool,
    log_dir: Option<PathBuf>,
}

/// Flags that unlock an encrypted vault for a CLI operation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct UnlockArgs {
    passphrase_stdin: bool,
    recipient_key: Option<PathBuf>,
}

impl UnlockArgs {
    fn validate(&self) -> Result<(), String> {
        if self.passphrase_stdin && self.recipient_key.is_some() {
            Err("pass --passphrase-stdin or --recipient-key, not both".to_owned())
        } else {
            Ok(())
        }
    }
}

/// A vault unlocked for one CLI command.
struct UnlockedVault {
    vmk: Option<VaultMasterKey>,
    password: Option<SecretString>,
}

/// Everything needed to launch (or dry-run) one resolved connection.
struct PreparedLaunch {
    spec: LaunchSpec,
    connection: ConnectionEntry,
    layers: VariableLayers,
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
    let mut unlock = UnlockArgs::default();
    let mut runtime_vars = BTreeMap::new();
    let mut baud = None;
    let mut device = None;
    let mut rdp_client = None;
    let mut approve_command = false;
    let mut auto_login = false;
    let mut approve_secret_host = false;
    let mut record = false;
    let mut log_dir = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vault" => vault = Some(PathBuf::from(take_value(&mut args, "--vault")?)),
            "--dry-run" => dry_run = true,
            "--passphrase-stdin" => unlock.passphrase_stdin = true,
            "--recipient-key" => {
                unlock.recipient_key =
                    Some(PathBuf::from(take_value(&mut args, "--recipient-key")?));
            }
            "--var" => {
                let (key, value) = parse_runtime_var(&take_value(&mut args, "--var")?)?;
                runtime_vars.insert(key, value);
            }
            other if other.starts_with("--var=") => {
                let (key, value) = parse_runtime_var(&other[6..])?;
                runtime_vars.insert(key, value);
            }
            "--baud" => {
                let raw = take_value(&mut args, "--baud")?;
                let value = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --baud '{raw}' (expected a positive integer)"))?;
                if value == 0 {
                    return Err("invalid --baud '0' (expected a positive integer)".to_owned());
                }
                baud = Some(value);
            }
            "--device" => {
                device = Some(take_value(&mut args, "--device")?);
            }
            "--rdp-client" => {
                let raw = take_value(&mut args, "--rdp-client")?;
                rdp_client = Some(parse_rdp_client(&raw)?);
            }
            "--approve-command" => approve_command = true,
            "--auto-login" => auto_login = true,
            "--approve-secret-host" => approve_secret_host = true,
            "--record" => record = true,
            "--log-dir" => {
                log_dir = Some(PathBuf::from(take_value(&mut args, "--log-dir")?));
            }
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
    unlock.validate()?;

    Ok(ConnectArgs {
        vault,
        dry_run,
        query: query.ok_or_else(|| "missing <query> (a UUID, name, or host)".to_owned())?,
        unlock,
        runtime_vars,
        baud,
        device,
        rdp_client,
        approve_command,
        auto_login,
        approve_secret_host,
        record,
        log_dir,
    })
}

fn parse_runtime_var(raw: &str) -> Result<(String, String), String> {
    let Some((key, value)) = raw.split_once('=') else {
        return Err(format!("invalid --var '{raw}' (expected KEY=VALUE)"));
    };
    if key.is_empty() || key.trim() != key || key.chars().any(char::is_control) {
        return Err(format!(
            "invalid --var '{raw}' (expected a non-empty KEY=VALUE)"
        ));
    }
    Ok((key.to_owned(), value.to_owned()))
}

fn parse_rdp_client(raw: &str) -> Result<RdpClientKind, String> {
    match raw.to_ascii_lowercase().as_str() {
        "auto" => Ok(RdpClientKind::Auto),
        "freerdp" | "free-rdp" => Ok(RdpClientKind::FreeRdp),
        "mstsc" => Ok(RdpClientKind::Mstsc),
        "remmina" => Ok(RdpClientKind::Remmina),
        other => Err(format!(
            "invalid --rdp-client '{other}' (expected auto, freerdp, mstsc, or remmina)"
        )),
    }
}

/// Load the vault, resolve one connection, and launch (or print) its argv.
fn connect(args: &ConnectArgs) -> Result<ExitCode, String> {
    let prepared = prepare_launch(args)?;

    if args.dry_run {
        println!("{}", format_argv(&prepared.spec));
        return Ok(ExitCode::SUCCESS);
    }

    launch_prepared(args, prepared)
}

fn prepare_launch(args: &ConnectArgs) -> Result<PreparedLaunch, String> {
    let root = match &args.vault {
        Some(path) => path.clone(),
        None => default_vault_root()?,
    };
    ensure_vault_exists(&root)?;

    let mut repository = VaultRepository::open(&root).map_err(|error| error.to_string())?;
    verify_vault_registry_repository(&root, &repository, default_vault_registry_path().as_deref())?;
    let unlocked = unlock_repository(&mut repository, &args.unlock)?;
    let catalog = repository
        .load_all(unlocked.vmk.as_ref())
        .map_err(|error| error.to_string())?;
    let connection = select_connection(&catalog.connections, &args.query)?;
    let layers = variable_layers(&root, &catalog, connection, &args.runtime_vars)?;

    let mut connection = connection.clone();
    apply_connect_overrides(&mut connection, args)?;

    let shared_vault = vault_has_git_remote(&root);
    if args.auto_login
        && shared_vault
        && connection.secret_ref.is_some()
        && !args.approve_secret_host
    {
        let secret_uri = connection
            .secret_ref
            .as_ref()
            .map(SecretRef::as_uri)
            .unwrap_or_default();
        return Err(format!(
            "Shared vault secret '{secret_uri}' auto-login requires explicit --approve-secret-host"
        ));
    }

    let vault_id = repository.manifest().vault_id;
    let context = launch_context(vault_id, &connection, &layers, args.approve_command)?;
    let spec =
        build_launch_spec(&connection, &layers, &context).map_err(|error| error.to_string())?;
    let spec = if args.record {
        wrap_spec_for_recording(&spec, &connection, &root, vault_id, args.log_dir.as_deref())?
    } else {
        spec
    };

    Ok(PreparedLaunch {
        spec,
        connection,
        layers,
    })
}

fn apply_connect_overrides(
    connection: &mut ConnectionEntry,
    args: &ConnectArgs,
) -> Result<(), String> {
    if args.baud.is_some() || args.device.is_some() {
        if connection.protocol != ProtocolKind::Serial {
            return Err("--baud and --device only apply to serial connections".to_owned());
        }
        let mut config = connection.serial.clone().unwrap_or_default();
        if let Some(device) = &args.device {
            config.device = device.clone();
        }
        if let Some(baud) = args.baud {
            config.baud_rate = baud;
        }
        connection.serial = Some(config);
    }
    if let Some(kind) = args.rdp_client {
        if connection.protocol != ProtocolKind::Rdp {
            return Err("--rdp-client only applies to RDP connections".to_owned());
        }
        connection.rdp_client = Some(kind);
    }
    Ok(())
}

fn launch_context(
    vault_id: Uuid,
    connection: &ConnectionEntry,
    layers: &VariableLayers,
    approve: bool,
) -> Result<LaunchContext, String> {
    let mut context = LaunchContext::new(vault_id);
    if approve {
        for kind in [
            TrustedCommandKind::ProxyCommand,
            TrustedCommandKind::InitScript,
            TrustedCommandKind::CustomCommand,
        ] {
            let Some(payload) = resolved_command_payload(connection, kind, layers)
                .map_err(|error| format!("cannot resolve {kind} template: {error}"))?
            else {
                continue;
            };
            let request =
                TrustedCommandRequest::from_resolved_payload(vault_id, connection, kind, payload);
            context.approve_command(&request);
        }
    }
    Ok(context)
}

fn vault_has_git_remote(root: &Path) -> bool {
    let Ok(repository) = pylora_git::GitRepo::open(root) else {
        return false;
    };
    if repository
        .run(&pylora_git::GitInvocation::new().list_remotes())
        .is_ok_and(|output| !output.stdout.trim().is_empty())
    {
        return true;
    }
    ["origin", "upstream"].into_iter().any(
        |remote| matches!(repository.remote_url(remote), Ok(Some(url)) if !url.trim().is_empty()),
    )
}

fn build_launch_spec(
    connection: &ConnectionEntry,
    layers: &VariableLayers,
    context: &LaunchContext,
) -> Result<LaunchSpec, CoreError> {
    match &connection.protocol {
        ProtocolKind::Ssh => {
            SshProtocolAdapter.build_launch_spec_with_context(connection, layers, context)
        }
        ProtocolKind::Rdp => RdpProtocolAdapter::detect().build_launch_spec(connection, layers),
        ProtocolKind::Vnc => VncProtocolAdapter::detect().build_launch_spec(connection, layers),
        ProtocolKind::Serial => SerialProtocolAdapter::new().build_launch_spec(connection, layers),
        ProtocolKind::Custom(_) => {
            CustomProtocolAdapter.build_launch_spec_with_context(connection, layers, context)
        }
    }
}

fn wrap_spec_for_recording(
    spec: &LaunchSpec,
    connection: &ConnectionEntry,
    vault_root: &Path,
    vault_id: Uuid,
    log_dir: Option<&Path>,
) -> Result<LaunchSpec, String> {
    let pylora_bin = std::env::current_exe()
        .map_err(|error| format!("failed to locate the pylora helper binary: {error}"))?;
    let short_id: String = Uuid::new_v4()
        .simple()
        .to_string()
        .chars()
        .take(6)
        .collect();
    let session_id = format_session_id_now(
        DEFAULT_FILENAME_TEMPLATE,
        &connection.name,
        &connection.host,
        &short_id,
    );
    let mut args = vec![
        "record".to_owned(),
        "--vault-root".to_owned(),
        vault_root.display().to_string(),
        "--vault-id".to_owned(),
        vault_id.to_string(),
        "--session-id".to_owned(),
        session_id,
        "--cast".to_owned(),
    ];
    if let Some(dir) = log_dir {
        args.push("--log-dir".to_owned());
        args.push(dir.display().to_string());
    }
    args.push("--".to_owned());
    args.push(spec.program.clone());
    args.extend(spec.args.iter().cloned());
    Ok(LaunchSpec {
        program: pylora_bin.display().to_string(),
        args,
        env: spec.env.clone(),
    })
}

fn launch_prepared(args: &ConnectArgs, prepared: PreparedLaunch) -> Result<ExitCode, String> {
    let PreparedLaunch {
        mut spec,
        connection,
        layers,
        ..
    } = prepared;

    let secret = if args.auto_login {
        let provider = CompositeSecretProvider::with_standard_providers();
        resolve_auto_login_secret(&connection, &layers, &provider)?
    } else {
        None
    };

    match connection.protocol {
        ProtocolKind::Ssh => {
            let mut askpass: Option<pylora_launcher::AskpassHandle> = None;
            if let Some(secret) = secret {
                #[cfg(unix)]
                {
                    let expectation = ssh_askpass_expectation(&connection, &layers)?;
                    let (attached, handle) =
                        attach_ssh_askpass_with_expectation(spec, secret, expectation).map_err(
                            |error| format!("failed to attach SSH askpass auto-login: {error}"),
                        )?;
                    spec = attached;
                    askpass = Some(handle);
                }
                #[cfg(not(unix))]
                {
                    let pylora_bin = std::env::current_exe().map_err(|error| {
                        format!("failed to locate the pylora helper binary: {error}")
                    })?;
                    let handle =
                        pylora_launcher::attach_ssh_askpass(&mut spec, secret, &pylora_bin)
                            .map_err(|error| {
                                format!("failed to attach SSH askpass auto-login: {error}")
                            })?;
                    askpass = Some(handle);
                }
            }
            let result = spawn_and_wait(&spec);
            drop(askpass);
            result
        }
        ProtocolKind::Rdp => {
            let supports_stdin_secret = is_freerdp_spec(&spec);
            if let Some(secret) = secret.filter(|_| supports_stdin_secret) {
                enable_rdp_stdin_password(&mut spec);
                let mut child = spawn_with_stdin_secret(&spec, &secret)
                    .map_err(|error| format!("failed to launch: {error}"))?;
                let status = child
                    .wait()
                    .map_err(|error| format!("failed to wait for '{}': {error}", spec.program))?;
                Ok(exit_code(status))
            } else {
                spawn_and_wait(&spec)
            }
        }
        ProtocolKind::Vnc => {
            if let Some(secret) = secret {
                let mut child = spawn_vnc_with_secret(&spec, &secret)
                    .map_err(|error| format!("failed to launch: {error}"))?;
                let status = child
                    .wait()
                    .map_err(|error| format!("failed to wait for '{}': {error}", spec.program))?;
                Ok(exit_code(status))
            } else {
                spawn_and_wait(&spec)
            }
        }
        ProtocolKind::Serial | ProtocolKind::Custom(_) => {
            if secret.is_some() {
                return Err("auto-login is not supported for this protocol".to_owned());
            }
            spawn_and_wait(&spec)
        }
    }
}

fn spawn_and_wait(spec: &LaunchSpec) -> Result<ExitCode, String> {
    let mut child =
        spawn_launch_spec(spec).map_err(|error| format!("failed to launch: {error}"))?;
    let status = child
        .wait()
        .map_err(|error| format!("failed to wait for '{}': {error}", spec.program))?;
    Ok(exit_code(status))
}

fn resolve_auto_login_secret(
    connection: &ConnectionEntry,
    layers: &VariableLayers,
    provider: &dyn SecretProvider,
) -> Result<Option<SecretString>, String> {
    let Some(secret_ref) = connection.secret_ref.as_ref() else {
        return Ok(None);
    };
    let resolved = match secret_ref {
        SecretRef::SshAgent(_) => return Ok(None),
        SecretRef::Variable(name) => resolve_variable_secret_ref(layers, name)?,
        other => other.clone(),
    };
    if matches!(resolved, SecretRef::SshAgent(_)) {
        return Ok(None);
    }
    provider.resolve(&resolved).map(Some).map_err(|error| {
        format!(
            "cannot resolve the {} secret reference: {error}",
            resolved.scheme()
        )
    })
}

fn resolve_variable_secret_ref(layers: &VariableLayers, name: &str) -> Result<SecretRef, String> {
    let value = layers
        .runtime_overrides
        .get(name)
        .or_else(|| layers.local_connection_overrides.get(name))
        .or_else(|| layers.local_scope_vars.get(name));
    let Some(value) = value else {
        return Err(format!(
            "cannot resolve the var secret '{name}': no local variable is bound"
        ));
    };
    let reference = SecretRef::parse(value).map_err(|_| {
        format!("cannot resolve the var secret '{name}': the binding is not a secret reference")
    })?;
    if matches!(reference, SecretRef::Variable(_)) {
        return Err(format!(
            "cannot resolve the var secret '{name}': the binding points at another var:// reference"
        ));
    }
    Ok(reference)
}

#[cfg(unix)]
fn ssh_askpass_expectation(
    connection: &ConnectionEntry,
    layers: &VariableLayers,
) -> Result<AskpassExpectation, String> {
    let use_key_passphrase = connection.auth_method == Some(AuthMethod::SshKey)
        || (connection.auth_method.is_none() && connection.identity_file.is_some());
    if use_key_passphrase {
        Ok(AskpassExpectation::KeyPassphrase {
            key_path: connection
                .identity_file
                .as_deref()
                .map(|template| resolve_template(template, layers))
                .transpose()
                .map_err(|error| error.to_string())?,
        })
    } else {
        Ok(AskpassExpectation::TargetPassword {
            host: resolve_template(&connection.host, layers).map_err(|error| error.to_string())?,
            username: connection
                .username
                .as_deref()
                .map(|template| resolve_template(template, layers))
                .transpose()
                .map_err(|error| error.to_string())?,
        })
    }
}

/// Resolve `<query>` in the selected vault into a validated client argv.
#[cfg(test)]
fn load_launch_spec(args: &ConnectArgs) -> Result<LaunchSpec, String> {
    prepare_launch(args).map(|prepared| prepared.spec)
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
    unlock: UnlockArgs,
}

/// Parsed `pylora import` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ImportArgs {
    format: TransferFormat,
    vault: Option<PathBuf>,
    file: PathBuf,
    unlock: UnlockArgs,
}

/// Parsed `pylora mcp` invocation.
struct McpArgs {
    vault: Option<PathBuf>,
    recipient_key: Option<PathBuf>,
    passphrase_stdin: bool,
    enable: bool,
    allow_write: bool,
    allow_ssh: bool,
    ssh_mode: Option<pylora_mcp::SshMode>,
    allow_tags: Vec<String>,
    allow_folders: Vec<String>,
    allow_vaults: Vec<Uuid>,
    allow_connections: Vec<Uuid>,
    log_dir: Option<PathBuf>,
}

/// `pylora mcp`: serve MCP over newline-delimited JSON-RPC on stdio.
fn run_mcp(args: impl Iterator<Item = String>) -> ExitCode {
    let parsed = match parse_mcp_args(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("pylora mcp: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if parsed.passphrase_stdin && parsed.recipient_key.is_some() {
        eprintln!("pylora mcp: pass --passphrase-stdin or --recipient-key, not both");
        return ExitCode::from(2);
    }
    let settings = match pylora_mcp::load_mcp_settings() {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("pylora mcp: cannot load MCP settings: {error}");
            return ExitCode::FAILURE;
        }
    };
    if !settings.enabled && !parsed.enable {
        eprintln!(
            "pylora mcp: MCP is disabled by default; enable it in Pylora Settings or pass --enable"
        );
        return ExitCode::FAILURE;
    }
    let passphrase = if parsed.passphrase_stdin {
        match pylora_mcp::read_passphrase_line() {
            Ok(passphrase) => Some(passphrase),
            Err(error) => {
                eprintln!("pylora mcp: {error}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        match pylora_mcp::env_passphrase() {
            // Safe Rust cannot unset a process environment variable in
            // edition 2024; every child-process spawn in the launcher, Git
            // wrapper, and MCP session code strips
            // `PYLORA_VAULT_PASSPHRASE` explicitly instead.
            Ok(passphrase) => passphrase,
            Err(error) => {
                eprintln!("pylora mcp: {error}");
                return ExitCode::FAILURE;
            }
        }
    };
    let mut policy = settings.to_policy();
    policy.allow_write |= parsed.allow_write;
    policy.allow_ssh |= parsed.allow_ssh;
    if let Some(mode) = parsed.ssh_mode {
        policy.ssh_mode = mode;
    }
    policy.allowed_tags.extend(
        parsed
            .allow_tags
            .into_iter()
            .map(|tag| tag.trim().to_owned())
            .filter(|tag| !tag.is_empty()),
    );
    policy.allowed_folders.extend(
        parsed
            .allow_folders
            .into_iter()
            .map(|folder| folder.trim().to_owned())
            .filter(|folder| !folder.is_empty()),
    );
    policy.allowed_vaults.extend(parsed.allow_vaults);
    policy.allowed_connections.extend(parsed.allow_connections);
    let config = pylora_mcp::McpConfig {
        vault: parsed.vault,
        recipient_key: parsed.recipient_key,
        passphrase,
        log_dir: parsed.log_dir,
        policy,
    };
    match pylora_mcp::run_stdio_server(config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pylora mcp: {error}");
            ExitCode::FAILURE
        }
    }
}

fn parse_mcp_args(mut args: impl Iterator<Item = String>) -> Result<McpArgs, String> {
    let mut parsed = McpArgs {
        vault: None,
        recipient_key: None,
        passphrase_stdin: false,
        enable: false,
        allow_write: false,
        allow_ssh: false,
        ssh_mode: None,
        allow_tags: Vec::new(),
        allow_folders: Vec::new(),
        allow_vaults: Vec::new(),
        allow_connections: Vec::new(),
        log_dir: None,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vault" => parsed.vault = Some(PathBuf::from(take_value(&mut args, "--vault")?)),
            "--recipient-key" => {
                parsed.recipient_key =
                    Some(PathBuf::from(take_value(&mut args, "--recipient-key")?));
            }
            "--passphrase-stdin" => parsed.passphrase_stdin = true,
            "--enable" => parsed.enable = true,
            "--allow-write" => parsed.allow_write = true,
            "--allow-ssh" => parsed.allow_ssh = true,
            "--ssh-mode" => {
                let raw = take_value(&mut args, "--ssh-mode")?;
                parsed.ssh_mode = Some(pylora_mcp::SshMode::parse(&raw).ok_or_else(|| {
                    format!("invalid --ssh-mode '{raw}' (expected network-read-only, read-only, or full)")
                })?);
            }
            "--allow-tag" => parsed
                .allow_tags
                .push(take_value(&mut args, "--allow-tag")?),
            "--allow-folder" => parsed
                .allow_folders
                .push(take_value(&mut args, "--allow-folder")?),
            "--allow-vault" => {
                let raw = take_value(&mut args, "--allow-vault")?;
                parsed.allow_vaults.push(
                    Uuid::parse_str(raw.trim())
                        .map_err(|_| format!("invalid --allow-vault UUID '{raw}'"))?,
                );
            }
            "--allow-connection" => {
                let raw = take_value(&mut args, "--allow-connection")?;
                parsed.allow_connections.push(
                    Uuid::parse_str(raw.trim())
                        .map_err(|_| format!("invalid --allow-connection UUID '{raw}'"))?,
                );
            }
            "--log-dir" => {
                parsed.log_dir = Some(PathBuf::from(take_value(&mut args, "--log-dir")?));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }
    Ok(parsed)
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
    let mut unlock = UnlockArgs::default();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--format" => {
                format = Some(TransferFormat::parse(&take_value(&mut args, "--format")?)?)
            }
            "--vault" => vault = Some(PathBuf::from(take_value(&mut args, "--vault")?)),
            "--output" => output = Some(PathBuf::from(take_value(&mut args, "--output")?)),
            "--passphrase-stdin" => unlock.passphrase_stdin = true,
            "--recipient-key" => {
                unlock.recipient_key =
                    Some(PathBuf::from(take_value(&mut args, "--recipient-key")?));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }
    unlock.validate()?;

    Ok(ExportArgs {
        format: format.ok_or_else(|| "missing --format <json|csv>".to_owned())?,
        vault,
        output,
        unlock,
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
    let mut unlock = UnlockArgs::default();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--format" => {
                format = Some(TransferFormat::parse(&take_value(&mut args, "--format")?)?)
            }
            "--vault" => vault = Some(PathBuf::from(take_value(&mut args, "--vault")?)),
            "--passphrase-stdin" => unlock.passphrase_stdin = true,
            "--recipient-key" => {
                unlock.recipient_key =
                    Some(PathBuf::from(take_value(&mut args, "--recipient-key")?));
            }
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
    unlock.validate()?;

    Ok(ImportArgs {
        format: format.ok_or_else(|| "missing --format <json|csv>".to_owned())?,
        vault,
        file: file.ok_or_else(|| "missing <file>".to_owned())?,
        unlock,
    })
}

fn ensure_vault_exists(root: &Path) -> Result<(), String> {
    if !root.join("vault.json").is_file() {
        return Err(format!(
            "no vault at '{}' — create one in the Pylora app, or pass --vault <path>",
            root.display()
        ));
    }
    Ok(())
}

fn read_stdin_passphrase() -> Result<SecretString, String> {
    let mut raw = Zeroizing::new(String::new());
    std::io::stdin()
        .read_to_string(&mut raw)
        .map_err(|error| format!("failed to read the vault passphrase from stdin: {error}"))?;
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err("vault passphrase from stdin is empty".to_owned());
    }
    Ok(SecretString::from(trimmed.to_owned()))
}

fn env_passphrase() -> Result<Option<SecretString>, String> {
    let Some(raw) = std::env::var_os("PYLORA_VAULT_PASSPHRASE") else {
        return Ok(None);
    };
    let value = raw
        .into_string()
        .map_err(|_| "PYLORA_VAULT_PASSPHRASE is not valid UTF-8".to_owned())?;
    if value.is_empty() {
        return Ok(None);
    }
    Ok(Some(SecretString::from(value)))
}

fn unlock_repository(
    repository: &mut VaultRepository,
    unlock: &UnlockArgs,
) -> Result<UnlockedVault, String> {
    unlock.validate()?;
    if !repository.manifest().encrypted {
        return Ok(UnlockedVault {
            vmk: None,
            password: None,
        });
    }

    if unlock.passphrase_stdin {
        let password = read_stdin_passphrase()?;
        let vmk = repository
            .unlock_with_password(&password)
            .map_err(|error| {
                format!(
                    "failed to unlock vault '{}': {error}",
                    repository.manifest().name
                )
            })?;
        return Ok(UnlockedVault {
            vmk: Some(vmk),
            password: Some(password),
        });
    }

    if let Some(path) = &unlock.recipient_key {
        let key = key_files::RecipientSecretKey::from_file(path)?;
        let vmk = key_files::unlock_with_recipient_key(repository, &key)?;
        return Ok(UnlockedVault {
            vmk: Some(vmk),
            password: None,
        });
    }

    if let Some(password) = env_passphrase()? {
        let vmk = repository
            .unlock_with_password(&password)
            .map_err(|error| {
                format!(
                    "failed to unlock vault '{}': {error}",
                    repository.manifest().name
                )
            })?;
        return Ok(UnlockedVault {
            vmk: Some(vmk),
            password: Some(password),
        });
    }

    Err(format!(
        "vault '{}' at '{}' is encrypted and locked — pass --passphrase-stdin, set PYLORA_VAULT_PASSPHRASE, or pass --recipient-key <path>",
        repository.manifest().name,
        repository.root().display()
    ))
}

/// Open the vault selected by `--vault`, unlocking it when supplied.
fn open_transfer_vault(
    vault: Option<&Path>,
    unlock: &UnlockArgs,
) -> Result<(VaultRepository, Option<VaultMasterKey>), String> {
    let root = match vault {
        Some(path) => path.to_path_buf(),
        None => default_vault_root()?,
    };
    ensure_vault_exists(&root)?;
    let mut repository = VaultRepository::open(&root).map_err(|error| error.to_string())?;
    verify_vault_registry_repository(&root, &repository, default_vault_registry_path().as_deref())?;
    let unlocked = unlock_repository(&mut repository, unlock)?;
    Ok((repository, unlocked.vmk))
}

/// Export the selected vault as JSON or CSV, never including secrets.
fn export_vault(args: &ExportArgs) -> Result<(), String> {
    let (repository, vmk) = open_transfer_vault(args.vault.as_deref(), &args.unlock)?;
    let catalog = repository
        .load_all(vmk.as_ref())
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
    let (repository, vmk) = open_transfer_vault(args.vault.as_deref(), &args.unlock)?;
    let raw = read_import_file_bounded(&args.file)
        .map_err(|error| format!("failed to read '{}': {error}", args.file.display()))?;
    let bundle = match args.format {
        TransferFormat::Json => parse_import_json(&raw),
        TransferFormat::Csv => parse_import_csv(&raw),
    }
    .map_err(|error| error.to_string())?;

    import_into_vault(&repository, vmk.as_ref(), &bundle).map_err(|error| error.to_string())
}

const MAX_IMPORT_FILE_BYTES: u64 = 64 * 1024 * 1024;

fn read_import_file_bounded(path: &Path) -> std::io::Result<String> {
    let file = std::fs::File::open(path)?;
    let mut limited = file.take(MAX_IMPORT_FILE_BYTES + 1);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_IMPORT_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds 64 MiB limit",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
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
pub(crate) fn write_private_output(path: &Path, contents: &[u8]) -> std::io::Result<()> {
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
pub(crate) fn reject_symlink(path: &Path) -> std::io::Result<()> {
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

/// Parsed `pylora vault` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
enum VaultCommand {
    Init {
        path: PathBuf,
        name: Option<String>,
        encrypted: bool,
        passphrase_stdin: bool,
    },
    Verify {
        path: PathBuf,
    },
    Sign {
        path: PathBuf,
        signer_id: String,
        key: PathBuf,
    },
    RecipientsList {
        path: PathBuf,
        unlock: UnlockArgs,
    },
    RecipientsAdd {
        path: PathBuf,
        recipient_id: String,
        public_key: PathBuf,
        unlock: UnlockArgs,
    },
    RecipientsRemove {
        path: PathBuf,
        recipient_id: String,
        rotate: bool,
        unlock: UnlockArgs,
    },
}

fn run_vault(args: impl Iterator<Item = String>) -> ExitCode {
    let command = match parse_vault_args(args) {
        Ok(command) => command,
        Err(message) => {
            eprintln!("pylora vault: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    match execute_vault_command(&command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("pylora vault: {message}");
            ExitCode::FAILURE
        }
    }
}

fn parse_vault_args(mut args: impl Iterator<Item = String>) -> Result<VaultCommand, String> {
    let action = args
        .next()
        .ok_or_else(|| "missing vault subcommand (init, verify, sign, recipients)".to_owned())?;
    match action.as_str() {
        "init" => parse_vault_init(args),
        "verify" => parse_vault_verify(args),
        "sign" => parse_vault_sign(args),
        "recipients" => parse_vault_recipients(args),
        other => Err(format!(
            "unknown vault subcommand '{other}' (expected init, verify, sign, or recipients)"
        )),
    }
}

fn set_single_path(path: &mut Option<PathBuf>, raw: String, label: &str) -> Result<(), String> {
    if path.is_some() {
        return Err(format!("unexpected argument '{raw}' (one {label} only)"));
    }
    *path = Some(PathBuf::from(raw));
    Ok(())
}

fn parse_vault_init(mut args: impl Iterator<Item = String>) -> Result<VaultCommand, String> {
    let mut path = None;
    let mut name = None;
    let mut encrypted = false;
    let mut passphrase_stdin = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--name" => name = Some(take_value(&mut args, "--name")?),
            "--encrypted" => encrypted = true,
            "--passphrase-stdin" => passphrase_stdin = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => set_single_path(&mut path, other.to_owned(), "path")?,
        }
    }
    if passphrase_stdin && !encrypted {
        return Err("--passphrase-stdin requires --encrypted".to_owned());
    }
    Ok(VaultCommand::Init {
        path: path.ok_or_else(|| "missing <path>".to_owned())?,
        name,
        encrypted,
        passphrase_stdin,
    })
}

fn parse_vault_verify(args: impl Iterator<Item = String>) -> Result<VaultCommand, String> {
    let mut path = None;
    for arg in args {
        match arg.as_str() {
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => set_single_path(&mut path, other.to_owned(), "path")?,
        }
    }
    Ok(VaultCommand::Verify {
        path: path.ok_or_else(|| "missing <path>".to_owned())?,
    })
}

fn parse_vault_sign(mut args: impl Iterator<Item = String>) -> Result<VaultCommand, String> {
    let mut path = None;
    let mut signer_id = None;
    let mut key = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--signer-id" => signer_id = Some(take_value(&mut args, "--signer-id")?),
            "--key" => key = Some(PathBuf::from(take_value(&mut args, "--key")?)),
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => set_single_path(&mut path, other.to_owned(), "path")?,
        }
    }
    let signer_id = signer_id.ok_or_else(|| "missing --signer-id <id>".to_owned())?;
    if signer_id.trim().is_empty() {
        return Err("--signer-id must not be empty".to_owned());
    }
    Ok(VaultCommand::Sign {
        path: path.ok_or_else(|| "missing <path>".to_owned())?,
        signer_id,
        key: key.ok_or_else(|| "missing --key <keypair.json>".to_owned())?,
    })
}

fn parse_vault_recipients(mut args: impl Iterator<Item = String>) -> Result<VaultCommand, String> {
    let action = args
        .next()
        .ok_or_else(|| "missing recipients subcommand (list, add, remove)".to_owned())?;
    match action.as_str() {
        "list" => parse_vault_recipients_list(args),
        "add" => parse_vault_recipients_add(args),
        "remove" => parse_vault_recipients_remove(args),
        other => Err(format!(
            "unknown recipients subcommand '{other}' (expected list, add, or remove)"
        )),
    }
}

fn parse_vault_recipients_list(
    mut args: impl Iterator<Item = String>,
) -> Result<VaultCommand, String> {
    let mut path = None;
    let mut unlock = UnlockArgs::default();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--passphrase-stdin" => unlock.passphrase_stdin = true,
            "--recipient-key" => {
                unlock.recipient_key =
                    Some(PathBuf::from(take_value(&mut args, "--recipient-key")?));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => set_single_path(&mut path, other.to_owned(), "path")?,
        }
    }
    unlock.validate()?;
    Ok(VaultCommand::RecipientsList {
        path: path.ok_or_else(|| "missing <path>".to_owned())?,
        unlock,
    })
}

fn parse_vault_recipients_add(
    mut args: impl Iterator<Item = String>,
) -> Result<VaultCommand, String> {
    let mut path = None;
    let mut recipient_id = None;
    let mut public_key = None;
    let mut unlock = UnlockArgs::default();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--id" => recipient_id = Some(take_value(&mut args, "--id")?),
            "--pubkey" => {
                public_key = Some(PathBuf::from(take_value(&mut args, "--pubkey")?));
            }
            "--passphrase-stdin" => unlock.passphrase_stdin = true,
            "--recipient-key" => {
                unlock.recipient_key =
                    Some(PathBuf::from(take_value(&mut args, "--recipient-key")?));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => set_single_path(&mut path, other.to_owned(), "path")?,
        }
    }
    unlock.validate()?;
    Ok(VaultCommand::RecipientsAdd {
        path: path.ok_or_else(|| "missing <path>".to_owned())?,
        recipient_id: recipient_id.ok_or_else(|| "missing --id <recipient-id>".to_owned())?,
        public_key: public_key.ok_or_else(|| "missing --pubkey <pubkey.json>".to_owned())?,
        unlock,
    })
}

fn parse_vault_recipients_remove(
    mut args: impl Iterator<Item = String>,
) -> Result<VaultCommand, String> {
    let mut path = None;
    let mut recipient_id = None;
    let mut rotate = false;
    let mut unlock = UnlockArgs::default();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--id" => recipient_id = Some(take_value(&mut args, "--id")?),
            "--rotate" => rotate = true,
            "--passphrase-stdin" => unlock.passphrase_stdin = true,
            "--recipient-key" => {
                unlock.recipient_key =
                    Some(PathBuf::from(take_value(&mut args, "--recipient-key")?));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => set_single_path(&mut path, other.to_owned(), "path")?,
        }
    }
    unlock.validate()?;
    Ok(VaultCommand::RecipientsRemove {
        path: path.ok_or_else(|| "missing <path>".to_owned())?,
        recipient_id: recipient_id.ok_or_else(|| "missing --id <recipient-id>".to_owned())?,
        rotate,
        unlock,
    })
}

fn execute_vault_command(command: &VaultCommand) -> Result<(), String> {
    match command {
        VaultCommand::Init {
            path,
            name,
            encrypted,
            passphrase_stdin,
        } => {
            let name = name.clone().unwrap_or_else(|| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .filter(|name| !name.is_empty())
                    .unwrap_or("default")
                    .to_owned()
            });
            if *encrypted {
                let password = if *passphrase_stdin {
                    read_stdin_passphrase()?
                } else {
                    env_passphrase()?.ok_or_else(|| {
                        "vault init --encrypted requires --passphrase-stdin or PYLORA_VAULT_PASSPHRASE"
                            .to_owned()
                    })?
                };
                VaultRepository::init_encrypted_password(
                    path,
                    &name,
                    &password,
                    pylora_vault::crypto::Argon2Params::default(),
                )
                .map_err(|error| error.to_string())?;
                println!(
                    "Initialized encrypted vault '{name}' at '{}'",
                    path.display()
                );
            } else {
                VaultRepository::init_plaintext(path, &name).map_err(|error| error.to_string())?;
                println!(
                    "Initialized plaintext vault '{name}' at '{}'",
                    path.display()
                );
            }
            Ok(())
        }
        VaultCommand::Verify { path } => {
            let repository = VaultRepository::open(path).map_err(|error| error.to_string())?;
            let mut registry = registry_for_vault(path, repository.manifest())?;
            let pinned = registry
                .as_ref()
                .and_then(|registry| registry.pin_for(path))
                .and_then(|pin| pin.pinned_manifest_signer.clone());
            match repository
                .verify_manifest_signature_with_pin(pinned.as_deref())
                .map_err(|error| error.to_string())?
            {
                ManifestSignatureStatus::Unsigned => {
                    println!("Manifest signature: unsigned");
                }
                ManifestSignatureStatus::Verified {
                    signer_id,
                    public_key_fingerprint,
                } => {
                    println!(
                        "Manifest signature: verified (signer '{signer_id}', key fingerprint {public_key_fingerprint})"
                    );
                }
                ManifestSignatureStatus::VerifiedUnpinned {
                    signer_id,
                    public_key_fingerprint,
                } => {
                    if let Some(registry) = registry.as_mut() {
                        registry
                            .pin_manifest_signer(path, &public_key_fingerprint)
                            .map_err(|error| format!("cannot pin manifest signer: {error}"))?;
                        println!(
                            "Manifest signature: verified and pinned (signer '{signer_id}', key fingerprint {public_key_fingerprint})"
                        );
                    } else {
                        println!(
                            "Manifest signature: unpinned (signer '{signer_id}', key fingerprint {public_key_fingerprint})"
                        );
                    }
                }
            }
            Ok(())
        }
        VaultCommand::Sign {
            path,
            signer_id,
            key,
        } => {
            let repository = VaultRepository::open(path).map_err(|error| error.to_string())?;
            let manifest_path = path.join("vault.json");
            reject_symlink(&manifest_path)
                .map_err(|error| format!("cannot read '{}': {error}", manifest_path.display()))?;
            let manifest_bytes = std::fs::read(&manifest_path)
                .map_err(|error| format!("cannot read '{}': {error}", manifest_path.display()))?;
            let signing_key = key_files::SigningSecretKey::from_file(key, signer_id)?;
            let (public_key, signature) = signing_key.sign_manifest(&manifest_bytes)?;
            let signed_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs());
            let envelope = ManifestSignatureFile {
                format_version: pylora_vault::crypto::MANIFEST_SIGNATURE_FORMAT_VERSION,
                vault_id: repository.manifest().vault_id,
                signer_id: signer_id.clone(),
                public_key,
                signature,
                signed_at,
            };
            let contents = to_canonical_json(&envelope).map_err(|error| error.to_string())?;
            let signature_path = path.join("vault.manifest.sig");
            write_private_output(&signature_path, contents.as_bytes())
                .map_err(|error| format!("cannot write '{}': {error}", signature_path.display()))?;
            if let Some(mut registry) = registry_for_vault(path, repository.manifest())? {
                let fingerprint = verifying_key_fingerprint(&envelope.public_key)
                    .map_err(|error| format!("cannot fingerprint signer key: {error}"))?;
                registry
                    .pin_manifest_signer(path, &fingerprint)
                    .map_err(|error| format!("cannot pin manifest signer: {error}"))?;
            }
            println!(
                "Signed vault manifest for '{}' (signer '{signer_id}')",
                repository.manifest().name
            );
            Ok(())
        }
        VaultCommand::RecipientsList { path, unlock } => {
            let mut repository = VaultRepository::open(path).map_err(|error| error.to_string())?;
            let _unlocked = unlock_repository(&mut repository, unlock)?;
            let recipients = repository
                .list_recipients()
                .map_err(|error| error.to_string())?;
            if recipients.is_empty() {
                println!("No recipients enrolled.");
            }
            for recipient in recipients {
                println!(
                    "{}\t{}\t{}\t{}",
                    recipient.recipient_id,
                    recipient.label,
                    recipient.key_fingerprint,
                    recipient.created_at
                );
            }
            Ok(())
        }
        VaultCommand::RecipientsAdd {
            path,
            recipient_id,
            public_key,
            unlock,
        } => {
            let public_key = key_files::parse_recipient_public_key(public_key, recipient_id)?;
            let mut repository = VaultRepository::open(path).map_err(|error| error.to_string())?;
            let registry = registry_for_vault(path, repository.manifest())?;
            let _unlocked = unlock_repository(&mut repository, unlock)?;
            repository
                .add_recipient(recipient_id, &public_key)
                .map_err(|error| error.to_string())?;
            if let Some(mut registry) = registry {
                let fingerprint = recipient_key_fingerprint(&public_key)
                    .map_err(|error| format!("cannot fingerprint recipient key: {error}"))?;
                registry
                    .pin_recipient(path, recipient_id, &fingerprint)
                    .map_err(|error| format!("cannot pin recipient key: {error}"))?;
            }
            println!("Added recipient '{recipient_id}'");
            Ok(())
        }
        VaultCommand::RecipientsRemove {
            path,
            recipient_id,
            rotate,
            unlock,
        } => {
            let mut repository = VaultRepository::open(path).map_err(|error| error.to_string())?;
            let mut registry = registry_for_vault(path, repository.manifest())?;
            let unlocked = unlock_repository(&mut repository, unlock)?;
            let pinned_recipients = registry
                .as_ref()
                .and_then(|registry| registry.pin_for(path))
                .map(|pin| pin.pinned_recipients.clone())
                .unwrap_or_default();
            let has_password_wrap = repository
                .keyring()
                .and_then(|keyring| keyring.password_wrap.as_ref())
                .is_some();
            if *rotate && has_password_wrap {
                let password = unlocked.password.as_ref().ok_or_else(|| {
                    "rotating the VMK on a password-wrapped vault requires --passphrase-stdin or PYLORA_VAULT_PASSPHRASE"
                        .to_owned()
                })?;
                repository
                    .remove_recipient_with_password_and_pinned(
                        recipient_id,
                        password,
                        &pinned_recipients,
                    )
                    .map_err(|error| error.to_string())?;
            } else {
                repository
                    .remove_recipient_with_pinned(recipient_id, *rotate, &pinned_recipients)
                    .map_err(|error| error.to_string())?;
            }
            if let Some(registry) = registry.as_mut()
                && registry
                    .pin_for(path)
                    .is_some_and(|pin| pin.pinned_recipients.contains_key(recipient_id))
            {
                registry
                    .unpin_recipient(path, recipient_id)
                    .map_err(|error| format!("cannot unpin removed recipient: {error}"))?;
            }
            if *rotate {
                println!("Removed recipient '{recipient_id}' and rotated the vault key");
            } else {
                println!("Removed recipient '{recipient_id}'");
            }
            Ok(())
        }
    }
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

/// Verify an opened [`VaultRepository`] against the per-user vault registry
/// before loading any catalog entities or unlocking secrets.
fn verify_vault_registry_repository(
    vault_root: &Path,
    repository: &VaultRepository,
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
    let manifest = repository.manifest();
    registry
        .verify_or_register(vault_root, manifest.vault_id, manifest.encrypted)
        .map_err(|error| {
            format!(
                "vault registry verification failed for '{}': {error}",
                vault_root.display()
            )
        })?;
    if let Some(expected) = registry
        .pin_for(vault_root)
        .and_then(|pin| pin.pinned_manifest_signer.as_deref())
    {
        repository
            .verify_manifest_signature_with_pin(Some(expected))
            .map_err(|error| {
                format!(
                    "manifest signature verification failed for '{}': {error}",
                    vault_root.display()
                )
            })?;
    }
    Ok(())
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
        })?;
    if let Some(expected) = registry
        .pin_for(vault_root)
        .and_then(|pin| pin.pinned_manifest_signer.as_deref())
    {
        let repository = VaultRepository::open(vault_root).map_err(|error| {
            format!(
                "cannot open vault '{}' for manifest signature verification: {error}",
                vault_root.display()
            )
        })?;
        repository
            .verify_manifest_signature_with_pin(Some(expected))
            .map_err(|error| {
                format!(
                    "manifest signature verification failed for '{}': {error}",
                    vault_root.display()
                )
            })?;
    }
    Ok(())
}

/// Load and register the per-user vault registry for one vault.
fn registry_for_vault(
    root: &Path,
    manifest: &pylora_core::VaultManifest,
) -> Result<Option<VaultRegistry>, String> {
    let Some(path) = default_vault_registry_path() else {
        return Ok(None);
    };
    let mut registry = match VaultRegistry::load(&path) {
        Ok(registry) => registry,
        Err(error) if path.symlink_metadata().is_ok() => {
            return Err(format!(
                "cannot load vault registry '{}': {error}",
                path.display()
            ));
        }
        Err(_) => VaultRegistry::new(&path),
    };
    registry
        .verify_or_register(root, manifest.vault_id, manifest.encrypted)
        .map_err(|error| {
            format!(
                "vault registry verification failed for '{}': {error}",
                root.display()
            )
        })?;
    Ok(Some(registry))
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
    runtime_overrides: &BTreeMap<String, String>,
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

    let overlay = match OverlayStore::default_xdg() {
        Ok(store) => store
            .load_for_vault(catalog.manifest.vault_id, vault_root)
            .map_err(|error| {
                format!(
                    "cannot load local overlay for vault '{}': {error}",
                    vault_root.display()
                )
            })?
            .unwrap_or_default(),
        Err(_) => LocalOverlay::default(),
    };
    Ok(overlay.to_variable_layers(
        shared_defaults,
        &folder_chain,
        &connection.tags,
        connection.id,
        runtime_overrides.clone(),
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
        verify_vault_registry_repository(
            &args.vault_root,
            &repository,
            default_vault_registry_path().as_deref(),
        )?;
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
        keepalive: PtyKeepaliveConfig {
            interval_secs: args.keepalive_secs,
            max_idle_secs: u64::from(args.keepalive_max_idle_mins) * 60,
        },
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

    fn connect_args(vault: Option<PathBuf>, dry_run: bool, query: &str) -> ConnectArgs {
        ConnectArgs {
            vault,
            dry_run,
            query: query.to_owned(),
            unlock: UnlockArgs::default(),
            runtime_vars: BTreeMap::new(),
            baud: None,
            device: None,
            rdp_client: None,
            approve_command: false,
            auto_login: false,
            approve_secret_host: false,
            record: false,
            log_dir: None,
        }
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
    fn parses_record_keepalive_flags_and_validates_ranges() {
        let parsed = parse_record_args(args(&[
            "--vault-root",
            "/tmp/vault",
            "--vault-id",
            "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
            "--session-id",
            "sess-1",
            "--keepalive-secs",
            "30",
            "--keepalive-max-idle-mins",
            "60",
            "--",
            "true",
        ]))
        .expect("parse keepalive record flags");
        assert_eq!(parsed.keepalive_secs, 30);
        assert_eq!(parsed.keepalive_max_idle_mins, 60);

        for valid in ["0", "5", "300"] {
            let parsed = parse_record_args(args(&[
                "--vault-root",
                "/tmp/vault",
                "--vault-id",
                "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
                "--session-id",
                "sess-1",
                "--keepalive-secs",
                valid,
                "--",
                "true",
            ]))
            .expect("valid keepalive secs");
            assert_eq!(parsed.keepalive_secs, valid.parse::<u16>().expect("u16"));
        }
        for invalid in ["1", "4", "301", "abc"] {
            let error = parse_record_args(args(&[
                "--vault-root",
                "/tmp/vault",
                "--vault-id",
                "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
                "--session-id",
                "sess-1",
                "--keepalive-secs",
                invalid,
                "--",
                "true",
            ]))
            .expect_err("invalid keepalive secs");
            assert!(error.contains("--keepalive-secs"), "{error}");
        }
        for invalid in ["1441", "nope"] {
            let error = parse_record_args(args(&[
                "--vault-root",
                "/tmp/vault",
                "--vault-id",
                "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
                "--session-id",
                "sess-1",
                "--keepalive-max-idle-mins",
                invalid,
                "--",
                "true",
            ]))
            .expect_err("invalid max idle");
            assert!(error.contains("--keepalive-max-idle-mins"), "{error}");
        }
    }

    #[test]
    fn parses_exec_keepalive_flags_and_validates_ranges() {
        let parsed = parse_exec_args(args(&[
            "--keepalive-secs",
            "15",
            "--keepalive-max-idle-mins",
            "120",
            "--",
            "ssh",
            "example.com",
        ]))
        .expect("parse keepalive exec flags");
        assert_eq!(parsed.keepalive_secs, 15);
        assert_eq!(parsed.keepalive_max_idle_mins, 120);

        let zero = parse_exec_args(args(&[
            "--keepalive-secs",
            "0",
            "--keepalive-max-idle-mins",
            "0",
            "--",
            "true",
        ]))
        .expect("zero keepalive");
        assert_eq!(zero.keepalive_secs, 0);
        assert_eq!(zero.keepalive_max_idle_mins, 0);

        for invalid in ["1", "4", "301", "abc"] {
            let error = parse_exec_args(args(&["--keepalive-secs", invalid, "--", "true"]))
                .expect_err("invalid exec keepalive secs");
            assert!(error.contains("--keepalive-secs"), "{error}");
        }
        let error = parse_exec_args(args(&["--keepalive-max-idle-mins", "1441", "--", "true"]))
            .expect_err("invalid exec max idle");
        assert!(error.contains("--keepalive-max-idle-mins"), "{error}");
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
            ssh_tunnels: Vec::new(),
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

        let spec = load_launch_spec(&connect_args(Some(root.clone()), true, "PROD-WEB"))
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
        let error = load_launch_spec(&connect_args(Some(missing), true, "anything"))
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

        let error = load_launch_spec(&connect_args(Some(root.clone()), true, "anything"))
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
        let mut server = pylora_launcher::AskpassServer::new(pylora_core::SecretString::from(
            "hunter2".to_owned(),
        ))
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
                unlock: UnlockArgs::default(),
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
                unlock: UnlockArgs::default(),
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
                unlock: UnlockArgs::default(),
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
                unlock: UnlockArgs::default(),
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
            unlock: UnlockArgs::default(),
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

    #[test]
    fn parses_connect_runtime_vars_and_launch_options() {
        let parsed = parse_connect_args(args(&[
            "--vault",
            "/tmp/vault",
            "--dry-run",
            "--passphrase-stdin",
            "--var",
            "user=alice",
            "--var=host=prod.internal",
            "--baud",
            "57600",
            "--device",
            "/dev/ttyUSB7",
            "--rdp-client",
            "freerdp",
            "--approve-command",
            "--auto-login",
            "--approve-secret-host",
            "--record",
            "--log-dir",
            "/tmp/logs",
            "prod-web",
        ]))
        .expect("parse");

        assert!(parsed.dry_run);
        assert!(parsed.unlock.passphrase_stdin);
        assert_eq!(
            parsed.runtime_vars,
            BTreeMap::from([
                ("host".to_owned(), "prod.internal".to_owned()),
                ("user".to_owned(), "alice".to_owned()),
            ])
        );
        assert_eq!(parsed.baud, Some(57_600));
        assert_eq!(parsed.device.as_deref(), Some("/dev/ttyUSB7"));
        assert_eq!(parsed.rdp_client, Some(RdpClientKind::FreeRdp));
        assert!(parsed.approve_command);
        assert!(parsed.auto_login);
        assert!(parsed.approve_secret_host);
        assert!(parsed.record);
        assert_eq!(parsed.log_dir, Some(PathBuf::from("/tmp/logs")));
        assert_eq!(parsed.query, "prod-web");
    }

    #[test]
    fn rejects_bad_connect_var_baud_rdp_and_unlock_combinations() {
        let error =
            parse_connect_args(args(&["--var", "missing-equals", "host"])).expect_err("bad var");
        assert!(error.contains("invalid --var 'missing-equals'"), "{error}");

        let error = parse_connect_args(args(&["--var", "=value", "host"])).expect_err("empty key");
        assert!(error.contains("expected a non-empty KEY=VALUE"), "{error}");

        let error = parse_connect_args(args(&["--baud", "0", "host"])).expect_err("zero baud");
        assert!(error.contains("invalid --baud '0'"), "{error}");

        let error =
            parse_connect_args(args(&["--rdp-client", "vnc", "host"])).expect_err("bad rdp client");
        assert!(error.contains("invalid --rdp-client 'vnc'"), "{error}");

        let error = parse_connect_args(args(&[
            "--passphrase-stdin",
            "--recipient-key",
            "/tmp/key.json",
            "host",
        ]))
        .expect_err("both unlock modes");
        assert!(error.contains("not both"), "{error}");

        assert_eq!(
            parse_rdp_client("mstsc").expect("mstsc"),
            RdpClientKind::Mstsc
        );
        assert_eq!(parse_rdp_client("auto").expect("auto"), RdpClientKind::Auto);
        assert_eq!(
            parse_rdp_client("remmina").expect("remmina"),
            RdpClientKind::Remmina
        );
    }

    #[test]
    fn parses_discover_and_vault_subcommands() {
        assert_eq!(
            parse_discover_args(args(&["--serial", "--all"])).expect("serial discover"),
            DiscoverArgs {
                serial: true,
                all: true
            }
        );
        assert!(parse_discover_args(args(&["--all"])).is_err());
        assert!(
            parse_discover_args(args(&["--serial"]))
                .expect("serial")
                .serial
        );

        assert_eq!(
            parse_vault_args(args(&[
                "init",
                "/tmp/new-vault",
                "--name",
                "team",
                "--encrypted",
                "--passphrase-stdin"
            ]))
            .expect("vault init"),
            VaultCommand::Init {
                path: PathBuf::from("/tmp/new-vault"),
                name: Some("team".to_owned()),
                encrypted: true,
                passphrase_stdin: true,
            }
        );

        assert_eq!(
            parse_vault_args(args(&[
                "sign",
                "/tmp/vault",
                "--signer-id",
                "alice",
                "--key",
                "/tmp/alice.json"
            ]))
            .expect("vault sign"),
            VaultCommand::Sign {
                path: PathBuf::from("/tmp/vault"),
                signer_id: "alice".to_owned(),
                key: PathBuf::from("/tmp/alice.json"),
            }
        );

        assert_eq!(
            parse_vault_args(args(&[
                "recipients",
                "add",
                "/tmp/vault",
                "--id",
                "bob",
                "--pubkey",
                "/tmp/bob.json",
                "--passphrase-stdin"
            ]))
            .expect("recipients add"),
            VaultCommand::RecipientsAdd {
                path: PathBuf::from("/tmp/vault"),
                recipient_id: "bob".to_owned(),
                public_key: PathBuf::from("/tmp/bob.json"),
                unlock: UnlockArgs {
                    passphrase_stdin: true,
                    recipient_key: None,
                },
            }
        );

        assert_eq!(
            parse_vault_args(args(&[
                "recipients",
                "remove",
                "/tmp/vault",
                "--id",
                "bob",
                "--rotate"
            ]))
            .expect("recipients remove"),
            VaultCommand::RecipientsRemove {
                path: PathBuf::from("/tmp/vault"),
                recipient_id: "bob".to_owned(),
                rotate: true,
                unlock: UnlockArgs::default(),
            }
        );
    }

    #[test]
    fn runtime_var_overrides_win_when_building_launch_spec() {
        let root = temp_vault("runtime-var");
        let repository = VaultRepository::init_plaintext(&root, "team").expect("init vault");
        let folder = FolderEntry {
            id: Uuid::new_v4(),
            name: "prod".to_owned(),
            parent_id: None,
            sort_order: 0,
            defaults: BTreeMap::from([("user".to_owned(), "shared".to_owned())]),
        };
        repository.save_folder(&folder, None).expect("save folder");
        let mut connection = vault_connection("prod-web", "web.example.com");
        connection.folder_id = Some(folder.id);
        connection.username = Some("{{ user }}".to_owned());
        repository
            .save_connection(&connection, None)
            .expect("save connection");

        let mut args = connect_args(Some(root.clone()), true, "prod-web");
        args.runtime_vars
            .insert("user".to_owned(), "cli-override".to_owned());
        let spec = load_launch_spec(&args).expect("spec");
        assert_eq!(
            spec.args.last().map(String::as_str),
            Some("cli-override@web.example.com")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn serial_overrides_apply_to_serial_spec() {
        let mut connection = vault_connection("console", "/dev/ttyUSB0");
        connection.protocol = ProtocolKind::Serial;
        connection.host = String::new();
        connection.serial = Some(pylora_core::SerialConfig {
            device: "/dev/ttyUSB0".to_owned(),
            baud_rate: 115_200,
            ..pylora_core::SerialConfig::default()
        });
        let args = ConnectArgs {
            baud: Some(57_600),
            device: Some("/dev/ttyUSB7".to_owned()),
            ..connect_args(None, true, "console")
        };
        apply_connect_overrides(&mut connection, &args).expect("overrides");
        let config = connection.serial.as_ref().expect("serial config");
        assert_eq!(config.baud_rate, 57_600);
        assert_eq!(config.device, "/dev/ttyUSB7");

        let spec = SerialProtocolAdapter::with_binary("tio")
            .build_launch_spec(&connection, &VariableLayers::default())
            .expect("serial spec");
        assert_eq!(
            spec.args,
            [
                "--baudrate",
                "57600",
                "--databits",
                "8",
                "--parity",
                "none",
                "--stopbits",
                "1",
                "--flow",
                "none",
                "--",
                "/dev/ttyUSB7",
            ]
            .map(str::to_owned)
        );
    }

    #[test]
    fn approve_command_gates_proxy_and_custom_commands() {
        let root = temp_vault("approvals");
        let repository = VaultRepository::init_plaintext(&root, "team").expect("init vault");
        let mut ssh = vault_connection("proxy-host", "example.com");
        ssh.proxy_command = Some("nc %h %p".to_owned());
        repository.save_connection(&ssh, None).expect("save ssh");
        let mut custom = vault_connection("custom-host", "example.com");
        custom.protocol = ProtocolKind::Custom("custom".to_owned());
        custom.custom_command = Some(vec!["echo".to_owned(), "hello".to_owned()]);
        repository
            .save_connection(&custom, None)
            .expect("save custom");

        let denied = load_launch_spec(&connect_args(Some(root.clone()), true, "proxy-host"))
            .expect_err("proxy_command requires approval");
        assert!(
            denied.contains("untrusted proxy-command requires explicit approval"),
            "{denied}"
        );

        let mut approved = connect_args(Some(root.clone()), true, "proxy-host");
        approved.approve_command = true;
        let spec = load_launch_spec(&approved).expect("approved proxy spec");
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-o", "ProxyCommand=nc %h %p"]),
            "{:?}",
            spec.args
        );

        let denied = load_launch_spec(&connect_args(Some(root.clone()), true, "custom-host"))
            .expect_err("custom requires approval");
        assert!(
            denied.contains("untrusted custom-command requires explicit approval"),
            "{denied}"
        );

        let mut approved = connect_args(Some(root.clone()), true, "custom-host");
        approved.approve_command = true;
        let spec = load_launch_spec(&approved).expect("approved custom spec");
        assert_eq!(spec.program, "echo");
        assert_eq!(spec.args, ["hello".to_owned()]);

        let _ = std::fs::remove_dir_all(&root);
    }

    struct StubSecretProvider;

    impl SecretProvider for StubSecretProvider {
        fn scheme(&self) -> &'static str {
            "stub"
        }

        fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
            Ok(SecretString::from(secret_ref.as_uri()))
        }
    }

    #[test]
    fn auto_login_resolution_skips_ssh_agent_and_resolves_local_vars() {
        let mut connection = vault_connection("prod", "example.com");
        connection.secret_ref = Some(SecretRef::SshAgent("id_ed25519".to_owned()));
        assert!(
            resolve_auto_login_secret(&connection, &VariableLayers::default(), &StubSecretProvider)
                .expect("agent is key auth")
                .is_none()
        );

        connection.secret_ref = Some(SecretRef::Variable("prod.password".to_owned()));
        let layers = VariableLayers {
            local_scope_vars: BTreeMap::from([(
                "prod.password".to_owned(),
                "keychain://pylora/prod-web".to_owned(),
            )]),
            ..VariableLayers::default()
        };
        let resolved = resolve_auto_login_secret(&connection, &layers, &StubSecretProvider)
            .expect("resolve var")
            .expect("secret");
        assert_eq!(secret_expose(&resolved), "keychain://pylora/prod-web");

        // Shared defaults are never allowed to supply a secret binding.
        let layers = VariableLayers {
            shared_defaults: BTreeMap::from([(
                "prod.password".to_owned(),
                "keychain://pylora/prod-web".to_owned(),
            )]),
            ..VariableLayers::default()
        };
        assert!(resolve_auto_login_secret(&connection, &layers, &StubSecretProvider).is_err());
    }

    fn secret_expose(secret: &SecretString) -> &str {
        use pylora_core::ExposeSecret as _;
        secret.expose_secret()
    }

    #[test]
    fn record_wrapper_keeps_inner_command_after_terminator() {
        let root = temp_vault("record-wrap");
        let repository = VaultRepository::init_plaintext(&root, "team").expect("init vault");
        let connection = vault_connection("prod-web", "web.example.com");
        let inner = LaunchSpec {
            program: "ssh".to_owned(),
            args: vec!["--".to_owned(), "alice@web.example.com".to_owned()],
            env: BTreeMap::from([("TERM".to_owned(), "xterm-256color".to_owned())]),
        };
        let log_dir = root.join("logs");
        let wrapped = wrap_spec_for_recording(
            &inner,
            &connection,
            &root,
            repository.manifest().vault_id,
            Some(&log_dir),
        )
        .expect("wrap");
        assert!(wrapped.args.iter().any(|arg| arg == "--cast"));
        assert!(wrapped.args.iter().any(|arg| arg == "--log-dir"));
        let terminator = wrapped
            .args
            .iter()
            .position(|arg| arg == "--")
            .expect("terminator");
        assert_eq!(
            wrapped.args[terminator + 1..].to_vec(),
            ["ssh", "--", "alice@web.example.com"].map(str::to_owned)
        );
        assert_eq!(
            wrapped.env.get("TERM").map(String::as_str),
            Some("xterm-256color")
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
