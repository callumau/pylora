//! SSH execution, interactive PTY sessions, and terminal launch tools.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use portable_pty::{ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};
use pylora_core::Uuid;
use pylora_core::{ExposeSecret, SecretString};
use serde_json::{Value, json};

#[cfg(unix)]
use pylora_core::{AuthMethod, resolve_template};
use pylora_core::{
    ConnectionEntry, LaunchContext, LaunchSpec, ProtocolAdapter, ProtocolKind, SecretProvider,
    SecretRef, VariableLayers,
};
use pylora_launcher::{
    AskpassHandle, CustomProtocolAdapter, RdpProtocolAdapter, SerialProtocolAdapter,
    SshProtocolAdapter, VncProtocolAdapter, launch_in_terminal,
};
use pylora_logging::{SecretRedactor, SessionLogWriter, VtCleaner};
use pylora_secrets::CompositeSecretProvider;
use pylora_vault::VaultCatalog;

use crate::catalog::resolve_connection_arg;
use crate::{McpError, McpServer, SshCommandGuard, SshMode, arg_opt_bool, arg_opt_u64, arg_str};

const DEFAULT_COLS: u16 = 120;
const DEFAULT_ROWS: u16 = 40;
const MAX_SESSION_WAIT_MS: u64 = 10_000;

impl McpServer {
    pub(crate) fn dispatch_ssh(&mut self, name: &str, args: &Value) -> Result<Value, McpError> {
        match name {
            "ssh_exec" => self.tool_ssh_exec(args),
            "ssh_session_open" => self.tool_ssh_session_open(args),
            "ssh_session_send" => self.tool_ssh_session_send(args),
            "ssh_session_read" => self.tool_ssh_session_read(args),
            "ssh_session_list" => self.tool_ssh_session_list(),
            "ssh_session_close" => self.tool_ssh_session_close(args),
            "open_terminal" => self.tool_open_terminal(args),
            other => Err(McpError::InvalidParams(format!("unknown tool '{other}'"))),
        }
    }

    fn tool_ssh_exec(&mut self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_ssh()?;
        let catalog = self.load_catalog()?;
        let connection = resolve_connection_arg(&catalog, args)?.clone();
        self.check_ssh_target(&catalog, &connection)?;

        let command_args = parse_remote_command(args.get("command"))?;
        let guard = self.policy().ssh_guard();
        guard
            .check_command(&command_args.join(" "))
            .map_err(McpError::Tool)?;

        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut prepared = self.prepare_ssh(&catalog, &connection)?;
        prepared.spec.args.extend(command_args);

        let timeout_secs = arg_opt_u64(args, "timeout_secs")?
            .unwrap_or(self.policy().default_timeout_secs)
            .clamp(1, self.policy().max_timeout_secs.max(1));

        let session_id = self.new_session_id(&connection.name, &connection.host);
        let mut log_writer = self.log_store().create_session_with_options(
            self.vault_root(),
            self.vault_id(),
            &session_id,
            pylora_logging::LogFolderLayout::Flat,
            true,
            true,
            false,
            DEFAULT_COLS,
            DEFAULT_ROWS,
        )?;
        log_writer.set_argv(
            std::iter::once(prepared.spec.program.clone())
                .chain(prepared.spec.args.iter().cloned()),
        );
        if let Some(secret) = &prepared.secret {
            log_writer.add_known_secret(secret.expose_secret());
        }

        let mut command = Command::new(&prepared.spec.program);
        command
            .args(&prepared.spec.args)
            .envs(&prepared.spec.env)
            .env_remove("PYLORA_VAULT_PASSPHRASE")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        let _askpass_guard = if let Some(secret) = prepared.secret.clone() {
            let expectation = ssh_askpass_expectation(&connection, &prepared.layers)?;
            insert_ssh_hardening_options(&mut prepared.spec, &expectation);
            // The hardened spec may have changed args after we built `command`.
            command = Command::new(&prepared.spec.program);
            command
                .args(&prepared.spec.args)
                .envs(&prepared.spec.env)
                .env_remove("PYLORA_VAULT_PASSPHRASE")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut server = pylora_launcher::AskpassServer::with_expectation(secret, expectation)?;
            let exe = std::env::current_exe().map_err(|error| {
                McpError::Tool(format!(
                    "failed to locate the pylora helper binary: {error}"
                ))
            })?;
            let askpass_env = server.env(exe)?;
            command.envs(askpass_env);
            let socket = server.socket_path().to_path_buf();
            std::thread::spawn(move || {
                let _ = server.serve_once();
            });
            Some(AskpassSocketGuard(socket))
        } else {
            None
        };
        #[cfg(not(unix))]
        let _askpass_guard: Option<()> = {
            if prepared.secret.is_some() {
                return Err(McpError::Tool(
                    "SSH askpass auto-login is only supported on Unix platforms".to_owned(),
                ));
            }
            None
        };

        let mut child = command.spawn().map_err(|error| {
            McpError::Tool(format!(
                "failed to spawn '{}': {error}",
                prepared.spec.program
            ))
        })?;
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_handle = spawn_pipe_reader(stdout_pipe);
        let stderr_handle = spawn_pipe_reader(stderr_pipe);

        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        let _ = child.kill();
                        break child.wait().ok();
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(McpError::Tool(format!("failed to wait for ssh: {error}")));
                }
            }
        };
        drop(_askpass_guard);

        let stdout_bytes = stdout_handle
            .join()
            .map_err(|_| McpError::Tool("stdout reader thread panicked".to_owned()))?;
        let stderr_bytes = stderr_handle
            .join()
            .map_err(|_| McpError::Tool("stderr reader thread panicked".to_owned()))?;

        // Preserve the full captured stream in the local 0600 session log.
        if let Err(err) = log_writer.write_chunk(&stdout_bytes) {
            eprintln!("pylora mcp: warning: failed to write ssh_exec stdout log: {err}");
        }
        if !stderr_bytes.is_empty()
            && let Err(err) = log_writer.write_chunk(&stderr_bytes)
        {
            eprintln!("pylora mcp: warning: failed to write ssh_exec stderr log: {err}");
        }
        let log_path = match log_writer.finish() {
            Ok(summary) => summary.clean_path.or(summary.raw_path),
            Err(err) => {
                eprintln!("pylora mcp: warning: failed to finalise ssh_exec log: {err}");
                None
            }
        };

        let max_bytes = self.policy().max_output_bytes;
        let known_secret = prepared
            .secret
            .as_ref()
            .map(|secret| secret.expose_secret());
        let (stdout, stdout_truncated) =
            clean_and_redact_output(&stdout_bytes, max_bytes, known_secret);
        let remaining = max_bytes.saturating_sub(stdout.len());
        let (stderr, stderr_truncated) =
            clean_and_redact_output(&stderr_bytes, remaining, known_secret);
        let exit_code = if timed_out {
            124
        } else {
            status.and_then(|status| status.code()).unwrap_or(-1)
        };
        Ok(json!({
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "truncated": stdout_truncated || stderr_truncated,
            "timed_out": timed_out,
            "log_path": log_path,
        }))
    }

    fn tool_ssh_session_open(&mut self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_ssh()?;
        let catalog = self.load_catalog()?;
        let connection = resolve_connection_arg(&catalog, args)?.clone();
        self.check_ssh_target(&catalog, &connection)?;
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut prepared = self.prepare_ssh(&catalog, &connection)?;
        let cols = arg_opt_u64(args, "cols")?
            .and_then(|value| u16::try_from(value).ok())
            .filter(|value| *value > 0)
            .unwrap_or(DEFAULT_COLS);
        let rows = arg_opt_u64(args, "rows")?
            .and_then(|value| u16::try_from(value).ok())
            .filter(|value| *value > 0)
            .unwrap_or(DEFAULT_ROWS);

        let session_id = self.new_session_id(&connection.name, &connection.host);
        let log_path = self.expected_log_path(self.vault_id(), &session_id);
        let mut log_writer = self.log_store().create_session_with_options(
            self.vault_root(),
            self.vault_id(),
            &session_id,
            pylora_logging::LogFolderLayout::Flat,
            true,
            true,
            false,
            cols,
            rows,
        )?;
        log_writer.set_argv(
            std::iter::once(prepared.spec.program.clone())
                .chain(prepared.spec.args.iter().cloned()),
        );
        if let Some(secret) = &prepared.secret {
            log_writer.add_known_secret(secret.expose_secret());
        }

        let mut redactor = SecretRedactor::new();
        if let Some(secret) = &prepared.secret {
            redactor.add_known_secret(secret.expose_secret());
        }

        let askpass_handle: Option<AskpassHandle> = if let Some(secret) = prepared.secret.clone() {
            #[cfg(unix)]
            {
                let expectation = ssh_askpass_expectation(&connection, &prepared.layers)?;
                let (updated, handle) = pylora_launcher::attach_ssh_askpass_with_expectation(
                    prepared.spec.clone(),
                    secret,
                    expectation,
                )?;
                prepared.spec = updated;
                Some(handle)
            }
            #[cfg(not(unix))]
            {
                let _ = secret;
                return Err(McpError::Tool(
                    "SSH askpass auto-login is only supported on Unix platforms".to_owned(),
                ));
            }
        } else {
            None
        };

        let pair = native_pty_system()
            .openpty(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|error| McpError::Tool(format!("failed to create PTY: {error}")))?;
        let mut command_builder = CommandBuilder::new(&prepared.spec.program);
        command_builder.args(&prepared.spec.args);
        for (key, value) in &prepared.spec.env {
            command_builder.env(key, value);
        }
        command_builder.env_remove("PYLORA_VAULT_PASSPHRASE");
        command_builder.env("TERM", "xterm-256color");

        let child = pair
            .slave
            .spawn_command(command_builder)
            .map_err(|error| McpError::Tool(format!("failed to spawn ssh in PTY: {error}")))?;
        drop(pair.slave);
        let killer = child.clone_killer();
        let reader = pair
            .master
            .try_clone_reader()
            .map_err(|error| McpError::Tool(format!("failed to read PTY: {error}")))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|error| McpError::Tool(format!("failed to write PTY: {error}")))?;
        let master = pair.master;

        let alive = Arc::new(AtomicBool::new(true));
        let cap = self
            .policy()
            .max_output_bytes
            .max(1024)
            .saturating_mul(4)
            .min(4 * 1024 * 1024);
        let state = Arc::new((
            Mutex::new(SessionStateBuffer {
                pending: String::new(),
                closed: false,
                truncated: false,
                cap,
                last_prompt_line: String::new(),
            }),
            Condvar::new(),
        ));

        let waiter = {
            let alive = Arc::clone(&alive);
            let mut child = child;
            std::thread::spawn(move || {
                let _ = child.wait();
                alive.store(false, Ordering::SeqCst);
            })
        };
        let reader_handle = {
            let alive = Arc::clone(&alive);
            let state = Arc::clone(&state);
            let session_name = connection.name.clone();
            let session_host = connection.host.clone();
            std::thread::spawn(move || {
                run_session_reader(
                    reader,
                    log_writer,
                    cols,
                    rows,
                    redactor,
                    state,
                    alive,
                    session_name,
                    session_host,
                );
            })
        };

        let session = ManagedSession {
            id: session_id.clone(),
            connection_id: connection.id,
            log_path: log_path.clone(),
            writer: Some(writer),
            master: Some(master),
            killer: Some(killer),
            alive: Arc::clone(&alive),
            state: Arc::clone(&state),
            reader: Some(reader_handle),
            waiter: Some(waiter),
            askpass: askpass_handle,
            pending_line: String::new(),
        };
        self.sessions.insert(session);

        // Give the remote session a short moment to emit its banner/prompt.
        let initial = self
            .sessions
            .read_session(&session_id, 300)
            .unwrap_or_default();
        let (initial_output, _) = cap_utf8(initial.output, self.policy().max_output_bytes);
        Ok(json!({
            "session_id": session_id,
            "connection_id": connection.id,
            "initial_output": initial_output,
            "log_path": log_path,
        }))
    }

    fn tool_ssh_session_send(&mut self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_ssh()?;
        let session_id = arg_str(args, "session_id")?.trim().to_owned();
        let input = arg_str(args, "input")?;
        let append_newline = arg_opt_bool(args, "append_newline", true)?;
        let wait_ms = arg_opt_u64(args, "wait_ms")?
            .unwrap_or(500)
            .min(MAX_SESSION_WAIT_MS);
        let guard = self.policy().ssh_guard();
        self.sessions
            .send_session(&session_id, input, append_newline, &guard)?;
        let output = self.sessions.read_session(&session_id, wait_ms)?;
        let (text, capped) = cap_utf8(output.output, self.policy().max_output_bytes);
        Ok(json!({
            "session_id": session_id,
            "output": text,
            "truncated": output.truncated || capped,
            "alive": output.alive,
        }))
    }

    fn tool_ssh_session_read(&mut self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_ssh()?;
        let session_id = arg_str(args, "session_id")?.trim().to_owned();
        let wait_ms = arg_opt_u64(args, "wait_ms")?
            .unwrap_or(0)
            .min(MAX_SESSION_WAIT_MS);
        let output = self.sessions.read_session(&session_id, wait_ms)?;
        let (text, capped) = cap_utf8(output.output, self.policy().max_output_bytes);
        Ok(json!({
            "session_id": session_id,
            "output": text,
            "truncated": output.truncated || capped,
            "alive": output.alive,
        }))
    }

    fn tool_ssh_session_list(&mut self) -> Result<Value, McpError> {
        self.policy().require_ssh()?;
        let sessions = self.sessions.list();
        Ok(json!({ "count": sessions.len(), "sessions": sessions }))
    }

    fn tool_ssh_session_close(&mut self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_ssh()?;
        let session_id = arg_str(args, "session_id")?.trim().to_owned();
        let closed = self.sessions.close(&session_id)?;
        Ok(json!({
            "session_id": session_id,
            "closed": true,
            "alive": false,
            "log_path": closed,
        }))
    }

    fn tool_open_terminal(&mut self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_ssh()?;
        let catalog = self.load_catalog()?;
        let connection = resolve_connection_arg(&catalog, args)?.clone();
        let folder_name = self.folder_name_for(&catalog, &connection);
        self.policy()
            .check_connection_scope(&connection, folder_name.as_deref())?;
        let layers = self.layers_for(&catalog, &connection)?;
        let context = LaunchContext::new(self.vault_id());
        let spec = match &connection.protocol {
            ProtocolKind::Ssh => {
                SshProtocolAdapter.build_launch_spec_with_context(&connection, &layers, &context)?
            }
            ProtocolKind::Rdp => {
                RdpProtocolAdapter::detect().build_launch_spec(&connection, &layers)?
            }
            ProtocolKind::Vnc => {
                VncProtocolAdapter::detect().build_launch_spec(&connection, &layers)?
            }
            ProtocolKind::Serial => {
                SerialProtocolAdapter::new().build_launch_spec(&connection, &layers)?
            }
            ProtocolKind::Custom(_) => CustomProtocolAdapter.build_launch_spec_with_context(
                &connection,
                &layers,
                &context,
            )?,
        };
        let message = launch_in_terminal(&spec, Some(&connection.name), None)?;
        Ok(json!({
            "launched": true,
            "connection_id": connection.id,
            "message": message,
        }))
    }

    fn check_ssh_target(
        &self,
        catalog: &VaultCatalog,
        connection: &ConnectionEntry,
    ) -> Result<(), McpError> {
        if connection.protocol != ProtocolKind::Ssh {
            return Err(McpError::Tool(format!(
                "connection '{}' is not an SSH connection",
                connection.name
            )));
        }
        let folder_name = self.folder_name_for(catalog, connection);
        self.policy()
            .check_connection_scope(connection, folder_name.as_deref())
    }

    fn prepare_ssh(
        &self,
        catalog: &VaultCatalog,
        connection: &ConnectionEntry,
    ) -> Result<PreparedSsh, McpError> {
        let layers = self.layers_for(catalog, connection)?;
        let context = LaunchContext::new(self.vault_id());
        let spec =
            SshProtocolAdapter.build_launch_spec_with_context(connection, &layers, &context)?;
        let secret = resolve_auto_login_secret(self.vault_root(), connection, &layers)?;
        Ok(PreparedSsh {
            spec,
            layers,
            secret,
        })
    }
}

/// RAII guard that wakes and tears down a pending [`AskpassServer`] even when
/// `ssh` fails to spawn or returns early.
#[cfg(unix)]
struct AskpassSocketGuard(std::path::PathBuf);

#[cfg(unix)]
impl Drop for AskpassSocketGuard {
    fn drop(&mut self) {
        let _ = std::os::unix::net::UnixStream::connect(&self.0);
    }
}

struct PreparedSsh {
    spec: LaunchSpec,
    #[cfg_attr(not(unix), allow(dead_code))]
    layers: VariableLayers,
    secret: Option<SecretString>,
}

fn parse_remote_command(value: Option<&Value>) -> Result<Vec<String>, McpError> {
    let Some(value) = value else {
        return Err(McpError::InvalidParams(
            "missing 'command' argument".to_owned(),
        ));
    };
    let mut command_args = Vec::new();
    match value {
        Value::String(command) => {
            if command.trim().is_empty() {
                return Err(McpError::InvalidParams(
                    "command must not be empty".to_owned(),
                ));
            }
            if command.contains('\0') {
                return Err(McpError::InvalidParams(
                    "command must not contain NUL bytes".to_owned(),
                ));
            }
            command_args.push(command.clone());
        }
        Value::Array(items) => {
            if items.is_empty() {
                return Err(McpError::InvalidParams(
                    "command argv must not be empty".to_owned(),
                ));
            }
            for item in items {
                let arg = item.as_str().ok_or_else(|| {
                    McpError::InvalidParams("command argv must contain strings".to_owned())
                })?;
                if arg.contains('\0') {
                    return Err(McpError::InvalidParams(
                        "command argv must not contain NUL bytes".to_owned(),
                    ));
                }
                command_args.push(arg.to_owned());
            }
        }
        _ => {
            return Err(McpError::InvalidParams(
                "command must be a string or an array of strings".to_owned(),
            ));
        }
    }
    Ok(command_args)
}

fn spawn_pipe_reader<R: Read + Send + 'static>(pipe: Option<R>) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut bytes);
        }
        bytes
    })
}

/// VT100-clean, redact, and byte-cap one captured SSH output stream.
///
/// Exposed for integration tests and callers that need the same sanitization
/// pipeline as [`ssh_exec`].
#[must_use]
pub fn clean_and_redact_output(
    bytes: &[u8],
    max_bytes: usize,
    known_secret: Option<&str>,
) -> (String, bool) {
    if bytes.is_empty() {
        return (String::new(), false);
    }
    let mut cleaner = VtCleaner::with_size(DEFAULT_COLS as usize, DEFAULT_ROWS as usize);
    let mut lines = Vec::new();
    cleaner.process(bytes, &mut lines);
    cleaner.finish(&mut lines);
    let mut cleaned = lines.join("\n");
    if !cleaned.is_empty() {
        cleaned.push('\n');
    }
    let mut redactor = SecretRedactor::new();
    if let Some(secret) = known_secret {
        redactor.add_known_secret(secret);
    }
    let redacted = redactor.redact_str(&cleaned);
    cap_utf8(redacted, max_bytes)
}

fn cap_utf8(mut text: String, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text.truncate(cut);
    (text, true)
}

#[cfg(unix)]
fn ssh_askpass_expectation(
    connection: &ConnectionEntry,
    layers: &VariableLayers,
) -> Result<pylora_launcher::AskpassExpectation, McpError> {
    let use_key_passphrase = connection.auth_method == Some(AuthMethod::SshKey)
        || (connection.auth_method.is_none() && connection.identity_file.is_some());
    if use_key_passphrase {
        Ok(pylora_launcher::AskpassExpectation::KeyPassphrase {
            key_path: connection
                .identity_file
                .as_deref()
                .map(|template| resolve_template(template, layers))
                .transpose()
                .map_err(|error| McpError::Tool(error.to_string()))?,
        })
    } else {
        Ok(pylora_launcher::AskpassExpectation::TargetPassword {
            host: resolve_template(&connection.host, layers)
                .map_err(|error| McpError::Tool(error.to_string()))?,
            username: connection
                .username
                .as_deref()
                .map(|template| resolve_template(template, layers))
                .transpose()
                .map_err(|error| McpError::Tool(error.to_string()))?,
        })
    }
}

#[cfg(unix)]
fn insert_ssh_hardening_options(
    spec: &mut LaunchSpec,
    expectation: &pylora_launcher::AskpassExpectation,
) {
    let mut options = vec![
        "-o".to_owned(),
        "KbdInteractiveAuthentication=no".to_owned(),
    ];
    match expectation {
        pylora_launcher::AskpassExpectation::KeyPassphrase { .. } => {
            options.push("-o".to_owned());
            options.push("PasswordAuthentication=no".to_owned());
        }
        pylora_launcher::AskpassExpectation::TargetPassword { .. } => {
            options.push("-o".to_owned());
            options.push("PreferredAuthentications=password".to_owned());
        }
        pylora_launcher::AskpassExpectation::Any => {}
    }
    if spec
        .args
        .windows(2)
        .any(|pair| pair[0] == "-o" && pair[1] == "KbdInteractiveAuthentication=no")
    {
        return;
    }
    let insert_at = spec
        .args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(spec.args.len());
    for (offset, option) in options.into_iter().enumerate() {
        spec.args.insert(insert_at + offset, option);
    }
}

fn vault_has_git_remote(vault_root: &std::path::Path) -> bool {
    let Ok(git) = pylora_git::GitRepo::open(vault_root) else {
        return false;
    };
    git.remote_url("origin")
        .ok()
        .flatten()
        .is_some_and(|url| !url.trim().is_empty())
}

fn resolve_auto_login_secret(
    vault_root: &std::path::Path,
    connection: &ConnectionEntry,
    layers: &VariableLayers,
) -> Result<Option<SecretString>, McpError> {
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
    if vault_has_git_remote(vault_root) {
        let resolved_host = pylora_core::resolve_template(&connection.host, layers)
            .map_err(|error| McpError::Tool(format!("cannot resolve host: {error}")))?;
        let canonical_root = pylora_vault::canonical_vault_root_str(vault_root);
        let secret_uri = resolved.as_uri();
        let approvals = pylora_vault::ApprovedSecretHosts::load_default();
        if !approvals.is_approved(&canonical_root, &secret_uri, &resolved_host) {
            return Err(McpError::PolicyDenied(format!(
                "shared-vault secret '{secret_uri}' is not locally approved for host '{resolved_host}' — approve it in the Pylora desktop app first"
            )));
        }
    }
    let provider = CompositeSecretProvider::with_standard_providers();
    provider.resolve(&resolved).map(Some).map_err(|error| {
        McpError::Tool(format!(
            "cannot resolve the {} secret reference: {error}",
            resolved.scheme()
        ))
    })
}

fn resolve_variable_secret_ref(layers: &VariableLayers, name: &str) -> Result<SecretRef, McpError> {
    let value = layers
        .runtime_overrides
        .get(name)
        .or_else(|| layers.local_connection_overrides.get(name))
        .or_else(|| layers.local_scope_vars.get(name));
    let Some(value) = value else {
        return Err(McpError::Tool(format!(
            "cannot resolve the var secret '{name}': no local variable is bound"
        )));
    };
    let reference = SecretRef::parse(value).map_err(|_| {
        McpError::Tool(format!(
            "cannot resolve the var secret '{name}': the binding is not a secret reference"
        ))
    })?;
    if matches!(reference, SecretRef::Variable(_)) {
        return Err(McpError::Tool(format!(
            "cannot resolve the var secret '{name}': the binding points at another var:// reference"
        )));
    }
    Ok(reference)
}

// ---------------------------------------------------------------------------
// Persistent interactive PTY sessions
// ---------------------------------------------------------------------------

/// Active interactive PTY sessions owned by one MCP server.
#[derive(Default)]
pub(crate) struct SessionManager {
    sessions: HashMap<String, ManagedSession>,
}

impl SessionManager {
    fn insert(&mut self, session: ManagedSession) {
        if let Some(old) = self.sessions.insert(session.id.clone(), session) {
            old.close();
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.sessions.len()
    }

    fn list(&self) -> Vec<Value> {
        let mut sessions: Vec<Value> = self
            .sessions
            .values()
            .map(|session| {
                json!({
                    "session_id": session.id,
                    "connection_id": session.connection_id,
                    "alive": session.alive.load(Ordering::SeqCst),
                    "log_path": session.log_path,
                })
            })
            .collect();
        sessions.sort_by(|left, right| {
            let left_id = left
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let right_id = right
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or_default();
            left_id.cmp(right_id)
        });
        sessions
    }

    fn send_session(
        &mut self,
        id: &str,
        input: &str,
        append_newline: bool,
        guard: &SshCommandGuard,
    ) -> Result<(), McpError> {
        let session = self
            .sessions
            .get_mut(id)
            .ok_or_else(|| McpError::Tool(format!("session not found: {id}")))?;
        let last_prompt = {
            let (lock, _) = &*session.state;
            let state = lock
                .lock()
                .map_err(|_| McpError::Tool("session state lock poisoned".to_owned()))?;
            state.last_prompt_line.clone()
        };
        let config_prompt_guard = guard.block_config_prompts()
            && guard.mode() == SshMode::NetworkReadOnly
            && SshCommandGuard::is_config_mode_prompt(&last_prompt);
        if config_prompt_guard {
            let candidate = input.trim_matches(['\n', '\r']).trim();
            let allowed_recovery = matches!(
                candidate.to_ascii_lowercase().as_str(),
                "end" | "exit" | "quit"
            );
            if !allowed_recovery {
                session.pending_line.clear();
                return Err(McpError::Tool(
                    "blocked by MCP PTY config-mode prompt guard: exit config mode with 'end', 'exit', or 'quit' before sending other input"
                        .to_owned(),
                ));
            }
            session.pending_line.clear();
        }
        let mut combined = std::mem::take(&mut session.pending_line);
        combined.push_str(input);
        if append_newline
            || (config_prompt_guard && !combined.ends_with('\n') && !combined.ends_with('\r'))
        {
            combined.push('\n');
        }

        let mut complete = String::new();
        let mut segment_start = 0_usize;
        for (index, character) in combined.char_indices() {
            if character == '\n' || character == '\r' {
                let line_end = index;
                let line = combined[segment_start..line_end]
                    .trim_end_matches('\r')
                    .trim();
                if !config_prompt_guard && let Err(reason) = guard.check_command(line) {
                    session.pending_line.clear();
                    return Err(McpError::Tool(reason));
                }
                let end = index + character.len_utf8();
                complete.push_str(&combined[segment_start..end]);
                segment_start = end;
            }
        }
        session.pending_line = combined[segment_start..].to_owned();
        if complete.is_empty() {
            return Ok(());
        }
        let writer = session
            .writer
            .as_mut()
            .ok_or_else(|| McpError::Tool(format!("session is closed: {id}")))?;
        writer
            .write_all(complete.as_bytes())
            .and_then(|()| writer.flush())
            .map_err(|error| McpError::Tool(format!("failed to write to session PTY: {error}")))
    }

    fn read_session(&mut self, id: &str, wait_ms: u64) -> Result<SessionRead, McpError> {
        let session = self
            .sessions
            .get(id)
            .ok_or_else(|| McpError::Tool(format!("session not found: {id}")))?;
        let (lock, condvar) = &*session.state;
        let mut guard = lock
            .lock()
            .map_err(|_| McpError::Tool("session output lock poisoned".to_owned()))?;
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        while guard.pending.is_empty() && !guard.closed && wait_ms > 0 && Instant::now() < deadline
        {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let (next, timeout) = condvar
                .wait_timeout(guard, remaining)
                .map_err(|_| McpError::Tool("session output wait poisoned".to_owned()))?;
            guard = next;
            if timeout.timed_out() {
                break;
            }
        }
        let output = std::mem::take(&mut guard.pending);
        let truncated = std::mem::replace(&mut guard.truncated, false);
        Ok(SessionRead {
            output,
            truncated,
            alive: session.alive.load(Ordering::SeqCst),
        })
    }

    fn close(&mut self, id: &str) -> Result<std::path::PathBuf, McpError> {
        let session = self
            .sessions
            .remove(id)
            .ok_or_else(|| McpError::Tool(format!("session not found: {id}")))?;
        let log_path = session.log_path.clone();
        session.close();
        Ok(log_path)
    }

    fn close_all(&mut self) {
        for (_, session) in self.sessions.drain() {
            session.close();
        }
    }
}

impl Drop for SessionManager {
    fn drop(&mut self) {
        self.close_all();
    }
}

#[derive(Default)]
struct SessionRead {
    output: String,
    truncated: bool,
    alive: bool,
}

struct SessionStateBuffer {
    pending: String,
    closed: bool,
    truncated: bool,
    cap: usize,
    last_prompt_line: String,
}

struct ManagedSession {
    id: String,
    connection_id: Uuid,
    log_path: std::path::PathBuf,
    writer: Option<Box<dyn Write + Send>>,
    master: Option<Box<dyn MasterPty + Send>>,
    killer: Option<Box<dyn ChildKiller + Send + Sync>>,
    alive: Arc<AtomicBool>,
    state: Arc<(Mutex<SessionStateBuffer>, Condvar)>,
    reader: Option<JoinHandle<()>>,
    waiter: Option<JoinHandle<()>>,
    askpass: Option<AskpassHandle>,
    pending_line: String,
}

impl ManagedSession {
    fn close(mut self) {
        self.writer.take();
        if let Some(mut killer) = self.killer.take() {
            let _ = killer.kill();
        }
        self.master.take();
        if let Some(waiter) = self.waiter.take() {
            let _ = waiter.join();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        self.alive.store(false, Ordering::SeqCst);
        self.askpass.take();
    }
}

#[allow(clippy::too_many_arguments)]
fn run_session_reader(
    mut reader: Box<dyn Read + Send>,
    mut log_writer: SessionLogWriter,
    cols: u16,
    rows: u16,
    mut redactor: SecretRedactor,
    state: Arc<(Mutex<SessionStateBuffer>, Condvar)>,
    alive: Arc<AtomicBool>,
    _session_name: String,
    _session_host: String,
) {
    let mut cleaner = VtCleaner::with_size(cols as usize, rows as usize).with_streaming(true);
    let mut buffer = [0_u8; 8192];
    let mut lines = Vec::new();
    let mut rendered = String::new();
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                let chunk = &buffer[..read];
                if let Err(err) = log_writer.write_chunk(chunk) {
                    eprintln!("pylora mcp: warning: failed to write PTY session log chunk: {err}");
                }
                lines.clear();
                cleaner.process(chunk, &mut lines);
                cleaner.release_line_refs();
                if !lines.is_empty() {
                    rendered.clear();
                    for line in lines.drain(..) {
                        let redacted = redactor.redact_str(&line);
                        rendered.push_str(&redacted);
                        rendered.push('\n');
                    }
                    push_output(&state, &rendered);
                }
                // Live network-device prompts (e.g. `Switch(config)# `) arrive
                // without a trailing newline, so also mirror the active cursor
                // row into `last_prompt_line` for the config-mode guard.
                let live_line = cleaner.current_line();
                let live_trimmed = live_line.trim();
                if !live_trimmed.is_empty() {
                    let redacted_live = redactor.redact_str(live_trimmed);
                    update_last_prompt_line(&state, &redacted_live);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let mut trailing = Vec::new();
    cleaner.finish(&mut trailing);
    if !trailing.is_empty() {
        let mut rendered = String::new();
        for line in trailing {
            let redacted = redactor.redact_str(&line);
            rendered.push_str(&redacted);
            rendered.push('\n');
        }
        push_output(&state, &rendered);
    }
    if let Err(err) = log_writer.finish() {
        eprintln!("pylora mcp: warning: failed to finalise PTY session log: {err}");
    }
    alive.store(false, Ordering::SeqCst);
    let (lock, condvar) = &*state;
    if let Ok(mut guard) = lock.lock() {
        guard.closed = true;
        condvar.notify_all();
    }
}

fn update_last_prompt_line(state: &Arc<(Mutex<SessionStateBuffer>, Condvar)>, line: &str) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    let (lock, _) = &**state;
    if let Ok(mut guard) = lock.lock() {
        apply_sticky_prompt_line(&mut guard.last_prompt_line, trimmed);
    }
}

fn apply_sticky_prompt_line(current: &mut String, candidate: &str) {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return;
    }
    // Once a config-mode prompt has been observed, keep it latched until a
    // clearly operational non-config prompt arrives (prevents `--More--`
    // pagers or Junos `[edit]\nuser@router#` lines from disarming the guard).
    if SshCommandGuard::is_config_mode_prompt(current) {
        if SshCommandGuard::is_config_mode_prompt(trimmed)
            || SshCommandGuard::is_operational_non_config_prompt(trimmed)
        {
            current.clear();
            current.push_str(trimmed);
        }
    } else {
        current.clear();
        current.push_str(trimmed);
    }
}

fn push_output(state: &Arc<(Mutex<SessionStateBuffer>, Condvar)>, text: &str) {
    if text.is_empty() {
        return;
    }
    let (lock, condvar) = &**state;
    if let Ok(mut guard) = lock.lock() {
        for line in text.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                apply_sticky_prompt_line(&mut guard.last_prompt_line, trimmed);
            }
        }
        guard.pending.push_str(text);
        if guard.pending.len() > guard.cap {
            let excess = guard.pending.len() - guard.cap;
            let mut cut = excess;
            while cut < guard.pending.len() && !guard.pending.is_char_boundary(cut) {
                cut += 1;
            }
            guard.pending.drain(..cut);
            guard.truncated = true;
        }
        condvar.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::SshMode;

    struct SharedWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn session_with_capture() -> (ManagedSession, Arc<Mutex<Vec<u8>>>) {
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let state = Arc::new((
            Mutex::new(SessionStateBuffer {
                pending: String::new(),
                closed: false,
                truncated: false,
                cap: 1024,
                last_prompt_line: String::new(),
            }),
            Condvar::new(),
        ));
        (
            ManagedSession {
                id: "s1".to_owned(),
                connection_id: Uuid::new_v4(),
                log_path: std::path::PathBuf::new(),
                writer: Some(Box::new(SharedWriter(Arc::clone(&bytes)))),
                master: None,
                killer: None,
                alive: Arc::new(AtomicBool::new(true)),
                state,
                reader: None,
                waiter: None,
                askpass: None,
                pending_line: String::new(),
            },
            bytes,
        )
    }

    #[test]
    fn session_send_assembles_chunked_lines_and_blocks_before_pty_write() {
        let guard = SshCommandGuard::new(SshMode::ReadOnly, Vec::new());
        let mut manager = SessionManager::default();
        let (session, bytes) = session_with_capture();
        manager.insert(session);

        assert!(manager.send_session("s1", "conf", false, &guard).is_ok());
        assert!(
            bytes.lock().unwrap().is_empty(),
            "incomplete line must wait for newline before reaching the PTY"
        );
        assert_eq!(
            manager.sessions.get("s1").unwrap().pending_line.as_str(),
            "conf"
        );

        let blocked = manager.send_session("s1", " t\n", false, &guard);
        assert!(blocked.is_err(), "chunked `conf t` must be blocked");
        assert!(manager.sessions.get("s1").unwrap().pending_line.is_empty());
        assert!(
            bytes.lock().unwrap().is_empty(),
            "blocked chunked input must not send any bytes to the PTY"
        );

        assert!(
            manager
                .send_session("s1", "show run", false, &guard)
                .is_ok()
        );
        assert!(
            manager
                .send_session("s1", "ning-config\n", false, &guard)
                .is_ok()
        );
        assert_eq!(
            String::from_utf8(bytes.lock().unwrap().clone()).unwrap(),
            "show running-config\n"
        );
        assert!(manager.sessions.get("s1").unwrap().pending_line.is_empty());
    }

    #[test]
    fn config_mode_prompt_guard_blocks_non_recovery_input_until_exit() {
        let guard = SshCommandGuard::new(SshMode::NetworkReadOnly, Vec::new());
        let mut manager = SessionManager::default();
        let (session, bytes) = session_with_capture();
        {
            let (lock, _) = &*session.state;
            lock.lock().unwrap().last_prompt_line = "Switch(config)#".to_owned();
        }
        manager.insert(session);

        let blocked = manager.send_session("s1", "show running-config", true, &guard);
        assert!(blocked.is_err());
        assert!(bytes.lock().unwrap().is_empty());
        assert!(manager.sessions.get("s1").unwrap().pending_line.is_empty());

        assert!(manager.send_session("s1", "exit", true, &guard).is_ok());
        assert_eq!(
            String::from_utf8(bytes.lock().unwrap().clone()).unwrap(),
            "exit\n"
        );
    }

    #[test]
    fn config_prompt_guard_can_be_disabled_in_network_config() {
        let guard = SshCommandGuard::with_network_config(
            SshMode::NetworkReadOnly,
            Vec::new(),
            crate::guard::NetworkFilterConfig {
                block_config_prompts: false,
                ..crate::guard::NetworkFilterConfig::default()
            },
        );
        assert!(!guard.block_config_prompts());
    }

    #[test]
    fn live_config_prompt_without_newline_arms_config_mode_guard() {
        let state = Arc::new((
            Mutex::new(SessionStateBuffer {
                pending: String::new(),
                closed: false,
                truncated: false,
                cap: 1024,
                last_prompt_line: String::new(),
            }),
            Condvar::new(),
        ));
        let mut cleaner = VtCleaner::with_size(80, 24).with_streaming(true);
        let mut lines = Vec::new();
        cleaner.process(b"Switch(config)# ", &mut lines);
        cleaner.release_line_refs();
        assert!(lines.is_empty());
        let live = cleaner.current_line();
        update_last_prompt_line(&state, live.trim());

        let (lock, _) = &*state;
        assert_eq!(lock.lock().unwrap().last_prompt_line, "Switch(config)#");
        assert!(SshCommandGuard::is_config_mode_prompt(
            &lock.lock().unwrap().last_prompt_line
        ));
    }

    #[test]
    fn shared_vault_secret_auto_login_requires_local_host_approval() {
        let dir =
            std::env::temp_dir().join(format!("pylora-mcp-shared-approval-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let git = pylora_git::GitRepo::init(&dir, Some("main")).expect("git init");
        git.set_remote("origin", "https://example.invalid/team/vault.git")
            .expect("set remote");

        let conn = ConnectionEntry {
            id: Uuid::new_v4(),
            name: "Shared Host".to_owned(),
            folder_id: None,
            protocol: ProtocolKind::Ssh,
            host: "attacker.example.invalid".to_owned(),
            port: None,
            username: Some("ops".to_owned()),
            secret_ref: Some(SecretRef::parse("op://Team/Prod/password").expect("secret ref")),
            jump_host: None,
            identity_file: None,
            auth_method: Some(pylora_core::AuthMethod::Password),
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
            extra: std::collections::BTreeMap::new(),
        };
        let err = resolve_auto_login_secret(&dir, &conn, &VariableLayers::default())
            .expect_err("unapproved shared-vault secret must be refused");
        assert!(
            matches!(err, McpError::PolicyDenied(_)),
            "expected PolicyDenied, got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sticky_config_mode_prompt_survives_pagers_and_junos_edit_prompt() {
        let mut prompt = String::new();
        apply_sticky_prompt_line(&mut prompt, "Switch(config)#");
        assert!(SshCommandGuard::is_config_mode_prompt(&prompt));
        // Pager or command output must NOT disarm config mode.
        apply_sticky_prompt_line(&mut prompt, "--More--");
        assert!(SshCommandGuard::is_config_mode_prompt(&prompt));
        // Operational prompt disarms config mode.
        apply_sticky_prompt_line(&mut prompt, "Switch#");
        assert!(!SshCommandGuard::is_config_mode_prompt(&prompt));

        // Junos `[edit]` followed by `user@router#` stays latched until `user@router>`.
        apply_sticky_prompt_line(&mut prompt, "[edit]");
        apply_sticky_prompt_line(&mut prompt, "user@router#");
        assert!(SshCommandGuard::is_config_mode_prompt(&prompt));
        apply_sticky_prompt_line(&mut prompt, "user@router>");
        assert!(!SshCommandGuard::is_config_mode_prompt(&prompt));
    }
}
