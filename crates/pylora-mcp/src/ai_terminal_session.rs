//! Headless interactive PTY session manager for the integrated AI-assisted
//! terminal.
//!
//! Manages live local shell and SSH PTY sessions, streams raw terminal output
//! through a caller-supplied callback (e.g. Tauri events), maintains a rolling
//! VT100-cleaned + secret-redacted context buffer, tracks live network-device
//! config-mode prompts via [`VtCleaner::current_line`], runs switch/VTY
//! anti-idle keep-alives with configurable idle timeout caps, and executes the
//! bounded AI read-only exploration loop.

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use portable_pty::{ChildKiller, CommandBuilder, MasterPty, PtyPair, PtySize, native_pty_system};
use pylora_core::{LaunchSpec, Uuid};
use pylora_logging::{PtyKeepaliveConfig, SecretRedactor, VtCleaner, should_send_keepalive};
use serde::{Deserialize, Serialize};

use crate::ai_terminal::{
    AiExecutionPolicy, AiStepRecord, AiTerminalSettings, ClassifiedCommandSuggestion,
    CommandGuardVerdict, DeviceProfile, build_provider_invocation, build_redacted_user_prompt,
    build_system_prompt, classify_ai_command, parse_ai_response, run_provider_invocation,
};
use crate::guard::SshCommandGuard;
use crate::settings::McpSettings;

const MAX_CLEAN_LINES: usize = 250;
const MAX_CLEAN_BYTES: usize = 32 * 1024;
const MAX_CAPTURE_BYTES: usize = 12 * 1024;
const CAPTURE_SETTLE_MS: u64 = 900;
const CAPTURE_MAX_WAIT_MS: u64 = 8_000;
const MAX_CONCURRENT_SESSIONS: usize = 16;

/// Target kind for an integrated terminal tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TerminalTargetKind {
    Local,
    Ssh,
}

/// Summary metadata of an open interactive terminal session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalSessionInfo {
    pub session_id: String,
    pub title: String,
    pub kind: TerminalTargetKind,
    pub connection_id: Option<String>,
    pub host_label: Option<String>,
    pub policy: AiExecutionPolicy,
    pub device_profile: DeviceProfile,
    pub in_config_mode: bool,
    pub keepalive_interval_secs: u16,
    pub keepalive_max_idle_mins: u32,
    pub keepalive_paused_idle: bool,
    pub exited: bool,
    pub exit_code: Option<i32>,
}

/// Live terminal event pushed to the presentation layer (e.g. Tauri webview).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum TerminalEvent {
    #[serde(rename_all = "camelCase")]
    Output { session_id: String, data: String },
    #[serde(rename_all = "camelCase")]
    Status {
        session_id: String,
        exited: bool,
        exit_code: Option<i32>,
        in_config_mode: bool,
        keepalive_active: bool,
        keepalive_paused_idle: bool,
        idle_secs: u64,
    },
    #[serde(rename_all = "camelCase")]
    AiUpdate {
        session_id: String,
        run_id: String,
        kind: AiUpdateKind,
        summary: Option<String>,
        command: Option<String>,
        output: Option<String>,
        suggestions: Vec<ClassifiedCommandSuggestion>,
        step_number: Option<u8>,
        error: Option<String>,
    },
}

/// Stage of an assistant run emitted over [`TerminalEvent::AiUpdate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AiUpdateKind {
    Thinking,
    StepAuto,
    Suggestions,
    Done,
    Error,
}

/// Parameters for opening a new interactive terminal session.
#[derive(Debug, Clone)]
pub struct OpenTerminalRequest {
    pub title: String,
    pub kind: TerminalTargetKind,
    pub connection_id: Option<Uuid>,
    pub host_label: Option<String>,
    pub spec: LaunchSpec,
    pub cols: u16,
    pub rows: u16,
    pub policy: AiExecutionPolicy,
    pub device_profile: DeviceProfile,
    pub keepalive: PtyKeepaliveConfig,
    /// Optional working directory for local shells.
    pub cwd: Option<String>,
}

/// Callback receiving asynchronous terminal events.
pub type TerminalEventSink = Arc<dyn Fn(TerminalEvent) + Send + Sync>;

struct CleanContextBuffer {
    cleaner: VtCleaner,
    lines: VecDeque<String>,
    total_bytes: usize,
    last_prompt_line: String,
    in_config_mode: bool,
    output_seq: u64,
    last_output_at: Instant,
    /// Live capture slice used during `execute_command_and_capture`.
    capture_active: bool,
    capture_buf: String,
}

impl CleanContextBuffer {
    fn new(cols: u16, rows: u16) -> Self {
        Self {
            cleaner: VtCleaner::with_size(usize::from(cols.max(80)), usize::from(rows.max(24)))
                .with_streaming(true),
            lines: VecDeque::new(),
            total_bytes: 0,
            last_prompt_line: String::new(),
            in_config_mode: false,
            output_seq: 0,
            last_output_at: Instant::now(),
            capture_active: false,
            capture_buf: String::new(),
        }
    }

    fn ingest(&mut self, bytes: &[u8], block_config_prompts: bool) -> bool {
        let prev_config_mode = self.in_config_mode;
        let mut new_lines = Vec::new();
        self.cleaner.process(bytes, &mut new_lines);
        self.cleaner.release_line_refs();
        for line in new_lines {
            let line_len = line.len() + 1;
            if block_config_prompts {
                self.update_sticky_config_mode(&line);
            }
            if self.capture_active && self.capture_buf.len() < MAX_CAPTURE_BYTES {
                if !self.capture_buf.is_empty() {
                    self.capture_buf.push('\n');
                }
                self.capture_buf.push_str(&line);
            }
            self.lines.push_back(line);
            self.total_bytes += line_len;
            while self.lines.len() > MAX_CLEAN_LINES || self.total_bytes > MAX_CLEAN_BYTES {
                if let Some(dropped) = self.lines.pop_front() {
                    self.total_bytes = self.total_bytes.saturating_sub(dropped.len() + 1);
                } else {
                    break;
                }
            }
        }
        let current = self.cleaner.current_line();
        if !current.trim().is_empty() {
            self.last_prompt_line = current.clone();
            if block_config_prompts {
                self.update_sticky_config_mode(&current);
            }
        }
        if !block_config_prompts {
            self.in_config_mode = false;
        }
        self.output_seq = self.output_seq.wrapping_add(1);
        self.last_output_at = Instant::now();
        self.in_config_mode != prev_config_mode
    }

    fn update_sticky_config_mode(&mut self, line: &str) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        if SshCommandGuard::is_config_mode_prompt(trimmed) {
            self.in_config_mode = true;
        } else if self.in_config_mode && SshCommandGuard::is_operational_non_config_prompt(trimmed)
        {
            self.in_config_mode = false;
        }
    }

    fn snapshot_context(&self) -> String {
        let mut out = String::new();
        for line in &self.lines {
            out.push_str(line);
            out.push('\n');
        }
        if !self.last_prompt_line.trim().is_empty() {
            out.push_str(&self.last_prompt_line);
        }
        out
    }

    fn start_capture(&mut self) {
        self.capture_active = true;
        self.capture_buf.clear();
    }

    fn finish_capture(&mut self) -> String {
        self.capture_active = false;
        let mut result = std::mem::take(&mut self.capture_buf);
        if !self.last_prompt_line.trim().is_empty() && result.len() < MAX_CAPTURE_BYTES {
            if !result.is_empty() {
                result.push('\n');
            }
            result.push_str(&self.last_prompt_line);
        }
        result
    }
}

struct LivePtySession {
    id: String,
    title: String,
    kind: TerminalTargetKind,
    connection_id: Option<Uuid>,
    host_label: Option<String>,
    policy: Mutex<AiExecutionPolicy>,
    device_profile: Mutex<DeviceProfile>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    child_kill: Mutex<Option<Box<dyn ChildKiller + Send + Sync>>>,
    stop_flag: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    exit_code: Arc<Mutex<Option<i32>>>,
    started_at: Instant,
    last_user_activity_secs: Arc<AtomicU64>,
    keepalive: PtyKeepaliveConfig,
    keepalive_paused_idle: Arc<AtomicBool>,
    clean_buffer: Arc<Mutex<CleanContextBuffer>>,
}

impl LivePtySession {
    fn info(&self) -> TerminalSessionInfo {
        let policy = self
            .policy
            .lock()
            .map_or(AiExecutionPolicy::default(), |guard| *guard);
        let device_profile = self
            .device_profile
            .lock()
            .map_or(DeviceProfile::default(), |guard| *guard);
        let in_config_mode = self.clean_buffer.lock().is_ok_and(|buf| buf.in_config_mode);
        let exit_code = self.exit_code.lock().ok().and_then(|guard| *guard);
        TerminalSessionInfo {
            session_id: self.id.clone(),
            title: self.title.clone(),
            kind: self.kind,
            connection_id: self.connection_id.map(|id| id.to_string()),
            host_label: self.host_label.clone(),
            policy,
            device_profile,
            in_config_mode,
            keepalive_interval_secs: self.keepalive.interval_secs,
            keepalive_max_idle_mins: u32::try_from(self.keepalive.max_idle_secs / 60).unwrap_or(0),
            keepalive_paused_idle: self.keepalive_paused_idle.load(Ordering::Relaxed),
            exited: self.exited.load(Ordering::Relaxed),
            exit_code,
        }
    }

    fn write_bytes(&self, data: &[u8], user_initiated: bool) -> Result<(), String> {
        if self.exited.load(Ordering::Relaxed) {
            return Err("Terminal session has already exited".to_owned());
        }
        let mut writer = self
            .writer
            .lock()
            .map_err(|_| "terminal writer lock poisoned".to_owned())?;
        writer
            .write_all(data)
            .and_then(|()| writer.flush())
            .map_err(|error| format!("failed to write to terminal: {error}"))?;
        if user_initiated {
            self.last_user_activity_secs
                .store(self.started_at.elapsed().as_secs(), Ordering::Relaxed);
            self.keepalive_paused_idle.store(false, Ordering::Relaxed);
        }
        Ok(())
    }

    fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
        let cols = cols.clamp(20, 400);
        let rows = rows.clamp(5, 200);
        let master = self
            .master
            .lock()
            .map_err(|_| "terminal master lock poisoned".to_owned())?;
        master
            .resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|error| format!("failed to resize terminal: {error}"))
    }

    fn snapshot_clean_context(&self) -> (String, bool) {
        self.clean_buffer.lock().map_or_else(
            |_| (String::new(), false),
            |buf| (buf.snapshot_context(), buf.in_config_mode),
        )
    }

    fn execute_command_and_capture(
        &self,
        command: &str,
        cancel: &AtomicBool,
    ) -> Result<String, String> {
        {
            let mut buf = self
                .clean_buffer
                .lock()
                .map_err(|_| "terminal context buffer poisoned".to_owned())?;
            buf.start_capture();
        }
        let initial_seq = self.clean_buffer.lock().map_or(0, |buf| buf.output_seq);
        let payload = format!("{command}\r");
        self.write_bytes(payload.as_bytes(), false)?;

        let started = Instant::now();
        let mut saw_output = false;
        loop {
            if cancel.load(Ordering::Relaxed) || self.exited.load(Ordering::Relaxed) {
                break;
            }
            if started.elapsed() >= Duration::from_millis(CAPTURE_MAX_WAIT_MS) {
                break;
            }
            std::thread::sleep(Duration::from_millis(120));
            if let Ok(buf) = self.clean_buffer.lock() {
                if buf.output_seq != initial_seq {
                    saw_output = true;
                }
                if saw_output
                    && buf.last_output_at.elapsed() >= Duration::from_millis(CAPTURE_SETTLE_MS)
                {
                    break;
                }
                if buf.capture_buf.len() >= MAX_CAPTURE_BYTES {
                    break;
                }
            }
        }
        let captured = self
            .clean_buffer
            .lock()
            .map_or_else(|_| String::new(), |mut buf| buf.finish_capture());
        let mut redactor = SecretRedactor::new();
        Ok(redactor.redact_str(&captured))
    }
}

/// Manager owning all active interactive terminal sessions and AI assistant runs.
pub struct InteractiveTerminalManager {
    sessions: Mutex<BTreeMap<String, Arc<LivePtySession>>>,
    active_runs: Mutex<BTreeMap<String, Arc<AtomicBool>>>,
    sink: Mutex<Option<TerminalEventSink>>,
}

impl Default for InteractiveTerminalManager {
    fn default() -> Self {
        Self::new()
    }
}

impl InteractiveTerminalManager {
    /// Create a new empty manager.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(BTreeMap::new()),
            active_runs: Mutex::new(BTreeMap::new()),
            sink: Mutex::new(None),
        }
    }

    /// Register the presentation-layer event sink (e.g. Tauri `AppHandle::emit`).
    pub fn set_event_sink(&self, sink: TerminalEventSink) {
        if let Ok(mut guard) = self.sink.lock() {
            *guard = Some(sink);
        }
    }

    fn emit(&self, event: TerminalEvent) {
        if let Ok(guard) = self.sink.lock()
            && let Some(sink) = guard.as_ref()
        {
            sink(event);
        }
    }

    fn current_sink(&self) -> Option<TerminalEventSink> {
        self.sink.lock().ok().and_then(|guard| guard.clone())
    }

    /// Resolve the local interactive shell [`LaunchSpec`] safely without shell
    /// string interpolation.
    #[must_use]
    pub fn default_local_shell_spec() -> LaunchSpec {
        #[cfg(unix)]
        let program = std::env::var("SHELL")
            .ok()
            .filter(|shell| !shell.trim().is_empty() && Path::new(shell).is_file())
            .or_else(|| {
                ["/bin/bash", "/bin/zsh", "/bin/sh"]
                    .into_iter()
                    .find(|path| Path::new(path).is_file())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "/bin/sh".to_owned());

        #[cfg(windows)]
        let program = std::env::var("COMSPEC")
            .ok()
            .filter(|shell| !shell.trim().is_empty())
            .unwrap_or_else(|| "powershell.exe".to_owned());

        let mut env = BTreeMap::new();
        env.insert("TERM".to_owned(), "xterm-256color".to_owned());
        env.insert("COLORTERM".to_owned(), "truecolor".to_owned());
        LaunchSpec {
            program,
            args: Vec::new(),
            env,
        }
    }

    /// Spawn a new live PTY session (local shell or SSH connection).
    ///
    /// # Errors
    ///
    /// Returns an error if the session cap is reached, PTY allocation fails, or
    /// child spawning fails.
    pub fn open_session(
        &self,
        request: OpenTerminalRequest,
        mcp_settings: &McpSettings,
    ) -> Result<TerminalSessionInfo, String> {
        {
            let sessions = self
                .sessions
                .lock()
                .map_err(|_| "terminal session registry poisoned".to_owned())?;
            if sessions.len() >= MAX_CONCURRENT_SESSIONS {
                return Err(format!(
                    "Maximum of {MAX_CONCURRENT_SESSIONS} concurrent terminal tabs reached; close an unused tab first."
                ));
            }
        }

        let cols = request.cols.clamp(40, 400);
        let rows = request.rows.clamp(10, 200);
        let PtyPair { slave, master } = native_pty_system()
            .openpty(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|error| format!("cannot open PTY: {error}"))?;

        let mut cmd = CommandBuilder::new(&request.spec.program);
        cmd.args(&request.spec.args);
        if let Some(cwd) = &request.cwd
            && Path::new(cwd).is_dir()
        {
            cmd.cwd(cwd);
        }
        for (key, value) in &request.spec.env {
            cmd.env(key, value);
        }
        // Always scrub vault passphrase AFTER applying spec env.
        cmd.env_remove("PYLORA_VAULT_PASSPHRASE");
        cmd.env("TERM", "xterm-256color");

        let mut child = slave
            .spawn_command(cmd)
            .map_err(|error| format!("cannot spawn '{}': {error}", request.spec.program))?;
        drop(slave);

        let mut killer = child.clone_killer();
        let mut reader = match master.try_clone_reader() {
            Ok(reader) => reader,
            Err(error) => {
                let _ = killer.kill();
                let _ = child.wait();
                return Err(format!("cannot clone PTY reader: {error}"));
            }
        };
        let writer = match master.take_writer() {
            Ok(writer) => writer,
            Err(error) => {
                let _ = killer.kill();
                let _ = child.wait();
                return Err(format!("cannot take PTY writer: {error}"));
            }
        };

        let session_id = Uuid::new_v4().to_string();
        let started_at = Instant::now();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicBool::new(false));
        let exit_code = Arc::new(Mutex::new(None));
        let last_user_activity_secs = Arc::new(AtomicU64::new(0));
        let keepalive_paused_idle = Arc::new(AtomicBool::new(false));
        let clean_buffer = Arc::new(Mutex::new(CleanContextBuffer::new(cols, rows)));
        let writer_arc = Arc::new(Mutex::new(writer));

        let session = Arc::new(LivePtySession {
            id: session_id.clone(),
            title: request.title,
            kind: request.kind,
            connection_id: request.connection_id,
            host_label: request.host_label,
            policy: Mutex::new(request.policy),
            device_profile: Mutex::new(request.device_profile),
            writer: Arc::clone(&writer_arc),
            master: Arc::new(Mutex::new(master)),
            child_kill: Mutex::new(Some(killer)),
            stop_flag: Arc::clone(&stop_flag),
            exited: Arc::clone(&exited),
            exit_code: Arc::clone(&exit_code),
            started_at,
            last_user_activity_secs: Arc::clone(&last_user_activity_secs),
            keepalive: request.keepalive,
            keepalive_paused_idle: Arc::clone(&keepalive_paused_idle),
            clean_buffer: Arc::clone(&clean_buffer),
        });

        let info = session.info();
        {
            let mut sessions = self
                .sessions
                .lock()
                .map_err(|_| "terminal session registry poisoned".to_owned())?;
            sessions.insert(session_id.clone(), Arc::clone(&session));
        }

        // Spawn reader + child waiter thread.
        let sink = self.current_sink();
        let reader_session_id = session_id.clone();
        let reader_clean = Arc::clone(&clean_buffer);
        let reader_exited = Arc::clone(&exited);
        let reader_exit_code = Arc::clone(&exit_code);
        let reader_stop = Arc::clone(&stop_flag);
        let reader_paused = Arc::clone(&keepalive_paused_idle);
        let reader_last_activity = Arc::clone(&last_user_activity_secs);
        let reader_keepalive = request.keepalive;
        let block_config_prompts = mcp_settings.network_filters.block_config_prompts;
        std::thread::spawn(move || {
            let mut buf = [0_u8; 4096];
            let mut utf8_pending: Vec<u8> = Vec::with_capacity(8);
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let chunk = &buf[..n];
                        let config_changed = reader_clean
                            .lock()
                            .is_ok_and(|mut clean| clean.ingest(chunk, block_config_prompts));
                        let text = decode_streaming_utf8(&mut utf8_pending, chunk, false);
                        if let Some(sink) = &sink {
                            if !text.is_empty() {
                                sink(TerminalEvent::Output {
                                    session_id: reader_session_id.clone(),
                                    data: text,
                                });
                            }
                            if config_changed {
                                let in_config_mode =
                                    reader_clean.lock().is_ok_and(|clean| clean.in_config_mode);
                                let idle = started_at
                                    .elapsed()
                                    .as_secs()
                                    .saturating_sub(reader_last_activity.load(Ordering::Relaxed));
                                sink(TerminalEvent::Status {
                                    session_id: reader_session_id.clone(),
                                    exited: false,
                                    exit_code: None,
                                    in_config_mode,
                                    keepalive_active: reader_keepalive.interval_secs > 0,
                                    keepalive_paused_idle: reader_paused.load(Ordering::Relaxed),
                                    idle_secs: idle,
                                });
                            }
                        }
                    }
                }
            }
            if !utf8_pending.is_empty()
                && let Some(sink) = &sink
            {
                let tail = decode_streaming_utf8(&mut utf8_pending, &[], true);
                if !tail.is_empty() {
                    sink(TerminalEvent::Output {
                        session_id: reader_session_id.clone(),
                        data: tail,
                    });
                }
            }
            let code = child
                .wait()
                .ok()
                .and_then(|status| i32::try_from(status.exit_code()).ok());
            reader_stop.store(true, Ordering::Relaxed);
            reader_exited.store(true, Ordering::Relaxed);
            if let Ok(mut guard) = reader_exit_code.lock() {
                *guard = code;
            }
            if let Some(sink) = &sink {
                let in_config_mode = reader_clean.lock().is_ok_and(|clean| clean.in_config_mode);
                sink(TerminalEvent::Status {
                    session_id: reader_session_id,
                    exited: true,
                    exit_code: code,
                    in_config_mode,
                    keepalive_active: false,
                    keepalive_paused_idle: false,
                    idle_secs: 0,
                });
            }
        });

        // Spawn PTY anti-idle keep-alive monitor if enabled (for Cisco/Huawei switches etc.).
        if request.keepalive.interval_secs > 0 {
            let ka_writer = Arc::clone(&writer_arc);
            let ka_stop = Arc::clone(&stop_flag);
            let ka_exited = Arc::clone(&exited);
            let ka_last_activity = Arc::clone(&last_user_activity_secs);
            let ka_paused = Arc::clone(&keepalive_paused_idle);
            let ka_clean = Arc::clone(&clean_buffer);
            let ka_sink = self.current_sink();
            let ka_session_id = session_id;
            let ka_config = request.keepalive;
            std::thread::spawn(move || {
                let mut last_send_secs = 0_u64;
                let mut last_reported_paused = false;
                while !ka_stop.load(Ordering::Relaxed) && !ka_exited.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(500));
                    if ka_stop.load(Ordering::Relaxed) || ka_exited.load(Ordering::Relaxed) {
                        break;
                    }
                    let now_secs = started_at.elapsed().as_secs();
                    let idle_secs =
                        now_secs.saturating_sub(ka_last_activity.load(Ordering::Relaxed));
                    let paused =
                        ka_config.max_idle_secs > 0 && idle_secs >= ka_config.max_idle_secs;
                    ka_paused.store(paused, Ordering::Relaxed);
                    if paused != last_reported_paused {
                        last_reported_paused = paused;
                        if let Some(sink) = &ka_sink {
                            let in_config_mode =
                                ka_clean.lock().is_ok_and(|clean| clean.in_config_mode);
                            sink(TerminalEvent::Status {
                                session_id: ka_session_id.clone(),
                                exited: false,
                                exit_code: None,
                                in_config_mode,
                                keepalive_active: true,
                                keepalive_paused_idle: paused,
                                idle_secs,
                            });
                        }
                    }
                    let since_last = now_secs.saturating_sub(last_send_secs);
                    if should_send_keepalive(idle_secs, since_last, ka_config) {
                        let write_ok = ka_writer.lock().is_ok_and(|mut w| {
                            w.write_all(&[0x00]).and_then(|()| w.flush()).is_ok()
                        });
                        if !write_ok {
                            break;
                        }
                        last_send_secs = now_secs;
                    }
                }
            });
        }

        Ok(info)
    }

    /// List all open terminal sessions.
    #[must_use]
    pub fn list_sessions(&self) -> Vec<TerminalSessionInfo> {
        self.sessions.lock().map_or_else(
            |_| Vec::new(),
            |map| map.values().map(|s| s.info()).collect(),
        )
    }

    /// Write raw UTF-8 input to a terminal session (user keystrokes, Autofill, or Approve & Run).
    ///
    /// # Errors
    ///
    /// Returns an error if the session does not exist or has exited.
    pub fn write_input(&self, session_id: &str, data: &str) -> Result<(), String> {
        let session = self.get_session(session_id)?;
        session.write_bytes(data.as_bytes(), true)
    }

    /// Resize a terminal session's PTY dimensions.
    ///
    /// # Errors
    ///
    /// Returns an error if the session does not exist or resize fails.
    pub fn resize_session(&self, session_id: &str, cols: u16, rows: u16) -> Result<(), String> {
        let session = self.get_session(session_id)?;
        session.resize(cols, rows)
    }

    /// Update per-session runtime policy and/or device profile.
    ///
    /// # Errors
    ///
    /// Returns an error if the session does not exist.
    pub fn update_session_policy(
        &self,
        session_id: &str,
        policy: AiExecutionPolicy,
        device_profile: DeviceProfile,
    ) -> Result<TerminalSessionInfo, String> {
        let session = self.get_session(session_id)?;
        if let Ok(mut guard) = session.policy.lock() {
            *guard = policy;
        }
        if let Ok(mut guard) = session.device_profile.lock() {
            *guard = device_profile;
        }
        Ok(session.info())
    }

    /// Close a terminal session, killing its child process and cancelling any active AI run.
    pub fn close_session(&self, session_id: &str) {
        self.cancel_ai_run(session_id);
        let removed = self
            .sessions
            .lock()
            .ok()
            .and_then(|mut map| map.remove(session_id));
        if let Some(session) = removed {
            session.stop_flag.store(true, Ordering::Relaxed);
            if let Ok(mut killer) = session.child_kill.lock()
                && let Some(mut killer) = killer.take()
            {
                let _ = killer.kill();
            }
        }
    }

    /// Cancel an active AI assistant run on `session_id`, if any.
    pub fn cancel_ai_run(&self, session_id: &str) {
        if let Ok(mut runs) = self.active_runs.lock()
            && let Some(flag) = runs.remove(session_id)
        {
            flag.store(true, Ordering::Relaxed);
        }
    }

    /// Run an AI assistant prompt against a live session, performing bounded
    /// automatic read-only exploration when the active policy permits it, then
    /// emitting classified command approval cards (`Autofill` / `Approve & Run` / `Skip`).
    ///
    /// Returns the `run_id` immediately; progress streams via [`TerminalEvent::AiUpdate`].
    ///
    /// # Errors
    ///
    /// Returns an error if the prompt is empty or the session is missing/exited.
    pub fn start_ai_prompt(
        self: &Arc<Self>,
        session_id: &str,
        prompt: String,
        include_context: bool,
        ai_settings: AiTerminalSettings,
        mcp_settings: McpSettings,
    ) -> Result<String, String> {
        let prompt = prompt.trim().to_owned();
        if prompt.is_empty() {
            return Err("Enter a prompt for the AI assistant".to_owned());
        }
        let session = self.get_session(session_id)?;
        if session.exited.load(Ordering::Relaxed) {
            return Err("Terminal session has exited".to_owned());
        }

        // Cancel any prior run on this session before starting a new one.
        self.cancel_ai_run(session_id);
        let cancel = Arc::new(AtomicBool::new(false));
        if let Ok(mut runs) = self.active_runs.lock() {
            runs.insert(session_id.to_owned(), Arc::clone(&cancel));
        }

        let run_id = Uuid::new_v4().to_string();
        let manager = Arc::clone(self);
        let session_id_owned = session_id.to_owned();
        let run_id_clone = run_id.clone();

        std::thread::spawn(move || {
            manager.execute_ai_loop(
                &session_id_owned,
                &run_id_clone,
                &session,
                &prompt,
                include_context,
                &ai_settings,
                &mcp_settings,
                &cancel,
            );
            if let Ok(mut runs) = manager.active_runs.lock() {
                runs.remove(&session_id_owned);
            }
        });

        Ok(run_id)
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_ai_loop(
        &self,
        session_id: &str,
        run_id: &str,
        session: &Arc<LivePtySession>,
        prompt: &str,
        include_context: bool,
        ai_settings: &AiTerminalSettings,
        mcp_settings: &McpSettings,
        cancel: &Arc<AtomicBool>,
    ) {
        let max_steps = ai_settings.max_auto_steps.clamp(1, 15);
        let mut previous_steps: Vec<AiStepRecord> = Vec::new();
        let target_kind = match session.kind {
            TerminalTargetKind::Local => "local shell",
            TerminalTargetKind::Ssh => "SSH remote session",
        };
        let target_label = session.host_label.as_deref().unwrap_or(&session.title);

        for step in 0..=max_steps {
            if cancel.load(Ordering::Relaxed) {
                self.emit(TerminalEvent::AiUpdate {
                    session_id: session_id.to_owned(),
                    run_id: run_id.to_owned(),
                    kind: AiUpdateKind::Error,
                    summary: None,
                    command: None,
                    output: None,
                    suggestions: Vec::new(),
                    step_number: None,
                    error: Some("Stopped by operator".to_owned()),
                });
                return;
            }

            let policy = session
                .policy
                .lock()
                .map_or(ai_settings.default_policy, |g| *g);
            let device_profile = session
                .device_profile
                .lock()
                .map_or(DeviceProfile::Auto, |g| *g);
            let (clean_context, in_config_mode) = session.snapshot_clean_context();

            self.emit(TerminalEvent::AiUpdate {
                session_id: session_id.to_owned(),
                run_id: run_id.to_owned(),
                kind: AiUpdateKind::Thinking,
                summary: Some(if step == 0 {
                    format!("Consulting {}…", ai_settings.provider.label())
                } else {
                    format!("Analysing step {step} output…")
                }),
                command: None,
                output: None,
                suggestions: Vec::new(),
                step_number: (step > 0).then_some(step),
                error: None,
            });

            let system_prompt = build_system_prompt(
                target_label,
                target_kind,
                device_profile,
                policy,
                in_config_mode,
            );
            let user_prompt = build_redacted_user_prompt(
                prompt,
                include_context.then_some(clean_context.as_str()),
                &previous_steps,
            );

            let invocation = match build_provider_invocation(
                ai_settings.provider,
                ai_settings.binary_override.as_deref(),
                ai_settings.model.as_deref(),
                ai_settings.thinking.as_deref(),
                &system_prompt,
                &user_prompt,
            ) {
                Ok(inv) => inv,
                Err(error) => {
                    self.emit(TerminalEvent::AiUpdate {
                        session_id: session_id.to_owned(),
                        run_id: run_id.to_owned(),
                        kind: AiUpdateKind::Error,
                        summary: None,
                        command: None,
                        output: None,
                        suggestions: Vec::new(),
                        step_number: None,
                        error: Some(error),
                    });
                    return;
                }
            };

            let raw_output =
                match run_provider_invocation(&invocation, None, Some(Arc::clone(cancel))) {
                    Ok(output) => output,
                    Err(error) => {
                        self.emit(TerminalEvent::AiUpdate {
                            session_id: session_id.to_owned(),
                            run_id: run_id.to_owned(),
                            kind: AiUpdateKind::Error,
                            summary: None,
                            command: None,
                            output: None,
                            suggestions: Vec::new(),
                            step_number: None,
                            error: Some(error),
                        });
                        return;
                    }
                };

            let parsed = parse_ai_response(&raw_output);
            let classified: Vec<ClassifiedCommandSuggestion> = parsed
                .commands
                .into_iter()
                .map(|raw| {
                    let classification = classify_ai_command(
                        &raw.command,
                        policy,
                        device_profile,
                        mcp_settings,
                        in_config_mode,
                    );
                    ClassifiedCommandSuggestion {
                        command: raw.command,
                        explanation: raw.explanation,
                        verdict: classification.verdict,
                        auto_runnable: classification.auto_runnable,
                        guard_reason: classification.reason,
                    }
                })
                .collect();

            if classified.is_empty() {
                self.emit(TerminalEvent::AiUpdate {
                    session_id: session_id.to_owned(),
                    run_id: run_id.to_owned(),
                    kind: AiUpdateKind::Done,
                    summary: Some(parsed.summary),
                    command: None,
                    output: None,
                    suggestions: Vec::new(),
                    step_number: None,
                    error: None,
                });
                return;
            }

            // Can we automatically run the first command as part of bounded exploration?
            let first = &classified[0];
            let can_auto_run = step < max_steps
                && !in_config_mode
                && first.auto_runnable
                && first.verdict != CommandGuardVerdict::BlockedByDenyList
                && (classified.len() == 1 || classified.iter().all(|c| c.auto_runnable));

            if can_auto_run {
                let command_to_run = first.command.clone();
                match session.execute_command_and_capture(&command_to_run, cancel) {
                    Ok(captured_output) => {
                        let step_num = step + 1;
                        self.emit(TerminalEvent::AiUpdate {
                            session_id: session_id.to_owned(),
                            run_id: run_id.to_owned(),
                            kind: AiUpdateKind::StepAuto,
                            summary: Some(parsed.summary),
                            command: Some(command_to_run.clone()),
                            output: Some(captured_output.clone()),
                            suggestions: Vec::new(),
                            step_number: Some(step_num),
                            error: None,
                        });
                        previous_steps.push(AiStepRecord {
                            command: command_to_run,
                            output: captured_output,
                        });
                        continue;
                    }
                    Err(error) => {
                        self.emit(TerminalEvent::AiUpdate {
                            session_id: session_id.to_owned(),
                            run_id: run_id.to_owned(),
                            kind: AiUpdateKind::Error,
                            summary: None,
                            command: None,
                            output: None,
                            suggestions: Vec::new(),
                            step_number: None,
                            error: Some(error),
                        });
                        return;
                    }
                }
            }

            // Otherwise pause and surface interactive approval cards to the operator.
            self.emit(TerminalEvent::AiUpdate {
                session_id: session_id.to_owned(),
                run_id: run_id.to_owned(),
                kind: AiUpdateKind::Suggestions,
                summary: Some(parsed.summary),
                command: None,
                output: None,
                suggestions: classified,
                step_number: None,
                error: None,
            });
            return;
        }
    }

    fn get_session(&self, session_id: &str) -> Result<Arc<LivePtySession>, String> {
        self.sessions
            .lock()
            .map_err(|_| "terminal session registry poisoned".to_owned())?
            .get(session_id)
            .cloned()
            .ok_or_else(|| format!("terminal session '{session_id}' not found"))
    }
}

/// Incrementally decode PTY output chunks into UTF-8 without corrupting
/// multibyte characters (e.g. box-drawing glyphs or emoji) split across read
/// boundaries. Incomplete trailing bytes are retained in `pending` until the
/// next chunk arrives or `flush_incomplete` is true at EOF.
fn decode_streaming_utf8(pending: &mut Vec<u8>, chunk: &[u8], flush_incomplete: bool) -> String {
    if pending.is_empty() && !flush_incomplete {
        match std::str::from_utf8(chunk) {
            Ok(valid) => return valid.to_owned(),
            Err(err) if err.error_len().is_none() => {
                let valid = &chunk[..err.valid_up_to()];
                pending.extend_from_slice(&chunk[err.valid_up_to()..]);
                return String::from_utf8_lossy(valid).into_owned();
            }
            Err(_) => {}
        }
    }

    pending.extend_from_slice(chunk);
    let mut out = String::with_capacity(pending.len());
    let mut offset = 0;
    while offset < pending.len() {
        match std::str::from_utf8(&pending[offset..]) {
            Ok(valid) => {
                out.push_str(valid);
                offset = pending.len();
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0 {
                    if let Ok(valid) = std::str::from_utf8(&pending[offset..offset + valid_len]) {
                        out.push_str(valid);
                    }
                    offset += valid_len;
                }
                if let Some(bad_len) = err.error_len() {
                    out.push('\u{FFFD}');
                    offset += bad_len;
                } else {
                    // Incomplete multibyte sequence at the end of the buffer.
                    if flush_incomplete {
                        out.push('\u{FFFD}');
                        offset = pending.len();
                    }
                    break;
                }
            }
        }
    }
    if offset > 0 {
        pending.drain(..offset);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_utf8_decoder_preserves_multibyte_chars_across_chunks() {
        let mut pending = Vec::new();
        // '─' (U+2500) is [0xE2, 0x94, 0x80]; split across two chunks.
        let part1 = decode_streaming_utf8(&mut pending, b"ok \xE2\x94", false);
        assert_eq!(part1, "ok ");
        assert_eq!(pending, b"\xE2\x94");
        let part2 = decode_streaming_utf8(&mut pending, b"\x80 done", false);
        assert_eq!(part2, "─ done");
        assert!(pending.is_empty());
        // Invalid byte still produces replacement char without stalling.
        let bad = decode_streaming_utf8(&mut pending, b"a\xFFb", false);
        assert_eq!(bad, "a\u{FFFD}b");
        assert!(pending.is_empty());
    }

    #[test]
    fn clean_context_buffer_tracks_live_config_mode_prompts() {
        let mut buf = CleanContextBuffer::new(80, 24);
        assert!(!buf.in_config_mode);
        let flipped = buf.ingest(b"core-sw-01(config-if)# ", true);
        assert!(flipped);
        assert!(buf.in_config_mode);
        // Pager output must NOT disarm config mode.
        let pager_flipped = buf.ingest(b"\r\n--More-- ", true);
        assert!(!pager_flipped);
        assert!(buf.in_config_mode);
        let flipped_back = buf.ingest(b"\r\ncore-sw-01# ", true);
        assert!(flipped_back);
        assert!(!buf.in_config_mode);

        // Junos `[edit]\r\nuser@router# ` stays latched until `user@router> `.
        assert!(buf.ingest(b"\r\n[edit]\r\nuser@router# ", true));
        assert!(buf.in_config_mode);
        assert!(buf.ingest(b"\r\nuser@router> ", true));
        assert!(!buf.in_config_mode);
    }

    #[test]
    fn local_shell_spec_sets_portable_term_without_shell_interpolation() {
        let spec = InteractiveTerminalManager::default_local_shell_spec();
        assert!(!spec.program.is_empty());
        assert_eq!(
            spec.env.get("TERM").map(String::as_str),
            Some("xterm-256color")
        );
    }
}
