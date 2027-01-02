//! Interactive recorder: run a child inside a real PTY and stream its output
//! into the session log writer.
//!
//! The child owns a genuine pseudo-terminal (`forkpty`-style POSIX PTY or
//! Windows ConPTY), so it behaves exactly as it would in the user's terminal —
//! `ssh` prompts for a password, `top` redraws in place, and programs correctly
//! detect a TTY on stdout. The bytes the PTY produces are written verbatim to
//! the `.raw` artifact and re-rendered into the clean `.log` transcript, and are
//! optionally echoed to this process's stdout so the external terminal renders
//! them natively.

use std::collections::BTreeMap;
use std::io::{IsTerminal, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::process::{Command, Stdio};

use portable_pty::{CommandBuilder, PtyPair, PtySize, native_pty_system};

use crate::{LoggingError, SessionLogPaths, SessionLogWriter};

/// Width used when the caller does not know the terminal size.
const DEFAULT_COLS: u16 = 80;
/// Height used when the caller does not know the terminal size.
const DEFAULT_ROWS: u16 = 24;

/// Anti-idle NUL-byte keep-alive configuration for a recorded PTY.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PtyKeepaliveConfig {
    /// Seconds between PTY anti-idle NUL (`0x00`) bytes (`0` disables).
    pub interval_secs: u16,
    /// Stop sending anti-idle bytes after this many idle seconds without
    /// operator stdin activity (`0` means no idle cap).
    pub max_idle_secs: u64,
}

/// Whether an anti-idle NUL byte is due, given elapsed activity and send times.
#[must_use]
pub fn should_send_keepalive(
    idle_secs: u64,
    since_last_send_secs: u64,
    config: PtyKeepaliveConfig,
) -> bool {
    config.interval_secs > 0
        && since_last_send_secs >= u64::from(config.interval_secs)
        && (config.max_idle_secs == 0 || idle_secs < config.max_idle_secs)
}

/// A command to run under a recorded PTY.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyRecordConfig {
    /// Executable to spawn; never passed through a shell.
    pub program: String,
    /// Arguments handed to `program` one `argv` entry at a time.
    pub args: Vec<String>,
    /// Initial PTY width in columns (`0` means [`DEFAULT_COLS`]).
    pub cols: u16,
    /// Initial PTY height in rows (`0` means [`DEFAULT_ROWS`]).
    pub rows: u16,
    /// Extra environment for the child only (e.g. a one-shot `SSH_ASKPASS`
    /// handoff). Never carries a secret: the handoff holds a socket path and a
    /// one-time token, and the password stays in memory.
    pub extra_env: BTreeMap<String, String>,
    /// PTY anti-idle keep-alive settings.
    pub keepalive: PtyKeepaliveConfig,
}

/// What the user chose after a session ended and its output stayed on screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostSessionAction {
    /// Run the command again (Enter).
    Reconnect,
    /// Close the terminal tab (Esc, Ctrl+C, Ctrl+D, `q`, EOF, or a non-TTY).
    Close,
}

/// Result of one recorded PTY session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyRecordOutcome {
    /// Exit code reported by the child.
    pub exit_code: u32,
    /// Artifacts written for this session.
    pub paths: SessionLogPaths,
}

/// Run `config` inside a PTY, streaming every byte into `writer`.
///
/// When `forward_to_stdout` is set and stdin is an interactive terminal, the
/// PTY output is echoed to stdout and this terminal's stdin is piped back into
/// the PTY, so the user drives the recorded program directly. Set it to `false`
/// for non-interactive or headless runs: stdin is then never touched.
///
/// # Errors
///
/// Returns [`LoggingError::Pty`] when the PTY cannot be created or the child
/// cannot be spawned, [`LoggingError::Io`] when the PTY or stdout cannot be
/// read from or written to, and any [`LoggingError`] surfaced by `writer`.
/// Map a host `TERM` to the portable value a recorded child should use, or
/// `None` when the host value is already portable.
fn normalize_term(term: Option<&str>) -> Option<&'static str> {
    match term {
        Some(t)
            if !t.is_empty()
                && t != "dumb"
                && t != "xterm-ghostty"
                && t != "xterm-kitty"
                && t != "wezterm"
                && !t.starts_with("foot") =>
        {
            None
        }
        _ => Some("xterm-256color"),
    }
}

pub fn run_pty_recorded(
    config: &PtyRecordConfig,
    writer: SessionLogWriter,
    forward_to_stdout: bool,
) -> Result<PtyRecordOutcome, LoggingError> {
    let (exit_code, paths) = run_pty_internal(config, Some(writer), forward_to_stdout)?;
    let paths = paths.ok_or_else(|| LoggingError::Pty("session log paths missing".to_owned()))?;
    Ok(PtyRecordOutcome { exit_code, paths })
}

/// Run `config` inside a PTY with no session log writer, forwarding it to this
/// terminal so anti-idle keep-alive works even when logging is disabled.
///
/// # Errors
///
/// Returns [`LoggingError::Pty`] when the PTY cannot be created or the child
/// cannot be spawned, or [`LoggingError::Io`] when the PTY or stdout cannot be
/// read from or written to.
pub fn run_pty_passthrough(config: &PtyRecordConfig) -> Result<u32, LoggingError> {
    run_pty_internal(config, None, true).map(|(exit_code, _)| exit_code)
}

fn run_pty_internal(
    config: &PtyRecordConfig,
    mut writer: Option<SessionLogWriter>,
    forward_to_stdout: bool,
) -> Result<(u32, Option<SessionLogPaths>), LoggingError> {
    let size = PtySize {
        rows: if config.rows == 0 {
            DEFAULT_ROWS
        } else {
            config.rows
        },
        cols: if config.cols == 0 {
            DEFAULT_COLS
        } else {
            config.cols
        },
        pixel_width: 0,
        pixel_height: 0,
    };

    let PtyPair { slave, master } = native_pty_system()
        .openpty(size)
        .map_err(|error| LoggingError::Pty(error.to_string()))?;

    // argv only: a program plus arguments, never a shell command line.
    let mut command = CommandBuilder::new(&config.program);
    command.args(&config.args);
    // Applied to the recorded child only, never to this process.
    for (key, value) in &config.extra_env {
        command.env(key, value);
    }
    // Never leak the vault passphrase into recorded child processes, and
    // scrub it after `extra_env` so extra_env cannot re-introduce it.
    command.env_remove("PYLORA_VAULT_PASSPHRASE");
    // Ghostty's single-instance daemon sets `TERM=xterm-ghostty` on spawned
    // tabs, which remote servers often lack terminfo for. Normalize to the
    // portable `xterm-256color` inside the recorded PTY.
    let current_term = std::env::var("TERM").ok();
    if let Some(portable) = normalize_term(current_term.as_deref()) {
        command.env("TERM", portable);
    }

    let mut child = slave
        .spawn_command(command)
        .map_err(|error| LoggingError::Pty(error.to_string()))?;
    // Drop the parent's slave handle so the master reports EOF once the child
    // (and any process it left behind) closes its end.
    drop(slave);

    let mut reader = master
        .try_clone_reader()
        .map_err(|error| LoggingError::Pty(error.to_string()))?;

    let interactive = forward_to_stdout && std::io::stdin().is_terminal();
    // The outer terminal must be raw before stdin is handed to the PTY, so Tab,
    // arrow keys, and Ctrl+C reach the child instead of being line-buffered or
    // swallowed by local echo and signal generation.
    #[cfg(unix)]
    let raw_guard = if interactive {
        RawModeGuard::enter()
    } else {
        None
    };

    let session_start = Instant::now();
    let last_user_activity_secs = Arc::new(AtomicU64::new(0));
    let mut keepalive = None;
    if interactive || config.keepalive.interval_secs > 0 {
        let pty_writer = master
            .take_writer()
            .map_err(|error| LoggingError::Pty(error.to_string()))?;
        let pty_writer: Arc<Mutex<Box<dyn Write + Send>>> = Arc::new(Mutex::new(pty_writer));
        if interactive {
            spawn_stdin_forwarder(
                Arc::clone(&pty_writer),
                Arc::clone(&last_user_activity_secs),
                session_start,
            );
        }
        if config.keepalive.interval_secs > 0 {
            keepalive = Some(spawn_keepalive(
                Arc::clone(&pty_writer),
                Arc::clone(&last_user_activity_secs),
                session_start,
                config.keepalive,
            ));
        }
    }

    let master = Arc::new(Mutex::new(master));
    #[cfg(unix)]
    let resize_monitor = if interactive {
        spawn_resize_monitor(Arc::clone(&master), size.cols, size.rows)
    } else {
        None
    };

    let mut stdout = std::io::stdout();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        if let Some(writer) = writer.as_mut() {
            writer.write_chunk(chunk)?;
        }
        if forward_to_stdout {
            stdout.write_all(chunk)?;
            stdout.flush()?;
        }
    }

    if let Some((stop, handle)) = keepalive {
        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
    }
    let status = child.wait()?;
    // Stop the resize monitor and restore the user's terminal first.
    #[cfg(unix)]
    if let Some((stop_signal, handle)) = resize_monitor {
        let (lock, condvar) = &*stop_signal;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            condvar.notify_all();
        }
        let _ = handle.join();
    }
    #[cfg(unix)]
    drop(raw_guard);
    drop(master);

    // Record the child's exit code in the session's `meta.json`; a code that
    // does not fit `i32` stays unknown instead of being truncated.
    let exit_code = i32::try_from(status.exit_code()).ok();
    let paths = match writer {
        Some(writer) => {
            let summary = writer.finish_with_exit_code(exit_code)?;
            Some(SessionLogPaths {
                raw_path: summary.raw_path,
                clean_path: summary.clean_path,
                cast_path: summary.cast_path,
            })
        }
        None => None,
    };
    Ok((status.exit_code(), paths))
}

#[cfg(unix)]
type ResizeStopSignal = Arc<(Mutex<bool>, std::sync::Condvar)>;

/// Spawn a background monitor that checks the outer terminal size and
/// propagates changes to the recorded PTY via `MasterPty::resize`.
///
/// Uses the safe `stty size` query (no `unsafe` / `TIOCGWINSZ` FFI) with a
/// `Condvar` wait so the thread stays asleep at low frequency (400 ms) and
/// wakes instantaneously when the session finishes.
#[cfg(unix)]
fn spawn_resize_monitor(
    master: Arc<Mutex<Box<dyn portable_pty::MasterPty + Send>>>,
    initial_cols: u16,
    initial_rows: u16,
) -> Option<(ResizeStopSignal, std::thread::JoinHandle<()>)> {
    let stop_signal = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let monitor_stop = Arc::clone(&stop_signal);
    let handle = std::thread::spawn(move || {
        let mut last = (initial_cols, initial_rows);
        let (lock, condvar) = &*monitor_stop;
        let Ok(mut stopped) = lock.lock() else {
            return;
        };
        while !*stopped {
            drop(stopped);
            if let Some((cols, rows)) = query_terminal_size()
                && (cols, rows) != last
            {
                last = (cols, rows);
                let new_size = PtySize {
                    rows,
                    cols,
                    pixel_width: 0,
                    pixel_height: 0,
                };
                let resized = match master.lock() {
                    Ok(guard) => guard.resize(new_size).is_ok(),
                    Err(_) => false,
                };
                if !resized {
                    break;
                }
            }
            let Ok(guard) = lock.lock() else {
                break;
            };
            if *guard {
                break;
            }
            let Ok((next_guard, _)) =
                condvar.wait_timeout(guard, std::time::Duration::from_millis(400))
            else {
                break;
            };
            stopped = next_guard;
        }
    });
    Some((stop_signal, handle))
}

/// Wait for a single key after a session ended and map it onto an action.
///
/// Enter reconnects; Esc, Ctrl+C, Ctrl+D and `q` close. Every other key is
/// ignored and the wait continues. A stdin that is not a terminal (or that
/// reaches EOF) always closes, so a headless or piped invocation can never
/// hang here. The exact prior terminal settings are restored before this
/// function returns, whatever key was pressed.
pub fn read_post_session_key() -> PostSessionAction {
    platform_read_post_session_key()
}

/// Like [`read_post_session_key`], but a broker reconnect signal wakes the wait.
///
/// The `wake` flag is checked before waiting and again on every 100 ms read
/// timeout tick (Unix, via `VMIN=0 VTIME=1`), so launching the same connection
/// again in Pylora reconnects this session in place without a keypress. A
/// non-terminal stdin still closes immediately.
pub fn read_post_session_key_with_wake(wake: &AtomicBool) -> PostSessionAction {
    #[cfg(unix)]
    {
        platform_read_post_session_key_with_wake(wake)
    }
    #[cfg(not(unix))]
    {
        if wake.swap(false, Ordering::AcqRel) {
            return PostSessionAction::Reconnect;
        }
        platform_read_post_session_key()
    }
}

/// Unix wakeable wait: poll the wake flag on 100 ms kernel read timeouts.
#[cfg(unix)]
fn platform_read_post_session_key_with_wake(wake: &AtomicBool) -> PostSessionAction {
    if !std::io::stdin().is_terminal() {
        return PostSessionAction::Close;
    }
    if wake.swap(false, Ordering::AcqRel) {
        return PostSessionAction::Reconnect;
    }
    let Some(_raw) = RawModeGuard::enter_with_timeout() else {
        return platform_read_post_session_key();
    };
    let mut stdin = std::io::stdin();
    let mut byte = [0_u8; 1];
    loop {
        match stdin.read(&mut byte) {
            Ok(1) => match byte[0] {
                b'\r' | b'\n' => return PostSessionAction::Reconnect,
                0x1b | 0x03 | 0x04 | b'q' | b'Q' => return PostSessionAction::Close,
                _ => {}
            },
            Ok(0) => {
                // VTIME timeout tick: the only path where the wake flag runs.
                if wake.swap(false, Ordering::AcqRel) {
                    return PostSessionAction::Reconnect;
                }
                if !std::io::stdin().is_terminal() {
                    return PostSessionAction::Close;
                }
            }
            // A 1-byte buffer can never yield more; treat it as EOF.
            Ok(_) | Err(_) => return PostSessionAction::Close,
        }
    }
}

/// Unix reads exactly one byte at a time in raw mode, so a lone Esc works too.
#[cfg(unix)]
fn platform_read_post_session_key() -> PostSessionAction {
    if !std::io::stdin().is_terminal() {
        return PostSessionAction::Close;
    }

    // RAII: the user's terminal is restored on every return path below.
    let _raw = RawModeGuard::enter();

    let mut stdin = std::io::stdin();
    let mut byte = [0_u8; 1];
    loop {
        match stdin.read(&mut byte) {
            Ok(1) => match byte[0] {
                b'\r' | b'\n' => return PostSessionAction::Reconnect,
                0x1b | 0x03 | 0x04 | b'q' | b'Q' => return PostSessionAction::Close,
                _ => {}
            },
            // EOF (Ok(0)) or a read error: never wait forever.
            _ => return PostSessionAction::Close,
        }
    }
}

/// Windows has no `stty` raw mode; line input with Enter as the sole reconnect.
#[cfg(not(unix))]
fn platform_read_post_session_key() -> PostSessionAction {
    if !std::io::stdin().is_terminal() {
        return PostSessionAction::Close;
    }

    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(0) | Err(_) => PostSessionAction::Close,
        Ok(_) if line.trim().is_empty() => PostSessionAction::Reconnect,
        Ok(_) => PostSessionAction::Close,
    }
}

/// RAII raw-mode switch for the outer terminal (`stty`-based, Unix only).
///
/// The exact prior settings are captured with `stty -g` and restored on drop, so
/// the user's terminal is never left raw after a recorded session.
#[cfg(unix)]
struct RawModeGuard {
    saved: String,
}

#[cfg(unix)]
impl RawModeGuard {
    /// Raw mode with a 100 ms kernel read timeout (`VMIN=0 VTIME=1`), so a
    /// caller can poll a wake flag between keys instead of blocking forever.
    fn enter_with_timeout() -> Option<Self> {
        Self::enter_with_stty_args(&["raw", "-echo", "min", "0", "time", "1"])
    }

    /// Switch the outer terminal to raw mode, or `None` when `stty` is absent.
    fn enter() -> Option<Self> {
        Self::enter_with_stty_args(&["raw", "-echo"])
    }

    fn enter_with_stty_args(args: &[&str]) -> Option<Self> {
        let saved = Command::new("stty")
            .arg("-g")
            .env_remove("PYLORA_VAULT_PASSPHRASE")
            .stdin(Stdio::inherit())
            .output()
            .ok()?;
        if !saved.status.success() {
            return None;
        }
        let saved = String::from_utf8(saved.stdout).ok()?;
        let saved = saved.trim().to_owned();
        if saved.is_empty() {
            return None;
        }

        let switched = Command::new("stty")
            .args(args)
            .env_remove("PYLORA_VAULT_PASSPHRASE")
            .stdin(Stdio::inherit())
            .status()
            .is_ok_and(|status| status.success());
        switched.then_some(Self { saved })
    }
}

#[cfg(unix)]
impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = Command::new("stty")
            .arg(&self.saved)
            .env_remove("PYLORA_VAULT_PASSPHRASE")
            .stdin(Stdio::inherit())
            .status();
    }
}

/// Real window size of the terminal driving this process, as `(cols, rows)`.
#[cfg(unix)]
pub fn query_terminal_size() -> Option<(u16, u16)> {
    let output = Command::new("stty")
        .arg("size")
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdin(Stdio::inherit())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_terminal_size(&String::from_utf8_lossy(&output.stdout))
}

/// Windows has no `stty`; the caller falls back to `COLUMNS`/`LINES`.
#[cfg(not(unix))]
pub fn query_terminal_size() -> Option<(u16, u16)> {
    None
}

/// Parse `stty size` output (`"<rows> <cols>"`) into `(cols, rows)`.
#[cfg(unix)]
fn parse_terminal_size(output: &str) -> Option<(u16, u16)> {
    let mut fields = output.split_whitespace();
    let rows = fields.next()?.parse::<u16>().ok()?;
    let cols = fields.next()?.parse::<u16>().ok()?;
    if fields.next().is_some() || rows == 0 || cols == 0 {
        return None;
    }
    Some((cols, rows))
}

/// Periodically write anti-idle NUL bytes to the PTY while operator activity
/// stays within the configured idle cap.
fn spawn_keepalive(
    pty_writer: Arc<Mutex<Box<dyn Write + Send>>>,
    last_user_activity_secs: Arc<AtomicU64>,
    session_start: Instant,
    config: PtyKeepaliveConfig,
) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let mut last_send = 0_u64;
        while !thread_stop.load(Ordering::Relaxed) {
            let now = session_start.elapsed().as_secs();
            let last_activity = last_user_activity_secs.load(Ordering::Relaxed);
            if should_send_keepalive(
                now.saturating_sub(last_activity),
                now.saturating_sub(last_send),
                config,
            ) {
                let Ok(mut writer) = pty_writer.lock() else {
                    break;
                };
                if writer.write_all(&[0x00]).is_err() || writer.flush().is_err() {
                    break;
                }
                drop(writer);
                last_send = now;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    });
    (stop, handle)
}

/// Pipe this terminal's stdin into the PTY until EOF or a write error.
///
/// The thread is detached: the main loop stops at PTY EOF, so joining could
/// block forever on a stdin that never closes.
fn spawn_stdin_forwarder(
    pty_writer: Arc<Mutex<Box<dyn Write + Send>>>,
    last_user_activity_secs: Arc<AtomicU64>,
    session_start: Instant,
) {
    let _ = std::thread::spawn(move || {
        let mut stdin = std::io::stdin();
        let mut buffer = [0_u8; 1024];
        loop {
            match stdin.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    let Ok(mut writer) = pty_writer.lock() else {
                        break;
                    };
                    if writer.write_all(&buffer[..read]).is_err() {
                        break;
                    }
                    // Deliver each keystroke at once: without this, Tab and
                    // arrow keys sit in the buffer and completion feels laggy.
                    if writer.flush().is_err() {
                        break;
                    }
                    drop(writer);
                    last_user_activity_secs
                        .store(session_start.elapsed().as_secs(), Ordering::Relaxed);
                }
            }
        }
        // Dropping the writer sends EOF to the slave end.
    });
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::path::Path;
    #[cfg(unix)]
    use std::sync::atomic::{AtomicU64, Ordering};
    #[cfg(unix)]
    use std::time::{SystemTime, UNIX_EPOCH};

    #[cfg(unix)]
    use pylora_core::Uuid;

    use super::*;
    #[cfg(unix)]
    use crate::{SessionLogStore, SessionMetadata};

    #[cfg(unix)]
    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    /// Minimal RAII temporary directory (no extra crates).
    #[cfg(unix)]
    struct TempDir(std::path::PathBuf);

    #[cfg(unix)]
    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "pylora-pty-{label}-{}-{nanos}-{}",
                std::process::id(),
                TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    #[cfg(unix)]
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn vault_id() -> Uuid {
        Uuid::from_u128(0x0bad_c0de_0bad_c0de_0bad_c0de_0bad_c0de)
    }

    #[cfg(unix)]
    fn session_writer(
        temp: &TempDir,
        session_id: &str,
        cast: bool,
        cols: u16,
        rows: u16,
    ) -> SessionLogWriter {
        SessionLogStore::new(temp.path().join("logs"))
            .create_session(
                &temp.path().join("shared-vault"),
                vault_id(),
                session_id,
                cast,
                cols,
                rows,
            )
            .expect("create session")
    }

    #[cfg(unix)]
    fn sh(script: &str) -> PtyRecordConfig {
        PtyRecordConfig {
            program: "sh".to_owned(),
            args: vec!["-c".to_owned(), script.to_owned()],
            cols: 80,
            rows: 24,
            extra_env: BTreeMap::new(),
            keepalive: PtyKeepaliveConfig::default(),
        }
    }

    #[test]
    fn keepalive_schedule_honours_interval_and_idle_cap() {
        let disabled = PtyKeepaliveConfig {
            interval_secs: 0,
            max_idle_secs: 0,
        };
        assert!(!should_send_keepalive(0, 600, disabled));

        let config = PtyKeepaliveConfig {
            interval_secs: 30,
            max_idle_secs: 60,
        };
        // Disabled until the interval has elapsed.
        assert!(!should_send_keepalive(0, 29, config));
        // Sends while activity is inside the idle cap.
        assert!(should_send_keepalive(10, 30, config));
        assert!(should_send_keepalive(59, 30, config));
        // Pauses at and after the idle cap.
        assert!(!should_send_keepalive(60, 30, config));
        assert!(!should_send_keepalive(120, 30, config));
        // Operator activity resets the idle timer, so sending resumes.
        assert!(should_send_keepalive(0, 30, config));

        let unlimited = PtyKeepaliveConfig {
            interval_secs: 30,
            max_idle_secs: 0,
        };
        assert!(should_send_keepalive(86_400, 30, unlimited));
    }

    #[test]
    fn normalize_term_rewrites_terminal_specific_and_empty_values() {
        for term in [
            None,
            Some(""),
            Some("dumb"),
            Some("xterm-ghostty"),
            Some("xterm-kitty"),
            Some("wezterm"),
            Some("foot"),
            Some("foot-extra"),
        ] {
            assert_eq!(normalize_term(term), Some("xterm-256color"), "{term:?}");
        }
        assert_eq!(normalize_term(Some("xterm-256color")), None);
        assert_eq!(normalize_term(Some("tmux-256color")), None);
    }

    #[cfg(unix)]
    #[test]
    fn recorded_pty_child_receives_portable_term() {
        let temp = TempDir::new("term");
        let writer = session_writer(&temp, "pty-term", false, 80, 24);

        let outcome =
            run_pty_recorded(&sh("printf '%s\\n' \"$TERM\""), writer, false).expect("record");
        assert_eq!(outcome.exit_code, 0);

        let clean = fs::read_to_string(outcome.paths.clean_path.as_deref().expect("clean path"))
            .expect("read clean");
        let term = clean.lines().next().unwrap_or_default().trim();
        assert!(!term.is_empty(), "child TERM must be set: {clean:?}");
        assert_ne!(term, "dumb", "child TERM must not be dumb: {clean:?}");
        assert_ne!(
            term, "xterm-ghostty",
            "child TERM must be portable: {clean:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn raw_bytes_stay_verbatim_while_the_clean_log_is_stripped() {
        let temp = TempDir::new("colors");
        let writer = session_writer(&temp, "pty-colors", true, 80, 24);

        let outcome = run_pty_recorded(
            &sh("printf '\\033[32mhello\\033[0m\\r\\nworld\\n'"),
            writer,
            false,
        )
        .expect("record");

        assert_eq!(outcome.exit_code, 0);

        let raw = fs::read(outcome.paths.raw_path.as_deref().expect("raw path")).expect("read raw");
        let ansi: &[u8] = b"\x1b[32mhello\x1b[0m";
        assert!(
            raw.windows(ansi.len()).any(|window| window == ansi),
            "raw log must keep the ANSI bytes: {:?}",
            String::from_utf8_lossy(&raw)
        );

        let clean = fs::read_to_string(outcome.paths.clean_path.as_deref().expect("clean path"))
            .expect("read clean");
        let lines = clean.lines().collect::<Vec<_>>();
        assert_eq!(lines, ["hello", "world"]);
        assert!(!clean.contains('\u{1b}'), "clean log keeps escapes");
    }

    #[cfg(unix)]
    #[test]
    fn cast_capture_has_a_v2_header_and_output_events() {
        let temp = TempDir::new("cast");
        let writer = session_writer(&temp, "pty-cast", true, 120, 40);

        let outcome =
            run_pty_recorded(&sh("printf 'one\\ntwo\\n'"), writer, false).expect("record");
        assert_eq!(outcome.exit_code, 0);

        let cast_path = outcome.paths.cast_path.expect("cast enabled");
        let cast = fs::read_to_string(cast_path).expect("read cast");
        let mut lines = cast.lines();

        let header: serde_json::Value =
            serde_json::from_str(lines.next().expect("header")).expect("parse header");
        assert_eq!(header["version"], 2);
        assert_eq!(header["width"], 120);
        assert_eq!(header["height"], 40);

        let mut output = String::new();
        let mut events = 0;
        for line in lines {
            let event: serde_json::Value = serde_json::from_str(line).expect("parse event");
            let fields = event.as_array().expect("event array");
            assert_eq!(fields.len(), 3);
            assert!(fields[0].as_f64().is_some());
            assert_eq!(fields[1], "o");
            output.push_str(fields[2].as_str().expect("text payload"));
            events += 1;
        }
        assert!(events > 0, "cast must contain output events");
        assert!(output.contains("one") && output.contains("two"), "{output}");
    }

    #[cfg(unix)]
    #[test]
    fn stty_size_output_parses_into_cols_and_rows() {
        assert_eq!(parse_terminal_size("40 160\n"), Some((160, 40)));
        assert_eq!(parse_terminal_size("40 160"), Some((160, 40)));
        assert_eq!(parse_terminal_size(""), None);
        assert_eq!(parse_terminal_size("garbage"), None);
        assert_eq!(parse_terminal_size("40"), None);
        assert_eq!(parse_terminal_size("40 160 9"), None);
        assert_eq!(parse_terminal_size("0 160"), None);
        assert_eq!(parse_terminal_size("40 0"), None);
    }

    #[cfg(unix)]
    #[test]
    fn zero_dimensions_fall_back_to_80x24() {
        let temp = TempDir::new("defaultsize");
        let writer = session_writer(&temp, "pty-defaults", true, 80, 24);

        let config = PtyRecordConfig {
            program: "sh".to_owned(),
            args: vec!["-c".to_owned(), "printf 'sized\\n'".to_owned()],
            cols: 0,
            rows: 0,
            extra_env: BTreeMap::new(),
            keepalive: PtyKeepaliveConfig::default(),
        };
        let outcome = run_pty_recorded(&config, writer, false).expect("record");

        let cast_path = outcome.paths.cast_path.expect("cast enabled");
        let cast = fs::read_to_string(cast_path).expect("read cast");
        let header: serde_json::Value =
            serde_json::from_str(cast.lines().next().expect("header")).expect("parse header");
        assert_eq!(header["width"], 80);
        assert_eq!(header["height"], 24);
    }

    #[cfg(unix)]
    #[test]
    fn recorded_pty_child_receives_extra_env_only() {
        let temp = TempDir::new("extra-env");
        let writer = session_writer(&temp, "pty-extra-env", false, 80, 24);

        let mut config = sh("printf '%s\\n' \"$PYLORA_TEST_HANDOFF_TOKEN\"");
        config.extra_env.insert(
            "PYLORA_TEST_HANDOFF_TOKEN".to_owned(),
            "one-time-token".to_owned(),
        );
        let outcome = run_pty_recorded(&config, writer, false).expect("record");
        assert_eq!(outcome.exit_code, 0);

        let clean = fs::read_to_string(outcome.paths.clean_path.as_deref().expect("clean path"))
            .expect("read clean");
        assert_eq!(
            clean.lines().next().unwrap_or_default().trim(),
            "one-time-token"
        );
    }

    #[cfg(unix)]
    #[test]
    fn recorded_session_writes_exit_code_and_duration_metadata() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new("meta");
        let store = SessionLogStore::new(temp.path().join("logs"));
        let writer = store
            .create_session(
                &temp.path().join("shared-vault"),
                vault_id(),
                "pty-meta",
                false,
                80,
                24,
            )
            .expect("create session");

        let outcome = run_pty_recorded(&sh("printf 'transcript line\\n'; exit 3"), writer, false)
            .expect("record");
        assert_eq!(outcome.exit_code, 3);

        let meta_path = outcome
            .paths
            .raw_path
            .as_deref()
            .expect("raw path")
            .with_extension("meta.json");
        let json = fs::read_to_string(&meta_path).expect("read metadata");
        let metadata: SessionMetadata = serde_json::from_str(&json).expect("parse metadata");

        assert_eq!(metadata.session_id, "pty-meta");
        assert_eq!(metadata.exit_code, Some(3));
        assert!(metadata.duration_ms < 60_000, "{}", metadata.duration_ms);
        assert!(metadata.started_at_unix <= metadata.finished_at_unix);
        assert!(metadata.raw_bytes > 0);
        assert!(metadata.clean_log_bytes > 0);
        assert_eq!(metadata.cast_bytes, 0);

        // The metadata file carries no transcript contents.
        assert!(!json.contains("transcript line"), "{json}");
        assert_eq!(
            fs::metadata(&meta_path)
                .expect("metadata mode")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let listed = store.list_sessions(vault_id()).expect("list sessions");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].session_id, "pty-meta");
        assert_eq!(listed[0].exit_code, Some(3));
        assert_eq!(listed[0].duration_ms, Some(metadata.duration_ms));
    }

    #[cfg(unix)]
    #[test]
    fn non_zero_exit_codes_propagate() {
        let temp = TempDir::new("exit7");
        let writer = session_writer(&temp, "pty-exit", false, 80, 24);

        let outcome = run_pty_recorded(&sh("exit 7"), writer, false).expect("record");
        assert_eq!(outcome.exit_code, 7);
        assert_eq!(outcome.paths.cast_path, None);
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_program_is_reported_as_a_pty_error() {
        let temp = TempDir::new("missing");
        let writer = session_writer(&temp, "pty-missing", false, 80, 24);

        let config = PtyRecordConfig {
            program: "/nonexistent/pylora-test-binary".to_owned(),
            args: Vec::new(),
            cols: 80,
            rows: 24,
            extra_env: BTreeMap::new(),
            keepalive: PtyKeepaliveConfig::default(),
        };
        assert!(matches!(
            run_pty_recorded(&config, writer, false),
            Err(LoggingError::Pty(_))
        ));
    }
}
