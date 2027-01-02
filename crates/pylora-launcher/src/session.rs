//! Live-session broker: reuse an open SSH terminal instead of launching anew.
//!
//! The GUI owns one private (`0700`) broker directory holding a `0600` Unix
//! socket. Each SSH launch registers a pending session there: a fresh 122-bit
//! capability token and the socket path travel to the terminal in a one-shot
//! `0600` handoff file named on the `pylora exec` argv (never a secret, never
//! the environment). `pylora exec` presents the token once (`HELLO`), mirrors
//! its lifecycle (`STATE running` / `STATE waiting`), and — when the GUI asks
//! to reuse the session — either just focuses the existing window or, while
//! the child sits at the reconnect prompt, wakes it (`RECONNECT`) and
//! re-resolves credentials through the GUI's `AUTH_REQUEST` round trip. The
//! GUI side re-checks vault lock, active vault, host/user immutability and
//! shared-vault approvals before minting a fresh one-shot askpass handoff, so
//! no plaintext secret is ever held idle in memory here.
//!
//! On non-Unix platforms the broker and client are clean stubs: registration
//! fails, reuse never matches, and `pylora exec` simply runs without a broker.

#[cfg(unix)]
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
#[cfg(unix)]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(unix)]
use std::sync::{Mutex, MutexGuard, mpsc};
#[cfg(unix)]
use std::time::{Duration, Instant};

use pylora_core::Uuid;
use pylora_core::{CoreError, LaunchSpec};
use zeroize::Zeroizing;

use crate::terminals::TerminalKind;
#[cfg(unix)]
use crate::terminals::focus_session_target;

/// `pylora exec` flag naming the one-shot session-broker handoff file.
pub const SESSION_BROKER_FLAG: &str = "--session-broker";

/// Every protocol line is capped here so a peer can never force an unbounded
/// allocation.
#[cfg(unix)]
const MAX_LINE_BYTES: usize = 4096;
/// How long an unclaimed pending-session token stays valid.
#[cfg(unix)]
const PENDING_TTL: Duration = Duration::from_secs(15);
/// A `Starting` session younger than this may still be focused by reuse.
#[cfg(unix)]
const FRESH_STARTING_AGE: Duration = Duration::from_secs(5);
/// Minimum spacing between two credential re-resolutions for one session.
#[cfg(unix)]
const AUTH_RATE_LIMIT: Duration = Duration::from_secs(2);
/// How long the client waits for the broker to answer an auth request.
#[cfg(unix)]
const AUTH_REPLY_TIMEOUT: Duration = Duration::from_secs(60);
/// Write budget for broker→client lines (and the client's own writes).
#[cfg(unix)]
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Write budget for the reuse `RECONNECT` line specifically.
#[cfg(unix)]
const RECONNECT_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum concurrent unauthenticated pre-`HELLO` handler threads.
#[cfg(unix)]
const MAX_PENDING_HANDSHAKES: usize = 16;

/// Lifecycle of one launched session as mirrored by `pylora exec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Spawned, but the client has not reported in yet.
    Starting,
    /// The child process is running.
    Running,
    /// The child exited and the tab waits at the reconnect prompt.
    Waiting,
}

/// What reusing a live session did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReuseOutcome {
    /// An existing window/pane was focused; nothing was launched.
    Focused,
    /// The waiting session was told to reconnect in place.
    Reconnecting,
}

/// Answer to an `AUTH_REQUEST` credential re-resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthReply {
    /// A fresh one-shot askpass handoff file was minted for the retry.
    Handoff(PathBuf),
    /// Key/agent auth: retry without an askpass handoff.
    None,
    /// Re-resolution refused; the message never contains a secret.
    Error(String),
}

/// Identity a broker session is bound to. Host and username are the resolved
/// values captured at launch; reconnect re-resolution must match them again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTarget {
    pub vault_root: PathBuf,
    pub connection_id: Uuid,
    pub resolved_host: String,
    pub resolved_username: Option<String>,
}

/// Mint reconnect credentials for a waiting session.
///
/// Returns `Ok(Some(handoff))` when a fresh one-shot askpass handoff was
/// started and written, `Ok(None)` for key/agent auth, and `Err(reason)` —
/// which must never contain a secret — when reuse is refused.
pub type AuthResolver =
    Arc<dyn Fn(&SessionTarget) -> Result<Option<PathBuf>, String> + Send + Sync>;

/// A registered-but-not-yet-claimed session: capability token plus the
/// one-shot handoff file that carries it to `pylora exec`.
pub struct PendingSession {
    /// 122-bit random capability token (zeroized on drop, redacted from `Debug`).
    pub token: Zeroizing<String>,
    /// `0600` handoff file holding `<socket_path>\n<token>\n`.
    pub handoff_path: PathBuf,
}

impl std::fmt::Debug for PendingSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PendingSession")
            .field("token", &"<redacted>")
            .field("handoff_path", &self.handoff_path)
            .finish()
    }
}

/// Insert `--session-broker <handoff>` into `spec` so the terminal-side
/// `pylora exec` can claim its broker session.
///
/// A `pylora exec` wrapper gets the flag right before its `--` terminator. A
/// `pylora record` wrapper (which already holds the tab on failure once
/// wrapped) and any raw spec (e.g. plain `ssh`) are wrapped in
/// `pylora exec --hold-on-error --session-broker <handoff> -- <inner>`. The
/// handoff carries only a socket path and a one-time token — never a secret.
///
/// # Errors
///
/// Returns [`CoreError::Adapter`] when `handoff` is not valid UTF-8.
pub fn attach_session_broker_arg(
    spec: &mut LaunchSpec,
    pylora_bin: &Path,
    handoff: &Path,
) -> Result<(), CoreError> {
    let handoff = handoff.to_str().ok_or_else(|| {
        CoreError::Adapter(format!(
            "session broker handoff path '{}' is not valid UTF-8",
            handoff.display()
        ))
    })?;

    if crate::autologin::is_pylora_wrapper(spec)
        && spec.args.first().map(String::as_str) == Some("exec")
    {
        if spec.args.iter().any(|arg| arg == SESSION_BROKER_FLAG) {
            return Ok(());
        }
        let Some(terminator) = spec.args.iter().position(|arg| arg == "--") else {
            return Err(CoreError::Adapter(
                "'pylora exec' wrapper argv has no '--' terminator".to_owned(),
            ));
        };
        spec.args.insert(terminator, handoff.to_owned());
        spec.args.insert(terminator, SESSION_BROKER_FLAG.to_owned());
        return Ok(());
    }
    // A `pylora record` wrapper falls through: wrapping it so the outer
    // `exec` owns the broker connection and reconnect prompt, exactly like a
    // raw spec.

    let old_program = spec.program.clone();
    let old_args = spec.args.clone();
    let mut args = vec![
        "exec".to_owned(),
        "--hold-on-error".to_owned(),
        SESSION_BROKER_FLAG.to_owned(),
        handoff.to_owned(),
        "--".to_owned(),
        old_program,
    ];
    args.extend(old_args);
    spec.program = pylora_bin.display().to_string();
    spec.args = args;
    Ok(())
}

/// Constant-time token comparison: XOR-fold over every byte plus the length,
/// so no prefix match leaks through timing.
#[cfg(unix)]
fn token_eq(expected: &str, presented: &str) -> bool {
    let expected = expected.as_bytes();
    let presented = presented.as_bytes();
    let mut diff = expected.len() ^ presented.len();
    let max = expected.len().max(presented.len());
    for index in 0..max {
        let left = usize::from(*expected.get(index).unwrap_or(&0));
        let right = usize::from(*presented.get(index).unwrap_or(&0));
        diff |= left ^ right;
    }
    diff == 0
}

/// Read one protocol line with a hard [`MAX_LINE_BYTES`] cap.
///
/// Returns `None` on EOF/error before any byte. A line that hits the cap is
/// returned truncated (callers treat it as garbage and move on), so memory use
/// stays bounded no matter what a peer sends.
#[cfg(unix)]
fn read_bounded_line(reader: &mut impl std::io::Read) -> Option<String> {
    let mut bytes = Vec::with_capacity(128);
    let mut byte = [0_u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(1) => {
                if byte[0] == b'\n' {
                    break;
                }
                bytes.push(byte[0]);
                if bytes.len() >= MAX_LINE_BYTES {
                    break;
                }
            }
            Ok(0) => {
                if bytes.is_empty() {
                    return None;
                }
                break;
            }
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                if bytes.is_empty() {
                    return None;
                }
                break;
            }
        }
    }
    while matches!(bytes.last(), Some(b'\r')) {
        bytes.pop();
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Sanitize a resolver error for the wire: single line, capped length.
#[cfg(unix)]
fn sanitize_auth_error(reason: &str) -> String {
    let single_line: String = reason
        .chars()
        .map(|ch| {
            if matches!(ch, '\r' | '\n' | '\0') {
                ' '
            } else {
                ch
            }
        })
        .collect();
    single_line.chars().take(256).collect()
}

/// Lock a mutex, recovering the guard if a previous holder panicked.
#[cfg(unix)]
fn lock_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Wipe (zeros + sync) and unlink a handoff file if it is still on disk.
#[cfg(unix)]
fn wipe_handoff_file(path: &Path) {
    use crate::askpass::wipe_and_unlink_handoff;

    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            return;
        }
        let len = usize::try_from(metadata.len()).unwrap_or(0);
        let _ = wipe_and_unlink_handoff(path, len);
    }
}

// ---------------------------------------------------------------------------
// Broker (Unix implementation)
// ---------------------------------------------------------------------------

/// One live session inside the broker.
#[cfg(unix)]
struct SessionEntry {
    target: SessionTarget,
    terminal: TerminalKind,
    pane_id: Option<String>,
    state: SessionState,
    writer: Option<std::os::unix::net::UnixStream>,
    registered_at: Instant,
    last_auth_request: Option<Instant>,
    handoff_path: PathBuf,
}

/// RAII counter for concurrent unauthenticated pre-`HELLO` handlers.
///
/// Decrements on drop, which `handle_client` triggers explicitly once
/// `HELLO` succeeds (or implicitly when the handler returns on failure).
#[cfg(unix)]
struct PendingHandshakeGuard(Arc<AtomicUsize>);

#[cfg(unix)]
impl Drop for PendingHandshakeGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// GUI-side session broker listening on a private Unix socket.
#[cfg(unix)]
pub struct SessionBroker {
    dir: PathBuf,
    socket_path: PathBuf,
    sessions: Arc<Mutex<HashMap<String, Arc<Mutex<SessionEntry>>>>>,
    shutdown: Arc<AtomicBool>,
    pending_handshakes: Arc<AtomicUsize>,
    accept_thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl std::fmt::Debug for SessionBroker {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Capability tokens are map keys: never render them.
        let count = self.sessions.lock().map_or(0, |sessions| sessions.len());
        formatter
            .debug_struct("SessionBroker")
            .field("socket_path", &self.socket_path)
            .field("sessions", &count)
            .field(
                "pending_handshakes",
                &self.pending_handshakes.load(Ordering::Acquire),
            )
            .finish()
    }
}

#[cfg(unix)]
impl SessionBroker {
    /// Bind the broker socket (`0600`) in a fresh `0700` directory and start
    /// accepting session clients.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the directory or socket cannot be
    /// created or permission-restricted.
    pub fn new(auth_resolver: AuthResolver) -> Result<Self, CoreError> {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        use crate::askpass::{askpass_base_dir, create_private_dir};

        // Short names (`ps-<12 hex>/b`) keep the socket inside macOS
        // `sun_path` limits even under a long temp dir.
        let suffix = &Uuid::new_v4().simple().to_string()[..12];
        let dir = askpass_base_dir().join(format!("ps-{suffix}"));
        create_private_dir(&dir)?;
        let socket_path = dir.join("b");
        let listener = UnixListener::bind(&socket_path).map_err(|error| {
            let _ = std::fs::remove_dir(&dir);
            CoreError::Adapter(format!(
                "failed to bind session broker socket '{}': {error}",
                socket_path.display()
            ))
        })?;
        if let Err(error) =
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
        {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(CoreError::Adapter(format!(
                "failed to restrict session broker socket permissions: {error}"
            )));
        }

        let sessions: Arc<Mutex<HashMap<String, Arc<Mutex<SessionEntry>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let pending_handshakes = Arc::new(AtomicUsize::new(0));
        let accept_thread = {
            let sessions = Arc::clone(&sessions);
            let shutdown = Arc::clone(&shutdown);
            let pending_handshakes = Arc::clone(&pending_handshakes);
            std::thread::spawn(move || {
                // Keep the listener blocking so an idle broker causes zero CPU
                // wakeups; `Drop` sets `shutdown` and connects once to wake
                // `accept()` cleanly.
                while !shutdown.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if shutdown.load(Ordering::Acquire) {
                                drop(stream);
                                break;
                            }
                            if stream.set_nonblocking(false).is_err() {
                                continue;
                            }
                            // Cap concurrent unauthenticated pre-HELLO
                            // handlers: drop the stream immediately at cap.
                            let pending_count = pending_handshakes.fetch_add(1, Ordering::AcqRel);
                            if pending_count >= MAX_PENDING_HANDSHAKES {
                                pending_handshakes.fetch_sub(1, Ordering::AcqRel);
                                drop(stream);
                                continue;
                            }
                            let sessions = Arc::clone(&sessions);
                            let resolver = Arc::clone(&auth_resolver);
                            let guard = PendingHandshakeGuard(Arc::clone(&pending_handshakes));
                            std::thread::spawn(move || {
                                handle_client(stream, sessions, resolver, guard);
                            });
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            if shutdown.load(Ordering::Acquire) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            })
        };

        Ok(Self {
            dir,
            socket_path,
            sessions,
            shutdown,
            pending_handshakes,
            accept_thread: Some(accept_thread),
        })
    }

    /// Socket path clients connect to (via their handoff file).
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Register a pending session for a launch about to happen.
    ///
    /// Mints the capability token and writes the one-shot `0600` handoff file
    /// the terminal-side `pylora exec` will consume. The session stays
    /// claimable for [`PENDING_TTL`]; [`Self::cancel_pending`] reaps it when
    /// the launch itself fails.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the handoff file cannot be written.
    pub fn register_session(
        &self,
        target: SessionTarget,
        terminal: TerminalKind,
        _title: String,
    ) -> Result<PendingSession, CoreError> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let token = crate::askpass::AskpassToken::new();
        let token_str = token.as_str().to_owned();
        let suffix = &Uuid::new_v4().simple().to_string()[..12];
        let handoff_path = self.dir.join(format!("h-{suffix}"));
        let payload = Zeroizing::new(format!(
            "{}\n{token_str}\n",
            self.socket_path.to_str().ok_or_else(|| CoreError::Adapter(
                "session broker socket path is not UTF-8".to_owned()
            ))?
        ));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&handoff_path)
            .map_err(|error| {
                CoreError::Adapter(format!(
                    "failed to create session broker handoff file '{}': {error}",
                    handoff_path.display()
                ))
            })?;
        let written = file
            .write_all(payload.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(error) = written {
            wipe_handoff_file(&handoff_path);
            return Err(CoreError::Adapter(format!(
                "failed to write session broker handoff file '{}': {error}",
                handoff_path.display()
            )));
        }

        let entry = Arc::new(Mutex::new(SessionEntry {
            target,
            terminal,
            pane_id: None,
            state: SessionState::Starting,
            writer: None,
            registered_at: Instant::now(),
            last_auth_request: None,
            handoff_path: handoff_path.clone(),
        }));
        lock_recover(&self.sessions).insert(token_str.clone(), entry);
        Ok(PendingSession {
            token: Zeroizing::new(token_str),
            handoff_path,
        })
    }

    /// Reap a pending session whose launch failed, wiping its handoff file.
    pub fn cancel_pending(&self, token: &str) {
        let removed = lock_recover(&self.sessions).remove(token);
        if let Some(entry) = removed {
            let path = lock_recover(&entry).handoff_path.clone();
            wipe_handoff_file(&path);
        }
    }

    /// Record the terminal (and WezTerm pane, when captured) that actually
    /// served a launch, so reuse can focus the right place.
    pub fn update_session_terminal(
        &self,
        token: &str,
        terminal: TerminalKind,
        pane_id: Option<String>,
    ) {
        let entry = lock_recover(&self.sessions).get(token).map(Arc::clone);
        if let Some(entry) = entry {
            let mut entry = lock_recover(&entry);
            entry.terminal = terminal;
            entry.pane_id = pane_id;
        }
    }

    /// Reuse a live session for `(vault_root, connection_id)`, if one exists.
    ///
    /// A `Waiting` session is told to reconnect in place ([`ReuseOutcome::Reconnecting`]);
    /// a `Running` or freshly `Starting` one is merely focused
    /// ([`ReuseOutcome::Focused`]). Returns `None` when nothing live matches —
    /// including when the `RECONNECT` write fails, in which case the dead
    /// session is dropped so the caller launches a fresh one.
    pub fn reuse_session(&self, vault_root: &Path, connection_id: Uuid) -> Option<ReuseOutcome> {
        use std::io::Write;

        self.prune_stale_sessions();

        // Snapshot matching entries, best candidate first.
        let mut candidates: Vec<(u8, Instant, String, Arc<Mutex<SessionEntry>>)> = Vec::new();
        {
            let sessions = lock_recover(&self.sessions);
            for (token, entry) in sessions.iter() {
                let entry_guard = lock_recover(entry);
                if entry_guard.target.vault_root != vault_root
                    || entry_guard.target.connection_id != connection_id
                {
                    continue;
                }
                let writer_live = entry_guard.writer.is_some();
                let rank = match (entry_guard.state, writer_live) {
                    (SessionState::Waiting, true) => Some(0),
                    (SessionState::Running, true) => Some(1),
                    (SessionState::Starting, _)
                        if entry_guard.registered_at.elapsed() < FRESH_STARTING_AGE =>
                    {
                        Some(2)
                    }
                    _ => None,
                };
                if let Some(rank) = rank {
                    candidates.push((
                        rank,
                        entry_guard.registered_at,
                        token.clone(),
                        Arc::clone(entry),
                    ));
                }
            }
        }
        candidates.sort_by_key(|(rank, registered_at, _, _)| (*rank, *registered_at));
        let (_, _, token, entry) = candidates.into_iter().next()?;

        // Hold the entry lock across the Waiting check and the RECONNECT
        // write (bounded by RECONNECT_WRITE_TIMEOUT) so the state cannot
        // change to Running between the check and the write (TOCTOU).
        let mut entry_guard = lock_recover(&entry);
        let state = entry_guard.state;
        let terminal = entry_guard.terminal;
        let pane_id = entry_guard.pane_id.clone();

        if state == SessionState::Waiting {
            let Some(writer) = entry_guard.writer.as_mut() else {
                drop(entry_guard);
                return None;
            };
            let _ = writer.set_write_timeout(Some(RECONNECT_WRITE_TIMEOUT));
            let write_result = writer
                .write_all(b"RECONNECT\n")
                .and_then(|()| writer.flush());
            let _ = writer.set_write_timeout(Some(IO_TIMEOUT));
            if write_result.is_err() {
                drop(entry_guard);
                lock_recover(&self.sessions).remove(&token);
                return None;
            }
            drop(entry_guard);
            focus_session_target(terminal, pane_id.as_deref());
            return Some(ReuseOutcome::Reconnecting);
        }

        drop(entry_guard);
        focus_session_target(terminal, pane_id.as_deref());
        Some(ReuseOutcome::Focused)
    }

    /// Drop stale `Starting` sessions nobody claimed within [`PENDING_TTL`],
    /// wiping their unconsumed handoff files.
    fn prune_stale_sessions(&self) {
        let stale: Vec<(String, PathBuf)> = {
            let sessions = lock_recover(&self.sessions);
            sessions
                .iter()
                .filter_map(|(token, entry)| {
                    let entry = lock_recover(entry);
                    (entry.state == SessionState::Starting
                        && entry.writer.is_none()
                        && entry.registered_at.elapsed() > PENDING_TTL)
                        .then(|| (token.clone(), entry.handoff_path.clone()))
                })
                .collect()
        };
        if stale.is_empty() {
            return;
        }
        {
            let mut sessions = lock_recover(&self.sessions);
            for (token, _) in &stale {
                sessions.remove(token);
            }
        }
        for (_, path) in stale {
            wipe_handoff_file(&path);
        }
    }
}

#[cfg(unix)]
impl Drop for SessionBroker {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        // Wake the blocking `accept()` thread immediately (retrying on EINTR)
        // and join it when woken so the listener fd and thread exit cleanly.
        let mut woke = false;
        for _ in 0..3 {
            match std::os::unix::net::UnixStream::connect(&self.socket_path) {
                Ok(_) => {
                    woke = true;
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        if woke && let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        // Wipe unconsumed handoff files (which carry capability tokens)
        // before removing the broker directory.
        let handoff_paths: Vec<PathBuf> = {
            let sessions = lock_recover(&self.sessions);
            sessions
                .values()
                .map(|entry| lock_recover(entry).handoff_path.clone())
                .collect()
        };
        for path in &handoff_paths {
            wipe_handoff_file(path);
        }
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("h-"))
                {
                    wipe_handoff_file(&path);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Serve one connected session client: `HELLO` claim, then `STATE` /
/// `AUTH_REQUEST` lines until EOF.
#[cfg(unix)]
fn handle_client(
    mut stream: std::os::unix::net::UnixStream,
    sessions: Arc<Mutex<HashMap<String, Arc<Mutex<SessionEntry>>>>>,
    resolver: AuthResolver,
    pending_guard: PendingHandshakeGuard,
) {
    use std::io::Write;

    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    // Bound the unauthenticated pre-HELLO read so a peer that never says
    // hello cannot hold a handler thread (and a handshake slot) forever.
    // Cleared only after HELLO succeeds, below.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = match stream.try_clone() {
        Ok(reader) => reader,
        Err(_) => return,
    };

    let Some(hello) = read_bounded_line(&mut reader) else {
        return;
    };
    let Some(presented) = hello.strip_prefix("HELLO ") else {
        return;
    };
    let presented = presented.trim();

    // Find the pending entry by constant-time token comparison.
    let found: Option<(String, Arc<Mutex<SessionEntry>>)> = {
        let sessions = lock_recover(&sessions);
        sessions.iter().find_map(|(token, entry)| {
            token_eq(token, presented).then(|| (token.clone(), Arc::clone(entry)))
        })
    };
    let Some((token, entry)) = found else {
        return;
    };

    // Claim checks: expiry, then single-connection binding.
    let expired_or_claimed = {
        let mut entry = lock_recover(&entry);
        if entry.registered_at.elapsed() > PENDING_TTL || entry.writer.is_some() {
            true
        } else {
            entry.writer = stream.try_clone().ok();
            false
        }
    };
    if expired_or_claimed {
        // Reap an expired pending session (and its handoff) on the way out;
        // a merely-claimed one keeps serving its real client.
        let handoff = {
            let entry = lock_recover(&entry);
            entry.registered_at.elapsed() > PENDING_TTL && entry.writer.is_none()
        };
        if handoff {
            lock_recover(&sessions).remove(&token);
            wipe_handoff_file(&lock_recover(&entry).handoff_path.clone());
        }
        return;
    }

    // HELLO succeeded and the session is claimed: the handshake slot is
    // free and the long-lived session loop must block without a read
    // timeout. Clearing earlier would let a peer stall indefinitely.
    let _ = stream.set_read_timeout(None);
    drop(pending_guard);

    while let Some(line) = read_bounded_line(&mut reader) {
        if let Some(state) = parse_state_line(&line) {
            lock_recover(&entry).state = state;
            continue;
        }
        if line == "AUTH_REQUEST" {
            let reply = handle_auth_request(&entry, &resolver);
            if stream
                .write_all(reply.as_bytes())
                .and_then(|()| stream.flush())
                .is_err()
            {
                break;
            }
            continue;
        }
        // Unknown lines are ignored (bounded read keeps this safe).
    }

    // EOF/error: the session is gone immediately.
    {
        let mut sessions = lock_recover(&sessions);
        if sessions
            .get(&token)
            .is_some_and(|candidate| Arc::ptr_eq(candidate, &entry))
        {
            sessions.remove(&token);
        }
    }
}

/// Parse a `STATE <running|waiting|starting>` client line.
#[cfg(unix)]
fn parse_state_line(line: &str) -> Option<SessionState> {
    match line {
        "STATE running" => Some(SessionState::Running),
        "STATE waiting" => Some(SessionState::Waiting),
        "STATE starting" => Some(SessionState::Starting),
        _ => None,
    }
}

/// Answer one `AUTH_REQUEST`: state-gated, rate-limited, and never while
/// holding the broker lock (the resolver locks application state).
#[cfg(unix)]
fn handle_auth_request(entry: &Arc<Mutex<SessionEntry>>, resolver: &AuthResolver) -> String {
    let target = {
        let mut entry = lock_recover(entry);
        if entry.state != SessionState::Waiting {
            return "AUTH_ERR session is not awaiting reconnect\n".to_owned();
        }
        if let Some(last) = entry.last_auth_request
            && last.elapsed() < AUTH_RATE_LIMIT
        {
            return "AUTH_ERR reconnect auth rate-limited\n".to_owned();
        }
        entry.last_auth_request = Some(Instant::now());
        entry.target.clone()
    };

    match resolver(&target) {
        Ok(Some(path)) => {
            let text = path.to_string_lossy().into_owned();
            if text.contains(['\r', '\n', '\0']) || path.to_str().is_none() {
                "AUTH_ERR broker returned an invalid auth handoff\n".to_owned()
            } else {
                format!("AUTH_HANDOFF {text}\n")
            }
        }
        Ok(None) => "AUTH_NONE\n".to_owned(),
        Err(reason) => format!("AUTH_ERR {}\n", sanitize_auth_error(&reason)),
    }
}

// ---------------------------------------------------------------------------
// Client (Unix implementation)
// ---------------------------------------------------------------------------

/// Terminal-side broker client used by `pylora exec`.
///
/// Holds no secret: only the socket, the wake flag, and the auth-reply channel.
#[cfg(unix)]
pub struct SessionClient {
    writer: Arc<Mutex<std::os::unix::net::UnixStream>>,
    wake_reconnect: Arc<AtomicBool>,
    auth_rx: Arc<Mutex<mpsc::Receiver<AuthReply>>>,
}

#[cfg(unix)]
impl std::fmt::Debug for SessionClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionClient")
            .field("connected", &true)
            .finish()
    }
}

#[cfg(unix)]
impl SessionClient {
    /// Claim a session from its one-shot handoff file.
    ///
    /// The file (`<socket_path>\n<token>\n`) is wiped with zeros, synced and
    /// unlinked **before** parsing, so the token never outlives the read —
    /// even when the file is malformed.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the handoff cannot be read, wiped,
    /// parsed, or the broker socket cannot be reached.
    pub fn connect_from_handoff(path: &Path) -> Result<Self, CoreError> {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        crate::askpass::validate_handoff_path(path)?;
        let contents = Zeroizing::new(std::fs::read(path).map_err(|error| {
            CoreError::Adapter(format!(
                "failed to read session broker handoff '{}': {error}",
                path.display()
            ))
        })?);
        let len = contents.len();
        let wipe_result = crate::askpass::wipe_and_unlink_handoff(path, len);

        let parse = || -> Result<(PathBuf, Zeroizing<String>), CoreError> {
            let text = std::str::from_utf8(contents.as_slice()).map_err(|_| {
                CoreError::Adapter("session broker handoff is not valid UTF-8".to_owned())
            })?;
            let mut lines = text
                .split('\n')
                .map(|line| line.strip_suffix('\r').unwrap_or(line))
                .filter(|line| !line.is_empty());
            let socket = lines.next().ok_or_else(|| {
                CoreError::Adapter("session broker handoff is missing the socket path".to_owned())
            })?;
            let token = lines.next().ok_or_else(|| {
                CoreError::Adapter("session broker handoff is missing the token".to_owned())
            })?;
            if lines.next().is_some()
                || socket.chars().any(char::is_control)
                || token.chars().any(char::is_control)
            {
                return Err(CoreError::Adapter(
                    "session broker handoff is malformed".to_owned(),
                ));
            }
            Ok((PathBuf::from(socket), Zeroizing::new(token.to_owned())))
        };
        let (socket_path, token) = parse()?;
        wipe_result?;

        let mut stream = UnixStream::connect(&socket_path).map_err(|error| {
            CoreError::Adapter(format!(
                "cannot reach session broker socket '{}': {error}",
                socket_path.display()
            ))
        })?;
        stream
            .set_write_timeout(Some(IO_TIMEOUT))
            .map_err(|error| {
                CoreError::Adapter(format!("session broker stream setup failed: {error}"))
            })?;
        let hello = Zeroizing::new(format!("HELLO {}\n", token.as_str()));
        stream
            .write_all(hello.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|error| {
                CoreError::Adapter(format!("session broker greeting failed: {error}"))
            })?;

        let wake_reconnect = Arc::new(AtomicBool::new(false));
        let (auth_tx, auth_rx) = mpsc::channel::<AuthReply>();
        {
            let mut reader = stream.try_clone().map_err(|error| {
                CoreError::Adapter(format!("session broker stream clone failed: {error}"))
            })?;
            let wake = Arc::clone(&wake_reconnect);
            std::thread::spawn(move || {
                while let Some(line) = read_bounded_line(&mut reader) {
                    if line == "RECONNECT" {
                        wake.store(true, Ordering::Release);
                    } else if let Some(path) = line.strip_prefix("AUTH_HANDOFF ") {
                        let _ = auth_tx.send(AuthReply::Handoff(PathBuf::from(path.trim())));
                    } else if line == "AUTH_NONE" {
                        let _ = auth_tx.send(AuthReply::None);
                    } else if let Some(reason) = line.strip_prefix("AUTH_ERR ") {
                        let _ = auth_tx.send(AuthReply::Error(reason.trim().to_owned()));
                    } else if line == "AUTH_ERR" {
                        let _ = auth_tx
                            .send(AuthReply::Error("broker refused reconnect auth".to_owned()));
                    }
                    // Unknown lines (e.g. a future HELLO_OK) are ignored.
                }
            });
        }

        Ok(Self {
            writer: Arc::new(Mutex::new(stream)),
            wake_reconnect,
            auth_rx: Arc::new(Mutex::new(auth_rx)),
        })
    }

    /// Report the session lifecycle to the broker (best-effort).
    pub fn notify_state(&self, state: SessionState) {
        use std::io::Write;

        if state == SessionState::Running {
            // Clear any stale RECONNECT wake that raced the user pressing
            // Enter, so it cannot auto-trigger on a future disconnect.
            self.wake_reconnect.store(false, Ordering::Release);
        }
        let line = match state {
            SessionState::Starting => "STATE starting\n",
            SessionState::Running => "STATE running\n",
            SessionState::Waiting => "STATE waiting\n",
        };
        let mut writer = lock_recover(&self.writer);
        let _ = writer.write_all(line.as_bytes());
        let _ = writer.flush();
    }

    /// Flag set by a broker `RECONNECT` (GUI relaunch of a waiting session).
    #[must_use]
    pub fn wake_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.wake_reconnect)
    }

    /// Ask the GUI to re-resolve credentials for the reconnect retry.
    ///
    /// Waits up to [`AUTH_REPLY_TIMEOUT`] for the broker's answer.
    #[must_use]
    pub fn request_auth(&self) -> AuthReply {
        use std::io::Write;

        // Drain any stale reply from a previously timed-out request so a
        // late reply can never be consumed by this (re)connect attempt.
        {
            let receiver = lock_recover(&self.auth_rx);
            while receiver.try_recv().is_ok() {}
        }
        {
            let mut writer = lock_recover(&self.writer);
            if writer
                .write_all(b"AUTH_REQUEST\n")
                .and_then(|()| writer.flush())
                .is_err()
            {
                return AuthReply::Error("broker unavailable".to_owned());
            }
        }
        let receiver = lock_recover(&self.auth_rx);
        match receiver.recv_timeout(AUTH_REPLY_TIMEOUT) {
            Ok(reply) => reply,
            Err(_) => AuthReply::Error("broker unavailable".to_owned()),
        }
    }
}

#[cfg(unix)]
impl Drop for SessionClient {
    fn drop(&mut self) {
        use std::net::Shutdown;

        // Closing our end wakes the reader thread and lets the broker reap
        // the session immediately.
        let _ = lock_recover(&self.writer).shutdown(Shutdown::Both);
    }
}

// ---------------------------------------------------------------------------
// Non-Unix stubs
// ---------------------------------------------------------------------------

/// GUI-side session broker (stub: Unix sockets are unavailable here).
#[cfg(not(unix))]
pub struct SessionBroker {
    _resolver: AuthResolver,
}

#[cfg(not(unix))]
impl std::fmt::Debug for SessionBroker {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SessionBroker(<unsupported platform>)")
    }
}

#[cfg(not(unix))]
impl SessionBroker {
    /// Always succeeds; every operation on the stub is a no-op or refusal.
    pub fn new(auth_resolver: AuthResolver) -> Result<Self, CoreError> {
        Ok(Self {
            _resolver: auth_resolver,
        })
    }

    /// Socket path clients connect to (none on this platform).
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        Path::new("")
    }

    /// Registration always fails: no Unix socket, no broker session.
    ///
    /// # Errors
    ///
    /// Always returns [`CoreError::Adapter`].
    pub fn register_session(
        &self,
        _target: SessionTarget,
        _terminal: TerminalKind,
        _title: String,
    ) -> Result<PendingSession, CoreError> {
        Err(CoreError::Adapter(
            "session broker is only supported on Unix platforms".to_owned(),
        ))
    }

    /// Reap a pending session (no-op stub).
    pub fn cancel_pending(&self, _token: &str) {}

    /// Record the serving terminal (no-op stub).
    pub fn update_session_terminal(
        &self,
        _token: &str,
        _terminal: TerminalKind,
        _pane_id: Option<String>,
    ) {
    }

    /// Reuse never matches on this platform.
    #[must_use]
    pub fn reuse_session(&self, _vault_root: &Path, _connection_id: Uuid) -> Option<ReuseOutcome> {
        None
    }
}

/// Terminal-side broker client (stub: always unavailable here).
#[cfg(not(unix))]
pub struct SessionClient {
    wake_reconnect: Arc<AtomicBool>,
}

#[cfg(not(unix))]
impl std::fmt::Debug for SessionClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionClient")
            .field("connected", &false)
            .finish()
    }
}

#[cfg(not(unix))]
impl SessionClient {
    /// Connecting always fails on this platform.
    ///
    /// # Errors
    ///
    /// Always returns [`CoreError::Adapter`].
    pub fn connect_from_handoff(_path: &Path) -> Result<Self, CoreError> {
        Err(CoreError::Adapter(
            "session broker is only supported on Unix platforms".to_owned(),
        ))
    }

    /// Report the session lifecycle (no-op stub).
    pub fn notify_state(&self, _state: SessionState) {}

    /// Flag a broker `RECONNECT` would set (never set on this platform).
    #[must_use]
    pub fn wake_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.wake_reconnect)
    }

    /// Ask for reconnect credentials (always unavailable on this platform).
    #[must_use]
    pub fn request_auth(&self) -> AuthReply {
        AuthReply::Error("broker unavailable".to_owned())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    #[cfg(unix)]
    use std::os::unix::net::UnixStream;
    #[cfg(unix)]
    use std::sync::atomic::AtomicUsize;

    #[cfg(unix)]
    fn target(vault_root: &Path, connection_id: Uuid) -> SessionTarget {
        SessionTarget {
            vault_root: vault_root.to_path_buf(),
            connection_id,
            resolved_host: "prod.example.com".to_owned(),
            resolved_username: Some("alice".to_owned()),
        }
    }

    #[cfg(unix)]
    fn make_broker(resolver: AuthResolver) -> (Arc<SessionBroker>, PathBuf, Uuid) {
        let broker = Arc::new(SessionBroker::new(resolver).expect("broker"));
        let vault_root = broker
            .socket_path()
            .parent()
            .expect("broker dir")
            .to_path_buf()
            .join("vault");
        (broker, vault_root, Uuid::new_v4())
    }

    #[cfg(unix)]
    fn poll_until(mut condition: impl FnMut() -> bool) -> bool {
        for _ in 0..200 {
            if condition() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        condition()
    }

    #[cfg(unix)]
    #[test]
    fn token_equality_is_exact() {
        assert!(token_eq("abc123", "abc123"));
        assert!(!token_eq("abc123", "abc124"));
        assert!(!token_eq("abc123", "abc12"));
        assert!(!token_eq("abc123", "abc1234"));
        assert!(!token_eq("", "x"));
        assert!(token_eq("", ""));
    }

    #[cfg(unix)]
    #[test]
    fn sanitizes_auth_errors_to_one_capped_line() {
        let cleaned = sanitize_auth_error("bad\nnews\rhere");
        assert_eq!(cleaned, "bad news here");
        let long = sanitize_auth_error(&"x".repeat(1000));
        assert_eq!(long.chars().count(), 256);
    }

    #[cfg(unix)]
    #[test]
    fn attach_session_broker_arg_wraps_raw_ssh_and_record_and_injects_into_exec() {
        let pylora_bin = Path::new("/opt/pylora/bin/pylora");
        let handoff = Path::new("/run/user/1000/ps-0123456789ab/h-0123456789ab");

        // Raw ssh: wrapped in pylora exec --hold-on-error.
        let mut raw = LaunchSpec {
            program: "ssh".to_owned(),
            args: vec!["--".to_owned(), "alice@example.com".to_owned()],
            env: std::collections::BTreeMap::new(),
        };
        attach_session_broker_arg(&mut raw, pylora_bin, handoff).expect("attach raw");
        assert_eq!(raw.program, "/opt/pylora/bin/pylora");
        assert_eq!(
            raw.args,
            [
                "exec",
                "--hold-on-error",
                SESSION_BROKER_FLAG,
                "/run/user/1000/ps-0123456789ab/h-0123456789ab",
                "--",
                "ssh",
                "--",
                "alice@example.com",
            ]
            .map(str::to_owned)
        );

        // pylora exec wrapper: flag inserted before its `--`, no rewrap.
        let mut exec = LaunchSpec {
            program: "/opt/pylora/bin/pylora".to_owned(),
            args: vec![
                "exec".to_owned(),
                "--hold-on-error".to_owned(),
                "--".to_owned(),
                "ssh".to_owned(),
                "--".to_owned(),
                "alice@example.com".to_owned(),
            ],
            env: std::collections::BTreeMap::new(),
        };
        attach_session_broker_arg(&mut exec, pylora_bin, handoff).expect("attach exec");
        assert_eq!(
            exec.args,
            [
                "exec",
                "--hold-on-error",
                SESSION_BROKER_FLAG,
                "/run/user/1000/ps-0123456789ab/h-0123456789ab",
                "--",
                "ssh",
                "--",
                "alice@example.com",
            ]
            .map(str::to_owned)
        );
        // Idempotent: attaching again changes nothing.
        let once = exec.clone();
        attach_session_broker_arg(&mut exec, pylora_bin, handoff).expect("attach exec again");
        assert_eq!(exec, once);

        // pylora record wrapper: wrapped in an outer pylora exec.
        let mut record = LaunchSpec {
            program: "/opt/pylora/bin/pylora".to_owned(),
            args: vec![
                "record".to_owned(),
                "--vault-root".to_owned(),
                "/tmp/vault".to_owned(),
                "--".to_owned(),
                "ssh".to_owned(),
                "--".to_owned(),
                "alice@example.com".to_owned(),
            ],
            env: std::collections::BTreeMap::new(),
        };
        attach_session_broker_arg(&mut record, pylora_bin, handoff).expect("attach record");
        assert_eq!(record.program, "/opt/pylora/bin/pylora");
        assert_eq!(
            record.args,
            [
                "exec",
                "--hold-on-error",
                SESSION_BROKER_FLAG,
                "/run/user/1000/ps-0123456789ab/h-0123456789ab",
                "--",
                "/opt/pylora/bin/pylora",
                "record",
                "--vault-root",
                "/tmp/vault",
                "--",
                "ssh",
                "--",
                "alice@example.com",
            ]
            .map(str::to_owned)
        );
    }

    #[cfg(unix)]
    #[test]
    fn broker_socket_and_handoff_are_owner_only() {
        let (broker, vault_root, id) = make_broker(Arc::new(|_| Ok(None)));
        let pending = broker
            .register_session(
                target(&vault_root, id),
                TerminalKind::Ghostty,
                "conn".to_owned(),
            )
            .expect("register");
        assert_eq!(
            broker
                .socket_path()
                .metadata()
                .expect("socket meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let dir = broker.socket_path().parent().expect("dir");
        assert_eq!(
            dir.metadata().expect("dir meta").permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            pending
                .handoff_path
                .metadata()
                .expect("handoff meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // The token appears only inside the handoff payload, never in Debug.
        assert!(!format!("{pending:?}").contains(pending.token.as_str()));
        assert!(!format!("{broker:?}").contains(pending.token.as_str()));
        let payload = std::fs::read_to_string(&pending.handoff_path).expect("payload");
        assert!(payload.contains(pending.token.as_str()));
        assert!(payload.starts_with(broker.socket_path().to_str().expect("socket utf8")));
    }

    #[cfg(unix)]
    #[test]
    fn full_reuse_reconnect_and_auth_round_trip() {
        let calls = Arc::new(AtomicUsize::new(0));
        let auth_handoff = std::env::temp_dir().join(format!(
            "pylora-session-test-auth-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::write(&auth_handoff, "askpass-handoff").expect("auth handoff fixture");
        let resolver_calls = Arc::clone(&calls);
        let resolver_path = auth_handoff.clone();
        let (broker, vault_root, id) = make_broker(Arc::new(move |_| {
            resolver_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(resolver_path.clone()))
        }));

        let pending = broker
            .register_session(
                target(&vault_root, id),
                TerminalKind::Ghostty,
                "prod".to_owned(),
            )
            .expect("register");
        let handoff_path = pending.handoff_path.clone();
        assert!(handoff_path.is_file());

        let client = SessionClient::connect_from_handoff(&handoff_path).expect("client");
        // One-shot handoff consumed: wiped + unlinked on connect.
        assert!(!handoff_path.exists(), "handoff must be wiped and unlinked");

        client.notify_state(SessionState::Running);
        // Give the broker handler a beat to apply the state.
        assert!(poll_until(|| {
            broker.reuse_session(&vault_root, id) == Some(ReuseOutcome::Focused)
        }));

        // AUTH_REQUEST while Running: refused without calling the resolver.
        assert_eq!(
            client.request_auth(),
            AuthReply::Error("session is not awaiting reconnect".to_owned())
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "resolver must not run while Running"
        );

        client.notify_state(SessionState::Waiting);
        assert!(poll_until(|| {
            lock_recover(&broker.sessions)
                .get(pending.token.as_str())
                .is_some_and(|entry| lock_recover(entry).state == SessionState::Waiting)
        }));

        // Reuse while Waiting reconnects in place and wakes the client.
        let wake = client.wake_flag();
        assert!(!wake.load(Ordering::SeqCst));
        assert_eq!(
            broker.reuse_session(&vault_root, id),
            Some(ReuseOutcome::Reconnecting)
        );
        assert!(
            poll_until(|| wake.load(Ordering::SeqCst)),
            "RECONNECT must set the client's wake flag"
        );

        // Reconnect auth: broker is still Waiting, resolver mints a handoff.
        assert_eq!(
            client.request_auth(),
            AuthReply::Handoff(auth_handoff.clone())
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // A rapid second request is rate-limited without the resolver.
        assert_eq!(
            client.request_auth(),
            AuthReply::Error("reconnect auth rate-limited".to_owned())
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "rate limit must skip the resolver"
        );

        let _ = std::fs::remove_file(&auth_handoff);
    }

    #[cfg(unix)]
    #[test]
    fn auth_none_and_error_replies_round_trip() {
        // Ok(None) -> AUTH_NONE -> AuthReply::None.
        let (broker, vault_root, id) = make_broker(Arc::new(|_| Ok(None)));
        let pending = broker
            .register_session(
                target(&vault_root, id),
                TerminalKind::Ghostty,
                "none".to_owned(),
            )
            .expect("register");
        let client = SessionClient::connect_from_handoff(&pending.handoff_path).expect("client");
        client.notify_state(SessionState::Waiting);
        assert!(poll_until(|| {
            lock_recover(&broker.sessions)
                .get(pending.token.as_str())
                .is_some_and(|entry| lock_recover(entry).state == SessionState::Waiting)
        }));
        assert_eq!(client.request_auth(), AuthReply::None);
        drop(client);
        drop(broker);

        // Err(reason) -> AUTH_ERR <single-line reason>.
        let (broker, vault_root, id) = make_broker(Arc::new(|_| {
            Err("vault is locked\n— unlock Pylora".to_owned())
        }));
        let pending = broker
            .register_session(
                target(&vault_root, id),
                TerminalKind::Ghostty,
                "err".to_owned(),
            )
            .expect("register");
        let client = SessionClient::connect_from_handoff(&pending.handoff_path).expect("client");
        client.notify_state(SessionState::Waiting);
        assert!(poll_until(|| {
            lock_recover(&broker.sessions)
                .get(pending.token.as_str())
                .is_some_and(|entry| lock_recover(entry).state == SessionState::Waiting)
        }));
        assert_eq!(
            client.request_auth(),
            AuthReply::Error("vault is locked — unlock Pylora".to_owned())
        );
    }

    #[cfg(unix)]
    #[test]
    fn wrong_token_and_duplicate_hello_are_rejected() {
        let (broker, vault_root, id) = make_broker(Arc::new(|_| Ok(None)));
        let pending = broker
            .register_session(
                target(&vault_root, id),
                TerminalKind::Ghostty,
                "dup".to_owned(),
            )
            .expect("register");
        let socket_path = broker.socket_path().to_path_buf();

        // Wrong token: refused and the connection is closed.
        let mut rogue = UnixStream::connect(&socket_path).expect("rogue connect");
        rogue
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        rogue
            .write_all(b"HELLO not-the-token\n")
            .expect("rogue hello");
        assert_eq!(
            read_bounded_line(&mut rogue),
            None,
            "wrong token must be closed out"
        );
        drop(rogue);

        // Real client claims the session; a second HELLO with the same token
        // (read from the handoff before it was consumed) is rejected.
        let payload = std::fs::read_to_string(&pending.handoff_path).expect("payload");
        assert!(payload.contains(pending.token.as_str()));
        let client = SessionClient::connect_from_handoff(&pending.handoff_path).expect("client");
        client.notify_state(SessionState::Running);

        let mut second = UnixStream::connect(&socket_path).expect("second connect");
        second
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        second
            .write_all(format!("HELLO {}\n", pending.token.as_str()).as_bytes())
            .expect("second hello");
        assert_eq!(
            read_bounded_line(&mut second),
            None,
            "duplicate HELLO must be rejected"
        );

        // The legitimate client is unaffected.
        assert!(poll_until(|| {
            broker.reuse_session(&vault_root, id) == Some(ReuseOutcome::Focused)
        }));
    }

    #[cfg(unix)]
    #[test]
    fn client_disconnect_removes_session_and_vault_mismatch_never_reuses() {
        let (broker, vault_root, id) = make_broker(Arc::new(|_| Ok(None)));
        let pending = broker
            .register_session(
                target(&vault_root, id),
                TerminalKind::Ghostty,
                "gone".to_owned(),
            )
            .expect("register");
        let client = SessionClient::connect_from_handoff(&pending.handoff_path).expect("client");
        client.notify_state(SessionState::Running);

        // A different vault root never reuses this session.
        let other = vault_root.join("elsewhere");
        assert_eq!(broker.reuse_session(&other, id), None);
        assert!(poll_until(|| {
            broker.reuse_session(&vault_root, id) == Some(ReuseOutcome::Focused)
        }));

        drop(client);
        assert!(
            poll_until(|| broker.reuse_session(&vault_root, id).is_none()),
            "disconnect must remove the session from the broker"
        );
    }

    #[cfg(unix)]
    #[test]
    fn malformed_client_handoff_is_wiped_and_unlinked() {
        let dir =
            std::env::temp_dir().join(format!("pylora-session-test-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("h-bad");
        std::fs::write(&path, "only-one-line\n").expect("write malformed handoff");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let error = SessionClient::connect_from_handoff(&path).expect_err("malformed handoff");
        assert!(matches!(error, CoreError::Adapter(_)));
        assert!(
            !path.exists(),
            "malformed handoff must still be wiped and unlinked"
        );
        let _ = std::fs::remove_dir(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_session_handoff_is_rejected_and_target_untouched() {
        let dir =
            std::env::temp_dir().join(format!("pylora-session-test-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let target = dir.join("target");
        std::fs::write(&target, "untouched\n").expect("target fixture");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let link = dir.join("h-link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        assert!(
            SessionClient::connect_from_handoff(&link).is_err(),
            "symlinked handoff must be rejected"
        );
        assert!(link.is_symlink(), "symlink itself must remain");
        assert_eq!(
            std::fs::read_to_string(&target).expect("target"),
            "untouched\n"
        );
        wipe_handoff_file(&link);
        assert_eq!(
            std::fs::read_to_string(&target).expect("target"),
            "untouched\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn cancel_pending_wipes_the_unconsumed_handoff() {
        let (broker, vault_root, id) = make_broker(Arc::new(|_| Ok(None)));
        let pending = broker
            .register_session(
                target(&vault_root, id),
                TerminalKind::Ghostty,
                "cancel".to_owned(),
            )
            .expect("register");
        assert!(pending.handoff_path.is_file());
        broker.cancel_pending(pending.token.as_str());
        assert!(!pending.handoff_path.is_file());
        assert_eq!(broker.reuse_session(&vault_root, id), None);
    }

    #[cfg(unix)]
    #[test]
    fn notify_state_running_clears_stale_wake_flag() {
        let (broker, vault_root, id) = make_broker(Arc::new(|_| Ok(None)));
        let pending = broker
            .register_session(
                target(&vault_root, id),
                TerminalKind::Ghostty,
                "wake".to_owned(),
            )
            .expect("register");
        let client = SessionClient::connect_from_handoff(&pending.handoff_path).expect("client");
        let wake = client.wake_flag();
        wake.store(true, Ordering::SeqCst);
        client.notify_state(SessionState::Running);
        assert!(
            !wake.load(Ordering::SeqCst),
            "Running must clear a stale RECONNECT wake flag"
        );
        // Other states do not clear the flag.
        wake.store(true, Ordering::SeqCst);
        client.notify_state(SessionState::Waiting);
        assert!(wake.load(Ordering::SeqCst));
    }

    #[cfg(unix)]
    #[test]
    fn broker_drop_wipes_unconsumed_handoff_files() {
        let (broker, vault_root, id) = make_broker(Arc::new(|_| Ok(None)));
        let pending = broker
            .register_session(
                target(&vault_root, id),
                TerminalKind::Ghostty,
                "drop".to_owned(),
            )
            .expect("register");
        let handoff_path = pending.handoff_path.clone();
        let broker_dir = broker
            .socket_path()
            .parent()
            .expect("broker dir")
            .to_path_buf();
        assert!(handoff_path.is_file());
        drop(broker);
        assert!(!handoff_path.exists(), "drop must wipe unconsumed handoffs");
        assert!(!broker_dir.exists(), "drop must remove the broker dir");
    }
}
