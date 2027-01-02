//! On-disk session logs: verbatim `.raw` bytes, a clean VT100 `.log`, an optional
//! asciicast v2 `.cast`, and per-session `meta.json` metadata.
//!
//! Logs are sensitive transcripts, so the store keeps them in owner-only
//! (`0700` directory / `0600` file) locations under the platform state
//! directory and refuses any location inside a Git vault working tree.
//!
//! `meta.json` holds non-secret session metadata only (id, timestamps, exit
//! code, artifact sizes); it never contains transcript bytes or secrets.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use pylora_core::Uuid;
use serde::{Deserialize, Serialize};

use crate::{LoggingError, SecretRedactor, VtCleaner};

const RAW_EXTENSION: &str = "raw";
const CLEAN_EXTENSION: &str = "log";
const CAST_EXTENSION: &str = "cast";
/// Companion metadata suffix: `<session-id>.meta.json`.
const META_EXTENSION: &str = "meta.json";
/// Per-sink write buffer size for the streaming session writer.
const WRITE_BUFFER_CAPACITY: usize = 64 * 1024;
/// Seconds in one UTC day, used by [`utc_datetime`].
const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
/// Default session filename template: `<UTC timestamp>_<name>_<host>_<id>`.
pub const DEFAULT_FILENAME_TEMPLATE: &str = "{timestamp}_{name}_{host}_{id}";
/// Default per-session byte cap (512 MiB) before a session is truncated.
pub const DEFAULT_MAX_SESSION_BYTES: u64 = 512 * 1024 * 1024;
/// Marker written once when a session reaches its byte cap.
pub const LOG_TRUNCATED_MARKER: &[u8] = b"[LOG_TRUNCATED: session size limit reached]\n";

/// Upper bound on one reader-supplied line retained in memory.
///
/// Adversarial transcripts can contain a single unbounded line; capping the
/// retained prefix keeps bounded viewers and search from exhausting memory.
const MAX_LOG_LINE_BYTES: usize = 64 * 1024;

/// Total bytes that one clean-log search may read across all sessions.
pub const MAX_SEARCH_SCAN_BYTES: usize = 8 * 1024 * 1024;

/// Per-session writer limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLogOptions {
    /// Maximum input bytes accepted for one session; `None` is unlimited.
    pub max_session_bytes: Option<u64>,
    /// Also redact the `.raw` stream (default `false`: `.raw` is lossless).
    pub redact_raw: bool,
    /// Optional command argv recorded (redacted) in `meta.json`.
    pub argv: Vec<String>,
}

impl Default for SessionLogOptions {
    fn default() -> Self {
        Self {
            max_session_bytes: Some(DEFAULT_MAX_SESSION_BYTES),
            redact_raw: false,
            argv: Vec::new(),
        }
    }
}

impl SessionLogOptions {
    /// Builder form of the `redact_raw` flag.
    #[must_use]
    pub fn with_redact_raw(mut self, redact_raw: bool) -> Self {
        self.redact_raw = redact_raw;
        self
    }

    /// Builder form of the recorded command argv.
    #[must_use]
    pub fn with_argv<I, S>(mut self, argv: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.argv = argv.into_iter().map(Into::into).collect();
        self
    }
}

/// Directory shape used for a vault's session logs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogFolderLayout {
    /// `<base>/<vault-id>/<YYYY>/<MM>/<session>.{raw,log,cast}`.
    #[default]
    YearMonth,
    /// `<base>/<vault-id>/<session>.{raw,log,cast}`.
    Flat,
}

/// User-facing session log preferences.
///
/// Deserialized from the app config; [`Default`] stores the raw stream and the
/// clean transcript while leaving asciicast capture off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogSettings {
    /// Master switch for session logging; on by default.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Explicit log root, overriding the platform state directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_dir: Option<PathBuf>,
    /// Directory layout under the log root.
    #[serde(default)]
    pub layout: LogFolderLayout,
    /// Keep the lossless `.raw` byte stream.
    #[serde(default = "default_true")]
    pub store_raw: bool,
    /// Keep the escape-free `.log` transcript.
    #[serde(default = "default_true")]
    pub store_clean: bool,
    /// Also write an asciicast v2 `.cast` capture.
    #[serde(default)]
    pub enable_cast: bool,
    /// Session filename template; see [`format_session_id`] for the
    /// `{timestamp}`, `{name}`, `{host}`, and `{id}` placeholders.
    #[serde(default = "default_filename_template")]
    pub filename_template: String,
    /// Scrub known secrets and token/password patterns from every artifact.
    #[serde(default = "default_true")]
    pub redact_secrets: bool,
    /// Also redact the lossless `.raw` stream; off by default.
    #[serde(default)]
    pub redact_raw: bool,
}

impl LogSettings {
    /// True when at least one artifact (`.raw`, `.log`, or `.cast`) is on.
    #[must_use]
    pub fn any_sink_enabled(&self) -> bool {
        self.store_raw || self.store_clean || self.enable_cast
    }
}

impl Default for LogSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            custom_dir: None,
            layout: LogFolderLayout::default(),
            store_raw: true,
            store_clean: true,
            enable_cast: false,
            filename_template: default_filename_template(),
            redact_secrets: true,
            redact_raw: false,
        }
    }
}

/// Serde default for the artifact switches, which are on unless disabled.
const fn default_true() -> bool {
    true
}

/// Serde default for the session filename template.
fn default_filename_template() -> String {
    DEFAULT_FILENAME_TEMPLATE.to_owned()
}

/// Split `unix_secs` into its UTC `(year, month)`.
///
/// Pure civil-date arithmetic (Howard Hinnant's `civil_from_days`) so the
/// logging crate needs no date library.
#[must_use]
pub fn utc_year_month(unix_secs: u64) -> (u32, u8) {
    let (year, month, _, _, _, _) = utc_datetime(unix_secs);
    (year, month)
}

/// Split `unix_secs` into UTC `(year, month, day, hour, minute, second)`.
///
/// Pure civil-date arithmetic (Howard Hinnant's `civil_from_days`) so the
/// logging crate needs no date library.
#[must_use]
pub fn utc_datetime(unix_secs: u64) -> (u32, u8, u8, u8, u8, u8) {
    let days = (unix_secs / SECONDS_PER_DAY) as i64;
    let seconds_of_day = (unix_secs % SECONDS_PER_DAY) as u32;

    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    (
        year as u32,
        month as u8,
        day as u8,
        (seconds_of_day / 3_600) as u8,
        ((seconds_of_day % 3_600) / 60) as u8,
        (seconds_of_day % 60) as u8,
    )
}

/// Format a session id from `template` at `unix_secs` (UTC).
///
/// `{timestamp}` renders as `YYYYMMDD-HHMMSS`, `{name}`, `{host}`, and `{id}`
/// are sanitized to `[A-Za-z0-9-]` slugs. `{host}` is dropped when it is empty
/// or repeats `{name}`, so `router1` never renders as `router1_router1`. The
/// result is always accepted by the session-id validator.
#[must_use]
pub fn format_session_id(
    template: &str,
    name: &str,
    host: &str,
    short_id: &str,
    unix_secs: u64,
) -> String {
    let (year, month, day, hour, minute, second) = utc_datetime(unix_secs);
    let timestamp = format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}");

    let name = sanitize_fragment(name);
    let mut host = sanitize_fragment(host);
    if host.is_empty() || host.eq_ignore_ascii_case(&name) {
        host.clear();
    }
    let id = sanitize_fragment(short_id);

    let rendered = template
        .replace("{timestamp}", &timestamp)
        .replace("{name}", &name)
        .replace("{host}", &host)
        .replace("{id}", &id);

    let mut slug = String::with_capacity(rendered.len());
    for character in rendered.chars() {
        let separator = matches!(character, '_' | '-');
        let keep = character.is_ascii_alphanumeric()
            || (separator
                && !slug.is_empty()
                && !matches!(slug.as_bytes().last(), Some(b'_' | b'-')));
        if keep {
            slug.push(character);
        }
    }
    let slug = slug.trim_matches(['_', '-']);
    if slug.is_empty() {
        "session".to_owned()
    } else {
        slug.to_owned()
    }
}

/// [`format_session_id`] for the current UTC time.
#[must_use]
pub fn format_session_id_now(template: &str, name: &str, host: &str, short_id: &str) -> String {
    format_session_id(template, name, host, short_id, unix_now())
}

/// Slugify one template fragment: runs of non-alphanumerics become `-`.
fn sanitize_fragment(value: &str) -> String {
    let mut slug = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_ascii_alphanumeric() {
            slug.push(character);
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    slug.trim_matches('-').to_owned()
}

/// Current wall-clock time in seconds since the Unix epoch.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Files written for one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLogPaths {
    /// Verbatim PTY stdout bytes, present unless raw storage was disabled.
    pub raw_path: Option<PathBuf>,
    /// Escape-free VT100 transcript, present unless cleaning was disabled.
    pub clean_path: Option<PathBuf>,
    /// Asciicast v2 capture, present only when casting was enabled.
    pub cast_path: Option<PathBuf>,
}

/// Non-secret metadata recorded next to a session's log artifacts.
///
/// Written to `<session-id>.meta.json` (`0600`) when a session finishes. It
/// never carries transcript contents, environment, or secrets; `argv` is
/// redacted before it reaches disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMetadata {
    /// Session identifier shared by the session's artifacts.
    pub session_id: String,
    /// Wall-clock start time in seconds since the Unix epoch.
    pub started_at_unix: u64,
    /// Wall-clock finish time in seconds since the Unix epoch.
    pub finished_at_unix: u64,
    /// Recorded session duration in milliseconds.
    pub duration_ms: u64,
    /// Exit code reported by the recorded child, absent when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Command argv (secrets redacted), omitted when not recorded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argv: Vec<String>,
    /// Size of the `.log` artifact in bytes (`0` when not stored).
    pub clean_log_bytes: u64,
    /// Size of the `.raw` artifact in bytes (`0` when not stored).
    pub raw_bytes: u64,
    /// Size of the `.cast` artifact in bytes (`0` when not stored).
    pub cast_bytes: u64,
}

/// Listed artifacts and sizes of a finished or in-progress session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLogSummary {
    /// Session identifier shared by the session's artifacts.
    pub session_id: String,
    /// Verbatim PTY stdout bytes, when the `.raw` artifact exists.
    pub raw_path: Option<PathBuf>,
    /// Escape-free transcript, when it exists.
    pub clean_path: Option<PathBuf>,
    /// Asciicast v2 capture, when it exists.
    pub cast_path: Option<PathBuf>,
    /// Size of the `.raw` file in bytes, when it exists.
    pub raw_bytes: Option<u64>,
    /// Size of the `.log` file in bytes, when it exists.
    pub clean_bytes: Option<u64>,
    /// Exit code from `meta.json`, absent for legacy sessions without it.
    pub exit_code: Option<i32>,
    /// Recorded duration in milliseconds from `meta.json`, absent for legacy
    /// sessions without it.
    pub duration_ms: Option<u64>,
    /// Wall-clock start time in seconds since the Unix epoch.
    ///
    /// Taken from `meta.json`, or from the session artifact's modification time
    /// for legacy sessions that predate it; `None` when neither is readable.
    pub started_at_unix: Option<u64>,
}

/// Bounds for reading a window of a session's clean `.log` transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogReadOptions {
    /// Number of leading lines to skip (0-based).
    pub offset_lines: usize,
    /// Maximum number of lines to return.
    pub max_lines: usize,
    /// Maximum total bytes of returned line content.
    pub max_bytes: usize,
}

impl Default for LogReadOptions {
    fn default() -> Self {
        Self {
            offset_lines: 0,
            max_lines: 500,
            max_bytes: 512 * 1024,
        }
    }
}

/// One bounded page of a clean session transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogReadPage {
    /// The requested window of lines, without trailing newlines.
    pub lines: Vec<String>,
    /// Number of lines scanned from the start of the file, including skipped
    /// lines and any line that did not fit within the page limits.
    pub total_lines_scanned: usize,
    /// True when reading stopped early (more lines remained) or a line was
    /// length-capped.
    pub truncated: bool,
}

/// One line matching a full-text search across clean session transcripts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogSearchMatch {
    /// Session identifier owning the matched transcript.
    pub session_id: String,
    /// Connection name when recorded in session metadata; currently absent
    /// for metadata written by this crate.
    pub connection_name: Option<String>,
    /// 1-indexed line number within the clean `.log` file.
    pub line_number: usize,
    /// Matched line content (bounded to the reader's per-line cap).
    pub line: String,
}

/// Base directory layout for session logs (`<base>/<vault-id>/<session>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLogStore {
    base_dir: PathBuf,
    layout: LogFolderLayout,
}

impl SessionLogStore {
    /// Use `base_dir` as the log root with the default [`LogFolderLayout`].
    #[must_use]
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        Self {
            base_dir: base_dir.into(),
            layout: LogFolderLayout::default(),
        }
    }

    /// Use `base_dir` as the log root with an explicit directory layout.
    #[must_use]
    pub fn with_layout(base_dir: impl Into<PathBuf>, layout: LogFolderLayout) -> Self {
        Self {
            base_dir: base_dir.into(),
            layout,
        }
    }

    /// Use `base_dir` and the layout from `settings`.
    #[must_use]
    pub fn with_settings(base_dir: impl Into<PathBuf>, settings: &LogSettings) -> Self {
        Self::with_layout(base_dir, settings.layout)
    }

    /// Directory layout used by [`Self::create_session`].
    #[must_use]
    pub fn layout(&self) -> LogFolderLayout {
        self.layout
    }

    /// Change the directory layout used by [`Self::create_session`].
    pub fn set_layout(&mut self, layout: LogFolderLayout) {
        self.layout = layout;
    }

    /// Resolve the platform state directory for session logs.
    ///
    /// Uses `$XDG_STATE_HOME/pylora/logs` (falling back to
    /// `$HOME/.local/state/pylora/logs`) on Unix and
    /// `%LOCALAPPDATA%\pylora\logs` on Windows.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::Io`] when no state directory can be resolved
    /// from the environment.
    #[cfg(unix)]
    pub fn default_xdg() -> Result<Self, LoggingError> {
        let state_dir = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state"))
            })
            .ok_or_else(|| {
                LoggingError::Io(std::io::Error::other(
                    "neither XDG_STATE_HOME nor HOME is set",
                ))
            })?;
        Ok(Self::new(state_dir.join("pylora").join("logs")))
    }

    /// Resolve the platform state directory for session logs.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::Io`] when `%LOCALAPPDATA%` is unset.
    #[cfg(windows)]
    pub fn default_xdg() -> Result<Self, LoggingError> {
        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .ok_or_else(|| LoggingError::Io(std::io::Error::other("%LOCALAPPDATA% is not set")))?;
        Ok(Self::new(
            PathBuf::from(local_app_data).join("pylora").join("logs"),
        ))
    }

    /// Resolve the platform state directory for session logs.
    ///
    /// # Errors
    ///
    /// Always returns [`LoggingError::Io`] on platforms without a state
    /// directory convention.
    #[cfg(not(any(unix, windows)))]
    pub fn default_xdg() -> Result<Self, LoggingError> {
        Err(LoggingError::Io(std::io::Error::other(
            "no state directory convention on this platform",
        )))
    }

    /// Root directory holding every vault's session logs.
    #[must_use]
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    /// Reject a log root that sits inside `vault_root`.
    ///
    /// Both sides are canonicalised so symlinks and `..` segments cannot hide a
    /// nested location. A root that does not exist yet is resolved through its
    /// deepest existing ancestor.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::LogInsideVault`] when the log root equals or is a
    /// descendant of `vault_root`, and [`LoggingError::Io`] when a path cannot
    /// be resolved.
    pub fn assert_outside_vault(&self, vault_root: &Path) -> Result<(), LoggingError> {
        let vault_root = normalize(vault_root)?;
        let base_dir = normalize(&self.base_dir)?;
        if base_dir == vault_root || base_dir.starts_with(&vault_root) {
            return Err(LoggingError::LogInsideVault(self.base_dir.clone()));
        }
        Ok(())
    }

    /// Create the `.raw`, `.log`, and optional `.cast` files for a session.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::InvalidSessionId`] for a session id that could
    /// escape the log directory, [`LoggingError::LogInsideVault`] when the log
    /// root is inside `vault_root`, and [`LoggingError::Io`] or
    /// [`LoggingError::Serialize`] on filesystem or header failure.
    pub fn create_session(
        &self,
        vault_root: &Path,
        vault_id: Uuid,
        session_id: &str,
        enable_cast: bool,
        cols: u16,
        rows: u16,
    ) -> Result<SessionLogWriter, LoggingError> {
        self.create_session_with_layout(
            vault_root,
            vault_id,
            session_id,
            self.layout,
            enable_cast,
            cols,
            rows,
        )
    }

    /// Create the session artifacts under `layout`.
    ///
    /// [`LogFolderLayout::YearMonth`] adds the current UTC `<YYYY>/<MM>`
    /// subdirectories under the vault's log directory.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::InvalidSessionId`] for a session id that could
    /// escape the log directory, [`LoggingError::LogInsideVault`] when the log
    /// root is inside `vault_root`, and [`LoggingError::Io`] or
    /// [`LoggingError::Serialize`] on filesystem or header failure.
    #[allow(clippy::too_many_arguments)]
    pub fn create_session_with_layout(
        &self,
        vault_root: &Path,
        vault_id: Uuid,
        session_id: &str,
        layout: LogFolderLayout,
        enable_cast: bool,
        cols: u16,
        rows: u16,
    ) -> Result<SessionLogWriter, LoggingError> {
        self.create_session_with_options(
            vault_root,
            vault_id,
            session_id,
            layout,
            true,
            true,
            enable_cast,
            cols,
            rows,
        )
    }

    /// Create the session artifacts, skipping the disabled sinks.
    ///
    /// [`LogFolderLayout::YearMonth`] adds the current UTC `<YYYY>/<MM>`
    /// subdirectories under the vault's log directory.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::InvalidSessionId`] for a session id that could
    /// escape the log directory, [`LoggingError::LogInsideVault`] when the log
    /// root is inside `vault_root`, and [`LoggingError::Io`] or
    /// [`LoggingError::Serialize`] on filesystem or header failure.
    #[allow(clippy::too_many_arguments)]
    pub fn create_session_with_options(
        &self,
        vault_root: &Path,
        vault_id: Uuid,
        session_id: &str,
        layout: LogFolderLayout,
        store_raw: bool,
        store_clean: bool,
        enable_cast: bool,
        cols: u16,
        rows: u16,
    ) -> Result<SessionLogWriter, LoggingError> {
        self.create_session_inner(
            vault_root,
            vault_id,
            session_id,
            layout,
            store_raw,
            store_clean,
            enable_cast,
            cols,
            rows,
            &SessionLogOptions::default(),
        )
    }

    /// Create the session artifacts with explicit [`SessionLogOptions`].
    ///
    /// # Errors
    ///
    /// Same failures as [`Self::create_session_with_options`].
    #[allow(clippy::too_many_arguments)]
    pub fn create_session_with_log_options(
        &self,
        vault_root: &Path,
        vault_id: Uuid,
        session_id: &str,
        layout: LogFolderLayout,
        store_raw: bool,
        store_clean: bool,
        enable_cast: bool,
        cols: u16,
        rows: u16,
        options: &SessionLogOptions,
    ) -> Result<SessionLogWriter, LoggingError> {
        self.create_session_inner(
            vault_root,
            vault_id,
            session_id,
            layout,
            store_raw,
            store_clean,
            enable_cast,
            cols,
            rows,
            options,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_session_inner(
        &self,
        vault_root: &Path,
        vault_id: Uuid,
        session_id: &str,
        layout: LogFolderLayout,
        store_raw: bool,
        store_clean: bool,
        enable_cast: bool,
        cols: u16,
        rows: u16,
        options: &SessionLogOptions,
    ) -> Result<SessionLogWriter, LoggingError> {
        validate_session_id(session_id)?;
        self.assert_outside_vault(vault_root)?;

        create_private_dir(&self.base_dir)?;
        let vault_dir = self.base_dir.join(vault_id.to_string());
        create_private_dir(&vault_dir)?;

        let session_dir = match layout {
            LogFolderLayout::Flat => vault_dir,
            LogFolderLayout::YearMonth => {
                let (year, month) = utc_year_month(unix_now());
                let month_dir = vault_dir.join(year.to_string()).join(format!("{month:02}"));
                create_private_dir(&month_dir)?;
                month_dir
            }
        };

        // Never append to or clobber an earlier session reusing this id
        // (e.g. a template without `{timestamp}`/`{id}`): suffix a fresh one.
        let base_session_id = session_id.to_owned();
        let mut session_id = base_session_id.clone();
        while session_artifacts_exist(&session_dir, &session_id) {
            session_id = format!("{base_session_id}-{}", random_hex_suffix());
        }

        let raw_path = store_raw.then(|| session_dir.join(format!("{session_id}.{RAW_EXTENSION}")));
        let clean_path =
            store_clean.then(|| session_dir.join(format!("{session_id}.{CLEAN_EXTENSION}")));
        let meta_path = session_dir.join(format!("{session_id}.{META_EXTENSION}"));
        let started_at_unix = unix_now();
        let buffer = |file: File| BufWriter::with_capacity(WRITE_BUFFER_CAPACITY, file);
        let raw = raw_path
            .as_ref()
            .map(|path| open_private(path).map(buffer))
            .transpose()?;
        let clean = clean_path
            .as_ref()
            .map(|path| open_private(path).map(buffer))
            .transpose()?;

        let mut cast = None;
        let mut cast_path = None;
        if enable_cast {
            let path = session_dir.join(format!("{session_id}.{CAST_EXTENSION}"));
            let mut file = open_private(&path)?;
            let header = CastHeader {
                version: 2,
                width: cols,
                height: rows,
                timestamp: started_at_unix,
            };
            writeln!(file, "{}", serde_json::to_string(&header)?)?;
            cast = Some(buffer(file));
            cast_path = Some(path);
        }

        let width = if cols == 0 { 80 } else { usize::from(cols) };
        let height = if rows == 0 { 24 } else { usize::from(rows) };
        Ok(SessionLogWriter {
            session_id: session_id.to_owned(),
            raw_path,
            clean_path,
            cast_path,
            meta_path,
            raw,
            clean,
            cast,
            cast_utf8: Vec::new(),
            line_buf: Vec::new(),
            cleaner: VtCleaner::with_size(width, height).with_streaming(true),
            redactor: Some(SecretRedactor::new()),
            clean_redactor: Some(SecretRedactor::new()),
            redact_raw: options.redact_raw,
            argv: options.argv.clone(),
            max_session_bytes: options.max_session_bytes,
            session_bytes: 0,
            truncated: false,
            started_at_unix,
            started: Instant::now(),
            last_flush: None,
            unflushed_bytes: 0,
        })
    }

    /// List this vault's logged sessions, newest (highest id) first.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::Io`] when the log directory cannot be read.
    pub fn list_sessions(&self, vault_id: Uuid) -> Result<Vec<SessionLogSummary>, LoggingError> {
        let vault_dir = self.base_dir.join(vault_id.to_string());
        let mut sessions = Vec::new();
        let mut seen = std::collections::HashSet::new();
        collect_sessions(&vault_dir, 0, &mut seen, &mut sessions)?;
        sessions.sort_by(|left, right| right.session_id.cmp(&left.session_id));
        Ok(sessions)
    }

    /// List sessions across the store after asserting the log root is outside
    /// `vault_root` (when supplied).
    ///
    /// Symlinks anywhere in the log tree are rejected rather than followed.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::LogInsideVault`] when the log root sits inside
    /// `vault_root`, and [`LoggingError::Io`] when listing fails or encounters
    /// a symlink.
    pub fn list_sessions_outside_vault(
        &self,
        vault_root: Option<&Path>,
    ) -> Result<Vec<SessionLogSummary>, LoggingError> {
        if let Some(vault_root) = vault_root {
            self.assert_outside_vault(vault_root)?;
        }
        let mut sessions = Vec::new();
        let mut seen = std::collections::HashSet::new();
        collect_sessions(&self.base_dir, 0, &mut seen, &mut sessions)?;
        sessions.sort_by(|left, right| right.session_id.cmp(&left.session_id));
        Ok(sessions)
    }

    /// Read a bounded window of a session's clean `.log` transcript.
    ///
    /// The session must belong to `vault_id`; the session id is validated as a
    /// single safe path component and the resolved file must stay strictly
    /// inside `<base_dir>/<vault_id>`; symlinks are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::InvalidSessionId`] for an unsafe id,
    /// [`LoggingError::Io`] when the session or clean transcript is missing,
    /// cannot be resolved, or fails path/symlink checks.
    pub fn read_clean_log(
        &self,
        vault_id: Uuid,
        session_id: &str,
        opts: &LogReadOptions,
    ) -> Result<LogReadPage, LoggingError> {
        let path = self.locate_clean_log(vault_id, session_id)?;
        let file = File::open(path)?;
        let mut reader = BufReader::new(file);
        let mut lines = Vec::new();
        let mut total_lines_scanned = 0usize;
        let mut bytes_used = 0usize;
        let mut truncated = false;

        loop {
            if lines.len() >= opts.max_lines {
                if !reader.fill_buf()?.is_empty() {
                    truncated = true;
                }
                break;
            }
            let Some((raw, line_truncated, _)) =
                read_line_bounded(&mut reader, MAX_LOG_LINE_BYTES)?
            else {
                break;
            };
            let line_index = total_lines_scanned;
            total_lines_scanned += 1;
            if line_index < opts.offset_lines {
                continue;
            }
            let line = String::from_utf8_lossy(&raw).into_owned();
            if bytes_used.saturating_add(line.len()) > opts.max_bytes {
                truncated = true;
                break;
            }
            bytes_used += line.len();
            lines.push(line);
            if line_truncated {
                truncated = true;
                break;
            }
        }

        Ok(LogReadPage {
            lines,
            total_lines_scanned,
            truncated,
        })
    }

    /// Search `vault_id`'s clean `.log` transcripts, newest session first.
    ///
    /// An empty query yields no matches. Each line is length-bounded and the
    /// total bytes scanned across all sessions are capped at
    /// [`MAX_SEARCH_SCAN_BYTES`] so an adversarial transcript cannot allocate
    /// unbounded memory or stall the caller. `line_number` is 1-indexed per
    /// session.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::Io`] when listing the vault's sessions or
    /// opening a clean transcript fails (including symlink rejection).
    pub fn search_clean_logs(
        &self,
        vault_id: Uuid,
        query: &str,
        case_sensitive: bool,
        max_matches: usize,
    ) -> Result<Vec<LogSearchMatch>, LoggingError> {
        if query.is_empty() || max_matches == 0 {
            return Ok(Vec::new());
        }
        let query_lower = query.to_lowercase();
        let sessions = self.list_sessions(vault_id)?;
        let mut matches = Vec::new();
        let mut scanned_bytes = 0usize;

        for summary in sessions {
            if scanned_bytes >= MAX_SEARCH_SCAN_BYTES {
                break;
            }
            let Some(clean_path) = summary.clean_path.as_deref() else {
                continue;
            };
            let path = self.verify_store_file(vault_id, clean_path)?;
            let file = File::open(path)?;
            let remaining = MAX_SEARCH_SCAN_BYTES - scanned_bytes;
            let mut reader = BufReader::new(file.take(remaining as u64));
            let mut line_number = 0usize;
            while let Some((raw, _, consumed)) = read_line_bounded(&mut reader, MAX_LOG_LINE_BYTES)?
            {
                scanned_bytes = scanned_bytes.saturating_add(consumed);
                line_number += 1;
                let line = String::from_utf8_lossy(&raw).into_owned();
                let is_match = if case_sensitive {
                    line.contains(query)
                } else {
                    line.to_lowercase().contains(&query_lower)
                };
                if is_match {
                    matches.push(LogSearchMatch {
                        session_id: summary.session_id.clone(),
                        connection_name: None,
                        line_number,
                        line,
                    });
                    if matches.len() >= max_matches {
                        return Ok(matches);
                    }
                }
            }
        }
        Ok(matches)
    }

    /// Resolve one session's clean `.log` path through the validated vault
    /// listing.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::InvalidSessionId`] for an unsafe id,
    /// [`LoggingError::Io`] when the session or clean transcript is missing
    /// or escapes `<base_dir>/<vault_id>`.
    pub fn clean_log_path(
        &self,
        vault_id: Uuid,
        session_id: &str,
    ) -> Result<PathBuf, LoggingError> {
        self.locate_clean_log(vault_id, session_id)
    }

    /// Resolve one session's clean `.log` through the validated vault listing.
    fn locate_clean_log(&self, vault_id: Uuid, session_id: &str) -> Result<PathBuf, LoggingError> {
        validate_session_id(session_id)?;
        let sessions = self.list_sessions(vault_id)?;
        let summary = sessions
            .into_iter()
            .find(|summary| summary.session_id == session_id)
            .ok_or_else(|| {
                LoggingError::Io(std::io::Error::new(
                    ErrorKind::NotFound,
                    format!("session log not found: {session_id}"),
                ))
            })?;
        let clean_path = summary.clean_path.ok_or_else(|| {
            LoggingError::Io(std::io::Error::new(
                ErrorKind::NotFound,
                format!("session has no clean log: {session_id}"),
            ))
        })?;
        self.verify_store_file(vault_id, &clean_path)
    }

    /// Reject symlinks and ensure `path` canonicalises strictly inside the
    /// vault's own log directory (`<base_dir>/<vault_id>`).
    fn verify_store_file(&self, vault_id: Uuid, path: &Path) -> Result<PathBuf, LoggingError> {
        reject_symlink(path)?;
        let vault_dir = normalize(&self.base_dir.join(vault_id.to_string()))?;
        let base = normalize(&self.base_dir)?;
        let canonical = path.canonicalize()?;
        if !canonical.starts_with(&vault_dir) || !canonical.starts_with(&base) {
            return Err(LoggingError::Io(std::io::Error::new(
                ErrorKind::PermissionDenied,
                format!("log path escapes vault log directory: {}", path.display()),
            )));
        }
        let metadata = fs::symlink_metadata(&canonical)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(LoggingError::Io(std::io::Error::new(
                ErrorKind::PermissionDenied,
                format!("log path is not a regular file: {}", path.display()),
            )));
        }
        Ok(canonical)
    }
}

/// Streaming writer for one session's raw, clean, cast, and metadata artifacts.
#[derive(Debug)]
pub struct SessionLogWriter {
    session_id: String,
    raw_path: Option<PathBuf>,
    clean_path: Option<PathBuf>,
    cast_path: Option<PathBuf>,
    meta_path: PathBuf,
    raw: Option<BufWriter<File>>,
    clean: Option<BufWriter<File>>,
    cast: Option<BufWriter<File>>,
    /// Pending incomplete UTF-8 bytes for the next asciicast event.
    cast_utf8: Vec<u8>,
    /// Reused per-chunk line scratch space so huge dumps stay O(1) in memory.
    line_buf: Vec<String>,
    cleaner: VtCleaner,
    /// Streaming redactor for `.log`/`.cast` (and `.raw` when `redact_raw`).
    redactor: Option<SecretRedactor>,
    /// Dedicated redactor for clean-line defense in depth, kept separate
    /// from the stream redactor so re-redacting a cleaned line can
    /// never corrupt the stream redactor's PEM-block state.
    clean_redactor: Option<SecretRedactor>,
    /// Whether the `.raw` stream is also redacted (default false: lossless).
    redact_raw: bool,
    /// Command argv recorded (redacted) in `meta.json`.
    argv: Vec<String>,
    /// Per-session input byte cap; `None` is unlimited.
    max_session_bytes: Option<u64>,
    /// Input bytes accepted so far toward `max_session_bytes`.
    session_bytes: u64,
    /// Whether the truncation marker has been emitted and input is dropped.
    truncated: bool,
    /// Wall-clock start time, recorded in `meta.json`.
    started_at_unix: u64,
    started: Instant,
    /// Last sink flush time; `None` ensures the first chunk flushes immediately
    /// for live tailing while sustained bursts coalesce syscalls.
    last_flush: Option<Instant>,
    /// Bytes written since the last flush.
    unflushed_bytes: usize,
}

impl SessionLogWriter {
    /// Register a literal secret that must never reach any artifact.
    ///
    /// Has no effect while redaction is disabled.
    pub fn add_known_secret(&mut self, secret: impl Into<String>) {
        let secret = secret.into();
        if let Some(redactor) = self.redactor.as_mut() {
            redactor.add_known_secret(secret.clone());
        }
        if let Some(clean_redactor) = self.clean_redactor.as_mut() {
            clean_redactor.add_known_secret(secret);
        }
    }

    /// Cap the input bytes accepted for this session (`None` = unlimited).
    pub fn set_max_session_bytes(&mut self, max_session_bytes: Option<u64>) {
        self.max_session_bytes = max_session_bytes;
    }

    /// Apply [`SessionLogOptions`] to this writer.
    pub fn set_session_options(&mut self, options: &SessionLogOptions) {
        self.max_session_bytes = options.max_session_bytes;
        self.redact_raw = options.redact_raw;
        if !options.argv.is_empty() {
            self.argv.clone_from(&options.argv);
        }
    }

    /// Record command argv for `meta.json` (redacted before writing).
    pub fn set_argv<I, S>(&mut self, argv: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.argv = argv.into_iter().map(Into::into).collect();
    }

    /// Builder form of [`Self::set_argv`].
    #[must_use]
    pub fn with_argv<I, S>(mut self, argv: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_argv(argv);
        self
    }

    /// Toggle redaction of the `.raw` stream (default false: lossless raw).
    pub fn set_redact_raw(&mut self, redact_raw: bool) {
        self.redact_raw = redact_raw;
    }

    /// Builder form of [`Self::set_redact_raw`].
    #[must_use]
    pub fn with_redact_raw(mut self, redact_raw: bool) -> Self {
        self.redact_raw = redact_raw;
        self
    }

    /// Builder form of [`Self::set_max_session_bytes`].
    #[must_use]
    pub fn with_max_session_bytes(mut self, max_session_bytes: Option<u64>) -> Self {
        self.max_session_bytes = max_session_bytes;
        self
    }

    /// Enable or disable redaction for the chunks written from now on.
    pub fn set_redaction_enabled(&mut self, enabled: bool) {
        if enabled {
            self.redactor.get_or_insert_with(SecretRedactor::new);
            self.clean_redactor.get_or_insert_with(SecretRedactor::new);
        } else {
            self.redactor = None;
            self.clean_redactor = None;
        }
    }

    /// Append one chunk of PTY stdout to every enabled artifact.
    ///
    /// `.raw` receives the exact chunk bytes by default (lossless); `.log`
    /// and `.cast` receive the streaming-redacted bytes so a secret split
    /// across chunks is reassembled first. Set `redact_raw` to redact `.raw`
    /// too. Chunks beyond the per-session byte cap are dropped after a single
    /// [`LOG_TRUNCATED_MARKER`] line.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::Io`] or [`LoggingError::Serialize`] when a sink
    /// cannot be written.
    pub fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), LoggingError> {
        if self.truncated {
            return Ok(());
        }
        let accepted = self.session_bytes.saturating_add(bytes.len() as u64);
        if self.max_session_bytes.is_some_and(|cap| accepted > cap) {
            // Flush pre-cap buffered bytes first so ordering is preserved,
            // then emit the marker once and drop this and later chunks.
            let flushed = self
                .redactor
                .as_mut()
                .map(|redactor| redactor.flush_stream());
            if let Some(flushed) = flushed.filter(|flushed| !flushed.is_empty()) {
                self.write_redacted_sinks_with_raw(&flushed)?;
            }
            self.write_raw_bytes(LOG_TRUNCATED_MARKER)?;
            self.write_redacted_sinks(LOG_TRUNCATED_MARKER)?;
            self.truncated = true;
            return self.flush();
        }
        self.session_bytes = accepted;

        if !self.redact_raw {
            self.write_raw_bytes(bytes)?;
        }
        let redacted = self
            .redactor
            .as_mut()
            .map(|redactor| redactor.redact_stream_chunk(bytes));
        let rendered = redacted.as_deref().unwrap_or(bytes);
        if self.redact_raw {
            self.write_raw_bytes(rendered)?;
        }
        // Even when the streaming redactor buffered a partial line (empty
        // output), still emit the per-chunk cast event for this chunk.
        self.write_redacted_sinks(rendered)?;
        self.unflushed_bytes = self.unflushed_bytes.saturating_add(bytes.len());
        // Flush immediately on the first chunk, on any short read (< 4 KiB,
        // which covers interactive prompts, single lines, and the tail chunk of
        // every burst so idle sessions never leave buffered output behind), or
        // when sustained full-buffer bursts cross 16 KiB / 50 ms.
        let should_flush = bytes.len() < 4096
            || match self.last_flush {
                None => true,
                Some(last) => {
                    self.unflushed_bytes >= 16 * 1024
                        || last.elapsed() >= std::time::Duration::from_millis(50)
                }
            };
        if should_flush {
            self.flush()?;
        }
        Ok(())
    }

    fn write_raw_bytes(&mut self, bytes: &[u8]) -> Result<(), LoggingError> {
        if let Some(raw) = self.raw.as_mut() {
            raw.write_all(bytes)?;
        }
        Ok(())
    }

    fn write_redacted_sinks_with_raw(&mut self, bytes: &[u8]) -> Result<(), LoggingError> {
        if self.redact_raw {
            self.write_raw_bytes(bytes)?;
        }
        self.write_redacted_sinks(bytes)
    }

    /// Write redacted bytes to the clean and cast sinks (and raw when redacted
    /// raw is enabled, handled by the caller).
    fn write_redacted_sinks(&mut self, bytes: &[u8]) -> Result<(), LoggingError> {
        if self.clean.is_some() {
            self.cleaner.process(bytes, &mut self.line_buf);
            self.write_clean_lines()?;
        }
        let cast_text = if self.cast.is_some() {
            self.cast_utf8.extend_from_slice(bytes);
            Some(extract_valid_utf8(&mut self.cast_utf8, false))
        } else {
            None
        };
        if let Some(text) = cast_text
            && let Some(cast) = self.cast.as_mut()
        {
            let event = serde_json::to_string(&text)?;
            let elapsed = self.started.elapsed().as_secs_f64();
            writeln!(cast, "[{elapsed}, \"o\", {event}]")?;
        }
        Ok(())
    }

    fn write_cast_final_utf8(&mut self) -> Result<(), LoggingError> {
        if self.cast_utf8.is_empty() || self.cast.is_none() {
            return Ok(());
        }
        let text = extract_valid_utf8(&mut self.cast_utf8, true);
        if let Some(cast) = self.cast.as_mut() {
            let event = serde_json::to_string(&text)?;
            let elapsed = self.started.elapsed().as_secs_f64();
            writeln!(cast, "[{elapsed}, \"o\", {event}]")?;
        }
        Ok(())
    }

    /// Flush all active log sinks to the OS so mid-session reads and crash
    /// recovery see every chunk written so far.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::Io`] when a sink cannot be flushed.
    pub fn flush(&mut self) -> Result<(), LoggingError> {
        for sink in [self.raw.as_mut(), self.clean.as_mut(), self.cast.as_mut()]
            .into_iter()
            .flatten()
        {
            sink.flush()?;
        }
        self.last_flush = Some(Instant::now());
        self.unflushed_bytes = 0;
        Ok(())
    }

    /// Flush the pending partial line and every writer, returning the paths.
    ///
    /// The companion `meta.json` is written without an exit code; use
    /// [`Self::finish_with_exit_code`] to record one.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::Io`] or [`LoggingError::Serialize`] when a sink
    /// or the metadata file cannot be written.
    pub fn finish(self) -> Result<SessionLogPaths, LoggingError> {
        let summary = self.finish_with_exit_code(None)?;
        Ok(SessionLogPaths {
            raw_path: summary.raw_path,
            clean_path: summary.clean_path,
            cast_path: summary.cast_path,
        })
    }

    /// Flush every sink, write `meta.json`, and summarize the session.
    ///
    /// `meta.json` records the session id, wall-clock start and finish times,
    /// duration, `exit_code` (when known), redacted argv (when supplied), and
    /// the artifact byte sizes. It never contains transcript bytes or secrets.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::Io`] or [`LoggingError::Serialize`] when a sink
    /// or the metadata file cannot be written.
    pub fn finish_with_exit_code(
        mut self,
        exit_code: Option<i32>,
    ) -> Result<SessionLogSummary, LoggingError> {
        let flushed = self
            .redactor
            .as_mut()
            .map(|redactor| redactor.flush_stream());
        if let Some(flushed) = flushed.filter(|flushed| !flushed.is_empty()) {
            self.write_redacted_sinks_with_raw(&flushed)?;
        }
        self.write_cast_final_utf8()?;
        if self.clean.is_some() {
            self.cleaner.finish(&mut self.line_buf);
            self.write_clean_lines()?;
        }
        self.flush()?;
        // Close every sink before measuring so all buffered bytes are on disk.
        self.raw = None;
        self.clean = None;
        self.cast = None;

        let raw_bytes = path_len(self.raw_path.as_deref())?;
        let clean_bytes = path_len(self.clean_path.as_deref())?;
        let cast_bytes = path_len(self.cast_path.as_deref())?;
        let finished_at_unix = unix_now();
        let duration_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let argv = match self.clean_redactor.as_ref() {
            Some(redactor) => redactor.redact_argv(&self.argv),
            None => self.argv.clone(),
        };

        let metadata = SessionMetadata {
            session_id: self.session_id,
            started_at_unix: self.started_at_unix,
            finished_at_unix,
            duration_ms,
            exit_code,
            argv,
            clean_log_bytes: clean_bytes.unwrap_or(0),
            raw_bytes: raw_bytes.unwrap_or(0),
            cast_bytes: cast_bytes.unwrap_or(0),
        };
        write_private(&self.meta_path, &serde_json::to_vec_pretty(&metadata)?)?;

        Ok(SessionLogSummary {
            session_id: metadata.session_id,
            raw_path: self.raw_path,
            clean_path: self.clean_path,
            cast_path: self.cast_path,
            raw_bytes,
            clean_bytes,
            exit_code,
            duration_ms: Some(duration_ms),
            started_at_unix: Some(metadata.started_at_unix),
        })
    }

    /// Emit the buffered clean lines, then clear the scratch buffer in place.
    fn write_clean_lines(&mut self) -> Result<(), LoggingError> {
        let Some(clean) = self.clean.as_mut() else {
            self.line_buf.clear();
            return Ok(());
        };
        let mut lines = std::mem::take(&mut self.line_buf);
        // Defense in depth: re-redact completed clean lines in case the VT
        // cleaner reassembled a secret from separately innocuous bytes.
        let mut result = Ok(());
        for line in &lines {
            let rendered = match self.clean_redactor.as_mut() {
                Some(redactor) => redactor.redact_str(line),
                None => line.clone(),
            };
            result = writeln!(clean, "{rendered}").map_err(LoggingError::from);
            if result.is_err() {
                break;
            }
        }
        lines.clear();
        self.line_buf = lines;
        self.cleaner.release_line_refs();
        result
    }
}

/// asciicast v2 header (first line of a `.cast` file).
#[derive(Debug, Serialize)]
struct CastHeader {
    version: u8,
    width: u16,
    height: u16,
    timestamp: u64,
}

/// Drain every complete UTF-8 sequence from `pending` and return it as text.
///
/// An incomplete trailing sequence (at most three bytes) is retained for the
/// next chunk unless `final_chunk` is set, in which case it is replaced once.
fn extract_valid_utf8(pending: &mut Vec<u8>, final_chunk: bool) -> String {
    let mut output = String::new();
    loop {
        match std::str::from_utf8(pending) {
            Ok(text) => {
                output.push_str(text);
                pending.clear();
                break;
            }
            Err(error) => {
                let valid_up_to = error.valid_up_to();
                if let Ok(text) = std::str::from_utf8(&pending[..valid_up_to]) {
                    output.push_str(text);
                }
                match error.error_len() {
                    Some(invalid_len) => {
                        output.push('\u{fffd}');
                        pending.drain(..valid_up_to + invalid_len);
                    }
                    None => {
                        if final_chunk {
                            output.push('\u{fffd}');
                            pending.clear();
                        } else {
                            pending.drain(..valid_up_to);
                        }
                        break;
                    }
                }
            }
        }
    }
    output
}

/// Whether any artifact file for `session_id` already exists in `dir`.
fn session_artifacts_exist(dir: &Path, session_id: &str) -> bool {
    [
        RAW_EXTENSION,
        CLEAN_EXTENSION,
        CAST_EXTENSION,
        META_EXTENSION,
    ]
    .iter()
    .any(|extension| fs::symlink_metadata(dir.join(format!("{session_id}.{extension}"))).is_ok())
}

/// Six random hex characters used to disambiguate a reused session id.
fn random_hex_suffix() -> String {
    let bytes = Uuid::new_v4();
    let bytes = &bytes.as_bytes()[..3];
    format!("{:02x}{:02x}{:02x}", bytes[0], bytes[1], bytes[2])
}

/// Read one line while retaining at most `max_bytes` of its content.
///
/// Returns `Ok(None)` at end of file, otherwise the line bytes (without the
/// terminating newline and optional `\r`) and whether the line was capped.
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<(Vec<u8>, bool, usize)>, LoggingError> {
    let mut line = Vec::new();
    let mut truncated = false;
    let mut saw_any = false;
    let mut consumed_total = 0usize;
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            if !saw_any {
                return Ok(None);
            }
            break;
        }
        let newline = buffer.iter().position(|&byte| byte == b'\n');
        let chunk_len = newline.unwrap_or(buffer.len());
        let remaining = max_bytes.saturating_sub(line.len());
        if chunk_len > remaining {
            line.extend_from_slice(&buffer[..remaining]);
            truncated = true;
        } else {
            line.extend_from_slice(&buffer[..chunk_len]);
        }
        saw_any = true;
        if let Some(position) = newline {
            reader.consume(position + 1);
            consumed_total = consumed_total.saturating_add(position + 1);
            break;
        }
        let consumed = buffer.len();
        reader.consume(consumed);
        consumed_total = consumed_total.saturating_add(consumed);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some((line, truncated, consumed_total)))
}

/// Reject ids that are not a single safe path component.
fn validate_session_id(session_id: &str) -> Result<(), LoggingError> {
    let valid = !session_id.is_empty()
        && session_id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'));
    if valid {
        Ok(())
    } else {
        Err(LoggingError::InvalidSessionId(session_id.to_owned()))
    }
}

/// Recursively collect session artifacts under `dir` down to `depth` 3, which
/// covers both the flat and `<YYYY>/<MM>` layouts.
fn collect_sessions(
    dir: &Path,
    depth: usize,
    seen: &mut std::collections::HashSet<String>,
    sessions: &mut Vec<SessionLogSummary>,
) -> Result<(), LoggingError> {
    let dir_metadata = match fs::symlink_metadata(dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(LoggingError::Io(error)),
    };
    if dir_metadata.file_type().is_symlink() {
        return Err(LoggingError::Io(std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing to follow symlink: {}", dir.display()),
        )));
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(LoggingError::Io(error)),
    };

    for entry in entries {
        let path = entry?.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(LoggingError::Io(std::io::Error::new(
                ErrorKind::PermissionDenied,
                format!("refusing to follow symlink: {}", path.display()),
            )));
        }
        if metadata.is_dir() {
            if depth < 3 {
                collect_sessions(&path, depth + 1, seen, sessions)?;
            }
            continue;
        }
        // Any artifact identifies a session, so a raw-less session still lists.
        if path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_none_or(|extension| {
                !matches!(extension, RAW_EXTENSION | CLEAN_EXTENSION | CAST_EXTENSION)
            })
        {
            continue;
        }
        let Some(session_id) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        if !seen.insert(session_id.to_owned()) {
            continue;
        }

        let raw_path = path.with_extension(RAW_EXTENSION);
        let raw_bytes = file_len(&raw_path)?;
        let clean_path = path.with_extension(CLEAN_EXTENSION);
        let clean_bytes = file_len(&clean_path)?;
        let cast_path = path.with_extension(CAST_EXTENSION);
        // A missing or corrupt `meta.json` (legacy sessions) only leaves the
        // metadata-derived fields unknown.
        let metadata = read_metadata(&path.with_extension(META_EXTENSION));
        // Legacy sessions fall back to the artifact's modification time.
        let started_at_unix = metadata
            .as_ref()
            .map(|metadata| metadata.started_at_unix)
            .or_else(|| modified_unix(&path));
        sessions.push(SessionLogSummary {
            session_id: session_id.to_owned(),
            raw_path: raw_bytes.map(|_| raw_path),
            clean_path: clean_bytes.map(|_| clean_path),
            cast_path: file_len(&cast_path)?.map(|_| cast_path),
            raw_bytes,
            clean_bytes,
            exit_code: metadata.as_ref().and_then(|metadata| metadata.exit_code),
            duration_ms: metadata.as_ref().map(|metadata| metadata.duration_ms),
            started_at_unix,
        });
    }
    Ok(())
}

/// Modification time of `path` as a Unix timestamp, for legacy sessions that
/// predate `meta.json`; `None` when it cannot be read.
fn modified_unix(path: &Path) -> Option<u64> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() {
        return None;
    }
    metadata
        .modified()
        .ok()
        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
        .map(|elapsed| elapsed.as_secs())
}

/// Read a session's companion metadata, ignoring missing or corrupt files.
fn read_metadata(path: &Path) -> Option<SessionMetadata> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Size of the artifact at `path`, or `None` when the sink is disabled.
fn path_len(path: Option<&Path>) -> Result<Option<u64>, LoggingError> {
    match path {
        Some(path) => file_len(path),
        None => Ok(None),
    }
}

/// Size of `path` in bytes, or `None` when it does not exist.
fn file_len(path: &Path) -> Result<Option<u64>, LoggingError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(LoggingError::Io(std::io::Error::new(
                ErrorKind::PermissionDenied,
                format!("refusing to follow symlink: {}", path.display()),
            )))
        }
        Ok(metadata) => Ok(Some(metadata.len())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(LoggingError::Io(error)),
    }
}

/// Canonicalise `path`, resolving the deepest existing ancestor and re-applying
/// the components that do not exist yet.
fn normalize(path: &Path) -> Result<PathBuf, LoggingError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let mut existing = absolute.as_path();
    let mut missing = Vec::new();
    loop {
        match existing.canonicalize() {
            Ok(mut canonical) => {
                for component in missing.iter().rev() {
                    canonical.push(component);
                }
                return Ok(canonical);
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let unresolved = || {
                    LoggingError::Io(std::io::Error::other(format!(
                        "cannot resolve path: {}",
                        absolute.display()
                    )))
                };
                missing.push(existing.file_name().ok_or_else(unresolved)?.to_owned());
                existing = existing.parent().ok_or_else(unresolved)?;
            }
            Err(error) => return Err(LoggingError::Io(error)),
        }
    }
}

/// Reject `path` when it exists as a symlink, so a planted link cannot
/// redirect owner-only log creation, chmod, or writes outside the store.
fn reject_symlink(path: &Path) -> Result<(), LoggingError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(LoggingError::Io(std::io::Error::new(
                ErrorKind::PermissionDenied,
                format!("refusing to follow symlink: {}", path.display()),
            )))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(LoggingError::Io(error)),
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> Result<(), LoggingError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    reject_symlink(path)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    reject_symlink(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> Result<(), LoggingError> {
    reject_symlink(path)?;
    fs::create_dir_all(path)?;
    reject_symlink(path)?;
    Ok(())
}

/// Create `path` new (never append or follow an existing file/symlink),
/// owner-only where the platform allows.
fn open_private(path: &Path) -> Result<File, LoggingError> {
    reject_symlink(path)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(0o600);
    }
    let file = options.open(path)?;
    reject_symlink(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Create `path` new with `contents`, owner-only where the platform
/// allows (used for the `meta.json` companion file).
fn write_private(path: &Path, contents: &[u8]) -> Result<(), LoggingError> {
    reject_symlink(path)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    reject_symlink(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(contents)?;
    file.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    /// Minimal RAII temporary directory (no extra crates).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "pylora-logging-{label}-{}-{nanos}-{}",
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

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn vault_id() -> Uuid {
        Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0)
    }

    fn store_and_vault(temp: &TempDir) -> (SessionLogStore, PathBuf) {
        (
            SessionLogStore::with_layout(temp.path().join("logs"), LogFolderLayout::Flat),
            temp.path().join("shared-vault"),
        )
    }

    #[test]
    fn utc_year_month_matches_known_civil_dates() {
        assert_eq!(utc_year_month(0), (1970, 1));
        assert_eq!(utc_year_month(1_709_164_800), (2024, 2));
        assert_eq!(utc_year_month(1_709_164_800 + 86_400), (2024, 3));
        assert_eq!(utc_year_month(1_796_601_600), (2026, 12));
        assert_eq!(utc_year_month(946_684_799), (1999, 12));
        assert_eq!(utc_year_month(946_684_800), (2000, 1));
    }

    #[test]
    fn log_settings_defaults_round_trip_through_json() {
        let defaults = LogSettings::default();
        assert_eq!(defaults.custom_dir, None);
        assert_eq!(defaults.layout, LogFolderLayout::YearMonth);
        assert!(defaults.store_raw);
        assert!(defaults.store_clean);
        assert!(!defaults.enable_cast);
        assert!(defaults.enabled);
        assert!(defaults.any_sink_enabled());
        let no_sinks = LogSettings {
            store_raw: false,
            store_clean: false,
            enable_cast: false,
            ..LogSettings::default()
        };
        assert!(!no_sinks.any_sink_enabled());
        assert_eq!(defaults.filename_template, DEFAULT_FILENAME_TEMPLATE);
        assert!(defaults.redact_secrets);
        assert!(!defaults.redact_raw);
        assert_eq!(
            serde_json::from_str::<LogSettings>("{}").expect("defaults from empty object"),
            defaults
        );

        let custom = LogSettings {
            enabled: false,
            custom_dir: Some(PathBuf::from("/var/log/pylora")),
            layout: LogFolderLayout::Flat,
            store_raw: false,
            store_clean: false,
            enable_cast: true,
            filename_template: "{name}-{id}".to_owned(),
            redact_secrets: false,
            redact_raw: true,
        };
        let json = serde_json::to_string(&custom).expect("serialize settings");
        assert!(json.contains("\"layout\":\"flat\""), "{json}");
        assert_eq!(
            serde_json::from_str::<LogSettings>(&json).expect("round trip"),
            custom
        );

        let without_dir = LogSettings {
            custom_dir: None,
            ..custom
        };
        assert!(
            !serde_json::to_string(&without_dir)
                .expect("serialize settings")
                .contains("custom_dir")
        );
    }

    #[test]
    fn utc_datetime_matches_known_instants() {
        assert_eq!(utc_datetime(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(utc_datetime(1_700_000_000), (2023, 11, 14, 22, 13, 20));
        assert_eq!(utc_datetime(1_709_164_800), (2024, 2, 29, 0, 0, 0));
        assert_eq!(utc_datetime(946_684_799), (1999, 12, 31, 23, 59, 59));
        assert_eq!(utc_datetime(1_796_601_600), (2026, 12, 7, 0, 0, 0));
        // The month helper stays consistent with the full split.
        assert_eq!(utc_year_month(1_700_000_000), (2023, 11));
    }

    #[test]
    fn format_session_id_uses_the_default_template() {
        assert_eq!(
            format_session_id(
                DEFAULT_FILENAME_TEMPLATE,
                "Prod Router",
                "router1.example.com",
                "a1b2c3",
                1_700_000_000,
            ),
            "20231114-221320_Prod-Router_router1-example-com_a1b2c3"
        );
        assert_eq!(DEFAULT_FILENAME_TEMPLATE, "{timestamp}_{name}_{host}_{id}");
    }

    #[test]
    fn format_session_id_honours_a_custom_template() {
        assert_eq!(
            format_session_id("{name}-{id}", "web", "web", "abc123", 0),
            "web-abc123"
        );
        assert_eq!(
            format_session_id("{host}-{name}", "db", "db1", "x", 0),
            "db1-db"
        );
        assert_eq!(format_session_id("fixed-name", "", "", "", 0), "fixed-name");
    }

    #[test]
    fn format_session_id_drops_a_host_that_repeats_the_name() {
        assert_eq!(
            format_session_id(
                DEFAULT_FILENAME_TEMPLATE,
                "router1",
                "ROUTER1",
                "id1",
                1_700_000_000,
            ),
            "20231114-221320_router1_id1"
        );
        assert_eq!(
            format_session_id("{name}_{host}_{id}", "edge", "", "id1", 0),
            "edge_id1"
        );
    }

    #[test]
    fn format_session_id_sanitizes_special_characters() {
        assert_eq!(
            format_session_id(
                "{name}_{host}_{id}",
                "ubuntu@prod (db) #2",
                "192.168.1.1",
                "a/b",
                0,
            ),
            "ubuntu-prod-db-2_192-168-1-1_a-b"
        );
        assert_eq!(
            format_session_id("{name}_{id}", "a b", "h", "x*y", 0),
            "a-b_x-y"
        );
        assert_eq!(format_session_id("  {name}  ", " ", "h", "", 0), "session");
    }

    #[test]
    fn format_session_id_always_validates() {
        for (template, name, host, id) in [
            (DEFAULT_FILENAME_TEMPLATE, "a", "b", "c"),
            ("", "", "", ""),
            ("{host}", "same", "same", ""),
            ("{name} {host}", "ünïcode", "10.0.0.1", "--"),
            ("{timestamp}", "", "", ""),
        ] {
            let session_id = format_session_id(template, name, host, id, 1_700_000_000);
            validate_session_id(&session_id).expect("formatted id must validate");
        }
        assert!(!format_session_id_now(DEFAULT_FILENAME_TEMPLATE, "n", "h", "i").is_empty());
    }

    #[test]
    fn year_month_layout_nests_sessions_and_lists_both_layouts() {
        let temp = TempDir::new("yearmonth");
        let (store, vault_root) = store_and_vault(&temp);
        let vault_dir = store.base_dir().join(vault_id().to_string());

        let mut nested = store
            .create_session_with_layout(
                &vault_root,
                vault_id(),
                "nested",
                LogFolderLayout::YearMonth,
                false,
                120,
                40,
            )
            .expect("create year-month session");
        nested.write_chunk(b"nested\n").expect("write");
        let nested_paths = nested.finish().expect("finish");

        let month_dir = nested_paths
            .raw_path
            .as_deref()
            .and_then(Path::parent)
            .expect("month dir");
        let year_dir = month_dir.parent().expect("year dir");
        assert_eq!(year_dir.parent().expect("vault dir"), vault_dir);
        let year = year_dir
            .file_name()
            .and_then(|name| name.to_str())
            .expect("year component");
        let month = month_dir
            .file_name()
            .and_then(|name| name.to_str())
            .expect("month component");
        assert_eq!(year.len(), 4);
        assert!(year.bytes().all(|byte| byte.is_ascii_digit()));
        assert_eq!(month.len(), 2);
        assert!((1..=12).contains(&month.parse::<u8>().expect("month number")));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mode = fs::metadata(month_dir)
                .expect("month metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }

        let mut flat = store
            .create_session(&vault_root, vault_id(), "flat", false, 80, 24)
            .expect("create flat session");
        flat.write_chunk(b"flat\n").expect("write");
        let flat_paths = flat.finish().expect("finish");
        assert_eq!(
            flat_paths.raw_path.as_deref().and_then(Path::parent),
            Some(vault_dir.as_path())
        );

        let summaries = store.list_sessions(vault_id()).expect("list sessions");
        assert_eq!(
            summaries
                .iter()
                .map(|summary| summary.session_id.as_str())
                .collect::<Vec<_>>(),
            ["nested", "flat"]
        );
        assert_eq!(summaries[0].raw_path, nested_paths.raw_path);
        assert_eq!(summaries[0].raw_bytes, Some(7));
        assert_eq!(summaries[0].clean_bytes, Some(7));
    }

    #[test]
    fn session_files_capture_raw_clean_and_cast() {
        let temp = TempDir::new("artifacts");
        let (store, vault_root) = store_and_vault(&temp);

        let mut writer = store
            .create_session(&vault_root, vault_id(), "sess-1", true, 120, 40)
            .expect("create session");
        writer
            .write_chunk(b"\x1b]0;user@host\x07\x1b[31mhel")
            .expect("write");
        writer
            .write_chunk(b"lo\x1b[0m\r\x1b[Kworld\n")
            .expect("write");
        let paths = writer.finish().expect("finish");

        let raw = fs::read(paths.raw_path.as_deref().expect("raw path")).expect("read raw");
        assert_eq!(
            raw,
            b"\x1b]0;user@host\x07\x1b[31mhello\x1b[0m\r\x1b[Kworld\n"
        );
        assert_eq!(
            fs::read_to_string(paths.clean_path.as_deref().expect("clean path"))
                .expect("read clean"),
            "world\n"
        );

        let cast_path = paths.cast_path.expect("cast enabled");
        let cast = fs::read_to_string(&cast_path).expect("read cast");
        let mut lines = cast.lines();

        let header: serde_json::Value =
            serde_json::from_str(lines.next().expect("header")).expect("parse header");
        assert_eq!(header["version"], 2);
        assert_eq!(header["width"], 120);
        assert_eq!(header["height"], 40);
        assert!(header["timestamp"].as_u64().is_some());

        let mut events = 0;
        for line in lines {
            let event: serde_json::Value = serde_json::from_str(line).expect("parse event");
            let fields = event.as_array().expect("event array");
            assert_eq!(fields.len(), 3);
            assert!(fields[0].as_f64().is_some());
            assert_eq!(fields[1], "o");
            assert!(fields[2].as_str().is_some());
            events += 1;
        }
        assert_eq!(events, 2);
    }

    #[test]
    fn write_chunk_flushes_live_before_finish() {
        let temp = TempDir::new("live");
        let (store, vault_root) = store_and_vault(&temp);

        let mut writer = store
            .create_session(&vault_root, vault_id(), "live", true, 80, 24)
            .expect("create session");
        writer
            .write_chunk(b"\x1b[32mhello\x1b[0m\n")
            .expect("write");
        writer
            .write_chunk(b"prompt$ ")
            .expect("write second interactive chunk");

        let vault_dir = store.base_dir().join(vault_id().to_string());
        let raw_path = vault_dir.join("live.raw");
        let clean_path = vault_dir.join("live.log");
        let cast_path = vault_dir.join("live.cast");

        assert_eq!(
            fs::read(&raw_path).expect("read raw mid-session"),
            b"\x1b[32mhello\x1b[0m\nprompt$ "
        );
        assert_eq!(
            fs::read_to_string(&clean_path).expect("read clean mid-session"),
            "hello\n"
        );
        let cast = fs::read_to_string(&cast_path).expect("read cast mid-session");
        assert!(cast.lines().count() >= 2, "{cast}");
        assert!(cast.lines().any(|line| line.contains("hello")), "{cast}");

        writer.finish().expect("finish");
    }

    #[test]
    fn write_chunk_keeps_raw_lossless_and_redacts_clean_and_cast() {
        let temp = TempDir::new("redacted");
        let (store, vault_root) = store_and_vault(&temp);

        let mut writer = store
            .create_session(&vault_root, vault_id(), "redacted", true, 80, 24)
            .expect("create session");
        writer.add_known_secret("hunter2");
        let first = b"login password hunter2\n";
        let second = b"Authorization: Bearer ghp_0123456789abcdef\n";
        writer.write_chunk(first).expect("write");
        writer.write_chunk(second).expect("write");
        let paths = writer.finish().expect("finish");

        let expected = "login password [REDACTED]\nAuthorization: Bearer [REDACTED]\n";
        // By default `.raw` is the lossless PTY byte stream.
        let mut raw_expected = first.to_vec();
        raw_expected.extend_from_slice(second);
        assert_eq!(
            fs::read(paths.raw_path.as_deref().expect("raw path")).expect("read raw"),
            raw_expected
        );
        assert_eq!(
            fs::read_to_string(paths.clean_path.as_deref().expect("clean path"))
                .expect("read clean"),
            expected
        );

        let cast = fs::read_to_string(paths.cast_path.expect("cast enabled")).expect("read cast");
        assert!(!cast.contains("hunter2"), "{cast}");
        assert!(!cast.contains("ghp_"), "{cast}");
        assert_eq!(cast.matches("[REDACTED]").count(), 2, "{cast}");
    }

    #[test]
    fn redact_raw_option_also_redacts_raw_stream() {
        let temp = TempDir::new("redacted-raw");
        let (store, vault_root) = store_and_vault(&temp);
        let options = SessionLogOptions::default().with_redact_raw(true);

        let mut writer = store
            .create_session_with_log_options(
                &vault_root,
                vault_id(),
                "redacted-raw",
                LogFolderLayout::Flat,
                true,
                true,
                true,
                80,
                24,
                &options,
            )
            .expect("create session");
        writer.add_known_secret("hunter2");
        writer
            .write_chunk(b"login password hunter2\n")
            .expect("write");
        writer
            .write_chunk(b"Authorization: Bearer ghp_0123456789abcdef\n")
            .expect("write");
        let paths = writer.finish().expect("finish");

        let expected = "login password [REDACTED]\nAuthorization: Bearer [REDACTED]\n";
        assert_eq!(
            fs::read_to_string(paths.raw_path.as_deref().expect("raw path")).expect("read raw"),
            expected
        );
        assert_eq!(
            fs::read_to_string(paths.clean_path.as_deref().expect("clean path"))
                .expect("read clean"),
            expected
        );
    }

    #[test]
    fn redaction_can_be_disabled() {
        let temp = TempDir::new("unredacted");
        let (store, vault_root) = store_and_vault(&temp);

        let mut writer = store
            .create_session(&vault_root, vault_id(), "unredacted", false, 80, 24)
            .expect("create session");
        writer.set_redaction_enabled(false);
        writer.add_known_secret("hunter2");
        writer.write_chunk(b"password=hunter2\n").expect("write");
        let paths = writer.finish().expect("finish");

        assert_eq!(
            fs::read_to_string(paths.clean_path.as_deref().expect("clean path"))
                .expect("read clean"),
            "password=hunter2\n"
        );
    }

    #[test]
    fn clean_line_reredaction_cannot_close_the_stream_pem_block() {
        let temp = TempDir::new("pem-clean-isolation");
        let (store, vault_root) = store_and_vault(&temp);

        let options = SessionLogOptions::default().with_redact_raw(true);
        let mut writer = store
            .create_session_with_log_options(
                &vault_root,
                vault_id(),
                "pem-clean-isolation",
                LogFolderLayout::Flat,
                true,
                true,
                false,
                80,
                24,
                &options,
            )
            .expect("create session");
        // The backspace-obfuscated END is not an END in the raw stream view
        // (`...KEY----X-` after the C0 backspace is stripped), but the VT
        // cleaner reassembles it into a real END line. Following it in the
        // same chunk is a real BEGIN whose body must stay suppressed in the
        // next chunk; re-redacting the clean fake-END line must not close
        // the raw stream redactor's PEM block.
        writer
            .write_chunk(
                b"-----END OPENSSH PRIVATE KEY----X\x08-\n\
                  -----BEGIN OPENSSH PRIVATE KEY-----\nBODY_ONE_SECRET\n",
            )
            .expect("write first chunk");
        writer
            .write_chunk(b"BODY_TWO_SECRET\n-----END OPENSSH PRIVATE KEY-----\nafter\n")
            .expect("write second chunk");
        let paths = writer.finish().expect("finish");

        let raw =
            fs::read_to_string(paths.raw_path.as_deref().expect("raw path")).expect("read raw");
        let clean = fs::read_to_string(paths.clean_path.as_deref().expect("clean path"))
            .expect("read clean");
        for leaked in ["BODY_ONE_SECRET", "BODY_TWO_SECRET"] {
            assert!(!raw.contains(leaked), "raw leaked {leaked}: {raw:?}");
            assert!(!clean.contains(leaked), "clean leaked {leaked}: {clean:?}");
        }
        assert!(raw.contains("[REDACTED_PRIVATE_KEY]"), "{raw:?}");
        assert!(
            clean.contains("-----END OPENSSH PRIVATE KEY-----"),
            "{clean:?}"
        );
        assert!(clean.contains("after"), "{clean:?}");
    }

    #[test]
    fn cast_can_be_disabled() {
        let temp = TempDir::new("nocast");
        let (store, vault_root) = store_and_vault(&temp);

        let mut writer = store
            .create_session(&vault_root, vault_id(), "plain", false, 80, 24)
            .expect("create session");
        writer.write_chunk(b"only line\n").expect("write");
        let paths = writer.finish().expect("finish");

        assert_eq!(paths.cast_path, None);
        assert!(
            !paths
                .clean_path
                .as_deref()
                .expect("clean path")
                .with_extension(CAST_EXTENSION)
                .exists()
        );
        assert_eq!(
            fs::read_to_string(paths.clean_path.as_deref().expect("clean path"))
                .expect("read clean"),
            "only line\n"
        );
    }

    #[test]
    fn individual_sinks_can_be_disabled() {
        let temp = TempDir::new("nosinks");
        let (store, vault_root) = store_and_vault(&temp);

        let mut writer = store
            .create_session_with_options(
                &vault_root,
                vault_id(),
                "clean-only",
                LogFolderLayout::Flat,
                false,
                true,
                false,
                80,
                24,
            )
            .expect("create clean-only session");
        writer.write_chunk(b"clean only\n").expect("write");
        let paths = writer.finish().expect("finish");

        assert_eq!(paths.raw_path, None);
        assert_eq!(paths.cast_path, None);
        let clean_path = paths.clean_path.as_deref().expect("clean path");
        assert_eq!(
            fs::read_to_string(clean_path).expect("read clean"),
            "clean only\n"
        );
        assert!(!clean_path.with_extension(RAW_EXTENSION).exists());

        // A session without a `.raw` artifact is still listed.
        let summaries = store.list_sessions(vault_id()).expect("list sessions");
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].session_id, "clean-only");
        assert_eq!(summaries[0].raw_path, None);
        assert_eq!(summaries[0].clean_bytes, Some(11));

        let mut writer = store
            .create_session_with_options(
                &vault_root,
                vault_id(),
                "raw-only",
                LogFolderLayout::Flat,
                true,
                false,
                false,
                80,
                24,
            )
            .expect("create raw-only session");
        writer.write_chunk(b"raw only\n").expect("write");
        let paths = writer.finish().expect("finish");

        assert_eq!(paths.clean_path, None);
        let raw_path = paths.raw_path.as_deref().expect("raw path");
        assert_eq!(fs::read(raw_path).expect("read raw"), b"raw only\n");
        assert!(!raw_path.with_extension(CLEAN_EXTENSION).exists());
    }

    #[cfg(unix)]
    #[test]
    fn session_directories_and_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new("modes");
        let (store, vault_root) = store_and_vault(&temp);

        let mut writer = store
            .create_session(&vault_root, vault_id(), "modes", true, 80, 24)
            .expect("create session");
        writer.write_chunk(b"hello\n").expect("write");
        let paths = writer.finish().expect("finish");

        let raw_path = paths.raw_path.as_deref().expect("raw path");
        let clean_path = paths.clean_path.as_deref().expect("clean path");
        let vault_dir = raw_path.parent().expect("vault dir");
        let mode_of =
            |path: &Path| fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode_of(vault_dir), 0o700);
        assert_eq!(mode_of(raw_path), 0o600);
        assert_eq!(mode_of(clean_path), 0o600);
        assert_eq!(mode_of(&paths.cast_path.expect("cast")), 0o600);
        let meta_path = raw_path.with_extension(META_EXTENSION);
        assert!(meta_path.is_file());
        assert_eq!(mode_of(&meta_path), 0o600);
    }

    #[test]
    fn finish_with_exit_code_writes_non_secret_session_metadata() {
        let temp = TempDir::new("metadata");
        let (store, vault_root) = store_and_vault(&temp);
        let payload = b"\x1b[32mtop secret transcript\x1b[0m\n";

        let mut writer = store
            .create_session(&vault_root, vault_id(), "meta-session", true, 80, 24)
            .expect("create session");
        writer.write_chunk(payload).expect("write");
        let summary = writer
            .finish_with_exit_code(Some(42))
            .expect("finish with exit code");

        assert_eq!(summary.session_id, "meta-session");
        assert_eq!(summary.exit_code, Some(42));
        assert_eq!(summary.raw_bytes, Some(payload.len() as u64));
        let clean_bytes = file_len(summary.clean_path.as_deref().expect("clean path"))
            .expect("clean size")
            .expect("clean exists");
        assert_eq!(summary.clean_bytes, Some(clean_bytes));

        let meta_path = summary
            .raw_path
            .as_deref()
            .expect("raw path")
            .with_extension(META_EXTENSION);
        let json = fs::read_to_string(&meta_path).expect("read metadata");
        let metadata: SessionMetadata = serde_json::from_str(&json).expect("parse metadata");
        assert_eq!(metadata.session_id, "meta-session");
        assert_eq!(metadata.exit_code, Some(42));
        assert!(metadata.started_at_unix <= metadata.finished_at_unix);
        assert_eq!(metadata.duration_ms, summary.duration_ms.expect("duration"));
        assert_eq!(metadata.raw_bytes, payload.len() as u64);
        assert_eq!(metadata.clean_log_bytes, clean_bytes);
        assert_eq!(
            metadata.cast_bytes,
            file_len(&summary.cast_path.expect("cast path"))
                .expect("cast size")
                .expect("cast exists")
        );
        // Metadata is non-secret: neither transcript contents nor escape codes.
        assert!(!json.contains("secret transcript"), "{json}");
        assert!(!json.contains('\u{1b}'), "{json}");

        let listed = store.list_sessions(vault_id()).expect("list sessions");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].session_id, "meta-session");
        assert_eq!(listed[0].exit_code, Some(42));
        assert_eq!(listed[0].duration_ms, Some(metadata.duration_ms));
        assert_eq!(listed[0].started_at_unix, Some(metadata.started_at_unix));
    }

    #[test]
    fn finish_without_an_exit_code_omits_the_field_but_records_duration() {
        let temp = TempDir::new("metadata-none");
        let (store, vault_root) = store_and_vault(&temp);

        let mut writer = store
            .create_session(&vault_root, vault_id(), "no-exit", false, 80, 24)
            .expect("create session");
        writer.write_chunk(b"plain\n").expect("write");
        let paths = writer.finish().expect("finish");

        let meta_path = paths
            .raw_path
            .as_deref()
            .expect("raw path")
            .with_extension(META_EXTENSION);
        let json = fs::read_to_string(&meta_path).expect("read metadata");
        assert!(!json.contains("exit_code"), "{json}");
        let metadata: SessionMetadata = serde_json::from_str(&json).expect("parse metadata");
        assert_eq!(metadata.exit_code, None);

        let listed = store.list_sessions(vault_id()).expect("list sessions");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].exit_code, None);
        assert_eq!(listed[0].duration_ms, Some(metadata.duration_ms));
    }

    #[test]
    fn legacy_sessions_without_metadata_list_with_unknown_exit_and_duration() {
        let temp = TempDir::new("legacy");
        let (store, _vault_root) = store_and_vault(&temp);
        let vault_dir = store.base_dir().join(vault_id().to_string());
        fs::create_dir_all(&vault_dir).expect("create vault dir");
        fs::write(vault_dir.join("legacy.raw"), b"legacy\n").expect("write raw");
        fs::write(vault_dir.join("legacy.log"), b"legacy\n").expect("write clean");

        let listed = store.list_sessions(vault_id()).expect("list sessions");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].session_id, "legacy");
        assert_eq!(listed[0].raw_bytes, Some(7));
        assert_eq!(listed[0].exit_code, None);
        assert_eq!(listed[0].duration_ms, None);
        // Without `meta.json` the artifact's modification time is used instead.
        assert!(listed[0].started_at_unix.is_some());
    }

    #[test]
    fn corrupt_metadata_is_ignored_when_listing_sessions() {
        let temp = TempDir::new("corrupt-meta");
        let (store, vault_root) = store_and_vault(&temp);

        let mut writer = store
            .create_session(&vault_root, vault_id(), "corrupt", false, 80, 24)
            .expect("create session");
        writer.write_chunk(b"corrupt\n").expect("write");
        let summary = writer
            .finish_with_exit_code(Some(1))
            .expect("finish with exit code");
        let meta_path = summary
            .raw_path
            .as_deref()
            .expect("raw path")
            .with_extension(META_EXTENSION);
        fs::write(&meta_path, b"{ not json").expect("corrupt metadata");

        let listed = store.list_sessions(vault_id()).expect("list sessions");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].raw_bytes, Some(8));
        assert_eq!(listed[0].exit_code, None);
        assert_eq!(listed[0].duration_ms, None);
    }

    #[test]
    fn log_root_must_stay_outside_the_vault() {
        let temp = TempDir::new("inside");
        let vault_root = temp.path().join("shared-vault");
        fs::create_dir_all(&vault_root).expect("create vault root");

        let equal = SessionLogStore::new(vault_root.clone());
        assert!(matches!(
            equal.create_session(&vault_root, vault_id(), "s", false, 80, 24),
            Err(LoggingError::LogInsideVault(rejected)) if rejected == vault_root
        ));

        let nested = SessionLogStore::new(vault_root.join("logs"));
        assert!(matches!(
            nested.assert_outside_vault(&vault_root),
            Err(LoggingError::LogInsideVault(_))
        ));

        let sibling = SessionLogStore::new(temp.path().join("logs"));
        sibling
            .assert_outside_vault(&vault_root)
            .expect("sibling root is allowed");
    }

    #[test]
    fn unsafe_session_ids_are_rejected() {
        let temp = TempDir::new("ids");
        let (store, vault_root) = store_and_vault(&temp);

        for session_id in ["../escape", "", "a/b", "a.b", "..", "with space"] {
            assert!(
                matches!(
                    store.create_session(&vault_root, vault_id(), session_id, false, 80, 24),
                    Err(LoggingError::InvalidSessionId(rejected)) if rejected == session_id
                ),
                "session id {session_id:?} must be rejected"
            );
        }
        assert!(!vault_root.exists());
    }

    #[test]
    fn list_sessions_reports_sizes_and_siblings_newest_first() {
        let temp = TempDir::new("list");
        let (store, vault_root) = store_and_vault(&temp);
        assert_eq!(store.list_sessions(vault_id()).expect("empty list"), []);

        for (session_id, cast) in [("alpha", true), ("beta", false)] {
            let mut writer = store
                .create_session(&vault_root, vault_id(), session_id, cast, 80, 24)
                .expect("create session");
            writer
                .write_chunk(format!("{session_id}\n").as_bytes())
                .expect("write");
            writer.finish().expect("finish");
        }

        let summaries = store.list_sessions(vault_id()).expect("list");
        assert_eq!(
            summaries
                .iter()
                .map(|summary| summary.session_id.as_str())
                .collect::<Vec<_>>(),
            ["beta", "alpha"]
        );
        assert!(
            store
                .list_sessions(Uuid::from_u128(7))
                .expect("other vault")
                .is_empty()
        );

        let beta = &summaries[0];
        assert_eq!(beta.raw_bytes, Some(5));
        assert_eq!(beta.clean_bytes, Some(5));
        assert_eq!(beta.cast_path, None);
        assert_eq!(
            beta.raw_path,
            Some(store.base_dir.join(vault_id().to_string()).join("beta.raw"))
        );

        let alpha = &summaries[1];
        assert_eq!(alpha.raw_bytes, Some(6));
        assert_eq!(alpha.clean_bytes, Some(6));
        let alpha_raw = alpha.raw_path.as_deref().expect("alpha raw path");
        assert_eq!(alpha.clean_path, Some(alpha_raw.with_extension("log")));
        assert_eq!(alpha.cast_path, Some(alpha_raw.with_extension("cast")));
    }

    #[test]
    fn duplicate_session_id_is_disambiguated_without_concatenation() {
        let temp = TempDir::new("duplicate");
        let (store, vault_root) = store_and_vault(&temp);

        let mut first = store
            .create_session(&vault_root, vault_id(), "dup", false, 80, 24)
            .expect("create first");
        first.write_chunk(b"first\n").expect("write first");
        let first_paths = first.finish().expect("finish first");

        let mut second = store
            .create_session(&vault_root, vault_id(), "dup", false, 80, 24)
            .expect("create second");
        second.write_chunk(b"second\n").expect("write second");
        let second_paths = second.finish().expect("finish second");

        assert_ne!(first_paths.raw_path, second_paths.raw_path);
        let first_raw = first_paths.raw_path.as_deref().expect("first raw");
        let second_raw = second_paths.raw_path.as_deref().expect("second raw");
        assert_eq!(fs::read(first_raw).expect("read first"), b"first\n");
        assert_eq!(fs::read(second_raw).expect("read second"), b"second\n");
        let second_id = second_raw
            .file_stem()
            .and_then(|stem| stem.to_str())
            .expect("second id");
        assert!(second_id.starts_with("dup-"), "{second_id}");
        assert_eq!(second_id.len(), "dup-".len() + 6);
        assert!(
            second_id[4..]
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "{second_id}"
        );
        // The first session's metadata is not clobbered by the second.
        let first_meta =
            read_metadata(&first_raw.with_extension(META_EXTENSION)).expect("first metadata");
        assert_eq!(first_meta.session_id, "dup");
        assert_eq!(store.list_sessions(vault_id()).expect("list").len(), 2);
    }

    #[test]
    fn per_session_byte_cap_truncates_once_and_drops_later_chunks() {
        assert_eq!(
            SessionLogOptions::default().max_session_bytes,
            Some(DEFAULT_MAX_SESSION_BYTES)
        );
        let temp = TempDir::new("bytecap");
        let (store, vault_root) = store_and_vault(&temp);
        let options = SessionLogOptions {
            max_session_bytes: Some(10),
            ..SessionLogOptions::default()
        };
        let mut writer = store
            .create_session_with_log_options(
                &vault_root,
                vault_id(),
                "capped",
                LogFolderLayout::Flat,
                true,
                true,
                false,
                80,
                24,
                &options,
            )
            .expect("create capped session");
        writer.write_chunk(b"12345\n").expect("write within cap");
        writer.write_chunk(b"6789\n").expect("write crossing cap");
        writer.write_chunk(b"later\n").expect("write after cap");
        let paths = writer.finish().expect("finish");

        let expected = "12345\n[LOG_TRUNCATED: session size limit reached]\n";
        let raw =
            fs::read_to_string(paths.raw_path.as_deref().expect("raw path")).expect("read raw");
        assert_eq!(raw, expected);
        assert_eq!(raw.matches("[LOG_TRUNCATED").count(), 1);
        assert_eq!(
            fs::read_to_string(paths.clean_path.as_deref().expect("clean path"))
                .expect("read clean"),
            expected
        );
    }

    #[test]
    fn chunk_split_secret_is_redacted_by_the_writer() {
        let temp = TempDir::new("split-secret");
        let (store, vault_root) = store_and_vault(&temp);
        let mut writer = store
            .create_session(&vault_root, vault_id(), "split", true, 80, 24)
            .expect("create session");
        writer.write_chunk(b"password=hunt").expect("write partial");
        writer.write_chunk(b"er2\n").expect("write rest");
        let paths = writer.finish().expect("finish");
        let raw =
            fs::read_to_string(paths.raw_path.as_deref().expect("raw path")).expect("read raw");
        assert_eq!(raw, "password=hunter2\n");
        let clean =
            fs::read_to_string(paths.clean_path.as_deref().expect("clean path")).expect("clean");
        assert_eq!(clean, "password=[REDACTED]\n");
        let cast = fs::read_to_string(paths.cast_path.expect("cast path")).expect("read cast");
        assert!(!cast.contains("hunter2"), "{cast}");
    }

    #[test]
    fn chunk_split_secret_is_redacted_in_raw_when_requested() {
        let temp = TempDir::new("split-secret-raw");
        let (store, vault_root) = store_and_vault(&temp);
        let options = SessionLogOptions::default().with_redact_raw(true);
        let mut writer = store
            .create_session_with_log_options(
                &vault_root,
                vault_id(),
                "split-raw",
                LogFolderLayout::Flat,
                true,
                true,
                true,
                80,
                24,
                &options,
            )
            .expect("create session");
        writer.write_chunk(b"password=hunt").expect("write partial");
        writer.write_chunk(b"er2\n").expect("write rest");
        let paths = writer.finish().expect("finish");
        let raw =
            fs::read_to_string(paths.raw_path.as_deref().expect("raw path")).expect("read raw");
        assert_eq!(raw, "password=[REDACTED]\n");
        let cast = fs::read_to_string(paths.cast_path.expect("cast path")).expect("read cast");
        assert!(!cast.contains("hunter2"), "{cast}");
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_rejected_in_log_creation() {
        use std::os::unix::fs::symlink;

        let temp = TempDir::new("symlink");
        let vault_root = temp.path().join("shared-vault");
        let victim = temp.path().join("victim.txt");
        fs::write(&victim, b"victim").expect("write victim");

        // A symlinked log root is rejected before anything is created.
        let target_dir = temp.path().join("elsewhere");
        fs::create_dir_all(&target_dir).expect("create target dir");
        let link = temp.path().join("logs-link");
        symlink(&target_dir, &link).expect("link log root");
        let store = SessionLogStore::new(link.clone());
        assert!(
            store
                .create_session(&vault_root, vault_id(), "s", false, 80, 24)
                .is_err()
        );
        assert_eq!(
            fs::read_dir(&target_dir).expect("target entries").count(),
            0
        );

        // The private file helpers reject symlinks outright.
        let file_link = temp.path().join("file-link");
        symlink(&victim, &file_link).expect("link file");
        assert!(create_private_dir(&link).is_err());
        assert!(open_private(&file_link).is_err());
        assert!(write_private(&file_link, b"overwritten").is_err());
        assert_eq!(fs::read(&victim).expect("read victim"), b"victim");
    }
    #[test]
    fn metadata_records_redacted_argv_and_omits_it_when_absent() {
        let temp = TempDir::new("argv");
        let (store, vault_root) = store_and_vault(&temp);
        let options = SessionLogOptions::default().with_argv([
            "ssh".to_owned(),
            "-i".to_owned(),
            "/home/u/.ssh/id_ed25519".to_owned(),
            "password=hunter2".to_owned(),
            "ghp_0123456789abcdef".to_owned(),
        ]);
        let mut writer = store
            .create_session_with_log_options(
                &vault_root,
                vault_id(),
                "argv-session",
                LogFolderLayout::Flat,
                true,
                true,
                false,
                80,
                24,
                &options,
            )
            .expect("create session");
        writer.add_known_secret("hunter2");
        writer.write_chunk(b"hello\n").expect("write");
        let summary = writer.finish_with_exit_code(Some(0)).expect("finish");

        let meta_path = summary
            .raw_path
            .as_deref()
            .expect("raw path")
            .with_extension(META_EXTENSION);
        let json = fs::read_to_string(&meta_path).expect("read metadata");
        assert!(!json.contains("hunter2"), "{json}");
        assert!(!json.contains("ghp_0123456789abcdef"), "{json}");
        let metadata: SessionMetadata = serde_json::from_str(&json).expect("parse metadata");
        assert_eq!(
            metadata.argv,
            vec![
                "ssh".to_owned(),
                "-i".to_owned(),
                "/home/u/.ssh/id_ed25519".to_owned(),
                "password=[REDACTED]".to_owned(),
                "[REDACTED]".to_owned(),
            ]
        );

        let mut writer = store
            .create_session(&vault_root, vault_id(), "no-argv", false, 80, 24)
            .expect("create session");
        writer.set_argv(["ssh", "host"]);
        writer.write_chunk(b"hello\n").expect("write");
        let summary = writer.finish().expect("finish");
        let meta_path = summary
            .raw_path
            .as_deref()
            .expect("raw path")
            .with_extension(META_EXTENSION);
        let metadata: SessionMetadata =
            serde_json::from_slice(&fs::read(&meta_path).expect("read metadata"))
                .expect("parse metadata");
        assert_eq!(metadata.argv, vec!["ssh".to_owned(), "host".to_owned()]);

        let mut writer = store
            .create_session(&vault_root, vault_id(), "empty-argv", false, 80, 24)
            .expect("create session");
        writer.write_chunk(b"hello\n").expect("write");
        let summary = writer.finish().expect("finish");
        let meta_path = summary
            .raw_path
            .as_deref()
            .expect("raw path")
            .with_extension(META_EXTENSION);
        let json = fs::read_to_string(&meta_path).expect("read metadata");
        assert!(!json.contains("\"argv\""), "{json}");
    }

    #[test]
    fn cast_preserves_multibyte_utf8_split_across_chunks() {
        let temp = TempDir::new("cast-utf8");
        let (store, vault_root) = store_and_vault(&temp);
        let mut writer = store
            .create_session(&vault_root, vault_id(), "cast-utf8", true, 80, 24)
            .expect("create session");
        writer.set_redaction_enabled(false);
        let text = "héllo 😀 世界\n".as_bytes();
        for chunk in text.chunks(2) {
            writer.write_chunk(chunk).expect("write chunk");
        }
        let paths = writer.finish().expect("finish");
        let cast = fs::read_to_string(paths.cast_path.expect("cast")).expect("read cast");
        let mut replay = String::new();
        for line in cast.lines().skip(1) {
            let event: serde_json::Value = serde_json::from_str(line).expect("parse event");
            replay.push_str(
                event.as_array().expect("event array")[2]
                    .as_str()
                    .expect("text"),
            );
        }
        assert_eq!(replay, "héllo 😀 世界\n");
        assert!(!replay.contains('\u{fffd}'), "{replay:?}");
    }

    #[test]
    fn default_store_layout_is_year_month_and_can_be_overridden() {
        let temp = TempDir::new("layout-default");
        let vault_root = temp.path().join("shared-vault");
        let store = SessionLogStore::new(temp.path().join("logs"));
        assert_eq!(store.layout(), LogFolderLayout::YearMonth);

        let mut writer = store
            .create_session(&vault_root, vault_id(), "default-layout", false, 80, 24)
            .expect("create session");
        writer.write_chunk(b"x\n").expect("write");
        let paths = writer.finish().expect("finish");
        let month_dir = paths
            .raw_path
            .as_deref()
            .and_then(Path::parent)
            .expect("month dir");
        let vault_dir = store.base_dir().join(vault_id().to_string());
        assert_ne!(month_dir, vault_dir);
        assert_eq!(
            month_dir.parent().and_then(Path::parent),
            Some(vault_dir.as_path())
        );

        // create_session_with_options keeps honoring its explicit layout.
        let mut writer = store
            .create_session_with_options(
                &vault_root,
                vault_id(),
                "explicit-flat",
                LogFolderLayout::Flat,
                true,
                true,
                false,
                80,
                24,
            )
            .expect("create session");
        writer.write_chunk(b"y\n").expect("write");
        let paths = writer.finish().expect("finish");
        assert_eq!(
            paths.raw_path.as_deref().and_then(Path::parent),
            Some(vault_dir.as_path())
        );

        let settings = LogSettings {
            layout: LogFolderLayout::Flat,
            ..LogSettings::default()
        };
        let flat_store = SessionLogStore::with_settings(temp.path().join("flat-logs"), &settings);
        assert_eq!(flat_store.layout(), LogFolderLayout::Flat);
        let mut writer = flat_store
            .create_session(&vault_root, vault_id(), "settings-flat", false, 80, 24)
            .expect("create session");
        writer.write_chunk(b"z\n").expect("write");
        let paths = writer.finish().expect("finish");
        assert_eq!(
            paths.raw_path.as_deref().and_then(Path::parent),
            Some(flat_store.base_dir().join(vault_id().to_string()).as_path())
        );
    }

    #[test]
    fn list_sessions_outside_vault_asserts_root_and_lists_sessions() {
        let temp = TempDir::new("outside-list");
        let (store, vault_root) = store_and_vault(&temp);
        let mut writer = store
            .create_session(&vault_root, vault_id(), "outside", false, 80, 24)
            .expect("create session");
        writer.write_chunk(b"hello\n").expect("write");
        writer.finish().expect("finish");

        let listed = store
            .list_sessions_outside_vault(Some(&vault_root))
            .expect("list outside vault");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].session_id, "outside");
        assert_eq!(
            store
                .list_sessions_outside_vault(None)
                .expect("list without root")
                .len(),
            1
        );

        let inside = SessionLogStore::new(vault_root.join("logs"));
        assert!(matches!(
            inside.list_sessions_outside_vault(Some(&vault_root)),
            Err(LoggingError::LogInsideVault(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn list_sessions_rejects_symlinks_without_following_them() {
        use std::os::unix::fs::symlink;

        let temp = TempDir::new("list-symlink");
        let (store, vault_root) = store_and_vault(&temp);
        let mut writer = store
            .create_session(&vault_root, vault_id(), "real", false, 80, 24)
            .expect("create session");
        writer.write_chunk(b"hello\n").expect("write");
        writer.finish().expect("finish");

        let outside = temp.path().join("outside.raw");
        fs::write(&outside, b"secret outside data").expect("write outside");
        let vault_dir = store.base_dir().join(vault_id().to_string());
        symlink(&outside, vault_dir.join("planted.raw")).expect("plant symlink");
        assert!(matches!(
            store.list_sessions(vault_id()),
            Err(LoggingError::Io(_))
        ));

        // A symlinked directory is also never traversed.
        fs::remove_file(vault_dir.join("planted.raw")).expect("remove symlink");
        let outside_dir = temp.path().join("outside-dir");
        fs::create_dir_all(&outside_dir).expect("create outside dir");
        fs::write(outside_dir.join("nested.raw"), b"nested").expect("write nested");
        symlink(&outside_dir, vault_dir.join("linked-dir")).expect("plant dir symlink");
        assert!(matches!(
            store.list_sessions(vault_id()),
            Err(LoggingError::Io(_))
        ));
    }

    #[test]
    fn read_clean_log_paginates_with_offset_limit_and_truncation() {
        let temp = TempDir::new("read-paginate");
        let (store, vault_root) = store_and_vault(&temp);
        let mut writer = store
            .create_session(&vault_root, vault_id(), "paged", false, 80, 24)
            .expect("create session");
        writer
            .write_chunk(b"one\ntwo\nthree\nfour\nfive\nsix\n")
            .expect("write");
        writer.finish().expect("finish");

        let page = store
            .read_clean_log(
                vault_id(),
                "paged",
                &LogReadOptions {
                    offset_lines: 1,
                    max_lines: 2,
                    max_bytes: 1024,
                },
            )
            .expect("read page");
        assert_eq!(page.lines, ["two", "three"]);
        assert_eq!(page.total_lines_scanned, 3);
        assert!(page.truncated);

        let tail = store
            .read_clean_log(
                vault_id(),
                "paged",
                &LogReadOptions {
                    offset_lines: 4,
                    max_lines: 2,
                    max_bytes: 1024,
                },
            )
            .expect("read tail");
        assert_eq!(tail.lines, ["five", "six"]);
        assert_eq!(tail.total_lines_scanned, 6);
        assert!(!tail.truncated);

        let defaults = LogReadOptions::default();
        assert_eq!(defaults.offset_lines, 0);
        assert_eq!(defaults.max_lines, 500);
        assert_eq!(defaults.max_bytes, 512 * 1024);
    }

    #[test]
    fn read_clean_log_respects_max_bytes() {
        let temp = TempDir::new("read-bytes");
        let (store, vault_root) = store_and_vault(&temp);
        let mut writer = store
            .create_session(&vault_root, vault_id(), "bytes", false, 80, 24)
            .expect("create session");
        writer.write_chunk(b"alpha\nbeta\ngamma\n").expect("write");
        writer.finish().expect("finish");

        let page = store
            .read_clean_log(
                vault_id(),
                "bytes",
                &LogReadOptions {
                    offset_lines: 0,
                    max_lines: 10,
                    max_bytes: 9,
                },
            )
            .expect("read page");
        assert_eq!(page.lines, ["alpha", "beta"]);
        assert_eq!(page.total_lines_scanned, 3);
        assert!(page.truncated);

        let empty = store
            .read_clean_log(
                vault_id(),
                "bytes",
                &LogReadOptions {
                    offset_lines: 0,
                    max_lines: 10,
                    max_bytes: 0,
                },
            )
            .expect("zero byte page");
        assert!(empty.lines.is_empty());
        assert!(empty.truncated);
    }

    #[test]
    fn read_clean_log_rejects_path_traversal_session_ids() {
        let temp = TempDir::new("read-traversal");
        let (store, _vault_root) = store_and_vault(&temp);
        for bad_id in ["../escape", "nested/session", "..", "", "a\\b"] {
            assert!(matches!(
                store.read_clean_log(vault_id(), bad_id, &LogReadOptions::default()),
                Err(LoggingError::InvalidSessionId(_))
            ));
        }
        assert!(matches!(
            store.read_clean_log(vault_id(), "missing", &LogReadOptions::default()),
            Err(LoggingError::Io(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn read_clean_log_rejects_symlinked_clean_log() {
        use std::os::unix::fs::symlink;

        let temp = TempDir::new("read-symlink");
        let (store, vault_root) = store_and_vault(&temp);
        let mut writer = store
            .create_session(&vault_root, vault_id(), "linked", false, 80, 24)
            .expect("create session");
        writer.write_chunk(b"hello\n").expect("write");
        let paths = writer.finish().expect("finish");
        let clean_path = paths.clean_path.expect("clean path");
        fs::remove_file(&clean_path).expect("remove clean log");
        let outside = temp.path().join("outside.log");
        fs::write(&outside, b"outside\n").expect("write outside");
        symlink(&outside, &clean_path).expect("plant symlink");

        assert!(matches!(
            store.read_clean_log(vault_id(), "linked", &LogReadOptions::default()),
            Err(LoggingError::Io(_))
        ));
    }

    #[test]
    fn search_clean_logs_handles_case_order_and_match_cap() {
        let temp = TempDir::new("search");
        let (store, vault_root) = store_and_vault(&temp);
        for (session_id, content) in [
            ("alpha", "Hello World\nsecond line\n"),
            ("beta", "hello again\nHELLO\n"),
        ] {
            let mut writer = store
                .create_session(&vault_root, vault_id(), session_id, false, 80, 24)
                .expect("create session");
            writer.write_chunk(content.as_bytes()).expect("write");
            writer.finish().expect("finish");
        }

        let insensitive = store
            .search_clean_logs(vault_id(), "hello", false, 10)
            .expect("insensitive search");
        assert_eq!(insensitive.len(), 3);
        assert_eq!(insensitive[0].session_id, "beta");
        assert_eq!(insensitive[0].line_number, 1);
        assert_eq!(insensitive[0].line, "hello again");
        assert_eq!(insensitive[0].connection_name, None);
        assert_eq!(insensitive[1].session_id, "beta");
        assert_eq!(insensitive[1].line_number, 2);
        assert_eq!(insensitive[2].session_id, "alpha");
        assert_eq!(insensitive[2].line_number, 1);

        let sensitive = store
            .search_clean_logs(vault_id(), "hello", true, 10)
            .expect("sensitive search");
        assert_eq!(sensitive.len(), 1);
        assert_eq!(sensitive[0].session_id, "beta");
        assert_eq!(sensitive[0].line_number, 1);

        let capped = store
            .search_clean_logs(vault_id(), "hello", false, 1)
            .expect("capped search");
        assert_eq!(capped.len(), 1);
        assert_eq!(capped[0].session_id, "beta");
        assert_eq!(capped[0].line_number, 1);

        assert!(
            store
                .search_clean_logs(vault_id(), "", false, 10)
                .expect("empty query")
                .is_empty()
        );
        assert!(
            store
                .search_clean_logs(vault_id(), "hello", false, 0)
                .expect("zero cap")
                .is_empty()
        );
    }

    #[test]
    fn log_reads_and_searches_are_scoped_to_the_requested_vault() {
        let temp = TempDir::new("vault-scope");
        let (store, vault_root) = store_and_vault(&temp);
        let vault_a = vault_id();
        let vault_b = Uuid::from_u128(0xfeed_face_cafe_beef_0000_0000_0000_0001);

        let mut writer = store
            .create_session(&vault_root, vault_b, "vault-b-session", false, 80, 24)
            .expect("create vault b session");
        writer
            .write_chunk(b"vault-b-secret transcript\n")
            .expect("write");
        writer.finish().expect("finish");

        // Vault A cannot read Vault B's session by id.
        assert!(matches!(
            store.read_clean_log(vault_a, "vault-b-session", &LogReadOptions::default()),
            Err(LoggingError::Io(_))
        ));
        let page = store
            .read_clean_log(vault_b, "vault-b-session", &LogReadOptions::default())
            .expect("vault b can read its own session");
        assert_eq!(page.lines, ["vault-b-secret transcript"]);

        // Vault A searches only its own logs, never Vault B's.
        assert!(
            store
                .search_clean_logs(vault_a, "vault-b-secret", false, 10)
                .expect("vault a search")
                .is_empty()
        );
        let matches = store
            .search_clean_logs(vault_b, "vault-b-secret", false, 10)
            .expect("vault b search");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].session_id, "vault-b-session");
    }

    #[test]
    fn search_clean_logs_bounds_adversarial_line_length() {
        let temp = TempDir::new("search-long-line");
        let (store, vault_root) = store_and_vault(&temp);
        let mut writer = store
            .create_session(&vault_root, vault_id(), "long", false, 80, 24)
            .expect("create session");
        let long_line = format!("needle {} tail\n", "x".repeat(MAX_LOG_LINE_BYTES * 2));
        writer.write_chunk(long_line.as_bytes()).expect("write");
        writer.finish().expect("finish");

        let matches = store
            .search_clean_logs(vault_id(), "needle", false, 10)
            .expect("search long line");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].line_number, 1);
        assert!(matches[0].line.len() <= MAX_LOG_LINE_BYTES);
        assert!(matches[0].line.starts_with("needle "));
        assert!(!matches[0].line.contains("tail"));
    }
}
