//! On-disk session logs: verbatim `.raw` bytes, a clean VT100 `.log`, and an
//! optional asciicast v2 `.cast`.
//!
//! Logs are sensitive transcripts, so the store keeps them in owner-only
//! (`0700` directory / `0600` file) locations under the platform state
//! directory and refuses any location inside a Git vault working tree.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use uuid::Uuid;

use crate::{LoggingError, VtCleaner};

const RAW_EXTENSION: &str = "raw";
const CLEAN_EXTENSION: &str = "log";
const CAST_EXTENSION: &str = "cast";

/// Files written for one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLogPaths {
    /// Verbatim PTY stdout bytes.
    pub raw_path: PathBuf,
    /// Escape-free VT100 transcript.
    pub clean_path: PathBuf,
    /// Asciicast v2 capture, present only when casting was enabled.
    pub cast_path: Option<PathBuf>,
}

/// Listed artifacts and sizes of a finished or in-progress session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLogSummary {
    /// Session identifier taken from the `.raw` file stem.
    pub session_id: String,
    /// Verbatim PTY stdout bytes.
    pub raw_path: PathBuf,
    /// Escape-free transcript, when it exists.
    pub clean_path: Option<PathBuf>,
    /// Asciicast v2 capture, when it exists.
    pub cast_path: Option<PathBuf>,
    /// Size of the `.raw` file in bytes.
    pub raw_bytes: u64,
    /// Size of the `.log` file in bytes, when it exists.
    pub clean_bytes: Option<u64>,
}

/// Base directory layout for session logs (`<base>/<vault-id>/<session>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLogStore {
    base_dir: PathBuf,
}

impl SessionLogStore {
    /// Use `base_dir` as the log root.
    #[must_use]
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        Self {
            base_dir: base_dir.into(),
        }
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
        validate_session_id(session_id)?;
        self.assert_outside_vault(vault_root)?;

        create_private_dir(&self.base_dir)?;
        let vault_dir = self.base_dir.join(vault_id.to_string());
        create_private_dir(&vault_dir)?;

        let raw_path = vault_dir.join(format!("{session_id}.{RAW_EXTENSION}"));
        let clean_path = vault_dir.join(format!("{session_id}.{CLEAN_EXTENSION}"));
        let raw = open_private(&raw_path)?;
        let clean = open_private(&clean_path)?;

        let mut cast = None;
        let mut cast_path = None;
        if enable_cast {
            let path = vault_dir.join(format!("{session_id}.{CAST_EXTENSION}"));
            let mut file = open_private(&path)?;
            let header = CastHeader {
                version: 2,
                width: cols,
                height: rows,
                timestamp: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |elapsed| elapsed.as_secs()),
            };
            writeln!(file, "{}", serde_json::to_string(&header)?)?;
            cast = Some(file);
            cast_path = Some(path);
        }

        Ok(SessionLogWriter {
            raw_path,
            clean_path,
            cast_path,
            raw,
            clean,
            cast,
            cleaner: VtCleaner::new(),
            started: Instant::now(),
        })
    }

    /// List this vault's logged sessions, newest (highest id) first.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::Io`] when the log directory cannot be read.
    pub fn list_sessions(&self, vault_id: Uuid) -> Result<Vec<SessionLogSummary>, LoggingError> {
        let vault_dir = self.base_dir.join(vault_id.to_string());
        let entries = match fs::read_dir(&vault_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(LoggingError::Io(error)),
        };

        let mut sessions = Vec::new();
        for entry in entries {
            let path = entry?.path();
            if path
                .extension()
                .is_none_or(|extension| extension != RAW_EXTENSION)
            {
                continue;
            }
            let Some(session_id) = path.file_stem().and_then(|stem| stem.to_str()) else {
                continue;
            };

            let clean_path = path.with_extension(CLEAN_EXTENSION);
            let clean_bytes = file_len(&clean_path)?;
            let cast_path = path.with_extension(CAST_EXTENSION);
            sessions.push(SessionLogSummary {
                session_id: session_id.to_owned(),
                raw_path: path.clone(),
                clean_path: clean_bytes.map(|_| clean_path),
                cast_path: file_len(&cast_path)?.map(|_| cast_path),
                raw_bytes: fs::metadata(&path)?.len(),
                clean_bytes,
            });
        }

        sessions.sort_by(|left, right| right.session_id.cmp(&left.session_id));
        Ok(sessions)
    }
}

/// Streaming writer for one session's raw, clean, and cast artifacts.
#[derive(Debug)]
pub struct SessionLogWriter {
    raw_path: PathBuf,
    clean_path: PathBuf,
    cast_path: Option<PathBuf>,
    raw: File,
    clean: File,
    cast: Option<File>,
    cleaner: VtCleaner,
    started: Instant,
}

impl SessionLogWriter {
    /// Append one chunk of PTY stdout to every enabled artifact.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::Io`] or [`LoggingError::Serialize`] when a sink
    /// cannot be written.
    pub fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), LoggingError> {
        self.raw.write_all(bytes)?;

        let mut lines = Vec::new();
        self.cleaner.process(bytes, &mut lines);
        self.write_clean_lines(&lines)?;

        if let Some(cast) = self.cast.as_mut() {
            let event = serde_json::to_string(&String::from_utf8_lossy(bytes))?;
            let elapsed = self.started.elapsed().as_secs_f64();
            writeln!(cast, "[{elapsed}, \"o\", {event}]")?;
        }
        Ok(())
    }

    /// Flush the pending partial line and every writer, returning the paths.
    ///
    /// # Errors
    ///
    /// Returns [`LoggingError::Io`] when a sink cannot be flushed.
    pub fn finish(mut self) -> Result<SessionLogPaths, LoggingError> {
        let mut lines = Vec::new();
        self.cleaner.finish(&mut lines);
        self.write_clean_lines(&lines)?;

        self.raw.flush()?;
        self.clean.flush()?;
        if let Some(cast) = self.cast.as_mut() {
            cast.flush()?;
        }

        Ok(SessionLogPaths {
            raw_path: self.raw_path,
            clean_path: self.clean_path,
            cast_path: self.cast_path,
        })
    }

    fn write_clean_lines(&mut self, lines: &[String]) -> Result<(), LoggingError> {
        for line in lines {
            writeln!(self.clean, "{line}")?;
        }
        Ok(())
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

/// Size of `path` in bytes, or `None` when it does not exist.
fn file_len(path: &Path) -> Result<Option<u64>, LoggingError> {
    match fs::metadata(path) {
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

#[cfg(unix)]
fn create_private_dir(path: &Path) -> Result<(), LoggingError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> Result<(), LoggingError> {
    fs::create_dir_all(path)?;
    Ok(())
}

/// Open `path` for append, creating it owner-only where the platform allows.
fn open_private(path: &Path) -> Result<File, LoggingError> {
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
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
            SessionLogStore::new(temp.path().join("logs")),
            temp.path().join("shared-vault"),
        )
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

        let raw = fs::read(&paths.raw_path).expect("read raw");
        assert_eq!(
            raw,
            b"\x1b]0;user@host\x07\x1b[31mhello\x1b[0m\r\x1b[Kworld\n"
        );
        assert_eq!(
            fs::read_to_string(&paths.clean_path).expect("read clean"),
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
    fn cast_can_be_disabled() {
        let temp = TempDir::new("nocast");
        let (store, vault_root) = store_and_vault(&temp);

        let mut writer = store
            .create_session(&vault_root, vault_id(), "plain", false, 80, 24)
            .expect("create session");
        writer.write_chunk(b"only line\n").expect("write");
        let paths = writer.finish().expect("finish");

        assert_eq!(paths.cast_path, None);
        assert!(!paths.clean_path.with_extension(CAST_EXTENSION).exists());
        assert_eq!(
            fs::read_to_string(&paths.clean_path).expect("read clean"),
            "only line\n"
        );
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

        let vault_dir = paths.raw_path.parent().expect("vault dir");
        let mode_of =
            |path: &Path| fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode_of(vault_dir), 0o700);
        assert_eq!(mode_of(&paths.raw_path), 0o600);
        assert_eq!(mode_of(&paths.clean_path), 0o600);
        assert_eq!(mode_of(&paths.cast_path.expect("cast")), 0o600);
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
        assert_eq!(beta.raw_bytes, 5);
        assert_eq!(beta.clean_bytes, Some(5));
        assert_eq!(beta.cast_path, None);
        assert_eq!(
            beta.raw_path,
            store.base_dir.join(vault_id().to_string()).join("beta.raw")
        );

        let alpha = &summaries[1];
        assert_eq!(alpha.raw_bytes, 6);
        assert_eq!(alpha.clean_bytes, Some(6));
        assert_eq!(alpha.clean_path, Some(alpha.raw_path.with_extension("log")));
        assert_eq!(alpha.cast_path, Some(alpha.raw_path.with_extension("cast")));
    }
}
