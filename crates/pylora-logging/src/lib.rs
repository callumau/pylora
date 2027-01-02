//! PTY session logging: lossless raw capture plus a clean VT100/ANSI renderer.
//!
//! The raw stdout byte stream is preserved verbatim for safe re-rendering, while
//! the same bytes are fed through a terminal state machine that applies carriage
//! returns, backspaces, and erase-line CSI sequences. The clean transcript never
//! contains escape codes or the "space-to-expand" artifacts left by naive
//! newline-only scrubbers.

#![deny(unsafe_code)]

pub mod pty;
pub mod redact;
pub mod store;
pub mod time_buckets;
pub mod vt;

use std::fmt;
use std::path::PathBuf;

/// Failure surfaced by the logging pipeline.
#[derive(Debug)]
pub enum LoggingError {
    Io(std::io::Error),
    LogInsideVault(PathBuf),
    InvalidSessionId(String),
    Serialize(serde_json::Error),
    Pty(String),
}

impl fmt::Display for LoggingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "failed to write session log: {error}"),
            Self::LogInsideVault(path) => write!(
                formatter,
                "session logs must not be written inside the vault working tree: {}",
                path.display()
            ),
            Self::InvalidSessionId(session_id) => {
                write!(formatter, "invalid session id: {session_id}")
            }
            Self::Serialize(error) => {
                write!(formatter, "session log serialization failed: {error}")
            }
            Self::Pty(message) => write!(formatter, "pty recording failed: {message}"),
        }
    }
}

impl std::error::Error for LoggingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Serialize(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for LoggingError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for LoggingError {
    fn from(error: serde_json::Error) -> Self {
        Self::Serialize(error)
    }
}

pub use pty::{
    PostSessionAction, PtyKeepaliveConfig, PtyRecordConfig, PtyRecordOutcome,
    read_post_session_key, read_post_session_key_with_wake, run_pty_passthrough, run_pty_recorded,
    should_send_keepalive,
};
pub use redact::{
    MAX_PEM_BLOCK_BYTES, MAX_STREAM_PENDING_BYTES, REDACTED, REDACTED_PRIVATE_KEY, SecretRedactor,
};
pub use store::{
    DEFAULT_FILENAME_TEMPLATE, DEFAULT_MAX_SESSION_BYTES, LOG_TRUNCATED_MARKER, LogFolderLayout,
    LogReadOptions, LogReadPage, LogSearchMatch, LogSettings, SessionLogOptions, SessionLogPaths,
    SessionLogStore, SessionLogSummary, SessionLogWriter, SessionMetadata, format_session_id,
    format_session_id_now, utc_datetime,
};
pub use time_buckets::{
    TimeBucket, classify_time_bucket, current_unix_secs, format_human_timestamp,
};
pub use vt::{ALT_SCREEN_ENTER_MARKER, ALT_SCREEN_EXIT_MARKER, SessionLogBuffers, VtCleaner};
