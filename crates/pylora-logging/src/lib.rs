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

use std::path::PathBuf;

use thiserror::Error;

/// Failure surfaced by the logging pipeline.
#[derive(Debug, Error)]
pub enum LoggingError {
    #[error("failed to write session log: {0}")]
    Io(#[from] std::io::Error),
    #[error("session logs must not be written inside the vault working tree: {}", .0.display())]
    LogInsideVault(PathBuf),
    #[error("invalid session id: {0}")]
    InvalidSessionId(String),
    #[error("session log serialization failed: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("pty recording failed: {0}")]
    Pty(String),
}

pub use pty::{
    PostSessionAction, PtyRecordConfig, PtyRecordOutcome, read_post_session_key,
    read_post_session_key_with_wake, run_pty_recorded,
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
