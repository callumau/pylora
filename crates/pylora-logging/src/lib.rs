//! PTY session logging: lossless raw capture plus a clean VT100/ANSI renderer.
//!
//! The raw stdout byte stream is preserved verbatim for safe re-rendering, while
//! the same bytes are fed through a terminal state machine that applies carriage
//! returns, backspaces, and erase-line CSI sequences. The clean transcript never
//! contains escape codes or the "space-to-expand" artifacts left by naive
//! newline-only scrubbers.

pub mod vt;

use thiserror::Error;

/// Failure surfaced by the logging pipeline (reserved for file-sink wiring).
#[derive(Debug, Error)]
pub enum LoggingError {
    #[error("failed to write session log: {0}")]
    Io(#[from] std::io::Error),
}

pub use vt::{SessionLogBuffers, VtCleaner};
