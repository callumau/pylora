//! Git-backed vault storage: canonical JSON serialization and authenticated
//! data (AAD) binding for encrypted files.
//!
//! This crate owns the on-disk vault format. Encryption itself lives in the
//! PQC milestone; every function here is deterministic and headless-testable.

pub mod aad;
pub mod canonical;

use thiserror::Error;

/// Failure while serializing a vault entity or building its AAD.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault entity serialization failed: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("vault path must not be empty")]
    EmptyPath,
    #[error("vault path must be relative, without a leading '/'")]
    AbsolutePath,
    #[error("vault path must use '/' separators only")]
    BackslashInPath,
    #[error("vault path must not contain NUL bytes")]
    NullByteInPath,
    #[error("vault path must not contain '..' traversal segments")]
    PathTraversal,
}

pub use aad::build_file_aad;
pub use canonical::to_canonical_json;
