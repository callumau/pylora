//! Shared test fixtures: a tiny RAII temp directory and mock CLI writer.
//!
//! Test-only; no external crates are involved.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Minimal RAII temporary directory (no extra crates).
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    /// Create an empty directory unique to this test process.
    pub(crate) fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "pylora-secrets-{label}-{}-{nanos}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    /// Directory path.
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Write an executable `#!/bin/sh` mock CLI into `dir` and return its path.
pub(crate) fn mock_cli(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}")).expect("write mock script");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod mock script");
    path
}

/// Borrow a temp path as a `str` for `with_binary`.
pub(crate) fn as_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 temp path")
}
