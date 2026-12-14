//! Shared test fixtures: a tiny RAII temp directory and mock CLI writer.
//!
//! Test-only; no external crates are involved.

use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Serialize tests that create and execute mock CLI scripts.
///
/// On Linux a `fork` in another test thread inherits a just-opened write handle
/// to a script, which makes executing that script fail with `ETXTBSY`. Taking
/// this lock once per test thread (and holding it until the thread ends) keeps
/// mock-script writes from racing with mock-script execs.
pub(crate) fn script_test_lock() {
    static LOCK: Mutex<()> = Mutex::new(());
    thread_local! {
        static HELD: RefCell<Option<MutexGuard<'static, ()>>> = const { RefCell::new(None) };
    }

    HELD.with(|held| {
        let mut held = held.borrow_mut();
        if held.is_none() {
            *held = Some(LOCK.lock().unwrap_or_else(PoisonError::into_inner));
        }
    });
}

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
///
/// Holds the script test lock so the write cannot race a concurrent exec.
/// The script is written (and its handle dropped) under a sibling `.tmp`
/// name, chmodded, then atomically renamed into place: the executed path is
/// therefore never open for writing, so a `fork` in a parallel test thread
/// can never inherit a write handle to it and trip `ETXTBSY` at exec time.
pub(crate) fn mock_cli(dir: &Path, name: &str, body: &str) -> PathBuf {
    script_test_lock();
    let path = dir.join(name);
    let tmp_path = dir.join(format!(
        "{name}.tmp-{}-{}",
        std::process::id(),
        TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&tmp_path, format!("#!/bin/sh\n{body}")).expect("write mock script");
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o700)).expect("chmod mock script");
    fs::rename(&tmp_path, &path).expect("rename mock script into place");
    path
}

/// Borrow a temp path as a `str` for `with_binary`.
pub(crate) fn as_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 temp path")
}
