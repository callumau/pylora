//! External on-disk binary replacement detection.
//!
//! Package-manager upgrades (and manual downloads) replace the running binary
//! without going through the in-app updater. This module watches the on-disk
//! executable and its stable symlink (Homebrew `opt`, Scoop `current`) and
//! reports when a new binary has landed, without ever executing it.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use pylora_vault::SemVer;
use serde::Serialize;

const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_PLIST_BYTES: usize = 64 * 1024;

/// External update status safe to send to the frontend.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalUpdateStatusDto {
    pub updated_on_disk: bool,
    pub current_version: String,
    pub detected_version: Option<String>,
    pub executable_path: Option<String>,
    pub detected_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    canonical: Option<PathBuf>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

struct BinaryWatchInner {
    watched_path: PathBuf,
    stable_link_path: Option<PathBuf>,
    current_version: String,
    initial_watched: Option<FileStamp>,
    initial_stable: Option<FileStamp>,
    initial_bundle_version: Option<String>,
    pending_watched: Option<FileStamp>,
    latched: bool,
    detected_version: Option<String>,
    detected_at: Option<u64>,
    executable_path: Option<String>,
}

/// Thread-safe watcher for the running binary's on-disk identity.
pub struct BinaryWatchState {
    inner: Mutex<BinaryWatchInner>,
}

impl BinaryWatchState {
    /// Capture the currently running executable (or AppImage path) snapshot.
    #[must_use]
    pub fn capture_current() -> Self {
        #[cfg(target_os = "linux")]
        let appimage = std::env::var("APPIMAGE")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(PathBuf::from);
        #[cfg(not(target_os = "linux"))]
        let appimage: Option<PathBuf> = None;

        let watched_path = appimage.or_else(current_exe_clean).unwrap_or_default();
        Self::capture_with_path(watched_path, CURRENT_VERSION)
    }

    /// Build a watcher for an explicit path (used by tests).
    #[cfg(test)]
    #[must_use]
    pub fn from_path_for_test(path: PathBuf, current_version: &str) -> Self {
        Self::capture_with_path(path, current_version)
    }

    fn capture_with_path(watched_path: PathBuf, current_version: &str) -> Self {
        let stable_link_path = detect_stable_link(&watched_path);
        let initial_watched = snapshot_stamp(&watched_path);
        let initial_stable = stable_link_path
            .as_ref()
            .and_then(|path| snapshot_stamp(path));
        let initial_bundle_version = read_bundle_version(&watched_path);
        let executable_path = if watched_path.as_os_str().is_empty() {
            None
        } else {
            Some(watched_path.display().to_string())
        };
        Self {
            inner: Mutex::new(BinaryWatchInner {
                watched_path,
                stable_link_path,
                current_version: current_version.to_owned(),
                initial_watched,
                initial_stable,
                initial_bundle_version,
                pending_watched: None,
                latched: false,
                detected_version: None,
                detected_at: None,
                executable_path,
            }),
        }
    }

    /// Check whether the watched binary changed on disk.
    #[must_use]
    pub fn check(&self) -> ExternalUpdateStatusDto {
        let mut inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        if inner.latched {
            if inner.detected_version.is_none() {
                let canonical = inner
                    .stable_link_path
                    .as_deref()
                    .and_then(snapshot_stamp)
                    .and_then(|stamp| stamp.canonical)
                    .or_else(|| {
                        snapshot_stamp(&inner.watched_path).and_then(|stamp| stamp.canonical)
                    });
                inner.detected_version = detect_version_from_disk(&inner, canonical.as_deref());
            }
            return dto_for(&inner);
        }

        if inner.watched_path.as_os_str().is_empty() {
            return dto_for(&inner);
        }

        let current_stable = inner
            .stable_link_path
            .as_ref()
            .and_then(|path| snapshot_stamp(path));
        let stable_changed = match (inner.initial_stable.as_ref(), current_stable.as_ref()) {
            (Some(initial), Some(current)) => initial != current,
            _ => false,
        };

        let current_watched = snapshot_stamp(&inner.watched_path);

        #[cfg(target_os = "linux")]
        let running_deleted = current_watched.is_some()
            && std::fs::read_link("/proc/self/exe")
                .ok()
                .is_some_and(|path| path.to_string_lossy().ends_with(" (deleted)"));
        #[cfg(not(target_os = "linux"))]
        let running_deleted = false;

        #[cfg(unix)]
        let identity_changed = match (inner.initial_watched.as_ref(), current_watched.as_ref()) {
            (Some(initial), Some(current)) => {
                initial.dev != current.dev
                    || initial.ino != current.ino
                    || initial.canonical != current.canonical
            }
            _ => false,
        };
        #[cfg(not(unix))]
        let identity_changed = false;

        let is_atomic = stable_changed || running_deleted || identity_changed;
        let should_latch = if is_atomic {
            true
        } else if current_watched.is_none() {
            inner.pending_watched = None;
            false
        } else {
            let unchanged_since_initial =
                match (inner.initial_watched.as_ref(), current_watched.as_ref()) {
                    (Some(initial), Some(current)) => initial == current,
                    _ => false,
                };
            if unchanged_since_initial {
                inner.pending_watched = None;
                false
            } else if inner.pending_watched.as_ref() != current_watched.as_ref() {
                inner.pending_watched = current_watched.clone();
                false
            } else {
                true
            }
        };

        if !should_latch {
            return dto_for(&inner);
        }

        let preferred_canonical = if stable_changed {
            current_stable.and_then(|stamp| stamp.canonical)
        } else {
            current_watched.and_then(|stamp| stamp.canonical)
        };
        let detected_version = detect_version_from_disk(&inner, preferred_canonical.as_deref());
        inner.latched = true;
        inner.detected_at = Some(now_unix());
        inner.detected_version = detected_version;
        dto_for(&inner)
    }
}

fn dto_for(inner: &BinaryWatchInner) -> ExternalUpdateStatusDto {
    ExternalUpdateStatusDto {
        updated_on_disk: inner.latched,
        current_version: inner.current_version.clone(),
        detected_version: inner.detected_version.clone(),
        executable_path: inner.executable_path.clone(),
        detected_at: inner.detected_at,
    }
}

fn current_exe_clean() -> Option<PathBuf> {
    let path = std::env::current_exe().ok()?;
    let display = path.to_string_lossy();
    if let Some(stripped) = display.strip_suffix(" (deleted)") {
        Some(PathBuf::from(stripped))
    } else {
        Some(path)
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn snapshot_stamp(path: &Path) -> Option<FileStamp> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() == 0 {
        return None;
    }
    let modified = metadata.modified().ok();
    let canonical = std::fs::canonicalize(path).ok();
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        (metadata.dev(), metadata.ino())
    };
    Some(FileStamp {
        len: metadata.len(),
        modified,
        canonical,
        #[cfg(unix)]
        dev,
        #[cfg(unix)]
        ino,
    })
}

fn normalise_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    raw.trim_end_matches('/').to_owned()
}

/// Resolve Homebrew `opt/<pkg>/bin/<bin>` or Scoop `current/<bin>` stable
/// symlinks for a versioned Cellar/apps binary path.
fn detect_stable_link(path: &Path) -> Option<PathBuf> {
    let normalised = normalise_path(path);
    let parts: Vec<&str> = normalised.split('/').collect();

    for index in 0..parts.len() {
        if parts[index].eq_ignore_ascii_case("Cellar")
            && index + 4 < parts.len()
            && parts[index + 3].eq_ignore_ascii_case("bin")
        {
            let pkg = parts[index + 1];
            let bin = parts[index + 4];
            if pkg.is_empty() || bin.is_empty() {
                continue;
            }
            let prefix = parts[..index].join("/");
            let candidate = PathBuf::from(format!("{prefix}/opt/{pkg}/bin/{bin}"));
            if candidate.exists() {
                return Some(candidate);
            }
        }
        if parts[index].eq_ignore_ascii_case("scoop")
            && index + 4 < parts.len()
            && parts[index + 1].eq_ignore_ascii_case("apps")
        {
            let pkg = parts[index + 2];
            let rest = parts[index + 4..].join("/");
            if pkg.is_empty() || rest.is_empty() {
                continue;
            }
            let prefix = parts[..=index].join("/");
            let candidate = PathBuf::from(format!("{prefix}/apps/{pkg}/current/{rest}"));
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Parse `<key>CFBundleShortVersionString</key>` from an Info.plist document.
fn parse_plist_short_version(xml: &str) -> Option<String> {
    const KEY: &str = "<key>CFBundleShortVersionString</key>";
    let key_start = xml.find(KEY)? + KEY.len();
    let after_key = &xml[key_start..];
    let open = after_key.find("<string>")? + "<string>".len();
    let after_open = &after_key[open..];
    let close = after_open.find("</string>")?;
    let value = after_open[..close].trim();
    if value.is_empty() || value.len() > 64 || value.chars().any(char::is_control) {
        return None;
    }
    Some(value.to_owned())
}

fn read_bounded(path: &Path, max_bytes: usize) -> Option<String> {
    let metadata = std::fs::metadata(path).ok()?;
    if metadata.len() > max_bytes as u64 {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > max_bytes {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn bundle_info_plist_path(exe_path: &Path) -> Option<PathBuf> {
    let normalised = normalise_path(exe_path).to_ascii_lowercase();
    if !normalised.contains(".app/contents/macos/") {
        return None;
    }
    exe_path
        .parent()
        .map(|macos_dir| macos_dir.join("..").join("Info.plist"))
}

fn read_bundle_version(exe_path: &Path) -> Option<String> {
    let plist_path = bundle_info_plist_path(exe_path)?;
    let xml = read_bounded(&plist_path, MAX_PLIST_BYTES)?;
    parse_plist_short_version(&xml)
}

fn versions_differ(candidate: &str, current: &str) -> bool {
    match (SemVer::parse(candidate), SemVer::parse(current)) {
        (Ok(candidate), Ok(current)) => candidate != current,
        _ => candidate.trim_start_matches('v') != current.trim_start_matches('v'),
    }
}

fn detect_version_from_disk(inner: &BinaryWatchInner, canonical: Option<&Path>) -> Option<String> {
    let path = canonical.unwrap_or(&inner.watched_path);

    if bundle_info_plist_path(path).is_some() {
        let raw = read_bundle_version(path)?;
        let parsed = SemVer::parse(&raw).ok()?;
        let rendered = parsed.to_string();
        if versions_differ(&rendered, &inner.current_version) {
            return Some(rendered);
        }
        return None;
    }

    for component in path.components() {
        let Some(raw) = component.as_os_str().to_str() else {
            continue;
        };
        let Ok(version) = SemVer::parse(raw) else {
            continue;
        };
        let rendered = version.to_string();
        if versions_differ(&rendered, &inner.current_version) {
            return Some(rendered);
        }
    }

    let _ = &inner.initial_bundle_version;
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "pylora-binwatch-{}-{}-{id}",
                std::process::id(),
                label
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn join(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn unchanged_file_is_not_reported_as_updated() {
        let temp = TempDir::new("unchanged");
        let target = temp.join("pylora-gui");
        std::fs::write(&target, b"binary-v1").expect("write");
        let watch = BinaryWatchState::from_path_for_test(target.clone(), "0.1.11");
        let status = watch.check();
        assert!(!status.updated_on_disk);
        assert_eq!(status.current_version, "0.1.11");
        assert_eq!(status.detected_version, None);
        assert_eq!(
            status.executable_path.as_deref(),
            Some(target.to_string_lossy().as_ref())
        );
        assert_eq!(status.detected_at, None);
    }

    #[test]
    fn atomic_rename_replacement_is_detected() {
        let temp = TempDir::new("rename");
        let target = temp.join("pylora-gui");
        std::fs::write(&target, b"aaaa").expect("write old");
        let watch = BinaryWatchState::from_path_for_test(target.clone(), "0.1.11");
        assert!(!watch.check().updated_on_disk);

        let replacement = temp.join("pylora-gui.new");
        std::fs::write(&replacement, b"bbbb-updated").expect("write new");
        std::fs::rename(&replacement, &target).expect("rename over old");

        #[cfg(unix)]
        {
            let status = watch.check();
            assert!(status.updated_on_disk);
            assert!(status.detected_at.is_some());
            assert!(status.detected_version.is_none());
        }
        #[cfg(not(unix))]
        {
            assert!(!watch.check().updated_on_disk);
            let status = watch.check();
            assert!(status.updated_on_disk);
            assert!(status.detected_at.is_some());
            assert!(status.detected_version.is_none());
        }
    }

    #[test]
    fn in_place_content_change_is_detected() {
        let temp = TempDir::new("inplace");
        let target = temp.join("pylora-gui");
        std::fs::write(&target, b"short").expect("write");
        let watch = BinaryWatchState::from_path_for_test(target.clone(), "0.1.11");
        assert!(!watch.check().updated_on_disk);

        std::fs::write(&target, b"much longer replacement content").expect("overwrite");
        assert!(
            !watch.check().updated_on_disk,
            "first in-place check must debounce while the write settles"
        );
        std::fs::write(&target, b"still writing replacement content here")
            .expect("overwrite again");
        assert!(
            !watch.check().updated_on_disk,
            "a change during an active write must keep debouncing"
        );
        let status = watch.check();
        assert!(
            status.updated_on_disk,
            "a stable in-place replacement must latch after two consecutive checks"
        );
    }

    #[test]
    fn temporary_deletion_waits_for_replacement() {
        let temp = TempDir::new("delete");
        let target = temp.join("pylora-gui");
        std::fs::write(&target, b"v1").expect("write");
        let watch = BinaryWatchState::from_path_for_test(target.clone(), "0.1.11");

        std::fs::remove_file(&target).expect("delete");
        assert!(
            !watch.check().updated_on_disk,
            "missing binary must not report an update"
        );

        std::fs::write(&target, b"v2-replacement").expect("recreate");
        // Filesystems such as ext4 may reuse a just-freed inode immediately
        // after `remove_file` (when no process holds the old file open), in
        // which case the watcher debounces across two consecutive checks.
        let status = watch.check();
        if !status.updated_on_disk {
            assert!(
                watch.check().updated_on_disk,
                "recreated binary must latch once its file stamp stabilizes"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlink_retargeting_detects_version_component() {
        use std::os::unix::fs::symlink;

        let temp = TempDir::new("symlink");
        let old_dir = temp.join("0.1.11");
        let new_dir = temp.join("0.1.12");
        std::fs::create_dir_all(&old_dir).expect("old dir");
        std::fs::create_dir_all(&new_dir).expect("new dir");
        std::fs::write(old_dir.join("app"), b"binary-v1").expect("old binary");
        std::fs::write(new_dir.join("app"), b"binary-v2").expect("new binary");
        let current = temp.join("current");
        symlink(old_dir.join("app"), &current).expect("symlink old");

        let watch = BinaryWatchState::from_path_for_test(current.clone(), "0.1.11");
        assert!(!watch.check().updated_on_disk);

        std::fs::remove_file(&current).expect("remove symlink");
        symlink(new_dir.join("app"), &current).expect("symlink new");

        let status = watch.check();
        assert!(status.updated_on_disk);
        assert_eq!(status.detected_version.as_deref(), Some("0.1.12"));
    }

    #[test]
    fn parses_plist_short_version() {
        let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>Pylora</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.12</string>
</dict>
</plist>"#;
        assert_eq!(parse_plist_short_version(plist).as_deref(), Some("0.1.12"));
        assert_eq!(parse_plist_short_version("<dict></dict>"), None);
        assert_eq!(
            parse_plist_short_version("<key>CFBundleShortVersionString</key><string>0.1.12"),
            None
        );
        assert_eq!(
            parse_plist_short_version("<key>CFBundleShortVersionString</key><string>   </string>"),
            None
        );
    }
}
