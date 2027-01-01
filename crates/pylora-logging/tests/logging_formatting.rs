//! Cross-platform integration tests for realistic terminal session transcripts.
//!
//! Network equipment pagers, interactive shells, and progress bars all emit the
//! same hostile byte soup: `--More--` prompts, carriage-return overwrites,
//! backspaces, erase-line CSI sequences, OSC titles, and OSC 8 hyperlinks,
//! usually split across arbitrary tiny PTY reads. These tests drive the public
//! logging API on every OS and assert both lossless raw capture and a clean,
//! escape-free LF-only transcript.

#![deny(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use pylora_core::Uuid;
use pylora_logging::{LoggingError, SessionLogBuffers, SessionLogStore};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Minimal RAII temporary directory (no extra crates).
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "pylora-it-logging-{label}-{}-{nanos}-{}",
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

/// Split `bytes` into the 3–7 byte reads a PTY commonly delivers.
fn split_like_a_pty(bytes: &[u8]) -> Vec<&[u8]> {
    const CHUNK_SIZES: [usize; 5] = [3, 7, 5, 4, 6];

    let mut chunks = Vec::new();
    let mut rest = bytes;
    let mut index = 0;
    while !rest.is_empty() {
        let size = CHUNK_SIZES[index % CHUNK_SIZES.len()].min(rest.len());
        chunks.push(&rest[..size]);
        rest = &rest[size..];
        index += 1;
    }
    chunks
}

/// A realistic Cisco IOS `show running-config` capture: OSC title updates,
/// a pager prompt, `\r` overwrites, backspaces, and `ESC[K` line erases.
const CISCO_RUNNING_CONFIG: &str = concat!(
    "\x1b]0;core-sw-01\x07",
    "core-sw-01#show running-config\r\n",
    "\x1b]2;core-sw-01\x07Building configuration...\r\n",
    "\r\n",
    "Current configuration : 4821 bytes\r\n",
    "!\r\n",
    "version 15.2\r\n",
    "service timestamps debug datetime msec\r\n",
    "!\r\n",
    "hostname core-sw-01\r\n",
    "!\r\n",
    "interface GigabitEthernet1/0/1\r\n",
    " description Uplink to edge\x08\x08\x08\x08edge-core\r\n",
    "--More--\r        \r\x1b[K switchport mode trunk\r\n",
    " switchport access vlan 42\r\n",
    "!\r\n",
    "interface GigabitEthernet1/0/2\r\n",
    " mtu 9000\r\x1b[K mtu 9216\r\n",
    "!\r\n",
    "line con 0\r\n",
    " logging synchronous\x1b[K\r\n",
    "!\r\n",
    "end\r\n",
    "\r\n",
    "core-sw-01#",
);

/// The exact transcript the VT cleaner must produce, with no pager prompt,
/// escape byte, or carriage-return artifact left behind.
const CLEAN_CISCO_LINES: [&str; 24] = [
    "core-sw-01#show running-config",
    "Building configuration...",
    "",
    "Current configuration : 4821 bytes",
    "!",
    "version 15.2",
    "service timestamps debug datetime msec",
    "!",
    "hostname core-sw-01",
    "!",
    "interface GigabitEthernet1/0/1",
    " description Uplink to edge-core",
    " switchport mode trunk",
    " switchport access vlan 42",
    "!",
    "interface GigabitEthernet1/0/2",
    " mtu 9216",
    "!",
    "line con 0",
    " logging synchronous",
    "!",
    "end",
    "",
    "core-sw-01#",
];

#[test]
fn cisco_switch_pager_transcript_is_lossless_raw_and_clean_on_disk()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("cisco");
    let store = SessionLogStore::new(temp.path().join("logs"));
    let vault_root = temp.path().join("shared-vault");
    let vault_id = Uuid::from_u128(0x0c15_c05e_0000_0000_0000_0000_0000_0001);

    let chunks = split_like_a_pty(CISCO_RUNNING_CONFIG.as_bytes());
    let mut writer = store.create_session(&vault_root, vault_id, "cisco-pager", true, 120, 40)?;
    for chunk in &chunks {
        writer.write_chunk(chunk)?;
    }
    let paths = writer.finish()?;

    let raw_path = paths.raw_path.as_ref().expect("raw path");
    let clean_path = paths.clean_path.as_ref().expect("clean path");
    assert_eq!(
        raw_path.extension().and_then(|ext| ext.to_str()),
        Some("raw")
    );
    assert_eq!(
        clean_path.extension().and_then(|ext| ext.to_str()),
        Some("log")
    );

    // The raw capture is byte-for-byte the PTY stdout stream.
    let raw = fs::read(raw_path)?;
    assert_eq!(raw, CISCO_RUNNING_CONFIG.as_bytes());
    assert!(raw.windows(8).any(|window| window == b"--More--"));
    assert!(raw.contains(&0x1b));

    // The clean transcript has no escapes, no pager prompt, no CR garbage.
    let clean_bytes = fs::read(clean_path)?;
    assert!(!clean_bytes.contains(&b'\r'), "clean log must be LF-only");
    assert!(!clean_bytes.contains(&0x1b), "clean log must have no ESC");
    let clean = String::from_utf8(clean_bytes)?;
    assert!(!clean.contains("--More--"));
    assert!(!clean.contains('\r'));
    assert!(clean.ends_with('\n'));
    assert_eq!(clean.lines().collect::<Vec<_>>(), CLEAN_CISCO_LINES);

    // The same bytes fed in memory produce the same clean lines.
    let mut buffers = SessionLogBuffers::new();
    for chunk in &chunks {
        buffers.record(chunk);
    }
    buffers.finish();
    assert_eq!(buffers.raw(), CISCO_RUNNING_CONFIG.as_bytes());
    let expected_lines: Vec<String> = CLEAN_CISCO_LINES.map(str::to_owned).to_vec();
    assert_eq!(buffers.clean_lines(), expected_lines.as_slice());

    // asciicast v2: valid header plus `[f64, "o", String]` output events.
    let cast_path = paths.cast_path.expect("cast enabled");
    let cast = fs::read_to_string(cast_path)?;
    assert!(!cast.contains('\r'), "cast rows must be LF-only");
    let mut rows = cast.lines();

    let header: serde_json::Value = serde_json::from_str(rows.next().expect("cast header"))?;
    assert_eq!(header["version"], 2);
    assert_eq!(header["width"], 120);
    assert_eq!(header["height"], 40);
    assert!(header["timestamp"].as_u64().is_some());

    let mut replayed = String::new();
    let mut events = 0;
    for row in rows {
        let event: serde_json::Value = serde_json::from_str(row)?;
        let fields = event.as_array().expect("cast event row");
        assert_eq!(fields.len(), 3);
        let elapsed = fields[0].as_f64().expect("event timestamp is f64");
        assert!(elapsed >= 0.0);
        assert_eq!(fields[1], "o");
        replayed.push_str(fields[2].as_str().expect("event payload is a string"));
        events += 1;
    }
    // One cast event per PTY chunk, plus one for the final unterminated
    // fragment flushed by the streaming redactor at finish.
    assert_eq!(events, chunks.len() + 1);
    assert_eq!(
        replayed,
        String::from_utf8_lossy(CISCO_RUNNING_CONFIG.as_bytes())
    );

    Ok(())
}

#[test]
fn truecolor_sgr_osc8_hyperlinks_and_progress_bar_collapse_render_cleanly() {
    let raw = concat!(
        "\x1b[38;5;244m256-color\x1b[0m\r\n",
        "\x1b[38;2;255;128;0mtruecolor orange\x1b[0m\r\n",
        "docs: \x1b]8;;https://example.com\x1b\\documentation\x1b]8;;\x1b\\\r\n",
        "\r[===>   ] 40%\r[=======] 100%\r\n",
    );

    let mut buffers = SessionLogBuffers::new();
    for chunk in split_like_a_pty(raw.as_bytes()) {
        buffers.record(chunk);
    }
    buffers.finish();

    assert_eq!(buffers.raw(), raw.as_bytes());
    let lines = buffers
        .clean_lines()
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    assert_eq!(
        lines,
        [
            "256-color",
            "truecolor orange",
            "docs: documentation",
            "[=======] 100%",
        ]
    );

    let clean = lines.join("\n");
    for artifact in ["\x1b", "38;2;", "38;5;", "https://", "40%", "[===>", "\r"] {
        assert!(
            !clean.contains(artifact),
            "clean transcript must not contain {artifact:?}: {clean:?}"
        );
    }
}

#[test]
fn multi_session_store_lists_newest_first_and_refuses_vault_paths()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("store");
    let store = SessionLogStore::new(temp.path().join("logs"));
    let vault_root = temp.path().join("shared-vault");
    fs::create_dir_all(&vault_root)?;
    let vault_id = Uuid::from_u128(0x5e55_1042_0000_0000_0000_0000_0000_0001);

    let sessions = [
        ("alpha-001", "alpha\n", false),
        ("beta-002", "beta has more bytes\n", false),
        ("gamma-003", "gamma line one\ngamma line two\n", true),
    ];
    for (session_id, payload, cast) in sessions {
        let mut writer = store.create_session(&vault_root, vault_id, session_id, cast, 100, 30)?;
        writer.write_chunk(payload.as_bytes())?;
        let paths = writer.finish()?;
        assert_eq!(paths.cast_path.is_some(), cast, "{session_id}");
    }

    let listed = store.list_sessions(vault_id)?;
    assert_eq!(
        listed
            .iter()
            .map(|summary| summary.session_id.as_str())
            .collect::<Vec<_>>(),
        ["gamma-003", "beta-002", "alpha-001"]
    );

    let expected = [
        ("gamma-003", 30_u64, true),
        ("beta-002", 20, false),
        ("alpha-001", 6, false),
    ];
    for (summary, (session_id, size, cast)) in listed.iter().zip(expected) {
        assert_eq!(summary.session_id, session_id);
        assert_eq!(summary.raw_bytes, Some(size), "{session_id} raw size");
        assert_eq!(summary.clean_bytes, Some(size), "{session_id} clean size");
        assert_eq!(summary.cast_path.is_some(), cast, "{session_id} cast");
        assert!(summary.raw_path.as_deref().is_some_and(Path::is_file));
        assert!(summary.clean_path.as_deref().is_some_and(Path::is_file));
    }

    // Other vaults never see these sessions.
    assert!(
        store
            .list_sessions(Uuid::from_u128(0xdead))
            .expect("other vault")
            .is_empty()
    );

    // Every kind of in-vault location is rejected, even before it exists.
    let equal_root = SessionLogStore::new(vault_root.clone());
    assert!(matches!(
        equal_root.assert_outside_vault(&vault_root),
        Err(LoggingError::LogInsideVault(rejected)) if rejected == vault_root
    ));

    let nested_existing = vault_root.join("logs");
    fs::create_dir_all(&nested_existing)?;
    assert!(matches!(
        SessionLogStore::new(nested_existing.clone()).assert_outside_vault(&vault_root),
        Err(LoggingError::LogInsideVault(_))
    ));

    let nested_missing = vault_root.join("logs").join("deep").join("not-created-yet");
    assert!(!nested_missing.exists());
    assert!(matches!(
        SessionLogStore::new(nested_missing.clone()).assert_outside_vault(&vault_root),
        Err(LoggingError::LogInsideVault(_))
    ));
    assert!(matches!(
        SessionLogStore::new(nested_missing).create_session(
            &vault_root,
            vault_id,
            "rejected",
            false,
            80,
            24
        ),
        Err(LoggingError::LogInsideVault(_))
    ));

    // A sibling directory outside the vault stays allowed.
    store.assert_outside_vault(&vault_root)?;

    Ok(())
}
