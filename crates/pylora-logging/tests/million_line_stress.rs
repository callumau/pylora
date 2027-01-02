//! Million-line streaming stress test: one noisy session must stream through
//! bounded-memory buffered sinks and produce an exact, escape-free transcript.
//!
//! The generated stream mimics router/switch debug output: colored severity
//! tags (`\x1b[32m` … `\x1b[0m`) and periodic carriage-return progress redraws
//! mixed into one line per event. Exactly one million lines are streamed in
//! ~4 KiB chunks — the same granularity a PTY delivers — and the resulting
//! `.log` is scanned with [`BufReader::read_line`] so neither the test nor the
//! writer ever holds the whole transcript in memory.

#![deny(unsafe_code)]

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use pylora_core::Uuid;
use pylora_logging::{LogFolderLayout, SessionLogStore};

/// Lines streamed through the writer.
const TOTAL_LINES: usize = 1_000_000;
/// Target chunk size, matching a typical PTY read burst.
const CHUNK_TARGET: usize = 4 * 1024;
/// One `\r` overwrite progress redraw every this many lines.
const PROGRESS_EVERY: usize = 1_000;

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Minimal RAII temporary directory (no extra crates).
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "pylora-stress-{label}-{}-{nanos}-{}",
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

#[test]
fn million_lines_stream_in_bounded_memory() {
    let temp = TempDir::new("million-line");
    let store = SessionLogStore::new(temp.path().join("logs"));
    let vault_root = temp.path().join("shared-vault");
    fs::create_dir_all(&vault_root).expect("create vault root");
    let vault_id = Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);

    let mut writer = store
        .create_session_with_layout(
            &vault_root,
            vault_id,
            "stress-1m",
            LogFolderLayout::YearMonth,
            false,
            120,
            40,
        )
        .expect("create year-month session");

    let mut chunk = Vec::with_capacity(CHUNK_TARGET + 256);
    let mut total_raw_bytes = 0_u64;
    for index in 0..TOTAL_LINES {
        if index % PROGRESS_EVERY == 0 {
            // `\r` + erase-line redraw, still terminated by exactly one `\n`.
            chunk.extend_from_slice(
                format!(
                    "\r\x1b[2Kprogress {:3}% [{:40}] line {index}\n",
                    index * 100 / TOTAL_LINES,
                    "=".repeat(index / PROGRESS_EVERY % 40),
                )
                .as_bytes(),
            );
        } else {
            chunk.extend_from_slice(
                format!(
                    "\x1b[32m%LINK-3-UPDOWN\x1b[0m Gi1/0/{}: keepalive rx={index}\n",
                    index % 48
                )
                .as_bytes(),
            );
        }

        if chunk.len() >= CHUNK_TARGET {
            writer.write_chunk(&chunk).expect("write chunk");
            total_raw_bytes += chunk.len() as u64;
            chunk.clear();
        }
    }
    if !chunk.is_empty() {
        writer.write_chunk(&chunk).expect("write final chunk");
        total_raw_bytes += chunk.len() as u64;
        chunk.clear();
    }
    let paths = writer.finish().expect("finish session");

    // Layout: <base>/<vault-id>/<YYYY>/<MM>/<session>.{raw,log}
    let month_dir = paths
        .raw_path
        .as_deref()
        .and_then(Path::parent)
        .expect("month dir");
    let year_dir = month_dir.parent().expect("year dir");
    assert_eq!(
        year_dir.parent().expect("vault dir"),
        store.base_dir().join(vault_id.to_string())
    );
    let year = year_dir
        .file_name()
        .and_then(|name| name.to_str())
        .expect("year component");
    let month = month_dir
        .file_name()
        .and_then(|name| name.to_str())
        .expect("month component");
    assert_eq!(year.len(), 4, "year {year:?} must be YYYY");
    assert!(year.bytes().all(|byte| byte.is_ascii_digit()));
    assert_eq!(month.len(), 2, "month {month:?} must be MM");
    assert!((1..=12).contains(&month.parse::<u8>().expect("month number")));
    assert_eq!(paths.cast_path, None);

    // Streaming scan of the clean transcript: no full-file read, no String.
    let clean_file =
        File::open(paths.clean_path.as_deref().expect("clean path")).expect("open clean log");
    let mut reader = BufReader::with_capacity(64 * 1024, clean_file);
    let mut line = String::new();
    let mut last_line = String::new();
    let mut clean_lines = 0_usize;
    let mut clean_bytes = 0_u64;
    let mut escapes = 0_u64;
    let mut carriage_returns = 0_u64;
    loop {
        line.clear();
        let read = reader.read_line(&mut line).expect("read clean line");
        if read == 0 {
            break;
        }
        clean_lines += 1;
        clean_bytes += read as u64;
        escapes += line.bytes().filter(|&byte| byte == 0x1b).count() as u64;
        carriage_returns += line.bytes().filter(|&byte| byte == b'\r').count() as u64;
        if clean_lines == 1 {
            assert!(
                line.starts_with("progress"),
                "first line should be the reflowed progress redraw: {line:?}"
            );
        }
        last_line.clone_from(&line);
    }
    assert_eq!(clean_lines, TOTAL_LINES, "exact line count");
    assert_eq!(escapes, 0, "no ESC bytes may survive into the clean log");
    assert_eq!(carriage_returns, 0, "no CR bytes may survive");
    assert!(
        last_line.contains("%LINK-3-UPDOWN") && last_line.contains("rx=999999"),
        "last line should be the final link event: {last_line:?}"
    );

    // The raw stream stays byte-for-byte lossless.
    let raw_path = paths.raw_path.as_deref().expect("raw path");
    assert_eq!(
        fs::metadata(raw_path).expect("raw metadata").len(),
        total_raw_bytes
    );
    let mut raw_head = [0_u8; 64];
    let mut raw_file = File::open(raw_path).expect("open raw log");
    let raw_head_len = raw_file.read(&mut raw_head).expect("read raw head");
    assert!(raw_head[..raw_head_len].contains(&0x1b));
    assert!(raw_head[..raw_head_len].contains(&b'\r'));

    // Discovery works for nested layouts and reports accurate sizes.
    let summaries = store.list_sessions(vault_id).expect("list sessions");
    assert_eq!(summaries.len(), 1);
    let summary = &summaries[0];
    assert_eq!(summary.session_id, "stress-1m");
    assert_eq!(summary.raw_path, paths.raw_path);
    assert_eq!(summary.clean_path.as_deref(), paths.clean_path.as_deref());
    assert_eq!(summary.cast_path, None);
    assert_eq!(summary.raw_bytes, Some(total_raw_bytes));
    assert_eq!(summary.clean_bytes, Some(clean_bytes));
}
