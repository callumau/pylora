//! Repeatable performance benchmarks for terminal logging, redaction, and VT100
//! cleaning hot paths.
//!
//! Run with:
//! `cargo test -p pylora-logging --test perf_bench --release -- --ignored --nocapture`

use std::time::Instant;

use pylora_core::Uuid;
use pylora_logging::{SecretRedactor, SessionLogStore, VtCleaner};

fn build_synthetic_stream(target_bytes: usize) -> Vec<u8> {
    let sample_lines = [
        b"Gi1/0/1   up   up   1000Mb/s   full   trunk-uplink-core-sw-01\r\n".as_slice(),
        b"Gi1/0/2   up   up   1000Mb/s   full   access-floor2-desk-14\r\n".as_slice(),
        b"\x1b[32mOK\x1b[0m  service=nginx pid=4192 mem=48.2MB cpu=0.4% uptime=42d\r\n".as_slice(),
        b"2027-01-02T14:22:11Z info bgp peer 10.20.30.40 established prefixes=14820\r\n".as_slice(),
        b"2027-01-02T14:22:12Z warn auth retry user=ops password=supersecretvalue99\r\n".as_slice(),
        b"Vlan100   10.100.0.1/24   YES NVRAM   up   up\r\n".as_slice(),
    ];
    let mut data = Vec::with_capacity(target_bytes + 256);
    let mut i = 0usize;
    while data.len() < target_bytes {
        data.extend_from_slice(sample_lines[i % sample_lines.len()]);
        i += 1;
    }
    data
}

#[test]
#[ignore = "performance benchmark — run explicitly with --release -- --ignored --nocapture"]
fn bench_logging_streaming_pipeline() {
    let payload = build_synthetic_stream(4 * 1024 * 1024);
    let mib = payload.len() as f64 / (1024.0 * 1024.0);

    // 1. SecretRedactor::redact_stream_chunk (8 KiB chunks)
    let mut redactor = SecretRedactor::new();
    redactor.add_known_secret("known-session-secret-token");
    let start = Instant::now();
    let mut redacted_bytes = 0usize;
    for chunk in payload.chunks(8192) {
        redacted_bytes += redactor.redact_stream_chunk(chunk).len();
    }
    redacted_bytes += redactor.flush_stream().len();
    let redact_elapsed = start.elapsed();
    println!(
        "BENCH redact_stream_chunk: {:.2} MiB in {:.2} ms ({:.1} MiB/s, out={})",
        mib,
        redact_elapsed.as_secs_f64() * 1000.0,
        mib / redact_elapsed.as_secs_f64(),
        redacted_bytes
    );

    // 2. VtCleaner::process (streaming mode, 8 KiB chunks)
    let mut cleaner = VtCleaner::with_size(120, 40).with_streaming(true);
    let mut lines = Vec::new();
    let mut total_lines = 0usize;
    let start = Instant::now();
    for chunk in payload.chunks(8192) {
        lines.clear();
        cleaner.process(chunk, &mut lines);
        cleaner.release_line_refs();
        total_lines += lines.len();
    }
    lines.clear();
    cleaner.finish(&mut lines);
    total_lines += lines.len();
    let vt_elapsed = start.elapsed();
    println!(
        "BENCH vt_cleaner_streaming: {:.2} MiB in {:.2} ms ({:.1} MiB/s, lines={})",
        mib,
        vt_elapsed.as_secs_f64() * 1000.0,
        mib / vt_elapsed.as_secs_f64(),
        total_lines
    );

    // 3. SessionLogWriter::write_chunk end-to-end (2 MiB, raw + clean)
    let log_payload = &payload[..2 * 1024 * 1024];
    let log_mib = log_payload.len() as f64 / (1024.0 * 1024.0);
    let base = std::env::temp_dir().join(format!("pylora-log-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let store = SessionLogStore::new(base.join("logs"));
    let vault_root = base.join("vault");
    std::fs::create_dir_all(&vault_root).expect("create vault dir");
    let mut writer = store
        .create_session(&vault_root, Uuid::new_v4(), "bench", false, 120, 40)
        .expect("create session");
    let start = Instant::now();
    for chunk in log_payload.chunks(8192) {
        writer.write_chunk(chunk).expect("write chunk");
    }
    let summary = writer.finish().expect("finish");
    let store_elapsed = start.elapsed();
    println!(
        "BENCH session_log_writer: {:.2} MiB in {:.2} ms ({:.1} MiB/s, clean_path={:?})",
        log_mib,
        store_elapsed.as_secs_f64() * 1000.0,
        log_mib / store_elapsed.as_secs_f64(),
        summary.clean_path.is_some()
    );
    let _ = std::fs::remove_dir_all(&base);
}
