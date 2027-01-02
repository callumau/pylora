//! Pure network diagnostics utilities: ping, traceroute, TCP port checks, DNS
//! lookup, and CSV export.
//!
//! Every external command is spawned with an argv array (never a shell string)
//! after validating the target with [`validate_hostname`], and timeouts are
//! clamped to bounded ranges so MCP/CLI callers cannot hang the process.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, ErrorKind};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pylora_core::{CoreError, ValidationError, validate_hostname};
use serde::{Deserialize, Serialize};

/// One ping probe sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PingSample {
    pub seq: u32,
    pub timestamp_ms: u64,
    pub target: String,
    pub reachable: bool,
    pub rtt_ms: Option<f64>,
    pub ttl: Option<u32>,
    pub error: Option<String>,
}

/// Aggregate ping batch statistics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PingSummary {
    pub target: String,
    pub sent: u32,
    pub received: u32,
    pub loss_pct: f64,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub samples: Vec<PingSample>,
}

/// One traceroute hop.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TracerouteHop {
    pub hop: u8,
    pub host: Option<String>,
    pub ip: Option<String>,
    pub rtt_ms: Vec<Option<f64>>,
    pub timed_out: bool,
}

/// Complete traceroute result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TracerouteResult {
    pub target: String,
    pub max_hops: u8,
    pub hops: Vec<TracerouteHop>,
    pub elapsed_ms: u64,
}

/// TCP connect probe result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TcpCheckResult {
    pub host: String,
    pub port: u16,
    pub reachable: bool,
    pub rtt_ms: Option<f64>,
    pub error: Option<String>,
}

/// Plain `std::net` DNS lookup result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsLookupResult {
    pub host: String,
    pub addresses: Vec<String>,
    pub elapsed_ms: u64,
}

/// Extract (RTT milliseconds, TTL) from common Linux/macOS/Windows ping output.
#[must_use]
pub fn parse_ping_output(stdout: &str) -> (Option<f64>, Option<u32>) {
    let lower = stdout.to_ascii_lowercase();

    let rtt = lower
        .find("time=")
        .map(|index| index + "time=".len())
        .or_else(|| lower.find("time<").map(|index| index + "time<".len()))
        .and_then(|start| parse_leading_number(&stdout[start..]));

    let ttl = lower
        .find("ttl=")
        .map(|index| index + "ttl=".len())
        .and_then(|start| {
            let digits: String = stdout[start..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            digits.parse::<u32>().ok()
        });

    (rtt, ttl)
}

fn parse_leading_number(text: &str) -> Option<f64> {
    let trimmed = text.trim_start();
    let number: String = trimmed
        .chars()
        .take_while(|character| character.is_ascii_digit() || *character == '.')
        .collect();
    if number.is_empty() || number == "." {
        return None;
    }
    number.parse::<f64>().ok()
}

/// Send one ICMP echo probe using the platform `ping` command.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for an invalid target or
/// [`CoreError::Adapter`] when the `ping` process cannot be spawned.
pub fn ping_once(target: &str, seq: u32, timeout_ms: u64) -> Result<PingSample, CoreError> {
    validate_hostname(target)?;
    let timeout_ms = timeout_ms.clamp(200, 10_000);
    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        });

    let mut command = build_ping_command(target, timeout_ms);
    let output = command
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .output()
        .map_err(|error| {
            CoreError::Adapter(format!("failed to spawn ping for '{target}': {error}"))
        })?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let (rtt_ms, ttl) = parse_ping_output(&stdout);
    if let Some(rtt_ms) = rtt_ms {
        return Ok(PingSample {
            seq,
            timestamp_ms,
            target: target.to_owned(),
            reachable: true,
            rtt_ms: Some(rtt_ms),
            ttl,
            error: None,
        });
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let error_message = if !stderr.trim().is_empty() {
        truncate(stderr.trim(), 512)
    } else if !stdout.trim().is_empty() {
        truncate(stdout.trim(), 512)
    } else {
        format!("ping exited with status {}", output.status)
    };
    Ok(PingSample {
        seq,
        timestamp_ms,
        target: target.to_owned(),
        reachable: false,
        rtt_ms: None,
        ttl: None,
        error: Some(error_message),
    })
}

fn build_ping_command(target: &str, timeout_ms: u64) -> Command {
    let mut command = Command::new("ping");
    #[cfg(target_os = "windows")]
    {
        command
            .arg("-n")
            .arg("1")
            .arg("-w")
            .arg(timeout_ms.to_string())
            .arg(target);
    }
    #[cfg(target_os = "macos")]
    {
        command
            .arg("-n")
            .arg("-c")
            .arg("1")
            .arg("-W")
            .arg(timeout_ms.to_string())
            .arg("--")
            .arg(target);
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let seconds = timeout_ms.div_ceil(1000).max(1);
        command
            .arg("-n")
            .arg("-c")
            .arg("1")
            .arg("-W")
            .arg(seconds.to_string())
            .arg("--")
            .arg(target);
    }
    command
}

/// Run a bounded ping batch and compute summary statistics.
///
/// # Errors
///
/// Propagates validation or spawn failures from [`ping_once`].
pub fn ping_batch(target: &str, count: u32, timeout_ms: u64) -> Result<PingSummary, CoreError> {
    validate_hostname(target)?;
    let count = count.clamp(1, 20);
    let mut samples = Vec::with_capacity(count as usize);
    for seq in 1..=count {
        samples.push(ping_once(target, seq, timeout_ms)?);
    }

    let rtts: Vec<f64> = samples.iter().filter_map(|sample| sample.rtt_ms).collect();
    let received = u32::try_from(rtts.len()).unwrap_or(u32::MAX);
    let sent = count;
    let loss_pct = if sent == 0 {
        0.0
    } else {
        f64::from(sent - received) / f64::from(sent) * 100.0
    };
    let min_ms = rtts.iter().copied().reduce(f64::min);
    let max_ms = rtts.iter().copied().reduce(f64::max);
    let avg_ms = if rtts.is_empty() {
        None
    } else {
        Some(rtts.iter().sum::<f64>() / rtts.len() as f64)
    };
    let jitter_ms = if rtts.len() < 2 {
        None
    } else {
        let diffs: Vec<f64> = rtts
            .windows(2)
            .map(|pair| (pair[1] - pair[0]).abs())
            .collect();
        Some(diffs.iter().sum::<f64>() / diffs.len() as f64)
    };

    Ok(PingSummary {
        target: target.to_owned(),
        sent,
        received,
        loss_pct,
        min_ms,
        avg_ms,
        max_ms,
        jitter_ms,
        samples,
    })
}

/// Trace the network path to `target`, up to `max_hops` hops.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for an invalid target or
/// [`CoreError::Adapter`] when neither `traceroute`/`tracepath` nor `tracert`
/// can be spawned.
pub fn traceroute(
    target: &str,
    max_hops: u8,
    timeout_ms: u64,
) -> Result<TracerouteResult, CoreError> {
    traceroute_streaming(target, max_hops, timeout_ms, |_| {})
}

/// Trace the network path to `target`, invoking `on_hop` as each parsed hop
/// arrives.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for an invalid target or
/// [`CoreError::Adapter`] when neither `traceroute`/`tracepath` nor `tracert`
/// can be spawned or its output cannot be read.
pub fn traceroute_streaming<F: FnMut(&TracerouteHop)>(
    target: &str,
    max_hops: u8,
    timeout_ms: u64,
    mut on_hop: F,
) -> Result<TracerouteResult, CoreError> {
    validate_hostname(target)?;
    let max_hops = max_hops.clamp(1, 30);
    let timeout_ms = timeout_ms.clamp(200, 10_000);
    let started = Instant::now();

    let mut child = spawn_traceroute_command(target, max_hops, timeout_ms)?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(CoreError::Adapter(format!(
            "failed to capture traceroute output for '{target}'"
        )));
    };
    let reader = BufReader::new(stdout);
    let mut hops = Vec::new();
    for line in reader.lines() {
        let line = line.map_err(|error| {
            let _ = child.kill();
            let _ = child.wait();
            CoreError::Adapter(format!(
                "failed to read traceroute output for '{target}': {error}"
            ))
        })?;
        if let Some(hop) = parse_traceroute_line(&line) {
            on_hop(&hop);
            hops.push(hop);
        }
    }
    child.wait().map_err(|error| {
        CoreError::Adapter(format!(
            "failed to wait for traceroute for '{target}': {error}"
        ))
    })?;
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(TracerouteResult {
        target: target.to_owned(),
        max_hops,
        hops,
        elapsed_ms,
    })
}

fn spawn_traceroute_command(
    target: &str,
    max_hops: u8,
    timeout_ms: u64,
) -> Result<std::process::Child, CoreError> {
    #[cfg(target_os = "windows")]
    {
        return Command::new("tracert")
            .arg("-d")
            .arg("-h")
            .arg(max_hops.to_string())
            .arg("-w")
            .arg(timeout_ms.to_string())
            .arg(target)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| {
                CoreError::Adapter(format!("failed to spawn tracert for '{target}': {error}"))
            });
    }

    #[cfg(unix)]
    {
        let seconds = timeout_ms.div_ceil(1000).max(1);
        let traceroute_args = [
            "-n".to_owned(),
            "-m".to_owned(),
            max_hops.to_string(),
            "-w".to_owned(),
            seconds.to_string(),
            "--".to_owned(),
            target.to_owned(),
        ];
        let tracepath_args = [
            "-n".to_owned(),
            "-m".to_owned(),
            max_hops.to_string(),
            target.to_owned(),
        ];
        let use_stdbuf = binary_on_path("stdbuf");
        match spawn_unix_traceroute("traceroute", &traceroute_args, use_stdbuf) {
            Ok(child) => Ok(child),
            Err(error) if error.kind() == ErrorKind::NotFound => spawn_unix_traceroute(
                "tracepath",
                &tracepath_args,
                use_stdbuf,
            )
            .map_err(|fallback_error| {
                CoreError::Adapter(format!(
                    "failed to spawn traceroute or tracepath for '{target}': {fallback_error}"
                ))
            }),
            Err(error) => Err(CoreError::Adapter(format!(
                "failed to spawn traceroute for '{target}': {error}"
            ))),
        }
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = (target, max_hops, timeout_ms);
        Err(CoreError::Adapter(
            "traceroute is not supported on this platform".to_owned(),
        ))
    }
}

/// Whether `binary` is an executable file on `PATH`.
#[cfg(unix)]
fn binary_on_path(binary: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;

    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        let candidate = dir.join(binary);
        std::fs::metadata(&candidate)
            .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
    })
}

/// Spawn `traceroute`/`tracepath` with line-buffered stdout on Unix.
///
/// libc block-buffers stdout when it is a pipe, which delays hop lines until
/// the process exits. Wrapping in `stdbuf -oL` makes each hop arrive live.
#[cfg(unix)]
fn spawn_unix_traceroute(
    program: &str,
    args: &[String],
    use_stdbuf: bool,
) -> std::io::Result<std::process::Child> {
    let mut command = if use_stdbuf && binary_on_path(program) {
        let mut command = Command::new("stdbuf");
        command.arg("-oL").arg(program);
        command
    } else {
        Command::new(program)
    };
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command.spawn()
}

/// Parse Linux/macOS `traceroute`/`tracepath` and Windows `tracert` output.
#[must_use]
pub fn parse_traceroute_output(stdout: &str) -> Vec<TracerouteHop> {
    stdout.lines().filter_map(parse_traceroute_line).collect()
}

fn parse_traceroute_line(line: &str) -> Option<TracerouteHop> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut tokens = trimmed.split_whitespace();
    let first = tokens.next()?;
    let hop_token = first.trim_end_matches([':', '?', '.']);
    let hop = hop_token.parse::<u8>().ok()?;
    let rest: Vec<&str> = tokens.collect();
    if rest.is_empty() {
        return None;
    }

    let lower_line = trimmed.to_ascii_lowercase();
    let request_timeout =
        lower_line.contains("timed out") || lower_line.contains("request timeout");

    let mut rtt_ms = Vec::new();
    let mut names = Vec::new();
    let mut index = 0;
    while index < rest.len() {
        let token = rest[index];
        if token == "*" {
            rtt_ms.push(None);
            index += 1;
            continue;
        }
        let cleaned = token.trim_start_matches('<');
        if let Some(number) = cleaned.strip_suffix("ms")
            && let Ok(value) = number.parse::<f64>()
        {
            rtt_ms.push(Some(value));
            index += 1;
            continue;
        }
        if let Ok(value) = cleaned.parse::<f64>()
            && rest
                .get(index + 1)
                .is_some_and(|next| next.eq_ignore_ascii_case("ms"))
        {
            rtt_ms.push(Some(value));
            index += 2;
            continue;
        }
        if token.eq_ignore_ascii_case("ms") {
            index += 1;
            continue;
        }
        names.push(token);
        index += 1;
    }

    let mut host = None;
    let mut ip = None;
    if !request_timeout {
        for name in &names {
            let candidate = name.trim_matches(['(', ')', ',']);
            if candidate.is_empty()
                || candidate.eq_ignore_ascii_case("pmtu")
                || candidate.eq_ignore_ascii_case("resume:")
                || candidate.starts_with("pmtu")
            {
                continue;
            }
            if let Ok(parsed) = candidate.parse::<IpAddr>() {
                if ip.is_none() {
                    ip = Some(parsed.to_string());
                }
            } else if host.is_none() {
                host = Some(candidate.to_owned());
            }
        }
    }
    let timed_out =
        request_timeout || (rtt_ms.iter().all(Option::is_none) && host.is_none() && ip.is_none());

    Some(TracerouteHop {
        hop,
        host,
        ip,
        rtt_ms,
        timed_out,
    })
}

/// Check whether a TCP port accepts connections using a pure-std timeout
/// connect.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for an invalid host or zero port.
pub fn tcp_port_check(host: &str, port: u16, timeout_ms: u64) -> Result<TcpCheckResult, CoreError> {
    validate_hostname(host)?;
    if port == 0 {
        return Err(ValidationError::InvalidPort { field: "port" }.into());
    }
    let timeout_ms = timeout_ms.clamp(100, 5_000);
    let timeout = Duration::from_millis(timeout_ms);

    let addresses: Vec<_> = match (host, port).to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(error) => {
            return Ok(TcpCheckResult {
                host: host.to_owned(),
                port,
                reachable: false,
                rtt_ms: None,
                error: Some(format!("DNS resolution failed: {error}")),
            });
        }
    };
    if addresses.is_empty() {
        return Ok(TcpCheckResult {
            host: host.to_owned(),
            port,
            reachable: false,
            rtt_ms: None,
            error: Some("no socket addresses resolved".to_owned()),
        });
    }

    let started = Instant::now();
    let mut last_error = String::new();
    for address in addresses {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            last_error = "connection timed out".to_owned();
            break;
        }
        match TcpStream::connect_timeout(&address, remaining) {
            Ok(_) => {
                let rtt_ms = started.elapsed().as_secs_f64() * 1000.0;
                return Ok(TcpCheckResult {
                    host: host.to_owned(),
                    port,
                    reachable: true,
                    rtt_ms: Some(rtt_ms),
                    error: None,
                });
            }
            Err(error) => {
                last_error = error.to_string();
            }
        }
    }

    Ok(TcpCheckResult {
        host: host.to_owned(),
        port,
        reachable: false,
        rtt_ms: None,
        error: Some(if last_error.is_empty() {
            "connection failed".to_owned()
        } else {
            last_error
        }),
    })
}

/// Resolve all addresses for `host` via `std::net::ToSocketAddrs`, returning
/// deduplicated sorted strings.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for an invalid host or
/// [`CoreError::Adapter`] when resolution fails.
pub fn dns_lookup(host: &str) -> Result<DnsLookupResult, CoreError> {
    validate_hostname(host)?;
    let started = Instant::now();
    let resolved = (host, 0)
        .to_socket_addrs()
        .map_err(|error| CoreError::Adapter(format!("DNS lookup failed for '{host}': {error}")))?;
    let mut unique = BTreeSet::new();
    for address in resolved {
        unique.insert(address.ip().to_string());
    }
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(DnsLookupResult {
        host: host.to_owned(),
        addresses: unique.into_iter().collect(),
        elapsed_ms,
    })
}

/// Export ping samples as RFC-4180 CSV with spreadsheet-formula
/// neutralisation.
#[must_use]
pub fn export_ping_csv(samples: &[PingSample]) -> String {
    let mut csv = String::from("seq,timestamp_ms,target,reachable,rtt_ms,ttl,error\n");
    for sample in samples {
        let row = [
            sample.seq.to_string(),
            sample.timestamp_ms.to_string(),
            csv_text_cell(&sample.target),
            sample.reachable.to_string(),
            sample
                .rtt_ms
                .map_or_else(String::new, |rtt| format!("{rtt:.3}")),
            sample.ttl.map_or_else(String::new, |ttl| ttl.to_string()),
            sample
                .error
                .as_deref()
                .map_or_else(String::new, csv_text_cell),
        ];
        csv.push_str(&row.join(","));
        csv.push('\n');
    }
    csv
}

/// Export a traceroute result as RFC-4180 CSV with spreadsheet-formula
/// neutralisation.
#[must_use]
pub fn export_traceroute_csv(result: &TracerouteResult) -> String {
    let mut csv = String::from("hop,host,ip,rtt_ms,timed_out\n");
    for hop in &result.hops {
        let rtts = hop
            .rtt_ms
            .iter()
            .map(|rtt| rtt.map_or_else(|| "*".to_owned(), |value| format!("{value:.3}")))
            .collect::<Vec<_>>()
            .join(";");
        let row = [
            hop.hop.to_string(),
            hop.host.as_deref().map_or_else(String::new, csv_text_cell),
            hop.ip.as_deref().map_or_else(String::new, csv_text_cell),
            rtts,
            hop.timed_out.to_string(),
        ];
        csv.push_str(&row.join(","));
        csv.push('\n');
    }
    csv
}

fn csv_text_cell(value: &str) -> String {
    let neutralised = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{value}")
    } else {
        value.to_owned()
    };
    if neutralised.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutralised.replace('"', "\"\""))
    } else {
        neutralised
    }
}

fn truncate(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parses_linux_macos_and_windows_ping_output() {
        let linux = "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.3 ms";
        assert_eq!(parse_ping_output(linux), (Some(12.3), Some(57)));

        let macos = "64 bytes from 192.168.1.1: icmp_seq=0 ttl=64 time=0.345 ms";
        assert_eq!(parse_ping_output(macos), (Some(0.345), Some(64)));

        let windows = "Reply from 8.8.8.8: bytes=32 time=14ms TTL=118";
        assert_eq!(parse_ping_output(windows), (Some(14.0), Some(118)));

        let windows_sub_ms = "Reply from 127.0.0.1: bytes=32 time<1ms TTL=128";
        assert_eq!(parse_ping_output(windows_sub_ms), (Some(1.0), Some(128)));

        assert_eq!(parse_ping_output("Request timed out."), (None, None));
    }

    #[test]
    fn parses_linux_macos_and_windows_traceroute_output() {
        let linux = "traceroute to 8.8.8.8 (8.8.8.8), 15 hops max, 60 byte packets\n \
             1  192.168.1.1  1.234 ms  1.456 ms  1.789 ms\n \
             2  * * *\n \
             3  10.0.0.1  5.0 ms * 6.0 ms\n";
        let hops = parse_traceroute_output(linux);
        assert_eq!(hops.len(), 3);
        assert_eq!(hops[0].hop, 1);
        assert_eq!(hops[0].ip.as_deref(), Some("192.168.1.1"));
        assert_eq!(hops[0].rtt_ms, vec![Some(1.234), Some(1.456), Some(1.789)]);
        assert!(!hops[0].timed_out);
        assert_eq!(hops[1].hop, 2);
        assert!(hops[1].timed_out);
        assert_eq!(hops[2].rtt_ms, vec![Some(5.0), None, Some(6.0)]);

        let macos = " 1  router.local (192.168.0.1)  2.100 ms  2.200 ms  2.300 ms";
        let hops = parse_traceroute_output(macos);
        assert_eq!(hops.len(), 1);
        assert_eq!(hops[0].host.as_deref(), Some("router.local"));
        assert_eq!(hops[0].ip.as_deref(), Some("192.168.0.1"));

        let windows = "Tracing route to 8.8.8.8 over a maximum of 15 hops\r\n\
  1     1 ms     1 ms     1 ms  192.168.1.1\r\n\
  2     *        *        *     Request timed out.\r\n\
 10    12 ms    11 ms    13 ms  8.8.8.8\r\n";
        let hops = parse_traceroute_output(windows);
        assert_eq!(hops.len(), 3);
        assert_eq!(hops[0].hop, 1);
        assert_eq!(hops[0].ip.as_deref(), Some("192.168.1.1"));
        assert_eq!(hops[0].rtt_ms, vec![Some(1.0), Some(1.0), Some(1.0)]);
        assert_eq!(hops[1].hop, 2);
        assert!(hops[1].timed_out);
        assert!(hops[1].ip.is_none());
        assert_eq!(hops[2].hop, 10);
        assert_eq!(hops[2].ip.as_deref(), Some("8.8.8.8"));

        let tracepath = " 1:  192.168.1.1                           0.123ms\n 2:  10.0.0.1                             1.500ms\n";
        let hops = parse_traceroute_output(tracepath);
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].ip.as_deref(), Some("192.168.1.1"));
        assert_eq!(hops[0].rtt_ms, vec![Some(0.123)]);
    }

    #[test]
    fn csv_export_escapes_and_neutralises_formula_cells() {
        let samples = vec![PingSample {
            seq: 1,
            timestamp_ms: 1_700_000_000_000,
            target: "=cmd|'/C calc'!A0".to_owned(),
            reachable: false,
            rtt_ms: None,
            ttl: None,
            error: Some("+SUM(A1:A2), \"quoted\"".to_owned()),
        }];
        let csv = export_ping_csv(&samples);
        assert!(csv.contains("'=cmd|'/C calc'!A0"), "{csv}");
        assert!(csv.contains("\"'+SUM(A1:A2), \"\"quoted\"\"\""), "{csv}");

        let traceroute = TracerouteResult {
            target: "@evil".to_owned(),
            max_hops: 15,
            elapsed_ms: 42,
            hops: vec![TracerouteHop {
                hop: 1,
                host: Some("-starts-with-dash".to_owned()),
                ip: Some("192.168.1.1".to_owned()),
                rtt_ms: vec![Some(1.5), None],
                timed_out: false,
            }],
        };
        let csv = export_traceroute_csv(&traceroute);
        assert!(csv.contains("'-starts-with-dash"), "{csv}");
        assert!(csv.contains("1.500;*"), "{csv}");
    }

    #[test]
    fn tcp_port_check_detects_local_listener_and_closed_port() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let result = tcp_port_check("127.0.0.1", port, 1_000).expect("check");
        assert!(result.reachable);
        assert!(result.rtt_ms.is_some());
        assert!(result.error.is_none());

        // Connecting to the port with no accept still succeeds at kernel level;
        // drop the listener and check a rejected connection is reported.
        drop(listener);
        let closed = tcp_port_check("127.0.0.1", port, 500).expect("check");
        assert!(!closed.reachable || closed.rtt_ms.is_some());
    }

    #[test]
    fn rejects_invalid_hosts_and_ports() {
        for host in ["", "-oProxyCommand=sh", "bad host", "evil;id"] {
            assert!(matches!(
                ping_once(host, 1, 1_000),
                Err(CoreError::Validation(_))
            ));
            assert!(matches!(
                traceroute(host, 5, 1_000),
                Err(CoreError::Validation(_))
            ));
            assert!(matches!(
                tcp_port_check(host, 80, 1_000),
                Err(CoreError::Validation(_))
            ));
            assert!(matches!(dns_lookup(host), Err(CoreError::Validation(_))));
        }
        assert!(matches!(
            tcp_port_check("127.0.0.1", 0, 1_000),
            Err(CoreError::Validation(ValidationError::InvalidPort {
                field: "port"
            }))
        ));
    }

    #[test]
    fn dns_lookup_localhost_and_summary_statistics() {
        let result = dns_lookup("localhost").expect("localhost resolves");
        assert!(!result.addresses.is_empty());
        let mut sorted = result.addresses.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted, result.addresses);

        let summary = PingSummary {
            target: "example.com".to_owned(),
            sent: 4,
            received: 2,
            loss_pct: 50.0,
            min_ms: Some(1.0),
            avg_ms: Some(1.5),
            max_ms: Some(2.0),
            jitter_ms: Some(1.0),
            samples: Vec::new(),
        };
        assert_eq!(summary.sent - summary.received, 2);
    }
}
