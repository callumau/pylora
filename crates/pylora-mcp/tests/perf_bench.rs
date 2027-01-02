//! Repeatable performance benchmarks for `SshCommandGuard` classification hot paths.
//!
//! Run with:
//! `cargo test -p pylora-mcp --test perf_bench --release -- --ignored --nocapture`

use std::time::Instant;

use pylora_mcp::{SshCommandGuard, SshMode};

#[test]
#[ignore = "performance benchmark — run explicitly with --release -- --ignored --nocapture"]
fn bench_ssh_command_guard() {
    let commands = [
        "show ip interface brief | include up",
        "display interface brief | exclude down",
        "sudo -u root env -u LANG nice -n 5 systemctl status nginx",
        "uname -a && uptime && df -h",
        "ip -br addr show && ss -tulpn",
        "cat /var/log/syslog | grep -i error | tail -n 50",
        "configure terminal",
        "sudo -u admin rm -rf /tmp/foo",
        "journalctl -u sshd -n 100 --no-pager",
        "show bgp ipv4 unicast summary | match Estab",
    ];
    let iterations = 2_000usize;
    let total_checks = iterations * commands.len();

    let net_guard =
        SshCommandGuard::new(SshMode::NetworkReadOnly, vec![r"/secret-dump/i".to_owned()]);
    let start = Instant::now();
    let mut allowed = 0usize;
    for _ in 0..iterations {
        for cmd in &commands {
            if net_guard.check_command(cmd).is_ok() {
                allowed += 1;
            }
        }
    }
    let net_elapsed = start.elapsed();
    println!(
        "BENCH guard_network_read_only: {} checks in {:.2} ms ({:.0} checks/s, allowed={})",
        total_checks,
        net_elapsed.as_secs_f64() * 1000.0,
        total_checks as f64 / net_elapsed.as_secs_f64(),
        allowed
    );

    let ro_guard = SshCommandGuard::new(SshMode::ReadOnly, vec![r"/secret-dump/i".to_owned()]);
    let start = Instant::now();
    let mut ro_allowed = 0usize;
    for _ in 0..iterations {
        for cmd in &commands {
            if ro_guard.check_command(cmd).is_ok() {
                ro_allowed += 1;
            }
        }
    }
    let ro_elapsed = start.elapsed();
    println!(
        "BENCH guard_read_only: {} checks in {:.2} ms ({:.0} checks/s, allowed={})",
        total_checks,
        ro_elapsed.as_secs_f64() * 1000.0,
        total_checks as f64 / ro_elapsed.as_secs_f64(),
        ro_allowed
    );
}
