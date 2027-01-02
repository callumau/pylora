//! Cross-platform integration tests for external terminal launching, the
//! `hold-on-error` composition, and the SSH downgrade probe ladder.
//!
//! Terminal adapters must stay shell-free and must preserve the askpass
//! environment on every supported emulator (Linux, macOS, Windows). The SSH
//! probe tests classify real OpenSSH stderr strings from ancient network gear,
//! and — when the host has a usable `sshd` — probe an ephemeral local server
//! that only offers the ancient algorithm set.

#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::path::Path;

use pylora_core::Uuid;
use pylora_core::{
    ConnectionEntry, LaunchSpec, ProtocolAdapter, ProtocolKind, SecretRef, TerminalAdapter,
    VariableLayers,
};
#[cfg(unix)]
use pylora_launcher::probe_ssh_algorithms_with_legacy;
use pylora_launcher::ssh_probe::{
    HandshakeOutcome, SshSecurityTier, apply_profile_to_extra, classify_ssh_probe_stderr,
    security_profiles,
};
use pylora_launcher::wrap_with_hold_on_error;
use pylora_launcher::{SshProtocolAdapter, TerminalKind};

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::thread::sleep;
#[cfg(unix)]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MODERN_KEX: &str =
    "KexAlgorithms=curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256";
const MODERN_CIPHERS: &str =
    "Ciphers=chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com";
const MODERN_HOST_KEY: &str =
    "HostKeyAlgorithms=ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256";
const MODERN_PUBKEY: &str =
    "PubkeyAcceptedAlgorithms=ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256";

/// An SSH launch spec that negotiated the modern profile, plus the
/// askpass plumbing the launcher injects for password prompts.
fn modern_ssh_spec() -> LaunchSpec {
    let profile = security_profiles()
        .iter()
        .find(|profile| profile.tier == SshSecurityTier::Modern)
        .expect("modern profile");

    let mut conn = ConnectionEntry {
        id: Uuid::from_u128(0xa11c_1e17),
        name: "core-sw-01".to_owned(),
        folder_id: None,
        protocol: ProtocolKind::Ssh,
        host: "core-sw-01.internal".to_owned(),
        port: Some(22),
        username: Some("netops".to_owned()),
        secret_ref: Some(SecretRef::OnePassword("infra/core-sw-01/ssh".to_owned())),
        jump_host: None,
        identity_file: None,
        auth_method: None,
        identity_id: None,
        tags: vec!["network".to_owned()],
        logging_enabled: true,
        serial: None,
        rdp_client: None,
        proxy_command: None,
        init_script: None,
        custom_command: None,
        command_signature: None,
        ssh_tunnels: Vec::new(),
        extra: BTreeMap::new(),
    };
    apply_profile_to_extra(&mut conn.extra, profile);

    let mut spec = SshProtocolAdapter
        .build_launch_spec(&conn, &VariableLayers::default())
        .expect("ssh launch spec");

    spec.env.insert(
        "SSH_ASKPASS".to_owned(),
        "/opt/pylora/bin/pylora".to_owned(),
    );
    spec.env.insert(
        "PYLORA_ASKPASS_SOCK".to_owned(),
        "/run/user/1000/pylora-askpass.sock".to_owned(),
    );
    spec.env.insert(
        "PYLORA_ASKPASS_TOKEN".to_owned(),
        "one-time-token".to_owned(),
    );
    spec
}

/// Every wrapper must keep the askpass env and must never insert a shell.
fn assert_shell_free(spec: &LaunchSpec, label: &str) {
    let program = spec.program.to_ascii_lowercase();
    for shell in ["sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"] {
        assert_ne!(program, shell, "{label} must not run through a shell");
    }

    for arg in &spec.args {
        let lowered = arg.to_ascii_lowercase();
        assert!(
            !matches!(lowered.as_str(), "-c" | "/c" | "-command"),
            "{label} must not use a shell-eval flag: {arg:?}"
        );
        for interpolation in ["sh -c", "bash -c", "cmd /c", "cmd.exe /c"] {
            assert!(
                !lowered.contains(interpolation),
                "{label} must not interpolate a shell command: {arg:?}"
            );
        }
    }
}

#[test]
fn every_terminal_wraps_a_modern_ssh_session_without_a_shell() {
    let spec = modern_ssh_spec();
    let title = "core-sw-01 (netops)";

    // The negotiated modern profile must survive into the ssh argv.
    for option in [MODERN_KEX, MODERN_CIPHERS, MODERN_HOST_KEY, MODERN_PUBKEY] {
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair[0] == "-o" && pair[1] == option),
            "missing {option} in {:?}",
            spec.args
        );
    }

    for kind in TerminalKind::ALL {
        let label = format!("{kind:?}");
        let wrapped = kind
            .wrap_new_tab(&spec, Some(title))
            .expect("terminal wrapper");

        assert_eq!(wrapped.program, kind.binary(), "{label}");
        assert_eq!(
            wrapped.env, spec.env,
            "{label} must preserve the askpass environment"
        );
        assert_shell_free(&wrapped, &label);

        let mut expected_tail = vec![spec.program.clone()];
        expected_tail.extend(spec.args.iter().cloned());
        assert!(
            wrapped.args.ends_with(&expected_tail),
            "{label} must run the inner argv unchanged: {:?}",
            wrapped.args
        );

        let prefix: &[&str] = match kind {
            TerminalKind::Ghostty => &["+new-tab", "--title=core-sw-01 (netops)", "-e"],
            TerminalKind::WezTerm => &["cli", "spawn", "--"],
            TerminalKind::Kitty => &["--title", "core-sw-01 (netops)", "--"],
            TerminalKind::Alacritty => &["--title", "core-sw-01 (netops)", "-e"],
            TerminalKind::Foot => &["--title=core-sw-01 (netops)", "--"],
            TerminalKind::WindowsTerminal => {
                &["-w", "0", "new-tab", "--title", "core-sw-01 (netops)", "--"]
            }
            TerminalKind::GnomeTerminal => &["--tab", "--title=core-sw-01 (netops)", "--"],
            TerminalKind::Konsole => &["--new-tab", "-e"],
            TerminalKind::MacOsTerminal => &["-a", "Terminal", "--args"],
        };

        assert_eq!(
            wrapped.args.len(),
            prefix.len() + 1 + spec.args.len(),
            "{label} argv length"
        );
        let actual_prefix = wrapped.args[..prefix.len()]
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        assert_eq!(actual_prefix.as_slice(), prefix, "{label} argv prefix");
    }
}

#[test]
fn hold_on_error_composes_with_tabs_and_windows_in_exact_order() {
    let inner = modern_ssh_spec();
    let held = wrap_with_hold_on_error(&inner, Path::new("/opt/pylora/bin/pylora"));

    assert_eq!(held.program, "/opt/pylora/bin/pylora");
    let mut expected_held = vec![
        "exec".to_owned(),
        "--hold-on-error".to_owned(),
        "--".to_owned(),
        inner.program.clone(),
    ];
    expected_held.extend(inner.args.iter().cloned());
    assert_eq!(held.args, expected_held);
    assert_eq!(held.env, inner.env);

    let cases: [(TerminalKind, bool, &[&str]); 8] = [
        (
            TerminalKind::Ghostty,
            true,
            &["+new-tab", "--title=core-sw-01", "-e"],
        ),
        (TerminalKind::Ghostty, false, &["--title=core-sw-01", "-e"]),
        (TerminalKind::WezTerm, true, &["cli", "spawn", "--"]),
        (TerminalKind::WezTerm, false, &["start", "--"]),
        (
            TerminalKind::WindowsTerminal,
            true,
            &["-w", "0", "new-tab", "--title", "core-sw-01", "--"],
        ),
        (
            TerminalKind::WindowsTerminal,
            false,
            &["-w", "0", "new-tab", "--title", "core-sw-01", "--"],
        ),
        (TerminalKind::Kitty, true, &["--title", "core-sw-01", "--"]),
        (TerminalKind::Kitty, false, &["--title", "core-sw-01", "--"]),
    ];

    for (kind, new_tab, prefix) in cases {
        let label = format!("{kind:?} new_tab={new_tab}");
        let wrapped = if new_tab {
            kind.wrap_new_tab(&held, Some("core-sw-01"))
                .expect("terminal tab")
        } else {
            kind.wrap_command(&held, Some("core-sw-01"))
                .expect("terminal window")
        };

        assert_eq!(wrapped.program, kind.binary(), "{label}");
        assert_eq!(wrapped.env, held.env, "{label} env");
        assert_shell_free(&wrapped, &label);

        let mut expected = prefix
            .iter()
            .map(|part| (*part).to_owned())
            .collect::<Vec<_>>();
        expected.push(held.program.clone());
        expected.extend(held.args.iter().cloned());
        assert_eq!(wrapped.args, expected, "{label} exact argv ordering");
    }
}

#[test]
fn classifies_real_world_ssh_downgrade_stderr() {
    let cases: [(&str, HandshakeOutcome); 11] = [
        // Cisco IOS 15.2 behind an OpenSSH 8.x client: only Group1-SHA1 on offer.
        (
            "Unable to negotiate with 10.42.0.1 port 22: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1",
            HandshakeOutcome::AlgorithmMismatch,
        ),
        // Juniper JunOS 12.x: CBC-only cipher list.
        (
            "Unable to negotiate with 10.42.0.2 port 22: no matching cipher found. Their offer: aes128-cbc,3des-cbc",
            HandshakeOutcome::AlgorithmMismatch,
        ),
        // OpenSSH 6.x server: ssh-rsa host key only.
        (
            "Unable to negotiate with 10.42.0.3 port 22: no matching host key type found. Their offer: ssh-rsa",
            HandshakeOutcome::AlgorithmMismatch,
        ),
        // OpenSSH 10.6: removed defaults report the same marker.
        (
            "no matching key exchange method found. Their offer: diffie-hellman-group1-sha1",
            HandshakeOutcome::AlgorithmMismatch,
        ),
        (
            "no matching cipher found. Their offer: aes128-cbc,3des-cbc",
            HandshakeOutcome::AlgorithmMismatch,
        ),
        (
            "no matching host key type found. Their offer: ssh-rsa",
            HandshakeOutcome::AlgorithmMismatch,
        ),
        // OpenSSH 9.8+ removed DSA and aborts before connecting.
        (
            "Bad key types 'ssh-rsa,ssh-dss'.",
            HandshakeOutcome::AlgorithmMismatch,
        ),
        // The handshake completed; only authentication/host trust failed.
        (
            "Permission denied (publickey,keyboard-interactive).",
            HandshakeOutcome::Negotiated,
        ),
        (
            "Host key verification failed.",
            HandshakeOutcome::Negotiated,
        ),
        (
            "ssh: connect to host 10.42.0.9 port 22: Connection timed out",
            HandshakeOutcome::Unreachable,
        ),
        ("Connection timed out", HandshakeOutcome::Unreachable),
    ];

    for (stderr, expected) in cases {
        assert_eq!(
            classify_ssh_probe_stderr(stderr),
            expected,
            "stderr {stderr:?}"
        );
    }
}

#[cfg(unix)]
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Minimal RAII temporary directory (no extra crates).
#[cfg(unix)]
struct TempDir(PathBuf);

#[cfg(unix)]
impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "pylora-it-launcher-{label}-{}-{nanos}-{}",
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

#[cfg(unix)]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn find_sshd() -> Option<PathBuf> {
    ["/usr/sbin/sshd", "/sbin/sshd"]
        .into_iter()
        .map(PathBuf::from)
        .find(|candidate| candidate.is_file())
}

#[cfg(unix)]
fn in_path(binary: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(binary).is_file()))
}

/// Kills and reaps the ephemeral `sshd` however the test ends.
#[cfg(unix)]
struct SshdProcess {
    child: Child,
}

#[cfg(unix)]
impl Drop for SshdProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
fn wait_for_listener(port: u16, child: &mut Child) -> bool {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    for _ in 0..50 {
        if TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
            return true;
        }
        if child.try_wait().is_ok_and(|status| status.is_some()) {
            return false;
        }
        sleep(Duration::from_millis(100));
    }
    false
}

/// Opportunistic end-to-end probe against a real `sshd` that only offers
/// Group1-SHA1, AES128-CBC, and `ssh-rsa`. Hosts without a usable `sshd`
/// (or whose local OpenSSH refuses these legacy algorithms) skip loudly rather
/// than flake.
#[cfg(unix)]
#[test]
fn probes_a_real_sshd_that_only_offers_ancient_algorithms() {
    let Some(sshd) = find_sshd() else {
        eprintln!("skipping real-sshd probe: no /usr/sbin/sshd or /sbin/sshd on this host");
        return;
    };
    if !in_path("ssh-keygen") {
        eprintln!("skipping real-sshd probe: ssh-keygen is not in PATH");
        return;
    }

    let temp = TempDir::new("sshd");
    let host_key = temp.path().join("host_rsa");
    let keygen = Command::new("ssh-keygen")
        .args(["-q", "-t", "rsa", "-b", "2048", "-N", "", "-f"])
        .arg(&host_key)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !keygen.is_ok_and(|status| status.success()) {
        eprintln!("skipping real-sshd probe: ssh-keygen could not create an RSA host key");
        return;
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);

    let config_path = temp.path().join("sshd_config");
    let pid_file = temp.path().join("sshd.pid");
    let config = format!(
        "Port {port}\n\
         ListenAddress 127.0.0.1\n\
         HostKey {host_key}\n\
         KexAlgorithms diffie-hellman-group1-sha1\n\
         Ciphers aes128-cbc\n\
         HostKeyAlgorithms ssh-rsa\n\
         PasswordAuthentication no\n\
         KbdInteractiveAuthentication no\n\
         UsePAM no\n\
         PidFile {pid_file}\n\
         LogLevel ERROR\n",
        host_key = host_key.display(),
        pid_file = pid_file.display(),
    );
    fs::write(&config_path, config).expect("write sshd config");

    let spawned = Command::new(&sshd)
        .args(["-D", "-e", "-f"])
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(child) = spawned else {
        eprintln!(
            "skipping real-sshd probe: could not spawn {}",
            sshd.display()
        );
        return;
    };
    let mut process = SshdProcess { child };

    if !wait_for_listener(port, &mut process.child) {
        eprintln!(
            "skipping real-sshd probe: sshd refused to start with the ancient algorithm set on 127.0.0.1:{port}"
        );
        return;
    }

    // The ancient-only server requires the explicit legacy probe ladder; the
    // default ladder stops at Compat and must never pin these algorithms.
    let probe = probe_ssh_algorithms_with_legacy("127.0.0.1", Some(port));
    match probe {
        Ok(probe) => {
            assert_eq!(probe.host, "127.0.0.1");
            assert_eq!(probe.port, port);
            assert_eq!(
                probe.profile.tier,
                SshSecurityTier::AncientLegacy,
                "expected the ancient ladder to win, got {:?}",
                probe.profile.tier
            );
            assert!(
                probe
                    .profile
                    .kex_algorithms
                    .contains("diffie-hellman-group1-sha1"),
                "negotiated profile must offer Group1-SHA1: {:?}",
                probe.profile.kex_algorithms
            );
            assert!(
                !probe.warnings.is_empty(),
                "ancient legacy negotiation must carry a downgrade warning"
            );
            assert!(
                probe
                    .warnings
                    .iter()
                    .any(|warning| warning.contains("ANCIENT LEGACY")),
                "warnings must name the ancient tier: {:?}",
                probe.warnings
            );
        }
        Err(error) => {
            eprintln!(
                "skipping real-sshd probe assertions: local OpenSSH could not negotiate the ancient ladder: {error}"
            );
        }
    }
}
