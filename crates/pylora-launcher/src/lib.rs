//! Protocol and terminal launch adapters.
//!
//! Launch specs are argv arrays ([`LaunchSpec`]), never shell strings, so a
//! shared-vault host or username can never be re-interpreted as shell syntax.
//! SSH transport prefers post-quantum hybrid key exchange where the local
//! OpenSSH supports it, RDP/VNC clients are invoked with validated endpoints and
//! an option terminator, and passwords are never placed in `argv`.

pub mod autologin;
mod discovery;
mod rdp;
pub mod session;
pub mod ssh_probe;
pub mod terminals;
mod vnc;

#[cfg(unix)]
pub mod askpass;

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;

use pylora_core::{
    ConnectionEntry, CoreError, LaunchSpec, ProtocolAdapter, ProtocolKind, TerminalAdapter,
    VariableLayers, resolve_template, validate_hostname, validate_identity_file,
    validate_jump_host, validate_username,
};

#[cfg(unix)]
pub use autologin::attach_ssh_askpass_with_expectation;
pub use autologin::{
    ASKPASS_HANDOFF_FLAG, AskpassHandle, RDP_FROM_STDIN_ARG, attach_ssh_askpass,
    enable_rdp_stdin_password, spawn_vnc_with_secret, spawn_with_stdin_secret,
};
pub use discovery::{
    SOURCE as SSH_CONFIG_SOURCE, SshConfigDiscovery, discover_local_ssh_keys, discover_ssh_keys_in,
    parse_ssh_config,
};
pub use rdp::{DEFAULT_RDP_PORT, RdpProtocolAdapter};
pub use session::{
    AuthReply, AuthResolver, PendingSession, ReuseOutcome, SESSION_BROKER_FLAG, SessionBroker,
    SessionClient, SessionState, SessionTarget, attach_session_broker_arg,
};
pub use ssh_probe::{
    SshCryptoProfile, SshProbeResult, SshSecurityTier, probe_ssh_algorithms,
    probe_ssh_algorithms_with_legacy, validate_ssh_algorithm_list,
};
pub use terminals::{
    LaunchTerminalResult, TerminalKind, detect_available_terminals, focus_session_target,
    launch_in_terminal, launch_in_terminal_with_info,
};
pub use vnc::{DEFAULT_VNC_PORT, VncProtocolAdapter};

#[cfg(unix)]
pub use askpass::{
    AskpassExpectation, AskpassServer, AskpassToken, fetch_askpass_secret,
    fetch_askpass_secret_for_prompt, read_and_unlink_handoff_file,
};

/// Preferred SSH key-exchange algorithms, most post-quantum first.
pub const SSH_KEX_ALGORITHMS: &str =
    "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256";

/// Key-exchange algorithms this local `ssh` understands, queried once per
/// process.
///
/// `None` means `ssh -Q kex` is unavailable, so the default list is passed
/// through unfiltered.
fn local_ssh_kex_algorithms() -> Option<&'static Vec<String>> {
    static SUPPORTED: OnceLock<Option<Vec<String>>> = OnceLock::new();
    SUPPORTED
        .get_or_init(|| {
            let output = Command::new("ssh")
                .arg("-Q")
                .arg("kex")
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            let algorithms = String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>();
            (!algorithms.is_empty()).then_some(algorithms)
        })
        .as_ref()
}

/// Default key-exchange list filtered to the algorithms this `ssh` supports.
///
/// OpenSSH before 9.9 does not know `mlkem768x25519-sha256` and aborts with
/// `Bad KexAlgorithms`, so the advertised post-quantum defaults are intersected
/// with `ssh -Q kex` while keeping PQC first. Falls back to
/// [`SSH_KEX_ALGORITHMS`] when no local capability list is available.
fn default_ssh_kex_algorithms() -> &'static str {
    static FILTERED: OnceLock<String> = OnceLock::new();
    FILTERED.get_or_init(|| {
        let Some(supported) = local_ssh_kex_algorithms() else {
            return SSH_KEX_ALGORITHMS.to_owned();
        };
        let kept = SSH_KEX_ALGORITHMS
            .split(',')
            .filter(|algorithm| supported.iter().any(|known| known.as_str() == *algorithm))
            .collect::<Vec<_>>();
        if kept.is_empty() {
            return SSH_KEX_ALGORITHMS.to_owned();
        }
        kept.join(",")
    })
}

/// OpenSSH adapter: validates the resolved target, then builds `ssh` argv.
#[derive(Debug, Clone, Copy, Default)]
pub struct SshProtocolAdapter;

impl ProtocolAdapter for SshProtocolAdapter {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Ssh
    }

    fn build_launch_spec(
        &self,
        conn: &ConnectionEntry,
        layers: &VariableLayers,
    ) -> Result<LaunchSpec, CoreError> {
        let host = resolve_template(&conn.host, layers)?;
        validate_hostname(&host)?;

        let kex = match ssh_algorithm_override(conn, "ssh_kex")? {
            Some(value) => value,
            None => default_ssh_kex_algorithms(),
        };
        let mut args = vec!["-o".to_owned(), format!("KexAlgorithms={kex}")];

        if let Some(ciphers) = ssh_algorithm_override(conn, "ssh_ciphers")? {
            args.push("-o".to_owned());
            args.push(format!("Ciphers={ciphers}"));
        }
        if let Some(host_key) = ssh_algorithm_override(conn, "ssh_host_key_algorithms")? {
            args.push("-o".to_owned());
            args.push(format!("HostKeyAlgorithms={host_key}"));
        }
        if let Some(pubkey) = ssh_algorithm_override(conn, "ssh_pubkey_accepted_algorithms")? {
            args.push("-o".to_owned());
            args.push(format!("PubkeyAcceptedAlgorithms={pubkey}"));
        }

        if let Some(port) = conn.port {
            args.push("-p".to_owned());
            args.push(port.to_string());
        }

        if let Some(jump) = conn.jump_host.as_deref() {
            let jump = resolve_template(jump, layers)?;
            validate_jump_host(&jump)?;
            args.push("-J".to_owned());
            args.push(jump);
        }

        if let Some(key) = conn.identity_file.as_deref() {
            let key = resolve_template(key, layers)?;
            validate_identity_file(&key)?;
            args.push("-i".to_owned());
            args.push(key);
        }

        let username = conn
            .username
            .as_deref()
            .map(|template| resolve_template(template, layers))
            .transpose()?;
        if let Some(user) = &username {
            validate_username(user)?;
        }

        args.push("--".to_owned());
        args.push(match username {
            Some(user) => format!("{user}@{host}"),
            None => host,
        });

        Ok(LaunchSpec {
            program: "ssh".to_owned(),
            args,
            env: BTreeMap::from([("TERM".to_owned(), "xterm-256color".to_owned())]),
        })
    }
}

/// Read a validated algorithm override from `conn.extra`.
///
/// Shared vaults are untrusted: an override is only used when it is a string
/// that passes [`validate_ssh_algorithm_list`], so it can never smuggle in an
/// extra `-o` option or shell syntax. Non-string values are ignored.
/// Legacy algorithms (e.g. `diffie-hellman-group14-sha1`, `3des-cbc`,
/// `ssh-rsa`, `aes*-cbc`) are allowed when explicitly configured on a
/// connection — accepted risk for older devices accessed over a secure VPN
/// (see `THREAT-MODEL.md` N2) — as long as they pass syntax validation.
fn ssh_algorithm_override<'a>(
    conn: &'a ConnectionEntry,
    field: &'static str,
) -> Result<Option<&'a str>, CoreError> {
    let Some(value) = conn.extra.get(field).and_then(|value| value.as_str()) else {
        return Ok(None);
    };
    validate_ssh_algorithm_list(field, value)?;
    Ok(Some(value))
}

/// Ghostty terminal adapter (V1).
#[derive(Debug, Clone, Copy, Default)]
pub struct GhosttyAdapter;

impl TerminalAdapter for GhosttyAdapter {
    fn name(&self) -> &'static str {
        "ghostty"
    }

    fn wrap_command(
        &self,
        inner: &LaunchSpec,
        title: Option<&str>,
    ) -> Result<LaunchSpec, CoreError> {
        let mut args = Vec::new();
        if let Some(title) = title {
            args.push(format!("--title={title}"));
        }
        args.push("-e".to_owned());
        args.push(inner.program.clone());
        args.extend(inner.args.iter().cloned());

        Ok(LaunchSpec {
            program: "ghostty".to_owned(),
            args,
            env: inner.env.clone(),
        })
    }
}

impl GhosttyAdapter {
    /// Open `inner` in a new tab of the already running Ghostty instance.
    ///
    /// # Errors
    ///
    /// Reserved for future argv validation; never fails today.
    pub fn wrap_new_tab(
        &self,
        inner: &LaunchSpec,
        title: Option<&str>,
    ) -> Result<LaunchSpec, CoreError> {
        let mut args = vec!["+new-tab".to_owned()];
        if let Some(title) = title {
            args.push(format!("--title={title}"));
        }
        args.push("-e".to_owned());
        args.push(inner.program.clone());
        args.extend(inner.args.iter().cloned());

        Ok(LaunchSpec {
            program: "ghostty".to_owned(),
            args,
            env: inner.env.clone(),
        })
    }

    /// Launch `inner` in a new Ghostty window that stays open after the child
    /// exits, reusing the user's single-instance Ghostty server.
    ///
    /// # Errors
    ///
    /// Reserved for future argv validation; never fails today.
    pub fn wrap_single_instance(
        &self,
        inner: &LaunchSpec,
        title: Option<&str>,
    ) -> Result<LaunchSpec, CoreError> {
        let mut args = vec![
            "--gtk-single-instance=true".to_owned(),
            "--wait-after-command=true".to_owned(),
        ];
        if let Some(title) = title {
            args.push(format!("--title={title}"));
        }
        args.push("-e".to_owned());
        args.push(inner.program.clone());
        args.extend(inner.args.iter().cloned());

        Ok(LaunchSpec {
            program: "ghostty".to_owned(),
            args,
            env: inner.env.clone(),
        })
    }
}

/// Wrap `inner` in `pylora exec --hold-on-error` so a failing command leaves its
/// output on screen until the user presses Enter.
///
/// A spec that already runs under `pylora record` / `pylora exec` is returned
/// unchanged: those wrappers already keep a failed session visible (and may
/// carry a one-shot askpass handoff argument), so wrapping again would only nest
/// them.
pub fn wrap_with_hold_on_error(inner: &LaunchSpec, pylora_bin: &Path) -> LaunchSpec {
    // Only `pylora exec` already holds the tab open on error. `pylora record`,
    // the SSH askpass handoff and any other wrapper still need the hold.
    if inner.args.first().map(String::as_str) == Some("exec") {
        return inner.clone();
    }

    let mut args = vec![
        "exec".to_owned(),
        "--hold-on-error".to_owned(),
        "--".to_owned(),
        inner.program.clone(),
    ];
    args.extend(inner.args.iter().cloned());

    LaunchSpec {
        program: pylora_bin.display().to_string(),
        args,
        env: inner.env.clone(),
    }
}

/// Open `inner` in a Ghostty tab, reusing a running instance when possible.
///
/// A sibling `pylora` CLI binary wraps the command in `exec --hold-on-error`, so
/// a failed SSH login stays visible for copying. A fast `+new-tab` call to an
/// existing single-instance Ghostty is tried first; otherwise a fresh window is
/// spawned.
///
/// # Errors
///
/// Returns [`CoreError::Adapter`] when neither launch path can be started.
pub fn launch_in_ghostty_tab(inner: &LaunchSpec, title: Option<&str>) -> Result<String, CoreError> {
    launch_in_terminal(inner, title, Some(TerminalKind::Ghostty))
}

/// Spawn a [`LaunchSpec`] directly — no shell, no string concatenation.
///
/// # Errors
///
/// Returns [`CoreError::Adapter`] for an empty program or a spawn failure.
pub fn spawn_launch_spec(spec: &LaunchSpec) -> Result<Child, CoreError> {
    if spec.program.is_empty() {
        return Err(CoreError::Adapter(
            "launch spec has no program to spawn".to_owned(),
        ));
    }

    Command::new(&spec.program)
        .args(&spec.args)
        .envs(&spec.env)
        .spawn()
        .map_err(|error| CoreError::Adapter(format!("failed to spawn '{}': {error}", spec.program)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use uuid::Uuid;

    fn connection(host: &str, username: Option<&str>) -> ConnectionEntry {
        ConnectionEntry {
            id: Uuid::nil(),
            name: "test".to_owned(),
            folder_id: None,
            protocol: ProtocolKind::Ssh,
            host: host.to_owned(),
            port: Some(2222),
            username: username.map(str::to_owned),
            secret_ref: None,
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: Vec::new(),
            logging_enabled: false,
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn preferred_kex_algorithms_keep_pqc_first() {
        // Pure ordering of the advertised defaults, independent of the
        // host `ssh -Q kex` probe used by `default_ssh_kex_algorithms`.
        assert_eq!(
            SSH_KEX_ALGORITHMS,
            "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256"
        );
    }

    #[test]
    fn builds_ssh_argv_with_pqc_kex_and_option_terminator() {
        let spec = SshProtocolAdapter
            .build_launch_spec(
                &connection("example.com", Some("alice")),
                &VariableLayers::default(),
            )
            .expect("launch spec");

        // The host `ssh` may not support every advertised PQC algorithm
        // (e.g. Windows' bundled OpenSSH only advertises
        // `curve25519-sha256`), so compare against the adapter's KEX
        // selector rather than the unfiltered defaults.
        let expected_kex = default_ssh_kex_algorithms();
        assert!(
            expected_kex
                .split(',')
                .any(|algorithm| algorithm == "curve25519-sha256"),
            "curve25519-sha256 must always be present in {expected_kex}"
        );
        let expected_kex_arg = format!("KexAlgorithms={expected_kex}");

        assert_eq!(spec.program, "ssh");
        assert_eq!(
            spec.args,
            [
                "-o",
                expected_kex_arg.as_str(),
                "-p",
                "2222",
                "--",
                "alice@example.com",
            ]
            .map(str::to_owned)
        );
        assert_eq!(
            spec.env.get("TERM").map(String::as_str),
            Some("xterm-256color")
        );
        assert_eq!(SshProtocolAdapter.protocol(), ProtocolKind::Ssh);
    }

    #[test]
    fn resolves_templates_and_omits_missing_username() {
        let layers = VariableLayers {
            shared_defaults: BTreeMap::from([
                ("user".to_owned(), "deploy".to_owned()),
                ("host".to_owned(), "prod.internal".to_owned()),
            ]),
            ..VariableLayers::default()
        };
        let mut conn = connection("{{ host }}", Some("{{ user }}"));
        let with_user = SshProtocolAdapter
            .build_launch_spec(&conn, &layers)
            .expect("launch spec");
        assert_eq!(
            with_user.args.last().map(String::as_str),
            Some("deploy@prod.internal")
        );

        conn.username = None;
        let without_user = SshProtocolAdapter
            .build_launch_spec(&conn, &layers)
            .expect("launch spec");
        assert_eq!(
            without_user.args.last().map(String::as_str),
            Some("prod.internal")
        );
    }

    #[test]
    fn appends_jump_host_and_identity_file_before_the_target() {
        let mut conn = connection("example.com", Some("alice"));
        conn.jump_host = Some("ops@bastion.example.com:2222".to_owned());
        conn.identity_file = Some("~/.ssh/id_ed25519".to_owned());

        let spec = SshProtocolAdapter
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect("launch spec");

        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-J", "ops@bastion.example.com:2222"]),
            "missing -J in {:?}",
            spec.args
        );
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-i", "~/.ssh/id_ed25519"]),
            "missing -i in {:?}",
            spec.args
        );
        let len = spec.args.len();
        assert_eq!(spec.args[len - 2], "--");
        assert_eq!(spec.args[len - 1], "alice@example.com");
    }

    #[test]
    fn resolves_templated_jump_host_and_identity_file() {
        let layers = VariableLayers {
            local_connection_overrides: BTreeMap::from([
                (
                    "bastion".to_owned(),
                    "ops@bastion.example.com:2222".to_owned(),
                ),
                ("ssh_key".to_owned(), "~/.ssh/id_ed25519".to_owned()),
            ]),
            ..VariableLayers::default()
        };
        let mut conn = connection("example.com", Some("alice"));
        conn.jump_host = Some("{{ var.bastion }}".to_owned());
        conn.identity_file = Some("{{ var.ssh_key }}".to_owned());

        let spec = SshProtocolAdapter
            .build_launch_spec(&conn, &layers)
            .expect("launch spec");
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-J", "ops@bastion.example.com:2222"])
        );
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-i", "~/.ssh/id_ed25519"])
        );
    }

    #[test]
    fn rejects_injection_in_jump_host_and_identity_file() {
        let layers = VariableLayers::default();

        for jump in ["-oProxyCommand=sh", "bastion;rm -rf /"] {
            let mut conn = connection("example.com", None);
            conn.jump_host = Some(jump.to_owned());
            let error = SshProtocolAdapter
                .build_launch_spec(&conn, &layers)
                .expect_err("jump host must be rejected");
            assert!(
                matches!(
                    error,
                    CoreError::Validation(
                        pylora_core::ValidationError::LeadingDash { field: "jump_host" }
                            | pylora_core::ValidationError::ShellMetacharacter { .. }
                    )
                ),
                "jump {jump}"
            );
        }

        for key in ["-oFoo", "-i/etc/passwd"] {
            let mut conn = connection("example.com", None);
            conn.identity_file = Some(key.to_owned());
            let error = SshProtocolAdapter
                .build_launch_spec(&conn, &layers)
                .expect_err("identity file must be rejected");
            assert!(matches!(
                error,
                CoreError::Validation(pylora_core::ValidationError::LeadingDash {
                    field: "identity_file"
                })
            ));
        }
    }

    #[test]
    fn rejects_option_injection_in_host_and_username() {
        let layers = VariableLayers::default();
        let error = SshProtocolAdapter
            .build_launch_spec(&connection("-oProxyCommand=sh", None), &layers)
            .expect_err("host must be rejected");
        assert!(matches!(
            error,
            CoreError::Validation(pylora_core::ValidationError::LeadingDash { field: "host" })
        ));

        let error = SshProtocolAdapter
            .build_launch_spec(
                &connection("example.com", Some("-oProxyCommand=sh")),
                &layers,
            )
            .expect_err("username must be rejected");
        assert!(matches!(
            error,
            CoreError::Validation(pylora_core::ValidationError::LeadingDash { field: "username" })
        ));
    }

    #[test]
    fn accepts_probed_ancient_legacy_profile_and_rejects_bad_override() {
        let profile = ssh_probe::security_profiles()
            .iter()
            .find(|profile| profile.tier == SshSecurityTier::AncientLegacy)
            .expect("ancient legacy profile");
        let mut conn = connection("legacy.example.com", Some("alice"));
        ssh_probe::apply_profile_to_extra(&mut conn.extra, profile);
        conn.extra
            .insert("ssh_allow_legacy_crypto".to_owned(), "true".into());

        // Legacy algorithms are allowed when explicitly configured (N2).
        let spec = SshProtocolAdapter
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect("ancient legacy profile must be accepted at launch");
        assert!(
            spec.args
                .iter()
                .any(|arg| arg.contains("diffie-hellman-group14-sha1")),
            "spec should pin the legacy kex: {:?}",
            spec.args
        );
        assert!(
            spec.args.iter().any(|arg| arg.contains("3des-cbc")),
            "spec should pin the legacy cipher: {:?}",
            spec.args
        );

        let mut invalid = connection("example.com", None);
        invalid
            .extra
            .insert("ssh_kex".to_owned(), "-oProxyCommand=sh".into());
        let error = SshProtocolAdapter
            .build_launch_spec(&invalid, &VariableLayers::default())
            .expect_err("algorithm override must be rejected");
        assert!(matches!(
            error,
            CoreError::Validation(pylora_core::ValidationError::LeadingDash { field: "ssh_kex" })
        ));
    }

    #[test]
    fn accepts_legacy_algorithms_when_syntactically_valid_and_rejects_injection() {
        // Legacy algorithms are allowed when explicitly configured on a
        // connection (accepted risk, THREAT-MODEL.md N2), provided they pass
        // strict syntax validation.
        for (field, algorithm, option) in [
            ("ssh_kex", "diffie-hellman-group1-sha1", "KexAlgorithms"),
            ("ssh_kex", "diffie-hellman-group14-sha1", "KexAlgorithms"),
            ("ssh_ciphers", "3des-cbc", "Ciphers"),
            ("ssh_ciphers", "aes128-cbc", "Ciphers"),
            ("ssh_ciphers", "aes192-cbc", "Ciphers"),
            ("ssh_ciphers", "aes256-cbc", "Ciphers"),
            ("ssh_host_key_algorithms", "ssh-rsa", "HostKeyAlgorithms"),
            (
                "ssh_pubkey_accepted_algorithms",
                "ssh-rsa",
                "PubkeyAcceptedAlgorithms",
            ),
        ] {
            let mut conn = connection("example.com", None);
            conn.extra.insert(field.to_owned(), algorithm.into());
            let spec = SshProtocolAdapter
                .build_launch_spec(&conn, &VariableLayers::default())
                .unwrap_or_else(|error| panic!("{field}={algorithm} must be accepted: {error}"));
            assert!(
                spec.args
                    .iter()
                    .any(|arg| arg == &format!("{option}={algorithm}")),
                "{field}={algorithm} missing {option} in {:?}",
                spec.args
            );
        }

        // Legacy algorithms are also accepted as part of a list, and with
        // OpenSSH `+` list operators that pass syntax validation.
        for (field, value) in [
            ("ssh_ciphers", "aes256-ctr,hmac-sha1"),
            ("ssh_ciphers", "aes256-ctr,arcfour"),
            ("ssh_ciphers", "aes256-ctr,blowfish-cbc"),
            ("ssh_ciphers", "aes256-ctr,cast128-cbc"),
            ("ssh_ciphers", "aes256-ctr,aes192-cbc"),
            ("ssh_kex", "diffie-hellman-group-exchange-sha1"),
            ("ssh_ciphers", "arcfour128"),
            ("ssh_host_key_algorithms", "ssh-dss"),
            ("ssh_ciphers", "umac-64@openssh.com"),
            ("ssh_ciphers", "hmac-md5"),
            ("ssh_host_key_algorithms", "+ssh-rsa"),
            ("ssh_ciphers", "+3des-cbc"),
            ("ssh_ciphers", "aes256-cbc+"),
        ] {
            let mut conn = connection("example.com", None);
            conn.extra.insert(field.to_owned(), value.into());
            assert!(
                SshProtocolAdapter
                    .build_launch_spec(&conn, &VariableLayers::default())
                    .is_ok(),
                "{field}={value} must be accepted"
            );
        }

        // Option/shell injection characters are still rejected.
        for (field, value) in [
            ("ssh_kex", "-oProxyCommand=sh"),
            ("ssh_kex", "-diffie-hellman-group1-sha1"),
            ("ssh_ciphers", "aes128-ctr aes256-ctr"),
            ("ssh_ciphers", "aes128-ctr;aes256-ctr"),
            ("ssh_ciphers", "aes128-ctr|sh"),
            ("ssh_ciphers", "aes128-ctr$(id)"),
            ("ssh_ciphers", "aes128-ctr`id`"),
            ("ssh_ciphers", "aes128-ctr\n"),
            ("ssh_ciphers", "^aes128-cbc"),
        ] {
            let mut conn = connection("example.com", None);
            conn.extra.insert(field.to_owned(), value.into());
            assert!(
                SshProtocolAdapter
                    .build_launch_spec(&conn, &VariableLayers::default())
                    .is_err(),
                "{field}={value:?} must be rejected"
            );
        }
    }

    #[test]
    fn wraps_inner_command_in_ghostty() {
        let inner = LaunchSpec {
            program: "ssh".to_owned(),
            args: vec!["--".to_owned(), "alice@example.com".to_owned()],
            env: BTreeMap::from([("TERM".to_owned(), "xterm-256color".to_owned())]),
        };

        let wrapped = GhosttyAdapter
            .wrap_command(&inner, Some("prod"))
            .expect("wrapped");
        assert_eq!(wrapped.program, "ghostty");
        assert_eq!(
            wrapped.args,
            ["--title=prod", "-e", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );
        assert_eq!(wrapped.env, inner.env);
        assert_eq!(GhosttyAdapter.name(), "ghostty");

        let untitled = GhosttyAdapter.wrap_command(&inner, None).expect("wrapped");
        assert_eq!(
            untitled.args,
            ["-e", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );
    }

    fn inner_spec() -> LaunchSpec {
        LaunchSpec {
            program: "ssh".to_owned(),
            args: vec!["--".to_owned(), "alice@example.com".to_owned()],
            env: BTreeMap::from([("TERM".to_owned(), "xterm-256color".to_owned())]),
        }
    }

    #[test]
    fn wraps_inner_command_in_a_ghostty_tab() {
        let inner = inner_spec();

        let tab = GhosttyAdapter
            .wrap_new_tab(&inner, Some("prod"))
            .expect("tab spec");
        assert_eq!(tab.program, "ghostty");
        assert_eq!(
            tab.args,
            [
                "+new-tab",
                "--title=prod",
                "-e",
                "ssh",
                "--",
                "alice@example.com"
            ]
            .map(str::to_owned)
        );
        assert_eq!(tab.env, inner.env);

        let untitled = GhosttyAdapter.wrap_new_tab(&inner, None).expect("tab spec");
        assert_eq!(
            untitled.args,
            ["+new-tab", "-e", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );
    }

    #[test]
    fn wraps_inner_command_as_a_waiting_single_instance_window() {
        let inner = inner_spec();

        let window = GhosttyAdapter
            .wrap_single_instance(&inner, Some("prod"))
            .expect("window spec");
        assert_eq!(window.program, "ghostty");
        assert_eq!(
            window.args,
            [
                "--gtk-single-instance=true",
                "--wait-after-command=true",
                "--title=prod",
                "-e",
                "ssh",
                "--",
                "alice@example.com",
            ]
            .map(str::to_owned)
        );
        assert_eq!(window.env, inner.env);

        let untitled = GhosttyAdapter
            .wrap_single_instance(&inner, None)
            .expect("window spec");
        assert_eq!(
            untitled.args,
            [
                "--gtk-single-instance=true",
                "--wait-after-command=true",
                "-e",
                "ssh",
                "--",
                "alice@example.com",
            ]
            .map(str::to_owned)
        );
    }

    #[test]
    fn wraps_inner_command_in_pylora_exec_hold_on_error() {
        let inner = inner_spec();
        let wrapped = wrap_with_hold_on_error(&inner, Path::new("/opt/pylora/bin/pylora"));

        assert_eq!(wrapped.program, "/opt/pylora/bin/pylora");
        assert_eq!(
            wrapped.args,
            [
                "exec",
                "--hold-on-error",
                "--",
                "ssh",
                "--",
                "alice@example.com",
            ]
            .map(str::to_owned)
        );
        assert_eq!(wrapped.env, inner.env);
    }

    #[cfg(unix)]
    #[test]
    fn spawns_argv_directly_without_a_shell() {
        let spec = LaunchSpec {
            program: "true".to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
        };
        let mut child = spawn_launch_spec(&spec).expect("spawn");
        assert!(child.wait().expect("wait").success());

        let empty = LaunchSpec::default();
        assert!(matches!(
            spawn_launch_spec(&empty),
            Err(CoreError::Adapter(message)) if message.contains("no program")
        ));

        let missing = LaunchSpec {
            program: "pylora-does-not-exist".to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
        };
        assert!(matches!(
            spawn_launch_spec(&missing),
            Err(CoreError::Adapter(_))
        ));
    }
}
