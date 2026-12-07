//! Protocol and terminal launch adapters.
//!
//! Launch specs are argv arrays ([`LaunchSpec`]), never shell strings, so a
//! shared-vault host or username can never be re-interpreted as shell syntax.
//! SSH transport prefers post-quantum hybrid key exchange where the local
//! OpenSSH supports it, RDP/VNC clients are invoked with validated endpoints and
//! an option terminator, and passwords are never placed in `argv`.

mod discovery;
mod rdp;
mod vnc;

#[cfg(unix)]
mod askpass;

use std::collections::BTreeMap;
use std::process::{Child, Command};

use pylora_core::{
    ConnectionEntry, CoreError, LaunchSpec, ProtocolAdapter, ProtocolKind, TerminalAdapter,
    VariableLayers, resolve_template, validate_hostname, validate_username,
};

pub use discovery::{SOURCE as SSH_CONFIG_SOURCE, SshConfigDiscovery, parse_ssh_config};
pub use rdp::{DEFAULT_RDP_PORT, RdpProtocolAdapter};
pub use vnc::{DEFAULT_VNC_PORT, VncProtocolAdapter};

#[cfg(unix)]
pub use askpass::{AskpassServer, AskpassToken, fetch_askpass_secret};

/// Preferred SSH key-exchange algorithms, most post-quantum first.
pub const SSH_KEX_ALGORITHMS: &str =
    "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256";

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

        let mut args = vec![
            "-o".to_owned(),
            format!("KexAlgorithms={SSH_KEX_ALGORITHMS}"),
        ];

        if let Some(port) = conn.port {
            args.push("-p".to_owned());
            args.push(port.to_string());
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
            env: BTreeMap::new(),
        })
    }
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
            tags: Vec::new(),
            logging_enabled: false,
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn builds_ssh_argv_with_pqc_kex_and_option_terminator() {
        let spec = SshProtocolAdapter
            .build_launch_spec(
                &connection("example.com", Some("alice")),
                &VariableLayers::default(),
            )
            .expect("launch spec");

        assert_eq!(spec.program, "ssh");
        assert_eq!(
            spec.args,
            [
                "-o",
                "KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
                "-p",
                "2222",
                "--",
                "alice@example.com",
            ]
            .map(str::to_owned)
        );
        assert!(spec.env.is_empty());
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
