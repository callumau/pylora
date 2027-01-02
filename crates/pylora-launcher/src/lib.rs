//! Protocol and terminal launch adapters.
//!
//! Launch specs are argv arrays ([`LaunchSpec`]), never shell strings, so a
//! shared-vault host or username can never be re-interpreted as shell syntax.
//! SSH transport prefers post-quantum hybrid key exchange where the local
//! OpenSSH supports it, RDP/VNC clients are invoked with validated endpoints and
//! an option terminator, and passwords are never placed in `argv`.

pub mod autologin;
pub mod containers;
mod discovery;
pub mod known_hosts;
pub mod netutil;
mod rdp;
pub mod serial;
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
    ConnectionEntry, CoreError, LaunchContext, LaunchSpec, ProtocolAdapter, ProtocolKind,
    SshTunnel, TerminalAdapter, TrustedCommandKind, TrustedCommandRequest, TunnelKind,
    VariableLayers, resolve_template, validate_hostname, validate_identity_file,
    validate_jump_host, validate_ssh_tunnel, validate_username,
};

#[cfg(unix)]
pub use autologin::attach_ssh_askpass_with_expectation;
pub use autologin::{
    ASKPASS_HANDOFF_FLAG, AskpassHandle, RDP_FROM_STDIN_ARG, attach_ssh_askpass,
    enable_rdp_stdin_password, spawn_vnc_with_secret, spawn_with_stdin_secret,
};
pub use containers::{
    DOCKER_SOURCE, DockerDiscovery, KUBERNETES_SOURCE, KubernetesDiscovery, PODMAN_SOURCE,
    PodmanDiscovery, WSL_SOURCE, WslDiscovery, build_docker_exec_spec, build_kubectl_exec_spec,
    build_podman_exec_spec, build_wsl_launch_spec, parse_container_ps, parse_kubectl_pods,
    parse_wsl_list, validate_container_id, validate_k8s_name, validate_wsl_distro,
};
pub use discovery::{
    MAX_INCLUDE_DEPTH, MAX_INCLUDE_FILES, SOURCE as SSH_CONFIG_SOURCE, SshConfigDiscovery,
    SshConfigHost, discover_local_ssh_keys, discover_ssh_keys_in, parse_ssh_config,
    parse_ssh_config_hosts,
};
pub use known_hosts::{KnownHostEntry, lookup_known_host, parse_known_hosts};
pub use netutil::{
    DnsLookupResult, PingSample, PingSummary, TcpCheckResult, TracerouteHop, TracerouteResult,
    dns_lookup, export_ping_csv, export_traceroute_csv, parse_ping_output, parse_traceroute_output,
    ping_batch, ping_once, tcp_port_check, traceroute, traceroute_streaming,
};
pub use rdp::{
    DEFAULT_RDP_PORT, RdpProtocolAdapter, detect_rdp_clients, detect_rdp_clients_in,
    is_freerdp_spec,
};
pub use serial::{
    DetectedSerialParams, SerialClientKind, SerialDeviceDiscovery, SerialPortInfo,
    SerialProtocolAdapter, detect_serial_clients, detect_serial_clients_in, discover_serial_ports,
    discover_serial_ports_in, parse_stty_output, probe_serial_params,
};
pub use session::{
    AuthReply, AuthResolver, PendingSession, ReuseOutcome, SESSION_BROKER_FLAG, SessionBroker,
    SessionClient, SessionState, SessionTarget, attach_session_broker_arg,
};
pub use ssh_probe::{
    SshCryptoProfile, SshProbeResult, SshSecurityTier, probe_ssh_algorithms,
    probe_ssh_algorithms_with_legacy, validate_ssh_algorithm_list,
};
pub use terminals::{
    LaunchTerminalResult, TerminalKind, detect_available_terminals, disable_host_focus_for_tests,
    focus_session_target, launch_in_terminal, launch_in_terminal_with_info,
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
                .env_remove("PYLORA_VAULT_PASSPHRASE")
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

impl SshProtocolAdapter {
    /// Build `ssh` argv with launch-time command trust approvals.
    ///
    /// Vault-defined `proxy_command` and `init_script` fields are refused with
    /// [`CoreError::UntrustedCommandRequired`] unless the exact request digest
    /// is approved in `context`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when templates, host/user validation, or trusted
    /// command approval fail.
    pub fn build_launch_spec_with_context(
        &self,
        conn: &ConnectionEntry,
        layers: &VariableLayers,
        context: &LaunchContext,
    ) -> Result<LaunchSpec, CoreError> {
        let host = resolve_template(&conn.host, layers)?;
        validate_hostname(&host)?;
        if conn.port == Some(0) {
            return Err(pylora_core::ValidationError::InvalidPort { field: "port" }.into());
        }
        parse_pty_anti_idle(conn)?;
        parse_keepalive_max_idle_mins(conn)?;

        let mut args = Vec::new();
        append_ssh_transport_options(&mut args, conn)?;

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

        if let Some(proxy_template) = conn.proxy_command.as_deref() {
            let proxy = resolve_template(proxy_template, layers)?;
            validate_proxy_command(&proxy)?;
            let request = TrustedCommandRequest::from_resolved_payload(
                context.vault_id,
                conn,
                TrustedCommandKind::ProxyCommand,
                proxy.clone(),
            );
            context.require_command(&request)?;
            args.push("-o".to_owned());
            args.push(format!("ProxyCommand={proxy}"));
        }

        let mut init_script = None;
        if let Some(script_template) = conn.init_script.as_deref() {
            let script = resolve_template(script_template, layers)?;
            validate_init_script(&script)?;
            let request = TrustedCommandRequest::from_resolved_payload(
                context.vault_id,
                conn,
                TrustedCommandKind::InitScript,
                script.clone(),
            );
            context.require_command(&request)?;
            init_script = Some(script);
        }

        if !conn.ssh_tunnels.is_empty() {
            for tunnel in &conn.ssh_tunnels {
                validate_ssh_tunnel(tunnel)?;
            }
            args.push("-o".to_owned());
            args.push("ExitOnForwardFailure=yes".to_owned());
            for tunnel in &conn.ssh_tunnels {
                append_tunnel_args(&mut args, tunnel);
            }
            if conn
                .extra
                .get("ssh_tunnel_only")
                .and_then(serde_json::Value::as_str)
                == Some("true")
            {
                args.push("-N".to_owned());
            }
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
        if let Some(script) = init_script {
            args.push(script);
        }

        Ok(LaunchSpec {
            program: "ssh".to_owned(),
            args,
            env: BTreeMap::from([("TERM".to_owned(), "xterm-256color".to_owned())]),
        })
    }

    /// Build an `sftp` launch spec without tunnels or an init command.
    ///
    /// Uses the uppercase `-P` port flag required by `sftp` and applies the
    /// same validation, algorithm overrides, keep-alive, forward-agent, and
    /// trusted `ProxyCommand` gate as SSH.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when templates, host/user validation, or trusted
    /// command approval fail.
    pub fn build_sftp_launch_spec_with_context(
        &self,
        conn: &ConnectionEntry,
        layers: &VariableLayers,
        context: &LaunchContext,
    ) -> Result<LaunchSpec, CoreError> {
        let host = resolve_template(&conn.host, layers)?;
        validate_hostname(&host)?;
        if conn.port == Some(0) {
            return Err(pylora_core::ValidationError::InvalidPort { field: "port" }.into());
        }
        parse_pty_anti_idle(conn)?;
        parse_keepalive_max_idle_mins(conn)?;

        let mut args = Vec::new();
        append_ssh_transport_options(&mut args, conn)?;

        if let Some(port) = conn.port {
            args.push("-P".to_owned());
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

        if let Some(proxy_template) = conn.proxy_command.as_deref() {
            let proxy = resolve_template(proxy_template, layers)?;
            validate_proxy_command(&proxy)?;
            let request = TrustedCommandRequest::from_resolved_payload(
                context.vault_id,
                conn,
                TrustedCommandKind::ProxyCommand,
                proxy.clone(),
            );
            context.require_command(&request)?;
            args.push("-o".to_owned());
            args.push(format!("ProxyCommand={proxy}"));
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
            program: "sftp".to_owned(),
            args,
            env: BTreeMap::from([("TERM".to_owned(), "xterm-256color".to_owned())]),
        })
    }
}

fn invalid_field(field: &'static str, reason: impl Into<String>) -> CoreError {
    pylora_core::ValidationError::InvalidField {
        field,
        reason: reason.into(),
    }
    .into()
}

fn parse_decimal_u16(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn parse_decimal_u32(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Parse the optional per-connection SSH keep-alive interval in seconds.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for malformed or out-of-range values.
pub fn parse_ssh_keepalive_secs(conn: &ConnectionEntry) -> Result<Option<u16>, CoreError> {
    const FIELD: &str = "ssh_keepalive_secs";
    let Some(value) = conn.extra.get(FIELD) else {
        return Ok(None);
    };
    let Some(text) = value.as_str() else {
        return Err(invalid_field(FIELD, "must be a string"));
    };
    let Some(secs) = parse_decimal_u16(text) else {
        return Err(invalid_field(FIELD, "must be an integer"));
    };
    if secs != 0 && !(5..=300).contains(&secs) {
        return Err(invalid_field(FIELD, "must be 0 or between 5 and 300"));
    }
    Ok(Some(secs))
}

/// Parse the opt-in SSH agent-forwarding flag; absent or `"false"` is off.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for any value other than `"true"` or
/// `"false"`.
pub fn parse_ssh_forward_agent(conn: &ConnectionEntry) -> Result<bool, CoreError> {
    const FIELD: &str = "ssh_forward_agent";
    let Some(value) = conn.extra.get(FIELD) else {
        return Ok(false);
    };
    let Some(text) = value.as_str() else {
        return Err(invalid_field(FIELD, "must be a string"));
    };
    match text {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(invalid_field(FIELD, "must be 'true' or 'false'")),
    }
}

fn parse_pty_anti_idle(conn: &ConnectionEntry) -> Result<Option<&'static str>, CoreError> {
    const FIELD: &str = "pty_anti_idle";
    let Some(value) = conn.extra.get(FIELD) else {
        return Ok(None);
    };
    let Some(text) = value.as_str() else {
        return Err(invalid_field(FIELD, "must be a string"));
    };
    match text {
        "inherit" => Ok(Some("inherit")),
        "true" => Ok(Some("true")),
        "false" => Ok(Some("false")),
        _ => Err(invalid_field(FIELD, "must be 'inherit', 'true' or 'false'")),
    }
}

fn parse_keepalive_max_idle_mins(conn: &ConnectionEntry) -> Result<Option<u32>, CoreError> {
    const FIELD: &str = "keepalive_max_idle_mins";
    let Some(value) = conn.extra.get(FIELD) else {
        return Ok(None);
    };
    let Some(text) = value.as_str() else {
        return Err(invalid_field(FIELD, "must be a string"));
    };
    let Some(mins) = parse_decimal_u32(text) else {
        return Err(invalid_field(FIELD, "must be an integer"));
    };
    if mins > 1440 {
        return Err(invalid_field(FIELD, "must be between 0 and 1440"));
    }
    Ok(Some(mins))
}

fn append_ssh_transport_options(
    args: &mut Vec<String>,
    conn: &ConnectionEntry,
) -> Result<(), CoreError> {
    let kex = match ssh_algorithm_override(conn, "ssh_kex")? {
        Some(value) => value,
        None => default_ssh_kex_algorithms(),
    };
    args.push("-o".to_owned());
    args.push(format!("KexAlgorithms={kex}"));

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
    if let Some(strict) = ssh_strict_host_key_checking(conn)? {
        args.push("-o".to_owned());
        args.push(format!("StrictHostKeyChecking={strict}"));
    }
    if let Some(secs) = parse_ssh_keepalive_secs(conn)?
        && secs > 0
    {
        args.push("-o".to_owned());
        args.push(format!("ServerAliveInterval={secs}"));
        args.push("-o".to_owned());
        args.push("ServerAliveCountMax=3".to_owned());
    }
    if parse_ssh_forward_agent(conn)? {
        args.push("-o".to_owned());
        args.push("ForwardAgent=yes".to_owned());
    }
    Ok(())
}

fn bracket_ipv6(address: &str) -> String {
    if address.contains(':') && !address.starts_with('[') {
        format!("[{address}]")
    } else {
        address.to_owned()
    }
}

fn append_tunnel_args(args: &mut Vec<String>, tunnel: &SshTunnel) {
    let bind = match tunnel.bind_address.as_deref() {
        Some(address) => format!("{}:{}", bracket_ipv6(address), tunnel.bind_port),
        None => tunnel.bind_port.to_string(),
    };
    match tunnel.kind {
        TunnelKind::Local | TunnelKind::Remote => {
            let flag = match tunnel.kind {
                TunnelKind::Local => "-L",
                TunnelKind::Remote => "-R",
                TunnelKind::Dynamic => unreachable!(),
            };
            let target_host = tunnel
                .target_host
                .as_deref()
                .map(bracket_ipv6)
                .unwrap_or_default();
            let target_port = tunnel.target_port.unwrap_or_default();
            args.push(flag.to_owned());
            args.push(format!("{bind}:{target_host}:{target_port}"));
        }
        TunnelKind::Dynamic => {
            args.push("-D".to_owned());
            args.push(bind);
        }
    }
}

impl ProtocolAdapter for SshProtocolAdapter {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Ssh
    }

    fn build_launch_spec(
        &self,
        conn: &ConnectionEntry,
        layers: &VariableLayers,
    ) -> Result<LaunchSpec, CoreError> {
        self.build_launch_spec_with_context(conn, layers, &LaunchContext::default())
    }

    fn build_launch_spec_with_context(
        &self,
        conn: &ConnectionEntry,
        layers: &VariableLayers,
        context: &LaunchContext,
    ) -> Result<LaunchSpec, CoreError> {
        SshProtocolAdapter::build_launch_spec_with_context(self, conn, layers, context)
    }
}

fn validate_proxy_command(command: &str) -> Result<(), CoreError> {
    if command.trim().is_empty() {
        return Err(pylora_core::ValidationError::Empty {
            field: "proxy_command",
        }
        .into());
    }
    if command.chars().any(char::is_control) {
        return Err(pylora_core::ValidationError::ControlCharacter {
            field: "proxy_command",
        }
        .into());
    }
    Ok(())
}

fn validate_init_script(script: &str) -> Result<(), CoreError> {
    if script.trim().is_empty() {
        return Err(pylora_core::ValidationError::Empty {
            field: "init_script",
        }
        .into());
    }
    if script.contains('\0') {
        return Err(pylora_core::ValidationError::ControlCharacter {
            field: "init_script",
        }
        .into());
    }
    Ok(())
}

/// Custom protocol adapter: executes a vault-defined argv command only after
/// explicit trust approval. The argv array is never shell-interpolated.
#[derive(Debug, Clone, Copy, Default)]
pub struct CustomProtocolAdapter;

impl CustomProtocolAdapter {
    /// Create a custom-protocol adapter.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Build the custom argv with launch-time command trust approvals.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::UntrustedCommandRequired`] unless the exact command
    /// payload digest is approved in `context`, and [`CoreError::Adapter`] when
    /// the connection has no usable `custom_command`.
    pub fn build_launch_spec_with_context(
        &self,
        conn: &ConnectionEntry,
        layers: &VariableLayers,
        context: &LaunchContext,
    ) -> Result<LaunchSpec, CoreError> {
        let argv = conn.custom_command.as_ref().ok_or_else(|| {
            CoreError::Adapter("custom connection has no custom_command".to_owned())
        })?;
        if argv.is_empty() || argv.first().is_some_and(String::is_empty) {
            return Err(CoreError::Adapter(
                "custom_command argv must start with a non-empty program".to_owned(),
            ));
        }

        let mut resolved = Vec::with_capacity(argv.len());
        for arg in argv {
            let value = resolve_template(arg, layers)?;
            if value.contains('\0') {
                return Err(pylora_core::ValidationError::ControlCharacter {
                    field: "custom_command",
                }
                .into());
            }
            resolved.push(value);
        }
        if resolved.first().is_some_and(String::is_empty) {
            return Err(CoreError::Adapter(
                "custom_command program must not be empty".to_owned(),
            ));
        }
        let payload = serde_json::to_string(&resolved).map_err(|_| {
            CoreError::Adapter("custom_command could not be canonicalized".to_owned())
        })?;
        let request = TrustedCommandRequest::from_resolved_payload(
            context.vault_id,
            conn,
            TrustedCommandKind::CustomCommand,
            payload,
        );
        context.require_command(&request)?;
        let program = resolved.remove(0);
        Ok(LaunchSpec {
            program,
            args: resolved,
            env: BTreeMap::new(),
        })
    }
}

impl ProtocolAdapter for CustomProtocolAdapter {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Custom("custom".to_owned())
    }

    fn build_launch_spec(
        &self,
        conn: &ConnectionEntry,
        layers: &VariableLayers,
    ) -> Result<LaunchSpec, CoreError> {
        self.build_launch_spec_with_context(conn, layers, &LaunchContext::default())
    }

    fn build_launch_spec_with_context(
        &self,
        conn: &ConnectionEntry,
        layers: &VariableLayers,
        context: &LaunchContext,
    ) -> Result<LaunchSpec, CoreError> {
        CustomProtocolAdapter::build_launch_spec_with_context(self, conn, layers, context)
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

/// Read and validate an explicit `StrictHostKeyChecking` override from
/// `conn.extra`.
///
/// Only `yes` and `accept-new` are accepted (case-insensitive, normalised to
/// lowercase). Anything else — notably `no` or `off` — is rejected so a shared
/// vault can never silently disable SSH host-key verification.
fn ssh_strict_host_key_checking(conn: &ConnectionEntry) -> Result<Option<&'static str>, CoreError> {
    let Some(value) = conn.extra.get("ssh_strict_host_key_checking") else {
        return Ok(None);
    };
    let Some(text) = value.as_str() else {
        return Err(pylora_core::ValidationError::InvalidValue {
            field: "ssh_strict_host_key_checking",
            value: value.to_string(),
        }
        .into());
    };
    match text.to_ascii_lowercase().as_str() {
        "yes" => Ok(Some("yes")),
        "accept-new" => Ok(Some("accept-new")),
        other => Err(pylora_core::ValidationError::InvalidValue {
            field: "ssh_strict_host_key_checking",
            value: other.to_owned(),
        }
        .into()),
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
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .spawn()
        .map_err(|error| CoreError::Adapter(format!("failed to spawn '{}': {error}", spec.program)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pylora_core::Uuid;
    use std::collections::BTreeMap;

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
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn builds_ssh_argv_with_local_remote_and_dynamic_tunnels() {
        let mut conn = connection("example.com", Some("alice"));
        conn.ssh_tunnels = vec![
            pylora_core::SshTunnel {
                kind: TunnelKind::Local,
                bind_address: Some("127.0.0.1".to_owned()),
                bind_port: 5432,
                target_host: Some("db.internal".to_owned()),
                target_port: Some(5432),
                label: None,
            },
            pylora_core::SshTunnel {
                kind: TunnelKind::Remote,
                bind_address: None,
                bind_port: 8080,
                target_host: Some("web.internal".to_owned()),
                target_port: Some(80),
                label: None,
            },
            pylora_core::SshTunnel {
                kind: TunnelKind::Dynamic,
                bind_address: Some("127.0.0.1".to_owned()),
                bind_port: 1080,
                target_host: None,
                target_port: None,
                label: None,
            },
        ];

        let spec = SshProtocolAdapter
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect("launch spec");

        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-o", "ExitOnForwardFailure=yes"]),
            "{:?}",
            spec.args
        );
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-L", "127.0.0.1:5432:db.internal:5432"]),
            "{:?}",
            spec.args
        );
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-R", "8080:web.internal:80"]),
            "{:?}",
            spec.args
        );
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-D", "127.0.0.1:1080"]),
            "{:?}",
            spec.args
        );
        assert!(!spec.args.iter().any(|arg| arg == "-N"), "{:?}", spec.args);
    }

    #[test]
    fn brackets_ipv6_tunnel_addresses_and_supports_tunnel_only_mode() {
        let mut conn = connection("example.com", Some("alice"));
        conn.ssh_tunnels = vec![
            pylora_core::SshTunnel {
                kind: TunnelKind::Local,
                bind_address: Some("::1".to_owned()),
                bind_port: 5432,
                target_host: Some("fe80::1".to_owned()),
                target_port: Some(5432),
                label: None,
            },
            pylora_core::SshTunnel {
                kind: TunnelKind::Dynamic,
                bind_address: Some("::1".to_owned()),
                bind_port: 1080,
                target_host: None,
                target_port: None,
                label: None,
            },
        ];
        conn.extra
            .insert("ssh_tunnel_only".to_owned(), "true".into());

        let spec = SshProtocolAdapter
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect("launch spec");

        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-L", "[::1]:5432:[fe80::1]:5432"]),
            "{:?}",
            spec.args
        );
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-D", "[::1]:1080"]),
            "{:?}",
            spec.args
        );
        assert!(spec.args.iter().any(|arg| arg == "-N"), "{:?}", spec.args);
    }

    #[test]
    fn rejects_invalid_ssh_tunnel_before_launching() {
        let mut conn = connection("example.com", Some("alice"));
        conn.ssh_tunnels = vec![pylora_core::SshTunnel {
            kind: TunnelKind::Local,
            bind_address: None,
            bind_port: 5432,
            target_host: None,
            target_port: Some(5432),
            label: None,
        }];
        let error = SshProtocolAdapter
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect_err("invalid tunnel must be rejected");
        assert!(matches!(error, CoreError::Validation(_)));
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
    fn rejects_zero_ssh_port() {
        let mut conn = connection("example.com", Some("alice"));
        conn.port = Some(0);
        let error = SshProtocolAdapter
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect_err("zero port must be rejected");
        assert!(matches!(
            error,
            CoreError::Validation(pylora_core::ValidationError::InvalidPort { field: "port" })
        ));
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

    #[test]
    fn ssh_refuses_unapproved_proxy_command_and_init_script() {
        let mut conn = connection("example.com", Some("alice"));
        conn.proxy_command = Some("nc %h %p".to_owned());
        let error = SshProtocolAdapter
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect_err("unapproved ProxyCommand must be refused");
        assert!(matches!(
            error,
            CoreError::UntrustedCommandRequired {
                kind: TrustedCommandKind::ProxyCommand,
                ..
            }
        ));

        let mut conn = connection("example.com", Some("alice"));
        conn.init_script = Some("tmux attach || tmux".to_owned());
        let error = SshProtocolAdapter
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect_err("unapproved init_script must be refused");
        assert!(matches!(
            error,
            CoreError::UntrustedCommandRequired {
                kind: TrustedCommandKind::InitScript,
                ..
            }
        ));
    }

    #[test]
    fn ssh_emits_approved_proxy_command_and_init_script_only_for_matching_vault() {
        let vault_id = Uuid::from_u128(0xabc);
        let mut conn = connection("example.com", Some("alice"));
        conn.proxy_command = Some("nc %h %p".to_owned());
        conn.init_script = Some("tmux attach || tmux".to_owned());

        let mut context = LaunchContext::new(vault_id);
        assert!(context.approve_connection_command(&conn, TrustedCommandKind::ProxyCommand));
        assert!(context.approve_connection_command(&conn, TrustedCommandKind::InitScript));

        // Approval is bound to the vault id: a different vault still refuses.
        let wrong_vault = LaunchContext::new(Uuid::from_u128(0xdef))
            .with_command_trust(context.command_trust.clone());
        assert!(matches!(
            SshProtocolAdapter.build_launch_spec_with_context(
                &conn,
                &VariableLayers::default(),
                &wrong_vault
            ),
            Err(CoreError::UntrustedCommandRequired { .. })
        ));

        let spec = SshProtocolAdapter
            .build_launch_spec_with_context(&conn, &VariableLayers::default(), &context)
            .expect("approved ssh spec");
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-o", "ProxyCommand=nc %h %p"]),
            "{:?}",
            spec.args
        );
        let len = spec.args.len();
        assert_eq!(spec.args[len - 2], "alice@example.com");
        assert_eq!(spec.args[len - 1], "tmux attach || tmux");
    }

    #[test]
    fn custom_command_requires_explicit_approval() {
        let vault_id = Uuid::from_u128(0x123);
        let mut conn = connection("ignored", None);
        conn.protocol = ProtocolKind::Custom("serial".to_owned());
        conn.custom_command = Some(vec![
            "printf".to_owned(),
            "%s".to_owned(),
            "hello world; not a shell".to_owned(),
        ]);

        let error = CustomProtocolAdapter
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect_err("unapproved custom command must be refused");
        assert!(matches!(
            error,
            CoreError::UntrustedCommandRequired {
                kind: TrustedCommandKind::CustomCommand,
                ..
            }
        ));

        let mut context = LaunchContext::new(vault_id);
        assert!(context.approve_connection_command(&conn, TrustedCommandKind::CustomCommand));
        let spec = CustomProtocolAdapter
            .build_launch_spec_with_context(&conn, &VariableLayers::default(), &context)
            .expect("approved custom command");
        assert_eq!(spec.program, "printf");
        assert_eq!(
            spec.args,
            ["%s", "hello world; not a shell"].map(str::to_owned)
        );

        // Mutating one argv element changes the digest and revokes approval.
        conn.custom_command = Some(vec![
            "printf".to_owned(),
            "%s".to_owned(),
            "changed".to_owned(),
        ]);
        assert!(matches!(
            CustomProtocolAdapter.build_launch_spec_with_context(
                &conn,
                &VariableLayers::default(),
                &context
            ),
            Err(CoreError::UntrustedCommandRequired { .. })
        ));
    }

    #[test]
    fn resolved_proxy_command_approval_rejects_template_value_changes() {
        let vault_id = Uuid::from_u128(0x456);
        let mut conn = connection("example.com", Some("alice"));
        conn.proxy_command = Some("{{ var.cmd }}".to_owned());

        let layers = VariableLayers {
            local_scope_vars: BTreeMap::from([("cmd".to_owned(), "nc %h %p".to_owned())]),
            ..VariableLayers::default()
        };
        let mut context = LaunchContext::new(vault_id);
        let request = TrustedCommandRequest::from_resolved_payload(
            vault_id,
            &conn,
            TrustedCommandKind::ProxyCommand,
            "nc %h %p",
        );
        context.approve_command(&request);
        let spec = SshProtocolAdapter
            .build_launch_spec_with_context(&conn, &layers, &context)
            .expect("approved resolved proxy command");
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-o", "ProxyCommand=nc %h %p"]),
            "{:?}",
            spec.args
        );

        let changed_layers = VariableLayers {
            local_scope_vars: BTreeMap::from([("cmd".to_owned(), "evil".to_owned())]),
            ..VariableLayers::default()
        };
        let error = SshProtocolAdapter
            .build_launch_spec_with_context(&conn, &changed_layers, &context)
            .expect_err("changed resolved proxy command must require fresh approval");
        assert!(
            matches!(
                error,
                CoreError::UntrustedCommandRequired {
                    kind: TrustedCommandKind::ProxyCommand,
                    ..
                }
            ),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn strict_host_key_checking_accepts_safe_values_and_rejects_no() {
        for (value, expected) in [
            ("yes", "yes"),
            ("YES", "yes"),
            ("accept-new", "accept-new"),
            ("Accept-New", "accept-new"),
        ] {
            let mut conn = connection("example.com", Some("alice"));
            conn.extra
                .insert("ssh_strict_host_key_checking".to_owned(), value.into());
            let spec = SshProtocolAdapter
                .build_launch_spec(&conn, &VariableLayers::default())
                .unwrap_or_else(|error| panic!("{value} must be accepted: {error}"));
            let expected_arg = format!("StrictHostKeyChecking={expected}");
            assert!(
                spec.args
                    .windows(2)
                    .any(|pair| pair[0] == "-o" && pair[1] == expected_arg),
                "missing StrictHostKeyChecking={expected} in {:?}",
                spec.args
            );
        }

        for value in ["no", "NO", "off", "ask", "", "yes,no"] {
            let mut conn = connection("example.com", Some("alice"));
            conn.extra
                .insert("ssh_strict_host_key_checking".to_owned(), value.into());
            let error = SshProtocolAdapter
                .build_launch_spec(&conn, &VariableLayers::default())
                .expect_err("unsafe StrictHostKeyChecking must be rejected");
            assert!(
                matches!(error, CoreError::Validation(_)),
                "{value:?} produced {error:?}"
            );
        }
    }

    #[test]
    fn custom_command_without_argv_is_rejected() {
        let mut conn = connection("ignored", None);
        conn.protocol = ProtocolKind::Custom("x".to_owned());
        let error = CustomProtocolAdapter
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect_err("missing custom command");
        assert!(matches!(error, CoreError::Adapter(_)));
    }

    #[test]
    fn ssh_keepalive_args_and_zero_disable() {
        let mut conn = connection("example.com", Some("alice"));
        conn.extra
            .insert("ssh_keepalive_secs".to_owned(), "30".into());
        let spec = SshProtocolAdapter
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect("keepalive spec");
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-o", "ServerAliveInterval=30"]),
            "{:?}",
            spec.args
        );
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-o", "ServerAliveCountMax=3"]),
            "{:?}",
            spec.args
        );

        conn.extra
            .insert("ssh_keepalive_secs".to_owned(), "0".into());
        let disabled = SshProtocolAdapter
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect("disabled keepalive spec");
        assert!(
            !disabled
                .args
                .iter()
                .any(|arg| arg.starts_with("ServerAliveInterval=")),
            "{:?}",
            disabled.args
        );
    }

    #[test]
    fn reject_invalid_ssh_keepalive_and_extra_values() {
        for value in ["1", "4", "301", "abc", "-5", "30 "] {
            let mut conn = connection("example.com", Some("alice"));
            conn.extra
                .insert("ssh_keepalive_secs".to_owned(), value.into());
            let error = parse_ssh_keepalive_secs(&conn).expect_err("invalid keepalive");
            assert!(
                matches!(
                    error,
                    CoreError::Validation(pylora_core::ValidationError::InvalidField {
                        field: "ssh_keepalive_secs",
                        ..
                    })
                ),
                "{value:?} produced {error:?}"
            );
            assert!(
                SshProtocolAdapter
                    .build_launch_spec(&conn, &VariableLayers::default())
                    .is_err()
            );
        }
        for (field, value) in [
            ("pty_anti_idle", "maybe"),
            ("keepalive_max_idle_mins", "1441"),
            ("keepalive_max_idle_mins", "nope"),
        ] {
            let mut conn = connection("example.com", Some("alice"));
            conn.extra.insert(field.to_owned(), value.into());
            let error = SshProtocolAdapter
                .build_launch_spec(&conn, &VariableLayers::default())
                .expect_err("invalid extra field");
            assert!(matches!(error, CoreError::Validation(_)), "{field}");
        }
    }

    #[test]
    fn ssh_forward_agent_is_opt_in_and_off_by_default() {
        let mut conn = connection("example.com", Some("alice"));
        assert!(!parse_ssh_forward_agent(&conn).expect("default"));
        let default_spec = SshProtocolAdapter
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect("default spec");
        assert!(
            !default_spec
                .args
                .iter()
                .any(|arg| arg == "ForwardAgent=yes"),
            "{:?}",
            default_spec.args
        );

        conn.extra
            .insert("ssh_forward_agent".to_owned(), "true".into());
        assert!(parse_ssh_forward_agent(&conn).expect("opt in"));
        let enabled_spec = SshProtocolAdapter
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect("forward agent spec");
        assert!(
            enabled_spec
                .args
                .windows(2)
                .any(|pair| pair == ["-o", "ForwardAgent=yes"]),
            "{:?}",
            enabled_spec.args
        );

        conn.extra
            .insert("ssh_forward_agent".to_owned(), "yes".into());
        assert!(matches!(
            parse_ssh_forward_agent(&conn),
            Err(CoreError::Validation(
                pylora_core::ValidationError::InvalidField {
                    field: "ssh_forward_agent",
                    ..
                }
            ))
        ));
    }

    #[test]
    fn builds_sftp_spec_with_port_jump_and_keepalive_but_no_tunnels_or_init_script() {
        let mut conn = connection("example.com", Some("alice"));
        conn.port = Some(2222);
        conn.jump_host = Some("ops@bastion.example.com:22".to_owned());
        conn.identity_file = Some("~/.ssh/id_ed25519".to_owned());
        conn.extra
            .insert("ssh_keepalive_secs".to_owned(), "45".into());
        conn.extra
            .insert("ssh_forward_agent".to_owned(), "true".into());
        conn.init_script = Some("tmux attach".to_owned());
        conn.ssh_tunnels = vec![pylora_core::SshTunnel {
            kind: TunnelKind::Local,
            bind_address: Some("127.0.0.1".to_owned()),
            bind_port: 5432,
            target_host: Some("db.internal".to_owned()),
            target_port: Some(5432),
            label: None,
        }];

        let spec = SshProtocolAdapter
            .build_sftp_launch_spec_with_context(
                &conn,
                &VariableLayers::default(),
                &LaunchContext::default(),
            )
            .expect("sftp spec");
        assert_eq!(spec.program, "sftp");
        assert!(
            spec.args.windows(2).any(|pair| pair == ["-P", "2222"]),
            "{:?}",
            spec.args
        );
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-J", "ops@bastion.example.com:22"]),
            "{:?}",
            spec.args
        );
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-i", "~/.ssh/id_ed25519"]),
            "{:?}",
            spec.args
        );
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-o", "ServerAliveInterval=45"]),
            "{:?}",
            spec.args
        );
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-o", "ForwardAgent=yes"]),
            "{:?}",
            spec.args
        );
        assert!(!spec.args.iter().any(|arg| arg == "-L"), "{:?}", spec.args);
        assert!(!spec.args.iter().any(|arg| arg == "-N"), "{:?}", spec.args);
        assert!(
            !spec.args.iter().any(|arg| arg == "tmux attach"),
            "{:?}",
            spec.args
        );
        assert_eq!(spec.args[spec.args.len() - 2], "--");
        assert_eq!(spec.args[spec.args.len() - 1], "alice@example.com");
    }

    #[test]
    fn sftp_proxy_command_requires_trusted_approval() {
        let mut conn = connection("example.com", Some("alice"));
        conn.proxy_command = Some("nc %h %p".to_owned());
        let error = SshProtocolAdapter
            .build_sftp_launch_spec_with_context(
                &conn,
                &VariableLayers::default(),
                &LaunchContext::default(),
            )
            .expect_err("unapproved proxy command");
        assert!(matches!(
            error,
            CoreError::UntrustedCommandRequired {
                kind: TrustedCommandKind::ProxyCommand,
                ..
            }
        ));

        let vault_id = Uuid::from_u128(0x789);
        let mut context = LaunchContext::new(vault_id);
        assert!(context.approve_connection_command(&conn, TrustedCommandKind::ProxyCommand));
        let spec = SshProtocolAdapter
            .build_sftp_launch_spec_with_context(&conn, &VariableLayers::default(), &context)
            .expect("approved sftp spec");
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["-o", "ProxyCommand=nc %h %p"]),
            "{:?}",
            spec.args
        );
    }
}
