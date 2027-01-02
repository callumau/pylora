//! Native RDP protocol adapters: FreeRDP (`xfreerdp3`), Windows `mstsc`, and
//! Remmina.
//!
//! Hostnames, usernames and ports are validated before they become options, and
//! every client is invoked with an argv array only. Passwords never appear in
//! `argv`: clients prompt for them (or read an OS-credential handoff) after
//! launch.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use pylora_core::{
    ConnectionEntry, CoreError, LaunchSpec, ProtocolAdapter, ProtocolKind, RdpClientKind,
    ValidationError, VariableLayers, resolve_template, validate_hostname, validate_username,
};

/// Port used by RDP when the connection does not override it.
pub const DEFAULT_RDP_PORT: u16 = 3389;

/// Default FreeRDP binary name.
const DEFAULT_BINARY: &str = "xfreerdp3";

/// Default `mstsc` binary name.
const MSTSC_BINARY: &str = "mstsc.exe";

/// Default Remmina binary name.
const REMMINA_BINARY: &str = "remmina";

#[cfg(target_os = "macos")]
const DETECT_CANDIDATES: &[&str] = &["sdl-freerdp3", "xfreerdp3", "xfreerdp"];
#[cfg(target_os = "windows")]
const DETECT_CANDIDATES: &[&str] = &["wfreerdp.exe", "xfreerdp3.exe", "xfreerdp.exe"];
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
const DETECT_CANDIDATES: &[&str] = &["xfreerdp3", "sdl-freerdp3", "xfreerdp"];

const MSTSC_CANDIDATES: &[&str] = &["mstsc.exe", "mstsc"];
const REMMINA_CANDIDATES: &[&str] = &["remmina"];

/// A resolved concrete RDP client binary.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SelectedClient {
    FreeRdp(String),
    Mstsc(String),
    Remmina(String),
}

/// Search directories for client binaries: `PATH` plus common macOS prefixes.
fn search_dirs() -> Vec<PathBuf> {
    let dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect())
        .unwrap_or_default();
    #[cfg(target_os = "macos")]
    {
        let mut dirs = dirs;
        dirs.extend([
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/opt/X11/bin"),
        ]);
        return dirs;
    }
    #[cfg(not(target_os = "macos"))]
    {
        dirs
    }
}

fn is_executable_file(path: &std::path::Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return false;
        }
    }
    true
}

fn candidates_for(kind: RdpClientKind) -> &'static [&'static str] {
    match kind {
        RdpClientKind::FreeRdp | RdpClientKind::Auto => DETECT_CANDIDATES,
        RdpClientKind::Mstsc => MSTSC_CANDIDATES,
        RdpClientKind::Remmina => REMMINA_CANDIDATES,
        RdpClientKind::WindowsApp => &[],
    }
}

/// Detect installed RDP clients in `PATH` (and common macOS prefixes).
///
/// Only supported native clients with an executable binary are returned;
/// `WindowsApp` is not a CLI binary and is never detected here.
#[must_use]
pub fn detect_rdp_clients() -> Vec<RdpClientKind> {
    detect_rdp_clients_in(&search_dirs())
}

/// Detect installed RDP clients inside explicit search directories.
#[must_use]
pub fn detect_rdp_clients_in(dirs: &[PathBuf]) -> Vec<RdpClientKind> {
    let mut detected = Vec::new();
    for kind in [
        RdpClientKind::FreeRdp,
        RdpClientKind::Mstsc,
        RdpClientKind::Remmina,
    ] {
        if find_client_binary(kind, dirs).is_some() {
            detected.push(kind);
        }
    }
    detected
}

/// Find the first executable candidate for `kind` across `dirs`, preferring
/// earlier candidate names across all directories.
fn find_client_binary(kind: RdpClientKind, dirs: &[PathBuf]) -> Option<String> {
    find_first_in_dirs(candidates_for(kind), dirs)
}

fn find_first_in_dirs(candidates: &[&str], dirs: &[PathBuf]) -> Option<String> {
    for candidate in candidates {
        for dir in dirs {
            let path = dir.join(candidate);
            if is_executable_file(&path) {
                return Some(path.to_string_lossy().into_owned());
            }
        }
    }
    None
}

/// Platform preference order for `RdpClientKind::Auto`.
fn auto_preference() -> &'static [RdpClientKind] {
    #[cfg(target_os = "windows")]
    {
        &[RdpClientKind::Mstsc, RdpClientKind::FreeRdp]
    }
    #[cfg(target_os = "macos")]
    {
        &[RdpClientKind::FreeRdp]
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        &[RdpClientKind::FreeRdp, RdpClientKind::Remmina]
    }
}

/// FreeRDP adapter: validates the resolved target, then builds the client argv.
#[derive(Debug, Clone)]
pub struct RdpProtocolAdapter {
    binary: String,
}

impl Default for RdpProtocolAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl RdpProtocolAdapter {
    /// Use `xfreerdp3` from `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: DEFAULT_BINARY.to_owned(),
        }
    }

    /// Auto-detect an installed FreeRDP client, falling back to `xfreerdp3`.
    #[must_use]
    pub fn detect() -> Self {
        match Self::detect_in_dirs(DETECT_CANDIDATES, &search_dirs()) {
            Some(found) => Self::with_binary(found),
            None => Self::new(),
        }
    }

    /// Search `dirs` for the first candidate executable, preferring earlier
    /// candidate names across all directories.
    fn detect_in_dirs(candidates: &[&str], dirs: &[PathBuf]) -> Option<String> {
        find_first_in_dirs(candidates, dirs)
    }

    /// Use a specific RDP client binary (alternate FreeRDP major version, tests).
    #[must_use]
    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    /// Binary this adapter launches by default (FreeRDP mode).
    #[must_use]
    pub fn binary(&self) -> &str {
        &self.binary
    }

    /// Resolve `RdpClientKind::Auto` against `dirs` using platform preference.
    fn resolve_auto_in_dirs(&self, dirs: &[PathBuf]) -> SelectedClient {
        for &kind in auto_preference() {
            if let Some(binary) = find_client_binary(kind, dirs) {
                return match kind {
                    RdpClientKind::Mstsc => SelectedClient::Mstsc(binary),
                    RdpClientKind::Remmina => SelectedClient::Remmina(binary),
                    _ => SelectedClient::FreeRdp(binary),
                };
            }
        }
        #[cfg(target_os = "windows")]
        {
            SelectedClient::Mstsc(MSTSC_BINARY.to_owned())
        }
        #[cfg(not(target_os = "windows"))]
        {
            SelectedClient::FreeRdp(self.binary.clone())
        }
    }
}

/// Build the FreeRDP argv array.
fn build_free_rdp_spec(
    program: String,
    host: &str,
    username: Option<&str>,
    port: u16,
) -> LaunchSpec {
    let mut args = vec![format!("/v:{host}:{port}")];
    if let Some(user) = username {
        // Username is not a secret; any password is prompted for, never
        // passed as `/p:`.
        args.push(format!("/u:{user}"));
    }
    // Certificate verification is never downgraded to TOFU on the say-so
    // of an untrusted shared vault.
    args.push("/cert:verify".to_owned());
    args.push("+dynamic-resolution".to_owned());

    LaunchSpec {
        program,
        args,
        env: BTreeMap::new(),
    }
}

/// Build the `mstsc.exe` argv array. The port is included only when set.
fn build_mstsc_spec(
    program: String,
    host: &str,
    explicit_port: Option<u16>,
    port: u16,
) -> LaunchSpec {
    let target = if explicit_port.is_some() {
        format!("{host}:{port}")
    } else {
        host.to_owned()
    };
    LaunchSpec {
        program,
        args: vec![format!("/v:{target}")],
        env: BTreeMap::new(),
    }
}

/// Percent-encode one URI component so a validated username/host can never
/// inject URI delimiters into a Remmina connection string.
fn percent_encode_uri_component(value: &str) -> String {
    use std::fmt::Write as _;

    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(&mut encoded, "%{byte:02X}");
        }
    }
    encoded
}

/// Build the Remmina argv array using a connection URI (no secrets in argv).
fn build_remmina_spec(
    program: String,
    host: &str,
    username: Option<&str>,
    port: u16,
) -> LaunchSpec {
    let host_part = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let user_part = username
        .map(|user| format!("{}@", percent_encode_uri_component(user)))
        .unwrap_or_default();
    LaunchSpec {
        program,
        args: vec![
            "-c".to_owned(),
            format!("rdp://{user_part}{host_part}:{port}"),
        ],
        env: BTreeMap::new(),
    }
}

/// Whether `spec` targets a FreeRDP client that understands `--from-stdin`.
///
/// Native clients such as Windows `mstsc` and Remmina take their credentials
/// through their own UI/credential stores and must never receive FreeRDP's
/// `/from-stdin` flag or a piped stdin password.
#[must_use]
pub fn is_freerdp_spec(spec: &LaunchSpec) -> bool {
    let program = Path::new(&spec.program);
    let name = program
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(&spec.program)
        .to_ascii_lowercase();
    name.contains("freerdp")
}

impl ProtocolAdapter for RdpProtocolAdapter {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Rdp
    }

    fn build_launch_spec(
        &self,
        conn: &ConnectionEntry,
        layers: &VariableLayers,
    ) -> Result<LaunchSpec, CoreError> {
        let host = resolve_template(&conn.host, layers)?;
        validate_hostname(&host)?;

        let username = conn
            .username
            .as_deref()
            .map(|template| resolve_template(template, layers))
            .transpose()?;
        if let Some(user) = &username {
            validate_username(user)?;
        }

        let port = conn.port.unwrap_or(DEFAULT_RDP_PORT);
        if port == 0 {
            return Err(ValidationError::InvalidPort { field: "port" }.into());
        }

        let selected = match conn.rdp_client.unwrap_or(RdpClientKind::FreeRdp) {
            RdpClientKind::FreeRdp => SelectedClient::FreeRdp(self.binary.clone()),
            RdpClientKind::Mstsc => SelectedClient::Mstsc(MSTSC_BINARY.to_owned()),
            RdpClientKind::Remmina => SelectedClient::Remmina(REMMINA_BINARY.to_owned()),
            RdpClientKind::Auto => self.resolve_auto_in_dirs(&search_dirs()),
            RdpClientKind::WindowsApp => {
                return Err(CoreError::Adapter(
                    "Windows App RDP client is not supported yet; use FreeRDP, mstsc, Remmina, or Auto"
                        .to_owned(),
                ));
            }
        };

        Ok(match selected {
            SelectedClient::FreeRdp(program) => {
                build_free_rdp_spec(program, &host, username.as_deref(), port)
            }
            SelectedClient::Mstsc(program) => build_mstsc_spec(program, &host, conn.port, port),
            SelectedClient::Remmina(program) => {
                build_remmina_spec(program, &host, username.as_deref(), port)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use pylora_core::Uuid;
    use pylora_core::ValidationError;

    use super::*;

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "pylora-rdp-detect-{}-{nanos}-{}",
                std::process::id(),
                TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn create_executable(path: &std::path::Path) {
        fs::write(path, b"").expect("create executable");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod executable");
        }
    }

    #[test]
    fn detect_in_dirs_prefers_earlier_candidate_across_directories() {
        let first_dir = TempDir::new();
        let second_dir = TempDir::new();
        create_executable(&first_dir.0.join("later"));
        create_executable(&second_dir.0.join("preferred"));

        let found = RdpProtocolAdapter::detect_in_dirs(
            &["preferred", "later"],
            &[first_dir.0.clone(), second_dir.0.clone()],
        );

        assert_eq!(
            found,
            Some(
                second_dir
                    .0
                    .join("preferred")
                    .to_string_lossy()
                    .into_owned()
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn detect_in_dirs_skips_non_executable_files_on_unix() {
        let dir = TempDir::new();
        let path = dir.0.join("not-executable");
        fs::write(&path, b"").expect("create non-executable");
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
                .expect("chmod non-executable");
        }

        assert_eq!(
            RdpProtocolAdapter::detect_in_dirs(&["not-executable"], std::slice::from_ref(&dir.0)),
            None
        );
    }

    #[test]
    fn detect_in_dirs_returns_none_when_no_candidate_exists() {
        let dir = TempDir::new();

        assert_eq!(
            RdpProtocolAdapter::detect_in_dirs(
                &["missing-one", "missing-two"],
                std::slice::from_ref(&dir.0)
            ),
            None
        );
    }

    #[test]
    fn detect_rdp_clients_in_finds_remmina_and_freerdp() {
        let dir = TempDir::new();
        create_executable(&dir.0.join("remmina"));
        create_executable(&dir.0.join(DETECT_CANDIDATES[0]));

        let detected = detect_rdp_clients_in(std::slice::from_ref(&dir.0));
        assert!(detected.contains(&RdpClientKind::Remmina));
        assert!(detected.contains(&RdpClientKind::FreeRdp));
        assert_eq!(detected[0], RdpClientKind::FreeRdp);
    }

    fn connection(host: &str, username: Option<&str>, port: Option<u16>) -> ConnectionEntry {
        ConnectionEntry {
            id: Uuid::nil(),
            name: "rdp-test".to_owned(),
            folder_id: None,
            protocol: ProtocolKind::Rdp,
            host: host.to_owned(),
            port,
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
    fn builds_xfreerdp_argv_without_any_password_option() {
        let spec = RdpProtocolAdapter::default()
            .build_launch_spec(
                &connection("example.com", Some("alice"), Some(3390)),
                &VariableLayers::default(),
            )
            .expect("launch spec");

        assert_eq!(spec.program, "xfreerdp3");
        assert_eq!(
            spec.args,
            [
                "/v:example.com:3390",
                "/u:alice",
                "/cert:verify",
                "+dynamic-resolution",
            ]
            .map(str::to_owned)
        );
        assert!(spec.env.is_empty());
        assert!(!spec.args.iter().any(|arg| arg.starts_with("/p:")));
        assert_eq!(RdpProtocolAdapter::default().protocol(), ProtocolKind::Rdp);
    }

    #[test]
    fn defaults_port_to_3389_and_omits_missing_username() {
        let spec = RdpProtocolAdapter::default()
            .build_launch_spec(
                &connection("example.com", None, None),
                &VariableLayers::default(),
            )
            .expect("launch spec");
        assert_eq!(
            spec.args,
            ["/v:example.com:3389", "/cert:verify", "+dynamic-resolution"].map(str::to_owned)
        );
    }

    #[test]
    fn resolves_templates_for_host_and_username() {
        let layers = VariableLayers {
            shared_defaults: BTreeMap::from([
                ("host".to_owned(), "prod.internal".to_owned()),
                ("user".to_owned(), "deploy".to_owned()),
            ]),
            ..VariableLayers::default()
        };
        let spec = RdpProtocolAdapter::with_binary("xfreerdp")
            .build_launch_spec(&connection("{{ host }}", Some("{{ user }}"), None), &layers)
            .expect("launch spec");

        assert_eq!(spec.program, "xfreerdp");
        assert_eq!(
            spec.args,
            [
                "/v:prod.internal:3389",
                "/u:deploy",
                "/cert:verify",
                "+dynamic-resolution",
            ]
            .map(str::to_owned)
        );
    }

    #[test]
    fn shared_vault_cannot_downgrade_certificate_verification_to_tofu() {
        let mut conn = connection("example.com", Some("alice"), None);
        conn.extra.insert("rdp_cert_tofu".to_owned(), "true".into());
        let spec = RdpProtocolAdapter::default()
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect("launch spec");
        assert!(
            spec.args.iter().any(|arg| arg == "/cert:verify"),
            "{:?}",
            spec.args
        );
        assert!(!spec.args.iter().any(|arg| arg == "/cert:tofu"));
    }

    #[test]
    fn rejects_option_injection_in_host_and_username() {
        let layers = VariableLayers::default();
        let error = RdpProtocolAdapter::default()
            .build_launch_spec(&connection("-v:evil", None, None), &layers)
            .expect_err("host must be rejected");
        assert!(matches!(
            error,
            CoreError::Validation(ValidationError::LeadingDash { field: "host" })
        ));

        let error = RdpProtocolAdapter::default()
            .build_launch_spec(&connection("example.com", Some("-u:root"), None), &layers)
            .expect_err("username must be rejected");
        assert!(matches!(
            error,
            CoreError::Validation(ValidationError::LeadingDash { field: "username" })
        ));
    }

    #[test]
    fn rejects_zero_port() {
        let error = RdpProtocolAdapter::default()
            .build_launch_spec(
                &connection("example.com", None, Some(0)),
                &VariableLayers::default(),
            )
            .expect_err("zero port must be rejected");
        assert!(matches!(
            error,
            CoreError::Validation(ValidationError::InvalidPort { field: "port" })
        ));
    }

    #[test]
    fn builds_mstsc_argv_with_optional_port() {
        let mut conn = connection("example.com", Some("alice"), Some(3390));
        conn.rdp_client = Some(RdpClientKind::Mstsc);
        let spec = RdpProtocolAdapter::default()
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect("mstsc spec");
        assert_eq!(spec.program, "mstsc.exe");
        assert_eq!(spec.args, ["/v:example.com:3390"]);
        assert!(!spec.args.iter().any(|arg| arg.contains("alice")));
        assert!(!spec.args.iter().any(|arg| arg.starts_with("/p:")));

        conn.port = None;
        let spec = RdpProtocolAdapter::default()
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect("mstsc default port spec");
        assert_eq!(spec.args, ["/v:example.com"]);
    }

    #[test]
    fn builds_remmina_connection_uri_without_secrets() {
        let mut conn = connection("example.com", Some("alice"), Some(3390));
        conn.rdp_client = Some(RdpClientKind::Remmina);
        let spec = RdpProtocolAdapter::default()
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect("remmina spec");
        assert_eq!(spec.program, "remmina");
        assert_eq!(spec.args, ["-c", "rdp://alice@example.com:3390"]);
        assert!(!spec.args.iter().any(|arg| arg.starts_with("/p:")));

        // URI delimiter characters in a username are percent-encoded.
        let mut weird = connection("example.com", Some("alice@evil"), Some(3390));
        weird.rdp_client = Some(RdpClientKind::Remmina);
        let spec = RdpProtocolAdapter::default()
            .build_launch_spec(&weird, &VariableLayers::default())
            .expect("remmina encoded spec");
        assert_eq!(spec.args, ["-c", "rdp://alice%40evil@example.com:3390"]);
    }

    #[test]
    fn windows_app_reports_clear_unsupported_error() {
        let mut conn = connection("example.com", None, None);
        conn.rdp_client = Some(RdpClientKind::WindowsApp);
        let error = RdpProtocolAdapter::default()
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect_err("windows app unsupported");
        assert!(matches!(error, CoreError::Adapter(_)));
        assert!(error.to_string().contains("Windows App"));
    }

    #[test]
    fn auto_prefers_installed_freerdp_over_remmina() {
        let dir = TempDir::new();
        create_executable(&dir.0.join("remmina"));
        create_executable(&dir.0.join(DETECT_CANDIDATES[0]));
        let selected =
            RdpProtocolAdapter::default().resolve_auto_in_dirs(std::slice::from_ref(&dir.0));
        assert!(
            matches!(selected, SelectedClient::FreeRdp(_)),
            "{selected:?}"
        );

        let only_remmina = TempDir::new();
        create_executable(&only_remmina.0.join("remmina"));
        let selected = RdpProtocolAdapter::default()
            .resolve_auto_in_dirs(std::slice::from_ref(&only_remmina.0));
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        assert!(
            matches!(selected, SelectedClient::Remmina(_)),
            "{selected:?}"
        );
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        let _ = selected;
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn auto_falls_back_to_freerdp_when_no_client_is_installed() {
        let dir = TempDir::new();
        let selected =
            RdpProtocolAdapter::default().resolve_auto_in_dirs(std::slice::from_ref(&dir.0));
        assert_eq!(selected, SelectedClient::FreeRdp("xfreerdp3".to_owned()));
    }

    #[test]
    fn native_rdp_clients_with_secret_ref_are_not_freerdp_stdin_targets() {
        for kind in [RdpClientKind::Mstsc, RdpClientKind::Remmina] {
            let mut conn = connection("example.com", Some("alice"), Some(3389));
            conn.secret_ref = Some(
                pylora_core::SecretRef::parse("op://Team/Windows/password")
                    .expect("secret reference"),
            );
            conn.rdp_client = Some(kind);
            let spec = RdpProtocolAdapter::default()
                .build_launch_spec(&conn, &VariableLayers::default())
                .expect("native rdp spec");
            assert!(
                !is_freerdp_spec(&spec),
                "{kind:?} must not be treated as FreeRDP: {spec:?}"
            );
            assert!(
                !spec.args.iter().any(|arg| arg == "/from-stdin"),
                "{kind:?} must not get FreeRDP's /from-stdin flag"
            );
        }

        let mut freerdp = connection("example.com", Some("alice"), Some(3389));
        freerdp.secret_ref = Some(
            pylora_core::SecretRef::parse("op://Team/Windows/password").expect("secret reference"),
        );
        freerdp.rdp_client = Some(RdpClientKind::FreeRdp);
        let spec = RdpProtocolAdapter::default()
            .build_launch_spec(&freerdp, &VariableLayers::default())
            .expect("freerdp spec");
        assert!(is_freerdp_spec(&spec));
    }

    #[test]
    fn unbounded_placeholder_is_reported() {
        let error = RdpProtocolAdapter::default()
            .build_launch_spec(
                &connection("{{ host }}", None, None),
                &VariableLayers::default(),
            )
            .expect_err("unresolved variable");
        assert!(matches!(
            error,
            CoreError::Overlay(pylora_core::OverlayError::UnresolvedVariable(name)) if name == "host"
        ));
    }
}
