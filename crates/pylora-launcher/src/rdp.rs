//! FreeRDP (`xfreerdp3`) protocol adapter.
//!
//! Hostnames, usernames and ports are validated before they become options, and
//! the client is invoked with an argv array only. Passwords never appear in
//! `argv`: the RDP client prompts for them (or reads an OS-credential handoff)
//! after launch.

use std::path::PathBuf;

use pylora_core::{
    ConnectionEntry, CoreError, LaunchSpec, ProtocolAdapter, ProtocolKind, VariableLayers,
    resolve_template, validate_hostname, validate_username,
};

/// Port used by RDP when the connection does not override it.
pub const DEFAULT_RDP_PORT: u16 = 3389;

/// Default FreeRDP binary name.
const DEFAULT_BINARY: &str = "xfreerdp3";

#[cfg(target_os = "macos")]
const DETECT_CANDIDATES: &[&str] = &["sdl-freerdp3", "xfreerdp3", "xfreerdp"];
#[cfg(target_os = "windows")]
const DETECT_CANDIDATES: &[&str] = &["wfreerdp.exe", "xfreerdp3.exe", "xfreerdp.exe"];
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
const DETECT_CANDIDATES: &[&str] = &["xfreerdp3", "sdl-freerdp3", "xfreerdp"];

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
        let dirs: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|path| std::env::split_paths(&path).collect())
            .unwrap_or_default();
        #[cfg(target_os = "macos")]
        let dirs: Vec<PathBuf> = dirs
            .into_iter()
            .chain([
                PathBuf::from("/opt/homebrew/bin"),
                PathBuf::from("/usr/local/bin"),
                PathBuf::from("/opt/X11/bin"),
            ])
            .collect();

        match Self::detect_in_dirs(DETECT_CANDIDATES, &dirs) {
            Some(found) => Self::with_binary(found),
            None => Self::new(),
        }
    }

    /// Search `dirs` for the first candidate executable, preferring earlier
    /// candidate names across all directories.
    fn detect_in_dirs(candidates: &[&str], dirs: &[PathBuf]) -> Option<String> {
        for candidate in candidates {
            for dir in dirs {
                let path = dir.join(candidate);
                if !path.is_file() {
                    continue;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let executable = path
                        .metadata()
                        .is_ok_and(|m| m.permissions().mode() & 0o111 != 0);
                    if !executable {
                        continue;
                    }
                }
                return Some(path.to_string_lossy().into_owned());
            }
        }
        None
    }

    /// Use a specific RDP client binary (alternate FreeRDP major version, tests).
    #[must_use]
    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    /// Binary this adapter launches.
    #[must_use]
    pub fn binary(&self) -> &str {
        &self.binary
    }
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

        Ok(LaunchSpec {
            program: self.binary.clone(),
            args,
            env: std::collections::BTreeMap::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use pylora_core::ValidationError;
    use uuid::Uuid;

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
