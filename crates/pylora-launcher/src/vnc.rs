//! TigerVNC-compatible (`vncviewer`) protocol adapter.
//!
//! The endpoint is validated and passed after a `--` option terminator so a
//! hostile host can never be read as a viewer flag. The VNC password is
//! prompted for or handed over through a `0600` file, never through `argv`.

use std::path::PathBuf;

use pylora_core::{
    ConnectionEntry, CoreError, LaunchSpec, ProtocolAdapter, ProtocolKind, VariableLayers,
    resolve_template, validate_hostname,
};

/// Port used by VNC when the connection does not override it.
pub const DEFAULT_VNC_PORT: u16 = 5900;

/// Default TigerVNC viewer binary name.
const DEFAULT_BINARY: &str = "vncviewer";

#[cfg(target_os = "windows")]
const DETECT_CANDIDATES: &[&str] = &["vncviewer.exe", "tvnviewer.exe"];
#[cfg(not(target_os = "windows"))]
const DETECT_CANDIDATES: &[&str] = &["vncviewer"];

/// TigerVNC adapter: validates the resolved target, then builds the viewer argv.
#[derive(Debug, Clone)]
pub struct VncProtocolAdapter {
    binary: String,
}

impl Default for VncProtocolAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl VncProtocolAdapter {
    /// Use `vncviewer` from `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: DEFAULT_BINARY.to_owned(),
        }
    }

    /// Auto-detect an installed VNC viewer, falling back to `vncviewer`.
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

    /// Use a specific VNC viewer binary (alternate client, tests).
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

impl ProtocolAdapter for VncProtocolAdapter {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Vnc
    }

    fn build_launch_spec(
        &self,
        conn: &ConnectionEntry,
        layers: &VariableLayers,
    ) -> Result<LaunchSpec, CoreError> {
        let host = resolve_template(&conn.host, layers)?;
        validate_hostname(&host)?;

        let port = conn.port.unwrap_or(DEFAULT_VNC_PORT);
        if port == 0 {
            return Err(pylora_core::ValidationError::InvalidPort { field: "port" }.into());
        }

        // Only certificate-authenticated security types are ever offered:
        // `TLSVnc`/`TLSPlain` use anonymous DH and are unauthenticated, and
        // a shared vault must never be able to opt back into them.
        let mut args = vec!["-SecurityTypes".to_owned(), "X509Vnc,X509Plain".to_owned()];
        args.push("--".to_owned());
        args.push(format!("{host}:{port}"));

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
                "pylora-vnc-detect-{}-{nanos}-{}",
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

    fn connection(host: &str, port: Option<u16>) -> ConnectionEntry {
        ConnectionEntry {
            id: Uuid::nil(),
            name: "vnc-test".to_owned(),
            folder_id: None,
            protocol: ProtocolKind::Vnc,
            host: host.to_owned(),
            port,
            username: None,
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
    fn builds_vncviewer_argv_with_option_terminator() {
        let spec = VncProtocolAdapter::default()
            .build_launch_spec(&connection("example.com", None), &VariableLayers::default())
            .expect("launch spec");

        assert_eq!(spec.program, "vncviewer");
        assert_eq!(
            spec.args,
            [
                "-SecurityTypes",
                "X509Vnc,X509Plain",
                "--",
                "example.com:5900"
            ]
            .map(str::to_owned)
        );
        assert!(spec.env.is_empty());
        assert_eq!(VncProtocolAdapter::default().protocol(), ProtocolKind::Vnc);
    }

    #[test]
    fn honours_explicit_port_and_template_host() {
        let layers = VariableLayers {
            shared_defaults: BTreeMap::from([("host".to_owned(), "10.0.0.5".to_owned())]),
            ..VariableLayers::default()
        };
        let spec = VncProtocolAdapter::with_binary("/opt/vnc/bin/vncviewer")
            .build_launch_spec(&connection("{{ host }}", Some(5907)), &layers)
            .expect("launch spec");

        assert_eq!(spec.program, "/opt/vnc/bin/vncviewer");
        assert_eq!(
            spec.args,
            ["-SecurityTypes", "X509Vnc,X509Plain", "--", "10.0.0.5:5907"].map(str::to_owned)
        );
        assert_eq!(DEFAULT_VNC_PORT, 5900);
    }

    #[test]
    fn rejects_zero_port() {
        let error = VncProtocolAdapter::default()
            .build_launch_spec(
                &connection("example.com", Some(0)),
                &VariableLayers::default(),
            )
            .expect_err("zero port must be rejected");
        assert!(matches!(
            error,
            CoreError::Validation(ValidationError::InvalidPort { field: "port" })
        ));
    }

    #[test]
    fn shared_vault_cannot_reenable_unauthenticated_security_types() {
        let mut conn = connection("example.com", None);
        conn.extra
            .insert("vnc_allow_legacy_auth".to_owned(), "true".into());
        let spec = VncProtocolAdapter::default()
            .build_launch_spec(&conn, &VariableLayers::default())
            .expect("launch spec");
        assert_eq!(
            spec.args,
            [
                "-SecurityTypes",
                "X509Vnc,X509Plain",
                "--",
                "example.com:5900"
            ]
            .map(str::to_owned)
        );
        assert!(
            !spec
                .args
                .iter()
                .any(|arg| arg.contains("TLSVnc") || arg.contains("TLSPlain"))
        );
    }

    #[test]
    fn detect_in_dirs_finds_executable_candidate() {
        let dir = TempDir::new();
        create_executable(&dir.0.join("vncviewer"));

        let found =
            VncProtocolAdapter::detect_in_dirs(&["vncviewer"], std::slice::from_ref(&dir.0));

        assert_eq!(
            found,
            Some(dir.0.join("vncviewer").to_string_lossy().into_owned())
        );
    }

    #[cfg(unix)]
    #[test]
    fn detect_in_dirs_skips_non_executable_files_on_unix() {
        let dir = TempDir::new();
        let path = dir.0.join("vncviewer");
        fs::write(&path, b"").expect("create non-executable");
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
                .expect("chmod non-executable");
        }

        assert_eq!(
            VncProtocolAdapter::detect_in_dirs(&["vncviewer"], std::slice::from_ref(&dir.0)),
            None
        );
    }

    #[test]
    fn rejects_option_injection_in_host() {
        let error = VncProtocolAdapter::default()
            .build_launch_spec(
                &connection("-passwd=evil", None),
                &VariableLayers::default(),
            )
            .expect_err("host must be rejected");
        assert!(matches!(
            error,
            CoreError::Validation(ValidationError::LeadingDash { field: "host" })
        ));

        let error = VncProtocolAdapter::default()
            .build_launch_spec(
                &connection("example.com;rm -rf /", None),
                &VariableLayers::default(),
            )
            .expect_err("metacharacters must be rejected");
        assert!(matches!(
            error,
            CoreError::Validation(
                ValidationError::ShellMetacharacter { field: "host", .. }
                    | ValidationError::Whitespace { field: "host" }
            )
        ));
    }
}
