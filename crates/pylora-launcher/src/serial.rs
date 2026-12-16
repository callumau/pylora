//! Serial/UART device discovery and protocol launch adapter.
//!
//! Discovery only inspects directory entries and metadata (never opens a serial
//! port). The adapter validates every setting and invokes an installed serial
//! terminal client with a strict argv array and explicit option terminators.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pylora_core::{
    ConnectionEntry, CoreError, DeviceDiscovery, DiscoveredDevice, LaunchSpec, ProtocolAdapter,
    ProtocolKind, SerialConfig, SerialFlowControl, SerialParity, VariableLayers, resolve_template,
    validate_serial_config,
};

/// Discovery source name reported on every serial device.
pub const SOURCE: &str = "serial";

/// Serial terminal clients in order of preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialClientKind {
    Tio,
    Picocom,
    Minicom,
    Screen,
    Cu,
}

impl SerialClientKind {
    /// All supported serial clients, most preferred first.
    pub const ALL: [Self; 5] = [
        Self::Tio,
        Self::Picocom,
        Self::Minicom,
        Self::Screen,
        Self::Cu,
    ];

    /// Executable name searched for in `PATH`.
    #[must_use]
    pub fn binary(self) -> &'static str {
        match self {
            Self::Tio => "tio",
            Self::Picocom => "picocom",
            Self::Minicom => "minicom",
            Self::Screen => "screen",
            Self::Cu => "cu",
        }
    }

    /// Map an executable path/name to its client kind.
    #[must_use]
    pub fn from_binary_name(binary: &str) -> Option<Self> {
        let base = binary.rsplit(['/', '\\']).next().unwrap_or(binary);
        let lowered = base.to_ascii_lowercase();
        let stem = lowered.strip_suffix(".exe").unwrap_or(&lowered);
        match stem {
            "tio" => Some(Self::Tio),
            "picocom" => Some(Self::Picocom),
            "minicom" => Some(Self::Minicom),
            "screen" => Some(Self::Screen),
            "cu" => Some(Self::Cu),
            _ => None,
        }
    }

    /// Build the client argv for a validated serial configuration.
    fn build_args(self, config: &SerialConfig) -> Vec<String> {
        let device = config.device.clone();
        let baud = config.baud_rate.to_string();
        let bits = config.data_bits.to_string();
        let stop = config.stop_bits.to_string();
        let parity = config.parity.as_str().to_owned();
        let flow = config.flow_control.as_str().to_owned();

        match self {
            Self::Tio => vec![
                "--baudrate".to_owned(),
                baud,
                "--databits".to_owned(),
                bits,
                "--parity".to_owned(),
                parity,
                "--stopbits".to_owned(),
                stop,
                "--flow".to_owned(),
                flow,
                "--".to_owned(),
                device,
            ],
            Self::Picocom => vec![
                "-b".to_owned(),
                baud,
                "-d".to_owned(),
                bits,
                "-p".to_owned(),
                parity_char(config.parity).to_owned(),
                "-s".to_owned(),
                stop,
                "-f".to_owned(),
                flow_char(config.flow_control).to_owned(),
                "--".to_owned(),
                device,
            ],
            Self::Minicom => {
                let mut args = vec![
                    "-D".to_owned(),
                    device,
                    "-b".to_owned(),
                    baud,
                    data_bits_flag(config.data_bits).to_owned(),
                ];
                if config.flow_control == SerialFlowControl::Software {
                    args.push("-x".to_owned());
                }
                args.push("--".to_owned());
                args
            }
            Self::Screen => vec!["--".to_owned(), device, baud],
            Self::Cu => vec![
                "-l".to_owned(),
                device,
                "-s".to_owned(),
                baud,
                "--parity".to_owned(),
                parity,
                "--stop-bits".to_owned(),
                stop,
                "--flow".to_owned(),
                flow,
                "--".to_owned(),
            ],
        }
    }
}

fn parity_char(parity: SerialParity) -> &'static str {
    match parity {
        SerialParity::None => "n",
        SerialParity::Odd => "o",
        SerialParity::Even => "e",
    }
}

fn flow_char(flow: SerialFlowControl) -> &'static str {
    match flow {
        SerialFlowControl::None => "n",
        SerialFlowControl::Hardware => "h",
        SerialFlowControl::Software => "s",
    }
}

fn data_bits_flag(data_bits: u8) -> &'static str {
    match data_bits {
        5 => "-5",
        6 => "-6",
        7 => "-7",
        _ => "-8",
    }
}

/// Enumerates local serial/UART ports without opening them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialDeviceDiscovery {
    dev_dir: PathBuf,
}

impl Default for SerialDeviceDiscovery {
    fn default() -> Self {
        Self::new()
    }
}

impl SerialDeviceDiscovery {
    /// Discover from the platform's normal device directory (`/dev` on Unix).
    #[must_use]
    pub fn new() -> Self {
        Self {
            dev_dir: default_dev_dir(),
        }
    }

    /// Discover from an explicit `/dev`-like directory (primarily for tests).
    #[must_use]
    pub fn with_dev_dir(dir: impl Into<PathBuf>) -> Self {
        Self {
            dev_dir: dir.into(),
        }
    }

    /// Directory this discovery scans on Unix-like platforms.
    #[must_use]
    pub fn dev_dir(&self) -> &Path {
        &self.dev_dir
    }

    /// Scan `dir` for serial device names and safe metadata.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the directory exists but cannot be
    /// read.
    pub fn discover_in(dir: &Path) -> Result<Vec<DiscoveredDevice>, CoreError> {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(CoreError::Adapter(format!(
                    "failed to read serial device directory '{}': {error}",
                    dir.display()
                )));
            }
        };

        let mut devices = Vec::new();
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if !is_candidate_serial_name(name) {
                continue;
            }
            let path = entry.path();
            if !is_serious_device_metadata(&path) {
                continue;
            }
            let endpoint = path.to_string_lossy().into_owned();
            devices.push(DiscoveredDevice {
                id: format!("{SOURCE}:{endpoint}"),
                label: name.to_owned(),
                protocol: ProtocolKind::Serial,
                endpoint,
                source: SOURCE.to_owned(),
            });
        }
        devices.sort_by(|left, right| left.endpoint.cmp(&right.endpoint));
        Ok(devices)
    }
}

impl DeviceDiscovery for SerialDeviceDiscovery {
    fn name(&self) -> &'static str {
        SOURCE
    }

    fn discover(&self) -> Result<Vec<DiscoveredDevice>, CoreError> {
        if self.dev_dir.as_os_str().is_empty() {
            #[cfg(target_os = "windows")]
            {
                return discover_windows_com_ports();
            }
            #[cfg(not(target_os = "windows"))]
            {
                return Ok(Vec::new());
            }
        }
        Self::discover_in(&self.dev_dir)
    }
}

fn default_dev_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::new()
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/dev")
    }
}

fn is_candidate_serial_name(name: &str) -> bool {
    let unix_like = ["ttyUSB", "ttyACM", "ttyAMA", "rfcomm", "ttyS"]
        .iter()
        .any(|prefix| name.starts_with(prefix) && name.len() > prefix.len());
    let mac = name.starts_with("cu.") && !name.starts_with("cu.Bluetooth");
    let windows_com = name.len() >= 4
        && name.as_bytes()[..3].eq_ignore_ascii_case(b"COM")
        && pylora_core::validate_serial_device(name).is_ok();
    unix_like || mac || windows_com
}

/// Verify a candidate is a readable character device (or regular test fixture)
/// using metadata only, never opening the port.
fn is_serious_device_metadata(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if metadata.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        let file_type = metadata.file_type();
        if !(file_type.is_char_device() || file_type.is_file()) {
            return false;
        }
        if metadata.permissions().mode() & 0o444 == 0 {
            return false;
        }
        true
    }
    #[cfg(not(unix))]
    {
        metadata.is_file()
    }
}

/// Enumerate `COM*` ports from the Windows registry using `reg query` (no FFI).
#[cfg(target_os = "windows")]
fn discover_windows_com_ports() -> Result<Vec<DiscoveredDevice>, CoreError> {
    let output = std::process::Command::new("reg")
        .args(["query", r"HKLM\HARDWARE\DEVICEMAP\SERIALCOMM"])
        .output()
        .map_err(|error| CoreError::Adapter(format!("failed to query serial ports: {error}")))?;
    if !output.status.success() {
        return Ok(Vec::new());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let devices = parse_com_ports(&stdout)
        .into_iter()
        .map(|port| DiscoveredDevice {
            id: format!("{SOURCE}:{port}"),
            label: port.clone(),
            protocol: ProtocolKind::Serial,
            endpoint: port,
            source: SOURCE.to_owned(),
        })
        .collect();
    Ok(devices)
}

/// Parse `reg query` output lines such as `Serial0    REG_SZ    COM3`.
#[cfg(any(target_os = "windows", test))]
fn parse_com_ports(text: &str) -> Vec<String> {
    let mut ports = Vec::new();
    for line in text.lines() {
        let Some(port) = line.split_whitespace().last() else {
            continue;
        };
        if port
            .as_bytes()
            .get(..3)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"COM"))
            && pylora_core::validate_serial_device(port).is_ok()
        {
            ports.push(port.to_owned());
        }
    }
    ports.sort();
    ports.dedup();
    ports
}

fn serial_search_dirs() -> Vec<PathBuf> {
    let dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect())
        .unwrap_or_default();
    #[cfg(target_os = "macos")]
    {
        return dirs
            .into_iter()
            .chain([
                PathBuf::from("/opt/homebrew/bin"),
                PathBuf::from("/usr/local/bin"),
            ])
            .collect();
    }
    #[cfg(not(target_os = "macos"))]
    {
        dirs
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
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

fn find_executable_in_dirs(binary: &str, dirs: &[PathBuf]) -> Option<String> {
    for dir in dirs {
        let candidate = dir.join(binary);
        if is_executable_file(&candidate) {
            return Some(candidate.to_string_lossy().into_owned());
        }
        #[cfg(target_os = "windows")]
        {
            let candidate = dir.join(format!("{binary}.exe"));
            if is_executable_file(&candidate) {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    None
}

/// Detect installed serial terminal clients in preference order.
#[must_use]
pub fn detect_serial_clients() -> Vec<SerialClientKind> {
    detect_serial_clients_in(&serial_search_dirs())
}

/// Detect installed serial terminal clients inside explicit search directories.
#[must_use]
pub fn detect_serial_clients_in(dirs: &[PathBuf]) -> Vec<SerialClientKind> {
    SerialClientKind::ALL
        .into_iter()
        .filter(|kind| find_executable_in_dirs(kind.binary(), dirs).is_some())
        .collect()
}

/// Serial/UART protocol adapter: validates settings, then builds a strict argv
/// launch spec for the preferred installed serial terminal client.
#[derive(Debug, Clone, Default)]
pub struct SerialProtocolAdapter {
    selection: Option<(SerialClientKind, String)>,
}

impl SerialProtocolAdapter {
    /// Auto-detect a serial client at build time.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Alias for [`Self::new`], matching other launchers' `detect` constructors.
    #[must_use]
    pub fn detect() -> Self {
        Self::new()
    }

    /// Use a specific serial client binary path/name.
    ///
    /// The client kind is inferred from the basename (`tio`, `picocom`,
    /// `minicom`, `screen`, `cu`); unknown names default to tty configuration.
    #[must_use]
    pub fn with_binary(binary: impl Into<String>) -> Self {
        let binary = binary.into();
        let kind = SerialClientKind::from_binary_name(&binary).unwrap_or(SerialClientKind::Tio);
        Self {
            selection: Some((kind, binary)),
        }
    }

    /// Use a specific client kind and binary path/name.
    #[must_use]
    pub fn with_client(kind: SerialClientKind, binary: impl Into<String>) -> Self {
        Self {
            selection: Some((kind, binary.into())),
        }
    }

    fn resolve_client_in_dirs(
        &self,
        dirs: &[PathBuf],
    ) -> Result<(SerialClientKind, String), CoreError> {
        if let Some(selection) = &self.selection {
            return Ok(selection.clone());
        }
        for kind in SerialClientKind::ALL {
            if let Some(binary) = find_executable_in_dirs(kind.binary(), dirs) {
                return Ok((kind, binary));
            }
        }
        Err(CoreError::Adapter(
            "no serial terminal client found (install tio, picocom, minicom, screen, or cu)"
                .to_owned(),
        ))
    }
}

impl ProtocolAdapter for SerialProtocolAdapter {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Serial
    }

    fn build_launch_spec(
        &self,
        conn: &ConnectionEntry,
        layers: &VariableLayers,
    ) -> Result<LaunchSpec, CoreError> {
        let serial = conn.serial.as_ref().ok_or_else(|| {
            CoreError::Adapter("serial connection is missing serial configuration".to_owned())
        })?;
        let mut config = serial.clone();
        config.device = resolve_template(&config.device, layers)?;
        validate_serial_config(&config)?;

        let (kind, program) = self.resolve_client_in_dirs(&serial_search_dirs())?;
        Ok(LaunchSpec {
            program,
            args: kind.build_args(&config),
            env: BTreeMap::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use pylora_core::{SerialConfig, ValidationError};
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
                "pylora-serial-test-{}-{nanos}-{}",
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

    fn create_executable(path: &Path) {
        fs::write(path, b"").expect("create executable");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod executable");
        }
    }

    fn connection(config: Option<SerialConfig>) -> ConnectionEntry {
        ConnectionEntry {
            id: Uuid::nil(),
            name: "serial-test".to_owned(),
            folder_id: None,
            protocol: ProtocolKind::Serial,
            host: String::new(),
            port: None,
            username: None,
            secret_ref: None,
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: Vec::new(),
            logging_enabled: false,
            serial: config,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            extra: BTreeMap::new(),
        }
    }

    fn default_serial() -> SerialConfig {
        SerialConfig {
            device: "/dev/ttyUSB0".to_owned(),
            ..SerialConfig::default()
        }
    }

    #[test]
    fn discovers_serial_candidates_from_temp_dev_directory() {
        let temp = TempDir::new();
        for name in [
            "ttyUSB0",
            "ttyACM1",
            "ttyAMA0",
            "rfcomm2",
            "ttyS0",
            "cu.usbserial-1234",
            "cu.Bluetooth-Incoming-Port",
            "tty1",
            "sda",
            "COM3",
        ] {
            fs::write(temp.0.join(name), b"").expect("create device fixture");
        }
        fs::create_dir(temp.0.join("ttyUSB9")).expect("nested dir named like device");

        let discovery = SerialDeviceDiscovery::with_dev_dir(&temp.0);
        assert_eq!(discovery.name(), SOURCE);
        assert_eq!(discovery.dev_dir(), temp.0);
        let devices = discovery.discover().expect("discover serial devices");
        let labels: Vec<&str> = devices.iter().map(|device| device.label.as_str()).collect();
        assert_eq!(
            labels,
            [
                "COM3",
                "cu.usbserial-1234",
                "rfcomm2",
                "ttyACM1",
                "ttyAMA0",
                "ttyS0",
                "ttyUSB0",
            ]
        );
        for device in &devices {
            assert_eq!(device.protocol, ProtocolKind::Serial);
            assert_eq!(device.source, SOURCE);
            assert_eq!(device.id, format!("{SOURCE}:{}", device.endpoint));
            assert!(
                device
                    .endpoint
                    .starts_with(&temp.0.to_string_lossy().into_owned())
            );
        }
    }

    #[test]
    fn missing_dev_directory_is_an_empty_result() {
        let path =
            std::env::temp_dir().join(format!("pylora-serial-missing-{}", Uuid::new_v4().simple()));
        assert_eq!(
            SerialDeviceDiscovery::discover_in(&path).expect("missing dir"),
            Vec::new()
        );
    }

    #[cfg(unix)]
    #[test]
    fn discovery_skips_unreadable_metadata_on_unix() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new();
        let hidden = temp.0.join("ttyUSB1");
        fs::write(&hidden, b"").expect("create fixture");
        fs::set_permissions(&hidden, fs::Permissions::from_mode(0o000)).expect("chmod unreadable");
        create_executable(&temp.0.join("ttyUSB0"));

        let devices = SerialDeviceDiscovery::discover_in(&temp.0).expect("discover");
        let labels: Vec<&str> = devices.iter().map(|device| device.label.as_str()).collect();
        assert_eq!(labels, ["ttyUSB0"]);
    }

    #[test]
    fn parses_windows_registry_serialcomm_output() {
        let output = "\r\nHKEY_LOCAL_MACHINE\\HARDWARE\\DEVICEMAP\\SERIALCOMM\r\n\
                      Serial0    REG_SZ    COM3\r\n\
                      Serial1    REG_SZ    COM12\r\n\
                      Legacy    REG_SZ    \\Device\\Serial0\r\n";
        assert_eq!(parse_com_ports(output), ["COM12", "COM3"]);
    }

    #[test]
    fn detects_serial_clients_in_preference_order() {
        let dir = TempDir::new();
        create_executable(&dir.0.join("screen"));
        create_executable(&dir.0.join("tio"));
        create_executable(&dir.0.join("picocom"));
        assert_eq!(
            detect_serial_clients_in(std::slice::from_ref(&dir.0)),
            [
                SerialClientKind::Tio,
                SerialClientKind::Picocom,
                SerialClientKind::Screen
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_executable_client_is_not_detected_on_unix() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let path = dir.0.join("tio");
        fs::write(&path, b"").expect("create fixture");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(detect_serial_clients_in(std::slice::from_ref(&dir.0)).is_empty());
    }

    #[test]
    fn builds_tio_argv_with_flags_and_terminator() {
        let config = SerialConfig {
            device: "/dev/ttyUSB0".to_owned(),
            baud_rate: 115_200,
            data_bits: 8,
            parity: SerialParity::Even,
            stop_bits: 1,
            flow_control: SerialFlowControl::Hardware,
        };
        let spec = SerialProtocolAdapter::with_binary("tio")
            .build_launch_spec(&connection(Some(config)), &VariableLayers::default())
            .expect("tio spec");
        assert_eq!(spec.program, "tio");
        assert_eq!(
            spec.args,
            [
                "--baudrate",
                "115200",
                "--databits",
                "8",
                "--parity",
                "even",
                "--stopbits",
                "1",
                "--flow",
                "hardware",
                "--",
                "/dev/ttyUSB0",
            ]
            .map(str::to_owned)
        );
        assert!(spec.env.is_empty());
        assert_eq!(
            SerialProtocolAdapter::new().protocol(),
            ProtocolKind::Serial
        );
    }

    #[test]
    fn builds_picocom_and_cu_argv() {
        let config = SerialConfig {
            device: "COM3".to_owned(),
            baud_rate: 57_600,
            data_bits: 7,
            parity: SerialParity::Odd,
            stop_bits: 2,
            flow_control: SerialFlowControl::Software,
        };
        let picocom = SerialProtocolAdapter::with_binary("picocom")
            .build_launch_spec(
                &connection(Some(config.clone())),
                &VariableLayers::default(),
            )
            .expect("picocom spec");
        assert_eq!(
            picocom.args,
            [
                "-b", "57600", "-d", "7", "-p", "o", "-s", "2", "-f", "s", "--", "COM3",
            ]
            .map(str::to_owned)
        );

        let cu = SerialProtocolAdapter::with_binary("cu")
            .build_launch_spec(&connection(Some(config)), &VariableLayers::default())
            .expect("cu spec");
        assert_eq!(
            cu.args,
            [
                "-l",
                "COM3",
                "-s",
                "57600",
                "--parity",
                "odd",
                "--stop-bits",
                "2",
                "--flow",
                "software",
                "--",
            ]
            .map(str::to_owned)
        );
    }

    #[test]
    fn resolves_template_in_serial_device_before_validation() {
        let layers = VariableLayers {
            local_connection_overrides: BTreeMap::from([(
                "serial_dev".to_owned(),
                "/dev/ttyACM0".to_owned(),
            )]),
            ..VariableLayers::default()
        };
        let config = SerialConfig {
            device: "{{ var.serial_dev }}".to_owned(),
            ..SerialConfig::default()
        };
        let spec = SerialProtocolAdapter::with_binary("tio")
            .build_launch_spec(&connection(Some(config)), &layers)
            .expect("resolved serial spec");
        assert_eq!(spec.args.last().map(String::as_str), Some("/dev/ttyACM0"));
    }

    #[test]
    fn rejects_invalid_serial_config_before_building_argv() {
        let mut config = default_serial();
        config.data_bits = 4;
        let error = SerialProtocolAdapter::with_binary("tio")
            .build_launch_spec(&connection(Some(config)), &VariableLayers::default())
            .expect_err("invalid data bits");
        assert!(matches!(
            error,
            CoreError::Validation(ValidationError::OutOfRange {
                field: "serial_data_bits",
                ..
            })
        ));

        let mut config = default_serial();
        config.device = "/dev/../etc/passwd".to_owned();
        let error = SerialProtocolAdapter::with_binary("tio")
            .build_launch_spec(&connection(Some(config)), &VariableLayers::default())
            .expect_err("path traversal device");
        assert!(matches!(
            error,
            CoreError::Validation(ValidationError::PathTraversal {
                field: "serial_device"
            })
        ));

        let mut config = default_serial();
        config.device = "COM3;rm".to_owned();
        let error = SerialProtocolAdapter::with_binary("tio")
            .build_launch_spec(&connection(Some(config)), &VariableLayers::default())
            .expect_err("injected device");
        assert!(matches!(
            error,
            CoreError::Validation(ValidationError::ShellMetacharacter {
                field: "serial_device",
                ..
            })
        ));
    }

    #[test]
    fn serial_connection_without_config_is_rejected() {
        let error = SerialProtocolAdapter::with_binary("tio")
            .build_launch_spec(&connection(None), &VariableLayers::default())
            .expect_err("missing serial config");
        assert!(matches!(error, CoreError::Adapter(_)));
        assert!(error.to_string().contains("serial configuration"));
    }

    #[test]
    fn missing_serial_client_fails_cleanly() {
        let adapter = SerialProtocolAdapter::new();
        let error = adapter
            .resolve_client_in_dirs(&[])
            .expect_err("no serial client");
        assert!(matches!(error, CoreError::Adapter(_)));
        assert!(error.to_string().contains("no serial terminal client"));
    }
}
