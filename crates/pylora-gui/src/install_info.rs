//! Cross-platform detection of how the running Pylora GUI was installed.
//!
//! Detection is intentionally side-effect-free until a package-manager probe
//! runs, and every probe and upgrade executes a fixed, Rust-owned argv with
//! bounded output capture and a bounded timeout. The frontend only receives the
//! public [`InstallInfoDto`]; the allowlisted `upgrade_argv` never leaves Rust.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::updater::UpdateInstallMode;

#[cfg(any(target_os = "linux", target_os = "windows"))]
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const OUTPUT_LIMIT: usize = 64 * 1024;
const MAX_PACKAGE_NAME_LEN: usize = 128;
#[cfg(target_os = "linux")]
const ELEVATED_NOTE: &str = "Requires elevated/interactive terminal. Run this command in your terminal; Pylora will detect the new binary and prompt to restart.";
const MANUAL_NOTE: &str = "Download the latest release package or AppImage from GitHub Releases.";

static INSTALL_INFO_CACHE: OnceLock<InstallInfo> = OnceLock::new();
static UPGRADE_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

/// Where the running executable was installed from.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallSource {
    AppImage,
    MacOsBundle,
    WindowsInstaller,
    Winget,
    Scoop,
    Homebrew,
    Pacman,
    Deb,
    Rpm,
    Cargo,
    Unknown,
}

impl InstallSource {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AppImage => "appimage",
            Self::MacOsBundle => "macos-bundle",
            Self::WindowsInstaller => "windows-installer",
            Self::Winget => "winget",
            Self::Scoop => "scoop",
            Self::Homebrew => "homebrew",
            Self::Pacman => "pacman",
            Self::Deb => "deb",
            Self::Rpm => "rpm",
            Self::Cargo => "cargo",
            Self::Unknown => "unknown",
        }
    }
}

/// Internal install classification; `upgrade_argv` stays Rust-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallInfo {
    pub install_mode: UpdateInstallMode,
    pub source: InstallSource,
    pub label: String,
    pub package_name: Option<String>,
    pub upgrade_command: Option<String>,
    pub upgrade_argv: Option<(String, Vec<String>)>,
    pub can_run_upgrade: bool,
    pub upgrade_note: Option<String>,
}

/// Public install information safe to send to the frontend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallInfoDto {
    pub install_mode: String,
    pub source: String,
    pub label: String,
    pub package_name: Option<String>,
    pub upgrade_command: Option<String>,
    pub can_run_upgrade: bool,
    pub upgrade_note: Option<String>,
}

impl From<&InstallInfo> for InstallInfoDto {
    fn from(info: &InstallInfo) -> Self {
        Self {
            install_mode: info.install_mode.as_str().to_owned(),
            source: info.source.as_str().to_owned(),
            label: info.label.clone(),
            package_name: info.package_name.clone(),
            upgrade_command: info.upgrade_command.clone(),
            can_run_upgrade: info.can_run_upgrade,
            upgrade_note: info.upgrade_note.clone(),
        }
    }
}

/// Outcome of a package-manager upgrade attempted from the settings dialog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageManagerUpgradeDto {
    pub success: bool,
    pub package_manager: String,
    pub command: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub message: String,
}

/// Target OS used by the pure path classifier.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOs {
    Linux,
    MacOs,
    Windows,
    Other,
}

/// Environment inputs for the pure path classifier.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetectEnv {
    pub appimage: Option<String>,
    pub cargo_home: Option<PathBuf>,
    pub home: Option<PathBuf>,
    pub scoop: Option<PathBuf>,
    pub homebrew_caskroom_exists: bool,
}

/// Strict allowlist for a single package-name segment.
#[must_use]
pub fn is_safe_package_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_PACKAGE_NAME_LEN
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-'))
}

/// Validate a package name, falling back to `fallback` when unsafe.
fn sanitise_package_name(candidate: &str, fallback: &str) -> String {
    if is_safe_package_name(candidate) {
        candidate.to_owned()
    } else {
        fallback.to_owned()
    }
}

fn normalise_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    raw.trim_end_matches('/').to_ascii_lowercase()
}

fn path_under(exe_normalised: &str, base: &Path) -> bool {
    let base = normalise_path(base);
    if base.is_empty() {
        return false;
    }
    exe_normalised.starts_with(&format!("{base}/"))
}

fn segment_after_marker<'a>(normalised: &'a str, marker: &str) -> Option<&'a str> {
    let start = normalised.find(marker)? + marker.len();
    let rest = &normalised[start..];
    let end = rest.find('/').unwrap_or(rest.len());
    let segment = &rest[..end];
    if segment.is_empty() {
        None
    } else {
        Some(segment)
    }
}

fn resolve_brew_binary(env: &DetectEnv) -> String {
    let mut candidates = vec![
        PathBuf::from("/opt/homebrew/bin/brew"),
        PathBuf::from("/usr/local/bin/brew"),
        PathBuf::from("/home/linuxbrew/.linuxbrew/bin/brew"),
    ];
    if let Some(home) = &env.home {
        candidates.push(home.join(".linuxbrew").join("bin").join("brew"));
    }
    if let Some(found) = candidates.iter().find(|path| path.exists()) {
        return found.to_string_lossy().into_owned();
    }
    resolve_program_on_path("brew").map_or_else(
        || "brew".to_owned(),
        |path| path.to_string_lossy().into_owned(),
    )
}

fn resolve_cargo_program(env: &DetectEnv) -> PathBuf {
    let exe = if cfg!(target_os = "windows") {
        "cargo.exe"
    } else {
        "cargo"
    };
    let mut candidates = Vec::new();
    if let Some(cargo_home) = &env.cargo_home {
        candidates.push(cargo_home.join("bin").join(exe));
    }
    if let Some(home) = &env.home {
        candidates.push(home.join(".cargo").join("bin").join(exe));
    }
    candidates
        .into_iter()
        .find(|path| path.is_absolute() && path.is_file())
        .or_else(|| resolve_program_on_path("cargo"))
        .unwrap_or_else(|| PathBuf::from(exe))
}

fn windows_powershell_path() -> PathBuf {
    match std::env::var_os("SystemRoot").map(PathBuf::from) {
        Some(root) if root.is_absolute() => root
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe"),
        _ => PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
    }
}

fn resolve_winget_program() -> Option<PathBuf> {
    if let Some(local) = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        let candidate = local
            .join("Microsoft")
            .join("WindowsApps")
            .join("winget.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    resolve_program_on_path("winget")
}

fn scoop_ps1_for(exe_path: &Path, env: &DetectEnv) -> PathBuf {
    let mut candidates = Vec::new();
    if let Some(scoop) = &env.scoop {
        candidates.push(
            scoop
                .join("apps")
                .join("scoop")
                .join("current")
                .join("bin")
                .join("scoop.ps1"),
        );
    }
    if let Some(home) = &env.home {
        candidates.push(
            home.join("scoop")
                .join("apps")
                .join("scoop")
                .join("current")
                .join("bin")
                .join("scoop.ps1"),
        );
    }
    let normalised = normalise_path(exe_path);
    if let Some(index) = normalised.find("/scoop/apps/") {
        candidates.push(PathBuf::from(format!(
            "{}/scoop/apps/scoop/current/bin/scoop.ps1",
            &normalised[..index]
        )));
    }
    if let Some(found) = candidates.iter().find(|path| path.exists()) {
        return found.clone();
    }
    candidates
        .into_iter()
        .next()
        .unwrap_or_else(|| PathBuf::from("scoop.ps1"))
}

fn homebrew_install(pkg: String, cask: bool, env: &DetectEnv) -> InstallInfo {
    let brew = resolve_brew_binary(env);
    if cask {
        InstallInfo {
            install_mode: UpdateInstallMode::PackageManager,
            source: InstallSource::Homebrew,
            label: "Homebrew (Cask)".to_owned(),
            package_name: Some(pkg.clone()),
            upgrade_command: Some(format!("brew upgrade --cask {pkg}")),
            upgrade_argv: Some((brew, vec!["upgrade".to_owned(), "--cask".to_owned(), pkg])),
            can_run_upgrade: true,
            upgrade_note: None,
        }
    } else {
        InstallInfo {
            install_mode: UpdateInstallMode::PackageManager,
            source: InstallSource::Homebrew,
            label: "Homebrew".to_owned(),
            package_name: Some(pkg.clone()),
            upgrade_command: Some(format!("brew upgrade {pkg}")),
            upgrade_argv: Some((brew, vec!["upgrade".to_owned(), pkg])),
            can_run_upgrade: true,
            upgrade_note: None,
        }
    }
}

/// Pure path classifier: no subprocesses and no network.
#[must_use]
pub fn classify_from_path(os: TargetOs, exe_path: &Path, env: &DetectEnv) -> Option<InstallInfo> {
    let normalised = normalise_path(exe_path);

    if os == TargetOs::Linux
        && env
            .appimage
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty())
    {
        return Some(InstallInfo {
            install_mode: UpdateInstallMode::InApp,
            source: InstallSource::AppImage,
            label: "AppImage".to_owned(),
            package_name: None,
            upgrade_command: None,
            upgrade_argv: None,
            can_run_upgrade: false,
            upgrade_note: None,
        });
    }

    let cargo_dirs = [
        env.cargo_home.as_ref().map(|home| home.join("bin")),
        env.home
            .as_ref()
            .map(|home| home.join(".cargo").join("bin")),
    ];
    for cargo_bin in cargo_dirs.into_iter().flatten() {
        if path_under(&normalised, &cargo_bin) {
            return Some(InstallInfo {
                install_mode: UpdateInstallMode::PackageManager,
                source: InstallSource::Cargo,
                label: "Cargo".to_owned(),
                package_name: Some("pylora-gui".to_owned()),
                upgrade_command: Some("cargo install --locked pylora-gui".to_owned()),
                upgrade_argv: Some((
                    resolve_cargo_program(env).to_string_lossy().into_owned(),
                    vec![
                        "install".to_owned(),
                        "--locked".to_owned(),
                        "pylora-gui".to_owned(),
                    ],
                )),
                can_run_upgrade: true,
                upgrade_note: None,
            });
        }
    }

    if os == TargetOs::Windows {
        let scoop_marker = env
            .scoop
            .as_ref()
            .map(|scoop| format!("{}/apps/", normalise_path(scoop)))
            .filter(|marker| normalised.contains(marker.as_str()));
        let scoop_segment = scoop_marker
            .as_deref()
            .and_then(|marker| segment_after_marker(&normalised, marker))
            .or_else(|| segment_after_marker(&normalised, "/scoop/apps/"));
        if let Some(segment) = scoop_segment {
            let pkg = sanitise_package_name(segment, "pylora");
            let ps1 = scoop_ps1_for(exe_path, env);
            return Some(InstallInfo {
                install_mode: UpdateInstallMode::PackageManager,
                source: InstallSource::Scoop,
                label: "Scoop".to_owned(),
                package_name: Some(pkg.clone()),
                upgrade_command: Some(format!("scoop update {pkg}")),
                upgrade_argv: Some((
                    windows_powershell_path().to_string_lossy().into_owned(),
                    vec![
                        "-NoProfile".to_owned(),
                        "-NonInteractive".to_owned(),
                        "-File".to_owned(),
                        ps1.to_string_lossy().into_owned(),
                        "update".to_owned(),
                        pkg,
                    ],
                )),
                can_run_upgrade: true,
                upgrade_note: None,
            });
        }

        if normalised.contains("/microsoft/winget/") {
            let pkg = "callumau.Pylora".to_owned();
            let winget_program = resolve_winget_program()
                .unwrap_or_else(|| PathBuf::from("winget.exe"))
                .to_string_lossy()
                .into_owned();
            return Some(InstallInfo {
                install_mode: UpdateInstallMode::PackageManager,
                source: InstallSource::Winget,
                label: "WinGet".to_owned(),
                package_name: Some(pkg.clone()),
                upgrade_command: Some(format!(
                    "winget upgrade --exact --id {pkg} --accept-package-agreements --accept-source-agreements"
                )),
                upgrade_argv: Some((
                    winget_program,
                    vec![
                        "upgrade".to_owned(),
                        "--exact".to_owned(),
                        "--id".to_owned(),
                        pkg,
                        "--accept-package-agreements".to_owned(),
                        "--accept-source-agreements".to_owned(),
                        "--disable-interactivity".to_owned(),
                    ],
                )),
                can_run_upgrade: true,
                upgrade_note: None,
            });
        }
    }

    if matches!(os, TargetOs::MacOs | TargetOs::Linux)
        && (normalised.contains("/homebrew/cellar/")
            || normalised.contains("/usr/local/cellar/")
            || normalised.contains("/.linuxbrew/cellar/"))
    {
        let pkg = segment_after_marker(&normalised, "cellar/")
            .map(|segment| sanitise_package_name(segment, "pylora"))
            .unwrap_or_else(|| "pylora".to_owned());
        return Some(homebrew_install(pkg, false, env));
    }

    if os == TargetOs::MacOs
        && (normalised.contains("/caskroom/")
            || (normalised.contains(".app/contents/macos/") && env.homebrew_caskroom_exists))
    {
        return Some(homebrew_install("pylora".to_owned(), true, env));
    }

    None
}

/// Bounded subprocess output captured from a probe or upgrade command.
struct CommandOutcome {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    timed_out: bool,
}

impl CommandOutcome {
    fn success(&self) -> bool {
        !self.timed_out && self.exit_code == Some(0)
    }
}

/// Keep at most the trailing `max_bytes` bytes of `value`.
fn truncate_tail(value: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    if value.len() <= max_bytes {
        return value.to_owned();
    }
    let mut start = value.len() - max_bytes;
    while start < value.len() && !value.is_char_boundary(start) {
        start += 1;
    }
    value[start..].to_owned()
}

fn read_tail<R: Read>(mut reader: R, max_bytes: usize) -> String {
    let limit = max_bytes.max(1);
    let mut captured: Vec<u8> = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                captured.extend_from_slice(&chunk[..count]);
                if captured.len() > limit {
                    let excess = captured.len() - limit;
                    captured.drain(..excess);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&captured).into_owned()
}

/// Run a fixed argv with `stdin` closed, bounded output capture and a bounded
/// timeout. No shell is ever involved.
fn run_command_bounded(
    program: &str,
    args: &[String],
    timeout: Duration,
    max_output: usize,
) -> Result<CommandOutcome, String> {
    let resolved = if Path::new(program).is_absolute() {
        PathBuf::from(program)
    } else {
        resolve_program_on_path(program)
            .ok_or_else(|| format!("{program} was not found on an absolute PATH directory"))?
    };
    let mut command = Command::new(&resolved);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("PYLORA_VAULT_PASSPHRASE");
    let mut child = command
        .spawn()
        .map_err(|error| format!("failed to start {}: {error}", resolved.display()))?;

    let (stdout_tx, stdout_rx) = std::sync::mpsc::channel();
    if let Some(pipe) = child.stdout.take() {
        std::thread::spawn(move || {
            let _ = stdout_tx.send(read_tail(pipe, max_output));
        });
    }
    let (stderr_tx, stderr_rx) = std::sync::mpsc::channel();
    if let Some(pipe) = child.stderr.take() {
        std::thread::spawn(move || {
            let _ = stderr_tx.send(read_tail(pipe, max_output));
        });
    }

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().map_err(|error| {
                        format!(
                            "failed to wait for {} after timeout: {error}",
                            resolved.display()
                        )
                    })?;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed to poll {}: {error}", resolved.display()));
            }
        }
    };

    let pipe_grace = if timed_out {
        Duration::from_millis(200)
    } else {
        Duration::from_millis(500)
    };
    let stdout = stdout_rx.recv_timeout(pipe_grace).map_or_else(
        |_| String::new(),
        |captured| truncate_tail(&captured, max_output),
    );
    let stderr = stderr_rx.recv_timeout(pipe_grace).map_or_else(
        |_| String::new(),
        |captured| truncate_tail(&captured, max_output),
    );

    Ok(CommandOutcome {
        exit_code: status.code(),
        stdout,
        stderr,
        timed_out,
    })
}

fn resolve_program_on_path(program: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let names: Vec<String> = if cfg!(target_os = "windows") {
        if program.to_ascii_lowercase().ends_with(".exe") {
            vec![program.to_owned()]
        } else {
            vec![format!("{program}.exe")]
        }
    } else {
        vec![program.to_owned()]
    };
    for dir in std::env::split_paths(&path_var) {
        if !dir.is_absolute() {
            continue;
        }
        for name in &names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn run_probe(program: &str, args: &[&str]) -> Option<CommandOutcome> {
    let owned: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    run_command_bounded(program, &owned, PROBE_TIMEOUT, OUTPUT_LIMIT).ok()
}

fn detect_env() -> DetectEnv {
    DetectEnv {
        appimage: std::env::var("APPIMAGE").ok(),
        cargo_home: std::env::var_os("CARGO_HOME").map(PathBuf::from),
        home: std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from),
        scoop: std::env::var_os("SCOOP").map(PathBuf::from),
        homebrew_caskroom_exists: Path::new("/opt/homebrew/Caskroom/pylora").exists()
            || Path::new("/usr/local/Caskroom/pylora").exists(),
    }
}

fn current_target_os() -> TargetOs {
    #[cfg(target_os = "linux")]
    {
        TargetOs::Linux
    }
    #[cfg(target_os = "macos")]
    {
        TargetOs::MacOs
    }
    #[cfg(target_os = "windows")]
    {
        TargetOs::Windows
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        TargetOs::Other
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_dpkg_query_output(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((left, right)) = line.split_once(':') else {
            continue;
        };
        if right.trim().is_empty() {
            continue;
        }
        let package = left.split(':').next().unwrap_or(left).trim();
        if is_safe_package_name(package) {
            return Some(package.to_owned());
        }
    }
    None
}

#[cfg(any(target_os = "windows", test))]
fn parse_winget_list_id(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        if !line.to_ascii_lowercase().contains("pylora") {
            continue;
        }
        for token in line.split_whitespace() {
            if !token.contains('.') || !is_safe_package_name(token) {
                continue;
            }
            if token
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.')
            {
                continue;
            }
            if !token.bytes().any(|byte| byte.is_ascii_alphabetic()) {
                continue;
            }
            return Some(token.to_owned());
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn probe_linux(exe_path: &Path) -> InstallInfo {
    let exe = exe_path.to_string_lossy().into_owned();
    let absolute = exe.starts_with('/');

    if absolute && let Some(pkg) = probe_pacman(&exe) {
        return pkg;
    }
    if absolute && let Some(pkg) = probe_dpkg(&exe) {
        return pkg;
    }
    if absolute && let Some(pkg) = probe_rpm(&exe) {
        return pkg;
    }
    InstallInfo {
        install_mode: crate::updater::detect_install_mode(),
        source: InstallSource::Unknown,
        label: "Standalone / Manual".to_owned(),
        package_name: None,
        upgrade_command: None,
        upgrade_argv: None,
        can_run_upgrade: false,
        upgrade_note: Some(MANUAL_NOTE.to_owned()),
    }
}

#[cfg(target_os = "linux")]
fn probe_pacman(exe: &str) -> Option<InstallInfo> {
    let outcome = run_probe("pacman", &["-Qoq", exe])?;
    if !outcome.success() {
        return None;
    }
    let pkg = outcome.stdout.trim();
    if !is_safe_package_name(pkg) {
        return None;
    }
    let pkg = pkg.to_owned();
    let is_aur = run_probe("pacman", &["-Qm", "--", &pkg]).is_some_and(|probe| probe.success());
    let (label, command) = if is_aur {
        if resolve_program_on_path("paru").is_some() {
            ("Pacman (AUR · paru)", format!("paru -S {pkg}"))
        } else if resolve_program_on_path("yay").is_some() {
            ("Pacman (AUR · yay)", format!("yay -S {pkg}"))
        } else {
            ("Pacman (AUR)", format!("yay -S {pkg}"))
        }
    } else {
        ("Pacman", format!("sudo pacman -Syu {pkg}"))
    };
    Some(InstallInfo {
        install_mode: UpdateInstallMode::PackageManager,
        source: InstallSource::Pacman,
        label: label.to_owned(),
        package_name: Some(pkg),
        upgrade_command: Some(command),
        upgrade_argv: None,
        can_run_upgrade: false,
        upgrade_note: Some(ELEVATED_NOTE.to_owned()),
    })
}

#[cfg(target_os = "linux")]
fn probe_dpkg(exe: &str) -> Option<InstallInfo> {
    let outcome = run_probe("dpkg-query", &["-S", exe])?;
    if !outcome.success() {
        return None;
    }
    let pkg = parse_dpkg_query_output(&outcome.stdout)?;
    Some(InstallInfo {
        install_mode: UpdateInstallMode::PackageManager,
        source: InstallSource::Deb,
        label: "Debian / Ubuntu (dpkg)".to_owned(),
        package_name: Some(pkg.clone()),
        upgrade_command: Some(format!(
            "sudo apt update && sudo apt install --only-upgrade {pkg}"
        )),
        upgrade_argv: None,
        can_run_upgrade: false,
        upgrade_note: Some(ELEVATED_NOTE.to_owned()),
    })
}

#[cfg(target_os = "linux")]
fn probe_rpm(exe: &str) -> Option<InstallInfo> {
    let outcome = run_probe("rpm", &["-qf", "--queryformat", "%{NAME}", "--", exe])?;
    if !outcome.success() {
        return None;
    }
    let pkg = outcome.stdout.trim();
    if !is_safe_package_name(pkg) {
        return None;
    }
    let pkg = pkg.to_owned();
    let (label, command) = if resolve_program_on_path("dnf").is_some() {
        ("RPM (dnf)", format!("sudo dnf upgrade {pkg}"))
    } else if resolve_program_on_path("zypper").is_some() {
        ("RPM (zypper)", format!("sudo zypper update {pkg}"))
    } else {
        ("RPM", "sudo rpm -Uvh <latest-pylora.rpm>".to_owned())
    };
    Some(InstallInfo {
        install_mode: UpdateInstallMode::PackageManager,
        source: InstallSource::Rpm,
        label: label.to_owned(),
        package_name: Some(pkg),
        upgrade_command: Some(command),
        upgrade_argv: None,
        can_run_upgrade: false,
        upgrade_note: Some(ELEVATED_NOTE.to_owned()),
    })
}

#[cfg(target_os = "windows")]
fn probe_windows(_env: &DetectEnv) -> InstallInfo {
    if let Some(winget) = resolve_winget_program() {
        let winget_program = winget.to_string_lossy().into_owned();
        if let Some(outcome) = run_probe(
            &winget_program,
            &[
                "list",
                "--exact",
                "--name",
                "Pylora",
                "--disable-interactivity",
                "--accept-source-agreements",
            ],
        ) && outcome.success()
            && let Some(id) = parse_winget_list_id(&outcome.stdout)
        {
            return InstallInfo {
                install_mode: UpdateInstallMode::PackageManager,
                source: InstallSource::Winget,
                label: "WinGet".to_owned(),
                package_name: Some(id.clone()),
                upgrade_command: Some(format!(
                    "winget upgrade --exact --id {id} --accept-package-agreements --accept-source-agreements"
                )),
                upgrade_argv: Some((
                    winget_program,
                    vec![
                        "upgrade".to_owned(),
                        "--exact".to_owned(),
                        "--id".to_owned(),
                        id,
                        "--accept-package-agreements".to_owned(),
                        "--accept-source-agreements".to_owned(),
                        "--disable-interactivity".to_owned(),
                    ],
                )),
                can_run_upgrade: true,
                upgrade_note: None,
            };
        }
    }
    InstallInfo {
        install_mode: crate::updater::detect_install_mode(),
        source: InstallSource::WindowsInstaller,
        label: "Windows Installer".to_owned(),
        package_name: None,
        upgrade_command: None,
        upgrade_argv: None,
        can_run_upgrade: false,
        upgrade_note: None,
    }
}

#[cfg(target_os = "macos")]
fn fallback_macos() -> InstallInfo {
    InstallInfo {
        install_mode: crate::updater::detect_install_mode(),
        source: InstallSource::MacOsBundle,
        label: "macOS App Bundle".to_owned(),
        package_name: None,
        upgrade_command: None,
        upgrade_argv: None,
        can_run_upgrade: false,
        upgrade_note: None,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn fallback_other() -> InstallInfo {
    InstallInfo {
        install_mode: crate::updater::detect_install_mode(),
        source: InstallSource::Unknown,
        label: "Standalone / Manual".to_owned(),
        package_name: None,
        upgrade_command: None,
        upgrade_argv: None,
        can_run_upgrade: false,
        upgrade_note: Some(MANUAL_NOTE.to_owned()),
    }
}

fn detect_install_info() -> InstallInfo {
    let env = detect_env();
    let os = current_target_os();
    let exe_path = std::env::current_exe().unwrap_or_default();
    if let Some(info) = classify_from_path(os, &exe_path, &env) {
        return info;
    }
    #[cfg(target_os = "linux")]
    {
        probe_linux(&exe_path)
    }
    #[cfg(target_os = "windows")]
    {
        probe_windows(&env)
    }
    #[cfg(target_os = "macos")]
    {
        drop(exe_path);
        drop(env);
        fallback_macos()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        drop(exe_path);
        drop(env);
        fallback_other()
    }
}

/// Detect (and cache) how this installation was deployed.
pub async fn detect_install_info_cached() -> InstallInfo {
    if let Some(cached) = INSTALL_INFO_CACHE.get() {
        return cached.clone();
    }
    let detected = tauri::async_runtime::spawn_blocking(detect_install_info)
        .await
        .unwrap_or_else(|_| InstallInfo {
            install_mode: UpdateInstallMode::PackageManager,
            source: InstallSource::Unknown,
            label: "Standalone / Manual".to_owned(),
            package_name: None,
            upgrade_command: None,
            upgrade_argv: None,
            can_run_upgrade: false,
            upgrade_note: Some(MANUAL_NOTE.to_owned()),
        });
    let _ = INSTALL_INFO_CACHE.set(detected.clone());
    detected
}

struct UpgradeGuard;

impl Drop for UpgradeGuard {
    fn drop(&mut self) {
        UPGRADE_IN_PROGRESS.store(false, Ordering::SeqCst);
    }
}

/// Run the allowlisted package-manager upgrade command for this installation.
///
/// # Errors
///
/// Returns a message when another upgrade is already running, when this
/// installation type cannot self-upgrade, or when the command cannot be
/// launched.
pub async fn run_package_manager_upgrade() -> Result<PackageManagerUpgradeDto, String> {
    if UPGRADE_IN_PROGRESS
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("An upgrade is already in progress.".to_owned());
    }
    let _guard = UpgradeGuard;

    let info = detect_install_info_cached().await;
    if !info.can_run_upgrade {
        return Err(format!(
            "Automatic package-manager upgrade is not available for this installation ({}).",
            info.label
        ));
    }
    let Some((program, args)) = info.upgrade_argv.clone() else {
        return Err(format!(
            "No safe upgrade command is configured for this installation ({}).",
            info.label
        ));
    };
    let command_display = info
        .upgrade_command
        .clone()
        .unwrap_or_else(|| format!("{program} {}", args.join(" ")));
    let timeout = if info.source == InstallSource::Cargo {
        Duration::from_secs(600)
    } else {
        Duration::from_secs(300)
    };
    let label = info.label.clone();

    let outcome = tauri::async_runtime::spawn_blocking(move || {
        run_command_bounded(&program, &args, timeout, OUTPUT_LIMIT)
    })
    .await
    .map_err(|error| format!("package-manager upgrade task failed: {error}"))?;

    match outcome {
        Ok(outcome) => {
            let success = outcome.success();
            let message = if outcome.timed_out {
                format!("{} upgrade timed out.", label)
            } else if success {
                format!(
                    "{} upgrade completed. Restart Pylora to use the new version.",
                    label
                )
            } else {
                match outcome.exit_code {
                    Some(code) => format!("{} upgrade failed (exit code {code}).", label),
                    None => format!("{} upgrade failed.", label),
                }
            };
            Ok(PackageManagerUpgradeDto {
                success,
                package_manager: label,
                command: command_display,
                exit_code: outcome.exit_code,
                stdout: outcome.stdout,
                stderr: outcome.stderr,
                message,
            })
        }
        Err(error) => Ok(PackageManagerUpgradeDto {
            success: false,
            package_manager: label,
            command: command_display,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            message: error,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> DetectEnv {
        DetectEnv::default()
    }

    #[test]
    fn safe_package_name_validation() {
        for valid in [
            "pylora",
            "pylora-gui",
            "callumau.Pylora",
            "foo_bar+baz",
            "a",
        ] {
            assert!(is_safe_package_name(valid), "expected valid: {valid}");
        }
        assert!(is_safe_package_name(&"a".repeat(128)));
        for invalid in [
            "",
            "-flag",
            "--force",
            "has space",
            "pkg;rm",
            "pkg&&true",
            "$(id)",
            "`id`",
            "pkg/../x",
            "pkg\nnewline",
        ] {
            assert!(
                !is_safe_package_name(invalid),
                "expected invalid: {invalid}"
            );
        }
        assert!(!is_safe_package_name(&"a".repeat(129)));
    }

    #[test]
    fn classifies_linux_appimage() {
        let env = DetectEnv {
            appimage: Some("/home/me/Pylora.AppImage".to_owned()),
            ..DetectEnv::default()
        };
        let info = classify_from_path(TargetOs::Linux, Path::new("/tmp/.mount_x/pylora-gui"), &env)
            .expect("appimage");
        assert_eq!(info.source, InstallSource::AppImage);
        assert_eq!(info.install_mode, UpdateInstallMode::InApp);
        assert_eq!(info.label, "AppImage");
        assert!(classify_from_path(TargetOs::MacOs, Path::new("/tmp/x"), &env).is_none());
    }

    #[test]
    fn classifies_cargo_on_unix_and_windows() {
        let env = DetectEnv {
            cargo_home: Some(PathBuf::from("/opt/cargo")),
            home: Some(PathBuf::from("/home/me")),
            ..DetectEnv::default()
        };
        let info = classify_from_path(
            TargetOs::Linux,
            Path::new("/opt/cargo/bin/pylora-gui"),
            &env,
        )
        .expect("cargo home");
        assert_eq!(info.source, InstallSource::Cargo);
        assert_eq!(info.install_mode, UpdateInstallMode::PackageManager);
        assert_eq!(info.label, "Cargo");
        assert_eq!(info.package_name.as_deref(), Some("pylora-gui"));
        assert!(info.can_run_upgrade);
        let (program, args) = info.upgrade_argv.expect("cargo argv");
        let lower_program = program.to_ascii_lowercase();
        assert!(
            lower_program.ends_with("cargo") || lower_program.ends_with("cargo.exe"),
            "unexpected cargo program: {program}"
        );
        assert_eq!(
            args,
            vec![
                "install".to_owned(),
                "--locked".to_owned(),
                "pylora-gui".to_owned()
            ]
        );

        let home_hit = classify_from_path(
            TargetOs::MacOs,
            Path::new("/Users/alice/.cargo/bin/pylora-gui"),
            &DetectEnv {
                home: Some(PathBuf::from("/Users/alice")),
                ..DetectEnv::default()
            },
        )
        .expect("home cargo");
        assert_eq!(home_hit.source, InstallSource::Cargo);

        let win = classify_from_path(
            TargetOs::Windows,
            Path::new("C:\\Users\\Alice\\.cargo\\bin\\pylora-gui.exe"),
            &DetectEnv {
                home: Some(PathBuf::from("C:\\Users\\Alice")),
                ..DetectEnv::default()
            },
        )
        .expect("windows cargo");
        assert_eq!(win.source, InstallSource::Cargo);
        assert_eq!(win.label, "Cargo");
    }

    #[test]
    fn classifies_windows_scoop_and_winget() {
        let scoop_env = DetectEnv {
            scoop: Some(PathBuf::from("C:\\Users\\Alice\\scoop")),
            home: Some(PathBuf::from("C:\\Users\\Alice")),
            ..DetectEnv::default()
        };
        let scoop = classify_from_path(
            TargetOs::Windows,
            Path::new("C:\\Users\\Alice\\scoop\\apps\\pylora\\current\\pylora-gui.exe"),
            &scoop_env,
        )
        .expect("scoop");
        assert_eq!(scoop.source, InstallSource::Scoop);
        assert_eq!(scoop.install_mode, UpdateInstallMode::PackageManager);
        assert_eq!(scoop.label, "Scoop");
        assert_eq!(scoop.package_name.as_deref(), Some("pylora"));
        assert_eq!(
            scoop.upgrade_command.as_deref(),
            Some("scoop update pylora")
        );
        assert!(scoop.can_run_upgrade);
        let (program, args) = scoop.upgrade_argv.expect("scoop argv");
        assert!(program.to_ascii_lowercase().ends_with("powershell.exe"));
        assert!(
            args.iter()
                .any(|arg| arg.replace('\\', "/").ends_with("/scoop.ps1"))
        );
        assert_eq!(args.last().map(String::as_str), Some("pylora"));

        let unsafe_scoop = classify_from_path(
            TargetOs::Windows,
            Path::new("C:\\scoop\\apps\\-bad;name\\current\\pylora.exe"),
            &DetectEnv::default(),
        )
        .expect("scoop unsafe segment");
        assert_eq!(unsafe_scoop.package_name.as_deref(), Some("pylora"));

        let winget = classify_from_path(
            TargetOs::Windows,
            Path::new("C:\\Users\\Alice\\AppData\\Local\\Microsoft\\WinGet\\Packages\\callumau.Pylora_x\\pylora-gui.exe"),
            &DetectEnv::default(),
        )
        .expect("winget");
        assert_eq!(winget.source, InstallSource::Winget);
        assert_eq!(winget.install_mode, UpdateInstallMode::PackageManager);
        assert_eq!(winget.label, "WinGet");
        assert_eq!(winget.package_name.as_deref(), Some("callumau.Pylora"));
        assert_eq!(
            winget.upgrade_command.as_deref(),
            Some(
                "winget upgrade --exact --id callumau.Pylora --accept-package-agreements --accept-source-agreements"
            )
        );
        assert!(winget.can_run_upgrade);
    }

    #[test]
    fn classifies_homebrew_formula_cask_and_linuxbrew() {
        let formula = classify_from_path(
            TargetOs::MacOs,
            Path::new("/opt/homebrew/Cellar/pylora/0.1.11/bin/pylora-gui"),
            &env(),
        )
        .expect("formula");
        assert_eq!(formula.source, InstallSource::Homebrew);
        assert_eq!(formula.install_mode, UpdateInstallMode::PackageManager);
        assert_eq!(formula.label, "Homebrew");
        assert_eq!(formula.package_name.as_deref(), Some("pylora"));
        assert_eq!(
            formula.upgrade_command.as_deref(),
            Some("brew upgrade pylora")
        );
        let (_, args) = formula.upgrade_argv.expect("brew argv");
        assert_eq!(args, vec!["upgrade".to_owned(), "pylora".to_owned()]);

        let usr_local = classify_from_path(
            TargetOs::MacOs,
            Path::new("/usr/local/Cellar/pylora-gui/1.2.3/bin/pylora-gui"),
            &env(),
        )
        .expect("usr local cellar");
        assert_eq!(usr_local.label, "Homebrew");

        let linuxbrew = classify_from_path(
            TargetOs::Linux,
            Path::new("/home/linuxbrew/.linuxbrew/Cellar/pylora/0.1.11/bin/pylora-gui"),
            &env(),
        )
        .expect("linuxbrew");
        assert_eq!(linuxbrew.source, InstallSource::Homebrew);
        assert_eq!(linuxbrew.package_name.as_deref(), Some("pylora"));

        let caskroom = classify_from_path(
            TargetOs::MacOs,
            Path::new("/opt/homebrew/Caskroom/pylora/0.1.11/Pylora.app/Contents/MacOS/pylora-gui"),
            &env(),
        )
        .expect("caskroom");
        assert_eq!(caskroom.source, InstallSource::Homebrew);
        assert_eq!(caskroom.install_mode, UpdateInstallMode::PackageManager);
        assert_eq!(caskroom.label, "Homebrew (Cask)");
        assert_eq!(caskroom.package_name.as_deref(), Some("pylora"));
        assert_eq!(
            caskroom.upgrade_command.as_deref(),
            Some("brew upgrade --cask pylora")
        );
        let (_, args) = caskroom.upgrade_argv.expect("cask argv");
        assert_eq!(
            args,
            vec![
                "upgrade".to_owned(),
                "--cask".to_owned(),
                "pylora".to_owned()
            ]
        );

        let app_with_caskroom = classify_from_path(
            TargetOs::MacOs,
            Path::new("/Applications/Pylora.app/Contents/MacOS/pylora-gui"),
            &DetectEnv {
                homebrew_caskroom_exists: true,
                ..DetectEnv::default()
            },
        )
        .expect("app with caskroom");
        assert_eq!(app_with_caskroom.label, "Homebrew (Cask)");

        assert!(
            classify_from_path(
                TargetOs::MacOs,
                Path::new("/Applications/Pylora.app/Contents/MacOS/pylora-gui"),
                &env(),
            )
            .is_none()
        );
    }

    #[test]
    fn parses_dpkg_query_package_names() {
        assert_eq!(
            parse_dpkg_query_output("pylora: /usr/bin/pylora-gui\n").as_deref(),
            Some("pylora")
        );
        assert_eq!(
            parse_dpkg_query_output("pylora:amd64: /usr/bin/pylora-gui\n").as_deref(),
            Some("pylora")
        );
        assert_eq!(parse_dpkg_query_output(""), None);
        assert_eq!(parse_dpkg_query_output("pylora;rm -rf /: /usr/bin/x"), None);
        assert_eq!(parse_dpkg_query_output("-flag: /usr/bin/x"), None);
        assert_eq!(parse_dpkg_query_output("no colons here"), None);
        assert_eq!(parse_dpkg_query_output("pkg:   \n"), None);
    }

    #[test]
    fn parses_winget_list_id() {
        let output = "\
Name    Id                Version  Available Source
----------------------------------------------------
Pylora  callumau.Pylora   0.1.10   0.1.11    winget
";
        assert_eq!(
            parse_winget_list_id(output).as_deref(),
            Some("callumau.Pylora")
        );
        assert_eq!(
            parse_winget_list_id("Other   foo.Bar   1.0.0  winget"),
            None
        );
        assert_eq!(
            parse_winget_list_id("Pylora  callumau.Pylora;rm  0.1.10  winget"),
            None
        );
        assert_eq!(parse_winget_list_id("Pylora  0.1.10  0.1.11"), None);
        assert_eq!(parse_winget_list_id("no match here"), None);
    }

    #[cfg(unix)]
    #[test]
    fn run_command_bounded_returns_promptly_after_timeout() {
        let started = Instant::now();
        let outcome = run_command_bounded(
            "sh",
            &["-c".to_owned(), "sleep 5 & wait".to_owned()],
            Duration::from_millis(150),
            OUTPUT_LIMIT,
        )
        .expect("bounded command");
        assert!(outcome.timed_out);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "run_command_bounded blocked on inherited pipe (elapsed {:?})",
            started.elapsed()
        );
    }

    #[test]
    fn truncate_tail_keeps_trailing_bytes() {
        assert_eq!(truncate_tail("hello", 10), "hello");
        assert_eq!(truncate_tail("hello", 5), "hello");
        assert_eq!(truncate_tail("hello world", 5), "world");
        assert_eq!(truncate_tail("hello world", 0), "");
        let multibyte = "aébc";
        let tail = truncate_tail(multibyte, 3);
        assert!(tail.len() <= 3);
        assert!(multibyte.ends_with(&tail));
    }
}
