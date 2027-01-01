//! Cross-platform external terminal launching and best-effort window focus.
//!
//! Every terminal is described by pure argv builders ([`TerminalAdapter`]) — no
//! shell, no string interpolation — so a shared-vault host or title can never be
//! re-interpreted as shell syntax. Detection, focusing, and launching degrade
//! gracefully: a missing desktop helper or window manager simply leaves the new
//! window unfocused instead of failing the launch.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use pylora_core::{CoreError, LaunchSpec, TerminalAdapter};

use crate::{GhosttyAdapter, spawn_launch_spec, wrap_with_hold_on_error};

/// A supported external terminal emulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalKind {
    /// Ghostty (Linux/macOS).
    Ghostty,
    /// WezTerm (Linux/macOS/Windows).
    WezTerm,
    /// kitty (Linux/macOS).
    Kitty,
    /// Alacritty (Linux/macOS/Windows).
    Alacritty,
    /// foot (Linux/Wayland).
    Foot,
    /// Windows Terminal (`wt.exe`).
    WindowsTerminal,
    /// GNOME Terminal (Linux).
    GnomeTerminal,
    /// Konsole (Linux/KDE).
    Konsole,
    /// macOS `Terminal.app`, opened through `open`.
    MacOsTerminal,
}

/// Terminals checked on Linux, most preferred first.
#[cfg(target_os = "linux")]
const PLATFORM_TERMINALS: &[TerminalKind] = &[
    TerminalKind::Ghostty,
    TerminalKind::WezTerm,
    TerminalKind::Kitty,
    TerminalKind::Alacritty,
    TerminalKind::Foot,
    TerminalKind::Konsole,
    TerminalKind::GnomeTerminal,
];

/// Terminals checked on macOS, most preferred first.
#[cfg(target_os = "macos")]
const PLATFORM_TERMINALS: &[TerminalKind] = &[
    TerminalKind::Ghostty,
    TerminalKind::WezTerm,
    TerminalKind::Kitty,
    TerminalKind::Alacritty,
    TerminalKind::MacOsTerminal,
];

/// Terminals checked on Windows, most preferred first.
#[cfg(target_os = "windows")]
const PLATFORM_TERMINALS: &[TerminalKind] = &[
    TerminalKind::WindowsTerminal,
    TerminalKind::WezTerm,
    TerminalKind::Alacritty,
];

/// No known terminal is preferred on other platforms.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
const PLATFORM_TERMINALS: &[TerminalKind] = &[];

impl TerminalKind {
    /// Every terminal this crate knows how to launch, in no particular order.
    pub const ALL: [Self; 9] = [
        Self::Ghostty,
        Self::WezTerm,
        Self::Kitty,
        Self::Alacritty,
        Self::Foot,
        Self::WindowsTerminal,
        Self::GnomeTerminal,
        Self::Konsole,
        Self::MacOsTerminal,
    ];

    /// Executable name searched for in `PATH`.
    #[must_use]
    pub fn binary(self) -> &'static str {
        match self {
            Self::Ghostty => "ghostty",
            Self::WezTerm => "wezterm",
            Self::Kitty => "kitty",
            Self::Alacritty => "alacritty",
            Self::Foot => "foot",
            Self::WindowsTerminal => "wt.exe",
            Self::GnomeTerminal => "gnome-terminal",
            Self::Konsole => "konsole",
            Self::MacOsTerminal => "open",
        }
    }

    /// Human-readable name used in launch outcome messages.
    #[must_use]
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Ghostty => "Ghostty",
            Self::WezTerm => "WezTerm",
            Self::Kitty => "Kitty",
            Self::Alacritty => "Alacritty",
            Self::Foot => "Foot",
            Self::WindowsTerminal => "Windows Terminal",
            Self::GnomeTerminal => "GNOME Terminal",
            Self::Konsole => "Konsole",
            Self::MacOsTerminal => "Terminal",
        }
    }

    /// X11/Wayland window class (or app id) used to focus an existing window.
    #[must_use]
    pub fn wm_class(self) -> Option<&'static str> {
        match self {
            Self::Ghostty => Some("com.mitchellh.ghostty"),
            Self::WezTerm => Some("org.wezfurlong.wezterm"),
            Self::Kitty => Some("kitty"),
            Self::Alacritty => Some("Alacritty"),
            Self::Foot => Some("foot"),
            Self::GnomeTerminal => Some("gnome-terminal"),
            Self::Konsole => Some("konsole"),
            Self::WindowsTerminal | Self::MacOsTerminal => None,
        }
    }

    /// Windows window class used to focus an existing window.
    #[must_use]
    pub fn windows_class(self) -> Option<&'static str> {
        match self {
            Self::WindowsTerminal => Some("CASCADIA_HOSTING_WINDOW_CLASS"),
            Self::WezTerm => Some("org.wezfurlong.wezterm"),
            _ => None,
        }
    }

    /// macOS application name used with `open -a`.
    #[must_use]
    pub fn macos_app(self) -> Option<&'static str> {
        match self {
            Self::Ghostty => Some("Ghostty"),
            Self::WezTerm => Some("WezTerm"),
            Self::Kitty => Some("kitty"),
            Self::Alacritty => Some("Alacritty"),
            Self::MacOsTerminal => Some("Terminal"),
            Self::Foot | Self::WindowsTerminal | Self::GnomeTerminal | Self::Konsole => None,
        }
    }

    /// Parse a binary name, `$TERMINAL` value, WM class, or macOS app name.
    ///
    /// Any directory prefix and a trailing `.exe` are ignored, and matching is
    /// case-insensitive, so `/usr/bin/ghostty` and `WezTerm.exe` both resolve.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        let base = name.trim().rsplit(['/', '\\']).next().unwrap_or(name);
        let lowered = base.to_ascii_lowercase();
        let stem = lowered.strip_suffix(".exe").unwrap_or(&lowered);
        match stem {
            "ghostty" | "com.mitchellh.ghostty" => Some(Self::Ghostty),
            "wezterm" | "wezterm-gui" | "org.wezfurlong.wezterm" => Some(Self::WezTerm),
            "kitty" => Some(Self::Kitty),
            "alacritty" => Some(Self::Alacritty),
            "foot" => Some(Self::Foot),
            "wt" | "windows-terminal" => Some(Self::WindowsTerminal),
            "gnome-terminal" => Some(Self::GnomeTerminal),
            "konsole" => Some(Self::Konsole),
            "open" | "terminal" => Some(Self::MacOsTerminal),
            _ => None,
        }
    }

    /// Open `inner` in a new tab of a running instance where the terminal
    /// supports it, otherwise fall back to a new window ([`Self::wrap_command`]).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the wrapped argv cannot be built.
    pub fn wrap_new_tab(
        self,
        inner: &LaunchSpec,
        title: Option<&str>,
    ) -> Result<LaunchSpec, CoreError> {
        match self {
            Self::Ghostty => GhosttyAdapter.wrap_new_tab(inner, title),
            Self::WezTerm => {
                // `wezterm cli spawn` reuses the running multiplexer GUI; the
                // terminal has no title flag, so `title` is ignored here.
                let mut args = vec!["cli".to_owned(), "spawn".to_owned(), "--".to_owned()];
                args.push(inner.program.clone());
                args.extend(inner.args.iter().cloned());
                Ok(LaunchSpec {
                    program: self.binary().to_owned(),
                    args,
                    env: inner.env.clone(),
                })
            }
            other => other.wrap_command(inner, title),
        }
    }
}

/// Strip control characters and neutralize `;`, which `wt.exe` treats as a
/// command delimiter even inside an argument.
fn sanitize_windows_terminal_title(title: &str) -> String {
    let mut sanitized = String::with_capacity(title.len());
    for character in title.chars() {
        if character.is_control() {
            continue;
        }
        sanitized.push(if character == ';' { '-' } else { character });
    }
    sanitized
}

impl TerminalAdapter for TerminalKind {
    fn name(&self) -> &'static str {
        self.binary()
    }

    fn wrap_command(
        &self,
        inner: &LaunchSpec,
        title: Option<&str>,
    ) -> Result<LaunchSpec, CoreError> {
        let kind = *self;
        if kind == Self::Ghostty {
            return GhosttyAdapter.wrap_command(inner, title);
        }

        let mut args = Vec::new();
        match kind {
            // Unreachable, handled above; kept for exhaustiveness.
            Self::Ghostty => {}
            Self::WezTerm => args.extend(["start".to_owned(), "--".to_owned()]),
            Self::Kitty => {
                if let Some(title) = title {
                    args.extend(["--title".to_owned(), title.to_owned()]);
                }
                args.push("--".to_owned());
            }
            Self::Alacritty => {
                if let Some(title) = title {
                    args.extend(["--title".to_owned(), title.to_owned()]);
                }
                args.push("-e".to_owned());
            }
            Self::Foot => {
                if let Some(title) = title {
                    args.push(format!("--title={title}"));
                }
                args.push("--".to_owned());
            }
            Self::WindowsTerminal => {
                args.extend(["-w".to_owned(), "0".to_owned(), "new-tab".to_owned()]);
                if let Some(title) = title {
                    args.extend(["--title".to_owned(), sanitize_windows_terminal_title(title)]);
                }
                args.push("--".to_owned());
            }
            Self::GnomeTerminal => {
                args.push("--tab".to_owned());
                if let Some(title) = title {
                    args.push(format!("--title={title}"));
                }
                args.push("--".to_owned());
            }
            Self::Konsole => args.extend(["--new-tab".to_owned(), "-e".to_owned()]),
            Self::MacOsTerminal => {
                args.extend(["-a".to_owned(), "Terminal".to_owned(), "--args".to_owned()])
            }
        }

        args.push(inner.program.clone());
        args.extend(inner.args.iter().cloned());

        Ok(LaunchSpec {
            program: kind.binary().to_owned(),
            args,
            env: inner.env.clone(),
        })
    }
}

/// When set, all host window-focus attempts are skipped without spawning
/// desktop helpers. Integration tests can set this via
/// [`disable_host_focus_for_tests`].
static HOST_FOCUS_DISABLED: AtomicBool = AtomicBool::new(false);

/// Disable host window-focus commands for the remainder of the process.
///
/// Intended for integration tests that exercise terminal launching without
/// touching the host desktop. Unit tests are already guarded by `cfg!(test)`,
/// and `PYLORA_DISABLE_HOST_FOCUS=1` offers the same escape hatch to any
/// subprocess.
pub fn disable_host_focus_for_tests() {
    HOST_FOCUS_DISABLED.store(true, Ordering::Relaxed);
}

/// Whether host focus commands must be skipped (tests, env var, or runtime
/// test hook).
fn host_focus_disabled() -> bool {
    HOST_FOCUS_DISABLED.load(Ordering::Relaxed)
        || cfg!(test)
        || std::env::var_os("PYLORA_DISABLE_HOST_FOCUS").is_some()
}

/// Whether `path` is a regular file the current user may execute.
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

/// Locate `binary` in an explicit list of search directories.
fn find_in_path_in(binary: &str, dirs: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    dirs.into_iter()
        .map(|dir| dir.join(binary))
        .find(|candidate| is_executable_file(candidate))
}

/// Locate `binary` in `PATH` without spawning anything or adding a crate.
fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    find_in_path_in(binary, std::env::split_paths(&path))
}

/// Installed terminals for this OS, most preferred first.
///
/// `$TERMINAL` wins when it names a known terminal that exists in `PATH`.
#[must_use]
pub fn detect_available_terminals() -> Vec<TerminalKind> {
    let mut detected: Vec<TerminalKind> = Vec::new();

    if let Some(preferred) = std::env::var_os("TERMINAL")
        .and_then(|value| value.into_string().ok())
        .filter(|value| !value.trim().is_empty())
        .and_then(|value| TerminalKind::from_name(&value))
        && find_in_path(preferred.binary()).is_some()
    {
        detected.push(preferred);
    }

    for kind in PLATFORM_TERMINALS {
        if !detected.contains(kind) && find_in_path(kind.binary()).is_some() {
            detected.push(*kind);
        }
    }

    detected
}

/// Best-effort focus of an already running terminal window; never fails.
///
/// Supported compositors: Hyprland, Sway, KDE Plasma Wayland (`kdotool`), and
/// any EWMH X11 window manager (`wmctrl`, then `xdotool`). macOS uses
/// `open -a`; Windows focuses the window by its window class via `user32.dll`.
pub fn focus_terminal_window(kind: TerminalKind) {
    if host_focus_disabled() {
        return;
    }

    #[cfg(target_os = "linux")]
    {
        let Some(class) = kind.wm_class() else {
            return;
        };
        if std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some() {
            focus_hyprland_window(class);
        } else if std::env::var_os("SWAYSOCK").is_some() {
            run_quietly("swaymsg", &[&format!("[app_id=\"{class}\"] focus")]);
        } else if find_in_path("kdotool").is_some() {
            run_quietly("kdotool", &["search", "--class", class, "windowactivate"]);
        } else if std::env::var_os("DISPLAY").is_some() {
            if find_in_path("wmctrl").is_some() {
                run_quietly("wmctrl", &["-x", "-a", class]);
            } else if find_in_path("xdotool").is_some() {
                run_quietly("xdotool", &["search", "--class", class, "windowactivate"]);
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(app) = kind.macos_app() {
            run_quietly("open", &["-a", app]);
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(class) = kind.windows_class() {
            focus_window_by_windows_class(class);
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = kind;
    }
}

/// Focus a previously launched session: activate its WezTerm pane when we
/// captured a pane id, then focus the terminal window best-effort.
///
/// `pane_id` is only ever passed to `wezterm` when it is non-empty ASCII
/// digits (the exact shape `wezterm cli spawn` prints), so a tampered or
/// future-formatted id can never smuggle extra argv into the CLI.
pub fn focus_session_target(kind: TerminalKind, pane_id: Option<&str>) {
    if host_focus_disabled() {
        return;
    }
    if kind == TerminalKind::WezTerm
        && let Some(pane_id) = pane_id.filter(|id| is_valid_pane_id(id))
    {
        run_quietly("wezterm", &["cli", "activate-pane", "--pane-id", pane_id]);
    }
    focus_terminal_window(kind);
}

/// Whether `pane_id` is a plain pane number (`wezterm cli spawn` output).
fn is_valid_pane_id(pane_id: &str) -> bool {
    !pane_id.is_empty() && pane_id.bytes().all(|byte| byte.is_ascii_digit())
}

/// Focus a Windows window by its window class via `user32.dll` (no new crates).
///
/// This is the crate's sole `unsafe` boundary: raw FFI into `user32.dll`, with a
/// null-terminated UTF-16 class name and a null-HWND check before any use.
#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
fn focus_window_by_windows_class(class: &str) {
    const SW_RESTORE: i32 = 9;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn FindWindowW(
            lp_class_name: *const u16,
            lp_window_name: *const u16,
        ) -> *mut std::ffi::c_void;
        fn IsIconic(hwnd: *mut std::ffi::c_void) -> i32;
        fn ShowWindow(hwnd: *mut std::ffi::c_void, cmd_show: i32) -> i32;
        fn SetForegroundWindow(hwnd: *mut std::ffi::c_void) -> i32;
    }
    let class_wide: Vec<u16> = class.encode_utf16().chain(std::iter::once(0)).collect();
    let hwnd = unsafe { FindWindowW(class_wide.as_ptr(), std::ptr::null()) };
    if hwnd.is_null() {
        return;
    }
    if unsafe { IsIconic(hwnd) } != 0 {
        unsafe {
            ShowWindow(hwnd, SW_RESTORE);
        }
    }
    unsafe {
        SetForegroundWindow(hwnd);
    }
}

/// Run a desktop helper with stdin/stdout/stderr closed, ignoring all failures.
fn run_quietly(program: &str, args: &[&str]) {
    let _ = Command::new(program)
        .args(args)
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// One workspace entry from `hyprctl clients -j` / `hyprctl activeworkspace -j`.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, serde::Deserialize)]
struct HyprlandWorkspace {
    id: i64,
    #[allow(dead_code)]
    #[serde(default)]
    name: String,
}

/// One client entry from `hyprctl clients -j` (only the fields focus needs).
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, serde::Deserialize)]
struct HyprlandClient {
    address: String,
    class: String,
    #[serde(rename = "initialClass", default)]
    initial_class: String,
    workspace: HyprlandWorkspace,
    #[serde(rename = "focusHistoryID", default)]
    focus_history_id: i64,
}

/// Whether `address` is a plain Hyprland window address (`0x` + hex digits).
///
/// Anything else (empty, missing prefix, non-hex, embedded separators) is
/// rejected so a tampered `hyprctl` response can never smuggle extra
/// dispatchers into the `--batch` string built from it.
#[cfg(any(target_os = "linux", test))]
fn is_valid_hyprland_address(address: &str) -> bool {
    address
        .strip_prefix("0x")
        .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Pick the most recently focused client matching `target_class` by `class`
/// or `initialClass` (case-insensitive), skipping malformed addresses.
#[cfg(any(target_os = "linux", test))]
fn select_hyprland_client<'a>(
    clients: &'a [HyprlandClient],
    target_class: &str,
) -> Option<&'a HyprlandClient> {
    clients
        .iter()
        .filter(|client| {
            (client.class.eq_ignore_ascii_case(target_class)
                || client.initial_class.eq_ignore_ascii_case(target_class))
                && is_valid_hyprland_address(&client.address)
        })
        .min_by_key(|client| client.focus_history_id)
}

/// Build the `hyprctl --batch` string focusing `client`.
///
/// A regular workspace (including another one) is switched to first; a
/// negative workspace id means the window is minimized on a special
/// workspace, so it is moved onto the active workspace instead and focused
/// there.
#[cfg(any(target_os = "linux", test))]
fn build_hyprland_focus_batch(client: &HyprlandClient, active_workspace_id: Option<i64>) -> String {
    if client.workspace.id < 0 {
        let target_ws = active_workspace_id.filter(|&id| id > 0).unwrap_or(1);
        format!(
            "dispatch movetoworkspace {target_ws},address:{} ; dispatch focuswindow address:{} ; dispatch bringactivetotop",
            client.address, client.address
        )
    } else {
        format!(
            "dispatch workspace {} ; dispatch focuswindow address:{} ; dispatch bringactivetotop",
            client.workspace.id, client.address
        )
    }
}

/// Whether `hyprctl` stdout is a pure success acknowledgement.
///
/// `hyprctl --batch` exits 0 even when printing `error:` on stdout, so success
/// requires non-empty stdout where every non-empty line trimmed equals `ok`.
#[cfg(any(target_os = "linux", test))]
fn hyprctl_stdout_is_ok(stdout: &str) -> bool {
    let mut saw_ok = false;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed != "ok" {
            return false;
        }
        saw_ok = true;
    }
    saw_ok
}

/// Run `hyprctl` with `args` and report genuine success (see
/// [`hyprctl_stdout_is_ok`]): exit status 0 alone is not enough.
#[cfg(target_os = "linux")]
fn run_hyprctl_ok(args: &[&str]) -> bool {
    let Ok(output) = Command::new("hyprctl")
        .args(args)
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    output.status.success() && std::str::from_utf8(&output.stdout).is_ok_and(hyprctl_stdout_is_ok)
}

/// Build the Hyprland 0.57+ Lua-mode focus command for `client`.
///
/// Only positive workspace ids can be focused this way; a window on a special
/// workspace (negative id) returns `None` so the caller falls back cleanly.
#[cfg(any(target_os = "linux", test))]
fn build_hyprland_lua_focus(client: &HyprlandClient) -> Option<String> {
    if client.workspace.id > 0 {
        Some(format!(
            "hl.dsp.focus({{ workspace = {} }})",
            client.workspace.id
        ))
    } else {
        None
    }
}

/// Focus a terminal window on Hyprland by its exact address.
///
/// `dispatch focuswindow class:<class>` alone does not surface a window on
/// another workspace or one minimized onto a special workspace, so resolve
/// the client first and batch the workspace switch / move with the focus.
/// Any failure falls back to the plain class-based dispatch.
#[cfg(target_os = "linux")]
fn focus_hyprland_window(class: &str) {
    let selected = (|| -> Option<HyprlandClient> {
        let output = Command::new("hyprctl")
            .args(["clients", "-j"])
            .env_remove("PYLORA_VAULT_PASSPHRASE")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let clients: Vec<HyprlandClient> = serde_json::from_slice(&output.stdout).ok()?;
        select_hyprland_client(&clients, class).cloned()
    })();
    let Some(client) = selected else {
        run_quietly(
            "hyprctl",
            &["dispatch", "focuswindow", &format!("class:{class}")],
        );
        return;
    };
    let active_workspace_id = if client.workspace.id < 0 {
        Command::new("hyprctl")
            .args(["activeworkspace", "-j"])
            .env_remove("PYLORA_VAULT_PASSPHRASE")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|output| output.status.success())
            .and_then(|output| serde_json::from_slice::<HyprlandWorkspace>(&output.stdout).ok())
            .map(|workspace| workspace.id)
    } else {
        None
    };
    let batch = build_hyprland_focus_batch(&client, active_workspace_id);
    if run_hyprctl_ok(&["--batch", &batch]) {
        return;
    }
    // Hyprland 0.57+ Lua mode rejects the classic batch dispatchers; retry
    // with the Lua `hl.dsp.focus` command when the workspace allows it.
    if let Some(lua) = build_hyprland_lua_focus(&client) {
        run_hyprctl_ok(&["dispatch", &lua]);
    }
}

/// The `pylora` CLI sitting next to the current executable, if any.
fn sibling_pylora_binary() -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let name = if cfg!(windows) {
        "pylora.exe"
    } else {
        "pylora"
    };
    let candidate = dir.join(name);
    candidate.is_file().then_some(candidate)
}

/// Run `status()` on `spec` and report whether it exited successfully.
fn ran_successfully(spec: &LaunchSpec) -> bool {
    Command::new(&spec.program)
        .args(&spec.args)
        .envs(&spec.env)
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .status()
        .is_ok_and(|status| status.success())
}

/// Whether `inner` may be handed to a terminal's new-tab IPC.
///
/// The IPC paths (`ghostty +new-tab`, `wezterm cli spawn`) run the command
/// inside an *already running* terminal process, so the child inherits that
/// process's environment instead of the one attached to `inner`. An askpass
/// handoff carried in `spec.env` would be dropped and the login would hang on a
/// prompt, so those launches spawn a fresh window instead. Pylora's own handoff
/// no longer uses the environment (it travels in the wrapper's argv), which is
/// why askpass launches may reuse a running window; the checks below stay as a
/// defence against any other caller attaching the variables directly.
#[must_use]
fn should_use_new_tab_ipc(inner: &LaunchSpec) -> bool {
    !inner.env.contains_key("PYLORA_ASKPASS_SOCK") && !inner.env.contains_key("SSH_ASKPASS")
}

/// Launch `inner` in an external terminal, auto-detecting one when `preferred`
/// is `None`.
///
/// A sibling `pylora` CLI wraps the command in `exec --hold-on-error`, so a
/// failed login stays visible for copying. Terminals that can open a tab in a
/// running instance do so, then the existing window is focused best-effort,
/// except when an `SSH_ASKPASS` handoff must keep its environment.
///
/// # Errors
///
/// Returns [`CoreError::Adapter`] when no supported terminal is installed or the
/// chosen terminal cannot be spawned.
/// Outcome of [`launch_in_terminal_with_info`]: the user-facing message plus
/// the terminal actually used and, for WezTerm new-tab spawns, the pane id
/// `wezterm cli spawn` printed (so a later launch can focus that exact pane).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchTerminalResult {
    pub message: String,
    pub terminal: TerminalKind,
    pub pane_id: Option<String>,
}

/// [`launch_in_terminal`] message-only delegate over [`launch_in_terminal_with_info`].
pub fn launch_in_terminal(
    inner: &LaunchSpec,
    title: Option<&str>,
    preferred: Option<TerminalKind>,
) -> Result<String, CoreError> {
    launch_in_terminal_with_info(inner, title, preferred).map(|result| result.message)
}

/// Launch `inner` in an external terminal and report which terminal (and
/// WezTerm pane, when the new-tab IPC path was used) actually served it.
///
/// # Errors
///
/// Returns [`CoreError::Adapter`] when no supported terminal is installed or the
/// chosen terminal cannot be spawned.
pub fn launch_in_terminal_with_info(
    inner: &LaunchSpec,
    title: Option<&str>,
    preferred: Option<TerminalKind>,
) -> Result<LaunchTerminalResult, CoreError> {
    let kind = match preferred {
        Some(kind) => kind,
        None => detect_available_terminals()
            .into_iter()
            .next()
            .ok_or_else(|| {
                CoreError::Adapter("no supported terminal emulator found in PATH".to_owned())
            })?,
    };

    let effective = match sibling_pylora_binary() {
        Some(bin) => wrap_with_hold_on_error(inner, &bin),
        None => inner.clone(),
    };

    let outcome = |message: String, pane_id: Option<String>| LaunchTerminalResult {
        message,
        terminal: kind,
        pane_id,
    };
    match kind {
        TerminalKind::Ghostty => {
            let ipc = should_use_new_tab_ipc(&effective);
            if ipc && ran_successfully(&GhosttyAdapter.wrap_new_tab(&effective, title)?) {
                focus_terminal_window(kind);
                return Ok(outcome("Opened new tab in Ghostty".to_owned(), None));
            }
            let spec = if ipc {
                GhosttyAdapter.wrap_single_instance(&effective, title)?
            } else {
                // An askpass handoff must not travel through Ghostty's
                // single-instance IPC either: only a direct spawn carries
                // `Command::envs(&spec.env)` to the child.
                GhosttyAdapter.wrap_command(&effective, title)?
            };
            spawn_launch_spec(&spec)?;
            focus_terminal_window(kind);
            Ok(outcome("Launched Ghostty window".to_owned(), None))
        }
        TerminalKind::WezTerm => {
            if should_use_new_tab_ipc(&effective) {
                let spec = kind.wrap_new_tab(&effective, title)?;
                // Capture stdout: `wezterm cli spawn` prints the new pane id,
                // which lets a later launch focus this exact pane.
                if let Ok(output) = Command::new(&spec.program)
                    .args(&spec.args)
                    .envs(&spec.env)
                    .env_remove("PYLORA_VAULT_PASSPHRASE")
                    .output()
                    && output.status.success()
                {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    let trimmed = stdout.trim();
                    let pane_id = is_valid_pane_id(trimmed).then(|| trimmed.to_owned());
                    focus_terminal_window(kind);
                    return Ok(outcome("Opened new tab in WezTerm".to_owned(), pane_id));
                }
            }
            spawn_launch_spec(&kind.wrap_command(&effective, title)?)?;
            focus_terminal_window(kind);
            Ok(outcome("Launched in WezTerm".to_owned(), None))
        }
        // `wt.exe -w 0 new-tab` reuses the existing window; focus it too so a
        // minimized Windows Terminal is restored and brought to the foreground.
        TerminalKind::WindowsTerminal => {
            spawn_launch_spec(&kind.wrap_command(&effective, title)?)?;
            focus_terminal_window(kind);
            Ok(outcome(
                "Opened new tab in Windows Terminal".to_owned(),
                None,
            ))
        }
        TerminalKind::Kitty
        | TerminalKind::Alacritty
        | TerminalKind::Foot
        | TerminalKind::GnomeTerminal
        | TerminalKind::Konsole
        | TerminalKind::MacOsTerminal => {
            spawn_launch_spec(&kind.wrap_command(&effective, title)?)?;
            focus_terminal_window(kind);
            Ok(outcome(
                format!("Launched in {}", kind.display_name()),
                None,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn inner_spec() -> LaunchSpec {
        LaunchSpec {
            program: "ssh".to_owned(),
            args: vec!["--".to_owned(), "alice@example.com".to_owned()],
            env: BTreeMap::from([("TERM".to_owned(), "xterm-256color".to_owned())]),
        }
    }

    fn argv(kind: TerminalKind, title: Option<&str>) -> (String, Vec<String>) {
        let inner = inner_spec();
        let spec = kind.wrap_command(&inner, title).expect("wrapped");
        assert_eq!(spec.env, inner.env, "inner env preserved for {kind:?}");
        (spec.program, spec.args)
    }

    #[test]
    fn askpass_handoffs_never_take_the_terminal_new_tab_ipc() {
        // A plain launch may reuse a running terminal's tab.
        assert!(should_use_new_tab_ipc(&inner_spec()));

        // Askpass variables in the environment must never take the IPC path: it
        // drops the child environment, so SSH would lose its askpass socket.
        for key in ["PYLORA_ASKPASS_SOCK", "SSH_ASKPASS"] {
            let mut inner = inner_spec();
            inner.env.insert(key.to_owned(), "value".to_owned());
            assert!(
                !should_use_new_tab_ipc(&inner),
                "askpass env {key} must bypass the new-tab IPC"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn askpass_handoff_wrappers_reuse_the_new_tab_ipc() {
        use std::path::Path;

        use pylora_core::SecretString;

        // A raw ssh spec is wrapped in `pylora exec` with a handoff file, so the
        // askpass material is in argv and the new-tab IPC can be reused.
        let mut spec = inner_spec();
        let _handle = crate::attach_ssh_askpass(
            &mut spec,
            SecretString::from("hunter2".to_owned()),
            Path::new("/opt/pylora/pylora"),
        )
        .expect("attach askpass");
        assert!(should_use_new_tab_ipc(&spec));
        assert_eq!(spec.args.first().map(String::as_str), Some("exec"));

        // `hold-on-error` must not nest a second wrapper around it.
        let held = wrap_with_hold_on_error(&spec, Path::new("/opt/pylora/pylora"));
        assert_eq!(held, spec);

        // A recorded session does not hold the tab open by itself, so it must
        // be wrapped in `pylora exec --hold-on-error`.
        let record = LaunchSpec {
            program: "/opt/pylora/pylora".to_owned(),
            args: ["record", "--vault-root", "/tmp/vault", "--", "ssh"]
                .map(str::to_owned)
                .to_vec(),
            env: inner_spec().env,
        };
        assert!(should_use_new_tab_ipc(&record));
        let held_record = wrap_with_hold_on_error(&record, Path::new("/opt/pylora/pylora"));
        assert_eq!(held_record.program, "/opt/pylora/pylora");
        assert_eq!(
            held_record.args,
            [
                "exec",
                "--hold-on-error",
                "--",
                "/opt/pylora/pylora",
                "record",
                "--vault-root",
                "/tmp/vault",
                "--",
                "ssh",
            ]
            .map(str::to_owned)
            .to_vec()
        );
    }

    #[test]
    fn ghostty_delegates_to_the_v1_adapter() {
        let (program, args) = argv(TerminalKind::Ghostty, Some("prod"));
        assert_eq!(program, "ghostty");
        assert_eq!(
            args,
            ["--title=prod", "-e", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );

        let (program, args) = argv(TerminalKind::Ghostty, None);
        assert_eq!(program, "ghostty");
        assert_eq!(
            args,
            ["-e", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );
    }

    #[test]
    fn wezterm_starts_a_window_with_a_terminator() {
        let (program, args) = argv(TerminalKind::WezTerm, Some("prod"));
        assert_eq!(program, "wezterm");
        assert_eq!(
            args,
            ["start", "--", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );

        let tab = TerminalKind::WezTerm
            .wrap_new_tab(&inner_spec(), Some("prod"))
            .expect("tab spec");
        assert_eq!(tab.program, "wezterm");
        assert_eq!(
            tab.args,
            ["cli", "spawn", "--", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );
    }

    #[test]
    fn kitty_takes_a_title_then_a_terminator() {
        let (program, args) = argv(TerminalKind::Kitty, Some("prod"));
        assert_eq!(program, "kitty");
        assert_eq!(
            args,
            ["--title", "prod", "--", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );

        let (_, args) = argv(TerminalKind::Kitty, None);
        assert_eq!(
            args,
            ["--", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );
    }

    #[test]
    fn alacritty_uses_e_to_execute() {
        let (program, args) = argv(TerminalKind::Alacritty, Some("prod"));
        assert_eq!(program, "alacritty");
        assert_eq!(
            args,
            ["--title", "prod", "-e", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );

        let (_, args) = argv(TerminalKind::Alacritty, None);
        assert_eq!(
            args,
            ["-e", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );
    }

    #[test]
    fn foot_takes_an_inline_title_then_a_terminator() {
        let (program, args) = argv(TerminalKind::Foot, Some("prod"));
        assert_eq!(program, "foot");
        assert_eq!(
            args,
            ["--title=prod", "--", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );

        let (_, args) = argv(TerminalKind::Foot, None);
        assert_eq!(
            args,
            ["--", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );
    }

    #[test]
    fn windows_terminal_reuses_window_zero_in_a_new_tab() {
        let (program, args) = argv(TerminalKind::WindowsTerminal, Some("prod"));
        assert_eq!(program, "wt.exe");
        assert_eq!(
            args,
            [
                "-w",
                "0",
                "new-tab",
                "--title",
                "prod",
                "--",
                "ssh",
                "--",
                "alice@example.com"
            ]
            .map(str::to_owned)
        );

        let (_, args) = argv(TerminalKind::WindowsTerminal, None);
        assert_eq!(
            args,
            ["-w", "0", "new-tab", "--", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );
    }

    #[test]
    fn windows_terminal_sanitizes_command_delimiters_in_title() {
        let (_, args) = argv(
            TerminalKind::WindowsTerminal,
            Some("prod; new-tab cmd /c calc\n\u{7}"),
        );
        let title_index = args
            .iter()
            .position(|arg| arg == "--title")
            .expect("--title flag");
        let title = &args[title_index + 1];
        assert!(
            !title.contains(';'),
            "title still carries delimiter: {title:?}"
        );
        assert!(!title.chars().any(char::is_control));
        assert_eq!(title, "prod- new-tab cmd /c calc");
    }

    #[test]
    fn gnome_terminal_opens_a_tab_with_an_inline_title() {
        let (program, args) = argv(TerminalKind::GnomeTerminal, Some("prod"));
        assert_eq!(program, "gnome-terminal");
        assert_eq!(
            args,
            [
                "--tab",
                "--title=prod",
                "--",
                "ssh",
                "--",
                "alice@example.com"
            ]
            .map(str::to_owned)
        );

        let (_, args) = argv(TerminalKind::GnomeTerminal, None);
        assert_eq!(
            args,
            ["--tab", "--", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );
    }

    #[test]
    fn konsole_opens_a_tab_and_executes_the_inner_command() {
        let (program, args) = argv(TerminalKind::Konsole, Some("prod"));
        assert_eq!(program, "konsole");
        assert_eq!(
            args,
            ["--new-tab", "-e", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );
    }

    #[test]
    fn macos_terminal_opens_the_app_with_the_inner_command() {
        let (program, args) = argv(TerminalKind::MacOsTerminal, Some("prod"));
        assert_eq!(program, "open");
        assert_eq!(
            args,
            ["-a", "Terminal", "--args", "ssh", "--", "alice@example.com"].map(str::to_owned)
        );
    }

    #[test]
    fn parses_known_terminal_names_and_rejects_unknown_ones() {
        for (name, kind) in [
            ("ghostty", TerminalKind::Ghostty),
            ("wezterm", TerminalKind::WezTerm),
            ("wt", TerminalKind::WindowsTerminal),
            ("wt.exe", TerminalKind::WindowsTerminal),
            ("kitty", TerminalKind::Kitty),
            ("alacritty", TerminalKind::Alacritty),
            ("foot", TerminalKind::Foot),
            ("konsole", TerminalKind::Konsole),
            ("gnome-terminal", TerminalKind::GnomeTerminal),
        ] {
            assert_eq!(TerminalKind::from_name(name), Some(kind), "name {name}");
            assert_eq!(TerminalKind::from_name(&name.to_uppercase()), Some(kind));
        }

        assert_eq!(TerminalKind::from_name("xterm"), None);
        assert_eq!(TerminalKind::from_name(""), None);
        assert_eq!(
            TerminalKind::from_name("/usr/bin/ghostty"),
            Some(TerminalKind::Ghostty)
        );
        assert_eq!(
            TerminalKind::from_name(r"C:\Program Files\WezTerm\wezterm-gui.exe"),
            Some(TerminalKind::WezTerm)
        );
    }

    #[test]
    fn pane_id_validation_accepts_only_ascii_digits() {
        assert!(is_valid_pane_id("0"));
        assert!(is_valid_pane_id("42"));
        assert!(!is_valid_pane_id(""));
        assert!(!is_valid_pane_id("42\n"));
        assert!(!is_valid_pane_id("-1"));
        assert!(!is_valid_pane_id("42; rm -rf /"));
        assert!(!is_valid_pane_id("42 43"));
    }

    fn hyprland_client(
        address: &str,
        class: &str,
        initial_class: &str,
        workspace_id: i64,
        focus_history_id: i64,
    ) -> HyprlandClient {
        HyprlandClient {
            address: address.to_owned(),
            class: class.to_owned(),
            initial_class: initial_class.to_owned(),
            workspace: HyprlandWorkspace {
                id: workspace_id,
                name: String::new(),
            },
            focus_history_id,
        }
    }

    #[test]
    fn hyprland_focus_batch_switches_to_another_regular_workspace() {
        let clients = vec![hyprland_client(
            "0x55f3a1",
            "com.mitchellh.ghostty",
            "",
            13,
            2,
        )];
        let selected =
            select_hyprland_client(&clients, "com.mitchellh.ghostty").expect("matching client");
        assert_eq!(
            build_hyprland_focus_batch(selected, None),
            "dispatch workspace 13 ; dispatch focuswindow address:0x55f3a1 ; dispatch bringactivetotop"
        );
    }

    #[test]
    fn hyprland_focus_batch_moves_a_minimized_client_to_the_active_workspace() {
        let clients = vec![hyprland_client(
            "0x55f3a1",
            "com.mitchellh.ghostty",
            "",
            -98,
            0,
        )];
        let selected =
            select_hyprland_client(&clients, "com.mitchellh.ghostty").expect("matching client");
        assert_eq!(
            build_hyprland_focus_batch(selected, Some(14)),
            "dispatch movetoworkspace 14,address:0x55f3a1 ; dispatch focuswindow address:0x55f3a1 ; dispatch bringactivetotop"
        );
        // Without a usable active workspace, fall back to workspace 1.
        for active in [None, Some(0), Some(-3)] {
            assert_eq!(
                build_hyprland_focus_batch(selected, active),
                "dispatch movetoworkspace 1,address:0x55f3a1 ; dispatch focuswindow address:0x55f3a1 ; dispatch bringactivetotop"
            );
        }
    }

    #[test]
    fn hyprland_selection_picks_the_lowest_focus_history_id() {
        let clients = vec![
            hyprland_client("0xaaa", "com.mitchellh.ghostty", "", 1, 7),
            hyprland_client("0xbbb", "com.mitchellh.ghostty", "", 2, 3),
            hyprland_client("0xccc", "other", "", 1, 0),
        ];
        let selected =
            select_hyprland_client(&clients, "com.mitchellh.ghostty").expect("matching client");
        assert_eq!(selected.address, "0xbbb");
        assert_eq!(selected.focus_history_id, 3);
    }

    #[test]
    fn hyprland_selection_matches_initial_class_case_insensitively() {
        let clients = vec![hyprland_client(
            "0xabc123",
            "ghostty",
            "COM.MITCHELLH.GHOSTTY",
            4,
            1,
        )];
        let selected =
            select_hyprland_client(&clients, "com.mitchellh.ghostty").expect("initialClass match");
        assert_eq!(selected.address, "0xabc123");
        // `class` matching is case-insensitive too.
        let clients = vec![hyprland_client(
            "0xdef456",
            "COM.MITCHELLH.GHOSTTY",
            "",
            4,
            1,
        )];
        assert!(select_hyprland_client(&clients, "com.mitchellh.ghostty").is_some());
    }

    #[test]
    fn hyprland_selection_rejects_malformed_addresses() {
        for address in [
            "",
            "0x",
            "55f3a1",
            "0X55f3a1",
            "0x55f3a1; dispatch exec rm -rf /",
            "0x55f3a1 0x1234",
            "0x55f3a1,address:0x1",
            "0xZZZ",
            "address:0x55f3a1",
        ] {
            assert!(!is_valid_hyprland_address(address), "address {address}");
            let clients = vec![hyprland_client(address, "com.mitchellh.ghostty", "", 1, 0)];
            assert!(
                select_hyprland_client(&clients, "com.mitchellh.ghostty").is_none(),
                "address {address} must never be selected"
            );
        }
        assert!(is_valid_hyprland_address("0x0"));
        assert!(is_valid_hyprland_address("0xABCDEF0123"));
    }

    #[test]
    fn hyprland_lua_focus_uses_positive_workspace_ids_only() {
        let client = hyprland_client("0x55f3a1", "com.mitchellh.ghostty", "", 13, 0);
        assert_eq!(
            build_hyprland_lua_focus(&client).as_deref(),
            Some("hl.dsp.focus({ workspace = 13 })")
        );

        let minimized = hyprland_client("0x55f3a1", "com.mitchellh.ghostty", "", -98, 0);
        assert_eq!(build_hyprland_lua_focus(&minimized), None);
    }

    #[test]
    fn hyprctl_stdout_ok_requires_only_ok_lines() {
        assert!(hyprctl_stdout_is_ok("ok\n"));
        assert!(hyprctl_stdout_is_ok("ok\nok\nok\n"));
        assert!(!hyprctl_stdout_is_ok("error: 3 ..."));
        assert!(!hyprctl_stdout_is_ok(""));
        assert!(!hyprctl_stdout_is_ok("ok\nerror: dispatch failed\n"));
        assert!(!hyprctl_stdout_is_ok("\n\n"));
    }

    #[test]
    fn windows_class_maps_windows_terminal_and_wezterm() {
        assert_eq!(
            TerminalKind::WindowsTerminal.windows_class(),
            Some("CASCADIA_HOSTING_WINDOW_CLASS")
        );
        assert_eq!(
            TerminalKind::WezTerm.windows_class(),
            Some("org.wezfurlong.wezterm")
        );
        for kind in [
            TerminalKind::Ghostty,
            TerminalKind::Kitty,
            TerminalKind::Alacritty,
            TerminalKind::Foot,
            TerminalKind::GnomeTerminal,
            TerminalKind::Konsole,
            TerminalKind::MacOsTerminal,
        ] {
            assert_eq!(kind.windows_class(), None, "kind {kind:?}");
        }
    }

    #[test]
    fn exposes_adaptive_metadata_per_terminal() {
        assert_eq!(TerminalKind::Ghostty.name(), "ghostty");
        assert_eq!(
            TerminalKind::Ghostty.wm_class(),
            Some("com.mitchellh.ghostty")
        );
        assert_eq!(TerminalKind::WezTerm.macos_app(), Some("WezTerm"));
        assert_eq!(TerminalKind::WindowsTerminal.wm_class(), None);
        assert_eq!(TerminalKind::MacOsTerminal.macos_app(), Some("Terminal"));
        assert_eq!(TerminalKind::Konsole.display_name(), "Konsole");
        assert_eq!(TerminalKind::ALL.len(), 9);
    }

    #[cfg(unix)]
    #[test]
    fn find_in_path_rejects_non_executable_files_on_unix() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "pylora-terminal-path-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos())
        ));
        fs::create_dir_all(&dir).expect("create temp dir");

        let non_exec = dir.join("ghostty");
        fs::write(&non_exec, b"").expect("write non-executable");
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).expect("chmod");

        assert!(!is_executable_file(&non_exec));
        assert_eq!(
            find_in_path_in("ghostty", [dir.clone()]),
            None,
            "non-executable candidate must be skipped"
        );

        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o755)).expect("chmod exec");
        assert!(is_executable_file(&non_exec));
        assert_eq!(find_in_path_in("ghostty", [dir.clone()]), Some(non_exec));

        let _ = fs::remove_dir_all(&dir);
    }
}
