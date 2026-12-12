//! Cross-platform external terminal launching and best-effort window focus.
//!
//! Every terminal is described by pure argv builders ([`TerminalAdapter`]) — no
//! shell, no string interpolation — so a shared-vault host or title can never be
//! re-interpreted as shell syntax. Detection, focusing, and launching degrade
//! gracefully: a missing desktop helper or window manager simply leaves the new
//! window unfocused instead of failing the launch.

use std::path::PathBuf;
use std::process::{Command, Stdio};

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
                    args.extend(["--title".to_owned(), title.to_owned()]);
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

/// Locate `binary` in `PATH` without spawning anything or adding a crate.
fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(binary))
        .find(|candidate| candidate.is_file())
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
/// Supported compositors: Hyprland, Sway, and any EWMH X11 window manager with
/// `wmctrl`. macOS uses `open -a`; Windows Terminal focuses the reused window
/// itself, so Windows is a no-op.
pub fn focus_terminal_window(kind: TerminalKind) {
    #[cfg(target_os = "linux")]
    {
        let Some(class) = kind.wm_class() else {
            return;
        };
        if std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some() {
            run_quietly(
                "hyprctl",
                &["dispatch", "focuswindow", &format!("class:{class}")],
            );
        } else if std::env::var_os("SWAYSOCK").is_some() {
            run_quietly("swaymsg", &[&format!("[app_id=\"{class}\"] focus")]);
        } else if std::env::var_os("DISPLAY").is_some() && find_in_path("wmctrl").is_some() {
            run_quietly("wmctrl", &["-x", "-a", class]);
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(app) = kind.macos_app() {
            run_quietly("open", &["-a", app]);
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = kind;
    }
}

/// Run a desktop helper with stdin/stdout/stderr closed, ignoring all failures.
fn run_quietly(program: &str, args: &[&str]) {
    let _ = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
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
pub fn launch_in_terminal(
    inner: &LaunchSpec,
    title: Option<&str>,
    preferred: Option<TerminalKind>,
) -> Result<String, CoreError> {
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

    match kind {
        TerminalKind::Ghostty => {
            let ipc = should_use_new_tab_ipc(&effective);
            if ipc && ran_successfully(&GhosttyAdapter.wrap_new_tab(&effective, title)?) {
                focus_terminal_window(kind);
                return Ok("Opened new tab in Ghostty".to_owned());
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
            Ok("Launched Ghostty window".to_owned())
        }
        TerminalKind::WezTerm => {
            if should_use_new_tab_ipc(&effective)
                && ran_successfully(&kind.wrap_new_tab(&effective, title)?)
            {
                focus_terminal_window(kind);
                return Ok("Opened new tab in WezTerm".to_owned());
            }
            spawn_launch_spec(&kind.wrap_command(&effective, title)?)?;
            focus_terminal_window(kind);
            Ok("Launched in WezTerm".to_owned())
        }
        // `wt.exe -w 0 new-tab` reuses and focuses the existing window itself.
        TerminalKind::WindowsTerminal => {
            spawn_launch_spec(&kind.wrap_command(&effective, title)?)?;
            Ok("Opened new tab in Windows Terminal".to_owned())
        }
        TerminalKind::Kitty
        | TerminalKind::Alacritty
        | TerminalKind::Foot
        | TerminalKind::GnomeTerminal
        | TerminalKind::Konsole
        | TerminalKind::MacOsTerminal => {
            spawn_launch_spec(&kind.wrap_command(&effective, title)?)?;
            focus_terminal_window(kind);
            Ok(format!("Launched in {}", kind.display_name()))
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

        use secrecy::SecretString;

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
}
