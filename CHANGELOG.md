# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Integrated **AI-Assisted Terminal** (`@xterm/xterm` over Pylora's headless PTY) for both local shells (**Local → AI Terminal**) and SSH connections (right-click context menu and split **Launch** dropdown), with first-class `pi.dev` support plus extensible Claude, Codex, Gemini, OpenCode, and Ollama providers.
- Interactive **Autofill**, **Approve & Run**, and **Skip** command cards backed by server-side `SshCommandGuard` classification, bounded `Auto Read-Only (Strict)` exploration, network device profiles, per-host local risk overrides (`ai-terminal-settings.json`, `0600`), live tab preservation across pane switches, and toolbar controls (**Reconnect**, **Copy**, **Clear**, **Font zoom**, **Clear feed**).
- Switch/VTY anti-idle PTY keep-alive and OpenSSH `ServerAliveInterval` / `ServerAliveCountMax` with configurable `keepalive_max_idle_mins` so unattended sessions pause keep-alive and time out securely.
- Opt-in SSH `ForwardAgent`, **SFTP** quick launch, **Duplicate Connection**, and **Quick Connect** modal (`user@host:port` shorthand with optional save to vault).

### Security
- Hardened SFTP auto-login to apply OpenSSH authentication method pinning (`KbdInteractiveAuthentication=no`, `PasswordAuthentication=no` / `PreferredAuthentications=password`) inside `insert_ssh_auth_hardening`.
- Enforced `VaultRegistry` encrypted-vault downgrade and manifest-signer pinning across MCP (`open`, `vault_list`) and CLI (`connect`, `export`, `import`, `record`) paths, and fail-closed owner-only permission verification on immutable/read-only mounts.
- Hardened `SshCommandGuard` across piped stages, shell variable expansions/assignments, wrapper options, sticky PTY config-mode prompts (across `--More--` pagers and multi-line Junos `[edit]`), and network-device secret redaction (`enable password`, `password`, `secret`, `snmp-server`/`snmp-agent community`).
- Enforced shared-vault `(secret_ref, host)` approval in MCP SSH paths, uniform scope allowlists across MCP diagnostics/folders, `~/.ssh`-bounded SSH config discovery, streaming zeroizing JSON parsing for Keeper payloads, `0700` pre-creation on `git clone`, 1 MiB bounded `.gitignore` reads, and credential/option-host rejection on `git://` and `file://` URLs.

### Performance & Supply Chain
- Eliminated the 100 Hz idle accept spin in the session broker (blocking accept with clean `Drop` wakeup), switched PTY resize monitoring to a `Condvar` wait, added coalesced log flushing, cached compiled custom guard regexes, added streaming UTF-8 PTY decoding, and cached inactive-vault metadata/ML-DSA verification by mtime stamp.
- Added `[profile.release]` (`lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`) and scoped `tauri-plugin-updater`'s `zip` feature to Windows-only, eliminating `zip` and duplicate `nix` crates on Linux and macOS.
- Cut initial frontend JS bundle size by 82.7% (`798 kB` → `138 kB`) via `React.lazy` code-splitting and a dedicated lazy `xterm-vendor` chunk, isolated the 1-second auto-lock countdown from the root app tree, memoised `WorkspaceContext` and theme CSS updates, debounced catalogue search, and guarded background UI polls with `document.hidden`.

### Documentation
- Audited and updated `README.md`, `AGENTS.md`, `THREAT-MODEL.md`, ADRs, `docs/design/ui-layout.md`, and `docs/site/*.html` to match the live codebase accurately in Australian English.

## [0.1.11] - 2027-01-01

### Added
- Cross-platform package-manager installation detection (`WinGet`, `Scoop`, `Homebrew` cask/formula, `Pacman`/AUR with `paru`/`yay`, Debian/Ubuntu `dpkg`, Fedora/RHEL/openSUSE `rpm`, `Cargo`, `AppImage`, and standalone macOS/Windows bundles) surfaced immediately in **Settings → Updates**.
- Safe in-app package-manager upgrade execution for user-space / natively-elevating managers (`Homebrew`, `WinGet`, `Scoop`, `Cargo`) with bounded output capture, plus exact copyable upgrade commands for elevated Linux package managers (`pacman`/AUR, `apt`, `dnf`/`zypper`).
- External on-disk binary replacement detection while Pylora is running (tracking inode/mtime/size, `/proc/self/exe` replacement, macOS `Info.plist`, and Homebrew/Scoop stable symlinks) with a non-intrusive *"New version installed — restart to apply"* banner and **Restart Now** action.
- Graceful GitHub Releases fallback for package-manager update checks when `update-manifest.json` is absent (HTTP 404), while keeping strict fail-closed Hybrid PQC (`ML-DSA-87 + Ed25519`) verification for all in-app binary installs and any present manifest.
- Release workflow version-consistency guard verifying `Cargo.toml`, `tauri.conf.json`, and `ui/package.json` match the release tag, plus an offline-signing reminder summary.

## [0.1.10] - 2027-01-01

### Added
- Update check settings toggles, daily failure notification throttling, and configurable supply-chain soak cooldown.
- Collapsible MCP network filter presets, tag/regex command input, and searchable allowlist dropdowns.
- Individual notification dismissal and date formatting on older notification timestamps.

### Fixed
- Parallelized secret provider probes on startup, fixed startup snapshot race, and surfaced referenced provider health.
- Cross-platform CI scoping, Windows askpass `cfg` gating, and `cargo-deny` supply-chain fixes.

## [0.1.9] - 2026-12-29

### Fixed
- Added missing `plugins.updater` configuration (`pubkey`) in `crates/pylora-gui/tauri.conf.json` so `tauri-plugin-updater` initializes cleanly instead of panicking on startup.

## [0.1.8] - 2026-12-27

### Added
- Strict default-deny **Network Read-Only** (`network-read-only`) SSH command allowlist with built-in vendor presets (Cisco IOS/NX-OS/Arista EOS, Huawei VRP/H3C Comware, Juniper JunOS, MikroTik RouterOS, FortiOS/Palo Alto PAN-OS) and safe pipe-filter validation (`| include`, `| match`, `| section`, etc., automatically blocking `c t`, `sy`, `wr`, `rel`, `| redirect`, `| tee`, etc.).
- Interactive PTY config-mode prompt guard detecting `(config`, `[edit`, and Huawei `[Sysname]` prompts and blocking all writes except `end`/`exit`/`quit`.
- Updater-safe layered filter architecture: built-in rules ship in the binary so app updates automatically deliver new filters, while user overrides (`enabled_presets`, `disabled_builtin_ids`, `extra_allow_commands`, `extra_allow_pipes`, `extra_deny_patterns`) persist in `mcp-settings.json`.
- GUI **Settings → MCP Connector → Filters → Network** panel allowing users to inspect and toggle every built-in vendor preset and rule, plus edit custom allow/deny lists.

## [0.1.7] - 2026-12-27

### Added
- Local-only Model Context Protocol (MCP) connector (`pylora-mcp` crate and `pylora mcp` stdio JSON-RPC 2.0 server) with zero new external dependencies.
- Full catalog CRUD, bulk add, folder/subnet/tier sorting, SSH algorithm probing (`ssh_probe` / `ssh_probe_bulk`), local discovery, and Git commit tools for AI agents.
- One-shot `ssh_exec`, persistent interactive PTY sessions (`ssh_session_*`), and `open_terminal` routed through `SSH_ASKPASS`, VT100 cleaning, secret redaction, and `0600` local session logs.
- Hardened SSH Read-Only Command Guard intercepting `ssh_exec` and chunked PTY input to block switch/router config modes (`conf t`, `sys`, `system-view`, `reload`, etc.), destructive OS commands, shells/interpreters, redirections, and PTY control-byte bypasses.
- GUI MCP Connector settings panel (disabled by default, local-only) with granular allowlists down to vaults, folders, tags, and individual connections (`mcp-settings.json`, `0600`).

## [0.1.6] - 2026-12-18

### Added
- macOS `.pkg` installer with in-place upgrade over `/Applications/Pylora.app` and `/usr/local/bin/pylora` symlink.
- SLSA Build Level 3 provenance attestations for release artifacts.
- Hybrid PQC-signed cross-platform in-app auto-updater with cumulative changelog and explicit user confirmation.
- Offline 1Password-backed release build, SLSA verification, and signing automation script.

## [0.1.5] - 2026-12-18

### Fixed
- Convert PNG icons to 8-bit RGBA for macOS/Linux/Windows packaging.

### Added
- GUI startup smoke tests.

## [0.1.4] - 2026-12-17

### Added
- Tauri v2 native app packaging for macOS/Linux/Windows.
- Encrypted per-vault notification history and expandable toast details.
- Git history restore-to-commit.

### Security
- Security hardening across launcher, Git, and GUI.

## [0.1.3] - 2026-12-15

### Added
- macOS folder drag-and-drop.
- KeePassXC secret browser.
- Floating folder dropdown.
- RDP/VNC binary auto-detection and install hints.

### Fixed
- SSH DH-GEX stall detection.

## [0.1.2] - 2026-12-15

### Fixed
- CI/release Linux Tauri v2 frontend and native dependency fixes.
- macOS keychain fixes.

## [0.1.1] - 2026-12-14

### Security
- Disable SSH agent and pubkey auth during SSH cipher probes.

## [0.1.0] - 2026-12-08

### Added
- Initial cross-platform Pylora release: local-first PQC-encrypted Git vaults, SSH/RDP/VNC/Serial launcher, multi-provider secrets, VT100 session logging, and Tauri v2 desktop GUI & CLI.
