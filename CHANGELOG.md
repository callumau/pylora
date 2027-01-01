# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
