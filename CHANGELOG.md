# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
