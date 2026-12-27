# Pylora

> [!WARNING]
> **Early Alpha Software:** Pylora is under active development. Releases (`v0.x`) are pre-release alpha builds—expect breaking changes, rough edges, and incomplete features. It has not undergone an independent third-party cryptographic audit yet.

A local-first, Git-driven remote connection manager and launcher for **Linux, macOS, and Windows**.

## Highlights

- **Launcher-first:** Organizes SSH, RDP, VNC, and Serial connections and launches them in your preferred external terminal emulator (Ghostty, Alacritty, Kitty, Foot, WezTerm, Windows Terminal, iTerm2, etc.) or native RDP/VNC client.
- **Encrypted Git vaults:** Canonical one-file-per-entity JSON vaults stored in Git, with per-file `XChaCha20-Poly1305` encryption at rest, `Argon2id` password wrapping, and hybrid post-quantum `ML-KEM-1024 + X25519` / `ML-DSA-87 + Ed25519` support.
- **No custom password database:** Stores only secret references and delegates credentials to external providers (1Password, KeePassXC, Bitwarden, `pass`, OS Keychain, SSH Agent).
- **Local overlays:** Share connection catalogs in Git while keeping personal usernames, keys, and overrides strictly local.
- **Session logging:** Optional PTY wrapper recording raw streams alongside VT100-cleaned `.log` transcripts and asciicast v2 (`.cast`) files.
- **Headless-first:** Core logic lives in UI-agnostic Rust crates, paired with a CLI (`pylora`) and a thin Tauri v2 desktop GUI (`pylora-gui`).

## Building from Source

Requires Rust (Edition 2024) and Node.js 22 (for the Tauri v2 frontend):

```bash
npm --prefix crates/pylora-gui/ui ci
npm --prefix crates/pylora-gui/ui run build
cargo test --workspace --locked
cargo build --workspace --locked
```

## Documentation

- [THREAT-MODEL.md](THREAT-MODEL.md) — Security architecture and threat model
- [SECURITY.md](SECURITY.md) — Vulnerability reporting policy
- [CHANGELOG.md](CHANGELOG.md) — Release history

## License

Licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`).
