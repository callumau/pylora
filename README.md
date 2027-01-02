# Pylora

> [!WARNING]
> **Early Alpha Software:** Pylora is under active development. Releases (`v0.x`) are pre-release alpha builds—expect breaking changes, rough edges, and incomplete features. It has not undergone an independent third-party cryptographic audit yet.

A **local-first, post-quantum encrypted, Git-driven remote connection manager and launcher** for **Linux, macOS, and Windows**.

![Pylora desktop workspace](docs/site/assets/screenshots/workspace-overview.png)

## Knowledge Base & Operator Guide

Browse the full documentation site on **GitHub Pages** ([callumau.github.io/pylora](https://callumau.github.io/pylora/)) or locally from [`docs/site/index.html`](docs/site/index.html):

- [**Getting Started & Initial Setup**](https://callumau.github.io/pylora/getting-started.html) — Install Pylora, configure your external terminal, initialise an encrypted Git vault, import `~/.ssh/config`, and launch sessions.
- [**Interface Layout & Key Features**](https://callumau.github.io/pylora/interface.html) — Visual tour of the 3-pane workspace, Command Palette (`Ctrl+K`), SSH Port Forwards (`-L`/`-R`/`-D`), VT100 session logging, Network Utilities, Serial Ports, Containers & WSL, and 12 bundled themes.
- [**Multi-Team Setup & Secrets**](https://callumau.github.io/pylora/teams-and-secrets.html) — Shared encrypted Git vaults with Hybrid PQC multi-recipient keys (`ML-KEM-1024 + X25519`), personal local overlays (`{{ user }}`), key rotation, and all 11 supported secret providers.
- [**Security & Keeping Yourself Secure**](https://callumau.github.io/pylora/security.html) — How Pylora enforces zero plaintext secrets in Git, zero `argv` leaks, and shared-vault injection defence — plus a practical operator security checklist.
- [**MCP & AI Agent Best Practices**](https://callumau.github.io/pylora/mcp-ai.html) — Safely connect Claude Desktop, Cursor, Antigravity, or Paseo via `pylora mcp` using read-only allowlists, PTY config-mode prompt guards, scope allowlists, and redacted `0600` audit logs.

## Highlights

- **Launcher-first, not a terminal emulator:** Organises SSH (with `-L`/`-R`/`-D` port forwards), RDP, VNC, Serial/UART, and Container/Kubernetes/WSL sessions and launches them in your preferred external terminal (**Ghostty**, Alacritty, Kitty, Foot, WezTerm, Windows Terminal, iTerm2, GNOME Terminal, Konsole) or native RDP/VNC/Serial client.
- **Post-quantum encrypted Git vaults:** Canonical one-file-per-entity JSON vaults stored in Git, with per-file `XChaCha20-Poly1305` encryption at rest, `Argon2id` password wrapping, multi-recipient team wrapping (`ML-KEM-1024 + X25519`), and dual manifest signatures (`ML-DSA-87 + Ed25519`).
- **No custom password database:** Stores only opaque secret references (`op://`, `bw://`, `keepassxc://`, `pass://`, `keeper://`, `protonpass://`, `dashlane://`, `doppler://`, `infisical://`, `keychain://`, `ssh-agent://`, `var://`) resolved strictly in memory at launch time.
- **Zero-trust team collaboration:** Share connection catalogues in Git while keeping personal usernames, keys, `(secret_ref, host)` approvals, and session logs strictly local (`0600`) outside Git.
- **Clean VT100 session logging:** Optional PTY wrapper capturing lossless `.raw` streams alongside VT100-cleaned, secret-redacted `.log` transcripts and asciicast v2 (`.cast`) files.
- **Local-only MCP connector (`pylora mcp`):** Disabled by default and read-only by default, with strict `network-read-only` allowlists, PTY config-mode blocking, granular vault/folder/tag/connection allowlists, and zero credential exposure to LLMs.
- **Headless-first Rust architecture:** All core logic lives in UI-agnostic Rust crates, paired with a first-class CLI (`pylora`) and a thin Tauri v2 desktop GUI (`pylora-gui`).

## Building from Source

Requires Rust (Edition 2024) and Node.js 22 (for the Tauri v2 frontend):

```bash
npm --prefix crates/pylora-gui/ui ci
npm --prefix crates/pylora-gui/ui run build
cargo test --workspace --locked
cargo build --workspace --locked
```

## Security & Project Docs

- [THREAT-MODEL.md](THREAT-MODEL.md) — Formal threat model and invariants
- [SECURITY.md](SECURITY.md) — Vulnerability reporting policy
- [CHANGELOG.md](CHANGELOG.md) — Release history

## License

Licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`).
