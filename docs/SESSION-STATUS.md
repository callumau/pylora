---
title: Pylora — Session Handoff & Build Roadmap
tags:
  - pylora
  - roadmap
  - status
  - handoff
status: active
created: 2026-12-06
---

<!-- markdownlint-disable MD025 -- frontmatter `title` is the document title; the H1 keeps plain Markdown viewers readable -->

# Pylora — Session Handoff & Build Roadmap

- **Last Updated:** 2026-12-07
- **Visibility:** Private / local-only Git repo (`main` branch, no remotes configured) while preparing for future GPLv3 open-source release.
- **Map of Content:** [[docs/README|Docs Index]] · [AGENTS.md](../AGENTS.md)

---

## 1. Completed So Far

- **Central Architecture & Security Rules:** [AGENTS.md](../AGENTS.md)
- **License & Supply Chain:** Verbatim GNU GPLv3 [LICENSE](../LICENSE) + [deny.toml](../deny.toml) (banning `openssl`, `openssl-sys`, `libgit2-sys`, `libssh2-sys`).
- **Obsidian Documentation & ADRs:**
  - [[0001-workspace-and-headless-core]]
  - [[0002-pqc-vault-encryption]]
  - [[0003-variable-overlay-and-team-sync]]
  - [[0004-terminal-logging-and-vt100]]
  - [[ui-layout]] (includes embedded [pylora-ui-layout.png](./design/pylora-ui-layout.png))
- **Local Excalidraw MCP Installed:** `mcp-excalidraw-server` v2.2.0 configured in `~/.gemini/config/mcp_config.json` (live canvas at `http://127.0.0.1:3000`).
- **Headless-First Rust Workspace (`Cargo.toml` + `Cargo.lock`):**
  - 8 crates: `pylora-core`, `pylora-vault`, `pylora-git`, `pylora-secrets`, `pylora-launcher`, `pylora-logging`, `pylora-cli` (binary `pylora`), `pylora-gui` (thin GPUI stub).
  - Minimal dependency footprint: **6 direct external crates**, **21 unique external crates** in the resolved normal graph.
- **Milestone 1 — Hybrid PQC Vault Engine (`pylora-vault`):**
  - Per-file `XChaCha20-Poly1305` AEAD with `HKDF-SHA3-256` per-file subkeys, 192-bit random nonces, and AAD binding vault ID + canonical path + schema version ([ADR-0002](./architecture/0002-pqc-vault-encryption.md)).
  - Vault Master Key wrapping: `Argon2id` (vault password mode, ≥64 MiB) and hybrid `ML-KEM-1024` + `X25519` multi-recipient team mode.
  - Hybrid `ML-DSA-87` + `Ed25519` manifest and trusted-command dual signatures, with zeroizing secret types.
- **Milestone 2 — Git Engine & Local Overlay (`pylora-git`, `pylora-vault`):**
  - **2a — Safe system Git engine:** argv-only `GitInvocation` builder + runner for `init`, `status`, `add`, `commit`, `log`, `diff`, `fetch`, `pull --ff-only`, `push`, and local config, with validated refs/remotes, `GIT_TERMINAL_PROMPT=0`, `--` separators, and defence-in-depth `.gitignore` entries.
  - **2b — Local `0600` overlay persistence:** `LocalOverlay` (vault/folder/tag vars + per-connection overrides) flattened into `pylora_core::VariableLayers`, persisted by `OverlayStore` under the platform config dir (`0700` dirs, `0600` canonical-JSON file, atomic rename) and rejected when it resolves inside the shared vault working tree ([ADR-0003](./architecture/0003-variable-overlay-and-team-sync.md)).
- **Milestone 3 — Secrets, External Launchers & CLI (`pylora-secrets`, `pylora-launcher`, `pylora-cli`):**
  - `OnePasswordProvider` (`op read`), `KeychainProvider` (OS-native CLI), `SshAgentProvider` (`ssh-add -L`), `ProviderStatus`, and `CompositeSecretProvider`.
  - `RdpProtocolAdapter` (FreeRDP), `VncProtocolAdapter` (TigerVNC), `SshConfigDiscovery` (`~/.ssh/config`), Unix `0600` one-shot `AskpassServer`/`fetch_askpass_secret`, and `spawn_launch_spec`.
  - `pylora-cli` commands wired: `pylora askpass`, `pylora discover`, `pylora status`, `pylora record`.
- **Milestone 4 — Session Log Writer & Store (`pylora-logging`):**
  - OSC sequence stripping in `VtCleaner`, `SessionLogStore` (`0700`/`0600` outside-vault enforcement), and `SessionLogWriter` streaming verbatim `.raw` + live VT100-cleaned `.log` + optional asciicast v2 `.cast`.
- **Milestone 5 — Initial GPUI Desktop App (`pylora-gui`):**
  - Launchable dark 3-pane **GPUI (`0.2.2`)** desktop app (`cargo run -p pylora-gui`): top command bar with protocol filters, PQC lock/unlock pill, live 1Password & SSH Agent status pills; left navigator with vaults, folders, tags, and live `~/.ssh/config` discovery; center connection table with working Ghostty/RDP/VNC launch; right tabbed inspector (Details + argv preview, Local Overlay provenance, Session Logs); and bottom status bar.
- **Verified green:**
  - `cargo fmt --all -- --check` (pass)
  - `cargo clippy --workspace --all-targets -- -D warnings` (pass, 0 warnings)
  - `cargo test --workspace` (149 passed, 0 failed)
  - `cargo build -p pylora-gui` (pass)

---

## 2. Next Session Priorities

1. **Dedicated UI Polish & Design Session (`pylora-gui`):**
   - Refine visual hierarchy, typography, keyboard navigation (`Ctrl+K` command palette, `j`/`k`/`Enter`), resizable panes, and real on-disk encrypted vault open/create/unlock/edit flows.
2. **Real Vault Persistence & Git Sync Wiring in GUI/CLI:**
   - Connect `pylora-gui` to live on-disk Git-backed PQC vaults (`pylora-vault` + `pylora-git`) instead of the initial demo seed catalog.
3. **Full Interactive PTY Shim (`pylora record`):**
   - Upgrade `pylora record` to a true interactive PTY proxy (`portable-pty` or POSIX PTY) for full TUI/ncurses/interactive SSH fidelity.

---

## 3. Quick Verification Commands for Next Session

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

*(Optional supply-chain tools not yet installed on host: `cargo install cargo-deny cargo-audit`, then run `cargo deny check && cargo audit`.)*
