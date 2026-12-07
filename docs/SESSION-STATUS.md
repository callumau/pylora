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
- **Milestone 6 — Live Git-Backed Vault & Real GUI Actions (`pylora-gui`):**
  - **On-disk `VaultRepository`:** `AppState::load_default()` binds the shell to `$XDG_DATA_HOME/pylora/vaults/default` (`~/.local/share/...` fallback, `%LOCALAPPDATA%` on Windows), opens the per-entity canonical JSON vault, initialises `.git` (with `ensure_vault_gitignore` and a local `Pylora User` identity fallback), and seeds `Production`/`Staging`/`Lab` plus the six starter connections into real `folders/…` and `connections/…` files committed as `vault: initialize default vault`. Encrypted vaults degrade to `locked` with structure-only counts, and the PQC `VaultRepository` remains the single on-disk format.
  - **Real `0600` overlay:** the local `LocalOverlay` is read/written through `OverlayStore` outside the working tree (`0700` dirs, `0600` atomic file), so personal identities never enter Git.
  - **Live Git History inspector tab:** `Details | Local Overlay | Git | Logs`, showing vault root, active branch, working-tree status (clean / changed files) and the newest commits with 7-char hashes, subject, author and timestamp.
  - **Real vault actions:** one-click **Import to Vault** for discovered `~/.ssh/config` hosts (parses `user@host:port`, writes + commits `vault: import <name>`), **Probe SSH Ciphers** (`probe_ssh_algorithms` → `apply_profile_to_extra`, committed as `vault: probe ssh ciphers for <name>`, tier shown in Details), and **Delete** (`vault: remove <name>`, deletion staged with `git add --`).
  - **Ctrl+click tag multi-select:** `select_tag(tag, multi)` replaces the filter on a normal click (second click clears) and toggles tags on Ctrl/Cmd+click, with a muted `Ctrl+click to multi-select` hint beside the tag header.
- **Verified green:**
  - `cargo fmt --all -- --check` (pass)
  - `cargo clippy --workspace --all-targets -- -D warnings` (pass, 0 warnings)
  - `cargo test --workspace` (164 passed, 0 failed)
  - `cargo build -p pylora-gui` (pass)

---

## 2. Next Session Priorities

1. **Welcome Guide Tour (`pylora-gui`):**
   - First-launch walkthrough that explains vaults, local overlays, discovered hosts, the Git history tab, and how launching hands off to Ghostty / FreeRDP / TigerVNC.
2. **Encrypted Vault Unlock Dialog in the GUI:**
   - Password and hybrid PQC recipient unlock prompts over `VaultRepository::unlock_with_password` / `unlock_with_recipient`, so a locked vault can reveal hosts without leaving the desktop app.
3. **Dedicated UI Polish & Design Session (`pylora-gui`):**
   - Refine visual hierarchy, typography, keyboard navigation (`Ctrl+K` command palette, `j`/`k`/`Enter`), and resizable panes.
4. **Full Interactive PTY Shim (`pylora record`):**
   - Upgrade `pylora record` to a true interactive PTY proxy (`portable-pty` or POSIX PTY) for full TUI/ncurses/interactive SSH fidelity.

---

## 3. Quick Verification Commands for Next Session

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

*(Optional supply-chain tools not yet installed on host: `cargo install cargo-deny cargo-audit`, then run `cargo deny check && cargo audit`.)*
