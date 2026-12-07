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
- **Verified green:**
  - `cargo fmt --all -- --check` (pass)
  - `cargo clippy --workspace --all-targets -- -D warnings` (pass, 0 warnings)
  - `cargo test --workspace` (87 passed, 0 failed)

---

## 2. Next Session Priorities

1. **Optional — Refine UI Layout via Excalidraw MCP:**
   - User can edit/redraw the layout on `http://127.0.0.1:3000` (or reload [pylora-ui-layout.png](./design/pylora-ui-layout.png) in Excalidraw) and ask the next session to read the canvas (`excalidraw` MCP `query_elements` / `get_canvas_screenshot`) and update [[ui-layout]].
2. **Milestone 3 — Secrets & External Launchers (`pylora-secrets`, `pylora-launcher`, `pylora-cli`):**
   - Implement `1Password` (`op` CLI), OS Keychain, and SSH Agent providers.
   - Implement self-invoking `pylora askpass` helper over local IPC, Ghostty launcher, and FreeRDP/TigerVNC adapters.
3. **Milestone 4 — PTY Recording Shim (`pylora-logging`, `pylora-cli`):**
   - Implement `pylora record -- <cmd>` PTY wrapper writing unmodified `.raw` stdout + live VT100-cleaned `.log` (+ optional `.cast`).
4. **Milestone 5 — GPUI Desktop App (`pylora-gui`):**
   - Wire `gpui` + `gpui-component` matching the finalized Excalidraw UI layout.

---

## 3. Quick Verification Commands for Next Session

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

*(Optional supply-chain tools not yet installed on host: `cargo install cargo-deny cargo-audit`, then run `cargo deny check && cargo audit`.)*
