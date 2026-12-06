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

- **Last Updated:** 2026-12-06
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
  - Verified green:
    - `cargo fmt --all -- --check` (pass)
    - `cargo clippy --workspace --all-targets -- -D warnings` (pass, 0 warnings)
    - `cargo test --workspace` (37 passed, 0 failed)

---

## 2. Next Session Priorities

1. **Refine UI Layout via Excalidraw MCP:**
   - User can edit/redraw the layout on `http://127.0.0.1:3000` (or reload [pylora-ui-layout.png](./design/pylora-ui-layout.png) in Excalidraw) and ask the next session to read the canvas (`excalidraw` MCP `query_elements` / `get_canvas_screenshot`) and update [[ui-layout]].
2. **Milestone 1 — Hybrid PQC Vault Engine (`pylora-vault`):**
   - Implement per-file `XChaCha20-Poly1305` AEAD with `HKDF-SHA3-256` per-file subkeys and AAD binding.
   - Implement Vault Master Key (VMK) wrapping: `Argon2id` (vault password mode) + Hybrid `ML-KEM-1024` + `X25519` (multi-recipient team mode).
   - Implement Hybrid `ML-DSA-87` + `Ed25519` manifest & trusted-command signatures.
3. **Milestone 2 — Git Engine & Local Overlay (`pylora-git`, `pylora-vault`):**
   - Implement safe system `git` wrapper execution (`init`, `status`, `commit`, `log`, `diff`, `pull`/`push`) and local `0600` overlay loading/saving outside shared Git repos.
4. **Milestone 3 — Secrets & External Launchers (`pylora-secrets`, `pylora-launcher`, `pylora-cli`):**
   - Implement `1Password` (`op` CLI), OS Keychain, and SSH Agent providers.
   - Implement self-invoking `pylora askpass` helper over local IPC, Ghostty launcher, and FreeRDP/TigerVNC adapters.
5. **Milestone 4 — PTY Recording Shim (`pylora-logging`, `pylora-cli`):**
   - Implement `pylora record -- <cmd>` PTY wrapper writing unmodified `.raw` stdout + live VT100-cleaned `.log` (+ optional `.cast`).
6. **Milestone 5 — GPUI Desktop App (`pylora-gui`):**
   - Wire `gpui` + `gpui-component` matching the finalized Excalidraw UI layout.

---

## 3. Quick Verification Commands for Next Session

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

*(Optional supply-chain tools not yet installed on host: `cargo install cargo-deny cargo-audit`, then run `cargo deny check && cargo audit`.)*
