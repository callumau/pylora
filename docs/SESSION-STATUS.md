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

- **Last Updated:** 2026-12-16
- **Visibility:** Private GitHub repo [`callumau/pylora`](https://github.com/callumau/pylora) (`main`) while preparing for the future GPLv3 open-source release.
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
- **Headless-First Rust Workspace (`Cargo.toml` + `Cargo.lock`):**
  - 8 crates: `pylora-core`, `pylora-vault`, `pylora-git`, `pylora-secrets`, `pylora-launcher`, `pylora-logging`, `pylora-cli` (binary `pylora`), `pylora-gui` (**Tauri v2 + React + TypeScript + Tailwind CSS + Radix UI** desktop GUI: Rust backend in `crates/pylora-gui`, frontend in `crates/pylora-gui/ui`).
  - Minimal dependency footprint: **6 direct external crates**, **21 unique external crates** in the resolved normal graph.
- **Milestone 1 — Hybrid PQC Vault Engine (`pylora-vault`):**
  - Per-file `XChaCha20-Poly1305` AEAD with `HKDF-SHA3-256` per-file subkeys, 192-bit random nonces, and AAD binding vault ID + canonical path + schema version ([ADR-0002](./architecture/0002-pqc-vault-encryption.md)).
  - Vault Master Key wrapping: `Argon2id` (vault password mode, ≥64 MiB) and hybrid `ML-KEM-1024` + `X25519` multi-recipient team mode.
  - Hybrid `ML-DSA-87` + `Ed25519` manifest and trusted-command dual signatures, with zeroizing secret types.
  - **`VaultRepository`:** the single on-disk format — one canonical-JSON file per connection/folder, stable UUIDs, clean Git diffs when unencrypted and per-file AEAD when encrypted.
- **Milestone 2 — Safe System Git & Local Overlay (`pylora-git`, `pylora-vault`):**
  - **Safe system Git engine:** argv-only `GitInvocation` builder + runner for `init`, `status`, `add`, `commit`, `log`, `diff`, `fetch`, `pull --ff-only`, `push`, and local config, with validated refs/remotes, `GIT_TERMINAL_PROMPT=0`, and `--` separators — no `libgit2`/`libssh2`/OpenSSL.
  - Windows-safe vault history: `GitRepo::init`/`open` pin **`core.autocrlf=false`** repository-locally, so canonical LF-only vault files survive checkout on Windows and never produce churn commits.
  - **Local `0600` overlay persistence:** `LocalOverlay` (vault/folder/tag vars + per-connection overrides) flattened into `pylora_core::VariableLayers`, persisted by `OverlayStore` under the platform config dir (`0700` dirs, `0600` canonical-JSON file, atomic rename) and rejected when it resolves inside the shared vault working tree ([ADR-0003](./architecture/0003-variable-overlay-and-team-sync.md)).
- **Milestone 3 — Secrets, External Launchers & CLI (`pylora-secrets`, `pylora-launcher`, `pylora-cli`):**
  - **11 secret providers** behind `CompositeSecretProvider` / `ProviderStatus`: 1Password (`op`), Bitwarden (`bw`), KeePassXC (`keepassxc-cli`), `pass`, Keeper (`keeper`), Proton Pass (`pass-cli`), Dashlane (`dcli`), Doppler (`doppler`), Infisical (`infisical`), OS Keychain (`keychain://`), and SSH Agent (`ssh-add`).
  - `RdpProtocolAdapter` (FreeRDP), `VncProtocolAdapter` (TigerVNC), `SshProtocolAdapter`, `SshConfigDiscovery` (`~/.ssh/config`), and `spawn_launch_spec`.
  - Unix one-shot **`AskpassServer`** behind `SSH_ASKPASS`, kept compact enough for `sun_path` so it survives the short macOS Unix-socket limit, with `fetch_askpass_secret` as the CLI helper side.
  - **SSH cipher auto-discovery probe:** `probe_ssh_algorithms` walks a tiered NIST/CNSA rung list, filters every candidate through local `ssh -Q` support, records the negotiated profile into connection `extra`, and never weakens host-key checking.
  - **Cross-platform `TerminalKind` registry:** Ghostty, WezTerm, Kitty, Alacritty, Foot, Windows Terminal, GNOME Terminal, Konsole and macOS Terminal, with argv-only tab/window wrapping and **WM-agnostic focus** (no WM-specific tooling required).
  - `pylora-cli` commands wired: `pylora askpass`, `pylora discover`, `pylora record`, `pylora status`.
- **Milestone 4 — Session Logging & Interactive PTY (`pylora-logging`):**
  - OSC sequence stripping in `VtCleaner`, `SessionLogStore` (`0700`/`0600` outside-vault enforcement), and `SessionLogWriter` streaming verbatim `.raw` + live VT100-cleaned `.log` + optional asciicast v2 `.cast` through per-sink `BufWriter`s.
  - **`LogSettings` + `YYYY/MM` folder layout** (`LogFolderLayout::YearMonth` default, `Flat` opt-in) with a 1M-line stress test guarding throughput and memory.
  - **Interactive `portable-pty` shim:** `pylora record` is a real PTY proxy, so TUIs, ncurses apps and interactive SSH keep full fidelity inside the external terminal.
- **Milestone 5 — Tauri Desktop App (`pylora-gui` + `crates/pylora-gui/ui`):**
  - Launchable dark 3-pane **Tauri v2 + React + TypeScript + Tailwind CSS + Radix UI** app (`cargo run -p pylora-gui` / `crates/pylora-gui/ui` frontend): top command bar with protocol filters, PQC lock/unlock pill, live secret-provider & SSH Agent status pills; left navigator; center connection table; right tabbed inspector; bottom status bar. Headless Rust core stays UI-agnostic; the webview is a thin presentation layer over the full Tauri IPC boundary (`crates/pylora-gui/src/ipc.rs`), which never returns plaintext secrets in DTOs.
  - **Navigator:** vaults, nested (unfoldable) folder tree, virtual `Discovered (SSH)` folder, and foldable tag chips with **Ctrl/Cmd+click multi-select**.
  - **Keyboard navigation:** `j`/`k`/`Up`/`Down` move the highlighted row and `Enter` launches it, clamped at both ends.
  - **Security model documented in [THREAT-MODEL.md](../THREAT-MODEL.md):** principals/assets/surfaces S1–S7, including shared-vault secret-host approval, local overrides (never pushed to shared Git vaults), vault keychain passphrase caching (opt-in OS keychain storage of the vault passphrase), and the Tauri IPC boundary. Shared-vault secrets are only resolved for a host the operator has locally approved (`approve_secret_for_host`); local per-connection/folder/tag/vault overrides resolve at launch time and stay outside the Git working tree.
- **Milestone 6 — Live Git-Backed Vault, Settings & Logs UX (`pylora-gui`):**
  - **On-disk `VaultRepository`:** `AppState::load_default()` binds the shell to `$XDG_DATA_HOME/pylora/vaults/default` (`~/.local/share/...` fallback, `%LOCALAPPDATA%` on Windows), initialises `.git` (`ensure_vault_gitignore` + local `Pylora User` identity fallback), and seeds `Production`/`Staging`/`Lab` plus six starter connections as real committed files. Encrypted vaults degrade to `locked` with structure-only counts.
  - **Real vault actions:** one-click **Import to Vault** for discovered hosts, **Probe SSH Ciphers** (tier shown in Details), and **Delete**, each committed (`vault: import <name>`, `vault: probe ssh ciphers for <name>`, `vault: remove <name>`).
  - **Live Git History inspector tab:** `Details | Local Overlay | Git | Logs` with vault root, branch, working-tree status and newest commits (7-char hash, subject, author, timestamp).
  - **Persisted `AppSettings` (`src/settings.rs`):** canonical JSON at `$XDG_CONFIG_HOME/pylora/settings.json` (`%APPDATA%` on Windows), `0700` dir / `0600` file on Unix, storing the preferred terminal and `pylora_logging::LogSettings` (layout + `.cast`). Honors `preferred_terminal` on every SSH launch instead of always auto-detecting.
  - **Settings view:** header `Settings` button toggles a center-pane view with Terminal Emulator pills (`Auto-detect` + every terminal detected in `PATH`), the exact log directory in monospace plus **`Open Folder`**, `Year / Month (YYYY/MM)` vs `Flat` layout pills, `Raw (.raw)` / `Clean VT100 (.log)` always-on badges, an `Asciicast v2 (.cast): On/Off` toggle, and the `0700 dirs · 0600 files · strictly outside Git vaults` note.
  - **Logs folder UX:** the inspector Logs tab now shows `Log directory: …` (monospace), `Layout: YYYY/MM` or `Flat`, and an **`Open Logs Folder`** button that creates the directory `0700` and hands it to `xdg-open` / `open` / `explorer.exe` non-blocking.
- **Milestone 7 — Foundation Hardening & Polish (`feat/foundation-hardening`):**
  - **Logging overhaul:** streaming raw `.raw` + VT100-cleaned `.log` + optional asciicast `.cast` writers, `YYYY/MM` folder layout, OSC stripping, and streaming redaction through the ANSI-aware cleaner.
  - **Secrets hardening:** per-provider timeouts and non-hanging probe behavior across all 11 external secret providers, keeping the UI responsive when a password manager CLI stalls.
  - **Vault PQC completeness:** hybrid `ML-DSA-87` + `Ed25519` manifest signing and verification, multi-recipient `ML-KEM-1024` + `X25519` wrapping with recipient lifecycle/rotation, VMK keychain caching, and zeroizing JSON export/import for recipient and signing keypairs.
  - **Platform & protocol coverage:** Serial/UART device discovery and launcher support with a dedicated Local sidebar, native Windows `mstsc` and Linux Remmina RDP adapters, and the host-focus test guard so tests never steal desktop focus.
  - **Desktop UX & parity:** multi-select bulk connection actions (tag, move, launch, delete), launch-time runtime variable overrides, i18n foundation with de-jargon copy, and CLI parity for encrypted unlock, runtime vars, vault PQC, and serial launches.
  - **Code health:** workspace lint allowances removed, dead-code cleanup completed, and recipient-key unlock wired end-to-end from key JSON to decrypted vault load.
- **Completed full security audit & remediation:**
  - **Host-bound secret approval:** shared-vault `secret_ref` values only resolve for a `(vault_root, secret_ref, host)` triple the operator has locally approved; approvals persist owner-only outside every Git working tree.
  - **Target-bound `SSH_ASKPASS`:** one-shot askpass secrets are bound to the exact launch target, so a swapped or redirected launch cannot harvest a credential meant for another host.
  - **`VaultRegistry` pinning:** canonical vault roots are pinned locally to their vault id and encryption flag, rejecting a shared commit that flips `encrypted: true -> false` or claims another vault's id.
  - **Hard Git staging deny-list:** GUI Git sync stages only vault-owned paths (`vault.json`, `vault.key.json`, `.gitignore`, `folders/`, `connections/`, `identities/`); stray files elsewhere in the working tree are never staged, and `"."` is never used as a pathspec.
  - **Streaming/ANSI-aware log redaction:** session-log redaction runs through the streaming VT100/ANSI-aware cleaner, so secrets split across PTY chunks or hidden behind escape sequences cannot leak into `.log` / `.cast` artifacts.
  - **Locked-vault IPC enforcement:** while an encrypted vault is locked, the Tauri IPC boundary masks usernames, secret references and local overrides in DTOs and refuses approvals, launches and other vault reads until unlock.
  - **Add Connection / Unlock / Welcome Tour dialogs:** in-app add/edit connection forms, encrypted-vault unlock prompts (password and keychain variants), and the first-launch welcome guide tour are implemented over the headless core.
  - **Verified:** 796 workspace tests passing (see Verified green below).
- **Repository & hardened CI:**
  - Private GitHub repo [`callumau/pylora`](https://github.com/callumau/pylora) with `main` as the integration branch.
  - Hardened [`.github/workflows/ci.yml`](../.github/workflows/ci.yml): every action pinned to a 40-character commit SHA, `permissions: contents: read`, `persist-credentials: false`, and a 3-OS matrix (Linux, Windows, macOS) running fmt, clippy, tests, build and `cargo-deny` — all green.
- **Verified green:**
  - `cargo fmt --all -- --check` (pass)
  - `cargo clippy --workspace --all-targets -- -D warnings` (pass, 0 warnings)
  - `cargo test --workspace` (796 workspace tests passed, 0 failed; the parallel run can flake on `pylora-secrets` mock-CLI exec with `ETXTBSY` — a test-harness race, not product code)
  - Frontend (`crates/pylora-gui/ui`): `typecheck` (`tsc --noEmit`), IPC parity test, and `build` (`tsc --noEmit && vite build`) — all pass
  - `cargo build -p pylora-cli -p pylora-gui` (pass)

---

## 2. Foundation Status & Next Steps

The foundation is **complete and ready for feature growth**. All planned hardening work — logging overhaul, secrets timeouts, PQC vault signing and multi-recipient wrapping, VMK keychain caching, Serial/UART discovery and Local view, `mstsc`/Remmina RDP adapters, bulk actions, runtime overrides, i18n/de-jargon copy, CLI parity, host-focus test guard, and dead-code cleanup — has landed on `feat/foundation-hardening` with the workspace lint allowances removed.

Next work should focus on user-facing feature expansion built on the headless core crates, such as richer team vault workflows, additional protocols behind the existing `ProtocolAdapter`/`DeviceDiscovery` traits, and deeper desktop UX polish.

## 3. Quick Verification Commands for Next Session

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

*(Optional supply-chain tools not yet installed on host: `cargo install cargo-deny cargo-audit`, then run `cargo deny check && cargo audit`.)*
