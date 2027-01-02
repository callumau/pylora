# AGENTS.md — Pylora

Central architecture, conventions, security invariants, and supply-chain rules for agents and contributors working on this repository. Keep this file updated as design decisions evolve.

---

## 1. Project Vision

A **local-first, ultra-secure, Git-driven remote connection manager and session launcher** for **Windows, macOS, and Linux**.

- **External launcher + guarded AI-Assisted Terminal:** Manages connection catalogues, secret references, tunnels/jumps, keep-alive profiles, and sessions — launching straight into the user's preferred external terminal emulators (**Ghostty**, Alacritty, Kitty, Foot, WezTerm, Windows Terminal, macOS Terminal, GNOME Terminal, Konsole) and native RDP/VNC/Serial clients (FreeRDP, `mstsc`, Remmina, TigerVNC, `tio`/`picocom`/`minicom`/`screen`/`cu`), plus an optional built-in **AI-Assisted Terminal** (`xterm.js` over Pylora's guarded headless PTY) with `pi.dev` and other AI CLIs.
- **Git-driven everywhere with encryption at rest:** Both personal local vaults and shared team vaults (GitHub/GitLab/Gitea) are Git repositories for full version history, auditability, branching, and PR-based reviews. Vaults support **per-file encryption at rest** (with vault password / KDF, optional OS keychain caching) so even infrastructure metadata (hostnames, IPs, ports, topology) is protected on remote Git hosts.
- **Zero-trust team collaboration with local overlays:** Teams share connection definitions and shared secret references in Git while each user binds personal variables/identities (e.g., personal SSH username, YubiKey/SSH key, personal password manager item) via a local overlay that is never pushed to the shared repo.
- **High-quality terminal session logging:** Optional PTY-wrapper logging inside the external terminal that always preserves the **raw PTY stdout stream** (for lossless safety/re-rendering) alongside a clean, readable `.log` produced via a proper VT100/ANSI state machine (no raw escape/cursor-jump/"space-to-expand" corruption) and optional asciicast v2 (`.cast`) capture.
- **Lightweight, minimal-dependency, high performance:** Native Rust binary with minimal external crates, minimal idle memory, and fast startup.
- **Licence & Visibility:** GNU General Public License v3.0 (**GPLv3**) — kept private/internal initially while preparing for open-source release.

---

## 2. Non-Negotiable Security Invariants

Every PR and code change MUST uphold these rules:

1. **Zero plaintext secrets in Git:** Passwords, passphrases, private keys, and tokens MUST NEVER be serialised into any Git-tracked vault file. Vault entries store only **secret references** (e.g., `op://...`, `keychain://...`, `ssh-agent://...`, `var://...`).
2. **Full Post-Quantum (Hybrid NIST Level-5) Encryption at Rest:** When vault encryption is enabled, each vault entity file is encrypted individually with `XChaCha20-Poly1305` (256-bit per-file subkey derived via `HKDF-SHA3-256`, 192-bit random nonce) with associated data (AAD) binding the vault ID, canonical file path, and format version to prevent file-swap or downgrade tampering. Vault master key (VMK) wrapping supports:
   - **Vault Password mode:** `Argon2id` (memory-hard, ≥64 MiB) wrapping the 256-bit VMK (128-bit post-quantum security against Grover's algorithm).
   - **Multi-Recipient Team PQC mode:** **Hybrid `ML-KEM-1024` (FIPS 203) + `X25519`** KEM combined via `SHA3-256`/`HKDF-SHA3-256` (AND-composed against "Harvest Now, Decrypt Later" and classical lattice breaks).
   - **Vault Integrity & Trust Signatures:** **Hybrid `ML-DSA-87` (FIPS 204) + `Ed25519`** dual signatures for vault manifests and trusted command/script approvals.
   - **SSH Transport PQC Hygiene:** Prefer OpenSSH post-quantum hybrid KEX (`mlkem768x25519-sha256` / `sntrup761x25519-sha512@openssh.com`) where supported, and never silently allow `StrictHostKeyChecking=no`.
3. **No custom password database:** Do not implement a standalone credential vault. Delegate secret storage strictly to external password managers (**1Password** first) and **standard OS keychains** (macOS Keychain, Windows Credential Manager, Linux Secret Service) + **SSH Agent**. OS keychains may optionally cache the unlocked vault encryption key.
4. **No secrets in process arguments (`argv`):** Never pass passwords or tokens via CLI flags (which leak via `ps` / Process Explorer). Use:
   - `SSH_ASKPASS` (self-invoking helper mode over a short-lived local IPC/pipe or one-time token) for SSH.
   - Stdin piping, OS credential APIs, or restricted temp files (`0600` on Unix / user-only ACL on Windows) that are securely wiped and unlinked immediately after client handoff for RDP/VNC.
5. **Zeroize secrets in memory:** Wrap all in-memory secret values and encryption keys in `pylora_core::SecretString` / `zeroize::Zeroizing`. Never implement `Display`, `Debug` (plaintext), or `Serialize` on secret types; never log secrets.
6. **Shared-vault injection defence:** Treat shared Git vaults as potentially untrusted input. Validate hostnames/ports/flags, never use shell-string interpolation when spawning processes (always use `Command::arg` arrays and `--` option terminators), and require explicit user trust/approval before executing any vault-defined custom command, `ProxyCommand`, or init script.
7. **Strict local overlay, policy & log isolation:** User-specific variable bindings, local overrides, `(secret_ref, host)` approvals, per-host AI terminal risk policies, cached metadata, and terminal session logs MUST live outside shared Git working trees (or strictly gitignored) with `0600` / user-only permissions so personal credentials, policies, or session transcripts can never be accidentally committed to a team repo.

---

## 3. Supply-Chain & Minimal-Dependency Policy

Reducing external dependencies is a first-class security goal:

1. **Prefer `std` and OS-native tools:** Do not add convenience crates for tasks easily written in safe `std` Rust.
2. **System `git` over heavy C/Git libraries:** Invoke the system `git` binary via strict `Command::arg` arrays (`GIT_TERMINAL_PROMPT=0`, explicit `--` separators) rather than pulling in `libgit2`/`libssh2`/`openssl` or massive pure-Rust git dependency trees. This minimises transitive crates and natively respects users' SSH configs, YubiKeys, GPG commit signing, and corporate proxies.
3. **Justify every crate:** Every new dependency in `Cargo.toml` must be well-known, actively maintained, GPLv3-compatible, and have a small transitive footprint. Prefer audited pure-Rust RustCrypto crates (`ml-kem`, `ml-dsa`, `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `argon2`, `sha3`, `hkdf`, `zeroize`, `serde` + `serde_json`) over C-FFI wrappers.
4. **Reproducible & audited builds:** Commit `Cargo.lock` to Git. Enforce `cargo audit` and `cargo deny` (`deny.toml`) to catch advisories, disallowed licences, and duplicate/unmaintained crates.

---

## 4. Architecture & Workspace Layout

### Headless-First Rule
All business logic MUST live in UI-agnostic Rust library crates. The Tauri v2 + React/TypeScript desktop crate is a thin presentation layer. This guarantees cross-platform headless testability, a first-class CLI/helper binary, and clean UI decoupling.

### Cargo Workspace Structure
```text
/
├── AGENTS.md                  # This file (central guide)
├── Cargo.toml                 # Workspace manifest (9 crates)
├── Cargo.lock                 # Committed for reproducible builds
├── .gitignore
├── .gitattributes             # Enforces LF line endings
├── crates/
│   ├── pylora-core/               # Domain models, variable/overlay resolution, validation, traits
│   ├── pylora-vault/              # One-entity-per-file JSON vault schema, PQC AEAD encryption & signing
│   ├── pylora-git/                # Safe system-git wrapper (init, commit, diff, history, sync)
│   ├── pylora-secrets/            # SecretProvider trait: 11 external providers + OS Keychain + SSH Agent
│   ├── pylora-launcher/           # ProtocolAdapter (SSH/SFTP/RDP/VNC/Serial/Containers), TerminalAdapter, askpass
│   ├── pylora-logging/            # PTY recording/keep-alive shim & VT100/ANSI state-machine clean log renderer
│   ├── pylora-mcp/                # Local stdio MCP server, SSH command guard, headless AI-assisted terminal engine
│   ├── pylora-cli/                # Headless CLI, self-invoked SSH_ASKPASS helper, PTY logger/exec shim, MCP entry
│   └── pylora-gui/                # Thin Desktop GUI (Tauri v2 + React + TypeScript + Tailwind CSS + custom primitives)
└── docs/
    ├── architecture/              # ADRs (Architecture Decision Records) & audits
    ├── design/                    # UI layout specifications
    └── site/                      # End-user HTML knowledge base
```

### Modular Protocol & Discovery Design
- **Shipped Protocols & Local Tools:** SSH (with `-L`/`-R`/`-D` port forwards, SFTP launch, and switch/VTY anti-idle keep-alive), RDP (FreeRDP, `mstsc`, Remmina), VNC (TigerVNC), Serial/UART, Docker/Podman/Kubernetes/WSL discovery & exec, and Network Utilities (ping, traceroute, TCP check, DNS).
- **Extensible by design:** Connections, launchers, and device discovery are defined via traits (`ProtocolAdapter`, `TerminalAdapter`, `SecretProvider`, `DeviceDiscovery`) in `pylora-core` so future protocols plug in cleanly without modifying core vault or UI logic.

### Vault Format & Variable Resolution Model
- **Format:** **Canonical pretty-printed JSON** (2-space indent, sorted keys, LF line endings), **one file per connection/folder** with stable UUIDs. Reuses `serde_json` (zero extra parser crates), validates cleanly against JSON Schema, diffs cleanly when unencrypted, and encrypts cleanly per-file when encryption at rest is enabled.
- **Layered precedence (highest to lowest):**
  1. Runtime prompt / one-off launch override
  2. Local per-connection override (user-local, never pushed to team repo)
  3. Local folder/tag/vault variable bindings (e.g., `user.prod_ssh_user = "alice"`)
  4. Shared vault folder/root defaults
- **Template variables:** Connection fields (e.g., `username`, `identity_file`, `secret_ref`, `jump_host`) support explicit placeholders (`{{ var.name }}`) resolved strictly at launch time.

### Terminal Session Logging Design
- When logging is enabled, `pylora-launcher` invokes the external terminal (e.g., Ghostty) running `pylora record ... -- <target command>`, preserving 100% native terminal UX while intercepting the PTY stream cleanly.
- `pylora-logging` writes the **raw PTY stdout byte stream** (`.raw`) unmodified for safety and deterministic re-rendering, and simultaneously processes the stream through a **VT100/ANSI terminal state machine** (handling `\r`, backspace, line-erase, cursor movement, alternate screen buffer, and line reflow) to emit clean, human-readable `.log` transcripts free of raw escape codes and cursor-jump / "space-to-expand" artifacts, with optional lossless asciicast v2 (`.cast`) capture. All log artifacts stay strictly local (`0600`) and outside Git vaults.

---

## 5. Technology Stack (Finalized)

| Layer | Choice | Notes |
| :--- | :--- | :--- |
| **Language** | Rust (Edition 2024) | Native speed, memory safety, `zeroize`, single-binary distribution |
| **Desktop GUI** | Tauri v2 + React + TypeScript + Tailwind CSS + custom accessible primitives (`primitives.tsx`) + `@xterm/xterm` | Thin web UI over headless core crates; zero third-party UI primitive deps; no business logic in the webview |
| **Vault Format** | Canonical JSON (1 file/item) | Minimal deps (`serde_json`), clean diffs, schema-validatable |
| **Vault Encryption** | Hybrid PQC (`ML-KEM-1024` + `X25519`, `XChaCha20-Poly1305`, `Argon2id`, `HKDF-SHA3-256`) | NIST Level-5 / CNSA 2.0 hybrid PQC; per-file AEAD with AAD; optional OS keychain key caching |
| **Vault Signing** | Hybrid PQC (`ML-DSA-87` + `Ed25519`) | Dual signatures for vault manifests & trusted script/command verification |
| **Git Engine** | System `git` CLI wrapper | Zero C/Git crate bloat; native SSH/YubiKey/GPG/proxy support |
| **Secrets** | 11 external providers (1Password, Bitwarden, KeePassXC, `pass`, Keeper, Proton Pass, Dashlane, Doppler, Infisical, OS Keychain, SSH Agent) | Trait-based `SecretProvider`; no custom password DB |
| **Terminals** | 9 external terminals (Ghostty, WezTerm, Kitty, Alacritty, Foot, Windows Terminal, macOS Terminal, GNOME Terminal, Konsole) + built-in AI-Assisted Terminal | Trait-based `TerminalAdapter` + headless `InteractiveTerminalManager` |
| **AI & MCP** | `pylora mcp` (local stdio JSON-RPC) + AI-Assisted Terminal (`pi.dev`, Claude, Codex, Gemini, OpenCode, Ollama) | Shared `SshCommandGuard` read-only allowlists, config-mode prompt blocking, `SecretRedactor` scrubbing |
| **Memory Safety** | `zeroize` (+ first-party `pylora_core::SecretString`) | Zeroize all sensitive buffers on drop |
| **Licence** | GPLv3 | Initial internal use, planned open source |

---

## 6. Cross-Platform Guidelines (Windows / macOS / Linux)

- **No platform assumptions in `pylora-core` or `pylora-vault`:** Use UTF-8 normalized relative paths inside vaults; map to OS paths only at the boundary.
- **OS adapters:** Isolate OS-specific terminal/RDP/VNC discovery, PTY handling, keychain access, and file ACLs behind traits (`cfg(target_os = "...")`).
- **Line endings:** Enforce LF (`\n`) via `.gitattributes` across all platforms.

---

## 7. Development & Verification Commands

Every change MUST pass:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

When `cargo-audit` / `cargo-deny` are installed:
```bash
cargo deny check
cargo audit
```

- Write unit tests for variable resolution, canonical JSON determinism, AEAD encryption/tamper-detection (AAD mismatch), injection validation, VT100 log cleaning, and mock `SecretProvider` / `Launcher` adapters.
- Document major architectural choices as short ADRs under `docs/architecture/`.

---

## 8. Git Workflow & Branching Policy

All code changes MUST be tracked cleanly in Git for easy revert, bisect, and regression testing:

1. **Branch per task/session:** Create a dedicated branch off `main` (e.g., `feat/<topic>`, `fix/<topic>`, `chore/<topic>`) before making edits; never commit or push directly to `main` (protected by a GitHub ruleset).
2. **Commit all logical units of work:** Commit frequently with clear, focused commit messages so every feature, fix, or refactor can be reverted or bisected independently. Never leave finished work uncommitted in the working tree.
3. **Open a Pull Request & verify CI:** Push the feature branch to `origin` and open a Pull Request into `main`. Wait for required CI/CodeQL checks and independent review to pass before merging.
4. **Clean up after merge:** Delete the merged branch on `origin` and locally once the PR is merged into `main`.
