# Threat model: Pylora
<!-- threat-model-format: 1 -->

## System
Pylora is a local-first, Git-driven remote connection manager and session launcher for Linux, macOS, and Windows. It ships as a workspace of headless Rust library crates (`pylora-core`, `pylora-vault`, `pylora-git`, `pylora-secrets`, `pylora-launcher`, `pylora-logging`, `pylora-mcp`), a CLI/helper binary (`pylora-cli`), and a Tauri v2 + React/TypeScript desktop app (`pylora-gui`). Users manage personal local vaults and shared team Git vaults containing connection catalogues, secret references, and optional per-file PQC encryption at rest, launching sessions into external terminal emulators, RDP/VNC/Serial clients, or the guarded built-in AI-assisted terminal. Tests (`**/tests/**`), `docs/`, and `scripts/` do not ship in release binaries.

## Principals
- P1 Shared-vault contributor / compromised Git remote: writes commits, manifests, entity JSON/ciphertext files, branch names, and import files in a shared Git vault. Controls: vault JSON/ciphertext contents, connection fields (`host`, `username`, `jump_host`, `identity_file`, `secret_ref`, custom fields), folder/tag names, CSV/JSON imports, and Git refs/remotes. Trusted for: defining shared connection metadata only; never trusted for arbitrary command execution or exfiltrating local secrets.
- P2 Remote SSH/RDP/VNC host or network MITM: sends terminal output, host keys, prompts, and protocol responses during a session. Controls: PTY output bytes, SSH askpass prompt strings, and network traffic. Trusted for: nothing.
- P3 Unprivileged local co-user / local process on the same host: can inspect process lists (`ps`/argv), `/tmp` or shared directories, and world-readable files. Controls: local filesystem race conditions in shared temp dirs, local socket connection attempts. Trusted for: nothing.
- P4 Untrusted content or XSS in the Tauri webview (if any injection occurs): executes JS in the desktop frontend (`crates/pylora-gui/ui`). Controls: Tauri IPC `invoke()` payloads and rendered DOM. Trusted for: UI interaction only; must never receive plaintext secrets over IPC.
- P5 Local operator (authenticated OS user): owns the workstation, OS keychain, password manager sessions, local overlays, and vault passphrases/keys. Controls: CLI flags, UI actions, local config/settings, vault unlock credentials. Trusted for: managing their own vaults and launching approved sessions.

## Assets
- A1 Plaintext credentials & vault master keys (VMKs, vault passphrases, SSH/RDP/VNC passwords, private key passphrases, 1Password/Bitwarden/KeePassXC/`pass` secrets, OS keychain items): disclosure compromises remote infrastructure or decrypts the entire vault.
- A2 Local workstation code execution: command/option injection via shared vault fields, Git invocations, secret-provider CLIs, or Tauri IPC compromises the operator's machine.
- A3 Encrypted vault confidentiality & integrity: ciphertext tampering, file swapping, downgrade attacks, or plaintext secret leakage into Git history compromises infrastructure topology and credentials.
- A4 Local overlays & session transcripts (`.raw`, `.log`, `.cast`): contain personal bindings and terminal output; accidental Git commit or local exposure leaks sensitive operational data.

## Wanted
- W1 Plaintext secret leakage into Git-tracked vault files, process `argv`, environment variables (outside isolated askpass handoff), IPC DTOs, error messages, logs, or temp files. Where: S1, S2, S3, S4, S5, S6, S7. Why: zero credential leakage is the primary security goal.
- W2 Command, argument, or option injection when spawning `ssh`, RDP/VNC clients, external terminals, `git`, or password-manager CLIs from shared-vault or imported data. Where: S1, S3, S4, S5. Why: shared Git vaults are untrusted input from P1.
- W3 Cryptographic flaws in vault encryption/decryption, key wrapping, AAD binding, path traversal, or memory zeroization. Where: S2. Why: encrypted vaults must resist tampering, swapping, and key recovery.
- W4 Local privilege/credential theft via `SSH_ASKPASS` Unix socket/handoff files, RDP/VNC temp credential files, or log/overlay file permissions (`0600`/`0700` bypass, symlink/TOCTOU races). Where: S2, S4, S6. Why: P3 must not steal secrets or hijack handoffs on multi-user systems.
- W5 Secret exposure, arbitrary file read/write, or command execution across the Tauri IPC boundary or via frontend XSS/injection. Where: S7. Why: webview must remain a thin untrusted presentation layer that never handles plaintext secrets.
- W6 Incomplete secret redaction or terminal escape-sequence injection in session logging/viewing. Where: S6, S7. Why: P2 terminal output must not leak secrets into logs or attack the user's terminal/UI.

## Not wanted
- N1 Physical/root compromise of the local operator's OS account (P5 with full root/admin access).
  Reason: trusted principal / out of local-first threat model (assumed). Source: `AGENTS.md` Section 2.
- N2 Support for legacy SSH ciphers, key exchange, and host-key algorithms (e.g. diffie-hellman-group14-sha1, 3des-cbc, ssh-rsa) in SSH overrides and cipher probing.
  Reason: accepted risk — required to connect to older network/infrastructure devices accessed over a secure VPN. Source: owner requirement.

## Validation
- V1 Every finding must name the untrusted principal (P1–P4), the concrete input path from entry point to sink with exact `file:line`, the broken invariant or missing control, and the concrete security outcome (credential leak, code execution, tamper bypass, etc.).
- V2 Do not report missing best-practice headers or theoretical issues without a reachable path from P1–P4 to an asset A1–A4.

## Surfaces
### S1 Core Models, Validation & Overlay Resolution
- paths: `crates/pylora-core/src/**`
- reached by: P1, P4, P5
- input: connection/folder/identity entries, template variables, secret references, local overlay bindings.
- invariants:
  - I1 Hostnames, usernames, jump hosts, ports, and identity file paths reject leading `-`, control characters, and shell metacharacters. Enforced: `crates/pylora-core/src/validation.rs` `validate_hostname`, `validate_username`, `validate_jump_host`, `validate_identity_file`.
  - I2 Secret-bearing identity fields reject plaintext `FieldValue::Text` and require `FieldValue::SecretRef`; reserved keychain prefixes are rejected. Enforced: `crates/pylora-core/src/validation.rs` `validate_identity_custom_field`, `validate_secret_ref`.
- sinks: resolved `LaunchSpec`, serialized vault models, secret reference lookups.

### S2 Vault Storage, PQC Crypto, Overlays & Import/Export
- paths: `crates/pylora-vault/src/**`
- reached by: P1, P3, P5
- input: `vault.json`, `vault.key.json`, `folders/*.json|*.enc`, `connections/*.json|*.enc`, `identities/*.json|*.enc`, CSV/JSON import files, vault passphrases/keys.
- invariants:
  - I3 AEAD file AAD binds schema version, vault ID, and validated canonical relative path (rejecting `/`, `\`, `\0`, `..`). Enforced: `crates/pylora-vault/src/aad.rs` `build_file_aad`, `validate_canonical_path`.
  - I4 Encrypted files use per-file HKDF-derived keys and XChaCha20-Poly1305; VMKs and passphrases are wrapped in `Zeroizing`/`SecretString`. Per-user `VaultRegistry` pins `vault_id`, encryption state, and manifest signers fail-closed across GUI, CLI (`connect`/`export`/`import`/`record`), and MCP (`open`/`vault_list`), and open-time permission migration refuses world/group-readable files even on read-only/root-squashed mounts. Enforced: `crates/pylora-vault/src/crypto/` `seal_file`, `open_file`, `VaultMasterKey`; `crates/pylora-vault/src/repo.rs` `migrate_permissions`; `crates/pylora-vault/src/overlay_store.rs` `VaultRegistry`.
- sinks: filesystem reads/writes, AEAD open/seal, VMK unwrap, overlay persistence, CSV/JSON import/export.

### S3 Secret Providers & Keychain Integration
- paths: `crates/pylora-secrets/src/**`
- reached by: P1, P3, P5
- input: `SecretRef` URIs (`op://`, `bw://`, `keepassxc://`, `pass://`, `keeper://`, `protonpass://`, `dashlane://`, `doppler://`, `infisical://`, `keychain://`, `ssh-agent://`, `var://`), CLI stdout/stderr.
- invariants:
  - I5 External CLIs (`op`, `bw`, `keepassxc-cli`, `pass`, `keeper`, `pass-cli`, `dcli`, `doppler`, `infisical`, `ssh-add`, and OS keychain tools/APIs) are invoked via `Command::arg` arrays with no shell; resolved secrets are returned in `SecretString` (using streaming zeroizing parsers without `#[serde(untagged)]` buffering on secret-bearing payloads) and never logged or passed in `argv`. Enforced: `crates/pylora-secrets/src/lib.rs` and provider modules.
- sinks: subprocess execution, OS keychain reads/writes, secret string handling.

### S4 Protocol Launchers, Askpass & Terminal Adapters
- paths: `crates/pylora-launcher/src/**`, `crates/pylora-cli/src/**`
- reached by: P1, P2, P3, P5
- input: resolved connection configs, `SSH_ASKPASS` socket/handoff files, `~/.ssh/config`, CLI arguments.
- invariants:
  - I6 `SSH_ASKPASS` never passes secrets in `argv` or persistent env; uses a `0700` dir, `0600` Unix socket, one-time token, wipes/unlinks one-shot handoff files before spawning, and pins OpenSSH authentication methods (`KbdInteractiveAuthentication=no`, plus `PasswordAuthentication=no` or `PreferredAuthentications=password`) across `ssh`, `sftp`, and `scp` invocations (including `pylora exec`/`record` wrappers). Enforced: `crates/pylora-launcher/src/askpass.rs` `AskpassServer`, `crates/pylora-launcher/src/autologin.rs` `insert_ssh_auth_hardening`.
  - I7 External terminals, `ssh`, RDP, and VNC clients are spawned via `Command::arg` arrays with `--` option terminators and validated arguments. Enforced: `crates/pylora-launcher/src/lib.rs`, `rdp.rs`, `vnc.rs`, `terminals.rs`.
  - Note: Legacy SSH cipher/KEX/host-key algorithms in SSH overrides and cipher probing are an accepted risk under `N2` (required for VPN-reachable legacy devices); future reviewers should not re-flag that probing/override behaviour on its own.
- sinks: process spawning, Unix socket IPC, temp credential files, PTY/terminal execution.

### S5 System Git Wrapper
- paths: `crates/pylora-git/src/**`
- reached by: P1, P3, P5
- input: remote URLs, branch/ref names, commit SHAs, file paths, `git` stdout/stderr.
- invariants:
  - I8 `git` is invoked via `Command::arg` arrays with `GIT_TERMINAL_PROMPT=0` and `--` separators; `git clone` pre-creates private `0700` destinations before checkout, `.gitignore` reads are bounded to 1 MiB and block local overlays/logs, and URL validation rejects embedded credentials and option-shaped authorities across `http(s)://`, `ssh://`, `git://`, and `file://`. Enforced: `crates/pylora-git/src/lib.rs` `validate_url`, `crates/pylora-git/src/runner.rs` `GitRepo`, `VAULT_GITIGNORE_ENTRIES`.
- sinks: `git` subprocess execution, repository config/clone/pull/push, diff rendering.

### S6 Session PTY Recording & Log Redaction
- paths: `crates/pylora-logging/src/**`
- reached by: P2, P3, P5
- input: raw PTY stdout/stderr bytes from remote sessions, known secrets registered for scrubbing, log paths.
- invariants:
  - I9 Session logs are stored outside Git vaults with restricted permissions. `.raw` is lossless by default (opt-in `redact_raw = true` to redact it); `.log` and `.cast` pass through `SecretRedactor` by default before writing to disk. Enforced: `crates/pylora-logging/src/redact.rs` `SecretRedactor`, `crates/pylora-logging/src/store.rs`.
- sinks: PTY spawning, log file creation/writing, VT100 parsing and rendering.

### S7 Desktop GUI Backend (Tauri IPC) & Frontend (React/TS)
- paths: `crates/pylora-gui/src/**`, `crates/pylora-gui/ui/src/**`, `crates/pylora-gui/tauri.conf.json`, `crates/pylora-gui/capabilities/**`
- reached by: P1, P4, P5
- input: Tauri `invoke()` command payloads, vault metadata rendered in React UI, keychain passphrase cache, user settings.
- invariants:
  - I10 No plaintext secret leaves `ipc.rs` in returned DTOs; inbound passphrases are moved into `SecretString`/`Zeroizing` and never logged. Enforced: `crates/pylora-gui/src/ipc.rs` `SharedState`.
  - I11 Tauri window enforces CSP (`object-src 'none'; base-uri 'none'; frame-ancestors 'none'`), `freezePrototype: true`, and empty default plugin permissions. Enforced: `crates/pylora-gui/tauri.conf.json`, `crates/pylora-gui/capabilities/default.json`.
  - I12 Shared-vault `(secret_ref, host)` approval is recomputed server-side from `effective_connection` (resolving host templates and `var://` references), never auto-approved on save, refused when the vault is locked or local-only, and persisted owner-only (`0600`) outside Git. Enforced: `crates/pylora-gui/src/state.rs` `pending_secret_approval`, `approve_secret_for_connection`; `crates/pylora-gui/src/ipc.rs` `approve_secret_host`.
- sinks: Tauri IPC commands, OS keychain vault passphrase cache, React DOM rendering, filesystem/process actions triggered from UI.

### S8 Release Packaging & Auto-Updater
- paths: `crates/pylora-vault/src/update_manifest.rs`, `crates/pylora-gui/src/updater.rs`, `crates/pylora-gui/release-keys.json`, `.github/workflows/release.yml`, `scripts/macos-pkg/**`
- reached by: P1, P2, P4, P5
- input: remote `update-manifest.json`, `update-manifest.sig`, `latest.json`, downloaded update archives, IPC update actions.
- invariants:
  - I13 Update manifests require valid Hybrid `ML-DSA-87 + Ed25519` signatures from pinned keys (fail-closed when unconfigured), strict SemVer anti-rollback (`new > current`), `now <= expires_at` anti-freeze (rechecked at install time), HTTPS allowlisted download URLs matching the signed manifest, and in-memory `SHA3-256` + `size_bytes` + Tauri minisign verification before install; `tauri-plugin-updater` is never exposed to webview capabilities and all cryptographic verification runs in Rust, so the webview cannot forge URLs/hashes/downgrades or install unverified code. Normal user confirmation is enforced in the UI; future OS-native confirmation can be layered on if defending against webview XSS triggering a legitimate verified upgrade. Enforced: `crates/pylora-vault/src/update_manifest.rs`, `crates/pylora-gui/src/updater.rs`, `crates/pylora-gui/src/ipc.rs`, `crates/pylora-gui/capabilities/default.json`.
- sinks: HTTPS update fetches, in-memory archive verification, OS installer/bundle replacement and app relaunch.

### S9 Local MCP Connector (`pylora-mcp`)
- paths: `crates/pylora-mcp/src/**`
- reached by: P1, P2, P3, P5 (plus prompt-injected local AI MCP clients)
- input: newline-delimited JSON-RPC 2.0 tool calls over stdio, vault catalog/metadata, SSH commands and PTY input, network diagnostic targets, explicit SSH config discovery paths.
- invariants:
  - I14 Disabled by default, local-only stdio (`local_only` pinned `true` server-side), read-only by default (`allow_write: false`, `allow_ssh: false`), with default strict `SshMode::NetworkReadOnly` allowlist and PTY config-mode prompt guard (including prompts without trailing newlines via `VtCleaner::current_line`). All pipe stages undergo quote/backslash, `find`-flag, and mutation denial checks. Enforced: `crates/pylora-mcp/src/settings.rs`, `policy.rs`, `guard.rs`, `ssh.rs`.
  - I15 Shared-vault `(secret_ref, host)` approval (`ApprovedSecretHosts`) is enforced before resolving any non-`ssh-agent` secret for SSH execution or PTY sessions; `AskpassServer` sockets are torn down via RAII even on spawn failure; plaintext secrets never appear in MCP tool responses, and secret-bearing `connection.extra` / `folder.defaults` keys are rejected. Enforced: `crates/pylora-mcp/src/ssh.rs`, `crates/pylora-mcp/src/catalog.rs`, `crates/pylora-vault/src/overlay_store.rs`.
  - I16 Scope allowlists (`allowed_vaults`, `allowed_folders`, `allowed_tags`, `allowed_connections`) apply uniformly across catalog reads/writes, folder mutations, SSH tools, probes, and network diagnostics (`net_*`); `discover_ssh_config` restricts explicit paths to `~/.ssh` with bounded regular-file reads. Enforced: `crates/pylora-mcp/src/lib.rs`, `catalog.rs`, `probe.rs`, `crates/pylora-launcher/src/discovery.rs`.
- sinks: vault reads/writes, Git commits, SSH subprocesses, interactive PTY sessions, network utility subprocesses, local `0600` session logs.

### S10 Integrated AI-Assisted Terminal (`pylora-mcp::ai_terminal*`, `pylora-gui`)
- paths: `crates/pylora-mcp/src/ai_terminal.rs`, `crates/pylora-mcp/src/ai_terminal_session.rs`, `crates/pylora-gui/src/state.rs`, `crates/pylora-gui/src/ipc.rs`, `crates/pylora-gui/ui/src/components/TerminalView.tsx`
- reached by: P1, P2, P3, P5 (plus prompt-injected remote terminal output fed to an external AI CLI)
- input: local/SSH PTY output, operator natural-language prompts, external AI CLI responses (`pi`, `claude`, `codex`, `gemini`, `opencode`, `ollama`), per-host risk policy overrides (`ai-terminal-settings.json`).
- invariants:
  - I17 AI CLIs are invoked via `Command::arg` arrays with tool/MCP execution disabled where supported (`pi --print --no-tools --no-extensions --no-skills --no-prompt-templates --no-themes --no-context-files --no-mcp --no-approve`, `claude -p --tools ""`), prompts delivered over `stdin` where supported (`claude`, `codex`, `ollama`) so redacted context stays out of `argv`, `PYLORA_VAULT_PASSPHRASE` stripped, bounded stdout/stderr, and strict flag-injection validation on binary/model/thinking overrides. Enforced: `crates/pylora-mcp/src/ai_terminal.rs` `build_provider_invocation`, `run_provider_invocation`.
  - I18 Every AI-suggested command is classified server-side by Pylora's `SshCommandGuard` (rejecting control bytes including `0x7f` DEL, shell variable expansion/assignments/builtins in `ReadOnly`, and reusing `McpSettings` built-in vendor presets, `network_filters`, `custom_deny_patterns` over raw and whitespace-collapsed strings, and sticky/latched `VtCleaner::current_line` config-mode prompt detection across pagers and multi-line Junos `[edit]` prompts); AI self-labels are never trusted. Automatic exploration defaults to `AutoReadOnlyStrict`, is capped at `max_auto_steps` (`1..=15`), halts immediately on config-mode prompts or mutating commands, and never auto-runs commands matching `custom_deny_patterns`. Enforced: `crates/pylora-mcp/src/ai_terminal.rs` `classify_ai_command`, `crates/pylora-mcp/src/ai_terminal_session.rs` `execute_ai_loop`.
  - I19 User prompts, terminal context, and step outputs pass through `SecretRedactor` (including network device `enable password`, `password`, `secret`, and `snmp-server`/`snmp-agent community` scrubbers) before entering any AI prompt; SSH launches inside the integrated terminal enforce vault unlock, shared-vault `(secret_ref, host)` approval, trusted-command approval, and `SSH_ASKPASS` (zero secrets in `argv` or webview); per-host risk overrides live strictly locally in `ai-terminal-settings.json` (`0600`, symlink-refused, bounded 256 KiB read) outside Git. Enforced: `crates/pylora-mcp/src/ai_terminal.rs`, `crates/pylora-logging/src/redact.rs`, `crates/pylora-gui/src/state.rs` `prepare_embedded_ssh_request`.
- sinks: external AI CLI subprocesses, local/SSH PTYs, local `0600` settings file.

## Global invariants
- G1 Zero plaintext secrets in Git-tracked vault files (`vault.json`, `folders/`, `connections/`, `identities/`). Enforced: `crates/pylora-core/src/validation.rs` `validate_identity_custom_field`, `crates/pylora-vault/src/repo.rs`.
- G2 No secrets in process `argv` or diagnostic/error logs. Enforced: `crates/pylora-launcher/src/askpass.rs`, `crates/pylora-secrets/src/lib.rs`, `crates/pylora-gui/src/ipc.rs`.
- G3 Local overlays, personal identities, and session logs stay outside Git working trees with user-only permissions (`0600`/`0700`). Enforced: `crates/pylora-vault/src/overlay_store.rs`, `crates/pylora-logging/src/store.rs`, `crates/pylora-git/src/runner.rs`.
