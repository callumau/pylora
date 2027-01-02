# ADR 0006: Model Context Protocol (MCP) Connector

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

Users want AI agents (Claude Desktop, Cursor, Antigravity, Paseo, etc.) to safely manage Pylora vaults—adding, removing, probing, tagging, and sorting large fleets of devices—and to run SSH commands or interactive SSH sessions through Pylora's existing credential, askpass, and session-logging infrastructure.

## Decision

Add a dedicated headless library crate `crates/pylora-mcp` and expose it via `pylora mcp` in `pylora-cli`.

### 1. Transport & Supply-Chain Policy
- **Transport:** MCP over stdio using newline-delimited JSON-RPC 2.0 (`stdin` requests, `stdout` responses, `stderr` diagnostics only).
- **Zero new external crates:** Implement the JSON-RPC 2.0 / MCP framing (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`) directly with `std` + `serde` + `serde_json`, reusing `portable-pty`, `pylora-core`, `pylora-vault`, `pylora-git`, `pylora-secrets`, `pylora-launcher`, and `pylora-logging`.

### 2. Permission & Safety Model
All sensitive capabilities are **opt-in** via persistent user MCP settings (`mcp-settings.json`, `0600`) and/or CLI flags on `pylora mcp`:
- **Read-only by default:** Without `--allow-write` (or `allow_write: true`), mutating vault/catalog/Git tools are rejected.
- **SSH disabled by default:** Without `--allow-ssh` (or `allow_ssh: true`), `ssh_exec` and interactive `ssh_session_*` tools are rejected.
- **SSH Read-Only Command Guard (`ssh_mode: "network-read-only"` default vs `"read-only"` vs `"full"`):**
  - Sits directly between the AI and `ssh_exec`, interactive `ssh_session_send` (with per-session line buffering so chunked inputs like `conf` + `t\n` cannot bypass inspection), and the integrated AI-Assisted Terminal's server-side command classifier.
  - Default `network-read-only` is a strict default-deny allowlist covering built-in vendor presets (Cisco/Arista, Huawei/H3C, Juniper Junos, MikroTik RouterOS, FortiOS/PAN-OS, read-only Linux) and safe pipe filters (`| include`, `| section`, etc.), plus live PTY config-mode prompt blocking via `VtCleaner::current_line`.
  - In `read-only` mode, blocks network-device config/privileged modes, destructive/mutating OS commands (`rm`, `mkfs`, `dd`, `chmod`, `chown`, `passwd`, `iptables`, `systemctl stop/restart/disable`, package managers, wrapper escapes, etc.), shell redirections (`>`, `>>`), and any user-configured `custom_deny_patterns`.
- **Granular Scope Allowlists:** Users can allowlist down to:
  - Specific vaults (`allowed_vaults` / `--allow-vault <uuid>`)
  - Specific folders (`allowed_folders` / `--allow-folder <id-or-name>`)
  - Specific tags (`allowed_tags` / `--allow-tag <tag>`)
  - Individual connections/records (`allowed_connections` / `--allow-connection <uuid>`)
- **Zero secret leakage:**
  - `SecretRef` values are never resolved into MCP tool responses; only opaque references/metadata are returned.
  - SSH authentication uses `SSH_ASKPASS` over a local socket (never `argv`).
  - All SSH output (both `ssh_exec` and interactive PTY sessions) is passed through `pylora-logging`'s VT100 cleaner and secret redactor (`redact`) before returning to the AI, and is persisted to local `0600` session logs.
  - Output per tool call is capped (`max_output_bytes`, default 64 KiB) and commands enforce timeouts (`timeout_secs`, default 30s, max 300s).
  - `StrictHostKeyChecking` is never silently disabled.

### 3. Encrypted Vault Unlock
When opening an encrypted vault, `pylora mcp` resolves the VMK in order:
1. Explicit `--recipient-key <path>` (hybrid PQC recipient keyfile)
2. Explicit `--passphrase-stdin` (one-time passphrase read from a dedicated fd/env or before stdio loop)
3. OS Keychain cached VMK handle (`service: "pylora-vault"`, `vmk-v1:<base64>`) stored by the Pylora GUI.

### 4. Tool Surface (32 Tools)
- **Vault & Catalogue:** `vault_list`, `vault_info`, `vault_status`, `vault_commit`, `folder_list`, `folder_create`, `folder_update`, `folder_delete`, `connection_list`, `connection_get`, `connection_add`, `connection_bulk_add`, `connection_update`, `connection_move`, `connection_delete`, `catalog_sort`
- **Discovery, Probing & Network Diagnostics:** `discover_ssh_config`, `discover_serial`, `ssh_probe`, `ssh_probe_bulk`, `net_ping`, `net_traceroute`, `net_tcp_port_check`, `net_dns_lookup`
- **AI SSH Sessions & Terminal:** `ssh_exec`, `ssh_session_open`, `ssh_session_send`, `ssh_session_read`, `ssh_session_list`, `ssh_session_close`, `open_terminal`, `mcp_help`

*(Design note: `pylora mcp` intentionally omits any `get_credentials` tool to uphold Pylora's zero-secret-to-LLM invariant, and reuses the same `SshCommandGuard` and `McpSettings` rules for the desktop app's integrated AI-Assisted Terminal.)*

## Consequences
- AI assistants can automate fleet onboarding ("add all X devices, probe them, sort by security tier/subnet, and commit to Git") while preserving every Pylora security invariant.
- Every AI SSH session is logged locally, redacted before entering model context, and guarded by explicit opt-in flags.
