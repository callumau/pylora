---
title: ADR-0001 — Workspace & Headless Core
tags:
  - pylora
  - adr
  - architecture
  - workspace
  - headless
status: accepted
created: 2026-12-06
---

<!-- markdownlint-disable MD025 -- frontmatter `title` is the document title; the H1 keeps plain Markdown viewers readable -->


# ADR-0001 — Headless-First Cargo Workspace and Modular Traits

- **Status:** accepted
- **Date:** 2026-12-06
- **Supersedes:** —
- **Superseded by:** —
- **Related:** [[docs/README|Map of Content]] · [[0002-pqc-vault-encryption]] · [[0003-variable-overlay-and-team-sync]] · [[0004-terminal-logging-and-vt100]]

## Context

Pylora is a launcher, not a terminal emulator. Its value lives in the domain
model — vault entities, variable resolution, secret references, transport
launching, logging — while the desktop window is replaceable decoration on top.
Two failure modes had to be ruled out from the first commit:

1. **UI coupling.** Business logic drifting into desktop UI views, which makes it
   untestable on a headless CI box and impossible to reuse from a CLI.
2. **Protocol lock-in.** Hard-coding SSH/RDP/VNC (and later Serial/UART, SFTP,
   Docker, Kubernetes, Mosh) into the vault schema or the launcher, so that
   every new protocol touches core types and UI code.

A single binary crate cannot express either constraint: nothing stops a core
module from importing Tauri, webview, or UI-framework types, and nothing forces
protocol code behind a trait.

## Decision

Adopt a Cargo workspace of small, purpose-scoped crates with a strict, one-way
dependency direction. All business logic lives in UI-agnostic library crates;
`pylora-gui` is a thin presentation layer that may depend on anything, and
nothing may depend on it.

### Crates

| Crate | Responsibility | May depend on |
| :--- | :--- | :--- |
| `pylora-core` | Domain models (connection, folder, vault, tag), layered variable resolution, validation, `SecretString`, and **all** cross-cutting traits. | — (`serde`, `serde_json`, `zeroize`, `getrandom`, `sha3`) |
| `pylora-vault` | One-entity-per-file canonical JSON schema, canonicalisation, PQC AEAD encryption at rest, manifest signing (see [[0002-pqc-vault-encryption]]). | `pylora-core` |
| `pylora-git` | Safe wrapper over the **system** `git` binary: init, commit, diff, history, fetch/pull/push. | — (`std` only) |
| `pylora-secrets` | `SecretProvider` implementations across 11 external providers, OS keychain, and SSH agent. Holds no secret database. | `pylora-core` |
| `pylora-launcher` | `ProtocolAdapter` (SSH/SFTP/RDP/VNC/Serial/Containers), `TerminalAdapter` (9 terminals), `DeviceDiscovery`, `SSH_ASKPASS` helper plumbing. | `pylora-core` |
| `pylora-logging` | PTY recording/keep-alive shim (`pylora record` / `pylora exec`) and the VT100/ANSI clean-log renderer (see [[0004-terminal-logging-and-vt100]]). | `pylora-core` |
| `pylora-mcp` | Local stdio MCP server, SSH command guardrails, and headless AI-assisted terminal session engine (see [[0006-mcp-connector]]). | `pylora-core`, `pylora-vault`, `pylora-git`, `pylora-secrets`, `pylora-launcher`, `pylora-logging` |
| `pylora-cli` | Headless CLI, self-invoked `SSH_ASKPASS` mode, PTY logger shim, and `pylora mcp` entry point. | every library crate |
| `pylora-gui` | Tauri v2 + React + TypeScript + Tailwind CSS desktop shell with custom accessible primitives (see [[ui-layout]]). Presentation only. | every library crate |

### Dependency rules

1. `pylora-core` depends on **no** other workspace crate and on no UI, network,
   PTY or filesystem-walking library. It is pure data + rules.
2. Library crates never depend on `pylora-cli` or `pylora-gui`. The graph is
   acyclic and directed toward `pylora-core`.
3. OS-specific behaviour (keychain APIs, file ACLs, PTY, terminal discovery) is
   behind `#[cfg(target_os = "...")]` adapters inside the owning library crate,
   never leaked into `pylora-core` or the vault schema.
4. The GUI crate contains no domain logic: it maps view models to core calls and
   renders state. If a screen needs a rule, the rule moves down into
   `pylora-core` with a unit test.

```mermaid
flowchart TD
    GUI["pylora-gui — Tauri v2 + React thin presentation"]
    CLI["pylora-cli — CLI, askpass mode, record shim"]
    LAUNCHER["pylora-launcher — ProtocolAdapter, TerminalAdapter, DeviceDiscovery"]
    LOGGING["pylora-logging — PTY shim, VT100 renderer"]
    SECRETS["pylora-secrets — SecretProvider: op, keychain, ssh-agent"]
    GIT["pylora-git — system git wrapper"]
    VAULT["pylora-vault — canonical JSON, PQC AEAD"]
    CORE["pylora-core — models, variable resolution, traits"]

    GUI --> LAUNCHER
    GUI --> LOGGING
    GUI --> SECRETS
    GUI --> GIT
    GUI --> VAULT
    GUI --> CORE
    CLI --> LAUNCHER
    CLI --> LOGGING
    CLI --> SECRETS
    CLI --> GIT
    CLI --> VAULT
    CLI --> CORE
    LAUNCHER --> LOGGING
    LAUNCHER --> SECRETS
    LAUNCHER --> CORE
    SECRETS --> CORE
    GIT --> CORE
    VAULT --> CORE
    LOGGING --> CORE

    classDef core fill:#1f2933,stroke:#7ee787,color:#e6edf3
    classDef lib fill:#22272e,stroke:#8b949e,color:#e6edf3
    classDef edge fill:#2d333b,stroke:#c9a227,color:#e6edf3
    class CORE core
    class VAULT,GIT,SECRETS,LAUNCHER,LOGGING lib
    class CLI,GUI edge
```

### Extensibility traits (defined in `pylora-core`)

Trait boundaries are the extension points; adding a protocol must not touch the
vault format or the UI layout.

| Trait | Contract | Shipped implementations |
| :--- | :--- | :--- |
| `ProtocolAdapter` | Validate a connection, resolve target endpoint, build an argv vector, spawn the client. Never returns a shell string. | SSH (incl. SFTP), RDP (FreeRDP, `mstsc`, Remmina), VNC (TigerVNC), Serial/UART, Docker/Podman/Kubernetes/WSL |
| `TerminalAdapter` | Detect a terminal binary, translate a launch request into argv, honour logging shim wrapping. | Ghostty, WezTerm, Kitty, Alacritty, Foot, Windows Terminal, macOS Terminal, GNOME Terminal, Konsole |
| `SecretProvider` | Resolve a secret reference URI to a `SecretString` handle; no persistence, no display. | 1Password, Bitwarden, KeePassXC, `pass`, Keeper, Proton Pass, Dashlane, Doppler, Infisical, OS Keychain, SSH Agent |
| `DeviceDiscovery` | Enumerate reachable devices for a protocol into candidate connections. | `~/.ssh/config`, local SSH keys, Serial/UART ports, Docker, Podman, Kubernetes, WSL |

`DeviceDiscovery` exists in V1 even though only SSH is implemented, because
Serial/UART discovery is the first planned extension and the UI already renders
a "Discovered Devices" section (see [[ui-layout]]).

## Consequences

### Positive

- Every rule is unit-testable headlessly; CI needs no display server.
- A first-class CLI falls out of the same crates the GUI uses, so the
  `SSH_ASKPASS` helper and `pylora record` shim cannot drift from app behaviour.
- New protocols and terminals are additive: one trait impl plus a registry entry.
- `cargo deny`/`cargo audit` see a small, focused tree; `pylora-core` stays
  cheap to audit.

### Negative / costs

- More crates to wire up, and trait objects or generics at every boundary.
- Trait definitions must be stable early; churn in `pylora-core` costs a
  workspace-wide rebuild.
- Some duplicated glue (e.g. error mapping) at crate edges.

### Mitigations

- Keep traits minimal and argument-driven (`&LaunchContext` in, argv out).
- Enforce the direction with `cargo deny`'s bans section in review and by
  reviewing `Cargo.toml` diffs explicitly.

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

Tests to add with the first code: dependency-direction test (parse workspace
manifests, assert no upward edges), one mock impl per trait, and a headless
`pylora-cli` smoke test that resolves a connection without any UI.
