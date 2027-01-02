---
title: Pylora Desktop UI Layout (Tauri v2 + React + TypeScript + Tailwind CSS)
tags:
  - pylora
  - design
  - ui
  - tauri
status: active
created: 2026-12-06
---

<!-- markdownlint-disable MD025 -- frontmatter `title` is the document title; the H1 keeps plain Markdown viewers readable -->


# Pylora Desktop UI Layout — Tauri v2 + React + TypeScript + Tailwind CSS Specification

- **Date:** 2026-12-06 (updated for custom zero-dependency primitives & AI-Assisted Terminal)
- **Status:** active — living design document
- **Related:** [Docs Index](../README.md) · [ADR-0001](../architecture/0001-workspace-and-headless-core.md) · [ADR-0004](../architecture/0004-terminal-logging-and-vt100.md)

The desktop app is presentation only: Tauri v2 + React + TypeScript + Tailwind CSS with first-party accessible UI primitives (`primitives.tsx`, zero third-party UI primitive dependencies) and `@xterm/xterm` for the optional integrated AI-Assisted Terminal, rendering state produced by `pylora-core`, `pylora-vault`, `pylora-git`, `pylora-secrets`, `pylora-launcher`, `pylora-logging`, and `pylora-mcp`. No business rule may live in a view.

## Rendered Excalidraw Wireframe

![Pylora Desktop Layout](./pylora-ui-layout.png)

*(Exported with embedded editable Excalidraw scene metadata — open directly in Excalidraw or view live at `http://127.0.0.1:3000` when the local Excalidraw MCP canvas server is running.)*

---

## 1. Window structure

Three horizontal bands:

1. **Top Header / Command Bar** — global context and actions.
2. **3-Pane Workspace** — navigation, connections, inspector.
3. **Bottom Status Bar** — ambient, non-blocking state.

### 1.1 Top Header / Command Bar

| Element | Behaviour |
| :--- | :--- |
| **Quick Search** (`Ctrl/Cmd+K`) | Command palette: fuzzy match over connections, folders, tags, hosts, and commands (launch, sync, lock, open log). Keyboard-first; `Enter` activates, `Esc` dismisses. |
| **Active Vault Selector** | Dropdown of mounted local + team vaults, with a lock icon per vault (locked/unlocked), the branch, and ahead/behind counts. Switching vaults re-scopes panes 1–3; it never discards unsaved overlay edits without confirmation. |
| **PQC Lock/Unlock Pill** | Shows encryption state: `Locked` / `Unlocked` (with auto-lock countdown) / `Password` or `Team (ML-KEM)` mode. Clicking locks immediately or opens the unlock dialog ([[0002-pqc-vault-encryption]]). |
| **Git Sync Pill** | `Clean` / `3 local changes` / `Fetch 2` / `Push 1` / `Conflicted`. Clicking opens the sync panel (pull, commit, push) — the system-`git` wrapper path from [[0003-variable-overlay-and-team-sync]]. |
| **1Password Status** | Connected / Locked / CLI missing / Error, with a "Open 1Password" affordance. Only status is shown — never item contents ([[0003-variable-overlay-and-team-sync]]). |

Header height 40–44 px. All statuses are compact pills; none of them is a
modal. Errors are colour + icon + text (never colour alone).

### 1.2 Left Pane — Navigator (~240–320 px, resizable, collapsible)

A single tree with stable sections:

- **Vaults** — mounted vaults (personal, team), each with lock state.
- **Folders** — vault folder hierarchy, drag to reorganise (writes a vault
  change, staged for commit).
- **Tags** — flat tag list with counts; multi-select filters the table.
- **Discovered Devices** — output of `DeviceDiscovery` (SSH config entries,
  known hosts, later Serial/UART ports), de-emphasised and clearly marked
  "not yet in vault"; a one-click "Import as connection" action.

### 1.3 Center Pane — Connection Table

A virtualized, filterable list (row height ~28–32 px, thousands of rows
without jank). Columns:

| Column | Content |
| :--- | :--- |
| Name | Display name + protocol icon (SSH / RDP / VNC) |
| Protocol | Badge; sortable |
| Host | Hostname/IP + port; monospace, elided from the left |
| Override | Local variable override indicator (dot/badge) when any value comes from the local overlay — hover shows provenance ([[0003-variable-overlay-and-team-sync]]) |
| Tags | Compact chips |
| Session | Last-launched + a "log available" dot ([[0004-terminal-logging-and-vt100]]) |
| Launch | 1-click launch button — double-click the row does the same |

Filter bar above the table: free text (name/host/tag) plus protocol and tag
chips; filters are local UI state, never written to the vault. Selection
supports multi-select for bulk actions (tag, move, launch many). Launch always
targets the configured external terminal (Ghostty, WezTerm, Kitty, Alacritty, Foot, Windows Terminal, macOS Terminal, GNOME Terminal, or Konsole) for SSH/Serial/SFTP — or Pylora's built-in AI-Assisted Terminal via the Launch dropdown or context menu — native FreeRDP/`mstsc`/Remmina for
RDP, and TigerVNC for VNC.

### 1.4 Right Pane — Tabbed Inspector (~320–420 px, resizable)

Tabs for the selected entity:

| Tab | Content |
| :--- | :--- |
| **Details** | Read-only view of the vault entity: host, port, user template, `secret_ref` scheme (reference only, never a value), jump chain, trust status of any custom command. Edit opens an explicit "commit change" flow. |
| **Local Overlay** | This user's per-connection variables and overrides (layer 2 of [[0003-variable-overlay-and-team-sync]]), each with provenance, plus a clear "local only — never pushed" banner. |
| **Git History / Diff** | File-scoped log via the system-git wrapper: commits, author, message, and a side-by-side diff. Encrypted vaults show structure-only diffs plus an "unlock to read" prompt. |
| **Session Logs** | Per-session list with exit code, duration, size; open `.log` (clean transcript) or `.raw` (lossless bytes) and `.cast` when present. Always shows the absolute local path and the `0600` / "outside vault" guarantee from [[0004-terminal-logging-and-vt100]]. Nothing is uploaded anywhere. |

### 1.5 Bottom Status Bar

Height ~24–28 px, text-only, non-interactive except for expandable details:
daemon/agent state, active vault + branch, lock timer, git sync summary,
1Password status, in-flight operations with a spinner, and a toast area for
non-blocking errors (with "copy details" for logs that are already redacted).

---

## 2. ASCII wireframe

```text
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│  ⌘K  Quick search…            [ Vault: acme-infra ▾  🔒 team ]  [ 🔓 Unlocked 14:32 ]  [ ⇅ Sync 2 ]  [ op: connected ] │
├───────────────────────┬──────────────────────────────────────────────┬───────────────────────────┤
│ NAVIGATOR             │  CONNECTIONS            [ filter: prod  ✕ ]   │  INSPECTOR                │
│                       │                                              │                           │
│ ▾ Vaults              │  Name            Proto  Host            Ovr  │  [Details][Overlay][Git]  │
│   • personal    🔒     │  ───────────────────────────────────────────  │  [Logs]                   │
│   • acme-infra  🔓     │  prod-bastion-1   SSH   bastion1.acme:22  ●  │                           │
│                       │  prod-bastion-2   SSH   bastion2.acme:22  ●  │  Name     prod-bastion-1  │
│ ▾ Folders             │  prod-db-primary  SSH   db1.prod.acme:22     │  Protocol SSH             │
│   • prod        (12)  │  prod-db-replica  SSH   db2.prod.acme:22     │  Host     bastion1.acme   │
│   • staging      (8)  │  prod-win-jump    RDP   win1.prod.acme:3389  │  Port     22              │
│   • lab          (3)  │  prod-grafana     VNC   graf.vnc.prod:5900   │  User     {{ var.prod_ssh_user }} │
│                       │  staging-web      SSH   web.stg.acme:22      │  Secret   op://Infra/prod │
│ ▾ Tags                │  lab-serial-01    SSH   10.0.9.14:22         │  Jump     prod-bastion-1  │
│   #customer-a    (4)  │  …                                           │  Trust    ✓ signed command │
│   #db            (6)  │                                              │                           │
│   #windows       (2)  │  ┌────────────────────────────────────────┐ │  ── Local overlay ──────  │
│                       │  │ [ ▶ Launch in Ghostty ]   [ ⋯ ]        │ │  prod_ssh_user = "alice"  │
│ ▾ Discovered          │  └────────────────────────────────────────┘ │  identity_file = keychain://work │
│   • bastion3 (ssh cfg)│                                              │  ● = local override       │
│   • ttyUSB0 (serial)  │  48 connections · 6 shown · virtualized      │                           │
├───────────────────────┴──────────────────────────────────────────────┴───────────────────────────┤
│  ● 1Password: connected   │  vault acme-infra @ main ↑2 ↓0   │  🔓 auto-lock 14:32   │  ready      │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Layout diagram

```mermaid
flowchart TB
    subgraph WIN["Pylora window"]
        direction TB
        HDR["Top Header / Command Bar — Quick Search ⌘K · Vault Selector · PQC Lock Pill · Git Sync Pill · 1Password Status"]
        subgraph WORK["3-Pane Workspace"]
            direction LR
            NAV["Left: Navigator — Vaults · Folders · Tags · Discovered Devices"]
            TBL["Center: Connection Table — virtualized, filterable · Protocol · Host · Override dot · 1-click Launch"]
            INS["Right: Inspector tabs — Details · Local Overlay · Git History/Diff · Session Logs .log/.raw"]
        end
        BAR["Bottom Status Bar — agent · vault/branch · lock timer · sync · toasts"]
        HDR --> WORK
        NAV --> TBL
        TBL --> INS
        WORK --> BAR
    end

    SEARCH["pylora-core search + validation"] -.-> HDR
    VAULT["pylora-vault (PQC AEAD)"] -.-> INS
    GITP["pylora-git (system git)"] -.-> INS
    LAUNCH["pylora-launcher: TerminalAdapter → Ghostty, RDP, VNC"] -.-> TBL
    LOGS["pylora-logging: .log / .raw / .cast, 0600, outside vault"] -.-> INS
    SEC["pylora-secrets: op / keychain / ssh-agent"] -.-> HDR
    SEC -.-> INS

    classDef chrome fill:#22272e,stroke:#8b949e,color:#e6edf3
    classDef data fill:#1f2933,stroke:#7ee787,color:#e6edf3
    class HDR,BAR,NAV,INS chrome
    class TBL data
```

---

## 4. Interaction rules

- **Keyboard first.** `Ctrl/Cmd+K` search; `j`/`k` or arrows to move the table;
  `Enter` to launch; `Ctrl/Cmd+Shift+L` to toggle logging for the next launch;
  `Ctrl/Cmd+Shift+K` to lock the vault; `Ctrl/Cmd+R` to refresh discovery.
- **One-click launch, one keystroke to cancel.** A launch is a child-process
  spawn, not a blocking operation; failures surface as a toast with the argv
  that was refused and why (validation, unresolved `{{ var }}`, missing secret).
- **Provenance is always visible for overrides.** The `Override` dot in the
  table and the Overlay tab answer "where did this value come from?" without
  requiring a launch.
- **Locked vaults degrade, never fail silently.** Connections remain listed
  from cached structure; fields that need decryption show a "locked" placeholder
  and an unlock affordance.
- **Long-running work is ambient.** Git fetch/pull/push, discovery sweeps and
  log re-rendering run off the UI thread and report in the status bar; no modal
  spinners.
- **Empty and error states are designed, not blank.** No vault → "Initialize or
  open a vault"; no 1Password → "Connect 1Password (CLI not found)"; no logs →
  "Logging is off for this connection. Enable it?".
- **Destructive actions confirm by name.** Deleting a connection or pushing to a
  shared vault names the entity and the remote, and shows the diff summary.

## 5. Non-goals

- No embedded terminal emulator, no PTY rendering inside the app (see
  [[0001-workspace-and-headless-core]]); sessions go to Ghostty et al.
- No password store inside the UI — secrets are references only
  ([[0003-variable-overlay-and-team-sync]]).
- No UI-level encryption decisions: the lock pill reflects vault state produced
  by `pylora-vault` ([[0002-pqc-vault-encryption]]).
- No custom diagram assets; specifications live in Mermaid so they diff.

## 6. Component checklist

| Component | Source of truth | Tests |
| :--- | :--- | :--- |
| Command bar | core search index | palette fuzzy-match unit tests |
| Vault selector | vault registry | locked/unlocked + branch rendering |
| Connection table | core query + launcher | virtualization perf, override-dot provenance |
| Inspector / Overlay | core resolution layers 1–4 | provenance table, "never pushed" banner |
| Git panel | `pylora-git` | conflict state, encrypted-diff placeholder |
| Logs tab | `pylora-logging` | path `0600`, outside-vault assertion |
