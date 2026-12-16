---
title: ADR 001 — Initial UI Layout & Vault Identity Model
tags:
  - pylora
  - adr
  - architecture
  - ui
status: superseded
superseded_by: docs/design/ui-layout.md
created: 2026-12-06
---

<!-- markdownlint-disable MD025 -- frontmatter `title` is the document title; the H1 keeps plain Markdown viewers readable -->


# ADR 001: Initial UI Layout & Vault Identity Model

- **Status:** superseded by [[ui-layout]] (`docs/design/ui-layout.md`)
- **Wireframe:** [ui-wireframe-v1.png](../ui-wireframe-v1.png)

## 1. Desktop UI Layout (3-Pane)

1. **Left Sidebar (~1/3 width)**
   - **Search bar** at the top filtering vaults, folders, connections, and `#tags`.
   - **Pinned `localhost` (This Machine)** at the top as the default item, expandable to show auto-discovered local devices (e.g., Serial/UART ports `/dev/ttyUSB*`, `/dev/ttyACM*`) and local shell profiles.
   - **Vaults & Folders tree**: expandable directory list with inline `#tags` and a per-vault **`⚙` Settings** button.
   - Bottom actions: `+ New Vault` / `+ Clone Git Vault`.

2. **Main Content Area (~2/3 width)**
   - **Default / Home view** (no folder selected): displays `localhost` and its discovered local/serial devices.
   - **Folder view**: breadcrumb header (`Vault / Folder`), tag filter pills, active default identity indicator, and a list of connection cards showing protocol badge (`SSH`, `RDP`, `VNC`, etc.), host/jump info, `#tags`, resolved identity, and a `▶ Launch` action.

3. **Right Utility Rail**
   - Compact vertical menu for global actions: `Settings`, `Secrets`, `Git Sync`, `Logs`, and `Lock`.

## 2. Vault Identity Objects & `Enable Share`

Vaults define named **Identity Objects** (e.g., `prod-admin`, `rack-ops`) in their Vault Settings, which connections reference instead of hardcoding usernames or credentials.

- **`Enable Share: OFF` (default — Personal Overlay):**
  - The vault only tracks the identity object's name/schema.
  - Each user locally binds their own username and secret reference (`op://...`, `ssh-agent://...`, `keychain://...`) in their local overlay (never committed to Git).
- **`Enable Share: ON` (Shared via Git):**
  - The identity object's username and remote secret reference (e.g., a shared 1Password team vault item `op://Team-Infra/...`) are stored in the Git-tracked vault so all team members share the same identity object.
  - **Security invariant preserved:** Plaintext secrets are never stored in Git in either mode.
