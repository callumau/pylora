---
title: Pylora Documentation — Map of Content
tags:
  - pylora
  - docs
  - moc
  - architecture
status: active
created: 2026-12-06
---

<!-- markdownlint-disable MD025 -- frontmatter `title` is the document title; the H1 keeps plain Markdown viewers readable -->


# Pylora — Map of Content

Pylora is a local-first, Git-driven remote connection manager and launcher: it
owns the catalog, the credentials references, the tunnels and the profiles, and
hands the actual session to the user's favourite terminal emulator or native
RDP/VNC client. This folder holds the architecture decisions and the desktop UI
specification.

Start with the project guide, then read the ADRs in order — each one builds on
the previous.

- [[SESSION-STATUS|Session Handoff & Build Roadmap]] — see [SESSION-STATUS.md](./SESSION-STATUS.md)
- [[AGENTS|AGENTS.md — Project Guide]] — see [AGENTS.md](../AGENTS.md)
- [[0001-workspace-and-headless-core|ADR-0001: Workspace & Headless Core]] — see [ADR-0001](architecture/0001-workspace-and-headless-core.md)
- [[0002-pqc-vault-encryption|ADR-0002: PQC Vault Encryption at Rest]] — see [ADR-0002](architecture/0002-pqc-vault-encryption.md)
- [[0003-variable-overlay-and-team-sync|ADR-0003: Variable Overlay & Team Sync]] — see [ADR-0003](architecture/0003-variable-overlay-and-team-sync.md)
- [[0004-terminal-logging-and-vt100|ADR-0004: Terminal Logging & VT100 Rendering]] — see [ADR-0004](architecture/0004-terminal-logging-and-vt100.md)
- [[ui-layout|UI Layout Design]] — see [UI Layout](design/ui-layout.md)

## Reading paths

| If you want to… | Read |
| :--- | :--- |
| Understand the crate split and why the GUI is thin | [[0001-workspace-and-headless-core]] |
| Know exactly how a vault file is encrypted and signed | [[0002-pqc-vault-encryption]] |
| Know what may be committed to a shared team repo | [[0003-variable-overlay-and-team-sync]] |
| Know what a session log file contains | [[0004-terminal-logging-and-vt100]] |
| Build or review a screen | [[ui-layout]] |

## Repository map

```text
/
├── AGENTS.md            # Central architecture, security & supply-chain rules
├── LICENSE              # GNU GPLv3 (verbatim)
├── deny.toml            # cargo-deny: advisories, licenses, bans, sources
├── .gitattributes       # LF enforcement across platforms
├── docs/
│   ├── README.md        # This map of content
│   ├── architecture/    # ADRs (one file per decision)
│   └── design/          # UI / UX specifications
└── crates/              # Cargo workspace (headless-first)
```

## Document status legend

| Status | Meaning |
| :--- | :--- |
| `draft` | Under discussion, not yet binding. |
| `proposed` | Decision written up, awaiting review. |
| `accepted` | Binding: implementation must follow it. |
| `superseded` | Kept for history, replaced by a later ADR. |
| `active` | Living reference document (e.g. this MOC, UI spec). |

## Conventions

- Every document carries YAML frontmatter with `title`, `tags`, `status` and
  `created`, so it renders in Obsidian, Foam, Quartz and plain GitHub alike.
- Internal references are given twice: an Obsidian wikilink
  (`[[0002-pqc-vault-encryption|ADR-0002]]`) and a relative Markdown link
  (`[ADR-0002](architecture/0002-pqc-vault-encryption.md)`). The first works in
  Obsidian's graph view, the second anywhere else.
- Diagrams are Mermaid fenced blocks — no binary or `.excalidraw` assets, so the
  docs stay diffable in Git.
- ADRs are immutable once `accepted`; a reversal gets a new numbered ADR that
  supersedes the old one.
