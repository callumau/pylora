# Pylora Documentation Index

- **End-User Operator Guide (HTML Knowledge Base):** [docs/site/index.html](site/index.html)
  - [Getting Started](site/getting-started.html)
  - [Interface & Features](site/interface.html)
  - [Multi-Team Setup & Secrets](site/teams-and-secrets.html)
  - [Security & Hardening](site/security.html)
  - [AI-Assisted Terminal & MCP](site/mcp-ai.html)
- **Security & Project Policies:**
  - [THREAT-MODEL.md](../THREAT-MODEL.md) — Formal threat model and security invariants (S1–S10)
  - [SECURITY.md](../SECURITY.md) — Vulnerability reporting policy
  - [AGENTS.md](../AGENTS.md) — Workspace rules, invariants, and supply-chain policy
  - [CHANGELOG.md](../CHANGELOG.md) — Release history

## Architecture Decision Records (ADRs)

| Document | Topic |
| :--- | :--- |
| [ADR-0001](architecture/0001-workspace-and-headless-core.md) | Headless-first Cargo workspace and modular traits |
| [ADR-0002](architecture/0002-pqc-vault-encryption.md) | Hybrid post-quantum vault encryption and signing |
| [ADR-0003](architecture/0003-variable-overlay-and-team-sync.md) | Layered variable overlays and system-Git sync |
| [ADR-0004](architecture/0004-terminal-logging-and-vt100.md) | PTY session recording, switch keep-alive, and VT100 clean logs |
| [ADR-0005](architecture/0005-secure-release-and-auto-update.md) | Hybrid PQC signed releases and verified auto-updater |
| [ADR-0006](architecture/0006-mcp-connector.md) | Local-only MCP connector and SSH command guardrails |
| [Dependency Security Audit](architecture/dependency-security-audit.md) | Supply-chain audit and first-party replacements |
| [UI Layout Specification](design/ui-layout.md) | Desktop 3-pane workspace and AI-assisted terminal layout |
| [Project Status](SESSION-STATUS.md) | Current workspace capabilities and verification summary |
