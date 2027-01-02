# Pylora — Workspace Status

- **Repository:** [`callumau/pylora`](https://github.com/callumau/pylora) (`GPL-3.0-only`)
- **Documentation Index:** [docs/README.md](./README.md) · [AGENTS.md](../AGENTS.md) · [THREAT-MODEL.md](../THREAT-MODEL.md)

## Implemented Workspace (9 Crates)

| Crate | Role |
| :--- | :--- |
| `pylora-core` | Domain models, layered variable/overlay resolution, strict validators, `SecretString`, modular traits |
| `pylora-vault` | Canonical one-file-per-entity JSON repository, per-file `XChaCha20-Poly1305` AEAD, `Argon2id` + Hybrid `ML-KEM-1024 + X25519` multi-recipient wrapping, `ML-DSA-87 + Ed25519` manifest/update signatures, local `0600` overlays & `(secret_ref, host)` approvals |
| `pylora-git` | Zero-dependency safe system-`git` CLI wrapper (`GIT_TERMINAL_PROMPT=0`, `--` terminators, `core.autocrlf=false`, vault-path staging allowlist) |
| `pylora-secrets` | 11 external secret providers (1Password, Bitwarden, KeePassXC, `pass`, Keeper, Proton Pass, Dashlane, Doppler, Infisical, OS Keychain, SSH Agent) with bounded timeouts |
| `pylora-launcher` | SSH (PQC hybrid KEX, `-L`/`-R`/`-D` loopback tunnels, `ServerAliveInterval`, opt-in `ForwardAgent`), SFTP, RDP (FreeRDP, `mstsc`, Remmina), VNC (TigerVNC), Serial/UART, Docker/Podman/Kubernetes/WSL, 9 external terminals, Unix one-shot `SSH_ASKPASS`, session broker, SSH cipher probe, Network Utilities |
| `pylora-logging` | Interactive `portable-pty` recording & passthrough shim, switch VTY anti-idle NUL keep-alive with idle timeout cap, lossless `.raw`, VT100-cleaned `.log`, optional `.cast`, ANSI-aware `SecretRedactor` |
| `pylora-mcp` | Local-only stdio JSON-RPC MCP server (32 tools, `network-read-only` strict allowlist, PTY config-mode prompt guard, granular scope allowlists) + headless `InteractiveTerminalManager` & AI assistant engine (`pi.dev`, Claude, Codex, Gemini, OpenCode, Ollama) |
| `pylora-cli` | First-class headless `pylora` CLI (`connect`, `discover`, `status`, `record`, `exec`, `askpass`, `mcp`, `import`, `export`, `vault`, `release`) |
| `pylora-gui` | Thin Tauri v2 + React + TypeScript + Tailwind CSS desktop app with zero-dependency accessible primitives (`primitives.tsx`), 12 themes, Quick Connect, split Launch dropdown, and built-in AI-Assisted Terminal (`@xterm/xterm`) |

## Verification Gate

Every branch must pass before merge:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo audit
npm --prefix crates/pylora-gui/ui run test
npm --prefix crates/pylora-gui/ui run typecheck
npm --prefix crates/pylora-gui/ui run build
```
