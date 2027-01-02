---
title: ADR-0003 — Variable Overlay & Team Sync
tags:
  - pylora
  - adr
  - architecture
  - git
  - secrets
  - team-sync
status: accepted
created: 2026-12-06
---

<!-- markdownlint-disable MD025 -- frontmatter `title` is the document title; the H1 keeps plain Markdown viewers readable -->


# ADR-0003 — Git-Driven Vaults, Local Overlay, and Team Sync

- **Status:** accepted
- **Date:** 2026-12-06
- **Related:** [[docs/README|Map of Content]] · [[0001-workspace-and-headless-core]] · [[0002-pqc-vault-encryption]]

## Context

Pylora vaults are Git repositories — personal ones and shared team ones on
GitHub/GitLab/Gitea. That buys history, branching, PR review and offline work
for free, but it creates three hard problems:

1. **Secrets must never be committable.** One `git add -A` must not be able to
   leak a password or private key into history (which is effectively permanent
   once pushed).
2. **Teams share topology, not identities.** The team repo should hold "prod
   bastion, port 22, jump via `jump-eu`", while each engineer supplies *their*
   SSH username, key, and password-manager item locally.
3. **Shared vaults are untrusted input.** A team member (or a compromised
   account) can commit a hostile `ProxyCommand` or init script. Following it
   blindly is arbitrary code execution with the victim's credentials.

## Decision

### 1. System `git`, never a linked Git library

`pylora-git` shells out to the system `git` binary via strict argv vectors:

- `Command::arg(...)` arrays only — never a shell string, never `sh -c`.
- `GIT_TERMINAL_PROMPT=0` and disabled interactive credential prompts, so a
  missing key fails fast instead of blocking the UI.
- Explicit `--` option terminators before paths/refs, and `--no-pager`,
  `--no-optional-locks` where relevant, to keep output machine-parsable.
- Honour the user's existing SSH config, YubiKey/`ssh-agent`, GPG commit
  signing, corporate proxy and credential helper — all inherited for free.

No `libgit2`/`libssh2`/OpenSSL: fewer C-FFI attack surfaces and transitive
crates (`deny.toml` bans them outright), and native compatibility with whatever
the user already has working in their shell.

### 2. Zero plaintext secrets in Git — references only

Tracked vault entries store **secret references**, never values. Resolution
happens at launch time via `SecretProvider` (see
[[0001-workspace-and-headless-core]]).

| Scheme | Meaning | Example |
| :--- | :--- | :--- |
| `op://` | 1Password item/field | `op://Infra/prod-db/password` |
| `keychain://` | OS credential store (Keychain / Credential Manager / Secret Service) | `keychain://pylora/prod-db` |
| `ssh-agent://` | Key already loaded in the agent | `ssh-agent://id_ed25519_work` |
| `var://` | Indirection to a resolved template variable | `var://team_shared_passphrase` |

Additional invariants:

- Vault schema types have no field that can hold a secret value; a reference is
  a validated URI, and unknown schemes are rejected.
- Secret values are `SecretString`/`Zeroizing`, never `Display`/`Debug`/
  `Serialize`, and never logged.
- No secret is ever placed in `argv`; SSH uses a self-invoked `SSH_ASKPASS`
  helper over a one-time local IPC token, RDP/VNC use stdin or a `0600` temp
  file that is wiped and unlinked right after handoff.

### 3. Four-layer variable/override precedence

Connection fields (e.g. `username`, `identity_file`, `secret_ref`,
`jump_host`) may contain `{{ var.name }}` placeholders, resolved **only at
launch time** — never stored resolved.

Precedence, highest wins:

1. **Runtime / one-off launch override** — a prompt or CLI flag for this launch
   only; never persisted.
2. **Local per-connection override** — this user's binding for one entity, in
   the local overlay.
3. **Local folder/tag/vault binding** — this user's defaults scoped to a folder,
   tag or the whole vault (e.g. `user.prod_ssh_user = "alice"`).
4. **Shared vault defaults** — folder/root defaults committed to the repo.

Every layer is explicit and inspectable: the UI shows where each resolved value
came from, and unresolved placeholders abort the launch with the variable name
rather than sending a literal `{{ var.x }}` to a client.

```mermaid
flowchart TD
    START["Launch connection"] --> T["Template fields: {{ var.name }}"]
    T --> R{"1. Runtime override?"}
    R -->|hit| HIT["Use value (not persisted)"]
    R -->|miss| C{"2. Local per-connection?"}
    C -->|hit| HIT
    C -->|miss| F{"3. Local folder / tag / vault?"}
    F -->|hit| HIT
    F -->|miss| S{"4. Shared vault defaults?"}
    S -->|hit| HIT
    S -->|miss| FAIL["Abort: unresolved variable, name it"]
    HIT --> V["Validate (host, port, flags)"]
    V --> REF{"secret_ref present?"}
    REF -->|yes| PROV["SecretProvider: op / keychain / ssh-agent"]
    REF -->|no| ARGV
    PROV --> ARGV["Build argv vector, no shell string"]
    ARGV --> SPAWN["Spawn terminal or RDP/VNC client"]

    classDef fail fill:#3d1d1d,stroke:#f85149,color:#e6edf3
    class FAIL fail
```

### 4. Strict local overlay isolation

User-specific bindings, overrides, caches and logs live **outside** any shared
Git working tree:

```text
$XDG_CONFIG_HOME/pylora/overlays/<vault-id>/     # 0700 dir, 0600 files
$XDG_STATE_HOME/pylora/logs/<vault-id>/          # 0600, never in a vault
```

- Local overlay files are `0600` in a `0700` directory (user-only ACL on
  Windows), written atomically, and never added to the shared repo.
- Vault working trees get a Pylora-managed `.gitignore` entry for overlay and
  log paths as defence in depth; `pylora-vault` refuses to write overlay data
  inside a tracked path.
- A "what would be committed?" inspection (`git status --porcelain` via
  `pylora-git` plus vault-owned path allowlisting and a secret-reference scan)
  is part of the sync flow, not an afterthought.

### 5. Shared-vault injection defence

Anything vault-defined that could execute code is treated as hostile until the
user approves it:

- `ProxyCommand`, `LocalCommand`, init scripts, wrappers and custom launch
  commands require an explicit per-command trust decision, recorded as a hybrid
  `ML-DSA-87` + `Ed25519` signature over the canonical command text
  ([[0002-pqc-vault-encryption]]). Changed text = changed hash = re-approval.
- No shell interpolation anywhere on the launch path: `ProtocolAdapter` emits an
  argv vector, and `ProxyCommand` is passed as a single already-split argument
  never concatenated into a shell.
- Hostnames, ports, usernames and flags are validated (charset, port range,
  no leading `-`, no control characters) before reaching any client, and `--`
  terminates option parsing.
- Relative paths in a vault are resolved against the vault root and rejected if
  they escape it (`..`), preventing path traversal into the user's home.

## Consequences

### Positive

- A shared repo can be public-ish or compromised and still not yield credentials
  or code execution without approval.
- Personal identity stays local; teams share one topology with no per-user forks.
- Native Git integration: no extra CA store, agent, or SSH key handling.
- Overlay/log isolation is enforced by construction, not by a `.gitignore` hope.

### Negative / costs

- Two storage locations to reason about (shared repo + local overlay), and
  "why is this value wrong?" debugging needs the provenance display.
- Requiring trust approval adds friction for every shared custom command.
- Shelling out to `git` means parsing its output and detecting version features.

## Verification

Tests: precedence table for all 16 hit/miss combinations; unresolved placeholder
aborts; overlay path outside vault root; `0600`/`0700` created (and asserted via
`stat` on Unix); secret-reference URI validation rejects unknown schemes; argv
builder never produces a string containing a space-separated command; shared
`ProxyCommand` cannot run without a valid dual signature plus user approval;
`..` traversal rejected.

Manual checks: `GIT_TERMINAL_PROMPT=0` failure path shows a clear error; a
`git status` after a full session shows zero overlay or log files.
