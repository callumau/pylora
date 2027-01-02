---
title: ADR-0002 — PQC Vault Encryption at Rest
tags:
  - pylora
  - adr
  - architecture
  - cryptography
  - pqc
  - vault
status: accepted
created: 2026-12-06
---

<!-- markdownlint-disable MD025 -- frontmatter `title` is the document title; the H1 keeps plain Markdown viewers readable -->


# ADR-0002 — Hybrid Post-Quantum Vault Encryption at Rest

- **Status:** accepted
- **Date:** 2026-12-06
- **Related:** [[docs/README|Map of Content]] · [[0001-workspace-and-headless-core]] · [[0003-variable-overlay-and-team-sync]]

## Context

Vaults are Git repositories, frequently pushed to GitHub/GitLab/Gitea. Once a
commit leaves the machine it is effectively permanent: history can be cloned,
mirrored and archived long before anyone notices a mistake. Two threats follow
directly:

1. **Metadata leakage.** Hostnames, IPs, ports, jump-host topology and folder
   names are sensitive even without passwords. A plaintext vault on a remote
   forge is a network map for an attacker.
2. **Harvest-now-decrypt-later (HNDL).** A classical-only scheme protects today
   and fails whenever a cryptographically relevant quantum computer arrives, at
   which point every archived blob is readable. NIST Level 5 / CNSA 2.0 crypto
   agility is therefore a requirement now, not a roadmap item.

Constraints: files must stay individually diffable and mergeable where
possible, per-file AEAD must be tamper-evident against file swaps and version
downgrades, and no plaintext secret may ever enter a tracked file (see
[[0003-variable-overlay-and-team-sync]]).

## Decision

### 1. Format: canonical JSON, one entity per file

Each connection, folder, tag and vault manifest is its own file:

- Canonical pretty-printed JSON: **2-space indent, lexicographically sorted
  keys, `\n` line endings, single trailing newline, UTF-8 without BOM**.
- Stable UUID identifiers; file path derived from the entity, never from a
  mutable display name.
- Canonicalization is deterministic, so an unchanged entity produces a
  byte-identical file — no spurious diffs, clean `git log -p`, reviewable PRs.
- Reuses `serde_json` only; no second parser, no binary container.

Determinism is a testable property: `serialize(deserialize(bytes)) == bytes`
for every fixture, and re-ordering keys in the input must not change output.

### 2. Per-file AEAD

Every entity file, when encryption is enabled, is sealed independently:

| Parameter | Value |
| :--- | :--- |
| AEAD | `XChaCha20-Poly1305` (256-bit key, 128-bit tag) |
| Nonce | 192-bit, freshly random per file write |
| Per-file subkey | 256-bit, `HKDF-SHA3-256(vmk, salt = file nonce, info = canonical_path \|\| schema_version)` |
| AAD | `vault_id \|\| canonical_path \|\| schema_version` |
| Encoding | Armored/base64 envelope with a versioned magic header |

The AAD is what makes the scheme safe inside a Git repo: copying `conn-a.enc`
over `conn-b.enc`, replaying an old file, or downgrading the schema version all
fail authentication instead of silently succeeding. The 192-bit XChaCha nonce
removes the birthday-bound and nonce-reuse anxiety of 96-bit constructions at
the write volumes a vault can see.

### 3. Vault Master Key (VMK) wrapping — two modes

The 256-bit VMK is generated once per vault, never serialized in plaintext, and
wrapped per recipient.

- **Vault Password mode** — `Argon2id` (memory-hard, **≥ 64 MiB**, `t = 3`,
  `p = 4`, 16-byte salt) derives a wrapping key that AEAD-seals the VMK. The
  memory floor is deliberate: it is the main defence against GPU/ASIC offline
  guessing after a repo clone. A 256-bit VMK keeps the post-Grover security
  target at ~128 bits.
- **Multi-Recipient Team PQC mode** — the VMK is wrapped to each member with a
  **hybrid `ML-KEM-1024` (FIPS 203) + `X25519`** KEM. The two shared secrets are
  AND-composed: both must be broken. `SHA3-256` / `HKDF-SHA3-256` mixes the
  concatenated KEM transcript into the wrapping key, so a classical or lattice
  break alone yields no key material. Adding a member adds one wrap block; no
  other file changes.

Optional OS-keychain caching stores an *unlocked VMK handle* only, gated by the
platform credential store — never the password, never a raw key in a file
([[0001-workspace-and-headless-core]] keeps this behind `SecretProvider`).

### 4. Integrity and trust signatures

The vault manifest (and every user-approved custom command / init script
record) carries a **hybrid dual signature**: `ML-DSA-87` (FIPS 204) **and**
`Ed25519`, over the canonicalized manifest bytes. A valid signature requires
both to verify. This gives:

- post-quantum authenticity for "who vouched for this script", and
- classical fallback so verification fails closed rather than open if one
  scheme is unavailable.

Signature verification runs before any vault-defined command is offered for
execution; execution additionally requires explicit per-command user approval
(see [[0003-variable-overlay-and-team-sync]]).

### 5. Crates (pure Rust, RustCrypto/audited only)

`chacha20poly1305`, `argon2`, `hkdf`, `sha3`, `ml-kem`, `ml-dsa`,
`x25519-dalek`, `ed25519-dalek`, `zeroize`, `serde`, `serde_json` (plus
first-party `pylora_core::SecretString` over `zeroize::Zeroizing`).
No OpenSSL, no C-FFI (`deny.toml` bans `openssl`, `openssl-sys`). The VMK, the
subkeys and every derived password live in `Zeroizing`/`SecretString`, and no
secret type implements `Debug`, `Display` or `Serialize`.

## Key hierarchy

```mermaid
flowchart LR
    PW["Vault password"] --> ARG["Argon2id: m ≥ 64 MiB, t=3, p=4"]
    RECIP["Recipient public keys"] --> KEM["Hybrid KEM: ML-KEM-1024 + X25519"]
    ARG --> WK["Wrapping key"]
    KEM --> KDF["SHA3-256 / HKDF-SHA3-256 combine"]
    KDF --> WK
    WK --> WRAP["Wrap VMK: XChaCha20-Poly1305"]
    WRAP --> VMK["VMK 256-bit, zeroized, keychain-optional"]
    VMK --> SUB["Per-file subkey: HKDF-SHA3-256"]
    NONCE["192-bit random nonce"] --> SUB
    SUB --> AEAD["Seal file: XChaCha20-Poly1305"]
    AAD["AAD: vault_id + canonical_path + schema_version"] --> AEAD
    AEAD --> FILE["conn-uuid.enc in Git"]
    VMK --> SIGN["Manifest: ML-DSA-87 + Ed25519"]
    SIGN --> MAN["vault.manifest.sig"]
```

## Consequences

### Positive

- Repo contents are useless to a forge operator, a leaked backup, or a future
  quantum adversary archiving today's clone.
- File swap, path rename and schema downgrade are detected, not ignored.
- One-entity-per-file keeps diffs minimal and per-file keys independent, so a
  single compromised file does not expose the catalog.
- Key rotation and member removal are localized to wrap blocks.

### Negative / costs

- Encrypted files are opaque in review; the *content* of a PR is only auditable
  after unlock (structure and file-set changes remain visible).
- Argon2id at ≥64 MiB costs ~0.5–1 s per unlock; mitigated by one unlock per
  session plus optional keychain caching.
- Losing every wrap block means the vault is unrecoverable by design — recovery
  guidance must be explicit.

## Open questions

- Default `schema_version` bump policy when adding optional fields.
- Whether to expose a "structure-only" decrypted metadata mode for reviewers.

## Verification

Unit tests: AEAD round-trip; AAD mismatch (path swap, vault-id swap, version
downgrade) rejects; nonce uniqueness across 10⁵ seals; Argon2id parameters
enforced at compile time; hybrid KEM combine fails if either half is missing;
dual signature rejects when either half is invalid; canonical JSON
determinism; secret types have no `Debug`/`Serialize`.
