---
title: ADR-0005 — Secure Release Packaging & Cross-Platform Auto-Update
tags:
  - pylora
  - adr
  - architecture
  - security
  - release
  - auto-update
  - pqc
status: accepted
created: 2026-12-19
---

<!-- markdownlint-disable MD025 -- frontmatter `title` is the document title; the H1 keeps plain Markdown viewers readable -->

# ADR-0005 — Secure Release Packaging & Cross-Platform Auto-Update

- **Status:** accepted
- **Date:** 2026-12-19
- **Related:** [[docs/README|Map of Content]] · [[0002-pqc-vault-encryption]] · `THREAT-MODEL.md` (S8, I13)

## Context

Pylora is a credential-adjacent connection manager. An auto-updater is remote
code execution by design, so it must remain safe even when the release pipeline
or distribution channel is compromised. The updater must resist:

- **Compromised CI/CD** — malicious workflow changes or leaked repository
  secrets must not be able to publish a trusted update.
- **Compromised CDN / GitHub Releases** — tampered or substituted release
  assets must be rejected.
- **Network MITM** — transport interception must not alter manifests or
  archives.
- **Rollback / downgrade** — an attacker must not force an older, vulnerable
  release onto a user.
- **Freeze attacks** — an attacker must not pin users to an old release by
  serving a stale manifest forever.
- **Frontend XSS** — injected webview JavaScript must never be able to forge
  update URLs, hashes, or downgrades, or install unverified code. (A
  legitimate verified upgrade still requires normal user confirmation in the
  UI; future OS-native confirmation can be layered on if defending against XSS
  triggering confirmation for an already-verified upgrade.)

## Decision

Pylora uses a five-layer defense-in-depth release and update architecture.

### 1. Offline Hybrid PQC (`ML-DSA-87 + Ed25519`) Signed Update Manifest

Every release publishes `update-manifest.json` and a detached
`update-manifest.sig`. The signature is verified in Rust against pinned release
public keys in `crates/pylora-gui/release-keys.json`. The key file supports
multiple keys for rotation and verification fails closed when the key set is
empty.

The manifest binds:

- `schema_version`
- `version`
- `channel` (`stable` | `prerelease`)
- `published_at`
- `expires_at` (anti-freeze: `now <= expires_at` required)
- `platforms` — per-platform `url`, `sha3_256`, `size_bytes`, and
  `minisign_signature`
- `changelog` entries (cumulative release notes)

The verifier enforces strict SemVer anti-rollback
(`manifest.version > current_version`) and an HTTPS download URL allowlist
(`https://github.com/callumau/pylora/releases/download/`).

### 2. Rust-only Tauri v2 Updater (`tauri-plugin-updater` with `rustls-tls`)

`tauri-plugin-updater` is configured with `rustls-tls` and is **never exposed
in webview capabilities** (`crates/pylora-gui/capabilities/default.json` keeps
zero updater permissions). All update logic and cryptographic verification
stay in Rust, so the webview cannot forge URLs/hashes/downgrades or install
unverified code; the IPC install command only accepts the version of the
Rust-verified pending update.

Rust downloads the update bytes into memory and verifies BOTH:

1. Tauri's Ed25519 minisign signature, and
2. The PQC-signed manifest's exact `SHA3-256` digest and `size_bytes` over the
   in-memory buffer,

before calling `install()` and `restart()`.

### 3. Offline Key Custody & SLSA Build Level 3 Provenance

GitHub Actions builds binaries and installers, generates SLSA provenance via
`actions/attest-build-provenance`, and uploads all artifacts to a **draft**
GitHub Release. Both the PQC manifest signing key and the Tauri minisign key
remain strictly offline (never stored in GitHub Secrets).

The maintainer then runs `pylora release sign` locally against the downloaded
release artifacts to hash and sign them, uploads `update-manifest.json`,
`update-manifest.sig`, and `latest.json`, and publishes the release.

#### Automated Release & Offline Signing Command

`scripts/release-sign-and-publish.sh` orchestrates the build trigger, draft
asset download, SLSA provenance verification, 1Password key retrieval, minisign
+ hybrid PQC manifest signing, pinned-key self-verification, upload, and draft
publication in one command. Signing keys are read from the 1Password item
`pylora (signing keys)` into ephemeral `0600` files and shredded on exit.

```bash
# Trigger the patch build, sign, self-verify, and publish
./scripts/release-sign-and-publish.sh --bump patch

# Sign and self-verify an existing draft release without uploading/publishing
./scripts/release-sign-and-publish.sh --tag v0.1.0 --dry-run
```

### 4. OS-Native Code Signing & Notarization Checklist

- **macOS:** Requires the Apple Developer Program ($99 USD/yr; no free OSS
  tier except eligible nonprofits/education). Secrets:
  - `APPLE_CERTIFICATE` (base64 `.p12`)
  - `APPLE_CERTIFICATE_PASSWORD`
  - `APPLE_SIGNING_IDENTITY` (`Developer ID Application: ...`)
  - `APPLE_INSTALLER_SIGNING_IDENTITY` (`Developer ID Installer: ...`, used
    for `productsign` on `.pkg`)
  - `APPLE_ID`
  - `APPLE_PASSWORD` (app-specific password)
  - `APPLE_TEAM_ID`

  The `.pkg` installer upgrades `/Applications/Pylora.app` in place and links
  `/usr/local/bin/pylora` to the bundled CLI sidecar.

- **Windows:** SignPath Foundation (free for public open-source projects,
  HSM-backed in CI) or Microsoft Azure Trusted Signing ($9.99/mo Basic tier).

- **Linux:** Full atomic in-app self-update for `AppImage`. For `.deb`/`.rpm`
  installs, Pylora shows the verified update notification and cumulative
  changelog and directs the user to upgrade via `apt`/`dnf`.

### 5. Explicit User Consent & Cumulative Changelog

Pylora never installs an update silently. The GUI shows an update notification
and confirmation modal displaying all intermediate release notes between
`current_version` and `latest_version`, rendered strictly as safe React
elements (no raw HTML). This confirmation is enforced in the UI; future
OS-native confirmation can be layered on if defending against webview XSS
triggering a legitimate verified upgrade.

## Consequences

- A compromised GitHub Actions runner or GitHub Releases account cannot publish
  an update that existing installations accept without offline signing keys.
- Network attackers cannot forge, downgrade, or freeze updates, and frontend
  XSS cannot forge URLs/hashes/downgrades or install unverified code; normal
  user confirmation is enforced in the UI.
- Releases gain a manual offline signing/publishing step and require maintainer
  custody of two long-lived signing keys.
- Code signing credentials for macOS and Windows remain sensitive CI secrets,
  but they cannot mint PQC manifest signatures.
