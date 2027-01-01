# Dependency Security Audit & Surface-Area Reduction

- **Date:** 2027-01-01
- **Branch:** `chore/dependency-security-audit`
- **Base Commit (Before):** `98bd439` (`origin/main`, v0.1.11)
- **Policy:** `AGENTS.md` §2 (Security Invariants) & §3 (Supply-Chain & Minimal-Dependency Policy) — aim for zero third-party packages unless critical to function; replace small wrappers/utilities and heavy UI primitive trees with audited first-party code.

---

## 1. Before vs. After Summary

| Metric | Before (`98bd439`) | After (`chore/dependency-security-audit`) | Delta |
|---|---:|---:|---:|
| Rust root `[workspace.dependencies]` (third-party) | 16 | **12** | **-4 (-25.0%)** |
| Rust unique direct third-party crates across members | 23 | **19** | **-4 (-17.4%)** |
| Rust direct third-party declarations across members | 62 | **44** | **-18 (-29.0%)** |
| `pylora-git` direct dependencies | 1 | **0** | **-1 (zero deps)** |
| `pylora-cli` (headless binary) third-party crates (`normal,build`) | 75 | **72** | **-3** |
| Full workspace third-party crates (`normal,build`) | 329 | **328** | **-1** |
| `Cargo.lock` total `[[package]]` entries | 488 | **487** | **-1** |
| Direct Rust compile-time proc-macro crates (excl. `serde`/`tauri`) | 1 (`thiserror-impl`) | **0** | **-1** |
| **JS/TS runtime direct dependencies** (`crates/pylora-gui/ui`) | **12** | **5** | **-7 (-58.3%)** |
| **JS/TS runtime total packages** (incl. transitive) | **49** | **6** | **-43 (-87.8%)** |
| **JS/TS `package-lock.json` third-party entries** (incl. dev) | **149** | **106** | **-43 (-28.9%)** |
| **Production UI JS bundle size** | **711.3 kB** | **593.7 kB** | **-117.6 kB (-16.5%)** |
| `cargo audit` advisories | 0 | **0** | Clean |
| `cargo deny check` (`advisories`, `bans`, `licenses`, `sources`) | PASS | **PASS** | Clean |
| `npm audit` vulnerabilities | 0 | **0** | Clean |
| Rust workspace deps with `default-features = false` | 5 / 16 | **12 / 12 (100%)** | **All explicit** |
| npm `ignore-scripts=true` enforced (`.npmrc`) | No | **Yes** | **Blocks postinstall attacks** |
| `deny.toml` explicit bans | 4 | **6** (`+secrecy`, `+aws-lc-sys`) | **Regression-locked** |

### Per-Crate Direct Third-Party Dependency Count (Rust)

| Workspace Crate | Before | After | Removed Direct Crates |
|---|---:|---:|---|
| `pylora-core` | 6 | **5** | `secrecy`, `thiserror`, `uuid` (uses workspace `zeroize` + `getrandom`) |
| `pylora-git` | 1 | **0** | `thiserror` |
| `pylora-vault` | 16 | **12** | `base64`, `secrecy`, `thiserror`, `uuid` |
| `pylora-secrets` | 4 | **3** | `secrecy` |
| `pylora-launcher` | 4 | **3** | `secrecy`, `uuid` (uses workspace `zeroize`) |
| `pylora-logging` | 6 | **4** | `thiserror`, `uuid` |
| `pylora-mcp` | 8 | **5** | `secrecy`, `thiserror`, `uuid` |
| `pylora-cli` | 7 | **4** | `base64`, `secrecy`, `uuid` |
| `pylora-gui` | 10 | **8** | `secrecy`, `uuid` |

> **Why `Cargo.lock` only dropped by 1 entry (`secrecy`) while 4 direct crates were eliminated:**
> `base64`, `uuid`, and `thiserror` are no longer direct dependencies of any `pylora-*` crate (and `secrecy`, `base64`, `uuid`, and `thiserror` 2.x are completely absent from the headless `pylora-cli` dependency graph). Their residual entries in `Cargo.lock` exist solely as transitive dependencies of `tauri` / `reqwest` (`pylora-gui`) and `portable-pty` -> `filedescriptor` (`thiserror` 1.x).

---

## 2. Eliminated Dependencies (11 Direct Packages Removed: 4 Rust + 7 JS)

### Rust (4 direct crates -> first-party zero-`unsafe` modules in `pylora-core` + `std`)

| Crate Removed | Prior Version | Purpose & Usage | Replacement | Security Benefit |
|---|---|---|---|---|
| `secrecy` | `0.10.3` | Thin wrapper around `zeroize::Zeroizing<String>` for `SecretString` + `ExposeSecret` (`SecretBox` unused) | `crates/pylora-core/src/secret.rs` (~55 LOC) | Eliminates third-party wrapper; preserves `Zeroizing<String>` drop zeroization, redacted `Debug`, and absence of `Display`/`Serialize`/`PartialEq`. Completely removed from `Cargo.lock`. |
| `base64` | `0.23.1` | RFC 4648 standard + URL-safe no-pad encode/decode for vault envelopes & key files | `crates/pylora-core/src/base64.rs` (~170 LOC + tests) | Pure safe Rust, strict RFC 4648 canonical decoding (rejects whitespace, bad padding, and non-zero trailing bits to prevent base64 malleability). Removed from all headless crates. |
| `uuid` | `1.29.3` | 128-bit UUIDv4 entity/session IDs (`new_v4`, `from_u128`, `parse_str`, `nil`, `simple`, serde) | `crates/pylora-core/src/uuid.rs` (~230 LOC + tests) | Backed directly by workspace `getrandom::fill`, enforces RFC 4122/9562 v4/variant bits, stack-allocated formatting, wire-compatible JSON serde, accepts hyphenated/simple/braced/URN forms. Removed from all 7 crates. |
| `thiserror` | `2.0.21` | `#[derive(Error)]` proc-macro across 8 error enums | Explicit `std::fmt::Display`, `std::error::Error` (`source()`), and `From` impls | Eliminates compile-time proc-macro (`thiserror-impl`) execution surface from all 5 crates; makes `pylora-git` 100% dependency-free. |

### JS/TS Frontend (7 direct packages + 36 transitive = 43 npm packages removed)

| Packages Removed | Prior Versions | Replacement | Security & Supply-Chain Benefit |
|---|---|---|---|
| `@radix-ui/react-context-menu`, `@radix-ui/react-dialog`, `@radix-ui/react-dropdown-menu`, `@radix-ui/react-popover`, `@radix-ui/react-select`, `@radix-ui/react-tabs`, `@radix-ui/react-tooltip` | `^1.2` – `^2.5` | `crates/pylora-gui/ui/src/components/primitives.tsx` (zero-dep accessible React primitives) | Eliminates **43 npm packages** (`@radix-ui/*`, `@floating-ui/*`, `react-remove-scroll*`, `aria-hidden`, `use-sidecar`, etc.) — **-87.8% runtime JS supply-chain surface** and **-117.6 kB** production bundle size, with zero `dangerouslySetInnerHTML` and full ARIA/keyboard/focus-trap coverage. |

---

## 3. Retained Rust Dependencies — Hard Security Review (19 Direct Crates)

### Cryptographic Primitives & Memory/RNG Safety (10 crates — NEVER roll your own crypto)

| Crate | Version / Features | Purpose | Risk & Justification |
|---|---|---|---|
| `argon2` | `0.6` (`no-default`, `alloc,zeroize`) | Argon2id password KDF (>=64 MiB) for VMK wrapping | **Critical.** Audited RustCrypto crate; pure Rust; zeroizes internal state. |
| `chacha20poly1305` | `0.11` (`no-default`, `alloc,zeroize`) | Per-file `XChaCha20-Poly1305` AEAD with AAD | **Critical.** Audited RustCrypto crate; constant-time; zeroizes keys. |
| `ed25519-dalek` | `3` | Classical half of hybrid vault/manifest signatures | **Critical.** Widely audited dalek-cryptography crate; constant-time. |
| `getrandom` | `0.4` (`sys_rng`) | OS CSPRNG (`getrandom(2)` / `BCryptGenRandom` / `CCRandomGenerateBytes`) | **Critical.** Required for CSPRNG bytes under workspace `unsafe_code = "deny"`. |
| `hkdf` | `0.13` | RFC 5869 `HKDF-SHA3-256` per-file subkeys & hybrid KEM combiner | **Critical.** Audited RustCrypto crate; tiny footprint. |
| `ml-dsa` | `0.1` (`no-default`, `alloc,zeroize`) | FIPS 204 `ML-DSA-87` post-quantum signature half | **Critical.** RustCrypto PQC implementation required by `AGENTS.md` §2.2. |
| `ml-kem` | `0.3` (`no-default`, `alloc,zeroize`) | FIPS 203 `ML-KEM-1024` post-quantum KEM half | **Critical.** RustCrypto PQC implementation required by `AGENTS.md` §2.2. |
| `sha3` | `0.12` (`no-default`, `zeroize`) | `SHA3-256` domain hashes, AAD, manifest/artifact digests | **Critical.** Audited RustCrypto crate; zeroizes state. |
| `x25519-dalek` | `3` (`static_secrets`) | Classical `X25519` half of hybrid multi-recipient KEM | **Critical.** Widely audited dalek-cryptography crate; constant-time. |
| `zeroize` | `1` (`serde`) | Compiler-barrier volatile memory zeroization on drop | **Critical.** Cannot be safely implemented under `unsafe_code = "deny"`. |

> **Evaluated & Rejected Consolidation — `aws-lc-rs`:** Consolidating RustCrypto crates into `aws-lc-rs` was evaluated and rejected on three hard security/compliance grounds: (1) `aws-lc-sys` carries an `OpenSSL` license clause incompatible with `GPL-3.0-only` (blocked by `deny.toml`), (2) Pylora's vault keyfiles use deterministic 64-byte ML-KEM-1024 and 32-byte ML-DSA-87 seed keygen plus `Argon2id` and `XChaCha20-Poly1305` which `aws-lc-rs` does not cover, and (3) `aws-lc-sys` introduces C/CMake FFI whereas RustCrypto is pure Rust.

### Core Serialization, PTY, & ReDoS-Safe Guard Matching (4 crates)

| Crate | Version / Features | Purpose | Risk & Justification |
|---|---|---|---|
| `serde` | `1` (`derive`) | Serialization framework across 8 crates & Tauri IPC | **Critical.** Required by Tauri IPC and canonical JSON vault/MCP models. |
| `serde_json` | `1` | Canonical JSON vault format, MCP JSON-RPC, secret-manager CLI JSON | **Critical.** Battle-tested JSON parser/serializer; avoids bespoke JSON parser bugs. |
| `portable-pty` | `0.9` | Cross-platform Unix `openpty`/termios & Windows ConPTY | **Critical.** Evaluated replacing with a custom OS wrapper and rejected: hand-rolling `unsafe` Unix/Windows PTY FFI degrades memory safety and violates `unsafe_code = "deny"`. |
| `regex` | `1` | User-supplied `/pattern/` rules in `pylora-mcp` command guard (`size_limit(1<<20)`) | **Critical.** Thompson NFA guarantees linear-time O(n) matching (immune to ReDoS); only 5 transitive crates. |

### Desktop GUI & Signed Updater (`pylora-gui` only — 5 crates)

| Crate | Version / Features | Purpose | Risk & Justification |
|---|---|---|---|
| `tauri` | `2` | Desktop webview shell & IPC (83 commands) | **Critical to GUI.** Headless `pylora-cli` has zero Tauri dependencies. |
| `tauri-build` | `2` (build-dep) | Tauri compile-time codegen & permissions | **Critical to GUI.** Build-time only. |
| `tauri-plugin-updater` | `2` (`no-default`, `rustls-tls,zip`) | Signed in-app update installer (minisign + PQC re-verification) | **Critical to GUI.** Avoids custom binary self-replacement / signature verification bugs. |
| `reqwest` | `0.13` (`no-default`, `rustls-no-provider`) | Bounded HTTPS manifest fetcher with strict redirect host allowlist | **Critical to GUI.** Also transitively required by `tauri-plugin-updater`; no OpenSSL (`rustls` only). |
| `rustls` | `0.23` (`no-default`, `ring`) | Installs `ring` TLS CryptoProvider for `reqwest` / updater | **Critical to GUI.** Pure-Rust TLS 1.3; avoids C OpenSSL (`deny.toml` bans `openssl*`). |

---

## 4. Retained JS/TS Frontend Dependencies (`crates/pylora-gui/ui`)

### Runtime Dependencies (5 direct / 6 total packages, 0 `npm audit` vulnerabilities)

| Package | Version | Transitive | Purpose | Verdict & Rationale |
|---|---|---:|---|---|
| `react` | `^19.3.1` | 0 | Core UI rendering runtime | **Keep.** Core framework. |
| `react-dom` | `^19.3.1` | 1 (`scheduler`) | DOM renderer | **Keep.** Core framework. |
| `@tauri-apps/api` | `^2.13.0` | 0 | Typed IPC `invoke` bridge (`src/lib/api.ts`) | **Keep.** 0 transitive deps; avoids coupling to private `window.__TAURI_INTERNALS__`. |
| `lucide-react` | `^1.94.0` | 0 | SVG icons across 19 components | **Keep.** 0 transitive deps; pure SVG components tree-shaken by Vite. |
| `tailwind-merge` | `^3.7.3` | 0 | Utility class conflict resolution in `cn()` (107 call sites across 18 files) | **Keep.** 0 transitive deps; actively resolves Tailwind class overrides. |

### Build-Time `devDependencies` (7 packages, 0 bytes shipped to runtime)

`vite`, `@vitejs/plugin-react`, `tailwindcss`, `@tailwindcss/vite`, `typescript`, `@types/react`, `@types/react-dom` — strictly build/typecheck tooling; never bundled into the production Tauri binary.

---

## 5. Additional Supply-Chain Hardening Applied

1. **Zero implicit Rust default features:** Every third-party crate in root `[workspace.dependencies]` (12/12) plus `regex` in `pylora-mcp` (`std`, `unicode-case`, `unicode-perl`) now sets `default-features = false` with an explicit minimal feature list so future upstream default features cannot silently enter the build.
2. **npm lifecycle script execution blocked:** Added `crates/pylora-gui/ui/.npmrc` with `ignore-scripts=true` (verified 0 installed packages require install hooks; `npm ci`, `npm run typecheck`, `npm test`, `npm run build`, and `npm audit` all pass).
3. **Policy lock-in (`deny.toml`):** Added explicit bans on `secrecy` (replaced by `pylora_core::SecretString`) and `aws-lc-sys` (legacy OpenSSL license clause incompatible with `GPL-3.0-only`).
4. **Independent security reviews:** Both the Rust first-party replacements (`secret.rs`, `base64.rs`, `uuid.rs`, error enums) and the zero-Radix UI primitives (`primitives.tsx`) underwent independent adversarial review; all findings (braced/URN UUID parse parity, Dialog opener focus capture/restore, StrictMode/Menu->Modal focus race, descriptionless Modal `aria-describedby`) were fixed and re-verified.
