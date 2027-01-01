//! Offline hybrid PQC (`ML-DSA-87 + Ed25519`) signed update manifests.
//!
//! Release artifacts are described by a canonical-JSON manifest signed with a
//! detached hybrid signature. Verification fails closed when no keys are
//! pinned, enforces strict SemVer anti-rollback, expiry (anti-freeze), and an
//! HTTPS download URL allowlist, and binds every artifact's size and
//! `SHA3-256` digest.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::VaultError;
use crate::canonical::to_canonical_json;
use crate::crypto::sign::{
    HybridSignature, HybridSigningKeypair, HybridVerifyingKey, sign_hybrid, verify_hybrid,
};

/// Domain separator for update manifest hybrid signatures.
pub const DOMAIN_UPDATE_MANIFEST: &str = "pylora-update-manifest-v1";
/// Supported update manifest schema version.
pub const UPDATE_MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Supported detached update manifest signature format version.
pub const UPDATE_MANIFEST_SIG_FORMAT_VERSION: u32 = 1;
/// Default allowlist prefix for release artifact download URLs.
pub const DEFAULT_ALLOWED_DOWNLOAD_PREFIX: &str =
    "https://github.com/callumau/pylora/releases/download/";
/// Sanity ceiling for any artifact declared by a signed update manifest (512 MiB).
pub const MAX_ARTIFACT_SIZE_BYTES: u64 = 512 * 1024 * 1024;

/// Semantic version with optional dot-separated prerelease identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

impl SemVer {
    /// Parse a SemVer string, accepting an optional leading `v`.
    ///
    /// Rejects empty strings, whitespace, build metadata (`+`), leading zeros
    /// on numeric core components, and invalid prerelease characters.
    ///
    /// # Errors
    ///
    /// Returns [`UpdateManifestError::InvalidVersion`] when `raw` is not a
    /// valid semantic version.
    pub fn parse(raw: &str) -> Result<Self, UpdateManifestError> {
        if raw.is_empty()
            || raw
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '+')
        {
            return Err(UpdateManifestError::InvalidVersion(raw.to_owned()));
        }
        let without_prefix = raw.strip_prefix('v').unwrap_or(raw);
        if without_prefix.is_empty() {
            return Err(UpdateManifestError::InvalidVersion(raw.to_owned()));
        }
        let (core, prerelease) = match without_prefix.split_once('-') {
            Some((core, pre)) => {
                if pre.is_empty() {
                    return Err(UpdateManifestError::InvalidVersion(raw.to_owned()));
                }
                for identifier in pre.split('.') {
                    if identifier.is_empty()
                        || !identifier
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    {
                        return Err(UpdateManifestError::InvalidVersion(raw.to_owned()));
                    }
                }
                (core, Some(pre.to_owned()))
            }
            None => (without_prefix, None),
        };

        let mut parts = core.split('.');
        let major = parse_core_number(parts.next(), raw)?;
        let minor = parse_core_number(parts.next(), raw)?;
        let patch = parse_core_number(parts.next(), raw)?;
        if parts.next().is_some() {
            return Err(UpdateManifestError::InvalidVersion(raw.to_owned()));
        }

        Ok(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }

    /// Whether this version carries a prerelease suffix.
    #[must_use]
    pub fn is_prerelease(&self) -> bool {
        self.prerelease.is_some()
    }
}

fn parse_core_number(part: Option<&str>, raw: &str) -> Result<u64, UpdateManifestError> {
    let Some(part) = part else {
        return Err(UpdateManifestError::InvalidVersion(raw.to_owned()));
    };
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UpdateManifestError::InvalidVersion(raw.to_owned()));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(UpdateManifestError::InvalidVersion(raw.to_owned()));
    }
    part.parse::<u64>()
        .map_err(|_| UpdateManifestError::InvalidVersion(raw.to_owned()))
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(prerelease) = &self.prerelease {
            write!(f, "-{prerelease}")?;
        }
        Ok(())
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(left), Some(right)) => compare_prerelease(left, right),
            })
    }
}

fn compare_prerelease(left: &str, right: &str) -> Ordering {
    let mut left_parts = left.split('.');
    let mut right_parts = right.split('.');
    loop {
        match (left_parts.next(), right_parts.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(l), Some(r)) => {
                let ordering = compare_prerelease_identifier(l, r);
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
        }
    }
}

fn compare_prerelease_identifier(left: &str, right: &str) -> Ordering {
    let left_numeric = is_numeric_identifier(left);
    let right_numeric = is_numeric_identifier(right);
    match (left_numeric, right_numeric) {
        (true, true) => compare_numeric_strings(left, right),
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => left.cmp(right),
    }
}

fn is_numeric_identifier(identifier: &str) -> bool {
    !identifier.is_empty() && identifier.bytes().all(|b| b.is_ascii_digit())
}

fn compare_numeric_strings(left: &str, right: &str) -> Ordering {
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

/// Release channel advertised by an update manifest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateChannel {
    #[default]
    Stable,
    Prerelease,
}

/// One downloadable platform artifact described by a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformArtifact {
    pub url: String,
    pub sha3_256: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minisign_signature: Option<String>,
}

/// One version's release notes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangelogEntry {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    pub notes: Vec<String>,
}

/// Signed update manifest payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub schema_version: u32,
    pub version: String,
    pub channel: UpdateChannel,
    pub published_at: u64,
    pub expires_at: u64,
    pub platforms: BTreeMap<String, PlatformArtifact>,
    pub changelog: Vec<ChangelogEntry>,
}

/// Detached hybrid signature envelope for an update manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifestSignatureFile {
    pub format_version: u32,
    pub signer_id: String,
    pub signed_at: u64,
    pub signature: HybridSignature,
}

/// Failure from update manifest parsing, signing, or verification.
#[derive(Debug)]
pub enum UpdateManifestError {
    InvalidVersion(String),
    UnsupportedSchemaVersion {
        found: u32,
        supported: u32,
    },
    UnsupportedSignatureFormat(u32),
    NoPinnedKeys,
    UnknownSigner(String),
    SignatureInvalid,
    NonCanonicalManifest,
    RollbackDetected {
        current: String,
        target: String,
    },
    ManifestExpired {
        expires_at: u64,
        now: u64,
    },
    InvalidTimestamps {
        published_at: u64,
        expires_at: u64,
    },
    InsecureOrDisallowedUrl(String),
    InvalidDigest(String),
    EmptyArtifact(String),
    ArtifactTooLarge {
        platform: String,
        size_bytes: u64,
        max_bytes: u64,
    },
    SizeMismatch {
        expected: u64,
        actual: u64,
    },
    DigestMismatch {
        expected: String,
        actual: String,
    },
    Serialize(serde_json::Error),
    Crypto(VaultError),
}

impl fmt::Display for UpdateManifestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVersion(message) => {
                write!(formatter, "invalid semantic version: {message}")
            }
            Self::UnsupportedSchemaVersion { found, supported } => write!(
                formatter,
                "unsupported update manifest schema version {found} (supported: {supported})"
            ),
            Self::UnsupportedSignatureFormat(version) => write!(
                formatter,
                "unsupported update manifest signature format version {version}"
            ),
            Self::NoPinnedKeys => write!(formatter, "no pinned update signing keys configured"),
            Self::UnknownSigner(signer) => {
                write!(formatter, "unknown update manifest signer: {signer}")
            }
            Self::SignatureInvalid => {
                write!(formatter, "update manifest signature verification failed")
            }
            Self::NonCanonicalManifest => {
                write!(
                    formatter,
                    "update manifest bytes are not the canonical JSON encoding"
                )
            }
            Self::RollbackDetected { current, target } => write!(
                formatter,
                "update rollback rejected: target {target} is not newer than current {current}"
            ),
            Self::ManifestExpired { expires_at, now } => {
                write!(
                    formatter,
                    "update manifest expired at {expires_at} (now {now})"
                )
            }
            Self::InvalidTimestamps {
                published_at,
                expires_at,
            } => write!(
                formatter,
                "invalid manifest timestamps: published_at {published_at} >= expires_at {expires_at}"
            ),
            Self::InsecureOrDisallowedUrl(url) => {
                write!(formatter, "insecure or disallowed artifact URL: {url}")
            }
            Self::InvalidDigest(digest) => {
                write!(formatter, "invalid SHA3-256 digest: {digest}")
            }
            Self::EmptyArtifact(platform) => {
                write!(
                    formatter,
                    "artifact for platform '{platform}' has zero size"
                )
            }
            Self::ArtifactTooLarge {
                platform,
                size_bytes,
                max_bytes,
            } => write!(
                formatter,
                "artifact for platform '{platform}' is too large: {size_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::SizeMismatch { expected, actual } => write!(
                formatter,
                "artifact size mismatch: expected {expected} bytes, got {actual}"
            ),
            Self::DigestMismatch { expected, actual } => {
                write!(
                    formatter,
                    "artifact digest mismatch: expected {expected}, got {actual}"
                )
            }
            Self::Serialize(error) => {
                write!(formatter, "update manifest serialization failed: {error}")
            }
            Self::Crypto(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for UpdateManifestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Serialize(error) => Some(error),
            Self::Crypto(error) => error.source(),
            _ => None,
        }
    }
}

impl From<serde_json::Error> for UpdateManifestError {
    fn from(error: serde_json::Error) -> Self {
        Self::Serialize(error)
    }
}

impl From<VaultError> for UpdateManifestError {
    fn from(error: VaultError) -> Self {
        Self::Crypto(error)
    }
}

/// Lowercase hex `SHA3-256` digest of `bytes`.
#[must_use]
pub fn sha3_256_hex(bytes: &[u8]) -> String {
    let digest = Sha3_256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Canonicalize and sign `manifest` with hybrid ML-DSA-87 + Ed25519.
///
/// # Errors
///
/// Returns an [`UpdateManifestError`] when canonical serialization or signing
/// fails.
pub fn sign_update_manifest(
    manifest: &UpdateManifest,
    keypair: &HybridSigningKeypair,
    signed_at: u64,
) -> Result<(Vec<u8>, UpdateManifestSignatureFile), UpdateManifestError> {
    let canonical = to_canonical_json(manifest)?;
    let canonical_bytes = canonical.into_bytes();
    let signature = sign_hybrid(keypair, DOMAIN_UPDATE_MANIFEST, &canonical_bytes)?;
    let signature_file = UpdateManifestSignatureFile {
        format_version: UPDATE_MANIFEST_SIG_FORMAT_VERSION,
        signer_id: keypair.key_id().to_owned(),
        signed_at,
        signature,
    };
    Ok((canonical_bytes, signature_file))
}

/// Verify a detached signature and every update-safety invariant of a manifest.
///
/// # Errors
///
/// Returns the first [`UpdateManifestError`] violated in verification order:
/// key pinning, signature format, signer lookup, signature, canonical bytes,
/// schema version, timestamps/expiry, SemVer anti-rollback, URL allowlist,
/// digest shape, non-zero artifact size, and the 512 MiB artifact size ceiling.
pub fn verify_update_manifest(
    manifest_bytes: &[u8],
    sig_file: &UpdateManifestSignatureFile,
    pinned_keys: &[HybridVerifyingKey],
    now_unix: u64,
    current_version: &str,
    allowed_url_prefixes: &[&str],
) -> Result<UpdateManifest, UpdateManifestError> {
    if pinned_keys.is_empty() {
        return Err(UpdateManifestError::NoPinnedKeys);
    }
    if sig_file.format_version != UPDATE_MANIFEST_SIG_FORMAT_VERSION {
        return Err(UpdateManifestError::UnsupportedSignatureFormat(
            sig_file.format_version,
        ));
    }
    let key = pinned_keys
        .iter()
        .find(|key| key.key_id == sig_file.signer_id)
        .ok_or_else(|| UpdateManifestError::UnknownSigner(sig_file.signer_id.clone()))?;
    verify_hybrid(
        key,
        DOMAIN_UPDATE_MANIFEST,
        manifest_bytes,
        &sig_file.signature,
    )
    .map_err(|_| UpdateManifestError::SignatureInvalid)?;

    let manifest: UpdateManifest = serde_json::from_slice(manifest_bytes)?;
    if to_canonical_json(&manifest)?.as_bytes() != manifest_bytes {
        return Err(UpdateManifestError::NonCanonicalManifest);
    }
    if manifest.schema_version != UPDATE_MANIFEST_SCHEMA_VERSION {
        return Err(UpdateManifestError::UnsupportedSchemaVersion {
            found: manifest.schema_version,
            supported: UPDATE_MANIFEST_SCHEMA_VERSION,
        });
    }
    if manifest.expires_at <= manifest.published_at {
        return Err(UpdateManifestError::InvalidTimestamps {
            published_at: manifest.published_at,
            expires_at: manifest.expires_at,
        });
    }
    if now_unix > manifest.expires_at {
        return Err(UpdateManifestError::ManifestExpired {
            expires_at: manifest.expires_at,
            now: now_unix,
        });
    }

    let target = SemVer::parse(&manifest.version)?;
    let current = SemVer::parse(current_version)?;
    if target <= current {
        return Err(UpdateManifestError::RollbackDetected {
            current: current_version.to_owned(),
            target: manifest.version.clone(),
        });
    }

    for (platform, artifact) in &manifest.platforms {
        let valid_url = artifact.url.starts_with("https://")
            && !artifact
                .url
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
            && allowed_url_prefixes
                .iter()
                .any(|prefix| artifact.url.starts_with(prefix));
        if !valid_url {
            return Err(UpdateManifestError::InsecureOrDisallowedUrl(
                artifact.url.clone(),
            ));
        }
        let valid_digest = artifact.sha3_256.len() == 64
            && artifact
                .sha3_256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !valid_digest {
            return Err(UpdateManifestError::InvalidDigest(
                artifact.sha3_256.clone(),
            ));
        }
        if artifact.size_bytes == 0 {
            return Err(UpdateManifestError::EmptyArtifact(platform.clone()));
        }
        if artifact.size_bytes > MAX_ARTIFACT_SIZE_BYTES {
            return Err(UpdateManifestError::ArtifactTooLarge {
                platform: platform.clone(),
                size_bytes: artifact.size_bytes,
                max_bytes: MAX_ARTIFACT_SIZE_BYTES,
            });
        }
    }

    Ok(manifest)
}

/// Verify downloaded artifact bytes against a manifest platform entry.
///
/// # Errors
///
/// Returns [`UpdateManifestError::SizeMismatch`] when the length differs, or
/// [`UpdateManifestError::DigestMismatch`] when the `SHA3-256` digest differs.
pub fn verify_artifact_bytes(
    bytes: &[u8],
    artifact: &PlatformArtifact,
) -> Result<(), UpdateManifestError> {
    let actual = bytes.len() as u64;
    if actual != artifact.size_bytes {
        return Err(UpdateManifestError::SizeMismatch {
            expected: artifact.size_bytes,
            actual,
        });
    }
    let actual_digest = sha3_256_hex(bytes);
    if actual_digest != artifact.sha3_256 {
        return Err(UpdateManifestError::DigestMismatch {
            expected: artifact.sha3_256.clone(),
            actual: actual_digest,
        });
    }
    Ok(())
}

/// Parse a Keep a Changelog Markdown document into version entries.
#[must_use]
pub fn parse_changelog_md(markdown: &str) -> Vec<ChangelogEntry> {
    let mut entries: Vec<ChangelogEntry> = Vec::new();
    let mut active: Option<usize> = None;
    let mut section: Option<String> = None;

    for line in markdown.lines() {
        let line = line.trim_end();
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("## ") {
            active = None;
            section = None;
            let rest = rest.trim();
            let Some(after_bracket) = rest.strip_prefix('[') else {
                continue;
            };
            let Some(close) = after_bracket.find(']') else {
                continue;
            };
            let version_raw = &after_bracket[..close];
            let Ok(version) = SemVer::parse(version_raw) else {
                continue;
            };
            let trailing = after_bracket[close + 1..].trim();
            let date = trailing
                .strip_prefix('-')
                .map(str::trim)
                .filter(|date| !date.is_empty())
                .map(str::to_owned);
            entries.push(ChangelogEntry {
                version: version.to_string(),
                date,
                notes: Vec::new(),
            });
            active = Some(entries.len() - 1);
        } else if let Some(rest) = trimmed.strip_prefix("### ") {
            let label = rest.trim();
            section = (!label.is_empty()).then(|| label.to_owned());
        } else if let Some(index) = active {
            let bullet = trimmed
                .strip_prefix("- ")
                .or_else(|| trimmed.strip_prefix("* "));
            let Some(text) = bullet.map(str::trim).filter(|text| !text.is_empty()) else {
                continue;
            };
            let note = match &section {
                Some(label) => format!("{label}: {text}"),
                None => text.to_owned(),
            };
            entries[index].notes.push(note);
        }
    }

    entries
}

/// Select cumulative notes with `current < entry <= target`, newest first.
#[must_use]
pub fn cumulative_changelog(
    entries: &[ChangelogEntry],
    current_version: &str,
    target_version: &str,
) -> Vec<ChangelogEntry> {
    let Ok(current) = SemVer::parse(current_version) else {
        return Vec::new();
    };
    let Ok(target) = SemVer::parse(target_version) else {
        return Vec::new();
    };
    let mut selected: Vec<(SemVer, ChangelogEntry)> = entries
        .iter()
        .filter_map(|entry| {
            let version = SemVer::parse(&entry.version).ok()?;
            if version > current && version <= target {
                Some((version, entry.clone()))
            } else {
                None
            }
        })
        .collect();
    selected.sort_by(|left, right| right.0.cmp(&left.0));
    selected.into_iter().map(|(_, entry)| entry).collect()
}

/// Build a Tauri v2 `latest.json` document for platforms with minisign signatures.
#[must_use]
pub fn build_tauri_latest_json(manifest: &UpdateManifest) -> serde_json::Value {
    let mut platforms = serde_json::Map::new();
    for (platform, artifact) in &manifest.platforms {
        let Some(signature) = &artifact.minisign_signature else {
            continue;
        };
        platforms.insert(
            platform.clone(),
            serde_json::json!({
                "signature": signature,
                "url": artifact.url,
            }),
        );
    }

    let notes = manifest
        .changelog
        .iter()
        .map(|entry| {
            let mut section = format!("## {}", entry.version);
            if let Some(date) = &entry.date {
                section.push_str(&format!(" - {date}"));
            }
            for note in &entry.notes {
                section.push_str(&format!("\n- {note}"));
            }
            section
        })
        .collect::<Vec<_>>()
        .join("\n\n");

    serde_json::json!({
        "version": manifest.version,
        "notes": notes,
        "pub_date": format_rfc3339(manifest.published_at),
        "platforms": platforms,
    })
}

fn format_rfc3339(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let seconds = unix % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3_600,
        (seconds % 3_600) / 60,
        seconds % 60
    )
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_artifact(name: &str) -> PlatformArtifact {
        PlatformArtifact {
            url: format!("{DEFAULT_ALLOWED_DOWNLOAD_PREFIX}v1.2.0/{name}"),
            sha3_256: sha3_256_hex(b"artifact bytes"),
            size_bytes: 14,
            minisign_signature: None,
        }
    }

    fn sample_manifest() -> UpdateManifest {
        let mut platforms = BTreeMap::new();
        platforms.insert(
            "darwin-aarch64".to_owned(),
            sample_artifact("Pylora_1.2.0_aarch64.app.tar.gz"),
        );
        UpdateManifest {
            schema_version: UPDATE_MANIFEST_SCHEMA_VERSION,
            version: "1.2.0".to_owned(),
            channel: UpdateChannel::Stable,
            published_at: 1_700_000_000,
            expires_at: 1_700_000_000 + 90 * 86_400,
            platforms,
            changelog: vec![ChangelogEntry {
                version: "1.2.0".to_owned(),
                date: Some("2026-01-01".to_owned()),
                notes: vec!["Added: updater".to_owned()],
            }],
        }
    }

    fn signed_sample() -> (HybridSigningKeypair, Vec<u8>, UpdateManifestSignatureFile) {
        let keypair = HybridSigningKeypair::generate("release-2026").expect("keygen");
        let manifest = sample_manifest();
        let (bytes, sig) = sign_update_manifest(&manifest, &keypair, 1_700_000_000).expect("sign");
        (keypair, bytes, sig)
    }

    fn verify(
        bytes: &[u8],
        sig: &UpdateManifestSignatureFile,
        keys: &[HybridVerifyingKey],
    ) -> Result<UpdateManifest, UpdateManifestError> {
        verify_update_manifest(
            bytes,
            sig,
            keys,
            1_700_000_100,
            "1.0.0",
            &[DEFAULT_ALLOWED_DOWNLOAD_PREFIX],
        )
    }

    #[test]
    fn semver_parses_and_orders_semver_2_0_0() {
        let stable = SemVer::parse("v1.2.3").expect("parse");
        assert_eq!(stable.to_string(), "1.2.3");
        assert!(!stable.is_prerelease());
        let prerelease = SemVer::parse("1.2.3-beta.2").expect("parse");
        assert_eq!(prerelease.to_string(), "1.2.3-beta.2");
        assert!(prerelease.is_prerelease());
        assert!(stable > prerelease);

        let ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.1.0",
            "2.0.0",
        ];
        let parsed: Vec<SemVer> = ordered
            .iter()
            .map(|version| SemVer::parse(version).expect("parse"))
            .collect();
        for pair in parsed.windows(2) {
            assert!(pair[0] < pair[1], "{} < {}", pair[0], pair[1]);
        }

        for invalid in [
            "",
            " 1.0.0",
            "1.0.0 ",
            "1.0",
            "1.0.0.0",
            "01.0.0",
            "1.02.0",
            "1.0.03",
            "1.0.0+build.1",
            "1.0.0-alpha+build",
            "1.0.0-",
            "1.0.0-alpha..1",
            "1.0.0-alpha_1",
            "v",
            "x.y.z",
        ] {
            assert!(
                SemVer::parse(invalid).is_err(),
                "expected invalid version: {invalid:?}"
            );
        }
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let (keypair, bytes, sig) = signed_sample();
        let manifest = verify(&bytes, &sig, &[keypair.verifying_key()]).expect("verify");
        assert_eq!(manifest, sample_manifest());
    }

    #[test]
    fn tampered_manifest_or_changelog_is_rejected() {
        let (keypair, bytes, sig) = signed_sample();
        let keys = [keypair.verifying_key()];

        let mut tampered = bytes.clone();
        let index = tampered
            .windows(1)
            .position(|window| window[0] == b'u')
            .expect("find byte");
        tampered[index] = b'U';
        assert!(matches!(
            verify(&tampered, &sig, &keys),
            Err(UpdateManifestError::SignatureInvalid)
        ));

        let mut modified = sample_manifest();
        modified.changelog[0].notes = vec!["Tampered notes".to_owned()];
        let modified_bytes = to_canonical_json(&modified)
            .expect("canonical")
            .into_bytes();
        assert!(matches!(
            verify(&modified_bytes, &sig, &keys),
            Err(UpdateManifestError::SignatureInvalid)
        ));
    }

    #[test]
    fn non_canonical_signed_bytes_are_rejected() {
        let keypair = HybridSigningKeypair::generate("release-2026").expect("keygen");
        let manifest = sample_manifest();
        let pretty = serde_json::to_vec_pretty(&manifest).expect("pretty");
        let signature =
            sign_hybrid(&keypair, DOMAIN_UPDATE_MANIFEST, &pretty).expect("sign raw pretty");
        let sig = UpdateManifestSignatureFile {
            format_version: UPDATE_MANIFEST_SIG_FORMAT_VERSION,
            signer_id: keypair.key_id().to_owned(),
            signed_at: 1_700_000_000,
            signature,
        };
        assert!(matches!(
            verify(&pretty, &sig, &[keypair.verifying_key()]),
            Err(UpdateManifestError::NonCanonicalManifest)
        ));
    }

    #[test]
    fn fail_closed_key_pinning_unknown_signer_and_rotation() {
        let (keypair, bytes, sig) = signed_sample();
        assert!(matches!(
            verify(&bytes, &sig, &[]),
            Err(UpdateManifestError::NoPinnedKeys)
        ));

        let other = HybridSigningKeypair::generate("other").expect("keygen");
        assert!(matches!(
            verify(&bytes, &sig, &[other.verifying_key()]),
            Err(UpdateManifestError::UnknownSigner(signer)) if signer == "release-2026"
        ));

        let rotated = HybridSigningKeypair::generate("release-2027").expect("keygen");
        let keys = [rotated.verifying_key(), keypair.verifying_key()];
        verify(&bytes, &sig, &keys).expect("rotation accepts old pinned key");
    }

    #[test]
    fn rollback_and_equal_versions_are_rejected() {
        let (keypair, bytes, sig) = signed_sample();
        let keys = [keypair.verifying_key()];
        for current in ["1.2.0", "1.3.0", "2.0.0"] {
            assert!(matches!(
                verify_update_manifest(
                    &bytes,
                    &sig,
                    &keys,
                    1_700_000_100,
                    current,
                    &[DEFAULT_ALLOWED_DOWNLOAD_PREFIX],
                ),
                Err(UpdateManifestError::RollbackDetected { .. })
            ));
        }
    }

    #[test]
    fn expired_manifest_is_rejected() {
        let (keypair, bytes, sig) = signed_sample();
        let now = 1_700_000_000 + 90 * 86_400 + 1;
        assert!(matches!(
            verify_update_manifest(
                &bytes,
                &sig,
                &[keypair.verifying_key()],
                now,
                "1.0.0",
                &[DEFAULT_ALLOWED_DOWNLOAD_PREFIX],
            ),
            Err(UpdateManifestError::ManifestExpired { .. })
        ));
    }

    #[test]
    fn insecure_or_disallowed_urls_are_rejected() {
        for url in [
            "http://github.com/callumau/pylora/releases/download/v1.2.0/a",
            "https://evil.example/v1.2.0/a",
            "https://github.com/callumau/pylora/releases/download/v1.2.0/a b",
        ] {
            let keypair = HybridSigningKeypair::generate("release-2026").expect("keygen");
            let mut manifest = sample_manifest();
            manifest
                .platforms
                .get_mut("darwin-aarch64")
                .expect("artifact")
                .url = url.to_owned();
            let (bytes, sig) = sign_update_manifest(&manifest, &keypair, 1).expect("sign");
            assert!(matches!(
                verify(&bytes, &sig, &[keypair.verifying_key()]),
                Err(UpdateManifestError::InsecureOrDisallowedUrl(_))
            ));
        }
    }

    #[test]
    fn invalid_digest_and_empty_artifact_are_rejected() {
        let keypair = HybridSigningKeypair::generate("release-2026").expect("keygen");
        let mut bad_digest = sample_manifest();
        bad_digest
            .platforms
            .get_mut("darwin-aarch64")
            .expect("artifact")
            .sha3_256 = "A".repeat(64);
        let (bytes, sig) = sign_update_manifest(&bad_digest, &keypair, 1).expect("sign");
        assert!(matches!(
            verify(&bytes, &sig, &[keypair.verifying_key()]),
            Err(UpdateManifestError::InvalidDigest(_))
        ));

        let mut empty = sample_manifest();
        empty
            .platforms
            .get_mut("darwin-aarch64")
            .expect("artifact")
            .size_bytes = 0;
        let (bytes, sig) = sign_update_manifest(&empty, &keypair, 1).expect("sign");
        assert!(matches!(
            verify(&bytes, &sig, &[keypair.verifying_key()]),
            Err(UpdateManifestError::EmptyArtifact(platform)) if platform == "darwin-aarch64"
        ));
    }

    #[test]
    fn oversized_artifact_declaration_is_rejected() {
        let keypair = HybridSigningKeypair::generate("release-2026").expect("keygen");
        let mut oversized = sample_manifest();
        oversized
            .platforms
            .get_mut("darwin-aarch64")
            .expect("artifact")
            .size_bytes = MAX_ARTIFACT_SIZE_BYTES + 1;
        let (bytes, sig) = sign_update_manifest(&oversized, &keypair, 1).expect("sign");
        assert!(matches!(
            verify(&bytes, &sig, &[keypair.verifying_key()]),
            Err(UpdateManifestError::ArtifactTooLarge {
                platform,
                size_bytes,
                max_bytes,
            }) if platform == "darwin-aarch64"
                && size_bytes == MAX_ARTIFACT_SIZE_BYTES + 1
                && max_bytes == MAX_ARTIFACT_SIZE_BYTES
        ));
    }

    #[test]
    fn artifact_bytes_verify_size_and_sha3_256() {
        let artifact = sample_artifact("Pylora_1.2.0_aarch64.app.tar.gz");
        verify_artifact_bytes(b"artifact bytes", &artifact).expect("verify");
        assert!(matches!(
            verify_artifact_bytes(b"short", &artifact),
            Err(UpdateManifestError::SizeMismatch {
                expected: 14,
                actual: 5
            })
        ));
        assert!(matches!(
            verify_artifact_bytes(b"tampered bytes", &artifact),
            Err(UpdateManifestError::DigestMismatch { .. })
        ));
    }

    #[test]
    fn changelog_markdown_parsing_and_cumulative_filtering() {
        let markdown = "\
# Changelog

## [Unreleased]
- ignored

## [1.3.0] - 2026-03-01
### Added
- offline updater
### Fixed
- crash on exit

## [1.2.0] - 2026-02-01
### Security
- rotate release keys

## [1.1.0] - 2026-01-15
- initial release

## [not-a-version] - 2026-01-01
- ignored too
";
        let entries = parse_changelog_md(markdown);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].version, "1.3.0");
        assert_eq!(entries[0].date.as_deref(), Some("2026-03-01"));
        assert_eq!(
            entries[0].notes,
            vec!["Added: offline updater", "Fixed: crash on exit"]
        );
        assert_eq!(entries[1].notes, vec!["Security: rotate release keys"]);
        assert_eq!(entries[2].notes, vec!["initial release"]);
        assert_eq!(entries[2].date.as_deref(), Some("2026-01-15"));

        let cumulative = cumulative_changelog(&entries, "1.1.0", "1.3.0");
        let versions: Vec<&str> = cumulative
            .iter()
            .map(|entry| entry.version.as_str())
            .collect();
        assert_eq!(versions, vec!["1.3.0", "1.2.0"]);
    }

    #[test]
    fn tauri_latest_json_only_lists_minisign_signed_platforms() {
        let mut manifest = sample_manifest();
        manifest
            .platforms
            .get_mut("darwin-aarch64")
            .expect("artifact")
            .minisign_signature = Some("dW50cnVzdGVk".to_owned());
        manifest.platforms.insert(
            "linux-x86_64".to_owned(),
            sample_artifact("Pylora_1.2.0_amd64.AppImage"),
        );
        let latest = build_tauri_latest_json(&manifest);
        assert_eq!(latest["version"], "1.2.0");
        assert_eq!(latest["pub_date"], "2023-11-14T22:13:20Z");
        let platforms = latest["platforms"].as_object().expect("platforms");
        assert_eq!(platforms.len(), 1);
        assert!(platforms.contains_key("darwin-aarch64"));
        assert_eq!(platforms["darwin-aarch64"]["signature"], "dW50cnVzdGVk");
        assert!(latest["notes"].as_str().unwrap_or("").contains("updater"));
    }
}
