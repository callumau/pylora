//! Rust-only cross-platform updater gated by hybrid PQC manifest verification.
//!
//! Release manifests are verified offline with pinned hybrid `ML-DSA-87 +
//! Ed25519` keys before the frontend ever sees an update. Installation uses
//! Tauri's updater plugin for its Ed25519 minisign check, then re-verifies the
//! exact downloaded bytes against the signed manifest's size and `SHA3-256`
//! digest before installing.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pylora_vault::crypto::{HybridVerifyingKey, verifying_key_fingerprint};
use pylora_vault::{
    ChangelogEntry, DEFAULT_ALLOWED_DOWNLOAD_PREFIX, PlatformArtifact, SemVer, UpdateChannel,
    UpdateManifest, UpdateManifestError, UpdateManifestSignatureFile, cumulative_changelog,
    verify_artifact_bytes, verify_update_manifest,
};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tauri_plugin_updater::UpdaterExt;

use crate::install_info::{InstallInfo, InstallInfoDto, detect_install_info_cached};

const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const RELEASE_KEYS_JSON: &str = include_str!("../release-keys.json");

const STABLE_MANIFEST_URL: &str =
    "https://github.com/callumau/pylora/releases/latest/download/update-manifest.json";
const STABLE_SIG_URL: &str =
    "https://github.com/callumau/pylora/releases/latest/download/update-manifest.sig";
const PRERELEASE_LIST_URL: &str =
    "https://api.github.com/repos/callumau/pylora/releases?per_page=10";
const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_SIG_BYTES: usize = 64 * 1024;
const MAX_REDIRECTS: usize = 5;
const ALLOWED_REDIRECT_HOSTS: [&str; 4] = [
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// Pinned release verification material embedded into the binary.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseKeyConfig {
    #[serde(default)]
    pub pqc_keys: Vec<HybridVerifyingKey>,
    #[serde(default)]
    pub tauri_minisign_pubkey: Option<String>,
}

impl ReleaseKeyConfig {
    /// Parse the compile-time pinned key document.
    ///
    /// # Errors
    ///
    /// Returns a message when the embedded JSON is malformed.
    pub fn load() -> Result<Self, String> {
        serde_json::from_str(RELEASE_KEYS_JSON)
            .map_err(|error| format!("release key config is invalid: {error}"))
    }
}

/// How this installation can apply updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateInstallMode {
    InApp,
    PackageManager,
}

impl UpdateInstallMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InApp => "in-app",
            Self::PackageManager => "package-manager",
        }
    }
}

/// Detect whether in-app installation is supported on this platform.
#[must_use]
pub fn detect_install_mode() -> UpdateInstallMode {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        UpdateInstallMode::InApp
    }
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("APPIMAGE").is_some() {
            UpdateInstallMode::InApp
        } else {
            UpdateInstallMode::PackageManager
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        UpdateInstallMode::PackageManager
    }
}

/// Tauri updater target key for the running platform.
#[must_use]
pub fn current_platform_target() -> Option<&'static str> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Some("darwin-aarch64")
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        Some("darwin-x86_64")
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        Some("windows-x86_64")
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        Some("linux-x86_64")
    }
    #[cfg(not(any(
        all(
            target_os = "macos",
            any(target_arch = "aarch64", target_arch = "x86_64")
        ),
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64")
    )))]
    {
        None
    }
}

/// Verified update held only in Rust `AppState`, never accepted from or sent to
/// the frontend.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct PendingVerifiedUpdate {
    pub manifest: UpdateManifest,
    pub target_key: String,
    pub artifact: PlatformArtifact,
    pub signer_id: String,
    pub signer_fingerprint: String,
}

/// One verified changelog release entry shown in the update dialog.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangelogEntryDto {
    pub version: String,
    pub date: Option<String>,
    pub notes: Vec<String>,
}

/// Verified update details safe to send to the frontend.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAvailableDto {
    pub version: String,
    pub channel: String,
    pub published_at: u64,
    pub signer_id: String,
    pub signer_fingerprint: String,
    pub download_url: String,
    pub size_bytes: u64,
    pub sha3_256: String,
    pub skipped: bool,
    pub cooling_down: bool,
    pub eligible_at: Option<u64>,
    pub can_install_in_app: bool,
    pub pqc_verified: bool,
    pub verification_source: String,
    pub changelog: Vec<ChangelogEntryDto>,
}

/// Result of an update check, safe to send to the frontend.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckDto {
    pub status: String,
    pub current_version: String,
    pub install_mode: String,
    pub message: String,
    pub available: Option<UpdateAvailableDto>,
    pub install_info: InstallInfoDto,
}

/// Build the bounded HTTPS client used for release metadata requests.
///
/// # Errors
///
/// Returns a message when the HTTP client cannot be initialized.
pub fn build_http_client() -> Result<Client, String> {
    #[allow(deprecated)]
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if let Err(reason) = redirect_attempt(attempt.previous().len(), attempt.url()) {
            attempt.error(reason)
        } else {
            attempt.follow()
        }
    });
    Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(20))
        .user_agent(format!("Pylora/{CURRENT_VERSION}"))
        .redirect(policy)
        .build()
        .map_err(|error| format!("cannot build update HTTP client: {error}"))
}

fn redirect_allowed(url: &reqwest::Url) -> bool {
    url.scheme() == "https"
        && url
            .host_str()
            .is_some_and(|host| ALLOWED_REDIRECT_HOSTS.contains(&host))
}

fn redirect_attempt(previous: usize, url: &reqwest::Url) -> Result<(), &'static str> {
    if previous >= MAX_REDIRECTS {
        Err("too many redirects")
    } else if redirect_allowed(url) {
        Ok(())
    } else {
        Err("redirect to disallowed host or insecure scheme")
    }
}

fn channel_accepts_manifest(requested: UpdateChannel, served: UpdateChannel) -> bool {
    match requested {
        UpdateChannel::Stable => served == UpdateChannel::Stable,
        UpdateChannel::Prerelease => {
            matches!(served, UpdateChannel::Stable | UpdateChannel::Prerelease)
        }
    }
}

#[derive(Debug)]
enum FetchError {
    HttpStatus(u16, String),
    Other(String),
}

impl FetchError {
    fn message(&self) -> String {
        match self {
            Self::HttpStatus(_, message) | Self::Other(message) => message.clone(),
        }
    }
}

async fn fetch_bounded(
    client: &Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, FetchError> {
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|error| FetchError::Other(format!("request to {url} failed: {error}")))?;
    let status = response.status();
    if !status.is_success() {
        return Err(FetchError::HttpStatus(
            status.as_u16(),
            format!("request to {url} failed: HTTP {status}"),
        ));
    }
    if let Some(length) = response.content_length()
        && length > max_bytes as u64
    {
        return Err(FetchError::Other(format!(
            "response from {url} exceeds {max_bytes} bytes"
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        FetchError::Other(format!("reading response from {url} failed: {error}"))
    })? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(FetchError::Other(format!(
                "response from {url} exceeds {max_bytes} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Debug, Clone, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    body: Option<String>,
}

fn validate_release_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let (core, prerelease) = match rest.split_once('-') {
        Some((core, prerelease)) => (core, Some(prerelease)),
        None => (rest, None),
    };
    let mut parts = core.split('.');
    let major = parts.next();
    let minor = parts.next();
    let patch = parts.next();
    if parts.next().is_some() {
        return false;
    }
    for part in [major, minor, patch].into_iter().flatten() {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
    }
    if major.is_none() || minor.is_none() || patch.is_none() {
        return false;
    }
    if let Some(prerelease) = prerelease
        && (prerelease.is_empty()
            || !prerelease
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.'))
    {
        return false;
    }
    true
}

async fn latest_prerelease_tag(client: &Client) -> Result<String, String> {
    let bytes = fetch_bounded(client, PRERELEASE_LIST_URL, MAX_MANIFEST_BYTES)
        .await
        .map_err(|error| error.message())?;
    let releases: Vec<GithubRelease> = serde_json::from_slice(&bytes)
        .map_err(|error| format!("cannot parse GitHub releases: {error}"))?;
    releases
        .into_iter()
        .filter(|release| !release.draft && validate_release_tag(&release.tag_name))
        .map(|release| release.tag_name)
        .next()
        .ok_or_else(|| "no matching release found for the prerelease channel".to_owned())
}

fn select_github_release<'a>(
    releases: &'a [GithubRelease],
    channel: UpdateChannel,
) -> Option<(SemVer, &'a GithubRelease)> {
    let mut best: Option<(SemVer, &'a GithubRelease)> = None;
    for release in releases {
        if release.draft || !validate_release_tag(&release.tag_name) {
            continue;
        }
        let Ok(version) = SemVer::parse(&release.tag_name) else {
            continue;
        };
        if channel == UpdateChannel::Stable && (release.prerelease || version.is_prerelease()) {
            continue;
        }
        let is_better = match &best {
            Some((best_version, _)) => version > *best_version,
            None => true,
        };
        if is_better {
            best = Some((version, release));
        }
    }
    best
}

fn parse_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut value: u32 = 0;
    for byte in bytes {
        value = value
            .checked_mul(10)?
            .checked_add(u32::from(*byte - b'0'))?;
    }
    Some(value)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = (year - era * 400) as u64;
    let month_value = if month > 2 { month - 3 } else { month + 9 } as u64;
    let day_of_year = (153 * month_value + 2) / 5 + u64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era as i64 - 719_468
}

fn parse_rfc3339_unix(input: &str) -> Option<u64> {
    let text = input.trim();
    let bytes = text.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = i64::from(parse_digits(&bytes[0..4])?);
    let month = parse_digits(&bytes[5..7])?;
    let day = parse_digits(&bytes[8..10])?;
    let hour = parse_digits(&bytes[11..13])?;
    let minute = parse_digits(&bytes[14..16])?;
    let second = parse_digits(&bytes[17..19])?;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return None;
    }
    let mut index = 19;
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return None;
        }
    }
    if index >= bytes.len() {
        return None;
    }
    let (offset_secs, consumed) = match bytes[index] {
        b'Z' | b'z' => (0_i64, 1_usize),
        b'+' | b'-' => {
            if index + 6 > bytes.len() || bytes[index + 3] != b':' {
                return None;
            }
            let sign = if bytes[index] == b'+' { 1_i64 } else { -1_i64 };
            let offset_hour = i64::from(parse_digits(&bytes[index + 1..index + 3])?);
            let offset_minute = i64::from(parse_digits(&bytes[index + 4..index + 6])?);
            if offset_hour > 23 || offset_minute > 59 {
                return None;
            }
            (sign * (offset_hour * 3600 + offset_minute * 60), 6_usize)
        }
        _ => return None,
    };
    if index + consumed != bytes.len() {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let seconds = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600)?
        .checked_add(i64::from(minute) * 60)?
        .checked_add(i64::from(second))?
        .checked_sub(offset_secs)?;
    if seconds < 0 {
        return None;
    }
    u64::try_from(seconds).ok()
}

fn strip_list_prefix(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    if let Some(first) = bytes.first()
        && matches!(first, b'-' | b'*' | b'+')
        && bytes.get(1).is_some_and(|byte| byte.is_ascii_whitespace())
    {
        return Some(line[2..].trim_start());
    }
    let digits = bytes
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if digits > 0
        && bytes
            .get(digits)
            .is_some_and(|marker| matches!(marker, b'.' | b')'))
        && bytes
            .get(digits + 1)
            .is_some_and(|byte| byte.is_ascii_whitespace())
    {
        return Some(line[digits + 2..].trim_start());
    }
    None
}

fn parse_release_notes_lines(body: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut in_code_fence = false;
    for raw in body.lines() {
        if lines.len() >= 50 {
            break;
        }
        let mut line = raw.trim();
        if line.starts_with("```") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence
            || line.is_empty()
            || line.starts_with("---")
            || matches!(line, "-" | "*" | "+")
        {
            continue;
        }
        line = line.trim_start_matches('#').trim_start();
        if let Some(rest) = strip_list_prefix(line) {
            line = rest;
        }
        let cleaned = line.replace("**", "").replace("__", "").replace('`', "");
        let mut collapsed = String::new();
        for character in cleaned.chars() {
            if character.is_control() {
                collapsed.push(' ');
            } else {
                collapsed.push(character);
            }
        }
        let collapsed = collapsed.split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed.is_empty() {
            continue;
        }
        let concise = if collapsed.chars().count() > 200 {
            let clipped: String = collapsed.chars().take(200).collect();
            format!("{}…", clipped.trim_end())
        } else {
            collapsed
        };
        lines.push(concise);
    }
    lines
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn versions_equal(left: &str, right: &str) -> bool {
    match (SemVer::parse(left), SemVer::parse(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => left.trim_start_matches('v') == right.trim_start_matches('v'),
    }
}

fn channel_str(channel: UpdateChannel) -> &'static str {
    match channel {
        UpdateChannel::Stable => "stable",
        UpdateChannel::Prerelease => "prerelease",
    }
}

fn check_dto(
    status: &str,
    install_info: &InstallInfo,
    message: impl Into<String>,
    available: Option<UpdateAvailableDto>,
) -> UpdateCheckDto {
    UpdateCheckDto {
        status: status.to_owned(),
        current_version: CURRENT_VERSION.to_owned(),
        install_mode: install_info.install_mode.as_str().to_owned(),
        message: message.into(),
        available,
        install_info: InstallInfoDto::from(install_info),
    }
}

/// Compute whether a verified release is still inside the supply-chain soak
/// period, returning `(cooling_down, eligible_at)`.
fn update_cooldown(published_at: u64, delay_hours: u32, now: u64) -> (bool, Option<u64>) {
    let delay_secs = u64::from(delay_hours) * 3600;
    if delay_secs == 0 {
        return (false, None);
    }
    let eligible_at = published_at.saturating_add(delay_secs);
    if eligible_at > now {
        (true, Some(eligible_at))
    } else {
        (false, None)
    }
}

/// Check the configured release channel and verify its signed manifest.
pub async fn check_for_updates(
    channel: UpdateChannel,
    skipped_version: Option<&str>,
    delay_hours: u32,
) -> (UpdateCheckDto, Option<PendingVerifiedUpdate>) {
    let install_info = detect_install_info_cached().await;
    let install_mode = install_info.install_mode;
    let config = match ReleaseKeyConfig::load() {
        Ok(config) => config,
        Err(error) => return (check_dto("error", &install_info, error, None), None),
    };
    if config.pqc_keys.is_empty() {
        return (
            check_dto(
                "unconfigured",
                &install_info,
                "No pinned release verification keys are configured.",
                None,
            ),
            None,
        );
    }
    let client = match build_http_client() {
        Ok(client) => client,
        Err(error) => return (check_dto("error", &install_info, error, None), None),
    };

    let (manifest_url, sig_url) = match channel {
        UpdateChannel::Stable => (STABLE_MANIFEST_URL.to_owned(), STABLE_SIG_URL.to_owned()),
        UpdateChannel::Prerelease => {
            let tag = match latest_prerelease_tag(&client).await {
                Ok(tag) => tag,
                Err(error) => return (check_dto("error", &install_info, error, None), None),
            };
            (
                format!(
                    "https://github.com/callumau/pylora/releases/download/{tag}/update-manifest.json"
                ),
                format!(
                    "https://github.com/callumau/pylora/releases/download/{tag}/update-manifest.sig"
                ),
            )
        }
    };

    let manifest_bytes = match fetch_bounded(&client, &manifest_url, MAX_MANIFEST_BYTES).await {
        Ok(bytes) => bytes,
        Err(FetchError::HttpStatus(404, _))
            if install_mode == UpdateInstallMode::PackageManager =>
        {
            return check_github_releases_fallback(
                &client,
                channel,
                skipped_version,
                delay_hours,
                &install_info,
            )
            .await;
        }
        Err(error) => {
            let message = match &error {
                FetchError::HttpStatus(404, _)
                    if manifest_url.ends_with("update-manifest.json") =>
                {
                    "No published update manifest found for this channel (HTTP 404). If only pre-releases exist, switch the update channel to Pre-release.".to_owned()
                }
                FetchError::HttpStatus(_, _) | FetchError::Other(_) => error.message(),
            };
            return (check_dto("error", &install_info, message, None), None);
        }
    };
    let sig_bytes = match fetch_bounded(&client, &sig_url, MAX_SIG_BYTES).await {
        Ok(bytes) => bytes,
        Err(error) => {
            return (
                check_dto("error", &install_info, error.message(), None),
                None,
            );
        }
    };
    let sig_file: UpdateManifestSignatureFile = match serde_json::from_slice(&sig_bytes) {
        Ok(sig_file) => sig_file,
        Err(error) => {
            return (
                check_dto(
                    "error",
                    &install_info,
                    format!("update manifest signature is invalid: {error}"),
                    None,
                ),
                None,
            );
        }
    };

    let manifest = match verify_update_manifest(
        &manifest_bytes,
        &sig_file,
        &config.pqc_keys,
        now_unix(),
        CURRENT_VERSION,
        &[DEFAULT_ALLOWED_DOWNLOAD_PREFIX],
    ) {
        Ok(manifest) => manifest,
        Err(UpdateManifestError::RollbackDetected { current, target }) => {
            if versions_equal(&current, &target) {
                return (
                    check_dto(
                        "up-to-date",
                        &install_info,
                        format!("Pylora {CURRENT_VERSION} is up to date."),
                        None,
                    ),
                    None,
                );
            }
            return (
                check_dto(
                    "error",
                    &install_info,
                    format!(
                        "Update rollback rejected: target {target} is not newer than current {current}."
                    ),
                    None,
                ),
                None,
            );
        }
        Err(error) => {
            return (
                check_dto(
                    "error",
                    &install_info,
                    format!("update manifest rejected: {error}"),
                    None,
                ),
                None,
            );
        }
    };

    if !channel_accepts_manifest(channel, manifest.channel) {
        return (
            check_dto(
                "error",
                &install_info,
                format!(
                    "update channel mismatch: requested {} but manifest is {}",
                    channel_str(channel),
                    channel_str(manifest.channel)
                ),
                None,
            ),
            None,
        );
    }

    let Some(target_key) = current_platform_target().map(str::to_owned) else {
        return (
            check_dto(
                "error",
                &install_info,
                "updates are unsupported on this platform",
                None,
            ),
            None,
        );
    };
    let Some(artifact) = manifest.platforms.get(&target_key).cloned() else {
        return (
            check_dto(
                "error",
                &install_info,
                format!("no artifact is available for {target_key}"),
                None,
            ),
            None,
        );
    };

    let Some(signing_key) = config
        .pqc_keys
        .iter()
        .find(|key| key.key_id == sig_file.signer_id)
    else {
        return (
            check_dto(
                "error",
                &install_info,
                "verified signer is missing from the pinned key set",
                None,
            ),
            None,
        );
    };
    let signer_fingerprint = match verifying_key_fingerprint(signing_key) {
        Ok(fingerprint) => fingerprint,
        Err(error) => {
            return (
                check_dto(
                    "error",
                    &install_info,
                    format!("cannot compute signer fingerprint: {error}"),
                    None,
                ),
                None,
            );
        }
    };

    let changelog = cumulative_changelog(&manifest.changelog, CURRENT_VERSION, &manifest.version)
        .into_iter()
        .map(changelog_entry_dto)
        .collect();
    let skipped = skipped_version.is_some_and(|skipped| versions_equal(skipped, &manifest.version));
    let can_install_in_app = install_mode == UpdateInstallMode::InApp
        && config
            .tauri_minisign_pubkey
            .as_deref()
            .is_some_and(|key| !key.trim().is_empty())
        && artifact
            .minisign_signature
            .as_deref()
            .is_some_and(|signature| !signature.trim().is_empty());

    let (cooling_down, eligible_at) =
        update_cooldown(manifest.published_at, delay_hours, now_unix());
    let dto = UpdateAvailableDto {
        version: manifest.version.clone(),
        channel: channel_str(manifest.channel).to_owned(),
        published_at: manifest.published_at,
        signer_id: sig_file.signer_id.clone(),
        signer_fingerprint,
        download_url: artifact.url.clone(),
        size_bytes: artifact.size_bytes,
        sha3_256: artifact.sha3_256.clone(),
        skipped,
        cooling_down,
        eligible_at,
        can_install_in_app,
        pqc_verified: true,
        verification_source: "Hybrid PQC (ML-DSA-87 + Ed25519)".to_owned(),
        changelog,
    };
    let pending = PendingVerifiedUpdate {
        manifest,
        target_key,
        artifact,
        signer_id: sig_file.signer_id,
        signer_fingerprint: dto.signer_fingerprint.clone(),
    };
    (
        check_dto(
            "available",
            &install_info,
            format!("Pylora {} is available.", dto.version),
            Some(dto),
        ),
        Some(pending),
    )
}

async fn check_github_releases_fallback(
    client: &Client,
    channel: UpdateChannel,
    skipped_version: Option<&str>,
    delay_hours: u32,
    install_info: &InstallInfo,
) -> (UpdateCheckDto, Option<PendingVerifiedUpdate>) {
    let bytes = match fetch_bounded(client, PRERELEASE_LIST_URL, MAX_MANIFEST_BYTES).await {
        Ok(bytes) => bytes,
        Err(error) => {
            return (
                check_dto(
                    "error",
                    install_info,
                    format!("GitHub Releases fallback failed: {}", error.message()),
                    None,
                ),
                None,
            );
        }
    };
    let releases: Vec<GithubRelease> = match serde_json::from_slice(&bytes) {
        Ok(releases) => releases,
        Err(error) => {
            return (
                check_dto(
                    "error",
                    install_info,
                    format!("cannot parse GitHub releases: {error}"),
                    None,
                ),
                None,
            );
        }
    };
    let Some((remote_version, release)) = select_github_release(&releases, channel) else {
        return (
            check_dto(
                "error",
                install_info,
                "no matching release found for the selected channel",
                None,
            ),
            None,
        );
    };
    let current = match SemVer::parse(CURRENT_VERSION) {
        Ok(current) => current,
        Err(error) => {
            return (
                check_dto(
                    "error",
                    install_info,
                    format!("current version is invalid: {error}"),
                    None,
                ),
                None,
            );
        }
    };
    if remote_version <= current {
        return (
            check_dto(
                "up-to-date",
                install_info,
                format!("Pylora {CURRENT_VERSION} is up to date."),
                None,
            ),
            None,
        );
    }
    let version = remote_version.to_string();
    let now = now_unix();
    let published_at = release
        .published_at
        .as_deref()
        .and_then(parse_rfc3339_unix)
        .unwrap_or(now);
    let (cooling_down, eligible_at) = update_cooldown(published_at, delay_hours, now);
    let skipped = skipped_version.is_some_and(|skipped| versions_equal(skipped, &version));
    let notes = parse_release_notes_lines(release.body.as_deref().unwrap_or(""));
    let date = release
        .published_at
        .as_deref()
        .and_then(|raw| raw.get(..10))
        .map(str::to_owned);
    let changelog = if notes.is_empty() {
        Vec::new()
    } else {
        vec![ChangelogEntryDto {
            version: version.clone(),
            date,
            notes,
        }]
    };
    let dto = UpdateAvailableDto {
        version,
        channel: channel_str(channel).to_owned(),
        published_at,
        signer_id: String::new(),
        signer_fingerprint: String::new(),
        download_url: format!(
            "https://github.com/callumau/pylora/releases/tag/{}",
            release.tag_name
        ),
        size_bytes: 0,
        sha3_256: String::new(),
        skipped,
        cooling_down,
        eligible_at,
        can_install_in_app: false,
        pqc_verified: false,
        verification_source: format!(
            "GitHub Releases (verified by {} during upgrade)",
            install_info.label
        ),
        changelog,
    };
    (
        check_dto(
            "available",
            install_info,
            format!("Pylora {} is available.", dto.version),
            Some(dto),
        ),
        None,
    )
}

fn changelog_entry_dto(entry: ChangelogEntry) -> ChangelogEntryDto {
    ChangelogEntryDto {
        version: entry.version,
        date: entry.date,
        notes: entry.notes,
    }
}

fn validate_pending_at_install(
    pending: &PendingVerifiedUpdate,
    now: u64,
    current_version: &str,
) -> Result<(), String> {
    if now > pending.manifest.expires_at {
        return Err(format!(
            "verified update manifest expired at {} (now {now})",
            pending.manifest.expires_at
        ));
    }
    let target = SemVer::parse(&pending.manifest.version)
        .map_err(|error| format!("verified manifest version is invalid: {error}"))?;
    let current = SemVer::parse(current_version)
        .map_err(|error| format!("current version is invalid: {error}"))?;
    if target <= current {
        return Err(format!(
            "update rollback rejected at install time: target {} is not newer than current {}",
            pending.manifest.version, current_version
        ));
    }
    Ok(())
}

/// Download, verify and install a previously verified pending update.
///
/// # Errors
///
/// Returns a message when in-app updates are unavailable, the updater rejects
/// the release, or the downloaded bytes fail either minisign or manifest
/// digest verification.
pub async fn install_verified_update(
    app: tauri::AppHandle,
    pending: PendingVerifiedUpdate,
) -> Result<(), String> {
    if detect_install_info_cached().await.install_mode != UpdateInstallMode::InApp {
        return Err("in-app updates are unavailable for this installation".to_owned());
    }
    validate_pending_at_install(&pending, now_unix(), CURRENT_VERSION)?;
    let config = ReleaseKeyConfig::load()?;
    let minisign_pubkey = config
        .tauri_minisign_pubkey
        .filter(|key| !key.trim().is_empty())
        .ok_or_else(|| "no Tauri minisign update public key is configured".to_owned())?;

    let version = pending.manifest.version.trim_start_matches('v');
    let endpoint =
        format!("https://github.com/callumau/pylora/releases/download/v{version}/latest.json");
    let endpoint_url = reqwest::Url::parse(&endpoint)
        .map_err(|error| format!("invalid update endpoint URL: {error}"))?;
    let updater = app
        .updater_builder()
        .pubkey(minisign_pubkey)
        .endpoints(vec![endpoint_url])
        .map_err(|error| format!("cannot configure updater endpoint: {error}"))?
        .version_comparator(|current, remote| remote.version > current)
        .build()
        .map_err(|error| format!("cannot build updater: {error}"))?;

    let update = updater
        .check()
        .await
        .map_err(|error| format!("update check failed: {error}"))?
        .ok_or_else(|| "no updater release matched the pending version".to_owned())?;
    let remote_version = update.version.to_string();
    if remote_version != version {
        return Err(format!(
            "updater returned version {} instead of the verified version {version}",
            update.version
        ));
    }
    if update.download_url.as_str() != pending.artifact.url {
        return Err(
            "updater download URL does not match the verified manifest artifact URL".to_owned(),
        );
    }
    if update.download_url.scheme() != "https"
        || !pending
            .artifact
            .url
            .starts_with(DEFAULT_ALLOWED_DOWNLOAD_PREFIX)
    {
        return Err("updater download URL is not an allowlisted HTTPS URL".to_owned());
    }
    if !pending
        .artifact
        .minisign_signature
        .as_deref()
        .is_some_and(|signature| !signature.trim().is_empty())
    {
        return Err("verified manifest is missing the artifact minisign signature".to_owned());
    }

    let bytes = update
        .download(|_, _| {}, || {})
        .await
        .map_err(|error| format!("update download failed: {error}"))?;
    verify_artifact_bytes(&bytes, &pending.artifact)
        .map_err(|error| format!("downloaded artifact failed verification: {error}"))?;
    update
        .install(bytes)
        .map_err(|error| format!("update installation failed: {error}"))?;
    app.restart()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pylora_vault::crypto::HybridSignature;

    #[test]
    fn release_keys_parse_cleanly_and_empty_keys_fail_closed() {
        let config = ReleaseKeyConfig::load().expect("release keys parse");
        assert!(!config.pqc_keys.is_empty());
        assert_eq!(config.pqc_keys[0].key_id, "pylora-release-2026");
        assert!(
            config
                .tauri_minisign_pubkey
                .as_deref()
                .is_some_and(|key| !key.trim().is_empty())
        );

        let signature_file = UpdateManifestSignatureFile {
            format_version: 1,
            signer_id: "release".to_owned(),
            signed_at: 0,
            signature: HybridSignature {
                key_id: "release".to_owned(),
                domain: String::new(),
                ml_dsa_87_sig_b64: String::new(),
                ed25519_sig_b64: String::new(),
            },
        };
        let result = verify_update_manifest(
            b"{}",
            &signature_file,
            &[],
            0,
            "0.1.0",
            &[DEFAULT_ALLOWED_DOWNLOAD_PREFIX],
        );
        assert!(matches!(result, Err(UpdateManifestError::NoPinnedKeys)));
    }

    #[test]
    fn redirect_host_allowlist_accepts_github_hosts_and_rejects_others() {
        for allowed in [
            "https://github.com/callumau/pylora/releases/download/v0.1.6/latest.json",
            "https://release-assets.githubusercontent.com/path",
            "https://objects.githubusercontent.com/path",
            "https://api.github.com/repos/callumau/pylora/releases",
        ] {
            let url = reqwest::Url::parse(allowed).expect("parse allowed url");
            assert!(redirect_allowed(&url), "expected allowed: {allowed}");
        }
        for rejected in [
            "http://github.com/callumau/pylora",
            "https://evil.example.com/path",
            "http://release-assets.githubusercontent.com/path",
            "https://github.com.evil.example/path",
        ] {
            let url = reqwest::Url::parse(rejected).expect("parse rejected url");
            assert!(!redirect_allowed(&url), "expected rejected: {rejected}");
        }
    }

    #[test]
    fn redirect_limit_rejects_exact_boundary() {
        let url = reqwest::Url::parse(
            "https://github.com/callumau/pylora/releases/download/v0.1.6/latest.json",
        )
        .expect("parse url");
        assert!(redirect_attempt(0, &url).is_ok());
        assert!(redirect_attempt(MAX_REDIRECTS - 1, &url).is_ok());
        assert_eq!(
            redirect_attempt(MAX_REDIRECTS, &url),
            Err("too many redirects")
        );
        assert_eq!(
            redirect_attempt(MAX_REDIRECTS + 1, &url),
            Err("too many redirects")
        );
    }

    #[test]
    fn stable_channel_rejects_prerelease_manifest() {
        assert!(channel_accepts_manifest(
            UpdateChannel::Stable,
            UpdateChannel::Stable
        ));
        assert!(!channel_accepts_manifest(
            UpdateChannel::Stable,
            UpdateChannel::Prerelease
        ));
        assert!(channel_accepts_manifest(
            UpdateChannel::Prerelease,
            UpdateChannel::Stable
        ));
        assert!(channel_accepts_manifest(
            UpdateChannel::Prerelease,
            UpdateChannel::Prerelease
        ));
    }

    #[test]
    fn update_cooldown_respects_delay_window() {
        let published_at = 1_700_000_000;
        let delay_hours = 24;
        let delay_secs = 24 * 3600;

        let (cooling, eligible) = update_cooldown(published_at, delay_hours, published_at + 3600);
        assert!(cooling);
        assert_eq!(eligible, Some(published_at + delay_secs));

        let (cooling, eligible) =
            update_cooldown(published_at, delay_hours, published_at + delay_secs);
        assert!(!cooling);
        assert_eq!(eligible, None);

        let (cooling, eligible) = update_cooldown(published_at, 0, published_at);
        assert!(!cooling);
        assert_eq!(eligible, None);
    }

    #[test]
    fn install_time_recheck_rejects_expired_and_rollback() {
        let artifact = PlatformArtifact {
            url: "https://github.com/callumau/pylora/releases/download/v0.2.0/Pylora.tar.gz"
                .to_owned(),
            sha3_256: "abc".to_owned(),
            size_bytes: 1,
            minisign_signature: Some("sig".to_owned()),
        };
        let manifest = UpdateManifest {
            schema_version: 1,
            version: "0.2.0".to_owned(),
            channel: UpdateChannel::Stable,
            published_at: 100,
            expires_at: 1000,
            platforms: std::collections::BTreeMap::new(),
            changelog: Vec::new(),
        };
        let pending = PendingVerifiedUpdate {
            manifest,
            target_key: "linux-x86_64".to_owned(),
            artifact,
            signer_id: "release".to_owned(),
            signer_fingerprint: "fp".to_owned(),
        };
        assert!(validate_pending_at_install(&pending, 1000, "0.1.0").is_ok());
        assert!(validate_pending_at_install(&pending, 1001, "0.1.0").is_err());
        assert!(validate_pending_at_install(&pending, 500, "0.2.0").is_err());
        assert!(validate_pending_at_install(&pending, 500, "0.3.0").is_err());
    }

    #[test]
    fn release_tag_validation_accepts_versions_and_rejects_traversal() {
        for valid in ["v0.1.6", "v0.2.0-rc.1", "v1.0.0-alpha.beta-1"] {
            assert!(validate_release_tag(valid), "expected valid: {valid}");
        }
        for invalid in [
            "../foo",
            "v1.2",
            "v1.2.3.4",
            "1.2.3",
            "v1.2.3-",
            "v1.2.3+build",
            "v1.2.3/../../etc",
            "v1.2.x",
        ] {
            assert!(
                !validate_release_tag(invalid),
                "expected invalid: {invalid}"
            );
        }
    }
    #[test]
    fn parses_rfc3339_timestamps_with_leap_years() {
        assert_eq!(parse_rfc3339_unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_unix("2000-02-29T00:00:00Z"),
            Some(951_782_400)
        );
        assert_eq!(
            parse_rfc3339_unix("2024-02-29T12:34:56Z"),
            Some(1_709_210_096)
        );
        assert_eq!(
            parse_rfc3339_unix("2024-02-29T12:34:56.123Z"),
            Some(1_709_210_096)
        );
        assert_eq!(
            parse_rfc3339_unix("2026-03-01T00:00:00+02:00"),
            Some(1_772_316_000)
        );
        assert_eq!(parse_rfc3339_unix("not-a-date"), None);
        assert_eq!(parse_rfc3339_unix("2023-02-29T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_unix("1900-02-29T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_unix("2024-13-01T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_unix("2024-01-01T25:00:00Z"), None);
        assert_eq!(parse_rfc3339_unix("2024-01-01T00:00:00"), None);
        assert_eq!(parse_rfc3339_unix("2024-01-01T00:00:00+99:00"), None);
    }

    fn release(tag: &str, draft: bool, prerelease: bool) -> GithubRelease {
        GithubRelease {
            tag_name: tag.to_owned(),
            draft,
            prerelease,
            published_at: Some("2026-01-15T12:00:00Z".to_owned()),
            body: Some("- Fixed things".to_owned()),
        }
    }

    #[test]
    fn selects_highest_matching_github_release() {
        let releases = vec![
            release("v0.1.11", false, false),
            release("v0.2.0", false, false),
            release("v0.3.0-rc.1", false, true),
            release("v0.9.0", true, false),
            release("v0.8.0-rc.1", false, true),
            release("not-a-tag", false, false),
        ];
        let (stable, _) =
            select_github_release(&releases, UpdateChannel::Stable).expect("stable release");
        assert_eq!(stable.to_string(), "0.2.0");
        let (pre, _) =
            select_github_release(&releases, UpdateChannel::Prerelease).expect("prerelease");
        assert_eq!(pre.to_string(), "0.8.0-rc.1");
        assert!(select_github_release(&[], UpdateChannel::Stable).is_none());
        let only_draft = vec![release("v9.9.9", true, false)];
        assert!(select_github_release(&only_draft, UpdateChannel::Stable).is_none());
        let only_pre = vec![release("v0.3.0-rc.1", false, true)];
        assert!(select_github_release(&only_pre, UpdateChannel::Stable).is_none());
        assert!(select_github_release(&only_pre, UpdateChannel::Prerelease).is_some());
    }

    #[test]
    fn parses_release_notes_to_concise_plain_text_lines() {
        let body = r#"# v0.2.0

- **Added** package-manager detection
* `unsafe` code removed
1. Third party manager
2) Parenthesised item
```
code fence
```
Plain paragraph with   extra   spaces.

- 
---
- Final item
"#;
        let lines = parse_release_notes_lines(body);
        assert_eq!(
            lines,
            vec![
                "v0.2.0",
                "Added package-manager detection",
                "unsafe code removed",
                "Third party manager",
                "Parenthesised item",
                "Plain paragraph with extra spaces.",
                "Final item"
            ]
        );
        let many = (0..100)
            .map(|index| format!("- item {index}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(parse_release_notes_lines(&many).len(), 50);
        assert!(parse_release_notes_lines("").is_empty());
    }
}
