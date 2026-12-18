//! SSH cipher and key-exchange auto-discovery probe.
//!
//! Equipment fleets span from servers that speak hybrid post-quantum key
//! exchange down to ancient switches that only offer
//! `diffie-hellman-group1-sha1`. [`probe_ssh_algorithms`] walks the full
//! ordered ladder of [`SshCryptoProfile`]s from
//! [`SshSecurityTier::PostQuantum`] down to
//! [`SshSecurityTier::AncientLegacy`], invoking the system `ssh` client with
//! explicit algorithm lists and classifying the handshake result from its
//! stderr, so legacy devices (e.g. over a secure VPN, see `THREAT-MODEL.md`
//! N2) can negotiate the `Legacy` / `AncientLegacy` rungs when the stronger
//! tiers fail, while PQC/Modern are still preferred first.
//!
//! The winning profile is persisted with [`apply_profile_to_extra`] so every
//! later launch reuses exactly the negotiated algorithms. The algorithm strings
//! must pass [`validate_ssh_algorithm_list`] before they reach `argv`, because
//! vault-provided overrides are untrusted input.

use std::collections::{BTreeMap, BTreeSet};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pylora_core::{CoreError, ValidationError, validate_hostname};

/// SSH port used when the caller does not specify one.
const DEFAULT_SSH_PORT: u16 = 22;

/// A DH-GEX handshake at or above this duration is retried on the next rung.
const SLOW_DH_GEX_THRESHOLD: Duration = Duration::from_secs(2);

/// Ordered security tiers, highest assurance first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SshSecurityTier {
    /// Hybrid post-quantum KEX, AEAD ciphers, and Ed25519 host keys.
    PostQuantum,
    /// Curve25519/NIST ECDH, ChaCha20/AES-GCM, Ed25519/RSA-SHA2.
    Modern,
    /// DH Group14-SHA256 with AES-CTR and RSA-SHA2.
    Compat,
    /// DH Group14-SHA1 with AES-CTR/CBC and `ssh-rsa`.
    Legacy,
    /// DH Group1-SHA1 with AES128-CBC/3DES-CBC and `ssh-rsa`.
    ///
    /// `ssh-dss` is deliberately absent: OpenSSH 9.8+ removed DSA and aborts
    /// with `Bad key types` before it ever connects.
    AncientLegacy,
}

impl SshSecurityTier {
    /// Stable identifier persisted in `conn.extra["ssh_security_tier"]`.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::PostQuantum => "PostQuantum",
            Self::Modern => "Modern",
            Self::Compat => "Compat",
            Self::Legacy => "Legacy",
            Self::AncientLegacy => "AncientLegacy",
        }
    }
}

/// One SSH algorithm ladder rung: KEX, ciphers, and host-key/publickey lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCryptoProfile {
    /// Assurance tier this rung represents.
    pub tier: SshSecurityTier,
    /// Comma-separated `KexAlgorithms` list.
    pub kex_algorithms: &'static str,
    /// Comma-separated `Ciphers` list.
    pub ciphers: &'static str,
    /// Optional `HostKeyAlgorithms` list.
    pub host_key_algorithms: Option<&'static str>,
    /// Optional `PubkeyAcceptedAlgorithms` list.
    pub pubkey_accepted_algorithms: Option<&'static str>,
    /// Human-readable downgrade warning (`None` for PQ and modern tiers).
    pub warning: Option<&'static str>,
}

/// The complete ladder, ordered from the strongest tier to the weakest.
static SECURITY_PROFILES: [SshCryptoProfile; 5] = [
    SshCryptoProfile {
        tier: SshSecurityTier::PostQuantum,
        kex_algorithms: "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com",
        ciphers: "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
        host_key_algorithms: Some("ssh-ed25519"),
        pubkey_accepted_algorithms: Some("ssh-ed25519"),
        warning: None,
    },
    SshCryptoProfile {
        tier: SshSecurityTier::Modern,
        kex_algorithms: "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256",
        ciphers: "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com",
        host_key_algorithms: Some("ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256"),
        pubkey_accepted_algorithms: Some(
            "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256",
        ),
        warning: None,
    },
    SshCryptoProfile {
        tier: SshSecurityTier::Compat,
        kex_algorithms: "diffie-hellman-group14-sha256,diffie-hellman-group16-sha512",
        ciphers: "aes256-ctr,aes192-ctr,aes128-ctr",
        host_key_algorithms: Some("rsa-sha2-512,rsa-sha2-256,ssh-ed25519"),
        pubkey_accepted_algorithms: Some("rsa-sha2-512,rsa-sha2-256,ssh-ed25519"),
        warning: Some(
            "Compatibility profile selected: the server rejected post-quantum and modern key exchange, so finite-field DH and AES-CTR are in use.",
        ),
    },
    SshCryptoProfile {
        tier: SshSecurityTier::Legacy,
        kex_algorithms: "diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1",
        ciphers: "aes256-ctr,aes192-ctr,aes128-ctr,aes256-cbc,aes128-cbc",
        host_key_algorithms: Some("rsa-sha2-512,rsa-sha2-256,ssh-rsa"),
        pubkey_accepted_algorithms: Some("rsa-sha2-512,rsa-sha2-256,ssh-rsa"),
        warning: Some(
            "LEGACY profile selected: SHA-1 key exchange and ssh-rsa host keys are cryptographically weak and should be upgraded.",
        ),
    },
    SshCryptoProfile {
        tier: SshSecurityTier::AncientLegacy,
        kex_algorithms: "diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
        ciphers: "aes256-ctr,aes128-ctr,aes256-cbc,aes192-cbc,aes128-cbc,3des-cbc",
        host_key_algorithms: Some("ssh-rsa"),
        pubkey_accepted_algorithms: Some("ssh-rsa"),
        warning: Some(
            "ANCIENT LEGACY profile selected: Group1-SHA1 key exchange, CBC ciphers, and ssh-rsa keys are insecure; use only for isolated out-of-band gear or over a trusted VPN.",
        ),
    },
];

/// All profiles, ordered from [`SshSecurityTier::PostQuantum`] down to
/// [`SshSecurityTier::AncientLegacy`].
#[must_use]
pub fn security_profiles() -> &'static [SshCryptoProfile] {
    &SECURITY_PROFILES
}

/// Outcome of one probe handshake attempt, derived from `ssh` stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeOutcome {
    /// The server accepted the offered algorithms (handshake reached auth or
    /// host-key verification).
    Negotiated,
    /// The server rejected the offered algorithms, so a weaker rung may work.
    AlgorithmMismatch,
    /// The host could not be reached at all; retrying other rungs is pointless.
    Unreachable,
}

/// Algorithm-list value that a probe found to work, plus downgrade warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshProbeResult {
    /// Probed hostname (already validated).
    pub host: String,
    /// Probed TCP port.
    pub port: u16,
    /// Working profile.
    pub profile: SshCryptoProfile,
    /// Human-readable warnings (populated for tiers below [`SshSecurityTier::Modern`]).
    pub warnings: Vec<String>,
}

/// Reject algorithm lists that could inject `ssh` options or shell syntax.
///
/// Allowed characters are ASCII alphanumerics plus `@`, `.`, `_`, `-`, `,`, and
/// `+` — enough for every OpenSSH algorithm identifier, and nothing that can
/// form a flag, whitespace, or shell metacharacter.
///
/// # Errors
///
/// Returns [`ValidationError`] wrapped in [`CoreError`] for empty lists, a
/// leading `-`, whitespace, control characters, or any disallowed character.
pub fn validate_ssh_algorithm_list(field: &'static str, value: &str) -> Result<(), CoreError> {
    if value.is_empty() {
        return Err(ValidationError::Empty { field }.into());
    }
    if value.starts_with('-') {
        return Err(ValidationError::LeadingDash { field }.into());
    }
    for character in value.chars() {
        if character.is_control() {
            return Err(ValidationError::ControlCharacter { field }.into());
        }
        if character.is_whitespace() {
            return Err(ValidationError::Whitespace { field }.into());
        }
        if !(character.is_ascii_alphanumeric()
            || matches!(character, '@' | '.' | '_' | '-' | ',' | '+'))
        {
            return Err(ValidationError::ShellMetacharacter { field, character }.into());
        }
    }
    Ok(())
}

/// True for `ssh -v` diagnostic lines (`debug1:` … `debug3:`).
///
/// These are attacker-influenced: the remote version banner is echoed verbatim
/// into `debug1: Remote protocol version 2.0, remote software version …`, so it
/// must never be scanned for handshake outcome or algorithm markers.
fn is_debug_line(line: &str) -> bool {
    let trimmed = line.trim();
    ["debug1:", "debug2:", "debug3:"].iter().any(|prefix| {
        trimmed
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    })
}

/// Classify a probe's stderr into a handshake outcome.
///
/// Negotiation failures win over authentication markers because a server may
/// print both in one session. `debug*` diagnostic lines are ignored so a
/// hostile remote banner cannot spoof either marker. Anything else (refused,
/// timed out, DNS failure) means the host is unreachable.
#[must_use]
pub fn classify_ssh_probe_stderr(stderr: &str) -> HandshakeOutcome {
    const MISMATCH_MARKERS: [&str; 10] = [
        "no matching key exchange method found",
        "no matching cipher found",
        "no matching host key type found",
        "unable to negotiate",
        // Local OpenSSH rejected the tier's list before connecting; that is an
        // algorithm problem, never an unreachable host.
        "bad key types",
        "bad kex",
        "bad cipher",
        "unsupported",
        "unknown cipher",
        "unknown key",
    ];
    const NEGOTIATED_MARKERS: [&str; 4] = [
        "permission denied",
        "authentication",
        "host key verification failed",
        "authenticity of host",
    ];

    let haystack = stderr
        .lines()
        .filter(|line| !is_debug_line(line))
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_lowercase();
    if MISMATCH_MARKERS
        .iter()
        .any(|marker| haystack.contains(marker))
    {
        return HandshakeOutcome::AlgorithmMismatch;
    }
    if NEGOTIATED_MARKERS
        .iter()
        .any(|marker| haystack.contains(marker))
    {
        return HandshakeOutcome::Negotiated;
    }
    HandshakeOutcome::Unreachable
}

/// Extract the negotiated KEX algorithm from `ssh -v` stderr
/// (`debug1: kex: algorithm: <name>`).
#[must_use]
pub fn parse_negotiated_kex(stderr: &str) -> Option<&str> {
    const PREFIX: &str = "debug1: kex: algorithm:";
    stderr.lines().find_map(|line| {
        let trimmed = line.trim();
        let head = trimmed.get(..PREFIX.len())?;
        if !head.eq_ignore_ascii_case(PREFIX) {
            return None;
        }
        trimmed[PREFIX.len()..].split_whitespace().next()
    })
}

/// List the algorithms this local `ssh` client supports for `kind`
/// (`kex`, `cipher`, `key`, `key-sig`, ...), or `None` when `ssh -Q` is
/// unavailable so callers fall back to the full profile list.
fn query_local_ssh_algorithms(kind: &str) -> Option<BTreeSet<String>> {
    let output = Command::new("ssh")
        .arg("-F")
        .arg("/dev/null")
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .arg("-Q")
        .arg(kind)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let algorithms = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    (!algorithms.is_empty()).then_some(algorithms)
}

/// Keep only `wanted` algorithms the local client supports, preserving order.
///
/// Returns `None` when nothing survives, so the caller can skip the tier.
#[must_use]
pub fn filter_supported_algorithms(wanted: &str, supported: &BTreeSet<String>) -> Option<String> {
    let kept = wanted
        .split(',')
        .map(str::trim)
        .filter(|algorithm| supported.contains(*algorithm))
        .collect::<Vec<_>>();
    (!kept.is_empty()).then(|| kept.join(","))
}

/// Filter against the local capability set, or pass the list through unchanged
/// when the capability query was not available on this platform.
fn local_list(wanted: &str, supported: Option<&BTreeSet<String>>) -> Option<String> {
    match supported {
        Some(supported) => filter_supported_algorithms(wanted, supported),
        None => Some(wanted.to_owned()),
    }
}

/// Probe `host` for the strongest compatible SSH algorithm profile.
///
/// Tries each rung from post-quantum down, bounded by the algorithms this local
/// `ssh` supports (`ssh -Q`). A rung that negotiates wins; an unreachable host
/// aborts the walk immediately; all-rungs-rejected means the peer offers
/// nothing this ladder supports.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for an unsafe hostname,
/// [`CoreError::Adapter`] when `ssh` cannot be spawned, the host is unreachable,
/// or no profile negotiates.
pub fn probe_ssh_algorithms(host: &str, port: Option<u16>) -> Result<SshProbeResult, CoreError> {
    probe_ssh_algorithms_inner(host, port, true)
}

/// Probe `host` including the `Legacy` / `AncientLegacy` rungs.
///
/// [`probe_ssh_algorithms`] now walks the same full ladder; this entry point
/// is retained for explicit legacy opt-in callers.
///
/// # Errors
///
/// Same as [`probe_ssh_algorithms`].
pub fn probe_ssh_algorithms_with_legacy(
    host: &str,
    port: Option<u16>,
) -> Result<SshProbeResult, CoreError> {
    probe_ssh_algorithms_inner(host, port, true)
}

/// Profiles walked by a probe: the full ladder (PostQuantum first, down to
/// AncientLegacy) when `include_legacy` is set, or only
/// PostQuantum/Modern/Compat otherwise.
fn probe_profiles(include_legacy: bool) -> Vec<&'static SshCryptoProfile> {
    security_profiles()
        .iter()
        .filter(|profile| {
            include_legacy
                || matches!(
                    profile.tier,
                    SshSecurityTier::PostQuantum
                        | SshSecurityTier::Modern
                        | SshSecurityTier::Compat
                )
        })
        .collect()
}

fn probe_ssh_algorithms_inner(
    host: &str,
    port: Option<u16>,
    include_legacy: bool,
) -> Result<SshProbeResult, CoreError> {
    validate_hostname(host)?;
    if port == Some(0) {
        return Err(CoreError::Validation(ValidationError::InvalidPort {
            field: "port",
        }));
    }
    let port = port.unwrap_or(DEFAULT_SSH_PORT);

    let kex_supported = query_local_ssh_algorithms("kex");
    let ciphers_supported = query_local_ssh_algorithms("cipher");
    // `HostKeyAlgorithms` / `PubkeyAcceptedAlgorithms` take signature names,
    // which `ssh -Q key-sig` reports (`ssh -Q key` omits `rsa-sha2-*`), so use
    // both sets.
    let keys_supported = match (
        query_local_ssh_algorithms("key"),
        query_local_ssh_algorithms("key-sig"),
    ) {
        (Some(mut keys), Some(signature_algorithms)) => {
            keys.extend(signature_algorithms);
            Some(keys)
        }
        (keys, signature_algorithms) => keys.or(signature_algorithms),
    };

    let mut last_stderr = String::new();
    let mut slow_gex_fallback: Option<(SshProbeResult, Duration, String)> = None;

    for profile in probe_profiles(include_legacy) {
        let Some(kex) = local_list(profile.kex_algorithms, kex_supported.as_ref()) else {
            continue;
        };
        let Some(ciphers) = local_list(profile.ciphers, ciphers_supported.as_ref()) else {
            continue;
        };
        let host_key = profile
            .host_key_algorithms
            .and_then(|wanted| local_list(wanted, keys_supported.as_ref()));
        let pubkey = profile
            .pubkey_accepted_algorithms
            .and_then(|wanted| local_list(wanted, keys_supported.as_ref()));

        let mut command = Command::new("ssh");
        command
            .arg("-v")
            .arg("-F")
            .arg("/dev/null")
            .arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("ConnectTimeout=3")
            .arg("-o")
            .arg("PreferredAuthentications=none")
            .arg("-o")
            .arg("PubkeyAuthentication=no")
            .arg("-o")
            .arg("IdentityAgent=none")
            .arg("-o")
            .arg(format!("KexAlgorithms={kex}"))
            .arg("-o")
            .arg(format!("Ciphers={ciphers}"))
            .env_remove("PYLORA_VAULT_PASSPHRASE")
            .env_remove("SSH_AUTH_SOCK");

        if let Some(host_key) = host_key {
            command
                .arg("-o")
                .arg(format!("HostKeyAlgorithms={host_key}"));
        }
        if let Some(pubkey) = pubkey {
            command
                .arg("-o")
                .arg(format!("PubkeyAcceptedAlgorithms={pubkey}"));
        }

        command
            .arg("-p")
            .arg(port.to_string())
            .arg("--")
            .arg(host)
            .stdin(Stdio::null());

        let started = Instant::now();
        let output = match command.output() {
            Ok(output) => output,
            Err(error) => {
                if let Some((fallback, _, _)) = slow_gex_fallback {
                    return Ok(fallback);
                }
                return Err(CoreError::Adapter(format!(
                    "failed to run ssh probe for '{host}': {error}"
                )));
            }
        };
        let elapsed = started.elapsed();
        let stderr = String::from_utf8_lossy(&output.stderr);
        if let Some(line) = stderr
            .lines()
            .map(str::trim)
            .rfind(|line| !line.is_empty() && !is_debug_line(line))
        {
            last_stderr = line.to_owned();
        }

        match classify_ssh_probe_stderr(&stderr) {
            HandshakeOutcome::Negotiated => {
                let mut result = SshProbeResult {
                    host: host.to_owned(),
                    port,
                    profile: profile.clone(),
                    warnings: profile.warning.iter().map(|w| (*w).to_owned()).collect(),
                };

                if let Some((fallback, slow_elapsed, slow_kex)) = slow_gex_fallback.take() {
                    if elapsed < slow_elapsed / 2 || elapsed < Duration::from_secs(1) {
                        result.warnings.push(format!(
                            "Slow DH-GEX ({slow_kex}) took {:.1}s on this device; selected {} ({:.1}s) for faster login.",
                            slow_elapsed.as_secs_f32(),
                            profile.tier.as_str(),
                            elapsed.as_secs_f32()
                        ));
                        return Ok(result);
                    }
                    return Ok(fallback);
                }

                if elapsed >= SLOW_DH_GEX_THRESHOLD
                    && let Some(kex) = parse_negotiated_kex(&stderr)
                    && kex.contains("group-exchange")
                {
                    slow_gex_fallback = Some((result, elapsed, kex.to_owned()));
                    continue;
                }

                return Ok(result);
            }
            HandshakeOutcome::Unreachable => {
                if let Some((fallback, _, _)) = slow_gex_fallback {
                    return Ok(fallback);
                }
                // `-v` puts the `OpenSSH_...` version banner first, so report
                // the last non-empty non-debug line instead.
                return Err(CoreError::Adapter(format!(
                    "host unreachable: {host}:{port}: {}",
                    last_stderr.trim()
                )));
            }
            HandshakeOutcome::AlgorithmMismatch => {}
        }
    }

    if let Some((fallback, _, _)) = slow_gex_fallback {
        return Ok(fallback);
    }

    Err(CoreError::Adapter(if last_stderr.is_empty() {
        "no compatible SSH algorithm profile found".to_owned()
    } else {
        format!("no compatible SSH algorithm profile found: {last_stderr}")
    }))
}

/// Persist a probed profile as validated `conn.extra` launch overrides.
///
/// Stores `ssh_kex`, `ssh_ciphers`, optional `ssh_host_key_algorithms` /
/// `ssh_pubkey_accepted_algorithms`, and the `ssh_security_tier` identifier.
/// The value type is generic so this works with the vault's
/// `serde_json::Value` map without pulling `serde_json` into this crate.
pub fn apply_profile_to_extra<V>(extra: &mut BTreeMap<String, V>, profile: &SshCryptoProfile)
where
    V: From<&'static str>,
{
    extra.insert("ssh_kex".to_owned(), V::from(profile.kex_algorithms));
    extra.insert("ssh_ciphers".to_owned(), V::from(profile.ciphers));
    if let Some(host_key) = profile.host_key_algorithms {
        extra.insert("ssh_host_key_algorithms".to_owned(), V::from(host_key));
    }
    if let Some(pubkey) = profile.pubkey_accepted_algorithms {
        extra.insert("ssh_pubkey_accepted_algorithms".to_owned(), V::from(pubkey));
    }
    extra.insert(
        "ssh_security_tier".to_owned(),
        V::from(profile.tier.as_str()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_are_ordered_and_valid() {
        let profiles = security_profiles();
        assert_eq!(
            profiles
                .iter()
                .map(|profile| profile.tier)
                .collect::<Vec<_>>(),
            [
                SshSecurityTier::PostQuantum,
                SshSecurityTier::Modern,
                SshSecurityTier::Compat,
                SshSecurityTier::Legacy,
                SshSecurityTier::AncientLegacy,
            ]
        );
        assert_eq!(profiles.len(), 5);

        for profile in profiles {
            validate_ssh_algorithm_list("kex_algorithms", profile.kex_algorithms)
                .expect("kex list is valid");
            validate_ssh_algorithm_list("ciphers", profile.ciphers).expect("cipher list is valid");
            if let Some(host_key) = profile.host_key_algorithms {
                validate_ssh_algorithm_list("host_key_algorithms", host_key)
                    .expect("host key list is valid");
            }
            if let Some(pubkey) = profile.pubkey_accepted_algorithms {
                validate_ssh_algorithm_list("pubkey_accepted_algorithms", pubkey)
                    .expect("pubkey list is valid");
            }
        }

        assert!(profiles[0].warning.is_none());
        assert!(profiles[1].warning.is_none());
        for profile in &profiles[2..] {
            assert!(
                profile.warning.is_some(),
                "{:?} must carry a downgrade warning",
                profile.tier
            );
        }
    }

    #[test]
    fn default_probe_ladder_includes_full_ladder_preferring_pqc_first() {
        // `probe_ssh_algorithms` walks the full ladder (include_legacy=true),
        // preferring PostQuantum/Modern/Compat before Legacy/AncientLegacy.
        let default_tiers: Vec<SshSecurityTier> =
            probe_profiles(true).iter().map(|p| p.tier).collect();
        assert_eq!(
            default_tiers,
            [
                SshSecurityTier::PostQuantum,
                SshSecurityTier::Modern,
                SshSecurityTier::Compat,
                SshSecurityTier::Legacy,
                SshSecurityTier::AncientLegacy,
            ]
        );
        assert!(default_tiers.contains(&SshSecurityTier::Legacy));
        assert!(default_tiers.contains(&SshSecurityTier::AncientLegacy));

        let legacy_tiers: Vec<SshSecurityTier> =
            probe_profiles(true).iter().map(|p| p.tier).collect();
        assert_eq!(legacy_tiers.len(), 5);
        assert_eq!(legacy_tiers[0], SshSecurityTier::PostQuantum);
        assert_eq!(legacy_tiers[3], SshSecurityTier::Legacy);
        assert_eq!(legacy_tiers[4], SshSecurityTier::AncientLegacy);
    }

    #[test]
    fn rejects_zero_probe_port() {
        let error =
            probe_ssh_algorithms("example.com", Some(0)).expect_err("zero port must be rejected");
        assert!(matches!(
            error,
            CoreError::Validation(ValidationError::InvalidPort { field: "port" })
        ));
    }

    #[test]
    fn classifies_algorithm_mismatches() {
        for stderr in [
            "Unable to negotiate with 192.168.1.8 port 22: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1",
            "no matching cipher found",
            "no matching host key type found",
            "Bad key types 'ssh-rsa,ssh-dss'.",
            "Bad kex 'diffie-hellman-group1-sha1'.",
            "Bad cipher 'arcfour'.",
            "Unsupported option KexAlgorithms",
            "Unknown cipher type 'nope-cbc'",
            "Unknown key type 'nope-rsa'",
        ] {
            assert_eq!(
                classify_ssh_probe_stderr(stderr),
                HandshakeOutcome::AlgorithmMismatch,
                "stderr {stderr:?}"
            );
        }
    }

    #[test]
    fn filters_against_local_capabilities_in_order() {
        let supported = BTreeSet::from([
            "aes256-ctr".to_owned(),
            "aes128-cbc".to_owned(),
            "3des-cbc".to_owned(),
        ]);

        assert_eq!(
            filter_supported_algorithms("aes256-ctr,arcfour,aes128-cbc", &supported).as_deref(),
            Some("aes256-ctr,aes128-cbc")
        );
        assert_eq!(
            filter_supported_algorithms("3des-cbc", &supported).as_deref(),
            Some("3des-cbc")
        );
        assert_eq!(
            filter_supported_algorithms("arcfour,nope-cbc", &supported),
            None
        );
    }

    #[test]
    fn profiles_never_offer_removed_dsa_algorithms() {
        for profile in security_profiles() {
            for list in [
                Some(profile.kex_algorithms),
                Some(profile.ciphers),
                profile.host_key_algorithms,
                profile.pubkey_accepted_algorithms,
            ]
            .into_iter()
            .flatten()
            {
                assert!(
                    !list.contains("ssh-dss"),
                    "{:?} must not offer ssh-dss: {list}",
                    profile.tier
                );
            }
        }
    }

    #[test]
    fn classifies_negotiated_handshakes() {
        for stderr in [
            "Permission denied (publickey,password).",
            "Host key verification failed.",
            "The authenticity of host 'example.com' can't be established.",
        ] {
            assert_eq!(
                classify_ssh_probe_stderr(stderr),
                HandshakeOutcome::Negotiated,
                "stderr {stderr:?}"
            );
        }
    }

    #[test]
    fn classifies_unreachable_hosts() {
        assert_eq!(
            classify_ssh_probe_stderr("ssh: connect to host 192.0.2.1 port 22: Connection refused"),
            HandshakeOutcome::Unreachable
        );
        assert_eq!(
            classify_ssh_probe_stderr("ssh: Could not resolve hostname nope.invalid"),
            HandshakeOutcome::Unreachable
        );
    }

    #[test]
    fn parses_negotiated_kex_from_verbose_stderr() {
        let legacy_stderr = "\
OpenSSH_9.6p1, OpenSSL 3.0.13 30 Jan 2024\n\
debug1: Reading configuration data /dev/null\n\
debug1: Connecting to 192.168.1.8 [192.168.1.8] port 22.\n\
debug1: Connection established.\n\
debug1: Local version string SSH-2.0-OpenSSH_9.6p1\n\
debug1: Remote protocol version 2.0, remote software version OpenSSH_7.4\n\
debug1: Authenticating to 192.168.1.8:22 as 'admin'\n\
debug1: SSH2_MSG_KEXINIT sent\n\
debug1: SSH2_MSG_KEXINIT received\n\
debug1: kex: algorithm: diffie-hellman-group-exchange-sha1\n\
debug1: kex: host key algorithm: ssh-rsa\n\
debug1: kex: server->client cipher: aes128-cbc MAC: hmac-sha1 compression: none\n\
debug1: SSH2_MSG_KEX_DH_GEX_REQUEST(1024<2048<8192) sent\n";
        assert_eq!(
            parse_negotiated_kex(legacy_stderr),
            Some("diffie-hellman-group-exchange-sha1")
        );

        let pqc_stderr = "\
OpenSSH_10.6p2, OpenSSL 4.1.1 1 Dec 2026\n\
debug1: Reading configuration data /dev/null\n\
debug1: Connecting to 10.0.0.5 [10.0.0.5] port 22.\n\
debug1: Connection established.\n\
debug1: Remote protocol version 2.0, remote software version OpenSSH_10.6p2\n\
debug1: SSH2_MSG_KEXINIT sent\n\
debug1: SSH2_MSG_KEXINIT received\n\
debug1: kex: algorithm: mlkem768x25519-sha256\n\
debug1: kex: host key algorithm: ssh-ed25519\n\
debug1: kex: server->client cipher: chacha20-poly1305@openssh.com MAC: <implicit> compression: none\n";
        assert_eq!(
            parse_negotiated_kex(pqc_stderr),
            Some("mlkem768x25519-sha256")
        );

        // Case-insensitive marker and surrounding whitespace.
        assert_eq!(
            parse_negotiated_kex("debug1: KEX: Algorithm:   curve25519-sha256  \n"),
            Some("curve25519-sha256")
        );

        assert_eq!(parse_negotiated_kex(""), None);
        assert_eq!(
            parse_negotiated_kex(
                "OpenSSH_9.6p1, OpenSSL 3.0.13\n\
debug1: Connecting to 192.0.2.1 [192.0.2.1] port 22.\n\
ssh: connect to host 192.0.2.1 port 22: Connection refused\n"
            ),
            None
        );
        assert_eq!(
            parse_negotiated_kex("debug1: kex: host key algorithm: ssh-ed25519"),
            None
        );
        assert_eq!(parse_negotiated_kex("debug1: kex: algorithm:   "), None);
    }

    #[test]
    fn verbose_stderr_for_unreachable_hosts_stays_unreachable() {
        let refused = "\
OpenSSH_10.6p2, OpenSSL 4.1.1 1 Dec 2026\n\
debug1: Reading configuration data /dev/null\n\
Pseudo-terminal will not be allocated because stdin is not a terminal.\n\
debug1: no pubkey loaded from /home/user/.ssh/id_ed25519\n\
debug1: identity file /home/user/.ssh/id_ed25519 type -1\n\
debug1: Connecting to 127.0.0.1 [127.0.0.1] port 65001.\n\
debug1: connect to address 127.0.0.1 port 65001: Connection refused\n\
ssh: connect to host 127.0.0.1 port 65001: Connection refused\n";
        assert_eq!(
            classify_ssh_probe_stderr(refused),
            HandshakeOutcome::Unreachable
        );

        let timed_out = "\
OpenSSH_10.6p2, OpenSSL 4.1.1 1 Dec 2026\n\
debug1: Reading configuration data /dev/null\n\
debug1: Connecting to 192.0.2.1 [192.0.2.1] port 22.\n\
debug1: connect to address 192.0.2.1 port 22: Connection timed out\n\
ssh: connect to host 192.0.2.1 port 22: Connection timed out\n";
        assert_eq!(
            classify_ssh_probe_stderr(timed_out),
            HandshakeOutcome::Unreachable
        );
    }

    #[test]
    fn ignores_spoofed_remote_banner_in_classification() {
        let spoofed_auth = "\
OpenSSH_10.6p2, OpenSSL 4.1.1 1 Dec 2026\n\
debug1: Reading configuration data /dev/null\n\
debug1: Remote protocol version 2.0, remote software version OpenSSH_9.6 authentication\n\
debug1: Remote protocol version 2.0, remote software version OpenSSH_9.6 permission denied\n\
debug1: connect to address 192.0.2.1 port 22: Connection reset by peer\n\
ssh: connect to host 192.0.2.1 port 22: Connection reset by peer\n";
        assert_eq!(
            classify_ssh_probe_stderr(spoofed_auth),
            HandshakeOutcome::Unreachable
        );
    }

    #[test]
    fn ignores_spoofed_remote_banner_in_negotiated_kex() {
        let spoofed_with_real = "\
OpenSSH_10.6p2, OpenSSL 4.1.1 1 Dec 2026\n\
debug1: Remote protocol version 2.0, remote software version foo kex: algorithm: diffie-hellman-group-exchange-sha1\n\
debug1: kex: algorithm: curve25519-sha256\n";
        assert_eq!(
            parse_negotiated_kex(spoofed_with_real),
            Some("curve25519-sha256")
        );

        let spoofed_only = "\
OpenSSH_10.6p2, OpenSSL 4.1.1 1 Dec 2026\n\
debug1: Remote protocol version 2.0, remote software version foo kex: algorithm: diffie-hellman-group-exchange-sha1\n";
        assert_eq!(parse_negotiated_kex(spoofed_only), None);
    }

    #[test]
    fn validator_rejects_injection_and_bad_lists() {
        for value in [
            "",
            "-oProxyCommand=sh",
            "aes128-ctr aes256-ctr",
            "aes128-ctr;aes256-ctr",
            "aes128-ctr\n",
            "aes128-ctr|sh",
            "aes128-ctr$(id)",
            "aes128-ctr`id`",
        ] {
            assert!(
                validate_ssh_algorithm_list("ssh_kex", value).is_err(),
                "value {value:?} must be rejected"
            );
        }

        for value in [
            "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com",
            "ssh-rsa,ssh-dss",
            "3des-cbc",
            "aes128-cbc+",
        ] {
            assert!(
                validate_ssh_algorithm_list("ssh_kex", value).is_ok(),
                "value {value:?} must be accepted"
            );
        }
    }

    #[test]
    fn apply_profile_to_extra_stores_algorithm_overrides() {
        let profile = security_profiles()
            .iter()
            .find(|profile| profile.tier == SshSecurityTier::AncientLegacy)
            .expect("ancient legacy profile");

        let mut extra: BTreeMap<String, String> = BTreeMap::new();
        apply_profile_to_extra(&mut extra, profile);

        assert_eq!(
            extra.get("ssh_kex").map(String::as_str),
            Some("diffie-hellman-group14-sha1,diffie-hellman-group1-sha1")
        );
        assert_eq!(
            extra.get("ssh_ciphers").map(String::as_str),
            Some("aes256-ctr,aes128-ctr,aes256-cbc,aes192-cbc,aes128-cbc,3des-cbc")
        );
        assert_eq!(
            extra.get("ssh_host_key_algorithms").map(String::as_str),
            Some("ssh-rsa")
        );
        assert_eq!(
            extra
                .get("ssh_pubkey_accepted_algorithms")
                .map(String::as_str),
            Some("ssh-rsa")
        );
        assert_eq!(
            extra.get("ssh_security_tier").map(String::as_str),
            Some("AncientLegacy")
        );
    }
}
