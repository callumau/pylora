//! SSH cipher and key-exchange auto-discovery probe.
//!
//! Equipment fleets span from servers that speak hybrid post-quantum key
//! exchange down to ancient switches that only offer
//! `diffie-hellman-group1-sha1`. [`probe_ssh_algorithms`] walks an ordered
//! ladder of [`SshCryptoProfile`]s, from [`SshSecurityTier::PostQuantum`] down
//! to [`SshSecurityTier::AncientLegacy`], invoking the system `ssh` client with
//! explicit algorithm lists and classifying the handshake result from its
//! stderr.
//!
//! The winning profile is persisted with [`apply_profile_to_extra`] so every
//! later launch reuses exactly the negotiated algorithms. The algorithm strings
//! must pass [`validate_ssh_algorithm_list`] before they reach `argv`, because
//! vault-provided overrides are untrusted input.

use std::collections::BTreeMap;
use std::process::{Command, Stdio};

use pylora_core::{CoreError, ValidationError, validate_hostname};

/// SSH port used when the caller does not specify one.
const DEFAULT_SSH_PORT: u16 = 22;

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
    /// DH Group1-SHA1 with AES128-CBC/3DES-CBC and `ssh-rsa`/`ssh-dss`.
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
        kex_algorithms: "diffie-hellman-group14-sha1",
        ciphers: "aes256-ctr,aes128-ctr,aes128-cbc",
        host_key_algorithms: Some("ssh-rsa"),
        pubkey_accepted_algorithms: Some("ssh-rsa"),
        warning: Some(
            "LEGACY profile selected: SHA-1 key exchange and ssh-rsa host keys are cryptographically weak and should be upgraded.",
        ),
    },
    SshCryptoProfile {
        tier: SshSecurityTier::AncientLegacy,
        kex_algorithms: "diffie-hellman-group1-sha1",
        ciphers: "aes128-cbc,3des-cbc",
        host_key_algorithms: Some("ssh-rsa,ssh-dss"),
        pubkey_accepted_algorithms: Some("ssh-rsa,ssh-dss"),
        warning: Some(
            "ANCIENT LEGACY profile selected: Group1-SHA1 key exchange, CBC ciphers, and ssh-rsa/ssh-dss keys are insecure; use only for isolated out-of-band gear.",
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

/// Classify a probe's stderr into a handshake outcome.
///
/// Negotiation failures win over authentication markers because a server may
/// print both in one session. Anything else (refused, timed out, DNS failure)
/// means the host is unreachable.
#[must_use]
pub fn classify_ssh_probe_stderr(stderr: &str) -> HandshakeOutcome {
    const MISMATCH_MARKERS: [&str; 4] = [
        "no matching key exchange method found",
        "no matching cipher found",
        "no matching host key type found",
        "unable to negotiate",
    ];
    const NEGOTIATED_MARKERS: [&str; 4] = [
        "permission denied",
        "authentication",
        "host key verification failed",
        "authenticity of host",
    ];

    let haystack = stderr.to_ascii_lowercase();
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

/// Probe `host` for the strongest compatible SSH algorithm profile.
///
/// Tries each rung from post-quantum down. A rung that negotiates wins; an
/// unreachable host aborts the walk immediately; all-rungs-rejected means the
/// peer offers nothing this ladder supports.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for an unsafe hostname,
/// [`CoreError::Adapter`] when `ssh` cannot be spawned, the host is unreachable,
/// or no profile negotiates.
pub fn probe_ssh_algorithms(host: &str, port: Option<u16>) -> Result<SshProbeResult, CoreError> {
    validate_hostname(host)?;
    let port = port.unwrap_or(DEFAULT_SSH_PORT);

    for profile in security_profiles() {
        let kex = profile.kex_algorithms;
        let ciphers = profile.ciphers;

        let mut command = Command::new("ssh");
        command
            .arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("ConnectTimeout=3")
            .arg("-o")
            .arg("PreferredAuthentications=none")
            .arg("-o")
            .arg(format!("KexAlgorithms={kex}"))
            .arg("-o")
            .arg(format!("Ciphers={ciphers}"));

        if let Some(host_key) = profile.host_key_algorithms {
            command
                .arg("-o")
                .arg(format!("HostKeyAlgorithms={host_key}"));
        }
        if let Some(pubkey) = profile.pubkey_accepted_algorithms {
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

        let output = command.output().map_err(|error| {
            CoreError::Adapter(format!("failed to run ssh probe for '{host}': {error}"))
        })?;
        let stderr = String::from_utf8_lossy(&output.stderr);

        match classify_ssh_probe_stderr(&stderr) {
            HandshakeOutcome::Negotiated => {
                return Ok(SshProbeResult {
                    host: host.to_owned(),
                    port,
                    profile: profile.clone(),
                    warnings: profile.warning.iter().map(|w| (*w).to_owned()).collect(),
                });
            }
            HandshakeOutcome::Unreachable => {
                let detail = stderr.lines().next().unwrap_or("").trim();
                return Err(CoreError::Adapter(format!(
                    "host unreachable: {host}:{port}: {detail}"
                )));
            }
            HandshakeOutcome::AlgorithmMismatch => {}
        }
    }

    Err(CoreError::Adapter(
        "no compatible SSH algorithm profile found".to_owned(),
    ))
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
    fn classifies_algorithm_mismatches() {
        for stderr in [
            "Unable to negotiate with 192.168.1.8 port 22: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1",
            "no matching cipher found",
            "no matching host key type found",
        ] {
            assert_eq!(
                classify_ssh_probe_stderr(stderr),
                HandshakeOutcome::AlgorithmMismatch,
                "stderr {stderr:?}"
            );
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
            Some("diffie-hellman-group1-sha1")
        );
        assert_eq!(
            extra.get("ssh_ciphers").map(String::as_str),
            Some("aes128-cbc,3des-cbc")
        );
        assert_eq!(
            extra.get("ssh_host_key_algorithms").map(String::as_str),
            Some("ssh-rsa,ssh-dss")
        );
        assert_eq!(
            extra
                .get("ssh_pubkey_accepted_algorithms")
                .map(String::as_str),
            Some("ssh-rsa,ssh-dss")
        );
        assert_eq!(
            extra.get("ssh_security_tier").map(String::as_str),
            Some("AncientLegacy")
        );
    }
}
