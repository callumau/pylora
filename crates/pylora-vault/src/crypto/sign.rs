//! Hybrid dual signatures: `ML-DSA-87` (FIPS 204) + `Ed25519`.
//!
//! Vault manifests and trusted command/script approvals are signed with both
//! schemes over a domain-separated SHA3-256 digest. Verification requires both
//! halves to succeed, so a classical or post-quantum break alone cannot forge
//! an approval.

use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as Ed25519SignerTrait, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use ml_dsa::{
    EncodedVerifyingKey, Keypair as MlDsaKeypairTrait, MlDsa87, Signature as MlDsaSignature,
    SignatureEncoding as MlDsaSignatureEncoding, SigningKey as MlDsaSigningKey,
    Verifier as MlDsaVerifierTrait, VerifyingKey as MlDsaVerifyingKey,
};
use pylora_core::Uuid;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::VaultError;
use crate::crypto::{b64_decode, b64_encode, random_array};
use zeroize::Zeroizing;

/// Domain separator for vault manifest signatures.
pub const DOMAIN_VAULT_MANIFEST: &str = "pylora-manifest-v1";
/// Domain separator for trusted command/script approvals.
pub const DOMAIN_TRUSTED_COMMAND: &str = "pylora-trusted-cmd-v1";
/// Format version of the persisted `vault.manifest.sig` envelope.
pub const MANIFEST_SIGNATURE_FORMAT_VERSION: u32 = 1;
const SIGNING_SECRET_KEY_FORMAT_VERSION: u32 = 1;

/// On-disk JSON shape for exporting a signing keypair.
///
/// Secret seed fields are stored in [`Zeroizing`] buffers for the lifetime of
/// serialization/deserialization so intermediate base64 strings are wiped.
#[derive(Serialize, Deserialize)]
struct HybridSigningSecretKeyJson {
    #[serde(default)]
    format_version: u32,
    key_id: String,
    ml_dsa_87_seed_b64: Zeroizing<String>,
    ed25519_seed_b64: Zeroizing<String>,
}

/// Public verification material for one signer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridVerifyingKey {
    /// Stable signer identifier.
    pub key_id: String,
    /// Base64 of the ML-DSA-87 verifying key.
    pub ml_dsa_87_vk_b64: String,
    /// Base64 of the Ed25519 verifying key.
    pub ed25519_vk_b64: String,
}

/// Public verification material under the signing-facing name used by
/// persisted manifest signature envelopes.
pub type HybridSigningPublicKey = HybridVerifyingKey;

/// Persisted canonical-JSON envelope stored at `<vault_root>/vault.manifest.sig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSignatureFile {
    /// Envelope format version, currently [`MANIFEST_SIGNATURE_FORMAT_VERSION`].
    pub format_version: u32,
    /// Vault this signature was issued for; must match the manifest's vault ID.
    pub vault_id: Uuid,
    /// Stable signer identifier recorded with the signature.
    pub signer_id: String,
    /// Hybrid ML-DSA-87 + Ed25519 public verification material.
    pub public_key: HybridSigningPublicKey,
    /// Hybrid dual signature over the canonical manifest bytes.
    pub signature: HybridSignature,
    /// Unix timestamp (seconds since the Unix epoch) when the manifest was signed.
    pub signed_at: u64,
}

/// Secret signing keypair for hybrid dual signatures.
///
/// Intentionally implements neither `Debug`, `Display`, nor `Serialize`.
pub struct HybridSigningKeypair {
    key_id: String,
    ml_dsa_signing_key: MlDsaSigningKey<MlDsa87>,
    ed25519_signing_key: Ed25519SigningKey,
}

impl HybridSigningKeypair {
    /// Generate a fresh ML-DSA-87 and Ed25519 keypair from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Random`] when the system CSPRNG fails.
    pub fn generate(key_id: impl Into<String>) -> Result<Self, VaultError> {
        let ml_dsa_seed = Zeroizing::new(ml_dsa::Seed::from(random_array::<32>()?));
        let ed25519_seed = Zeroizing::new(random_array::<32>()?);

        Ok(Self {
            key_id: key_id.into(),
            ml_dsa_signing_key: MlDsaSigningKey::<MlDsa87>::from_seed(&ml_dsa_seed),
            ed25519_signing_key: Ed25519SigningKey::from_bytes(&ed25519_seed),
        })
    }

    /// Borrow the stable signer identifier.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Serialize the secret signing keypair as JSON in a zeroizing buffer.
    ///
    /// The JSON contains both secret seeds and must be stored outside any Git
    /// working tree with owner-only permissions.
    ///
    /// # Errors
    ///
    /// Returns a [`VaultError`] when JSON serialization fails.
    pub fn to_secret_key_json(&self) -> Result<Zeroizing<String>, VaultError> {
        let ml_dsa_seed = Zeroizing::new(self.ml_dsa_signing_key.to_seed());
        let ed25519_seed = Zeroizing::new(self.ed25519_signing_key.to_bytes());

        let payload = HybridSigningSecretKeyJson {
            format_version: SIGNING_SECRET_KEY_FORMAT_VERSION,
            key_id: self.key_id.clone(),
            ml_dsa_87_seed_b64: Zeroizing::new(b64_encode(&ml_dsa_seed[..])),
            ed25519_seed_b64: Zeroizing::new(b64_encode(&ed25519_seed[..])),
        };
        let encoded = serde_json::to_string(&payload)?;
        Ok(Zeroizing::new(encoded))
    }

    /// Reconstruct a signing keypair from JSON produced by
    /// [`Self::to_secret_key_json`].
    ///
    /// # Errors
    ///
    /// Returns a [`VaultError`] when the JSON is malformed, the format version
    /// is unsupported, a key ID is missing, or either seed is not the exact
    /// required base64 length.
    pub fn from_secret_key_json(json: &str) -> Result<Self, VaultError> {
        let payload: HybridSigningSecretKeyJson = serde_json::from_str(json)?;
        if payload.format_version != 0
            && payload.format_version != SIGNING_SECRET_KEY_FORMAT_VERSION
        {
            return Err(VaultError::InvalidKeyMaterial(
                "unsupported signing secret key format version",
            ));
        }
        if payload.key_id.trim().is_empty() {
            return Err(VaultError::InvalidKeyMaterial("key_id must not be empty"));
        }

        let ml_dsa_bytes = Zeroizing::new(b64_decode(&payload.ml_dsa_87_seed_b64)?);
        let ml_dsa_seed: Zeroizing<[u8; 32]> =
            Zeroizing::new(ml_dsa_bytes.as_slice().try_into().map_err(|_| {
                VaultError::InvalidKeyMaterial("ML-DSA-87 signing seed must be 32 bytes")
            })?);
        let ed25519_bytes = Zeroizing::new(b64_decode(&payload.ed25519_seed_b64)?);
        let ed25519_seed: Zeroizing<[u8; 32]> =
            Zeroizing::new(ed25519_bytes.as_slice().try_into().map_err(|_| {
                VaultError::InvalidKeyMaterial("Ed25519 signing seed must be 32 bytes")
            })?);

        let ml_dsa_seed = Zeroizing::new(ml_dsa::Seed::from(*ml_dsa_seed));

        Ok(Self {
            key_id: payload.key_id,
            ml_dsa_signing_key: MlDsaSigningKey::<MlDsa87>::from_seed(&ml_dsa_seed),
            ed25519_signing_key: Ed25519SigningKey::from_bytes(&ed25519_seed),
        })
    }

    /// Export the public verification material.
    #[must_use]
    pub fn verifying_key(&self) -> HybridVerifyingKey {
        let ml_dsa_vk = self.ml_dsa_signing_key.verifying_key();
        let ed25519_vk = self.ed25519_signing_key.verifying_key();

        HybridVerifyingKey {
            key_id: self.key_id.clone(),
            ml_dsa_87_vk_b64: b64_encode(ml_dsa_vk.encode().as_ref()),
            ed25519_vk_b64: b64_encode(&ed25519_vk.to_bytes()),
        }
    }
}

/// Hybrid dual signature over a domain-separated digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignature {
    /// Signer identifier; must match the verifying key.
    pub key_id: String,
    /// Domain separator this signature is bound to.
    pub domain: String,
    /// Base64 of the ML-DSA-87 signature.
    pub ml_dsa_87_sig_b64: String,
    /// Base64 of the Ed25519 signature.
    pub ed25519_sig_b64: String,
}

/// Sign `message` with both ML-DSA-87 and Ed25519.
///
/// Both schemes sign `SHA3-256(domain || "\0" || message)`.
///
/// # Errors
///
/// Returns a [`VaultError`] when signing fails.
pub fn sign_hybrid(
    keypair: &HybridSigningKeypair,
    domain: &str,
    message: &[u8],
) -> Result<HybridSignature, VaultError> {
    let digest = domain_digest(domain, message);

    let ml_dsa_signature = keypair
        .ml_dsa_signing_key
        .try_sign(&digest)
        .map_err(|_| VaultError::SigningFailed)?;
    let ed25519_signature = keypair.ed25519_signing_key.sign(&digest);

    Ok(HybridSignature {
        key_id: keypair.key_id.clone(),
        domain: domain.to_owned(),
        ml_dsa_87_sig_b64: b64_encode(&ml_dsa_signature.to_vec()),
        ed25519_sig_b64: b64_encode(&ed25519_signature.to_bytes()),
    })
}

/// Verify a hybrid dual signature.
///
/// The key ID, domain, and both signature halves must all match.
///
/// # Errors
///
/// Returns [`VaultError::SignatureVerificationFailed`] when the key ID or
/// domain does not match, either half is malformed, or either half fails to
/// verify.
pub fn verify_hybrid(
    verifying_key: &HybridVerifyingKey,
    domain: &str,
    message: &[u8],
    signature: &HybridSignature,
) -> Result<(), VaultError> {
    if signature.key_id != verifying_key.key_id || signature.domain != domain {
        return Err(VaultError::SignatureVerificationFailed);
    }

    let digest = domain_digest(domain, message);

    let ml_dsa_vk_bytes = b64_decode(&verifying_key.ml_dsa_87_vk_b64)
        .map_err(|_| VaultError::SignatureVerificationFailed)?;
    let ml_dsa_vk_encoded = EncodedVerifyingKey::<MlDsa87>::try_from(ml_dsa_vk_bytes.as_slice())
        .map_err(|_| VaultError::SignatureVerificationFailed)?;
    let ml_dsa_vk = MlDsaVerifyingKey::<MlDsa87>::decode(&ml_dsa_vk_encoded);

    let ml_dsa_sig_bytes = b64_decode(&signature.ml_dsa_87_sig_b64)
        .map_err(|_| VaultError::SignatureVerificationFailed)?;
    let ml_dsa_sig = MlDsaSignature::<MlDsa87>::try_from(ml_dsa_sig_bytes.as_slice())
        .map_err(|_| VaultError::SignatureVerificationFailed)?;
    let ml_dsa_ok = ml_dsa_vk.verify(&digest, &ml_dsa_sig).is_ok();

    let ed25519_vk_bytes: [u8; 32] = b64_decode(&verifying_key.ed25519_vk_b64)
        .map_err(|_| VaultError::SignatureVerificationFailed)?
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::SignatureVerificationFailed)?;
    let ed25519_vk = Ed25519VerifyingKey::from_bytes(&ed25519_vk_bytes)
        .map_err(|_| VaultError::SignatureVerificationFailed)?;

    let ed25519_sig_bytes: [u8; 64] = b64_decode(&signature.ed25519_sig_b64)
        .map_err(|_| VaultError::SignatureVerificationFailed)?
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::SignatureVerificationFailed)?;
    let ed25519_sig = Ed25519Signature::try_from(ed25519_sig_bytes.as_slice())
        .map_err(|_| VaultError::SignatureVerificationFailed)?;
    let ed25519_ok = ed25519_vk.verify_strict(&digest, &ed25519_sig).is_ok();

    if ml_dsa_ok && ed25519_ok {
        Ok(())
    } else {
        Err(VaultError::SignatureVerificationFailed)
    }
}

/// Sign a user-approved custom command or init script with both ML-DSA-87 and
/// Ed25519 under [`DOMAIN_TRUSTED_COMMAND`].
///
/// # Errors
///
/// Returns a [`VaultError`] when signing fails.
pub fn sign_trusted_command(
    keypair: &HybridSigningKeypair,
    command: &[u8],
) -> Result<HybridSignature, VaultError> {
    sign_hybrid(keypair, DOMAIN_TRUSTED_COMMAND, command)
}

/// Verify an approved custom command or init script signature under
/// [`DOMAIN_TRUSTED_COMMAND`].
///
/// # Errors
///
/// Returns [`VaultError::SignatureVerificationFailed`] when the key ID, domain,
/// or either signature half fails to verify.
pub fn verify_trusted_command(
    verifying_key: &HybridSigningPublicKey,
    command: &[u8],
    signature: &HybridSignature,
) -> Result<(), VaultError> {
    verify_hybrid(verifying_key, DOMAIN_TRUSTED_COMMAND, command, signature)
}

/// Compute a stable lowercase-hex fingerprint of a signer's public key material.
///
/// # Errors
///
/// Returns [`VaultError::InvalidKeyMaterial`] when either encoded public key is
/// not valid base64.
pub fn verifying_key_fingerprint(verifying_key: &HybridVerifyingKey) -> Result<String, VaultError> {
    let ml_dsa_vk = b64_decode(&verifying_key.ml_dsa_87_vk_b64)?;
    let ed25519_vk = b64_decode(&verifying_key.ed25519_vk_b64)?;
    let mut hasher = Sha3_256::new();
    hasher.update(b"pylora-signing-key-fingerprint-v1\0");
    hasher.update(verifying_key.key_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(&ml_dsa_vk);
    hasher.update(b"\0");
    hasher.update(&ed25519_vk);
    let digest = hasher.finalize();
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn domain_digest(domain: &str, message: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    hasher.update(message);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flip_base64(encoded: &str, index: usize) -> String {
        let mut bytes = b64_decode(encoded).expect("decode");
        bytes[index] ^= 0x01;
        b64_encode(&bytes)
    }

    #[test]
    fn round_trips_manifest_and_trusted_command_domains() {
        let keypair = HybridSigningKeypair::generate("alice").expect("keygen");
        let verifying_key = keypair.verifying_key();
        let message = b"{\"entries\":[]}";

        for domain in [DOMAIN_VAULT_MANIFEST, DOMAIN_TRUSTED_COMMAND] {
            let signature = sign_hybrid(&keypair, domain, message).expect("sign");
            verify_hybrid(&verifying_key, domain, message, &signature).expect("verify");
        }
    }

    #[test]
    fn trusted_command_helpers_bind_their_domain_and_fingerprint_keys() {
        let keypair = HybridSigningKeypair::generate("alice").expect("keygen");
        let verifying_key = keypair.verifying_key();
        let command = b"ssh -J jump.example.internal app.internal";
        let signature = sign_trusted_command(&keypair, command).expect("sign");
        verify_trusted_command(&verifying_key, command, &signature).expect("verify");
        assert!(matches!(
            verify_trusted_command(&verifying_key, b"different command", &signature),
            Err(VaultError::SignatureVerificationFailed)
        ));
        assert!(matches!(
            verify_hybrid(&verifying_key, DOMAIN_VAULT_MANIFEST, command, &signature),
            Err(VaultError::SignatureVerificationFailed)
        ));
        let fingerprint = verifying_key_fingerprint(&verifying_key).expect("fingerprint");
        assert_eq!(fingerprint.len(), 64);
        assert_eq!(
            fingerprint,
            verifying_key_fingerprint(&keypair.verifying_key()).expect("fingerprint")
        );
    }

    #[test]
    fn secret_key_json_round_trips_and_rejects_invalid_json() {
        let keypair = HybridSigningKeypair::generate("alice").expect("keygen");
        let exported = keypair.to_secret_key_json().expect("export");
        let imported = HybridSigningKeypair::from_secret_key_json(&exported).expect("import");
        assert_eq!(imported.key_id(), "alice");
        assert_eq!(imported.verifying_key(), keypair.verifying_key());

        let message = b"manifest payload";
        let signature = sign_hybrid(&imported, DOMAIN_VAULT_MANIFEST, message).expect("sign");
        verify_hybrid(
            &keypair.verifying_key(),
            DOMAIN_VAULT_MANIFEST,
            message,
            &signature,
        )
        .expect("verify imported signature");

        assert!(HybridSigningKeypair::from_secret_key_json("not json").is_err());
        assert!(HybridSigningKeypair::from_secret_key_json("{}").is_err());
        let wrong_length = serde_json::json!({
            "key_id": "alice",
            "ml_dsa_87_seed_b64": b64_encode(&[0u8; 31]),
            "ed25519_seed_b64": b64_encode(&[0u8; 32]),
        });
        assert!(
            HybridSigningKeypair::from_secret_key_json(&wrong_length.to_string()).is_err(),
            "wrong seed length must be rejected"
        );
    }

    #[test]
    fn rejects_message_tampering() {
        let keypair = HybridSigningKeypair::generate("alice").expect("keygen");
        let verifying_key = keypair.verifying_key();
        let signature = sign_hybrid(&keypair, DOMAIN_VAULT_MANIFEST, b"original").expect("sign");
        assert!(matches!(
            verify_hybrid(
                &verifying_key,
                DOMAIN_VAULT_MANIFEST,
                b"tampered",
                &signature
            ),
            Err(VaultError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn rejects_domain_mismatch() {
        let keypair = HybridSigningKeypair::generate("alice").expect("keygen");
        let verifying_key = keypair.verifying_key();
        let signature = sign_hybrid(&keypair, DOMAIN_VAULT_MANIFEST, b"payload").expect("sign");
        assert!(matches!(
            verify_hybrid(
                &verifying_key,
                DOMAIN_TRUSTED_COMMAND,
                b"payload",
                &signature
            ),
            Err(VaultError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn rejects_key_id_mismatch() {
        let keypair = HybridSigningKeypair::generate("alice").expect("keygen");
        let mut verifying_key = keypair.verifying_key();
        verifying_key.key_id = "mallory".to_owned();
        let signature = sign_hybrid(&keypair, DOMAIN_VAULT_MANIFEST, b"payload").expect("sign");
        assert!(matches!(
            verify_hybrid(
                &verifying_key,
                DOMAIN_VAULT_MANIFEST,
                b"payload",
                &signature
            ),
            Err(VaultError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn rejects_corrupted_ml_dsa_half() {
        let keypair = HybridSigningKeypair::generate("alice").expect("keygen");
        let verifying_key = keypair.verifying_key();
        let signature = sign_hybrid(&keypair, DOMAIN_VAULT_MANIFEST, b"payload").expect("sign");
        let mut forged = signature.clone();
        forged.ml_dsa_87_sig_b64 = flip_base64(&signature.ml_dsa_87_sig_b64, 0);
        assert!(matches!(
            verify_hybrid(&verifying_key, DOMAIN_VAULT_MANIFEST, b"payload", &forged),
            Err(VaultError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn rejects_corrupted_ed25519_half() {
        let keypair = HybridSigningKeypair::generate("alice").expect("keygen");
        let verifying_key = keypair.verifying_key();
        let signature = sign_hybrid(&keypair, DOMAIN_VAULT_MANIFEST, b"payload").expect("sign");
        let mut forged = signature.clone();
        forged.ed25519_sig_b64 = flip_base64(&signature.ed25519_sig_b64, 0);
        assert!(matches!(
            verify_hybrid(&verifying_key, DOMAIN_VAULT_MANIFEST, b"payload", &forged),
            Err(VaultError::SignatureVerificationFailed)
        ));
    }
}
