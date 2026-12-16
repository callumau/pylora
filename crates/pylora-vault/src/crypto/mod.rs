//! Hybrid post-quantum cryptography for vault files and key wrapping.
//!
//! The vault master key (VMK) is a 256-bit symmetric key. It is wrapped either
//! by an Argon2id-derived password key (vault password mode) or by a hybrid
//! `ML-KEM-1024` + `X25519` KEM (multi-recipient team mode). Every vault file is
//! sealed independently with `XChaCha20-Poly1305`, a fresh 192-bit nonce, a
//! per-file HKDF-SHA3-256 subkey, and AAD binding the vault ID, canonical path,
//! and schema version.
//!
//! Secret-bearing types never implement `Debug`, `Display`, or `Serialize`;
//! keys and plaintexts live in [`zeroize::Zeroizing`] or [`secrecy::SecretString`].

pub mod aead;
pub mod kdf;
pub mod kem;
pub mod sign;
pub mod types;

pub use aead::{ENVELOPE_MAGIC, derive_file_subkey, open_file, seal_file};
pub use kdf::{
    Argon2Params, DEFAULT_ARGON2_PARALLELISM, DEFAULT_ARGON2_TIME_COST, MAX_ARGON2_MEMORY_KIB,
    MAX_ARGON2_PARALLELISM, MAX_ARGON2_TIME_COST, MIN_ARGON2_MEMORY_KIB, PasswordWrappedVmk,
    unwrap_vmk_with_password, wrap_vmk_with_password,
};
pub(crate) use kem::wrapped_recipient_fingerprint;
pub use kem::{
    HybridKemKeypair, HybridKemPublicKey, HybridWrappedVmk, recipient_key_fingerprint,
    unwrap_vmk_for_recipient, wrap_vmk_for_recipient,
};
pub use sign::{
    DOMAIN_TRUSTED_COMMAND, DOMAIN_VAULT_MANIFEST, HybridSignature, HybridSigningKeypair,
    HybridSigningPublicKey, HybridVerifyingKey, MANIFEST_SIGNATURE_FORMAT_VERSION,
    ManifestSignatureFile, sign_hybrid, sign_trusted_command, verify_hybrid,
    verify_trusted_command, verifying_key_fingerprint,
};
pub use types::{EncryptedFileEnvelope, VaultMasterKey, compute_vmk_verifier};

use crate::VaultError;

/// Seconds since the Unix epoch, or `0` if the system clock is before it.
pub(crate) fn unix_timestamp_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Fill a fresh fixed-size buffer from the operating system CSPRNG.
pub(crate) fn random_array<const N: usize>() -> Result<[u8; N], VaultError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

/// Encode bytes as canonical padded base64.
pub(crate) fn b64_encode(bytes: &[u8]) -> String {
    use base64::Engine as _;

    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Decode canonical padded base64.
pub(crate) fn b64_decode(value: &str) -> Result<Vec<u8>, VaultError> {
    use base64::Engine as _;

    Ok(base64::engine::general_purpose::STANDARD.decode(value)?)
}
