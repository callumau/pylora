//! Core vault cryptography types.
//!
//! [`VaultMasterKey`] is the root symmetric secret: it is zeroized on drop and
//! deliberately has no `Debug`, `Display`, or `Serialize` implementation.
//! [`EncryptedFileEnvelope`] is the public, base64-armored on-disk form of a
//! sealed vault file.

use hkdf::SimpleHkdf;
use pylora_core::Uuid;
use serde::{Deserialize, Serialize};
use sha3::Sha3_256;
use zeroize::Zeroizing;

use crate::VaultError;

const VMK_VERIFIER_PREFIX: &str = "pylora-vmk-verifier-v1";

/// 256-bit vault master key, zeroized on drop.
///
/// This type intentionally implements neither `Debug`, `Display`, nor
/// `Serialize`: the raw key must never reach a log line or a tracked file.
pub struct VaultMasterKey {
    bytes: Zeroizing<[u8; 32]>,
}

impl VaultMasterKey {
    /// Generate a fresh VMK from the operating system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Random`] when the system CSPRNG fails.
    pub fn generate() -> Result<Self, VaultError> {
        Ok(Self {
            bytes: Zeroizing::new(super::random_array::<32>()?),
        })
    }

    /// Wrap an existing 32-byte key.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
        }
    }

    /// Borrow the raw key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

/// Compute the public VMK verifier tag stored in `vault.key.json`.
///
/// `HKDF-SHA3-256(vmk, vault_id || "pylora-vmk-verifier-v1")` lets a cached
/// VMK handle be checked against a vault before being accepted, without
/// exposing the VMK itself. The tag is bound to the vault ID so it cannot be
/// replayed across vaults.
///
/// # Errors
///
/// Returns [`VaultError::KeyDerivation`] when HKDF expansion fails.
pub fn compute_vmk_verifier(vmk: &VaultMasterKey, vault_id: Uuid) -> Result<String, VaultError> {
    let mut output = Zeroizing::new([0u8; 32]);
    let info = format!("{vault_id}\0{VMK_VERIFIER_PREFIX}");
    SimpleHkdf::<Sha3_256>::new(None, vmk.as_bytes())
        .expand(info.as_bytes(), &mut *output)
        .map_err(|_| VaultError::KeyDerivation)?;
    Ok(crate::crypto::b64_encode(&*output))
}

/// Versioned, base64-armored envelope for one encrypted vault file.
///
/// The envelope is public metadata: only `ciphertext_b64` carries plaintext
/// (and it is authenticated under the vault ID, canonical path, and schema
/// version, not just the random nonce).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedFileEnvelope {
    /// Versioned format marker, always `"PYLORA-ENC-V1"`.
    pub magic: String,
    /// Vault schema version bound into the per-file AAD.
    pub schema_version: u32,
    /// Owning vault identifier bound into the per-file AAD.
    pub vault_id: Uuid,
    /// Base64 of the fresh 192-bit (24-byte) XChaCha20-Poly1305 nonce.
    pub nonce_b64: String,
    /// Base64 of the XChaCha20-Poly1305 ciphertext followed by its 128-bit tag.
    pub ciphertext_b64: String,
}
