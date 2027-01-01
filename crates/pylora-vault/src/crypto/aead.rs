//! Per-file `XChaCha20-Poly1305` authenticated encryption.
//!
//! Each file is sealed under its own HKDF-SHA3-256 subkey derived from the VMK,
//! the file nonce, and the canonical path/schema version. The AEAD associated
//! data binds the vault ID, canonical path, and schema version, so moving a
//! ciphertext to another path, replaying it in another vault, or downgrading it
//! fails authentication instead of decrypting silently.

use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, Key, KeyInit, Nonce, Payload},
};
use hkdf::SimpleHkdf;
use pylora_core::Uuid;
use sha3::Sha3_256;
use zeroize::Zeroizing;

use crate::VaultError;
use crate::crypto::types::{EncryptedFileEnvelope, VaultMasterKey};
use crate::crypto::{b64_decode, b64_encode, random_array};

/// Magic header identifying a Pylora encrypted file envelope.
pub const ENVELOPE_MAGIC: &str = "PYLORA-ENC-V1";

/// Derive one file's 256-bit AEAD subkey from the VMK.
///
/// HKDF-SHA3-256 uses the file nonce as salt and
/// `pylora-file-key-v{schema_version}\0{canonical_path}` as info.
///
/// # Errors
///
/// Returns a [`VaultError`] when `canonical_path` is unsafe or HKDF fails.
pub fn derive_file_subkey(
    vmk: &VaultMasterKey,
    nonce: &[u8; 24],
    canonical_path: &str,
    schema_version: u32,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    validate_canonical_path(canonical_path, schema_version)?;

    let info = format!("pylora-file-key-v{schema_version}\0{canonical_path}");
    let mut subkey = Zeroizing::new([0u8; 32]);
    SimpleHkdf::<Sha3_256>::new(Some(nonce), vmk.as_bytes())
        .expand(info.as_bytes(), &mut *subkey)
        .map_err(|_| VaultError::KeyDerivation)?;
    Ok(subkey)
}

/// Seal one vault file under the VMK.
///
/// A fresh 192-bit nonce is generated for every call; it is never reused for a
/// given VMK and path.
///
/// # Errors
///
/// Returns a [`VaultError`] when the path is unsafe, the CSPRNG fails, or
/// encryption fails.
pub fn seal_file(
    vmk: &VaultMasterKey,
    vault_id: Uuid,
    canonical_path: &str,
    schema_version: u32,
    plaintext: &[u8],
) -> Result<EncryptedFileEnvelope, VaultError> {
    let nonce = Zeroizing::new(random_array::<24>()?);
    let subkey = derive_file_subkey(vmk, &nonce, canonical_path, schema_version)?;
    let aad = crate::aad::build_file_aad(vault_id, canonical_path, schema_version)?;
    let ciphertext = seal_bytes(&subkey, &nonce, &aad, plaintext)?;

    Ok(EncryptedFileEnvelope {
        magic: ENVELOPE_MAGIC.to_owned(),
        schema_version,
        vault_id,
        nonce_b64: b64_encode(&*nonce),
        ciphertext_b64: b64_encode(&ciphertext),
    })
}

/// Open one sealed vault file under the VMK.
///
/// Envelope identity (magic, vault ID, schema version) and AAD are checked
/// before any plaintext is returned; every authentication failure is reported
/// as [`VaultError::AuthenticationFailed`].
///
/// # Errors
///
/// Returns a [`VaultError`] when the envelope is malformed, its identity does
/// not match, the path is unsafe, or AEAD authentication fails.
pub fn open_file(
    vmk: &VaultMasterKey,
    vault_id: Uuid,
    canonical_path: &str,
    schema_version: u32,
    envelope: &EncryptedFileEnvelope,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if envelope.magic != ENVELOPE_MAGIC {
        return Err(VaultError::InvalidEnvelope("unexpected envelope magic"));
    }
    if envelope.vault_id != vault_id {
        return Err(VaultError::AuthenticationFailed);
    }
    if envelope.schema_version != schema_version {
        return Err(VaultError::InvalidEnvelope("schema version mismatch"));
    }

    let nonce = Zeroizing::new(decode_nonce(&envelope.nonce_b64)?);
    let ciphertext = b64_decode(&envelope.ciphertext_b64)?;
    let subkey = derive_file_subkey(vmk, &nonce, canonical_path, schema_version)?;
    let aad = crate::aad::build_file_aad(vault_id, canonical_path, schema_version)?;
    let plaintext = open_bytes(&subkey, &nonce, &aad, &ciphertext)?;

    Ok(Zeroizing::new(plaintext))
}

/// Seal bytes under an already-derived key and nonce.
pub(crate) fn seal_bytes(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let key = Zeroizing::new(Key::<XChaCha20Poly1305>::from(*key));
    let nonce = Zeroizing::new(Nonce::<XChaCha20Poly1305>::from(*nonce));
    let cipher = XChaCha20Poly1305::new(&key);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::EncryptionFailed)
}

/// Open bytes under an already-derived key and nonce.
pub(crate) fn open_bytes(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let key = Zeroizing::new(Key::<XChaCha20Poly1305>::from(*key));
    let nonce = Zeroizing::new(Nonce::<XChaCha20Poly1305>::from(*nonce));
    let cipher = XChaCha20Poly1305::new(&key);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)
}

pub(crate) fn decode_nonce(encoded: &str) -> Result<[u8; 24], VaultError> {
    b64_decode(encoded)?
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::InvalidEnvelope("nonce must be 24 bytes"))
}

/// Reuse the AAD validator so path rules have one source of truth.
fn validate_canonical_path(canonical_path: &str, schema_version: u32) -> Result<(), VaultError> {
    crate::aad::build_file_aad(Uuid::nil(), canonical_path, schema_version).map(drop)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    const VAULT_ID: Uuid = Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);
    const PATH: &str = "connections/alpha.json";

    fn vmk() -> VaultMasterKey {
        VaultMasterKey::from_bytes([0x5a; 32])
    }

    fn flip_base64(encoded: &str, index: usize) -> String {
        let mut bytes = b64_decode(encoded).expect("decode");
        bytes[index] ^= 0x01;
        b64_encode(&bytes)
    }

    #[test]
    fn round_trips_plaintext() {
        let vmk = vmk();
        let plaintext = br#"{"host":"example.internal"}"#;
        let envelope = seal_file(&vmk, VAULT_ID, PATH, 1, plaintext).expect("seal");
        let opened = open_file(&vmk, VAULT_ID, PATH, 1, &envelope).expect("open");
        assert_eq!(&opened[..], plaintext);
    }

    #[test]
    fn rejects_path_swap() {
        let vmk = vmk();
        let envelope =
            seal_file(&vmk, VAULT_ID, "connections/alpha.json", 1, b"secret").expect("seal");
        assert!(matches!(
            open_file(&vmk, VAULT_ID, "connections/beta.json", 1, &envelope),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn rejects_vault_id_swap() {
        let vmk = vmk();
        let envelope = seal_file(&vmk, VAULT_ID, PATH, 1, b"secret").expect("seal");
        let other_vault = Uuid::from_u128(1);
        assert!(matches!(
            open_file(&vmk, other_vault, PATH, 1, &envelope),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn rejects_schema_version_downgrade() {
        let vmk = vmk();
        let envelope = seal_file(&vmk, VAULT_ID, PATH, 2, b"secret").expect("seal");
        assert!(open_file(&vmk, VAULT_ID, PATH, 1, &envelope).is_err());

        let mut forged = envelope.clone();
        forged.schema_version = 1;
        assert!(open_file(&vmk, VAULT_ID, PATH, 1, &forged).is_err());
    }

    #[test]
    fn rejects_ciphertext_bitflip() {
        let vmk = vmk();
        let envelope = seal_file(&vmk, VAULT_ID, PATH, 1, b"secret").expect("seal");
        let mut forged = envelope.clone();
        forged.ciphertext_b64 = flip_base64(&envelope.ciphertext_b64, 0);
        assert!(matches!(
            open_file(&vmk, VAULT_ID, PATH, 1, &forged),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn rejects_nonce_bitflip() {
        let vmk = vmk();
        let envelope = seal_file(&vmk, VAULT_ID, PATH, 1, b"secret").expect("seal");
        let mut forged = envelope.clone();
        forged.nonce_b64 = flip_base64(&envelope.nonce_b64, 0);
        assert!(matches!(
            open_file(&vmk, VAULT_ID, PATH, 1, &forged),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn rejects_magic_and_identity_tampering() {
        let vmk = vmk();
        let envelope = seal_file(&vmk, VAULT_ID, PATH, 1, b"secret").expect("seal");

        let mut wrong_magic = envelope.clone();
        wrong_magic.magic = "PYLORA-ENC-V0".to_owned();
        assert!(matches!(
            open_file(&vmk, VAULT_ID, PATH, 1, &wrong_magic),
            Err(VaultError::InvalidEnvelope(_))
        ));

        let mut wrong_vault = envelope.clone();
        wrong_vault.vault_id = Uuid::from_u128(9);
        assert!(matches!(
            open_file(&vmk, VAULT_ID, PATH, 1, &wrong_vault),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn rejects_unsafe_paths() {
        let vmk = vmk();
        assert!(seal_file(&vmk, VAULT_ID, "../escape.json", 1, b"secret").is_err());
        assert!(seal_file(&vmk, VAULT_ID, "/absolute.json", 1, b"secret").is_err());
    }

    #[test]
    fn nonces_are_unique_across_two_thousand_seals() {
        let vmk = vmk();
        let mut nonces = BTreeSet::new();
        for _ in 0..2_000 {
            let envelope = seal_file(&vmk, VAULT_ID, PATH, 1, b"payload").expect("seal");
            assert!(nonces.insert(envelope.nonce_b64), "nonce was reused");
        }
    }
}
