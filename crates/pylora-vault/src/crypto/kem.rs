//! Multi-recipient team mode: hybrid `ML-KEM-1024` + `X25519` VMK wrapping.
//!
//! Each recipient publishes an ML-KEM-1024 encapsulation key and an X25519
//! public key. The sender encapsulates to both, AND-combines the two 32-byte
//! shared secrets through HKDF-SHA3-256, and seals the VMK under the resulting
//! wrapping key. Breaking only the lattice half or only the classical half
//! yields no key material, so a future quantum break of X25519 alone cannot
//! recover the VMK.

use hkdf::SimpleHkdf;
use ml_kem::{
    B32, Ciphertext, Decapsulate, Key, KeyExport, MlKem1024, Seed,
    ml_kem_1024::{DecapsulationKey, EncapsulationKey},
};
use pylora_core::Uuid;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::VaultError;
use crate::crypto::aead::{decode_nonce, open_bytes, seal_bytes};
use crate::crypto::types::VaultMasterKey;
use crate::crypto::{b64_decode, b64_encode, random_array};

const KEM_CONTEXT_PREFIX: &str = "pylora-vmk-kem-v1";
const KEM_SECRET_KEY_FORMAT_VERSION: u32 = 1;

/// On-disk JSON shape for exporting a recipient secret keypair.
///
/// Secret seed fields are stored in [`Zeroizing`] buffers for the lifetime of
/// serialization/deserialization so intermediate base64 strings are wiped.
#[derive(Serialize, Deserialize)]
struct HybridKemSecretKeyJson {
    #[serde(default)]
    format_version: u32,
    recipient_id: String,
    ml_kem_1024_seed_b64: Zeroizing<String>,
    x25519_secret_b64: Zeroizing<String>,
}

/// Public recipient material for hybrid VMK wrapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemPublicKey {
    /// Stable recipient identity bound into the wrap transcript.
    pub recipient_id: String,
    /// Base64 of the ML-KEM-1024 encapsulation key.
    pub ml_kem_1024_ek_b64: String,
    /// Base64 of the recipient's static X25519 public key.
    pub x25519_pk_b64: String,
}

/// Secret recipient keypair for hybrid VMK unwrapping.
///
/// Intentionally implements neither `Debug`, `Display`, nor `Serialize`.
pub struct HybridKemKeypair {
    recipient_id: String,
    ml_kem_decapsulation_key: DecapsulationKey,
    x25519_static_secret: StaticSecret,
}

impl HybridKemKeypair {
    /// Generate a fresh ML-KEM-1024 and X25519 keypair from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Random`] when the system CSPRNG fails.
    pub fn generate(recipient_id: impl Into<String>) -> Result<Self, VaultError> {
        let ml_kem_seed = Zeroizing::new(Seed::from(*Zeroizing::new(random_array::<64>()?)));
        let ml_kem_decapsulation_key = DecapsulationKey::from_seed(*ml_kem_seed);
        let x25519_seed = Zeroizing::new(random_array::<32>()?);
        let x25519_static_secret = StaticSecret::from(*x25519_seed);

        Ok(Self {
            recipient_id: recipient_id.into(),
            ml_kem_decapsulation_key,
            x25519_static_secret,
        })
    }

    /// Borrow the stable recipient identity.
    #[must_use]
    pub fn recipient_id(&self) -> &str {
        &self.recipient_id
    }

    /// Serialize the secret keypair as canonical JSON in a zeroizing buffer.
    ///
    /// The JSON contains both secret seeds and must be stored outside any Git
    /// working tree with owner-only permissions.
    ///
    /// # Errors
    ///
    /// Returns a [`VaultError`] when the decapsulation key cannot be exported
    /// from its seed or JSON serialization fails.
    pub fn to_secret_key_json(&self) -> Result<Zeroizing<String>, VaultError> {
        let ml_kem_seed =
            self.ml_kem_decapsulation_key
                .to_seed()
                .ok_or(VaultError::InvalidKeyMaterial(
                    "ML-KEM-1024 decapsulation key has no seed",
                ))?;
        let ml_kem_seed = Zeroizing::new(ml_kem_seed);
        let x25519_seed = Zeroizing::new(self.x25519_static_secret.to_bytes());

        let payload = HybridKemSecretKeyJson {
            format_version: KEM_SECRET_KEY_FORMAT_VERSION,
            recipient_id: self.recipient_id.clone(),
            ml_kem_1024_seed_b64: Zeroizing::new(b64_encode(&ml_kem_seed[..])),
            x25519_secret_b64: Zeroizing::new(b64_encode(&x25519_seed[..])),
        };
        let encoded = serde_json::to_string(&payload)?;
        Ok(Zeroizing::new(encoded))
    }

    /// Reconstruct a keypair from JSON produced by [`Self::to_secret_key_json`].
    ///
    /// # Errors
    ///
    /// Returns a [`VaultError`] when the JSON is malformed, the format version
    /// is unsupported, a recipient ID is missing, or either seed is not the
    /// exact required base64 length.
    pub fn from_secret_key_json(json: &str) -> Result<Self, VaultError> {
        let payload: HybridKemSecretKeyJson = serde_json::from_str(json)?;
        if payload.format_version != 0 && payload.format_version != KEM_SECRET_KEY_FORMAT_VERSION {
            return Err(VaultError::InvalidKeyMaterial(
                "unsupported recipient secret key format version",
            ));
        }
        if payload.recipient_id.trim().is_empty() {
            return Err(VaultError::InvalidKeyMaterial(
                "recipient_id must not be empty",
            ));
        }

        let ml_kem_bytes = Zeroizing::new(b64_decode(&payload.ml_kem_1024_seed_b64)?);
        let ml_kem_seed: Zeroizing<[u8; 64]> =
            Zeroizing::new(ml_kem_bytes.as_slice().try_into().map_err(|_| {
                VaultError::InvalidKeyMaterial("ML-KEM-1024 decapsulation seed must be 64 bytes")
            })?);
        let ml_kem_decapsulation_key = DecapsulationKey::from_seed(Seed::from(*ml_kem_seed));

        let x25519_bytes = Zeroizing::new(b64_decode(&payload.x25519_secret_b64)?);
        let x25519_seed: Zeroizing<[u8; 32]> =
            Zeroizing::new(x25519_bytes.as_slice().try_into().map_err(|_| {
                VaultError::InvalidKeyMaterial("X25519 secret key must be 32 bytes")
            })?);
        let x25519_static_secret = StaticSecret::from(*x25519_seed);

        Ok(Self {
            recipient_id: payload.recipient_id,
            ml_kem_decapsulation_key,
            x25519_static_secret,
        })
    }

    /// Export the public half for distribution to senders.
    #[must_use]
    pub fn public_key(&self) -> HybridKemPublicKey {
        let ml_kem_ek = self.ml_kem_decapsulation_key.encapsulation_key();
        let x25519_pk = PublicKey::from(&self.x25519_static_secret);

        HybridKemPublicKey {
            recipient_id: self.recipient_id.clone(),
            ml_kem_1024_ek_b64: b64_encode(ml_kem_ek.to_bytes().as_ref()),
            x25519_pk_b64: b64_encode(&x25519_pk.to_bytes()),
        }
    }
}

/// Public form of a VMK wrapped to one team recipient.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridWrappedVmk {
    /// Recipient this wrap block belongs to.
    pub recipient_id: String,
    /// Base64 of the ML-KEM-1024 ciphertext.
    pub ml_kem_ct_b64: String,
    /// Base64 of the sender's ephemeral X25519 public key.
    pub x25519_ephemeral_pk_b64: String,
    /// Base64 of the 192-bit XChaCha20-Poly1305 nonce.
    pub nonce_b64: String,
    /// Base64 of the wrapped VMK ciphertext and tag.
    pub ciphertext_b64: String,
    /// Optional human-readable label stored as public keyring metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Stable fingerprint of the recipient's public key material.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_fingerprint: String,
    /// Unix timestamp (seconds) when this wrap block was created.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub created_at: u64,
    /// Recipient public key retained so a later VMK rotation can re-wrap it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_public_key: Option<HybridKemPublicKey>,
}

/// Wrap `vmk` for one team recipient with hybrid ML-KEM-1024 + X25519.
///
/// # Errors
///
/// Returns a [`VaultError`] when the recipient key is malformed, the CSPRNG
/// fails, the X25519 result is non-contributory, key derivation fails, or
/// encryption fails.
pub fn wrap_vmk_for_recipient(
    vmk: &VaultMasterKey,
    recipient: &HybridKemPublicKey,
    vault_id: Uuid,
) -> Result<HybridWrappedVmk, VaultError> {
    let key_fingerprint = recipient_key_fingerprint(recipient)?;
    let ml_kem_ek = decode_ml_kem_encapsulation_key(&recipient.ml_kem_1024_ek_b64)?;
    let recipient_x25519_pk = PublicKey::from(decode_32(
        &recipient.x25519_pk_b64,
        "X25519 recipient public key",
    )?);

    let ml_kem_randomness = Zeroizing::new(B32::from(random_array::<32>()?));
    let (ml_kem_ct, ml_kem_shared) = ml_kem_ek.encapsulate_deterministic(&ml_kem_randomness);
    let ml_kem_shared = Zeroizing::new(ml_kem_shared);
    let ephemeral_seed = Zeroizing::new(random_array::<32>()?);
    let ephemeral_secret = StaticSecret::from(*ephemeral_seed);
    let ephemeral_pk = PublicKey::from(&ephemeral_secret);
    let x25519_shared = ephemeral_secret.diffie_hellman(&recipient_x25519_pk);

    let wrapping_key = combine_shared_secrets(
        ml_kem_shared.as_ref(),
        &x25519_shared,
        ml_kem_ct.as_ref(),
        ephemeral_pk.as_bytes(),
        recipient_x25519_pk.as_bytes(),
        vault_id,
        &recipient.recipient_id,
    )?;
    let nonce = Zeroizing::new(random_array::<24>()?);
    let aad = kem_context(vault_id, &recipient.recipient_id);
    let ciphertext = seal_bytes(&wrapping_key, &nonce, aad.as_bytes(), vmk.as_bytes())?;

    Ok(HybridWrappedVmk {
        recipient_id: recipient.recipient_id.clone(),
        ml_kem_ct_b64: b64_encode(ml_kem_ct.as_ref()),
        x25519_ephemeral_pk_b64: b64_encode(ephemeral_pk.as_bytes()),
        nonce_b64: b64_encode(&*nonce),
        ciphertext_b64: b64_encode(&ciphertext),
        label: Some(recipient.recipient_id.clone()),
        key_fingerprint,
        created_at: super::unix_timestamp_seconds(),
        recipient_public_key: Some(recipient.clone()),
    })
}

/// Unwrap the VMK from one hybrid wrap block.
///
/// A wrong keypair, wrong vault ID, or any tampering with either KEM half
/// fails as [`VaultError::AuthenticationFailed`].
///
/// # Errors
///
/// Returns a [`VaultError`] when the wrap block is malformed or does not
/// authenticate under the supplied keypair and vault ID.
pub fn unwrap_vmk_for_recipient(
    wrapped: &HybridWrappedVmk,
    keypair: &HybridKemKeypair,
    vault_id: Uuid,
) -> Result<VaultMasterKey, VaultError> {
    if wrapped.recipient_id != keypair.recipient_id {
        return Err(VaultError::AuthenticationFailed);
    }

    let ml_kem_ct_bytes = b64_decode(&wrapped.ml_kem_ct_b64)?;
    let ml_kem_ct = Ciphertext::<MlKem1024>::try_from(ml_kem_ct_bytes.as_slice())
        .map_err(|_| VaultError::InvalidEnvelope("ML-KEM-1024 ciphertext must be fixed size"))?;
    let ephemeral_pk = PublicKey::from(decode_32(
        &wrapped.x25519_ephemeral_pk_b64,
        "X25519 ephemeral public key",
    )?);

    let ml_kem_shared = Zeroizing::new(keypair.ml_kem_decapsulation_key.decapsulate(&ml_kem_ct));
    let x25519_shared = keypair.x25519_static_secret.diffie_hellman(&ephemeral_pk);
    let recipient_x25519_pk = PublicKey::from(&keypair.x25519_static_secret);

    let wrapping_key = combine_shared_secrets(
        ml_kem_shared.as_ref(),
        &x25519_shared,
        ml_kem_ct.as_ref(),
        ephemeral_pk.as_bytes(),
        recipient_x25519_pk.as_bytes(),
        vault_id,
        &wrapped.recipient_id,
    )?;
    let nonce = Zeroizing::new(decode_nonce(&wrapped.nonce_b64)?);
    let ciphertext = b64_decode(&wrapped.ciphertext_b64)?;
    let aad = kem_context(vault_id, &wrapped.recipient_id);
    let plaintext = Zeroizing::new(open_bytes(
        &wrapping_key,
        &nonce,
        aad.as_bytes(),
        &ciphertext,
    )?);
    let mut vmk_bytes: [u8; 32] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::InvalidKeyMaterial("vault master key must be 32 bytes"))?;
    let vmk = VaultMasterKey::from_bytes(vmk_bytes);
    vmk_bytes.zeroize();

    Ok(vmk)
}

/// AND-compose the ML-KEM and X25519 shared secrets into a wrapping key.
fn combine_shared_secrets(
    ml_kem_shared: &[u8],
    x25519_shared: &x25519_dalek::SharedSecret,
    ml_kem_ct: &[u8],
    x25519_ephemeral_pk: &[u8; 32],
    x25519_recipient_pk: &[u8; 32],
    vault_id: Uuid,
    recipient_id: &str,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if ml_kem_shared.len() != 32 {
        return Err(VaultError::InvalidKeyMaterial(
            "ML-KEM-1024 shared secret must be 32 bytes",
        ));
    }
    if !x25519_shared.was_contributory() || x25519_shared.as_bytes().iter().all(|byte| *byte == 0) {
        return Err(VaultError::InvalidKeyMaterial(
            "X25519 shared secret is non-contributory",
        ));
    }

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ml_kem_shared);
    ikm[32..].copy_from_slice(x25519_shared.as_bytes());

    let mut hasher = Sha3_256::new();
    hasher.update(ml_kem_ct);
    hasher.update(x25519_ephemeral_pk);
    hasher.update(x25519_recipient_pk);
    let salt = hasher.finalize();

    let mut wrapping_key = Zeroizing::new([0u8; 32]);
    SimpleHkdf::<Sha3_256>::new(Some(&salt), &*ikm)
        .expand(
            kem_context(vault_id, recipient_id).as_bytes(),
            &mut *wrapping_key,
        )
        .map_err(|_| VaultError::KeyDerivation)?;
    Ok(wrapping_key)
}

fn decode_ml_kem_encapsulation_key(encoded: &str) -> Result<EncapsulationKey, VaultError> {
    let bytes = b64_decode(encoded)?;
    let key = Key::<EncapsulationKey>::try_from(bytes.as_slice()).map_err(|_| {
        VaultError::InvalidKeyMaterial("ML-KEM-1024 encapsulation key must be fixed size")
    })?;
    EncapsulationKey::new(&key)
        .map_err(|_| VaultError::InvalidKeyMaterial("invalid ML-KEM-1024 encapsulation key"))
}

fn decode_32(encoded: &str, field: &'static str) -> Result<[u8; 32], VaultError> {
    b64_decode(encoded)?
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::InvalidKeyMaterial(field))
}

fn kem_context(vault_id: Uuid, recipient_id: &str) -> String {
    format!("{KEM_CONTEXT_PREFIX}\0{vault_id}\0{recipient_id}")
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

/// Compute a stable lowercase-hex fingerprint of a recipient's public key
/// material (ML-KEM-1024 encapsulation key plus static X25519 public key).
///
/// # Errors
///
/// Returns a [`VaultError`] when the recipient public key is malformed.
pub fn recipient_key_fingerprint(recipient: &HybridKemPublicKey) -> Result<String, VaultError> {
    let ml_kem_ek = decode_ml_kem_encapsulation_key(&recipient.ml_kem_1024_ek_b64)?;
    let x25519_pk = decode_32(&recipient.x25519_pk_b64, "X25519 recipient public key")?;
    let mut hasher = Sha3_256::new();
    hasher.update(b"pylora-kem-recipient-fingerprint-v1\0");
    let ml_kem_bytes = ml_kem_ek.to_bytes();
    hasher.update(&ml_kem_bytes[..]);
    hasher.update(b"\0");
    hasher.update(x25519_pk);
    let digest = hasher.finalize();
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Fallback fingerprint for legacy wrap blocks that predate stored recipient
/// metadata; hashes the public KEM transcript fields.
pub(crate) fn wrapped_recipient_fingerprint(wrapped: &HybridWrappedVmk) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(b"pylora-wrap-fingerprint-v1\0");
    hasher.update(wrapped.ml_kem_ct_b64.as_bytes());
    hasher.update(b"\0");
    hasher.update(wrapped.x25519_ephemeral_pk_b64.as_bytes());
    let digest = hasher.finalize();
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT_ID: Uuid = Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);

    fn flip_base64(encoded: &str, index: usize) -> String {
        let mut bytes = b64_decode(encoded).expect("decode");
        bytes[index] ^= 0x01;
        b64_encode(&bytes)
    }

    #[test]
    fn round_trips_the_vmk() {
        let vmk = VaultMasterKey::from_bytes([0x77; 32]);
        let keypair = HybridKemKeypair::generate("alice").expect("keygen");
        let wrapped = wrap_vmk_for_recipient(&vmk, &keypair.public_key(), VAULT_ID).expect("wrap");
        let unwrapped = unwrap_vmk_for_recipient(&wrapped, &keypair, VAULT_ID).expect("unwrap");
        assert_eq!(unwrapped.as_bytes(), vmk.as_bytes());
    }

    #[test]
    fn rejects_wrong_recipient_keypair() {
        let vmk = VaultMasterKey::from_bytes([0x88; 32]);
        let alice = HybridKemKeypair::generate("alice").expect("alice");
        let bob = HybridKemKeypair::generate("bob").expect("bob");
        let wrapped = wrap_vmk_for_recipient(&vmk, &alice.public_key(), VAULT_ID).expect("wrap");
        assert!(matches!(
            unwrap_vmk_for_recipient(&wrapped, &bob, VAULT_ID),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn rejects_corrupted_ml_kem_ciphertext() {
        let vmk = VaultMasterKey::from_bytes([0x99; 32]);
        let keypair = HybridKemKeypair::generate("alice").expect("keygen");
        let wrapped = wrap_vmk_for_recipient(&vmk, &keypair.public_key(), VAULT_ID).expect("wrap");
        let mut forged = wrapped.clone();
        forged.ml_kem_ct_b64 = flip_base64(&wrapped.ml_kem_ct_b64, 0);
        assert!(unwrap_vmk_for_recipient(&forged, &keypair, VAULT_ID).is_err());
    }

    #[test]
    fn rejects_corrupted_x25519_ephemeral_public_key() {
        let vmk = VaultMasterKey::from_bytes([0xaa; 32]);
        let keypair = HybridKemKeypair::generate("alice").expect("keygen");
        let wrapped = wrap_vmk_for_recipient(&vmk, &keypair.public_key(), VAULT_ID).expect("wrap");
        let mut forged = wrapped.clone();
        forged.x25519_ephemeral_pk_b64 = flip_base64(&wrapped.x25519_ephemeral_pk_b64, 0);
        assert!(unwrap_vmk_for_recipient(&forged, &keypair, VAULT_ID).is_err());
    }

    #[test]
    fn rejects_wrong_vault_id() {
        let vmk = VaultMasterKey::from_bytes([0xbb; 32]);
        let keypair = HybridKemKeypair::generate("alice").expect("keygen");
        let wrapped = wrap_vmk_for_recipient(&vmk, &keypair.public_key(), VAULT_ID).expect("wrap");
        assert!(matches!(
            unwrap_vmk_for_recipient(&wrapped, &keypair, Uuid::from_u128(1)),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn secret_key_json_round_trips_and_rejects_invalid_json() {
        let keypair = HybridKemKeypair::generate("alice").expect("keygen");
        let exported = keypair.to_secret_key_json().expect("export");
        let imported = HybridKemKeypair::from_secret_key_json(&exported).expect("import");
        assert_eq!(imported.recipient_id(), "alice");
        assert_eq!(imported.public_key(), keypair.public_key());

        let vmk = VaultMasterKey::from_bytes([0x42; 32]);
        let wrapped = wrap_vmk_for_recipient(&vmk, &imported.public_key(), VAULT_ID)
            .expect("wrap imported key");
        let unwrapped = unwrap_vmk_for_recipient(&wrapped, &imported, VAULT_ID)
            .expect("unwrap with imported key");
        assert_eq!(unwrapped.as_bytes(), vmk.as_bytes());

        assert!(HybridKemKeypair::from_secret_key_json("not json").is_err());
        assert!(HybridKemKeypair::from_secret_key_json("{}").is_err());
        let wrong_length = serde_json::json!({
            "recipient_id": "alice",
            "ml_kem_1024_seed_b64": b64_encode(&[0u8; 63]),
            "x25519_secret_b64": b64_encode(&[0u8; 32]),
        });
        assert!(
            HybridKemKeypair::from_secret_key_json(&wrong_length.to_string()).is_err(),
            "wrong seed length must be rejected"
        );
    }

    #[test]
    fn rejects_malformed_recipient_public_material() {
        let vmk = VaultMasterKey::from_bytes([0xcc; 32]);
        let keypair = HybridKemKeypair::generate("alice").expect("keygen");
        let mut public_key = keypair.public_key();

        public_key.x25519_pk_b64 = b64_encode(&[0u8; 31]);
        assert!(wrap_vmk_for_recipient(&vmk, &public_key, VAULT_ID).is_err());

        let mut public_key = keypair.public_key();
        public_key.ml_kem_1024_ek_b64 = b64_encode(&[0u8; 16]);
        assert!(wrap_vmk_for_recipient(&vmk, &public_key, VAULT_ID).is_err());
    }
}
