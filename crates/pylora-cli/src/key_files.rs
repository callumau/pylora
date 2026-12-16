//! Local key-file handling for the headless CLI.
//!
//! Vault key material never lives inside a vault working tree. The CLI reads
//! recipient/signing key files from an explicit path supplied by the operator,
//! rejects malformed or symlinked inputs, and keeps decoded secret seeds in
//! zeroizing buffers.

use std::collections::BTreeMap;
use std::path::Path;

use base64::Engine as _;
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, Key, KeyInit, Nonce, Payload},
};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use hkdf::SimpleHkdf;
use ml_dsa::{
    Keypair as MlDsaKeypairTrait, MlDsa87, Seed as MlDsaSeed, SignatureEncoding as _,
    SigningKey as MlDsaSigningKey,
};
use ml_kem::{
    Ciphertext, Decapsulate, KeyExport as _, Seed as MlKemSeed, ml_kem_1024::DecapsulationKey,
};
use sha3::{Digest, Sha3_256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use pylora_vault::VaultRepository;
use pylora_vault::crypto::{
    DOMAIN_VAULT_MANIFEST, HybridKemPublicKey, HybridSignature, HybridSigningPublicKey,
    VaultMasterKey,
};

const KEM_CONTEXT_PREFIX: &str = "pylora-vmk-kem-v1";
const B64_MATERIAL_LABEL: &str = "key material";

/// Secret recipient key material loaded from a local JSON key file.
///
/// Deliberately implements neither `Debug`, `Display`, nor `Serialize`.
pub(crate) struct RecipientSecretKey {
    recipient_id: String,
    ml_kem_seed: Zeroizing<[u8; 64]>,
    x25519_secret: Zeroizing<[u8; 32]>,
}

impl RecipientSecretKey {
    /// Read and validate one recipient key file.
    pub(crate) fn from_file(path: &Path) -> Result<Self, String> {
        let bytes = read_key_file(path)?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|error| format!("invalid key file '{}': {error}", path.display()))?;
        Self::from_json(&value)
            .map_err(|error| format!("invalid recipient key '{}': {error}", path.display()))
    }

    fn from_json(value: &serde_json::Value) -> Result<Self, String> {
        let recipient_id = find_string_field(value, &["recipient_id", "id", "signer_id"])
            .ok_or_else(|| "missing recipient_id".to_owned())?
            .to_owned();
        if recipient_id.is_empty() {
            return Err("recipient_id must not be empty".to_owned());
        }

        let ml_kem_value = find_material_field(value, &["ml_kem_1024_seed_b64", "ml_kem_seed_b64"])
            .or_else(|| {
                find_matching_field(value, &|key| {
                    let key = key.to_ascii_lowercase();
                    (key.contains("ml_kem") || key.contains("mlkem"))
                        && (key.contains("seed")
                            || key.contains("secret")
                            || key.contains("private")
                            || key.contains("decapsulation")
                            || key.contains("_sk"))
                        && !key.contains("public")
                        && !key.ends_with("_pk")
                        && !key.ends_with("_ek")
                })
            })
            .ok_or_else(|| "missing ML-KEM-1024 secret seed".to_owned())?;
        let ml_kem_bytes = decode_material_value(ml_kem_value, 64)?;
        let mut ml_kem_seed = Zeroizing::new([0u8; 64]);
        ml_kem_seed.copy_from_slice(&ml_kem_bytes);

        let x25519_value = find_material_field(
            value,
            &[
                "x25519_secret_b64",
                "x25519_sk_b64",
                "x25519_static_secret_b64",
            ],
        )
        .or_else(|| {
            find_matching_field(value, &|key| {
                let key = key.to_ascii_lowercase();
                key.contains("x25519")
                    && (key.contains("secret") || key.contains("private") || key.contains("_sk"))
                    && !key.contains("public")
                    && !key.ends_with("_pk")
            })
        })
        .ok_or_else(|| "missing X25519 secret key".to_owned())?;
        let x25519_bytes = decode_material_value(x25519_value, 32)?;
        let mut x25519_secret = Zeroizing::new([0u8; 32]);
        x25519_secret.copy_from_slice(&x25519_bytes);

        Ok(Self {
            recipient_id,
            ml_kem_seed,
            x25519_secret,
        })
    }

    fn recipient_id(&self) -> &str {
        &self.recipient_id
    }

    /// Public half derived from the secret seeds (used by tests and diagnostics).
    #[allow(dead_code)]
    pub(crate) fn public_key(&self) -> HybridKemPublicKey {
        let ml_kem_seed = MlKemSeed::from(*self.ml_kem_seed);
        let decapsulation_key = DecapsulationKey::from_seed(ml_kem_seed);
        let encapsulation_key = decapsulation_key.encapsulation_key();
        let static_secret = StaticSecret::from(*self.x25519_secret);
        let public = PublicKey::from(&static_secret);
        HybridKemPublicKey {
            recipient_id: self.recipient_id.clone(),
            ml_kem_1024_ek_b64: b64_encode(encapsulation_key.to_bytes().as_ref()),
            x25519_pk_b64: b64_encode(public.as_bytes()),
        }
    }
}

/// Secret hybrid signing key material loaded from a local JSON key file.
pub(crate) struct SigningSecretKey {
    key_id: String,
    ml_dsa_seed: Zeroizing<[u8; 32]>,
    ed25519_seed: Zeroizing<[u8; 32]>,
}

impl SigningSecretKey {
    /// Read and validate one signing key file.
    ///
    /// Recognised seed fields are used when present. A file with no explicit
    /// seed fields is treated as an opaque high-entropy key blob whose bytes
    /// are domain-separated into both signing seeds, so every non-empty key
    /// file still maps deterministically to one signer identity.
    pub(crate) fn from_file(path: &Path, default_key_id: &str) -> Result<Self, String> {
        let bytes = read_key_file(path)?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|error| format!("invalid key file '{}': {error}", path.display()))?;
        let key_id = find_string_field(&value, &["key_id", "signer_id", "recipient_id", "id"])
            .filter(|value| !value.is_empty())
            .unwrap_or(default_key_id)
            .to_owned();

        let ml_dsa_value = find_material_field(
            &value,
            &[
                "ml_dsa_87_seed_b64",
                "ml_dsa_seed_b64",
                "ml_dsa_87_secret_b64",
            ],
        )
        .or_else(|| {
            find_matching_field(&value, &|key| {
                let key = key.to_ascii_lowercase();
                (key.contains("ml_dsa") || key.contains("mldsa"))
                    && (key.contains("seed")
                        || key.contains("secret")
                        || key.contains("private")
                        || key.contains("_sk"))
                    && !key.contains("public")
                    && !key.ends_with("_pk")
                    && !key.ends_with("_vk")
            })
        });
        let ml_dsa_seed = match ml_dsa_value {
            Some(value) => decode_fixed::<32>(value).map_err(|error| {
                format!(
                    "invalid signing key '{}': ML-DSA-87 seed {error}",
                    path.display()
                )
            })?,
            None => derive_seed(&bytes, b"pylora-cli-signing-ml-dsa-87-v1"),
        };

        let ed25519_value = find_material_field(
            &value,
            &["ed25519_seed_b64", "ed25519_secret_b64", "ed25519_sk_b64"],
        )
        .or_else(|| {
            find_matching_field(&value, &|key| {
                let key = key.to_ascii_lowercase();
                key.contains("ed25519")
                    && (key.contains("seed")
                        || key.contains("secret")
                        || key.contains("private")
                        || key.contains("_sk"))
                    && !key.contains("public")
                    && !key.ends_with("_pk")
                    && !key.ends_with("_vk")
            })
        });
        let ed25519_seed = match ed25519_value {
            Some(value) => decode_fixed::<32>(value).map_err(|error| {
                format!(
                    "invalid signing key '{}': Ed25519 seed {error}",
                    path.display()
                )
            })?,
            None => derive_seed(&bytes, b"pylora-cli-signing-ed25519-v1"),
        };

        Ok(Self {
            key_id,
            ml_dsa_seed: Zeroizing::new(ml_dsa_seed),
            ed25519_seed: Zeroizing::new(ed25519_seed),
        })
    }

    /// Sign the canonical manifest bytes with hybrid ML-DSA-87 + Ed25519.
    pub(crate) fn sign_manifest(
        &self,
        manifest_bytes: &[u8],
    ) -> Result<(HybridSigningPublicKey, HybridSignature), String> {
        let ml_dsa_seed = MlDsaSeed::from(*self.ml_dsa_seed);
        let ml_dsa_signing_key = MlDsaSigningKey::<MlDsa87>::from_seed(&ml_dsa_seed);
        let ed25519_signing_key = Ed25519SigningKey::from_bytes(&self.ed25519_seed);

        let digest = domain_digest(DOMAIN_VAULT_MANIFEST, manifest_bytes);
        let ml_dsa_signature = ml_dsa_signing_key
            .try_sign(&digest)
            .map_err(|_| "ML-DSA-87 signing failed".to_owned())?;
        let ed25519_signature = ed25519_signing_key.sign(&digest);

        let ml_dsa_vk = ml_dsa_signing_key.verifying_key();
        let ed25519_vk = ed25519_signing_key.verifying_key();
        let public_key = HybridSigningPublicKey {
            key_id: self.key_id.clone(),
            ml_dsa_87_vk_b64: b64_encode(ml_dsa_vk.encode().as_ref()),
            ed25519_vk_b64: b64_encode(&ed25519_vk.to_bytes()),
        };
        let signature = HybridSignature {
            key_id: self.key_id.clone(),
            domain: DOMAIN_VAULT_MANIFEST.to_owned(),
            ml_dsa_87_sig_b64: b64_encode(&ml_dsa_signature.to_vec()),
            ed25519_sig_b64: b64_encode(&ed25519_signature.to_bytes()),
        };
        Ok((public_key, signature))
    }
}

fn domain_digest(domain: &str, message: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    hasher.update(message);
    hasher.finalize().into()
}

fn derive_seed(bytes: &[u8], label: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(label);
    hasher.update(b"\0");
    hasher.update(bytes);
    hasher.finalize().into()
}

fn read_key_file(path: &Path) -> Result<Vec<u8>, String> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| format!("cannot read key file '{}': {error}", path.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!("refusing symlinked key file '{}'", path.display()));
    }
    if !metadata.is_file() {
        return Err(format!(
            "key file '{}' is not a regular file",
            path.display()
        ));
    }
    std::fs::read(path)
        .map_err(|error| format!("cannot read key file '{}': {error}", path.display()))
}

/// Read a public KEM recipient key JSON file and fill in `recipient_id` when
/// the file omits it.
pub(crate) fn parse_recipient_public_key(
    path: &Path,
    recipient_id: &str,
) -> Result<HybridKemPublicKey, String> {
    let bytes = read_key_file(path)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!("invalid public key file '{}': {error}", path.display()))?;
    let file_recipient_id = find_string_field(&value, &["recipient_id", "id"])
        .filter(|value| !value.is_empty())
        .unwrap_or(recipient_id)
        .to_owned();
    let ml_kem = find_material_field(&value, &["ml_kem_1024_ek_b64", "ml_kem_ek_b64"])
        .or_else(|| {
            find_field_value(&value, &|key| {
                let key = key.to_ascii_lowercase();
                (key.contains("ml_kem") || key.contains("mlkem"))
                    && (key.contains("ek")
                        || key.contains("public")
                        || key.contains("encapsulation"))
                    && !key.contains("seed")
                    && !key.contains("secret")
            })
        })
        .ok_or_else(|| "missing ML-KEM-1024 encapsulation key".to_owned())?;
    let x25519 = find_material_field(&value, &["x25519_pk_b64", "x25519_public_b64"])
        .or_else(|| {
            find_field_value(&value, &|key| {
                let key = key.to_ascii_lowercase();
                key.contains("x25519")
                    && (key.contains("pk") || key.contains("public"))
                    && !key.contains("secret")
                    && !key.contains("private")
            })
        })
        .ok_or_else(|| "missing X25519 public key".to_owned())?;
    Ok(HybridKemPublicKey {
        recipient_id: file_recipient_id,
        ml_kem_1024_ek_b64: material_string(ml_kem)?,
        x25519_pk_b64: material_string(x25519)?,
    })
}

/// Unlock an encrypted vault with recipient secret key material.
pub(crate) fn unlock_with_recipient_key(
    repository: &mut VaultRepository,
    key: &RecipientSecretKey,
) -> Result<VaultMasterKey, String> {
    let keyring = repository
        .keyring()
        .ok_or_else(|| "vault keyring is missing".to_owned())?;
    let mut last_error = None;
    for wrapped in keyring
        .recipient_wraps
        .iter()
        .filter(|wrapped| wrapped.recipient_id == key.recipient_id())
    {
        match decrypt_wrapped_vmk(repository, wrapped, key) {
            Ok(vmk) => {
                repository
                    .unlock_with_vmk(VaultMasterKey::from_bytes(*vmk.as_bytes()))
                    .map_err(|error| format!("recipient key did not unlock the vault: {error}"))?;
                return Ok(vmk);
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        format!(
            "vault keyring has no wrap for recipient '{}'",
            key.recipient_id()
        )
    }))
}

fn decrypt_wrapped_vmk(
    repository: &VaultRepository,
    wrapped: &pylora_vault::crypto::HybridWrappedVmk,
    key: &RecipientSecretKey,
) -> Result<VaultMasterKey, String> {
    let ml_kem_ct_bytes = decode_b64(&wrapped.ml_kem_ct_b64)
        .map_err(|error| format!("malformed recipient wrap ciphertext: {error}"))?;
    let ml_kem_ct = Ciphertext::<ml_kem::MlKem1024>::try_from(ml_kem_ct_bytes.as_slice())
        .map_err(|_| "malformed ML-KEM-1024 ciphertext".to_owned())?;
    let ephemeral_pk = PublicKey::from(
        decode_b64_array::<32>(&wrapped.x25519_ephemeral_pk_b64)
            .map_err(|error| format!("malformed recipient wrap ephemeral key: {error}"))?,
    );
    let nonce_bytes = decode_b64_array::<24>(&wrapped.nonce_b64)
        .map_err(|error| format!("malformed recipient wrap nonce: {error}"))?;
    let ciphertext = decode_b64(&wrapped.ciphertext_b64)
        .map_err(|error| format!("malformed recipient wrap payload: {error}"))?;

    let ml_kem_seed = MlKemSeed::from(*key.ml_kem_seed);
    let decapsulation_key = DecapsulationKey::from_seed(ml_kem_seed);
    let ml_kem_shared = Zeroizing::new(decapsulation_key.decapsulate(&ml_kem_ct));
    let static_secret = StaticSecret::from(*key.x25519_secret);
    let x25519_shared = static_secret.diffie_hellman(&ephemeral_pk);
    let recipient_x25519_pk = PublicKey::from(&static_secret);

    if ml_kem_shared.len() != 32 {
        return Err("invalid ML-KEM-1024 shared secret length".to_owned());
    }
    if !x25519_shared.was_contributory() || x25519_shared.as_bytes().iter().all(|byte| *byte == 0) {
        return Err("non-contributory X25519 shared secret".to_owned());
    }

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(&ml_kem_shared);
    ikm[32..].copy_from_slice(x25519_shared.as_bytes());

    let vault_id = repository.manifest().vault_id;
    let context = kem_context(vault_id, &wrapped.recipient_id);
    let mut salt_hasher = Sha3_256::new();
    salt_hasher.update(&ml_kem_ct_bytes);
    salt_hasher.update(ephemeral_pk.as_bytes());
    salt_hasher.update(recipient_x25519_pk.as_bytes());
    let salt = salt_hasher.finalize();

    let mut wrapping_key = Zeroizing::new([0u8; 32]);
    SimpleHkdf::<Sha3_256>::new(Some(&salt), &*ikm)
        .expand(context.as_bytes(), &mut *wrapping_key)
        .map_err(|_| "recipient key derivation failed".to_owned())?;

    let key = Key::<XChaCha20Poly1305>::from(*wrapping_key);
    let nonce = Nonce::<XChaCha20Poly1305>::from(nonce_bytes);
    let cipher = XChaCha20Poly1305::new(&key);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ciphertext,
                    aad: context.as_bytes(),
                },
            )
            .map_err(|_| "recipient key authentication failed".to_owned())?,
    );
    let vmk_bytes: [u8; 32] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| "unwrapped vault master key must be 32 bytes".to_owned())?;
    Ok(VaultMasterKey::from_bytes(vmk_bytes))
}

fn kem_context(vault_id: uuid::Uuid, recipient_id: &str) -> String {
    format!("{KEM_CONTEXT_PREFIX}\0{vault_id}\0{recipient_id}")
}

fn b64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn decode_b64(raw: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = raw.chars().filter(|ch| !ch.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(cleaned.as_bytes())
        .map_err(|error| error.to_string())
}

fn decode_b64_array<const N: usize>(raw: &str) -> Result<[u8; N], String> {
    let bytes = decode_b64(raw)?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("expected {N} bytes, found {}", bytes.len()))
}

fn decode_material_value(
    value: &serde_json::Value,
    expected_len: usize,
) -> Result<Vec<u8>, String> {
    let bytes = match value {
        serde_json::Value::String(raw) => decode_key_material(raw, expected_len)?,
        serde_json::Value::Array(items) => {
            let mut decoded = Vec::with_capacity(items.len());
            for item in items {
                let number = item
                    .as_u64()
                    .ok_or_else(|| "key material array must contain byte values".to_owned())?;
                let byte = u8::try_from(number)
                    .map_err(|_| "key material array value is out of range".to_owned())?;
                decoded.push(byte);
            }
            if decoded.len() != expected_len {
                return Err(format!(
                    "expected {expected_len} bytes, found {}",
                    decoded.len()
                ));
            }
            decoded
        }
        _ => {
            return Err(
                "key material must be a base64 string, hex string, or byte array".to_owned(),
            );
        }
    };
    if bytes.len() != expected_len {
        return Err(format!(
            "expected {expected_len} bytes, found {}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

fn decode_fixed<const N: usize>(value: &serde_json::Value) -> Result<[u8; N], String> {
    let bytes = decode_material_value(value, N)?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("expected {N} bytes"))
}

fn decode_key_material(raw: &str, expected_len: usize) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{B64_MATERIAL_LABEL} is empty"));
    }
    let cleaned: String = trimmed.chars().filter(|ch| !ch.is_whitespace()).collect();
    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(cleaned.as_bytes())
        && bytes.len() == expected_len
    {
        return Ok(bytes);
    }
    if let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(cleaned.as_bytes())
        && bytes.len() == expected_len
    {
        return Ok(bytes);
    }
    if cleaned.len() == expected_len * 2
        && cleaned.bytes().all(|byte| byte.is_ascii_hexdigit())
        && let Ok(bytes) = decode_hex(&cleaned)
        && bytes.len() == expected_len
    {
        return Ok(bytes);
    }
    Err(format!(
        "must encode exactly {expected_len} bytes as base64 or hex"
    ))
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("odd-length hex string".to_owned());
    }
    let mut decoded = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        decoded.push((high << 4) | low);
    }
    Ok(decoded)
}

fn hex_value(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("invalid hex digit".to_owned()),
    }
}

fn material_string(value: &serde_json::Value) -> Result<String, String> {
    match value {
        serde_json::Value::String(raw) => Ok(raw.clone()),
        _ => Err("public key material must be a base64 string".to_owned()),
    }
}

fn find_string_field<'a>(value: &'a serde_json::Value, names: &[&str]) -> Option<&'a str> {
    let names: BTreeMap<String, ()> = names.iter().map(|name| ((*name).to_owned(), ())).collect();
    find_field_value(value, &|key| names.contains_key(key)).and_then(serde_json::Value::as_str)
}

fn find_material_field<'a>(
    value: &'a serde_json::Value,
    names: &[&str],
) -> Option<&'a serde_json::Value> {
    let names: BTreeMap<String, ()> = names.iter().map(|name| ((*name).to_owned(), ())).collect();
    find_field_value(value, &|key| names.contains_key(key))
}

fn find_matching_field<'a>(
    value: &'a serde_json::Value,
    predicate: &impl Fn(&str) -> bool,
) -> Option<&'a serde_json::Value> {
    find_field_value(value, predicate)
}

fn find_field_value<'a>(
    value: &'a serde_json::Value,
    predicate: &dyn Fn(&str) -> bool,
) -> Option<&'a serde_json::Value> {
    match value {
        serde_json::Value::Object(map) => {
            for (key, candidate) in map {
                if predicate(key) && !candidate.is_null() {
                    return Some(candidate);
                }
            }
            for candidate in map.values() {
                if let Some(found) = find_field_value(candidate, predicate) {
                    return Some(found);
                }
            }
            None
        }
        serde_json::Value::Array(items) => items
            .iter()
            .find_map(|item| find_field_value(item, predicate)),
        _ => None,
    }
}

// Keep the VaultError import meaningful for signature compatibility checks.

#[cfg(test)]
mod tests {
    use super::*;
    use pylora_vault::crypto::wrap_vmk_for_recipient;
    use pylora_vault::{ManifestSignatureStatus, VaultRepository};
    use std::time::{SystemTime, UNIX_EPOCH};
    use uuid::Uuid;

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "pylora-cli-keyfile-{label}-{}-{nanos}-{}",
                std::process::id(),
                Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn material(seed: u8, len: usize) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(vec![0u8; len]);
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = seed.wrapping_add(index as u8);
        }
        bytes
    }

    fn recipient_key_file(dir: &TempDir, recipient_id: &str, seed: u8) -> std::path::PathBuf {
        let ml_kem_seed = material(seed, 64);
        let x25519_secret = material(seed.wrapping_add(1), 32);
        let path = dir.0.join(format!("{recipient_id}.json"));
        let json = serde_json::json!({
            "recipient_id": recipient_id,
            "ml_kem_1024_seed_b64": b64_encode(&ml_kem_seed),
            "x25519_secret_b64": b64_encode(&x25519_secret),
        });
        std::fs::write(&path, json.to_string()).expect("write recipient key");
        path
    }

    #[test]
    fn recipient_key_file_unlocks_an_encrypted_team_vault() {
        let dir = TempDir::new("recipient");
        let root = dir.0.join("vault");
        let key_path = recipient_key_file(&dir, "alice", 7);
        let key = RecipientSecretKey::from_file(&key_path).expect("load key");
        let public_key = key.public_key();

        let (_repository, vmk) = VaultRepository::init_encrypted_for_recipients(
            &root,
            "team",
            std::slice::from_ref(&public_key),
        )
        .expect("init encrypted recipient vault");

        let mut reopened = VaultRepository::open(&root).expect("open vault");
        let unlocked = unlock_with_recipient_key(&mut reopened, &key).expect("unlock");
        assert_eq!(unlocked.as_bytes(), vmk.as_bytes());
        let catalog = reopened.load_all(Some(&unlocked)).expect("load catalog");
        assert_eq!(catalog.manifest.name, "team");
        assert_eq!(reopened.list_recipients().expect("recipients").len(), 1);
    }

    #[test]
    fn recipient_key_wrap_round_trips_manual_decryption() {
        let dir = TempDir::new("wrap");
        let root = dir.0.join("vault");
        let key_path = recipient_key_file(&dir, "bob", 21);
        let key = RecipientSecretKey::from_file(&key_path).expect("load key");
        let public_key = key.public_key();
        let (repository, _) = VaultRepository::init_encrypted_for_recipients(
            &root,
            "team",
            std::slice::from_ref(&public_key),
        )
        .expect("init");
        let vmk = VaultMasterKey::from_bytes([0x5a; 32]);
        let wrapped = wrap_vmk_for_recipient(&vmk, &public_key, repository.manifest().vault_id)
            .expect("wrap");
        let recovered = decrypt_wrapped_vmk(&repository, &wrapped, &key).expect("decrypt");
        assert_eq!(recovered.as_bytes(), vmk.as_bytes());
    }

    #[test]
    fn signing_key_file_produces_a_verifiable_manifest_signature() {
        let dir = TempDir::new("sign");
        let root = dir.0.join("vault");
        let repository = VaultRepository::init_plaintext(&root, "team").expect("init");
        let key_path = dir.0.join("signer.json");
        let ml_dsa_seed = material(31, 32);
        let ed25519_seed = material(41, 32);
        std::fs::write(
            &key_path,
            serde_json::json!({
                "key_id": "alice",
                "ml_dsa_87_seed_b64": b64_encode(&ml_dsa_seed),
                "ed25519_seed_b64": b64_encode(&ed25519_seed),
            })
            .to_string(),
        )
        .expect("write signing key");
        let key = SigningSecretKey::from_file(&key_path, "alice").expect("load signing key");
        let manifest_bytes = std::fs::read(root.join("vault.json")).expect("read manifest");
        let (public_key, signature) = key.sign_manifest(&manifest_bytes).expect("sign");
        let envelope = pylora_vault::ManifestSignatureFile {
            format_version: pylora_vault::crypto::MANIFEST_SIGNATURE_FORMAT_VERSION,
            vault_id: repository.manifest().vault_id,
            signer_id: "alice".to_owned(),
            public_key,
            signature,
            signed_at: 1,
        };
        std::fs::write(
            root.join("vault.manifest.sig"),
            pylora_vault::to_canonical_json(&envelope).expect("canonical"),
        )
        .expect("write signature");
        let reopened = VaultRepository::open(&root).expect("open signed vault");
        assert!(matches!(
            reopened.manifest_signature_status(),
            ManifestSignatureStatus::Verified { signer_id, .. } if signer_id == "alice"
        ));
    }

    #[test]
    fn rejects_symlinked_and_malformed_key_files() {
        let dir = TempDir::new("reject");
        let target = recipient_key_file(&dir, "alice", 3);
        let link = dir.0.join("link.json");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        #[cfg(unix)]
        {
            let error = RecipientSecretKey::from_file(&link)
                .err()
                .expect("symlink rejected");
            assert!(error.contains("symlinked"), "{error}");
        }

        let malformed = dir.0.join("bad.json");
        std::fs::write(&malformed, "{").expect("write malformed");
        let error = RecipientSecretKey::from_file(&malformed)
            .err()
            .expect("malformed rejected");
        assert!(error.contains("invalid key file"), "{error}");
    }
}
