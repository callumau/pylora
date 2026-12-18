//! Local key-file handling for the headless CLI.
//!
//! Vault key material never lives inside a vault working tree. The CLI reads
//! recipient/signing key files from an explicit path supplied by the operator,
//! rejects malformed or symlinked inputs, keeps the file contents and decoded
//! seeds in zeroizing buffers, and delegates secret keypair parsing to
//! `pylora-vault`.

use std::collections::BTreeMap;
use std::path::Path;

use base64::Engine as _;
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use pylora_vault::VaultRepository;
use pylora_vault::crypto::{
    DOMAIN_VAULT_MANIFEST, HybridKemKeypair, HybridKemPublicKey, HybridSignature,
    HybridSigningKeypair, HybridSigningPublicKey, VaultMasterKey, sign_hybrid,
    unwrap_vmk_for_recipient,
};

/// Secret recipient key material loaded from a local JSON key file.
///
/// Deliberately implements neither `Debug`, `Display`, nor `Serialize`.
pub(crate) struct RecipientSecretKey {
    inner: HybridKemKeypair,
}

impl RecipientSecretKey {
    /// Read and validate one recipient key file.
    pub(crate) fn from_file(path: &Path) -> Result<Self, String> {
        let raw = read_secret_key_file(path)?;
        if let Ok(inner) = HybridKemKeypair::from_secret_key_json(raw.as_str()) {
            return Ok(Self { inner });
        }
        let value = ZeroizingJsonValue(
            serde_json::from_str(raw.as_str())
                .map_err(|error| format!("invalid key file '{}': {error}", path.display()))?,
        );
        let canonical = canonical_recipient_json(&value)
            .map_err(|error| format!("invalid recipient key '{}': {error}", path.display()))?;
        let inner = HybridKemKeypair::from_secret_key_json(canonical.as_str())
            .map_err(|error| format!("invalid recipient key '{}': {error}", path.display()))?;
        Ok(Self { inner })
    }

    fn recipient_id(&self) -> &str {
        self.inner.recipient_id()
    }

    /// Public half derived from the secret key.
    #[allow(dead_code)]
    pub(crate) fn public_key(&self) -> HybridKemPublicKey {
        self.inner.public_key()
    }
}

/// Build canonical `HybridKemKeypair` JSON from legacy field names while
/// keeping intermediate secret material in zeroizing buffers.
fn canonical_recipient_json(value: &Value) -> Result<Zeroizing<String>, String> {
    let recipient_id = find_string_field(value, &["recipient_id", "id", "signer_id"])
        .ok_or_else(|| "missing recipient_id".to_owned())?;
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

    let ml_kem_b64 = Zeroizing::new(b64_encode(&ml_kem_bytes));
    let x25519_b64 = Zeroizing::new(b64_encode(&x25519_bytes));
    let id_json = serde_json::to_string(recipient_id)
        .map_err(|error| format!("cannot encode recipient_id: {error}"))?;
    Ok(Zeroizing::new(format!(
        "{{\"format_version\":1,\"recipient_id\":{id_json},\"ml_kem_1024_seed_b64\":\"{}\",\"x25519_secret_b64\":\"{}\"}}",
        ml_kem_b64.as_str(),
        x25519_b64.as_str()
    )))
}

/// Secret hybrid signing key material loaded from a local JSON key file.
///
/// Deliberately implements neither `Debug`, `Display`, nor `Serialize`.
pub(crate) struct SigningSecretKey {
    inner: HybridSigningKeypair,
}

impl SigningSecretKey {
    /// Read and validate one signing key file.
    ///
    /// Keys written by `HybridSigningKeypair::to_secret_key_json` are delegated
    /// directly to `pylora-vault`. Legacy field names and opaque key blobs are
    /// normalized into canonical JSON using zeroizing buffers first.
    pub(crate) fn from_file(path: &Path, default_key_id: &str) -> Result<Self, String> {
        let raw = read_secret_key_file(path)?;
        if let Ok(inner) = HybridSigningKeypair::from_secret_key_json(raw.as_str()) {
            return Ok(Self { inner });
        }
        let value = ZeroizingJsonValue(
            serde_json::from_str(raw.as_str())
                .map_err(|error| format!("invalid key file '{}': {error}", path.display()))?,
        );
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
            None => {
                return Err(format!(
                    "invalid signing key '{}': missing secret key seed field; refusing to derive a key from non-secret file content",
                    path.display()
                ));
            }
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
            None => {
                return Err(format!(
                    "invalid signing key '{}': missing secret key seed field; refusing to derive a key from non-secret file content",
                    path.display()
                ));
            }
        };

        let ml_dsa_b64 = Zeroizing::new(b64_encode(&ml_dsa_seed[..]));
        let ed25519_b64 = Zeroizing::new(b64_encode(&ed25519_seed[..]));
        let key_id_json = serde_json::to_string(&key_id)
            .map_err(|error| format!("invalid signing key '{}': {error}", path.display()))?;
        let canonical = Zeroizing::new(format!(
            "{{\"format_version\":1,\"key_id\":{key_id_json},\"ml_dsa_87_seed_b64\":\"{}\",\"ed25519_seed_b64\":\"{}\"}}",
            ml_dsa_b64.as_str(),
            ed25519_b64.as_str()
        ));
        let inner = HybridSigningKeypair::from_secret_key_json(canonical.as_str())
            .map_err(|error| format!("invalid signing key '{}': {error}", path.display()))?;
        Ok(Self { inner })
    }

    /// Borrow the hybrid signing keypair for release-manifest signing.
    pub(crate) fn keypair(&self) -> &HybridSigningKeypair {
        &self.inner
    }

    /// Sign the canonical manifest bytes with hybrid ML-DSA-87 + Ed25519.
    pub(crate) fn sign_manifest(
        &self,
        manifest_bytes: &[u8],
    ) -> Result<(HybridSigningPublicKey, HybridSignature), String> {
        let signature = sign_hybrid(&self.inner, DOMAIN_VAULT_MANIFEST, manifest_bytes)
            .map_err(|error| format!("ML-DSA-87 / Ed25519 signing failed: {error}"))?;
        Ok((self.inner.verifying_key(), signature))
    }
}

/// A parsed JSON key document whose string leaves are zeroized on drop.
///
/// The legacy aliases (`serde_json::Value` fallback) may carry secret seed or
/// key material in arbitrary fields, including inside nested arrays/objects.
/// `serde_json::Value` does not zeroize its heap strings itself, so wrap the
/// tree and recursively wipe every string leaf when it goes out of scope.
struct ZeroizingJsonValue(Value);

impl std::ops::Deref for ZeroizingJsonValue {
    type Target = Value;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for ZeroizingJsonValue {
    fn drop(&mut self) {
        fn zeroize_value(value: &mut Value) {
            match value {
                Value::String(text) => text.zeroize(),
                Value::Array(items) => {
                    for item in items {
                        zeroize_value(item);
                    }
                }
                Value::Object(map) => {
                    for nested in map.values_mut() {
                        zeroize_value(nested);
                    }
                }
                Value::Null | Value::Bool(_) | Value::Number(_) => {}
            }
        }
        zeroize_value(&mut self.0);
    }
}

fn read_key_file(path: &Path) -> Result<Zeroizing<String>, String> {
    read_key_file_checked(path, false)
}

fn read_secret_key_file(path: &Path) -> Result<Zeroizing<String>, String> {
    read_key_file_checked(path, true)
}

fn read_key_file_checked(
    path: &Path,
    require_owner_only: bool,
) -> Result<Zeroizing<String>, String> {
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
    if require_owner_only {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(format!(
                    "refusing secret key file '{}' with group/world permissions; chmod 600 required",
                    path.display()
                ));
            }
        }
    }
    let contents = std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read key file '{}': {error}", path.display()))?;
    Ok(Zeroizing::new(contents))
}

/// Read a public KEM recipient key JSON file and fill in `recipient_id` when
/// the file omits it.
pub(crate) fn parse_recipient_public_key(
    path: &Path,
    recipient_id: &str,
) -> Result<HybridKemPublicKey, String> {
    let raw = read_key_file(path)?;
    let value: Value = serde_json::from_str(raw.as_str())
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
    let mut last_error: Option<String> = None;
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
    unwrap_vmk_for_recipient(wrapped, &key.inner, repository.manifest().vault_id)
        .map_err(|error| format!("recipient key authentication failed: {error}"))
}

fn b64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn decode_material_value(value: &Value, expected_len: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let bytes = match value {
        Value::String(raw) => decode_key_material(raw, expected_len)?,
        Value::Array(items) => {
            let mut decoded = Zeroizing::new(Vec::with_capacity(items.len()));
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

fn decode_fixed<const N: usize>(value: &Value) -> Result<Zeroizing<[u8; N]>, String> {
    let bytes = decode_material_value(value, N)?;
    let array: [u8; N] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("expected {N} bytes"))?;
    Ok(Zeroizing::new(array))
}

fn decode_key_material(raw: &str, expected_len: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("key material is empty".to_owned());
    }
    let cleaned: Zeroizing<String> =
        Zeroizing::new(trimmed.chars().filter(|ch| !ch.is_whitespace()).collect());
    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(cleaned.as_bytes()) {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() == expected_len {
            return Ok(bytes);
        }
    }
    if let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(cleaned.as_bytes()) {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() == expected_len {
            return Ok(bytes);
        }
    }
    if cleaned.len() == expected_len * 2 && cleaned.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let bytes = decode_hex(&cleaned)?;
        if bytes.len() == expected_len {
            return Ok(bytes);
        }
    }
    Err(format!(
        "must encode exactly {expected_len} bytes as base64 or hex"
    ))
}

fn decode_hex(hex: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("odd-length hex string".to_owned());
    }
    let mut decoded = Zeroizing::new(Vec::with_capacity(bytes.len() / 2));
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

fn material_string(value: &Value) -> Result<String, String> {
    match value {
        Value::String(raw) => Ok(raw.clone()),
        _ => Err("public key material must be a base64 string".to_owned()),
    }
}

fn find_string_field<'a>(value: &'a Value, names: &[&str]) -> Option<&'a str> {
    let names: BTreeMap<String, ()> = names.iter().map(|name| ((*name).to_owned(), ())).collect();
    find_field_value(value, &|key| names.contains_key(key)).and_then(Value::as_str)
}

fn find_material_field<'a>(value: &'a Value, names: &[&str]) -> Option<&'a Value> {
    let names: BTreeMap<String, ()> = names.iter().map(|name| ((*name).to_owned(), ())).collect();
    find_field_value(value, &|key| names.contains_key(key))
}

fn find_matching_field<'a>(
    value: &'a Value,
    predicate: &impl Fn(&str) -> bool,
) -> Option<&'a Value> {
    find_field_value(value, predicate)
}

fn find_field_value<'a>(value: &'a Value, predicate: &dyn Fn(&str) -> bool) -> Option<&'a Value> {
    match value {
        Value::Object(map) => {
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
        Value::Array(items) => items
            .iter()
            .find_map(|item| find_field_value(item, predicate)),
        _ => None,
    }
}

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

    fn write_secret_file(path: &Path, contents: &str) {
        std::fs::write(path, contents).expect("write secret key file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod secret key file");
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
        write_secret_file(&path, &json.to_string());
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
        write_secret_file(
            &key_path,
            &serde_json::json!({
                "key_id": "alice",
                "ml_dsa_87_seed_b64": b64_encode(&ml_dsa_seed[..]),
                "ed25519_seed_b64": b64_encode(&ed25519_seed[..]),
            })
            .to_string(),
        );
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
            ManifestSignatureStatus::VerifiedUnpinned { signer_id, .. } if signer_id == "alice"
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
        write_secret_file(&malformed, "{");
        let error = RecipientSecretKey::from_file(&malformed)
            .err()
            .expect("malformed rejected");
        assert!(error.contains("invalid key file"), "{error}");
    }
    #[test]
    fn signing_key_file_rejects_empty_and_public_key_json() {
        let dir = TempDir::new("reject-public");
        let empty = dir.0.join("empty.json");
        write_secret_file(&empty, "{}");
        let error = SigningSecretKey::from_file(&empty, "alice")
            .err()
            .expect("empty signing key JSON rejected");
        assert!(error.contains("missing secret key seed field"), "{error}");

        let keypair = HybridSigningKeypair::generate("alice").expect("generate signing key");
        let public_json =
            pylora_vault::to_canonical_json(&keypair.verifying_key()).expect("public json");
        let public = dir.0.join("public.json");
        write_secret_file(&public, &public_json);
        let error = SigningSecretKey::from_file(&public, "alice")
            .err()
            .expect("public key JSON rejected");
        assert!(error.contains("missing secret key seed field"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn secret_key_files_reject_group_or_world_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("permissions");
        let key_path = recipient_key_file(&dir, "alice", 5);
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let error = RecipientSecretKey::from_file(&key_path)
            .err()
            .expect("world-readable key rejected");
        assert!(error.contains("chmod 600"), "{error}");
    }
}
