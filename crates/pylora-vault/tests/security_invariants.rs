//! Zero-leakage security invariant proofs for encrypted vaults.
//!
//! These tests attack the on-disk format rather than the happy path: they walk
//! every raw byte the vault writes, verify that fresh nonces make identical
//! entities produce distinct ciphertexts, prove that a single flipped bit or a
//! renamed file breaks AEAD authentication, and prove that a wrong password can
//! never reveal vault contents. They also pin the rule that secret-bearing
//! types never implement `Debug`.

#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use secrecy::SecretString;
use uuid::Uuid;

use pylora_core::{ConnectionEntry, FolderEntry, ProtocolKind, SecretRef};
use pylora_vault::crypto::{
    Argon2Params, EncryptedFileEnvelope, HybridKemKeypair, HybridSigningKeypair, VaultMasterKey,
    wrap_vmk_with_password,
};
use pylora_vault::{VaultError, VaultRepository, to_canonical_json};

/// Distinctive plaintext markers that must never survive encryption.
const CANARY_NAME: &str = "canary-prod-db-01";
const CANARY_HOST: &str = "10.254.99.42";
const CANARY_USERNAME: &str = "alice-ops-canary";
const CANARY_FOLDER: &str = "canary-secret-folder";
const CANARY_SECRET_REF: &str = "op://CanaryVault/prod-db/password";
const CANARY_PASSWORD: &str = "canary-vault-password-9f3a";

const CANARIES: [&str; 5] = [
    CANARY_NAME,
    CANARY_HOST,
    CANARY_USERNAME,
    CANARY_FOLDER,
    CANARY_SECRET_REF,
];

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Minimal RAII temporary directory (no extra crates).
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "pylora-sec-{label}-{}-{nanos}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Vault password carrying its own canary, so a leaked password is caught too.
fn vault_password() -> SecretString {
    SecretString::from(CANARY_PASSWORD.to_owned())
}

/// Connection whose every metadata field is a searchable canary.
fn canary_connection(id: Uuid, folder_id: Uuid) -> ConnectionEntry {
    ConnectionEntry {
        id,
        name: CANARY_NAME.to_owned(),
        folder_id: Some(folder_id),
        protocol: ProtocolKind::Ssh,
        host: CANARY_HOST.to_owned(),
        port: Some(5432),
        username: Some(CANARY_USERNAME.to_owned()),
        secret_ref: Some(SecretRef::OnePassword(
            "CanaryVault/prod-db/password".to_owned(),
        )),
        jump_host: None,
        identity_file: None,
        auth_method: None,
        identity_id: None,
        tags: vec!["canary-tag".to_owned()],
        logging_enabled: true,
        serial: None,
        rdp_client: None,
        proxy_command: None,
        init_script: None,
        custom_command: None,
        command_signature: None,
        extra: BTreeMap::new(),
    }
}

/// Folder whose name is a searchable canary.
fn canary_folder(id: Uuid) -> FolderEntry {
    FolderEntry {
        id,
        name: CANARY_FOLDER.to_owned(),
        parent_id: None,
        sort_order: 0,
        defaults: BTreeMap::from([("user".to_owned(), CANARY_USERNAME.to_owned())]),
    }
}

/// Recursively collect every regular file below `dir`.
fn collect_files(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read vault directory") {
        let path = entry.expect("read vault entry").path();
        if path.is_dir() {
            collect_files(&path, files);
        } else {
            files.push(path);
        }
    }
}

/// Assert that no raw byte of any file below `root` contains a canary.
///
/// Byte-window matching (not UTF-8 decoding) is used so binary or partially
/// encoded leaks cannot hide behind invalid UTF-8.
fn assert_no_plaintext_leaks(root: &Path, vault_password: &SecretString) {
    let mut needles: Vec<&str> = CANARIES.to_vec();
    needles.push(secrecy::ExposeSecret::expose_secret(vault_password));

    let mut files = Vec::new();
    collect_files(root, &mut files);
    assert!(
        files
            .iter()
            .any(|path| path.extension().is_some_and(|ext| ext == "enc")),
        "vault must contain sealed entity files: {files:?}"
    );

    for path in files {
        let bytes = fs::read(&path).expect("read vault file");
        let name = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        for needle in &needles {
            assert!(
                !bytes
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes()),
                "plaintext {needle:?} leaked into {name}"
            );
        }
    }
}

/// Assert that a vault upgraded in place keeps no plaintext entity files.
fn assert_no_plaintext_entity_files(root: &Path) {
    for dir in ["folders", "connections"] {
        let mut files = Vec::new();
        collect_files(&root.join(dir), &mut files);
        for path in files {
            assert_eq!(
                path.extension().and_then(|ext| ext.to_str()),
                Some("enc"),
                "plaintext entity file survived encryption: {}",
                path.display()
            );
        }
    }
}

#[test]
fn encrypted_vault_leaks_zero_plaintext_metadata_on_disk() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("leak-free");

    // Case 1: a vault created encrypted from the start.
    let direct_root = temp.path().join("created-encrypted");
    let folder_id = Uuid::from_u128(0xc0_0001);
    let (direct, vmk) = VaultRepository::init_encrypted_password(
        &direct_root,
        "Team (encrypted at creation)",
        &vault_password(),
        Argon2Params::default(),
    )?;
    let folder = canary_folder(folder_id);
    let connection = canary_connection(Uuid::from_u128(0xc0_0002), folder_id);
    direct.save_folder(&folder, Some(&vmk))?;
    direct.save_connection(&connection, Some(&vmk))?;
    assert_no_plaintext_leaks(&direct_root, &vault_password());

    // Case 2: a plaintext vault upgraded in place with enable_password_encryption.
    let upgraded_root = temp.path().join("upgraded-in-place");
    let mut upgraded = VaultRepository::init_plaintext(&upgraded_root, "Team (upgraded)")?;
    let upgraded_folder = canary_folder(Uuid::from_u128(0xc0_0003));
    let upgraded_connection = canary_connection(Uuid::from_u128(0xc0_0004), upgraded_folder.id);
    upgraded.save_folder(&upgraded_folder, None)?;
    upgraded.save_connection(&upgraded_connection, None)?;

    // Precondition: the plaintext stage really did write the canaries.
    let plaintext_connection = fs::read_to_string(
        upgraded_root.join(format!("connections/{}.json", upgraded_connection.id)),
    )?;
    assert!(plaintext_connection.contains(CANARY_HOST));

    upgraded.enable_password_encryption(&vault_password())?;
    assert!(upgraded.manifest().encrypted);
    assert_no_plaintext_entity_files(&upgraded_root);
    assert_no_plaintext_leaks(&upgraded_root, &vault_password());

    // The upgrade is still a faithful round trip.
    let reopened = VaultRepository::open(&upgraded_root)?;
    let unlocked = reopened.unlock_with_password(&vault_password())?;
    let catalog = reopened.load_all(Some(&unlocked))?;
    assert_eq!(catalog.folders, vec![upgraded_folder]);
    assert_eq!(catalog.connections, vec![upgraded_connection]);

    Ok(())
}

#[test]
fn re_encrypting_identical_connection_produces_distinct_ciphertexts() -> Result<(), Box<dyn Error>>
{
    let temp = TempDir::new("fresh-nonces");
    let root = temp.path().join("vault");
    let (repository, vmk) = VaultRepository::init_encrypted_password(
        &root,
        "Team",
        &vault_password(),
        Argon2Params::default(),
    )?;

    let folder_id = Uuid::from_u128(0xc1_0001);
    let connection = canary_connection(Uuid::from_u128(0xc1_0002), folder_id);
    let rel = repository.save_connection(&connection, Some(&vmk))?;
    let first: EncryptedFileEnvelope = serde_json::from_slice(&fs::read(root.join(&rel))?)?;

    // Identical plaintext, same path, same VMK: only the fresh 192-bit nonce
    // can make the ciphertext differ. Deterministic (IND-CPA) encryption would
    // leak equality of connections to anyone who can read the Git repo.
    let mut previous = first;
    for round in 0..3 {
        let rel = repository.save_connection(&connection, Some(&vmk))?;
        let next: EncryptedFileEnvelope = serde_json::from_slice(&fs::read(root.join(&rel))?)?;
        assert_ne!(
            previous.nonce_b64, next.nonce_b64,
            "round {round}: every save must draw a fresh nonce"
        );
        assert_ne!(
            previous.ciphertext_b64, next.ciphertext_b64,
            "round {round}: identical plaintext must not produce identical ciphertext"
        );
        previous = next;
    }

    Ok(())
}

#[test]
fn bit_flip_and_file_rename_fail_aead_authentication() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("tamper");
    let root = temp.path().join("vault");
    let (repository, vmk) = VaultRepository::init_encrypted_password(
        &root,
        "Team",
        &vault_password(),
        Argon2Params::default(),
    )?;

    let first_id = Uuid::from_u128(0xc2_0001);
    let second_id = Uuid::from_u128(0xc2_0002);
    repository.save_connection(&canary_connection(first_id, first_id), Some(&vmk))?;
    repository.save_connection(&canary_connection(second_id, first_id), Some(&vmk))?;
    let first_path = root.join(format!("connections/{first_id}.enc"));
    let second_path = root.join(format!("connections/{second_id}.enc"));
    let authentic = fs::read(&first_path)?;

    // A single flipped ciphertext bit must break the Poly1305 tag.
    let mut envelope: EncryptedFileEnvelope = serde_json::from_slice(&authentic)?;
    let mut ciphertext =
        base64::engine::general_purpose::STANDARD.decode(&envelope.ciphertext_b64)?;
    ciphertext[0] ^= 0x01;
    envelope.ciphertext_b64 = base64::engine::general_purpose::STANDARD.encode(&ciphertext);
    fs::write(&first_path, to_canonical_json(&envelope)?)?;
    assert!(
        matches!(
            repository.load_all(Some(&vmk)),
            Err(VaultError::AuthenticationFailed)
        ),
        "a flipped ciphertext bit must fail AEAD authentication"
    );

    // Restoring the authentic bytes proves the failure was the tampering.
    fs::write(&first_path, &authentic)?;
    assert_eq!(repository.load_all(Some(&vmk))?.connections.len(), 2);

    // Moving ciphertext to another connection's canonical path must fail the
    // path-bound AAD, even though the VMK and vault are unchanged.
    fs::copy(&first_path, &second_path)?;
    assert!(
        matches!(
            repository.load_all(Some(&vmk)),
            Err(VaultError::AuthenticationFailed)
        ),
        "a renamed entity file must fail AAD authentication"
    );

    Ok(())
}

#[test]
fn wrong_password_never_reveals_vault_contents() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("wrong-password");
    let root = temp.path().join("vault");
    let folder_id = Uuid::from_u128(0xc3_0001);
    let folder = canary_folder(folder_id);
    let connection = canary_connection(Uuid::from_u128(0xc3_0002), folder_id);
    {
        let (repository, vmk) = VaultRepository::init_encrypted_password(
            &root,
            "Team",
            &vault_password(),
            Argon2Params::default(),
        )?;
        repository.save_folder(&folder, Some(&vmk))?;
        repository.save_connection(&connection, Some(&vmk))?;
    }

    // Cold reopen: nothing is readable until a password unwrap succeeds.
    let reopened = VaultRepository::open(&root)?;
    assert!(matches!(
        reopened.load_all(None),
        Err(VaultError::VaultLocked)
    ));
    assert!(matches!(
        reopened.unlock_with_password(&SecretString::from("not-the-password".to_owned())),
        Err(VaultError::AuthenticationFailed)
    ));

    // A failed unlock hands out no key, so entity reads stay refused.
    assert!(matches!(
        reopened.load_all(None),
        Err(VaultError::VaultLocked)
    ));
    assert_no_plaintext_leaks(&root, &vault_password());

    // Filename-level structure is all a Git host sees; names stay hidden.
    assert_eq!(
        reopened.list_entity_ids()?,
        (vec![folder_id], vec![connection.id])
    );

    // The correct password still unlocks the untouched vault.
    let vmk = reopened.unlock_with_password(&vault_password())?;
    let catalog = reopened.load_all(Some(&vmk))?;
    assert_eq!(catalog.folders, vec![folder]);
    assert_eq!(catalog.connections, vec![connection]);

    Ok(())
}

/// Compile-time probe for a `Debug` implementation.
///
/// Inherent methods only apply when the `T: Debug` bound holds, and method
/// resolution falls back to the blanket trait otherwise, so a secret type that
/// gained `Debug` would flip this probe to `true` — formatting its raw bytes.
struct DebugProbe<T>(PhantomData<T>);

// Only reachable through method resolution, never named directly.
#[allow(dead_code, reason = "resolved as a fallback method, never named")]
trait ViaDebug {
    fn probe(&self) -> bool {
        true
    }
}

impl<T: std::fmt::Debug> ViaDebug for &DebugProbe<T> {}

trait ViaFallback {
    fn probe(&self) -> bool {
        false
    }
}

impl<T> ViaFallback for DebugProbe<T> {}

macro_rules! implements_debug {
    ($ty:ty) => {{
        let probe = DebugProbe::<$ty>(PhantomData);
        (&&probe).probe()
    }};
}

#[test]
fn secret_types_debug_output_never_leaks_key_material() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("debug");
    let root = temp.path().join("vault");
    let (repository, _generated) = VaultRepository::init_encrypted_password(
        &root,
        "Team",
        &vault_password(),
        Argon2Params::default(),
    )?;

    // A VMK with a known byte pattern makes any leaked formatting greppable.
    let key_bytes = [0xa5_u8; 32];
    let vmk = VaultMasterKey::from_bytes(key_bytes);
    let rel = repository.save_connection(
        &canary_connection(Uuid::from_u128(0xc4_0001), Uuid::from_u128(0xc4_0002)),
        Some(&vmk),
    )?;
    let envelope: EncryptedFileEnvelope = serde_json::from_slice(&fs::read(root.join(&rel))?)?;
    let wrapped = wrap_vmk_with_password(
        &vmk,
        &vault_password(),
        repository.manifest().vault_id,
        Argon2Params::default(),
    )?;
    let catalog = repository.load_all(Some(&vmk))?;

    // Secret-bearing types must not implement `Debug` at all: the strongest
    // guarantee is that raw key bytes are unformattable, not merely redacted.
    assert!(
        !implements_debug!(VaultMasterKey),
        "VaultMasterKey must never implement Debug"
    );
    assert!(
        !implements_debug!(HybridKemKeypair),
        "HybridKemKeypair must never implement Debug"
    );
    assert!(
        !implements_debug!(HybridSigningKeypair),
        "HybridSigningKeypair must never implement Debug"
    );

    // Public wrapping metadata may be formatted; it must carry only ciphertext.
    let hex_key: String = key_bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let decimal_key = format!("{key_bytes:?}");
    let debug_strings = [
        format!("{repository:?}"),
        format!("{:?}", repository.keyring()),
        format!("{:?}", repository.manifest()),
        format!("{envelope:?}"),
        format!("{wrapped:?}"),
        format!("{catalog:?}"),
    ];
    for debug in &debug_strings {
        assert!(
            !debug.to_lowercase().contains(&hex_key),
            "hex VMK bytes leaked into debug output: {debug}"
        );
        assert!(
            !debug.contains(&decimal_key),
            "raw VMK bytes leaked into debug output: {debug}"
        );
    }

    Ok(())
}
