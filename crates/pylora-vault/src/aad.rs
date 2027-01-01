//! Associated data binding for encrypted vault files.
//!
//! Each AEAD ciphertext is bound to the vault ID, canonical relative path, and
//! schema version. Swapping or downgrading a file at rest therefore fails
//! authentication instead of silently decrypting under the wrong identity.

use pylora_core::Uuid;

use crate::VaultError;

/// Build deterministic AAD bytes for one vault file.
///
/// The encoding is
/// `pylora-vault-v{schema_version}\0{vault_id}\0{canonical_path}` as UTF-8,
/// with a lowercase hyphenated UUID and a `/`-separated, vault-relative path.
///
/// # Errors
///
/// Returns [`VaultError`] when `canonical_path` is empty, absolute, uses
/// backslash separators, contains a NUL byte, or contains a `..` segment.
pub fn build_file_aad(
    vault_id: Uuid,
    canonical_path: &str,
    schema_version: u32,
) -> Result<Vec<u8>, VaultError> {
    validate_canonical_path(canonical_path)?;
    Ok(format!("pylora-vault-v{schema_version}\0{vault_id}\0{canonical_path}").into_bytes())
}

fn validate_canonical_path(path: &str) -> Result<(), VaultError> {
    if path.is_empty() {
        return Err(VaultError::EmptyPath);
    }
    if path.starts_with('/') {
        return Err(VaultError::AbsolutePath);
    }
    if path.contains('\\') {
        return Err(VaultError::BackslashInPath);
    }
    if path.contains('\0') {
        return Err(VaultError::NullByteInPath);
    }
    if path.split('/').any(|segment| segment == "..") {
        return Err(VaultError::PathTraversal);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT_ID: Uuid = Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);

    #[test]
    fn aad_is_deterministic_and_binds_vault_path_and_version() {
        let first = build_file_aad(VAULT_ID, "connections/foo.json", 1).expect("aad");
        let second = build_file_aad(VAULT_ID, "connections/foo.json", 1).expect("aad");
        assert_eq!(first, second);
        assert_eq!(
            String::from_utf8(first).expect("utf8"),
            format!("pylora-vault-v1\0{VAULT_ID}\0connections/foo.json")
        );

        assert_ne!(
            build_file_aad(VAULT_ID, "connections/foo.json", 1).expect("aad"),
            build_file_aad(VAULT_ID, "connections/bar.json", 1).expect("aad")
        );
        assert_ne!(
            build_file_aad(VAULT_ID, "connections/foo.json", 1).expect("aad"),
            build_file_aad(VAULT_ID, "connections/foo.json", 2).expect("aad")
        );
    }

    #[test]
    fn rejects_unsafe_paths() {
        assert!(matches!(
            build_file_aad(VAULT_ID, "", 1),
            Err(VaultError::EmptyPath)
        ));
        assert!(matches!(
            build_file_aad(VAULT_ID, "/connections/foo.json", 1),
            Err(VaultError::AbsolutePath)
        ));
        assert!(matches!(
            build_file_aad(VAULT_ID, "connections\\foo.json", 1),
            Err(VaultError::BackslashInPath)
        ));
        assert!(matches!(
            build_file_aad(VAULT_ID, "connections/foo\0.json", 1),
            Err(VaultError::NullByteInPath)
        ));
        assert!(matches!(
            build_file_aad(VAULT_ID, "../escape.json", 1),
            Err(VaultError::PathTraversal)
        ));
        assert!(matches!(
            build_file_aad(VAULT_ID, "connections/../../escape.json", 1),
            Err(VaultError::PathTraversal)
        ));
    }
}
