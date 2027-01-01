//! Cross-platform end-to-end tests for encrypted vaults, local overlays, and
//! hybrid post-quantum manifest signing.
//!
//! This walks the real workflow on every OS: create an Argon2id-encrypted team
//! vault with nested folders, store `{{ user }}` connections with `op://` secret
//! references, save a user overlay strictly outside the vault working tree,
//! then reopen the vault cold, unlock it, re-resolve the same templates, and
//! dual-sign the canonical `vault.json` bytes.

#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use pylora_core::SecretString;
use pylora_core::Uuid;

use pylora_core::{ConnectionEntry, FolderEntry, ProtocolKind, SecretRef, resolve_template};
use pylora_vault::crypto::{
    Argon2Params, DOMAIN_VAULT_MANIFEST, HybridSigningKeypair, sign_hybrid, verify_hybrid,
};
use pylora_vault::{
    LocalOverlay, ManifestSignatureStatus, OverlayStore, VaultError, VaultRepository,
    to_canonical_json,
};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Minimal RAII temporary directory (no extra crates).
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "pylora-it-vault-{label}-{}-{nanos}-{}",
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

/// Vault password used by the end-to-end workflow (never stored in the vault).
fn vault_password() -> SecretString {
    SecretString::from("pylora-e2e-correct-horse-battery-staple".to_owned())
}

/// Fold a folder chain's shared defaults into one map, root-first so a child
/// folder overrides its parent.
fn merged_defaults(folders: &[FolderEntry], chain: &[Uuid]) -> BTreeMap<String, String> {
    let mut merged = BTreeMap::new();
    for folder_id in chain {
        if let Some(folder) = folders.iter().find(|folder| folder.id == *folder_id) {
            merged.extend(folder.defaults.clone());
        }
    }
    merged
}

fn templated_connection(
    id: Uuid,
    name: &str,
    folder_id: Uuid,
    secret_path: &str,
    tags: &[&str],
) -> ConnectionEntry {
    ConnectionEntry {
        id,
        name: name.to_owned(),
        folder_id: Some(folder_id),
        protocol: ProtocolKind::Ssh,
        host: "{{ host }}".to_owned(),
        port: Some(22),
        username: Some("{{ user }}".to_owned()),
        secret_ref: Some(SecretRef::OnePassword(secret_path.to_owned())),
        jump_host: None,
        identity_file: None,
        auth_method: None,
        identity_id: None,
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        logging_enabled: true,
        serial: None,
        rdp_client: None,
        proxy_command: None,
        init_script: None,
        custom_command: None,
        command_signature: None,
        ssh_tunnels: Vec::new(),
        extra: BTreeMap::new(),
    }
}

#[test]
fn encrypted_vault_overlay_resolution_and_manifest_signature_round_trip()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("e2e");
    let vault_root = temp.path().join("team-vault");

    // 1. Encrypted vault with the production Argon2id floor (64 MiB).
    let (repository, vmk) = VaultRepository::init_encrypted_password(
        &vault_root,
        "Team network",
        &vault_password(),
        Argon2Params::default(),
    )?;
    assert!(repository.manifest().encrypted);
    assert_eq!(repository.manifest().schema_version, 1);

    // 2. Nested folders sharing defaults down the chain.
    let parent_id = Uuid::from_u128(0x1111_1111_1111_1111_1111_1111_1111_1111);
    let child_id = Uuid::from_u128(0x2222_2222_2222_2222_2222_2222_2222_2222);
    let core_id = Uuid::from_u128(0x3333_3333_3333_3333_3333_3333_3333_3333);
    let edge_id = Uuid::from_u128(0x4444_4444_4444_4444_4444_4444_4444_4444);

    let parent = FolderEntry {
        id: parent_id,
        name: "network".to_owned(),
        parent_id: None,
        sort_order: 0,
        defaults: BTreeMap::from([
            ("user".to_owned(), "shared-netops".to_owned()),
            ("host".to_owned(), "core-sw-01.internal".to_owned()),
        ]),
    };
    let child = FolderEntry {
        id: child_id,
        name: "network/core".to_owned(),
        parent_id: Some(parent_id),
        sort_order: 0,
        defaults: BTreeMap::new(),
    };
    let core = templated_connection(
        core_id,
        "core-sw-01",
        child_id,
        "infra/core-sw-01/ssh",
        &["prod", "network"],
    );
    let edge = templated_connection(
        edge_id,
        "edge-rtr-01",
        parent_id,
        "infra/edge-rtr-01/ssh",
        &["prod"],
    );

    for folder in [&parent, &child] {
        let rel = repository.save_folder(folder, Some(&vmk))?;
        assert!(rel.ends_with(".enc"), "encrypted folder path: {rel}");
        assert!(vault_root.join(&rel).is_file());
    }
    for connection in [&core, &edge] {
        let rel = repository.save_connection(connection, Some(&vmk))?;
        assert!(rel.ends_with(".enc"), "encrypted connection path: {rel}");
        assert!(vault_root.join(&rel).is_file());
    }

    // Infrastructure metadata never appears in plaintext at rest.
    for id in [core_id, edge_id] {
        let sealed = fs::read_to_string(vault_root.join(format!("connections/{id}.enc")))?;
        for plaintext in ["core-sw-01.internal", "{{ user }}", "op://", "netops"] {
            assert!(
                !sealed.contains(plaintext),
                "sealed entity must not contain {plaintext:?}"
            );
        }
    }

    // 3. Local overlay outside the vault working tree, canonical LF-only JSON.
    let vault_id = repository.manifest().vault_id;
    let overlay = LocalOverlay {
        vault_id,
        vault_vars: BTreeMap::from([("user".to_owned(), "alice".to_owned())]),
        folder_vars: BTreeMap::from([(
            parent_id,
            BTreeMap::from([("host".to_owned(), "parent.internal".to_owned())]),
        )]),
        tag_vars: BTreeMap::from([(
            "prod".to_owned(),
            BTreeMap::from([("user".to_owned(), "tag-alice".to_owned())]),
        )]),
        connection_overrides: BTreeMap::from([(
            core_id,
            BTreeMap::from([("user".to_owned(), "conn-alice".to_owned())]),
        )]),
        identity_overrides: BTreeMap::new(),
        ..LocalOverlay::default()
    };

    let store = OverlayStore::new(temp.path().join("overlays"));
    let overlay_path = store.save(&vault_root, &overlay)?;
    assert!(
        !overlay_path.starts_with(&vault_root),
        "overlay must live outside the shared vault: {}",
        overlay_path.display()
    );

    let overlay_bytes = fs::read(&overlay_path)?;
    assert!(
        !overlay_bytes.contains(&b'\r'),
        "overlay JSON must be LF-only on every OS"
    );
    let overlay_json = String::from_utf8(overlay_bytes)?;
    assert_eq!(overlay_json, to_canonical_json(&overlay)?);
    assert!(overlay_json.ends_with("}\n"));
    assert!(!overlay_json.ends_with("\n\n"));

    // 4. Template resolution through the overlay layers.
    let chain = [parent_id, child_id];
    let catalog = repository.load_all(Some(&vmk))?;
    let shared_defaults = merged_defaults(&catalog.folders, &chain);
    assert_eq!(
        shared_defaults.get("user").map(String::as_str),
        Some("shared-netops")
    );

    let layers = overlay.to_variable_layers(
        shared_defaults.clone(),
        &chain,
        &core.tags,
        core.id,
        BTreeMap::new(),
    );
    let resolved_user = resolve_template(
        core.username.as_deref().expect("username template"),
        &layers,
    )?;
    let resolved_host = resolve_template(&core.host, &layers)?;
    assert_eq!(resolved_user, "conn-alice", "connection override wins");
    assert_eq!(resolved_host, "parent.internal", "folder binding wins");

    // 5. Cold reopen: the sealed vault refuses to load until unlocked.
    let reopened = VaultRepository::open(&vault_root)?;
    assert!(reopened.manifest().encrypted);
    assert!(reopened.keyring().is_some());
    assert!(matches!(
        reopened.load_all(None),
        Err(VaultError::VaultLocked)
    ));
    assert_eq!(
        reopened.list_entity_ids()?,
        (vec![parent_id, child_id], vec![core_id, edge_id])
    );

    let unlocked = reopened.unlock_with_password(&vault_password())?;
    assert_eq!(unlocked.as_bytes(), vmk.as_bytes());

    let cold_catalog = reopened.load_all(Some(&unlocked))?;
    assert_eq!(cold_catalog.manifest, *reopened.manifest());
    assert_eq!(cold_catalog.folders, [parent.clone(), child.clone()]);
    assert_eq!(
        cold_catalog.connections,
        [core.clone(), edge.clone()],
        "connections round-trip in name order"
    );
    assert_eq!(
        cold_catalog.connections[0]
            .secret_ref
            .as_ref()
            .map(SecretRef::as_uri)
            .as_deref(),
        Some("op://infra/core-sw-01/ssh")
    );

    // 6. The persisted overlay resolves the same templates after the cold open.
    let reloaded_overlay = store.load(vault_id)?.expect("overlay persisted");
    assert_eq!(reloaded_overlay, overlay);
    let cold_chain = [parent_id, child_id];
    let cold_defaults = merged_defaults(&cold_catalog.folders, &cold_chain);
    assert_eq!(cold_defaults, shared_defaults);
    let cold_layers = reloaded_overlay.to_variable_layers(
        cold_defaults,
        &cold_chain,
        &core.tags,
        core.id,
        BTreeMap::new(),
    );
    let cold_user = resolve_template(
        core.username.as_deref().expect("username template"),
        &cold_layers,
    )?;
    let cold_host = resolve_template(&core.host, &cold_layers)?;
    assert_eq!(cold_user, resolved_user);
    assert_eq!(cold_host, resolved_host);
    assert_eq!(cold_host, "parent.internal");
    assert_eq!(
        cold_layers
            .local_connection_overrides
            .get("user")
            .map(String::as_str),
        Some("conn-alice")
    );

    // 7. Hybrid ML-DSA-87 + Ed25519 signatures over the canonical manifest bytes.
    let manifest_bytes = fs::read(vault_root.join("vault.json"))?;
    let canonical_manifest = to_canonical_json(reopened.manifest())?;
    assert!(!canonical_manifest.contains('\r'));
    assert!(canonical_manifest.ends_with("}\n"));
    assert_eq!(
        String::from_utf8(manifest_bytes.clone())?,
        canonical_manifest
    );

    let signing_key = HybridSigningKeypair::generate("alice@example.com")?;
    let signature = sign_hybrid(&signing_key, DOMAIN_VAULT_MANIFEST, &manifest_bytes)?;
    assert_eq!(signature.key_id, "alice@example.com");
    verify_hybrid(
        &signing_key.verifying_key(),
        DOMAIN_VAULT_MANIFEST,
        &manifest_bytes,
        &signature,
    )?;

    let mut tampered = manifest_bytes.clone();
    tampered[0] ^= 0x01;
    assert!(matches!(
        verify_hybrid(
            &signing_key.verifying_key(),
            DOMAIN_VAULT_MANIFEST,
            &tampered,
            &signature
        ),
        Err(VaultError::SignatureVerificationFailed)
    ));

    // 8. Persist the envelope and verify it automatically on the next cold open.
    let envelope = reopened.sign_manifest("alice@example.com", &signing_key)?;
    assert_eq!(envelope.vault_id, vault_id);
    assert!(vault_root.join("vault.manifest.sig").is_file());
    let signed_open = VaultRepository::open(&vault_root)?;
    assert!(matches!(
        signed_open.manifest_signature_status(),
        ManifestSignatureStatus::VerifiedUnpinned { signer_id, .. }
            if signer_id == "alice@example.com"
    ));

    Ok(())
}
