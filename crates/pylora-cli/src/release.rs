//! Offline release signing and verification CLI subcommands.
//!
//! These commands never contact the network: they generate offline hybrid
//! `ML-DSA-87 + Ed25519` signing keys, hash local release artifacts into a
//! canonical update manifest, produce the detached signature, and verify a
//! published manifest and its artifacts against pinned public keys.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use pylora_vault::crypto::{HybridSigningKeypair, HybridVerifyingKey};
use pylora_vault::{
    ChangelogEntry, DEFAULT_ALLOWED_DOWNLOAD_PREFIX, PlatformArtifact, SemVer,
    UPDATE_MANIFEST_SCHEMA_VERSION, UpdateChannel, UpdateManifest, UpdateManifestSignatureFile,
    build_tauri_latest_json, parse_changelog_md, sha3_256_hex, sign_update_manifest,
    to_canonical_json, verify_artifact_bytes, verify_update_manifest,
};
use zeroize::Zeroizing;

use crate::key_files;
use crate::{reject_symlink, write_private_output};

const DEFAULT_VALID_DAYS: u64 = 90;

/// Dispatch `pylora release <keygen|sign|verify>`.
pub(crate) fn run_release(args: impl Iterator<Item = String>) -> ExitCode {
    let command = match parse_release_args(args) {
        Ok(command) => command,
        Err(message) => {
            let usage = crate::USAGE;
            eprintln!("pylora release: {message}\n\n{usage}");
            return ExitCode::from(2);
        }
    };
    match execute_release(&command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("pylora release: {message}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Debug)]
enum ReleaseCommand {
    Keygen(KeygenArgs),
    Sign(SignArgs),
    Verify(VerifyArgs),
}

#[derive(Debug)]
struct KeygenArgs {
    signer_id: String,
    out: PathBuf,
    pub_out: Option<PathBuf>,
    force: bool,
}

#[derive(Debug)]
struct SignArgs {
    version: String,
    key: PathBuf,
    artifacts_dir: PathBuf,
    out_dir: PathBuf,
    channel: UpdateChannel,
    changelog: Option<PathBuf>,
    valid_days: u64,
    url_prefix: String,
    minisign_sigs: Vec<(String, PathBuf)>,
}

#[derive(Debug)]
struct VerifyArgs {
    manifest: PathBuf,
    sig: PathBuf,
    pubkey: PathBuf,
    current_version: String,
    artifacts_dir: Option<PathBuf>,
    url_prefixes: Vec<String>,
}

fn parse_release_args(mut args: impl Iterator<Item = String>) -> Result<ReleaseCommand, String> {
    let Some(subcommand) = args.next() else {
        return Err("missing subcommand (keygen|sign|verify)".to_owned());
    };
    match subcommand.as_str() {
        "keygen" => parse_keygen_args(args).map(ReleaseCommand::Keygen),
        "sign" => parse_sign_args(args).map(ReleaseCommand::Sign),
        "verify" => parse_verify_args(args).map(ReleaseCommand::Verify),
        other => Err(format!(
            "unknown release subcommand '{other}' (expected keygen|sign|verify)"
        )),
    }
}

fn parse_keygen_args(mut args: impl Iterator<Item = String>) -> Result<KeygenArgs, String> {
    let mut signer_id = None;
    let mut out = None;
    let mut pub_out = None;
    let mut force = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--signer-id" => signer_id = Some(take_value(&mut args, "--signer-id")?),
            "--out" => out = Some(PathBuf::from(take_value(&mut args, "--out")?)),
            "--pub-out" => pub_out = Some(PathBuf::from(take_value(&mut args, "--pub-out")?)),
            "--force" => force = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }
    let signer_id = signer_id.ok_or_else(|| "missing --signer-id <id>".to_owned())?;
    if signer_id.trim().is_empty() {
        return Err("--signer-id must not be empty".to_owned());
    }
    Ok(KeygenArgs {
        signer_id,
        out: out.ok_or_else(|| "missing --out <secret-key.json>".to_owned())?,
        pub_out,
        force,
    })
}

fn parse_sign_args(mut args: impl Iterator<Item = String>) -> Result<SignArgs, String> {
    let mut version = None;
    let mut key = None;
    let mut artifacts_dir = None;
    let mut out_dir = None;
    let mut channel = UpdateChannel::Stable;
    let mut changelog = None;
    let mut valid_days = DEFAULT_VALID_DAYS;
    let mut url_prefix = DEFAULT_ALLOWED_DOWNLOAD_PREFIX.to_owned();
    let mut minisign_sigs = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--version" => version = Some(take_value(&mut args, "--version")?),
            "--key" => key = Some(PathBuf::from(take_value(&mut args, "--key")?)),
            "--artifacts-dir" => {
                artifacts_dir = Some(PathBuf::from(take_value(&mut args, "--artifacts-dir")?));
            }
            "--out-dir" => out_dir = Some(PathBuf::from(take_value(&mut args, "--out-dir")?)),
            "--channel" => {
                let value = take_value(&mut args, "--channel")?;
                channel = match value.as_str() {
                    "stable" => UpdateChannel::Stable,
                    "prerelease" => UpdateChannel::Prerelease,
                    other => {
                        return Err(format!(
                            "invalid --channel '{other}' (expected stable|prerelease)"
                        ));
                    }
                };
            }
            "--changelog" => {
                changelog = Some(PathBuf::from(take_value(&mut args, "--changelog")?));
            }
            "--valid-days" => {
                let value = take_value(&mut args, "--valid-days")?;
                valid_days = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --valid-days '{value}'"))?;
            }
            "--url-prefix" => url_prefix = take_value(&mut args, "--url-prefix")?,
            "--minisign-sig" => {
                let value = take_value(&mut args, "--minisign-sig")?;
                let (target, file) = value.split_once('=').ok_or_else(|| {
                    format!("invalid --minisign-sig '{value}' (expected <target>=<file>)")
                })?;
                if target.trim().is_empty() || file.trim().is_empty() {
                    return Err(format!(
                        "invalid --minisign-sig '{value}' (expected <target>=<file>)"
                    ));
                }
                minisign_sigs.push((target.to_owned(), PathBuf::from(file)));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }
    Ok(SignArgs {
        version: version.ok_or_else(|| "missing --version <X.Y.Z>".to_owned())?,
        key: key.ok_or_else(|| "missing --key <secret-key.json>".to_owned())?,
        artifacts_dir: artifacts_dir.ok_or_else(|| "missing --artifacts-dir <dir>".to_owned())?,
        out_dir: out_dir.ok_or_else(|| "missing --out-dir <dir>".to_owned())?,
        channel,
        changelog,
        valid_days,
        url_prefix,
        minisign_sigs,
    })
}

fn parse_verify_args(mut args: impl Iterator<Item = String>) -> Result<VerifyArgs, String> {
    let mut manifest = None;
    let mut sig = None;
    let mut pubkey = None;
    let mut current_version = None;
    let mut artifacts_dir = None;
    let mut url_prefixes = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--manifest" => {
                manifest = Some(PathBuf::from(take_value(&mut args, "--manifest")?));
            }
            "--sig" => sig = Some(PathBuf::from(take_value(&mut args, "--sig")?)),
            "--pubkey" => pubkey = Some(PathBuf::from(take_value(&mut args, "--pubkey")?)),
            "--current-version" => {
                current_version = Some(take_value(&mut args, "--current-version")?);
            }
            "--artifacts-dir" => {
                artifacts_dir = Some(PathBuf::from(take_value(&mut args, "--artifacts-dir")?));
            }
            "--url-prefix" => url_prefixes.push(take_value(&mut args, "--url-prefix")?),
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }
    if url_prefixes.is_empty() {
        url_prefixes.push(DEFAULT_ALLOWED_DOWNLOAD_PREFIX.to_owned());
    }
    Ok(VerifyArgs {
        manifest: manifest.ok_or_else(|| "missing --manifest <file>".to_owned())?,
        sig: sig.ok_or_else(|| "missing --sig <file>".to_owned())?,
        pubkey: pubkey.ok_or_else(|| "missing --pubkey <file>".to_owned())?,
        current_version: current_version
            .ok_or_else(|| "missing --current-version <X.Y.Z>".to_owned())?,
        artifacts_dir,
        url_prefixes,
    })
}

fn take_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn execute_release(command: &ReleaseCommand) -> Result<(), String> {
    match command {
        ReleaseCommand::Keygen(args) => execute_keygen(args),
        ReleaseCommand::Sign(args) => execute_sign(args),
        ReleaseCommand::Verify(args) => execute_verify(args),
    }
}

fn execute_keygen(args: &KeygenArgs) -> Result<(), String> {
    ensure_writable_output(&args.out, args.force)?;
    if let Some(pub_out) = &args.pub_out {
        ensure_writable_output(pub_out, args.force)?;
    }

    let keypair = HybridSigningKeypair::generate(&args.signer_id)
        .map_err(|error| format!("key generation failed: {error}"))?;
    let secret_json = keypair
        .to_secret_key_json()
        .map_err(|error| format!("cannot serialize secret key: {error}"))?;
    write_private_output(&args.out, secret_json.as_bytes())
        .map_err(|error| format!("cannot write '{}': {error}", args.out.display()))?;

    let verifying_key = keypair.verifying_key();
    let public_json = to_canonical_json(&verifying_key)
        .map_err(|error| format!("cannot serialize public key: {error}"))?;
    match &args.pub_out {
        Some(pub_out) => {
            write_private_output(pub_out, public_json.as_bytes())
                .map_err(|error| format!("cannot write '{}': {error}", pub_out.display()))?;
            println!(
                "Generated hybrid signing key for '{}' at '{}' (public key '{}')",
                args.signer_id,
                args.out.display(),
                pub_out.display()
            );
        }
        None => {
            print!("{public_json}");
            println!(
                "Generated hybrid signing key for '{}' at '{}'",
                args.signer_id,
                args.out.display()
            );
        }
    }
    Ok(())
}

fn ensure_writable_output(path: &Path, force: bool) -> Result<(), String> {
    reject_symlink(path).map_err(|error| format!("cannot write '{}': {error}", path.display()))?;
    match std::fs::symlink_metadata(path) {
        Ok(_) if !force => Err(format!(
            "refusing to overwrite existing '{}' without --force",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("cannot inspect '{}': {error}", path.display())),
    }
}

fn execute_sign(args: &SignArgs) -> Result<(), String> {
    let version = SemVer::parse(&args.version)
        .map_err(|error| format!("invalid --version: {error}"))?
        .to_string();
    let signing_key = key_files::SigningSecretKey::from_file(&args.key, "release-signer")?;

    let expected_artifacts = [
        (
            "darwin-aarch64",
            format!("Pylora_{version}_aarch64.app.tar.gz"),
        ),
        ("darwin-x86_64", format!("Pylora_{version}_x64.app.tar.gz")),
        ("windows-x86_64", format!("Pylora_{version}_x64-setup.exe")),
        ("linux-x86_64", format!("Pylora_{version}_amd64.AppImage")),
    ];

    let url_prefix = args.url_prefix.trim_end_matches('/');
    let mut platforms = BTreeMap::new();
    for (platform, filename) in &expected_artifacts {
        let path = args.artifacts_dir.join(filename);
        if !path.is_file() {
            continue;
        }
        let bytes = std::fs::read(&path)
            .map_err(|error| format!("cannot read artifact '{}': {error}", path.display()))?;
        let size_bytes = u64::try_from(bytes.len())
            .map_err(|_| format!("artifact '{}' is too large", path.display()))?;
        platforms.insert(
            (*platform).to_owned(),
            PlatformArtifact {
                url: format!("{url_prefix}/v{version}/{filename}"),
                sha3_256: sha3_256_hex(&bytes),
                size_bytes,
                minisign_signature: None,
            },
        );
    }
    if platforms.is_empty() {
        return Err(format!(
            "no recognized release artifacts for version {version} found in '{}'",
            args.artifacts_dir.display()
        ));
    }

    for (target, signature_path) in &args.minisign_sigs {
        let artifact = platforms.get_mut(target).ok_or_else(|| {
            format!("--minisign-sig target '{target}' does not match a discovered artifact")
        })?;
        let signature = std::fs::read_to_string(signature_path).map_err(|error| {
            format!(
                "cannot read minisign signature '{}': {error}",
                signature_path.display()
            )
        })?;
        artifact.minisign_signature = Some(signature.trim().to_owned());
    }

    let changelog = match &args.changelog {
        Some(path) => {
            let contents = std::fs::read_to_string(path)
                .map_err(|error| format!("cannot read '{}': {error}", path.display()))?;
            parse_changelog_md(&contents)
        }
        None => Vec::<ChangelogEntry>::new(),
    };

    let published_at = unix_timestamp_seconds();
    let valid_seconds = args
        .valid_days
        .checked_mul(86_400)
        .ok_or_else(|| "--valid-days is too large".to_owned())?;
    let expires_at = published_at
        .checked_add(valid_seconds)
        .ok_or_else(|| "manifest expiry timestamp overflowed".to_owned())?;
    let manifest = UpdateManifest {
        schema_version: UPDATE_MANIFEST_SCHEMA_VERSION,
        version: version.clone(),
        channel: args.channel,
        published_at,
        expires_at,
        platforms,
        changelog,
    };
    let (manifest_bytes, signature_file) =
        sign_update_manifest(&manifest, signing_key.keypair(), published_at)
            .map_err(|error| format!("cannot sign update manifest: {error}"))?;
    let signature_json = to_canonical_json(&signature_file)
        .map_err(|error| format!("cannot serialize signature: {error}"))?;

    std::fs::create_dir_all(&args.out_dir)
        .map_err(|error| format!("cannot create '{}': {error}", args.out_dir.display()))?;
    write_private_output(&args.out_dir.join("update-manifest.json"), &manifest_bytes)
        .map_err(|error| format!("cannot write update-manifest.json: {error}"))?;
    write_private_output(
        &args.out_dir.join("update-manifest.sig"),
        signature_json.as_bytes(),
    )
    .map_err(|error| format!("cannot write update-manifest.sig: {error}"))?;

    let has_minisign = manifest
        .platforms
        .values()
        .any(|artifact| artifact.minisign_signature.is_some());
    if has_minisign {
        let latest = build_tauri_latest_json(&manifest);
        let latest_json = to_canonical_json(&latest)
            .map_err(|error| format!("cannot serialize latest.json: {error}"))?;
        write_private_output(&args.out_dir.join("latest.json"), latest_json.as_bytes())
            .map_err(|error| format!("cannot write latest.json: {error}"))?;
    }

    println!(
        "Signed update manifest for v{version} ({} platform(s)) in '{}'",
        manifest.platforms.len(),
        args.out_dir.display()
    );
    Ok(())
}

const MAX_SIGNED_INPUT_BYTES: u64 = 16 * 1024 * 1024;

fn read_bounded(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path)
        .map_err(|error| format!("cannot read '{}': {error}", path.display()))?;
    let mut limited = file.take(max_bytes + 1);
    let mut bytes = Vec::new();
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read '{}': {error}", path.display()))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!(
            "cannot read '{}': {label} exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    Ok(bytes)
}

fn execute_verify(args: &VerifyArgs) -> Result<(), String> {
    reject_symlink(&args.manifest)
        .map_err(|error| format!("cannot read '{}': {error}", args.manifest.display()))?;
    let manifest_bytes = read_bounded(&args.manifest, MAX_SIGNED_INPUT_BYTES, "manifest")?;

    let sig_raw = read_regular_text(&args.sig)?;
    let signature_file: UpdateManifestSignatureFile = serde_json::from_str(sig_raw.as_str())
        .map_err(|error| format!("invalid signature file '{}': {error}", args.sig.display()))?;

    let pinned_keys = read_verifying_keys(&args.pubkey)?;
    let prefixes: Vec<&str> = args.url_prefixes.iter().map(String::as_str).collect();
    let manifest = verify_update_manifest(
        &manifest_bytes,
        &signature_file,
        &pinned_keys,
        unix_timestamp_seconds(),
        &args.current_version,
        &prefixes,
    )
    .map_err(|error| format!("manifest verification failed: {error}"))?;

    let mut verified_artifacts = 0;
    if let Some(artifacts_dir) = &args.artifacts_dir {
        for (platform, artifact) in &manifest.platforms {
            let filename = artifact_filename(platform, &artifact.url)?;
            let path = artifacts_dir.join(filename);
            let bytes = read_bounded(
                &path,
                pylora_vault::update_manifest::MAX_ARTIFACT_SIZE_BYTES,
                "artifact",
            )?;
            verify_artifact_bytes(&bytes, artifact).map_err(|error| {
                format!("artifact verification failed for '{platform}': {error}")
            })?;
            verified_artifacts += 1;
        }
    }

    println!(
        "Verified update manifest v{} signed by '{}' ({} platform(s), {} artifact(s) checked)",
        manifest.version,
        signature_file.signer_id,
        manifest.platforms.len(),
        verified_artifacts
    );
    Ok(())
}

fn artifact_filename<'a>(platform: &str, url: &'a str) -> Result<&'a str, String> {
    let filename = url.rsplit('/').next().unwrap_or_default();
    if filename.is_empty()
        || filename == "."
        || filename == ".."
        || filename.contains('/')
        || filename.contains('\\')
    {
        return Err(format!(
            "artifact URL for '{platform}' has invalid filename: {url}"
        ));
    }
    Ok(filename)
}

fn read_regular_text(path: &Path) -> Result<Zeroizing<String>, String> {
    reject_symlink(path).map_err(|error| format!("cannot read '{}': {error}", path.display()))?;
    let bytes = read_bounded(path, MAX_SIGNED_INPUT_BYTES, "file")?;
    let contents = String::from_utf8(bytes)
        .map_err(|error| format!("cannot read '{}': {error}", path.display()))?;
    Ok(Zeroizing::new(contents))
}

fn read_verifying_keys(path: &Path) -> Result<Vec<HybridVerifyingKey>, String> {
    let raw = read_regular_text(path)?;
    let value: serde_json::Value = serde_json::from_str(raw.as_str())
        .map_err(|error| format!("invalid public key file '{}': {error}", path.display()))?;
    match value {
        serde_json::Value::Array(_) => serde_json::from_value::<Vec<HybridVerifyingKey>>(value)
            .map_err(|error| format!("invalid public key file '{}': {error}", path.display())),
        serde_json::Value::Object(_) => {
            let key = serde_json::from_value::<HybridVerifyingKey>(value).map_err(|error| {
                format!("invalid public key file '{}': {error}", path.display())
            })?;
            Ok(vec![key])
        }
        _ => Err(format!(
            "invalid public key file '{}': expected a key object or array",
            path.display()
        )),
    }
}

fn unix_timestamp_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "pylora-cli-release-{label}-{}-{}-{}",
                std::process::id(),
                TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed),
                pylora_core::Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn run_args(args: &[&str]) -> Result<(), String> {
        let command = parse_release_args(args.iter().map(|arg| (*arg).to_owned()))?;
        execute_release(&command)
    }

    #[test]
    fn keygen_sign_verify_end_to_end() {
        let temp = TempDir::new("e2e");
        let secret_key = temp.join("release.key.json");
        let public_key = temp.join("release.pub.json");
        let artifacts_dir = temp.join("artifacts");
        let out_dir = temp.join("dist");
        std::fs::create_dir_all(&artifacts_dir).expect("artifacts dir");

        let mac = artifacts_dir.join("Pylora_1.4.0_aarch64.app.tar.gz");
        let linux = artifacts_dir.join("Pylora_1.4.0_amd64.AppImage");
        std::fs::write(&mac, b"mac artifact bytes").expect("write mac artifact");
        std::fs::write(&linux, b"linux artifact bytes").expect("write linux artifact");

        run_args(&[
            "keygen",
            "--signer-id",
            "release-2026",
            "--out",
            secret_key.to_str().expect("utf8"),
            "--pub-out",
            public_key.to_str().expect("utf8"),
        ])
        .expect("keygen");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&secret_key)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        assert!(
            run_args(&[
                "keygen",
                "--signer-id",
                "release-2026",
                "--out",
                secret_key.to_str().expect("utf8"),
            ])
            .is_err(),
            "existing secret key must not be overwritten without --force"
        );

        let minisign = temp.join("mac.minisig");
        std::fs::write(&minisign, "trusted-minisign-signature").expect("write minisign");
        let sign_without_changelog: Vec<String> = vec![
            "sign".to_owned(),
            "--version".to_owned(),
            "1.4.0".to_owned(),
            "--key".to_owned(),
            secret_key.to_str().expect("utf8").to_owned(),
            "--artifacts-dir".to_owned(),
            artifacts_dir.to_str().expect("utf8").to_owned(),
            "--out-dir".to_owned(),
            out_dir.to_str().expect("utf8").to_owned(),
            "--channel".to_owned(),
            "prerelease".to_owned(),
            "--minisign-sig".to_owned(),
            format!("darwin-aarch64={}", minisign.display()),
        ];
        let sign_args: Vec<&str> = sign_without_changelog.iter().map(String::as_str).collect();
        run_args(&sign_args).expect("sign");

        assert!(out_dir.join("update-manifest.json").is_file());
        assert!(out_dir.join("update-manifest.sig").is_file());
        assert!(out_dir.join("latest.json").is_file());

        let manifest_path = out_dir.join("update-manifest.json");
        let sig_path = out_dir.join("update-manifest.sig");
        let verify_args = [
            "verify",
            "--manifest",
            manifest_path.to_str().expect("utf8"),
            "--sig",
            sig_path.to_str().expect("utf8"),
            "--pubkey",
            public_key.to_str().expect("utf8"),
            "--current-version",
            "1.3.0",
            "--artifacts-dir",
            artifacts_dir.to_str().expect("utf8"),
        ];
        run_args(&verify_args).expect("verify");

        assert!(
            run_args(&[
                "verify",
                "--manifest",
                manifest_path.to_str().expect("utf8"),
                "--sig",
                sig_path.to_str().expect("utf8"),
                "--pubkey",
                public_key.to_str().expect("utf8"),
                "--current-version",
                "1.4.0",
                "--artifacts-dir",
                artifacts_dir.to_str().expect("utf8"),
            ])
            .is_err(),
            "equal current version must be rejected as rollback"
        );

        std::fs::write(&mac, b"tampered artifact byt").expect("tamper artifact same size");
        assert!(
            run_args(&verify_args).is_err(),
            "tampered artifact digest must be rejected"
        );
    }

    #[test]
    fn verify_accepts_public_key_array_for_rotation() {
        let temp = TempDir::new("rotation");
        let key_a = temp.join("a.key.json");
        let pub_a = temp.join("a.pub.json");
        let pub_b = temp.join("b.pub.json");
        run_args(&[
            "keygen",
            "--signer-id",
            "key-a",
            "--out",
            key_a.to_str().expect("utf8"),
            "--pub-out",
            pub_a.to_str().expect("utf8"),
        ])
        .expect("keygen a");
        let key_b = temp.join("b.key.json");
        run_args(&[
            "keygen",
            "--signer-id",
            "key-b",
            "--out",
            key_b.to_str().expect("utf8"),
            "--pub-out",
            pub_b.to_str().expect("utf8"),
        ])
        .expect("keygen b");

        let artifacts_dir = temp.join("artifacts");
        let out_dir = temp.join("dist");
        std::fs::create_dir_all(&artifacts_dir).expect("artifacts dir");
        std::fs::write(
            artifacts_dir.join("Pylora_2.0.0_x64-setup.exe"),
            b"windows artifact",
        )
        .expect("write artifact");
        run_args(&[
            "sign",
            "--version",
            "2.0.0",
            "--key",
            key_a.to_str().expect("utf8"),
            "--artifacts-dir",
            artifacts_dir.to_str().expect("utf8"),
            "--out-dir",
            out_dir.to_str().expect("utf8"),
            "--changelog",
            write_manifest_changelog(&temp).to_str().expect("utf8"),
        ])
        .expect("sign");

        let bundle = temp.join("keys.json");
        let key_a_json = std::fs::read_to_string(&pub_a).expect("read pub a");
        let key_b_json = std::fs::read_to_string(&pub_b).expect("read pub b");
        std::fs::write(&bundle, format!("[{key_a_json},{key_b_json}]")).expect("bundle keys");

        let manifest_path = out_dir.join("update-manifest.json");
        let sig_path = out_dir.join("update-manifest.sig");
        assert!(
            run_args(&[
                "verify",
                "--manifest",
                manifest_path.to_str().expect("utf8"),
                "--sig",
                sig_path.to_str().expect("utf8"),
                "--pubkey",
                bundle.to_str().expect("utf8"),
                "--current-version",
                "1.9.0",
                "--artifacts-dir",
                artifacts_dir.to_str().expect("utf8"),
            ])
            .is_ok()
        );
    }

    fn write_manifest_changelog(temp: &TempDir) -> PathBuf {
        let path = temp.join("CHANGELOG.md");
        std::fs::write(
            &path,
            "## [2.0.0] - 2026-06-01\n### Added\n- release signing CLI\n",
        )
        .expect("write changelog");
        path
    }
    #[test]
    fn artifact_filename_accepts_only_single_safe_component() {
        assert_eq!(
            artifact_filename("linux-x86_64", "https://example.com/v1/Pylora.AppImage")
                .expect("valid"),
            "Pylora.AppImage"
        );
        for url in [
            "https://example.com/",
            "https://example.com/.",
            "https://example.com/..",
            "https://example.com/..\\evil.exe",
        ] {
            assert!(
                artifact_filename("linux-x86_64", url).is_err(),
                "must reject {url}"
            );
        }
    }
}
