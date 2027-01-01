//! Optional OS-keychain cache for the active vault's 256-bit master-key handle.
//!
//! The vault password is never stored in the keychain. After a successful
//! unlock the vault exports its 32-byte VMK handle, base64-encodes it with a
//! `vmk-v1:` prefix, and caches that handle instead. A legacy raw passphrase
//! entry is detected, cleared, and treated as stale so the user is prompted to
//! unlock once and store a fresh key handle.
//!
//! Linux hands the value to `secret-tool` over stdin, macOS pipes a
//! `security -i` script over stdin, and Windows reads it from stdin and stores
//! DPAPI (`CurrentUser`) protected bytes under `%LOCALAPPDATA%\pylora\vault-keys`.
//! Reads come back over stdout only and are wrapped in zeroizing buffers.
//!
//! Nothing here is required for the app to work: an absent CLI, a locked
//! keychain or an unsupported platform simply means the user types the vault
//! password (and the vault stays locked until they do).

use std::io::Write;
use std::process::{Command, Stdio};

use pylora_core::Uuid;
use pylora_core::{ExposeSecret, SecretString};
use pylora_vault::crypto::VaultMasterKey;
use zeroize::Zeroizing;

/// Service name every stored item is filed under.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const SERVICE: &str = "pylora-vault";

/// Versioned prefix marking a cached VMK handle rather than a legacy passphrase.
const VMK_PREFIX: &str = "vmk-v1:";

/// Base64 alphabet used by the versioned key-handle format.
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode a 32-byte VMK handle as `vmk-v1:<base64>` inside a zeroizing buffer.
pub(crate) fn encode_vmk_secret(bytes: &[u8; 32]) -> Zeroizing<String> {
    let mut encoded = Zeroizing::new(String::with_capacity(VMK_PREFIX.len() + 44));
    encoded.push_str(VMK_PREFIX);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        encoded.push(BASE64_ALPHABET[(first >> 2) as usize] as char);
        encoded.push(BASE64_ALPHABET[(((first & 0x03) << 4) | (second >> 4)) as usize] as char);
        match chunk.len() {
            3 => {
                encoded.push(
                    BASE64_ALPHABET[(((second & 0x0f) << 2) | (third >> 6)) as usize] as char,
                );
                encoded.push(BASE64_ALPHABET[(third & 0x3f) as usize] as char);
            }
            2 => {
                encoded.push(BASE64_ALPHABET[((second & 0x0f) << 2) as usize] as char);
                encoded.push('=');
            }
            _ => {
                encoded.push('=');
                encoded.push('=');
            }
        }
    }
    encoded
}

/// Decode a stored `vmk-v1:<base64>` value into a zeroizing VMK handle.
///
/// A legacy raw passphrase (anything without the prefix) or malformed payload
/// is rejected so the caller can clear it and prompt once for a fresh unlock.
pub(crate) fn decode_vmk_secret(raw: &str) -> Result<VaultMasterKey, ()> {
    let encoded = raw.strip_prefix(VMK_PREFIX).ok_or(())?;
    if encoded.len() != 44 || !encoded.ends_with('=') || encoded.ends_with("==") {
        return Err(());
    }
    let trimmed = &encoded[..43];
    let mut decoded = Zeroizing::new([0_u8; 32]);
    let mut accumulator = 0_u32;
    let mut bits = 0_u32;
    let mut index = 0_usize;
    for byte in trimmed.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(()),
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if index >= decoded.len() {
                return Err(());
            }
            decoded[index] = ((accumulator >> bits) & 0xff) as u8;
            index += 1;
        }
    }
    if index != decoded.len() || (accumulator & ((1_u32 << bits) - 1)) != 0 {
        return Err(());
    }
    Ok(VaultMasterKey::from_bytes(*decoded))
}

/// Store (or replace) the master-key handle of one vault.
///
/// # Errors
///
/// Returns a user-facing message when the platform keychain CLI is missing or
/// rejects the write. The caller keeps working and only reports the notice.
pub fn store_vault_vmk(
    vault_id: Uuid,
    vault_name: &str,
    vmk_bytes: &[u8; 32],
) -> Result<(), String> {
    let encoded = encode_vmk_secret(vmk_bytes);
    let secret = SecretString::from(encoded.as_str());
    store_secret(vault_id, vault_name, &secret)
}

fn store_secret(vault_id: Uuid, vault_name: &str, secret: &SecretString) -> Result<(), String> {
    // Only the Linux `secret-tool` label uses the vault name; macOS/Windows
    // key items by vault ID alone.
    #[cfg(not(target_os = "linux"))]
    let _ = vault_name;
    #[cfg(target_os = "linux")]
    {
        store_linux(vault_id, vault_name, secret)
    }
    #[cfg(target_os = "macos")]
    {
        store_macos(vault_id, secret)
    }
    #[cfg(target_os = "windows")]
    {
        store_windows(vault_id, secret)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (vault_id, vault_name, secret);
        Err(UNSUPPORTED.to_owned())
    }
}

/// Read one vault's cached master-key handle, clearing stale legacy entries.
///
/// Returns `Ok(None)` when nothing is stored, `Ok(Some(vmk))` for a valid
/// `vmk-v1:` handle, and `Err(message)` after removing a legacy or malformed
/// entry so the caller can prompt the user to unlock once with the password.
///
/// # Errors
///
/// Returns a user-facing message when a legacy raw passphrase or malformed
/// entry was found and cleared; the vault remains locked and the next unlock
/// stores a fresh `vmk-v1:` key handle.
pub fn load_vault_vmk(vault_id: Uuid) -> Result<Option<VaultMasterKey>, String> {
    let Some(secret) = load_secret(vault_id) else {
        return Ok(None);
    };
    match decode_vmk_secret(secret.expose_secret()) {
        Ok(vmk) => Ok(Some(vmk)),
        Err(()) => {
            let _ = delete_vault_vmk(vault_id);
            Err(
                "Saved key is outdated — unlock once with your password to save a new key"
                    .to_owned(),
            )
        }
    }
}

fn load_secret(vault_id: Uuid) -> Option<SecretString> {
    #[cfg(target_os = "linux")]
    {
        load_linux(vault_id)
    }
    #[cfg(target_os = "macos")]
    {
        load_macos(vault_id)
    }
    #[cfg(target_os = "windows")]
    {
        load_windows(vault_id)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = vault_id;
        None
    }
}

/// Delete one vault's saved master-key handle.
///
/// # Errors
///
/// Returns a user-facing message when the platform keychain CLI rejects the
/// deletion.
pub fn delete_vault_vmk(vault_id: Uuid) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        delete_linux(vault_id)
    }
    #[cfg(target_os = "macos")]
    {
        delete_macos(vault_id)
    }
    #[cfg(target_os = "windows")]
    {
        delete_windows(vault_id)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = vault_id;
        Err(UNSUPPORTED.to_owned())
    }
}

/// Whether a key handle is cached for `vault_id`, without reading its value.
#[must_use]
#[cfg_attr(test, allow(dead_code))]
pub fn has_stored_vault_vmk(vault_id: Uuid) -> bool {
    #[cfg(target_os = "linux")]
    {
        // `lookup` prints the secret; its stdout is discarded, so the value
        // never enters this process.
        let Ok(binary) = secret_tool_binary() else {
            return false;
        };
        Command::new(binary)
            .args(lookup_args(vault_id))
            .env_remove("PYLORA_VAULT_PASSPHRASE")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }
    #[cfg(target_os = "macos")]
    {
        // Without `-w` the `security` CLI prints attributes, never the secret.
        Command::new(security_binary())
            .args(["find-generic-password", "-s", SERVICE, "-a"])
            .arg(vault_id.to_string())
            .env_remove("PYLORA_VAULT_PASSPHRASE")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }
    #[cfg(target_os = "windows")]
    {
        vault_key_file(vault_id).is_some_and(|path| path.is_file())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = vault_id;
        false
    }
}

// ---------------------------------------------------------------------------
// Linux: Secret Service via `secret-tool`
// ---------------------------------------------------------------------------

/// Message returned on platforms without a supported keychain CLI.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
const UNSUPPORTED: &str = "the OS keychain is unsupported on this platform";

/// Trusted absolute `secret-tool` path, never a bare name `PATH` could
/// redirect to a planted binary (mirrors `powershell_binary()` on Windows).
#[cfg(target_os = "linux")]
fn secret_tool_binary() -> Result<std::path::PathBuf, String> {
    for candidate in ["/usr/bin/secret-tool", "/usr/local/bin/secret-tool"] {
        if std::path::Path::new(candidate).is_file() {
            return Ok(std::path::PathBuf::from(candidate));
        }
    }
    Err("secret-tool is unavailable: not found at /usr/bin/secret-tool or /usr/local/bin/secret-tool".to_owned())
}

#[cfg(target_os = "linux")]
fn lookup_args(vault_id: Uuid) -> [String; 5] {
    [
        "lookup".to_owned(),
        "service".to_owned(),
        SERVICE.to_owned(),
        "account".to_owned(),
        vault_id.to_string(),
    ]
}

#[cfg(target_os = "linux")]
fn store_linux(vault_id: Uuid, vault_name: &str, secret: &SecretString) -> Result<(), String> {
    let label = Zeroizing::new(format!("Pylora Vault ({vault_name})"));
    let account = vault_id.to_string();
    let mut child = Command::new(secret_tool_binary()?)
        .arg("store")
        .arg("--label")
        .arg(label.as_str())
        .arg("service")
        .arg(SERVICE)
        .arg("account")
        .arg(&account)
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("secret-tool is unavailable: {error}"))?;
    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "secret-tool did not accept stdin".to_owned())?;
        stdin
            .write_all(secret.expose_secret().as_bytes())
            .map_err(|error| format!("cannot write to secret-tool: {error}"))?;
    }
    let status = child
        .wait()
        .map_err(|error| format!("secret-tool did not finish: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "secret-tool exited with {}",
            status.code().unwrap_or(-1)
        ))
    }
}

#[cfg(target_os = "linux")]
fn load_linux(vault_id: Uuid) -> Option<SecretString> {
    let output = Command::new(secret_tool_binary().ok()?)
        .args(lookup_args(vault_id))
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    secret_from_lookup(output.stdout)
}

#[cfg(target_os = "linux")]
fn delete_linux(vault_id: Uuid) -> Result<(), String> {
    let status = Command::new(secret_tool_binary()?)
        .arg("clear")
        .arg("service")
        .arg(SERVICE)
        .arg("account")
        .arg(vault_id.to_string())
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| format!("secret-tool is unavailable: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "secret-tool exited with {}",
            status.code().unwrap_or(-1)
        ))
    }
}

// ---------------------------------------------------------------------------
// Shared: keychain stdout is always zeroizing
// ---------------------------------------------------------------------------

/// Turn keychain stdout into a secret, keeping every buffer zeroizing and
/// stripping only the CLI's trailing line terminator.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn secret_from_lookup(stdout: Vec<u8>) -> Option<SecretString> {
    let bytes = Zeroizing::new(stdout);
    let text = Zeroizing::new(
        String::from_utf8_lossy(&bytes)
            .trim_end_matches(['\r', '\n'])
            .to_owned(),
    );
    if text.is_empty() {
        return None;
    }
    Some(SecretString::from(text.as_str()))
}

// ---------------------------------------------------------------------------
// macOS: Keychain via `security -i`
// ---------------------------------------------------------------------------

/// Trusted absolute `security` binary path, never a bare name `PATH` could
/// redirect to a planted binary (mirrors `powershell_binary()` on Windows).
#[cfg(target_os = "macos")]
fn security_binary() -> std::path::PathBuf {
    std::path::PathBuf::from("/usr/bin/security")
}

/// Quote one `security -i` argument and escape the characters the interactive
/// parser treats specially. The buffer is zeroizing from allocation, sized
/// for worst-case escaping up front, so appending an escape never
/// reallocates an unzeroed heap copy of a passphrase.
#[cfg(target_os = "macos")]
fn security_quote(value: &str) -> Zeroizing<String> {
    let mut escaped = Zeroizing::new(String::with_capacity(value.len() * 2 + 2));
    escaped.push('"');
    for character in value.chars() {
        match character {
            '\\' | '"' => {
                escaped.push('\\');
                escaped.push(character);
            }
            '\n' | '\r' => escaped.push(' '),
            other => escaped.push(other),
        }
    }
    escaped.push('"');
    escaped
}

/// Longest `security -i` script accepted, so a hostile passphrase cannot
/// produce a runaway command line.
#[cfg(target_os = "macos")]
const MAX_SECURITY_SCRIPT_LEN: usize = 4096;

#[cfg(target_os = "macos")]
fn store_macos(vault_id: Uuid, secret: &SecretString) -> Result<(), String> {
    let passphrase = secret.expose_secret();
    // `security -i` reads one command per line and cannot carry these bytes.
    if passphrase.contains(['\n', '\r', '\0']) {
        return Err(
            "the vault password contains a character the security CLI cannot store".to_owned(),
        );
    }
    let account = security_quote(&vault_id.to_string());
    let quoted = security_quote(passphrase);
    let script = Zeroizing::new(format!(
        "add-generic-password -U -s {SERVICE} -a {} -w {}\n",
        account.as_str(),
        quoted.as_str()
    ));
    if script.len() >= MAX_SECURITY_SCRIPT_LEN {
        return Err(format!(
            "the security CLI command exceeds {MAX_SECURITY_SCRIPT_LEN} bytes"
        ));
    }
    let mut child = Command::new(security_binary())
        .arg("-i")
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("the security CLI is unavailable: {error}"))?;
    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "the security CLI did not accept stdin".to_owned())?;
        stdin
            .write_all(script.as_bytes())
            .map_err(|error| format!("cannot write to the security CLI: {error}"))?;
    }
    let status = child
        .wait()
        .map_err(|error| format!("the security CLI did not finish: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "security exited with {}",
            status.code().unwrap_or(-1)
        ))
    }
}

#[cfg(target_os = "macos")]
fn load_macos(vault_id: Uuid) -> Option<SecretString> {
    let output = Command::new(security_binary())
        .args([
            "find-generic-password",
            "-s",
            SERVICE,
            "-a",
            &vault_id.to_string(),
            "-w",
        ])
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    secret_from_lookup(output.stdout)
}

#[cfg(target_os = "macos")]
fn delete_macos(vault_id: Uuid) -> Result<(), String> {
    let status = Command::new(security_binary())
        .args(["delete-generic-password", "-s", SERVICE, "-a"])
        .arg(vault_id.to_string())
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| format!("the security CLI is unavailable: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "security exited with {}",
            status.code().unwrap_or(-1)
        ))
    }
}

// ---------------------------------------------------------------------------
// Windows: DPAPI (`CurrentUser`) protected file under `%LOCALAPPDATA%`
// ---------------------------------------------------------------------------

/// Path of the DPAPI blob holding `vault_id`'s passphrase.
#[cfg(target_os = "windows")]
fn vault_key_file(vault_id: Uuid) -> Option<std::path::PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    Some(
        std::path::PathBuf::from(base)
            .join("pylora")
            .join("vault-keys")
            .join(format!("{vault_id}.bin")),
    )
}

/// Quote a path for a single-quoted PowerShell string literal.
#[cfg(target_os = "windows")]
fn powershell_quote(value: &str) -> String {
    value.replace('\'', "''")
}

/// `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`, never a bare
/// name that `PATH` could redirect to a planted binary.
#[cfg(target_os = "windows")]
fn powershell_binary() -> std::path::PathBuf {
    let root =
        std::env::var_os("SystemRoot").unwrap_or_else(|| std::ffi::OsString::from("C:\\Windows"));
    std::path::PathBuf::from(root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

/// DPAPI helper script shared by store and load, reading/writing the file path
/// it is given.
#[cfg(target_os = "windows")]
fn run_powershell(script: &str, stdin_bytes: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let mut child = Command::new(powershell_binary())
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("PowerShell is unavailable: {error}"))?;
    if let Some(bytes) = stdin_bytes {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "PowerShell did not accept stdin".to_owned())?;
        stdin
            .write_all(bytes)
            .map_err(|error| format!("cannot write to PowerShell: {error}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("PowerShell did not finish: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "PowerShell exited with {}",
            output.status.code().unwrap_or(-1)
        ));
    }
    Ok(output.stdout)
}

#[cfg(target_os = "windows")]
fn store_windows(vault_id: Uuid, secret: &SecretString) -> Result<(), String> {
    let path = vault_key_file(vault_id).ok_or_else(|| "LOCALAPPDATA is unavailable".to_owned())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    }
    let script = format!(
        "$ErrorActionPreference='Stop'; \
         Add-Type -AssemblyName System.Security; \
         $plain=[Console]::In.ReadToEnd(); \
         $bytes=[System.Text.Encoding]::UTF8.GetBytes($plain); \
         $sealed=[System.Security.Cryptography.ProtectedData]::Protect(\
             $bytes,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser); \
         [System.IO.File]::WriteAllBytes('{}', $sealed)",
        powershell_quote(&path.display().to_string())
    );
    run_powershell(&script, Some(secret.expose_secret().as_bytes()))?;
    Ok(())
}

#[cfg(target_os = "windows")]
fn load_windows(vault_id: Uuid) -> Option<SecretString> {
    let path = vault_key_file(vault_id)?;
    if !path.is_file() {
        return None;
    }
    let script = format!(
        "$ErrorActionPreference='Stop'; \
         Add-Type -AssemblyName System.Security; \
         $sealed=[System.IO.File]::ReadAllBytes('{}'); \
         $plain=[System.Security.Cryptography.ProtectedData]::Unprotect(\
             $sealed,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser); \
         [Console]::Out.Write([System.Text.Encoding]::UTF8.GetString($plain))",
        powershell_quote(&path.display().to_string())
    );
    let bytes = run_powershell(&script, None).ok()?;
    secret_from_lookup(bytes)
}

#[cfg(target_os = "windows")]
fn delete_windows(vault_id: Uuid) -> Result<(), String> {
    let path = vault_key_file(vault_id).ok_or_else(|| "LOCALAPPDATA is unavailable".to_owned())?;
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("cannot delete {}: {error}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmk_secret_round_trips_with_versioned_prefix() {
        let bytes = [0x42_u8; 32];
        let encoded = encode_vmk_secret(&bytes);
        assert!(encoded.starts_with("vmk-v1:"), "{}", encoded.as_str());
        let decoded = decode_vmk_secret(encoded.as_str()).expect("decode vmk");
        assert_eq!(decoded.as_bytes(), &bytes);
    }

    #[test]
    fn legacy_raw_passphrase_is_rejected_as_stale() {
        assert!(decode_vmk_secret("correct horse battery staple").is_err());
        assert!(decode_vmk_secret("vmk-v1:not-base64").is_err());
    }

    /// The account attribute is always the vault's UUID string.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_lookup_is_scoped_to_the_vault_id() {
        let id = Uuid::from_u128(0x0dd0_0000_0000_0000_0000_0000_0000_dead);
        assert_eq!(
            lookup_args(id),
            [
                "lookup".to_owned(),
                "service".to_owned(),
                "pylora-vault".to_owned(),
                "account".to_owned(),
                id.to_string(),
            ]
        );
    }

    /// Quotes and backslashes never break the `security -i` script.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_script_arguments_are_quoted_and_escaped() {
        assert_eq!(security_quote("plain").as_str(), "\"plain\"");
        assert_eq!(security_quote("p@ss\"word").as_str(), "\"p@ss\\\"word\"");
        assert_eq!(security_quote("back\\slash").as_str(), "\"back\\\\slash\"");
        assert_eq!(security_quote("two\nlines").as_str(), "\"two lines\"");
    }

    /// A single quote in a path stays a literal inside the PowerShell string.
    #[cfg(target_os = "windows")]
    #[test]
    fn windows_script_paths_escape_single_quotes() {
        assert_eq!(
            powershell_quote("C:\\keys\\vault.bin"),
            "C:\\keys\\vault.bin"
        );
        assert_eq!(powershell_quote("C:\\it's\\v.bin"), "C:\\it''s\\v.bin");
    }
}
