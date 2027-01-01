//! Read-only OS keychain lookup for a cached vault master-key handle.
//!
//! Mirrors the desktop app's `service: "pylora-vault"` / account = vault UUID /
//! `vmk-v1:<base64>` convention so an encrypted vault unlocked and cached by
//! the GUI can be opened by the MCP connector without re-entering a password.
//! Only reads are performed here; the connector never writes or deletes keys.

use pylora_core::Uuid;

use pylora_vault::crypto::VaultMasterKey;

#[cfg(any(target_os = "linux", target_os = "macos"))]
const SERVICE: &str = "pylora-vault";
const VMK_PREFIX: &str = "vmk-v1:";

/// Read one vault's cached VMK handle. Missing, legacy, or malformed entries
/// yield `Ok(None)` so the caller can fall back to explicit unlock methods.
pub fn load_vault_vmk(vault_id: Uuid) -> Result<Option<VaultMasterKey>, String> {
    let Some(raw) = load_raw(vault_id) else {
        return Ok(None);
    };
    Ok(decode_vmk_secret(raw.as_str()))
}

#[cfg(target_os = "linux")]
fn load_raw(vault_id: Uuid) -> Option<zeroize::Zeroizing<String>> {
    use std::process::{Command, Stdio};
    let binary = secret_tool_binary()?;
    let output = Command::new(binary)
        .args([
            "lookup",
            "service",
            SERVICE,
            "account",
            &vault_id.to_string(),
        ])
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    trim_output(output.stdout)
}

#[cfg(target_os = "linux")]
fn secret_tool_binary() -> Option<std::path::PathBuf> {
    for candidate in ["/usr/bin/secret-tool", "/usr/local/bin/secret-tool"] {
        let path = std::path::Path::new(candidate);
        if path.is_file() {
            return Some(path.to_path_buf());
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn load_raw(vault_id: Uuid) -> Option<zeroize::Zeroizing<String>> {
    use std::process::{Command, Stdio};
    let output = Command::new("/usr/bin/security")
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
    trim_output(output.stdout)
}

#[cfg(target_os = "windows")]
fn load_raw(vault_id: Uuid) -> Option<zeroize::Zeroizing<String>> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let base = std::env::var_os("LOCALAPPDATA")?;
    let path = std::path::PathBuf::from(base)
        .join("pylora")
        .join("vault-keys")
        .join(format!("{vault_id}.bin"));
    if !path.is_file() {
        return None;
    }
    let escaped = path.display().to_string().replace('\'', "''");
    let script = format!(
        "$ErrorActionPreference='Stop'; \
         Add-Type -AssemblyName System.Security; \
         $sealed=[System.IO.File]::ReadAllBytes('{escaped}'); \
         $plain=[System.Security.Cryptography.ProtectedData]::Unprotect(\
         $sealed,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser); \
         [Console]::Out.Write([System.Text.Encoding]::UTF8.GetString($plain))"
    );
    let root =
        std::env::var_os("SystemRoot").unwrap_or_else(|| std::ffi::OsString::from("C:\\Windows"));
    let binary = std::path::PathBuf::from(root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    let mut child = Command::new(binary)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"");
    }
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    trim_output(output.stdout)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn load_raw(_vault_id: Uuid) -> Option<zeroize::Zeroizing<String>> {
    None
}

fn trim_output(bytes: Vec<u8>) -> Option<zeroize::Zeroizing<String>> {
    let bytes = zeroize::Zeroizing::new(bytes);
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b'\r' | b'\n') {
        end -= 1;
    }
    if end == 0 {
        return None;
    }
    let text = std::str::from_utf8(&bytes[..end]).ok()?;
    Some(zeroize::Zeroizing::new(text.to_owned()))
}

fn decode_vmk_secret(raw: &str) -> Option<VaultMasterKey> {
    use zeroize::Zeroizing;
    let encoded = raw.strip_prefix(VMK_PREFIX)?;
    if encoded.len() != 44 || !encoded.ends_with('=') || encoded.ends_with("==") {
        return None;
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
            _ => return None,
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if index >= decoded.len() {
                return None;
            }
            decoded[index] = ((accumulator >> bits) & 0xff) as u8;
            index += 1;
        }
    }
    if index != decoded.len() || (accumulator & ((1_u32 << bits) - 1)) != 0 {
        return None;
    }
    Some(VaultMasterKey::from_bytes(*decoded))
}
