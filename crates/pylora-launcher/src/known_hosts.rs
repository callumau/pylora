//! Inspection of the user's OpenSSH `known_hosts` file.
//!
//! The file is treated as untrusted input: parsing is total (malformed lines
//! are skipped), markers and hashed host entries are preserved, and lookups
//! match OpenSSH's hostname/port keying without ever trusting file contents as
//! command input.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use pylora_core::CoreError;

/// One parsed `known_hosts` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostEntry {
    pub host_patterns: Vec<String>,
    pub key_type: String,
    pub key_base64: String,
    pub is_hashed: bool,
    pub is_revoked: bool,
    pub is_cert_authority: bool,
    pub line_number: usize,
}

/// Parse `known_hosts` text into entries, skipping blank lines, comments, and
/// malformed lines.
#[must_use]
pub fn parse_known_hosts(content: &str) -> Vec<KnownHostEntry> {
    let mut entries = Vec::new();

    for (index, raw_line) in content.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let mut tokens = line.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };

        let (marker, host_field) = if first.starts_with('@') {
            let Some(host_field) = tokens.next() else {
                continue;
            };
            (Some(first), Some(host_field))
        } else {
            (None, Some(first))
        };
        let Some(host_field) = host_field else {
            continue;
        };

        let is_revoked = marker == Some("@revoked");
        let is_cert_authority = marker == Some("@cert-authority");
        if marker.is_some() && !is_revoked && !is_cert_authority {
            continue;
        }

        let Some(key_type) = tokens.next() else {
            continue;
        };
        let Some(key_base64) = tokens.next() else {
            continue;
        };
        if key_type.starts_with('@') {
            continue;
        }

        let host_patterns: Vec<String> = host_field
            .split(',')
            .filter(|pattern| !pattern.is_empty())
            .map(str::to_owned)
            .collect();
        if host_patterns.is_empty() {
            continue;
        }
        let is_hashed = host_patterns.iter().any(|pattern| pattern.starts_with('|'));

        entries.push(KnownHostEntry {
            host_patterns,
            key_type: key_type.to_owned(),
            key_base64: key_base64.to_owned(),
            is_hashed,
            is_revoked,
            is_cert_authority,
            line_number,
        });
    }

    entries
}

/// Return the `known_hosts` entries that apply to `host` (and optional `port`).
///
/// A missing file is an empty result; any other read failure is reported.
///
/// # Errors
///
/// Returns [`CoreError::Adapter`] when the file exists but cannot be read.
pub fn lookup_known_host(
    path: &Path,
    host: &str,
    port: Option<u16>,
) -> Result<Vec<KnownHostEntry>, CoreError> {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(CoreError::Adapter(format!(
                "failed to read known_hosts '{}': {error}",
                path.display()
            )));
        }
    };
    let effective_port = port.unwrap_or(22);
    Ok(parse_known_hosts(&content)
        .into_iter()
        .filter(|entry| entry_matches(entry, host, effective_port))
        .collect())
}

fn entry_matches(entry: &KnownHostEntry, host: &str, port: u16) -> bool {
    let lookup_key = if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    };

    let mut positive_match = false;
    let mut has_positive_pattern = false;
    for pattern in &entry.host_patterns {
        if let Some(negated) = pattern.strip_prefix('!') {
            if pattern_target_matches(negated, host, port, &lookup_key) {
                return false;
            }
            continue;
        }
        has_positive_pattern = true;
        if pattern_target_matches(pattern, host, port, &lookup_key) {
            positive_match = true;
        }
    }
    has_positive_pattern && positive_match
}

fn pattern_target_matches(pattern: &str, host: &str, port: u16, lookup_key: &str) -> bool {
    if pattern.starts_with("|1|") {
        return hashed_pattern_matches(pattern, lookup_key);
    }

    if let Some(bracketed) = pattern.strip_prefix('[') {
        let Some((pattern_host, pattern_port)) = bracketed.split_once("]:") else {
            return false;
        };
        let Ok(pattern_port) = pattern_port.parse::<u16>() else {
            return false;
        };
        return pattern_port == port && hostname_pattern_matches(pattern_host, host);
    }

    port == 22 && hostname_pattern_matches(pattern, host)
}

fn hostname_pattern_matches(pattern: &str, host: &str) -> bool {
    wildcard_match(pattern, host)
}

fn hashed_pattern_matches(pattern: &str, lookup_key: &str) -> bool {
    let Some(rest) = pattern.strip_prefix("|1|") else {
        return false;
    };
    let Some((salt_b64, hash_b64)) = rest.split_once('|') else {
        return false;
    };
    let Some(salt) = base64_decode(salt_b64) else {
        return false;
    };
    let Some(expected) = base64_decode(hash_b64) else {
        return false;
    };
    let computed = hmac_sha1(&salt, lookup_key.as_bytes());
    if computed.len() != expected.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in computed.iter().zip(expected.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern
        .chars()
        .map(|character| character.to_ascii_lowercase())
        .collect();
    let text: Vec<char> = text
        .chars()
        .map(|character| character.to_ascii_lowercase())
        .collect();
    let (mut pattern_index, mut text_index) = (0, 0);
    let mut star_index = None;
    let mut star_text_index = 0;

    while text_index < text.len() {
        if pattern_index < pattern.len()
            && (pattern[pattern_index] == text[text_index] || pattern[pattern_index] == '?')
        {
            pattern_index += 1;
            text_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == '*' {
            star_index = Some(pattern_index);
            pattern_index += 1;
            star_text_index = text_index;
        } else if let Some(star) = star_index {
            pattern_index = star + 1;
            star_text_index += 1;
            text_index = star_text_index;
        } else {
            return false;
        }
    }
    while pattern_index < pattern.len() && pattern[pattern_index] == '*' {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in input.bytes() {
        if byte == b'=' {
            continue;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let byte = u8::try_from((buffer >> bits) & 0xFF).ok()?;
            output.push(byte);
        }
    }
    Some(output)
}

fn sha1(message: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = u64::try_from(message.len()).map_or(u64::MAX, |len| len.wrapping_mul(8));

    let mut padded = Vec::with_capacity(message.len() + 72);
    padded.extend_from_slice(message);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = padded.as_chunks::<64>();
    for chunk in blocks {
        let mut words = [0_u32; 80];
        for (index, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            words[index] = u32::from_be_bytes(*word);
        }
        for index in 16..80 {
            words[index] =
                (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                    .rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) =
            (state[0], state[1], state[2], state[3], state[4]);
        for (index, &word) in words.iter().enumerate() {
            let (function, constant) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(function)
                .wrapping_add(e)
                .wrapping_add(constant)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }

    let mut output = [0_u8; 20];
    for (index, word) in state.iter().enumerate() {
        output[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    output
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut block = [0_u8; 64];
    if key.len() > 64 {
        let digest = sha1(key);
        block[..20].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend(block.iter().map(|byte| byte ^ 0x36));
    inner.extend_from_slice(data);
    let inner_digest = sha1(&inner);

    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend(block.iter().map(|byte| byte ^ 0x5C));
    outer.extend_from_slice(&inner_digest);
    sha1(&outer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "pylora-known-hosts-{}-{nanos}-{}",
                std::process::id(),
                TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn base64_encode(input: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut output = String::new();
        for chunk in input.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
            let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
            let triple = (b0 << 16) | (b1 << 8) | b2;
            output.push(char::from(ALPHABET[((triple >> 18) & 0x3F) as usize]));
            output.push(char::from(ALPHABET[((triple >> 12) & 0x3F) as usize]));
            if chunk.len() > 1 {
                output.push(char::from(ALPHABET[((triple >> 6) & 0x3F) as usize]));
            } else {
                output.push('=');
            }
            if chunk.len() > 2 {
                output.push(char::from(ALPHABET[(triple & 0x3F) as usize]));
            } else {
                output.push('=');
            }
        }
        output
    }

    #[test]
    fn sha1_and_hmac_match_rfc_vectors() {
        let digest = sha1(b"abc");
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, "a9993e364706816aba3e25717850c26c9cd0d89d");

        let mac = hmac_sha1(&[0x0b; 20], b"Hi There");
        let hex: String = mac.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, "b617318655057264e28bc0b6fb378c8ef146be00");
    }

    #[test]
    fn parses_markers_patterns_and_hashed_entries() {
        let content = "\
# comment
[example.com]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest
@revoked * ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQTest
@cert-authority *.example.com ssh-ed25519 AAAACert
|1|c2FsdA==|aGFzaA== ssh-ed25519 AAAAHashed
bad line
";
        let entries = parse_known_hosts(content);
        assert_eq!(entries.len(), 4);

        assert_eq!(entries[0].line_number, 2);
        assert_eq!(entries[0].host_patterns, ["[example.com]:2222"]);
        assert!(!entries[0].is_hashed);
        assert!(!entries[0].is_revoked);

        assert_eq!(entries[1].line_number, 3);
        assert!(entries[1].is_revoked);

        assert_eq!(entries[2].line_number, 4);
        assert!(entries[2].is_cert_authority);

        assert_eq!(entries[3].line_number, 5);
        assert!(entries[3].is_hashed);
    }

    #[test]
    fn lookup_matches_bracketed_port_revoked_and_wildcard_entries() {
        let temp = TempDir::new();
        let path = temp.0.join("known_hosts");
        fs::write(
            &path,
            "\
[example.com]:2222 ssh-ed25519 AAAA2222
example.com ssh-ed25519 AAAA22
@revoked [example.com]:2222 ssh-rsa AAAAREVOKED
*.internal ssh-ed25519 AAAAWILDCARD
!bad.internal,*.internal ssh-ed25519 AAAANEGATED
",
        )
        .expect("write known_hosts");

        let port_matches = lookup_known_host(&path, "example.com", Some(2222)).expect("lookup");
        assert_eq!(port_matches.len(), 2);
        assert!(port_matches.iter().any(|entry| entry.is_revoked));

        let default_matches = lookup_known_host(&path, "example.com", None).expect("lookup");
        assert_eq!(default_matches.len(), 1);
        assert_eq!(default_matches[0].key_type, "ssh-ed25519");

        let wildcard = lookup_known_host(&path, "db.internal", Some(22)).expect("lookup");
        assert_eq!(wildcard.len(), 2);
        let negated = lookup_known_host(&path, "bad.internal", Some(22)).expect("lookup");
        assert_eq!(negated.len(), 1);
    }

    #[test]
    fn lookup_matches_hashed_host_entries() {
        let salt = b"pylora-test-salt";
        let lookup_key = "[hashed.example.com]:2200";
        let hash = hmac_sha1(salt, lookup_key.as_bytes());
        let entry = format!(
            "|1|{}|{} ssh-ed25519 AAAAHash",
            base64_encode(salt),
            base64_encode(&hash)
        );

        let temp = TempDir::new();
        let path = temp.0.join("known_hosts");
        fs::write(&path, entry).expect("write known_hosts");

        let matches = lookup_known_host(&path, "hashed.example.com", Some(2200)).expect("lookup");
        assert_eq!(matches.len(), 1);
        assert!(matches[0].is_hashed);

        let wrong_port =
            lookup_known_host(&path, "hashed.example.com", Some(2201)).expect("lookup");
        assert!(wrong_port.is_empty());
    }

    #[test]
    fn missing_known_hosts_file_is_empty() {
        let path = std::env::temp_dir().join("pylora-known-hosts-does-not-exist");
        assert_eq!(
            lookup_known_host(&path, "example.com", None).expect("missing file"),
            Vec::new()
        );
    }
}
