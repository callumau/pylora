//! Best-effort secret redaction for terminal transcripts.
//!
//! Every artifact of a session (`.raw`, `.log`, and `.cast`) passes through
//! [`SecretRedactor`] before it reaches disk, so a password echoed by a CLI, a
//! token printed by an API client, or a PEM private key `cat`-ed over SSH never
//! lands in a transcript in plaintext.
//!
//! Redaction is deliberately pattern based and conservative: it only rewrites
//! values that follow a well-known secret shape, so ordinary device output such
//! as `%LINK-3-UPDOWN Gi1/0/1: keepalive rx=42` passes through untouched.
//! Known secrets registered by the caller are scrubbed verbatim, longest first.

use std::fmt;

use zeroize::Zeroizing;

/// Placeholder substituted for a redacted secret.
pub const REDACTED: &str = "[REDACTED]";
/// Placeholder that replaces a multiline PEM private key block.
pub const REDACTED_PRIVATE_KEY: &str = "[REDACTED_PRIVATE_KEY]";

/// Minimum length of the random tail that must follow a token prefix.
const MIN_TOKEN_TAIL: usize = 10;

/// Assignment keys whose value is treated as a secret.
///
/// Ordered longest first so a shorter key never shadows a longer one.
const SECRET_KEYS: [&str; 14] = [
    "client_secret",
    "refresh_token",
    "access_token",
    "private_key",
    "passphrase",
    "secret_key",
    "access_key",
    "auth_token",
    "password",
    "api_key",
    "apikey",
    "passwd",
    "secret",
    "token",
];

/// Bytes that can begin a redaction pattern; everything else is copied through.
const INTERESTING: [bool; 256] = {
    let mut table = [false; 256];
    let mut index = 0;
    while index < 256 {
        table[index] = matches!(
            index as u8,
            b'a' | b'A'
                | b'c'
                | b'C'
                | b'e'
                | b'E'
                | b'g'
                | b'G'
                | b'o'
                | b'O'
                | b'p'
                | b'P'
                | b'r'
                | b'R'
                | b's'
                | b'S'
                | b't'
                | b'T'
                | b'x'
                | b'X'
        );
        index += 1;
    }
    table
};

/// Streaming redactor for one session's byte stream.
///
/// The redactor is stateful: a PEM private key block that starts in one chunk
/// stays suppressed until its `-----END ... PRIVATE KEY-----` line arrives in a
/// later chunk.
#[derive(Default)]
pub struct SecretRedactor {
    /// Literal secrets to scrub, sorted longest first.
    known_secrets: Vec<Zeroizing<String>>,
    /// Whether a multiline PEM private key block is currently open.
    in_pem_block: bool,
}

impl SecretRedactor {
    /// Create a redactor with no known secrets.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a literal secret that must never reach a log artifact.
    ///
    /// Empty strings are ignored; duplicates are collapsed so a secret cannot
    /// end up inside its own longer variant.
    pub fn add_known_secret(&mut self, secret: impl Into<String>) {
        let secret = Zeroizing::new(secret.into());
        if secret.is_empty() || self.known_secrets.contains(&secret) {
            return;
        }
        self.known_secrets.push(secret);
        self.known_secrets
            .sort_by_key(|known| std::cmp::Reverse(known.len()));
    }

    /// Redact one raw PTY chunk.
    ///
    /// Valid UTF-8 is redacted losslessly; other byte streams are redacted
    /// through a lossy conversion, which is acceptable for a transcript.
    pub fn redact_bytes(&mut self, bytes: &[u8]) -> Vec<u8> {
        match std::str::from_utf8(bytes) {
            Ok(text) => self.redact_str(text).into_bytes(),
            Err(_) => self
                .redact_str(&String::from_utf8_lossy(bytes))
                .into_bytes(),
        }
    }

    /// Redact one text chunk, keeping line structure intact.
    pub fn redact_str(&mut self, input: &str) -> String {
        if input.is_empty() {
            return String::new();
        }

        let mut replaced;
        let mut text = input;
        if !self.known_secrets.is_empty() {
            replaced = input.to_owned();
            for secret in &self.known_secrets {
                if replaced.contains(secret.as_str()) {
                    replaced = replaced.replace(secret.as_str(), REDACTED);
                }
            }
            text = &replaced;
        }

        let mut output = String::with_capacity(text.len());
        let mut rest = text;
        while !rest.is_empty() {
            let (line, newline, tail) = match rest.find('\n') {
                Some(index) => (&rest[..index], true, &rest[index + 1..]),
                None => (rest, false, ""),
            };
            rest = tail;
            self.redact_line(line, newline, &mut output);
        }
        output
    }

    /// Redact one line, tracking PEM private key blocks across chunks.
    fn redact_line(&mut self, line: &str, newline: bool, output: &mut String) {
        if self.in_pem_block {
            if is_pem_end(line) {
                self.in_pem_block = false;
            }
            return;
        }
        if is_pem_begin(line) {
            self.in_pem_block = true;
            output.push_str(REDACTED_PRIVATE_KEY);
            if newline {
                output.push('\n');
            }
            return;
        }
        redact_line_matches(line, output);
        if newline {
            output.push('\n');
        }
    }
}

impl fmt::Debug for SecretRedactor {
    /// Never render registered secrets, only how many are held.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretRedactor")
            .field("known_secrets", &self.known_secrets.len())
            .field("in_pem_block", &self.in_pem_block)
            .finish()
    }
}

/// Copy `line` to `output`, replacing every matched secret range.
fn redact_line_matches(line: &str, output: &mut String) {
    let bytes = line.as_bytes();
    let mut copy_from = 0;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let matched = if byte == b':' {
            url_credential_range(bytes, index)
        } else if INTERESTING[usize::from(byte)] && (index == 0 || !is_word_byte(bytes[index - 1]))
        {
            match_redaction(bytes, index)
        } else {
            None
        };

        if let Some((start, end)) = matched {
            output.push_str(&line[copy_from..start]);
            output.push_str(REDACTED);
            copy_from = end;
            index = end;
        } else {
            index += 1;
        }
    }
    output.push_str(&line[copy_from..]);
}

/// Try every redaction rule anchored at `start`.
fn match_redaction(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    if let Some(end) = match_prefixed_token(bytes, start) {
        return Some((start, end));
    }
    if let Some(range) = match_authorization(bytes, start) {
        return Some(range);
    }
    if let Some(range) = match_network_secret(bytes, start) {
        return Some(range);
    }
    match_key_value(bytes, start)
}

/// Well-known prefixed tokens (AWS keys, GitHub/GitLab/Slack/Stripe/OpenAI/
/// 1Password tokens, and JWTs). The whole token is reported for replacement.
fn match_prefixed_token(bytes: &[u8], start: usize) -> Option<usize> {
    let rest = &bytes[start..];

    for prefix in ["AKIA", "ASIA", "AIDA", "AROA"] {
        if rest.starts_with(prefix.as_bytes()) {
            let body = start + prefix.len();
            let end = body + 16;
            if end <= bytes.len()
                && bytes[body..end]
                    .iter()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
                && !bytes
                    .get(end)
                    .is_some_and(|byte| byte.is_ascii_alphanumeric())
            {
                return Some(end);
            }
        }
    }

    for prefix in ["github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        if rest.starts_with(prefix.as_bytes())
            && let Some(end) = consume_tail(bytes, start + prefix.len(), is_github_char)
        {
            return Some(end);
        }
    }

    for (prefix, allowed) in [
        ("glpat-", is_token_char as fn(u8) -> bool),
        ("xoxb-", is_slack_char as fn(u8) -> bool),
        ("xoxp-", is_slack_char as fn(u8) -> bool),
        ("xoxa-", is_slack_char as fn(u8) -> bool),
        ("xoxr-", is_slack_char as fn(u8) -> bool),
        ("xoxs-", is_slack_char as fn(u8) -> bool),
        ("sk_live_", is_base62_char as fn(u8) -> bool),
        ("rk_live_", is_base62_char as fn(u8) -> bool),
        ("pk_live_", is_base62_char as fn(u8) -> bool),
        ("sk-ant-", is_token_char as fn(u8) -> bool),
        ("sk-proj-", is_token_char as fn(u8) -> bool),
        ("ops_", is_token_char as fn(u8) -> bool),
    ] {
        if rest.starts_with(prefix.as_bytes())
            && let Some(end) = consume_tail(bytes, start + prefix.len(), allowed)
        {
            return Some(end);
        }
    }

    match_jwt(bytes, start)
}

/// JSON Web Token: three dot-separated base64url segments.
fn match_jwt(bytes: &[u8], start: usize) -> Option<usize> {
    if !bytes[start..].starts_with(b"eyJ") {
        return None;
    }

    let mut index = start;
    while index < bytes.len() && is_token_char(bytes[index]) {
        index += 1;
    }
    if index - start < MIN_TOKEN_TAIL || bytes.get(index) != Some(&b'.') {
        return None;
    }

    index += 1;
    let second = index;
    while index < bytes.len() && is_token_char(bytes[index]) {
        index += 1;
    }
    if index - second < MIN_TOKEN_TAIL || bytes.get(index) != Some(&b'.') {
        return None;
    }

    index += 1;
    let third = index;
    while index < bytes.len() && is_token_char(bytes[index]) {
        index += 1;
    }
    (index > third).then_some(index)
}

/// `Authorization: Bearer <token>` / `Authorization: Basic <token>` headers.
fn match_authorization(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    const KEY: &str = "authorization:";
    if !starts_with_ignore_case(bytes, start, KEY) {
        return None;
    }

    let mut index = start + KEY.len();
    while bytes
        .get(index)
        .is_some_and(|byte| byte.is_ascii_whitespace())
    {
        index += 1;
    }

    for scheme in ["bearer", "basic"] {
        if !starts_with_ignore_case(bytes, index, scheme) {
            continue;
        }
        let mut token_start = index + scheme.len();
        if !bytes
            .get(token_start)
            .is_some_and(|byte| byte.is_ascii_whitespace())
        {
            continue;
        }
        while bytes
            .get(token_start)
            .is_some_and(|byte| byte.is_ascii_whitespace())
        {
            token_start += 1;
        }
        let mut end = token_start;
        while end < bytes.len() && !bytes[end].is_ascii_whitespace() {
            end += 1;
        }
        let token = &bytes[token_start..end];
        return (!token.is_empty() && token != REDACTED.as_bytes()).then_some((token_start, end));
    }
    None
}

/// Network device config secrets: `enable secret ...`, `password 7 ...`, and
/// `pre-shared-key ...` consume the rest of the line.
fn match_network_secret(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    for keyword in ["enable secret ", "password 7 ", "pre-shared-key "] {
        if starts_with_ignore_case(bytes, start, keyword) {
            return rest_of_line(bytes, start + keyword.len());
        }
    }
    None
}

/// `key = value` / `key: value` assignments for secret-shaped key names.
fn match_key_value(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    for key in SECRET_KEYS {
        if !starts_with_ignore_case(bytes, start, key) {
            continue;
        }
        let mut index = start + key.len();
        while bytes.get(index) == Some(&b' ') {
            index += 1;
        }
        if !matches!(bytes.get(index), Some(b'=') | Some(b':')) {
            continue;
        }
        index += 1;
        while bytes.get(index) == Some(&b' ') {
            index += 1;
        }
        if index >= bytes.len() {
            continue;
        }

        let (value_start, value_end) = match bytes[index] {
            quote @ (b'"' | b'\'') => {
                let inner = index + 1;
                (
                    inner,
                    bytes[inner..]
                        .iter()
                        .position(|byte| *byte == quote)
                        .map_or(bytes.len(), |offset| inner + offset),
                )
            }
            _ => {
                let mut end = index;
                while end < bytes.len() && !is_value_terminator(bytes[end]) {
                    end += 1;
                }
                (index, end)
            }
        };

        let value = &bytes[value_start..value_end];
        if value.is_empty() || value == REDACTED.as_bytes() {
            continue;
        }
        return Some((value_start, value_end));
    }
    None
}

/// `scheme://user:password@host` credentials; the password is replaced.
fn url_credential_range(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    if !bytes[start..].starts_with(b"://") {
        return None;
    }

    let mut index = start + 3;
    let user_start = index;
    while index < bytes.len() && !is_url_delimiter(bytes[index]) {
        index += 1;
    }
    if index == user_start || bytes.get(index) != Some(&b':') {
        return None;
    }

    let password_start = index + 1;
    let mut end = password_start;
    while end < bytes.len() && !is_url_delimiter(bytes[end]) {
        end += 1;
    }
    (end > password_start && bytes.get(end) == Some(&b'@')).then_some((password_start, end))
}

/// Consume the token tail after a prefix, requiring [`MIN_TOKEN_TAIL`] bytes.
fn consume_tail(bytes: &[u8], from: usize, allowed: impl Fn(u8) -> bool) -> Option<usize> {
    let mut end = from;
    while end < bytes.len() && allowed(bytes[end]) {
        end += 1;
    }
    (end - from >= MIN_TOKEN_TAIL).then_some(end)
}

/// Replace everything from `from` to the end of the line, keeping trailing
/// whitespace so transcript formatting survives.
fn rest_of_line(bytes: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut begin = from;
    while begin < bytes.len() && bytes[begin].is_ascii_whitespace() {
        begin += 1;
    }
    let mut end = bytes.len();
    while end > begin && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    (end > begin).then_some((begin, end))
}

fn is_pem_begin(line: &str) -> bool {
    line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----")
}

fn is_pem_end(line: &str) -> bool {
    line.contains("-----END ") && line.contains("PRIVATE KEY-----")
}

fn starts_with_ignore_case(bytes: &[u8], at: usize, needle: &str) -> bool {
    bytes.len() >= at + needle.len()
        && bytes[at..at + needle.len()].eq_ignore_ascii_case(needle.as_bytes())
}

/// Byte that would make a preceding word continue rather than end.
fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

/// Characters allowed inside base64url-ish token tails.
fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

/// GitHub token tails also allow `_` but no `-`.
fn is_github_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Slack token tails are alphanumeric with dashes.
fn is_slack_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-'
}

/// Stripe live keys are plain alphanumeric.
fn is_base62_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

/// Delimiter that ends the user or password part of a URL authority.
fn is_url_delimiter(byte: u8) -> bool {
    matches!(byte, b'@' | b'/' | b'?' | b'#' | b'[' | b']' | b':') || byte.is_ascii_whitespace()
}

/// Byte that ends an unquoted `key=value` value.
fn is_value_terminator(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, 0x1b | b',' | b';')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redact(input: &str) -> String {
        SecretRedactor::new().redact_str(input)
    }

    #[test]
    fn known_secrets_are_scrubbed_longest_first() {
        let mut redactor = SecretRedactor::new();
        redactor.add_known_secret("hunter2");
        redactor.add_known_secret("hunter2-and-more");
        redactor.add_known_secret("");
        assert_eq!(
            redactor.redact_str("a hunter2-and-more b hunter2 c"),
            "a [REDACTED] b [REDACTED] c"
        );
        assert_eq!(redactor.redact_bytes(b"pw=hunter2\n"), b"pw=[REDACTED]\n");
        assert!(!format!("{redactor:?}").contains("hunter2"));
    }

    #[test]
    fn pem_private_key_is_suppressed_across_chunks() {
        let mut redactor = SecretRedactor::new();
        let mut output = redactor
            .redact_str("before\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA");
        output.push_str(
            &redactor.redact_str("AAAB\nAAAA\n-----END OPENSSH PRIVATE KEY-----\nafter\n"),
        );
        assert_eq!(output, "before\n[REDACTED_PRIVATE_KEY]\nafter\n");

        // A fresh block is detected again after the first one closed.
        assert_eq!(
            redactor.redact_str(
                "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n"
            ),
            "[REDACTED_PRIVATE_KEY]\n"
        );
    }

    #[test]
    fn well_known_tokens_are_redacted() {
        let cases = [
            "aws AKIAIOSFODNN7EXAMPLE done",
            "aws ASIAIOSFODNN7EXAMPLE done",
            "gh ghp_0123456789abcdefABCDEF done",
            "gh gho_0123456789abcdef done",
            "gh github_pat_11ABCDEFG0123456789_abcdefghij done",
            "gl glpat-0123456789abcdef done",
            "slack xoxb-0123456789-abcdefghij done",
            "stripe sk_live_0123456789abcdef done",
            "stripe rk_live_0123456789abcdef done",
            "openai sk-proj-0123456789_abcdef done",
            "anthropic sk-ant-0123456789_abcdef done",
            "1password ops_0123456789_abcdef done",
        ];
        for case in cases {
            let output = redact(case);
            assert!(
                output.contains(REDACTED),
                "{case:?} must be redacted, got {output:?}"
            );
            assert!(
                !output.contains('-') || !case.contains("xoxb"),
                "prefix must be gone: {output:?}"
            );
        }

        // A JWT is three dot-separated base64url segments (built at runtime so
        // secret scanners do not flag this fixture).
        let jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "dBjftJe-ever"
        );
        assert_eq!(redact(&format!("jwt {jwt} done")), "jwt [REDACTED] done");

        assert_eq!(
            redact("curl -H 'x: ghp_0123456789abcdef' url"),
            "curl -H 'x: [REDACTED]' url"
        );
        // Too short to be a real token: left alone.
        assert_eq!(redact("ghp_short"), "ghp_short");
    }

    #[test]
    fn authorization_headers_are_redacted() {
        assert_eq!(
            redact("Authorization: Bearer abc.def.ghi"),
            "Authorization: Bearer [REDACTED]"
        );
        assert_eq!(
            redact("authorization:basic dXNlcjpwYXNz"),
            "authorization:basic [REDACTED]"
        );
        assert_eq!(
            redact("AUTHORIZATION:   Bearer\ttok123"),
            "AUTHORIZATION:   Bearer\t[REDACTED]"
        );
    }

    #[test]
    fn url_credentials_are_redacted() {
        assert_eq!(
            redact("https://alice:s3cret@example.com/repo"),
            "https://alice:[REDACTED]@example.com/repo"
        );
        assert_eq!(
            redact("ssh://root:hunter2@192.0.2.1:22/"),
            "ssh://root:[REDACTED]@192.0.2.1:22/"
        );
        // A plain port is not a credential.
        assert_eq!(
            redact("https://example.com:8443/path"),
            "https://example.com:8443/path"
        );
    }

    #[test]
    fn key_value_assignments_are_redacted() {
        assert_eq!(redact("password=hunter2"), "password=[REDACTED]");
        assert_eq!(redact("PASSWORD : sup3r"), "PASSWORD : [REDACTED]");
        assert_eq!(
            redact("api_key: \"abc123def\","),
            "api_key: \"[REDACTED]\","
        );
        assert_eq!(redact("token=abc"), "token=[REDACTED]");
        assert_eq!(
            redact("client_secret='shh'; next"),
            "client_secret='[REDACTED]'; next"
        );
        assert_eq!(
            redact("private_key=/home/u/.ssh/id_ed25519"),
            "private_key=[REDACTED]"
        );
        // Already redacted and empty values stay as they are.
        assert_eq!(
            redact("password=[REDACTED] token=\"\""),
            "password=[REDACTED] token=\"\""
        );
        // A longer word is not a secret key.
        assert_eq!(redact("tokens=abc"), "tokens=abc");
    }

    #[test]
    fn network_device_secrets_are_redacted() {
        assert_eq!(
            redact("enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0"),
            "enable secret [REDACTED]"
        );
        assert_eq!(redact("password 7 0822455D0A16"), "password 7 [REDACTED]");
        assert_eq!(
            redact("crypto isakmp key pre-shared-key SuperSecret123"),
            "crypto isakmp key pre-shared-key [REDACTED]"
        );
    }

    #[test]
    fn ordinary_terminal_output_is_not_redacted() {
        let lines = [
            "%LINK-3-UPDOWN Gi1/0/1: keepalive rx=42\n",
            "interfaces: Gi1/0/1 up, uptime 3d02h\n",
            "total 1234 files, 56 directories\n",
            "ssh user@example.com -p 2222\n",
            "Compiling pylora-logging v0.1.0\n",
            "warning: unused variable `token`\n",
        ];
        for line in lines {
            assert_eq!(redact(line), line, "{line:?} must pass through");
        }
    }

    #[test]
    fn non_utf8_chunks_are_redacted_lossily() {
        let mut redactor = SecretRedactor::new();
        let output = redactor.redact_bytes(b"password=hunter2 \xff\xfe tail\n");
        assert!(output.starts_with(b"password=[REDACTED] "), "{output:?}");
    }
}
