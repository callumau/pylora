//! Best-effort secret redaction for terminal transcripts.
//!
//! By default only `.log` and `.cast` pass through [`SecretRedactor`] before
//! they reach disk; `.raw` is stored as the lossless PTY byte stream unless the
//! operator opts in with `redact_raw = true`. For the redacted artifacts, a
//! password echoed by a CLI, a token printed by an API client, or a PEM private
//! key `cat`-ed over SSH never lands in a transcript in plaintext.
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
/// Maximum suppressed bytes for an unterminated PEM block before resuming.
pub const MAX_PEM_BLOCK_BYTES: usize = 64 * 1024;
/// Maximum trailing fragment buffered by [`SecretRedactor::redact_stream_chunk`].
pub const MAX_STREAM_PENDING_BYTES: usize = 64 * 1024;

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
    /// 256-bit bitset of the first byte of every registered `known_secrets`
    /// entry so scanning plain bytes skips the `known_secrets` loop in O(1).
    known_first_bytes: [u64; 4],
    /// Whether a multiline PEM private key block is currently open.
    in_pem_block: bool,
    /// Bytes suppressed since the current PEM block opened.
    pem_suppressed_bytes: usize,
    /// Trailing unterminated line fragment held for the next stream chunk.
    pending: Vec<u8>,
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
        if let Some(&first) = secret.as_bytes().first() {
            self.known_first_bytes[usize::from(first >> 6)] |= 1_u64 << (first & 63);
        }
        self.known_secrets.push(secret);
        self.known_secrets
            .sort_by_key(|known| std::cmp::Reverse(known.len()));
    }

    #[inline]
    fn has_known_first_byte(&self, byte: u8) -> bool {
        (self.known_first_bytes[usize::from(byte >> 6)] & (1_u64 << (byte & 63))) != 0
    }

    /// Redact one raw PTY chunk (single-shot; no cross-chunk buffering).
    ///
    /// Lines without a redaction match are copied verbatim, so invalid
    /// UTF-8 bytes survive instead of becoming replacement characters.
    pub fn redact_bytes(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut output = Vec::with_capacity(bytes.len());
        self.redact_bytes_into(bytes, &mut output);
        output
    }

    /// Redact one text chunk, keeping line structure intact.
    pub fn redact_str(&mut self, input: &str) -> String {
        if input.is_empty() {
            return String::new();
        }
        let mut output = Vec::with_capacity(input.len());
        self.redact_bytes_into(input.as_bytes(), &mut output);
        String::from_utf8_lossy(&output).into_owned()
    }

    /// Redact command-line arguments using this redactor's registered known
    /// secrets plus the built-in patterns.
    ///
    /// Each argument is redacted independently so a PEM state left open in
    /// one argument cannot affect the next.
    #[must_use]
    pub fn redact_argv(&self, argv: &[String]) -> Vec<String> {
        argv.iter()
            .map(|argument| {
                let mut fresh = Self {
                    known_secrets: self.known_secrets.clone(),
                    known_first_bytes: self.known_first_bytes,
                    in_pem_block: false,
                    pem_suppressed_bytes: 0,
                    pending: Vec::new(),
                };
                fresh.redact_str(argument)
            })
            .collect()
    }

    /// Redact a streaming PTY chunk, buffering a trailing partial line.
    ///
    /// Only complete lines are emitted (plus the pending fragment when it
    /// grows past [`MAX_STREAM_PENDING_BYTES`]), so a secret split across
    /// read chunks is reassembled and redacted before it reaches disk.
    /// Call [`Self::flush_stream`] at end of stream for the remainder.
    pub fn redact_stream_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        // Fast path: when no partial line is buffered, scan `chunk` directly
        // with a single linear cursor pass and buffer only any trailing
        // unterminated fragment.
        if self.pending.is_empty() {
            let mut output = Vec::with_capacity(chunk.len());
            let mut cursor = 0usize;
            while let Some(rel) = chunk[cursor..].iter().position(|&byte| byte == b'\n') {
                let line_end = cursor + rel;
                self.redact_line_bytes(&chunk[cursor..line_end], true, &mut output);
                cursor = line_end + 1;
            }
            if cursor < chunk.len() {
                self.pending.extend_from_slice(&chunk[cursor..]);
                self.flush_oversized_pending(&mut output);
            }
            return output;
        }

        // General path: append to `pending` and process all complete lines in
        // one O(n) pass without per-line `Vec` allocations or `drain` shifts.
        let mut buf = std::mem::take(&mut self.pending);
        buf.extend_from_slice(chunk);
        let mut output = Vec::with_capacity(buf.len());
        let mut cursor = 0usize;
        while let Some(rel) = buf[cursor..].iter().position(|&byte| byte == b'\n') {
            let line_end = cursor + rel;
            self.redact_line_bytes(&buf[cursor..line_end], true, &mut output);
            cursor = line_end + 1;
        }
        if cursor < buf.len() {
            if cursor > 0 {
                buf.drain(..cursor);
            }
            self.pending = buf;
            self.flush_oversized_pending(&mut output);
        } else {
            buf.clear();
            self.pending = buf;
        }
        output
    }

    fn flush_oversized_pending(&mut self, output: &mut Vec<u8>) {
        if self.pending.len() <= MAX_STREAM_PENDING_BYTES {
            return;
        }
        // Flush all but a tail overlap window. Detection runs over the
        // whole pending line first, so a secret straddling the split
        // boundary is replaced as one span (advancing past its end)
        // instead of leaking in either half.
        let max_known_secret_len = self
            .known_secrets
            .iter()
            .map(|secret| secret.len())
            .max()
            .unwrap_or(0);
        let retain =
            std::cmp::max(256, max_known_secret_len).min(self.pending.len().saturating_sub(1));
        let cut = self.pending.len() - retain;
        let line = std::mem::take(&mut self.pending);
        let consumed = self.redact_partial_line(&line, cut, output);
        self.pending.extend_from_slice(&line[consumed..]);
    }

    /// Redact and clear any buffered stream fragment.
    pub fn flush_stream(&mut self) -> Vec<u8> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        let fragment = std::mem::take(&mut self.pending);
        let mut output = Vec::with_capacity(fragment.len());
        self.redact_line_bytes(&fragment, false, &mut output);
        output
    }

    /// Split `bytes` into lines and redact each, appending to `output`.
    fn redact_bytes_into(&mut self, bytes: &[u8], output: &mut Vec<u8>) {
        let mut start = 0;
        while start < bytes.len() {
            match bytes[start..].iter().position(|&byte| byte == b'\n') {
                Some(offset) => {
                    let line = &bytes[start..start + offset];
                    self.redact_line_bytes(line, true, output);
                    start += offset + 1;
                }
                None => {
                    let line = &bytes[start..];
                    self.redact_line_bytes(line, false, output);
                    break;
                }
            }
        }
    }

    /// Redact one line (without its newline), tracking PEM blocks across calls.
    fn redact_line_bytes(&mut self, line: &[u8], newline: bool, output: &mut Vec<u8>) {
        // Fast path: when every byte is printable ASCII or `\r`/`\t`,
        // `strip_escape_view` is an exact identity transform (no ESC sequences,
        // no control/DEL bytes, no UTF-8 zero-width/bidi/format characters), so
        // skip allocating `stripped` and the 16-byte-per-char coordinate map.
        if line
            .iter()
            .all(|&byte| matches!(byte, 0x20..=0x7e | b'\r' | b'\t'))
        {
            if self.in_pem_block {
                if is_pem_end(line) {
                    self.in_pem_block = false;
                    self.pem_suppressed_bytes = 0;
                    return;
                }
                self.pem_suppressed_bytes = self
                    .pem_suppressed_bytes
                    .saturating_add(line.len())
                    .saturating_add(usize::from(newline));
                if self.pem_suppressed_bytes > MAX_PEM_BLOCK_BYTES {
                    self.in_pem_block = false;
                    self.pem_suppressed_bytes = 0;
                    output.extend_from_slice(REDACTED_PRIVATE_KEY.as_bytes());
                    output.push(b'\n');
                }
                return;
            }
            if is_pem_begin(line) {
                self.in_pem_block = true;
                self.pem_suppressed_bytes = 0;
                output.extend_from_slice(REDACTED_PRIVATE_KEY.as_bytes());
                if newline {
                    output.push(b'\n');
                }
                return;
            }
            let spans = self.redacted_spans(line);
            if spans.is_empty() {
                output.extend_from_slice(line);
            } else {
                let mut copy_from = 0;
                for (start, end) in spans {
                    output.extend_from_slice(&line[copy_from..start]);
                    output.extend_from_slice(REDACTED.as_bytes());
                    copy_from = end;
                }
                output.extend_from_slice(&line[copy_from..]);
            }
            if newline {
                output.push(b'\n');
            }
            return;
        }

        let (stripped, map) = strip_escape_view(line);
        if self.in_pem_block {
            if is_pem_end(&stripped) {
                self.in_pem_block = false;
                self.pem_suppressed_bytes = 0;
                return;
            }
            self.pem_suppressed_bytes = self
                .pem_suppressed_bytes
                .saturating_add(line.len())
                .saturating_add(usize::from(newline));
            if self.pem_suppressed_bytes > MAX_PEM_BLOCK_BYTES {
                self.in_pem_block = false;
                self.pem_suppressed_bytes = 0;
                output.extend_from_slice(REDACTED_PRIVATE_KEY.as_bytes());
                output.push(b'\n');
            }
            return;
        }
        if is_pem_begin(&stripped) {
            self.in_pem_block = true;
            self.pem_suppressed_bytes = 0;
            output.extend_from_slice(REDACTED_PRIVATE_KEY.as_bytes());
            if newline {
                output.push(b'\n');
            }
            return;
        }
        let spans = self.redacted_spans(&stripped);
        if spans.is_empty() {
            output.extend_from_slice(line);
        } else {
            let mut copy_from = 0;
            for (start, end) in spans {
                let (raw_start, raw_end) = (map[start].0, map[end - 1].1);
                output.extend_from_slice(&line[copy_from..raw_start]);
                output.extend_from_slice(REDACTED.as_bytes());
                copy_from = raw_end;
            }
            output.extend_from_slice(&line[copy_from..]);
        }
        if newline {
            output.push(b'\n');
        }
    }

    /// Redact an oversized unterminated line, emitting a safe prefix.
    ///
    /// `cut` is the desired raw split point. Spans involving bytes before it
    /// are emitted redacted; if a span crosses `cut`, the whole span is
    /// consumed into the redacted prefix so it is never retained or emitted
    /// in halves. Returns the number of raw bytes consumed from `line`.
    fn redact_partial_line(&mut self, line: &[u8], cut: usize, output: &mut Vec<u8>) -> usize {
        let (stripped, map) = strip_escape_view(line);
        if self.in_pem_block {
            if is_pem_end(&stripped) {
                self.in_pem_block = false;
                self.pem_suppressed_bytes = 0;
                return line.len();
            }
            self.pem_suppressed_bytes = self.pem_suppressed_bytes.saturating_add(line.len());
            if self.pem_suppressed_bytes > MAX_PEM_BLOCK_BYTES {
                self.in_pem_block = false;
                self.pem_suppressed_bytes = 0;
                output.extend_from_slice(REDACTED_PRIVATE_KEY.as_bytes());
                output.push(b'\n');
            }
            return line.len();
        }
        if is_pem_begin(&stripped) {
            self.in_pem_block = true;
            self.pem_suppressed_bytes = 0;
            output.extend_from_slice(REDACTED_PRIVATE_KEY.as_bytes());
            return line.len();
        }
        let spans = self.redacted_spans(&stripped);
        let mut copy_from = 0;
        let mut consumed = cut;
        for (start, end) in spans {
            let (raw_start, raw_end) = (map[start].0, map[end - 1].1);
            if raw_start >= cut {
                break;
            }
            if raw_start > copy_from {
                output.extend_from_slice(&line[copy_from..raw_start]);
            }
            output.extend_from_slice(REDACTED.as_bytes());
            copy_from = raw_end;
            if raw_end > consumed {
                consumed = raw_end;
            }
        }
        if copy_from < consumed {
            output.extend_from_slice(&line[copy_from..consumed]);
        }
        consumed
    }

    /// Matched secret spans in stripped-view coordinates, left to right.
    fn redacted_spans(&self, stripped: &[u8]) -> Vec<(usize, usize)> {
        let mut spans = Vec::new();
        let mut index = 0;
        let has_known = !self.known_secrets.is_empty();
        while index < stripped.len() {
            let byte = stripped[index];
            if has_known
                && self.has_known_first_byte(byte)
                && let Some(secret) = self
                    .known_secrets
                    .iter()
                    .find(|secret| stripped[index..].starts_with(secret.as_bytes()))
            {
                let end = index + secret.len();
                spans.push((index, end));
                index = end;
                continue;
            }
            let matched = if byte == b':' {
                url_credential_range(stripped, index)
            } else if INTERESTING[usize::from(byte)] && left_boundary_ok(stripped, index) {
                match_redaction(stripped, index)
            } else {
                None
            };
            if let Some((start, end)) = matched {
                spans.push((start, end));
                index = end;
            } else {
                index += 1;
            }
        }
        spans
    }
}

impl fmt::Debug for SecretRedactor {
    /// Never render registered secrets, only how many are held.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretRedactor")
            .field("known_secrets", &self.known_secrets.len())
            .field("in_pem_block", &self.in_pem_block)
            .field("pem_suppressed_bytes", &self.pem_suppressed_bytes)
            .field("pending", &self.pending.len())
            .finish()
    }
}

/// Left word-boundary gate: a match may start at the line start, after a
/// non-word byte, or after a `_`/`-`/`.` separator (compound keys such as
/// `DB_PASSWORD` and `password.hash`).
fn left_boundary_ok(bytes: &[u8], index: usize) -> bool {
    index == 0 || !is_word_byte(bytes[index - 1]) || matches!(bytes[index - 1], b'_' | b'-' | b'.')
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

/// Network device config secrets (Cisco IOS/NX-OS, Arista EOS, Huawei VRP,
/// SNMP communities, and IPSec pre-shared keys) consume the rest of the line.
fn match_network_secret(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    for keyword in [
        "enable secret ",
        "enable password ",
        "password 0 ",
        "password 5 ",
        "password 7 ",
        "password 8 ",
        "password 9 ",
        "password cipher ",
        "password irreversible-cipher ",
        "password simple ",
        "secret 0 ",
        "secret 5 ",
        "secret 8 ",
        "secret 9 ",
        "snmp-server community ",
        "snmp-agent community read ",
        "snmp-agent community write ",
        "pre-shared-key ",
    ] {
        if starts_with_ignore_case(bytes, start, keyword) {
            return rest_of_line(bytes, start + keyword.len());
        }
    }
    None
}

/// `key = value` / `key: value` assignments for secret-shaped key names.
///
/// Compound keys also match: after a secret key, additional
/// `_`/`-`/`.`-separated identifier segments are allowed before the
/// separator (`SECRET_KEY_BASE`, `TOKEN_VALUE`, `password.hash`). A bare
/// alphanumeric suffix (`tokens=...`) does not match.
fn match_key_value(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    for key in SECRET_KEYS {
        if !starts_with_ignore_case(bytes, start, key) {
            continue;
        }
        let mut index = start + key.len();
        loop {
            if !matches!(bytes.get(index), Some(b'_' | b'-' | b'.')) {
                break;
            }
            let segment_start = index + 1;
            let mut segment_end = segment_start;
            while bytes
                .get(segment_end)
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            {
                segment_end += 1;
            }
            if segment_end == segment_start
                || !bytes[segment_start..segment_end]
                    .iter()
                    .any(|byte| byte.is_ascii_alphanumeric())
            {
                break;
            }
            index = segment_end;
        }
        // JSON/single-quoted keys (`"password": "secret"`,
        // `'api_key': 'secret'`): consume the matching closing quote when
        // the (possibly compound) key was preceded by the same quote.
        let mut key_start = start;
        while key_start > 0
            && (bytes[key_start - 1].is_ascii_alphanumeric()
                || matches!(bytes[key_start - 1], b'_' | b'-' | b'.'))
        {
            key_start -= 1;
        }
        if key_start > 0
            && matches!(bytes[key_start - 1], b'"' | b'\'')
            && bytes.get(index) == Some(&bytes[key_start - 1])
        {
            index += 1;
        }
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

fn is_pem_begin(stripped: &[u8]) -> bool {
    contains_bytes(stripped, b"-----BEGIN ") && contains_bytes(stripped, b"PRIVATE KEY-----")
}

fn is_pem_end(stripped: &[u8]) -> bool {
    contains_bytes(stripped, b"-----END ") && contains_bytes(stripped, b"PRIVATE KEY-----")
}

/// Whether `haystack` contains `needle` as a contiguous subsequence.
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Strip ANSI escape sequences and C0 controls from `raw`, returning the
/// clean bytes plus, per clean byte, its `(start, end)` span in `raw`.
///
/// Removes CSI (`ESC [ ... final`), OSC (`ESC ] ... BEL/ST`), two-byte ESC
/// sequences, and C0 bytes except `\n`/`\r`/`\t` (plus DEL). Matchers run
/// on the clean view; matched spans map back through the offsets so a
/// secret wrapped in or split by escape bytes is still replaced in `raw`.
fn strip_escape_view(raw: &[u8]) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut clean = Vec::with_capacity(raw.len());
    let mut map = Vec::with_capacity(raw.len());
    let mut index = 0;
    while index < raw.len() {
        let byte = raw[index];
        if byte == 0x1b {
            match raw.get(index + 1) {
                None => index += 1,
                Some(b'[') => {
                    let mut end = index + 2;
                    while end < raw.len() {
                        let current = raw[end];
                        if (0x40..=0x7e).contains(&current) {
                            end += 1;
                            break;
                        }
                        if (0x20..=0x3f).contains(&current) {
                            end += 1;
                            continue;
                        }
                        break;
                    }
                    index = end;
                }
                Some(b']') => {
                    let mut end = index + 2;
                    while end < raw.len() {
                        match raw[end] {
                            0x07 => {
                                end += 1;
                                break;
                            }
                            0x1b => {
                                if raw.get(end + 1) == Some(&b'\\') {
                                    end += 2;
                                }
                                break;
                            }
                            _ => end += 1,
                        }
                    }
                    index = end;
                }
                // DCS/SOS/PM/APC string sequences (`ESC P`/`X`/`^`/`_` ...
                // `ESC \\`): consume the whole payload so bytes inside the
                // string never join the stripped view.
                Some(b'P' | b'X' | b'^' | b'_') => {
                    let mut end = index + 2;
                    while end < raw.len() {
                        match raw[end] {
                            0x1b => {
                                if raw.get(end + 1) == Some(&b'\\') {
                                    end += 2;
                                }
                                break;
                            }
                            _ => end += 1,
                        }
                    }
                    index = end;
                }
                // ESC plus intermediate bytes (`0x20..=0x2f`, e.g. a charset
                // designator) plus a final byte (`0x30..=0x7e`).
                Some(&first) if (0x20..=0x2f).contains(&first) => {
                    let mut end = index + 1;
                    while end < raw.len() && (0x20..=0x2f).contains(&raw[end]) {
                        end += 1;
                    }
                    if end < raw.len() && (0x30..=0x7e).contains(&raw[end]) {
                        end += 1;
                    }
                    index = end;
                }
                Some(_) => index += 2,
            }
            continue;
        }
        if (byte < 0x20 && !matches!(byte, b'\n' | b'\r' | b'\t')) || byte == 0x7f {
            index += 1;
            continue;
        }
        // UTF-8 encoded C1 controls (U+0080..=U+009F) and bidi controls can
        // disguise or reorder text; keep them out of the stripped view.
        if byte >= 0x80 {
            let width = match byte {
                0xc2..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf7 => 4,
                _ => 0,
            };
            if width > 0
                && index + width <= raw.len()
                && let Ok(text) = std::str::from_utf8(&raw[index..index + width])
                && let Some(character) = text.chars().next()
                && matches!(
                    character,
                    '\u{0080}'..='\u{009f}'
                        | '\u{00ad}'
                        | '\u{180e}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{061c}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{2069}'
                        | '\u{fe00}'..='\u{fe0f}'
                        | '\u{feff}'
                )
            {
                index += width;
                continue;
            }
        }
        clean.push(byte);
        map.push((index, index + 1));
        index += 1;
    }
    (clean, map)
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
            concat!("aws ", "ASIA", "IOSFODNN7EXAMPLE", " done"),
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

    #[test]
    fn compound_secret_keys_are_redacted() {
        assert_eq!(redact("DB_PASSWORD=hunter2"), "DB_PASSWORD=[REDACTED]");
        assert_eq!(
            redact("AWS_SECRET_ACCESS_KEY=secret123"),
            "AWS_SECRET_ACCESS_KEY=[REDACTED]"
        );
        assert_eq!(redact("MY_API_KEY=abc"), "MY_API_KEY=[REDACTED]");
        assert_eq!(
            redact("SECRET_KEY_BASE=deadbeef"),
            "SECRET_KEY_BASE=[REDACTED]"
        );
        assert_eq!(redact("TOKEN_VALUE=xyz"), "TOKEN_VALUE=[REDACTED]");
        assert_eq!(redact("PASSWORD_HASH=abc"), "PASSWORD_HASH=[REDACTED]");
        assert_eq!(redact("password.hash=abc"), "password.hash=[REDACTED]");
        // A bare alphanumeric suffix is still not a secret key.
        assert_eq!(redact("tokens=abc"), "tokens=abc");
    }

    #[test]
    fn ansi_wrapped_and_split_secrets_are_redacted() {
        let output = redact("password=\x1b[31mhunter2");
        assert!(!output.contains("hunter2"), "{output:?}");
        assert!(output.contains(REDACTED), "{output:?}");

        let mut redactor = SecretRedactor::new();
        redactor.add_known_secret("hunter2");
        let output = redactor.redact_str("hunt\x1b[31mer2");
        assert!(!output.contains("hunter2"), "{output:?}");
        assert!(output.contains(REDACTED), "{output:?}");

        let output = redact("https://user:\x1b[31mhunter2@host");
        assert!(!output.contains("hunter2"), "{output:?}");
        assert!(output.contains(REDACTED), "{output:?}");

        let output = redact("https://user:hunt\x1b[31mer2@host");
        assert!(!output.contains("hunter2"), "{output:?}");

        let output = redact("ghp_\x1b[31m0123456789abcdef");
        assert!(!output.contains("0123456789abcdef"), "{output:?}");
        assert!(output.contains(REDACTED), "{output:?}");

        let output = redact("AKIA\x1b[31mIOSFODNN7EXAMPLE");
        assert!(!output.contains("IOSFODNN7EXAMPLE"), "{output:?}");
    }

    #[test]
    fn ansi_split_pem_begin_is_suppressed() {
        let output = redact(
            "-----BEGIN\x1b[31m OPENSSH PRIVATE KEY-----\nbody\n-----END OPENSSH PRIVATE KEY-----\nafter\n",
        );
        assert_eq!(output, "[REDACTED_PRIVATE_KEY]\nafter\n");
    }

    #[test]
    fn unterminated_pem_resumes_after_cap() {
        let mut input = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        for _ in 0..700 {
            input.push_str(&"A".repeat(100));
            input.push('\n');
        }
        input.push_str("after\n");
        let output = redact(&input);
        assert!(output.contains(REDACTED_PRIVATE_KEY), "{output:.80}...");
        assert!(output.contains("after\n"), "tail must resume");
        // Lines after the 64 KiB cap are emitted again.
        assert!(output.contains(&"A".repeat(100)), "output must resume");
    }

    #[test]
    fn stream_chunks_reassemble_split_secrets() {
        let mut redactor = SecretRedactor::new();
        let first = redactor.redact_stream_chunk(b"password=hunt");
        assert!(first.is_empty(), "partial line must be buffered: {first:?}");
        let second = redactor.redact_stream_chunk(b"er2\nnext password=hunter2");
        assert_eq!(second, b"password=[REDACTED]\n");
        let flushed = redactor.flush_stream();
        assert_eq!(flushed, b"next password=[REDACTED]");
        assert!(redactor.flush_stream().is_empty());
    }

    #[test]
    fn raw_non_utf8_bytes_are_preserved_when_unmodified() {
        let mut redactor = SecretRedactor::new();
        let input: &[u8] = b"plain \xff\xfe bytes\n";
        assert_eq!(redactor.redact_bytes(input), input);
        let streamed = redactor.redact_stream_chunk(b"stream \xff\x80\n");
        assert_eq!(streamed, b"stream \xff\x80\n");
    }
    #[test]
    fn zero_width_characters_do_not_evade_redaction() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9\u{200b}.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJe-ever";
        let output = redact(&format!("jwt {jwt} done"));
        assert_eq!(output, "jwt [REDACTED] done");

        let token = "ghp_0123456789\u{200b}abcdef";
        let output = redact(&format!("gh {token} done"));
        assert_eq!(output, "gh [REDACTED] done");
    }

    #[test]
    fn format_characters_do_not_evade_redaction() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9\u{2060}.eyJzdWIiOiIxMjM0NTY3ODkwIn0\u{2060}.dBjftJe-ever";
        let output = redact(&format!("jwt {jwt} done"));
        assert_eq!(output, "jwt [REDACTED] done");

        let token = "ghp_0123456789\u{2060}abcdef";
        let output = redact(&format!("gh {token} done"));
        assert_eq!(output, "gh [REDACTED] done");
    }

    #[test]
    fn oversized_stream_flush_redacts_secrets_crossing_boundary() {
        // An unterminated chunk longer than the cap flushes everything but a
        // 256-byte tail. Place each secret so the cut falls inside it.
        let flush_cut_offset = MAX_STREAM_PENDING_BYTES - 70;
        let total_len = MAX_STREAM_PENDING_BYTES + 200;
        for secret in [
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJe-ever-tail",
            "password=hunter2-secret-tail",
        ] {
            let prefix = format!("{} ", "A".repeat(flush_cut_offset - 1));
            let suffix_len = total_len - flush_cut_offset - secret.len();
            let suffix = "B".repeat(suffix_len);
            let chunk = format!("{prefix}{secret}{suffix}");
            assert!(chunk.len() > MAX_STREAM_PENDING_BYTES);
            assert!(flush_cut_offset < total_len - 256);
            assert!(flush_cut_offset + secret.len() > total_len - 256);

            let mut redactor = SecretRedactor::new();
            let mut output = redactor.redact_stream_chunk(chunk.as_bytes());
            output.extend_from_slice(&redactor.redact_stream_chunk(b"\n"));
            output.extend_from_slice(&redactor.flush_stream());
            let text = String::from_utf8_lossy(&output);
            assert!(text.contains(REDACTED), "{text}");
            assert!(!text.contains(secret), "secret leaked: {text}");
            if let Some((_, value)) = secret.split_once('=') {
                assert!(!text.contains(value), "secret value leaked: {text}");
            }
            if let Some(middle) = secret.split('.').nth(1) {
                assert!(!text.contains(middle), "JWT body leaked: {text}");
            }
        }
    }

    #[test]
    fn redacts_cisco_and_huawei_device_config_secrets() {
        let mut redactor = SecretRedactor::new();
        let sample = concat!(
            "username admin privilege 15 password 0 SuperSecret123\n",
            "snmp-server community CorpPrivateRW RW\n",
            "local-user ops password irreversible-cipher $1c$abcdef123456\n",
        );
        let cleaned = redactor.redact_str(sample);
        assert!(!cleaned.contains("SuperSecret123"), "{cleaned}");
        assert!(!cleaned.contains("CorpPrivateRW"), "{cleaned}");
        assert!(!cleaned.contains("$1c$abcdef123456"), "{cleaned}");
    }
}
