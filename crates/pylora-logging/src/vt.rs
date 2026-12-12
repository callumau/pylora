//! VT100/ANSI line cleaner and lossless session buffers.

/// Maximum CSI parameter bytes retained before the sequence is abandoned.
const MAX_CSI_PARAMS: usize = 128;
/// Maximum characters retained in one clean line before it is flushed.
const MAX_LINE_CHARS: usize = 256 * 1024;
/// Maximum OSC payload bytes consumed before the sequence is abandoned.
const MAX_OSC_BYTES: usize = 4096;

/// Parser state for the VT sequence machine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum State {
    #[default]
    Ground,
    Escape,
    Csi,
    /// Operating System Command string (`ESC ]`), e.g. window titles and
    /// hyperlinks, terminated by BEL or `ESC \`.
    Osc {
        osc_len: usize,
    },
    /// `ESC` seen inside an OSC string; only `\` completes the string.
    OscEscape,
}

/// Stateful cleaner that turns a raw terminal byte stream into clean lines.
///
/// Handles `\r` overwrite, `\x08` backspace, `\n`, tabs, UTF-8 text, and CSI
/// sequences (including `ESC[K` erase-to-end-of-line). All other CSI sequences
/// (colors, cursor movement, modes) are consumed without emitting bytes.
#[derive(Debug, Default)]
pub struct VtCleaner {
    line: Vec<char>,
    cursor: usize,
    state: State,
    csi_params: String,
    utf8: Vec<u8>,
}

impl VtCleaner {
    /// Create a cleaner positioned at the start of an empty line.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed raw PTY bytes, appending any completed lines to `clean_lines`.
    pub fn process(&mut self, bytes: &[u8], clean_lines: &mut Vec<String>) {
        for &byte in bytes {
            self.feed(byte, clean_lines);
        }
    }

    /// Flush the pending partial line, if any.
    pub fn finish(&mut self, clean_lines: &mut Vec<String>) {
        if !self.utf8.is_empty() {
            self.utf8.clear();
            self.push_char('\u{fffd}', clean_lines);
        }
        if !self.line.is_empty() {
            clean_lines.push(self.line.iter().collect());
            self.line.clear();
        }
        self.cursor = 0;
        self.state = State::Ground;
        self.csi_params.clear();
    }

    fn feed(&mut self, byte: u8, clean_lines: &mut Vec<String>) {
        match self.state {
            State::Ground => self.ground(byte, clean_lines),
            State::Escape => {
                if byte == b'[' {
                    self.csi_params.clear();
                    self.state = State::Csi;
                } else if byte == b']' {
                    self.state = State::Osc { osc_len: 0 };
                } else {
                    self.state = State::Ground;
                }
            }
            State::Csi => self.csi(byte),
            State::Osc { osc_len } => self.osc(byte, osc_len),
            State::OscEscape => self.osc_escape(byte),
        }
    }

    /// Consume an OSC payload byte, ignoring it until BEL or `ESC \\`.
    fn osc(&mut self, byte: u8, osc_len: usize) {
        match byte {
            0x07 => self.state = State::Ground,
            0x1b => self.state = State::OscEscape,
            _ => {
                let osc_len = osc_len + 1;
                self.state = if osc_len >= MAX_OSC_BYTES {
                    State::Ground
                } else {
                    State::Osc { osc_len }
                };
            }
        }
    }

    /// Consume the byte following an `ESC` inside an OSC string.
    fn osc_escape(&mut self, byte: u8) {
        self.state = match byte {
            b'\\' => State::Ground,
            b'[' => State::Csi,
            b']' => State::Osc { osc_len: 0 },
            _ => State::Ground,
        };
    }

    fn ground(&mut self, byte: u8, clean_lines: &mut Vec<String>) {
        if !self.utf8.is_empty() {
            if byte < 0x80 {
                // An ASCII byte cannot continue a multibyte sequence.
                self.utf8.clear();
                self.push_char('\u{fffd}', clean_lines);
            } else {
                self.utf8.push(byte);
                self.complete_utf8(clean_lines);
                return;
            }
        }

        if byte < 0x80 {
            self.ground_ascii(byte, clean_lines);
        } else {
            self.utf8.push(byte);
            self.complete_utf8(clean_lines);
        }
    }

    fn complete_utf8(&mut self, clean_lines: &mut Vec<String>) {
        match std::str::from_utf8(&self.utf8) {
            Ok(text) => {
                if let Some(character) = text.chars().next() {
                    self.utf8.clear();
                    self.push_char(character, clean_lines);
                }
            }
            Err(error) if error.error_len().is_some() => {
                self.utf8.clear();
                self.push_char('\u{fffd}', clean_lines);
            }
            Err(_) => {}
        }
    }

    fn ground_ascii(&mut self, byte: u8, clean_lines: &mut Vec<String>) {
        match byte {
            0x1b => self.state = State::Escape,
            b'\n' => self.newline(clean_lines),
            b'\r' => self.cursor = 0,
            0x08 => self.cursor = self.cursor.saturating_sub(1),
            b'\t' => {
                self.flush_line_if_full(clean_lines);
                let next_stop = (self.cursor / 8 + 1) * 8;
                while self.line.len() < next_stop {
                    self.line.push(' ');
                }
                self.cursor = next_stop;
            }
            0x00..=0x1f | 0x7f => {}
            _ => self.push_char(char::from(byte), clean_lines),
        }
    }

    fn csi(&mut self, byte: u8) {
        match byte {
            0x20..=0x3f => {
                self.csi_params.push(char::from(byte));
                if self.csi_params.len() > MAX_CSI_PARAMS {
                    self.csi_params.clear();
                    self.state = State::Ground;
                }
            }
            0x40..=0x7e => {
                self.finish_csi(byte);
                self.state = State::Ground;
            }
            0x1b => {
                self.csi_params.clear();
                self.state = State::Escape;
            }
            _ => {
                self.csi_params.clear();
                self.state = State::Ground;
            }
        }
    }

    fn finish_csi(&mut self, final_byte: u8) {
        if final_byte == b'K' {
            let mode = self
                .csi_params
                .split(';')
                .next()
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(0);
            let cursor = self.cursor.min(self.line.len());
            match mode {
                0 => self.line.truncate(cursor),
                1 => {
                    self.line.drain(..cursor);
                    self.cursor = 0;
                }
                2 => {
                    self.line.clear();
                    self.cursor = 0;
                }
                _ => {}
            }
        }
        self.csi_params.clear();
    }

    fn newline(&mut self, clean_lines: &mut Vec<String>) {
        clean_lines.push(self.line.iter().collect());
        self.line.clear();
        self.cursor = 0;
    }

    fn push_char(&mut self, character: char, clean_lines: &mut Vec<String>) {
        // Drop C1 controls and Unicode bidi controls: they can disguise or
        // reorder transcript text without being visible.
        if matches!(
            character,
            '\u{0080}'..='\u{009f}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{061c}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        ) {
            return;
        }
        self.flush_line_if_full(clean_lines);
        if self.cursor < self.line.len() {
            self.line[self.cursor] = character;
        } else {
            self.line.push(character);
        }
        self.cursor += 1;
    }

    /// Flush the current line when it has reached [`MAX_LINE_CHARS`].
    fn flush_line_if_full(&mut self, clean_lines: &mut Vec<String>) {
        if self.line.len() >= MAX_LINE_CHARS {
            clean_lines.push(self.line.iter().collect());
            self.line.clear();
            self.cursor = 0;
        }
    }
}

/// Raw stdout bytes plus the clean line transcript rendered from them.
#[derive(Debug, Default)]
pub struct SessionLogBuffers {
    raw: Vec<u8>,
    clean_lines: Vec<String>,
    cleaner: VtCleaner,
}

impl SessionLogBuffers {
    /// Create empty buffers.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a chunk of raw PTY stdout.
    pub fn record(&mut self, chunk: &[u8]) {
        self.raw.extend_from_slice(chunk);
        self.cleaner.process(chunk, &mut self.clean_lines);
    }

    /// Verbatim raw stdout bytes, suitable for re-rendering.
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// Clean, escape-free transcript lines completed so far.
    #[must_use]
    pub fn clean_lines(&self) -> &[String] {
        &self.clean_lines
    }

    /// Flush the pending partial line into the clean transcript.
    pub fn finish(&mut self) {
        self.cleaner.finish(&mut self.clean_lines);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(chunks: &[&[u8]]) -> (Vec<u8>, Vec<String>) {
        let mut buffers = SessionLogBuffers::new();
        for chunk in chunks {
            buffers.record(chunk);
        }
        buffers.finish();
        (buffers.raw().to_vec(), buffers.clean_lines().to_vec())
    }

    #[test]
    fn raw_bytes_are_preserved_verbatim() {
        let input = b"\x1b[31mhello\r\n\x1b[0m\x1b[Kworld\n";
        let (raw, clean) = render(&[input]);
        assert_eq!(raw, input);
        assert_eq!(clean, ["hello", "world"]);
    }

    #[test]
    fn carriage_return_progress_overwrites_collapse() {
        let (raw, clean) = render(&[
            b"\rDownloading  0%",
            b"\rDownloading 50%",
            b"\rDownloading 100%\n",
        ]);
        assert_eq!(
            raw,
            b"\rDownloading  0%\rDownloading 50%\rDownloading 100%\n"
        );
        assert_eq!(clean, ["Downloading 100%"]);
    }

    #[test]
    fn backspace_overwrites_previous_character() {
        let (_, clean) = render(&[b"abc\x08d\n"]);
        assert_eq!(clean, ["abd"]);
    }

    #[test]
    fn ansi_colors_and_erase_line_leave_no_garbage() {
        let (_, clean) = render(&[
            b"\x1b[31mred\x1b[0m and \x1b[1;32mgreen\x1b[0m\x1b[K\n",
            b"100%\r\x1b[KDone\n",
            b"junk\x1b[2Kfresh\n",
        ]);
        assert_eq!(clean, ["red and green", "Done", "fresh"]);
    }

    #[test]
    fn osc_sequences_are_stripped() {
        let (_, clean) = render(&[b"\x1b]0;user@host\x07hello\n", b"\x1b]2;title\x1b\\world\n"]);
        assert_eq!(clean, ["hello", "world"]);
    }

    #[test]
    fn osc_title_and_hyperlink_bytes_never_reach_the_log() {
        let (_, clean) = render(&[
            b"\x1b]0;root@server: ~\x07open \x1b]8;;https://example.com\x07link\x1b]8;;\x07 done\n",
        ]);
        assert_eq!(clean, ["open link done"]);
    }

    #[test]
    fn utf8_is_preserved_across_chunks() {
        let (_, clean) = render(&[b"h\xc3", b"\xa9llo\n"]);
        assert_eq!(clean, ["héllo"]);
    }

    #[test]
    fn utf8_c1_controls_are_dropped() {
        // U+009B (CSI) and U+009D (OSC) encoded in UTF-8.
        let (_, clean) = render(&[b"a\xc2\x9bb\xc2\x9dc\n"]);
        assert_eq!(clean, ["abc"]);
    }

    #[test]
    fn bidi_override_controls_are_dropped() {
        // U+202E RIGHT-TO-LEFT OVERRIDE, plus LRM/RLM/ALM/isolates.
        let (_, clean) = render(&["a\u{202e}b\u{200e}c\u{200f}d\u{061c}e\u{2066}f\n".as_bytes()]);
        assert_eq!(clean, ["abcdef"]);
    }

    #[test]
    fn oversized_csi_params_are_abandoned() {
        let mut input = Vec::from(&b"\x1b["[..]);
        input.extend_from_slice(&[b'1'; 200]);
        input.extend_from_slice(b"mhello\n");
        let (_, clean) = render(&[&input]);
        assert_eq!(clean.len(), 1);
        assert!(clean[0].ends_with("hello"), "{clean:?}");
        assert!(!clean[0].contains('\u{1b}'));
    }

    #[test]
    fn newline_free_stream_is_capped_and_flushed() {
        let mut input = vec![b'a'; 300_000];
        input.push(b'\n');
        let (_, clean) = render(&[&input]);
        assert_eq!(clean.len(), 2);
        assert_eq!(clean[0].len(), 256 * 1024);
        assert_eq!(clean[1].len(), 300_000 - 256 * 1024);
        assert!(
            clean
                .iter()
                .all(|line| line.bytes().all(|byte| byte == b'a'))
        );
    }
}
