//! VT100/ANSI line cleaner and lossless session buffers.
//!
//! The cleaner drives a small terminal model (a bounded cell/line screen with
//! scrollback emission) instead of regex-stripping escape bytes. That lets it
//! apply cursor movement, erase/insert/delete operations, scroll regions, and
//! alternate-screen isolation so `.log` reflects what the terminal actually
//! displayed.

/// Default terminal width in columns.
const DEFAULT_WIDTH: usize = 80;
/// Default terminal height in rows.
const DEFAULT_HEIGHT: usize = 24;
/// Maximum CSI parameter bytes retained before the sequence is abandoned.
const MAX_CSI_PARAMS: usize = 128;
/// Maximum numeric CSI count accepted before clamping (avoids overflow/DoS).
const MAX_CSI_COUNT: usize = 65_535;
/// Maximum characters retained in one clean line before it is flushed.
const MAX_LINE_CHARS: usize = 256 * 1024;
/// Maximum OSC payload bytes consumed before the sequence is abandoned.
const MAX_OSC_BYTES: usize = 4096;
/// Maximum combining marks retained on a single cell.
const MAX_COMBINING_PER_CELL: usize = 8;
/// Maximum combining marks retained on a single row.
const MAX_COMBINING_PER_ROW: usize = 4096;
/// Marker emitted when a program enters the alternate screen buffer.
pub const ALT_SCREEN_ENTER_MARKER: &str = "[alternate screen entered]";
/// Marker emitted when a program leaves the alternate screen buffer.
pub const ALT_SCREEN_EXIT_MARKER: &str = "[alternate screen exited]";
/// Sentinel stored in a row cell for the right half of a wide character.
const CONTINUATION: char = '\0';

/// Parser state for the VT sequence machine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum State {
    #[default]
    Ground,
    Escape,
    /// `ESC` followed by intermediate bytes (`0x20..=0x2f`), e.g. `ESC ( B`.
    EscapeIntermediate,
    Csi,
    /// Operating System Command string (`ESC ]`), e.g. window titles and
    /// hyperlinks, terminated by BEL or `ESC \`.
    Osc {
        osc_len: usize,
    },
    /// `ESC` seen inside an OSC string; only `\` completes the string.
    OscEscape,
    /// DCS/SOS/PM/APC string (`ESC P`/`X`/`^`/`_`), terminated by `ESC \`.
    StringIgnore,
    /// `ESC` seen inside a DCS/SOS/PM/APC string.
    StringEscape,
}

/// One physical screen row holding cells and sparse combining marks.
#[derive(Debug, Clone, Default)]
struct Row {
    /// One char per column. `CONTINUATION` marks the right half of a wide
    /// glyph; blank cells are spaces.
    cells: Vec<char>,
    /// Combining marks attached to a column, in arrival order.
    combining: Vec<(usize, char)>,
    /// Whether this row auto-wrapped into the next row.
    wrapped: bool,
    /// Whether this row has been touched by output (even if it is blank).
    used: bool,
    /// Whether this row was already emitted to the clean transcript.
    emitted: bool,
    /// Index in the current caller transcript for in-place updates, when known.
    emitted_ref: Option<usize>,
}

impl Row {
    fn ensure_len(&mut self, len: usize) {
        if self.cells.len() < len {
            self.cells.resize(len, ' ');
        }
    }

    fn set_char(&mut self, col: usize, character: char, width: usize) {
        let needed = col.saturating_add(width.max(1));
        self.ensure_len(needed);
        if col > 0 && self.cells.get(col) == Some(&CONTINUATION) {
            // Overwriting the right half of a wide glyph blanks its left half.
            self.cells[col - 1] = ' ';
        }
        if self.cells.get(col + 1) == Some(&CONTINUATION) {
            self.cells[col + 1] = ' ';
        }
        self.cells[col] = character;
        if width == 2 {
            self.cells[col + 1] = CONTINUATION;
        }
        self.combining.retain(|(column, _)| *column != col);
    }

    fn add_combining(&mut self, col: usize, mark: char) {
        if self.combining.len() >= MAX_COMBINING_PER_ROW {
            return;
        }
        let per_cell = self
            .combining
            .iter()
            .filter(|(column, _)| *column == col)
            .count();
        if per_cell >= MAX_COMBINING_PER_CELL {
            return;
        }
        self.combining.push((col, mark));
    }

    fn clear_range(&mut self, start: usize, end: usize) {
        let limit = end.min(self.cells.len());
        for cell in self.cells.iter_mut().take(limit).skip(start.min(limit)) {
            *cell = ' ';
        }
        self.combining
            .retain(|(column, _)| *column < start || *column >= end);
    }

    fn clear_all(&mut self) {
        self.cells.clear();
        self.combining.clear();
        self.wrapped = false;
    }

    fn has_content(&self) -> bool {
        self.cells
            .iter()
            .any(|&cell| cell != ' ' && cell != CONTINUATION)
            || !self.combining.is_empty()
    }

    fn materialize(&self) -> String {
        let mut last = None;
        for (index, &cell) in self.cells.iter().enumerate() {
            if cell != ' ' && cell != CONTINUATION {
                last = Some(index);
            }
        }
        // Fast path: 99.9%+ of terminal lines carry no combining marks, so
        // skip allocating a `BTreeMap` and preallocate the exact output buffer.
        if self.combining.is_empty() {
            let Some(last) = last else {
                return String::new();
            };
            let mut output = String::with_capacity(last + 1);
            for &cell in &self.cells[..=last] {
                if cell != CONTINUATION {
                    output.push(cell);
                }
            }
            return output;
        }
        let mut marks_by_column: std::collections::BTreeMap<usize, Vec<char>> =
            std::collections::BTreeMap::new();
        for &(column, mark) in &self.combining {
            last = Some(last.map_or(column, |current: usize| current.max(column)));
            marks_by_column.entry(column).or_default().push(mark);
        }
        let Some(last) = last else {
            return String::new();
        };
        let mut output = String::with_capacity(last + 1 + self.combining.len());
        for column in 0..=last {
            let cell = self.cells.get(column).copied().unwrap_or(' ');
            if cell != CONTINUATION {
                output.push(cell);
            }
            if let Some(marks) = marks_by_column.get(&column) {
                output.extend(marks);
            }
        }
        output
    }

    fn insert_blanks(&mut self, col: usize, count: usize, width: usize) {
        let count = count.max(1);
        if col >= width {
            return;
        }
        self.ensure_len(col);
        let count = count.min(width - col);
        for (column, _) in &mut self.combining {
            if *column >= col {
                *column += count;
            }
        }
        self.cells.splice(col..col, std::iter::repeat_n(' ', count));
        if self.cells.len() > width {
            self.cells.truncate(width);
        }
        self.combining.retain(|(column, _)| *column < width);
    }

    fn delete_chars(&mut self, col: usize, count: usize, width: usize) {
        let count = count.max(1);
        if col >= self.cells.len() {
            return;
        }
        let end = col.saturating_add(count).min(self.cells.len());
        self.cells.drain(col..end);
        for (column, _) in &mut self.combining {
            if *column >= col && *column < end {
                *column = usize::MAX;
            } else if *column >= end {
                *column = column.saturating_sub(end - col);
            }
        }
        self.combining
            .retain(|(column, _)| *column != usize::MAX && *column < width);
    }
}

/// Bounded physical screen with cursor and scroll margins.
#[derive(Debug, Clone)]
struct Screen {
    width: usize,
    height: usize,
    rows: Vec<Row>,
    cursor_row: usize,
    cursor_col: usize,
    saved_cursor: Option<(usize, usize)>,
    scroll_top: usize,
    scroll_bottom: usize,
}

impl Screen {
    fn new(width: usize, height: usize) -> Self {
        let width = width.max(1);
        let height = height.max(1);
        Self {
            width,
            height,
            rows: (0..height).map(|_| Row::default()).collect(),
            cursor_row: 0,
            cursor_col: 0,
            saved_cursor: None,
            scroll_top: 0,
            scroll_bottom: height - 1,
        }
    }
}

/// Stateful cleaner that turns a raw terminal byte stream into clean lines.
///
/// Handles `\r` overwrite, `\x08` backspace, `\n`, tabs, UTF-8 text, OSC
/// sequences, cursor movement, erase/insert/delete character and line
/// operations, scroll regions, and alternate-screen isolation. Escape codes
/// never reach the clean transcript.
#[derive(Debug)]
pub struct VtCleaner {
    screen: Screen,
    main_screen: Option<Screen>,
    is_alt: bool,
    /// Pending logical line that has auto-wrapped across physical rows.
    carry: String,
    carry_chars: usize,
    /// Emit logical lines as soon as a newline completes them (used by the
    /// streaming on-disk writer so a crash leaves a live transcript).
    stream_completed: bool,
    state: State,
    csi_params: String,
    utf8: Vec<u8>,
}

impl Default for VtCleaner {
    fn default() -> Self {
        Self::new()
    }
}

impl VtCleaner {
    /// Create a cleaner positioned at the start of an empty 80x24 screen.
    #[must_use]
    pub fn new() -> Self {
        Self::with_size(DEFAULT_WIDTH, DEFAULT_HEIGHT)
    }

    /// Create a cleaner with a configurable terminal width (default height).
    #[must_use]
    pub fn with_width(width: usize) -> Self {
        Self::with_size(width, DEFAULT_HEIGHT)
    }

    /// Alias for [`Self::with_width`].
    #[must_use]
    pub fn new_with_width(width: usize) -> Self {
        Self::with_width(width)
    }

    /// Create a cleaner with explicit terminal dimensions.
    #[must_use]
    pub fn with_size(width: usize, height: usize) -> Self {
        Self {
            screen: Screen::new(width, height),
            main_screen: None,
            is_alt: false,
            carry: String::new(),
            carry_chars: 0,
            stream_completed: false,
            state: State::Ground,
            csi_params: String::new(),
            utf8: Vec::new(),
        }
    }

    /// Alias for [`Self::with_size`].
    #[must_use]
    pub fn new_with_size(width: usize, height: usize) -> Self {
        Self::with_size(width, height)
    }

    /// Emit completed lines immediately on newline instead of retaining them
    /// in the screen until scrollback/finish.
    #[must_use]
    pub fn with_streaming(mut self, enabled: bool) -> Self {
        self.stream_completed = enabled;
        self
    }

    /// Configured terminal width in columns.
    #[must_use]
    pub fn width(&self) -> usize {
        self.screen.width
    }

    /// Configured terminal height in rows.
    #[must_use]
    pub fn height(&self) -> usize {
        self.screen.height
    }

    /// Feed raw PTY bytes, appending any completed lines to `clean_lines`.
    pub fn process(&mut self, bytes: &[u8], clean_lines: &mut Vec<String>) {
        for &byte in bytes {
            self.feed(byte, clean_lines);
        }
    }

    /// Flush the pending partial line, if any, and reset the cleaner.
    pub fn finish(&mut self, clean_lines: &mut Vec<String>) {
        if !self.utf8.is_empty() {
            self.utf8.clear();
            self.push_char('\u{fffd}', clean_lines);
        }
        if !self.is_alt {
            self.flush_visible_screen(clean_lines);
            if !self.carry.is_empty() {
                clean_lines.push(std::mem::take(&mut self.carry));
                self.carry_chars = 0;
            }
        }
        self.reset();
    }

    /// Materialise the active cursor line on the primary screen without
    /// mutating or emitting it. Returns an empty string while on the alternate
    /// screen buffer.
    ///
    /// Useful for detecting interactive prompts (e.g. `Switch(config)# `) that
    /// arrive without a trailing newline.
    #[must_use]
    pub fn current_line(&self) -> String {
        if self.is_alt {
            return String::new();
        }
        let Some(row) = self.screen.rows.get(self.screen.cursor_row) else {
            return String::new();
        };
        if self.carry.is_empty() {
            row.materialize()
        } else {
            let mut combined = self.carry.clone();
            combined.push_str(&row.materialize());
            combined
        }
    }

    /// Forget caller-local clean-line indices after the caller consumed them
    /// (streaming writers drain their per-chunk line buffer).
    pub fn release_line_refs(&mut self) {
        for row in &mut self.screen.rows {
            row.emitted_ref = None;
        }
        if let Some(main) = self.main_screen.as_mut() {
            for row in &mut main.rows {
                row.emitted_ref = None;
            }
        }
    }

    fn reset(&mut self) {
        let width = self.screen.width;
        let height = self.screen.height;
        self.screen = Screen::new(width, height);
        self.main_screen = None;
        self.is_alt = false;
        self.carry.clear();
        self.carry_chars = 0;
        self.state = State::Ground;
        self.csi_params.clear();
        self.utf8.clear();
    }

    fn feed(&mut self, byte: u8, clean_lines: &mut Vec<String>) {
        match self.state {
            State::Ground => self.ground(byte, clean_lines),
            State::Escape => self.escape(byte),
            State::EscapeIntermediate => {
                if !(0x20..=0x2f).contains(&byte) {
                    self.state = State::Ground;
                }
            }
            State::Csi => self.csi(byte, clean_lines),
            State::Osc { osc_len } => self.osc(byte, osc_len),
            State::OscEscape => self.osc_escape(byte),
            State::StringIgnore => {
                if byte == 0x1b {
                    self.state = State::StringEscape;
                }
            }
            State::StringEscape => {
                if byte == b'\\' {
                    self.state = State::Ground;
                } else if byte != 0x1b {
                    self.state = State::StringIgnore;
                }
            }
        }
    }

    fn escape(&mut self, byte: u8) {
        self.state = match byte {
            b'[' => {
                self.csi_params.clear();
                State::Csi
            }
            b']' => State::Osc { osc_len: 0 },
            b'P' | b'X' | b'^' | b'_' => State::StringIgnore,
            b'7' => {
                self.save_cursor();
                State::Ground
            }
            b'8' => {
                self.restore_cursor();
                State::Ground
            }
            0x20..=0x2f => State::EscapeIntermediate,
            _ => State::Ground,
        };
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
            b'[' => {
                self.csi_params.clear();
                State::Csi
            }
            b']' => State::Osc { osc_len: 0 },
            _ => State::Ground,
        };
    }

    fn ground(&mut self, byte: u8, clean_lines: &mut Vec<String>) {
        if !self.utf8.is_empty() {
            if byte < 0x80 {
                self.utf8.clear();
                self.push_char('\u{fffd}', clean_lines);
            } else if (byte & 0xc0) == 0x80 {
                self.utf8.push(byte);
                let expected = utf8_sequence_len(self.utf8[0]);
                if self.utf8.len() >= expected {
                    self.complete_utf8(clean_lines);
                }
                return;
            } else {
                self.utf8.clear();
                self.push_char('\u{fffd}', clean_lines);
            }
        }

        if byte < 0x80 {
            self.ground_ascii(byte, clean_lines);
        } else {
            let expected = utf8_sequence_len(byte);
            if expected == 0 {
                self.push_char('\u{fffd}', clean_lines);
            } else {
                self.utf8.push(byte);
            }
        }
    }

    fn complete_utf8(&mut self, clean_lines: &mut Vec<String>) {
        let bytes = std::mem::take(&mut self.utf8);
        match std::str::from_utf8(&bytes) {
            Ok(text) => {
                if let Some(character) = text.chars().next() {
                    self.push_char(character, clean_lines);
                }
            }
            Err(_) => self.push_char('\u{fffd}', clean_lines),
        }
    }

    fn ground_ascii(&mut self, byte: u8, clean_lines: &mut Vec<String>) {
        match byte {
            0x1b => self.state = State::Escape,
            b'\n' => self.line_feed(clean_lines),
            b'\r' => self.screen.cursor_col = 0,
            0x08 => {
                self.screen.cursor_col = self.screen.cursor_col.saturating_sub(1);
            }
            b'\t' => {
                let next_stop = (self.screen.cursor_col / 8 + 1) * 8;
                self.screen.cursor_col = next_stop.min(self.screen.width - 1);
            }
            0x00..=0x1f | 0x7f => {}
            _ => self.push_char(char::from(byte), clean_lines),
        }
    }

    fn csi(&mut self, byte: u8, clean_lines: &mut Vec<String>) {
        match byte {
            0x20..=0x3f => {
                self.csi_params.push(char::from(byte));
                if self.csi_params.len() > MAX_CSI_PARAMS {
                    self.csi_params.clear();
                    self.state = State::Ground;
                }
            }
            0x40..=0x7e => {
                let params = std::mem::take(&mut self.csi_params);
                self.finish_csi(byte, &params, clean_lines);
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

    fn finish_csi(&mut self, final_byte: u8, params: &str, clean_lines: &mut Vec<String>) {
        let (private, values) = parse_csi_params(params);
        match final_byte {
            b'K' => self.erase_line(mode_param(&values, 0)),
            b'J' => self.erase_display(mode_param(&values, 0)),
            b'A' => self.cursor_up(count_param(&values, 0)),
            b'B' => self.cursor_down(count_param(&values, 0)),
            b'C' => self.cursor_forward(count_param(&values, 0)),
            b'D' => self.cursor_backward(count_param(&values, 0)),
            b'E' => {
                self.cursor_down(count_param(&values, 0));
                self.screen.cursor_col = 0;
            }
            b'F' => {
                self.cursor_up(count_param(&values, 0));
                self.screen.cursor_col = 0;
            }
            b'G' => {
                let column = count_param(&values, 0);
                self.screen.cursor_col = column.saturating_sub(1).min(self.screen.width - 1);
            }
            b'H' | b'f' => {
                let row = count_param(&values, 0);
                let column = count_param(&values, 1);
                self.screen.cursor_row = row.saturating_sub(1).min(self.screen.height - 1);
                self.screen.cursor_col = column.saturating_sub(1).min(self.screen.width - 1);
            }
            b's' if !private => self.save_cursor(),
            b'u' if !private => self.restore_cursor(),
            b'@' => self.insert_chars(count_param(&values, 0)),
            b'P' => self.delete_chars(count_param(&values, 0)),
            b'L' => self.insert_lines(count_param(&values, 0)),
            b'M' => self.delete_lines(count_param(&values, 0)),
            b'r' if !private => self.set_scroll_region(&values),
            b'h' | b'l' if private => {
                self.set_private_modes(final_byte == b'h', &values, clean_lines)
            }
            _ => {}
        }
    }

    fn save_cursor(&mut self) {
        self.screen.saved_cursor = Some((self.screen.cursor_row, self.screen.cursor_col));
    }

    fn restore_cursor(&mut self) {
        if let Some((row, col)) = self.screen.saved_cursor {
            self.screen.cursor_row = row.min(self.screen.height - 1);
            self.screen.cursor_col = col.min(self.screen.width - 1);
        }
    }

    fn cursor_up(&mut self, count: usize) {
        let top = if self.screen.cursor_row >= self.screen.scroll_top
            && self.screen.cursor_row <= self.screen.scroll_bottom
        {
            self.screen.scroll_top
        } else {
            0
        };
        self.screen.cursor_row = self.screen.cursor_row.saturating_sub(count).max(top);
    }

    fn cursor_down(&mut self, count: usize) {
        let bottom = if self.screen.cursor_row >= self.screen.scroll_top
            && self.screen.cursor_row <= self.screen.scroll_bottom
        {
            self.screen.scroll_bottom
        } else {
            self.screen.height - 1
        };
        self.screen.cursor_row = self.screen.cursor_row.saturating_add(count).min(bottom);
    }

    fn cursor_forward(&mut self, count: usize) {
        self.screen.cursor_col = self
            .screen
            .cursor_col
            .saturating_add(count)
            .min(self.screen.width);
    }

    fn cursor_backward(&mut self, count: usize) {
        self.screen.cursor_col = self.screen.cursor_col.saturating_sub(count);
    }

    fn erase_line(&mut self, mode: usize) {
        let width = self.screen.width;
        let col = self.screen.cursor_col.min(width);
        let row = &mut self.screen.rows[self.screen.cursor_row];
        match mode {
            0 => row.clear_range(col, width),
            1 => row.clear_range(0, col.saturating_add(1).min(width)),
            2 => {
                row.clear_all();
                self.screen.cursor_col = 0;
            }
            _ => {}
        }
    }

    fn erase_display(&mut self, mode: usize) {
        let width = self.screen.width;
        let height = self.screen.height;
        let row_index = self.screen.cursor_row;
        let col = self.screen.cursor_col.min(width);
        match mode {
            0 => {
                self.screen.rows[row_index].clear_range(col, width);
                for row in row_index + 1..height {
                    self.clear_screen_row(row);
                }
            }
            1 => {
                for row in 0..row_index {
                    self.clear_screen_row(row);
                }
                self.screen.rows[row_index].clear_range(0, col.saturating_add(1).min(width));
            }
            2 | 3 => {
                for row in 0..height {
                    self.clear_screen_row(row);
                }
                if mode == 3 {
                    self.carry.clear();
                    self.carry_chars = 0;
                }
            }
            _ => {}
        }
    }

    fn clear_screen_row(&mut self, row_index: usize) {
        let row = &mut self.screen.rows[row_index];
        row.clear_all();
        row.used = false;
        row.emitted = false;
        row.emitted_ref = None;
    }

    fn insert_chars(&mut self, count: usize) {
        let width = self.screen.width;
        let col = self.screen.cursor_col;
        let row = &mut self.screen.rows[self.screen.cursor_row];
        row.insert_blanks(col, count, width);
    }

    fn delete_chars(&mut self, count: usize) {
        let width = self.screen.width;
        let col = self.screen.cursor_col;
        let row = &mut self.screen.rows[self.screen.cursor_row];
        row.delete_chars(col, count, width);
    }

    fn insert_lines(&mut self, count: usize) {
        let row = self.screen.cursor_row;
        if row < self.screen.scroll_top || row > self.screen.scroll_bottom {
            return;
        }
        let bottom = self.screen.scroll_bottom;
        let count = count.max(1).min(bottom - row + 1);
        for _ in 0..count {
            self.screen.rows.remove(bottom);
            self.screen.rows.insert(row, Row::default());
        }
    }

    fn delete_lines(&mut self, count: usize) {
        let row = self.screen.cursor_row;
        if row < self.screen.scroll_top || row > self.screen.scroll_bottom {
            return;
        }
        let bottom = self.screen.scroll_bottom;
        let count = count.max(1).min(bottom - row + 1);
        for _ in 0..count {
            self.screen.rows.remove(row);
            self.screen.rows.insert(bottom, Row::default());
        }
    }

    fn set_scroll_region(&mut self, values: &[Option<usize>]) {
        let height = self.screen.height;
        let top = values
            .first()
            .and_then(|value| *value)
            .filter(|value| *value > 0)
            .unwrap_or(1);
        let bottom = values
            .get(1)
            .and_then(|value| *value)
            .filter(|value| *value > 0)
            .unwrap_or(height);
        if top >= 1 && bottom <= height && top < bottom {
            self.screen.scroll_top = top - 1;
            self.screen.scroll_bottom = bottom - 1;
            self.screen.cursor_row = 0;
            self.screen.cursor_col = 0;
        }
    }

    fn set_private_modes(
        &mut self,
        enable: bool,
        values: &[Option<usize>],
        clean_lines: &mut Vec<String>,
    ) {
        let touches_alt_screen = values
            .iter()
            .flatten()
            .any(|mode| matches!(mode, 47 | 1047 | 1049));
        if !touches_alt_screen {
            return;
        }
        if enable {
            self.enter_alt_screen(clean_lines);
        } else {
            self.exit_alt_screen(clean_lines);
        }
    }

    fn enter_alt_screen(&mut self, clean_lines: &mut Vec<String>) {
        if self.is_alt {
            return;
        }
        // Emit the visible primary transcript before isolating TUI output.
        self.flush_visible_screen(clean_lines);
        if !self.carry.is_empty() {
            clean_lines.push(std::mem::take(&mut self.carry));
            self.carry_chars = 0;
        }
        clean_lines.push(ALT_SCREEN_ENTER_MARKER.to_owned());

        let width = self.screen.width;
        let height = self.screen.height;
        self.main_screen = Some(self.screen.clone());
        self.screen = Screen::new(width, height);
        self.is_alt = true;
    }

    fn exit_alt_screen(&mut self, clean_lines: &mut Vec<String>) {
        if !self.is_alt {
            return;
        }
        self.is_alt = false;
        clean_lines.push(ALT_SCREEN_EXIT_MARKER.to_owned());
        let width = self.screen.width;
        let height = self.screen.height;
        self.screen = self
            .main_screen
            .take()
            .unwrap_or_else(|| Screen::new(width, height));
    }

    fn line_feed(&mut self, clean_lines: &mut Vec<String>) {
        let row_index = self.screen.cursor_row;
        if let Some(row) = self.screen.rows.get_mut(row_index) {
            row.used = true;
            row.wrapped = false;
        }
        if self.stream_completed {
            // Stream a completed logical line immediately so a crash still
            // leaves a usable transcript; the screen row stays for cursor edits.
            self.flush_rows_through(row_index, clean_lines);
        }
        self.screen.cursor_col = 0;
        self.move_down(clean_lines);
    }

    fn move_down(&mut self, clean_lines: &mut Vec<String>) {
        let row = self.screen.cursor_row;
        let bottom = self.screen.scroll_bottom;
        let top = self.screen.scroll_top;
        if row == bottom {
            self.scroll_region_up(top, bottom, 1, clean_lines);
            self.screen.cursor_row = bottom;
        } else if row + 1 < self.screen.height {
            self.screen.cursor_row = row + 1;
        } else {
            self.scroll_region_up(0, self.screen.height - 1, 1, clean_lines);
            self.screen.cursor_row = self.screen.height - 1;
        }
    }

    fn scroll_region_up(
        &mut self,
        top: usize,
        bottom: usize,
        count: usize,
        clean_lines: &mut Vec<String>,
    ) {
        let height = self.screen.height;
        let top = top.min(height - 1);
        let bottom = bottom.min(height - 1).max(top);
        let count = count.max(1).min(bottom - top + 1);
        for _ in 0..count {
            // Emit the top row before rotating it to the bottom so its
            // allocated `cells` buffer is reused instead of freed and
            // reallocated on every scrolled line.
            if !self.is_alt && top == 0 {
                let should_emit = {
                    let top_row = &self.screen.rows[0];
                    !top_row.emitted && (top_row.used || top_row.has_content() || top_row.wrapped)
                };
                if should_emit {
                    let text = self.screen.rows[0].materialize();
                    let wrapped = self.screen.rows[0].wrapped;
                    self.emit_materialized(text, wrapped, clean_lines);
                }
            }
            self.screen.rows[top..=bottom].rotate_left(1);
            let recycled = &mut self.screen.rows[bottom];
            recycled.clear_all();
            recycled.used = false;
            recycled.emitted = false;
            recycled.emitted_ref = None;
        }
    }

    fn emit_row(&mut self, row: &Row, clean_lines: &mut Vec<String>) {
        self.emit_materialized(row.materialize(), row.wrapped, clean_lines);
    }

    fn emit_materialized(&mut self, text: String, wrapped: bool, clean_lines: &mut Vec<String>) {
        // Fast path: move the single-row line directly without copying into
        // `self.carry` when no wrapped prefix is buffered.
        if self.carry.is_empty() && !wrapped && text.len() <= MAX_LINE_CHARS {
            clean_lines.push(text);
            return;
        }
        self.append_to_carry(&text, clean_lines);
        if !wrapped {
            clean_lines.push(std::mem::take(&mut self.carry));
            self.carry_chars = 0;
        }
    }

    fn append_to_carry(&mut self, text: &str, clean_lines: &mut Vec<String>) {
        let count = text.chars().count();
        if self.carry_chars + count <= MAX_LINE_CHARS {
            self.carry.push_str(text);
            self.carry_chars += count;
            return;
        }
        for character in text.chars() {
            if self.carry_chars >= MAX_LINE_CHARS {
                clean_lines.push(std::mem::take(&mut self.carry));
                self.carry_chars = 0;
            }
            self.carry.push(character);
            self.carry_chars += 1;
        }
    }

    fn flush_visible_screen(&mut self, clean_lines: &mut Vec<String>) {
        let last = self
            .screen
            .rows
            .iter()
            .enumerate()
            .filter(|(_, row)| row.used || row.has_content() || row.wrapped)
            .map(|(index, _)| index)
            .next_back();
        if let Some(last) = last {
            self.flush_rows_through(last, clean_lines);
        }
    }

    fn flush_rows_through(&mut self, end_row: usize, clean_lines: &mut Vec<String>) {
        let end = end_row.min(self.screen.rows.len().saturating_sub(1));
        let mut wrapped_indices = Vec::new();
        for index in 0..=end {
            if self.screen.rows[index].emitted {
                continue;
            }
            let row = self.screen.rows[index].clone();
            if !(row.used || row.has_content() || row.wrapped) {
                continue;
            }
            let wrapped = row.wrapped;
            self.emit_row(&row, clean_lines);
            if wrapped {
                self.screen.rows[index].emitted = true;
                wrapped_indices.push(index);
            } else {
                let line_index = clean_lines.len().saturating_sub(1);
                self.screen.rows[index].emitted = true;
                self.screen.rows[index].emitted_ref = Some(line_index);
                for previous in wrapped_indices.drain(..) {
                    self.screen.rows[previous].emitted_ref = Some(line_index);
                }
            }
        }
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
        ) || character.is_control()
        {
            return;
        }
        let width = char_width(character);
        if width == 0 {
            self.attach_combining(character, clean_lines);
            return;
        }
        let cols = self.screen.width;
        if self.screen.cursor_col + width > cols {
            let row_index = self.screen.cursor_row;
            if let Some(row) = self.screen.rows.get_mut(row_index) {
                row.wrapped = true;
                row.used = true;
            }
            self.screen.cursor_col = 0;
            self.move_down(clean_lines);
        }
        let col = self.screen.cursor_col;
        let row_index = self.screen.cursor_row;
        let row = &mut self.screen.rows[row_index];
        row.set_char(col, character, width);
        row.used = true;
        self.screen.cursor_col = col + width;
        self.refresh_emitted_row(row_index, clean_lines);
    }

    fn refresh_emitted_row(&mut self, row_index: usize, clean_lines: &mut [String]) {
        let row = &mut self.screen.rows[row_index];
        if !row.emitted {
            return;
        }
        if let Some(index) = row.emitted_ref
            && let Some(slot) = clean_lines.get_mut(index)
        {
            *slot = row.materialize();
            return;
        }
        // The previous revision was already streamed to an ephemeral sink;
        // emit the edited screen row as a fresh revision on its next line end.
        row.emitted = false;
        row.emitted_ref = None;
    }

    fn attach_combining(&mut self, mark: char, clean_lines: &mut [String]) {
        let row_index = self.screen.cursor_row;
        let col = self.screen.cursor_col;
        let row = &mut self.screen.rows[row_index];
        let mut target = col.saturating_sub(1);
        while target > 0 && row.cells.get(target) == Some(&CONTINUATION) {
            target -= 1;
        }
        if row.cells.is_empty() {
            row.ensure_len(1);
            target = 0;
        } else if target >= row.cells.len() {
            row.ensure_len(target + 1);
        }
        row.add_combining(target, mark);
        row.used = true;
        self.refresh_emitted_row(row_index, clean_lines);
    }
}

/// Parse CSI parameters, returning whether the private `?` prefix was used.
fn parse_csi_params(params: &str) -> (bool, Vec<Option<usize>>) {
    let (private, body) = match params.strip_prefix('?') {
        Some(rest) => (true, rest),
        None => (false, params),
    };
    if body.is_empty() {
        return (private, Vec::new());
    }
    let values = body
        .split(';')
        .map(|part| part.parse::<usize>().ok())
        .collect();
    (private, values)
}

fn count_param(values: &[Option<usize>], index: usize) -> usize {
    values
        .get(index)
        .and_then(|value| *value)
        .filter(|value| *value > 0)
        .unwrap_or(1)
        .min(MAX_CSI_COUNT)
}

fn mode_param(values: &[Option<usize>], index: usize) -> usize {
    values.get(index).and_then(|value| *value).unwrap_or(0)
}

/// Expected byte length of a UTF-8 sequence from its lead byte, or `0` for an
/// invalid lead byte.
fn utf8_sequence_len(lead: u8) -> usize {
    match lead {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => 0,
    }
}

/// Display width of a character in terminal columns (0 for combining marks,
/// 2 for East Asian wide/emoji, otherwise 1).
fn char_width(character: char) -> usize {
    let code = u32::from(character);
    if is_combining(code) {
        return 0;
    }
    if is_wide(code) { 2 } else { 1 }
}

fn is_combining(code: u32) -> bool {
    matches!(
        code,
        0x0300..=0x036f
            | 0x1ab0..=0x1aff
            | 0x1dc0..=0x1dff
            | 0x20d0..=0x20ff
            | 0xfe00..=0xfe0f
            | 0xfe20..=0xfe2f
            | 0x200b..=0x200d
            | 0xe0100..=0xe01ef
    )
}

fn is_wide(code: u32) -> bool {
    matches!(
        code,
        0x1100..=0x115f
            | 0x2329..=0x232a
            | 0x2e80..=0xa4cf
            | 0xac00..=0xd7a3
            | 0xf900..=0xfaff
            | 0xfe10..=0xfe19
            | 0xfe30..=0xfe6f
            | 0xff00..=0xff60
            | 0xffe0..=0xffe6
            | 0x1f300..=0x1faff
            | 0x20000..=0x3fffd
    )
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
    fn huge_csi_counts_are_clamped_without_overflow() {
        let (_, clean) = render(&[b"abc\x1b[1D\x1b[18446744073709551615P\n"]);
        assert_eq!(clean.len(), 1);
        assert_eq!(clean[0], "ab");

        let (_, clean) = render(&[b"x\x1b[18446744073709551615Bafter\n"]);
        assert!(clean.iter().any(|line| line.contains("after")), "{clean:?}");

        let (_, clean) = render(&[b"x\x1b[18446744073709551615Cafter\n"]);
        assert_eq!(clean.len(), 1);
        assert!(clean[0].contains("after"), "{clean:?}");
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

    #[test]
    fn cursor_movements_place_text_at_real_cells() {
        let (_, clean) = render(&[b"abc\x1b[2DXY\n"]);
        assert_eq!(clean, ["aXY"]);
        let (_, clean) = render(&[b"\x1b[2;5Hworld\n"]);
        assert_eq!(clean, ["    world"]);
        let (_, clean) = render(&[b"line1\nline2\nline3\x1b[2Alo\n"]);
        assert_eq!(clean, ["line1lo", "line2", "line3"]);
        let (_, clean) = render(&[b"line4\x1b[1GZ\n"]);
        assert_eq!(clean, ["Zine4"]);
    }

    #[test]
    fn cnl_cpl_and_save_restore_cursor() {
        let (_, clean) = render(&[b"one\x1b7two\x1b8!\n"]);
        assert_eq!(clean, ["one!wo"]);
        let (_, clean) = render(&[b"start\x1b[3Gmid\x1b[sX\x1b[uY\n"]);
        assert_eq!(clean, ["stmidY"]);

        let mut cleaner = VtCleaner::with_size(20, 5);
        let mut lines = Vec::new();
        cleaner.process(b"zero\n\x1b[1Eone\x1b[1Ftop\n", &mut lines);
        cleaner.finish(&mut lines);
        assert_eq!(lines, ["zero", "top", "one"]);
    }

    #[test]
    fn erase_display_modes_clear_the_right_regions() {
        let (_, clean) = render(&[b"row0\nrow1\nrow2\nrow3\n\x1b[2;2H\x1b[J"]);
        // After J0 from row1 col2, row1 keeps "r", and rows 2+ are erased.
        assert_eq!(clean, ["row0", "r"]);

        let (_, clean) = render(&[b"row0\nrow1\nrow2\nrow3\n\x1b[3;2H\x1b[1J"]);
        assert_eq!(clean, ["  w2", "row3"]);

        let (_, clean) = render(&[b"row0\nrow1\n\x1b[2J"]);
        assert!(clean.is_empty(), "{clean:?}");
    }

    #[test]
    fn erase_line_modes_zero_one_two_work() {
        let (_, clean) = render(&[b"abcdef\x1b[1;3H\x1b[0K\n"]);
        assert_eq!(clean, ["ab"]);
        let (_, clean) = render(&[b"abcdef\x1b[1;3H\x1b[1K\n"]);
        assert_eq!(clean, ["   def"]);
        let (_, clean) = render(&[b"abcdef\x1b[2Kfresh\n"]);
        assert_eq!(clean, ["fresh"]);
        let (_, clean) = render(&[b"abcdef\x1b[1;3H\x1b[1Kgh\n"]);
        assert_eq!(clean, ["  ghef"]);
    }

    #[test]
    fn insert_delete_characters_and_lines_work() {
        let (_, clean) = render(&[b"abcdef\x1b[1;3H\x1b[2@\n"]);
        assert_eq!(clean, ["ab  cdef"]);
        let (_, clean) = render(&[b"abcdef\x1b[1;3H\x1b[2P\n"]);
        assert_eq!(clean, ["abef"]);

        let mut cleaner = VtCleaner::with_size(20, 5);
        let mut lines = Vec::new();
        cleaner.process(b"one\ntwo\nthree\n\x1b[2;1H\x1b[1Lfour\n", &mut lines);
        cleaner.finish(&mut lines);
        assert_eq!(lines, ["one", "four", "two", "three"]);

        let mut cleaner = VtCleaner::with_size(20, 5);
        let mut lines = Vec::new();
        cleaner.process(b"one\ntwo\nthree\n\x1b[2;1H\x1b[1M", &mut lines);
        cleaner.finish(&mut lines);
        assert_eq!(lines, ["one", "three"]);
    }

    #[test]
    fn scroll_regions_confine_scrolling() {
        // 4-row screen: region rows 2..3 scroll independently of row 0.
        let mut cleaner = VtCleaner::with_size(20, 4);
        let mut lines = Vec::new();
        cleaner.process(
            b"top\r\n\x1b[2;3r\x1b[2;1Ha\r\nb\r\nc\r\nd\r\n\x1b[r",
            &mut lines,
        );
        cleaner.finish(&mut lines);
        assert_eq!(lines, ["top", "d"]);
    }

    #[test]
    fn alternate_screen_isolates_tui_repaints() {
        let (_, clean) = render(&[
            b"before\n",
            b"\x1b[?1049h\x1b[2J\x1b[1;1Hfull screen TUI\x1b[3;1Hredraw\x1b[?1049l",
            b"after\n",
        ]);
        let expected = vec![
            "before".to_owned(),
            ALT_SCREEN_ENTER_MARKER.to_owned(),
            ALT_SCREEN_EXIT_MARKER.to_owned(),
            "after".to_owned(),
        ];
        assert_eq!(clean, expected);
        assert!(!clean.join("\n").contains("TUI"));
        assert!(!clean.join("\n").contains("redraw"));
    }

    #[test]
    fn alternate_screen_modes_47_and_1047_behave_like_1049() {
        for sequence in [
            &b"\x1b[?47hBAD\x1b[?47l"[..],
            &b"\x1b[?1047hBAD\x1b[?1047l"[..],
        ] {
            let (_, clean) = render(&[b"ok\n", sequence, b"done\n"]);
            assert_eq!(
                clean,
                vec![
                    "ok".to_owned(),
                    ALT_SCREEN_ENTER_MARKER.to_owned(),
                    ALT_SCREEN_EXIT_MARKER.to_owned(),
                    "done".to_owned(),
                ]
            );
        }
    }

    #[test]
    fn combining_marks_attach_without_advancing_and_reflow() {
        let (_, clean) = render(&[b"e\xcc\x81x\n", b"a\xf0\x9f\x98\x80b\n"]);
        assert_eq!(clean, ["e\u{0301}x", "a😀b"]);
    }

    #[test]
    fn wide_characters_wrap_on_column_boundaries() {
        let mut cleaner = VtCleaner::with_size(4, 4);
        let mut lines = Vec::new();
        cleaner.process("abcd界\n".as_bytes(), &mut lines);
        cleaner.finish(&mut lines);
        assert_eq!(lines, ["abcd界"]);
    }
    #[test]
    fn combining_marks_are_capped_per_cell_and_finish_quickly() {
        let mut buffers = SessionLogBuffers::new();
        let started = std::time::Instant::now();
        buffers.record(b"a");
        // U+0301 COMBINING ACUTE ACCENT, repeated well past both caps.
        for _ in 0..100_000 {
            buffers.record("\u{0301}".as_bytes());
        }
        buffers.finish();
        let elapsed = started.elapsed();
        let line = buffers.clean_lines().first().cloned().unwrap_or_default();
        assert!(line.starts_with('a'));
        assert!(
            line.chars().count() <= 1 + MAX_COMBINING_PER_CELL,
            "combining marks must be capped, got {} chars",
            line.chars().count()
        );
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "100k combining marks took {elapsed:?}"
        );
    }

    #[test]
    fn current_line_exposes_unterminated_prompt_for_live_guards() {
        let mut cleaner = VtCleaner::with_size(80, 24).with_streaming(true);
        let mut lines = Vec::new();
        cleaner.process(b"\x1b[32mSwitch(config)# \x1b[0m", &mut lines);
        assert!(lines.is_empty(), "prompt without newline is not emitted");
        assert_eq!(cleaner.current_line().trim(), "Switch(config)#");

        cleaner.process(b"\r\nSwitch# ", &mut lines);
        cleaner.release_line_refs();
        assert_eq!(cleaner.current_line().trim(), "Switch#");
    }
}
