//! True cursor-position editing for the GUI's single-line text inputs.
//!
//! Every editable buffer keeps a byte cursor index that always sits on a valid
//! UTF-8 character boundary. These helpers are the only place that mutates a
//! buffer at the cursor, so ASCII and multi-byte text behave identically and a
//! typed syllable can never be split in half.

/// Clamp `index` to `text.len()` and back up onto the nearest char boundary.
fn boundary(text: &str, index: usize) -> usize {
    let mut index = index.min(text.len());
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

/// Split `buf` at `cursor` for rendering the caret between both halves.
///
/// The cursor is clamped to a valid character boundary, so the returned halves
/// always concatenate back to exactly `buf`.
#[must_use]
#[cfg_attr(not(test), allow(dead_code))]
pub fn split_at_cursor(buf: &str, cursor: usize) -> (&str, &str) {
    buf.split_at(boundary(buf, cursor))
}

/// Insert `text` at `cursor` and leave the cursor after the inserted text.
pub fn insert_str_at(buf: &mut String, cursor: &mut usize, text: &str) {
    let at = boundary(buf, *cursor);
    buf.insert_str(at, text);
    *cursor = boundary(buf, at + text.len());
}

/// Delete the character before `cursor` (`Backspace`).
#[cfg_attr(not(test), allow(dead_code))]
pub fn backspace_at(buf: &mut String, cursor: &mut usize) {
    let end = boundary(buf, *cursor);
    let Some((start, _)) = buf[..end].char_indices().next_back() else {
        *cursor = 0;
        return;
    };
    buf.replace_range(start..end, "");
    *cursor = start;
}

/// Delete the character after `cursor` (`Delete`).
#[cfg_attr(not(test), allow(dead_code))]
pub fn delete_at(buf: &mut String, cursor: &mut usize) {
    let start = boundary(buf, *cursor);
    let Some(ch) = buf[start..].chars().next() else {
        *cursor = start;
        return;
    };
    let end = start + ch.len_utf8();
    buf.replace_range(start..end, "");
    *cursor = start;
}

/// Delete the whitespace and word before `cursor` (`Ctrl+Backspace`).
///
/// Trailing whitespace is dropped first, then the run of non-whitespace
/// characters in front of it, mirroring shell and editor word deletion.
#[cfg_attr(not(test), allow(dead_code))]
pub fn delete_word_back(buf: &mut String, cursor: &mut usize) {
    let end = boundary(buf, *cursor);
    let trimmed = buf[..end].trim_end_matches(char::is_whitespace);
    let start = trimmed.rfind(char::is_whitespace).map_or(0, |index| {
        index + trimmed[index..].chars().next().map_or(1, char::len_utf8)
    });
    buf.replace_range(start..end, "");
    *cursor = start;
}

/// Move the cursor one character towards the start.
#[cfg_attr(not(test), allow(dead_code))]
pub fn move_left(buf: &str, cursor: &mut usize) {
    let index = boundary(buf, *cursor);
    *cursor = buf[..index]
        .char_indices()
        .next_back()
        .map_or(0, |(start, _)| start);
}

/// Move the cursor one character towards the end.
#[cfg_attr(not(test), allow(dead_code))]
pub fn move_right(buf: &str, cursor: &mut usize) {
    let index = boundary(buf, *cursor);
    *cursor = buf[index..]
        .chars()
        .next()
        .map_or(buf.len(), |ch| index + ch.len_utf8());
}

/// Move the cursor to the start of the buffer (`Home`).
#[cfg_attr(not(test), allow(dead_code))]
pub fn move_home(cursor: &mut usize) {
    *cursor = 0;
}

/// Move the cursor to the end of the buffer (`End`).
#[cfg_attr(not(test), allow(dead_code))]
pub fn move_end(buf: &str, cursor: &mut usize) {
    *cursor = buf.len();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edited(mut buffer: String, cursor: usize, edit: impl Fn(&mut String, &mut usize)) -> String {
        let mut cursor = cursor;
        edit(&mut buffer, &mut cursor);
        buffer
    }

    #[test]
    fn insert_and_delete_at_ascii_boundaries() {
        let mut buffer = "hello".to_owned();
        let mut cursor = 5;
        insert_str_at(&mut buffer, &mut cursor, " world");
        assert_eq!(buffer, "hello world");
        assert_eq!(cursor, 11);

        // Insert in the middle, then delete on both sides.
        cursor = 5;
        insert_str_at(&mut buffer, &mut cursor, ",");
        assert_eq!(buffer, "hello, world");
        assert_eq!(cursor, 6);

        backspace_at(&mut buffer, &mut cursor);
        assert_eq!(buffer, "hello world");
        assert_eq!(cursor, 5);

        delete_at(&mut buffer, &mut cursor);
        assert_eq!(buffer, "helloworld");
        assert_eq!(cursor, 5);
    }

    #[test]
    fn insertion_at_the_start_and_end_is_safe() {
        let mut buffer = String::new();
        let mut cursor = 0;
        insert_str_at(&mut buffer, &mut cursor, "abc");
        assert_eq!(buffer, "abc");
        assert_eq!(cursor, 3);

        cursor = 0;
        insert_str_at(&mut buffer, &mut cursor, "x");
        assert_eq!(buffer, "xabc");
        assert_eq!(cursor, 1);

        move_end(&buffer, &mut cursor);
        insert_str_at(&mut buffer, &mut cursor, "!");
        assert_eq!(buffer, "xabc!");
        assert_eq!(cursor, 5);
    }

    #[test]
    fn cursor_movement_walks_utf8_characters_not_bytes() {
        // `é` is two bytes, `🦀` four.
        let buffer = "aé🦀b";
        let mut cursor = 0;
        assert_eq!(split_at_cursor(buffer, 0), ("", buffer));

        move_right(buffer, &mut cursor);
        assert_eq!(cursor, 1);
        assert_eq!(split_at_cursor(buffer, cursor), ("a", "é🦀b"));

        move_right(buffer, &mut cursor);
        assert_eq!(cursor, 3, "é is one character");
        move_right(buffer, &mut cursor);
        assert_eq!(cursor, 7, "🦀 is one character");
        move_right(buffer, &mut cursor);
        assert_eq!(cursor, buffer.len());

        // Moving right at the end stays put.
        move_right(buffer, &mut cursor);
        assert_eq!(cursor, buffer.len());

        move_left(buffer, &mut cursor);
        assert_eq!(cursor, 7);
        move_left(buffer, &mut cursor);
        assert_eq!(cursor, 3);
        move_left(buffer, &mut cursor);
        assert_eq!(cursor, 1);
        move_left(buffer, &mut cursor);
        assert_eq!(cursor, 0);
        move_left(buffer, &mut cursor);
        assert_eq!(cursor, 0);

        move_end(buffer, &mut cursor);
        assert_eq!(cursor, buffer.len());
        move_home(&mut cursor);
        assert_eq!(cursor, 0);
    }

    #[test]
    fn editing_multi_byte_text_never_splits_characters() {
        let mut buffer = "héllo 🦀".to_owned();
        let mut cursor = 0;

        // Insert in front of the crab.
        move_end(&buffer, &mut cursor);
        move_left(&buffer, &mut cursor);
        insert_str_at(&mut buffer, &mut cursor, "!");
        assert_eq!(buffer, "héllo !🦀");

        // An out-of-bound or mid-character cursor is snapped back first.
        cursor = 2;
        insert_str_at(&mut buffer, &mut cursor, "X");
        assert_eq!(buffer, "hXéllo !🦀");

        // Backspace removes the whole multi-byte character.
        move_end(&buffer, &mut cursor);
        backspace_at(&mut buffer, &mut cursor);
        assert_eq!(buffer, "hXéllo !");
        assert_eq!(cursor, buffer.len());

        // Forward delete removes the character after the cursor.
        cursor = 1;
        delete_at(&mut buffer, &mut cursor);
        assert_eq!(buffer, "héllo !");
        assert_eq!(cursor, 1);
        cursor = 1;
        backspace_at(&mut buffer, &mut cursor);
        assert_eq!(buffer, "éllo !");
        assert_eq!(cursor, 0);
    }

    #[test]
    fn delete_word_back_strips_the_previous_word() {
        let mut buffer = "git commit -m message".to_owned();
        let mut cursor = buffer.len();
        delete_word_back(&mut buffer, &mut cursor);
        assert_eq!(buffer, "git commit -m ");
        assert_eq!(cursor, buffer.len());

        // Trailing spaces are consumed together with the word.
        buffer.push_str("   ");
        cursor = buffer.len();
        delete_word_back(&mut buffer, &mut cursor);
        assert_eq!(buffer, "git commit ");
        assert_eq!(cursor, buffer.len());

        // The whole buffer can be emptied, and doing it again is a no-op.
        cursor = buffer.len();
        delete_word_back(&mut buffer, &mut cursor);
        delete_word_back(&mut buffer, &mut cursor);
        delete_word_back(&mut buffer, &mut cursor);
        assert!(buffer.is_empty());
        assert_eq!(cursor, 0);
        delete_word_back(&mut buffer, &mut cursor);
        assert_eq!(cursor, 0);
    }

    #[test]
    fn delete_word_back_handles_utf8_words() {
        let mut buffer = "naïve café 🦀".to_owned();
        let mut cursor = buffer.len();
        delete_word_back(&mut buffer, &mut cursor);
        assert_eq!(buffer, "naïve café ");
        assert_eq!(cursor, buffer.len());

        delete_word_back(&mut buffer, &mut cursor);
        assert_eq!(buffer, "naïve ");
        assert_eq!(cursor, buffer.len());

        delete_word_back(&mut buffer, &mut cursor);
        assert_eq!(buffer, "");
        assert_eq!(cursor, 0);
    }

    #[test]
    fn split_at_cursor_clamps_to_char_boundaries() {
        let buffer = "aé";
        assert_eq!(split_at_cursor(buffer, 0), ("", "aé"));
        assert_eq!(split_at_cursor(buffer, 1), ("a", "é"));
        assert_eq!(split_at_cursor(buffer, 2), ("a", "é"));
        assert_eq!(split_at_cursor(buffer, 99), ("aé", ""));
    }

    #[test]
    fn edits_with_an_out_of_range_cursor_do_not_panic() {
        let mut buffer = "abc".to_owned();
        let mut cursor = 99;
        insert_str_at(&mut buffer, &mut cursor, "d");
        assert_eq!(buffer, "abcd");
        assert_eq!(cursor, 4);

        let mut cursor = 99;
        backspace_at(&mut buffer, &mut cursor);
        assert_eq!(buffer, "abc");
        assert_eq!(cursor, 3);

        let mut cursor = 99;
        delete_at(&mut buffer, &mut cursor);
        assert_eq!(buffer, "abc");
        assert_eq!(cursor, 3);

        assert_eq!(edited("abc".to_owned(), 99, delete_word_back), "",);
    }
}
