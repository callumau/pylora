//! Strict RFC 4648 base64 encoding and decoding with no external dependencies.

use std::fmt;

const STANDARD_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Failure while decoding strict base64 input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Base64DecodeError {
    /// Input length is impossible for the selected base64 variant.
    InvalidLength,
    /// A byte outside the selected alphabet (including whitespace) was found.
    InvalidByte {
        /// Zero-based byte offset in the input.
        offset: usize,
        /// The rejected byte.
        byte: u8,
    },
    /// Padding appeared somewhere other than a valid trailing position.
    InvalidPadding,
    /// Unused trailing bits in the final sextet were non-zero.
    NonCanonicalTrailingBits,
}

impl fmt::Display for Base64DecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => formatter.write_str("invalid base64 length"),
            Self::InvalidByte { offset, byte } => {
                write!(
                    formatter,
                    "invalid base64 byte 0x{byte:02x} at offset {offset}"
                )
            }
            Self::InvalidPadding => formatter.write_str("invalid base64 padding"),
            Self::NonCanonicalTrailingBits => {
                formatter.write_str("non-canonical base64 trailing bits")
            }
        }
    }
}

impl std::error::Error for Base64DecodeError {}

fn encode_with_alphabet(input: &[u8], alphabet: &[u8; 64], padding: bool) -> String {
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);

        output.push(alphabet[(first >> 2) as usize] as char);
        output.push(alphabet[(((first & 0x03) << 4) | (second >> 4)) as usize] as char);

        if chunk.len() > 1 {
            output.push(alphabet[(((second & 0x0f) << 2) | (third >> 6)) as usize] as char);
        } else if padding {
            output.push('=');
        }

        if chunk.len() > 2 {
            output.push(alphabet[(third & 0x3f) as usize] as char);
        } else if padding {
            output.push('=');
        }
    }
    output
}

/// Encode bytes using the RFC 4648 §4 standard alphabet with `=` padding.
#[must_use]
pub fn encode_standard(input: &[u8]) -> String {
    encode_with_alphabet(input, STANDARD_ALPHABET, true)
}

fn sextet_standard(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn sextet_url_safe(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Decode strict RFC 4648 §4 standard base64 with canonical padding.
///
/// # Errors
///
/// Returns [`Base64DecodeError`] for bad lengths, invalid bytes, misplaced
/// padding, or non-zero unused trailing bits.
pub fn decode_standard(input: impl AsRef<[u8]>) -> Result<Vec<u8>, Base64DecodeError> {
    let input = input.as_ref();
    if input.len() % 4 != 0 {
        return Err(Base64DecodeError::InvalidLength);
    }

    let padding = match input.iter().position(|&byte| byte == b'=') {
        None => 0,
        Some(first) => {
            if first == input.len().saturating_sub(1) {
                1
            } else if first == input.len().saturating_sub(2) && input[input.len() - 1] == b'=' {
                2
            } else {
                return Err(Base64DecodeError::InvalidPadding);
            }
        }
    };
    let payload = &input[..input.len() - padding];
    let mut sextets = Vec::with_capacity(payload.len());
    for (offset, &byte) in payload.iter().enumerate() {
        let value = sextet_standard(byte).ok_or(Base64DecodeError::InvalidByte { offset, byte })?;
        sextets.push(value);
    }

    if padding == 1 && sextets[sextets.len() - 1] & 0x03 != 0 {
        return Err(Base64DecodeError::NonCanonicalTrailingBits);
    }
    if padding == 2 && sextets[sextets.len() - 1] & 0x0f != 0 {
        return Err(Base64DecodeError::NonCanonicalTrailingBits);
    }

    let mut output = Vec::with_capacity(sextets.len() / 4 * 3);
    let (chunks, remainder) = sextets.as_chunks::<4>();
    for chunk in chunks {
        output.push((chunk[0] << 2) | (chunk[1] >> 4));
        output.push((chunk[1] << 4) | (chunk[2] >> 2));
        output.push((chunk[2] << 6) | chunk[3]);
    }
    match remainder {
        [first, second, third] => {
            output.push((first << 2) | (second >> 4));
            output.push((second << 4) | (third >> 2));
        }
        [first, second] => {
            output.push((first << 2) | (second >> 4));
        }
        [] => {}
        _ => unreachable!("standard base64 length check guarantees a valid remainder"),
    }
    Ok(output)
}

/// Decode strict RFC 4648 §5 URL-safe base64 without padding.
///
/// # Errors
///
/// Returns [`Base64DecodeError`] for bad lengths, padding, invalid bytes, or
/// non-zero unused trailing bits.
pub fn decode_url_safe_no_pad(input: impl AsRef<[u8]>) -> Result<Vec<u8>, Base64DecodeError> {
    let input = input.as_ref();
    if input.len() % 4 == 1 {
        return Err(Base64DecodeError::InvalidLength);
    }

    let mut sextets = Vec::with_capacity(input.len());
    for (offset, &byte) in input.iter().enumerate() {
        if byte == b'=' {
            return Err(Base64DecodeError::InvalidPadding);
        }
        let value = sextet_url_safe(byte).ok_or(Base64DecodeError::InvalidByte { offset, byte })?;
        sextets.push(value);
    }
    match sextets.len() % 4 {
        1 => return Err(Base64DecodeError::InvalidLength),
        2 if sextets[sextets.len() - 1] & 0x0f != 0 => {
            return Err(Base64DecodeError::NonCanonicalTrailingBits);
        }
        3 if sextets[sextets.len() - 1] & 0x03 != 0 => {
            return Err(Base64DecodeError::NonCanonicalTrailingBits);
        }
        _ => {}
    }

    let mut output = Vec::with_capacity(sextets.len() / 4 * 3 + 2);
    let (chunks, remainder) = sextets.as_chunks::<4>();
    for chunk in chunks {
        output.push((chunk[0] << 2) | (chunk[1] >> 4));
        output.push((chunk[1] << 4) | (chunk[2] >> 2));
        output.push((chunk[2] << 6) | chunk[3]);
    }
    match remainder {
        [first, second, third] => {
            output.push((first << 2) | (second >> 4));
            output.push((second << 4) | (third >> 2));
        }
        [first, second] => {
            output.push((first << 2) | (second >> 4));
        }
        [] => {}
        _ => unreachable!("URL-safe base64 length check guarantees a valid remainder"),
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::{Base64DecodeError, decode_standard, decode_url_safe_no_pad, encode_standard};

    #[test]
    fn rfc4648_standard_vectors() {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, encoded) in vectors {
            assert_eq!(encode_standard(plain.as_bytes()), encoded);
            assert_eq!(
                decode_standard(encoded).expect("decode vector"),
                plain.as_bytes()
            );
        }
    }

    #[test]
    fn standard_round_trip_lengths_and_byte_values() {
        for length in 0..64 {
            let bytes: Vec<u8> = (0..length).map(|index| (index * 17) as u8).collect();
            let encoded = encode_standard(&bytes);
            assert_eq!(decode_standard(&encoded).expect("round trip"), bytes);
        }

        let all_bytes: Vec<u8> = (0..=255).collect();
        let encoded = encode_standard(&all_bytes);
        assert_eq!(decode_standard(&encoded).expect("round trip"), all_bytes);
    }

    #[test]
    fn standard_rejects_bad_length_characters_whitespace_and_padding() {
        assert_eq!(
            decode_standard("Zg="),
            Err(Base64DecodeError::InvalidLength)
        );
        assert_eq!(decode_standard("Z"), Err(Base64DecodeError::InvalidLength));

        assert_eq!(
            decode_standard("Zm9!"),
            Err(Base64DecodeError::InvalidByte {
                offset: 3,
                byte: b'!'
            })
        );
        assert_eq!(
            decode_standard("Zm9v\n"),
            Err(Base64DecodeError::InvalidLength)
        );
        assert_eq!(
            decode_standard("Zm 9"),
            Err(Base64DecodeError::InvalidByte {
                offset: 2,
                byte: b' '
            })
        );
        assert_eq!(
            decode_standard("Zg=A"),
            Err(Base64DecodeError::InvalidPadding)
        );
        assert_eq!(
            decode_standard("Zm=v"),
            Err(Base64DecodeError::InvalidPadding)
        );
        assert_eq!(
            decode_standard("Z==="),
            Err(Base64DecodeError::InvalidPadding)
        );
        assert_eq!(
            decode_standard("===="),
            Err(Base64DecodeError::InvalidPadding)
        );
    }

    #[test]
    fn standard_rejects_non_canonical_trailing_bits() {
        // "Zh==" decodes 'f' but leaves low bits of the second sextet set.
        assert_eq!(
            decode_standard("Zh=="),
            Err(Base64DecodeError::NonCanonicalTrailingBits)
        );
        // "Zm9=" leaves low bits of the third sextet set.
        assert_eq!(
            decode_standard("Zm9="),
            Err(Base64DecodeError::NonCanonicalTrailingBits)
        );
        assert_eq!(
            decode_standard("Zmx="),
            Err(Base64DecodeError::NonCanonicalTrailingBits)
        );
    }

    #[test]
    fn url_safe_no_pad_round_trip_and_alphabet() {
        for length in 0..64 {
            let bytes: Vec<u8> = (0..length).map(|index| (index * 29) as u8).collect();
            let encoded = encode_standard(&bytes)
                .trim_end_matches('=')
                .replace('+', "-")
                .replace('/', "_");
            assert!(!encoded.contains('='));
            assert!(!encoded.contains('+'));
            assert!(!encoded.contains('/'));
            assert_eq!(decode_url_safe_no_pad(&encoded).expect("round trip"), bytes);
        }

        // Bytes that produce '-' and '_' in the URL-safe alphabet.
        let bytes = [0xfb, 0xff, 0xbf];
        assert_eq!(
            encode_standard(&bytes)
                .trim_end_matches('=')
                .replace('+', "-")
                .replace('/', "_"),
            "-_-_"
        );
        assert_eq!(decode_url_safe_no_pad("-_-_").expect("decode"), bytes);
    }

    #[test]
    fn url_safe_no_pad_edges_and_rejections() {
        assert_eq!(decode_url_safe_no_pad(""), Ok(Vec::new()));
        assert_eq!(decode_url_safe_no_pad("Zg"), Ok(b"f".to_vec()));
        assert_eq!(decode_url_safe_no_pad("Zm8"), Ok(b"fo".to_vec()));
        assert_eq!(decode_url_safe_no_pad("Zm9v"), Ok(b"foo".to_vec()));

        assert_eq!(
            decode_url_safe_no_pad("Z"),
            Err(Base64DecodeError::InvalidLength)
        );
        assert_eq!(
            decode_url_safe_no_pad("Zg=="),
            Err(Base64DecodeError::InvalidPadding)
        );
        assert_eq!(
            decode_url_safe_no_pad("Zm9!"),
            Err(Base64DecodeError::InvalidByte {
                offset: 3,
                byte: b'!'
            })
        );
        // '+' and '/' are not in the URL-safe alphabet.
        assert_eq!(
            decode_url_safe_no_pad("+_"),
            Err(Base64DecodeError::InvalidByte {
                offset: 0,
                byte: b'+'
            })
        );
        // "Zh" leaves low bits of the second sextet set.
        assert_eq!(
            decode_url_safe_no_pad("Zh"),
            Err(Base64DecodeError::NonCanonicalTrailingBits)
        );
        // "Zmx" leaves low bits of the third sextet set.
        assert_eq!(
            decode_url_safe_no_pad("Zmx"),
            Err(Base64DecodeError::NonCanonicalTrailingBits)
        );
    }
}
