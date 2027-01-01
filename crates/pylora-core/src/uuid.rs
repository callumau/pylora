//! First-party UUID implementation backed by the operating system CSPRNG.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};

/// Failure while parsing a UUID string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UuidParseError;

impl fmt::Display for UuidParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid UUID string")
    }
}

impl std::error::Error for UuidParseError {}

/// A 128-bit universally unique identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Uuid([u8; 16]);

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn write_hyphenated(bytes: &[u8; 16], output: &mut [u8; 36]) {
    let mut source = 0;
    let mut target = 0;
    while source < 16 {
        if matches!(target, 8 | 13 | 18 | 23) {
            output[target] = b'-';
            target += 1;
        }
        output[target] = HEX_LOWER[(bytes[source] >> 4) as usize];
        output[target + 1] = HEX_LOWER[(bytes[source] & 0x0f) as usize];
        source += 1;
        target += 2;
    }
}

fn write_simple(bytes: &[u8; 16], output: &mut [u8; 32]) {
    for (index, byte) in bytes.iter().enumerate() {
        output[index * 2] = HEX_LOWER[(byte >> 4) as usize];
        output[index * 2 + 1] = HEX_LOWER[(byte & 0x0f) as usize];
    }
}

impl Uuid {
    /// The all-zero UUID.
    #[must_use]
    pub const fn nil() -> Self {
        Self([0u8; 16])
    }

    /// Construct from a 128-bit big-endian integer.
    #[must_use]
    pub const fn from_u128(value: u128) -> Self {
        Self(value.to_be_bytes())
    }

    /// Construct from raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Return the 128-bit big-endian integer value.
    #[must_use]
    pub const fn as_u128(&self) -> u128 {
        u128::from_be_bytes(self.0)
    }

    /// Generate a random version 4 UUID with RFC 4122 variant bits.
    #[must_use]
    pub fn new_v4() -> Self {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).expect("operating system CSPRNG unavailable");
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Self(bytes)
    }

    /// Parse a 36-character hyphenated, 32-character simple hex, braced GUID, or
    /// case-insensitive `urn:uuid:` UUID.
    ///
    /// # Errors
    ///
    /// Returns [`UuidParseError`] when the input does not match a supported form.
    pub fn parse_str(input: &str) -> Result<Self, UuidParseError> {
        let normalized = if input.starts_with('{') && input.ends_with('}') {
            let inner = &input[1..input.len() - 1];
            if inner.len() != 36 {
                return Err(UuidParseError);
            }
            inner
        } else if input.len() == 45 && input.as_bytes()[..9].eq_ignore_ascii_case(b"urn:uuid:") {
            &input[9..]
        } else {
            input
        };
        let bytes = normalized.as_bytes();
        let mut raw = [0u8; 16];
        match bytes.len() {
            36 => {
                if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
                    return Err(UuidParseError);
                }
                let mut raw_index = 0;
                let mut index = 0;
                while index < 36 {
                    if matches!(index, 8 | 13 | 18 | 23) {
                        index += 1;
                        continue;
                    }
                    let high = hex_value(bytes[index]).ok_or(UuidParseError)?;
                    let low = hex_value(bytes[index + 1]).ok_or(UuidParseError)?;
                    raw[raw_index] = (high << 4) | low;
                    raw_index += 1;
                    index += 2;
                }
            }
            32 => {
                for (raw_index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
                    let high = hex_value(pair[0]).ok_or(UuidParseError)?;
                    let low = hex_value(pair[1]).ok_or(UuidParseError)?;
                    raw[raw_index] = (high << 4) | low;
                }
            }
            _ => return Err(UuidParseError),
        }
        Ok(Self(raw))
    }

    /// Format as 32 lowercase hex characters without hyphens.
    #[must_use]
    pub fn simple(&self) -> SimpleUuid<'_> {
        SimpleUuid(self)
    }
}

/// Lowercase simple-hex formatting wrapper returned by [`Uuid::simple`].
pub struct SimpleUuid<'a>(&'a Uuid);

impl fmt::Display for SimpleUuid<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buffer = [0u8; 32];
        write_simple(&self.0.0, &mut buffer);
        let text = std::str::from_utf8(&buffer).map_err(|_| fmt::Error)?;
        formatter.write_str(text)
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buffer = [0u8; 36];
        write_hyphenated(&self.0, &mut buffer);
        let text = std::str::from_utf8(&buffer).map_err(|_| fmt::Error)?;
        formatter.write_str(text)
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl FromStr for Uuid {
    type Err = UuidParseError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse_str(input)
    }
}

impl Serialize for Uuid {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut buffer = [0u8; 36];
        write_hyphenated(&self.0, &mut buffer);
        let text = std::str::from_utf8(&buffer).map_err(ser::Error::custom)?;
        serializer.serialize_str(text)
    }
}

impl<'de> Deserialize<'de> for Uuid {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UuidVisitor;

        impl de::Visitor<'_> for UuidVisitor {
            type Value = Uuid;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a UUID string")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Uuid::parse_str(value).map_err(E::custom)
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Uuid::parse_str(&value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(UuidVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::{SimpleUuid, Uuid, UuidParseError};

    #[test]
    fn nil_and_u128_round_trip() {
        let nil = Uuid::nil();
        assert_eq!(nil.as_bytes(), &[0u8; 16]);
        assert_eq!(nil.as_u128(), 0);
        assert_eq!(nil.to_string(), "00000000-0000-0000-0000-000000000000");
        assert_eq!(Uuid::default(), nil);

        let value = Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);
        assert_eq!(value.to_string(), "12345678-9abc-def0-1234-56789abcdef0");
        assert_eq!(value.as_u128(), 0x1234_5678_9abc_def0_1234_5678_9abc_def0);
        assert_eq!(Uuid::from_bytes(*value.as_bytes()), value);
    }

    #[test]
    fn new_v4_sets_version_and_variant_and_is_unique() {
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let bytes = first.as_bytes();
        assert_eq!(bytes[6] >> 4, 4);
        assert_eq!(bytes[8] >> 6, 2);
        assert_ne!(first, second);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            assert!(seen.insert(Uuid::new_v4()));
        }
    }

    #[test]
    fn simple_formats_as_32_lowercase_hex_chars() {
        let id = Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);
        let simple: SimpleUuid<'_> = id.simple();
        assert_eq!(simple.to_string(), "123456789abcdef0123456789abcdef0");
        assert_eq!(
            format!("{}", id.simple()),
            "123456789abcdef0123456789abcdef0"
        );
    }

    #[test]
    fn parse_str_accepts_hyphenated_simple_and_uppercase() {
        let expected = Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);
        assert_eq!(
            Uuid::parse_str("12345678-9abc-def0-1234-56789abcdef0").expect("hyphenated"),
            expected
        );
        assert_eq!(
            Uuid::parse_str("123456789abcdef0123456789abcdef0").expect("simple"),
            expected
        );
        assert_eq!(
            Uuid::parse_str("12345678-9ABC-DEF0-1234-56789ABCDEF0").expect("uppercase"),
            expected
        );
        assert_eq!(
            "12345678-9abc-def0-1234-56789abcdef0"
                .parse::<Uuid>()
                .expect("from str"),
            expected
        );
    }

    #[test]
    fn parse_str_rejects_invalid_inputs() {
        let invalid = [
            "",
            "not-a-uuid",
            "12345678-9abc-def0-1234-56789abcdef",
            "12345678-9abc-def0-1234-56789abcdef01",
            "1234567-89ab-def0-1234-56789abcdef0",
            "12345678_9abc_def0_1234_56789abcdef0",
            "12345678-9abc-def0-1234-56789abcdeg0",
            "123456789abcdef0123456789abcdefg",
            "123456789abcdef0123456789abcde",
        ];
        for input in invalid {
            assert_eq!(Uuid::parse_str(input), Err(UuidParseError), "{input}");
        }
    }

    #[test]
    fn parse_str_accepts_braced_and_urn_forms() {
        let expected = Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);
        let valid = [
            "{12345678-9abc-def0-1234-56789abcdef0}",
            "{12345678-9ABC-DEF0-1234-56789ABCDEF0}",
            "urn:uuid:12345678-9abc-def0-1234-56789abcdef0",
            "URN:UUID:12345678-9abc-def0-1234-56789abcdef0",
            "Urn:Uuid:12345678-9abc-def0-1234-56789abcdef0",
        ];
        for input in valid {
            assert_eq!(Uuid::parse_str(input).expect(input), expected, "{input}");
        }
    }

    #[test]
    fn parse_str_rejects_malformed_braced_and_urn_forms() {
        let invalid = [
            "{123456789abcdef0123456789abcdef0}",
            "urn:uuid:123456789abcdef0123456789abcdef0",
            "{12345678-9abc-def0-1234-56789abcdef0",
            "12345678-9abc-def0-1234-56789abcdef0}",
            "urn:uuid:{12345678-9abc-def0-1234-56789abcdef0}",
            "{urn:uuid:12345678-9abc-def0-1234-56789abcdef0}",
            "urn:uuid:12345678-9abc-def0-1234-56789abcdef",
            "urn:uuid:12345678_9abc_def0_1234_56789abcdef0",
        ];
        for input in invalid {
            assert_eq!(Uuid::parse_str(input), Err(UuidParseError), "{input}");
        }
    }

    #[test]
    fn serde_json_round_trip_and_debug() {
        let id = Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);
        let json = serde_json::to_string(&id).expect("serialize");
        assert_eq!(json, "\"12345678-9abc-def0-1234-56789abcdef0\"");
        let decoded: Uuid = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, id);
        assert_eq!(format!("{id:?}"), id.to_string());

        let map = std::collections::BTreeMap::from([(id, "value")]);
        let map_json = serde_json::to_string(&map).expect("serialize map");
        let decoded_map: std::collections::BTreeMap<Uuid, String> =
            serde_json::from_str(&map_json).expect("deserialize map");
        assert_eq!(decoded_map.get(&id).map(String::as_str), Some("value"));

        assert!(serde_json::from_str::<Uuid>("\"not-a-uuid\"").is_err());
    }
}
