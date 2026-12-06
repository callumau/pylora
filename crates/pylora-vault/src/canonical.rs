//! Canonical JSON for vault entities.
//!
//! Vault diffs are only reviewable when serialization is deterministic: object
//! keys are sorted at every nesting level, indentation is two spaces, line
//! endings are LF, and the file ends with exactly one trailing newline.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::VaultError;

/// Serialize `value` as deterministic, pretty-printed canonical JSON.
///
/// # Errors
///
/// Returns [`VaultError::Serialize`] when `value` cannot be represented as
/// JSON.
pub fn to_canonical_json<T: Serialize>(value: &T) -> Result<String, VaultError> {
    let value = serde_json::to_value(value)?;
    let sorted = sort_keys(value);
    let mut output = serde_json::to_string_pretty(&sorted)?.replace("\r\n", "\n");
    output.push('\n');
    Ok(output)
}

fn sort_keys(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(key, child)| (key, sort_keys(child)))
                .collect();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sort_keys).collect()),
        scalar => scalar,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn output_is_independent_of_key_insertion_order() {
        let first = json!({
            "z": 1,
            "a": { "y": 2, "b": [{ "n": 1, "m": 2 }] },
        });
        let second = json!({
            "a": { "b": [{ "m": 2, "n": 1 }], "y": 2 },
            "z": 1,
        });

        let first_json = to_canonical_json(&first).expect("serialize first");
        let second_json = to_canonical_json(&second).expect("serialize second");
        assert_eq!(first_json, second_json);
    }

    #[test]
    fn output_is_pretty_sorted_lf_only_and_newline_terminated() {
        let value = json!({
            "z": 1,
            "a": { "y": 2, "b": [{ "n": 1, "m": 2 }] },
        });

        let output = to_canonical_json(&value).expect("serialize");
        assert_eq!(
            output,
            "{\n  \"a\": {\n    \"b\": [\n      {\n        \"m\": 2,\n        \"n\": 1\n      }\n    ],\n    \"y\": 2\n  },\n  \"z\": 1\n}\n"
        );
        assert!(!output.contains('\r'));
        assert!(output.ends_with("}\n"));
        assert!(!output.ends_with("\n\n"));
    }
}
