use serde_json::Value;
use uuid::Uuid;

/// Convert a byte slice to an uppercase hex string (no leading 0x).
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<String>()
}

/// Convert u64 to hex string with 0x prefix.
pub fn u64_to_hex(val: u64) -> String {
    format!("0x{:X}", val)
}

/// Try to parse a string as a GUID/UUID.
/// Supports formats: {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx} and bare.
pub fn parse_guid(s: &str) -> Option<Uuid> {
    let trimmed = s.trim_start_matches('{').trim_end_matches('}');
    Uuid::parse_str(trimmed).ok()
}

/// Extract u64 values from a JSON Value that can be a single number or an array
/// of numbers.
pub fn json_to_u64_vec(val: &Value) -> Vec<u64> {
    match val {
        Value::Number(n) => {
            if let Some(v) = n.as_u64() {
                vec![v]
            } else if let Some(v) = n.as_i64() {
                vec![v as u64]
            } else {
                vec![]
            }
        }
        Value::Array(arr) => arr
            .iter()
            .filter_map(|v| v.as_u64().or_else(|| v.as_i64().map(|i| i as u64)))
            .collect(),
        _ => vec![],
    }
}

/// Extract string values from a JSON Value.
pub fn json_to_string_vec(val: &Value) -> Vec<String> {
    match val {
        Value::String(s) => vec![s.clone()],
        Value::Array(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        _ => vec![],
    }
}

/// Case-insensitive string contains check.
pub fn icontains(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

/// Case-insensitive string equals.
pub fn iequals(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Case-insensitive starts_with.
pub fn istarts_with(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().starts_with(&needle.to_lowercase())
}

/// Case-insensitive ends_with.
pub fn iends_with(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().ends_with(&needle.to_lowercase())
}
