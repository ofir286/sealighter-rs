//! Decode Threat Intelligence token group struct fields from raw hex bytes.

use serde_json::{json, Value};

#[cfg(windows)]
use windows::Win32::Foundation::{LocalFree, HLOCAL};
#[cfg(windows)]
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
#[cfg(windows)]
use windows::Win32::Security::PSID;
#[cfg(windows)]
use windows_core::PWSTR;

const SE_GROUP_MANDATORY: u32 = 0x0000_0001;
const SE_GROUP_ENABLED_BY_DEFAULT: u32 = 0x0000_0002;
const SE_GROUP_ENABLED: u32 = 0x0000_0004;
const SE_GROUP_OWNER: u32 = 0x0000_0008;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x0000_0010;
const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;
const SE_GROUP_INTEGRITY_ENABLED: u32 = 0x0000_0040;
const SE_GROUP_RESOURCE: u32 = 0x2000_0000;
const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;

/// Minimum SID header size: revision + sub-authority count + identifier authority.
const SID_HEADER_SIZE: usize = 8;

/// Parse hex `0x...` into a JSON array of `{ sid, attributes, flags }` objects.
/// `count` caps iterations; stops early if bytes run out.
pub fn decode_sid_and_attributes(hex: &str, count: usize) -> Option<Vec<Value>> {
    let bytes = decode_hex(hex)?;
    let mut offset = 0;
    let mut entries = Vec::new();

    for _ in 0..count {
        if offset + 4 > bytes.len() {
            break;
        }

        let attributes = u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]);
        offset += 4;

        let (sid, consumed) = parse_sid(&bytes, offset)?;
        offset += consumed;

        entries.push(json!({
            "sid": sid,
            "attributes": attributes,
            "flags": attributes_to_flags(attributes),
        }));
    }

    Some(entries)
}

/// Parse hex `0x...` into a JSON array of `{ sid }` objects (bare SID array).
pub fn decode_sid_array(hex: &str, count: usize) -> Option<Vec<Value>> {
    let bytes = decode_hex(hex)?;
    let mut offset = 0;
    let mut entries = Vec::new();

    for _ in 0..count {
        let (sid, consumed) = parse_sid(&bytes, offset)?;
        offset += consumed;
        entries.push(json!({ "sid": sid }));
    }

    Some(entries)
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let stripped = hex
        .strip_prefix("0x")
        .or_else(|| hex.strip_prefix("0X"))
        .unwrap_or(hex);

    if stripped.is_empty() {
        return Some(Vec::new());
    }

    hex::decode(stripped).ok()
}

fn sid_byte_length(bytes: &[u8], offset: usize) -> Option<usize> {
    if offset + SID_HEADER_SIZE > bytes.len() {
        return None;
    }

    let sub_authority_count = bytes[offset + 1] as usize;
    let total = SID_HEADER_SIZE + sub_authority_count * 4;
    if offset + total > bytes.len() {
        return None;
    }

    Some(total)
}

#[cfg(windows)]
fn parse_sid(bytes: &[u8], offset: usize) -> Option<(String, usize)> {
    let sid_len = sid_byte_length(bytes, offset)?;

    unsafe {
        let sid_ptr = bytes.as_ptr().add(offset) as *mut _;
        let mut string_sid = PWSTR::null();
        ConvertSidToStringSidW(PSID(sid_ptr), &mut string_sid).ok()?;

        let sid_string = string_sid.to_string().ok()?;
        let _ = LocalFree(Some(HLOCAL(string_sid.0 as _)));
        Some((sid_string, sid_len))
    }
}

#[cfg(not(windows))]
fn parse_sid(_bytes: &[u8], _offset: usize) -> Option<(String, usize)> {
    None
}

fn attributes_to_flags(attributes: u32) -> Vec<String> {
    let mut flags = Vec::new();

    if attributes & SE_GROUP_MANDATORY != 0 {
        flags.push("MANDATORY".to_string());
    }
    if attributes & SE_GROUP_ENABLED_BY_DEFAULT != 0 {
        flags.push("ENABLED_BY_DEFAULT".to_string());
    }
    if attributes & SE_GROUP_ENABLED != 0 {
        flags.push("ENABLED".to_string());
    }
    if attributes & SE_GROUP_OWNER != 0 {
        flags.push("OWNER".to_string());
    }
    if attributes & SE_GROUP_USE_FOR_DENY_ONLY != 0 {
        flags.push("USE_FOR_DENY_ONLY".to_string());
    }
    if attributes & SE_GROUP_INTEGRITY != 0 {
        flags.push("INTEGRITY".to_string());
    }
    if attributes & SE_GROUP_INTEGRITY_ENABLED != 0 {
        flags.push("INTEGRITY_ENABLED".to_string());
    }
    if attributes & SE_GROUP_RESOURCE != 0 {
        flags.push("RESOURCE".to_string());
    }
    if attributes & SE_GROUP_LOGON_ID != 0 {
        flags.push("LOGON_ID".to_string());
    }

    flags
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// Build SID bytes for common test SIDs.
    fn sid_bytes(revision: u8, authority: [u8; 6], sub_authorities: &[u32]) -> Vec<u8> {
        let mut bytes = vec![revision, sub_authorities.len() as u8];
        bytes.extend_from_slice(&authority);
        for sub_authority in sub_authorities {
            bytes.extend_from_slice(&sub_authority.to_le_bytes());
        }
        bytes
    }

    const NT_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 5];
    const WORLD_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 1];
    const MANDATORY_LABEL_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 16];

    fn sid_and_attributes(attributes: u32, sid: &[u8]) -> Vec<u8> {
        let mut bytes = attributes.to_le_bytes().to_vec();
        bytes.extend_from_slice(sid);
        bytes
    }

    #[test]
    fn decode_empty_trust_level_array() {
        let decoded = decode_sid_array("0x", 0).expect("decode empty trust level");
        assert!(decoded.is_empty());
    }

    #[test]
    fn decode_five_token_groups_from_example_layout() {
        // Matches the plan's event ID 36 example: five SID_AND_ATTRIBUTES entries.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&sid_and_attributes(0, &sid_bytes(1, NT_AUTHORITY, &[18])));
        bytes.extend_from_slice(&sid_and_attributes(
            14,
            &sid_bytes(1, NT_AUTHORITY, &[32, 544]),
        ));
        bytes.extend_from_slice(&sid_and_attributes(7, &sid_bytes(1, WORLD_AUTHORITY, &[0])));
        bytes.extend_from_slice(&sid_and_attributes(7, &sid_bytes(1, NT_AUTHORITY, &[11])));
        bytes.extend_from_slice(&sid_and_attributes(
            96,
            &sid_bytes(1, MANDATORY_LABEL_AUTHORITY, &[16_384]),
        ));

        let hex = format!("0x{}", hex::encode(bytes));
        let decoded = decode_sid_and_attributes(&hex, 5).expect("decode token groups");

        assert_eq!(decoded.len(), 5);
        assert_eq!(decoded[0]["sid"], "S-1-5-18");
        assert_eq!(decoded[0]["attributes"], 0);
        assert_eq!(decoded[0]["flags"], json!([]));

        assert_eq!(decoded[1]["sid"], "S-1-5-32-544");
        assert_eq!(decoded[1]["attributes"], 14);
        assert_eq!(
            decoded[1]["flags"],
            json!(["ENABLED_BY_DEFAULT", "ENABLED", "OWNER"])
        );

        assert_eq!(decoded[2]["sid"], "S-1-1-0");
        assert_eq!(decoded[2]["attributes"], 7);
        assert_eq!(
            decoded[2]["flags"],
            json!(["MANDATORY", "ENABLED_BY_DEFAULT", "ENABLED"])
        );

        assert_eq!(decoded[3]["sid"], "S-1-5-11");
        assert_eq!(decoded[4]["sid"], "S-1-16-16384");
        assert_eq!(
            decoded[4]["flags"],
            json!(["INTEGRITY", "INTEGRITY_ENABLED"])
        );
    }

    #[test]
    fn decode_bare_sid_array() {
        let mut bytes = sid_bytes(1, NT_AUTHORITY, &[18]);
        bytes.extend_from_slice(&sid_bytes(1, NT_AUTHORITY, &[32, 544]));

        let hex = format!("0x{}", hex::encode(bytes));
        let decoded = decode_sid_array(&hex, 2).expect("decode sid array");

        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0]["sid"], "S-1-5-18");
        assert_eq!(decoded[1]["sid"], "S-1-5-32-544");
    }
}
