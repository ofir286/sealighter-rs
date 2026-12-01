//! Provider names accepted in a config, and how a `user_traces[].provider_name`
//! becomes a GUID.
//!
//! Resolution order: GUID literal, the built-in friendly table below (fast, works
//! without TDH; also the source of the `provider_name` examples in
//! `sealighter --help config`, `--config-schema` and the config wizard), then any
//! provider registered on this machine (Windows TDH enumeration, case-insensitive
//! exact name match, enumerated once on first use).

use uuid::Uuid;

/// User-mode providers that can be named instead of given as a GUID:
/// `(friendly name, GUID)`.
pub const FRIENDLY_USER_PROVIDERS: &[(&str, &str)] = &[
    (
        "Microsoft-Windows-Kernel-Process",
        "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716",
    ),
    (
        "Microsoft-Windows-Kernel-Registry",
        "70EB4F03-C1DE-4F73-A051-33D13D5413BD",
    ),
    (
        "Microsoft-Windows-Kernel-File",
        "EDD08927-9CC4-4E65-B970-C2560FB5C289",
    ),
    (
        "Microsoft-Windows-Kernel-Network",
        "7DD42A49-5329-4832-8DFD-43D979153A88",
    ),
    (
        "Microsoft-Windows-DNS-Client",
        "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D",
    ),
    (
        "Microsoft-Windows-Security-Auditing",
        "54849625-5478-4994-A5BA-3E3B0328C30D",
    ),
    (
        "Microsoft-Windows-Threat-Intelligence",
        "F4E1897C-BB5D-5668-F1D8-040F4D8DD344",
    ),
    (
        "Microsoft-Windows-DotNETRuntime",
        "E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4",
    ),
    (
        "Microsoft-Windows-PowerShell",
        "A0C1853B-5C40-4B15-8766-3CF1C58F985A",
    ),
    (
        "Microsoft-Windows-WinINet",
        "43D1A55C-76D6-4F7E-995C-64C711E5CAFE",
    ),
    (
        "Microsoft-Windows-LDAP-Client",
        "099614A5-5DD7-4788-8BC9-E29F43DB28FC",
    ),
    (
        "Microsoft-Windows-Sysmon",
        "5770385F-C22A-43E0-BF4C-06F5698FFBD9",
    ),
    (
        "Microsoft-Windows-TaskScheduler",
        "DE7B24EA-73C8-4A09-985D-5BDADCFA9017",
    ),
    (
        "Microsoft-Windows-RPC",
        "6AD52B32-D609-4BE9-AE07-CE8DAE937E39",
    ),
    (
        "Microsoft-Windows-TCPIP",
        "2F07E2EE-15DB-40F1-90EF-9D7BA282188A",
    ),
    (
        "Microsoft-Windows-WMI-Activity",
        "1418EF04-B0B4-4623-BF7E-D74AB47BBDAA",
    ),
    (
        "Microsoft-Windows-Kernel-Audit-API-Calls",
        "E02A841C-75A3-4FA7-AFC8-AE09CF9B7F23",
    ),
];

/// Names accepted for `kernel_traces[].provider_name`. The last two are aliases
/// (`disk_io_init` = `disk_init_io`, `vamap` = `vamap_provider`).
pub const KERNEL_PROVIDER_NAMES: &[&str] = &[
    "process",
    "thread",
    "image_load",
    "process_counter",
    "context_switch",
    "dpc",
    "interrupt",
    "system_call",
    "disk_io",
    "disk_file_io",
    "disk_init_io",
    "thread_dispatch",
    "memory_page_fault",
    "memory_hard_fault",
    "virtual_alloc",
    "network_tcpip",
    "registry",
    "alpc",
    "split_io",
    "driver",
    "profile",
    "file_io",
    "file_init_io",
    "debug_print",
    "vamap_provider",
    "object_manager",
    "disk_io_init",
    "vamap",
];

/// GUID string for a friendly user-mode provider name, if it is one.
pub fn friendly_user_provider_guid(name: &str) -> Option<&'static str> {
    FRIENDLY_USER_PROVIDERS
        .iter()
        .find(|(friendly, _)| *friendly == name)
        .map(|(_, guid)| *guid)
}

/// Friendly user-mode provider names, in table order.
pub fn friendly_user_provider_names() -> Vec<&'static str> {
    FRIENDLY_USER_PROVIDERS.iter().map(|(n, _)| *n).collect()
}

/// Lowercased, trimmed form used to compare provider names.
fn normalize_name(name: &str) -> String {
    name.trim().to_lowercase()
}

/// GUID of the provider whose name equals `name` (case-insensitive, surrounding
/// whitespace ignored), searched in `providers` (`(name, guid)`). First match wins.
pub fn find_registered(name: &str, providers: &[(String, Uuid)]) -> Option<Uuid> {
    let wanted = normalize_name(name);
    if wanted.is_empty() {
        return None;
    }
    providers
        .iter()
        .find(|(candidate, _)| normalize_name(candidate) == wanted)
        .map(|(_, guid)| *guid)
}

/// Levenshtein distance between `a` and `b` (as `char`s; callers lowercase first). `None` when
/// it exceeds `limit` (cheap length-difference prune, then an early exit per row).
fn bounded_edit_distance(a: &[char], b: &[char], limit: usize) -> Option<usize> {
    if a.len().abs_diff(b.len()) > limit {
        return None;
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        let mut row_min = cur[0];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            cur[j + 1] = (prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1);
            row_min = row_min.min(cur[j + 1]);
        }
        if row_min > limit {
            return None;
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    let d = prev[b.len()];
    (d <= limit).then_some(d)
}

/// Last `-`/`.`/space/`_` separated word of an already normalized name.
fn last_word(name: &str) -> &str {
    name.rsplit(['-', '.', ' ', '_']).next().unwrap_or("")
}

/// Up to `max` candidate names close to `name`, best first: names starting with it, then
/// names containing it, and only if neither exists, names similar to it as a whole. A name is
/// similar when its case-insensitive Levenshtein distance to `name` is at most
/// `max(3, len / 5)` (`len` = characters of `name`); sharing the last `-`/`.`/space separated
/// word lowers the distance by one. Similar names are sorted by that distance, then
/// alphabetically; single common words (`microsoft`, `windows`) never produce a match.
/// Case-insensitive; each tier is sorted alphabetically and duplicates are dropped.
pub fn suggest_names<'a>(
    name: &str,
    candidates: impl IntoIterator<Item = &'a str>,
    max: usize,
) -> Vec<String> {
    let wanted = normalize_name(name);
    if wanted.is_empty() || max == 0 {
        return Vec::new();
    }
    let wanted_chars: Vec<char> = wanted.chars().collect();
    let limit = (wanted_chars.len() / 5).max(3);
    let wanted_last = last_word(&wanted);

    let mut tiers: [Vec<String>; 2] = [Vec::new(), Vec::new()];
    let mut similar: Vec<(usize, String)> = Vec::new();
    for candidate in candidates {
        let lowered = normalize_name(candidate);
        if lowered.starts_with(&wanted) {
            tiers[0].push(candidate.to_string());
        } else if lowered.contains(&wanted) {
            tiers[1].push(candidate.to_string());
        } else {
            let lowered_chars: Vec<char> = lowered.chars().collect();
            if let Some(d) = bounded_edit_distance(&wanted_chars, &lowered_chars, limit) {
                let shares_last = !wanted_last.is_empty() && wanted_last == last_word(&lowered);
                let bonus = usize::from(shares_last);
                similar.push((d.saturating_sub(bonus), candidate.to_string()));
            }
        }
    }

    // Similarity is a last resort: with a prefix or substring hit it only adds noise.
    if !tiers[0].is_empty() || !tiers[1].is_empty() {
        similar.clear();
    }
    similar.sort_by_cached_key(|(d, n)| (*d, n.to_lowercase()));
    let mut out: Vec<String> = Vec::new();
    for mut tier in tiers {
        tier.sort_by_key(|n| n.to_lowercase());
        for n in tier {
            if out.len() == max {
                return out;
            }
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    for (_, n) in similar {
        if out.len() == max {
            break;
        }
        if !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

/// Providers registered on this machine as `(name, guid)`, enumerated once with
/// `TdhEnumerateProviders` on first use. Empty if the enumeration fails and on
/// non-Windows hosts.
#[cfg(windows)]
pub fn registered_providers() -> &'static [(String, Uuid)] {
    static CACHE: std::sync::LazyLock<Vec<(String, Uuid)>> =
        std::sync::LazyLock::new(enumerate_registered_providers);
    CACHE.as_slice()
}

#[cfg(not(windows))]
pub fn registered_providers() -> &'static [(String, Uuid)] {
    &[]
}

#[cfg(windows)]
fn enumerate_registered_providers() -> Vec<(String, Uuid)> {
    use windows::Win32::System::Diagnostics::Etw::{
        TdhEnumerateProviders, PROVIDER_ENUMERATION_INFO, TRACE_PROVIDER_INFO,
    };

    const ERROR_SUCCESS: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    // The registered set can grow between the size query and the fetch; retry a few times.
    let mut size: u32 = 0;
    // SAFETY: a null buffer with size 0 only asks for the required size.
    let mut status = unsafe { TdhEnumerateProviders(None, &mut size) };
    for _ in 0..8 {
        if status != ERROR_INSUFFICIENT_BUFFER {
            break;
        }
        // u64 elements keep the buffer 8-byte aligned for PROVIDER_ENUMERATION_INFO.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let info = buffer.as_mut_ptr() as *mut PROVIDER_ENUMERATION_INFO;
        // SAFETY: `buffer` is at least `size` bytes, as TdhEnumerateProviders requested.
        status = unsafe { TdhEnumerateProviders(Some(info), &mut size) };
        if status != ERROR_SUCCESS {
            continue;
        }

        let total_bytes = buffer.len() * 8;
        let base = buffer.as_ptr() as *const u8;
        let array_offset = std::mem::offset_of!(PROVIDER_ENUMERATION_INFO, TraceProviderInfoArray);
        if array_offset > total_bytes {
            return Vec::new();
        }
        // SAFETY: on success the buffer starts with an initialised PROVIDER_ENUMERATION_INFO
        // followed by `NumberOfProviders` TRACE_PROVIDER_INFO entries inside the buffer.
        let count =
            unsafe { (*(base as *const PROVIDER_ENUMERATION_INFO)).NumberOfProviders } as usize;
        // SAFETY: `array_offset` is inside the buffer (checked above).
        let entries = unsafe { base.add(array_offset) } as *const TRACE_PROVIDER_INFO;
        let entries_end = array_offset
            .saturating_add(count.saturating_mul(std::mem::size_of::<TRACE_PROVIDER_INFO>()));
        if entries_end > total_bytes {
            return Vec::new();
        }

        let mut providers = Vec::with_capacity(count);
        for i in 0..count {
            // SAFETY: bounds checked above.
            let entry = unsafe { &*entries.add(i) };
            let offset = entry.ProviderNameOffset as usize;
            if offset == 0 || offset & 1 != 0 || offset >= total_bytes {
                continue;
            }
            // SAFETY: `offset` is inside the buffer and 2-byte aligned (buffer base is 8-aligned);
            // the name is a NUL-terminated UTF-16 string stored in the buffer, and the scan
            // below stops at the end of the buffer.
            let units = unsafe {
                let start = base.add(offset) as *const u16;
                let max_units = (total_bytes - offset) / 2;
                let mut len = 0;
                while len < max_units && *start.add(len) != 0 {
                    len += 1;
                }
                std::slice::from_raw_parts(start, len)
            };
            let name = String::from_utf16_lossy(units);
            if name.is_empty() {
                continue;
            }
            providers.push((name, Uuid::from_u128(entry.ProviderGuid.to_u128())));
        }
        return providers;
    }
    Vec::new()
}

/// Resolve a `user_traces[].provider_name`: GUID literal, built-in friendly name, then a
/// provider registered on this machine (see the module docs). `None` if nothing matches.
pub fn resolve_user_provider(name: &str) -> Option<Uuid> {
    if let Some(guid) = crate::util::parse_guid(name) {
        return Some(guid);
    }
    if let Some(guid) = friendly_user_provider_guid(name).and_then(crate::util::parse_guid) {
        return Some(guid);
    }
    find_registered(name, registered_providers())
}

/// Explanation appended to the "failed to resolve provider" error: the provider must be
/// registered on this machine (or given as a GUID), plus up to 5 close registered names.
pub fn unresolved_hint(name: &str) -> String {
    let mut hint = String::from(
        "the provider must be registered on this machine (`logman query providers` lists \
         the registered names) or be given as a GUID",
    );
    let registered = registered_providers();
    let suggestions = suggest_names(name, registered.iter().map(|(n, _)| n.as_str()), 5);
    if !suggestions.is_empty() {
        hint.push_str("; closest registered names: ");
        hint.push_str(&suggestions.join(", "));
    }
    hint
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn friendly_guids_parse() {
        for (name, guid) in FRIENDLY_USER_PROVIDERS {
            assert!(
                crate::util::parse_guid(guid).is_some(),
                "{name}: {guid} is not a GUID"
            );
        }
    }

    #[test]
    fn names_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for n in KERNEL_PROVIDER_NAMES {
            assert!(seen.insert(*n), "duplicate kernel provider name {n}");
        }
        let mut seen = std::collections::HashSet::new();
        for (n, _) in FRIENDLY_USER_PROVIDERS {
            assert!(seen.insert(*n), "duplicate friendly provider name {n}");
        }
    }

    /// Every advertised kernel provider name must be accepted by the controller.
    #[cfg(windows)]
    #[test]
    fn every_kernel_provider_name_resolves() {
        for name in KERNEL_PROVIDER_NAMES {
            assert!(
                crate::controller::kernel_provider_flags(name).is_some(),
                "kernel provider name `{name}` is listed but not resolvable"
            );
        }
    }

    fn guid(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn registered() -> Vec<(String, Uuid)> {
        vec![
            ("Microsoft-Windows-WMI-Activity".to_string(), guid(1)),
            ("Microsoft-Windows-Kernel-Memory".to_string(), guid(2)),
            ("Microsoft-Windows-Security-Auditing".to_string(), guid(3)),
            ("Microsoft-Windows-Kernel-Process".to_string(), guid(4)),
        ]
    }

    #[test]
    fn find_registered_is_case_insensitive_and_exact() {
        let providers = registered();
        assert_eq!(
            find_registered("microsoft-windows-wmi-activity", &providers),
            Some(guid(1))
        );
        assert_eq!(
            find_registered("  MICROSOFT-WINDOWS-KERNEL-MEMORY ", &providers),
            Some(guid(2))
        );
        assert_eq!(find_registered("Microsoft-Windows-WMI", &providers), None);
        assert_eq!(find_registered("", &providers), None);
    }

    #[test]
    fn suggestions_rank_prefix_then_substring_then_similarity() {
        let providers = registered();
        let names = || providers.iter().map(|(n, _)| n.as_str());
        assert_eq!(
            suggest_names("microsoft-windows-kernel", names(), 5),
            vec![
                "Microsoft-Windows-Kernel-Memory",
                "Microsoft-Windows-Kernel-Process"
            ]
        );
        assert_eq!(
            suggest_names("auditing", names(), 5),
            vec!["Microsoft-Windows-Security-Auditing"]
        );
        // Typos: whole-name similarity, not shared words like `microsoft`/`windows`.
        for typo in [
            "Microsoft-Windows-WMI-Acivity",
            "Microsoft-Windows-WMI-Activty",
            "microsoft-windows-wmi-actvity",
        ] {
            let out = suggest_names(typo, names(), 5);
            assert_eq!(
                out.first().map(String::as_str),
                Some("Microsoft-Windows-WMI-Activity"),
                "{typo}"
            );
            assert!(
                !out.iter().any(|n| n.contains("Security")),
                "{typo}: {out:?}"
            );
        }
        let procss = suggest_names("Microsoft-Windows-Kernel-Procss", names(), 5);
        assert_eq!(
            procss.first().map(String::as_str),
            Some("Microsoft-Windows-Kernel-Process")
        );
        assert!(suggest_names("zzz-nothing", names(), 5).is_empty());
        assert!(suggest_names("Microsoft-Windows", ["Other-Thing"], 5).is_empty());
        assert!(suggest_names("", names(), 5).is_empty());
    }

    #[test]
    fn edit_distance_is_bounded() {
        let c = |s: &str| s.chars().collect::<Vec<_>>();
        assert_eq!(
            bounded_edit_distance(&c("kitten"), &c("sitting"), 3),
            Some(3)
        );
        assert_eq!(bounded_edit_distance(&c("kitten"), &c("sitting"), 2), None);
        assert_eq!(bounded_edit_distance(&c("abc"), &c("abc"), 0), Some(0));
        assert_eq!(bounded_edit_distance(&c("a"), &c("abcdef"), 3), None);
        assert_eq!(bounded_edit_distance(&c(""), &c("ab"), 3), Some(2));
    }

    #[test]
    fn similar_names_sort_by_distance_then_alphabet() {
        let out = suggest_names(
            "abcdefgh",
            ["abcdexgh", "abcdefxh", "abcdxxgh", "zzzzzzzz"],
            5,
        );
        // distance 1: the two single substitutions alphabetically, then distance 2.
        assert_eq!(out, vec!["abcdefxh", "abcdexgh", "abcdxxgh"]);
    }

    #[test]
    fn suggestions_are_capped_and_deduplicated() {
        let many: Vec<String> = (0..20).map(|i| format!("Vendor-Provider-{i:02}")).collect();
        let out = suggest_names("vendor-provider", many.iter().map(String::as_str), 5);
        assert_eq!(out.len(), 5);
        assert_eq!(out[0], "Vendor-Provider-00");
        let dup = suggest_names("abc", ["Abcd", "Abcd", "abcde"], 5);
        assert_eq!(dup, vec!["Abcd", "abcde"]);
    }

    #[test]
    fn guid_and_friendly_names_resolve_without_tdh() {
        assert_eq!(
            resolve_user_provider("{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"),
            crate::util::parse_guid("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716")
        );
        let (name, guid_text) = FRIENDLY_USER_PROVIDERS[0];
        assert_eq!(
            resolve_user_provider(name),
            crate::util::parse_guid(guid_text)
        );
    }

    /// TDH enumeration finds a provider every Windows install registers.
    #[cfg(windows)]
    #[test]
    fn registered_providers_include_security_auditing() {
        assert!(find_registered(
            "microsoft-windows-security-auditing",
            registered_providers()
        )
        .is_some());
    }
}
