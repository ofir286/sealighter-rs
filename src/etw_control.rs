//! ETW control module: provides EnableTraceEx2 support for adding keywords
//! to providers on existing sessions, and other advanced ETW control operations.
//!
//! This module uses the Windows ETW API directly to support:
//! - EVENT_CONTROL_CODE_ENABLE_PROVIDER: Enable a provider with additional keywords
//! - Arbitrary keyword manipulation on running sessions
//!
//! This is a new capability not present in the original C++ Sealighter.

#[cfg(windows)]
use windows::Win32::System::Diagnostics::Etw::{
    EnableTraceEx2, TraceSetInformation, CONTROLTRACE_HANDLE, ENABLE_TRACE_PARAMETERS,
    EVENT_CONTROL_CODE_CAPTURE_STATE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_QUERY_INFO_CLASS,
};

#[cfg(windows)]
use tracing::{error, info};

/// Represents a request to enable additional keywords on a provider via EnableTraceEx2.
#[derive(Debug, Clone)]
pub struct EnableTraceEx2Request {
    /// The provider GUID as a Windows GUID.
    pub provider_guid: [u8; 16],
    /// Keywords to set (ANY match - events matching any of these keywords will be delivered).
    pub keywords_any: u64,
    /// Keywords to set (ALL match - events must match all of these keywords).
    pub keywords_all: u64,
    /// Trace level (default: TRACE_LEVEL_VERBOSE = 5).
    pub level: u8,
    /// Optional enable flags.
    pub enable_flags: u32,
}

/// Call EnableTraceEx2 with EVENT_CONTROL_CODE_ENABLE_PROVIDER to re-enable a provider
/// within an existing trace session.
///
/// ETW REPLACES the provider's enable settings (keywords, level and `EnableProperty`);
/// it does not OR them with the previous call. The last call wins, and a call with
/// `enable_flags` 0 clears stack-trace / extra enable properties set by earlier calls.
/// Use it to:
/// - Change the keyword mask or level of a provider after the session is running
/// - Re-apply settings in a known order (see `capture_state`)
///
/// # Arguments
/// * `session_handle` - The trace session handle (from OpenTrace or StartTrace)
/// * `request` - The enable request containing provider GUID, keywords, and level
///
/// # Returns
/// Ok(()) on success, Err with the Windows error on failure.
#[cfg(windows)]
pub fn enable_provider_on_session(
    session_handle: u64,
    request: &EnableTraceEx2Request,
) -> Result<(), windows::core::Error> {
    use std::mem::zeroed;

    let guid = guid_from_bytes(&request.provider_guid);

    let mut enable_params: ENABLE_TRACE_PARAMETERS = unsafe { zeroed() };
    enable_params.Version = 2; // ENABLE_TRACE_PARAMETERS_VERSION_2
    enable_params.EnableProperty = request.enable_flags;

    info!(
        provider_guid = ?guid,
        keywords_any = format!("0x{:016X}", request.keywords_any),
        keywords_all = format!("0x{:016X}", request.keywords_all),
        level = request.level,
        "Calling EnableTraceEx2 with EVENT_CONTROL_CODE_ENABLE_PROVIDER"
    );

    let result = unsafe {
        EnableTraceEx2(
            CONTROLTRACE_HANDLE {
                Value: session_handle,
            },
            &guid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            request.level,
            request.keywords_any,
            request.keywords_all,
            0, // Timeout (0 = no timeout)
            Some(&enable_params),
        )
    };

    if result != windows::Win32::Foundation::WIN32_ERROR(0) {
        let err = windows::core::Error::from_win32();
        error!(
            error = ?err,
            "EnableTraceEx2 failed"
        );
        Err(err)
    } else {
        info!("EnableTraceEx2 succeeded");
        Ok(())
    }
}

/// Re-enable the same provider once per non-zero mask using separate EnableTraceEx2 calls.
/// Each call uses EVENT_CONTROL_CODE_ENABLE_PROVIDER with `EnableProperty = 0`, and ETW
/// REPLACES the provider's enabled keywords and properties on every call (it does not OR
/// them), so only the LAST mask stays in effect and any `report_stacktrace` / `trace_flags`
/// set when the provider was first enabled is dropped.
///
/// To enable several keyword groups, pass one combined mask (the OR of the groups).
#[cfg(windows)]
pub fn enable_additional_keywords(
    session_handle: u64,
    provider_guid: &[u8; 16],
    additional_keywords: &[u64],
    level: u8,
) -> Result<(), windows::core::Error> {
    for &keywords in additional_keywords {
        if keywords == 0 {
            continue;
        }
        let request = EnableTraceEx2Request {
            provider_guid: *provider_guid,
            keywords_any: keywords,
            keywords_all: 0,
            level,
            enable_flags: 0,
        };
        enable_provider_on_session(session_handle, &request)?;
    }
    Ok(())
}

/// Call EnableTraceEx2 with EVENT_CONTROL_CODE_CAPTURE_STATE to request a rundown
/// of the provider's current state (e.g. all currently-running processes from the
/// Kernel-Process provider). Level, keywords, and enable parameters are ignored by
/// the provider for this control code.
///
/// Must be called after the session is started and EVENT_CONTROL_CODE_ENABLE_PROVIDER
/// has already been issued for the same provider.
#[cfg(windows)]
pub fn capture_provider_state(
    session_handle: u64,
    provider_guid: &[u8; 16],
) -> Result<(), windows::core::Error> {
    let guid = guid_from_bytes(provider_guid);

    info!(
        provider_guid = ?guid,
        "Calling EnableTraceEx2 with EVENT_CONTROL_CODE_CAPTURE_STATE"
    );

    let result = unsafe {
        EnableTraceEx2(
            CONTROLTRACE_HANDLE {
                Value: session_handle,
            },
            &guid,
            EVENT_CONTROL_CODE_CAPTURE_STATE.0,
            0,    // level — ignored for CAPTURE_STATE
            0,    // keywords_any — ignored for CAPTURE_STATE
            0,    // keywords_all — ignored for CAPTURE_STATE
            0,    // timeout
            None, // enable params — ignored for CAPTURE_STATE
        )
    };

    if result != windows::Win32::Foundation::WIN32_ERROR(0) {
        let err = windows::core::Error::from_win32();
        error!(error = ?err, "EnableTraceEx2 CAPTURE_STATE failed");
        Err(err)
    } else {
        info!("EnableTraceEx2 CAPTURE_STATE succeeded");
        Ok(())
    }
}

/// Enable kernel stack tracing for specific (provider GUID, opcode) pairs on a running
/// kernel trace session.
///
/// Calls `TraceSetInformation(SessionHandle, TraceStackTracingInfo, ...)` with an array
/// of `CLASSIC_EVENT_ID` entries. Each entry identifies one event type (GUID + opcode)
/// for which the kernel logger should attach a `StackTrace64` extended-data item.
///
/// Must be called after the kernel session is started. Events matching an entry will
/// subsequently carry stack extended data, which `parse_extended_data` already handles.
///
/// # Arguments
/// * `session_handle` - The `CONTROLTRACE_HANDLE` value from `KernelTrace::control_handle_value()`
/// * `entries` - Slice of `(provider_guid_bytes, opcode)` pairs to enable stacks for
///
/// # Returns
/// `Ok(())` on success, `Err` with Windows error code on failure.
#[cfg(windows)]
pub fn apply_kernel_stack_tracing(
    session_handle: u64,
    entries: &[([u8; 16], u8)],
) -> Result<(), windows::core::Error> {
    use tracing::warn;

    if entries.is_empty() {
        warn!("apply_kernel_stack_tracing called with empty entries list - no stacks will be captured");
        return Ok(());
    }

    // CLASSIC_EVENT_ID is not yet exposed by windows-rs, so define it manually.
    // Layout: GUID (16 bytes) + Type/opcode (1 byte) + Reserved (7 bytes) = 24 bytes.
    // Must be #[repr(C)] to guarantee correct binary layout for the ETW API.
    #[repr(C)]
    struct ClassicEventId {
        event_guid: windows::core::GUID,
        event_type: u8,
        reserved: [u8; 7],
    }

    let ids: Vec<ClassicEventId> = entries
        .iter()
        .map(|(guid_bytes, opcode)| ClassicEventId {
            event_guid: guid_from_bytes(guid_bytes),
            event_type: *opcode,
            reserved: [0u8; 7],
        })
        .collect();

    let byte_len = (ids.len() * std::mem::size_of::<ClassicEventId>()) as u32;

    info!(
        session_handle,
        entry_count = ids.len(),
        "Calling TraceSetInformation with TraceStackTracingInfo"
    );

    // TraceStackTracingInfo = 3 (from TRACE_QUERY_INFO_CLASS enum)
    let result = unsafe {
        TraceSetInformation(
            CONTROLTRACE_HANDLE {
                Value: session_handle,
            },
            TRACE_QUERY_INFO_CLASS(3),
            ids.as_ptr().cast(),
            byte_len,
        )
    };

    if result != windows::Win32::Foundation::WIN32_ERROR(0) {
        let err = windows::core::Error::from_win32();
        error!(
            error = ?err,
            win32_code = result.0,
            "TraceSetInformation (TraceStackTracingInfo) failed"
        );
        Err(err)
    } else {
        info!("TraceSetInformation (TraceStackTracingInfo) succeeded");
        Ok(())
    }
}

/// Convert a 16-byte array to a Windows GUID struct.
#[cfg(windows)]
fn guid_from_bytes(bytes: &[u8; 16]) -> windows::core::GUID {
    windows::core::GUID {
        data1: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        data2: u16::from_le_bytes([bytes[4], bytes[5]]),
        data3: u16::from_le_bytes([bytes[6], bytes[7]]),
        data4: [
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ],
    }
}

/// Convert a uuid::Uuid to a 16-byte array suitable for Windows GUID operations.
/// Note: UUID uses big-endian byte order for the first three components,
/// while Windows GUIDs use mixed-endian (little for Data1/Data2/Data3).
pub fn uuid_to_guid_bytes(uuid: &uuid::Uuid) -> [u8; 16] {
    let fields = uuid.as_fields();
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&fields.0.to_le_bytes());
    bytes[4..6].copy_from_slice(&fields.1.to_le_bytes());
    bytes[6..8].copy_from_slice(&fields.2.to_le_bytes());
    bytes[8..16].copy_from_slice(fields.3);
    bytes
}

// Non-Windows stubs
#[cfg(not(windows))]
pub fn apply_kernel_stack_tracing(
    _session_handle: u64,
    _entries: &[([u8; 16], u8)],
) -> Result<(), String> {
    Err("TraceSetInformation is only available on Windows".to_string())
}

#[cfg(not(windows))]
pub fn enable_provider_on_session(
    _session_handle: u64,
    _request: &EnableTraceEx2Request,
) -> Result<(), String> {
    Err("EnableTraceEx2 is only available on Windows".to_string())
}

#[cfg(not(windows))]
pub fn enable_additional_keywords(
    _session_handle: u64,
    _provider_guid: &[u8; 16],
    _additional_keywords: &[u64],
    _level: u8,
) -> Result<(), String> {
    Err("EnableTraceEx2 is only available on Windows".to_string())
}

#[cfg(not(windows))]
pub fn capture_provider_state(
    _session_handle: u64,
    _provider_guid: &[u8; 16],
) -> Result<(), String> {
    Err("EnableTraceEx2 is only available on Windows".to_string())
}
