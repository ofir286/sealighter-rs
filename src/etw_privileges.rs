//! Enable Windows privileges required for advanced ETW operations.

#[cfg(windows)]
use tracing::{info, warn};

/// Enable `SeSystemProfilePrivilege` on the current process token.
///
/// Required for `TraceSetInformation(TraceStackTracingInfo)` to register kernel
/// stack-tracing opcodes. The privilege is present on Administrator tokens but
/// disabled by default until explicitly enabled.
#[cfg(windows)]
pub fn enable_system_profile_privilege() -> Result<(), windows::core::Error> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
        SE_SYSTEM_PROFILE_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = HANDLE::default();
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )?;
    }

    let result = (|| {
        let mut luid = LUID::default();
        unsafe {
            LookupPrivilegeValueW(None, SE_SYSTEM_PROFILE_NAME, &mut luid)?;
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };

        unsafe {
            AdjustTokenPrivileges(token, false, Some(&tp as *const _), 0, None, None)?;
        }

        Ok(())
    })();

    unsafe {
        let _ = CloseHandle(token);
    }

    result
}

/// True when the current process token is elevated (running as Administrator).
#[cfg(windows)]
pub fn is_process_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = HANDLE::default();
    // SAFETY: `token` is a valid out pointer; the handle is closed before returning and
    // `elevation`/`returned` outlive the GetTokenInformation call.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut core::ffi::c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(windows)]
pub fn enable_system_profile_privilege_or_warn() {
    match enable_system_profile_privilege() {
        Ok(()) => info!("SeSystemProfilePrivilege enabled for kernel stack tracing"),
        Err(e) => warn!(
            error = ?e,
            "Failed to enable SeSystemProfilePrivilege; kernel stack traces may be absent. \
             Run as Administrator."
        ),
    }
}

#[cfg(not(windows))]
pub fn enable_system_profile_privilege_or_warn() {}
