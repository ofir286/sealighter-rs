//! SecurityTrace bypass for privileged AutoLogger ETW sessions.
//!
//! Some ETW AutoLogger sessions subscribe to the `Microsoft-Windows-Threat-Intelligence`
//! provider with **SecurityTrace** protection. Windows denies `ControlTraceW(QUERY)` calls
//! from non-PPL processes, which prevents `OpenTraceW` from attaching to the session.
//!
//! This module implements the bypass technique from:
//! <https://www.originhq.com/blog/securitytrace-etw-ppl> (Connor McGarr / @33y0re)
//!
//! ## How it works
//! 1. Read session properties from the AutoLogger registry key for the target session.
//! 2. Brute-force the logger ID by scanning IDs 4..MAX_LOGGERS for the first
//!    `ControlTraceW(QUERY)` that returns `ERROR_ACCESS_DENIED`.
//! 3. Patch `sechost.dll!ControlTraceW` with an absolute jump to our hook
//!    (14 bytes on x64, 16 bytes on ARM64). On ARM64, PC-relative instructions
//!    in that window are rewritten so they still reach their original targets
//!    after the prologue is copied into the trampoline.
//! 4. Our hook intercepts `EVENT_TRACE_CONTROL_QUERY` and returns pre-built properties,
//!    allowing `OpenTraceW` to succeed without PPL or a kernel driver.
//! 5. The hook stays active for the entire tapped-session lifetime (including
//!    `ProcessTrace`) and is removed when the session shuts down.
//!
//! ## Architectures
//! Supported on 64-bit Windows only: x64 (`x86_64-pc-windows-msvc`) and ARM64
//! (`aarch64-pc-windows-msvc`). Both use an indirect jump that does not depend
//! on being in range of `ControlTraceW`:
//!
//! * x64: `jmp qword ptr [rip+0]` followed by an 8-byte address (14 bytes).
//! * ARM64: `ldr x16, #8; br x16` followed by an 8-byte address (16 bytes).
//!   X16 is a caller-clobbered scratch register, so the arguments in X0–X7 and
//!   the return address in X30 stay intact. X18 (TEB) is not used.

#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
use std::ffi::c_void;
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
use std::sync::OnceLock;

#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
use anyhow::{anyhow, bail, Context, Result};
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
use parking_lot::Mutex;
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
use tracing::{debug, error, info};
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
use windows::core::PCWSTR;
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS};
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
use windows::Win32::System::Diagnostics::Debug::{FlushInstructionCache, WriteProcessMemory};
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
use windows::Win32::System::Diagnostics::Etw::{
    ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_QUERY,
    EVENT_TRACE_PROPERTIES,
};
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
use windows::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, VirtualProtect, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE,
    PAGE_EXECUTE_READWRITE, PAGE_PROTECTION_FLAGS,
};
#[cfg(all(windows, target_arch = "aarch64"))]
use windows::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_FREE};
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
use windows::Win32::System::Registry::{
    RegCloseKey, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_DWORD,
    RRF_RT_REG_SZ,
};
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
use windows::Win32::System::Threading::GetCurrentProcess;

/// Total size of the `EVENT_TRACE_PROPERTIES` buffer, including the appended logger-name
/// string. Must match `sechost!EtwpQueryRealTimeTraceProperties` (verified against
/// Windows 11 24H2 / 25H2). Pointer-sized fields are 8 bytes on both x64 and ARM64,
/// so the same buffer size is used for both 64-bit targets.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
const TRACE_PROPS_SIZE: usize = 0x1078;

/// Maximum logger ID to probe during brute-force. AutoLogger IDs begin at 4.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
const MAX_LOGGERS: u32 = 0x50;

/// Bytes overwritten at the start of `ControlTraceW`.
///
/// x64 is the existing 14-byte `jmp qword ptr [rip+0]`. ARM64 uses 16 bytes,
/// exactly four instructions, so the patch never splits an instruction:
/// `ldr x16, #8; br x16` plus the 8-byte target.
#[cfg(all(windows, target_arch = "x86_64"))]
const HOOK_SIZE: usize = hook_code::X64_HOOK_LEN;
#[cfg(all(windows, target_arch = "aarch64"))]
const HOOK_SIZE: usize = hook_code::AARCH64_HOOK_LEN;

/// Base registry key that holds all AutoLogger session subkeys.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
const AUTO_LOGGER_BASE_KEY: &str = r"SYSTEM\CurrentControlSet\Control\WMI\Autologger";

/// `WNODE_FLAG_TRACED_GUID` — must be set in `Wnode.Flags` for ETW sessions.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;

// ---------------------------------------------------------------------------
// Global state
// ---------------------------------------------------------------------------
//
// The hook function (`hook_control_trace_w`) is called with no extra context
// parameter, so both the pre-built properties buffer and the trampoline pointer
// must live in process-wide statics.

/// Pre-built `EVENT_TRACE_PROPERTIES` buffer returned verbatim for QUERY calls.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
static PREBUILT_PROPS: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();

/// Hook installation state: original bytes and trampoline pointer.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
static HOOK_STATE: OnceLock<Mutex<Option<HookState>>> = OnceLock::new();

#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
struct HookState {
    /// Address of the first patched byte inside `sechost.dll!ControlTraceW`.
    original_fn_addr: *mut u8,
    /// Prologue bytes overwritten by the hook (saved for restoration).
    original_bytes: [u8; HOOK_SIZE],
    /// `VirtualAlloc`-ed RWX region: relocated prologue plus an absolute jump
    /// back to `original_fn_addr + HOOK_SIZE`.
    trampoline: *mut u8,
}

// Safety: `original_fn_addr` and `trampoline` are raw pointers to memory whose
// lifetime is managed exclusively by `install`/`uninstall`, which are called
// sequentially from the same thread. All access is serialised through the Mutex.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
unsafe impl Send for HookState {}
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
unsafe impl Sync for HookState {}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Install the `ControlTraceW` bypass for `session_name`.
///
/// Must be called immediately before `open_existing()` on the SecurityTrace-protected
/// session. Call [`uninstall`] when the tapped session ends (or if `open_existing()`
/// fails after a successful install).
///
/// # Errors
/// Returns an error if:
/// * The AutoLogger registry key for `session_name` cannot be read.
/// * No SecurityTrace-protected session is found in the logger-ID scan.
/// * The `sechost.dll!ControlTraceW` function cannot be located or patched.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn install(session_name: &str) -> Result<()> {
    info!(
        session = %session_name,
        "Installing SecurityTrace ControlTraceW bypass"
    );

    // 1. Build a complete EVENT_TRACE_PROPERTIES buffer from the registry.
    let props_buf = read_autologger_properties(session_name)?;

    // 2. Store pre-built properties for the hook function.
    let props_lock = PREBUILT_PROPS.get_or_init(|| Mutex::new(Vec::new()));
    *props_lock.lock() = props_buf;

    // 3. Locate ControlTraceW in the loaded sechost.dll.
    let ctrl_trace_addr = locate_control_trace_w()?;

    // 4. Save the prologue bytes that the absolute jump will overwrite.
    #[cfg(target_arch = "aarch64")]
    if (ctrl_trace_addr as usize) % 4 != 0 {
        bail!(
            "ControlTraceW address {:p} is not 4-byte aligned",
            ctrl_trace_addr
        );
    }
    let mut original_bytes = [0u8; HOOK_SIZE];
    unsafe {
        std::ptr::copy_nonoverlapping(ctrl_trace_addr, original_bytes.as_mut_ptr(), HOOK_SIZE);
    }
    debug!(
        addr = ?ctrl_trace_addr,
        "Saved {} bytes from ControlTraceW",
        HOOK_SIZE
    );

    // 5. Build trampoline: relocated prologue + absolute jump back to fn+HOOK_SIZE.
    let trampoline = build_trampoline(ctrl_trace_addr, &original_bytes)?;

    // 6. Patch ControlTraceW with a JMP to our hook.
    patch_function(ctrl_trace_addr, hook_control_trace_w as *const ())?;

    // 7. Persist hook state so uninstall() can restore bytes and free trampoline.
    let state_lock = HOOK_STATE.get_or_init(|| Mutex::new(None));
    *state_lock.lock() = Some(HookState {
        original_fn_addr: ctrl_trace_addr,
        original_bytes,
        trampoline,
    });

    info!("SecurityTrace bypass hook installed successfully");
    Ok(())
}

/// Remove the `ControlTraceW` hook and free the trampoline memory.
///
/// Safe to call even if [`install`] was not previously called (no-op).
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn uninstall() {
    let Some(state_lock) = HOOK_STATE.get() else {
        return;
    };
    let mut guard = state_lock.lock();
    let Some(state) = guard.take() else {
        return;
    };

    if let Err(e) = restore_function(state.original_fn_addr, &state.original_bytes) {
        error!("Failed to restore ControlTraceW original bytes: {:?}", e);
    } else {
        debug!("Restored ControlTraceW original bytes");
    }

    unsafe {
        let _ = VirtualFree(state.trampoline.cast(), 0, MEM_RELEASE);
    }

    info!("SecurityTrace bypass hook removed");
}

// ---------------------------------------------------------------------------
// Internal implementation
// ---------------------------------------------------------------------------

/// Populate a `TRACE_PROPS_SIZE`-byte buffer with `EVENT_TRACE_PROPERTIES` fields
/// read from `HKLM\...\Autologger\{session_name}`, then brute-force the logger ID.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
fn read_autologger_properties(session_name: &str) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; TRACE_PROPS_SIZE];
    let props: *mut EVENT_TRACE_PROPERTIES = buf.as_mut_ptr().cast();

    // Initialise the mandatory WNODE_HEADER fields.
    unsafe {
        (*props).Wnode.BufferSize = TRACE_PROPS_SIZE as u32;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        // Point the logger-name string to the bytes immediately after the struct.
        (*props).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    }

    // Open the AutoLogger subkey for this session.
    let subkey_path = format!("{}\\{}", AUTO_LOGGER_BASE_KEY, session_name);
    let subkey_wide = to_wide_null(&subkey_path);

    let mut reg_handle = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR::from_raw(subkey_wide.as_ptr()),
            Some(0),
            KEY_READ,
            &mut reg_handle,
        )
    };
    status
        .ok()
        .with_context(|| format!("RegOpenKeyExW failed for '{}'", subkey_path))?;

    // RAII guard ensures the key is closed even on early return.
    let _reg_guard = RegHandleGuard(reg_handle);

    // --- DWORD values ---
    let mut buffer_size: u32 = 0;
    let mut clock_type: u32 = 0;
    let mut flush_timer: u32 = 0;
    let mut log_file_mode: u32 = 0;
    let mut max_buffers: u32 = 0;
    let mut min_buffers: u32 = 0;

    read_dword(reg_handle, "BufferSize", &mut buffer_size)?;
    read_dword(reg_handle, "ClockType", &mut clock_type)?;
    read_dword(reg_handle, "FlushTimer", &mut flush_timer)?;
    read_dword(reg_handle, "LogFileMode", &mut log_file_mode)?;
    read_dword(reg_handle, "MaximumBuffers", &mut max_buffers)?;
    read_dword(reg_handle, "MinimumBuffers", &mut min_buffers)?;

    unsafe {
        (*props).BufferSize = buffer_size;
        (*props).Wnode.ClientContext = clock_type;
        (*props).FlushTimer = flush_timer;
        (*props).LogFileMode = log_file_mode;
        (*props).MaximumBuffers = max_buffers;
        (*props).MinimumBuffers = min_buffers;
    }

    // --- GUID (REG_SZ: `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`) ---
    let guid_name_wide = to_wide_null("Guid");
    let mut guid_buf = vec![0u16; 80];
    let mut guid_size = (guid_buf.len() * std::mem::size_of::<u16>()) as u32;

    let status = unsafe {
        RegGetValueW(
            reg_handle,
            PCWSTR::null(),
            PCWSTR::from_raw(guid_name_wide.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(guid_buf.as_mut_ptr().cast()),
            Some(&mut guid_size),
        )
    };
    status
        .ok()
        .context("RegGetValueW failed for AutoLogger 'Guid'")?;

    let guid_str = String::from_utf16_lossy(
        &guid_buf[..guid_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(guid_buf.len())],
    );
    let guid = parse_guid_string(&guid_str)
        .ok_or_else(|| anyhow!("Cannot parse GUID string '{}'", guid_str))?;
    unsafe {
        (*props).Wnode.Guid = guid;
    }

    // --- Logger ID: scan for first SecurityTrace ACCESS_DENIED ---
    let logger_id = find_logger_id(&mut buf).with_context(|| {
        format!(
            "Could not locate SecurityTrace logger ID for '{}'",
            session_name
        )
    })?;

    unsafe {
        (*props).Wnode.Anonymous1.HistoricalContext = logger_id;
    }

    debug!(
        logger_id,
        session = %session_name,
        "AutoLogger trace properties reconstructed from registry"
    );
    Ok(buf)
}

/// Scan logger IDs 4..`MAX_LOGGERS` for the first `ControlTraceW(QUERY)` returning
/// `ERROR_ACCESS_DENIED`. That ID belongs to a SecurityTrace-protected session.
///
/// The target session is named with a leading `"0"` so that it sorts alphabetically
/// first among AutoLoggers, making it the lowest-numbered SecurityTrace session in
/// virtually all real-world configurations.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
fn find_logger_id(props_buf: &mut [u8]) -> Result<u64> {
    let mut temp_buf = vec![0u8; TRACE_PROPS_SIZE];

    for id in 4..MAX_LOGGERS {
        // Fresh copy of the properties on each iteration (ControlTraceW may mutate it).
        temp_buf.copy_from_slice(props_buf);
        let props: *mut EVENT_TRACE_PROPERTIES = temp_buf.as_mut_ptr().cast();

        let result = unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: id as u64 },
                PCWSTR::null(),
                props,
                EVENT_TRACE_CONTROL_QUERY,
            )
        };

        if result == ERROR_ACCESS_DENIED {
            debug!(logger_id = id, "Found SecurityTrace-protected logger ID");
            return Ok(id as u64);
        }
    }

    bail!(
        "No SecurityTrace-protected AutoLogger found in ID range 4..{}",
        MAX_LOGGERS
    )
}

/// Return the address of the first byte of `sechost.dll!ControlTraceW`.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
fn locate_control_trace_w() -> Result<*mut u8> {
    let sechost_wide = to_wide_null("sechost.dll");
    let sechost = unsafe { GetModuleHandleW(PCWSTR::from_raw(sechost_wide.as_ptr())) }
        .context("GetModuleHandleW(\"sechost.dll\") failed")?;

    let fn_name = std::ffi::CString::new("ControlTraceW").unwrap();
    let addr = unsafe {
        GetProcAddress(
            sechost,
            windows::core::PCSTR::from_raw(fn_name.as_ptr() as *const u8),
        )
    }
    .ok_or_else(|| anyhow!("GetProcAddress(\"ControlTraceW\") failed"))?;

    Ok(addr as *mut u8)
}

/// Allocate an RWX trampoline and write the displaced prologue plus an absolute
/// jump back to `fn_addr + HOOK_SIZE`.
///
/// On x64 the displaced bytes are copied as-is (same as before). On ARM64,
/// PC-relative instructions in that window are rewritten, and the trampoline is
/// placed close enough to `ControlTraceW` for the rewritten immediates to fit.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
fn build_trampoline(fn_addr: *mut u8, original_bytes: &[u8; HOOK_SIZE]) -> Result<*mut u8> {
    let trampoline_size = HOOK_SIZE * 2;
    let mem = alloc_trampoline(fn_addr, original_bytes, trampoline_size)?;
    let trampoline = mem.cast::<u8>();

    if let Err(e) = populate_trampoline(trampoline, fn_addr, original_bytes) {
        unsafe {
            let _ = VirtualFree(mem, 0, MEM_RELEASE);
        }
        return Err(e);
    }

    unsafe {
        let _ = FlushInstructionCache(GetCurrentProcess(), Some(mem), trampoline_size);
    }

    let jmp_target = unsafe { fn_addr.add(HOOK_SIZE) } as u64;
    debug!(
        trampoline = ?trampoline,
        jmp_target = format!("{:#x}", jmp_target),
        "Trampoline built"
    );
    Ok(trampoline)
}

#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
fn alloc_executable_anywhere(size: usize) -> Result<*mut c_void> {
    let mem = unsafe { VirtualAlloc(None, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) };
    if mem.is_null() {
        bail!("VirtualAlloc failed for trampoline ({} bytes)", size);
    }
    Ok(mem)
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn alloc_trampoline(
    _fn_addr: *mut u8,
    _original_bytes: &[u8; HOOK_SIZE],
    size: usize,
) -> Result<*mut c_void> {
    alloc_executable_anywhere(size)
}

#[cfg(all(windows, target_arch = "aarch64"))]
fn alloc_trampoline(
    fn_addr: *mut u8,
    original_bytes: &[u8; HOOK_SIZE],
    size: usize,
) -> Result<*mut c_void> {
    let range = hook_code::trampoline_base_range(original_bytes, fn_addr as u64)
        .map_err(anyhow::Error::msg)?;
    match range {
        None => alloc_executable_anywhere(size),
        Some(interval) => alloc_executable_near(size, interval, fn_addr as u64),
    }
}

/// Find a free region inside `interval` and allocate `size` bytes there.
///
/// Candidates are the 64 KB-aligned address in each free region closest to
/// `origin`. The closest successful `VirtualAlloc` wins, so a PC-relative
/// prologue lands in a hole next to `sechost.dll` when one exists.
#[cfg(all(windows, target_arch = "aarch64"))]
fn alloc_executable_near(
    size: usize,
    interval: hook_code::Interval,
    origin: u64,
) -> Result<*mut c_void> {
    let Some((lo, hi)) = hook_code::clamp_user_interval(interval) else {
        bail!("ARM64 trampoline range falls outside user address space");
    };

    const ALIGN: u64 = 0x1_0000;
    let mut addr = lo & !(ALIGN - 1);
    let mut best: Vec<u64> = Vec::new();

    for _ in 0..100_000 {
        if addr >= hi {
            break;
        }
        let mut info = MEMORY_BASIC_INFORMATION::default();
        let queried = unsafe {
            VirtualQuery(
                Some(addr as *const c_void),
                &mut info,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if queried == 0 {
            break;
        }
        let base = info.BaseAddress as u64;
        let region = info.RegionSize as u64;
        if region == 0 {
            break;
        }
        if info.State == MEM_FREE {
            if let Some(candidate) =
                hook_code::closest_aligned_base(base, region, size as u64, ALIGN, lo, hi, origin)
            {
                let dist = candidate.abs_diff(origin);
                let pos = best
                    .iter()
                    .position(|existing| existing.abs_diff(origin) > dist)
                    .unwrap_or(best.len());
                best.insert(pos, candidate);
                best.truncate(8);
            }
        }
        let next = base.saturating_add(region);
        if next <= addr {
            break;
        }
        addr = next;
    }

    for candidate in best {
        let mem = unsafe {
            VirtualAlloc(
                Some(candidate as *const c_void),
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        };
        if !mem.is_null() {
            debug!(
                addr = format!("{:#x}", mem as usize),
                origin = format!("{:#x}", origin),
                "Allocated ARM64 trampoline near ControlTraceW"
            );
            return Ok(mem);
        }
    }

    bail!(
        "Could not allocate a {size}-byte executable trampoline in {lo:#x}..={hi:#x}. \
         The ARM64 ControlTraceW prologue has PC-relative instructions that must stay in range of their targets"
    )
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn populate_trampoline(
    trampoline: *mut u8,
    fn_addr: *mut u8,
    original_bytes: &[u8; HOOK_SIZE],
) -> Result<()> {
    unsafe {
        std::ptr::copy_nonoverlapping(original_bytes.as_ptr(), trampoline, HOOK_SIZE);
        write_abs_jump(trampoline.add(HOOK_SIZE), fn_addr.add(HOOK_SIZE) as u64);
    }
    Ok(())
}

#[cfg(all(windows, target_arch = "aarch64"))]
fn populate_trampoline(
    trampoline: *mut u8,
    fn_addr: *mut u8,
    original_bytes: &[u8; HOOK_SIZE],
) -> Result<()> {
    let stolen = hook_code::relocate_window(original_bytes, fn_addr as u64, trampoline as u64)
        .map_err(anyhow::Error::msg)?;
    unsafe {
        std::ptr::copy_nonoverlapping(stolen.as_ptr(), trampoline, HOOK_SIZE);
        write_abs_jump(trampoline.add(HOOK_SIZE), fn_addr.add(HOOK_SIZE) as u64);
    }
    Ok(())
}

/// Write an absolute indirect jump to `target` at `dst`.
///
/// x64 (14 bytes): `FF 25 00 00 00 00` / address.
/// ARM64 (16 bytes): `ldr x16, #8; br x16` / address.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
unsafe fn write_abs_jump(dst: *mut u8, target: u64) {
    #[cfg(target_arch = "x86_64")]
    let bytes = hook_code::encode_abs_jump_x64(target);
    #[cfg(target_arch = "aarch64")]
    let bytes = hook_code::encode_abs_jump_aarch64(target);
    debug_assert_eq!(bytes.len(), HOOK_SIZE);
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
}

/// Overwrite the first `HOOK_SIZE` bytes of `fn_addr` with an absolute jump to `hook_fn`.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
fn patch_function(fn_addr: *mut u8, hook_fn: *const ()) -> Result<()> {
    let mut patch = [0u8; HOOK_SIZE];
    unsafe {
        write_abs_jump(patch.as_mut_ptr(), hook_fn as u64);
    }

    // Temporarily make the target memory writable.
    let mut old_protect = PAGE_PROTECTION_FLAGS(0);
    unsafe {
        VirtualProtect(
            fn_addr.cast::<c_void>(),
            HOOK_SIZE,
            PAGE_EXECUTE_READWRITE,
            &mut old_protect,
        )
    }
    .context("VirtualProtect (make writable) failed before patching ControlTraceW")?;

    // Write the JMP patch.
    let mut written = 0usize;
    unsafe {
        WriteProcessMemory(
            GetCurrentProcess(),
            fn_addr.cast::<c_void>(),
            patch.as_ptr().cast::<c_void>(),
            HOOK_SIZE,
            Some(&mut written),
        )
    }
    .with_context(|| {
        format!(
            "WriteProcessMemory failed (written={}/{})",
            written, HOOK_SIZE
        )
    })?;

    // Restore the original page protection.
    let mut dummy = PAGE_PROTECTION_FLAGS(0);
    unsafe {
        let _ = VirtualProtect(fn_addr.cast::<c_void>(), HOOK_SIZE, old_protect, &mut dummy);
        let _ = FlushInstructionCache(
            GetCurrentProcess(),
            Some(fn_addr.cast::<c_void>()),
            HOOK_SIZE,
        );
    }

    debug!(addr = ?fn_addr, hook = ?hook_fn, "Patched ControlTraceW");
    Ok(())
}

/// Restore the original `HOOK_SIZE` bytes at `fn_addr`.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
fn restore_function(fn_addr: *mut u8, original_bytes: &[u8; HOOK_SIZE]) -> Result<()> {
    let mut old_protect = PAGE_PROTECTION_FLAGS(0);
    unsafe {
        VirtualProtect(
            fn_addr.cast::<c_void>(),
            HOOK_SIZE,
            PAGE_EXECUTE_READWRITE,
            &mut old_protect,
        )
    }
    .context("VirtualProtect (make writable) failed during ControlTraceW restoration")?;

    let mut written = 0usize;
    unsafe {
        WriteProcessMemory(
            GetCurrentProcess(),
            fn_addr.cast::<c_void>(),
            original_bytes.as_ptr().cast::<c_void>(),
            HOOK_SIZE,
            Some(&mut written),
        )
    }
    .with_context(|| {
        format!(
            "WriteProcessMemory (restore) failed (written={}/{})",
            written, HOOK_SIZE
        )
    })?;

    let mut dummy = PAGE_PROTECTION_FLAGS(0);
    unsafe {
        let _ = VirtualProtect(fn_addr.cast::<c_void>(), HOOK_SIZE, old_protect, &mut dummy);
        let _ = FlushInstructionCache(
            GetCurrentProcess(),
            Some(fn_addr.cast::<c_void>()),
            HOOK_SIZE,
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// The hook function
// ---------------------------------------------------------------------------

/// Replacement for `sechost.dll!ControlTraceW`.
///
/// The patched prologue jumps here without changing the return address, so a
/// normal `ret` goes back to the original caller. On ARM64 the jump uses `br x16`
/// and leaves X0–X7 and X30 alone.
///
/// * On `EVENT_TRACE_CONTROL_QUERY` (control code 0): copies the pre-built properties
///   into the caller-supplied buffer and returns `ERROR_SUCCESS`, bypassing the kernel
///   SecurityTrace access check that would otherwise deny the call.
/// * On all other control codes: forwards through the trampoline so that the original
///   `ControlTraceW` logic executes normally.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
unsafe extern "system" fn hook_control_trace_w(
    trace_handle: CONTROLTRACE_HANDLE,
    instance_name: PCWSTR,
    properties: *mut EVENT_TRACE_PROPERTIES,
    control_code: EVENT_TRACE_CONTROL,
) -> windows::Win32::Foundation::WIN32_ERROR {
    if control_code == EVENT_TRACE_CONTROL_QUERY {
        if let Some(props_lock) = PREBUILT_PROPS.get() {
            let guard = props_lock.lock();
            if guard.len() == TRACE_PROPS_SIZE {
                std::ptr::copy_nonoverlapping(
                    guard.as_ptr(),
                    properties.cast::<u8>(),
                    TRACE_PROPS_SIZE,
                );
            }
        }
        return ERROR_SUCCESS;
    }

    // Non-QUERY: forward through the trampoline (executes original displaced bytes + JMP back).
    if let Some(state_lock) = HOOK_STATE.get() {
        let guard = state_lock.lock();
        if let Some(state) = guard.as_ref() {
            type CtrlTraceFn = unsafe extern "system" fn(
                CONTROLTRACE_HANDLE,
                PCWSTR,
                *mut EVENT_TRACE_PROPERTIES,
                EVENT_TRACE_CONTROL,
            )
                -> windows::Win32::Foundation::WIN32_ERROR;
            let trampoline_fn: CtrlTraceFn = std::mem::transmute(state.trampoline);
            return trampoline_fn(trace_handle, instance_name, properties, control_code);
        }
    }

    // Fallback if hook state is unexpectedly unavailable.
    ERROR_SUCCESS
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Encode a UTF-8 string as a null-terminated UTF-16 `Vec<u16>` for use with Windows APIs.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0u16)).collect()
}

/// Read a `REG_DWORD` value from an open registry key into `dest`.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
fn read_dword(key: HKEY, name: &str, dest: &mut u32) -> Result<()> {
    let name_wide = to_wide_null(name);
    let mut size = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            key,
            PCWSTR::null(),
            PCWSTR::from_raw(name_wide.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some(dest as *mut u32 as *mut c_void),
            Some(&mut size),
        )
    };
    status
        .ok()
        .with_context(|| format!("RegGetValueW failed for DWORD value '{}'", name))
}

/// Parse a Windows GUID string `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
fn parse_guid_string(s: &str) -> Option<windows::core::GUID> {
    let s = s.trim_matches(|c| c == '{' || c == '}' || c == '\0').trim();
    let mut parts = s.splitn(5, '-');
    let data1 = u32::from_str_radix(parts.next()?, 16).ok()?;
    let data2 = u16::from_str_radix(parts.next()?, 16).ok()?;
    let data3 = u16::from_str_radix(parts.next()?, 16).ok()?;
    let p4 = parts.next()?;
    let p5 = parts.next()?;
    let combined = format!("{}{}", p4, p5);
    if combined.len() != 16 {
        return None;
    }
    let mut data4 = [0u8; 8];
    for (i, byte) in data4.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&combined[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(windows::core::GUID {
        data1,
        data2,
        data3,
        data4,
    })
}

/// RAII wrapper that closes a registry key handle on drop.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
struct RegHandleGuard(HKEY);

#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
impl Drop for RegHandleGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

// ---------------------------------------------------------------------------
// Architecture-specific jump encoding and ARM64 relocation
// ---------------------------------------------------------------------------
//
// This module is pure (no Windows calls) so the encodings can be tested on
// any host. Each target only calls its own entry points; the rest exist for
// the other architecture and for tests.

mod hook_code {
    #![allow(dead_code)]

    /// x64 `jmp qword ptr [rip+0]` plus an 8-byte absolute address.
    pub(super) const X64_HOOK_LEN: usize = 14;
    /// ARM64 `ldr x16, #8; br x16` plus an 8-byte absolute address.
    pub(super) const AARCH64_HOOK_LEN: usize = 16;

    /// Inclusive range of trampoline base addresses that can encode every
    /// PC-relative fixup in the stolen window.
    pub(super) struct Interval {
        lo: i128,
        hi: i128,
    }

    pub(super) fn encode_abs_jump_x64(target: u64) -> [u8; X64_HOOK_LEN] {
        let mut patch = [0u8; X64_HOOK_LEN];
        patch[0] = 0xFF;
        patch[1] = 0x25;
        patch[6..].copy_from_slice(&target.to_le_bytes());
        patch
    }

    pub(super) fn encode_abs_jump_aarch64(target: u64) -> [u8; AARCH64_HOOK_LEN] {
        let mut patch = [0u8; AARCH64_HOOK_LEN];
        // ldr x16, #8
        patch[..4].copy_from_slice(&0x5800_0050u32.to_le_bytes());
        // br x16
        patch[4..8].copy_from_slice(&0xD61F_0200u32.to_le_bytes());
        patch[8..].copy_from_slice(&target.to_le_bytes());
        patch
    }

    /// Where the trampoline base must lie, or `None` when the stolen bytes
    /// have no PC-relative fixup and can live at any address.
    pub(super) fn trampoline_base_range(
        original: &[u8; AARCH64_HOOK_LEN],
        origin: u64,
    ) -> Result<Option<Interval>, String> {
        let planned = plan(original, origin)?;
        let mut range: Option<Interval> = None;
        for fixup in &planned.fixups {
            let next = allowed_bases(origin, fixup)?;
            range = Some(match range {
                None => next,
                Some(current) => intersect(current, next).ok_or_else(|| {
                    "ARM64 ControlTraceW prologue has PC-relative instructions that cannot share one trampoline"
                        .to_string()
                })?,
            });
        }
        Ok(range)
    }

    /// Copy `original` as it must appear at `dest`, rewriting PC-relative
    /// instructions whose targets sit outside the stolen window.
    pub(super) fn relocate_window(
        original: &[u8; AARCH64_HOOK_LEN],
        origin: u64,
        dest: u64,
    ) -> Result<[u8; AARCH64_HOOK_LEN], String> {
        let planned = plan(original, origin)?;
        let mut out = *original;
        for fixup in &planned.fixups {
            let new_pc = dest + fixup.offset;
            let rewritten = match fixup.kind {
                FixKind::Adrp { target_page } => {
                    let rd = fixup.insn & 0x1F;
                    pack_adrp(new_pc, target_page, rd)?
                }
                FixKind::Imm {
                    target,
                    min_off,
                    max_off,
                    field,
                } => {
                    let byte_off = (target as i128) - (new_pc as i128);
                    if byte_off < min_off as i128 || byte_off > max_off as i128 {
                        return Err(format!(
                            "ARM64 instruction {:#010x} at ControlTraceW+{} cannot reach {:#x} from trampoline {:#x}",
                            fixup.insn,
                            fixup.offset,
                            target,
                            new_pc
                        ));
                    }
                    write_imm(fixup.insn, field, byte_off as i64)?
                }
            };
            let start = fixup.offset as usize;
            out[start..start + 4].copy_from_slice(&rewritten.to_le_bytes());
        }
        Ok(out)
    }

    /// Clamp a trampoline range to the Windows user-mode space.
    pub(super) fn clamp_user_interval(interval: Interval) -> Option<(u64, u64)> {
        // Lowest usable allocation, and the top of the 128 TB user range.
        const MIN_USER: i128 = 0x1_0000;
        const MAX_USER: i128 = 0x0000_7FFF_FFFF_0000;
        let lo = interval.lo.max(MIN_USER);
        let hi = interval.hi.min(MAX_USER);
        if lo > hi || hi < 0 || lo > u64::MAX as i128 {
            return None;
        }
        Some((lo as u64, hi as u64))
    }

    /// 64 KB-aligned base inside `[region_lo, region_lo + region_size)` that can
    /// hold `alloc_size` bytes, lies in `lo..=hi`, and is closest to `prefer`.
    pub(super) fn closest_aligned_base(
        region_lo: u64,
        region_size: u64,
        alloc_size: u64,
        align: u64,
        lo: u64,
        hi: u64,
        prefer: u64,
    ) -> Option<u64> {
        if align == 0 || !align.is_power_of_two() || region_size < alloc_size {
            return None;
        }
        let region_hi = region_lo.saturating_add(region_size);
        let min_base = align_up(region_lo.max(lo), align);
        let max_base_limit = region_hi.saturating_sub(alloc_size).min(hi);
        if max_base_limit < min_base {
            return None;
        }
        let max_base = align_down(max_base_limit, align);
        if max_base < min_base {
            return None;
        }
        if prefer <= min_base {
            return Some(min_base);
        }
        if prefer >= max_base {
            return Some(max_base);
        }
        let down = align_down(prefer, align);
        let up = align_up(prefer, align);
        let down_ok = down >= min_base && down <= max_base;
        let up_ok = up >= prefer && up >= min_base && up <= max_base;
        match (down_ok, up_ok) {
            (true, true) => {
                if prefer - down <= up - prefer {
                    Some(down)
                } else {
                    Some(up)
                }
            }
            (true, false) => Some(down),
            (false, true) => Some(up),
            (false, false) => None,
        }
    }

    #[derive(Clone, Copy)]
    enum ImmField {
        /// B / BL. Immediate is bits 25:0, in words.
        Imm26,
        /// B.cond, CBZ/CBNZ, LDR literal. Immediate is bits 23:5, in words.
        Imm19,
        /// TBZ/TBNZ. Immediate is bits 18:5, in words.
        Imm14,
        /// ADR. Byte offset, split across immlo and immhi.
        Adr,
    }

    enum FixKind {
        Imm {
            target: u64,
            min_off: i64,
            max_off: i64,
            field: ImmField,
        },
        Adrp {
            target_page: u64,
        },
    }

    struct Fixup {
        offset: u64,
        insn: u32,
        kind: FixKind,
    }

    struct Plan {
        fixups: Vec<Fixup>,
    }

    fn plan(original: &[u8; AARCH64_HOOK_LEN], origin: u64) -> Result<Plan, String> {
        let mut insns = [0u32; 4];
        for i in 0..4 {
            let off = i * 4;
            insns[i] = u32::from_le_bytes([
                original[off],
                original[off + 1],
                original[off + 2],
                original[off + 3],
            ]);
        }

        let window_lo = origin;
        let window_hi = origin + AARCH64_HOOK_LEN as u64;
        let mut pinned = [false; 4];

        for (i, &insn) in insns.iter().enumerate() {
            let pc = origin + (i * 4) as u64;
            let Some(size) = literal_data_size(insn) else {
                continue;
            };
            // PRFM names an address but does not load bytes, so there is nothing to pin.
            if size == 0 {
                continue;
            }
            let Some(target) = pc_target(insn, pc) else {
                continue;
            };
            let end = target.saturating_add(size as u64);
            let fully_inside = target >= window_lo && end <= window_hi;
            let overlaps = target < window_hi && end > window_lo;
            if fully_inside {
                let start = (target - window_lo) as usize;
                let stop = (end - window_lo) as usize;
                for slot in 0..4 {
                    let slot_lo = slot * 4;
                    let slot_hi = slot_lo + 4;
                    if start < slot_hi && stop > slot_lo {
                        pinned[slot] = true;
                    }
                }
            } else if overlaps {
                return Err(format!(
                    "ControlTraceW prologue has a PC-relative literal at +{} that straddles the {}-byte hook window",
                    i * 4,
                    AARCH64_HOOK_LEN
                ));
            }
        }

        let mut fixups = Vec::new();
        for (i, &insn) in insns.iter().enumerate() {
            let offset = (i * 4) as u64;
            let pc = origin + offset;
            let Some(kind) = classify(insn, pc) else {
                continue;
            };
            if pinned[i] {
                if matches!(kind, RelKind::Adrp { .. }) || external_imm(&kind, window_lo, window_hi)
                {
                    return Err(format!(
                        "ControlTraceW prologue at +{offset} mixes in-window literal data with a PC-relative instruction that has to be rewritten"
                    ));
                }
                continue;
            }
            match kind {
                RelKind::Adrp { target_page } => {
                    fixups.push(Fixup {
                        offset,
                        insn,
                        kind: FixKind::Adrp { target_page },
                    });
                }
                RelKind::Imm {
                    target,
                    min_off,
                    max_off,
                    field,
                    literal_size,
                } => {
                    let inside = match literal_size {
                        Some(size) if size > 0 => {
                            target >= window_lo && target.saturating_add(size as u64) <= window_hi
                        }
                        _ => target >= window_lo && target < window_hi,
                    };
                    if inside {
                        continue;
                    }
                    fixups.push(Fixup {
                        offset,
                        insn,
                        kind: FixKind::Imm {
                            target,
                            min_off,
                            max_off,
                            field,
                        },
                    });
                }
            }
        }
        Ok(Plan { fixups })
    }

    enum RelKind {
        Imm {
            target: u64,
            min_off: i64,
            max_off: i64,
            field: ImmField,
            literal_size: Option<u32>,
        },
        Adrp {
            target_page: u64,
        },
    }

    fn external_imm(kind: &RelKind, window_lo: u64, window_hi: u64) -> bool {
        match kind {
            RelKind::Adrp { .. } => false,
            RelKind::Imm {
                target,
                literal_size,
                ..
            } => match literal_size {
                Some(size) if *size > 0 => {
                    !(*target >= window_lo && target.saturating_add(*size as u64) <= window_hi)
                }
                _ => !(*target >= window_lo && *target < window_hi),
            },
        }
    }

    fn classify(insn: u32, pc: u64) -> Option<RelKind> {
        if insn & 0x1F00_0000 == 0x1000_0000 {
            let immlo = ((insn >> 29) & 0x3) as u64;
            let immhi = ((insn >> 5) & 0x7_FFFF) as u64;
            let simm = sign_extend((immhi << 2) | immlo, 21);
            if insn & 0x8000_0000 != 0 {
                let page = (pc as i128) & !0xFFF;
                let target_page = page.wrapping_add((simm as i128) << 12) as u64;
                return Some(RelKind::Adrp { target_page });
            }
            let target = (pc as i64).wrapping_add(simm) as u64;
            return Some(RelKind::Imm {
                target,
                min_off: -(1 << 20),
                max_off: (1 << 20) - 1,
                field: ImmField::Adr,
                literal_size: None,
            });
        }

        // B / BL. ±128 MB, word offset.
        if insn & 0x7C00_0000 == 0x1400_0000 {
            let imm = sign_extend((insn & 0x03FF_FFFF) as u64, 26);
            let target = (pc as i64).wrapping_add(imm << 2) as u64;
            return Some(RelKind::Imm {
                target,
                min_off: -(1 << 25) << 2,
                max_off: ((1 << 25) - 1) << 2,
                field: ImmField::Imm26,
                literal_size: None,
            });
        }

        // B.cond. ±1 MB.
        if insn & 0xFF00_0010 == 0x5400_0000 {
            return Some(imm19_kind(insn, pc, None));
        }

        // CBZ / CBNZ. ±1 MB.
        if insn & 0x7E00_0000 == 0x3400_0000 {
            return Some(imm19_kind(insn, pc, None));
        }

        // TBZ / TBNZ. ±32 KB.
        if insn & 0x7E00_0000 == 0x3600_0000 {
            let imm = sign_extend(((insn >> 5) & 0x3FFF) as u64, 14);
            let target = (pc as i64).wrapping_add(imm << 2) as u64;
            return Some(RelKind::Imm {
                target,
                min_off: -(1 << 13) << 2,
                max_off: ((1 << 13) - 1) << 2,
                field: ImmField::Imm14,
                literal_size: None,
            });
        }

        // LDR / LDRSW / PRFM / SIMD LDR (literal). ±1 MB.
        if insn & 0x3B00_0000 == 0x1800_0000 {
            let size = literal_data_size(insn)?;
            return Some(imm19_kind(insn, pc, Some(size)));
        }

        None
    }

    fn imm19_kind(insn: u32, pc: u64, literal_size: Option<u32>) -> RelKind {
        let imm = sign_extend(((insn >> 5) & 0x7_FFFF) as u64, 19);
        let target = (pc as i64).wrapping_add(imm << 2) as u64;
        RelKind::Imm {
            target,
            min_off: -(1 << 18) << 2,
            max_off: ((1 << 18) - 1) << 2,
            field: ImmField::Imm19,
            literal_size,
        }
    }

    /// Byte size of the memory operand for an LDR (literal). `None` when `insn`
    /// is not one. `Some(0)` is PRFM, which has an address but no data to pin.
    fn literal_data_size(insn: u32) -> Option<u32> {
        if insn & 0x3B00_0000 != 0x1800_0000 {
            return None;
        }
        let opc = (insn >> 30) & 0x3;
        let simd = (insn >> 26) & 0x1;
        Some(match (simd, opc) {
            (0, 0) => 4,
            (0, 1) => 8,
            (0, 2) => 4,
            (0, 3) => 0,
            (1, 0) => 4,
            (1, 1) => 8,
            (1, 2) => 16,
            _ => return None,
        })
    }

    fn pc_target(insn: u32, pc: u64) -> Option<u64> {
        match classify(insn, pc)? {
            RelKind::Imm { target, .. } => Some(target),
            RelKind::Adrp { .. } => None,
        }
    }

    fn allowed_bases(origin: u64, fixup: &Fixup) -> Result<Interval, String> {
        let insn_off = fixup.offset as i128;
        match fixup.kind {
            FixKind::Adrp { target_page } => {
                let target = target_page as i128;
                let min_delta = -1i128 << 32;
                let max_delta = ((1i128 << 20) - 1) << 12;
                let new_pc_lo = target + min_delta;
                let new_pc_hi = target + max_delta + 0xFFF;
                Ok(Interval {
                    lo: new_pc_lo - insn_off,
                    hi: new_pc_hi - insn_off,
                })
            }
            FixKind::Imm {
                target,
                min_off,
                max_off,
                ..
            } => {
                let old_pc = origin as i128 + insn_off;
                let old_off = target as i128 - old_pc;
                let delta_lo = old_off - max_off as i128;
                let delta_hi = old_off - min_off as i128;
                Ok(Interval {
                    lo: origin as i128 + delta_lo,
                    hi: origin as i128 + delta_hi,
                })
            }
        }
    }

    fn intersect(a: Interval, b: Interval) -> Option<Interval> {
        let lo = a.lo.max(b.lo);
        let hi = a.hi.min(b.hi);
        if lo <= hi {
            Some(Interval { lo, hi })
        } else {
            None
        }
    }

    fn write_imm(insn: u32, field: ImmField, byte_off: i64) -> Result<u32, String> {
        match field {
            ImmField::Adr => {
                if !fits(byte_off, 21) {
                    return Err(format!("ADR offset {byte_off} does not fit in 21 bits"));
                }
                Ok(pack_adr_imm(byte_off, insn & 0x1F, false))
            }
            ImmField::Imm26 | ImmField::Imm19 | ImmField::Imm14 => {
                if byte_off & 3 != 0 {
                    return Err(format!(
                        "PC-relative branch offset {byte_off} is not 4-byte aligned"
                    ));
                }
                let imm = byte_off >> 2;
                let (keep_mask, imm_mask, shift, imm_bits) = match field {
                    ImmField::Imm26 => (0xFC00_0000u32, 0x03FF_FFFFu32, 0, 26),
                    ImmField::Imm19 => (0xFF00_001F, 0x7_FFFF, 5, 19),
                    ImmField::Imm14 => (0xFFF8_001F, 0x3FFF, 5, 14),
                    ImmField::Adr => {
                        return Err(format!("ADR offset {byte_off} was not encoded"));
                    }
                };
                if !fits(imm, imm_bits) {
                    return Err(format!(
                        "PC-relative offset {byte_off} does not fit in {imm_bits} bits"
                    ));
                }
                Ok((insn & keep_mask) | (((imm as u32) & imm_mask) << shift))
            }
        }
    }

    fn pack_adrp(new_pc: u64, target_page: u64, rd: u32) -> Result<u32, String> {
        let new_page = (new_pc as i128) & !0xFFF;
        let pages = ((target_page as i128) - new_page) >> 12;
        if !fits_i128(pages, 21) {
            return Err(format!(
                "ADRP from {:#x} cannot reach page {:#x}",
                new_pc, target_page
            ));
        }
        Ok(pack_adr_imm(pages as i64, rd, true))
    }

    fn pack_adr_imm(simm: i64, rd: u32, page: bool) -> u32 {
        let imm = (simm as u32) & ((1 << 21) - 1);
        let immlo = imm & 0x3;
        let immhi = (imm >> 2) & ((1 << 19) - 1);
        let op = if page { 1 << 31 } else { 0 };
        op | (immlo << 29) | (0b1_0000 << 24) | (immhi << 5) | (rd & 0x1F)
    }

    fn fits(val: i64, bits: u32) -> bool {
        let min = -1i64 << (bits - 1);
        let max = (1i64 << (bits - 1)) - 1;
        val >= min && val <= max
    }

    fn fits_i128(val: i128, bits: u32) -> bool {
        let min = -1i128 << (bits - 1);
        let max = (1i128 << (bits - 1)) - 1;
        val >= min && val <= max
    }

    fn sign_extend(val: u64, bits: u32) -> i64 {
        let val = val & ((1u64 << bits) - 1);
        let shift = 64 - bits;
        ((val << shift) as i64) >> shift
    }

    fn align_down(value: u64, align: u64) -> u64 {
        value & !(align - 1)
    }

    fn align_up(value: u64, align: u64) -> u64 {
        value.saturating_add(align - 1) & !(align - 1)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const NOP: u32 = 0xD503_201F;
        /// `stp x29, x30, [sp, #-16]!`
        const STP_FP_LR: u32 = 0xA9BF_7BFD;
        /// `mov x29, sp`
        const MOV_FP_SP: u32 = 0x9100_03FD;
        /// `pacibsp`
        const PACIBSP: u32 = 0xD503_237F;

        fn words(insns: [u32; 4]) -> [u8; 16] {
            let mut out = [0u8; 16];
            for (i, insn) in insns.iter().enumerate() {
                out[i * 4..i * 4 + 4].copy_from_slice(&insn.to_le_bytes());
            }
            out
        }

        fn word_at(bytes: &[u8; 16], index: usize) -> u32 {
            let off = index * 4;
            u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
        }

        fn encode_b(byte_off: i64) -> u32 {
            0x1400_0000 | (((byte_off >> 2) as u32) & 0x03FF_FFFF)
        }

        fn b_target(insn: u32, pc: u64) -> u64 {
            let imm = sign_extend((insn & 0x03FF_FFFF) as u64, 26);
            (pc as i64).wrapping_add(imm << 2) as u64
        }

        fn adrp_page(insn: u32, pc: u64) -> u64 {
            let immlo = ((insn >> 29) & 0x3) as u64;
            let immhi = ((insn >> 5) & 0x7_FFFF) as u64;
            let simm = sign_extend((immhi << 2) | immlo, 21);
            let page = (pc as i128) & !0xFFF;
            page.wrapping_add((simm as i128) << 12) as u64
        }

        #[test]
        fn x64_abs_jump_is_rip_relative_indirect() {
            let target = 0x0000_7FF8_1234_5678;
            let bytes = encode_abs_jump_x64(target);
            assert_eq!(&bytes[..6], &[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
            assert_eq!(&bytes[6..], &target.to_le_bytes());
        }

        #[test]
        fn aarch64_abs_jump_is_ldr_x16_br_x16() {
            let target = 0x0000_7FF8_1234_5678;
            let bytes = encode_abs_jump_aarch64(target);
            assert_eq!(&bytes[..4], &0x5800_0050u32.to_le_bytes());
            assert_eq!(&bytes[4..8], &0xD61F_0200u32.to_le_bytes());
            assert_eq!(&bytes[8..], &target.to_le_bytes());
        }

        #[test]
        fn position_independent_prologue_is_copied_unchanged() {
            let origin = 0x0000_7FF8_0000_1000;
            let original = words([STP_FP_LR, STP_FP_LR, MOV_FP_SP, PACIBSP]);
            assert!(trampoline_base_range(&original, origin).unwrap().is_none());
            let relocated = relocate_window(&original, origin, origin + 0x10_0000).unwrap();
            assert_eq!(relocated, original);
        }

        #[test]
        fn external_branch_keeps_its_target_and_rejects_out_of_range() {
            let origin = 0x0000_0001_0000_0000;
            let branch_target = origin + 0x1000;
            let original = words([encode_b(0x1000), NOP, NOP, NOP]);
            let range = trampoline_base_range(&original, origin).unwrap().unwrap();
            assert!(range.lo <= origin as i128 && origin as i128 <= range.hi);

            let dest = origin + 0x2000;
            let relocated = relocate_window(&original, origin, dest).unwrap();
            assert_eq!(b_target(word_at(&relocated, 0), dest), branch_target);
            assert_eq!(word_at(&relocated, 1), NOP);

            let too_far = origin + 0x1000_0000;
            assert!(relocate_window(&original, origin, too_far).is_err());
        }

        #[test]
        fn branch_inside_the_window_stays_relative() {
            let origin = 0x0000_0001_0000_0000;
            // +8 lands on the third instruction, still inside the 16-byte window.
            let original = words([encode_b(8), NOP, NOP, NOP]);
            assert!(trampoline_base_range(&original, origin).unwrap().is_none());
            let dest = origin + 0x2000_0000;
            let relocated = relocate_window(&original, origin, dest).unwrap();
            assert_eq!(word_at(&relocated, 0), encode_b(8));
            assert_eq!(b_target(word_at(&relocated, 0), dest), dest + 8);
        }

        #[test]
        fn adrp_preserves_the_target_page() {
            let origin = 0x0000_0001_2345_0000;
            let target_page = origin + 0x2000;
            let adrp = pack_adr_imm(2, 8, true);
            assert_eq!(adrp_page(adrp, origin), target_page);

            let original = words([adrp, NOP, NOP, NOP]);
            let dest = origin + 0x5000;
            let relocated = relocate_window(&original, origin, dest).unwrap();
            assert_eq!(adrp_page(word_at(&relocated, 0), dest), target_page);

            let same = relocate_window(&original, origin, origin).unwrap();
            assert_eq!(word_at(&same, 0), adrp);
        }

        #[test]
        fn in_window_literal_is_not_rewritten_when_the_trampoline_is_far() {
            // ldr x0, #+8 loads 8 bytes that sit entirely inside the window.
            let ldr = 0x5800_0040u32;
            let origin = 0x0000_0001_0000_0000;
            let original = words([ldr, 0x1122_3344, 0x5566_7788, NOP]);
            assert!(trampoline_base_range(&original, origin).unwrap().is_none());
            let dest = origin + 0x20_0000;
            let relocated = relocate_window(&original, origin, dest).unwrap();
            assert_eq!(relocated, original);
        }

        #[test]
        fn literal_that_straddles_the_window_is_rejected() {
            // ldr x0, #+12 ; 8-byte load extends 4 bytes past the window.
            let ldr = 0x5800_0060u32;
            let origin = 0x0000_0001_0000_0000;
            let original = words([ldr, NOP, NOP, NOP]);
            assert!(trampoline_base_range(&original, origin).is_err());
            assert!(relocate_window(&original, origin, origin + 0x1000).is_err());
        }

        #[test]
        fn external_literal_is_rewritten_to_the_original_address() {
            // ldr x1, #+16 targets the first byte after the window.
            let ldr = 0x5800_0081u32;
            let origin = 0x0000_0001_0000_0000;
            let original = words([ldr, NOP, NOP, NOP]);
            let dest = origin + 0x2000;
            let relocated = relocate_window(&original, origin, dest).unwrap();
            let insn = word_at(&relocated, 0);
            let imm = sign_extend(((insn >> 5) & 0x7_FFFF) as u64, 19);
            let target = (dest as i64).wrapping_add(imm << 2) as u64;
            assert_eq!(target, origin + 16);
            assert_eq!(insn & 0x1F, 1);
        }

        #[test]
        fn closest_aligned_base_prefers_the_nearer_slot() {
            let chosen =
                closest_aligned_base(0x1_0000, 0x2_0000, 0x1000, 0x1_0000, 0, u64::MAX, 0x1_9000)
                    .unwrap();
            assert_eq!(chosen, 0x2_0000);

            let low =
                closest_aligned_base(0x1_0000, 0x2_0000, 0x1000, 0x1_0000, 0, u64::MAX, 0x1_7000)
                    .unwrap();
            assert_eq!(low, 0x1_0000);
        }

        #[test]
        fn cbz_and_tbz_keep_register_and_target() {
            let origin = 0x0000_0001_0000_0000;
            // cbz x2, #+32
            let cbz = 0xB400_0102u32;
            // tbz x0, #0, #+32
            let tbz = 0x3600_0100u32;
            let original = words([cbz, tbz, NOP, NOP]);
            let dest = origin + 0x100;
            let relocated = relocate_window(&original, origin, dest).unwrap();

            let cbz_imm = sign_extend(((word_at(&relocated, 0) >> 5) & 0x7_FFFF) as u64, 19);
            assert_eq!((dest as i64).wrapping_add(cbz_imm << 2) as u64, origin + 32);
            assert_eq!(word_at(&relocated, 0) & 0x1F, 2);

            let tbz_imm = sign_extend(((word_at(&relocated, 1) >> 5) & 0x3FFF) as u64, 14);
            let tbz_pc = dest + 4;
            assert_eq!(
                (tbz_pc as i64).wrapping_add(tbz_imm << 2) as u64,
                origin + 4 + 32
            );
            // bit number and register stay in the non-immediate fields
            assert_eq!(word_at(&relocated, 1) & 0xFFF8_001F, tbz & 0xFFF8_001F);
        }

        #[test]
        fn negative_adrp_page_roundtrips() {
            let origin = 0x0000_0001_2345_0000;
            let adrp = pack_adr_imm(-1, 3, true);
            assert_eq!(adrp_page(adrp, origin), origin - 0x1000);
            let original = words([adrp, NOP, NOP, NOP]);
            let dest = origin - 0x2000;
            let relocated = relocate_window(&original, origin, dest).unwrap();
            assert_eq!(adrp_page(word_at(&relocated, 0), dest), origin - 0x1000);
        }

        #[test]
        fn clamp_user_interval_drops_non_user_addresses() {
            let clamped = clamp_user_interval(Interval {
                lo: -100,
                hi: 0x2_0000,
            })
            .unwrap();
            assert_eq!(clamped, (0x1_0000, 0x2_0000));
            assert!(clamp_user_interval(Interval { lo: -100, hi: 50 }).is_none());
        }
    }
}

// ---------------------------------------------------------------------------
// Unsupported targets
// ---------------------------------------------------------------------------

#[cfg(not(all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))))]
pub fn install(_session_name: &str) -> anyhow::Result<()> {
    anyhow::bail!("SecurityTrace bypass is only supported on 64-bit Windows (x64 and ARM64)")
}

#[cfg(not(all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))))]
pub fn uninstall() {}
