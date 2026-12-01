use super::{driver_module_name, expand_image_path, guess_driver_image_path};
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::{info, warn};

/// `SizeOfImage` of a PE file, or 0 (DbgHelp then reads the size from the image itself)
/// when it cannot be read or the `symbol-finder` feature is off.
fn image_size(path: &str) -> u32 {
    #[cfg(feature = "symbol-finder")]
    {
        symbol_finder::pe_size_of_image(std::path::Path::new(path)).unwrap_or(0)
    }
    #[cfg(not(feature = "symbol-finder"))]
    {
        let _ = path;
        0
    }
}

pub struct DbgHelpBackend {
    process: windows::Win32::Foundation::HANDLE,
    initialized: AtomicBool,
    dbghelp_lock: parking_lot::Mutex<()>,
}

impl DbgHelpBackend {
    pub fn new() -> Result<Self, String> {
        use windows::Win32::System::Diagnostics::Debug::SymInitialize;
        use windows::Win32::System::Threading::GetCurrentProcess;

        let process = unsafe { GetCurrentProcess() };
        let result = unsafe { SymInitialize(process, None, true) };
        if result.is_err() {
            return Err("SymInitialize failed. Ensure you have sufficient privileges.".to_string());
        }

        let load_started = std::time::Instant::now();
        match Self::load_kernel_symbols(process) {
            Ok(modules) => {
                info!(
                    loaded = modules.len(),
                    elapsed_ms = load_started.elapsed().as_millis(),
                    "Kernel driver symbols loaded"
                );
            }
            Err(e) => warn!(
                "Kernel symbol loading skipped: {} (EnumDeviceDrivers requires Administrator)",
                e
            ),
        }

        Ok(Self {
            process,
            initialized: AtomicBool::new(true),
            dbghelp_lock: parking_lot::Mutex::new(()),
        })
    }

    pub fn cleanup(&mut self) {
        if self.initialized.load(Ordering::Relaxed) {
            unsafe {
                let _ = windows::Win32::System::Diagnostics::Debug::SymCleanup(self.process);
                info!("DbgHelp symbol handler cleaned up");
            }
        }
    }

    pub fn resolve(&self, address: u64) -> String {
        use windows::Win32::System::Diagnostics::Debug::{SymFromAddr, SYMBOL_INFO};

        if !self.initialized.load(Ordering::Relaxed) {
            return String::new();
        }

        let _dbghelp_guard = self.dbghelp_lock.lock();

        const MAX_SYMBOL_NAME_LEN: usize = 1024;
        let mut symbol_buffer = vec![0u8; std::mem::size_of::<SYMBOL_INFO>() + MAX_SYMBOL_NAME_LEN];
        let symbol_info = symbol_buffer.as_mut_ptr() as *mut SYMBOL_INFO;
        unsafe {
            (*symbol_info).SizeOfStruct = std::mem::size_of::<SYMBOL_INFO>() as u32;
            (*symbol_info).MaxNameLen = MAX_SYMBOL_NAME_LEN as u32;
        }

        let mut displacement: u64 = 0;
        let result =
            unsafe { SymFromAddr(self.process, address, Some(&mut displacement), symbol_info) };

        if result.is_ok() {
            let name_len = unsafe { (*symbol_info).NameLen as usize };
            let safe_len = name_len.min(MAX_SYMBOL_NAME_LEN.saturating_sub(1));
            let name_ptr = unsafe { (*symbol_info).Name.as_ptr() as *const u8 };
            let name_bytes = unsafe { std::slice::from_raw_parts(name_ptr, safe_len) };
            let name = String::from_utf8_lossy(name_bytes);
            format!("{}+0x{:X}", name, displacement)
        } else {
            String::new()
        }
    }

    fn load_kernel_symbols(
        process: windows::Win32::Foundation::HANDLE,
    ) -> Result<Vec<(String, u64)>, String> {
        let drivers = Self::enumerate_loaded_drivers()?;

        let ntos = drivers
            .iter()
            .find(|d| d.base_name.eq_ignore_ascii_case("ntoskrnl.exe"))
            .ok_or_else(|| "ntoskrnl.exe not found among loaded drivers".to_string())?;

        let ntos_path = Self::resolve_driver_image_path(ntos.base, &ntos.base_name)
            .ok_or_else(|| format!("Could not resolve on-disk path for {}", ntos.base_name))?;
        // Mapped size (PE SizeOfImage), not the file length; 0 lets DbgHelp read it from the image.
        let ntos_size = image_size(&ntos_path);

        Self::load_module_symbols(
            process,
            &ntos.base_name,
            &ntos_path,
            driver_module_name(&ntos.base_name),
            ntos.base,
            ntos_size,
        )?;

        let mut loaded = vec![(ntos.base_name.clone(), ntos.base)];

        for driver in &drivers {
            if driver.base_name.eq_ignore_ascii_case("ntoskrnl.exe") {
                continue;
            }

            let Some(image_path) = Self::resolve_driver_image_path(driver.base, &driver.base_name)
            else {
                continue;
            };

            let image_size = image_size(&image_path);

            if Self::load_module_symbols(
                process,
                &driver.base_name,
                &image_path,
                driver_module_name(&driver.base_name),
                driver.base,
                image_size,
            )
            .is_ok()
            {
                loaded.push((driver.base_name.clone(), driver.base));
            }
        }

        Ok(loaded)
    }

    fn resolve_driver_image_path(base: u64, base_name: &str) -> Option<String> {
        use windows::Win32::System::ProcessStatus::GetDeviceDriverFileNameA;

        let mut path_buf = vec![0u8; 1024];
        let image_base = base as *mut core::ffi::c_void;
        let path_len = unsafe { GetDeviceDriverFileNameA(image_base, &mut path_buf) };
        if path_len > 0 {
            let device_path = String::from_utf8_lossy(&path_buf[..path_len as usize]).into_owned();
            if let Some(path) = expand_image_path(&device_path) {
                if std::path::Path::new(&path).exists() {
                    return Some(path);
                }
            }
        }

        guess_driver_image_path(base_name)
    }

    pub fn enumerate_loaded_drivers() -> Result<Vec<KernelDriverInfo>, String> {
        use windows::Win32::Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER};
        use windows::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverBaseNameA};

        let ptr_size = std::mem::size_of::<*mut core::ffi::c_void>();
        let mut capacity = 1024;
        let (driver_bases, driver_count) = loop {
            let mut bases = vec![std::ptr::null_mut::<core::ffi::c_void>(); capacity];
            let mut cb_needed: u32 = 0;
            let buf_bytes = (capacity * ptr_size) as u32;

            let ok = unsafe { EnumDeviceDrivers(bases.as_mut_ptr(), buf_bytes, &mut cb_needed) };
            if ok.is_err() {
                let err = unsafe { GetLastError() };
                if err == ERROR_INSUFFICIENT_BUFFER && cb_needed > 0 {
                    capacity = (cb_needed as usize / ptr_size).max(capacity.saturating_mul(2));
                    if capacity > 8192 {
                        return Err("Driver buffer too small for EnumDeviceDrivers".to_string());
                    }
                    continue;
                }
                return Err(format!(
                    "EnumDeviceDrivers failed (last error: {:#x}); Administrator privileges required",
                    err.0
                ));
            }

            break (bases, cb_needed as usize / ptr_size);
        };

        let mut name_buf = vec![0u8; 256];
        let mut loaded = Vec::with_capacity(driver_count);

        for base_ptr in driver_bases.iter().take(driver_count) {
            let base = *base_ptr as u64;
            if base == 0 {
                continue;
            }

            let name_len = unsafe { GetDeviceDriverBaseNameA(*base_ptr, &mut name_buf) };
            if name_len == 0 {
                continue;
            }

            let base_name = String::from_utf8_lossy(&name_buf[..name_len as usize]).into_owned();

            loaded.push(KernelDriverInfo { base_name, base });
        }

        if loaded.is_empty() {
            return Err(
                "EnumDeviceDrivers returned no drivers; Administrator privileges required"
                    .to_string(),
            );
        }

        Ok(loaded)
    }

    fn load_module_symbols(
        process: windows::Win32::Foundation::HANDLE,
        display_name: &str,
        image_path: &str,
        module_name: &str,
        base: u64,
        image_size: u32,
    ) -> Result<(), String> {
        use windows::Win32::Foundation::GetLastError;
        use windows::Win32::System::Diagnostics::Debug::SymLoadModule64;

        let image_name = std::ffi::CString::new(image_path)
            .map_err(|e| format!("Invalid image path for {display_name}: {e}"))?;
        let module_name = std::ffi::CString::new(module_name)
            .map_err(|e| format!("Invalid module name for {display_name}: {e}"))?;

        let loaded_base = unsafe {
            SymLoadModule64(
                process,
                None,
                windows::core::PCSTR(image_name.as_ptr() as *const u8),
                windows::core::PCSTR(module_name.as_ptr() as *const u8),
                base,
                image_size,
            )
        };

        if loaded_base == 0 {
            let last_err = unsafe { GetLastError() };
            if last_err.0 != 0 {
                return Err(format!(
                    "SymLoadModule64 failed for {display_name} (last error: {:#x})",
                    last_err.0
                ));
            }
        }

        Ok(())
    }
}

pub(crate) struct KernelDriverInfo {
    pub(crate) base_name: String,
    pub(crate) base: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_kernel_driver_symbols_when_elevated() {
        let drivers = match DbgHelpBackend::enumerate_loaded_drivers() {
            Ok(drivers) if !drivers.is_empty() => drivers,
            Ok(_) | Err(_) => return,
        };

        let ntos = drivers
            .iter()
            .find(|d| d.base_name.eq_ignore_ascii_case("ntoskrnl.exe") && d.base != 0)
            .expect("ntoskrnl.exe should be present with a non-zero base");

        let backend = DbgHelpBackend::new().expect("dbghelp init");
        let mut saw_ntos_symbol = false;
        for offset in [0x1000_u64, 0x10_000, 0x100_000, 0x1_000_000] {
            if !backend.resolve(ntos.base.saturating_add(offset)).is_empty() {
                saw_ntos_symbol = true;
                break;
            }
        }
        assert!(saw_ntos_symbol);
    }
}
