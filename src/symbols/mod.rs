#[cfg(any(test, all(windows, feature = "symbol-finder")))]
mod failure_memory;
mod module_registry;

#[cfg(all(windows, feature = "symbol-finder"))]
mod pdb_backend;

#[cfg(windows)]
mod dbghelp_backend;

use std::collections::HashMap;
use std::path::Path;
#[cfg(all(windows, feature = "symbol-finder"))]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// Something that turns an address into display text (`0x... -> module!symbol+0x..`, or the
/// bare hex address when nothing resolves). Implemented by [`SymbolResolver`]; the event
/// pipeline works against this trait so its ordering can be tested with a counting resolver.
pub trait AddressResolver: Send + Sync {
    fn resolve(&self, address: u64) -> String;
}

impl AddressResolver for SymbolResolver {
    fn resolve(&self, address: u64) -> String {
        SymbolResolver::resolve(self, address)
    }
}

/// Upper bound on cached address -> symbol entries; the cache is dropped when it is reached
/// (system-wide stacks can otherwise add new return addresses without limit).
#[cfg(windows)]
const ADDRESS_CACHE_CAPACITY: usize = 1 << 18;

/// Thread-safe symbol resolver.
pub struct SymbolResolver {
    #[cfg(windows)]
    backend: SymbolBackend,
    #[cfg(windows)]
    address_cache: parking_lot::Mutex<HashMap<u64, String>>,
    #[cfg(windows)]
    module_count: AtomicUsize,
    /// Bumped whenever remote module mappings are removed or replaced; a lookup
    /// that raced with such a change must not repopulate `address_cache`.
    #[cfg(windows)]
    module_epoch: AtomicU64,
}

#[cfg(windows)]
enum SymbolBackend {
    DbgHelp(dbghelp_backend::DbgHelpBackend),
    #[cfg(feature = "symbol-finder")]
    PdbFinder(pdb_backend::PdbFinderBackend),
}

#[cfg(windows)]
unsafe impl Send for SymbolResolver {}
#[cfg(windows)]
unsafe impl Sync for SymbolResolver {}

impl SymbolResolver {
    /// Create and initialize the symbol resolver.
    ///
    /// When `pid` is `Some`, uses the `symbol_finder` PDB backend (requires the
    /// `symbol-finder` Cargo feature). When `pid` is `None`, uses DbgHelp locally.
    pub fn new(pid: Option<u32>, symbol_cache_dir: Option<&Path>) -> Result<Self, String> {
        #[cfg(windows)]
        {
            Self::init_windows(pid, symbol_cache_dir)
        }

        #[cfg(not(windows))]
        {
            let _ = (pid, symbol_cache_dir);
            Ok(Self {})
        }
    }

    pub fn resolve(&self, address: u64) -> String {
        #[cfg(windows)]
        {
            self.resolve_windows(address)
        }

        #[cfg(not(windows))]
        {
            crate::util::u64_to_hex(address)
        }
    }

    /// Register (or re-register) a module of the remote target process.
    ///
    /// `loaded_at` is the raw ETW timestamp of the event that announced the
    /// module; it is used to drop modules of a previous process that owned the
    /// same PID (see `remove_modules_loaded_before`).
    #[cfg(windows)]
    pub fn register_remote_module(
        &self,
        _image_path: &str,
        _base: u64,
        _size: u32,
        _loaded_at: i64,
    ) -> Result<(), String> {
        match &self.backend {
            SymbolBackend::DbgHelp(_) => {
                Err("register_remote_module called outside remote symbol mode".to_string())
            }
            #[cfg(feature = "symbol-finder")]
            SymbolBackend::PdbFinder(backend) => {
                let change =
                    backend.register_remote_module(_image_path, _base, _size, _loaded_at)?;
                self.invalidate_cached_ranges(&change.stale_ranges);
                if change.added {
                    self.module_count.fetch_add(1, Ordering::Relaxed);
                }
                Ok(())
            }
        }
    }

    /// Forget the remote module mapped at exactly `base` (image unload).
    /// Returns whether a module was removed.
    #[cfg(windows)]
    pub fn unregister_remote_module(&self, _base: u64) -> Result<bool, String> {
        match &self.backend {
            SymbolBackend::DbgHelp(_) => {
                Err("unregister_remote_module called outside remote symbol mode".to_string())
            }
            #[cfg(feature = "symbol-finder")]
            SymbolBackend::PdbFinder(backend) => {
                let removed = backend.unregister_remote_module(_base);
                self.invalidate_cached_ranges(&removed);
                Ok(!removed.is_empty())
            }
        }
    }

    /// Forget every remote module announced by an event older than `timestamp`.
    /// Returns the number of removed modules.
    #[cfg(windows)]
    pub fn remove_modules_loaded_before(&self, _timestamp: i64) -> Result<usize, String> {
        match &self.backend {
            SymbolBackend::DbgHelp(_) => {
                Err("remove_modules_loaded_before called outside remote symbol mode".to_string())
            }
            #[cfg(feature = "symbol-finder")]
            SymbolBackend::PdbFinder(backend) => {
                let removed = backend.remove_modules_loaded_before(_timestamp);
                self.invalidate_cached_ranges(&removed);
                Ok(removed.len())
            }
        }
    }

    #[cfg(windows)]
    pub fn register_kernel_modules(&self) -> Result<usize, String> {
        match &self.backend {
            SymbolBackend::DbgHelp(_) => Ok(0),
            #[cfg(feature = "symbol-finder")]
            SymbolBackend::PdbFinder(backend) => backend.register_kernel_modules(),
        }
    }

    #[cfg(windows)]
    pub fn prefetch_all_pdbs(&self, _timeout: Duration) -> Result<(), String> {
        match &self.backend {
            SymbolBackend::DbgHelp(_) => Ok(()),
            #[cfg(feature = "symbol-finder")]
            SymbolBackend::PdbFinder(backend) => backend.prefetch_all_pdbs(_timeout),
        }
    }

    #[cfg(windows)]
    pub fn wait_for_initial_modules(&self, timeout: Duration) -> bool {
        if !self.is_remote_mode() {
            return true;
        }

        let deadline = Instant::now() + timeout;
        let quiet_period = Duration::from_millis(500);
        let poll_interval = Duration::from_millis(50);

        let mut last_count = 0usize;
        let mut stable_since: Option<Instant> = None;

        loop {
            let count = self.module_count.load(Ordering::Relaxed);

            if count > 0 {
                if count != last_count {
                    last_count = count;
                    stable_since = Some(Instant::now());
                } else if stable_since
                    .map(|started| started.elapsed() >= quiet_period)
                    .unwrap_or(false)
                {
                    info!(modules = count, "Remote module DCStart rundown complete");
                    return true;
                }
            }

            if Instant::now() >= deadline {
                if count == 0 {
                    warn!(
                        timeout_ms = timeout.as_millis(),
                        "Timed out waiting for remote module DCStart rundown; symbol resolution may be incomplete"
                    );
                } else {
                    warn!(
                        modules = count,
                        timeout_ms = timeout.as_millis(),
                        "Remote module DCStart rundown timed out before quiet period; proceeding with partial module set"
                    );
                }
                return count > 0;
            }

            std::thread::sleep(poll_interval);
        }
    }

    #[cfg(windows)]
    pub fn is_remote_mode(&self) -> bool {
        #[cfg(feature = "symbol-finder")]
        {
            matches!(self.backend, SymbolBackend::PdbFinder(_))
        }
        #[cfg(not(feature = "symbol-finder"))]
        {
            false
        }
    }
}

#[cfg(windows)]
impl SymbolResolver {
    fn init_windows(pid: Option<u32>, symbol_cache_dir: Option<&Path>) -> Result<Self, String> {
        let backend = match pid {
            Some(target_pid) => {
                #[cfg(not(feature = "symbol-finder"))]
                {
                    let _ = (target_pid, symbol_cache_dir);
                    return Err(
                        "symbol_resolve_pid requires sealighter to be built with the symbol-finder feature"
                            .to_string(),
                    );
                }
                #[cfg(feature = "symbol-finder")]
                {
                    info!(
                        pid = target_pid,
                        "PDB symbol resolver initialized for remote process"
                    );
                    SymbolBackend::PdbFinder(pdb_backend::PdbFinderBackend::new(
                        target_pid,
                        symbol_cache_dir,
                    )?)
                }
            }
            None => {
                info!("DbgHelp symbol handler initialized");
                SymbolBackend::DbgHelp(dbghelp_backend::DbgHelpBackend::new()?)
            }
        };

        Ok(Self {
            backend,
            address_cache: parking_lot::Mutex::new(HashMap::new()),
            module_count: AtomicUsize::new(0),
            module_epoch: AtomicU64::new(0),
        })
    }

    fn resolve_windows(&self, address: u64) -> String {
        {
            let cache = self.address_cache.lock();
            if let Some(cached) = cache.get(&address) {
                return format!("{} -> {}", crate::util::u64_to_hex(address), cached);
            }
        }

        let epoch = self.module_epoch.load(Ordering::SeqCst);
        let symbol_str = match &self.backend {
            SymbolBackend::DbgHelp(backend) => backend.resolve(address),
            #[cfg(feature = "symbol-finder")]
            SymbolBackend::PdbFinder(backend) => backend.resolve(address),
        };

        if symbol_str.is_empty() {
            crate::util::u64_to_hex(address)
        } else {
            {
                let mut cache = self.address_cache.lock();
                // Skip caching when a module was unloaded/replaced during the lookup:
                // the result may describe the old mapping.
                if self.module_epoch.load(Ordering::SeqCst) == epoch {
                    if cache.len() >= ADDRESS_CACHE_CAPACITY {
                        cache.clear();
                    }
                    cache.insert(address, symbol_str.clone());
                }
            }
            format!("{} -> {}", crate::util::u64_to_hex(address), symbol_str)
        }
    }

    /// Drop cached symbols for addresses inside the given `[start, end)` ranges
    /// whose backing module mapping was removed or replaced.
    #[cfg(feature = "symbol-finder")]
    fn invalidate_cached_ranges(&self, ranges: &[(u64, u64)]) {
        if ranges.is_empty() {
            return;
        }
        self.module_epoch.fetch_add(1, Ordering::SeqCst);
        let mut cache = self.address_cache.lock();
        cache.retain(|address, _| {
            !ranges
                .iter()
                .any(|&(start, end)| *address >= start && *address < end)
        });
    }
}

#[cfg(windows)]
impl Drop for SymbolResolver {
    fn drop(&mut self) {
        match &mut self.backend {
            SymbolBackend::DbgHelp(backend) => backend.cleanup(),
            #[cfg(feature = "symbol-finder")]
            SymbolBackend::PdbFinder(_) => {}
        }
    }
}

pub(crate) fn expand_image_path(device_path: &str) -> Option<String> {
    expand_image_path_with_root(device_path, system_root_dir)
}

fn expand_image_path_with_root(
    device_path: &str,
    system_root: impl FnOnce() -> Option<String>,
) -> Option<String> {
    if let Some(expanded) = expand_driver_image_path_with_root(device_path, system_root) {
        return Some(expanded);
    }
    expand_nt_device_path(device_path)
}

fn expand_driver_image_path_with_root(
    device_path: &str,
    system_root: impl FnOnce() -> Option<String>,
) -> Option<String> {
    let trimmed = device_path.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(rest) = trimmed.strip_prefix("\\??\\") {
        return Some(rest.to_string());
    }

    if trimmed.len() >= 12
        && trimmed.as_bytes()[0] == b'\\'
        && trimmed.as_bytes()[1..11].eq_ignore_ascii_case(b"SystemRoot")
        && trimmed.as_bytes()[11] == b'\\'
    {
        let suffix = &trimmed[12..];
        let system_root = system_root()?;
        return Some(format!(r"{system_root}\{suffix}"));
    }

    if trimmed.len() >= 3
        && trimmed.as_bytes()[1] == b':'
        && (trimmed.as_bytes()[2] == b'\\' || trimmed.as_bytes()[2] == b'/')
    {
        return Some(trimmed.to_string());
    }

    None
}

#[cfg(windows)]
fn expand_nt_device_path(device_path: &str) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;

    let trimmed = device_path.trim();
    if !trimmed.starts_with("\\Device\\") {
        return None;
    }

    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let drive_wide: Vec<u16> = drive.encode_utf16().chain([0]).collect();
        let mut target = vec![0u16; 1024];
        let len = unsafe { QueryDosDeviceW(PCWSTR(drive_wide.as_ptr()), Some(&mut target[..])) };
        if len == 0 {
            continue;
        }

        let target_len = len as usize;
        let target_str = String::from_utf16_lossy(&target[..target_len.min(target.len())]);
        let target_trimmed = target_str.trim_end_matches('\0');
        if target_trimmed.is_empty() {
            continue;
        }

        if trimmed.len() >= target_trimmed.len()
            && trimmed[..target_trimmed.len()].eq_ignore_ascii_case(target_trimmed)
        {
            let suffix = trimmed[target_trimmed.len()..]
                .trim_start_matches('\\')
                .replace('/', "\\");
            let dos_path = if suffix.is_empty() {
                format!("{}:\\", letter as char)
            } else {
                format!("{}:\\{suffix}", letter as char)
            };
            if std::path::Path::new(&dos_path).exists() {
                return Some(dos_path);
            }
        }
    }

    None
}

#[cfg(not(windows))]
fn expand_nt_device_path(_device_path: &str) -> Option<String> {
    None
}

pub(crate) fn system_root_dir() -> Option<String> {
    std::env::var("SystemRoot")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var("windir").ok())
}

pub(crate) fn guess_driver_image_path(base_name: &str) -> Option<String> {
    let system_root = system_root_dir()?;
    [
        format!(r"{system_root}\System32\{base_name}"),
        format!(r"{system_root}\System32\drivers\{base_name}"),
    ]
    .into_iter()
    .find(|candidate| std::path::Path::new(candidate).exists())
}

pub(crate) fn driver_module_name(base_name: &str) -> &str {
    base_name
        .rsplit_once('.')
        .and_then(|(stem, ext)| {
            if ext.eq_ignore_ascii_case("sys")
                || ext.eq_ignore_ascii_case("exe")
                || ext.eq_ignore_ascii_case("dll")
            {
                Some(stem)
            } else {
                None
            }
        })
        .unwrap_or(base_name)
}

#[cfg(all(windows, feature = "symbol-finder"))]
pub(crate) fn resolve_cache_dir(configured: Option<&Path>) -> PathBuf {
    configured.map(PathBuf::from).unwrap_or_else(|| {
        std::env::var("SYMBOL_FINDER_CACHE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("cache"))
    })
}

#[cfg(test)]
mod tests {
    use super::{
        driver_module_name, expand_driver_image_path_with_root, expand_image_path_with_root,
        expand_nt_device_path, system_root_dir,
    };

    #[test]
    fn expand_systemroot_driver_path() {
        let expanded =
            expand_driver_image_path_with_root(r"\SystemRoot\System32\drivers\condrv.sys", || {
                Some("C:\\Windows".to_string())
            });
        assert_eq!(
            expanded.as_deref(),
            Some(r"C:\Windows\System32\drivers\condrv.sys")
        );
    }

    #[test]
    fn expand_dos_device_driver_path() {
        let expanded =
            expand_driver_image_path_with_root(r"\??\C:\Windows\System32\ntoskrnl.exe", || None);
        assert_eq!(
            expanded.as_deref(),
            Some(r"C:\Windows\System32\ntoskrnl.exe")
        );
    }

    #[test]
    fn expand_image_path_prefers_known_prefixes() {
        let expanded = expand_image_path_with_root(r"\SystemRoot\System32\kernel32.dll", || {
            Some("C:\\Windows".to_string())
        });
        assert_eq!(
            expanded.as_deref(),
            Some(r"C:\Windows\System32\kernel32.dll")
        );
    }

    #[test]
    fn driver_module_name_strips_extension() {
        assert_eq!(driver_module_name("ntoskrnl.exe"), "ntoskrnl");
        assert_eq!(driver_module_name("condrv.sys"), "condrv");
        assert_eq!(driver_module_name("hal.dll"), "hal");
    }

    #[cfg(windows)]
    #[test]
    fn expand_nt_device_path_maps_system_volume_when_present() {
        let system_root = system_root_dir().expect("SystemRoot should be set on Windows");
        let drive = system_root
            .chars()
            .next()
            .expect("SystemRoot should start with a drive letter");

        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
        let drive_name = format!("{drive}:");
        let drive_wide: Vec<u16> = drive_name.encode_utf16().chain([0]).collect();
        let mut target = vec![0u16; 1024];
        let len = unsafe { QueryDosDeviceW(PCWSTR(drive_wide.as_ptr()), Some(&mut target[..])) };
        if len == 0 {
            return;
        }
        let target_str = String::from_utf16_lossy(&target[..len as usize])
            .trim_end_matches('\0')
            .to_string();
        let test_path = format!(
            r"{}\{}",
            target_str,
            r"Windows\System32\kernel32.dll".replace('/', "\\")
        );
        let expanded = expand_nt_device_path(&test_path);
        // Drive-letter casing/spelling of the Windows directory differs between the
        // QueryDosDevice-based mapping and %SystemRoot% (e.g. `Windows` vs `WINDOWS`).
        let expected = format!(r"{system_root}\System32\kernel32.dll").replace('/', "\\");
        let expanded = expanded.expect("system volume path should expand");
        assert!(
            expanded.eq_ignore_ascii_case(&expected),
            "expected {expected}, got {expanded}"
        );
    }
}
