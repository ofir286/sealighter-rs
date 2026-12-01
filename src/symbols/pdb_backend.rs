use super::dbghelp_backend::DbgHelpBackend;
use super::failure_memory::{entry_key, format_wait, Entry, FailureKind, FailureMemory, Tally};
use super::module_registry::ModuleRegistry;
use super::{driver_module_name, expand_image_path, guess_driver_image_path, resolve_cache_dir};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use symbol_finder::cache::is_cached_file;
use symbol_finder::{
    cached_pdb_path, canonical_pdb_name, ensure_cached_pdb, format_symbol_at_rva,
    module_prefix_from_path, pdb_identity_from_pe, pe_size_of_image, prefetch_pdbs_with_timeout,
    DownloadError, DownloadErrorKind, ModuleRecord, PdbIdentity, PrefetchReport, SymbolTable,
};
use tracing::{info, warn};

/// How long to wait before looking for a module's PDB in the cache again after it was missing
/// (the late-download worker may have fetched it meanwhile).
const MISSING_PDB_RECHECK: Duration = Duration::from_secs(1);

/// How long to wait before reading a PDB again after reading it failed.
const FAILED_PDB_RECHECK: Duration = Duration::from_secs(30);

/// Key of a PDB in the failure memory (`<symbol cache>/.missing/`).
fn failure_key(pdb: &PdbIdentity) -> String {
    entry_key(&canonical_pdb_name(&pdb.pdb_name), &pdb.signature)
}

/// How a download error is remembered: 404 and refusals for a day, everything else
/// (timeouts, connection errors, 5xx, 429, empty body, unclassified) with a growing backoff.
fn failure_kind(error: &DownloadError) -> FailureKind {
    match error.kind() {
        DownloadErrorKind::NotFound => FailureKind::NotFound,
        DownloadErrorKind::Refused => FailureKind::Refused,
        DownloadErrorKind::Transient | DownloadErrorKind::Other => FailureKind::Transient,
    }
}

/// Text for a log line: why the PDB is not requested and when it is tried again.
fn describe_entry(entry: &Entry, now: std::time::SystemTime) -> String {
    format!(
        "{} ({} consecutive), next attempt in {}",
        entry.kind.as_str(),
        entry.failures,
        format_wait(entry.remaining(now))
    )
}

/// Lazily loaded symbols of one module.
enum TableState {
    /// Not read yet, or not readable at the moment; the PDB is looked up again once `retry_at`
    /// has passed (`None`: immediately).
    Pending {
        retry_at: Option<Instant>,
    },
    Ready(Arc<SymbolTable>),
}

struct LoadedModule {
    base: u64,
    /// Mapped size in bytes: the ETW `ImageSize` for process modules, the PE
    /// `SizeOfImage` for kernel drivers (never the on-disk file length).
    size: u32,
    path: String,
    module_prefix: String,
    pdb: PdbIdentity,
    /// Location of the PDB in the local cache (the file may not exist yet).
    pdb_path: PathBuf,
    /// Symbols of the PDB, read on the first lookup inside this module (never at
    /// registration), then reused by every later lookup.
    symbols: parking_lot::Mutex<TableState>,
}

impl LoadedModule {
    /// Symbols of this module, read from the cached PDB on first use.
    ///
    /// `None` while the PDB is not in the cache (it is looked up again after
    /// `MISSING_PDB_RECHECK`) or when it cannot be read (retried after `FAILED_PDB_RECHECK`).
    /// The state lock is held while the PDB is read, so concurrent lookups in the same module
    /// wait for one read instead of repeating it.
    fn symbol_table(&self) -> Option<Arc<SymbolTable>> {
        let mut state = self.symbols.lock();
        match &*state {
            TableState::Ready(table) => return Some(Arc::clone(table)),
            TableState::Pending {
                retry_at: Some(at), ..
            } if Instant::now() < *at => return None,
            TableState::Pending { .. } => {}
        }

        if !self.pdb_path.exists() {
            tracing::trace!(
                path = %self.pdb_path.display(),
                "Cached PDB missing for module"
            );
            *state = TableState::Pending {
                retry_at: Some(Instant::now() + MISSING_PDB_RECHECK),
            };
            return None;
        }

        let started = Instant::now();
        match SymbolTable::load(&self.pdb_path) {
            Ok(table) => {
                tracing::debug!(
                    module = %self.module_prefix,
                    pdb = %self.pdb_path.display(),
                    elapsed_ms = started.elapsed().as_millis(),
                    "Loaded PDB symbol table"
                );
                let table = Arc::new(table);
                *state = TableState::Ready(Arc::clone(&table));
                Some(table)
            }
            Err(error) => {
                warn!(
                    module = %self.module_prefix,
                    pdb = %self.pdb_path.display(),
                    error = %error,
                    "Failed to read PDB; addresses in this module stay unresolved (retrying in {} s)",
                    FAILED_PDB_RECHECK.as_secs()
                );
                *state = TableState::Pending {
                    retry_at: Some(Instant::now() + FAILED_PDB_RECHECK),
                };
                None
            }
        }
    }
}

/// Result of registering a module in the user-mode registry.
#[derive(Default)]
pub struct ModuleChange {
    /// A new mapping was inserted (false when the identical mapping was already known).
    pub added: bool,
    /// `[start, end)` address ranges of mappings displaced by the insert.
    pub stale_ranges: Vec<(u64, u64)>,
}

pub struct PdbFinderBackend {
    target_pid: u32,
    cache_root: PathBuf,
    /// Modules of the target process, kept current from image_load events.
    user_modules: parking_lot::Mutex<ModuleRegistry<LoadedModule>>,
    /// Kernel drivers, registered once at startup. Kept apart from the target
    /// process so that process-level changes never touch kernel mappings.
    kernel_modules: parking_lot::Mutex<ModuleRegistry<LoadedModule>>,
    /// Set once the startup prefetch finished. Until then PDB downloads are
    /// left to the bulk prefetch; afterwards newly registered modules queue
    /// their own download.
    prefetch_done: AtomicBool,
    /// PDB identities whose download was already handed to the prefetch or to
    /// the late downloader (each is attempted at most once per run).
    requested_downloads: parking_lot::Mutex<HashSet<PdbIdentity>>,
    /// Feeds the single late-download worker thread, started on first use.
    download_queue: parking_lot::Mutex<Option<mpsc::Sender<PdbIdentity>>>,
}

impl PdbFinderBackend {
    pub fn new(target_pid: u32, symbol_cache_dir: Option<&Path>) -> Result<Self, String> {
        Ok(Self {
            target_pid,
            cache_root: resolve_cache_dir(symbol_cache_dir),
            user_modules: parking_lot::Mutex::new(ModuleRegistry::new()),
            kernel_modules: parking_lot::Mutex::new(ModuleRegistry::new()),
            prefetch_done: AtomicBool::new(false),
            requested_downloads: parking_lot::Mutex::new(HashSet::new()),
            download_queue: parking_lot::Mutex::new(None),
        })
    }

    /// Register a module mapped into the target process.
    ///
    /// `size` is the mapped image size reported by the event (the PE
    /// `SizeOfImage` is used when it is 0). A mapping at the same base with
    /// the same image is a no-op; any other overlapping mapping is replaced.
    /// `loaded_at` is the raw timestamp of the announcing event.
    pub fn register_remote_module(
        &self,
        image_path: &str,
        base: u64,
        size: u32,
        loaded_at: i64,
    ) -> Result<ModuleChange, String> {
        if base == 0 {
            return Err(format!("Invalid module base for {image_path}"));
        }

        let expanded_path = expand_image_path(image_path)
            .ok_or_else(|| format!("Could not resolve on-disk path for {image_path}"))?;
        if !Path::new(&expanded_path).exists() {
            return Err(format!("Image path does not exist: {expanded_path}"));
        }

        {
            let modules = self.user_modules.lock();
            if let Some((existing_size, existing)) = modules.exact(base) {
                if existing.path.eq_ignore_ascii_case(&expanded_path)
                    && (size == 0 || existing_size == u64::from(size))
                {
                    return Ok(ModuleChange::default());
                }
            }
        }

        let module = self.loaded_module_from_image(&expanded_path, base, size)?;
        let mapped_size = module.size;
        let pdb = module.pdb.clone();
        let pdb_path = module.pdb_path.clone();

        let removed = self
            .user_modules
            .lock()
            .insert(base, u64::from(mapped_size), loaded_at, module)
            .map_err(|reason| format!("{reason} for {image_path}"))?;

        tracing::debug!(
            pid = self.target_pid,
            base = format_args!("{base:#x}"),
            size = mapped_size,
            replaced = removed.len(),
            path = image_path,
            "Registered remote module for PDB symbol resolution"
        );

        self.queue_late_download(&pdb, &pdb_path);

        Ok(ModuleChange {
            added: true,
            stale_ranges: removed.iter().map(|module| module.range()).collect(),
        })
    }

    /// Forget the target-process module mapped at exactly `base`.
    /// Returns the address ranges that were unmapped (empty if unknown).
    pub fn unregister_remote_module(&self, base: u64) -> Vec<(u64, u64)> {
        let removed = self.user_modules.lock().remove_base(base);
        if let Some(module) = &removed {
            tracing::debug!(
                pid = self.target_pid,
                base = format_args!("{base:#x}"),
                path = %module.value.path,
                "Unregistered remote module (image unload)"
            );
        }
        removed.iter().map(|module| module.range()).collect()
    }

    /// Forget all target-process modules announced by an event older than
    /// `timestamp`. Returns the address ranges that were unmapped.
    pub fn remove_modules_loaded_before(&self, timestamp: i64) -> Vec<(u64, u64)> {
        let removed = self.user_modules.lock().remove_stamped_before(timestamp);
        if !removed.is_empty() {
            tracing::debug!(
                pid = self.target_pid,
                removed = removed.len(),
                "Dropped remote modules that predate a new process with the same PID"
            );
        }
        removed.iter().map(|module| module.range()).collect()
    }

    pub fn register_kernel_modules(&self) -> Result<usize, String> {
        let drivers = DbgHelpBackend::enumerate_loaded_drivers()?;
        let mut registered = 0usize;

        for driver in drivers {
            let Some(image_path) = Self::resolve_driver_image_path(driver.base, &driver.base_name)
            else {
                tracing::debug!(
                    driver = driver.base_name,
                    "Kernel driver image path not found; skipping PDB registration"
                );
                continue;
            };

            // The mapped size is the PE SizeOfImage, not the on-disk file length.
            let image_size = match pe_size_of_image(Path::new(&image_path)) {
                Ok(size) => size,
                Err(error) => {
                    tracing::debug!(
                        driver = driver.base_name,
                        path = image_path,
                        error = %error,
                        "Could not read SizeOfImage; skipping PDB registration"
                    );
                    continue;
                }
            };

            {
                let modules = self.kernel_modules.lock();
                if let Some((existing_size, existing)) = modules.exact(driver.base) {
                    if existing.path.eq_ignore_ascii_case(&image_path)
                        && existing_size == u64::from(image_size)
                    {
                        continue;
                    }
                }
            }

            match self.loaded_module_from_image(&image_path, driver.base, image_size) {
                Ok(module) => {
                    let inserted = self.kernel_modules.lock().insert(
                        driver.base,
                        u64::from(image_size),
                        0,
                        module,
                    );
                    match inserted {
                        Ok(_) => registered += 1,
                        Err(reason) => warn!(
                            driver = driver.base_name,
                            path = image_path,
                            error = reason,
                            "Failed to register kernel driver for PDB symbol resolution"
                        ),
                    }
                }
                Err(error) => {
                    warn!(
                        driver = driver.base_name,
                        path = image_path,
                        error = %error,
                        "Failed to register kernel driver for PDB symbol resolution"
                    );
                }
            }
        }

        info!(
            pid = self.target_pid,
            registered, "Kernel drivers registered for PDB symbol resolution"
        );
        Ok(registered)
    }

    /// Download the PDBs of every module registered so far (bounded by
    /// `timeout`). Afterwards, modules registered later queue their own download.
    ///
    /// PDBs already in the cache are not touched. PDBs whose download failed earlier are not
    /// requested again while the failure memory (`<symbol cache>/.missing/`) says so: HTTP
    /// 404 and refusals (401, 403, 410) for 24 hours, other failures after a backoff of
    /// 5 minutes, 30 minutes, then 24 hours. Each attempt builds a new HTTP client and TLS
    /// session and can wait for a timeout, so repeating dozens of them on every start
    /// dominated the startup time. Failures seen by this prefetch are recorded, PDBs it
    /// downloaded are forgotten.
    pub fn prefetch_all_pdbs(&self, timeout: Duration) -> Result<(), String> {
        let started = Instant::now();
        let modules = self.snapshot_modules();

        if modules.is_empty() {
            warn!("No modules registered for PDB prefetch");
            self.prefetch_done.store(true, Ordering::SeqCst);
            return Ok(());
        }

        {
            let mut requested = self.requested_downloads.lock();
            for module in &modules {
                requested.insert(module.pdb.clone());
            }
        }

        let memory = FailureMemory::new(&self.cache_root);
        let unique: HashSet<&PdbIdentity> = modules.iter().map(|module| &module.pdb).collect();
        let mut cached = 0usize;
        let mut tally = Tally::default();
        let mut to_download: HashSet<&PdbIdentity> = HashSet::new();
        for pdb in &unique {
            if is_cached_file(&cached_pdb_path(pdb, &self.cache_root)) {
                cached += 1;
            } else if let Some(entry) = memory.active(&failure_key(pdb)) {
                tally.add(&entry, memory.now());
            } else {
                to_download.insert(pdb);
            }
        }
        info!(
            modules = modules.len(),
            unique_pdbs = unique.len(),
            cached,
            known_missing = tally.not_found,
            known_refused = tally.refused,
            backing_off = tally.transient,
            to_download = to_download.len(),
            elapsed_ms = started.elapsed().as_millis(),
            "PDB prefetch starting"
        );

        let records: Vec<ModuleRecord> = modules
            .iter()
            .filter(|module| to_download.contains(&module.pdb))
            .map(|module| ModuleRecord {
                image_path: module.path.clone(),
                base: module.base,
                size: module.size,
                module_prefix: module.module_prefix.clone(),
                pdb: module.pdb.clone(),
            })
            .collect();

        symbol_finder::set_cache_root(self.cache_root.clone());
        let report = if records.is_empty() {
            PrefetchReport::default()
        } else {
            prefetch_pdbs_with_timeout(&records, &self.cache_root, timeout)
        };

        // Failures that completed (also before a timeout) go to the failure memory; PDBs that
        // are in the cache now are forgotten, which also resets their failure count.
        for failure in &report.failures {
            let entry =
                memory.record_failure(&failure_key(&failure.pdb), failure_kind(&failure.error));
            tally.add(&entry, memory.now());
            warn!(
                pdb = %failure.pdb.pdb_name,
                signature = %failure.pdb.signature,
                error = %failure.error,
                "PDB prefetch failure: {}",
                describe_entry(&entry, memory.now())
            );
        }
        for pdb in &to_download {
            if is_cached_file(&cached_pdb_path(pdb, &self.cache_root)) {
                memory.record_success(&failure_key(pdb));
            }
        }

        let cached = cached + report.already_cached;
        let summary = tally.summary(cached, report.downloaded);
        if report.timed_out {
            let pending = to_download
                .len()
                .saturating_sub(report.downloaded + report.already_cached + report.failed);
            warn!(
                cache = %self.cache_root.display(),
                "PDB prefetch timed out after {} s: {}; {} more PDBs keep downloading in the \
                 background and resolve once cached",
                timeout.as_secs(),
                summary,
                pending
            );
        } else {
            info!(
                downloaded = report.downloaded,
                cached,
                missing = tally.not_found,
                refused = tally.refused,
                transient = tally.transient,
                elapsed_ms = started.elapsed().as_millis(),
                cache = %self.cache_root.display(),
                "PDB prefetch complete: {summary}"
            );
        }

        // Modules registered while the prefetch ran were not part of it; from
        // here on every new module queues its own download, and this sweep
        // covers the ones that slipped in before the flag was set.
        self.prefetch_done.store(true, Ordering::SeqCst);
        for module in self.snapshot_modules() {
            self.queue_late_download(&module.pdb, &module.pdb_path);
        }

        Ok(())
    }

    pub fn resolve(&self, address: u64) -> String {
        let Some(module) = self.find_containing_module(address) else {
            return String::new();
        };
        let Ok(rva) = u32::try_from(address.saturating_sub(module.base)) else {
            return String::new();
        };
        let Some(table) = module.symbol_table() else {
            return String::new();
        };
        table
            .lookup(rva)
            .map(|hit| format_symbol_at_rva(&hit, Some(&module.module_prefix)))
            .unwrap_or_default()
    }

    fn loaded_module_from_image(
        &self,
        expanded_path: &str,
        base: u64,
        size: u32,
    ) -> Result<LoadedModule, String> {
        let size = match size {
            0 => pe_size_of_image(Path::new(expanded_path))
                .map_err(|error| format!("Unknown mapped size for {expanded_path}: {error}"))?,
            known => known,
        };
        let pdb = pdb_identity_from_pe(Path::new(expanded_path)).map_err(|error| {
            format!("Failed to parse PDB identity for {expanded_path}: {error}")
        })?;
        let module_prefix = driver_module_name(&module_prefix_from_path(expanded_path)).to_string();
        let pdb_path = cached_pdb_path(&pdb, &self.cache_root);
        Ok(LoadedModule {
            base,
            size,
            path: expanded_path.to_string(),
            module_prefix,
            pdb,
            pdb_path,
            symbols: parking_lot::Mutex::new(TableState::Pending { retry_at: None }),
        })
    }

    /// Module containing `address`: the target process first, then kernel drivers.
    fn find_containing_module(&self, address: u64) -> Option<Arc<LoadedModule>> {
        let user = self
            .user_modules
            .lock()
            .lookup(address)
            .map(|(_, module)| Arc::clone(module));
        if user.is_some() {
            return user;
        }
        self.kernel_modules
            .lock()
            .lookup(address)
            .map(|(_, module)| Arc::clone(module))
    }

    fn snapshot_modules(&self) -> Vec<Arc<LoadedModule>> {
        let mut modules: Vec<Arc<LoadedModule>> = self
            .user_modules
            .lock()
            .iter()
            .map(|(_, _, module)| Arc::clone(module))
            .collect();
        modules.extend(
            self.kernel_modules
                .lock()
                .iter()
                .map(|(_, _, module)| Arc::clone(module)),
        );
        modules
    }

    /// Queue the PDB of a module registered after the startup prefetch.
    ///
    /// Resolution never downloads: `resolve` only uses a PDB that is already in
    /// the cache. A missing PDB is fetched by one background worker, so the ETW
    /// callback thread only pays for reading the PE header, as for rundown
    /// modules. Each identity is attempted once per run.
    fn queue_late_download(&self, pdb: &PdbIdentity, pdb_path: &Path) {
        if !self.prefetch_done.load(Ordering::SeqCst) {
            return;
        }
        if std::fs::metadata(pdb_path)
            .map(|meta| meta.is_file() && meta.len() > 0)
            .unwrap_or(false)
        {
            return;
        }
        if !self.requested_downloads.lock().insert(pdb.clone()) {
            return;
        }

        let mut queue = self.download_queue.lock();
        if queue.is_none() {
            let (sender, receiver) = mpsc::channel::<PdbIdentity>();
            let cache_root = self.cache_root.clone();
            let spawned = std::thread::Builder::new()
                .name("sealighter-pdb-download".to_string())
                .spawn(move || {
                    let memory = FailureMemory::new(&cache_root);
                    for pdb in receiver {
                        let key = failure_key(&pdb);
                        if let Some(entry) = memory.active(&key) {
                            tracing::debug!(
                                pdb = %pdb.pdb_name,
                                signature = %pdb.signature,
                                "PDB download failed earlier; not requested: {}",
                                describe_entry(&entry, memory.now())
                            );
                            continue;
                        }
                        match ensure_cached_pdb(&pdb, &cache_root) {
                            Ok(path) => {
                                memory.record_success(&key);
                                info!(
                                    pdb = %pdb.pdb_name,
                                    path = %path.display(),
                                    "Downloaded PDB for late-loaded module"
                                );
                            }
                            Err(error) => {
                                let entry = memory.record_failure(&key, failure_kind(&error));
                                warn!(
                                    pdb = %pdb.pdb_name,
                                    signature = %pdb.signature,
                                    error = %error,
                                    "PDB download for late-loaded module failed; its addresses stay unresolved ({})",
                                    describe_entry(&entry, memory.now())
                                );
                            }
                        }
                    }
                });
            match spawned {
                Ok(_) => *queue = Some(sender),
                Err(error) => {
                    warn!(error = %error, "Failed to start PDB download worker");
                    self.requested_downloads.lock().remove(pdb);
                    return;
                }
            }
        }

        if let Some(sender) = queue.as_ref() {
            if sender.send(pdb.clone()).is_err() {
                *queue = None;
                self.requested_downloads.lock().remove(pdb);
                warn!(pdb = %pdb.pdb_name, "PDB download worker is gone; download skipped");
            }
        }
    }

    fn resolve_driver_image_path(base: u64, base_name: &str) -> Option<String> {
        use windows::Win32::System::ProcessStatus::GetDeviceDriverFileNameA;

        let mut path_buf = vec![0u8; 1024];
        let image_base = base as *mut core::ffi::c_void;
        let path_len = unsafe { GetDeviceDriverFileNameA(image_base, &mut path_buf) };
        if path_len > 0 {
            let device_path = String::from_utf8_lossy(&path_buf[..path_len as usize]).into_owned();
            if let Some(path) = expand_image_path(&device_path) {
                if Path::new(&path).exists() {
                    return Some(path);
                }
            }
        }

        guess_driver_image_path(base_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::symbols::system_root_dir;

    fn system_image(name: &str) -> Option<String> {
        let system_root = system_root_dir()?;
        let path = format!(r"{system_root}\System32\{name}");
        Path::new(&path).exists().then_some(path)
    }

    fn temp_cache(tag: &str) -> PathBuf {
        let temp =
            std::env::temp_dir().join(format!("sealighter_pdb_test_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        temp
    }

    #[test]
    fn resolves_symbol_at_fake_remote_base_with_prefetched_pdb() {
        let Some(ntdll) = system_image("ntdll.dll") else {
            return;
        };

        let temp = temp_cache("resolve");

        let backend = PdbFinderBackend::new(9999, Some(&temp)).expect("pdb backend init");
        let fake_base = 0x7FF9_ABCD_0000_u64;
        let size = pe_size_of_image(Path::new(&ntdll)).unwrap_or(2 * 1024 * 1024);

        backend
            .register_remote_module(&ntdll, fake_base, size, 0)
            .expect("ntdll registration should succeed");
        backend
            .prefetch_all_pdbs(Duration::from_secs(120))
            .expect("prefetch should succeed");

        let mut saw_symbol = false;
        for offset in (0x1000_u64..0x200_000).step_by(0x1000) {
            if !backend.resolve(fake_base.saturating_add(offset)).is_empty() {
                saw_symbol = true;
                break;
            }
        }

        let _ = std::fs::remove_dir_all(&temp);
        assert!(
            saw_symbol,
            "expected PDB reverse lookup to resolve an ntdll offset at a fake remote base"
        );
    }

    #[test]
    fn table_lookup_matches_symbol_finder_and_loads_lazily() {
        let Some(ntdll) = system_image("ntdll.dll") else {
            return;
        };
        let temp = temp_cache("parity");
        let backend = PdbFinderBackend::new(9999, Some(&temp)).expect("pdb backend init");
        let base = 0x7FF9_ABCD_0000_u64;
        let size = pe_size_of_image(Path::new(&ntdll)).unwrap_or(2 * 1024 * 1024);
        backend
            .register_remote_module(&ntdll, base, size, 0)
            .expect("ntdll registration");

        let module = backend
            .find_containing_module(base + 0x1000)
            .expect("registered module");
        // Registration never reads the PDB.
        assert!(matches!(
            *module.symbols.lock(),
            TableState::Pending { retry_at: None }
        ));

        backend
            .prefetch_all_pdbs(Duration::from_secs(120))
            .expect("prefetch");
        if !module.pdb_path.exists() {
            // No network access: nothing to compare.
            let _ = std::fs::remove_dir_all(&temp);
            return;
        }

        let mut compared = 0;
        for offset in (0x1000_u64..0x20_0000).step_by(0x7777) {
            let expected = symbol_finder::resolve_rva(
                &module.pdb_path,
                offset as u32,
                Some(&module.module_prefix),
            )
            .expect("reference lookup")
            .unwrap_or_default();
            assert_eq!(
                backend.resolve(base + offset),
                expected,
                "offset {offset:#x}"
            );
            compared += 1;
        }
        assert!(compared > 20);
        assert!(matches!(*module.symbols.lock(), TableState::Ready(_)));
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn remote_module_lifecycle_uses_event_size_and_tracks_unload_and_reuse() {
        let (Some(ntdll), Some(kernel32)) =
            (system_image("ntdll.dll"), system_image("kernel32.dll"))
        else {
            return;
        };
        let backend =
            PdbFinderBackend::new(9999, Some(&temp_cache("lifecycle"))).expect("pdb backend init");

        let base = 0x7FF9_0000_0000_u64;
        let ntdll_size = 0x20_0000_u32;
        let find = |address: u64| backend.find_containing_module(address);

        // Registered range comes from the event size, not from the file length.
        let change = backend
            .register_remote_module(&ntdll, base, ntdll_size, 10)
            .expect("ntdll registration");
        assert!(change.added);
        assert!(change.stale_ranges.is_empty());
        assert!(find(base - 1).is_none());
        assert!(find(base).is_some());
        assert!(find(base + u64::from(ntdll_size) - 1).is_some());
        assert!(find(base + u64::from(ntdll_size)).is_none());

        // The same image announced again (rundown + load) is not a change.
        let again = backend
            .register_remote_module(&ntdll, base, ntdll_size, 11)
            .expect("duplicate registration");
        assert!(!again.added);
        assert!(again.stale_ranges.is_empty());

        // A different image mapped over it (address reuse after unload) replaces it.
        let reused_base = base + 0x1000;
        let change = backend
            .register_remote_module(&kernel32, reused_base, 0x10_0000, 20)
            .expect("kernel32 registration");
        assert!(change.added);
        assert_eq!(
            change.stale_ranges,
            vec![(base, base + u64::from(ntdll_size))]
        );
        assert!(find(base).is_none());
        let hit = find(reused_base + 1).expect("kernel32 mapped");
        assert!(hit.path.to_ascii_lowercase().ends_with("kernel32.dll"));

        // Unload only matches the exact base.
        assert!(backend.unregister_remote_module(base).is_empty());
        assert_eq!(
            backend.unregister_remote_module(reused_base),
            vec![(reused_base, reused_base + 0x10_0000)]
        );
        assert!(find(reused_base + 1).is_none());

        // Modules announced before a new process with the same PID started are dropped.
        backend
            .register_remote_module(&ntdll, base, ntdll_size, 5)
            .expect("ntdll registration");
        let second_base = base + 0x4000_0000;
        backend
            .register_remote_module(&kernel32, second_base, 0x10_0000, 15)
            .expect("kernel32 registration");
        let removed = backend.remove_modules_loaded_before(10);
        assert_eq!(removed, vec![(base, base + u64::from(ntdll_size))]);
        assert!(find(base).is_none());
        assert!(find(second_base).is_some());
    }
}
