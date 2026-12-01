/// Sealighter filter/predicate system.
///
/// In the original C++ Sealighter, filtering is done via KrabsETW's predicate
/// system which evaluates predicates on raw EVENT_RECORD before JSON
/// conversion. In our Rust implementation, we evaluate filters on the parsed
/// JSON event after conversion. This is slightly less performant but
/// dramatically simpler and still much faster than Yara-on-JSON approaches.
///
/// The original architecture with ferrisetw doesn't expose raw EVENT_RECORD
/// fields like opcode or version through a predicate callback mechanism --
/// instead we do all filtering post-parse using the JSON event structure.
use serde_json::Value;
#[cfg(windows)]
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
#[cfg(windows)]
use std::sync::{Mutex, OnceLock};

use crate::config::FilterConfig;
use crate::config::FilterPredicates;
use crate::util;

/// A boxed predicate that evaluates a JSON event.
pub type PredicateBox = Box<dyn Fn(&Value) -> bool + Send + Sync>;

#[derive(Clone, Copy)]
enum ProcessTextMatchMode {
    Contains,
    Exact,
}

/// A moment on the ETW clock: unix nanoseconds of an event's header timestamp
/// ([`crate::qpc_clock::event_stamp`]).
///
/// The stamp of a process generation (one owner of a PID) is the timestamp of its start
/// event. The kernel logs the user-mode Kernel-Process start event, the kernel `process`
/// class start event and the handled event of one create at the same moment on one clock,
/// so they agree within [`GENERATION_TOLERANCE_NS`]; two owners of the same PID are at
/// least a process lifetime apart. Neither feeder source carries a field that identifies
/// the generation in both (the kernel class has `UniqueProcessKey`, Kernel-Process has
/// `ProcessSequenceNumber`/`CreateTime`), so the timestamp is the common key.
type Stamp = i64;

/// Stamps closer than this belong to the same generation.
#[cfg_attr(not(windows), allow(dead_code))]
const GENERATION_TOLERANCE_NS: i64 = 20_000_000;

/// Generations kept per PID, oldest dropped first. A PID is reused within seconds under a
/// spawn loop, while handlers may lag by a few seconds behind the feeder sessions.
#[cfg_attr(not(windows), allow(dead_code))]
const MAX_GENERATIONS: usize = 8;

/// A live process created more than this after an event cannot be the event's process.
#[cfg_attr(not(windows), allow(dead_code))]
const LIVE_SLACK_NS: i64 = 200_000_000;

#[derive(Default, Clone)]
struct ProcessCacheEntry {
    image_name: Option<String>,
    command_line: Option<String>,
    /// Stamp of the generation this entry describes; `None` for entries created lazily by
    /// live lookups or by a rundown, which count as older than every stamped generation.
    generation: Option<Stamp>,
    /// A Start registration (user-mode or kernel session) created or merged into this entry.
    started: bool,
    /// Created by a Rundown (process already running when the caches started): its command
    /// line, if empty, will never be delivered, so lookups do not wait for the feeder.
    from_rundown: bool,
}

/// The generations of one PID, oldest first (unstamped entries first, then by stamp).
type History = Vec<ProcessCacheEntry>;

#[cfg(windows)]
static PROCESS_CACHE: OnceLock<Mutex<HashMap<u64, History>>> = OnceLock::new();

#[cfg(windows)]
fn process_cache() -> &'static Mutex<HashMap<u64, History>> {
    PROCESS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(windows)]
thread_local! {
    static CURRENT_EVENT_STAMP: std::cell::Cell<Option<Stamp>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(windows)]
fn current_event_stamp() -> Option<Stamp> {
    CURRENT_EVENT_STAMP.with(std::cell::Cell::get)
}

/// While alive, identity lookups on this thread resolve the process that owned the PID when
/// the event with this stamp was logged, not the newest owner: a handler that lags behind the
/// feeder sessions must not read the identity of a later process that reused the PID.
/// `None` (no stamp) resolves the newest owner.
#[cfg(windows)]
pub struct EventStampScope {
    previous: Option<Stamp>,
}

#[cfg(windows)]
impl EventStampScope {
    pub fn enter(stamp: Option<i64>) -> Self {
        Self {
            previous: CURRENT_EVENT_STAMP.with(|current| current.replace(stamp)),
        }
    }
}

#[cfg(windows)]
impl Drop for EventStampScope {
    fn drop(&mut self) {
        CURRENT_EVENT_STAMP.with(|current| current.set(self.previous));
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn same_generation(a: Stamp, b: Stamp) -> bool {
    a.abs_diff(b) <= GENERATION_TOLERANCE_NS as u64
}

/// Entry describing the process that owned the PID at `at`: the newest generation that
/// started no later than `at` (unstamped entries always qualify). `None` for `at`: the newest
/// entry. Reads never create entries.
#[cfg_attr(not(windows), allow(dead_code))]
fn index_at(history: &[ProcessCacheEntry], at: Option<Stamp>) -> Option<usize> {
    match at {
        None => history.len().checked_sub(1),
        Some(at) => history.iter().rposition(|entry| {
            entry
                .generation
                .is_none_or(|g| g <= at + GENERATION_TOLERANCE_NS)
        }),
    }
}

/// Insert an empty entry of `generation` at its sorted place and return its index; `None`
/// when the history is full and the entry is older than everything kept.
#[cfg_attr(not(windows), allow(dead_code))]
fn insert_entry(history: &mut History, generation: Option<Stamp>) -> Option<usize> {
    let at = match generation {
        None => 0,
        Some(stamp) => history.partition_point(|e| e.generation.is_none_or(|g| g < stamp)),
    };
    history.insert(
        at,
        ProcessCacheEntry {
            generation,
            ..ProcessCacheEntry::default()
        },
    );
    if history.len() > MAX_GENERATIONS {
        history.remove(0);
        return at.checked_sub(1);
    }
    Some(at)
}

/// Update the entry for the current event's generation (created unstamped if none qualifies).
#[cfg(windows)]
fn update_cache_entry<F>(pid: u64, update: F)
where
    F: FnOnce(&mut ProcessCacheEntry),
{
    if let Ok(mut cache) = process_cache().lock() {
        let history = cache.entry(pid).or_default();
        let index =
            index_at(history, current_event_stamp()).or_else(|| insert_entry(history, None));
        if let Some(index) = index {
            update(&mut history[index]);
        }
    }
}

/// Whether a value read from the live process `pid` may be cached in the entry of the
/// current event's generation: not when the live process was created after that generation,
/// since it is then a later owner of the PID (whose own entry a feeder session delivers).
#[cfg(windows)]
fn live_value_belongs_to_cached_generation(pid: u64) -> bool {
    let Some(created) = live_process_created(pid as u32) else {
        return true;
    };
    let Ok(cache) = process_cache().lock() else {
        return true;
    };
    cache
        .get(&pid)
        .and_then(|history| index_at(history, current_event_stamp()).map(|i| &history[i]))
        .and_then(|entry| entry.generation)
        .is_none_or(|generation| created <= generation + LIVE_SLACK_NS)
}

/// Add/refresh a PID->process-name mapping used by process_name_* filters.
///
/// The name is stored as a DOS path (`C:\Windows\...`): ETW reports image names as NT device
/// paths (`\Device\HarddiskVolumeN\...`), which are converted so that configured DOS paths match.
#[cfg(windows)]
pub fn cache_process_name(pid: u64, name: &str) {
    let normalized = normalize_image_path(name, dos_device_map());
    update_cache_entry(pid, |entry| {
        entry.image_name = Some(normalized);
    });
}

/// Convert an NT/Win32-namespace image path to a DOS path using `devices`
/// (`(nt_device_name, "C:")` pairs, e.g. `(r"\Device\HarddiskVolume3", "C:")`).
///
/// Handles `\Device\...` (case-insensitive, matched on a path-component boundary so
/// `HarddiskVolume1` never matches `HarddiskVolume10`), `\??\C:\...`, `\\?\C:\...` and
/// `\\?\UNC\...`. Anything else, including unmapped devices, is returned unchanged.
#[cfg_attr(not(windows), allow(dead_code))]
fn normalize_image_path(path: &str, devices: &[(String, String)]) -> String {
    let path = path.trim();
    for prefix in [r"\??\", r"\\?\"] {
        if let Some(head) = path.get(..prefix.len()) {
            if head == prefix {
                let rest = &path[prefix.len()..];
                if let Some(unc) = rest
                    .get(..4)
                    .filter(|head| head.eq_ignore_ascii_case(r"UNC\"))
                {
                    return format!(r"\\{}", &rest[unc.len()..]);
                }
                return rest.to_string();
            }
        }
    }

    const DEVICE_PREFIX: &str = r"\Device\";
    let is_device_path = path
        .get(..DEVICE_PREFIX.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(DEVICE_PREFIX));
    if is_device_path {
        for (device, drive) in devices {
            let Some(head) = path.get(..device.len()) else {
                continue;
            };
            if !head.eq_ignore_ascii_case(device) {
                continue;
            }
            let rest = &path[device.len()..];
            if rest.is_empty() || rest.starts_with('\\') {
                return format!("{drive}{rest}");
            }
        }
    }
    path.to_string()
}

/// NT device name -> drive letter map (`\Device\HarddiskVolume3` -> `C:`), built once.
#[cfg(windows)]
fn dos_device_map() -> &'static [(String, String)] {
    static MAP: std::sync::LazyLock<Vec<(String, String)>> =
        std::sync::LazyLock::new(build_dos_device_map);
    &MAP
}

#[cfg(windows)]
fn build_dos_device_map() -> Vec<(String, String)> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetLogicalDriveStringsW, QueryDosDeviceW};

    let mut drives_buf = [0u16; 512];
    let drives_len = unsafe { GetLogicalDriveStringsW(Some(&mut drives_buf[..])) } as usize;
    if drives_len == 0 || drives_len > drives_buf.len() {
        return Vec::new();
    }

    let mut map = Vec::new();
    for root in drives_buf[..drives_len]
        .split(|&c| c == 0)
        .filter(|root| !root.is_empty())
    {
        // "C:\" -> "C:"
        let drive = String::from_utf16_lossy(root)
            .trim_end_matches('\\')
            .to_string();
        let drive_wide: Vec<u16> = drive.encode_utf16().chain([0]).collect();
        let mut target = [0u16; 1024];
        let len = unsafe { QueryDosDeviceW(PCWSTR(drive_wide.as_ptr()), Some(&mut target[..])) };
        if len == 0 {
            continue;
        }
        // The result is a REG_MULTI_SZ; the first string is the current mapping.
        let first = target[..(len as usize).min(target.len())]
            .split(|&c| c == 0)
            .next()
            .unwrap_or(&[]);
        let device = String::from_utf16_lossy(first);
        // Skip `subst`/network mappings (`\??\...`, `\Device\Mup\...`-style redirections).
        if device.starts_with(r"\Device\") {
            map.push((device, drive));
        }
    }
    map
}

#[cfg(not(windows))]
pub fn cache_process_name(_pid: u64, _name: &str) {}

/// Add/refresh a PID->command-line mapping used by command_line_* filters.
#[cfg(windows)]
pub fn cache_process_command_line(pid: u64, command_line: &str) {
    update_cache_entry(pid, |entry| {
        entry.command_line = Some(command_line.to_string());
    });
}

#[cfg(not(windows))]
pub fn cache_process_command_line(_pid: u64, _command_line: &str) {}

fn looks_like_full_image_path(name: &str) -> bool {
    name.contains('\\') || name.contains('/')
}

/// Process start/rundown event (user-mode Kernel-Process or kernel `process` class) that
/// feeds the process cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessEvent {
    /// Start (Kernel-Process event 1, kernel `process` opcode 1): the entry of the event's
    /// generation is created or, if it exists (the other session delivered it), merged into.
    /// A newer generation never touches an older one's entry and vice versa.
    Start,
    /// Rundown (Kernel-Process event 15, kernel `process` opcode 3 DCStart): only fills
    /// fields that are still empty.
    Rundown,
}

impl ProcessEvent {
    /// Map a Kernel-Process event id; `None` for ids the cache does not consume.
    pub fn from_event_id(event_id: u16) -> Option<Self> {
        match event_id {
            1 => Some(Self::Start),
            15 => Some(Self::Rundown),
            _ => None,
        }
    }

    /// Map an opcode of the kernel `process` class (1 Start, 3 DCStart); `None` for the
    /// opcodes the cache ignores (2 End, 4 DCEnd, 11, ...).
    pub fn from_kernel_process_opcode(opcode: u8) -> Option<Self> {
        match opcode {
            1 => Some(Self::Start),
            3 => Some(Self::Rundown),
            _ => None,
        }
    }
}

/// Fill `slot` with `new` if empty; a full path replaces a bare file name, but a bare file
/// name never replaces anything and an existing full path is never replaced.
#[cfg_attr(not(windows), allow(dead_code))]
fn merge_image_name(slot: &mut Option<String>, new: String) {
    match slot.as_mut() {
        None => *slot = Some(new),
        Some(old) => {
            if !looks_like_full_image_path(old.as_str()) && looks_like_full_image_path(&new) {
                *old = new;
            }
        }
    }
}

/// Entry a Start of generation `stamp` applies to: the one of the same generation (merge),
/// else a new one at the sorted place (a newer generation replaces the newest, an older one
/// is kept below it). Without a stamp the newest started entry is merged into; any other
/// newest entry (lazy or rundown) is replaced.
#[cfg_attr(not(windows), allow(dead_code))]
fn start_entry_index(history: &mut History, stamp: Option<Stamp>) -> Option<usize> {
    match stamp {
        Some(stamp) => history
            .iter()
            .position(|e| e.generation.is_some_and(|g| same_generation(g, stamp)))
            .or_else(|| insert_entry(history, Some(stamp))),
        None => {
            let len = history.len();
            match history.last_mut() {
                Some(last) if last.started => Some(len - 1),
                Some(last) => {
                    *last = ProcessCacheEntry::default();
                    Some(len - 1)
                }
                None => insert_entry(history, None),
            }
        }
    }
}

/// Entry a Rundown (a process alive at `stamp`) applies to: the newest generation started no
/// later than `stamp`, so a rundown delivered late never lands on a newer owner of the PID.
#[cfg_attr(not(windows), allow(dead_code))]
fn rundown_entry_index(history: &mut History, stamp: Option<Stamp>) -> Option<usize> {
    index_at(history, stamp).or_else(|| insert_entry(history, None))
}

/// Apply one registration to the history of a PID (`image` is already normalized/resolved).
///
/// - `Start` merges into the entry of the same generation (stamps within
///   [`GENERATION_TOLERANCE_NS`]) or opens a new generation (image name via
///   [`merge_image_name`], command line overwritten when provided). No arrival time is
///   involved: whichever session delivers first, and however late, the data lands on the
///   generation its event belongs to.
/// - `Rundown` only fills fields that are still `None` (plus the bare-to-full image upgrade)
///   of the generation that was running at the event's time.
#[cfg_attr(not(windows), allow(dead_code))]
fn apply_process_registration(
    history: &mut History,
    event: ProcessEvent,
    image: Option<String>,
    command_line: Option<String>,
    stamp: Option<Stamp>,
) {
    let index = match event {
        ProcessEvent::Start => start_entry_index(history, stamp),
        ProcessEvent::Rundown => rundown_entry_index(history, stamp),
    };
    let Some(index) = index else {
        return;
    };
    let entry = &mut history[index];
    match event {
        ProcessEvent::Start => {
            entry.started = true;
            entry.from_rundown = false;
            if let Some(line) = command_line {
                entry.command_line = Some(line);
            }
        }
        ProcessEvent::Rundown => {
            if !entry.started {
                entry.from_rundown = true;
            }
            if entry.command_line.is_none() {
                entry.command_line = command_line;
            }
        }
    }
    if let Some(image) = image {
        merge_image_name(&mut entry.image_name, image);
    }
}

/// Register a PID in the process cache from a process-start/rundown ETW event, from either
/// the user-mode Kernel-Process provider (full NT image path, no command line on current
/// builds) or the kernel `process` class (bare `ImageFileName`, real command line).
///
/// `stamp` is the event's own timestamp ([`crate::qpc_clock::event_stamp`]) and identifies
/// the process generation: a `Start` of a newer generation opens a new entry (a reused PID
/// never inherits the previous process's name or command line), a `Start` of the same
/// generation merges the two sessions' events, whatever the order or delay between them;
/// `Rundown` only fills empty fields of the generation running at that time. A bare file name
/// is resolved to a full path by a live lookup when that process is still alive and is stored
/// as is otherwise (better than nothing; it never replaces a full path). The command line is
/// otherwise filled lazily by a live lookup.
#[cfg(windows)]
pub fn register_process_from_etw(
    event: ProcessEvent,
    pid: u64,
    etw_image_name: Option<&str>,
    etw_command_line: Option<&str>,
    stamp: Option<i64>,
) {
    if pid == 0 || pid == INVALID_ETW_ID {
        return;
    }

    let image = etw_image_name.filter(|name| !name.is_empty()).map(|name| {
        if looks_like_full_image_path(name) {
            normalize_image_path(name, dos_device_map())
        } else if let Some(live) = query_live_process_image_name(pid as u32, stamp) {
            normalize_image_path(&live, dos_device_map())
        } else {
            name.to_string()
        }
    });
    let command_line = etw_command_line
        .filter(|line| !line.is_empty())
        .map(str::to_string);
    if let Ok(mut cache) = process_cache().lock() {
        apply_process_registration(
            cache.entry(pid).or_default(),
            event,
            image,
            command_line,
            stamp,
        );
    }
    crate::identity_wait::notify_registration();
}

#[cfg(not(windows))]
pub fn register_process_from_etw(
    _event: ProcessEvent,
    _pid: u64,
    _etw_image_name: Option<&str>,
    _etw_command_line: Option<&str>,
    _stamp: Option<i64>,
) {
}

/// A process-start event (user-mode Kernel-Process event 1) was handled by a trace: its
/// generation of `pid` exists. Applies the `Start` semantics of [`register_process_from_etw`]
/// with the handled event's own `stamp`: a generation no feeder delivered yet gets an empty
/// entry (so whatever the cache holds for the PID, the previous owner's data, is never read
/// for this process), the generation a feeder already delivered is merged into and keeps its
/// data, and a generation older than the newest one (the handler lags behind the feeders)
/// only fills its own place in the history. `image_name` is the event's own `ImageName`.
///
/// The command line is not in the event: lookups find none, fall to the live query and then
/// to the bounded wait for the feeder sessions ([`identity_wait`]), whose earlier timeout for
/// this PID (if any) no longer applies to the new process.
#[cfg(windows)]
pub fn note_process_start(pid: u64, image_name: Option<&str>, stamp: Option<i64>) {
    if pid == 0 || pid == INVALID_ETW_ID {
        return;
    }
    crate::identity_wait::forget_timeout(pid);
    register_process_from_etw(ProcessEvent::Start, pid, image_name, None, stamp);
}

#[cfg(not(windows))]
pub fn note_process_start(_pid: u64, _image_name: Option<&str>, _stamp: Option<i64>) {}

/// Look up a process name by PID: of the generation that owned the PID at the time of the
/// event being handled ([`EventStampScope`]), else of the newest one.
#[cfg(windows)]
pub fn lookup_process_name(pid: u64) -> Option<String> {
    if pid == 0 || pid == INVALID_ETW_ID {
        return None;
    }
    if let Some(cached) = get_cached_process_name(pid) {
        return Some(cached);
    }
    if let Some(live) = query_live_process_image_name(pid as u32, current_event_stamp()) {
        if live_value_belongs_to_cached_generation(pid) {
            cache_process_name(pid, &live);
        }
        return Some(live);
    }
    wait_for_feeder_registration(pid, false, get_cached_process_name)
}

/// Look up a process command line by PID, same generation rule as [`lookup_process_name`].
#[cfg(windows)]
pub fn lookup_process_command_line(pid: u64) -> Option<String> {
    if pid == 0 || pid == INVALID_ETW_ID {
        return None;
    }
    if let Some(cached) = get_cached_process_command_line(pid) {
        return Some(cached);
    }
    if let Some(live) = query_live_process_command_line(pid as u32, current_event_stamp()) {
        if live_value_belongs_to_cached_generation(pid) {
            cache_process_command_line(pid, &live);
        }
        return Some(live);
    }
    wait_for_feeder_registration(pid, true, get_cached_process_command_line)
}

/// Creation time of the live process behind `handle`, as a [`Stamp`].
#[cfg(windows)]
fn process_creation_stamp(handle: windows::Win32::Foundation::HANDLE) -> Option<Stamp> {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::GetProcessTimes;

    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: `handle` is an open process handle; the four out-pointers are valid.
    unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) }.ok()?;
    let ticks = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    let unix_nanos = i128::from(ticks) * 100 - 11_644_473_600i128 * 1_000_000_000;
    Stamp::try_from(unix_nanos).ok()
}

/// Whether the live process behind `handle` was created clearly after `limit`: it is then a
/// later owner of the PID than the event the lookup is for.
#[cfg(windows)]
fn process_created_after(handle: windows::Win32::Foundation::HANDLE, limit: Stamp) -> bool {
    process_creation_stamp(handle).is_some_and(|created| created > limit + LIVE_SLACK_NS)
}

/// Creation time of the live process `pid`; `None` if it cannot be opened.
#[cfg(windows)]
fn live_process_created(pid: u32) -> Option<Stamp> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    // SAFETY: the handle is opened and closed here.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let created = process_creation_stamp(handle);
        let _ = CloseHandle(handle);
        created
    }
}

/// Read a configured property as a PID, if present.
pub fn property_pid_from_event(event: &Value, pid_property: Option<&str>) -> Option<u64> {
    let prop_name = pid_property?;
    event
        .get("properties")
        .and_then(|props| props.get(prop_name))
        .and_then(value_to_u64)
}

/// Resolve the effective identity PID property from command-line or process-name config.
pub fn identity_property_pid_from_event(
    event: &Value,
    command_line_pid_property: Option<&str>,
    process_name_pid_property: Option<&str>,
) -> Option<u64> {
    property_pid_from_event(event, command_line_pid_property)
        .or_else(|| property_pid_from_event(event, process_name_pid_property))
}

#[cfg(windows)]
fn query_live_process_image_name(pid: u32, not_after: Option<Stamp>) -> Option<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::ProcessStatus::GetProcessImageFileNameA;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        if not_after.is_some_and(|limit| process_created_after(handle, limit)) {
            let _ = CloseHandle(handle);
            return None;
        }

        let mut win32_buf = [0u16; 1024];
        let mut win32_len = win32_buf.len() as u32;
        if QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(win32_buf.as_mut_ptr()),
            &mut win32_len,
        )
        .is_ok()
            && win32_len > 0
        {
            let _ = CloseHandle(handle);
            return Some(String::from_utf16_lossy(&win32_buf[..win32_len as usize]));
        }

        let mut device_buf = [0u8; 1024];
        let device_len = GetProcessImageFileNameA(handle, &mut device_buf);
        let _ = CloseHandle(handle);
        if device_len > 0 {
            return std::str::from_utf8(&device_buf[..device_len as usize])
                .ok()
                .map(str::to_string);
        }
    }

    None
}

/// Header of the buffer filled by `NtQueryInformationProcess(ProcessCommandLineInformation)`:
/// a UNICODE_STRING whose `buffer` points just after the struct inside the same buffer.
#[cfg(any(windows, test))]
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

/// Read the command line out of a filled process-command-line buffer.
///
/// `bytes` must be u16-aligned (callers use u64-backed storage) and `returned` is the number
/// of valid bytes reported by the kernel. The string data is read from the offset right after
/// the `UnicodeString` header (the kernel-written pointer is not trusted).
#[cfg(any(windows, test))]
fn read_command_line_buffer(bytes: &[u8], returned: usize) -> Option<String> {
    use std::mem::size_of;

    let header = size_of::<UnicodeString>();
    if returned <= header || bytes.len() < header {
        return None;
    }
    // SAFETY: `bytes` holds at least `header` bytes and the caller guarantees alignment.
    let length = unsafe { (*(bytes.as_ptr().cast::<UnicodeString>())).length } as usize;
    if length == 0 {
        return Some(String::new());
    }
    if bytes.len() < header + length {
        return None;
    }
    // SAFETY: header + length <= bytes.len(); header is a multiple of 2 and the base is
    // u16-aligned, so the slice start is aligned.
    let wide =
        unsafe { std::slice::from_raw_parts(bytes.as_ptr().add(header).cast::<u16>(), length / 2) };
    Some(String::from_utf16_lossy(wide))
}

#[cfg(windows)]
fn query_live_process_command_line(pid: u32, not_after: Option<Stamp>) -> Option<String> {
    use windows::Win32::Foundation::{CloseHandle, NTSTATUS};
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process_handle: windows::Win32::Foundation::HANDLE,
            process_information_class: u32,
            process_information: *mut core::ffi::c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> NTSTATUS;
    }

    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
    const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;
    const MAX_BUFFER_BYTES: usize = 1024 * 1024;

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        if not_after.is_some_and(|limit| process_created_after(handle, limit)) {
            let _ = CloseHandle(handle);
            return None;
        }

        // u64-backed storage keeps the UNICODE_STRING header (and the u16 data) aligned.
        let mut buffer = vec![0u64; 4096 / 8];
        let mut result = None;
        for _ in 0..2 {
            let mut return_length = 0u32;
            let status = NtQueryInformationProcess(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
                &mut return_length,
            );

            if matches!(
                status.0,
                STATUS_BUFFER_OVERFLOW | STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_TOO_SMALL
            ) {
                let needed = return_length as usize;
                if needed <= buffer.len() * 8 || needed > MAX_BUFFER_BYTES {
                    break;
                }
                buffer = vec![0u64; needed.div_ceil(8)];
                continue;
            }
            if status.is_err() {
                break;
            }

            let bytes = std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), buffer.len() * 8);
            result = read_command_line_buffer(bytes, return_length as usize);
            break;
        }
        let _ = CloseHandle(handle);
        result
    }
}

#[cfg(not(windows))]
pub fn lookup_process_name(_pid: u64) -> Option<String> {
    None
}

#[cfg(not(windows))]
pub fn lookup_process_command_line(_pid: u64) -> Option<String> {
    None
}

/// Ensure the PID cache has entries for `pid`, querying live once if needed.
#[cfg(windows)]
pub fn warm_process_identity_cache(pid: u64) {
    let _ = lookup_process_name(pid);
    let _ = lookup_process_command_line(pid);
}

#[cfg(not(windows))]
pub fn warm_process_identity_cache(_pid: u64) {}

/// Early (non process-identity) and deferred process-name / command-line filter halves.
pub struct SplitFilter {
    pub early: Option<PredicateBox>,
    pub process_name: Option<PredicateBox>,
    pub command_line: Option<PredicateBox>,
}

/// Build separate early and deferred identity filter halves from a FilterConfig.
pub fn build_split_filter(config: &FilterConfig) -> SplitFilter {
    SplitFilter {
        early: build_filter_half(config, FilterHalf::Early),
        process_name: build_filter_half(config, FilterHalf::ProcessName),
        command_line: build_filter_half(config, FilterHalf::ProcessCommandLine),
    }
}

#[cfg(test)]
fn combine_split_filter(split: SplitFilter) -> Option<PredicateBox> {
    let mut parts: Vec<PredicateBox> = Vec::new();
    if let Some(early) = split.early {
        parts.push(early);
    }
    if let Some(process_name) = split.process_name {
        parts.push(process_name);
    }
    if let Some(command_line) = split.command_line {
        parts.push(command_line);
    }

    match parts.len() {
        0 => None,
        1 => Some(parts.remove(0)),
        _ => Some(Box::new(move |event: &Value| -> bool {
            parts.iter().all(|p| p(event))
        })),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FilterHalf {
    Early,
    ProcessName,
    ProcessCommandLine,
}

fn build_filter_half(config: &FilterConfig, half: FilterHalf) -> Option<PredicateBox> {
    let mut top_predicates: Vec<PredicateBox> = Vec::new();

    if let Some(any_of) = &config.any_of {
        let preds = build_predicate_list(any_of, half);
        if !preds.is_empty() {
            top_predicates.push(Box::new(move |event: &Value| -> bool {
                preds.iter().any(|p| p(event))
            }));
        }
    }

    if let Some(all_of) = &config.all_of {
        let preds = build_predicate_list(all_of, half);
        if !preds.is_empty() {
            top_predicates.push(Box::new(move |event: &Value| -> bool {
                preds.iter().all(|p| p(event))
            }));
        }
    }

    if let Some(none_of) = &config.none_of {
        let preds = build_predicate_list(none_of, half);
        if !preds.is_empty() {
            top_predicates.push(Box::new(move |event: &Value| -> bool {
                !preds.iter().any(|p| p(event))
            }));
        }
    }

    if top_predicates.is_empty() {
        return None;
    }

    Some(Box::new(move |event: &Value| -> bool {
        top_predicates.iter().all(|p| p(event))
    }))
}

/// Returns true when `header.process_id` and `header.thread_id` are usable ETW IDs.
pub fn header_pid_valid_in_event(event: &Value) -> bool {
    let header = match event.get("header") {
        Some(h) => h,
        None => return false,
    };
    let pid = match header.get("process_id").and_then(value_to_u64) {
        Some(pid) => pid,
        None => return false,
    };
    let tid = header.get("thread_id").and_then(value_to_u64).unwrap_or(0);
    etw_ids_valid(pid, tid)
}

/// Extract the configured process-name PID property name from a filter config, if any.
pub fn process_name_pid_property_from_config(config: &FilterConfig) -> Option<String> {
    [
        config.any_of.as_ref(),
        config.all_of.as_ref(),
        config.none_of.as_ref(),
    ]
    .into_iter()
    .flatten()
    .find_map(|fp| fp.process_name_pid_property.clone())
}

/// Extract the configured command-line PID property name from a filter config, if any.
pub fn process_command_line_pid_property_from_config(config: &FilterConfig) -> Option<String> {
    [
        config.any_of.as_ref(),
        config.all_of.as_ref(),
        config.none_of.as_ref(),
    ]
    .into_iter()
    .flatten()
    .find_map(|fp| fp.process_command_line_pid_property.clone())
}

/// Property predicates that take `{ "name", "value", "type" }` objects (or arrays of them).
fn property_predicates(fp: &FilterPredicates) -> [(&'static str, &Option<Value>); 9] {
    [
        ("property_is", &fp.property_is),
        ("property_equals", &fp.property_equals),
        ("property_iequals", &fp.property_iequals),
        ("property_contains", &fp.property_contains),
        ("property_icontains", &fp.property_icontains),
        ("property_starts_with", &fp.property_starts_with),
        ("property_istarts_with", &fp.property_istarts_with),
        ("property_ends_with", &fp.property_ends_with),
        ("property_iends_with", &fp.property_iends_with),
    ]
}

/// Labels accepted (case-insensitively) in the `type` key of a property predicate: the
/// original's `TDH_INTYPE` names plus the labels this tool writes to `property_types`.
const PROPERTY_FILTER_TYPES: &[&str] = &[
    "STRING",
    "STRINGA",
    "STRINGW",
    "INT8",
    "UINT8",
    "INT16",
    "UINT16",
    "INT32",
    "UINT32",
    "INT64",
    "UINT64",
    "FLOAT",
    "DOUBLE",
    "BOOLEAN",
    "BINARY",
    "GUID",
    "FILETIME",
    "SYSTEMTIME",
    "SID",
    "WBEMSID",
    "POINTER",
    "OTHER",
];

/// The filter groups of a config with their names, in `any_of`, `all_of`, `none_of` order.
fn filter_groups(config: &FilterConfig) -> [(&'static str, &Option<FilterPredicates>); 3] {
    [
        ("any_of", &config.any_of),
        ("all_of", &config.all_of),
        ("none_of", &config.none_of),
    ]
}

/// True when no predicate is set in the group (the PID-property keys are not predicates).
fn predicates_are_empty(fp: &FilterPredicates) -> bool {
    fp.event_id_is.is_none()
        && fp.opcode_is.is_none()
        && fp.process_id_is.is_none()
        && fp.version_is.is_none()
        && property_predicates(fp).iter().all(|(_, v)| v.is_none())
        && fp.max_events_total.is_none()
        && fp.max_events_id.is_none()
        && fp.any_field_contains.is_none()
        && fp.process_name_contains.is_none()
        && fp.process_name_is.is_none()
        && fp.command_line_contains.is_none()
        && fp.command_line_is.is_none()
        && fp.activity_id_is.is_none()
}

/// Names of the groups that are present but contain no predicate. Such a group is ignored
/// (every event passes it).
pub fn empty_filter_groups(config: &FilterConfig) -> Vec<&'static str> {
    filter_groups(config)
        .into_iter()
        .filter_map(|(name, group)| match group {
            Some(fp) if predicates_are_empty(fp) => Some(name),
            _ => None,
        })
        .collect()
}

/// Check every property predicate of the filters: each entry must be an object with `name`,
/// `value` and `type`, `type` must be a known label, and string predicates need a string `value`.
/// The error names the trace, group, predicate and the problem.
pub fn validate_property_filters(trace_name: &str, config: &FilterConfig) -> Result<(), String> {
    for (group_name, group) in filter_groups(config) {
        let Some(fp) = group else { continue };
        for (predicate, val) in property_predicates(fp) {
            let Some(val) = val else { continue };
            let is_array = val.is_array();
            for (index, item) in normalize_to_array(val).iter().enumerate() {
                let location = if is_array {
                    format!("filters.{group_name}.{predicate}[{index}]")
                } else {
                    format!("filters.{group_name}.{predicate}")
                };
                let fail = |problem: &str| -> Result<(), String> {
                    Err(format!("trace '{trace_name}', {location}: {problem}"))
                };
                let Some(obj) = item.as_object() else {
                    return fail("expected an object with `name`, `value` and `type`");
                };
                match obj.get("name") {
                    None => return fail("missing `name`"),
                    Some(v) if !v.is_string() => return fail("`name` must be a string"),
                    _ => {}
                }
                match obj.get("value") {
                    None => return fail("missing `value`"),
                    Some(v) if predicate != "property_is" && !v.is_string() => {
                        return fail("`value` must be a string");
                    }
                    _ => {}
                }
                match obj.get("type") {
                    None => return fail("missing `type`"),
                    Some(Value::String(t))
                        if PROPERTY_FILTER_TYPES
                            .iter()
                            .any(|k| k.eq_ignore_ascii_case(t)) => {}
                    Some(other) => {
                        return fail(&format!(
                            "unsupported `type` {other} (use one of {})",
                            PROPERTY_FILTER_TYPES.join(", ")
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Startup check of one trace's filters: returns the config error for a bad property filter and
/// logs a warning for each empty group.
pub fn check_trace_filters(trace_name: &str, config: Option<&FilterConfig>) -> Result<(), String> {
    let Some(config) = config else { return Ok(()) };
    validate_property_filters(trace_name, config)?;
    for group in empty_filter_groups(config) {
        tracing::warn!(
            "filter group {group} of trace {trace_name} is empty and is ignored (the original Sealighter matches nothing here)"
        );
    }
    Ok(())
}

/// Build a list of predicates from FilterPredicates config.
fn build_predicate_list(fp: &FilterPredicates, half: FilterHalf) -> Vec<PredicateBox> {
    let mut preds: Vec<PredicateBox> = Vec::new();

    if half == FilterHalf::ProcessName {
        return build_process_name_predicates(fp);
    }

    if half == FilterHalf::ProcessCommandLine {
        return build_command_line_predicates(fp);
    }

    // event_id_is
    if let Some(val) = &fp.event_id_is {
        let ids = util::json_to_u64_vec(val);
        if !ids.is_empty() {
            preds.push(Box::new(move |event: &Value| -> bool {
                if let Some(eid) = event
                    .get("header")
                    .and_then(|h| h.get("event_id"))
                    .and_then(|v| v.as_u64())
                {
                    ids.contains(&eid)
                } else {
                    false
                }
            }));
        }
    }

    // opcode_is
    if let Some(val) = &fp.opcode_is {
        let opcodes = util::json_to_u64_vec(val);
        if !opcodes.is_empty() {
            preds.push(Box::new(move |event: &Value| -> bool {
                if let Some(op) = event
                    .get("header")
                    .and_then(|h| h.get("event_opcode"))
                    .and_then(|v| v.as_u64())
                {
                    opcodes.contains(&op)
                } else {
                    false
                }
            }));
        }
    }

    // process_id_is
    if let Some(val) = &fp.process_id_is {
        let pids = util::json_to_u64_vec(val);
        if !pids.is_empty() {
            preds.push(Box::new(move |event: &Value| -> bool {
                if let Some(pid) = event
                    .get("header")
                    .and_then(|h| h.get("process_id"))
                    .and_then(|v| v.as_u64())
                {
                    pids.contains(&pid)
                } else {
                    false
                }
            }));
        }
    }

    // version_is
    if let Some(val) = &fp.version_is {
        let versions = util::json_to_u64_vec(val);
        if !versions.is_empty() {
            preds.push(Box::new(move |event: &Value| -> bool {
                if let Some(ver) = event
                    .get("header")
                    .and_then(|h| h.get("event_version"))
                    .and_then(|v| v.as_u64())
                {
                    versions.contains(&ver)
                } else {
                    false
                }
            }));
        }
    }

    // property_is: typed exact match
    if let Some(val) = &fp.property_is {
        let items = normalize_to_array(val);
        for item in items {
            if let (Some(name), Some(value), Some(_type_str)) = (
                item.get("name").and_then(|v| v.as_str()),
                item.get("value"),
                item.get("type").and_then(|v| v.as_str()),
            ) {
                let name = name.to_string();
                let expected = value.clone();
                preds.push(Box::new(move |event: &Value| -> bool {
                    if let Some(props) = event.get("properties") {
                        if let Some(actual) = props.get(&name) {
                            return values_equal(actual, &expected);
                        }
                    }
                    false
                }));
            }
        }
    }

    // property_equals (case-sensitive string match)
    build_property_string_predicate(&fp.property_equals, &mut preds, |actual, expected| {
        actual == expected
    });

    // property_iequals (case-insensitive string match)
    build_property_string_predicate(&fp.property_iequals, &mut preds, |actual, expected| {
        util::iequals(actual, expected)
    });

    // property_contains
    build_property_string_predicate(&fp.property_contains, &mut preds, |actual, expected| {
        actual.contains(expected)
    });

    // property_icontains
    build_property_string_predicate(&fp.property_icontains, &mut preds, |actual, expected| {
        util::icontains(actual, expected)
    });

    // property_starts_with
    build_property_string_predicate(&fp.property_starts_with, &mut preds, |actual, expected| {
        actual.starts_with(expected)
    });

    // property_istarts_with
    build_property_string_predicate(&fp.property_istarts_with, &mut preds, |actual, expected| {
        util::istarts_with(actual, expected)
    });

    // property_ends_with
    build_property_string_predicate(&fp.property_ends_with, &mut preds, |actual, expected| {
        actual.ends_with(expected)
    });

    // property_iends_with
    build_property_string_predicate(&fp.property_iends_with, &mut preds, |actual, expected| {
        util::iends_with(actual, expected)
    });

    // max_events_total
    if let Some(max) = fp.max_events_total {
        let counter = Arc::new(AtomicU64::new(0));
        preds.push(Box::new(move |_event: &Value| -> bool {
            let count = counter.fetch_add(1, Ordering::Relaxed);
            count < max
        }));
    }

    // max_events_id: { "id_is": N, "max_events": M }
    if let Some(val) = &fp.max_events_id {
        let items = normalize_to_array(val);
        for item in items {
            if let (Some(id), Some(max)) = (
                item.get("id_is").and_then(|v| v.as_u64()),
                item.get("max_events").and_then(|v| v.as_u64()),
            ) {
                let counter = Arc::new(AtomicU64::new(0));
                preds.push(Box::new(move |event: &Value| -> bool {
                    if let Some(eid) = event
                        .get("header")
                        .and_then(|h| h.get("event_id"))
                        .and_then(|v| v.as_u64())
                    {
                        if eid == id {
                            let count = counter.fetch_add(1, Ordering::Relaxed);
                            return count < max;
                        }
                    }
                    false
                }));
            }
        }
    }

    // any_field_contains: search all property names and string values
    if let Some(val) = &fp.any_field_contains {
        let needles = util::json_to_string_vec(val);
        for needle in needles {
            let needle_lower = needle.to_lowercase();
            preds.push(Box::new(move |event: &Value| -> bool {
                if let Some(props) = event.get("properties").and_then(|v| v.as_object()) {
                    for (key, value) in props {
                        // Check property name
                        if key.to_lowercase().contains(&needle_lower) {
                            return true;
                        }
                        // Check string values
                        if let Some(s) = value.as_str() {
                            if s.to_lowercase().contains(&needle_lower) {
                                return true;
                            }
                        }
                    }
                }
                false
            }));
        }
    }

    // activity_id_is
    if let Some(val) = &fp.activity_id_is {
        let guids = util::json_to_string_vec(val);
        if !guids.is_empty() {
            let guid_strs: Vec<String> = guids.into_iter().map(|g| g.to_uppercase()).collect();
            preds.push(Box::new(move |event: &Value| -> bool {
                if let Some(aid) = event
                    .get("header")
                    .and_then(|h| h.get("activity_id"))
                    .and_then(|v| v.as_str())
                {
                    guid_strs.contains(&aid.to_uppercase())
                } else {
                    false
                }
            }));
        }
    }

    preds
}

fn build_process_name_predicates(fp: &FilterPredicates) -> Vec<PredicateBox> {
    let mut preds: Vec<PredicateBox> = Vec::new();
    let pid_property = fp.process_name_pid_property.clone();

    // Multiple names in process_name_contains / process_name_is are OR-ed
    // together into a single predicate so that ["a.exe", "b.exe"] means
    // "process name contains a.exe OR b.exe". Without this grouping each name
    // would become its own predicate and be AND-ed under all_of, requiring the
    // image path to contain every substring simultaneously.
    if let Some(val) = &fp.process_name_contains {
        let names = util::json_to_string_vec(val);
        if !names.is_empty() {
            let name_preds: Vec<PredicateBox> = names
                .iter()
                .map(|n| {
                    build_process_name_predicate(
                        n,
                        pid_property.clone(),
                        ProcessTextMatchMode::Contains,
                    )
                })
                .collect();
            preds.push(Box::new(move |event: &Value| -> bool {
                name_preds.iter().any(|p| p(event))
            }));
        }
    }

    if let Some(val) = &fp.process_name_is {
        let names = util::json_to_string_vec(val);
        if !names.is_empty() {
            let name_preds: Vec<PredicateBox> = names
                .iter()
                .map(|n| {
                    build_process_name_predicate(
                        n,
                        pid_property.clone(),
                        ProcessTextMatchMode::Exact,
                    )
                })
                .collect();
            preds.push(Box::new(move |event: &Value| -> bool {
                name_preds.iter().any(|p| p(event))
            }));
        }
    }

    preds
}

fn build_command_line_predicates(fp: &FilterPredicates) -> Vec<PredicateBox> {
    let mut preds: Vec<PredicateBox> = Vec::new();
    let cmdline_pid_property = fp.process_command_line_pid_property.clone();
    let name_pid_property = fp.process_name_pid_property.clone();

    if let Some(val) = &fp.command_line_contains {
        let needles = util::json_to_string_vec(val);
        if !needles.is_empty() {
            let cmdline_preds: Vec<PredicateBox> = needles
                .iter()
                .map(|needle| {
                    build_command_line_predicate(
                        needle,
                        cmdline_pid_property.clone(),
                        name_pid_property.clone(),
                        ProcessTextMatchMode::Contains,
                    )
                })
                .collect();
            preds.push(Box::new(move |event: &Value| -> bool {
                cmdline_preds.iter().any(|p| p(event))
            }));
        }
    }

    if let Some(val) = &fp.command_line_is {
        let needles = util::json_to_string_vec(val);
        if !needles.is_empty() {
            let cmdline_preds: Vec<PredicateBox> = needles
                .iter()
                .map(|needle| {
                    build_command_line_predicate(
                        needle,
                        cmdline_pid_property.clone(),
                        name_pid_property.clone(),
                        ProcessTextMatchMode::Exact,
                    )
                })
                .collect();
            preds.push(Box::new(move |event: &Value| -> bool {
                cmdline_preds.iter().any(|p| p(event))
            }));
        }
    }

    preds
}

/// Build a property string predicate (used by property_equals, property_contains, etc.)
fn build_property_string_predicate<F>(
    config_val: &Option<Value>,
    preds: &mut Vec<PredicateBox>,
    compare_fn: F,
) where
    F: Fn(&str, &str) -> bool + Send + Sync + Clone + 'static,
{
    if let Some(val) = config_val {
        let items = normalize_to_array(val);
        for item in items {
            if let (Some(name), Some(value), Some(_type_str)) = (
                item.get("name").and_then(|v| v.as_str()),
                item.get("value").and_then(|v| v.as_str()),
                item.get("type").and_then(|v| v.as_str()),
            ) {
                let name = name.to_string();
                let expected = value.to_string();
                let cmp = compare_fn.clone();
                preds.push(Box::new(move |event: &Value| -> bool {
                    if let Some(actual) = event
                        .get("properties")
                        .and_then(|p| p.get(&name))
                        .and_then(|v| v.as_str())
                    {
                        cmp(actual, &expected)
                    } else {
                        false
                    }
                }));
            }
        }
    }
}

/// Normalize a JSON value to an array.
fn normalize_to_array(val: &Value) -> Vec<Value> {
    match val {
        Value::Array(arr) => arr.clone(),
        other => vec![other.clone()],
    }
}

/// Compare two JSON values for equality, handling type coercion.
fn values_equal(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Number(a), Value::Number(b)) => {
            // Compare as f64 to handle int/float mismatch
            a.as_f64() == b.as_f64()
        }
        (Value::String(a), Value::String(b)) => a == b,
        (Value::Bool(a), Value::Bool(b)) => a == b,
        _ => actual == expected,
    }
}

/// Build a process_name predicate.
/// On Windows, this looks up the process image name using the PID from the event.
/// On non-Windows, it's a no-op that always returns false.
#[cfg(windows)]
fn build_process_name_predicate(
    name: &str,
    pid_property: Option<String>,
    mode: ProcessTextMatchMode,
) -> PredicateBox {
    // A configured NT device path (or `\??\` form) is matched as the equivalent DOS path.
    let name = normalize_image_path(name, dos_device_map());
    Box::new(move |event: &Value| -> bool {
        let Some(pid) = extract_pid_from_event(event, pid_property.as_deref()) else {
            return false;
        };
        let Some(image_name) = lookup_process_name(pid) else {
            tracing::trace!(
                pid,
                "process_name filter: name not resolved (cache miss and live lookup failed)"
            );
            return false;
        };
        match mode {
            ProcessTextMatchMode::Contains => util::icontains(&image_name, &name),
            ProcessTextMatchMode::Exact => util::iequals(&image_name, &name),
        }
    })
}

#[cfg(windows)]
fn build_command_line_predicate(
    needle: &str,
    cmdline_pid_property: Option<String>,
    name_pid_property: Option<String>,
    mode: ProcessTextMatchMode,
) -> PredicateBox {
    let needle = needle.to_string();
    Box::new(move |event: &Value| -> bool {
        let Some(pid) = extract_pid_for_command_line(
            event,
            cmdline_pid_property.as_deref(),
            name_pid_property.as_deref(),
        ) else {
            return false;
        };
        let Some(command_line) = lookup_process_command_line(pid) else {
            tracing::trace!(
                pid,
                "command_line filter: command line not resolved (cache miss and live lookup failed)"
            );
            return false;
        };
        match mode {
            ProcessTextMatchMode::Exact => util::iequals(&command_line, &needle),
            ProcessTextMatchMode::Contains => util::icontains(&command_line, &needle),
        }
    })
}

#[cfg(windows)]
fn read_cached<T>(pid: u64, read: impl FnOnce(&ProcessCacheEntry) -> Option<T>) -> Option<T> {
    let cache = process_cache().lock().ok()?;
    let history = cache.get(&pid)?;
    let index = index_at(history, current_event_stamp())?;
    read(&history[index])
}

#[cfg(windows)]
fn get_cached_process_name(pid: u64) -> Option<String> {
    read_cached(pid, |entry| entry.image_name.clone())
}

#[cfg(windows)]
fn get_cached_process_command_line(pid: u64) -> Option<String> {
    read_cached(pid, |entry| entry.command_line.clone())
}

/// Whether a feeder session may still register the current event's generation of `pid`: not
/// for a process that was already running when the caches started (a Rundown entry is
/// complete), otherwise yes.
#[cfg(windows)]
fn process_may_still_register(pid: u64) -> bool {
    let Ok(cache) = process_cache().lock() else {
        return true;
    };
    cache
        .get(&pid)
        .and_then(|history| index_at(history, current_event_stamp()).map(|i| &history[i]))
        .is_none_or(|entry| !entry.from_rundown)
}

/// Last resort of a lookup (cache empty, live query failed): wait up to
/// [`identity_wait::FEEDER_WAIT_MAX`] for the process cache feeder sessions to register
/// `pid` (see the `identity_wait` module). `needs_kernel`: the value is a command line,
/// which only the kernel cache session delivers.
#[cfg(windows)]
fn wait_for_feeder_registration(
    pid: u64,
    needs_kernel: bool,
    read: fn(u64) -> Option<String>,
) -> Option<String> {
    if !process_may_still_register(pid) {
        return None;
    }
    crate::identity_wait::wait_for_registration(pid, needs_kernel, || read(pid))
}

#[cfg(windows)]
pub fn extract_pid_for_command_line(
    event: &Value,
    cmdline_pid_property: Option<&str>,
    name_pid_property: Option<&str>,
) -> Option<u64> {
    if let Some(prop_name) = cmdline_pid_property {
        if let Some(value) = event
            .get("properties")
            .and_then(|props| props.get(prop_name))
            .and_then(value_to_u64)
        {
            return Some(value);
        }
    }
    extract_pid_from_event(event, name_pid_property)
}

#[cfg(windows)]
fn extract_pid_from_event(event: &Value, pid_property: Option<&str>) -> Option<u64> {
    if let Some(prop_name) = pid_property {
        if let Some(value) = event
            .get("properties")
            .and_then(|props| props.get(prop_name))
            .and_then(value_to_u64)
        {
            return Some(value);
        }
    }

    if let Some(header) = event.get("header") {
        if let Some(pid) = header.get("process_id").and_then(value_to_u64) {
            let tid = header.get("thread_id").and_then(value_to_u64).unwrap_or(0);
            if etw_ids_valid(pid, tid) {
                return Some(pid);
            }
        }

        if let Some(pid) = header.get("correlation_process_id").and_then(value_to_u64) {
            return Some(pid);
        }
    }

    None
}

#[cfg(windows)]
pub(crate) fn value_to_u64(value: &Value) -> Option<u64> {
    if let Some(v) = value.as_u64() {
        return Some(v);
    }
    if let Some(v) = value.as_i64() {
        return u64::try_from(v).ok();
    }
    if let Some(s) = value.as_str() {
        if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            return u64::from_str_radix(hex, 16).ok();
        }
        return s.parse::<u64>().ok();
    }
    None
}

#[cfg(not(windows))]
fn build_process_name_predicate(
    _name: &str,
    _pid_property: Option<String>,
    _mode: ProcessTextMatchMode,
) -> PredicateBox {
    Box::new(|_event: &Value| -> bool { false })
}

#[cfg(not(windows))]
fn build_command_line_predicate(
    _needle: &str,
    _cmdline_pid_property: Option<String>,
    _name_pid_property: Option<String>,
    _mode: ProcessTextMatchMode,
) -> PredicateBox {
    Box::new(|_event: &Value| -> bool { false })
}

const INVALID_ETW_ID: u64 = u32::MAX as u64;

fn etw_ids_valid(pid: u64, tid: u64) -> bool {
    pid != 0 && pid != INVALID_ETW_ID && tid != 0 && tid != INVALID_ETW_ID
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: Stamp = 1_700_000_000_000_000_000;

    /// Stamp `n` milliseconds after [`T0`].
    fn ms(n: i64) -> Stamp {
        T0 + n * 1_000_000
    }

    fn registration(
        history: &mut History,
        event: ProcessEvent,
        image: Option<&str>,
        command_line: Option<&str>,
        stamp: Option<Stamp>,
    ) {
        apply_process_registration(
            history,
            event,
            image.map(str::to_string),
            command_line.map(str::to_string),
            stamp,
        );
    }

    fn newest(history: &History) -> &ProcessCacheEntry {
        history.last().expect("history is not empty")
    }

    #[cfg(windows)]
    #[test]
    fn process_start_replaces_entry_for_reused_pid() {
        let pid = 0x7FFF_0001u64;
        cache_process_name(pid, r"C:\old\a.exe");
        cache_process_command_line(pid, "a.exe --old");
        register_process_from_etw(
            ProcessEvent::Start,
            pid,
            Some(r"C:\new\b.exe"),
            None,
            Some(ms(0)),
        );
        assert_eq!(
            get_cached_process_name(pid).as_deref(),
            Some(r"C:\new\b.exe")
        );
        assert_eq!(get_cached_process_command_line(pid), None);
    }

    #[cfg(windows)]
    #[test]
    fn process_rundown_fills_only_empty_fields() {
        let pid = 0x7FFF_0002u64;
        cache_process_name(pid, r"C:\old\a.exe");
        cache_process_command_line(pid, "a.exe --keep");
        register_process_from_etw(
            ProcessEvent::Rundown,
            pid,
            Some(r"C:\new\b.exe"),
            Some("b.exe --new"),
            None,
        );
        assert_eq!(
            get_cached_process_name(pid).as_deref(),
            Some(r"C:\old\a.exe")
        );
        assert_eq!(
            get_cached_process_command_line(pid).as_deref(),
            Some("a.exe --keep")
        );

        let empty_pid = 0x7FFF_0021u64;
        register_process_from_etw(
            ProcessEvent::Rundown,
            empty_pid,
            Some(r"C:\new\b.exe"),
            Some("b.exe --new"),
            None,
        );
        assert_eq!(
            get_cached_process_name(empty_pid).as_deref(),
            Some(r"C:\new\b.exe")
        );
        assert_eq!(
            get_cached_process_command_line(empty_pid).as_deref(),
            Some("b.exe --new")
        );
    }

    #[test]
    fn only_rundown_entries_are_marked_complete() {
        let mut rundown = History::new();
        registration(
            &mut rundown,
            ProcessEvent::Rundown,
            Some("a.exe"),
            None,
            Some(ms(0)),
        );
        assert!(newest(&rundown).from_rundown);

        let mut started = History::new();
        registration(
            &mut started,
            ProcessEvent::Start,
            Some("a.exe"),
            None,
            Some(ms(0)),
        );
        assert!(!newest(&started).from_rundown);
        registration(
            &mut started,
            ProcessEvent::Rundown,
            None,
            Some("a"),
            Some(ms(100)),
        );
        assert_eq!(started.len(), 1);
        assert!(
            !newest(&started).from_rundown,
            "a Start entry stays open for the feeder"
        );

        // a reused PID: the Start of the next generation has its own entry without the mark
        registration(
            &mut rundown,
            ProcessEvent::Start,
            Some("b.exe"),
            None,
            Some(ms(5000)),
        );
        assert_eq!(rundown.len(), 2);
        assert!(rundown[0].from_rundown);
        assert!(!newest(&rundown).from_rundown);
    }

    #[test]
    fn start_events_of_one_generation_merge_in_either_order() {
        // user-mode event (full path, no command line) and kernel event (bare name + command
        // line) of the same create carry timestamps a couple of milliseconds apart
        let user = (Some(r"C:\Windows\System32\cmd.exe"), None, Some(ms(2)));
        let kernel = (Some("cmd.exe"), Some("cmd /c exit 0"), Some(ms(0)));
        for order in [[user, kernel], [kernel, user]] {
            let mut history = History::new();
            for (image, command_line, stamp) in order {
                registration(
                    &mut history,
                    ProcessEvent::Start,
                    image,
                    command_line,
                    stamp,
                );
            }
            assert_eq!(history.len(), 1);
            assert_eq!(
                newest(&history).image_name.as_deref(),
                Some(r"C:\Windows\System32\cmd.exe")
            );
            assert_eq!(
                newest(&history).command_line.as_deref(),
                Some("cmd /c exit 0")
            );
        }
    }

    #[test]
    fn kernel_process_opcodes_map_to_start_and_rundown_only() {
        assert_eq!(
            ProcessEvent::from_kernel_process_opcode(1),
            Some(ProcessEvent::Start)
        );
        assert_eq!(
            ProcessEvent::from_kernel_process_opcode(3),
            Some(ProcessEvent::Rundown)
        );
        for ignored in [0u8, 2, 4, 11] {
            assert_eq!(ProcessEvent::from_kernel_process_opcode(ignored), None);
        }
    }

    #[test]
    fn newer_generation_replaces_the_previous_owner_whatever_the_gap() {
        let mut history = History::new();
        registration(
            &mut history,
            ProcessEvent::Start,
            Some(r"C:\old\a.exe"),
            Some("a.exe --old"),
            Some(ms(0)),
        );
        // 1.7 s later (a stale gap seen under a spawn loop): the previous owner's entry must
        // not be reused
        registration(
            &mut history,
            ProcessEvent::Start,
            Some("b.exe"),
            None,
            Some(ms(1700)),
        );
        assert_eq!(history.len(), 2);
        assert_eq!(newest(&history).image_name.as_deref(), Some("b.exe"));
        assert_eq!(newest(&history).command_line, None);
        assert_eq!(history[0].command_line.as_deref(), Some("a.exe --old"));
    }

    #[test]
    fn older_generation_never_touches_the_newest() {
        let mut history = History::new();
        registration(
            &mut history,
            ProcessEvent::Start,
            Some("b.exe"),
            Some("b --new"),
            Some(ms(1700)),
        );
        // a registration of the previous owner delivered late
        registration(
            &mut history,
            ProcessEvent::Start,
            Some("a.exe"),
            Some("a --old"),
            Some(ms(0)),
        );
        assert_eq!(history.len(), 2);
        assert_eq!(newest(&history).image_name.as_deref(), Some("b.exe"));
        assert_eq!(newest(&history).command_line.as_deref(), Some("b --new"));
        assert_eq!(history[0].command_line.as_deref(), Some("a --old"));
    }

    #[test]
    fn entry_at_selects_the_owner_when_the_event_was_logged() {
        let mut history = History::new();
        for (i, name) in ["a.exe", "b.exe", "c.exe"].into_iter().enumerate() {
            registration(
                &mut history,
                ProcessEvent::Start,
                Some(name),
                None,
                Some(ms(i as i64 * 1700)),
            );
        }
        assert_eq!(index_at(&history, None), Some(2));
        assert_eq!(index_at(&history, Some(ms(10))), Some(0));
        assert_eq!(index_at(&history, Some(ms(1650))), Some(0));
        assert_eq!(index_at(&history, Some(ms(1700))), Some(1));
        assert_eq!(index_at(&history, Some(ms(1701))), Some(1));
        assert_eq!(index_at(&history, Some(ms(99_000))), Some(2));
        // earlier than every known generation: nobody is known to own the PID then
        assert_eq!(index_at(&history, Some(ms(-100))), None);
    }

    #[test]
    fn unstamped_entries_are_the_oldest_generation() {
        let mut history = History::new();
        registration(
            &mut history,
            ProcessEvent::Rundown,
            Some("a.exe"),
            None,
            None,
        );
        registration(
            &mut history,
            ProcessEvent::Start,
            Some("b.exe"),
            None,
            Some(ms(0)),
        );
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].generation, None);
        assert_eq!(newest(&history).image_name.as_deref(), Some("b.exe"));
        assert_eq!(index_at(&history, Some(ms(-5000))), Some(0));
    }

    #[test]
    fn start_without_stamp_merges_into_a_started_entry_and_replaces_a_lazy_one() {
        let mut history = History::new();
        registration(
            &mut history,
            ProcessEvent::Rundown,
            Some(r"C:\old\a.exe"),
            Some("a.exe"),
            None,
        );
        registration(&mut history, ProcessEvent::Start, Some("b.exe"), None, None);
        assert_eq!(history.len(), 1);
        assert_eq!(newest(&history).image_name.as_deref(), Some("b.exe"));
        assert_eq!(newest(&history).command_line, None);
        assert!(newest(&history).started && !newest(&history).from_rundown);
        registration(
            &mut history,
            ProcessEvent::Start,
            None,
            Some("b.exe -x"),
            None,
        );
        assert_eq!(history.len(), 1);
        assert_eq!(newest(&history).command_line.as_deref(), Some("b.exe -x"));
    }

    #[test]
    fn rundown_delivered_late_never_lands_on_a_newer_owner() {
        let mut history = History::new();
        registration(
            &mut history,
            ProcessEvent::Start,
            Some("b.exe"),
            None,
            Some(ms(1700)),
        );
        // the process alive at 100 ms is not the one that started at 1700 ms
        registration(
            &mut history,
            ProcessEvent::Rundown,
            Some("a.exe"),
            Some("a --old"),
            Some(ms(100)),
        );
        assert_eq!(newest(&history).image_name.as_deref(), Some("b.exe"));
        assert_eq!(newest(&history).command_line, None);
        assert_eq!(history[0].command_line.as_deref(), Some("a --old"));
    }

    #[test]
    fn history_is_bounded_and_drops_the_oldest_generation() {
        let mut history = History::new();
        for i in 0..(MAX_GENERATIONS as i64 + 3) {
            registration(
                &mut history,
                ProcessEvent::Start,
                Some("x.exe"),
                None,
                Some(ms(i * 1000)),
            );
        }
        assert_eq!(history.len(), MAX_GENERATIONS);
        assert_eq!(history[0].generation, Some(ms(3000)));
        // older than everything kept: ignored
        registration(
            &mut history,
            ProcessEvent::Start,
            Some("old.exe"),
            None,
            Some(ms(-5000)),
        );
        assert_eq!(history.len(), MAX_GENERATIONS);
        assert_eq!(history[0].generation, Some(ms(3000)));
        assert!(history
            .iter()
            .all(|e| e.image_name.as_deref() == Some("x.exe")));
    }

    #[test]
    fn bare_image_name_never_replaces_full_path() {
        let mut slot = None;
        merge_image_name(&mut slot, "cmd.exe".to_string());
        assert_eq!(slot.as_deref(), Some("cmd.exe"));
        merge_image_name(&mut slot, "other.exe".to_string());
        assert_eq!(slot.as_deref(), Some("cmd.exe"));
        merge_image_name(&mut slot, r"C:\Windows\System32\cmd.exe".to_string());
        assert_eq!(slot.as_deref(), Some(r"C:\Windows\System32\cmd.exe"));
        merge_image_name(&mut slot, "cmd.exe".to_string());
        merge_image_name(&mut slot, r"D:\x\cmd.exe".to_string());
        assert_eq!(slot.as_deref(), Some(r"C:\Windows\System32\cmd.exe"));
    }

    #[test]
    fn rundown_fills_none_fields_and_upgrades_bare_name_only() {
        let mut history = History::new();
        registration(
            &mut history,
            ProcessEvent::Start,
            Some("notepad.exe"),
            None,
            Some(ms(0)),
        );
        registration(
            &mut history,
            ProcessEvent::Rundown,
            Some(r"C:\Windows\notepad.exe"),
            Some("notepad.exe a.txt"),
            Some(ms(50)),
        );
        let entry = newest(&history);
        assert_eq!(entry.image_name.as_deref(), Some(r"C:\Windows\notepad.exe"));
        assert_eq!(entry.command_line.as_deref(), Some("notepad.exe a.txt"));
        registration(
            &mut history,
            ProcessEvent::Rundown,
            Some("x.exe"),
            Some("other"),
            Some(ms(60)),
        );
        assert_eq!(history.len(), 1);
        let entry = newest(&history);
        assert_eq!(entry.image_name.as_deref(), Some(r"C:\Windows\notepad.exe"));
        assert_eq!(entry.command_line.as_deref(), Some("notepad.exe a.txt"));
        assert!(entry.started);
    }

    #[cfg(windows)]
    #[test]
    fn kernel_bare_name_and_user_mode_full_path_merge_in_global_cache() {
        let pid = 0x7FFF_0010u64;
        // kernel event first (bare name; the fake PID has no live process to resolve)
        register_process_from_etw(
            ProcessEvent::Start,
            pid,
            Some("tool.exe"),
            Some("tool.exe -x"),
            Some(ms(0)),
        );
        assert_eq!(get_cached_process_name(pid).as_deref(), Some("tool.exe"));
        // user-mode event second: full path, no command line, same generation
        register_process_from_etw(
            ProcessEvent::Start,
            pid,
            Some(r"C:\Tools\tool.exe"),
            None,
            Some(ms(2)),
        );
        assert_eq!(
            get_cached_process_name(pid).as_deref(),
            Some(r"C:\Tools\tool.exe")
        );
        assert_eq!(
            get_cached_process_command_line(pid).as_deref(),
            Some("tool.exe -x")
        );
    }

    #[cfg(windows)]
    #[test]
    fn process_start_leaves_other_pids_untouched() {
        let pid = 0x7FFF_0003u64;
        let other = 0x7FFF_0004u64;
        cache_process_name(other, r"C:\other\o.exe");
        cache_process_command_line(other, "o.exe -x");
        register_process_from_etw(
            ProcessEvent::Start,
            pid,
            Some(r"C:\new\b.exe"),
            None,
            Some(ms(0)),
        );
        assert_eq!(
            get_cached_process_name(other).as_deref(),
            Some(r"C:\other\o.exe")
        );
        assert_eq!(
            get_cached_process_command_line(other).as_deref(),
            Some("o.exe -x")
        );
    }

    #[cfg(windows)]
    #[test]
    fn note_process_start_opens_a_new_generation() {
        let pid = 0x7FFF_0022u64;
        register_process_from_etw(
            ProcessEvent::Start,
            pid,
            Some(r"C:\old\a.exe"),
            Some("a.exe --old"),
            Some(ms(0)),
        );
        note_process_start(pid, None, Some(ms(1700)));
        assert_eq!(get_cached_process_command_line(pid), None);
        assert_eq!(get_cached_process_name(pid), None);
    }

    #[cfg(windows)]
    #[test]
    fn note_process_start_keeps_the_data_a_feeder_delivered_for_its_generation() {
        let pid = 0x7FFF_0011u64;
        register_process_from_etw(
            ProcessEvent::Start,
            pid,
            Some(r"C:\feeder\f.exe"),
            Some("f.exe --fed"),
            Some(ms(0)),
        );
        // the handled event of the same create, however late it is handled
        note_process_start(pid, None, Some(ms(1)));
        assert_eq!(
            get_cached_process_command_line(pid).as_deref(),
            Some("f.exe --fed")
        );
        assert_eq!(
            get_cached_process_name(pid).as_deref(),
            Some(r"C:\feeder\f.exe")
        );
    }

    #[cfg(windows)]
    #[test]
    fn lagging_handler_neither_wipes_nor_reads_a_newer_owner() {
        let pid = 0x7FFF_0023u64;
        register_process_from_etw(
            ProcessEvent::Start,
            pid,
            Some("a.exe"),
            Some("a --old"),
            Some(ms(0)),
        );
        // the feeder already delivered the next owner of the PID ...
        register_process_from_etw(
            ProcessEvent::Start,
            pid,
            Some("b.exe"),
            Some("b --new"),
            Some(ms(1700)),
        );
        // ... when the handler gets to the start event of the first one
        note_process_start(pid, Some("a.exe"), Some(ms(0)));
        assert_eq!(
            get_cached_process_command_line(pid).as_deref(),
            Some("b --new")
        );
        {
            let _scope = EventStampScope::enter(Some(ms(10)));
            assert_eq!(
                get_cached_process_command_line(pid).as_deref(),
                Some("a --old")
            );
            assert_eq!(get_cached_process_name(pid).as_deref(), Some("a.exe"));
            assert_eq!(lookup_process_command_line(pid).as_deref(), Some("a --old"));
        }
        {
            let _scope = EventStampScope::enter(Some(ms(1800)));
            assert_eq!(
                get_cached_process_command_line(pid).as_deref(),
                Some("b --new")
            );
        }
        // an event older than every known owner resolves to nobody (no wait: no feeder active)
        {
            let _scope = EventStampScope::enter(Some(ms(-1000)));
            assert_eq!(lookup_process_command_line(pid), None);
        }
        assert_eq!(
            get_cached_process_command_line(pid).as_deref(),
            Some("b --new")
        );
    }

    #[cfg(windows)]
    #[test]
    fn stale_command_line_is_never_returned_after_note_process_start() {
        let pid = 0x7FFF_0012u64;
        cache_process_name(pid, r"C:\old\a.exe");
        cache_process_command_line(pid, "a.exe --old");
        note_process_start(pid, Some(r"\??\C:\new\b.exe"), Some(ms(0)));
        assert_eq!(get_cached_process_command_line(pid), None);
        assert_eq!(
            get_cached_process_name(pid).as_deref(),
            Some(r"C:\new\b.exe")
        );
    }

    #[cfg(windows)]
    #[test]
    fn note_process_start_clears_the_rundown_mark_so_lookups_wait_again() {
        let pid = 0x7FFF_0013u64;
        register_process_from_etw(
            ProcessEvent::Rundown,
            pid,
            Some(r"C:\old\a.exe"),
            None,
            None,
        );
        assert!(!process_may_still_register(pid));
        note_process_start(pid, None, Some(ms(0)));
        assert!(process_may_still_register(pid));
        assert_eq!(get_cached_process_name(pid), None);
    }

    #[cfg(windows)]
    #[test]
    fn note_process_start_ignores_invalid_pids() {
        note_process_start(0, Some(r"C:\x.exe"), None);
        note_process_start(INVALID_ETW_ID, Some(r"C:\x.exe"), None);
        assert_eq!(get_cached_process_name(0), None);
    }

    #[test]
    fn read_command_line_buffer_handles_long_strings() {
        let text: String = "a\u{e9}b ".repeat(2500); // 10000 UTF-16 units = 20000 bytes
        let wide: Vec<u16> = text.encode_utf16().collect();
        let header = std::mem::size_of::<UnicodeString>();
        let total = header + wide.len() * 2;
        assert!(total > 4096);

        let mut storage = vec![0u64; total.div_ceil(8)];
        let base = storage.as_mut_ptr().cast::<u8>();
        unsafe {
            let hdr = base.cast::<UnicodeString>();
            (*hdr).length = (wide.len() * 2) as u16;
            (*hdr).maximum_length = (wide.len() * 2) as u16;
            (*hdr).buffer = base.add(header).cast::<u16>();
            std::ptr::copy_nonoverlapping(
                wide.as_ptr().cast::<u8>(),
                base.add(header),
                wide.len() * 2,
            );
        }
        let bytes =
            unsafe { std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), storage.len() * 8) };
        assert_eq!(read_command_line_buffer(bytes, total), Some(text));
        // Truncated buffer is rejected.
        assert_eq!(read_command_line_buffer(&bytes[..4096], total), None);
    }
    use serde_json::json;

    #[cfg(windows)]
    #[test]
    fn split_filter_preserves_and_semantics() {
        let config = FilterConfig {
            all_of: Some(FilterPredicates {
                event_id_is: Some(json!(51)),
                process_name_contains: Some(json!("notepad.exe")),
                ..FilterPredicates::default_test_empty()
            }),
            ..FilterConfig::default_test_empty()
        };
        let split = build_split_filter(&config);
        assert!(split.early.is_some());
        assert!(split.process_name.is_some());

        let event_match_both = json!({
            "header": { "event_id": 51, "process_id": 1234, "thread_id": 1 },
        });
        cache_process_name(1234, r"C:\Windows\System32\notepad.exe");
        assert!(combine_split_filter(split).unwrap()(&event_match_both));

        let event_wrong_id = json!({
            "header": { "event_id": 99, "process_id": 1234, "thread_id": 1 },
        });
        let split2 = build_split_filter(&config);
        assert!(!combine_split_filter(split2).unwrap()(&event_wrong_id));
    }

    #[cfg(windows)]
    #[test]
    fn event_id_is_matches_classic_event_real_id() {
        let config = FilterConfig {
            all_of: Some(FilterPredicates {
                event_id_is: Some(json!([7045, 7036])),
                ..FilterPredicates::default_test_empty()
            }),
            ..FilterConfig::default_test_empty()
        };
        let filter = combine_split_filter(build_split_filter(&config)).unwrap();

        let classic_event = json!({
            "header": {
                "event_id": 7045,
                "classic": { "source_name": "Service Control Manager", "channel": "System" },
            },
        });
        assert!(filter(&classic_event));

        let unmapped_classic_event = json!({ "header": { "event_id": 0 } });
        assert!(!filter(&unmapped_classic_event));
    }

    #[cfg(windows)]
    #[test]
    fn extract_pid_falls_back_to_correlation_process_id() {
        let event = json!({
            "header": {
                "process_id": 4294967295_u64,
                "thread_id": 4294967295_u64,
                "correlation_process_id": 4242_u64,
            },
        });
        assert_eq!(extract_pid_from_event(&event, None), Some(4242));
    }

    #[cfg(windows)]
    #[test]
    fn command_line_filter_uses_cache() {
        cache_process_command_line(5678, r#"C:\Tools\Direct_Syscalls.exe -v"#);
        let config = FilterConfig {
            all_of: Some(FilterPredicates {
                command_line_contains: Some(json!("Direct_Syscalls")),
                ..FilterPredicates::default_test_empty()
            }),
            ..FilterConfig::default_test_empty()
        };
        let split = build_split_filter(&config);
        let event = json!({
            "header": { "process_id": 5678, "thread_id": 1 },
        });
        assert!(split.command_line.unwrap()(&event));
    }

    #[cfg(windows)]
    #[test]
    fn extract_pid_for_command_line_falls_back_to_process_name_property() {
        let event = json!({
            "header": { "process_id": 4294967295_u64, "thread_id": 4294967295_u64 },
            "properties": { "ParentProcessId": 9001_u64 },
        });
        assert_eq!(
            extract_pid_for_command_line(&event, None, Some("ParentProcessId")),
            Some(9001)
        );
    }

    #[test]
    fn identity_property_pid_from_event_checks_both_properties() {
        let event = json!({
            "properties": { "TargetProcessId": 42_u64 },
        });
        assert_eq!(
            identity_property_pid_from_event(&event, None, Some("TargetProcessId")),
            Some(42)
        );
        assert_eq!(
            identity_property_pid_from_event(&event, Some("Missing"), None),
            None
        );
    }

    #[test]
    fn header_pid_valid_in_event_rejects_invalid() {
        let event = json!({
            "header": { "process_id": 4294967295_u64, "thread_id": 1 },
        });
        assert!(!header_pid_valid_in_event(&event));
    }

    fn test_devices() -> Vec<(String, String)> {
        vec![
            (r"\Device\HarddiskVolume1".to_string(), "D:".to_string()),
            (r"\Device\HarddiskVolume10".to_string(), "E:".to_string()),
            (r"\Device\HarddiskVolume3".to_string(), "C:".to_string()),
        ]
    }

    #[test]
    fn normalize_image_path_converts_nt_device_path() {
        let devices = test_devices();
        assert_eq!(
            normalize_image_path(
                r"\Device\HarddiskVolume3\Windows\System32\whoami.exe",
                &devices
            ),
            r"C:\Windows\System32\whoami.exe"
        );
        assert_eq!(
            normalize_image_path(r"\DEVICE\harddiskvolume3\Windows\notepad.exe", &devices),
            r"C:\Windows\notepad.exe"
        );
        assert_eq!(
            normalize_image_path(r"\Device\HarddiskVolume3", &devices),
            "C:"
        );
    }

    #[test]
    fn normalize_image_path_matches_on_component_boundary() {
        let devices = test_devices();
        assert_eq!(
            normalize_image_path(r"\Device\HarddiskVolume10\tools\a.exe", &devices),
            r"E:\tools\a.exe"
        );
        assert_eq!(
            normalize_image_path(r"\Device\HarddiskVolume1\tools\a.exe", &devices),
            r"D:\tools\a.exe"
        );
        assert_eq!(
            normalize_image_path(r"\Device\HarddiskVolume11\tools\a.exe", &devices),
            r"\Device\HarddiskVolume11\tools\a.exe"
        );
    }

    #[test]
    fn normalize_image_path_leaves_other_forms_alone() {
        let devices = test_devices();
        assert_eq!(
            normalize_image_path(r"C:\Windows\System32\whoami.exe", &devices),
            r"C:\Windows\System32\whoami.exe"
        );
        assert_eq!(normalize_image_path("whoami.exe", &devices), "whoami.exe");
        assert_eq!(
            normalize_image_path(r"\Device\Mup\server\share\a.exe", &devices),
            r"\Device\Mup\server\share\a.exe"
        );
        assert_eq!(normalize_image_path("", &devices), "");
        assert_eq!(normalize_image_path("ÄÖ", &devices), "ÄÖ");
    }

    #[test]
    fn normalize_image_path_strips_win32_namespace_prefixes() {
        let devices = test_devices();
        assert_eq!(
            normalize_image_path(r"\??\C:\Windows\System32\cmd.exe", &devices),
            r"C:\Windows\System32\cmd.exe"
        );
        assert_eq!(
            normalize_image_path(r"\\?\C:\Windows\System32\cmd.exe", &devices),
            r"C:\Windows\System32\cmd.exe"
        );
        assert_eq!(
            normalize_image_path(r"\??\UNC\server\share\a.exe", &devices),
            r"\\server\share\a.exe"
        );
    }

    #[cfg(windows)]
    #[test]
    fn process_name_is_matches_dos_config_against_nt_cache_value() {
        let devices = dos_device_map();
        let Some((device, drive)) = devices.first() else {
            return;
        };
        let pid = 987_001_u64;
        cache_process_name(pid, &format!(r"{device}\Windows\System32\whoami.exe"));
        let event = json!({ "header": { "process_id": pid, "thread_id": 1 } });
        for (is_exact, value) in [
            (true, format!(r"{drive}\Windows\System32\whoami.exe")),
            (
                true,
                format!(r"{}\Windows\System32\WHOAMI.EXE", drive.to_lowercase()),
            ),
            (true, format!(r"{device}\Windows\System32\whoami.exe")),
            (false, r"System32\whoami.exe".to_string()),
        ] {
            let pred = build_process_name_predicate(
                &value,
                None,
                if is_exact {
                    ProcessTextMatchMode::Exact
                } else {
                    ProcessTextMatchMode::Contains
                },
            );
            assert!(pred(&event), "{value} should match");
        }
    }

    fn filter_config(value: Value) -> FilterConfig {
        serde_json::from_value(value).expect("filter config parses")
    }

    #[test]
    fn property_filter_missing_field_is_a_config_error() {
        for (field, filter) in [
            ("name", json!({ "value": "x", "type": "STRINGW" })),
            ("value", json!({ "name": "A", "type": "STRINGW" })),
            ("type", json!({ "name": "A", "value": "x" })),
        ] {
            let config = filter_config(json!({ "all_of": { "property_icontains": filter } }));
            let err = validate_property_filters("t1", &config).unwrap_err();
            assert!(err.contains("trace 't1'"), "{err}");
            assert!(err.contains("filters.all_of.property_icontains"), "{err}");
            assert!(err.contains(&format!("missing `{field}`")), "{err}");
        }
    }

    #[test]
    fn property_filter_array_entry_error_names_the_index() {
        let config = filter_config(json!({ "any_of": { "property_is": [
            { "name": "A", "value": 1, "type": "UINT32" },
            { "name": "B", "value": 2 }
        ] } }));
        let err = validate_property_filters("t", &config).unwrap_err();
        assert!(err.contains("filters.any_of.property_is[1]"), "{err}");
        assert!(err.contains("missing `type`"), "{err}");
    }

    #[test]
    fn property_filter_unsupported_type_or_value_is_rejected() {
        let bad_type = filter_config(json!({ "none_of": { "property_equals":
            { "name": "A", "value": "x", "type": "banana" } } }));
        let err = validate_property_filters("t", &bad_type).unwrap_err();
        assert!(err.contains("unsupported `type`"), "{err}");

        let numeric_string_value = filter_config(json!({ "any_of": { "property_contains":
            { "name": "A", "value": 5, "type": "STRING" } } }));
        let err = validate_property_filters("t", &numeric_string_value).unwrap_err();
        assert!(err.contains("`value` must be a string"), "{err}");

        let not_an_object = filter_config(json!({ "any_of": { "property_is": "A" } }));
        assert!(validate_property_filters("t", &not_an_object).is_err());
    }

    #[test]
    fn valid_property_filters_pass_validation() {
        let config = filter_config(json!({
            "any_of": {
                "property_is": { "name": "Code", "value": 0, "type": "uint32" },
                "property_icontains": [
                    { "name": "A", "value": "x", "type": "string" },
                    { "name": "B", "value": "y", "type": "STRINGW" }
                ]
            },
            "none_of": { "event_id_is": 1 }
        }));
        assert!(validate_property_filters("t", &config).is_ok());
        assert!(check_trace_filters("t", Some(&config)).is_ok());
        assert!(check_trace_filters("t", None).is_ok());
    }

    #[test]
    fn empty_filter_groups_are_detected() {
        let config = filter_config(json!({
            "any_of": {},
            "all_of": { "event_id_is": 1 },
            "none_of": { "process_name_pid_property": "ProcessId" }
        }));
        assert_eq!(empty_filter_groups(&config), vec!["any_of", "none_of"]);
        assert!(empty_filter_groups(&filter_config(json!({}))).is_empty());
        // An empty group still passes every event.
        assert!(build_filter_half(&config, FilterHalf::Early).is_some());
        let only_empty = filter_config(json!({ "any_of": {} }));
        assert!(build_filter_half(&only_empty, FilterHalf::Early).is_none());
    }

    trait DefaultTestEmpty {
        fn default_test_empty() -> Self;
    }

    impl DefaultTestEmpty for FilterPredicates {
        fn default_test_empty() -> Self {
            Self {
                event_id_is: None,
                opcode_is: None,
                process_id_is: None,
                version_is: None,
                property_is: None,
                property_equals: None,
                property_iequals: None,
                property_contains: None,
                property_icontains: None,
                property_starts_with: None,
                property_istarts_with: None,
                property_ends_with: None,
                property_iends_with: None,
                max_events_total: None,
                max_events_id: None,
                any_field_contains: None,
                process_name_contains: None,
                process_name_is: None,
                process_name_pid_property: None,
                command_line_contains: None,
                command_line_is: None,
                process_command_line_pid_property: None,
                activity_id_is: None,
            }
        }
    }

    impl DefaultTestEmpty for FilterConfig {
        fn default_test_empty() -> Self {
            Self {
                any_of: None,
                all_of: None,
                none_of: None,
            }
        }
    }
}
