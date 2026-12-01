//! Cross-run memory of PDB downloads that failed, so a new run does not repeat requests that
//! are known to fail (every attempt builds a new HTTPS client and can wait for a timeout,
//! which dominated the startup prefetch budget).
//!
//! One small file per PDB lives in `<cache>/.missing/<pdb name>.<signature>`:
//!
//! * `NotFound` (HTTP 404) and `Refused` (HTTP 401, 403, 410) are remembered for 24 hours.
//! * `Transient` failures (timeouts, connection errors, 5xx, 429, empty body, anything
//!   unclassified) back off: 5 minutes after the first failure, 30 minutes after the second
//!   consecutive one, 24 hours after the third and every later one.
//! * A successful download removes the entry, which also resets the failure count.
//!
//! The module is pure: the clock and the directory are injected, and it knows nothing about
//! the download library.
//!
//! File format (text, one `key=value` per line, version in the first line; unknown keys are
//! ignored so later versions can add fields):
//!
//! ```text
//! sealighter-failure v1
//! kind=transient
//! failures=2
//! last=1764000000
//! retry_at=1764001800
//! ```
//!
//! Times are Unix seconds. An empty file is the old "HTTP 404" marker: not found, recorded at
//! the file's modification time. Any other unreadable content is ignored and overwritten by
//! the next failure.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HEADER: &str = "sealighter-failure v1";

/// Name of the directory under the symbol cache holding the entries.
pub const FAILURE_DIR: &str = ".missing";

/// How long a 404 or a refusal is remembered.
pub const LONG_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Transient backoff by number of consecutive failures (1, 2, 3 or more).
const TRANSIENT_BACKOFF: [Duration; 3] = [
    Duration::from_secs(5 * 60),
    Duration::from_secs(30 * 60),
    LONG_TTL,
];

/// Why a download failed, as far as retrying is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureKind {
    /// The server does not have the PDB (HTTP 404).
    NotFound,
    /// The server refuses the PDB (HTTP 401, 403, 410).
    Refused,
    /// Network trouble or a server-side error that may pass.
    Transient,
}

impl FailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FailureKind::NotFound => "not_found",
            FailureKind::Refused => "refused",
            FailureKind::Transient => "transient",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "not_found" => Some(FailureKind::NotFound),
            "refused" => Some(FailureKind::Refused),
            "transient" => Some(FailureKind::Transient),
            _ => None,
        }
    }

    /// How long the next attempt is skipped after the `failures`-th consecutive failure.
    fn delay(self, failures: u32) -> Duration {
        match self {
            FailureKind::NotFound | FailureKind::Refused => LONG_TTL,
            FailureKind::Transient => {
                let index = (failures.max(1) as usize - 1).min(TRANSIENT_BACKOFF.len() - 1);
                TRANSIENT_BACKOFF[index]
            }
        }
    }
}

/// Source of the current time.
pub trait Clock: Send + Sync {
    fn now(&self) -> SystemTime;
}

/// The real clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// A remembered failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub kind: FailureKind,
    /// Consecutive failures of this kind recorded for the PDB.
    pub failures: u32,
    pub last_failure: SystemTime,
    /// The PDB is not requested again before this time.
    pub retry_at: SystemTime,
}

impl Entry {
    /// Time left until the next attempt is allowed (zero when it already is).
    pub fn remaining(&self, now: SystemTime) -> Duration {
        self.retry_at.duration_since(now).unwrap_or(Duration::ZERO)
    }
}

/// Counts of unresolved PDBs by reason, for the startup log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tally {
    /// Not on the symbol server (HTTP 404).
    pub not_found: usize,
    /// Refused by the symbol server (HTTP 401, 403, 410).
    pub refused: usize,
    /// Failed for a reason that may pass; retried automatically after a backoff.
    pub transient: usize,
    /// Shortest remaining wait among the transient entries.
    pub next_transient_retry: Option<Duration>,
}

impl Tally {
    pub fn add(&mut self, entry: &Entry, now: SystemTime) {
        match entry.kind {
            FailureKind::NotFound => self.not_found += 1,
            FailureKind::Refused => self.refused += 1,
            FailureKind::Transient => {
                self.transient += 1;
                let wait = entry.remaining(now);
                self.next_transient_retry = Some(match self.next_transient_retry {
                    Some(current) => current.min(wait),
                    None => wait,
                });
            }
        }
    }

    /// One-line summary: `12 cached, 3 downloaded, 2 missing (HTTP 404), 1 refused (HTTP
    /// 401/403/410), 2 transient (will retry later, next in 4 min 12 s)`.
    pub fn summary(&self, cached: usize, downloaded: usize) -> String {
        let mut text = format!(
            "{cached} cached, {downloaded} downloaded, {} missing (HTTP 404), {} refused (HTTP 401/403/410), {} transient",
            self.not_found, self.refused, self.transient
        );
        if let Some(next) = self.next_transient_retry {
            text.push_str(&format!(
                " (will retry later, next in {})",
                format_wait(next)
            ));
        }
        text
    }
}

/// Key of a PDB: `<canonical pdb name>.<signature>`.
pub fn entry_key(canonical_name: &str, signature: &str) -> String {
    format!("{canonical_name}.{signature}")
}

/// Failure entries under `<cache>/.missing/`.
pub struct FailureMemory<C: Clock = SystemClock> {
    dir: PathBuf,
    clock: C,
}

#[cfg(all(windows, feature = "symbol-finder"))]
impl FailureMemory {
    pub fn new(cache_root: &Path) -> Self {
        Self::with_clock(cache_root, SystemClock)
    }
}

impl<C: Clock> FailureMemory<C> {
    pub fn with_clock(cache_root: &Path, clock: C) -> Self {
        Self {
            dir: cache_root.join(FAILURE_DIR),
            clock,
        }
    }

    pub fn now(&self) -> SystemTime {
        self.clock.now()
    }

    fn path(&self, key: &str) -> PathBuf {
        self.dir.join(key)
    }

    /// The entry for `key` if the PDB must not be requested right now. Expired entries and
    /// entries whose retry time lies implausibly far ahead (the clock was set back) are
    /// ignored.
    pub fn active(&self, key: &str) -> Option<Entry> {
        let now = self.clock.now();
        let entry = self.read(key)?;
        let in_window = entry.retry_at > now
            && entry
                .retry_at
                .duration_since(now)
                .is_ok_and(|ahead| ahead <= LONG_TTL);
        in_window.then_some(entry)
    }

    /// Record a failed download and return the new entry. The count continues from the
    /// previous entry of the same kind (expired or not) and starts at 1 otherwise. Best
    /// effort: write errors are ignored.
    pub fn record_failure(&self, key: &str, kind: FailureKind) -> Entry {
        let now = self.clock.now();
        let failures = match self.read(key) {
            Some(previous) if previous.kind == kind => previous.failures.saturating_add(1),
            _ => 1,
        };
        let entry = Entry {
            kind,
            failures,
            last_failure: now,
            retry_at: now + kind.delay(failures),
        };
        let _ = self.write(key, &entry);
        entry
    }

    /// Forget the PDB after it was downloaded.
    pub fn record_success(&self, key: &str) {
        let _ = fs::remove_file(self.path(key));
    }

    fn read(&self, key: &str) -> Option<Entry> {
        let path = self.path(key);
        let bytes = fs::read(&path).ok()?;
        if bytes.is_empty() {
            // Old marker: "HTTP 404" at the file's modification time.
            let modified = fs::metadata(&path).and_then(|meta| meta.modified()).ok()?;
            return Some(Entry {
                kind: FailureKind::NotFound,
                failures: 1,
                last_failure: modified,
                retry_at: modified + LONG_TTL,
            });
        }
        parse(std::str::from_utf8(&bytes).ok()?)
    }

    fn write(&self, key: &str, entry: &Entry) -> std::io::Result<()> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);

        fs::create_dir_all(&self.dir)?;
        let tmp = self.dir.join(format!(
            "{key}.{}.{}.tmp",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(serialize(entry).as_bytes())?;
            file.flush()?;
            drop(file);
            fs::rename(&tmp, self.path(key))
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn serialize(entry: &Entry) -> String {
    format!(
        "{HEADER}\nkind={}\nfailures={}\nlast={}\nretry_at={}\n",
        entry.kind.as_str(),
        entry.failures,
        unix_secs(entry.last_failure),
        unix_secs(entry.retry_at)
    )
}

fn parse(text: &str) -> Option<Entry> {
    let mut lines = text.lines();
    if lines.next()?.trim_end() != HEADER {
        return None;
    }
    let (mut kind, mut failures, mut last, mut retry_at) = (None, None, None, None);
    for line in lines {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "kind" => kind = FailureKind::parse(value),
            "failures" => failures = value.parse::<u32>().ok(),
            "last" => last = value.parse::<u64>().ok(),
            "retry_at" => retry_at = value.parse::<u64>().ok(),
            _ => {}
        }
    }
    Some(Entry {
        kind: kind?,
        failures: failures?,
        last_failure: UNIX_EPOCH + Duration::from_secs(last?),
        retry_at: UNIX_EPOCH + Duration::from_secs(retry_at?),
    })
}

/// Short human text for a wait, for log lines: `45 s`, `4 min 12 s`, `3 h 2 min`.
pub fn format_wait(wait: Duration) -> String {
    let secs = wait.as_secs();
    if secs < 60 {
        format!("{secs} s")
    } else if secs < 3600 {
        format!("{} min {} s", secs / 60, secs % 60)
    } else {
        format!("{} h {} min", secs / 3600, (secs % 3600) / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    const BASE: u64 = 1_700_000_000;
    const KEY: &str = "gpapi.pdb.ABCDEF1";

    /// Clock that only moves when the test says so.
    #[derive(Clone)]
    struct FakeClock(Arc<Mutex<SystemTime>>);

    impl FakeClock {
        fn new() -> Self {
            Self(Arc::new(Mutex::new(UNIX_EPOCH + Duration::from_secs(BASE))))
        }

        fn advance(&self, by: Duration) {
            *self.0.lock().unwrap() += by;
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> SystemTime {
            *self.0.lock().unwrap()
        }
    }

    fn temp_cache(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sealighter_failure_memory_{tag}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn nothing_remembered_for_unknown_pdb() {
        let root = temp_cache("unknown");
        let memory = FailureMemory::with_clock(&root, FakeClock::new());
        assert_eq!(memory.active(KEY), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn transient_backoff_escalates_5_min_30_min_24_h() {
        let root = temp_cache("escalate");
        let clock = FakeClock::new();
        let memory = FailureMemory::with_clock(&root, clock.clone());

        let first = memory.record_failure(KEY, FailureKind::Transient);
        assert_eq!(first.failures, 1);
        assert_eq!(first.remaining(memory.now()), secs(300));
        clock.advance(secs(299));
        assert_eq!(memory.active(KEY).unwrap().failures, 1);
        clock.advance(secs(1));
        assert_eq!(memory.active(KEY), None, "5 minutes passed");

        let second = memory.record_failure(KEY, FailureKind::Transient);
        assert_eq!(second.failures, 2);
        assert_eq!(second.remaining(memory.now()), secs(30 * 60));
        clock.advance(secs(30 * 60 - 1));
        assert_eq!(memory.active(KEY).unwrap().failures, 2);
        clock.advance(secs(1));
        assert_eq!(memory.active(KEY), None, "30 minutes passed");

        let third = memory.record_failure(KEY, FailureKind::Transient);
        assert_eq!(third.failures, 3);
        assert_eq!(third.remaining(memory.now()), secs(24 * 3600));
        clock.advance(secs(24 * 3600 - 1));
        assert!(memory.active(KEY).is_some());
        clock.advance(secs(1));
        assert_eq!(memory.active(KEY), None, "24 hours passed");

        let fourth = memory.record_failure(KEY, FailureKind::Transient);
        assert_eq!(fourth.failures, 4);
        assert_eq!(fourth.remaining(memory.now()), secs(24 * 3600));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn success_clears_entry_and_restarts_the_count() {
        let root = temp_cache("clear");
        let clock = FakeClock::new();
        let memory = FailureMemory::with_clock(&root, clock.clone());

        memory.record_failure(KEY, FailureKind::Transient);
        clock.advance(secs(301));
        memory.record_failure(KEY, FailureKind::Transient);
        assert!(memory.active(KEY).is_some());

        memory.record_success(KEY);
        assert_eq!(memory.active(KEY), None);
        assert!(!root.join(FAILURE_DIR).join(KEY).exists());

        let again = memory.record_failure(KEY, FailureKind::Transient);
        assert_eq!(again.failures, 1);
        assert_eq!(again.remaining(memory.now()), secs(300));

        // Clearing an unknown PDB is harmless.
        memory.record_success("other.pdb.1");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn not_found_is_remembered_for_24_hours() {
        let root = temp_cache("not_found");
        let clock = FakeClock::new();
        let memory = FailureMemory::with_clock(&root, clock.clone());

        let entry = memory.record_failure(KEY, FailureKind::NotFound);
        assert_eq!(entry.kind, FailureKind::NotFound);
        assert_eq!(entry.remaining(memory.now()), secs(24 * 3600));
        clock.advance(secs(24 * 3600 - 1));
        assert_eq!(memory.active(KEY).unwrap().kind, FailureKind::NotFound);
        clock.advance(secs(1));
        assert_eq!(memory.active(KEY), None);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn refused_is_remembered_for_24_hours_without_escalation() {
        let root = temp_cache("refused");
        let clock = FakeClock::new();
        let memory = FailureMemory::with_clock(&root, clock.clone());

        let entry = memory.record_failure(KEY, FailureKind::Refused);
        assert_eq!(entry.kind, FailureKind::Refused);
        assert_eq!(entry.remaining(memory.now()), secs(24 * 3600));
        clock.advance(secs(24 * 3600 - 1));
        assert_eq!(memory.active(KEY).unwrap().kind, FailureKind::Refused);
        clock.advance(secs(1));
        assert_eq!(memory.active(KEY), None);

        let again = memory.record_failure(KEY, FailureKind::Refused);
        assert_eq!(again.remaining(memory.now()), secs(24 * 3600));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_different_kind_restarts_the_count() {
        let root = temp_cache("kind_change");
        let memory = FailureMemory::with_clock(&root, FakeClock::new());

        memory.record_failure(KEY, FailureKind::NotFound);
        let entry = memory.record_failure(KEY, FailureKind::Transient);
        assert_eq!(entry.kind, FailureKind::Transient);
        assert_eq!(entry.failures, 1);
        assert_eq!(entry.remaining(memory.now()), secs(300));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn entries_are_independent_per_pdb_and_survive_a_new_instance() {
        let root = temp_cache("persist");
        let clock = FakeClock::new();
        FailureMemory::with_clock(&root, clock.clone()).record_failure(KEY, FailureKind::Refused);

        let reopened = FailureMemory::with_clock(&root, clock);
        assert_eq!(reopened.active(KEY).unwrap().kind, FailureKind::Refused);
        assert_eq!(reopened.active("ole32.pdb.ABCDEF1"), None);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn old_empty_marker_reads_as_not_found_at_its_modification_time() {
        let root = temp_cache("legacy");
        let dir = root.join(FAILURE_DIR);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(KEY);
        fs::write(&path, b"").unwrap();
        let written = UNIX_EPOCH + secs(BASE);
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(written)
            .unwrap();

        let clock = FakeClock::new();
        let memory = FailureMemory::with_clock(&root, clock.clone());
        clock.advance(secs(23 * 3600));
        let entry = memory.active(KEY).expect("marker younger than 24 h");
        assert_eq!(entry.kind, FailureKind::NotFound);
        assert_eq!(entry.last_failure, written);
        clock.advance(secs(2 * 3600));
        assert_eq!(memory.active(KEY), None, "marker older than 24 h");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupt_entries_are_ignored_and_overwritten() {
        let root = temp_cache("corrupt");
        let dir = root.join(FAILURE_DIR);
        fs::create_dir_all(&dir).unwrap();
        let memory = FailureMemory::with_clock(&root, FakeClock::new());

        for garbage in [
            &b"not an entry"[..],
            b"sealighter-failure v1\nkind=banana\nfailures=1\nlast=1\nretry_at=2\n",
            b"sealighter-failure v1\nkind=transient\nfailures=x\nlast=1\nretry_at=2\n",
            b"sealighter-failure v1\nkind=transient\n",
            b"sealighter-failure v2\nkind=transient\nfailures=1\nlast=1\nretry_at=2\n",
            &[0xff, 0xfe, 0x00, 0x80],
        ] {
            fs::write(dir.join(KEY), garbage).unwrap();
            assert_eq!(memory.active(KEY), None, "{garbage:?}");
            let entry = memory.record_failure(KEY, FailureKind::Transient);
            assert_eq!(entry.failures, 1, "{garbage:?}");
            assert_eq!(memory.active(KEY), Some(entry), "{garbage:?}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn retry_time_far_in_the_future_is_ignored() {
        let root = temp_cache("clock_jump");
        let clock = FakeClock::new();
        let memory = FailureMemory::with_clock(&root, clock.clone());

        memory.record_failure(KEY, FailureKind::Refused);
        // The system clock was set back by a week: the entry now lies 8 days ahead.
        *clock.0.lock().unwrap() -= secs(7 * 24 * 3600);
        assert_eq!(memory.active(KEY), None);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unknown_keys_are_ignored_for_forward_compatibility() {
        let root = temp_cache("forward");
        let dir = root.join(FAILURE_DIR);
        fs::create_dir_all(&dir).unwrap();
        let memory = FailureMemory::with_clock(&root, FakeClock::new());
        let retry_at = BASE + 600;
        fs::write(
            dir.join(KEY),
            format!(
                "sealighter-failure v1\nkind=transient\nfailures=2\nlast={BASE}\nretry_at={retry_at}\nfuture=1\n"
            ),
        )
        .unwrap();

        let entry = memory.active(KEY).unwrap();
        assert_eq!(entry.failures, 2);
        assert_eq!(entry.remaining(memory.now()), secs(600));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn no_temp_files_are_left_behind() {
        let root = temp_cache("tmp");
        let memory = FailureMemory::with_clock(&root, FakeClock::new());
        memory.record_failure(KEY, FailureKind::Transient);
        memory.record_failure(KEY, FailureKind::Transient);

        let names: Vec<String> = fs::read_dir(root.join(FAILURE_DIR))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![KEY.to_string()]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wait_formatting() {
        assert_eq!(format_wait(secs(0)), "0 s");
        assert_eq!(format_wait(secs(45)), "45 s");
        assert_eq!(format_wait(secs(252)), "4 min 12 s");
        assert_eq!(format_wait(secs(3 * 3600 + 2 * 60 + 9)), "3 h 2 min");
    }

    #[test]
    fn entry_key_joins_name_and_signature() {
        assert_eq!(entry_key("gpapi.pdb", "ABCDEF1"), "gpapi.pdb.ABCDEF1");
    }

    #[test]
    fn tally_counts_by_kind_and_reports_the_earliest_transient_retry() {
        let root = temp_cache("tally");
        let clock = FakeClock::new();
        let memory = FailureMemory::with_clock(&root, clock.clone());

        let mut tally = Tally::default();
        assert_eq!(tally.summary(7, 2), "7 cached, 2 downloaded, 0 missing (HTTP 404), 0 refused (HTTP 401/403/410), 0 transient");

        for (key, kind) in [
            ("a.pdb.1", FailureKind::NotFound),
            ("b.pdb.1", FailureKind::NotFound),
            ("c.pdb.1", FailureKind::Refused),
            ("d.pdb.1", FailureKind::Transient),
        ] {
            let entry = memory.record_failure(key, kind);
            tally.add(&entry, memory.now());
        }
        clock.advance(secs(60));
        // A transient failure with a longer wait does not replace the earlier retry time.
        memory.record_failure("e.pdb.1", FailureKind::Transient);
        let second = memory.record_failure("e.pdb.1", FailureKind::Transient);
        tally.add(&second, memory.now());

        assert_eq!(tally.not_found, 2);
        assert_eq!(tally.refused, 1);
        assert_eq!(tally.transient, 2);
        assert_eq!(tally.next_transient_retry, Some(secs(300)));
        assert_eq!(
            tally.summary(7, 2),
            "7 cached, 2 downloaded, 2 missing (HTTP 404), 1 refused (HTTP 401/403/410), 2 transient (will retry later, next in 5 min 0 s)"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
