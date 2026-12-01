//! Bounded wait for the process-cache feeder sessions.
//!
//! The command line of a new process arrives on the internal `<name>-ProcessCacheKernel`
//! session (the image name on `<name>-ProcessCache`), not on the session that delivers the
//! process-start event being enriched. The sessions flush their real-time buffers on
//! independent 1 s timers, so the start event can be handled up to about a second before the
//! cache is filled, and a live `NtQueryInformationProcess` fails once the process has exited.
//! When the cache has no value and the live lookup failed, the lookup therefore waits here
//! until `register_process_from_etw` signals a new registration.
//!
//! The wait blocks the ETW processing thread of the calling session: its events queue in
//! the ETW buffers (delay, not loss). The cost is bounded by [`FEEDER_WAIT_MAX`] per PID and
//! by [`TimedOutPids`], which suppresses a second wait for a PID whose wait timed out
//! (protected or never-registered processes) for [`NEGATIVE_TTL`]. At shutdown
//! [`begin_shutdown`] aborts every pending wait and makes later ones return after a single
//! cache check, so the events still buffered in the sessions drain without delay.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, LazyLock, Mutex};
use std::time::{Duration, Instant};

/// Longest wait for the feeder session to register one PID. It covers the 1 s flush timer
/// of the feeder session plus delivery jitter.
pub const FEEDER_WAIT_MAX: Duration = Duration::from_millis(1500);

/// A PID whose wait timed out is not waited for again for this long.
pub const NEGATIVE_TTL: Duration = Duration::from_secs(10);

/// Upper bound of [`TimedOutPids`]; the oldest entries are dropped beyond it.
const NEGATIVE_MAX_ENTRIES: usize = 1024;

/// Generation counter plus condition variable: bumped by every registration so a waiter
/// that re-checks the cache after reading the counter cannot miss a wake-up. [`abort`]
/// wakes every waiter for good.
///
/// [`abort`]: RegistrationSignal::abort
pub struct RegistrationSignal {
    generation: Mutex<u64>,
    changed: Condvar,
    aborted: AtomicBool,
}

impl RegistrationSignal {
    pub const fn new() -> Self {
        Self {
            generation: Mutex::new(0),
            changed: Condvar::new(),
            aborted: AtomicBool::new(false),
        }
    }

    /// Make every current and future [`wait_for`](Self::wait_for) return after one `check`.
    pub fn abort(&self) {
        self.aborted.store(true, Ordering::SeqCst);
        self.notify();
    }

    pub fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::SeqCst)
    }

    /// Announce that the cache changed (call after the cache was updated).
    pub fn notify(&self) {
        let mut generation = self.generation.lock().unwrap_or_else(|e| e.into_inner());
        *generation = generation.wrapping_add(1);
        drop(generation);
        self.changed.notify_all();
    }

    /// Re-run `check` after every notification until it returns `Some`, `timeout` elapses or
    /// the signal is aborted (then `None`). `check` runs once immediately.
    pub fn wait_for<T>(
        &self,
        timeout: Duration,
        mut check: impl FnMut() -> Option<T>,
    ) -> Option<T> {
        let deadline = Instant::now() + timeout;
        loop {
            let seen = *self.generation.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(value) = check() {
                return Some(value);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || self.is_aborted() {
                return None;
            }
            let guard = self.generation.lock().unwrap_or_else(|e| e.into_inner());
            let _ = self
                .changed
                .wait_timeout_while(guard, remaining, |generation| *generation == seen)
                .unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// PIDs whose feeder wait timed out, so the same PID does not stall every event.
/// Bounded in size and pruned by age.
#[derive(Default)]
pub struct TimedOutPids {
    entries: HashMap<u64, Instant>,
}

impl TimedOutPids {
    /// `false` when `pid` timed out less than [`NEGATIVE_TTL`] before `now`.
    pub fn should_wait(&mut self, pid: u64, now: Instant) -> bool {
        match self.entries.get(&pid) {
            Some(at) if now.saturating_duration_since(*at) < NEGATIVE_TTL => false,
            Some(_) => {
                self.entries.remove(&pid);
                true
            }
            None => true,
        }
    }

    pub fn record_timeout(&mut self, pid: u64, now: Instant) {
        if self.entries.len() >= NEGATIVE_MAX_ENTRIES && !self.entries.contains_key(&pid) {
            self.entries
                .retain(|_, at| now.saturating_duration_since(*at) < NEGATIVE_TTL);
            if self.entries.len() >= NEGATIVE_MAX_ENTRIES {
                if let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(pid, _)| *pid)
                {
                    self.entries.remove(&oldest);
                }
            }
        }
        self.entries.insert(pid, now);
    }

    /// Forget a recorded timeout of `pid` (a new process now owns the PID).
    pub fn forget(&mut self, pid: u64) {
        self.entries.remove(&pid);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

static SIGNAL: RegistrationSignal = RegistrationSignal::new();
static TIMED_OUT: LazyLock<Mutex<TimedOutPids>> = LazyLock::new(Mutex::default);
static KERNEL_FEEDER_ACTIVE: AtomicBool = AtomicBool::new(false);
static USER_FEEDER_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Shutdown started: pending feeder waits return at once and later ones do not wait. The
/// events still buffered in the sessions are then handled with whatever the cache holds.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn begin_shutdown() {
    SIGNAL.abort();
}

/// Record that `<name>-ProcessCacheKernel` (command lines) started.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn set_kernel_feeder_active() {
    KERNEL_FEEDER_ACTIVE.store(true, Ordering::Release);
}

/// Record that `<name>-ProcessCache` (user-mode Kernel-Process: image names) started.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn set_user_feeder_active() {
    USER_FEEDER_ACTIVE.store(true, Ordering::Release);
}

/// Called after the process cache was updated by a feeder session.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn notify_registration() {
    SIGNAL.notify();
}

/// A new process generation took `pid`: a timeout recorded for the previous one no longer
/// suppresses the wait.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn forget_timeout(pid: u64) {
    TIMED_OUT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .forget(pid);
}

/// Wait for a feeder session to register `pid`; `check` reads the wanted cache value.
/// `needs_kernel`: the value (command line) only comes from the kernel cache session,
/// otherwise either feeder session counts. Returns `None` at once when no suitable feeder
/// is active or `pid` timed out within the last [`NEGATIVE_TTL`]; after [`begin_shutdown`]
/// it returns after one `check`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn wait_for_registration<T>(
    pid: u64,
    needs_kernel: bool,
    check: impl FnMut() -> Option<T>,
) -> Option<T> {
    let kernel = KERNEL_FEEDER_ACTIVE.load(Ordering::Acquire);
    let user = USER_FEEDER_ACTIVE.load(Ordering::Acquire);
    if !(kernel || (user && !needs_kernel)) {
        return None;
    }
    let lock = || TIMED_OUT.lock().unwrap_or_else(|e| e.into_inner());
    if !lock().should_wait(pid, Instant::now()) {
        return None;
    }
    let found = SIGNAL.wait_for(FEEDER_WAIT_MAX, check);
    // an aborted wait is not evidence that the PID never registers
    if found.is_none() && !SIGNAL.is_aborted() {
        lock().record_timeout(pid, Instant::now());
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;
    use std::sync::Arc;

    #[test]
    fn immediate_hit_does_not_wait() {
        let signal = RegistrationSignal::new();
        let started = Instant::now();
        assert_eq!(signal.wait_for(Duration::from_secs(5), || Some(7)), Some(7));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn notification_returns_early_with_the_value() {
        let signal = Arc::new(RegistrationSignal::new());
        let value = Arc::new(AtomicU32::new(0));
        let (signal2, value2) = (signal.clone(), value.clone());
        let feeder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            value2.store(42, Ordering::SeqCst);
            signal2.notify();
        });
        let started = Instant::now();
        let got = signal.wait_for(Duration::from_secs(10), || {
            match value.load(Ordering::SeqCst) {
                0 => None,
                v => Some(v),
            }
        });
        feeder.join().unwrap();
        assert_eq!(got, Some(42));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn unrelated_notifications_keep_waiting_until_timeout() {
        let signal = Arc::new(RegistrationSignal::new());
        let signal2 = signal.clone();
        let noisy = std::thread::spawn(move || {
            for _ in 0..5 {
                std::thread::sleep(Duration::from_millis(10));
                signal2.notify();
            }
        });
        let started = Instant::now();
        let got: Option<u32> = signal.wait_for(Duration::from_millis(120), || None);
        noisy.join().unwrap();
        assert_eq!(got, None);
        assert!(started.elapsed() >= Duration::from_millis(100));
    }

    #[test]
    fn timeout_returns_none() {
        let signal = RegistrationSignal::new();
        let started = Instant::now();
        let got: Option<u32> = signal.wait_for(Duration::from_millis(60), || None);
        assert_eq!(got, None);
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn abort_wakes_a_pending_wait_at_once() {
        let signal = Arc::new(RegistrationSignal::new());
        let signal2 = signal.clone();
        let waiter = std::thread::spawn(move || {
            let started = Instant::now();
            let got: Option<u32> = signal2.wait_for(Duration::from_secs(30), || None);
            (got, started.elapsed())
        });
        std::thread::sleep(Duration::from_millis(50));
        signal.abort();
        let (got, waited) = waiter.join().unwrap();
        assert_eq!(got, None);
        assert!(waited < Duration::from_secs(5), "waited {waited:?}");
    }

    #[test]
    fn wait_after_abort_checks_once_and_does_not_block() {
        let signal = RegistrationSignal::new();
        signal.abort();
        assert!(signal.is_aborted());
        let started = Instant::now();
        // a value already in the cache is still returned
        assert_eq!(
            signal.wait_for(Duration::from_secs(30), || Some(9)),
            Some(9)
        );
        let got: Option<u32> = signal.wait_for(Duration::from_secs(30), || None);
        assert_eq!(got, None);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn negative_cache_suppresses_second_wait_until_ttl() {
        let mut pids = TimedOutPids::default();
        let t0 = Instant::now();
        assert!(pids.should_wait(100, t0));
        pids.record_timeout(100, t0);
        assert!(!pids.should_wait(100, t0 + Duration::from_secs(1)));
        assert!(pids.should_wait(101, t0 + Duration::from_secs(1)));
        assert!(pids.should_wait(100, t0 + NEGATIVE_TTL));
        // expired entry was dropped
        assert_eq!(pids.len(), 0);
    }

    #[test]
    fn negative_cache_is_bounded_and_prunes_by_age() {
        let mut pids = TimedOutPids::default();
        let t0 = Instant::now();
        for pid in 0..NEGATIVE_MAX_ENTRIES as u64 {
            pids.record_timeout(pid, t0 + Duration::from_millis(pid));
        }
        assert_eq!(pids.len(), NEGATIVE_MAX_ENTRIES);

        // all still young: the oldest (pid 0) is evicted to make room
        let t1 = t0 + Duration::from_secs(2);
        pids.record_timeout(5000, t1);
        assert_eq!(pids.len(), NEGATIVE_MAX_ENTRIES);
        assert!(pids.should_wait(0, t1));
        assert!(!pids.should_wait(5000, t1));

        // all old: expired entries are pruned
        let t2 = t0 + NEGATIVE_TTL + Duration::from_secs(5);
        pids.record_timeout(6000, t2);
        assert_eq!(pids.len(), 1);
    }
}
