//! Wait for a blocking job on a worker thread without losing responsiveness to a stop request.
//!
//! Startup runs steps that can take a minute (PDB downloads, process rundown). Running them on
//! the calling thread would make the Ctrl+C flag invisible until they finish. Instead the job
//! runs on a detached worker thread and the caller waits on a channel in short slices,
//! checking the cancel predicate between slices. A cancelled wait abandons the worker; the
//! process exit at the end of `main` does not wait for detached threads.

use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

/// How often a cancellable wait re-checks its cancel predicate.
pub const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Result of [`run_cancellable`] / [`wait_cancellable`].
#[derive(Debug, PartialEq, Eq)]
pub enum WaitOutcome<T> {
    /// The worker finished and produced a value.
    Done(T),
    /// The cancel predicate fired first; the worker is still running and was abandoned.
    Cancelled,
    /// The worker ended without producing a value (it panicked).
    WorkerLost,
}

/// Wait for a value from `rx`, checking `is_cancelled` at least every `poll`.
///
/// A value that is already available wins over a cancel request that arrived at the same
/// time.
pub fn wait_cancellable<T>(
    rx: &mpsc::Receiver<T>,
    is_cancelled: impl Fn() -> bool,
    poll: Duration,
) -> WaitOutcome<T> {
    loop {
        match rx.recv_timeout(poll) {
            Ok(value) => return WaitOutcome::Done(value),
            Err(RecvTimeoutError::Disconnected) => return WaitOutcome::WorkerLost,
            Err(RecvTimeoutError::Timeout) => {
                if is_cancelled() {
                    return WaitOutcome::Cancelled;
                }
            }
        }
    }
}

/// Run `job` on a detached, named worker thread and wait for its result, returning
/// [`WaitOutcome::Cancelled`] within `poll` of `is_cancelled` becoming true.
pub fn run_cancellable<T, F>(
    thread_name: &str,
    job: F,
    is_cancelled: impl Fn() -> bool,
    poll: Duration,
) -> std::io::Result<WaitOutcome<T>>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name(thread_name.to_string())
        .spawn(move || {
            // The receiver is gone when the wait was cancelled; the result is then unwanted.
            let _ = tx.send(job());
        })?;
    Ok(wait_cancellable(&rx, is_cancelled, poll))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    #[test]
    fn returns_worker_value() {
        let outcome =
            run_cancellable("test-done", || 42, || false, Duration::from_millis(10)).unwrap();
        assert_eq!(outcome, WaitOutcome::Done(42));
    }

    #[test]
    fn cancel_returns_promptly_while_worker_still_runs() {
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_setter = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            cancel_setter.store(true, Ordering::Relaxed);
        });

        let started = Instant::now();
        let outcome = run_cancellable(
            "test-cancel",
            || {
                std::thread::sleep(Duration::from_secs(30));
                1
            },
            || cancel.load(Ordering::Relaxed),
            Duration::from_millis(10),
        )
        .unwrap();
        assert_eq!(outcome, WaitOutcome::Cancelled);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cancelled wait took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn already_cancelled_returns_without_waiting_for_worker() {
        let started = Instant::now();
        let outcome = run_cancellable(
            "test-precancelled",
            || {
                std::thread::sleep(Duration::from_secs(30));
            },
            || true,
            Duration::from_millis(10),
        )
        .unwrap();
        assert_eq!(outcome, WaitOutcome::Cancelled);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn finished_value_wins_over_cancel() {
        let (tx, rx) = mpsc::channel();
        tx.send("ready").unwrap();
        let outcome = wait_cancellable(&rx, || true, Duration::from_millis(10));
        assert_eq!(outcome, WaitOutcome::Done("ready"));
    }

    #[test]
    fn panicking_worker_is_reported_as_lost() {
        let outcome = run_cancellable::<(), _>(
            "test-panic",
            || panic!("worker failure (expected in test)"),
            || false,
            Duration::from_millis(10),
        )
        .unwrap();
        assert_eq!(outcome, WaitOutcome::WorkerLost);
    }
}
