//! Converts ETW header timestamps to readable wall-clock time.
//!
//! Real-time ferrisetw sessions use `PROCESS_TRACE_MODE_RAW_TIMESTAMP` with
//! `ClientContext = 1` (QPC). Header timestamps are then QPC ticks, not FILETIME.
//! StackWalk correlation uses the same raw values; this module maps QPC to RFC3339
//! for JSON output.
//!
//! Tapped sessions may still deliver FILETIME-valued headers; values above
//! [`FILETIME_RAW_MIN`] are formatted as FILETIME without QPC conversion.

#[cfg(windows)]
use time::format_description::well_known::Rfc3339;
#[cfg(windows)]
use windows::Win32::Foundation::FILETIME;
#[cfg(windows)]
use windows::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
#[cfg(windows)]
use windows::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;

/// Smallest plausible raw FILETIME (100 ns since 1601) for 1970-01-01 UTC.
/// QPC counters since boot are far below this, so this separates the two encodings.
pub const FILETIME_RAW_MIN: i64 = 116_444_736_000_000_000;

const SECONDS_BETWEEN_1601_AND_1970: i128 = 11_644_473_600;
const NS_PER_SECOND: i128 = 1_000_000_000;

#[derive(Debug, thiserror::Error)]
pub enum QpcClockError {
    #[error("QueryPerformanceFrequency returned invalid frequency: {0}")]
    InvalidFrequency(i64),
    #[error("{0}")]
    QueryFailed(String),
}

#[cfg(windows)]
pub struct QpcClock {
    baseline_qpc: i64,
    baseline_unix_nanos: i128,
    frequency: i64,
}

#[cfg(windows)]
impl QpcClock {
    /// Sample the current QPC counter and system time to anchor later conversions.
    pub fn new() -> Result<Self, QpcClockError> {
        let mut frequency = 0i64;
        unsafe {
            QueryPerformanceFrequency(&mut frequency).map_err(|e| {
                QpcClockError::QueryFailed(format!("QueryPerformanceFrequency: {e}"))
            })?;
        }
        if frequency <= 0 {
            return Err(QpcClockError::InvalidFrequency(frequency));
        }

        let mut counter = 0i64;
        unsafe {
            QueryPerformanceCounter(&mut counter)
                .map_err(|e| QpcClockError::QueryFailed(format!("QueryPerformanceCounter: {e}")))?;
        }

        let filetime = unsafe { GetSystemTimePreciseAsFileTime() };

        Ok(Self {
            baseline_qpc: counter,
            baseline_unix_nanos: filetime_to_unix_nanos(&filetime),
            frequency,
        })
    }

    /// Format a raw ETW header timestamp for JSON output.
    pub fn format_timestamp(&self, raw: i64) -> String {
        if raw >= FILETIME_RAW_MIN {
            format_filetime_quad(raw)
        } else {
            self.format_qpc(raw)
        }
    }

    fn format_qpc(&self, qpc: i64) -> String {
        match time::OffsetDateTime::from_unix_timestamp_nanos(self.qpc_to_unix_nanos(qpc)) {
            Ok(dt) => dt.format(&Rfc3339).unwrap_or_else(|_| format!("qpc:{qpc}")),
            Err(_) => format!("qpc:{qpc}"),
        }
    }

    pub fn qpc_to_unix_nanos(&self, qpc: i64) -> i128 {
        let delta_qpc = qpc as i128 - self.baseline_qpc as i128;
        let delta_nanos = delta_qpc * NS_PER_SECOND / self.frequency as i128;
        self.baseline_unix_nanos + delta_nanos
    }

    /// Unix nanoseconds of a raw ETW header timestamp (QPC ticks, or FILETIME from tapped
    /// sessions), the same mapping as [`Self::format_timestamp`].
    pub fn raw_to_unix_nanos(&self, raw: i64) -> i128 {
        if raw >= FILETIME_RAW_MIN {
            filetime_quad_to_unix_nanos(raw)
        } else {
            self.qpc_to_unix_nanos(raw)
        }
    }

    #[cfg(test)]
    fn from_baseline(baseline_qpc: i64, baseline_unix_nanos: i128, frequency: i64) -> Self {
        Self {
            baseline_qpc,
            baseline_unix_nanos,
            frequency,
        }
    }
}

/// Stamp of an event for process-generation comparison: its raw header timestamp in unix
/// nanoseconds on one process-wide anchor, so the stamps of events from different sessions
/// compare directly. `None` for a missing timestamp (`raw <= 0`) or if no clock could be
/// built.
#[cfg(windows)]
pub fn event_stamp(raw: i64) -> Option<i64> {
    static CLOCK: std::sync::LazyLock<Option<QpcClock>> =
        std::sync::LazyLock::new(|| QpcClock::new().ok());
    if raw <= 0 {
        return None;
    }
    i64::try_from(CLOCK.as_ref()?.raw_to_unix_nanos(raw)).ok()
}

#[cfg(windows)]
fn filetime_to_unix_nanos(ft: &FILETIME) -> i128 {
    filetime_quad_to_unix_nanos(filetime_to_quad(ft))
}

#[cfg(windows)]
fn filetime_to_quad(ft: &FILETIME) -> i64 {
    let mut quad = ft.dwHighDateTime as i64;
    quad <<= 32;
    quad | ft.dwLowDateTime as i64
}

fn filetime_quad_to_unix_nanos(quad: i64) -> i128 {
    quad as i128 * 100 - SECONDS_BETWEEN_1601_AND_1970 * NS_PER_SECOND
}

fn format_filetime_quad(quad: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp_nanos(filetime_quad_to_unix_nanos(quad)) {
        Ok(dt) => dt
            .format(&Rfc3339)
            .unwrap_or_else(|_| format!("filetime:{quad}")),
        Err(_) => format!("filetime:{quad}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qpc_delta_maps_to_wall_clock_offset() {
        let clock = QpcClock::from_baseline(1_000_000, 1_700_000_000_000_000_000, 10_000_000);
        let nanos = clock.qpc_to_unix_nanos(1_000_000 + 10_000_000);
        assert_eq!(nanos, 1_700_000_000_000_000_000 + NS_PER_SECOND);
    }

    #[test]
    fn filetime_quad_formats_without_qpc_baseline() {
        // 2024-01-01 00:00:00 UTC
        let unix_secs = 1_704_067_200_i64;
        let quad = (unix_secs + 11_644_473_600) * 10_000_000;
        let formatted = format_filetime_quad(quad);
        assert!(formatted.starts_with("2024-01-01T00:00:00"));
    }

    #[test]
    fn filetime_raw_min_separates_qpc_from_filetime() {
        assert!(500_000_000_000_i64 < FILETIME_RAW_MIN);
        assert!(133_032_960_000_000_000_i64 >= FILETIME_RAW_MIN);
    }

    #[test]
    fn raw_timestamps_of_both_encodings_map_to_one_timeline() {
        let clock = QpcClock::from_baseline(1_000_000, 1_700_000_000_000_000_000, 10_000_000);
        // QPC: one second after the baseline
        assert_eq!(
            clock.raw_to_unix_nanos(11_000_000),
            1_700_000_000_000_000_000 + NS_PER_SECOND
        );
        // FILETIME (tapped sessions): unix 2024-01-01 00:00:00 UTC
        let quad = (1_704_067_200_i64 + 11_644_473_600) * 10_000_000;
        assert_eq!(clock.raw_to_unix_nanos(quad), 1_704_067_200 * NS_PER_SECOND);
    }
}
