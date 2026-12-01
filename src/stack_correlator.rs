//! Kernel StackWalk event correlation.
//!
//! StackWalk events carry the original event's QPC timestamp in the payload (`EventTimeStamp`,
//! bytes 0–7). Sealighter enables `PROCESS_TRACE_MODE_RAW_TIMESTAMP` in ferrisetw so
//! `EventRecord::raw_timestamp()` uses the same QPC units. Pending events are matched by
//! **exact QPC equality**, preferring the StackWalk `(stack_pid, stack_tid, processor)`
//! identity when multiple events share a QPC tick under load.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde_json::Value;

use crate::filters::PredicateBox;

pub const INVALID_ETW_ID: u32 = u32::MAX;
const STALE_TIMEOUT: Duration = Duration::from_millis(2000);

/// Work deferred until StackWalk correlation supplies the real caller PID.
#[derive(Clone)]
pub struct PostCorrelationWork {
    pub process_name_filter: Option<Arc<PredicateBox>>,
    pub command_line_filter: Option<Arc<PredicateBox>>,
    pub enrich_header_process_name: bool,
    pub enrich_header_process_command_line: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CorrelationKey {
    PidTid { pid: u32, tid: u32 },
}

struct PendingEntry {
    stored_at: Instant,
    event_timestamp: i64,
    event: Value,
    #[allow(dead_code)]
    post_correlation: Option<PostCorrelationWork>,
}

pub struct StackCorrelationBuffer {
    pending: Mutex<HashMap<CorrelationKey, VecDeque<PendingEntry>>>,
    pending_count: Mutex<HashMap<CorrelationKey, u32>>,
    pending_cpu: Mutex<HashMap<u16, VecDeque<PendingEntry>>>,
    pending_cpu_count: Mutex<HashMap<u16, u32>>,
}

impl StackCorrelationBuffer {
    pub fn new() -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            pending_count: Mutex::new(HashMap::new()),
            pending_cpu: Mutex::new(HashMap::new()),
            pending_cpu_count: Mutex::new(HashMap::new()),
        }
    }

    pub fn store(
        &self,
        pid: u32,
        tid: u32,
        processor: u16,
        event_timestamp: i64,
        event: Value,
        post_correlation: Option<PostCorrelationWork>,
    ) {
        let entry = PendingEntry {
            stored_at: Instant::now(),
            event_timestamp,
            event,
            post_correlation,
        };

        if header_ids_valid(pid, tid) {
            self.push_pid_tid(CorrelationKey::PidTid { pid, tid }, entry);
            return;
        }

        // Orphan-header events (typical for system_call) are bucketed by CPU only.
        // consume() matches using StackWalk (stack_pid, stack_tid, processor) + QPC.
        {
            let mut queues = self.pending_cpu.lock();
            queues.entry(processor).or_default().push_back(entry);
        }
        {
            let mut counts = self.pending_cpu_count.lock();
            *counts.entry(processor).or_insert(0) += 1;
        }
    }

    pub fn consume(
        &self,
        stack_pid: u32,
        stack_tid: u32,
        processor: u16,
        stack_qpc: u64,
        _stackwalk_header_ts: i64,
    ) -> Option<(Value, Option<PostCorrelationWork>)> {
        let qpc = i64::try_from(stack_qpc).unwrap_or(i64::MAX);

        // Valid-header events are stored in the PID/TID bucket; match them first so an
        // orphan syscall on the same (processor, QPC) is not consumed by mistake.
        if header_ids_valid(stack_pid, stack_tid) {
            if let Some(entry) = self.take_qpc_from_pid_tid(
                CorrelationKey::PidTid {
                    pid: stack_pid,
                    tid: stack_tid,
                },
                qpc,
            ) {
                return Some(entry);
            }
        }

        // Orphan-header syscalls (typical for system_call) are stored on the CPU queue.
        if let Some(entry) = self.take_qpc_from_cpu(processor, qpc) {
            return Some(entry);
        }

        if let Some(entry) = self.take_by_qpc_cpu(qpc) {
            return Some(entry);
        }

        self.take_by_qpc_pid_tid(qpc)
    }

    fn take_qpc_from_pid_tid(
        &self,
        key: CorrelationKey,
        qpc: i64,
    ) -> Option<(Value, Option<PostCorrelationWork>)> {
        let mut queues = self.pending.lock();
        let mut counts = self.pending_count.lock();
        let queue = queues.get_mut(&key)?;
        let idx = queue.iter().position(|e| e.event_timestamp == qpc)?;
        let entry = queue.remove(idx).expect("position was valid");
        if queue.is_empty() {
            queues.remove(&key);
        }
        if let Some(n) = counts.get_mut(&key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.remove(&key);
            }
        }
        Some((entry.event, entry.post_correlation))
    }

    fn take_qpc_from_cpu(
        &self,
        processor: u16,
        qpc: i64,
    ) -> Option<(Value, Option<PostCorrelationWork>)> {
        let mut queues = self.pending_cpu.lock();
        let mut counts = self.pending_cpu_count.lock();
        let queue = queues.get_mut(&processor)?;
        let idx = queue.iter().position(|e| e.event_timestamp == qpc)?;
        let entry = queue.remove(idx).expect("position was valid");
        if queue.is_empty() {
            queues.remove(&processor);
        }
        if let Some(n) = counts.get_mut(&processor) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.remove(&processor);
            }
        }
        Some((entry.event, entry.post_correlation))
    }

    fn take_by_qpc_pid_tid(&self, qpc: i64) -> Option<(Value, Option<PostCorrelationWork>)> {
        let mut queues = self.pending.lock();
        let mut counts = self.pending_count.lock();

        let mut matched_key: Option<CorrelationKey> = None;
        let mut taken: Option<(Value, Option<PostCorrelationWork>)> = None;

        for (key, queue) in queues.iter_mut() {
            if let Some(idx) = queue.iter().position(|e| e.event_timestamp == qpc) {
                let entry = queue.remove(idx).expect("position was valid");
                taken = Some((entry.event, entry.post_correlation));
                matched_key = Some(*key);
                break;
            }
        }

        let key = matched_key?;
        if queues.get(&key).is_some_and(|q| q.is_empty()) {
            queues.remove(&key);
        }
        if let Some(n) = counts.get_mut(&key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.remove(&key);
            }
        }
        taken
    }

    fn take_by_qpc_cpu(&self, qpc: i64) -> Option<(Value, Option<PostCorrelationWork>)> {
        let mut queues = self.pending_cpu.lock();
        let mut counts = self.pending_cpu_count.lock();

        let mut matched_processor: Option<u16> = None;
        let mut taken: Option<(Value, Option<PostCorrelationWork>)> = None;

        for (processor, queue) in queues.iter_mut() {
            if let Some(idx) = queue.iter().position(|e| e.event_timestamp == qpc) {
                let entry = queue.remove(idx).expect("position was valid");
                taken = Some((entry.event, entry.post_correlation));
                matched_processor = Some(*processor);
                break;
            }
        }

        let processor = matched_processor?;
        if queues.get(&processor).is_some_and(|q| q.is_empty()) {
            queues.remove(&processor);
        }
        if let Some(n) = counts.get_mut(&processor) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.remove(&processor);
            }
        }
        taken
    }

    fn push_pid_tid(&self, key: CorrelationKey, entry: PendingEntry) {
        {
            let mut map = self.pending.lock();
            map.entry(key).or_default().push_back(entry);
        }
        {
            let mut counts = self.pending_count.lock();
            *counts.entry(key).or_insert(0) += 1;
        }
    }

    pub fn flush_stale(&self) -> Vec<Value> {
        let mut stale = Vec::new();

        {
            let mut map = self.pending.lock();
            let mut counts = self.pending_count.lock();
            for (key, queue) in map.iter_mut() {
                let mut removed = 0u32;
                while queue
                    .front()
                    .is_some_and(|entry| entry.stored_at.elapsed() > STALE_TIMEOUT)
                {
                    if let Some(entry) = queue.pop_front() {
                        if let Some(entry) = stale_entry(entry) {
                            stale.push(entry);
                        }
                        removed += 1;
                    }
                }
                if removed > 0 {
                    if let Some(n) = counts.get_mut(key) {
                        *n = n.saturating_sub(removed);
                        if *n == 0 {
                            counts.remove(key);
                        }
                    }
                }
            }
            map.retain(|_, q| !q.is_empty());
        }

        {
            let mut queues = self.pending_cpu.lock();
            let mut counts = self.pending_cpu_count.lock();
            for (processor, queue) in queues.iter_mut() {
                let mut removed = 0u32;
                while queue
                    .front()
                    .is_some_and(|entry| entry.stored_at.elapsed() > STALE_TIMEOUT)
                {
                    if let Some(entry) = queue.pop_front() {
                        if let Some(entry) = stale_entry(entry) {
                            stale.push(entry);
                        }
                        removed += 1;
                    }
                }
                if removed > 0 {
                    if let Some(n) = counts.get_mut(processor) {
                        *n = n.saturating_sub(removed);
                        if *n == 0 {
                            counts.remove(processor);
                        }
                    }
                }
            }
            queues.retain(|_, q| !q.is_empty());
        }

        stale
    }

    pub fn drain_all(&self) -> Vec<Value> {
        let mut drained = Vec::new();

        {
            let mut map = self.pending.lock();
            self.pending_count.lock().clear();
            drained.extend(
                map.drain()
                    .flat_map(|(_, queue)| queue.into_iter().filter_map(stale_entry)),
            );
        }

        {
            let mut queues = self.pending_cpu.lock();
            self.pending_cpu_count.lock().clear();
            drained.extend(
                queues
                    .drain()
                    .flat_map(|(_, queue)| queue.into_iter().filter_map(stale_entry)),
            );
        }

        drained
    }
}

fn stale_entry(entry: PendingEntry) -> Option<Value> {
    if entry.post_correlation.as_ref().is_some_and(|work| {
        work.process_name_filter.is_some() || work.command_line_filter.is_some()
    }) {
        tracing::debug!(
            "Dropping event without StackWalk (deferred process-identity filter could not run)"
        );
        return None;
    }
    Some(entry.event)
}

impl Default for StackCorrelationBuffer {
    fn default() -> Self {
        Self::new()
    }
}

pub fn header_ids_valid(pid: u32, tid: u32) -> bool {
    pid != 0 && pid != INVALID_ETW_ID && tid != 0 && tid != INVALID_ETW_ID
}

/// True when process-name filter / header enrichment must wait for StackWalk correlation.
///
/// Requires an active correlator, an unusable ETW header PID/TID, and no configured
/// property PID on the event. When this is false, those steps run immediately using
/// the header or property PID — StackWalk is only used to attach `stack_trace`.
pub fn needs_deferred_process_identity(
    header_pid: u32,
    header_tid: u32,
    property_pid: Option<u64>,
    has_correlator: bool,
) -> bool {
    has_correlator && !header_ids_valid(header_pid, header_tid) && property_pid.is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn make_event(label: &str) -> Value {
        json!({ "label": label })
    }

    #[test]
    fn exact_qpc_match_only() {
        let buf = StackCorrelationBuffer::new();
        buf.store(10, 20, 0, 42_000, make_event("a"), None);
        buf.store(10, 20, 0, 99_000, make_event("b"), None);
        assert_eq!(buf.consume(10, 20, 0, 42_000, 0).unwrap().0["label"], "a");
        assert!(buf.consume(10, 20, 0, 50_000, 0).is_none());
        assert_eq!(buf.consume(10, 20, 0, 99_000, 0).unwrap().0["label"], "b");
    }

    #[test]
    fn needs_deferred_process_identity_gating() {
        assert!(!needs_deferred_process_identity(10, 20, None, true));
        assert!(needs_deferred_process_identity(
            INVALID_ETW_ID,
            INVALID_ETW_ID,
            None,
            true
        ));
        assert!(!needs_deferred_process_identity(
            INVALID_ETW_ID,
            INVALID_ETW_ID,
            None,
            false
        ));
        assert!(!needs_deferred_process_identity(
            INVALID_ETW_ID,
            INVALID_ETW_ID,
            Some(1234),
            true
        ));
    }

    #[test]
    fn valid_header_not_stolen_by_orphan_on_same_cpu_qpc() {
        let buf = StackCorrelationBuffer::new();
        buf.store(
            INVALID_ETW_ID,
            INVALID_ETW_ID,
            0,
            42_000,
            make_event("orphan"),
            None,
        );
        buf.store(10, 20, 0, 42_000, make_event("valid"), None);
        assert_eq!(
            buf.consume(10, 20, 0, 42_000, 0).unwrap().0["label"],
            "valid"
        );
    }

    #[test]
    fn orphan_qpc_match_via_cpu_processor() {
        let buf = StackCorrelationBuffer::new();
        buf.store(
            INVALID_ETW_ID,
            INVALID_ETW_ID,
            3,
            77_000,
            make_event("x"),
            None,
        );
        assert_eq!(buf.consume(100, 200, 3, 77_000, 0).unwrap().0["label"], "x");
    }

    #[test]
    fn stale_flush_drops_deferred_process_name_filter() {
        use std::sync::Arc;

        let buf = StackCorrelationBuffer::new();
        let filter =
            Arc::new(Box::new(|_event: &Value| -> bool { true }) as crate::filters::PredicateBox);
        buf.store(
            INVALID_ETW_ID,
            INVALID_ETW_ID,
            0,
            1,
            make_event("pending"),
            Some(PostCorrelationWork {
                process_name_filter: Some(filter),
                command_line_filter: None,
                enrich_header_process_name: false,
                enrich_header_process_command_line: false,
            }),
        );
        std::thread::sleep(STALE_TIMEOUT + Duration::from_millis(20));
        assert!(buf.flush_stale().is_empty());
    }

    #[test]
    fn stale_flush_drops_deferred_command_line_filter() {
        use std::sync::Arc;

        let buf = StackCorrelationBuffer::new();
        let filter =
            Arc::new(Box::new(|_event: &Value| -> bool { true }) as crate::filters::PredicateBox);
        buf.store(
            INVALID_ETW_ID,
            INVALID_ETW_ID,
            0,
            2,
            make_event("pending"),
            Some(PostCorrelationWork {
                process_name_filter: None,
                command_line_filter: Some(filter),
                enrich_header_process_name: false,
                enrich_header_process_command_line: false,
            }),
        );
        std::thread::sleep(STALE_TIMEOUT + Duration::from_millis(20));
        assert!(buf.flush_stale().is_empty());
    }

    #[test]
    fn stale_flush_emits_when_only_enrichment_deferred() {
        let buf = StackCorrelationBuffer::new();
        buf.store(
            INVALID_ETW_ID,
            INVALID_ETW_ID,
            0,
            1,
            make_event("pending"),
            Some(PostCorrelationWork {
                process_name_filter: None,
                command_line_filter: None,
                enrich_header_process_name: true,
                enrich_header_process_command_line: false,
            }),
        );
        std::thread::sleep(STALE_TIMEOUT + Duration::from_millis(20));
        let stale = buf.flush_stale();
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0]["label"], "pending");
    }
}
