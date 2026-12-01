use parking_lot::{Condvar, Mutex};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Configuration for a single event buffer.
#[derive(Debug, Clone)]
pub struct EventBufferConfig {
    pub event_id: u32,
    pub max_before_buffering: u32,
    pub properties_to_compare: Vec<String>,
}

/// A single buffered event entry.
struct BufferedEvent {
    json_event: Value,
    count: u32,
}

/// Per-trace buffer state for one event ID.
struct EventBuffer {
    config: EventBufferConfig,
    event_count: u32,
    buffered_events: Vec<BufferedEvent>,
}

/// The global buffer manager.
pub struct BufferManager {
    /// Map from trace_name -> list of event buffers
    buffers: Arc<Mutex<HashMap<String, Vec<EventBuffer>>>>,
}

impl BufferManager {
    pub fn new() -> Self {
        Self {
            buffers: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Register buffer configs for a trace.
    pub fn add_buffer_configs(&self, trace_name: &str, configs: Vec<EventBufferConfig>) {
        let mut buffers = self.buffers.lock();
        let entry = buffers.entry(trace_name.to_string()).or_default();
        for config in configs {
            entry.push(EventBuffer {
                config,
                event_count: 0,
                buffered_events: Vec::new(),
            });
        }
    }

    /// Try to buffer an event. Returns true if the event was suppressed from
    /// immediate output (it is counted and emitted later by [`Self::flush_all`],
    /// on a timer through [`BufferFlusher`] and at shutdown),
    /// false if it should be output immediately. The first `max_before_buffering`
    /// events per event ID pass through; later events are grouped by
    /// `properties_to_compare`.
    pub fn try_buffer(&self, trace_name: &str, event: &Value) -> bool {
        let mut buffers = self.buffers.lock();
        let trace_buffers = match buffers.get_mut(trace_name) {
            Some(b) => b,
            None => return false,
        };

        let event_id = event
            .get("header")
            .and_then(|h| h.get("event_id"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;

        for buffer in trace_buffers.iter_mut() {
            if buffer.config.event_id != event_id {
                continue;
            }

            if buffer.event_count < buffer.config.max_before_buffering {
                buffer.event_count += 1;
                return false; // Let it through
            }

            // We're buffering. Check if we have a matching buffered event.
            let mut matched = false;
            for buffered in buffer.buffered_events.iter_mut() {
                let mut fields_match = true;
                for prop in &buffer.config.properties_to_compare {
                    let event_val = event
                        .get("properties")
                        .and_then(|p| p.get(prop))
                        .map(|v| v.to_string())
                        .unwrap_or_default();
                    let buffered_val = buffered
                        .json_event
                        .get("properties")
                        .and_then(|p| p.get(prop))
                        .map(|v| v.to_string())
                        .unwrap_or_default();
                    if event_val != buffered_val {
                        fields_match = false;
                        break;
                    }
                }
                if fields_match {
                    buffered.count += 1;
                    matched = true;
                    break;
                }
            }

            if !matched {
                // Add as new buffered group; the representative is the first suppressed event
                buffer.buffered_events.push(BufferedEvent {
                    json_event: event.clone(),
                    count: 1,
                });
            }

            return true; // Suppress immediate output
        }

        false
    }

    /// Drain every suppressed-event group and return one representative event per
    /// group, with `header.buffered_count` set to the number of events that were
    /// suppressed into that group. Groups are cleared and the pass-through counters
    /// restart, so `max_before_buffering` means "this many events per flush interval".
    /// Returns an empty list (and writes nothing) when no group is buffered.
    pub fn flush_all(&self) -> Vec<Value> {
        let mut flushed = Vec::new();
        let mut buffers = self.buffers.lock();
        for trace_buffers in buffers.values_mut() {
            for buffer in trace_buffers.iter_mut() {
                for buffered in std::mem::take(&mut buffer.buffered_events) {
                    let mut event = buffered.json_event;
                    if let Some(header) = event.get_mut("header") {
                        header["buffered_count"] = Value::from(buffered.count);
                    }
                    flushed.push(event);
                }
                buffer.event_count = 0;
            }
        }
        flushed
    }

    /// `true` when at least one trace registered a buffer rule.
    pub fn has_buffers(&self) -> bool {
        !self.buffers.lock().is_empty()
    }
}

/// When the next timed flush is due. Pure: callers pass the current time in.
#[derive(Debug, Clone, Copy)]
struct FlushSchedule {
    interval: Duration,
    next_due: Instant,
}

impl FlushSchedule {
    fn new(interval: Duration, now: Instant) -> Self {
        Self {
            interval,
            next_due: now + interval,
        }
    }

    fn is_due(&self, now: Instant) -> bool {
        now >= self.next_due
    }

    fn time_until_due(&self, now: Instant) -> Duration {
        self.next_due.saturating_duration_since(now)
    }

    /// Schedule the next flush one full interval after the one that just ran.
    fn advance(&mut self, now: Instant) {
        self.next_due = now + self.interval;
    }
}

/// Background thread that flushes the buffered groups every `interval` and hands each
/// flushed event to `sink`. Dropping it stops and joins the thread; it does not flush
/// once more, so callers run a final [`BufferManager::flush_all`] after dropping it.
pub struct BufferFlusher {
    stop: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl BufferFlusher {
    pub fn start<F>(
        manager: Arc<BufferManager>,
        interval: Duration,
        sink: F,
    ) -> std::io::Result<Self>
    where
        F: Fn(Value) + Send + 'static,
    {
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let thread_stop = stop.clone();
        let handle = std::thread::Builder::new()
            .name("sealighter-buffer-flush".to_string())
            .spawn(move || {
                let mut schedule = FlushSchedule::new(interval, Instant::now());
                loop {
                    {
                        let (stopped, wakeup) = &*thread_stop;
                        let mut stopped = stopped.lock();
                        let wait = schedule.time_until_due(Instant::now());
                        if !*stopped && !wait.is_zero() {
                            wakeup.wait_for(&mut stopped, wait);
                        }
                        if *stopped {
                            return;
                        }
                    }
                    if !schedule.is_due(Instant::now()) {
                        continue; // spurious wakeup
                    }
                    for event in manager.flush_all() {
                        sink(event);
                    }
                    schedule.advance(Instant::now());
                }
            })?;
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for BufferFlusher {
    fn drop(&mut self) {
        {
            let (stopped, wakeup) = &*self.stop;
            *stopped.lock() = true;
            wakeup.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event(id: u32, image: &str) -> Value {
        json!({ "header": { "event_id": id }, "properties": { "ImageName": image } })
    }

    fn manager(max_before_buffering: u32) -> Arc<BufferManager> {
        let m = Arc::new(BufferManager::new());
        m.add_buffer_configs(
            "T",
            vec![EventBufferConfig {
                event_id: 1,
                max_before_buffering,
                properties_to_compare: vec!["ImageName".to_string()],
            }],
        );
        m
    }

    #[test]
    fn flush_groups_with_counts_and_restarts_pass_through() {
        let m = manager(1);
        assert!(!m.try_buffer("T", &event(1, "a"))); // passes through
        assert!(m.try_buffer("T", &event(1, "a")));
        assert!(m.try_buffer("T", &event(1, "a")));
        assert!(m.try_buffer("T", &event(1, "b")));

        let mut flushed = m.flush_all();
        flushed.sort_by_key(|e| e["properties"]["ImageName"].as_str().map(str::to_owned));
        assert_eq!(flushed.len(), 2);
        assert_eq!(flushed[0]["header"]["buffered_count"], 2);
        assert_eq!(flushed[1]["header"]["buffered_count"], 1);
        assert!(m.flush_all().is_empty(), "groups were drained");

        // The pass-through counter restarted: the next event is written again.
        assert!(!m.try_buffer("T", &event(1, "a")));
        assert!(m.try_buffer("T", &event(1, "a")));
    }

    #[test]
    fn schedule_is_due_exactly_one_interval_after_the_last_flush() {
        let t0 = Instant::now();
        let interval = Duration::from_secs(30);
        let mut schedule = FlushSchedule::new(interval, t0);
        assert!(!schedule.is_due(t0));
        assert!(!schedule.is_due(t0 + Duration::from_secs(29)));
        assert_eq!(
            schedule.time_until_due(t0 + Duration::from_secs(10)),
            Duration::from_secs(20)
        );
        assert!(schedule.is_due(t0 + interval));
        assert_eq!(
            schedule.time_until_due(t0 + Duration::from_secs(45)),
            Duration::ZERO
        );

        // A flush that ran late (at 45 s) pushes the next one a full interval out.
        let ran_at = t0 + Duration::from_secs(45);
        schedule.advance(ran_at);
        assert!(!schedule.is_due(ran_at + Duration::from_secs(29)));
        assert!(schedule.is_due(ran_at + interval));
    }

    #[test]
    fn flusher_writes_buffered_groups_on_a_timer_and_stops_on_drop() {
        let m = manager(0);
        let flushed: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_target = flushed.clone();
        let flusher = BufferFlusher::start(m.clone(), Duration::from_millis(20), move |e| {
            sink_target.lock().push(e)
        })
        .expect("thread starts");

        // Nothing buffered: nothing is written.
        std::thread::sleep(Duration::from_millis(100));
        assert!(flushed.lock().is_empty());

        assert!(m.try_buffer("T", &event(1, "a")));
        assert!(m.try_buffer("T", &event(1, "a")));
        // A timer tick may land between the two calls, so the two events can arrive as one
        // group of 2 or two groups of 1; the counts always add up.
        let total = |flushed: &Mutex<Vec<Value>>| -> u64 {
            flushed
                .lock()
                .iter()
                .map(|e| e["header"]["buffered_count"].as_u64().unwrap_or(0))
                .sum()
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while total(&flushed) < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(total(&flushed), 2);

        drop(flusher); // joins; must not hang
        let written = flushed.lock().len();
        assert!(m.try_buffer("T", &event(1, "b")));
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(
            flushed.lock().len(),
            written,
            "stopped flusher no longer flushes"
        );
        assert_eq!(
            m.flush_all().len(),
            1,
            "shutdown flush still finds the group"
        );
    }
}
