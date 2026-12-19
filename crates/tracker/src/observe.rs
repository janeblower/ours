//! Opt-in, bounded diagnostics. No payloads or protocol secrets are collected.
use ours_api::Metadata;
use ours_api::route::Traced;
use ours_atomic64::AtomicU64;
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, atomic::Ordering},
    time::Instant,
};

const ACTIVE: usize = 4096;
const HISTORY: usize = 256;
const TRACE_BYTES: usize = 8 * 1024 * 1024;
pub const TRACE_LIMIT: usize = 128;

#[derive(Clone)]
pub struct Sample {
    pub metadata: Arc<Metadata>,
    pub chain: Vec<String>,
    pub trace: Vec<Traced>,
    /// What the connection does now: `routing`, `dialing`, `active`, `closed`, `rejected`,
    /// `failed` (the outbound did not open) or `error`; the dashboard words them.
    pub state: String,
    /// Why, for the states that have one: the reject method or what refused it, the error.
    pub reason: String,
    pub started: Instant,
    pub elapsed_ms: u64,
    pub up: Arc<Counters>,
    pub closed: bool,
    pub trace_truncated: bool,
}
#[derive(Default)]
pub struct Counters {
    pub up: AtomicU64,
    pub down: AtomicU64,
}
impl Counters {
    pub fn set(&self, up: u64, down: u64) {
        self.up.store(up, Ordering::Relaxed);
        self.down.store(down, Ordering::Relaxed);
    }
}
#[derive(Default)]
struct Records {
    active: HashMap<usize, Sample>,
    history: VecDeque<Sample>,
    trace_bytes: usize,
    /// Bytes up and down of the connections that finished, so that a total never goes back.
    finished: (u64, u64),
}
#[derive(Default)]
pub struct Monitor {
    records: Mutex<Records>,
    pub omitted: AtomicU64,
}
impl Monitor {
    pub fn register(&self, metadata: Arc<Metadata>) {
        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        if records.active.len() >= ACTIVE {
            self.omitted.fetch_add(1, Ordering::Relaxed);
            return;
        }
        records.active.insert(
            metadata.id,
            Sample {
                metadata,
                chain: vec![],
                trace: vec![],
                state: "routing".into(),
                reason: String::new(),
                started: Instant::now(),
                elapsed_ms: 0,
                up: Arc::default(),
                closed: false,
                trace_truncated: false,
            },
        );
    }
    pub fn update(&self, id: usize, f: impl FnOnce(&mut Sample)) {
        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let budget = records.trace_bytes;
        if let Some(record) = records.active.get_mut(&id) {
            let old = trace_bytes(&record.trace);
            f(record);
            bound_trace(&mut record.trace);
            if budget - old + trace_bytes(&record.trace) > TRACE_BYTES {
                record.trace = Vec::new();
                record.trace_truncated = true;
            }
            records.trace_bytes = budget - old + trace_bytes(&record.trace);
        }
    }
    pub fn counters(&self, id: usize) -> Option<Arc<Counters>> {
        self.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active
            .get(&id)
            .map(|s| Arc::clone(&s.up))
    }
    pub fn finish(&self, id: usize) {
        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut record) = records.active.remove(&id) {
            records.finished.0 += record.up.up.load(Ordering::Relaxed);
            records.finished.1 += record.up.down.load(Ordering::Relaxed);
            record.closed = true;
            record.elapsed_ms = record.started.elapsed().as_millis() as u64;
            if matches!(record.state.as_str(), "active" | "dialing" | "routing") {
                record.state = "closed".into();
            }
            if records.history.len() == HISTORY
                && let Some(old) = records.history.pop_front()
            {
                records.trace_bytes -= trace_bytes(&old.trace);
            }
            records.history.push_back(record);
        }
    }
    /// The connections a snapshot holds, and the bytes up and down of every tracked one so far.
    pub fn summary(&self) -> (usize, u64, u64) {
        let records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let (mut up, mut down) = records.finished;
        for sample in records.active.values() {
            up += sample.up.up.load(Ordering::Relaxed);
            down += sample.up.down.load(Ordering::Relaxed);
        }
        (records.active.len() + records.history.len(), up, down)
    }
    pub fn snapshot(&self) -> Vec<Sample> {
        let records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let mut samples: Vec<_> = records
            .active
            .values()
            .chain(records.history.iter())
            .cloned()
            .collect();
        for s in &mut samples {
            if !s.closed {
                s.elapsed_ms = s.started.elapsed().as_millis() as u64;
            }
        }
        samples.sort_by_key(|s| std::cmp::Reverse(s.metadata.id));
        samples
    }
}

fn trace_bytes(trace: &Vec<Traced>) -> usize {
    trace.capacity() * std::mem::size_of::<Traced>()
        + trace
            .iter()
            .map(|t| t.rule.capacity() + t.why.capacity() + t.action.capacity())
            .sum::<usize>()
}

/// Bound retained text as well as the number of entries (UTF-8 safe).
pub fn bound_trace(trace: &mut Vec<Traced>) {
    trace.truncate(TRACE_LIMIT);
    for t in trace {
        for text in [&mut t.rule, &mut t.why, &mut t.action] {
            if text.len() > 256 {
                text.truncate(text.floor_char_boundary(256));
                text.push('…');
                text.shrink_to_fit();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn metadata(id: usize) -> Arc<Metadata> {
        let addr = "127.0.0.1:1".parse().unwrap();
        let mut m = Metadata::new(
            "in".into(),
            "test",
            ours_api::Network::Tcp,
            addr,
            addr.into(),
        );
        m.id = id;
        Arc::new(m)
    }
    #[test]
    fn capacity_never_blocks_forwarding_and_history_evicts_oldest() {
        let monitor = Monitor::default();
        for id in 0..ACTIVE + 10 {
            monitor.register(metadata(id));
        }
        assert_eq!(monitor.omitted.load(Ordering::Relaxed), 10);
        assert_eq!(monitor.snapshot().len(), ACTIVE);
        let counters = monitor.counters(0).unwrap();
        counters.set(10, 20);
        monitor.finish(0);
        monitor.finish(0);
        let sample = monitor
            .snapshot()
            .into_iter()
            .find(|s| s.metadata.id == 0)
            .unwrap();
        assert!(sample.closed);
        assert_eq!(sample.up.down.load(Ordering::Relaxed), 20);
        for id in 1..ACTIVE {
            monitor.finish(id);
        }
        let samples = monitor.snapshot();
        assert_eq!(samples.len(), HISTORY);
        assert!(
            samples
                .iter()
                .all(|s| s.closed && s.metadata.id >= ACTIVE - HISTORY)
        );
    }
    #[test]
    fn trace_memory_budget_is_reclaimed_after_history_eviction() {
        let monitor = Monitor::default();
        let step = Traced {
            index: 0,
            rule: "r".repeat(256),
            matched: true,
            why: "w".repeat(256),
            action: "a".repeat(256),
        };
        for id in 0..200 {
            monitor.register(metadata(id));
            monitor.update(id, |s| s.trace = vec![step.clone(); TRACE_LIMIT]);
        }
        assert!(monitor.snapshot().iter().any(|s| s.trace_truncated));
        assert!(
            monitor
                .records
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .trace_bytes
                <= TRACE_BYTES
        );
        for id in 0..200 {
            monitor.finish(id);
        }
        for id in 200..200 + HISTORY {
            monitor.register(metadata(id));
            monitor.finish(id);
        }
        assert_eq!(
            monitor
                .records
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .trace_bytes,
            0
        );
        monitor.register(metadata(1000));
        monitor.update(1000, |s| s.trace = vec![step]);
        assert_eq!(
            monitor
                .snapshot()
                .iter()
                .find(|s| s.metadata.id == 1000)
                .unwrap()
                .trace
                .len(),
            1
        );
    }
    #[test]
    fn trace_text_limit_preserves_utf8() {
        let t = Traced {
            index: 0,
            rule: "я".repeat(500),
            matched: true,
            why: "x".repeat(500),
            action: "route".into(),
        };
        let mut trace = vec![t; TRACE_LIMIT + 10];
        bound_trace(&mut trace);
        assert_eq!(trace.len(), TRACE_LIMIT);
        assert!(trace[0].rule.len() <= 259);
        assert!(trace[0].rule.ends_with('…'));
    }
}
