//! Opt-in, bounded diagnostics. No payloads or protocol secrets are collected.
use ours_api::Metadata;
use ours_api::lock;
use ours_api::route::Traced;
use ours_atomic64::AtomicU64;
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Instant, SystemTime},
};

const ACTIVE: usize = 4096;
/// How many finished connections are kept, and as many of those that failed besides.
const HISTORY: usize = 256;
/// How many different flows wait for who takes their traffic.
const SPENT: usize = 4096;
const TRACE_BYTES: usize = 8 * 1024 * 1024;
pub const TRACE_LIMIT: usize = 128;
/// The outbound a flow answered by the DNS module records, which no configuration names.
pub const DNS_OUTBOUND: &str = "dns-out";

/// Who refused a connection or failed to open it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Blame {
    /// A rule by its index, or the route's final.
    Rule(Option<usize>),
    /// The filter, by its rule.
    Adblock(String),
    /// An outbound, by the address of its server if it has one.
    Server {
        address: Option<String>,
        tag: String,
    },
    /// The destination itself, reached without a server.
    Site { address: String, tag: String },
    /// The upstream that did not resolve the name, and the DNS rule that chose it.
    Dns {
        upstream: String,
        rule: Option<usize>,
    },
    /// A group none of whose members can take the connection.
    Group(String),
}

/// What traffic is counted by once its connection is gone.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Flow {
    pub inbound: Arc<str>,
    pub user: Option<Arc<str>>,
    /// `None` for what no longer fits: the traffic of many flows in one.
    pub source: Option<IpAddr>,
    /// The last outbound of the chain.
    pub exit: String,
}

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
    /// The revision of the configuration that routed it.
    pub revision: u64,
    pub blame: Option<Blame>,
    /// `key` when the server closed it as one that does not take the credentials.
    pub warning: Option<&'static str>,
    /// The names a DNS flow asked for last, the newest first.
    pub queries: Vec<String>,
    /// The bytes [`Monitor::take_traffic`] has already given away.
    taken: (u64, u64),
}
impl Sample {
    /// Whether it is kept among the failures: a refusal by a rule is what was asked for, and there
    /// are as many as blocked requests.
    fn failed(&self) -> bool {
        self.warning.is_some()
            || (matches!(self.state.as_str(), "failed" | "error")
                && !matches!(self.blame, Some(Blame::Rule(_))))
    }
    /// The bytes since the last time they were taken, and what to count them by.
    fn take(&mut self) -> Option<(Flow, (u64, u64))> {
        let moved = self.up.get();
        let new = (
            moved.0.saturating_sub(self.taken.0),
            moved.1.saturating_sub(self.taken.1),
        );
        if new == (0, 0) {
            return None;
        }
        self.taken = moved;
        let exit = self.chain.last()?;
        if exit == DNS_OUTBOUND {
            return None;
        }
        let flow = Flow {
            inbound: Arc::clone(&self.metadata.inbound),
            user: self.metadata.learned().user.clone(),
            source: Some(self.metadata.source.ip().to_canonical()),
            exit: exit.clone(),
        };
        Some((flow, new))
    }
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
    fn get(&self) -> (u64, u64) {
        (
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed),
        )
    }
}
#[derive(Default)]
struct Records {
    active: HashMap<usize, Sample>,
    history: VecDeque<Sample>,
    failures: VecDeque<Sample>,
    trace_bytes: usize,
    /// Bytes up and down of the connections that finished, so that a total never goes back.
    finished: (u64, u64),
    /// What finished connections moved since the traffic was last taken.
    spent: HashMap<Flow, (u64, u64)>,
}
impl Records {
    fn spend(&mut self, flow: Flow, (up, down): (u64, u64)) {
        let flow = if self.spent.len() < SPENT || self.spent.contains_key(&flow) {
            flow
        } else {
            Flow::default()
        };
        let spent = self.spent.entry(flow).or_default();
        spent.0 += up;
        spent.1 += down;
    }
}
#[derive(Default)]
pub struct Monitor {
    records: Mutex<Records>,
    pub omitted: AtomicU64,
    /// The configuration connections are routed by.
    revision: AtomicU64,
    /// When that configuration took over.
    since: Mutex<Option<SystemTime>>,
    pub usage: crate::usage::Usage,
}
impl Monitor {
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Relaxed)
    }
    /// The next configuration routes from now on. Told by the dispatcher as it switches: what it
    /// routes before the reload is through must not count as routed by the old one.
    pub fn rerouted(&self) {
        self.switch(self.revision() + 1);
    }
    /// Names the configuration that routes `revision`; gives when it took over.
    pub fn set_revision(&self, revision: u64) -> SystemTime {
        let since = *lock(&self.since);
        match since {
            Some(since) if self.revision() == revision => since,
            _ => self.switch(revision),
        }
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "compared with the times of log lines, which carry the host's"
    )]
    fn switch(&self, revision: u64) -> SystemTime {
        let now = SystemTime::now();
        *lock(&self.since) = Some(now);
        self.revision.store(revision, Ordering::Relaxed);
        now
    }
    /// The bytes up and down every tracked connection moved since the last call.
    pub fn take_traffic(&self) -> HashMap<Flow, (u64, u64)> {
        let mut records = lock(&self.records);
        let live: Vec<_> = records
            .active
            .values_mut()
            .filter_map(Sample::take)
            .collect();
        for (flow, moved) in live {
            records.spend(flow, moved);
        }
        std::mem::take(&mut records.spent)
    }
    pub fn register(&self, metadata: Arc<Metadata>) {
        let mut records = lock(&self.records);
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
                revision: self.revision(),
                blame: None,
                warning: None,
                queries: vec![],
                taken: (0, 0),
            },
        );
    }
    pub fn update(&self, id: usize, f: impl FnOnce(&mut Sample)) {
        let mut records = lock(&self.records);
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
        lock(&self.records)
            .active
            .get(&id)
            .map(|s| Arc::clone(&s.up))
    }
    pub fn finish(&self, id: usize) {
        let mut records = lock(&self.records);
        let records = &mut *records;
        if let Some(mut record) = records.active.remove(&id) {
            records.finished.0 += record.up.up.load(Ordering::Relaxed);
            records.finished.1 += record.up.down.load(Ordering::Relaxed);
            self.usage.finish(&record);
            if let Some((flow, moved)) = record.take() {
                records.spend(flow, moved);
            }
            record.closed = true;
            record.elapsed_ms = record.started.elapsed().as_millis() as u64;
            if matches!(record.state.as_str(), "active" | "dialing" | "routing") {
                record.state = "closed".into();
            }
            let kept = if record.failed() {
                &mut records.failures
            } else {
                &mut records.history
            };
            if kept.len() == HISTORY
                && let Some(old) = kept.pop_front()
            {
                records.trace_bytes -= trace_bytes(&old.trace);
            }
            kept.push_back(record);
        }
    }
    /// The connections a snapshot holds, and the bytes up and down of every tracked one so far.
    pub fn summary(&self) -> (usize, u64, u64) {
        let records = lock(&self.records);
        let (mut up, mut down) = records.finished;
        for sample in records.active.values() {
            up += sample.up.up.load(Ordering::Relaxed);
            down += sample.up.down.load(Ordering::Relaxed);
        }
        let shown = records.active.len() + records.history.len() + records.failures.len();
        (shown, up, down)
    }
    pub fn snapshot(&self) -> Vec<Sample> {
        let records = lock(&self.records);
        let mut samples: Vec<_> = records
            .active
            .values()
            .chain(records.history.iter())
            .chain(records.failures.iter())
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
    fn failures_outlive_ordinary_connections_and_refusals_by_rules() {
        let monitor = Monitor::default();
        let run = |id, change: &dyn Fn(&mut Sample)| {
            monitor.register(metadata(id));
            monitor.update(id, change);
            monitor.finish(id);
        };
        run(0, &|s| s.state = "failed".into());
        run(1, &|s| s.warning = Some("key"));
        for id in 2..302 {
            run(id, &|s| s.state = "active".into());
        }
        for id in 302..602 {
            run(id, &|s| {
                s.state = "rejected".into();
                s.blame = Some(Blame::Rule(Some(1)));
            });
        }
        // What `final: block` refuses fails to open.
        for id in 602..902 {
            run(id, &|s| {
                s.state = "failed".into();
                s.blame = Some(Blame::Rule(None));
            });
        }
        let samples = monitor.snapshot();
        assert_eq!(samples.len(), HISTORY + 2);
        assert_eq!(monitor.summary().0, HISTORY + 2);
        let kept: Vec<_> = samples[HISTORY..].iter().map(|s| s.metadata.id).collect();
        assert_eq!(kept, [1, 0]);
        assert_eq!(samples[HISTORY].state, "closed");
    }
    #[test]
    fn traffic_is_taken_once_while_a_connection_lives_and_when_it_ends() {
        let monitor = Monitor::default();
        let through = |id, exit: &str| {
            monitor.register(metadata(id));
            monitor.update(id, |s| s.chain = vec!["group".into(), exit.into()]);
            monitor.counters(id).unwrap()
        };
        let one = through(1, "de");
        let two = through(2, "de");
        through(3, DNS_OUTBOUND).set(500, 500);
        let taken = |monitor: &Monitor| {
            let taken = monitor.take_traffic();
            assert!(taken.keys().all(|flow| flow.exit == "de"), "{taken:?}");
            taken.into_values().next()
        };
        one.set(10, 100);
        two.set(1, 2);
        assert_eq!(taken(&monitor), Some((11, 102)));
        assert_eq!(taken(&monitor), None);
        one.set(15, 100);
        monitor.finish(1);
        monitor.finish(3);
        two.set(1, 5);
        assert_eq!(taken(&monitor), Some((5, 3)));
        monitor.finish(2);
        assert_eq!(taken(&monitor), None);
    }
    #[test]
    fn traffic_of_too_many_flows_is_kept_together() {
        let mut records = Records::default();
        for n in 0..SPENT as u32 + 10 {
            let flow = Flow {
                source: Some(IpAddr::V4(n.into())),
                ..Flow::default()
            };
            records.spend(flow, (1, 2));
        }
        assert_eq!(records.spent.len(), SPENT + 1);
        assert_eq!(records.spent[&Flow::default()], (10, 20));
    }
    #[test]
    fn a_connection_keeps_the_revision_that_routed_it() {
        let monitor = Monitor::default();
        let first = monitor.set_revision(1);
        monitor.register(metadata(1));
        monitor.rerouted();
        monitor.register(metadata(2));
        // The revision the dispatcher switched to is named again once the reload is through.
        let second = monitor.set_revision(2);
        assert!(second >= first);
        assert_eq!(monitor.set_revision(2), second);
        let revisions: Vec<_> = monitor.snapshot().iter().map(|s| s.revision).collect();
        assert_eq!(revisions, [2, 1]);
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
        assert!(lock(&monitor.records).trace_bytes <= TRACE_BYTES);
        for id in 0..200 {
            monitor.finish(id);
        }
        for id in 200..200 + HISTORY {
            monitor.register(metadata(id));
            monitor.finish(id);
        }
        assert_eq!(lock(&monitor.records).trace_bytes, 0);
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
