//! Counters of what the process served, for the Admin API's `metrics` in Prometheus' text format.
//!
//! Each thread counts into a table of its own, which only it writes and the rendering reads:
//! counting takes a lock no other thread holds but for the moment of a scrape. Nothing is counted
//! until [`enable`]. Connections are counted when they are dispatched and opened, their bytes when
//! they close.

use ours_atomic64::AtomicU64;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

/// What is counted: the key it is counted under, the metric it is shown as, the label the
/// counted name goes in and the labels it adds, and its help.
struct Metric {
    key: &'static str,
    name: &'static str,
    label: &'static str,
    extra: &'static str,
    help: &'static str,
}

const METRICS: &[Metric] = &[
    Metric {
        key: "inbound",
        name: "ours_inbound_connections_total",
        label: "inbound",
        extra: "",
        help: "Connections an inbound dispatched.",
    },
    Metric {
        key: "inbound_refused",
        name: "ours_inbound_refused_total",
        label: "inbound",
        extra: "",
        help: "Connections an inbound closed before dispatching them: failed handshakes and authentication, probes.",
    },
    Metric {
        key: "inbound_rejected",
        name: "ours_inbound_rejected_total",
        label: "inbound",
        extra: "",
        help: "Connections an inbound dispatched that a rule, the route's final or a veto refused.",
    },
    Metric {
        key: "inbound_failed",
        name: "ours_inbound_errors_total",
        label: "inbound",
        extra: "",
        help: "Connections an inbound dispatched that failed before an outbound: a name that did not resolve, a sniff that failed, an outbound that is gone.",
    },
    Metric {
        key: "inbound_up",
        name: "ours_inbound_bytes_total",
        label: "inbound",
        extra: "direction=\"up\"",
        help: "Bytes of closed connections by inbound, up from the client or down to it.",
    },
    Metric {
        key: "inbound_down",
        name: "ours_inbound_bytes_total",
        label: "inbound",
        extra: "direction=\"down\"",
        help: "",
    },
    Metric {
        key: "outbound",
        name: "ours_outbound_connections_total",
        label: "outbound",
        extra: "",
        help: "Connections routed to an outbound.",
    },
    Metric {
        key: "outbound_failed",
        name: "ours_outbound_errors_total",
        label: "outbound",
        extra: "",
        help: "Connections an outbound failed to open.",
    },
    Metric {
        key: "outbound_up",
        name: "ours_outbound_bytes_total",
        label: "outbound",
        extra: "direction=\"up\"",
        help: "Bytes of closed connections by outbound, up to the server or down from it.",
    },
    Metric {
        key: "outbound_down",
        name: "ours_outbound_bytes_total",
        label: "outbound",
        extra: "direction=\"down\"",
        help: "",
    },
    Metric {
        key: "exit",
        name: "ours_exit_connections_total",
        label: "outbound",
        extra: "",
        help: "Connections by the outbound that carried them, a group's member rather than the group.",
    },
    Metric {
        key: "exit_failed",
        name: "ours_exit_errors_total",
        label: "outbound",
        extra: "",
        help: "Connections the outbound that was to carry them failed to open.",
    },
    Metric {
        key: "exit_up",
        name: "ours_exit_bytes_total",
        label: "outbound",
        extra: "direction=\"up\"",
        help: "Bytes of closed connections by the outbound that carried them.",
    },
    Metric {
        key: "exit_down",
        name: "ours_exit_bytes_total",
        label: "outbound",
        extra: "direction=\"down\"",
        help: "",
    },
    Metric {
        key: "user",
        name: "ours_user_connections_total",
        label: "user",
        extra: "",
        help: "Connections of an authenticated user.",
    },
    Metric {
        key: "user_up",
        name: "ours_user_bytes_total",
        label: "user",
        extra: "direction=\"up\"",
        help: "Bytes of closed connections by user.",
    },
    Metric {
        key: "user_down",
        name: "ours_user_bytes_total",
        label: "user",
        extra: "direction=\"down\"",
        help: "",
    },
];

type Table = HashMap<&'static str, HashMap<Box<str>, u64>>;

static ENABLED: AtomicBool = AtomicBool::new(false);
/// The build and when counting started, for `ours_build_info` and `ours_start_time_seconds`: a
/// scrape tells a restart, after which the counters begin again, and the version that runs.
static STARTED: std::sync::OnceLock<(String, String, u64)> = std::sync::OnceLock::new();
static PANICS: AtomicU64 = AtomicU64::new(0);
static LOG_LOST: AtomicU64 = AtomicU64::new(0);
/// The tables of the threads that count, and what the threads that ended counted.
type Tables = (Vec<Arc<Mutex<Table>>>, Table);
static TABLES: LazyLock<Mutex<Tables>> = LazyLock::new(Default::default);

struct Local(Arc<Mutex<Table>>);

impl Drop for Local {
    fn drop(&mut self) {
        let mut tables = lock(&TABLES);
        tables.0.retain(|table| !Arc::ptr_eq(table, &self.0));
        let ended = std::mem::take(&mut *lock(&self.0));
        for (key, counted) in ended {
            let kept = tables.1.entry(key).or_default();
            for (name, value) in counted {
                *kept.entry(name).or_default() += value;
            }
        }
    }
}

thread_local! {
    static LOCAL: Local = {
        let table = Arc::new(Mutex::new(Table::new()));
        lock(&TABLES).0.push(Arc::clone(&table));
        Local(table)
    };
}

/// Starts counting, for the build of `version` and `commit`.
#[expect(
    clippy::disallowed_methods,
    reason = "the start of the process on the host's clock, as Prometheus' process_start_time_seconds"
)]
pub fn enable(version: &str, commit: &str) {
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let _ = STARTED.set((version.to_string(), commit.to_string(), started));
    ENABLED.store(true, Ordering::Relaxed);
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Counts a panic; from the panic hook, which must not wait on a lock the panicking code held.
pub fn panicked() {
    PANICS.fetch_add(1, Ordering::Relaxed);
}

/// Counts log lines that never reached the log: its output refused them or did not keep up.
pub fn log_lost(lines: u64) {
    LOG_LOST.fetch_add(lines, Ordering::Relaxed);
}

/// Adds `value` to what `key` (one of [`METRICS`]) counted for `name`.
pub fn add(key: &'static str, name: &str, value: u64) {
    // A key no metric shows would be counted and never rendered: a typo fails the tests instead.
    debug_assert!(
        METRICS.iter().any(|metric| metric.key == key),
        "no metric counts `{key}`"
    );
    if !enabled() || value == 0 {
        return;
    }
    let _ = LOCAL.try_with(|local| {
        let mut table = lock(&local.0);
        let counted = table.entry(key).or_default();
        match counted.get_mut(name) {
            Some(counted) => *counted += value,
            None => {
                counted.insert(name.into(), value);
            }
        }
    });
}

/// The counters in Prometheus' text format, with `live` connections as a gauge.
pub fn render(live: u64) -> String {
    let mut sums: BTreeMap<(&'static str, Box<str>), u64> = BTreeMap::new();
    {
        let tables = lock(&TABLES);
        let mut add = |table: &Table| {
            for (key, counted) in table {
                for (name, value) in counted {
                    *sums.entry((key, name.clone())).or_default() += value;
                }
            }
        };
        add(&tables.1);
        for table in &tables.0 {
            add(&lock(table));
        }
    }
    let mut text = String::new();
    let _ = writeln!(
        text,
        "# HELP ours_connections Connections open now.\n# TYPE ours_connections gauge\nours_connections {live}"
    );
    if let Some((version, commit, started)) = STARTED.get() {
        let _ = writeln!(
            text,
            "# HELP ours_build_info The build that runs.\n# TYPE ours_build_info gauge\nours_build_info{{version=\"{}\",commit=\"{}\"}} 1\n# HELP ours_start_time_seconds When the process started, Unix seconds.\n# TYPE ours_start_time_seconds gauge\nours_start_time_seconds {started}",
            escape(version),
            escape(commit)
        );
    }
    let panics = PANICS.load(Ordering::Relaxed);
    let _ = writeln!(
        text,
        "# HELP ours_panics_total Panics, each a bug; one in a connection closes only that connection.\n# TYPE ours_panics_total counter\nours_panics_total {panics}"
    );
    let lost = LOG_LOST.load(Ordering::Relaxed);
    let _ = writeln!(
        text,
        "# HELP ours_log_lost_total Log lines that never reached the log: its output refused them or did not keep up.\n# TYPE ours_log_lost_total counter\nours_log_lost_total {lost}"
    );
    for metric in METRICS {
        if !metric.help.is_empty() {
            let _ = writeln!(
                text,
                "# HELP {} {}\n# TYPE {} counter",
                metric.name, metric.help, metric.name
            );
        }
        let counted = sums
            .range((metric.key, Box::from(""))..)
            .take_while(|((key, _), _)| *key == metric.key);
        for ((_, name), value) in counted {
            let extra = if metric.extra.is_empty() {
                String::new()
            } else {
                format!(",{}", metric.extra)
            };
            let _ = writeln!(
                text,
                "{}{{{}=\"{}\"{extra}}} {value}",
                metric.name,
                metric.label,
                escape(name)
            );
        }
    }
    text
}

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Locks `mutex`, taking the data of a holder that panicked: nothing here leaves it torn.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "no metric counts `inboud`")]
    fn a_key_no_metric_shows_is_refused() {
        add("inboud", "in", 1);
    }

    #[test]
    fn counts_of_every_thread_are_summed_and_kept_when_it_ends() {
        add("outbound", "a\"b", 100);
        assert!(!enabled(), "nothing is counted yet");
        enable("1.0", "abc");
        add("outbound", "a\"b", 2);
        std::thread::spawn(|| add("outbound", "a\"b", 3))
            .join()
            .unwrap();
        add("outbound_up", "a\"b", 10);
        panicked();
        let text = render(4);
        for line in [
            "ours_connections 4",
            "ours_outbound_connections_total{outbound=\"a\\\"b\"} 5",
            "ours_outbound_bytes_total{outbound=\"a\\\"b\",direction=\"up\"} 10",
            "ours_panics_total 1",
            "ours_build_info{version=\"1.0\",commit=\"abc\"} 1",
            "# TYPE ours_outbound_bytes_total counter",
        ] {
            assert!(text.lines().any(|l| l == line), "no `{line}` in:\n{text}");
        }
        assert_eq!(
            text.matches("# TYPE ours_outbound_bytes_total").count(),
            1,
            "{text}"
        );
    }
}
