//! Memory budgets of an instance: the kernel sets them from its `runtime` section, protocols
//! take from them.

use std::any::Any;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

/// What the receive windows of all QUIC connections of an instance together may grow by beyond
/// the windows they start with, and who is told of changes.
#[derive(Default)]
pub struct QuicWindowBudget {
    budget: Mutex<Budget>,
    /// What the QUIC implementation keeps of it: the credit its connections draw from.
    credit: OnceLock<Arc<dyn Any + Send + Sync>>,
}

#[derive(Default)]
struct Budget {
    /// `None` for the default, [`default_quic_window_budget`].
    bytes: Option<u64>,
    watchers: Vec<Box<dyn Fn(u64) + Send + Sync>>,
}

impl QuicWindowBudget {
    fn budget(&self) -> MutexGuard<'_, Budget> {
        self.budget
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Sets the budget, `None` for the default, and tells those that watch it.
    pub fn set(&self, bytes: Option<u64>) {
        let mut budget = self.budget();
        budget.bytes = bytes;
        if budget.watchers.is_empty() {
            return;
        }
        let bytes = bytes.unwrap_or_else(default_quic_window_budget);
        for watch in &budget.watchers {
            watch(bytes);
        }
    }

    /// The budget in bytes, after calling `watch` with it now and on every change.
    pub fn watch(&self, watch: Box<dyn Fn(u64) + Send + Sync>) -> u64 {
        let mut budget = self.budget();
        let bytes = budget.bytes.unwrap_or_else(default_quic_window_budget);
        watch(bytes);
        budget.watchers.push(watch);
        bytes
    }

    /// The credit the QUIC implementation made of this budget, made by `make` the first time.
    pub fn credit<T: Any + Send + Sync>(&self, make: impl FnOnce() -> Arc<T>) -> Arc<T> {
        Arc::clone(self.credit.get_or_init(|| make()))
            .downcast()
            .unwrap_or_else(|_| panic!("one kind of QUIC credit per budget"))
    }
}

/// The budget of the instance whose configuration `services` belong to; one of its own, at the
/// default, outside an instance.
pub fn of(services: &ours_api::Services) -> Arc<QuicWindowBudget> {
    services.get::<QuicWindowBudget>().unwrap_or_default()
}

/// A 64th of the machine's memory, between 4 and 16 MiB: one connection reaches its full window
/// on a long fat path, and many together hold no more than a small router can spare.
pub fn default_quic_window_budget() -> u64 {
    const MIB: u64 = 1024 * 1024;
    static DEFAULT: OnceLock<u64> = OnceLock::new();
    *DEFAULT.get_or_init(|| {
        memory_total().map_or(16 * MIB, |total| (total / 64).clamp(4 * MIB, 16 * MIB))
    })
}

/// `MemTotal` of `/proc/meminfo`, in bytes.
fn memory_total() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kib.checked_mul(1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchers_follow_the_budget() {
        use ours_atomic64::AtomicU64;
        use std::sync::atomic::Ordering::Relaxed;
        let seen = Arc::new(AtomicU64::new(0));
        let default = default_quic_window_budget();
        assert!((4 << 20..=16 << 20).contains(&default), "{default}");
        let (budget, other) = (QuicWindowBudget::default(), QuicWindowBudget::default());
        let watcher = Arc::clone(&seen);
        assert_eq!(
            budget.watch(Box::new(move |bytes| watcher.store(bytes, Relaxed))),
            default
        );
        assert_eq!(seen.load(Relaxed), default);
        budget.set(Some(1 << 20));
        assert_eq!(seen.load(Relaxed), 1 << 20);
        other.set(Some(2 << 20));
        assert_eq!(seen.load(Relaxed), 1 << 20, "another budget moved this one");
        budget.set(None);
        assert_eq!(seen.load(Relaxed), default);
    }
}
