//! Replay protection for the salts a 2022 client opens a request with.
//!
//! sing-box keeps every salt it has seen for 60 seconds in a map and drops a second use of one;
//! a salt older than the window is forgotten and may be accepted again. The same filter guards
//! the UDP session ids, through the senders' packet windows, not here.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a salt is remembered. Salt reuse after it is a client that restarted, not a replay:
/// the timestamp check rejects a request older than 30 seconds anyway.
pub const REPLAY_WINDOW: Duration = Duration::from_secs(60);

/// How many salts are remembered at most. Past it the older half is forgotten: a flood of new
/// connections then weakens the filter for its window instead of taking all the memory.
const MAX_SALTS: usize = 1 << 18;

pub struct ReplayFilter {
    seen: Mutex<HashMap<Vec<u8>, Instant>>,
    last_clean: Mutex<Instant>,
}

impl ReplayFilter {
    pub fn new() -> ReplayFilter {
        ReplayFilter {
            seen: Mutex::new(HashMap::new()),
            last_clean: Mutex::new(Instant::now()),
        }
    }

    /// Records `salt` and says whether it is new. The window's expiry runs on the call that
    /// arrives after it, as `replay.NewSimple` cleans on the first check past the interval.
    pub fn check(&self, salt: &[u8]) -> bool {
        let now = Instant::now();
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut last_clean = self
            .last_clean
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if now.duration_since(*last_clean) > REPLAY_WINDOW {
            seen.retain(|_, added| now.duration_since(*added) <= REPLAY_WINDOW);
            *last_clean = now;
        }
        if seen.contains_key(salt) {
            return false;
        }
        if seen.len() >= MAX_SALTS {
            forget_older_half(&mut seen);
        }
        seen.insert(salt.to_vec(), now);
        true
    }

    /// How many salts are remembered, for tests.
    pub fn len(&self) -> usize {
        self.seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn forget_older_half<K>(seen: &mut HashMap<K, Instant>) {
    let mut added: Vec<Instant> = seen.values().copied().collect();
    let middle = added.len() / 2;
    let cutoff = *added.select_nth_unstable(middle).1;
    seen.retain(|_, at| *at > cutoff);
}

impl Default for ReplayFilter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_salt_is_accepted_once() {
        let filter = ReplayFilter::new();
        assert!(filter.check(b"first salt"));
        assert!(!filter.check(b"first salt"));
        assert!(filter.check(b"another salt"));
        assert_eq!(filter.len(), 2);
    }

    #[test]
    fn an_expired_salt_is_forgotten() {
        let filter = ReplayFilter::new();
        assert!(filter.check(b"salt"));
        // Age it past the window without waiting: the filter reads its own clock, so the entry is
        // stamped by hand and the next check cleans it.
        {
            let mut seen = filter
                .seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            seen.insert(
                b"salt".to_vec(),
                Instant::now() - REPLAY_WINDOW - Duration::from_secs(1),
            );
        }
        {
            let mut last_clean = filter
                .last_clean
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *last_clean = Instant::now() - REPLAY_WINDOW - Duration::from_secs(1);
        }
        assert!(
            filter.check(b"fresh"),
            "the cleaning call still accepts its own salt"
        );
        assert_eq!(filter.len(), 1);
    }

    #[test]
    fn the_filter_stays_bounded() {
        let filter = ReplayFilter::new();
        for salt in 0..MAX_SALTS as u32 + 10 {
            assert!(filter.check(&salt.to_be_bytes()), "salt {salt} is new");
        }
        assert!(filter.len() <= MAX_SALTS, "{} salts kept", filter.len());
        assert!(
            !filter.check(&(MAX_SALTS as u32 + 9).to_be_bytes()),
            "the newest salt is still a replay"
        );
    }
}
