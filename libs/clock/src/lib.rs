//! The time of an instance: the system clock moved by the offset its `ntp` service measured
//! last, as sing's `ntp.TimeFuncFromContext`. Whatever checks a peer's time or certificate reads
//! it, so a router without a battery-backed clock still agrees with the world.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ours_atomic64::AtomicU64;

/// The clock of one instance; clones share it. The system's own time until an offset is set.
#[derive(Clone, Default)]
pub struct Clock {
    /// The offset in nanoseconds, as the bits of an `i64`.
    offset: Arc<AtomicU64>,
}

impl Clock {
    /// The system time moved by the current offset.
    pub fn now(&self) -> SystemTime {
        self.offset().apply(SystemTime::now())
    }

    /// Seconds since the Unix epoch by [`Clock::now`].
    pub fn unix_seconds(&self) -> u64 {
        self.now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs())
    }

    pub fn offset(&self) -> ClockOffset {
        ClockOffset::from_nanos(i128::from(self.offset.load(Ordering::Relaxed) as i64))
    }

    /// Makes `offset` the one [`Clock::now`] applies; beyond ±292 years it is clamped.
    pub fn set_offset(&self, offset: ClockOffset) {
        let nanos = offset
            .as_nanos()
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        self.offset.store(nanos as u64, Ordering::Relaxed);
    }
}

impl std::fmt::Debug for Clock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Clock").field(&self.offset()).finish()
    }
}

/// How far the local clock is from the server's: added to the local time, it gives the server's.
///
/// Signed, unlike [`Duration`]: a local clock that runs ahead needs a negative offset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockOffset(i128);

impl ClockOffset {
    pub fn from_nanos(nanos: i128) -> ClockOffset {
        ClockOffset(nanos)
    }

    pub fn as_nanos(self) -> i128 {
        self.0
    }

    /// `time` moved by the offset.
    pub fn apply(self, time: SystemTime) -> SystemTime {
        let nanos = u64::try_from(self.0.unsigned_abs()).unwrap_or(u64::MAX);
        let magnitude = Duration::new(nanos / 1_000_000_000, (nanos % 1_000_000_000) as u32);
        if self.0 >= 0 {
            time + magnitude
        } else {
            time - magnitude
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_follows_the_offset() {
        let clock = Clock::default();
        let other = Clock::default();
        clock.set_offset(ClockOffset::from_nanos(-3_600_000_000_000));
        assert_eq!(other.offset(), ClockOffset::default());
        let behind = SystemTime::now().duration_since(clock.now()).unwrap();
        assert!(
            behind >= Duration::from_secs(3599) && behind <= Duration::from_secs(3601),
            "{behind:?}"
        );
        clock.set_offset(ClockOffset::from_nanos(i128::MAX));
        assert_eq!(clock.offset().as_nanos(), i128::from(i64::MAX));
        clock.set_offset(ClockOffset::default());
        assert_eq!(clock.offset(), ClockOffset::default());
    }
}
