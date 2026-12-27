//! The time of an instance: the system clock moved by the offset its `ntp` service measured
//! last, as sing's `ntp.TimeFuncFromContext`. Whatever checks a peer's time or certificate reads
//! it, so a router without a battery-backed clock still agrees with the world.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ours_atomic64::AtomicU64;

/// The clock of one instance; clones share it. The system's own time until an offset is set.
#[derive(Clone, Default)]
pub struct Clock {
    /// The offset in nanoseconds, as the bits of an `i64`.
    offset: Arc<AtomicU64>,
    /// While an offset is set, the time it gave when set and the monotonic instant then: time
    /// goes on from there, so that the system clock stepped later (by another NTP client, say)
    /// does not move it.
    anchor: Arc<Mutex<Option<(SystemTime, Instant)>>>,
}

impl Clock {
    /// The system time moved by the current offset.
    #[expect(clippy::disallowed_methods, reason = "the clock itself")]
    pub fn now(&self) -> SystemTime {
        self.at(SystemTime::now(), Instant::now())
    }

    /// [`Clock::now`] when the system clock reads `system` at the monotonic `instant`.
    fn at(&self, system: SystemTime, instant: Instant) -> SystemTime {
        let anchor = *self.anchor();
        match anchor {
            Some((time, set)) => time + instant.saturating_duration_since(set),
            None => system,
        }
    }

    fn anchor(&self) -> std::sync::MutexGuard<'_, Option<(SystemTime, Instant)>> {
        lock(&self.anchor)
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
    #[expect(clippy::disallowed_methods, reason = "the clock itself")]
    pub fn set_offset(&self, offset: ClockOffset) {
        let nanos = offset
            .as_nanos()
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        let mut anchor = self.anchor();
        self.offset.store(nanos as u64, Ordering::Relaxed);
        *anchor = (nanos != 0).then(|| {
            let offset = ClockOffset::from_nanos(i128::from(nanos));
            (offset.apply(SystemTime::now()), Instant::now())
        });
    }
}

/// Clocks are equal when they are clones of one.
impl PartialEq for Clock {
    fn eq(&self, other: &Clock) -> bool {
        Arc::ptr_eq(&self.offset, &other.offset)
    }
}

impl Eq for Clock {}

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

/// How long from `now` until `every` after `last`, never more than `every`: a clock behind the
/// one that read `last` (a router without a battery before ntp) must not put it off by the lag.
pub fn until_next(last: SystemTime, every: Duration, now: SystemTime) -> Duration {
    (last + every)
        .duration_since(now)
        .map_or(Duration::ZERO, |wait| wait.min(every))
}

/// The months as HTTP dates name them.
pub const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `seconds` since the Unix epoch as `http.TimeFormat` writes them:
/// `Mon, 02 Jan 2006 15:04:05 GMT`.
pub fn http_date(seconds: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{}, {day:02} {} {year:04} {:02}:{:02}:{:02} GMT",
        DAYS[(days % 7) as usize],
        MONTHS[(month - 1) as usize],
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// The date `days` after 1970-01-01 in the proleptic Gregorian calendar: the year, the month
/// (1–12) and the day (1–31). Howard Hinnant's `civil_from_days`.
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_index + 2) / 5 + 1) as u32;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    } as u32;
    (year_of_era + era * 400 + i64::from(month <= 2), month, day)
}

/// The days from 1970-01-01 to the date, negative before it: Howard Hinnant's
/// `days_from_civil`, the inverse of [`civil_from_days`].
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let (month, day) = (i64::from(month), i64::from(day));
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month_index = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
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
    fn the_next_time_is_at_most_an_interval_away() {
        let last = UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        let hour = Duration::from_secs(3600);
        let at = |seconds| last + Duration::from_secs(seconds);
        assert_eq!(until_next(last, hour, at(600)), Duration::from_secs(3000));
        assert_eq!(until_next(last, hour, at(7200)), Duration::ZERO);
        assert_eq!(
            until_next(last, hour, UNIX_EPOCH),
            hour,
            "the clock is behind"
        );
    }

    #[test]
    #[expect(clippy::disallowed_methods, reason = "the clock itself")]
    fn now_follows_the_offset() {
        let clock = Clock::default();
        let other = Clock::default();
        let before = SystemTime::now();
        clock.set_offset(ClockOffset::from_nanos(-3_600_000_000_000));
        assert_eq!(other.offset(), ClockOffset::default());
        let ahead = clock.now() + Duration::from_secs(3600);
        let after = SystemTime::now();
        let slack = Duration::from_secs(1);
        assert!(
            before - slack <= ahead && ahead <= after + slack,
            "{ahead:?} is not between {before:?} and {after:?}"
        );
        clock.set_offset(ClockOffset::from_nanos(i128::MAX));
        assert_eq!(clock.offset().as_nanos(), i128::from(i64::MAX));
        clock.set_offset(ClockOffset::default());
        assert_eq!(clock.offset(), ClockOffset::default());
    }

    #[test]
    fn a_step_of_the_system_clock_does_not_move_the_time() {
        let clock = Clock::default();
        clock.set_offset(ClockOffset::from_nanos(-3_600_000_000_000));
        let (time, set) = clock.anchor().expect("an offset is set");
        let later = set + Duration::from_secs(10);
        let stepped = time + Duration::from_secs(86_400);
        assert_eq!(clock.at(stepped, later), time + Duration::from_secs(10));
        clock.set_offset(ClockOffset::default());
        assert_eq!(clock.at(stepped, later), stepped);
    }

    /// The first is RFC 9110's own example, section 5.6.7.
    #[test]
    fn http_dates_are_written_as_the_rfc_has_them() {
        for (seconds, date) in [
            (784_111_777, "Sun, 06 Nov 1994 08:49:37 GMT"),
            (0, "Thu, 01 Jan 1970 00:00:00 GMT"),
            (1_709_251_199, "Thu, 29 Feb 2024 23:59:59 GMT"),
        ] {
            assert_eq!(http_date(seconds), date);
        }
    }

    #[test]
    fn days_and_dates_convert_both_ways() {
        for (days, date) in [
            (0, (1970, 1, 1)),
            (-1, (1969, 12, 31)),
            (59, (1970, 3, 1)),
            (11_016, (2000, 2, 29)),
            (19_782, (2024, 2, 29)),
            (-719_468, (0, 3, 1)),
            (2_932_896, (9999, 12, 31)),
        ] {
            assert_eq!(civil_from_days(days), date, "{days} days");
            assert_eq!(days_from_civil(date.0, date.1, date.2), days, "{date:?}");
        }
        for days in (-800_000..3_000_000).step_by(97) {
            let (year, month, day) = civil_from_days(days);
            assert_eq!(days_from_civil(year, month, day), days, "{days} days");
        }
    }
}
