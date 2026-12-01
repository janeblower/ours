//! A 2022 header carries the `ntp` service's time, which the peer's 30-second window checks:
//! a router whose own clock is off still gets through. The time is the instance's: a method of
//! another instance keeps its own.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ours_clock::Clock;
use ours_clock::ClockOffset;
use ours_mod_shadowsocks::Method;

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the test compares with the host's time"
)]
fn headers_carry_the_ntp_time() {
    let ahead = Duration::from_secs(3600);
    let clock = Clock::default();
    clock.set_offset(ClockOffset::from_nanos(ahead.as_nanos() as i128));
    let method = |clock: Clock| {
        Method::parse("2022-blake3-aes-128-gcm", "AAAAAAAAAAAAAAAAAAAAAA==")
            .unwrap()
            .with_clock(clock)
    };
    let stamped = method(clock).timestamp();
    let elsewhere = method(Clock::default()).timestamp();
    let system = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expected = system + ahead.as_secs();
    assert!(
        stamped.abs_diff(expected) < 5,
        "stamped {stamped}, the NTP time {expected}"
    );
    assert!(
        elsewhere.abs_diff(system) < 5,
        "another instance stamped {elsewhere}, the system time {system}"
    );
}
