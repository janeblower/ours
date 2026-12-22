//! Decodes an arbitrary packet: shorter than 48 bytes is refused, anything longer decodes and
//! encodes back to its first 48 bytes. The exchange computed from it and any send and receive
//! instants never panics, never reports a negative round trip, keeps the transmit time it was
//! given to within the fraction's precision, and a validated response has a usable stratum.

#![no_main]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libfuzzer_sys::fuzz_target;
use ours_ntp_wire::{ClockError, Message, NtpTime, answers, exchange};

fn instant(tail: &[u8]) -> SystemTime {
    let mut raw = [0u8; 8];
    raw[..tail.len().min(8)].copy_from_slice(&tail[..tail.len().min(8)]);
    // The 32-bit seconds of the NTP era end in 2036, and instants past it do not round-trip.
    let seconds = u64::from(u32::from_le_bytes(raw[..4].try_into().unwrap())) % 2_085_978_496;
    let nanos = u32::from_le_bytes(raw[4..].try_into().unwrap()) % 1_000_000_000;
    UNIX_EPOCH + Duration::new(seconds, nanos)
}

fuzz_target!(|data: &[u8]| {
    let Ok(message) = Message::decode(data) else {
        assert!(data.len() < 48);
        assert_eq!(Message::decode(data), Err(ClockError::Short));
        return;
    };
    assert!(data.len() >= 48);
    assert_eq!(message.encode()[..], data[..48]);
    assert_eq!(Message::decode(&message.encode()), Ok(message.clone()));

    let tail = &data[48..];
    let sent = instant(tail);
    let received = instant(tail.get(8..).unwrap_or_default());
    let response = exchange(&message, sent, received);
    let _ = response.clock_offset.apply(received);
    let _ = response.clock_offset.apply(UNIX_EPOCH);
    if response.validate().is_ok() {
        assert!((1..16).contains(&response.stratum));
        assert!(response.time >= response.reference_time);
    }
    let request = Message::request(message.origin);
    if message.li_vn_mode & 7 == 4 && message.transmit != 0 {
        assert_eq!(answers(&request, &message), Ok(()));
    }
    let request = Message::request(message.origin ^ 1);
    assert_eq!(
        answers(&request, &message),
        Err(ClockError::MismatchedOrigin)
    );

    let stamped = Message {
        transmit: Message::stamp(sent),
        ..Message::default()
    };
    let back = exchange(&stamped, sent, sent).time;
    let skew = match back.duration_since(sent) {
        Ok(ahead) => ahead,
        Err(error) => error.duration(),
    };
    assert!(skew <= Duration::from_nanos(2), "{sent:?} -> {back:?}");
    assert_eq!(NtpTime::from_time(sent).0, stamped.transmit);
});
