//! The SNTP packet and what an exchange with a server says about its clock.
//!
//! Ported from sing's `common/ntp/message.go`, which follows RFC 5905: the timestamps are 64-bit
//! fixed-point seconds since 1900, the offset and round trip are read off the four of them, and a
//! response is only usable if it is fresh and close enough to its reference clock.
//!
//! sing took that file from beevik/ntp: Copyright 2015-2017 Brett Vickers, BSD-2-Clause, see
//! `LICENSES/beevik-ntp.txt` and `NOTICE`.

pub mod clock;

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How a leap second is announced for the end of the month.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leap {
    NoWarning,
    AddSecond,
    DelSecond,
    NotInSync,
}

const DEFAULT_VERSION: u8 = 4;
const MAX_STRATUM: u8 = 16;
/// The most an SNTP client may trust a server to have been set recently: sing's
/// `maxPollInterval`.
const MAX_POLL_INTERVAL: Duration = Duration::from_secs(1 << 17);
/// The largest synchronization distance a server may report to be used: sing's `maxDispersion`.
const MAX_DISPERSION: Duration = Duration::from_secs(16);

const MODE_CLIENT: u8 = 3;

/// Seconds between the NTP epoch and the Unix one.
const NTP_UNIX_SECONDS: u64 = 2_208_988_800;

/// A timestamp: seconds since 1900 in the high half, the fraction of a second in the low one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NtpTime(pub u64);

impl NtpTime {
    /// The instant it stands for; the NTP clock wraps in 2036.
    fn time(self) -> SystemTime {
        let seconds = self.0 >> 32;
        let whole = match seconds.checked_sub(NTP_UNIX_SECONDS) {
            Some(after) => UNIX_EPOCH + Duration::from_secs(after),
            None => UNIX_EPOCH - Duration::from_secs(NTP_UNIX_SECONDS - seconds),
        };
        whole + self.fraction()
    }

    /// The lower 32 bits as a fraction of a second.
    fn fraction(self) -> Duration {
        Duration::from_nanos((self.0 & 0xffff_ffff) * 1_000_000_000 / (1 << 32))
    }

    /// The stamp for an instant.
    pub fn from_time(at: SystemTime) -> NtpTime {
        let since = at.duration_since(UNIX_EPOCH).unwrap_or_default();
        let seconds = since.as_secs() + NTP_UNIX_SECONDS;
        let fraction = ((u64::from(since.subsec_nanos()) << 32) + 500_000_000) / 1_000_000_000;
        NtpTime((seconds << 32) | fraction)
    }
}

/// A packed request or response. The fields are the wire's, in the order it sends them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    /// Leap indicator (2 bits), version (3), mode (3).
    pub li_vn_mode: u8,
    pub stratum: u8,
    pub poll: i8,
    pub precision: i8,
    /// 16.16 fixed point seconds.
    pub root_delay: u32,
    /// 16.16 fixed point seconds.
    pub root_dispersion: u32,
    pub reference_id: u32,
    pub reference: u64,
    pub origin: u64,
    pub receive: u64,
    pub transmit: u64,
}

impl Message {
    /// A client request, as sing's `Exchange` sends it: version 4, client mode, itself not in sync
    /// since the clock it is asking about is the one in doubt.
    pub fn request(transmit: u64) -> Message {
        Message {
            li_vn_mode: (3 << 6) | (DEFAULT_VERSION << 3) | MODE_CLIENT,
            transmit,
            ..Message::default()
        }
    }

    pub fn encode(&self) -> [u8; 48] {
        let mut out = [0; 48];
        out[0] = self.li_vn_mode;
        out[1] = self.stratum;
        out[2] = self.poll as u8;
        out[3] = self.precision as u8;
        out[4..8].copy_from_slice(&self.root_delay.to_be_bytes());
        out[8..12].copy_from_slice(&self.root_dispersion.to_be_bytes());
        out[12..16].copy_from_slice(&self.reference_id.to_be_bytes());
        out[16..24].copy_from_slice(&self.reference.to_be_bytes());
        out[24..32].copy_from_slice(&self.origin.to_be_bytes());
        out[32..40].copy_from_slice(&self.receive.to_be_bytes());
        out[40..48].copy_from_slice(&self.transmit.to_be_bytes());
        out
    }

    /// Reads a response; anything shorter than a request is not one.
    pub fn decode(packet: &[u8]) -> Result<Message, ClockError> {
        let packet = packet.get(..48).ok_or(ClockError::Short)?;
        let word = |at: usize| {
            u32::from_be_bytes([packet[at], packet[at + 1], packet[at + 2], packet[at + 3]])
        };
        let long =
            |at: usize| u64::from_be_bytes(packet[at..at + 8].try_into().expect("eight bytes"));
        Ok(Message {
            li_vn_mode: packet[0],
            stratum: packet[1],
            poll: packet[2] as i8,
            precision: packet[3] as i8,
            root_delay: word(4),
            root_dispersion: word(8),
            reference_id: word(12),
            reference: long(16),
            origin: long(24),
            receive: long(32),
            transmit: long(40),
        })
    }

    fn leap(&self) -> Leap {
        match self.li_vn_mode >> 6 {
            0 => Leap::NoWarning,
            1 => Leap::AddSecond,
            2 => Leap::DelSecond,
            _ => Leap::NotInSync,
        }
    }

    /// The wire form of an instant, for a server or a test filling a message in.
    pub fn stamp(at: SystemTime) -> u64 {
        NtpTime::from_time(at).0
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

/// Why an exchange gave nothing usable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClockError {
    /// The response was shorter than a request.
    Short,
    /// The origin timestamp is not this request's: not our answer.
    MismatchedOrigin,
    /// Stratum 0, which carries a kiss code instead of a time.
    KissOfDeath(String),
    /// A stratum of 16 or more, which means the server is not synchronized.
    InvalidStratum,
    /// The server cannot announce a leap second.
    InvalidLeap,
    /// The server's own clock was last set too long ago to be trusted.
    Stale,
    /// The server's distance from its reference clock is too large to be trusted.
    Dispersion,
    /// The transmit time is before the reference time.
    InvalidTime,
}

impl fmt::Display for ClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClockError::Short => f.write_str("short NTP response"),
            ClockError::MismatchedOrigin => {
                f.write_str("NTP response does not answer this request")
            }
            ClockError::KissOfDeath(code) => write!(f, "NTP kiss of death received: {code}"),
            ClockError::InvalidStratum => f.write_str("NTP response: invalid stratum"),
            ClockError::InvalidLeap => f.write_str("NTP response: invalid leap second"),
            ClockError::Stale => f.write_str("NTP response: server clock not fresh"),
            ClockError::Dispersion => f.write_str("NTP response: invalid dispersion"),
            ClockError::InvalidTime => f.write_str("NTP response: invalid time reported"),
        }
    }
}

impl std::error::Error for ClockError {}

/// What a response says, once its timestamps and the client's send and receive instants are known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The server's clock at its transmit time.
    pub time: SystemTime,
    /// Add this to the local clock to be right.
    pub clock_offset: ClockOffset,
    /// How long the exchange took, minus the server's own delay.
    pub rtt: Duration,
    pub stratum: u8,
    pub reference_id: u32,
    pub reference_time: SystemTime,
    pub root_delay: Duration,
    pub root_dispersion: Duration,
    pub leap: Leap,
}

impl Response {
    /// Whether the response may be used to set a clock.
    pub fn validate(&self) -> Result<(), ClockError> {
        if self.stratum == 0 {
            return Err(ClockError::KissOfDeath(kiss_code(self.reference_id)));
        }
        if self.stratum >= MAX_STRATUM {
            return Err(ClockError::InvalidStratum);
        }
        if self.leap == Leap::NotInSync {
            return Err(ClockError::InvalidLeap);
        }
        if self
            .time
            .duration_since(self.reference_time)
            .unwrap_or_default()
            > MAX_POLL_INTERVAL
        {
            return Err(ClockError::Stale);
        }
        if self.root_delay / 2 + self.root_dispersion > MAX_DISPERSION {
            return Err(ClockError::Dispersion);
        }
        if self.time < self.reference_time {
            return Err(ClockError::InvalidTime);
        }
        Ok(())
    }
}

/// Seconds and the fraction of one, from a 16.16 fixed point field.
fn short(raw: u32) -> Duration {
    Duration::from_secs(u64::from(raw >> 16))
        + Duration::from_nanos((u64::from(raw & 0xffff) * 1_000_000_000) >> 16)
}

fn kiss_code(id: u32) -> String {
    let bytes = id.to_be_bytes();
    if bytes.iter().all(|byte| (32..=126).contains(byte)) {
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        String::new()
    }
}

/// The signed nanoseconds from `earlier` to `later`.
fn between(later: SystemTime, earlier: SystemTime) -> i128 {
    match later.duration_since(earlier) {
        Ok(ahead) => ahead.as_nanos() as i128,
        Err(error) => -(error.duration().as_nanos() as i128),
    }
}

/// Whether a response answers this request: it echoes the request's transmit time as its origin.
pub fn answers(request: &Message, response: &Message) -> Result<(), ClockError> {
    if response.origin != request.transmit {
        return Err(ClockError::MismatchedOrigin);
    }
    Ok(())
}

/// Turns the client's send and receive instants and the server's timestamps into what the
/// response says, as sing's `parseTime` does: `rtt = max((dst - org) - (xmt - rec), 0)` and
/// `offset = ((rec - org) + (xmt - dst)) / 2`.
pub fn exchange(response: &Message, sent: SystemTime, received: SystemTime) -> Response {
    let origin = sent;
    let receive = NtpTime(response.receive).time();
    let transmit = NtpTime(response.transmit).time();
    let rtt = between(received, origin) - between(transmit, receive);
    let offset = (between(receive, origin) + between(transmit, received)) / 2;
    Response {
        time: transmit,
        clock_offset: ClockOffset::from_nanos(offset),
        rtt: Duration::from_nanos(u64::try_from(rtt.max(0)).unwrap_or(u64::MAX)),
        stratum: response.stratum,
        reference_id: response.reference_id,
        reference_time: NtpTime(response.reference).time(),
        root_delay: short(response.root_delay),
        root_dispersion: short(response.root_dispersion),
        leap: response.leap(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_is_version_four_client_mode_and_not_in_sync() {
        let request = Message::request(0x1122_3344_5566_7788);
        assert_eq!(
            request.li_vn_mode, 0xE3,
            "leap not in sync, version 4, client mode"
        );
        let encoded = request.encode();
        assert_eq!(encoded[0], 0xE3);
        assert_eq!(&encoded[40..48], &0x1122_3344_5566_7788u64.to_be_bytes());
        assert!(encoded[1..40].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn a_message_round_trips_through_its_wire_form() {
        let message = Message {
            li_vn_mode: 0x24,
            stratum: 2,
            poll: -6,
            precision: -20,
            root_delay: 0x0000_1234,
            root_dispersion: 0x0000_5678,
            reference_id: 0x8080_8080,
            reference: 0x0102_0304_0506_0708,
            origin: 0x1112_1314_1516_1718,
            receive: 0x2122_2324_2526_2728,
            transmit: 0x3132_3334_3536_3738,
        };
        let encoded = message.encode();
        assert_eq!(encoded.len(), 48);
        assert_eq!(Message::decode(&encoded).unwrap(), message);
        assert_eq!(Message::decode(&encoded[..47]), Err(ClockError::Short));
    }

    #[test]
    fn the_epoch_is_1900_and_timestamps_are_fixed_point_seconds() {
        // 1970-01-01T00:00:00Z in NTP seconds.
        assert_eq!(NtpTime(NTP_UNIX_SECONDS << 32).time(), UNIX_EPOCH);
        // A quarter of a second.
        assert_eq!(NtpTime(1 << 30).fraction(), Duration::from_millis(250));
        // One 32nd of a second is 31.25ms.
        assert_eq!(NtpTime(1 << 27).fraction(), Duration::from_micros(31_250));
        let at =
            UNIX_EPOCH + Duration::from_secs(1_700_000_000) + Duration::from_nanos(500_000_000);
        assert_eq!(
            NtpTime::from_time(at).time(),
            at,
            "half a second survives to the nanosecond"
        );
        // The fraction has 32 bits, so a timestamp is good to well under a microsecond.
        let early = UNIX_EPOCH + Duration::from_secs(1_600_000_000) + Duration::from_micros(500);
        let error = NtpTime::from_time(early)
            .time()
            .duration_since(early)
            .unwrap_or_default();
        assert!(error < Duration::from_nanos(1), "{error:?}");
    }

    #[test]
    fn a_response_is_validated_as_sing_validates_one() {
        let valid = Response {
            time: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            clock_offset: ClockOffset::default(),
            rtt: Duration::ZERO,
            stratum: 2,
            reference_id: 0x8080_8080,
            reference_time: UNIX_EPOCH + Duration::from_secs(1_699_999_940),
            root_delay: Duration::from_millis(2),
            root_dispersion: Duration::from_millis(2),
            leap: Leap::NoWarning,
        };
        valid.validate().unwrap();
        let broken = |change: &dyn Fn(&mut Response)| {
            let mut response = valid.clone();
            change(&mut response);
            response.validate().unwrap_err()
        };
        assert_eq!(
            broken(&|response| response.stratum = 0),
            ClockError::KissOfDeath(String::new()),
            "a non-printable reference id gives an empty kiss code"
        );
        assert_eq!(
            broken(&|response| response.stratum = 16),
            ClockError::InvalidStratum
        );
        assert_eq!(
            broken(&|response| response.leap = Leap::NotInSync),
            ClockError::InvalidLeap
        );
        assert_eq!(
            broken(&|response| response.reference_time = UNIX_EPOCH),
            ClockError::Stale
        );
        assert_eq!(
            broken(&|response| response.root_dispersion = Duration::from_secs(16)),
            ClockError::Dispersion
        );
        assert_eq!(
            broken(&|response| response.time = UNIX_EPOCH),
            ClockError::InvalidTime
        );
    }

    #[test]
    fn a_kiss_of_death_reports_its_code() {
        let mut response = Message {
            stratum: 0,
            reference_id: u32::from_be_bytes(*b"RATE"),
            ..Message::default()
        };
        response.reference = NtpTime::from_time(UNIX_EPOCH + Duration::from_secs(1_700_000_000)).0;
        response.transmit = response.reference;
        let parsed = exchange(
            &response,
            UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            UNIX_EPOCH + Duration::from_secs(1_700_000_001),
        );
        assert_eq!(
            parsed.validate(),
            Err(ClockError::KissOfDeath("RATE".to_string()))
        );
    }

    #[test]
    fn the_offset_is_half_the_two_clock_differences() {
        // The client sends at 0, the server receives at 10 (the server is 10s ahead), transmits at
        // 11, and the client receives at 2: offset = ((10-0)+(11-2))/2 = 9.5s, rtt = 2 - 1 = 1s.
        let sent = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let received = sent + Duration::from_secs(2);
        let mut response = Message {
            li_vn_mode: 0x24,
            stratum: 1,
            ..Message::default()
        };
        response.receive = NtpTime::from_time(sent + Duration::from_secs(10)).0;
        response.transmit = NtpTime::from_time(sent + Duration::from_secs(11)).0;
        response.reference = NtpTime::from_time(sent + Duration::from_secs(9)).0;
        let parsed = exchange(&response, sent, received);
        assert_eq!(parsed.clock_offset.as_nanos(), 9_500_000_000);
        assert_eq!(parsed.rtt, Duration::from_secs(1));
        parsed.validate().unwrap();
    }

    #[test]
    fn a_local_clock_ahead_of_the_server_gets_a_negative_offset() {
        // The server is 3s behind the client: rec-org = -1, xmt-dst = -5, so the offset is -3s.
        let sent = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let mut response = Message {
            li_vn_mode: 0x24,
            stratum: 1,
            ..Message::default()
        };
        response.receive = NtpTime::from_time(sent - Duration::from_secs(1)).0;
        response.transmit = NtpTime::from_time(sent - Duration::from_secs(1)).0;
        response.reference = NtpTime::from_time(sent - Duration::from_secs(30)).0;
        let parsed = exchange(&response, sent, sent + Duration::from_secs(4));
        assert_eq!(parsed.clock_offset.as_nanos(), -3_000_000_000);
        assert_eq!(
            parsed.clock_offset.apply(sent),
            sent - Duration::from_secs(3)
        );
        parsed.validate().unwrap();
    }

    #[test]
    fn an_offset_applies_forward_and_backward() {
        let at = UNIX_EPOCH + Duration::from_secs(1_000);
        let ahead = ClockOffset::from_nanos(1_500_000_000);
        let behind = ClockOffset::from_nanos(-1_500_000_000);
        assert_eq!(ahead.apply(at), at + Duration::from_millis(1_500));
        assert_eq!(behind.apply(at), at - Duration::from_millis(1_500));
    }

    #[test]
    fn a_response_must_answer_this_request() {
        let request = Message::request(42);
        let mut response = Message {
            li_vn_mode: 0x24,
            origin: 42,
            stratum: 1,
            ..Message::default()
        };
        answers(&request, &response).unwrap();
        response.origin = 41;
        assert_eq!(
            answers(&request, &response),
            Err(ClockError::MismatchedOrigin)
        );
    }

    #[test]
    fn root_delay_reads_as_fixed_point_seconds() {
        assert_eq!(short(0), Duration::ZERO);
        assert_eq!(short(1 << 16), Duration::from_secs(1));
        assert_eq!(short(1 << 15), Duration::from_millis(500));
        assert_eq!(short(0x0001_8000), Duration::from_millis(1_500));
    }
}
