//! An optional anti-replay filter of the inbound: `common/replay`'s simple filter, as the
//! `sagernet/sing` module provides it for protocols whose first bytes a peer could copy.
//!
//! sing-box 1.14.4 does not use this for Trojan — its `protocol/trojan` and `transport/trojan`
//! have no filter, and the module's `common/replay` is left to sing-vmess — so the inbound does
//! not run it unless built with [`crate::build_inbound_with`]. Trojan has no nonce of its own, so
//! what a peer could copy and send again is the whole TLS connection: a client that records a
//! connection and replays it has to replay the handshake too, and a replayed handshake carries the
//! original's client random. That random is what the filter keeps, so a second connection under
//! the same one is refused rather than routed a second time. A resumed session reuses its
//! original's random, and TLS 1.3 lets a server accept early data on a cipher suite other than the
//! one the ticket was issued under, which would replay data across suites (`rfc8446` 4.2.10): the
//! filter refuses the resumption outright.
//!
//! The window matches sing-box's own replay filter for VMess (120 s).

use ours_api::lock;
use std::collections::HashMap;
use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;

/// How long a random is remembered: the time a replayed handshake would still look fresh.
pub const WINDOW: Duration = Duration::from_secs(120);

/// The most of a ClientHello the inbound will wait for before it stops looking: a real one is far
/// smaller, and a peer that sends more is not one this filter can say anything about.
const MAX_HELLO: usize = 16 * 1024;

/// Reads the client random off a TLS connection's first bytes without consuming them, so the
/// handshake still sees the whole ClientHello. `None` when the connection does not start with a
/// TLS handshake: the handshake then fails on its own.
pub(crate) async fn peek_client_random(
    tcp: &TcpStream,
    timeout: Duration,
) -> io::Result<Option<[u8; 32]>> {
    let deadline = tokio::time::Instant::now() + timeout;
    let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "TLS handshake: timed out");
    let mut data = vec![0u8; MAX_HELLO];
    let mut seen = 0;
    loop {
        // Each peek sees the stream from its start again.
        let read = tokio::time::timeout_at(deadline, tcp.peek(&mut data))
            .await
            .map_err(|_| timed_out())??;
        if read == 0 {
            return Ok(None);
        }
        if read > seen {
            seen = read;
            match parse_hello(&data[..read]) {
                Hello::Random(random) => return Ok(Some(random)),
                Hello::NotTls => return Ok(None),
                Hello::NeedMore if read == data.len() => return Ok(None),
                Hello::NeedMore => continue,
            }
        }
        // Peeking leaves the socket readable, so readiness cannot tell new data from old.
        if tokio::time::Instant::now() >= deadline {
            return Err(timed_out());
        }
        tokio::time::sleep_until(
            deadline.min(tokio::time::Instant::now() + Duration::from_millis(2)),
        )
        .await;
    }
}

pub enum Hello {
    NeedMore,
    Random([u8; 32]),
    NotTls,
}

/// The client random of the ClientHello the records hold, from `rfc8446` 4.1.2: handshake type,
/// three bytes of length, two of legacy version, then the random. Handshake messages may span
/// records, so the records are walked until the hello's body holds the random.
pub fn parse_hello(mut data: &[u8]) -> Hello {
    let mut body = Vec::new();
    while !data.is_empty() {
        if data.len() < 5 {
            return Hello::NeedMore;
        }
        // A TLS record: type, legacy version, length.
        if data[0] != 22 {
            return Hello::NotTls;
        }
        let length = usize::from(u16::from_be_bytes([data[3], data[4]]));
        let Some(record) = data.get(5..5 + length) else {
            return Hello::NeedMore;
        };
        body.extend_from_slice(record);
        data = &data[5 + length..];
        if body.len() >= 4 {
            if body[0] != 1 {
                return Hello::NotTls;
            }
            let hello =
                (usize::from(body[1]) << 16) | (usize::from(body[2]) << 8) | usize::from(body[3]);
            if hello < 34 {
                return Hello::NotTls;
            }
            if body.len() >= 4 + 34 {
                let mut random = [0u8; 32];
                random.copy_from_slice(&body[6..38]);
                return Hello::Random(random);
            }
        }
        if body.len() > 4 + (1 << 16) {
            return Hello::NotTls;
        }
    }
    Hello::NeedMore
}

/// How many randoms are remembered at most. Past it the older half is forgotten: a flood of new
/// connections then weakens the filter for its window instead of taking all the memory.
const MAX_RANDOMS: usize = 1 << 18;

/// Remembers the client randoms seen within [`WINDOW`].
pub struct ReplayFilter {
    window: Duration,
    state: Mutex<State>,
}

struct State {
    seen: HashMap<[u8; 32], Instant>,
    last_clean: Instant,
}

impl ReplayFilter {
    pub fn new() -> ReplayFilter {
        ReplayFilter::with_window(WINDOW)
    }

    pub fn with_window(window: Duration) -> ReplayFilter {
        let now = Instant::now();
        ReplayFilter {
            window,
            state: Mutex::new(State {
                seen: HashMap::new(),
                last_clean: now,
            }),
        }
    }

    /// Takes a client random: `true` the first time it is seen, `false` for a replay.
    pub fn check(&self, random: &[u8; 32]) -> bool {
        self.check_at(random, Instant::now())
    }

    /// Whether a random was taken within the window, without taking it.
    pub fn seen(&self, random: &[u8; 32]) -> bool {
        let now = Instant::now();
        let state = lock(&self.state);
        state
            .seen
            .get(random)
            .is_some_and(|seen| now.saturating_duration_since(*seen) <= self.window)
    }

    fn check_at(&self, random: &[u8; 32], now: Instant) -> bool {
        let mut state = lock(&self.state);
        if now.saturating_duration_since(state.last_clean) > self.window {
            state
                .seen
                .retain(|_, seen| now.saturating_duration_since(*seen) <= self.window);
            state.last_clean = now;
        }
        match state.seen.get(random) {
            Some(seen) if now.saturating_duration_since(*seen) <= self.window => false,
            _ => {
                if state.seen.len() >= MAX_RANDOMS {
                    let mut taken: Vec<Instant> = state.seen.values().copied().collect();
                    let middle = taken.len() / 2;
                    let cutoff = *taken.select_nth_unstable(middle).1;
                    state.seen.retain(|_, seen| *seen > cutoff);
                }
                state.seen.insert(*random, now);
                true
            }
        }
    }
}

impl Default for ReplayFilter {
    fn default() -> Self {
        ReplayFilter::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// A ClientHello whose first record header comes in a segment of its own used to be peeked
    /// twice into the buffer, so the random was never found and the filter was skipped.
    #[tokio::test]
    async fn a_hello_split_across_segments_is_read() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let random = [0x5a; 32];
        let mut body = vec![1, 0, 0, 38, 3, 3];
        body.extend_from_slice(&random);
        let mut hello = vec![22, 3, 1, 0, body.len() as u8];
        hello.extend_from_slice(&body);
        for split in [1, 5, 6, 20] {
            let mut client = TcpStream::connect(address).await.unwrap();
            let (tcp, _) = listener.accept().await.unwrap();
            client.write_all(&hello[..split]).await.unwrap();
            tcp.readable().await.unwrap();
            let mut peeking = Box::pin(peek_client_random(&tcp, Duration::from_secs(5)));
            let first = tokio::time::timeout(Duration::from_millis(20), &mut peeking).await;
            assert!(first.is_err(), "a random in {split} bytes: {first:?}");
            client.write_all(&hello[split..]).await.unwrap();
            let peeked = peeking.await.unwrap();
            assert_eq!(peeked, Some(random), "first segment of {split} bytes");
        }
    }

    /// The hello may span records, and what is no hello has no random.
    #[test]
    fn a_random_is_found_across_records() {
        let mut body = vec![1, 0, 0, 38, 3, 3];
        body.extend_from_slice(&[0x5a; 32]);
        body.extend_from_slice(&[0; 4]);
        let record = |kind: u8, part: &[u8]| {
            let length = (part.len() as u16).to_be_bytes();
            [&[kind, 3, 1][..], &length, part].concat()
        };
        for cut in 1..body.len() {
            let hello = [record(22, &body[..cut]), record(22, &body[cut..])].concat();
            assert!(
                matches!(parse_hello(&hello), Hello::Random(random) if random == [0x5a; 32]),
                "cut at {cut}"
            );
            assert!(matches!(
                parse_hello(&hello[..5 + cut.min(37)]),
                Hello::NeedMore
            ));
        }
        for other in [
            record(23, &body),
            record(22, &[2, 0, 0, 38]),
            record(22, &[1, 0, 0, 33]),
        ] {
            assert!(matches!(parse_hello(&other), Hello::NotTls));
        }
        ours_testkit::hostile_inputs(&record(22, &body), |bytes| {
            let _ = parse_hello(bytes);
        });
    }

    #[test]
    fn a_random_is_taken_once() {
        let filter = ReplayFilter::new();
        let random = [7u8; 32];
        assert!(filter.check(&random));
        assert!(!filter.check(&random));
        assert!(filter.check(&[8u8; 32]));
    }

    #[test]
    fn the_filter_stays_bounded() {
        let filter = ReplayFilter::new();
        let start = Instant::now();
        let random = |n: usize| {
            let mut random = [0u8; 32];
            random[..8].copy_from_slice(&n.to_be_bytes());
            random
        };
        for n in 0..MAX_RANDOMS + 10 {
            assert!(
                filter.check_at(&random(n), start + Duration::from_micros(n as u64)),
                "random {n} is new"
            );
        }
        assert!(lock(&filter.state).seen.len() <= MAX_RANDOMS);
        assert!(
            filter.seen(&random(MAX_RANDOMS + 9)),
            "the newest random is still kept"
        );
    }

    #[test]
    fn a_random_is_forgotten_after_the_window() {
        let filter = ReplayFilter::with_window(Duration::from_secs(10));
        let start = Instant::now();
        assert!(filter.check_at(&[1u8; 32], start));
        assert!(!filter.check_at(&[1u8; 32], start + Duration::from_secs(9)));
        assert!(filter.check_at(&[1u8; 32], start + Duration::from_secs(11)));
    }

    #[test]
    fn the_clean_drops_only_what_expired() {
        let filter = ReplayFilter::with_window(Duration::from_secs(10));
        let start = Instant::now();
        assert!(filter.check_at(&[1u8; 32], start));
        assert!(filter.check_at(&[2u8; 32], start + Duration::from_secs(8)));
        assert!(filter.check_at(&[3u8; 32], start + Duration::from_secs(12)));
        let state = lock(&filter.state);
        assert!(!state.seen.contains_key(&[1u8; 32]));
        assert!(state.seen.contains_key(&[2u8; 32]));
        assert!(state.seen.contains_key(&[3u8; 32]));
    }
}
