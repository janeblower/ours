//! The relay between every pair of buffer forms: what one side sends arrives whole on the other,
//! both ways at once, and each pair of forms takes the path the relay's table gives it. Zerocopy
//! is forced on, as loopback would turn it off after its first send: each form that can sends by
//! it into a plain socket as far as the setting asks, and a buffer left with the kernel is not
//! reused until it is done.

use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use ours_api::Stream;
use ours_api::stream::AsyncStream;
use ours_net_sys::zerocopy;
use ours_testkit::forms::{self, Calls, Reads, Writes};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Copy, Debug)]
enum Kind {
    /// A plain TCP connection.
    Socket,
    /// A protocol's socket, raw both ways.
    Raw,
    Formed(Reads, Writes),
}

fn kinds() -> Vec<Kind> {
    let mut kinds = vec![Kind::Socket, Kind::Raw];
    for reads in [Reads::Pieces, Reads::Ranges, Reads::Copy] {
        for writes in [
            Writes::Owned { fill: false },
            Writes::Owned { fill: true },
            Writes::Records { fill: false },
            Writes::Records { fill: true },
            Writes::Copy,
        ] {
            kinds.push(Kind::Formed(reads, writes));
        }
    }
    kinds
}

/// The path a direction from `from` to `to` is expected to take.
#[derive(Debug, PartialEq)]
enum Path {
    Splice,
    Pieces,
    Fill,
    Owned,
    Ranges,
    Copy,
}

fn path(from: Kind, to: Kind) -> Path {
    use Kind::*;
    match (from, to) {
        (Socket | Raw, Socket | Raw) => Path::Splice,
        (Formed(Reads::Pieces, _), _) => Path::Pieces,
        (Socket, Formed(_, Writes::Owned { fill: true } | Writes::Records { fill: true })) => {
            Path::Fill
        }
        (_, Formed(_, Writes::Owned { .. })) => Path::Owned,
        (Formed(Reads::Ranges, _), _) => Path::Ranges,
        _ => Path::Copy,
    }
}

/// A small generator, so a failing case can be named by its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> usize {
        (self.next() % bound) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (accepted, connected) = tokio::join!(
        listener.accept(),
        TcpStream::connect(listener.local_addr().unwrap())
    );
    (accepted.unwrap().0, connected.unwrap())
}

/// The stream the relay gets, its far end, and the counts of a fake.
async fn end(kind: Kind, capacity: usize) -> (Stream, Box<dyn AsyncStream>, Option<Arc<Calls>>) {
    match kind {
        Kind::Socket => {
            let (near, far) = tcp_pair().await;
            (Stream::Tcp(near), Box::new(far), None)
        }
        Kind::Raw => {
            let (near, far) = tcp_pair().await;
            let (stream, calls) = forms::raw(near);
            (stream, Box::new(far), Some(calls))
        }
        Kind::Formed(reads, writes) => {
            let (stream, far, calls) = forms::stream(reads, writes, capacity);
            (stream, Box::new(far), Some(calls))
        }
    }
}

/// What the counts show of the path from `from` to `to`, if it is not `expected`.
fn wrong_path(
    expected: &Path,
    (from, read): (Kind, Option<&Calls>),
    (to, written): (Kind, Option<&Calls>),
) -> Option<String> {
    let count = |calls: Option<&Calls>, pick: fn(&Calls) -> usize| calls.map_or(0, pick);
    let ok = match expected {
        Path::Splice => {
            count(read, |c| c.reads.load(Relaxed)) == 0
                && count(written, |c| {
                    c.writes.load(Relaxed) + c.vectored.load(Relaxed)
                }) == 0
        }
        Path::Pieces => {
            count(read, |c| c.pieces.load(Relaxed)) > 0
                && (matches!(to, Kind::Socket) || count(written, |c| c.vectored.load(Relaxed)) > 0)
        }
        Path::Fill => {
            count(written, |c| c.fills.load(Relaxed)) > 0
                && count(written, |c| c.owned.load(Relaxed) + c.writes.load(Relaxed)) == 0
        }
        Path::Owned => {
            count(written, |c| c.owned.load(Relaxed)) > 0
                && count(written, |c| c.fills.load(Relaxed)) == 0
                && count(read, |c| c.ranges.load(Relaxed)) == 0
        }
        Path::Ranges => {
            count(read, |c| c.ranges.load(Relaxed)) > 0
                && (matches!(to, Kind::Socket) || count(written, |c| c.vectored.load(Relaxed)) > 0)
        }
        Path::Copy => {
            (matches!(from, Kind::Socket) || count(read, |c| c.reads.load(Relaxed)) > 0)
                && (matches!(to, Kind::Socket) || count(written, |c| c.writes.load(Relaxed)) > 0)
        }
    };
    (!ok).then(|| format!("{from:?} to {to:?} did not take {expected:?}: {read:?} -> {written:?}"))
}

async fn relay_case(seed: u64, inbound: Kind, outbound: Kind) -> Result<(), String> {
    let mut rng = Rng(seed);
    let sizes = [0, 1, 1_000, 30_000, 120_000];
    let size = |rng: &mut Rng| sizes[rng.below(sizes.len() as u64)] + rng.below(5_000);
    let (up, down) = (size(&mut rng), size(&mut rng));
    let (up, down) = (rng.bytes(up), rng.bytes(down));
    let (inbound_stream, client, inbound_calls) = end(inbound, 256 + rng.below(32 * 1024)).await;
    let (outbound_stream, server, outbound_calls) = end(outbound, 256 + rng.below(32 * 1024)).await;
    let relay = tokio::spawn(ours_relay::relay_stream(inbound_stream, outbound_stream));

    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut server_read, mut server_write) = tokio::io::split(server);
    let moved = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(
            async {
                client_write.write_all(&up).await.unwrap();
                client_write.shutdown().await.unwrap();
            },
            async {
                server_write.write_all(&down).await.unwrap();
                server_write.shutdown().await.unwrap();
            },
            async {
                let mut received = Vec::new();
                server_read.read_to_end(&mut received).await.unwrap();
                received
            },
            async {
                let mut received = Vec::new();
                client_read.read_to_end(&mut received).await.unwrap();
                received
            },
            relay,
        )
    })
    .await
    .map_err(|_| "timed out".to_string())?;
    let (_, _, arrived_up, arrived_down, relayed) = moved;
    for (way, sent, arrived) in [("up", &up, &arrived_up), ("down", &down, &arrived_down)] {
        if sent != arrived {
            let at = sent.iter().zip(arrived).position(|(a, b)| a != b);
            return Err(format!(
                "{way}: sent {} bytes, {} arrived, first difference at {at:?}",
                sent.len(),
                arrived.len()
            ));
        }
    }
    let relayed = relayed
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
    if relayed != (up.len() as u64, down.len() as u64) {
        return Err(format!("counted {relayed:?}"));
    }
    for (moved, from, to) in [
        (
            up.len(),
            (inbound, inbound_calls.as_deref()),
            (outbound, outbound_calls.as_deref()),
        ),
        (
            down.len(),
            (outbound, outbound_calls.as_deref()),
            (inbound, inbound_calls.as_deref()),
        ),
    ] {
        if moved == 0 {
            continue;
        }
        if let Some(wrong) = wrong_path(&path(from.0, to.0), from, to) {
            return Err(wrong);
        }
    }
    Ok(())
}

/// A runtime for a test, zerocopy forced on first.
fn runtime(threads: usize) -> tokio::runtime::Runtime {
    assert!(
        zerocopy::force(),
        "zerocopy is forced before anything sends"
    );
    let mut builder = if threads == 1 {
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(threads);
        builder
    };
    builder.enable_all().build().unwrap()
}

/// Whether the kernel takes MSG_ZEROCOPY on TCP at all.
async fn zerocopy_available() -> bool {
    let (socket, _peer) = tcp_pair().await;
    zerocopy::Cache::default().prepare(&socket)
}

#[test]
fn every_pair_of_forms_relays_whole_by_its_path() {
    runtime(2).block_on(every_pair())
}

async fn every_pair() {
    let base: u64 = std::env::var("OURS_FORMS_SEED")
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or(0x9e37_79b9_7f4a_7c15);
    let kinds = kinds();
    let mut failures = Vec::new();
    for (i, &inbound) in kinds.iter().enumerate() {
        for (j, &outbound) in kinds.iter().enumerate() {
            let seed =
                base ^ ((i * kinds.len() + j) as u64 + 1).wrapping_mul(0x2545_f491_4f6c_dd1d);
            if let Err(error) = relay_case(seed, inbound, outbound).await {
                failures.push(format!(
                    "seed {seed}: {inbound:?} <-> {outbound:?}: {error}"
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} pairs failed (OURS_FORMS_SEED={base}):\n{}",
        failures.len(),
        kinds.len() * kinds.len(),
        failures.join("\n")
    );
}

/// Sends `data` one way from a stream of `kind` through the relay into a plain socket; what
/// zerocopy did on that socket while the relay held it.
async fn one_way_into_a_socket(kind: Kind, data: &[u8]) -> Option<zerocopy::Stats> {
    let (inbound, client, _) = end(kind, 64 * 1024).await;
    let (near, mut far) = tcp_pair().await;
    let cookie = zerocopy::cookie(&near).unwrap();
    let relay = tokio::spawn(ours_relay::relay_stream(inbound, Stream::Tcp(near)));
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let mut received = vec![0; data.len()];
    let (written, read) = tokio::join!(client_write.write_all(data), far.read_exact(&mut received));
    written.unwrap();
    read.unwrap();
    assert!(
        received == data,
        "{kind:?}: {} bytes arrived changed",
        data.len()
    );
    // Before either end closes, while the relay still keeps the socket's zerocopy state.
    let stats = zerocopy::stats(cookie);
    client_write.shutdown().await.unwrap();
    far.shutdown().await.unwrap();
    let mut rest = Vec::new();
    client_read.read_to_end(&mut rest).await.unwrap();
    relay.await.unwrap().unwrap();
    stats
}

/// The process's zerocopy extent, which the tests below set in turn.
static EXTENT: Mutex<()> = Mutex::new(());

fn extent(extent: zerocopy::Extent) -> MutexGuard<'static, ()> {
    let guard = EXTENT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    zerocopy::set_extent(extent);
    guard
}

/// Which forms the relay reads into a plain socket from send by zerocopy: by default only its own
/// buffer, pieces and ranges going by `writev` as before; with `all` each form, except splice,
/// where the data never reaches the process.
#[test]
fn each_form_sends_into_a_socket_by_zerocopy_as_far_as_set() {
    let _extent = extent(zerocopy::Extent::Basic);
    runtime(2).block_on(async {
        if !zerocopy_available().await {
            eprintln!("skipped: the kernel takes no MSG_ZEROCOPY on TCP");
            return;
        }
        let data = Rng(7).bytes(1024 * 1024);
        let mut failures = Vec::new();
        for setting in [zerocopy::Extent::Basic, zerocopy::Extent::All] {
            zerocopy::set_extent(setting);
            for kind in [
                Kind::Socket,
                Kind::Raw,
                Kind::Formed(Reads::Pieces, Writes::Copy),
                Kind::Formed(Reads::Ranges, Writes::Copy),
                Kind::Formed(Reads::Copy, Writes::Copy),
            ] {
                let sent = one_way_into_a_socket(kind, &data)
                    .await
                    .map_or(0, |s| s.sent);
                let zerocopy = match kind {
                    Kind::Socket | Kind::Raw => false,
                    Kind::Formed(Reads::Copy, _) => true,
                    Kind::Formed(..) => setting == zerocopy::Extent::All,
                };
                if zerocopy != (sent > 0) {
                    failures.push(format!("{setting:?}: {kind:?}: {sent} zerocopy sends"));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    })
}

/// With `all`, a socket has two sends in flight at most: while the peer reads nothing, the relay
/// goes on by copying rather than leave more buffers with the kernel.
#[test]
fn all_the_way_two_sends_wait_with_the_kernel_at_most() {
    let _extent = extent(zerocopy::Extent::All);
    runtime(2).block_on(async {
        if !zerocopy_available().await {
            eprintln!("skipped: the kernel takes no MSG_ZEROCOPY on TCP");
            return;
        }
        let data = Rng(13).bytes(8 * 1024 * 1024);
        let (inbound, client, _) = end(Kind::Formed(Reads::Ranges, Writes::Copy), 64 * 1024).await;
        let (near, mut far) = tcp_pair().await;
        let cookie = zerocopy::cookie(&near).unwrap();
        let relay = tokio::spawn(ours_relay::relay_stream(inbound, Stream::Tcp(near)));
        let (_client_read, mut client_write) = tokio::io::split(client);
        let writer = tokio::spawn({
            let data = data.clone();
            async move {
                client_write.write_all(&data).await.unwrap();
                client_write
            }
        });
        let mut most = 0;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let pending = zerocopy::stats(cookie).map_or(0, |stats| stats.pending);
            most = most.max(pending);
        }
        assert!(
            (1..=zerocopy::ALL_IN_FLIGHT).contains(&most),
            "{most} sends waited with the kernel at most, expected 1 to {}",
            zerocopy::ALL_IN_FLIGHT
        );
        let mut received = vec![0; data.len()];
        far.read_exact(&mut received).await.unwrap();
        if let Some(at) = received.iter().zip(&data).position(|(a, b)| a != b) {
            panic!("{} bytes arrived, first changed at {at}", data.len());
        }
        let mut client_write = writer.await.unwrap();
        client_write.shutdown().await.unwrap();
        far.shutdown().await.unwrap();
        relay.await.unwrap().unwrap();
    })
}

/// A buffer left with the kernel stays out of the pool until the kernel is done with it: while
/// the peer reads nothing, the sends wait in the socket holding their buffers, and the relay goes
/// on reading into new ones. Reusing one early would change bytes still waiting to be sent.
#[test]
fn a_buffer_left_with_the_kernel_is_not_reused_before_it_is_done() {
    let _extent = extent(zerocopy::Extent::Basic);
    // One thread: the relay takes its buffers on this one, where the pool counts them.
    runtime(1).block_on(async {
        if !zerocopy_available().await {
            eprintln!("skipped: the kernel takes no MSG_ZEROCOPY on TCP");
            return;
        }
        let pool = ours_bufpool::stream_pool();
        let data = Rng(11).bytes(8 * 1024 * 1024);
        let (inbound, client, _) = end(Kind::Formed(Reads::Copy, Writes::Copy), 64 * 1024).await;
        let (near, mut far) = tcp_pair().await;
        let cookie = zerocopy::cookie(&near).unwrap();
        let relay = tokio::spawn(ours_relay::relay_stream(inbound, Stream::Tcp(near)));
        let (_client_read, mut client_write) = tokio::io::split(client);
        let writer = tokio::spawn({
            let data = data.clone();
            async move {
                client_write.write_all(&data).await.unwrap();
                client_write
            }
        });
        let mut held = None;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let pending = zerocopy::stats(cookie).map_or(0, |stats| stats.pending);
            if pending >= 3 {
                held = Some((pending, pool.in_use()));
                break;
            }
        }
        let (pending, in_use) =
            held.expect("sends wait with the kernel while the peer reads nothing");
        // A buffer of 16 KiB takes two sends of `MIN_WRITE` at most.
        assert!(
            in_use >= 2,
            "{pending} sends wait with the kernel, but only {in_use} buffers are out of the pool"
        );
        let mut received = vec![0; data.len()];
        far.read_exact(&mut received).await.unwrap();
        if let Some(at) = received.iter().zip(&data).position(|(a, b)| a != b) {
            panic!("{} bytes arrived, first changed at {at}", data.len());
        }
        let mut client_write = writer.await.unwrap();
        client_write.shutdown().await.unwrap();
        far.shutdown().await.unwrap();
        relay.await.unwrap().unwrap();
    })
}
