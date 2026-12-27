//! Helpers for tests of configuration and inbounds.

pub mod forms;
pub mod transport;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use ours_api::config::{Config, Decoders};
use ours_api::dispatch::{Connected, Refused};
use ours_api::{BoxFuture, Destination, Dispatch, Inbound, Metadata, PacketConn, Stream};
use ours_bufpool::Buf;
use tokio::io::DuplexStream;
use tokio::sync::mpsc;

/// A stream for an inbound and its peer, connected without a socket.
pub fn duplex(capacity: usize) -> (Stream, DuplexStream) {
    let (inbound, peer) = tokio::io::duplex(capacity);
    (Stream::Boxed(Box::new(inbound)), peer)
}

/// A packet flow for an inbound and its client, connected without a socket.
pub fn datagrams() -> (Box<dyn PacketConn>, Datagrams) {
    let (to_inbound, from_client) = mpsc::unbounded_channel();
    let (to_client, from_inbound) = mpsc::unbounded_channel();
    (
        Box::new(Memory {
            receive: from_client,
            send: to_client,
        }),
        Datagrams {
            send: to_inbound,
            receive: from_inbound,
        },
    )
}

/// The client's end of a packet flow made by [`datagrams`].
pub struct Datagrams {
    send: mpsc::UnboundedSender<(Buf, Destination)>,
    receive: mpsc::UnboundedReceiver<(Buf, Destination)>,
}

impl Datagrams {
    /// Sends `payload` to the inbound as a client sends it to `to`; dropped once the inbound
    /// has let its end go, as the network drops it.
    pub fn send(&self, payload: &[u8], to: Destination) {
        let mut packet = ours_bufpool::packet_buf(payload.len());
        packet
            .extend_from_slice(payload)
            .expect("a packet buffer holds the payload it was sized for");
        let _ = self.send.send((packet, to));
    }

    /// The next datagram the inbound sends back and the address it came from; panics if none
    /// comes within five seconds or the inbound has let its end go.
    pub async fn recv(&mut self) -> (Vec<u8>, Destination) {
        let (packet, from) = tokio::time::timeout(Duration::from_secs(5), self.receive.recv())
            .await
            .expect("the inbound sent nothing back within 5 s")
            .expect("the inbound let its end of the flow go");
        (packet.to_vec(), from)
    }
}

/// The inbound's end of a packet flow made by [`datagrams`].
struct Memory {
    receive: mpsc::UnboundedReceiver<(Buf, Destination)>,
    send: mpsc::UnboundedSender<(Buf, Destination)>,
}

impl PacketConn for Memory {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        self.receive
            .poll_recv(cx)
            .map(|packet| packet.ok_or_else(|| io::ErrorKind::BrokenPipe.into()))
    }

    fn poll_send_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        self.send
            .send((packet, destination.clone()))
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

/// Captures flows handed over by the inbound so the test can inspect metadata and exchange data.
pub struct Recorder(mpsc::UnboundedSender<Routed>);

/// A flow an inbound handed to the dispatcher.
pub enum Routed {
    Stream(Stream, Metadata),
    Packet(Box<dyn PacketConn>, Metadata, Duration),
}

impl Recorder {
    pub fn new() -> (Self, mpsc::UnboundedReceiver<Routed>) {
        let (send, receive) = mpsc::unbounded_channel();
        (Self(send), receive)
    }
}

impl Dispatch for Recorder {
    fn route_stream(&self, stream: Stream, metadata: Metadata) {
        let _ = self.0.send(Routed::Stream(stream, metadata));
    }

    fn route_packet(&self, conn: Box<dyn PacketConn>, metadata: Metadata, idle: Duration) {
        let _ = self.0.send(Routed::Packet(conn, metadata, idle));
    }

    fn connect(&self, _metadata: Metadata) -> BoxFuture<'static, Result<Connected, Refused>> {
        Box::pin(async { Err(Refused::Failed) })
    }

    fn inject(&self, _tag: &str, _stream: Stream, _source: SocketAddr) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn inject_packet(
        &self,
        _tag: &str,
        _conn: Box<dyn PacketConn>,
        _source: SocketAddr,
    ) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// An inbound under test fed through [`Inbound::inject`] and [`Inbound::inject_packet`] instead
/// of listening sockets, with a [`Recorder`] for its dispatcher.
pub struct Served {
    inbound: Arc<dyn Inbound>,
    dispatcher: Arc<dyn Dispatch>,
    routed: mpsc::UnboundedReceiver<Routed>,
}

/// Serves `inbound` without a socket: [`Served::connect`] opens a connection to it,
/// [`Served::send_packets`] a packet flow, and [`Served::routed`] takes what it hands over. Its
/// `start` is never called.
pub fn serve(inbound: Arc<dyn Inbound>) -> Served {
    let (recorder, routed) = Recorder::new();
    Served {
        inbound,
        dispatcher: Arc::new(recorder),
        routed,
    }
}

impl Served {
    /// The client's end of a connection the inbound takes as if it came from `source`.
    pub fn connect(&self, source: SocketAddr) -> io::Result<DuplexStream> {
        let (stream, client) = duplex(64 * 1024);
        self.inbound.inject(&self.dispatcher, stream, source)?;
        Ok(client)
    }

    /// The client's end of a packet flow the inbound takes as if it came from `source`.
    pub fn send_packets(&self, source: SocketAddr) -> io::Result<Datagrams> {
        let (conn, client) = datagrams();
        self.inbound.inject_packet(&self.dispatcher, conn, source)?;
        Ok(client)
    }

    /// The next flow the inbound hands over; panics if none comes within five seconds.
    pub async fn routed(&mut self) -> Routed {
        tokio::time::timeout(Duration::from_secs(5), self.routed.recv())
            .await
            .expect("the inbound handed nothing over within 5 s")
            .expect("the recorder lives as long as `Served`")
    }

    /// The next flow, which must be a stream.
    pub async fn routed_stream(&mut self) -> (Stream, Metadata) {
        match self.routed().await {
            Routed::Stream(stream, metadata) => (stream, metadata),
            Routed::Packet(_, metadata, _) => {
                panic!("expected a stream, the inbound handed over packets: {metadata:?}")
            }
        }
    }

    /// The next flow, which must be a packet flow, with the idle timeout it was routed with.
    pub async fn routed_packet(&mut self) -> (Box<dyn PacketConn>, Metadata, Duration) {
        match self.routed().await {
            Routed::Packet(conn, metadata, idle) => (conn, metadata, idle),
            Routed::Stream(_, metadata) => {
                panic!("expected packets, the inbound handed over a stream: {metadata:?}")
            }
        }
    }
}

/// A native configuration loaded with `decoders`. YAML takes JSON's flow syntax, which keeps a
/// short configuration on a line.
pub fn config(text: impl AsRef<[u8]>, decoders: &Decoders) -> Config {
    try_config(text, decoders).unwrap_or_else(|error| panic!("{error}"))
}

/// The same, with the error of a configuration that does not load.
pub fn try_config(text: impl AsRef<[u8]>, decoders: &Decoders) -> Result<Config, String> {
    let text = std::str::from_utf8(text.as_ref()).map_err(|error| error.to_string())?;
    ours_native_config::load(text, decoders).map_err(|error| error.located(text.as_bytes()))
}

/// A loopback port free for TCP and UDP, below the ephemeral range (32768–60999 on Linux): a
/// port `bind(0)` hands out is one `connect` may give an outgoing socket of another test before
/// the server under test binds it. A port is claimed with an exclusive lock on a file in the temp
/// directory, held until the process exits: no thread or process of a concurrent test run is
/// handed the same port twice. Whether anything else has it is read from `/proc` rather than
/// tried with a socket: a process another thread starts meanwhile holds a copy of that socket for
/// a moment after it is closed here, and the port with it. `tests/ports.py` takes the same locks.
pub fn free_port() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    static HELD: std::sync::Mutex<Vec<std::fs::File>> = std::sync::Mutex::new(Vec::new());
    const PORTS: u64 = 12000;
    // Per user: another user's directory would not let us create lock files in it.
    let user = std::env::var("USER").unwrap_or_default();
    let dir = std::env::temp_dir().join(format!("ours-test-ports-{user}"));
    std::fs::create_dir_all(&dir).expect("create the port lock directory");
    let start = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
        % PORTS;
    for step in 0..PORTS {
        let port = 20000 + ((start + step) % PORTS) as u16;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(format!("{port}.lock")))
            .expect("open a port lock file");
        if lock.try_lock().is_ok() && !in_use(port) {
            HELD.lock().unwrap().push(lock);
            return port;
        }
    }
    panic!("no free loopback port in 20000..32000");
}

/// Whether a socket of the host has the local `port`, on any address.
fn in_use(port: u16) -> bool {
    let local = format!(":{port:04X}");
    ["tcp", "tcp6", "udp", "udp6"].iter().any(|protocol| {
        // Without IPv6 there is no table of it.
        let table = std::fs::read_to_string(format!("/proc/net/{protocol}")).unwrap_or_default();
        table
            .lines()
            .filter_map(|line| line.split_whitespace().nth(1))
            .any(|address| address.ends_with(&local))
    })
}

/// Feeds `parse` every prefix of a valid `frame`, the frame with each byte set to 0, 0xff and
/// its high bit flipped, and the frame with junk after it; a panic names the case. A parser of
/// what a peer sends must answer each with an error or a value: the release build aborts on a
/// panic, which takes down every connection of the process. Only panics are caught: a hang or
/// unbounded growth on such input is for a fuzz target to find.
pub fn hostile_inputs(frame: &[u8], mut parse: impl FnMut(&[u8])) {
    let mut cases: Vec<(String, Vec<u8>)> = (0..frame.len())
        .map(|length| {
            (
                format!("the first {length} bytes"),
                frame[..length].to_vec(),
            )
        })
        .collect();
    for at in 0..frame.len() {
        for value in [0, 0xff, frame[at] ^ 0x80] {
            let mut bytes = frame.to_vec();
            bytes[at] = value;
            cases.push((format!("byte {at} set to {value:#04x}"), bytes));
        }
    }
    cases.push(("junk after it".into(), [frame, &[0xff; 64]].concat()));
    for (case, bytes) in cases {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| parse(&bytes)));
        assert!(
            outcome.is_ok(),
            "{case} of a {}-byte frame panicked: {:02x?}",
            frame.len(),
            &bytes[..bytes.len().min(64)]
        );
    }
}

/// Whether a test needing `capability` should run. A test that cannot run is skipped, unless
/// `OURS_EXPECT` (comma-separated capability names) says the environment must provide it: then
/// a silent skip would let a broken runner go green, so this panics.
pub fn skip_unless(capability: &str, available: bool) -> bool {
    if available {
        return true;
    }
    let expected = std::env::var("OURS_EXPECT").unwrap_or_default();
    assert!(
        !expected.split(',').any(|name| name.trim() == capability),
        "`{capability}` is unavailable, but OURS_EXPECT lists it"
    );
    eprintln!("skipping: `{capability}` is unavailable");
    // libtest counts the test as passed; tests/run.py reads this to report it as skipped.
    if let Some(path) = std::env::var_os("OURS_SKIP_LOG") {
        use std::io::Write;
        let test = std::thread::current().name().unwrap_or("?").to_owned();
        if let Ok(mut log) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(log, "{test} {capability}");
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_api::{Handover, Network, ShardInfo};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Routes each injected stream to the destination its first line names.
    struct Named;

    impl Inbound for Named {
        fn start(&self, _: Arc<dyn Dispatch>, _: &ShardInfo, _: &Handover) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }

        fn close(&self) -> BoxFuture<'static, ()> {
            Box::pin(async {})
        }

        fn inject(
            &self,
            dispatcher: &Arc<dyn Dispatch>,
            mut stream: Stream,
            source: SocketAddr,
        ) -> io::Result<()> {
            let dispatcher = Arc::clone(dispatcher);
            ours_api::task::spawn(async move {
                let mut name = [0; 4];
                stream.read_exact(&mut name).await.unwrap();
                let host = String::from_utf8(name.to_vec()).unwrap();
                let destination = Destination::Domain(host.into(), 80);
                let metadata =
                    Metadata::new("in".into(), "named", Network::Tcp, source, destination);
                dispatcher.route_stream(stream, metadata);
            });
            Ok(())
        }

        /// Routes the flow to `named:53` as soon as it is handed over.
        fn inject_packet(
            &self,
            dispatcher: &Arc<dyn Dispatch>,
            conn: Box<dyn PacketConn>,
            source: SocketAddr,
        ) -> io::Result<()> {
            let destination = Destination::Domain("named".into(), 53);
            let metadata = Metadata::new("in".into(), "named", Network::Udp, source, destination);
            dispatcher.route_packet(conn, metadata, Duration::from_secs(60));
            Ok(())
        }
    }

    #[test]
    fn a_port_somebody_has_is_in_use() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(in_use(tcp.local_addr().unwrap().port()));
        assert!(in_use(udp.local_addr().unwrap().port()));
        assert!(!in_use(free_port()));
    }

    /// A process started by another thread holds for a moment a copy of every descriptor open
    /// then, one of a port's probe among them.
    #[test]
    fn a_port_is_free_while_other_threads_start_processes() {
        let stop = std::sync::atomic::AtomicBool::new(false);
        let failed = std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let _ = std::process::Command::new("true").status();
                    }
                });
            }
            let failed: Vec<_> = (0..300)
                .filter_map(|_| {
                    let port = free_port();
                    let tcp = std::net::TcpListener::bind(("127.0.0.1", port)).err();
                    let udp = std::net::UdpSocket::bind(("127.0.0.1", port)).err();
                    tcp.or(udp).map(|error| format!("{port}: {error}"))
                })
                .collect();
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            failed
        });
        assert!(failed.is_empty(), "{failed:?}");
    }

    #[tokio::test]
    async fn a_connection_reaches_the_dispatcher_without_a_socket() {
        let mut served = serve(Arc::new(Named));
        let source = "192.0.2.1:1234".parse().unwrap();
        let mut client = served.connect(source).unwrap();
        client.write_all(b"testhello").await.unwrap();

        let (mut stream, metadata) = served.routed_stream().await;
        assert_eq!(
            (metadata.source, metadata.destination),
            (source, Destination::Domain("test".into(), 80))
        );
        let mut rest = [0; 5];
        stream.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"hello");
        stream.write_all(b"back").await.unwrap();
        let mut back = [0; 4];
        client.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"back");
    }

    #[tokio::test]
    async fn datagrams_reach_the_dispatcher_without_a_socket() {
        let mut served = serve(Arc::new(Named));
        let source = "192.0.2.1:1234".parse().unwrap();
        let server = Destination::Socket("198.51.100.1:53".parse().unwrap());
        let mut client = served.send_packets(source).unwrap();
        client.send(b"query", server.clone());

        let (mut conn, metadata, idle) = served.routed_packet().await;
        assert_eq!(
            (metadata.source, metadata.network, idle),
            (source, Network::Udp, Duration::from_secs(60))
        );
        let (packet, to) = std::future::poll_fn(|cx| conn.poll_recv(cx)).await.unwrap();
        assert_eq!((&packet[..], &to), (&b"query"[..], &server));
        let mut answer = ours_bufpool::packet_buf(6);
        answer.extend_from_slice(b"answer").unwrap();
        conn.send(answer, &server).unwrap();
        assert_eq!(client.recv().await, (b"answer".to_vec(), server));

        drop(client);
        let end = std::future::poll_fn(|cx| conn.poll_recv(cx)).await;
        assert_eq!(
            end.map(drop).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe,
            "the flow goes on after its client is gone"
        );
    }

    #[tokio::test]
    async fn an_inbound_without_inject_refuses_the_connection() {
        struct Plain;
        impl Inbound for Plain {
            fn start(&self, _: Arc<dyn Dispatch>, _: &ShardInfo, _: &Handover) -> io::Result<()> {
                Ok(())
            }
            fn close(&self) -> BoxFuture<'static, ()> {
                Box::pin(async {})
            }
        }
        let served = serve(Arc::new(Plain));
        let error = served
            .connect("192.0.2.1:1234".parse().unwrap())
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        let error = served
            .send_packets("192.0.2.1:1234".parse().unwrap())
            .map(drop)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }
}
