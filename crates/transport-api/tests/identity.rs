//! A protocol-shaped exchange over the identity transport, on a real socket pair.
//!
//! The fake protocol here does what VLESS, VMess and Trojan do over a transport: it writes a
//! request header as its first payload, then data, and reads the peer's stream in the same
//! shape. The transport is [`Identity`], so nothing wraps the bytes: what the test checks is
//! the interface a transport is written against.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use ours_api::{Destination, Stream};
use ours_transport_api::{
    ClientTransport, Connection, HANDSHAKE_TIMEOUT, Identity, Request, ServerTransport, Setup,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A header the fake protocol writes before its data: its length, then the fields.
struct Header {
    request: u8,
    destination: Vec<u8>,
}

impl Header {
    fn encode(&self) -> Vec<u8> {
        let mut header = vec![self.request, self.destination.len() as u8];
        header.extend_from_slice(&self.destination);
        header
    }

    async fn read(stream: &mut Stream) -> io::Result<Header> {
        let mut fixed = [0u8; 2];
        stream.read_exact(&mut fixed).await?;
        let mut destination = vec![0u8; usize::from(fixed[1])];
        stream.read_exact(&mut destination).await?;
        Ok(Header {
            request: fixed[0],
            destination,
        })
    }
}

#[tokio::test]
async fn fake_protocol_over_identity() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();

    let server = ours_api::task::spawn(async move {
        let (tcp, peer) = listener.accept().await.unwrap();
        let transport = Identity::new();
        let connection = transport.accept(Stream::Tcp(tcp), peer).await.unwrap();
        assert_eq!(
            connection.remote,
            Some(peer),
            "the server reports the client it accepted from"
        );
        let Connection { mut stream, .. } = connection;
        let header = Header::read(&mut stream).await.unwrap();
        assert_eq!(header.request, 1);
        assert_eq!(header.destination, b"example.com:443");
        let mut data = [0u8; 5];
        // The early payload and what follows it arrive in order, as the protocol wrote them.
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"hello");
        stream.write_all(b"world").await.unwrap();
        stream.flush().await.unwrap();
    });

    let tcp = TcpStream::connect(address).await.unwrap();
    let transport = Identity::new();
    let header = Header {
        request: 1,
        destination: b"example.com:443".to_vec(),
    }
    .encode();
    let connection = transport
        .connect(
            Stream::Tcp(tcp),
            Request::new(SocketAddr::from(([127, 0, 0, 1], address.port())).into())
                .with_early(header),
        )
        .await
        .unwrap();
    let Connection {
        mut stream, remote, ..
    } = connection;
    assert!(remote.is_none(), "the client dialled and knows the server");
    stream.write_all(b"hello").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0u8; 5];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"world");

    // Bounded, so a client-side failure above reports itself instead of leaving the test body
    // waiting on a server task that will never finish.
    tokio::time::timeout(std::time::Duration::from_secs(10), server)
        .await
        .unwrap()
        .unwrap();
}

/// A transport that refuses every handshake, as a real one does on a bad request.
///
/// It closes what it was handed before returning, since the caller has no handle left: that is
/// the contract [`ClientTransport::connect`] and [`ServerTransport::accept`] state.
struct Refusing;

impl ClientTransport for Refusing {
    fn kind(&self) -> &'static str {
        "refusing"
    }

    fn connect<'a>(
        &'a self,
        stream: Stream,
        _request: Request,
    ) -> ours_api::BoxFuture<'a, io::Result<Connection>> {
        Box::pin(async move {
            drop(stream);
            Err(io::Error::new(io::ErrorKind::InvalidData, "refused"))
        })
    }
}

impl ServerTransport for Refusing {
    fn kind(&self) -> &'static str {
        "refusing"
    }

    fn accept<'a>(
        &'a self,
        stream: Stream,
        _peer: SocketAddr,
    ) -> ours_api::BoxFuture<'a, io::Result<Connection>> {
        Box::pin(async move {
            drop(stream);
            Err(io::Error::new(io::ErrorKind::InvalidData, "refused"))
        })
    }
}

#[tokio::test]
async fn a_failing_handshake_closes_the_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();

    let server = ours_api::task::spawn(async move {
        let (tcp, peer) = listener.accept().await.unwrap();
        let Err(error) = Refusing.accept(Stream::Tcp(tcp), peer).await else {
            panic!("the transport refuses")
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    });

    let mut tcp = Stream::Tcp(TcpStream::connect(address).await.unwrap());
    server.await.unwrap();
    // The accepted connection was owned by the transport, which closed it before returning:
    // the client reads end-of-file promptly instead of waiting on a pinned task.
    let mut byte = [0u8; 1];
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(5), tcp.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );

    let (client, _server) = tokio::io::duplex(64);
    let Err(error) = Refusing
        .connect(
            Stream::Boxed(Box::new(client)),
            Request::new(address.into()),
        )
        .await
    else {
        panic!("the transport refuses")
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn identity_without_early_data_write_nothing() {
    let (client, server) = tokio::io::duplex(64);
    let transport = Identity::new();
    let mut stream = transport
        .connect(
            Stream::Boxed(Box::new(client)),
            Request::new(SocketAddr::from(([127, 0, 0, 1], 1)).into()),
        )
        .await
        .unwrap()
        .stream;
    stream.write_all(b"request").await.unwrap();
    stream.flush().await.unwrap();

    let mut server = server;
    let mut peer = [0u8; 7];
    server.read_exact(&mut peer).await.unwrap();
    assert_eq!(
        &peer, b"request",
        "nothing came before what the protocol wrote"
    );
}

#[test]
fn request_builds_with_and_without_early_data() {
    let server = Destination::Socket(SocketAddr::from(([192, 0, 2, 1], 443)));
    assert_eq!(Request::new(server.clone()).early, Vec::<u8>::new());
    assert_eq!(
        Request::new(server).with_early(b"head".to_vec()).early,
        b"head"
    );
}

#[test]
fn with_early_twice_replaces_rather_than_appends() {
    // The protocol has one first write; a second `with_early` must not leave the first payload
    // to be sent twice (a duplicated request header corrupts the stream).
    let server = Destination::Socket(SocketAddr::from(([192, 0, 2, 1], 443)));
    let request = Request::new(server)
        .with_early(b"first".to_vec())
        .with_early(b"second".to_vec());
    assert_eq!(request.early, b"second");
    assert_eq!(
        request.early.len(),
        6,
        "the earlier payload is gone, not concatenated"
    );
}

#[tokio::test]
async fn connection_reports_what_the_transport_knows() {
    let (client, _server) = tokio::io::duplex(64);
    let stream = Stream::Boxed(Box::new(client));
    let connection = Identity
        .accept(stream, "198.51.100.7:1234".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(
        connection.remote,
        Some("198.51.100.7:1234".parse().unwrap())
    );
}

#[tokio::test]
async fn protocols_hold_a_transport_behind_the_trait() {
    let (client, mut server) = tokio::io::duplex(64);
    let transport: Arc<dyn ClientTransport> = Arc::new(Identity::new());
    assert_eq!(transport.kind(), "identity");
    assert!(
        !transport.multiplex(),
        "the identity transport carries one stream per connection"
    );
    assert!(transport.alpn().is_empty());
    let mut stream = transport
        .connect(
            Stream::Boxed(Box::new(client)),
            Request::new(Destination::Domain("example.com".into(), 443))
                .with_early(b"head".to_vec()),
        )
        .await
        .unwrap()
        .stream;
    let mut head = [0u8; 4];
    server.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"head");
    stream.write_all(b"more").await.unwrap();
    stream.flush().await.unwrap();
    let mut more = [0u8; 4];
    server.read_exact(&mut more).await.unwrap();
    assert_eq!(&more, b"more");

    let transports: Vec<Arc<dyn ServerTransport>> = vec![Arc::new(Identity)];
    assert_eq!(transports[0].kind(), "identity");
}

#[test]
fn setup_defaults_to_no_tls_and_no_server_name() {
    let setup = Setup::default();
    assert!(!setup.tls);
    assert!(setup.server_name.is_empty());
    assert_eq!(
        Setup {
            tls: true,
            server_name: "example.com".into(),
            ..Setup::default()
        },
        Setup {
            tls: true,
            server_name: "example.com".into(),
            ..Setup::default()
        }
    );
    assert_eq!(Setup::default().handshake_timeout, HANDSHAKE_TIMEOUT);
    assert_eq!(
        HANDSHAKE_TIMEOUT,
        std::time::Duration::from_secs(15),
        "the reference's TCPTimeout"
    );
}

/// A stream of a session is served the way an accepted connection is: its first request is
/// timed from the stream's arrival, though the session's own handshake is long done, and a
/// panic in it ends only it.
#[tokio::test(start_paused = true)]
async fn a_stream_has_its_own_first_request_deadline() {
    let (client, _server) = tokio::io::duplex(64);
    let incoming =
        ours_transport_api::Incoming::single(Connection::new(Stream::Boxed(Box::new(client))));
    let (done, outcome) = tokio::sync::oneshot::channel();
    let done = std::sync::Mutex::new(Some(done));
    incoming
        .serve(std::time::Duration::from_secs(5), |mut connection| {
            let done = done.lock().unwrap().take();
            async move {
                let mut byte = [0u8; 1];
                let read = ours_runtime::listen::handshake(connection.stream.read(&mut byte)).await;
                let isolated = ours_api::panic::isolated();
                let _ = done
                    .unwrap()
                    .send((read.map_err(|error| error.kind()), isolated));
            }
        })
        .await
        .unwrap();
    let started = tokio::time::Instant::now();
    let (read, isolated) = tokio::time::timeout(std::time::Duration::from_secs(60), outcome)
        .await
        .expect("a silent stream is still read after a minute")
        .unwrap();
    assert_eq!(
        read,
        Err(io::ErrorKind::TimedOut),
        "a silent stream times out"
    );
    assert_eq!(started.elapsed(), std::time::Duration::from_secs(5));
    assert!(
        isolated,
        "a stream's task is a connection's: a panic ends only it"
    );
}

/// The transport learns that a stream's client authenticated only from the inbound that serves
/// the stream saying so; one that never says leaves the transport's hook uncalled.
#[tokio::test]
async fn a_stream_tells_its_transport_once_the_client_authenticated() {
    for says in [true, false] {
        let (client, _server) = tokio::io::duplex(64);
        let mut connection = Connection::new(Stream::Boxed(Box::new(client)));
        let (tx, called) = tokio::sync::oneshot::channel();
        connection.authenticated = Some(Box::new(move || {
            let _ = tx.send(());
        }));
        let (done, served) = tokio::sync::oneshot::channel();
        let done = std::sync::Mutex::new(Some(done));
        ours_transport_api::Incoming::single(connection)
            .serve(std::time::Duration::from_secs(5), |_| {
                let done = done.lock().unwrap().take().unwrap();
                async move {
                    if says {
                        ours_runtime::listen::authenticated();
                        ours_runtime::listen::authenticated();
                    }
                    let _ = done.send(());
                }
            })
            .await
            .unwrap();
        served.await.unwrap();
        assert_eq!(
            called.await.is_ok(),
            says,
            "the hook ran though the inbound did not say, or did not though it did (says {says})"
        );
    }
}
