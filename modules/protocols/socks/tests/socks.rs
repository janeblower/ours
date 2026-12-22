//! SOCKS end to end on loopback: a server instance whose inbound relays to targets through
//! `direct`, and clients speaking SOCKS4, SOCKS4a and SOCKS5 to it, with CONNECT and UDP
//! ASSOCIATE; then our own outbound in every version, against those servers and against a mock
//! that records the bytes it receives.

use std::any::Any;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ours_api::{Dns, Lookup, Metadata, Network, Outbound, PacketConn, Stream, unavailable};
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// Resolves every name to `127.0.0.1`, so a domain destination reaches the loopback targets.
struct LoopbackDns;

impl Dns for LoopbackDns {
    fn as_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }

    fn lookup<'a>(
        &'a self,
        _domain: &'a str,
        _lookup: Lookup<'a>,
    ) -> ours_api::BoxFuture<'a, Result<Vec<IpAddr>, String>> {
        Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) })
    }

    fn exchange<'a>(
        &'a self,
        _query: &'a [u8],
        _metadata: &'a Metadata,
        _udp: bool,
    ) -> ours_api::BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async { Err("no DNS exchange".to_string()) })
    }
}

fn dns_factory(
    _sections: &ours_api::config::Blocks,
    _outbounds: &ours_api::Outbounds<'_>,
    _rule_sets: &std::collections::HashMap<String, Arc<dyn ours_api::RuleSet>>,
    _previous: Option<&Arc<dyn Dns>>,
    _plan: &ours_api::Plan,
    _context: &ours_api::DnsContext,
) -> Result<Arc<dyn Dns>, String> {
    Ok(Arc::new(LoopbackDns))
}

fn registry_inbound(
    tag: &str,
    blocks: &ours_api::config::Blocks,
) -> Result<Arc<dyn ours_api::Inbound>, String> {
    match blocks.kind().unwrap_or_default() {
        "socks" => ours_proto::socks::build(tag, blocks.protocol()?, &ours_api::Services::new()),
        other => Err(unavailable("inbound", other, &["socks"])),
    }
}
const REGISTRY_OUTBOUND: ours_api::module::OutboundFactory =
    |tag, blocks, cx| match blocks.kind().unwrap_or_default() {
        "direct" => ours_mod_direct::build_context(tag, blocks.protocol()?, blocks, cx),
        "socks" => ours_mod_socks::build_outbound(tag, blocks.protocol()?, blocks, cx),
        other => Err(unavailable("outbound", other, &["direct", "socks"])),
    };
static REGISTRY_LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    Module {
        name: "test",
        requires: &[],
        provides: &[
            Provide::Inbound {
                key: "socks",
                decode: ours_config::listener::<ours_proto::socks::options::SocksInboundOptions>,
                build: |tag, blocks, _| registry_inbound(tag, blocks),
            },
            Provide::Inbound {
                key: "direct",
                decode: ours_mod_direct::decode_inbound,
                build: |tag, blocks, cx| {
                    ours_mod_direct::build_inbound(tag, blocks.protocol()?, cx.services)
                },
            },
            Provide::Outbound {
                key: "direct",
                decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                build: REGISTRY_OUTBOUND,
            },
            Provide::Outbound {
                key: "socks",
                decode: ours_config::dialer::<ours_mod_socks::options::SOCKSOutboundOptions>,
                build: REGISTRY_OUTBOUND,
            },
            Provide::Dns(dns_factory),
        ],
    },
];
static REGISTRY: LazyLock<Modules> = LazyLock::new(|| Modules::new(REGISTRY_LIST).unwrap());

/// Echoes every connection.
async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    ours_api::task::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            ours_api::task::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok(read) = stream.read(&mut buf).await {
                    if read == 0 || stream.write_all(&buf[..read]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    address
}

/// Echoes every datagram.
async fn udp_echo_server() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    ours_api::task::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let (read, from) = socket.recv_from(&mut buf).await.unwrap();
            let _ = socket.send_to(&buf[..read], from).await;
        }
    });
    address
}

/// A server instance listening with `inbound` and relaying through `direct`.
struct Server {
    _runtime: Runtime,
    instance: Instance,
    address: SocketAddr,
}

async fn server(extra: &str) -> Server {
    let port = ours_testkit::free_port();
    let text = format!(
        r#"{{"inbounds": {{"in": {{"socks": {{"listen": "127.0.0.1:{port}" {extra}}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
    );
    let instance = Instance::new(
        &ours_testkit::config(text.as_bytes(), &REGISTRY.decoders()),
        &REGISTRY,
    )
    .unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    instance.start(&runtime).await.unwrap();
    Server {
        _runtime: runtime,
        instance,
        address: SocketAddr::from(([127, 0, 0, 1], port)),
    }
}

impl Server {
    async fn close(self) {
        self.instance.close(&self._runtime).await;
    }
}

/// A client's SOCKS5 greeting, authenticated when `credentials` is given; returns the method the
/// server chose.
async fn greet5<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    credentials: Option<(&str, &str)>,
) -> io::Result<u8> {
    let methods: &[u8] = if credentials.is_some() {
        &[0x00, 0x02]
    } else {
        &[0x00]
    };
    stream
        .write_all(&[&[5u8, methods.len() as u8][..], methods].concat())
        .await?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await?;
    let method = reply[1];
    if let Some((username, password)) = credentials
        && method == 2
    {
        let mut auth = vec![1, username.len() as u8];
        auth.extend_from_slice(username.as_bytes());
        auth.push(password.len() as u8);
        auth.extend_from_slice(password.as_bytes());
        stream.write_all(&auth).await?;
        stream.read_exact(&mut reply).await?;
        if reply[1] != 0 {
            return Err(io::Error::other("authentication refused"));
        }
    }
    Ok(method)
}

/// A SOCKS5 CONNECT request for `destination`, and the reply byte.
async fn connect5<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    destination: &str,
) -> io::Result<u8> {
    let destination: SocketAddr = destination.parse().unwrap();
    let mut request = vec![5, 1, 0];
    match destination {
        SocketAddr::V4(addr) => {
            request.push(1);
            request.extend_from_slice(&addr.ip().octets());
        }
        SocketAddr::V6(addr) => {
            request.push(4);
            request.extend_from_slice(&addr.ip().octets());
        }
    }
    request.extend_from_slice(&destination.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    let mut rest = vec![
        0u8;
        match head[3] {
            1 => 6,
            4 => 18,
            3 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                usize::from(len[0]) + 2
            }
            other => return Err(io::Error::other(format!("address type {other}"))),
        }
    ];
    stream.read_exact(&mut rest).await?;
    Ok(head[1])
}

async fn round_trip<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, size: usize) {
    let data: Vec<u8> = (0..size as u32).map(|i| (i * 7 + i / 4093) as u8).collect();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (_, back) = tokio::join!(
        async {
            writer.write_all(&data).await.unwrap();
            writer.flush().await.unwrap();
        },
        async {
            let mut back = vec![0u8; data.len()];
            reader.read_exact(&mut back).await.unwrap();
            back
        }
    );
    assert_eq!(back, data, "echo differs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_connect_reaches_ipv4_ipv6_and_domain_targets() {
    let ipv4 = echo_server().await;
    let ipv6 = {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        ours_api::task::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                ours_api::task::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    while let Ok(read) = stream.read(&mut buf).await {
                        if read == 0 || stream.write_all(&buf[..read]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        address
    };
    let server = server("").await;
    for destination in [ipv4, ipv6] {
        let mut stream = TcpStream::connect(server.address).await.unwrap();
        assert_eq!(
            greet5(&mut stream, None).await.unwrap(),
            0,
            "no authentication"
        );
        assert_eq!(
            connect5(&mut stream, &destination.to_string())
                .await
                .unwrap(),
            0,
            "granted"
        );
        round_trip(&mut stream, 3_000_000).await;
        stream.shutdown().await.unwrap();
    }
    // A domain: the inbound resolves it through the DNS of the configuration and connects to it.
    let mut stream = TcpStream::connect(server.address).await.unwrap();
    greet5(&mut stream, None).await.unwrap();
    let mut request = vec![5, 1, 0, 3, 9];
    request.extend_from_slice(b"localhost");
    request.extend_from_slice(&ipv4.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!((reply[0], reply[1]), (5, 0), "the domain is granted");
    round_trip(&mut stream, 1024).await;
    server.close().await;
}

/// The inbound served without a socket: the right password reaches the routing with its user,
/// a wrong one and a client offering no method are refused as sing-box refuses them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_authentication_accepts_the_right_password_only() {
    let options = ours_testkit::config(
        r#"{"inbounds": {"in": {"socks": {"listen": "127.0.0.1:0", "users": [{"username": "alice", "password": "secret"}]}}},
            "outbounds": {"direct": {"direct": null}}, "route": {"final": {"outbound": "direct"}}}"#,
        &REGISTRY.decoders(),
    );
    let inbound = registry_inbound("in", &options.inbounds[0].1).unwrap();
    let mut served = ours_testkit::serve(inbound);
    let source: SocketAddr = "192.0.2.1:1234".parse().unwrap();

    let mut stream = served.connect(source).unwrap();
    assert_eq!(
        greet5(&mut stream, Some(("alice", "secret")))
            .await
            .unwrap(),
        2
    );
    let request = ours_api::task::spawn(async move {
        let reply = connect5(&mut stream, "192.0.2.2:80").await.unwrap();
        (reply, stream)
    });
    let (routed, metadata) = served.routed_stream().await;
    assert_eq!(
        (metadata.source, &metadata.destination, metadata.user()),
        (
            source,
            &ours_api::Destination::Socket("192.0.2.2:80".parse().unwrap()),
            Some("alice")
        )
    );
    ours_api::task::spawn(echo(routed));
    let (reply, mut stream) = request.await.unwrap();
    assert_eq!(reply, 0);
    round_trip(&mut stream, 4096).await;
    drop(stream);

    // A wrong password is refused and the connection closed.
    let mut stream = served.connect(source).unwrap();
    assert!(greet5(&mut stream, Some(("alice", "wrong"))).await.is_err());
    let mut byte = [0u8; 1];
    assert_eq!(stream.read(&mut byte).await.unwrap_or(0), 0);

    // A client that offers no method at all is told so, as sing-box writes it: `05ff`, then the
    // method it would have asked for.
    let mut stream = served.connect(source).unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0xff, 5, 0x02]);
}

/// A SOCKS4 user name is a user only when the inbound checked it: otherwise it is any string a
/// client picked, and would become a routing condition and a metrics label.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_socks4_name_is_a_user_only_when_checked() {
    for (users, user) in [
        ("", None),
        (
            r#", "users": [{"username": "carol", "password": ""}]"#,
            Some("carol"),
        ),
    ] {
        let options = ours_testkit::config(
            format!(
                r#"{{"inbounds": {{"in": {{"socks": {{"listen": "127.0.0.1:0"{users}}}}}}},
                    "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
            )
            .as_bytes(),
            &REGISTRY.decoders(),
        );
        let inbound = registry_inbound("in", &options.inbounds[0].1).unwrap();
        let mut served = ours_testkit::serve(inbound);
        let mut stream = served.connect("192.0.2.1:1234".parse().unwrap()).unwrap();
        stream
            .write_all(&[4, 1, 0, 80, 192, 0, 2, 2, b'c', b'a', b'r', b'o', b'l', 0])
            .await
            .unwrap();
        let (_, metadata) = served.routed_stream().await;
        assert_eq!(metadata.user(), user, "users: {users:?}");
    }
}

async fn echo(stream: Stream) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let _ = tokio::io::copy(&mut reader, &mut writer).await;
}

/// A `direct` inbound whose `detour` names the SOCKS inbound hands it each connection, which
/// SOCKS then serves as if the client had connected to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detour_to_the_inbound_serves_socks() {
    let target = echo_server().await;
    let port = ours_testkit::free_port();
    let text = format!(
        r#"{{"inbounds": {{"forward": {{"direct": {{"listen": "127.0.0.1:{port}", "network": "tcp", "detour": "in"}}}},
            "in": {{"socks": {{"listen": "127.0.0.1:{socks}"}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
        socks = ours_testkit::free_port(),
    );
    let instance = Instance::new(
        &ours_testkit::config(text.as_bytes(), &REGISTRY.decoders()),
        &REGISTRY,
    )
    .unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    instance.start(&runtime).await.unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert_eq!(greet5(&mut stream, None).await.unwrap(), 0);
    assert_eq!(connect5(&mut stream, &target.to_string()).await.unwrap(), 0);
    round_trip(&mut stream, 4096).await;
    instance.close(&runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks4_and_4a_connect_reach_a_target() {
    let target = echo_server().await;
    let server = server("").await;

    // SOCKS4 names the address.
    let mut stream = TcpStream::connect(server.address).await.unwrap();
    let mut request = vec![4, 1];
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(&[127, 0, 0, 1]);
    request.extend_from_slice(b"bob\0");
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 8];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[..2], [0, 90], "granted");
    round_trip(&mut stream, 200_000).await;
    drop(stream);

    // SOCKS4a names a host, after `0.0.0.x`.
    let mut stream = TcpStream::connect(server.address).await.unwrap();
    let mut request = vec![4, 1];
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(&[0, 0, 0, 1]);
    request.extend_from_slice(b"\0");
    request.extend_from_slice(b"localhost\0");
    stream.write_all(&request).await.unwrap();
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[..2], [0, 90], "granted");
    round_trip(&mut stream, 100_000).await;
    drop(stream);

    // An unsupported command is refused with sing-box's one code.
    let mut stream = TcpStream::connect(server.address).await.unwrap();
    let mut request = vec![4, 2];
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(&[127, 0, 0, 1]);
    request.extend_from_slice(b"\0");
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [0, 91, 0, 0]);
    server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_outbound_that_fails_answers_with_a_rejection() {
    let server = server("").await;
    // Port 1 on loopback refuses connections: the outbound fails and the inbound answers.
    let mut stream = TcpStream::connect(server.address).await.unwrap();
    greet5(&mut stream, None).await.unwrap();
    assert_eq!(
        connect5(&mut stream, "127.0.0.1:1").await.unwrap(),
        1,
        "a general failure"
    );
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0, "the connection is closed after the rejection");

    // A SOCKS4 client gets sing-box's one rejection code.
    let mut stream = TcpStream::connect(server.address).await.unwrap();
    stream
        .write_all(&[4, 1, 0, 1, 127, 0, 0, 1, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 8];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[..2], [0, 91]);
    server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks4_authentication_checks_the_username() {
    let target = echo_server().await;
    let server = server(r#", "users": [{"username": "carol", "password": ""}]"#).await;
    for (username, granted) in [("carol", true), ("mallory", false)] {
        let mut stream = TcpStream::connect(server.address).await.unwrap();
        let mut request = vec![4, 1];
        request.extend_from_slice(&target.port().to_be_bytes());
        request.extend_from_slice(&[127, 0, 0, 1]);
        request.extend_from_slice(username.as_bytes());
        request.push(0);
        stream.write_all(&request).await.unwrap();
        let mut reply = [0u8; 8];
        let read = stream.read(&mut reply).await.unwrap();
        assert_eq!(read == 8 && reply[1] == 90, granted, "{username}");
    }
    server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udp_associate_relays_datagrams_to_the_target() {
    let target = udp_echo_server().await;
    let server = server("").await;

    let mut stream = TcpStream::connect(server.address).await.unwrap();
    greet5(&mut stream, None).await.unwrap();
    let mut request = vec![5, 3, 0, 1, 0, 0, 0, 0, 0, 0];
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(
        (reply[0], reply[1], reply[3]),
        (5, 0, 1),
        "granted with an IPv4 bind"
    );
    assert_eq!(
        &reply[4..8],
        &[127, 0, 0, 1],
        "the bind names the address the client connected to"
    );
    let bind = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7])),
        u16::from_be_bytes([reply[8], reply[9]]),
    );

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut frame = vec![0, 0, 0, 1];
    frame.extend_from_slice(&[127, 0, 0, 1]);
    frame.extend_from_slice(&target.port().to_be_bytes());
    frame.extend_from_slice(b"ping");
    socket.send_to(&frame, bind).await.unwrap();

    let mut back = vec![0u8; 2048];
    let (len, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&back[..len], &frame, "the reply is framed as it was sent");
    let _ = &mut request;

    // The session ends with the TCP connection: the socket closes and datagrams stop arriving.
    drop(stream);
    tokio::time::sleep(Duration::from_millis(100)).await;
    socket.send_to(&frame, bind).await.unwrap();
    let silent =
        tokio::time::timeout(Duration::from_millis(300), socket.recv_from(&mut back)).await;
    assert!(
        silent.is_err(),
        "the associate outlived its control connection"
    );
    server.close().await;
}

/// A client instance whose `socks` outbound reaches a server.
struct Client {
    outbound: Arc<dyn Outbound>,
}

fn client_of(port: u16, extra: &str) -> Client {
    let text = format!(
        r#"{{"outbounds": {{"proxy": {{"socks": {{"server": "127.0.0.1:{port}" {extra}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#
    );
    let options = ours_testkit::config(text.as_bytes(), &REGISTRY.decoders());
    let outbound = &options.outbounds[0].1;
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let dns = ours_api::DnsCell::new();
    let cx = ours_api::Context {
        default_mark: 0,
        dns: &dns,
        services: &services_for(&certificates),
        host: None,
    };
    Client {
        outbound: REGISTRY_OUTBOUND("proxy", outbound, &cx).unwrap(),
    }
}

fn metadata(destination: SocketAddr, network: Network) -> Metadata {
    Metadata::new(
        "test".into(),
        "test",
        network,
        "127.0.0.1:9".parse().unwrap(),
        destination.into(),
    )
}

impl Client {
    async fn connect(&self, destination: SocketAddr) -> Stream {
        self.outbound
            .connect_stream(&metadata(destination, Network::Tcp))
            .await
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn our_outbound_reaches_a_socks5_server() {
    let target = echo_server().await;
    let server = server("").await;
    let client = client_of(server.address.port(), "");
    let mut stream = client.connect(target).await;
    round_trip(&mut stream, 500_000).await;
    stream.shutdown().await.unwrap();
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty());
    server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn our_outbound_authenticates_to_a_socks5_server() {
    let target = echo_server().await;
    let server = server(r#", "users": [{"username": "alice", "password": "secret"}]"#).await;
    let client = client_of(
        server.address.port(),
        r#", "username": "alice", "password": "secret""#,
    );
    let mut stream = client.connect(target).await;
    round_trip(&mut stream, 10_000).await;

    // A rejected password is an error, not a silent connection.
    let wrong = client_of(
        server.address.port(),
        r#", "username": "alice", "password": "wrong""#,
    );
    let error = wrong
        .outbound
        .connect_stream(&metadata(target, Network::Tcp))
        .await
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .contains("incorrect user name or password"),
        "{error}"
    );
    server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn our_outbound_reaches_a_socks4_and_a_socks4a_server() {
    let target = echo_server().await;
    let server = server("").await;
    for version in ["4", "4a"] {
        let client = client_of(
            server.address.port(),
            &format!(r#", "version": "{version}""#),
        );
        let mut stream = client.connect(target).await;
        round_trip(&mut stream, 50_000).await;
    }
    // A resolve action may already have supplied addresses for a SOCKS4 domain.
    let client = client_of(server.address.port(), r#", "version": "4""#);
    let mut metadata = Metadata::new(
        "test".into(),
        "test",
        Network::Tcp,
        "127.0.0.1:9".parse().unwrap(),
        ours_api::Destination::Domain(Arc::from("localhost"), target.port()),
    );
    metadata.learn().resolved = vec!["::1".parse().unwrap(), "127.0.0.1".parse().unwrap()];
    let mut stream = client.outbound.connect_stream(&metadata).await.unwrap();
    round_trip(&mut stream, 50_000).await;
    server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_over_tcp_v1_and_v2_use_socks_connect_and_exchange_packets() {
    for version in [1, 2] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = ours_api::task::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut header = [0; 5];
            stream.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[..4], &[5, 1, 0, 3]);
            let mut target = vec![0; usize::from(header[4]) + 2];
            stream.read_exact(&mut target).await.unwrap();
            let magic = if version == 1 {
                "sp.udp-over-tcp.arpa"
            } else {
                "sp.v2.udp-over-tcp.arpa"
            };
            assert_eq!(&target[..target.len() - 2], magic.as_bytes());
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            if version == 2 {
                let mut request = [0; 8];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(request, [0, 1, 192, 0, 2, 7, 0, 53]);
            }
            let mut frame = [0; 12];
            stream.read_exact(&mut frame).await.unwrap();
            assert_eq!(frame, [0, 192, 0, 2, 7, 0, 53, 0, 3, b'a', b'b', b'c']);
            stream.write_all(&frame).await.unwrap();
        });
        let client = client_of(
            port,
            &format!(r#", "udp_over_tcp": {{"version": {version}}}"#),
        );
        let destination = "192.0.2.7:53".parse().unwrap();
        let mut conn = client
            .outbound
            .connect_packet(&metadata(destination, Network::Udp))
            .await
            .unwrap();
        let mut packet = ours_bufpool::packet_buf(3);
        packet.extend_from_slice(b"abc").unwrap();
        conn.send(packet, &destination.into()).unwrap();
        let (packet, from) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            std::future::poll_fn(|cx| conn.poll_recv(cx)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!((&packet[..], from), (&b"abc"[..], destination.into()));
        server.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_over_tcp_inbound_preserves_packet_boundaries_and_addresses() {
    let target = udp_echo_server().await;
    let server = server("").await;
    for version in [1, 2] {
        for socks_version in ["5", "4a"] {
            let client = client_of(
                server.address.port(),
                &format!(
                    r#", "version": "{socks_version}", "udp_over_tcp": {{"version": {version}}}"#
                ),
            );
            let mut conn = client
                .outbound
                .connect_packet(&metadata(target, Network::Udp))
                .await
                .unwrap();
            for size in [0usize, 1, 9000] {
                let bytes = vec![size as u8; size];
                let mut packet = ours_bufpool::packet_buf(size);
                packet.extend_from_slice(&bytes).unwrap();
                conn.send(packet, &target.into()).unwrap();
                let (back, from) = tokio::time::timeout(
                    Duration::from_secs(5),
                    std::future::poll_fn(|cx| conn.poll_recv(cx)),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(
                    (&back[..], from),
                    (&bytes[..], target.into()),
                    "uot={version} socks={socks_version} size={size}"
                );
            }
        }
    }
    server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_over_tcp_v2_inbound_accepts_connected_mode_and_fragmented_header() {
    let target = udp_echo_server().await;
    let server = server("").await;
    let mut conn = TcpStream::connect(server.address).await.unwrap();
    assert_eq!(greet5(&mut conn, None).await.unwrap(), 0);
    let magic = b"sp.v2.udp-over-tcp.arpa";
    let mut request = vec![5, 1, 0, 3, magic.len() as u8];
    request.extend_from_slice(magic);
    request.extend_from_slice(&[0, 0]);
    conn.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    conn.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    let mut header = vec![1, 1, 127, 0, 0, 1];
    header.extend_from_slice(&target.port().to_be_bytes());
    for byte in header {
        conn.write_all(&[byte]).await.unwrap();
        tokio::task::yield_now().await;
    }
    for size in [0usize, 1, 9000] {
        let payload = vec![42; size];
        conn.write_u16(size as u16).await.unwrap();
        conn.write_all(&payload).await.unwrap();
        let back = tokio::time::timeout(Duration::from_secs(5), async {
            assert_eq!(conn.read_u16().await.unwrap() as usize, size);
            let mut back = vec![0; size];
            conn.read_exact(&mut back).await.unwrap();
            back
        })
        .await
        .unwrap();
        assert_eq!(back, payload, "size={size}");
    }
    server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_associate_carries_packets_between_our_outbound_and_our_inbound() {
    let target = udp_echo_server().await;
    let server = server("").await;
    let client = client_of(server.address.port(), "");
    let mut conn = client
        .outbound
        .connect_packet(&metadata(target, Network::Udp))
        .await
        .unwrap();
    for size in [1usize, 1200, 9000].repeat(3) {
        let bytes = vec![size as u8; size];
        std::future::poll_fn(|cx| conn.poll_send_ready(cx))
            .await
            .unwrap();
        let mut packet = ours_bufpool::packet_buf(size);
        packet.extend_from_slice(&bytes).unwrap();
        conn.send(packet, &ours_api::Destination::Socket(target))
            .unwrap();
        let (back, from) = tokio::time::timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| conn.poll_recv(cx)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            (&back[..], from),
            (&bytes[..], ours_api::Destination::Socket(target))
        );
    }
    server.close().await;
}

/// A mock SOCKS server: records what it was sent and answers the way the version says.
struct Mock {
    listener: TcpListener,
    received: Arc<tokio::sync::Mutex<Vec<u8>>>,
}

impl Mock {
    async fn start() -> Mock {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Mock {
            listener,
            received: Arc::new(tokio::sync::Mutex::new(Vec::new())),
        }
    }

    fn port(&self) -> u16 {
        self.listener.local_addr().unwrap().port()
    }

    /// Accepts one connection, records what arrives until `enough` says it has the whole request,
    /// and answers with `reply`.
    async fn serve_one(&self, enough: impl Fn(&[u8]) -> bool, reply: Vec<u8>) {
        let (mut stream, _) = self.listener.accept().await.unwrap();
        let received = Arc::clone(&self.received);
        let mut data = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            if enough(&data) {
                break;
            }
            let read = stream.read(&mut chunk).await.unwrap();
            if read == 0 {
                break;
            }
            data.extend_from_slice(&chunk[..read]);
        }
        received.lock().await.extend_from_slice(&data);
        stream.write_all(&reply).await.unwrap();
        // Keep the connection up until the client is done with it.
        ours_api::task::spawn(async move {
            let mut sink = [0u8; 1024];
            while let Ok(read) = stream.read(&mut sink).await {
                if read == 0 {
                    break;
                }
            }
        });
    }

    async fn bytes(&self) -> Vec<u8> {
        self.received.lock().await.clone()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_socks4_client_writes_the_address_and_username() {
    let mock = Mock::start().await;
    let serving = mock.serve_one(
        |data| data.len() > 8 + 3,
        [0, 90, 0, 0, 0, 0, 0, 0].to_vec(),
    );
    let client = client_of(mock.port(), r#", "version": "4", "username": "bob""#);
    let connecting = client.connect("192.0.2.7:443".parse().unwrap());
    let (_, ()) = tokio::join!(connecting, serving);
    assert_eq!(
        mock.bytes().await,
        [&[4u8, 1, 1, 187, 192, 0, 2, 7][..], b"bob\0"].concat()
    );

    // A refusal is reported with its code.
    let mock = Mock::start().await;
    let serving = mock.serve_one(|data| data.len() >= 9, [0, 91, 0, 0, 0, 0, 0, 0].to_vec());
    let client = client_of(mock.port(), r#", "version": "4""#);
    let refused = async {
        let error = client
            .outbound
            .connect_stream(&metadata("192.0.2.7:443".parse().unwrap(), Network::Tcp))
            .await
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("socks4: request rejected, code= 91"),
            "{error}"
        );
    };
    let ((), ()) = tokio::join!(refused, serving);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_socks4a_client_writes_the_domain() {
    let mock = Mock::start().await;
    let serving = mock.serve_one(
        |data| data.len() > 8 + 1 + "example.com".len(),
        [0, 90, 0, 0, 0, 0, 0, 0].to_vec(),
    );
    let client = client_of(mock.port(), r#", "version": "4a""#);
    let destination = ours_api::Destination::Domain(Arc::from("example.com"), 443);
    let metadata = Metadata::new(
        "test".into(),
        "test",
        Network::Tcp,
        "127.0.0.1:9".parse().unwrap(),
        destination,
    );
    let connecting = client.outbound.connect_stream(&metadata);
    let (connected, ()) = tokio::join!(connecting, serving);
    connected.unwrap();
    assert_eq!(
        mock.bytes().await,
        [&[4u8, 1, 1, 187, 0, 0, 0, 1][..], b"\0example.com\0"].concat()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_socks5_client_writes_the_greeting_the_credentials_and_the_request() {
    let mock = Mock::start().await;
    // The greeting, then the credentials after the method is chosen, then the request.
    let mock_port = mock.port();
    let answering = async {
        let (mut stream, _) = mock.listener.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        mock.received.lock().await.extend_from_slice(&greeting);
        stream.write_all(&[5, 2]).await.unwrap();
        let mut auth = [0u8; 5];
        stream.read_exact(&mut auth).await.unwrap();
        mock.received.lock().await.extend_from_slice(&auth);
        stream.write_all(&[1, 0]).await.unwrap();
        let mut request = [0u8; 10];
        stream.read_exact(&mut request).await.unwrap();
        mock.received.lock().await.extend_from_slice(&request);
        stream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
    };
    let client = client_of(mock_port, r#", "username": "u", "password": "p""#);
    let (connected, ()) = tokio::join!(client.connect("192.0.2.7:443".parse().unwrap()), answering);
    drop(connected);
    assert_eq!(
        mock.bytes().await,
        [
            &[5u8, 1, 2, 1, 1, b'u', 1, b'p'][..],
            &[5, 1, 0, 1, 192, 0, 2, 7, 1, 187][..]
        ]
        .concat()
    );
}

/// Xray accepts datagrams only from the address in the request, so the client derives it from
/// the destination, as sing-box does, not from the server it talks to.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udp_associate_request_names_the_address_derived_from_the_destination() {
    let mock = Mock::start().await;
    let answering = async {
        let (mut stream, _) = mock.listener.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        stream.write_all(&[5, 0]).await.unwrap();
        let mut request = [0u8; 10];
        stream.read_exact(&mut request).await.unwrap();
        mock.received.lock().await.extend_from_slice(&request);
        stream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 9])
            .await
            .unwrap();
        stream
    };
    let client = client_of(mock.port(), "");
    let metadata = metadata("192.0.2.7:53".parse().unwrap(), Network::Udp);
    let (conn, _stream) = tokio::join!(client.outbound.connect_packet(&metadata), answering);
    drop(conn);
    assert_eq!(mock.bytes().await, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_version_and_a_missing_server_fail_the_configuration() {
    let text = r#"{"outbounds": {"socks": {"socks": {"server": "127.0.0.1:1080", "version": "6"}}}, "route": {"final": {"outbound": "socks"}}}"#;
    let options = ours_testkit::config(text.as_bytes(), &REGISTRY.decoders());
    let outbound = &options.outbounds[0].1;
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let dns = ours_api::DnsCell::new();
    let cx = ours_api::Context {
        default_mark: 0,
        dns: &dns,
        services: &services_for(&certificates),
        host: None,
    };
    let error = REGISTRY_OUTBOUND("proxy", outbound, &cx).err().unwrap();
    assert_eq!(error, "unknown socks version: 6");

    let text = r#"{"outbounds": {"socks": {"socks": {"server": ":1080"}}}, "route": {"final": {"outbound": "socks"}}}"#;
    let options = ours_testkit::config(text.as_bytes(), &REGISTRY.decoders());
    let outbound = &options.outbounds[0].1;
    let cx = ours_api::Context {
        default_mark: 0,
        dns: &dns,
        services: &services_for(&certificates),
        host: None,
    };
    let error = REGISTRY_OUTBOUND("proxy", outbound, &cx).err().unwrap();
    assert_eq!(error, "server: missing server address");
}

#[test]
fn an_inbound_takes_a_detour_and_probes_its_netns() {
    let mut options = ours_proto::socks::options::SocksInboundOptions::default();
    options.listen.detour = "proxy".to_string();
    assert!(ours_proto::socks::build("in", &options, &ours_api::Services::new()).is_ok());
    let mut options = ours_proto::socks::options::SocksInboundOptions::default();
    options.listen.listener.netns = "/nonexistent/netns/blue".to_string();
    assert_eq!(
        ours_proto::socks::build("in", &options, &ours_api::Services::new())
            .err()
            .unwrap(),
        "netns: open network namespace /nonexistent/netns/blue: No such file or directory (os error 2)"
    );
}

/// The outbound is a `PacketConn` over a real associate; its control connection is kept open by
/// the client side, which the inbound ends the session with.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udp_associate_that_names_no_usable_address_falls_back_to_the_connection() {
    let target = udp_echo_server().await;
    let server = server("").await;
    let client = client_of(server.address.port(), "");
    // The request names no destination at all: the reply's bind is used, which is the server's
    // own socket on loopback.
    let destination = ours_api::Destination::Socket(SocketAddr::from(([0, 0, 0, 0], 0)));
    let mut conn: Box<dyn PacketConn> = client
        .outbound
        .connect_packet(&metadata(target, Network::Udp))
        .await
        .unwrap();
    let mut packet = ours_bufpool::packet_buf(4);
    packet.extend_from_slice(b"ping").unwrap();
    std::future::poll_fn(|cx| conn.poll_send_ready(cx))
        .await
        .unwrap();
    conn.send(packet, &destination).map(drop).unwrap();
    let _ = &mut conn;
    server.close().await;
}

/// The services an outbound is built with: the certificate store and the dialers.
fn services_for(certificates: &std::sync::Arc<ours_mod_tls::Certificates>) -> ours_api::Services {
    let mut services = ours_api::Services::of(std::sync::Arc::clone(certificates));
    ours_config::dial::publish(&mut services, std::sync::Arc::new(ours_mod_dial::Factory));
    services
}

/// Each way of a CONNECT goes on after the other ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_closed_connection_carries_on() {
    let server = server("").await;
    ours_testkit::transport::half_close("socks5", true, async |target| {
        let mut stream = TcpStream::connect(server.address).await.unwrap();
        assert_eq!(greet5(&mut stream, None).await.unwrap(), 0);
        assert_eq!(connect5(&mut stream, &target.to_string()).await.unwrap(), 0);
        stream
    })
    .await;
    server.close().await;
}

/// Neither way queues more than a bound when its reader stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_peer_is_held_back() {
    let server = server("").await;
    ours_testkit::transport::held("socks5", async |target| {
        let mut stream = TcpStream::connect(server.address).await.unwrap();
        assert_eq!(greet5(&mut stream, None).await.unwrap(), 0);
        assert_eq!(connect5(&mut stream, &target.to_string()).await.unwrap(), 0);
        stream
    })
    .await;
    server.close().await;
}
