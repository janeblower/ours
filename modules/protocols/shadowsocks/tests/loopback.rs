//! Shadowsocks over loopback: a server instance whose inbound relays to a target, and a client
//! instance whose outbound reaches it, for every method, over TCP and UDP, both directions.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ours_api::{Destination, Metadata, Network, Stream, unavailable};
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn registry_inbound(
    tag: &str,
    blocks: &ours_api::config::Blocks,
) -> Result<Arc<dyn ours_api::Inbound>, String> {
    match blocks.kind().unwrap_or_default() {
        "shadowsocks" => ours_mod_shadowsocks::build_inbound(
            tag,
            blocks.protocol()?,
            blocks,
            &ours_api::Services::new(),
        ),
        other => Err(unavailable("inbound", other, &["shadowsocks"])),
    }
}
const REGISTRY_OUTBOUND: ours_api::module::OutboundFactory =
    |tag, blocks, cx| match blocks.kind().unwrap_or_default() {
        "direct" => ours_mod_direct::build(
            tag,
            blocks.protocol()?,
            cx.default_mark,
            cx.dns,
            &ours_mod_dial::Factory,
        ),
        "shadowsocks" => ours_mod_shadowsocks::build_outbound(tag, blocks.protocol()?, blocks, cx),
        other => Err(unavailable("outbound", other, &["direct", "shadowsocks"])),
    };
static REGISTRY_LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    ours_mod_router::MODULE,
    ours_mod_mux::MODULE,
    Module {
        name: "test",
        requires: &[],
        provides: &[
            Provide::Blocks {
                section: "inbounds",
                key: "shadowsocks",
                blocks: &["mux"],
            },
            Provide::Blocks {
                section: "outbounds",
                key: "shadowsocks",
                blocks: &["dial", "mux"],
            },
            Provide::Inbound {
                key: "shadowsocks",
                decode: ours_config::listener::<
                    ours_mod_shadowsocks::options::ShadowsocksInboundOptions,
                >,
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
                key: "shadowsocks",
                decode: ours_mod_shadowsocks::decode_outbound,
                build: REGISTRY_OUTBOUND,
            },
        ],
    },
];
static REGISTRY: LazyLock<Modules> = LazyLock::new(|| Modules::new(REGISTRY_LIST).unwrap());

/// The methods under test: both families, every cipher, and a two-key 2022 password.
fn cases() -> Vec<(&'static str, String)> {
    vec![
        ("2022-blake3-aes-128-gcm", base64_16()),
        ("2022-blake3-aes-256-gcm", base64_32()),
        ("2022-blake3-chacha20-poly1305", base64_32()),
        ("aes-128-gcm", "test-password".to_string()),
        ("aes-256-gcm", "test-password".to_string()),
        ("chacha20-ietf-poly1305", "test-password".to_string()),
        ("xchacha20-ietf-poly1305", "test-password".to_string()),
    ]
}

fn base64_16() -> String {
    base64(&[1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16])
}

fn base64_32() -> String {
    base64(&(1u8..=32).collect::<Vec<_>>())
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &byte)| n | (u32::from(byte) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Echoes everything, over TCP or UDP.
async fn tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    address
}

async fn udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 65536];
        loop {
            let (read, from) = socket.recv_from(&mut buf).await.unwrap();
            let _ = socket.send_to(&buf[..read], from).await;
        }
    });
    address
}

/// A server instance with the inbound, the client configuration that reaches it, and the outbound
/// built from that configuration.
struct Pair {
    _runtime: Runtime,
    server: Instance,
    outbound: Arc<dyn ours_api::Outbound>,
}

async fn pair(method: &str, password: &str, extra: &str) -> Pair {
    pair_with(method, password, extra, "").await
}

async fn pair_with(method: &str, password: &str, extra: &str, client_extra: &str) -> Pair {
    let port = ours_testkit::free_port();
    let server_config = format!(
        r#"{{"inbounds": {{"in": {{"shadowsocks": {{"listen": "127.0.0.1:{port}",
            "method": "{method}", "password": "{password}" {extra}}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
    );
    pair_on(&server_config, port, method, password, client_extra).await
}

/// A server instance of `server_config` and a client of `method` that reaches it at `port`.
async fn pair_on(
    server_config: &str,
    port: u16,
    method: &str,
    password: &str,
    client_extra: &str,
) -> Pair {
    let client_config = format!(
        r#"{{"outbounds": {{"proxy": {{"shadowsocks": {{"server": "127.0.0.1:{port}", "method": "{method}", "password": "{password}" {client_extra}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#
    );
    let runtime = Runtime::new(&[]).unwrap();
    let server = Instance::new(
        &ours_testkit::config(server_config.as_bytes(), &REGISTRY.decoders()),
        &REGISTRY,
    )
    .unwrap();
    server.start(&runtime).await.unwrap();
    let client = ours_testkit::config(client_config.as_bytes(), &REGISTRY.decoders());
    let outbound = &client.outbounds[0].1;
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let dns = ours_api::DnsCell::new();
    let cx = ours_api::Context {
        default_mark: 0,
        dns: &dns,
        services: &services_for(&certificates),
        host: None,
    };
    let outbound = REGISTRY_OUTBOUND("proxy", outbound, &cx).unwrap();
    Pair {
        _runtime: runtime,
        server,
        outbound,
    }
}

impl Pair {
    async fn connect_stream(&self, destination: SocketAddr) -> Stream {
        let metadata = Metadata::new(
            "test".into(),
            "test",
            Network::Tcp,
            "127.0.0.1:40000".parse().unwrap(),
            destination.into(),
        );
        self.outbound.connect_stream(&metadata).await.unwrap()
    }

    async fn connect_packet(&self, destination: SocketAddr) -> Box<dyn ours_api::PacketConn> {
        let metadata = Metadata::new(
            "test".into(),
            "test",
            Network::Udp,
            "127.0.0.1:40000".parse().unwrap(),
            destination.into(),
        );
        self.outbound.connect_packet(&metadata).await.unwrap()
    }
}

/// A round trip of several sizes on one connection: each write is echoed before the next, so the
/// connection stays open across them.
async fn round_trip<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    for size in [1usize, 5, 1500, 70_000] {
        let data: Vec<u8> = (0..size as u32).map(|i| (i * 7 + i / 4093) as u8).collect();
        let echoed = async {
            stream.write_all(&data).await.unwrap();
            stream.flush().await.unwrap();
            let mut back = vec![0u8; data.len()];
            stream.read_exact(&mut back).await.unwrap();
            back
        };
        let back = tokio::time::timeout(Duration::from_secs(10), echoed)
            .await
            .unwrap_or_else(|_| panic!("no echo at {size}"));
        assert!(back == data, "echo differs at {size}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_gets_through_for_every_method() {
    let target = tcp_echo().await;
    for (method, password) in cases() {
        let pair = pair(method, &password, "").await;
        let mut stream = pair.connect_stream(target).await;
        round_trip(&mut stream).await;
        tokio::time::timeout(Duration::from_secs(5), pair.server.close(&pair._runtime))
            .await
            .unwrap_or_else(|_| panic!("{method}: close hung"));
    }
}

/// Longer than the relay lets one direction finish after the other has failed.
const LATE: Duration = Duration::from_millis(400);

/// Reads a connection to its end, then, later, writes back what it read and closes.
async fn tcp_late_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut request = Vec::new();
                stream.read_to_end(&mut request).await.unwrap();
                tokio::time::sleep(LATE).await;
                stream.write_all(&request).await.unwrap();
                stream.shutdown().await.unwrap();
            });
        }
    });
    address
}

/// Greets and closes its side at once, then sends on what it reads until the client's end.
async fn tcp_greeter() -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (sent, received) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let sent = sent.clone();
            tokio::spawn(async move {
                stream.write_all(b"hello").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut rest = Vec::new();
                let _ = stream.read_to_end(&mut rest).await;
                let _ = sent.send(rest);
            });
        }
    });
    (address, received)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_closed_connection_carries_on_for_every_method() {
    let late_echo = tcp_late_echo().await;
    let (greeter, mut greeted) = tcp_greeter().await;
    for (method, password) in cases() {
        let pair = pair(method, &password, "").await;
        for request in [&b"ping"[..], b""] {
            let case = format!("{method}, request {request:?}");
            let mut stream = pair.connect_stream(late_echo).await;
            stream.write_all(request).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut reply))
                .await
                .unwrap_or_else(|_| panic!("{case}: no end"))
                .unwrap_or_else(|error| panic!("{case}: {error}"));
            assert_eq!(reply, request, "{case}");
        }

        let mut stream = pair.connect_stream(greeter).await;
        // The request goes out with the first write or flush; the target speaks first.
        stream.flush().await.unwrap();
        let mut greeting = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut greeting))
            .await
            .unwrap_or_else(|_| panic!("{method}: no greeting"))
            .unwrap_or_else(|error| panic!("{method}: greeting: {error}"));
        assert_eq!(greeting, b"hello", "{method}");
        tokio::time::sleep(LATE).await;
        stream.write_all(b"late").await.unwrap();
        stream.shutdown().await.unwrap();
        let rest = tokio::time::timeout(Duration::from_secs(5), greeted.recv())
            .await
            .unwrap_or_else(|_| panic!("{method}: the target saw no end"))
            .unwrap();
        assert_eq!(rest, b"late", "{method}");
        pair.server.close(&pair._runtime).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_gets_through_for_every_method() {
    let target = udp_echo().await;
    for (method, password) in cases() {
        let pair = pair(method, &password, "").await;
        let mut conn = pair.connect_packet(target).await;
        for size in [1usize, 1200, 4000] {
            let packet = vec![size as u8; size];
            std::future::poll_fn(|cx| conn.poll_send_ready(cx))
                .await
                .unwrap();
            let mut buf = ours_bufpool::packet_buf(size);
            buf.extend_from_slice(&packet).unwrap();
            conn.send(buf, &Destination::Socket(target)).unwrap();
            let (back, from) = tokio::time::timeout(
                Duration::from_secs(5),
                std::future::poll_fn(|cx| conn.poll_recv(cx)),
            )
            .await
            .unwrap_or_else(|_| panic!("{method}: no reply for {size}"))
            .unwrap();
            assert_eq!(
                (&back[..], from),
                (&packet[..], Destination::Socket(target)),
                "{method}"
            );
        }
        pair.server.close(&pair._runtime).await;
    }
}

/// A multi-user server: the client sends `server:user`, the identity header names the user, and
/// the server seals the session with that user's PSK.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_multi_user_server_names_its_user() {
    let target = tcp_echo().await;
    let server_psk = base64_16();
    let user_psk = base64(&[9u8; 16]);
    let port = ours_testkit::free_port();
    let server_config = format!(
        r#"{{"inbounds": {{"in": {{"shadowsocks": {{"listen": "127.0.0.1:{port}", "method": "2022-blake3-aes-128-gcm", "password": "{server_psk}", "users": [{{"name": "alice", "password": "{user_psk}"}}]}}}}}}, "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
    );
    let client_config = format!(
        r#"{{"outbounds": {{"proxy": {{"shadowsocks": {{"server": "127.0.0.1:{port}", "method": "2022-blake3-aes-128-gcm", "password": "{server_psk}:{user_psk}"}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#
    );
    let runtime = Runtime::new(&[]).unwrap();
    let server = Instance::new(
        &ours_testkit::config(server_config.as_bytes(), &REGISTRY.decoders()),
        &REGISTRY,
    )
    .unwrap();
    server.start(&runtime).await.unwrap();
    let client = ours_testkit::config(client_config.as_bytes(), &REGISTRY.decoders());
    let outbound = &client.outbounds[0].1;
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let dns = ours_api::DnsCell::new();
    let cx = ours_api::Context {
        default_mark: 0,
        dns: &dns,
        services: &services_for(&certificates),
        host: None,
    };
    let outbound = REGISTRY_OUTBOUND("proxy", outbound, &cx).unwrap();
    let metadata = Metadata::new(
        "test".into(),
        "test",
        Network::Tcp,
        "127.0.0.1:40000".parse().unwrap(),
        target.into(),
    );
    let mut stream = outbound.connect_stream(&metadata).await.unwrap();
    round_trip(&mut stream).await;
    server.close(&runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_password_does_not_get_through() {
    let target = tcp_echo().await;
    for (method, password) in [
        ("2022-blake3-aes-128-gcm", base64_16()),
        ("aes-256-gcm", "test-password".to_string()),
    ] {
        let port = ours_testkit::free_port();
        let server_config = format!(
            r#"{{"inbounds": {{"in": {{"shadowsocks": {{"listen": "127.0.0.1:{port}", "method": "{method}", "password": "{password}"}}}}}}, "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
        );
        let wrong = if method.starts_with("2022") {
            base64(&[9u8; 16])
        } else {
            "wrong-password".to_string()
        };
        let client_config = format!(
            r#"{{"outbounds": {{"proxy": {{"shadowsocks": {{"server": "127.0.0.1:{port}", "method": "{method}", "password": "{wrong}"}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#
        );
        let runtime = Runtime::new(&[]).unwrap();
        let server = Instance::new(
            &ours_testkit::config(server_config.as_bytes(), &REGISTRY.decoders()),
            &REGISTRY,
        )
        .unwrap();
        server.start(&runtime).await.unwrap();
        let client = ours_testkit::config(client_config.as_bytes(), &REGISTRY.decoders());
        let outbound = &client.outbounds[0].1;
        let certificates = ours_mod_tls::Certificates::new(None).unwrap();
        let dns = ours_api::DnsCell::new();
        let cx = ours_api::Context {
            default_mark: 0,
            dns: &dns,
            services: &services_for(&certificates),
            host: None,
        };
        let outbound = REGISTRY_OUTBOUND("proxy", outbound, &cx).unwrap();
        let metadata = Metadata::new(
            "test".into(),
            "test",
            Network::Tcp,
            "127.0.0.1:40000".parse().unwrap(),
            target.into(),
        );
        let mut stream = outbound.connect_stream(&metadata).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut back = [0u8; 5];
        // The server drops a request it cannot open, so the read ends without an echo.
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut back)).await;
        match read {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {}
            Ok(Ok(_)) => panic!("{method}: a wrong password echoed"),
        }
        server.close(&runtime).await;
    }
}

/// One flow may carry packets to several destinations, and each reply is sealed with the one it
/// came from: the inbound served without a socket.
#[tokio::test]
async fn one_udp_flow_carries_several_destinations() {
    let (method, password) = ("aes-128-gcm", "test-password");
    let options = ours_testkit::config(
        format!(
            r#"{{"inbounds": {{"in": {{"shadowsocks": {{"listen": "127.0.0.1:0", "method": "{method}", "password": "{password}"}}}}}}, "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
        ),
        &REGISTRY.decoders(),
    );
    let inbound = registry_inbound("in", &options.inbounds[0].1).unwrap();
    let mut served = ours_testkit::serve(inbound);
    let source: SocketAddr = "192.0.2.1:4000".parse().unwrap();
    let server = Destination::Socket("198.51.100.1:8388".parse().unwrap());
    let method = ours_mod_shadowsocks::Method::parse(method, password).unwrap();
    let sessions = ours_mod_shadowsocks::Sessions::new(Duration::from_secs(60), None);
    let mut client = served.send_packets(source).unwrap();

    let first = Destination::Socket("203.0.113.1:53".parse().unwrap());
    let second = Destination::Domain("echo.test".into(), 7);
    let mut flow = None;
    for target in [&first, &second, &first] {
        let packet = b"to a destination";
        let sealed = ours_mod_shadowsocks::seal_client(&method, &[], 0, 0, target, packet).unwrap();
        client.send(&sealed, server.clone());
        let conn = match &mut flow {
            Some(conn) => conn,
            None => {
                let (conn, metadata, _) = served.routed_packet().await;
                assert_eq!((metadata.source, &metadata.destination), (source, &first));
                flow.insert(conn)
            }
        };
        let (payload, to) = std::future::poll_fn(|cx| conn.poll_recv(cx)).await.unwrap();
        assert_eq!((&payload[..], &to), (&packet[..], target));
        conn.send(payload, target).unwrap();

        let (reply, from) = client.recv().await;
        assert_eq!(
            from, server,
            "the reply to {target} comes from another address"
        );
        let opened = ours_mod_shadowsocks::Opened::client(&method, &[], &reply, &sessions).unwrap();
        assert_eq!(
            (&opened.payload[..], &opened.destination),
            (&packet[..], target)
        );
    }
}

/// A `direct` inbound whose `detour` names the shadowsocks inbound hands it each packet flow,
/// which shadowsocks opens as if the client had sent its datagrams there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udp_detour_to_the_inbound_gets_through() {
    let target = udp_echo().await;
    let (method, password) = ("2022-blake3-aes-128-gcm", base64_16());
    let port = ours_testkit::free_port();
    let server_config = format!(
        r#"{{"inbounds": {{"forward": {{"direct": {{"listen": "127.0.0.1:{port}", "network": "udp", "detour": "in"}}}},
            "in": {{"shadowsocks": {{"listen": "127.0.0.1:{inbound}", "method": "{method}", "password": "{password}"}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
        inbound = ours_testkit::free_port(),
    );
    let pair = pair_on(&server_config, port, method, &password, "").await;
    let mut conn = pair.connect_packet(target).await;
    for size in [1usize, 1200] {
        let packet = vec![size as u8; size];
        std::future::poll_fn(|cx| conn.poll_send_ready(cx))
            .await
            .unwrap();
        let mut buf = ours_bufpool::packet_buf(size);
        buf.extend_from_slice(&packet).unwrap();
        conn.send(buf, &Destination::Socket(target)).unwrap();
        let (back, from) = tokio::time::timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| conn.poll_recv(cx)),
        )
        .await
        .unwrap_or_else(|_| panic!("no reply for {size}"))
        .unwrap();
        assert_eq!(
            (&back[..], from),
            (&packet[..], Destination::Socket(target))
        );
    }
    pair.server.close(&pair._runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replayed_request_is_refused() {
    let target = tcp_echo().await;
    let method = "2022-blake3-aes-128-gcm";
    let password = base64_16();
    let port = ours_testkit::free_port();
    let server_config = format!(
        r#"{{"inbounds": {{"in": {{"shadowsocks": {{"listen": "127.0.0.1:{port}", "method": "{method}", "password": "{password}"}}}}}}, "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
    );
    let runtime = Runtime::new(&[]).unwrap();
    let server = Instance::new(
        &ours_testkit::config(server_config.as_bytes(), &REGISTRY.decoders()),
        &REGISTRY,
    )
    .unwrap();
    server.start(&runtime).await.unwrap();

    // One request, captured as it would go on the wire.
    let (near, mut far) = tokio::io::duplex(65536);
    let mut client = ours_mod_shadowsocks::Stream::client(
        Stream::Boxed(Box::new(near)),
        ours_mod_shadowsocks::Method::parse(method, &password).unwrap(),
        &Destination::Socket(target),
    )
    .unwrap();
    client
        .write_all(
            b"GET / HTTP/1.1

",
        )
        .await
        .unwrap();
    client.flush().await.unwrap();
    drop(client);
    let mut request = Vec::new();
    far.read_to_end(&mut request).await.unwrap();
    assert!(!request.is_empty());

    let send = |request: Vec<u8>| async move {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        stream.write_all(&request).await.unwrap();
        let mut back = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut back)).await;
        back
    };
    assert!(
        !send(request.clone()).await.is_empty(),
        "the first use of the salt gets an answer"
    );
    assert!(
        send(request).await.is_empty(),
        "the replayed salt is refused"
    );
    server.close(&runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_carries_a_large_body() {
    let target = tcp_echo().await;
    for (method, password) in [
        ("2022-blake3-aes-128-gcm", base64_16()),
        ("aes-256-gcm", "test-password".to_string()),
    ] {
        let pair = pair(method, &password, "").await;
        let mut stream = pair.connect_stream(target).await;
        // One write well over a 2022 chunk (65535 bytes) and over the legacy 16 KiB one, so the
        // chunking of a single write is exercised, then the same again as one more write.
        for size in [65535usize, 131072, 1024 * 1024, 4 * 1024 * 1024] {
            let data: Vec<u8> = (0..size as u32).map(|i| (i * 7 + i / 4093) as u8).collect();
            let mut back = vec![0u8; data.len()];
            let echo = async {
                stream.write_all(&data).await?;
                stream.flush().await?;
                stream.read_exact(&mut back).await
            };
            // The big-endian job runs this under qemu, where 4 MiB each way takes tens of
            // seconds: the deadline catches a stall, not a slow machine.
            let read = tokio::time::timeout(Duration::from_secs(120), echo).await;
            let read = read.unwrap_or_else(|_| panic!("{method}: no echo at {size}"));
            read.unwrap_or_else(|error| panic!("{method}: echo at {size}: {error}"));
            assert_eq!(back, data, "{method}: echo differs at {size}");
        }
        pair.server.close(&pair._runtime).await;
    }
}

/// A client that sends bytes no request opens gets no reply, and the inbound keeps serving the
/// next client. Too few bytes for a header and a whole header that does not open meet the same
/// end, a close at the first-request deadline: were one refused at once, the length at which the
/// server reacts would tell a prober what it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn garbage_of_any_length_is_closed_at_the_deadline() {
    let target = tcp_echo().await;
    for (method, password) in [
        ("2022-blake3-aes-128-gcm", base64_16()),
        ("2022-blake3-aes-256-gcm", base64_32()),
        ("aes-128-gcm", "password".to_string()),
    ] {
        let port = ours_testkit::free_port();
        let server_config = format!(
            r#"{{"inbounds": {{"in": {{"shadowsocks": {{"listen": "127.0.0.1:{port}", "method": "{method}", "password": "{password}"}}, "listener": {{"first_request": {{"timeout": "500ms"}}}}}}}}, "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
        );
        let runtime = Runtime::new(&[]).unwrap();
        let server = Instance::new(
            &ours_testkit::config(server_config.as_bytes(), &REGISTRY.decoders()),
            &REGISTRY,
        )
        .unwrap();
        server.start(&runtime).await.unwrap();

        for garbage in [&[0x00, 0x01, 0x02, 0x03][..], &[0x5a; 256][..]] {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let start = std::time::Instant::now();
            stream.write_all(garbage).await.unwrap();
            let mut back = Vec::new();
            let read =
                tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut back)).await;
            let len = garbage.len();
            match read {
                Ok(Ok(_)) => assert!(back.is_empty(), "{method}, {len} bytes: a reply: {back:?}"),
                Ok(Err(error)) => panic!("{method}, {len} bytes: {error}"),
                Err(_) => panic!("{method}, {len} bytes: still open after the deadline"),
            }
            let after = start.elapsed();
            assert!(
                after >= Duration::from_millis(400),
                "{method}, {len} bytes: closed after {after:?}, before the deadline"
            );
        }

        // The inbound survives it: a real client still reaches the target.
        let client_config = format!(
            r#"{{"outbounds": {{"proxy": {{"shadowsocks": {{"server": "127.0.0.1:{port}", "method": "{method}", "password": "{password}"}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#
        );
        let client = ours_testkit::config(client_config.as_bytes(), &REGISTRY.decoders());
        let outbound = &client.outbounds[0].1;
        let certificates = ours_mod_tls::Certificates::new(None).unwrap();
        let dns = ours_api::DnsCell::new();
        let cx = ours_api::Context {
            default_mark: 0,
            dns: &dns,
            services: &services_for(&certificates),
            host: None,
        };
        let outbound = REGISTRY_OUTBOUND("proxy", outbound, &cx).unwrap();
        let metadata = Metadata::new(
            "test".into(),
            "test",
            Network::Tcp,
            "127.0.0.1:40000".parse().unwrap(),
            target.into(),
        );
        let mut stream = outbound.connect_stream(&metadata).await.unwrap();
        round_trip(&mut stream).await;
        server.close(&runtime).await;
    }
}

async fn shadowsocks_sniff_case(sniff: bool) -> Result<Vec<u8>, tokio::time::error::Elapsed> {
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let capture = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut data = vec![0; 1024];
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut data)).await;
        result.map(|n| {
            data.truncate(n.unwrap());
            data
        })
    });
    let port = ours_testkit::free_port();
    let rules = if sniff { r#"{"do": "sniff"}"# } else { "" };
    let config = format!(
        r#"{{"inbounds": {{"ss": {{"shadowsocks": {{"listen": "127.0.0.1:{port}", "network": "tcp", "method": "aes-128-gcm", "password": "test"}}}}}}, "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"rules": [{rules}], "final": {{"outbound": "direct"}}}}}}"#
    );
    let runtime = ours_kernel::Runtime::new(&[]).unwrap();
    let server = ours_kernel::Instance::new(
        &ours_testkit::config(config.as_bytes(), &REGISTRY.decoders()),
        &REGISTRY,
    )
    .unwrap();
    server.start(&runtime).await.unwrap();
    let config = format!(
        r#"{{"outbounds": {{"shadowsocks": {{"shadowsocks": {{"server": "127.0.0.1:{port}", "method": "aes-128-gcm", "password": "test"}}}}}}, "route": {{"final": {{"outbound": "shadowsocks"}}}}}}"#
    );
    let options = ours_testkit::config(config.as_bytes(), &REGISTRY.decoders());
    let dns = ours_api::DnsCell::new();
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let cx = ours_api::Context {
        default_mark: 0,
        dns: &dns,
        services: &services_for(&certificates),
        host: None,
    };
    let outbound = REGISTRY_OUTBOUND("client", &options.outbounds[0].1, &cx).unwrap();
    let meta = ours_api::Metadata::new(
        "probe".into(),
        "test",
        ours_api::Network::Tcp,
        "127.0.0.1:40000".parse().unwrap(),
        target_addr.into(),
    );
    let mut client = outbound.connect_stream(&meta).await.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
        .await
        .unwrap();
    client.flush().await.unwrap();
    let captured = tokio::time::timeout(std::time::Duration::from_secs(2), capture)
        .await
        .unwrap()
        .unwrap();
    server.close(&runtime).await;
    captured
}

#[tokio::test]
async fn shadowsocks_sniff_preserves_initial_payload() {
    let captured = shadowsocks_sniff_case(true).await;
    assert!(
        captured.is_ok(),
        "sniff consumed and dropped the first HTTP request: {captured:?}"
    );
}

#[tokio::test]
async fn control_shadowsocks_without_sniff_preserves_payload() {
    assert_eq!(
        shadowsocks_sniff_case(false).await.unwrap(),
        b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"
    );
}

#[tokio::test]
async fn shadowsocks_server_does_not_reuse_target_resolution() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = format!(
        r#"{{"outbounds": {{"shadowsocks": {{"shadowsocks": {{"server": "proxy.invalid:{port}", "method": "aes-128-gcm", "password": "test"}}}}}}, "route": {{"final": {{"outbound": "shadowsocks"}}}}}}"#
    );
    let options = ours_testkit::config(config.as_bytes(), &REGISTRY.decoders());
    let dns = ours_api::DnsCell::new();
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let cx = ours_api::Context {
        default_mark: 0,
        dns: &dns,
        services: &services_for(&certificates),
        host: None,
    };
    let outbound = REGISTRY_OUTBOUND("client", &options.outbounds[0].1, &cx).unwrap();
    let mut meta = ours_api::Metadata::new(
        "probe".into(),
        "test",
        ours_api::Network::Tcp,
        "127.0.0.1:40000".parse().unwrap(),
        ours_api::Destination::Domain("target.example".into(), 443),
    );
    meta.learn().resolved = vec![std::net::Ipv4Addr::LOCALHOST.into()];
    assert!(
        outbound.connect_stream(&meta).await.is_err(),
        "connected to target's resolved address as proxy.invalid, without resolving the proxy"
    );
}

async fn tcp_and_udp_round_trip(pair: &Pair, label: &str) {
    let (tcp, udp) = (tcp_echo().await, udp_echo().await);
    let mut stream = pair.connect_stream(tcp).await;
    round_trip(&mut stream).await;
    let mut conn = pair.connect_packet(udp).await;
    for size in [1usize, 1200, 9000] {
        let packet = vec![size as u8; size];
        std::future::poll_fn(|cx| conn.poll_send_ready(cx))
            .await
            .unwrap();
        let mut buf = ours_bufpool::packet_buf(size);
        buf.extend_from_slice(&packet).unwrap();
        conn.send(buf, &Destination::Socket(udp)).unwrap();
        std::future::poll_fn(|cx| conn.poll_flush(cx))
            .await
            .unwrap();
        let (back, from) = tokio::time::timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| conn.poll_recv(cx)),
        )
        .await
        .unwrap_or_else(|_| panic!("{label}: no reply for {size}"))
        .unwrap();
        assert_eq!(
            (&back[..], from),
            (&packet[..], Destination::Socket(udp)),
            "{label}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_multiplexed_client_gets_through() {
    for protocol in ["h2mux", "smux", "yamux"] {
        let client =
            format!(r#", "mux": {{"{protocol}": {{"max_connections": 1, "padding": true}}}}"#);
        let pair = pair_with(
            "aes-128-gcm",
            "test-password",
            r#", "mux": {"padding": true}"#,
            &client,
        )
        .await;
        tcp_and_udp_round_trip(&pair, protocol).await;
        pair.server.close(&pair._runtime).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_over_tcp_gets_through() {
    for version in [1, 2] {
        let client = format!(r#", "udp_over_tcp": {{"version": {version}}}"#);
        let pair = pair_with("2022-blake3-aes-128-gcm", &base64_16(), "", &client).await;
        tcp_and_udp_round_trip(&pair, &format!("UoT v{version}")).await;
        pair.server.close(&pair._runtime).await;
    }
    // The stream UoT rides in does not make a UDP-only outbound take TCP.
    let pair = pair_with(
        "2022-blake3-aes-128-gcm",
        &base64_16(),
        "",
        r#", "network": "udp", "udp_over_tcp": {}"#,
    )
    .await;
    assert!(!pair.outbound.supports(Network::Tcp));
    let target = udp_echo().await;
    let mut conn = pair.connect_packet(target).await;
    let mut packet = ours_bufpool::packet_buf(3);
    packet.extend_from_slice(b"abc").unwrap();
    conn.send(packet, &Destination::Socket(target)).unwrap();
    std::future::poll_fn(|cx| conn.poll_flush(cx))
        .await
        .unwrap();
    let (back, _) = tokio::time::timeout(
        Duration::from_secs(5),
        std::future::poll_fn(|cx| conn.poll_recv(cx)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&back[..], b"abc");
    pair.server.close(&pair._runtime).await;
}

/// The exchange runs to the end either way; without the kernel module the server refuses it, as
/// sing-mux does, and the client then has no session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn brutal_is_negotiated_over_the_session() {
    let target = tcp_echo().await;
    let client = r#", "mux": {"h2mux": {"brutal": {"up_mbps": 100, "down_mbps": 100}}}"#;
    let available = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .unwrap_or_default();
    let brutal = available.split_whitespace().any(|name| name == "brutal");
    for (server, expected) in [
        (r#", "mux": null"#, "brutal is not enabled by the server"),
        (
            r#", "mux": {"brutal": {"up_mbps": 100, "down_mbps": 100}}"#,
            "enable TCP Brutal",
        ),
    ] {
        let pair = pair_with("aes-128-gcm", "test-password", server, client).await;
        let metadata = Metadata::new(
            "test".into(),
            "test",
            Network::Tcp,
            "127.0.0.1:40000".parse().unwrap(),
            target.into(),
        );
        match pair.outbound.connect_stream(&metadata).await {
            Ok(mut stream) if brutal && expected == "enable TCP Brutal" => {
                round_trip(&mut stream).await
            }
            Ok(_) => panic!("{expected}: the session opened"),
            Err(error) => assert!(error.to_string().contains(expected), "{expected}: {error}"),
        }
        pair.server.close(&pair._runtime).await;
    }
}

/// The services an outbound is built with: the certificate store and the dialers.
fn services_for(certificates: &std::sync::Arc<ours_mod_tls::Certificates>) -> ours_api::Services {
    let mut services = ours_api::Services::of(std::sync::Arc::clone(certificates));
    ours_tls_options::Tls::new(std::sync::Arc::clone(certificates) as _).publish(&mut services);
    ours_config::dial::publish(&mut services, std::sync::Arc::new(ours_mod_dial::Factory));
    services
}
