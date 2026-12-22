//! Trojan end to end on loopback: a server instance whose inbound relays through `direct`, and a
//! client instance whose outbound reaches it over TLS, for TCP and UDP, with a wrong user and a
//! replayed handshake refused.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ours_api::{Destination, Metadata, Network, Stream, unavailable};
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const PASSWORD: &str = "password";

fn registry_inbound(
    tag: &str,
    blocks: &ours_api::config::Blocks,
    services: &ours_api::Services,
) -> Result<Arc<dyn ours_api::Inbound>, String> {
    match blocks.kind().unwrap_or_default() {
        "trojan" => ours_mod_trojan::build_inbound(tag, blocks.protocol()?, blocks, services),
        other => Err(unavailable("inbound", other, &["trojan"])),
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
        "trojan" => ours_mod_trojan::build_outbound(tag, blocks.protocol()?, blocks, cx),
        other => Err(unavailable("outbound", other, &["direct", "trojan"])),
    };
static REGISTRY_LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    ours_mod_router::MODULE,
    ours_mod_transport::MODULE,
    ours_mod_transport_grpc::MODULE,
    ours_mod_transport_http::MODULE,
    ours_mod_transport_httpupgrade::MODULE,
    ours_mod_transport_ws::MODULE,
    ours_mod_transport_xhttp::MODULE,
    ours_mod_mux::MODULE,
    Module {
        name: "test",
        requires: &[],
        provides: &[
            Provide::Inbound {
                key: "trojan",
                decode: ours_mod_trojan::decode_inbound,
                build: |tag, blocks, cx| registry_inbound(tag, blocks, cx.services),
            },
            Provide::Blocks {
                section: "inbounds",
                key: "trojan",
                blocks: &["tls", "transport", "mux"],
            },
            Provide::Blocks {
                section: "outbounds",
                key: "trojan",
                blocks: &["tls", "transport", "mux"],
            },
            Provide::Outbound {
                key: "direct",
                decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                build: REGISTRY_OUTBOUND,
            },
            Provide::Outbound {
                key: "trojan",
                decode: ours_config::dialer::<ours_mod_trojan::options::TrojanOutboundOptions>,
                build: REGISTRY_OUTBOUND,
            },
            Provide::Dns(dns),
            ours_api::Provide::Section {
                key: "dns",
                kind: None,
                decode: ours_mod_dns::syntax::section,
            },
            ours_api::Provide::Source {
                section: "dns",
                expand: ours_mod_dns::syntax::listeners,
            },
        ],
    },
];
static REGISTRY: LazyLock<Modules> = LazyLock::new(|| Modules::new(REGISTRY_LIST).unwrap());

/// The modules with an inbound that asks for the anti-replay filter, which the reference does
/// not have.
static REGISTRY_ANTI_REPLAY_LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    ours_mod_router::MODULE,
    ours_mod_transport::MODULE,
    Module {
        name: "test",
        requires: &[],
        provides: &[
            Provide::Inbound {
                key: "trojan",
                decode: ours_mod_trojan::decode_inbound,
                build: |tag, blocks, cx| {
                    ours_mod_trojan::build_inbound_with(
                        tag,
                        blocks.protocol()?,
                        blocks,
                        cx.services,
                        true,
                    )
                    .map(|inbound| inbound as Arc<dyn ours_api::Inbound>)
                },
            },
            Provide::Outbound {
                key: "direct",
                decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                build: REGISTRY_OUTBOUND,
            },
            Provide::Outbound {
                key: "trojan",
                decode: ours_config::dialer::<ours_mod_trojan::options::TrojanOutboundOptions>,
                build: REGISTRY_OUTBOUND,
            },
            Provide::Blocks {
                section: "inbounds",
                key: "trojan",
                blocks: &["tls", "transport"],
            },
            Provide::Blocks {
                section: "outbounds",
                key: "trojan",
                blocks: &["tls", "transport"],
            },
            Provide::Dns(dns),
            ours_api::Provide::Section {
                key: "dns",
                kind: None,
                decode: ours_mod_dns::syntax::section,
            },
            ours_api::Provide::Source {
                section: "dns",
                expand: ours_mod_dns::syntax::listeners,
            },
        ],
    },
];
static REGISTRY_ANTI_REPLAY: LazyLock<Modules> =
    LazyLock::new(|| Modules::new(REGISTRY_ANTI_REPLAY_LIST).unwrap());

fn dns(
    sections: &ours_api::config::Blocks,
    outbounds: &ours_api::Outbounds<'_>,
    rule_sets: &std::collections::HashMap<String, Arc<dyn ours_api::RuleSet>>,
    previous: Option<&Arc<dyn ours_api::Dns>>,
    plan: &ours_api::Plan,
    context: &ours_api::DnsContext,
) -> Result<Arc<dyn ours_api::Dns>, String> {
    ours_mod_dns::module::build_with_sections(
        sections,
        outbounds,
        rule_sets,
        previous,
        plan,
        ours_mod_router::compile_dns,
        context,
    )
}

/// A configuration as the runtime takes it: loaded with the decoders of every module.
fn native(text: &str, _modules: &Modules) -> ours_api::config::Config {
    ours_testkit::config(text, &REGISTRY.decoders())
}

/// The services a configuration's outbounds are built with: the certificate store, every
/// transport and the dialers.
fn services(certificates: &Arc<ours_mod_tls::Certificates>) -> ours_api::Services {
    let mut services = ours_api::Services::of(Arc::clone(certificates));
    ours_tls_options::Tls::new(Arc::clone(certificates) as _).publish(&mut services);
    let modules: Vec<&'static Module> = REGISTRY_LIST.iter().collect();
    services.insert(Arc::new(ours_api::Extensions::new(&modules)));
    ours_config::dial::publish(&mut services, Arc::new(ours_mod_dial::Factory));
    services
}

/// The services an inbound built outside a configuration takes its TLS server from.
fn inbound_services() -> ours_api::Services {
    services(&ours_mod_tls::Certificates::new(None).unwrap())
}

fn text(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../system/tls/tests/data")
            .join(name),
    )
    .unwrap()
}

async fn echo(listener: TcpListener) {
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
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    ours_api::task::spawn(echo(listener));
    address
}

async fn udp_echo_server() -> SocketAddr {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    ours_api::task::spawn(async move {
        let mut buf = [0u8; 65536];
        loop {
            let (read, from) = target.recv_from(&mut buf).await.unwrap();
            target.send_to(&buf[..read], from).await.unwrap();
        }
    });
    address
}

struct Pair {
    _runtime: Runtime,
    server: Instance,
    client: Instance,
    port: u16,
}

/// A server and a client, both configured from text; the client's certificate is the test CA.
async fn pair_with(users: &str, password: &str) -> Pair {
    pair_on(&REGISTRY, users, password).await
}

async fn pair_on(registry: &'static Modules, users: &str, password: &str) -> Pair {
    pair_transport(registry, users, password, "").await
}

async fn pair_transport(
    registry: &'static Modules,
    users: &str,
    password: &str,
    transport: &str,
) -> Pair {
    pair_extra(registry, users, password, transport, transport).await
}

/// As `pair_transport`, with `server` fields written into the inbound alone.
async fn pair_with_server(
    registry: &'static Modules,
    users: &str,
    password: &str,
    transport: &str,
    server: &str,
) -> Pair {
    pair_extra(
        registry,
        users,
        password,
        &format!("{transport} {server}"),
        transport,
    )
    .await
}

async fn pair_extra(
    registry: &'static Modules,
    users: &str,
    password: &str,
    server_extra: &str,
    transport: &str,
) -> Pair {
    let port = ours_testkit::free_port();
    let server = format!(
        r#"{{"inbounds": {{"in": {{"trojan": {{"listen": "127.0.0.1:{port}", "users": [{users}], {server_extra}
            "tls": {{"certificate": {cert:?}, "key": {key:?}}}}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
        cert = text("server.pem"),
        key = text("server.key"),
    );
    let client = format!(
        r#"{{"outbounds": {{"proxy": {{"trojan": {{"server": "127.0.0.1:{port}", "password": {password:?}, {transport}
            "tls": {{"sni": "example.com", "insecure": true}}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#
    );
    let server = Instance::new(&native(&server, registry), registry).unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    server.start(&runtime).await.unwrap();
    let client = Instance::new(&native(&client, &REGISTRY), &REGISTRY).unwrap();
    Pair {
        _runtime: runtime,
        server,
        client,
        port,
    }
}

async fn pair() -> Pair {
    pair_with(r#"{"name": "alice", "password": "password"}"#, PASSWORD).await
}

impl Pair {
    /// A TCP connection to `destination` through the client and the server.
    async fn connect(&self, destination: SocketAddr) -> TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (user, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let (accepted, source) = accepted.unwrap();
        let metadata = Metadata::new(
            "test".into(),
            "test",
            Network::Tcp,
            source,
            destination.into(),
        );
        self.client
            .dispatcher()
            .route_stream(Stream::Tcp(accepted), metadata);
        user.unwrap()
    }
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
    assert!(back == data, "echo differs");
}

/// Reads from a connection the server refused: it must end, not deliver anything.
async fn refused(stream: &mut TcpStream) {
    let mut buf = [0u8; 1];
    let result = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("no end");
    match result {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("{n} bytes came back from a refused connection"),
    }
}

/// The inbound served without a socket: TLS and the request over a stream in memory, and what
/// it hands the routing carries the user, the destination and the data both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_gets_through() {
    let options = native(
        &format!(
            r#"{{"inbounds": {{"in": {{"trojan": {{"listen": "127.0.0.1:0", "users": [{{"name": "alice", "password": "password"}}],
                "tls": {{"certificate": {cert:?}, "key": {key:?}}}}}}}}},
                "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
            cert = text("server.pem"),
            key = text("server.key"),
        ),
        &REGISTRY,
    );
    let inbound = registry_inbound("in", &options.inbounds[0].1, &inbound_services()).unwrap();
    let mut served = ours_testkit::serve(inbound);
    let source: SocketAddr = "192.0.2.1:1234".parse().unwrap();
    let tls = ours_mod_tls::Client::new(
        &ours_tls_options::OutboundTLSOptions {
            server_name: "example.com".to_string(),
            insecure: true,
            ..Default::default()
        },
        "",
        &ours_mod_tls::Certificates::new(None).unwrap(),
    )
    .unwrap();
    let mut client = tls.connect(served.connect(source).unwrap()).await.unwrap();
    let destination = Destination::Domain("example.test".into(), 443);
    let request = ours_mod_trojan::protocol::Request {
        key: ours_mod_trojan::key(PASSWORD),
        command: ours_mod_trojan::protocol::COMMAND_TCP,
        destination: destination.clone(),
    };
    client.write_all(&request.encode()).await.unwrap();
    client.flush().await.unwrap();

    let (stream, metadata) = served.routed_stream().await;
    assert_eq!(
        (metadata.source, &metadata.destination, metadata.user()),
        (source, &destination, Some("alice"))
    );
    ours_api::task::spawn(echo_stream(stream));
    round_trip(&mut client, 5).await;
    round_trip(&mut client, 3_000_000).await;
    client.shutdown().await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(rest.is_empty());
}

/// Each way goes on after the other ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_closed_connection_carries_on() {
    let pair = pair().await;
    ours_testkit::transport::half_close("trojan", true, async |target| pair.connect(target).await)
        .await;
    pair.server.close(&pair._runtime).await;
}

async fn echo_stream(stream: Stream) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let _ = tokio::io::copy(&mut reader, &mut writer).await;
    let _ = writer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_domain_destination_gets_through() {
    let listener = TcpListener::bind("[::]:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    ours_api::task::spawn(echo(listener));
    let pair = pair().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (user, accepted) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let (accepted, source) = accepted.unwrap();
    // Resolved by the server's `direct`, as a client sending a domain leaves it to the proxy.
    let metadata = Metadata::new(
        "test".into(),
        "test",
        Network::Tcp,
        source,
        Destination::Domain("localhost".into(), target.port()),
    );
    pair.client
        .dispatcher()
        .route_stream(Stream::Tcp(accepted), metadata);
    let mut stream = user.unwrap();
    round_trip(&mut stream, 33).await;
    pair.server.close(&pair._runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_gets_through() {
    let target = udp_echo_server().await;
    let pair = pair().await;
    let options = native(
        &format!(
            r#"{{"outbounds": {{"proxy": {{"trojan": {{"server": "127.0.0.1:{}", "password": "{PASSWORD}", "tls": {{"sni": "example.com", "insecure": true}}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#,
            pair.port
        ),
        &REGISTRY,
    );
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let cx = ours_api::Context {
        default_mark: 0,
        dns: &ours_api::DnsCell::new(),
        services: &services(&certificates),
        host: None,
    };
    let outbound = REGISTRY_OUTBOUND("proxy", &options.outbounds[0].1, &cx).unwrap();
    let metadata = Metadata::new(
        "test".into(),
        "test",
        Network::Udp,
        "127.0.0.1:9".parse().unwrap(),
        target.into(),
    );
    let mut conn = outbound.connect_packet(&metadata).await.unwrap();
    for size in [1usize, 1200, 9000].repeat(3) {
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
        .unwrap()
        .unwrap();
        assert_eq!(
            (&back[..], from),
            (&packet[..], Destination::Socket(target))
        );
    }
    pair.server.close(&pair._runtime).await;
}

#[cfg(test)]
mod replay_tests {
    //! The server's replay filter, through a client that records what it sends.

    use super::*;
    use tokio::io::AsyncWriteExt;

    /// A client whose handshake bytes are kept, so they can be sent again.
    struct Recorder {
        inner: TcpStream,
        sent: Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl AsyncRead for Recorder {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Recorder {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let written =
                std::task::ready!(std::pin::Pin::new(&mut self.inner).poll_write(cx, buf))?;
            self.sent.lock().unwrap().extend_from_slice(&buf[..written]);
            std::task::Poll::Ready(Ok(written))
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    fn client() -> ours_mod_tls::Client {
        ours_mod_tls::Client::new(
            &ours_tls_options::OutboundTLSOptions {
                server_name: "example.com".into(),
                insecure: true,
                ..Default::default()
            },
            "",
            &ours_mod_tls::Certificates::new(None).unwrap(),
        )
        .unwrap()
    }

    /// Opens a Trojan connection, records its TLS handshake and request, and drops it.
    async fn record(port: u16) -> Vec<u8> {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let recorded = Arc::default();
        let recorder = Recorder {
            inner: tcp,
            sent: Arc::clone(&recorded),
        };
        let mut stream = client().connect(recorder).await.unwrap();
        let request = [
            PASSWORD_HASH,
            b"\r\n\x01\x7f\x00\x00\x01\x1f\x90\r\n".as_slice(),
        ]
        .concat();
        stream.write_all(&request).await.unwrap();
        stream.flush().await.unwrap();
        // A live destination may never write, so the wait is bounded: what is wanted is the
        // request having left, not an answer to it.
        let _ = tokio::time::timeout(Duration::from_millis(200), stream.read(&mut [0u8; 1])).await;
        recorded.lock().unwrap().clone()
    }

    const PASSWORD_HASH: &[u8] = b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01";

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_replayed_handshake_is_refused_when_asked_for() {
        let pair = pair_on(
            &REGISTRY_ANTI_REPLAY,
            r#"{"name": "alice", "password": "password"}"#,
            PASSWORD,
        )
        .await;
        let bytes = record(pair.port).await;
        assert!(!bytes.is_empty(), "the handshake was not recorded");
        let mut tcp = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
        tcp.write_all(&bytes).await.unwrap();
        refused(&mut tcp).await;
        // A second, fresh connection still works: the filter refused the replay alone.
        let target = echo_server().await;
        let mut stream = pair.connect(target).await;
        round_trip(&mut stream, 16).await;
        pair.server.close(&pair._runtime).await;
    }

    /// A handshake that never completes is no client's, so its random is not kept: random
    /// bytes would otherwise fill the filter for its window. Recorded against another server,
    /// it cannot complete here, and a second copy is answered as the first was.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_handshake_that_does_not_complete_is_not_kept() {
        let elsewhere = pair().await;
        let bytes = record(elsewhere.port).await;
        let pair = pair_on(
            &REGISTRY_ANTI_REPLAY,
            r#"{"name": "alice", "password": "password"}"#,
            PASSWORD,
        )
        .await;
        for attempt in 0..2 {
            let mut tcp = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
            tcp.write_all(&bytes).await.unwrap();
            let mut record_header = [0u8; 5];
            let read =
                tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut record_header))
                    .await;
            assert!(
                matches!(read, Ok(Ok(_))) && record_header[0] == 22,
                "attempt {attempt}: no TLS answer: {read:?}"
            );
        }
        pair.server.close(&pair._runtime).await;
        elsewhere.server.close(&elsewhere._runtime).await;
    }

    /// The reference has no Trojan anti-replay, so a build that does not ask for it takes the
    /// replay as any other connection: TLS answers it instead of the handshake being refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_replayed_handshake_gets_through_by_default() {
        let target = echo_server().await;
        let pair = pair().await;
        let bytes = record(pair.port).await;
        assert!(!bytes.is_empty(), "the handshake was not recorded");
        let mut tcp = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
        tcp.write_all(&bytes).await.unwrap();
        let mut record_header = [0u8; 5];
        let read = tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut record_header))
            .await
            .expect("no answer");
        read.unwrap();
        assert_eq!(
            record_header[0], 22,
            "the server did not answer with a TLS handshake record"
        );
        // And ordinary connections are unaffected either way.
        let mut stream = pair.connect(target).await;
        round_trip(&mut stream, 16).await;
        pair.server.close(&pair._runtime).await;
    }
}

/// Past TLS, a client that sends no request is closed once `first_request.timeout` is up; one
/// that sent it keeps its connection however long it then stays quiet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_client_is_closed_after_the_first_request_timeout() {
    let target = echo_server().await;
    let port = ours_testkit::free_port();
    let server = format!(
        r#"{{"inbounds": {{"in": {{"trojan": {{"listen": "127.0.0.1:{port}", "users": [{{"name": "alice", "password": "password"}}],
            "tls": {{"certificate": {cert:?}, "key": {key:?}}}}}, "listener": {{"first_request": {{"timeout": "300ms"}}}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
        cert = text("server.pem"),
        key = text("server.key"),
    );
    let client = format!(
        r#"{{"outbounds": {{"proxy": {{"trojan": {{"server": "127.0.0.1:{port}", "password": {PASSWORD:?},
            "tls": {{"sni": "example.com", "insecure": true}}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#
    );
    let runtime = Runtime::new(&[]).unwrap();
    let server = Instance::new(&native(&server, &REGISTRY), &REGISTRY).unwrap();
    server.start(&runtime).await.unwrap();
    let pair = Pair {
        _runtime: runtime,
        server,
        client: Instance::new(&native(&client, &REGISTRY), &REGISTRY).unwrap(),
        port,
    };

    let tls = ours_mod_tls::Client::new(
        &ours_tls_options::OutboundTLSOptions {
            server_name: "example.com".into(),
            insecure: true,
            ..Default::default()
        },
        "",
        &ours_mod_tls::Certificates::new(None).unwrap(),
    )
    .unwrap();
    let start = std::time::Instant::now();
    let mut silent = tls
        .connect(TcpStream::connect(("127.0.0.1", port)).await.unwrap())
        .await
        .unwrap();
    let read = tokio::time::timeout(Duration::from_secs(5), silent.read(&mut [0u8; 1])).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "the silent client was not closed: {read:?}"
    );
    assert!(
        start.elapsed() >= Duration::from_millis(250),
        "closed after {:?}, before the timeout",
        start.elapsed()
    );

    let mut stream = pair.connect(target).await;
    round_trip(&mut stream, 16).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    round_trip(&mut stream, 16).await;
    pair.server.close(&pair._runtime).await;
}

const MALFORMED: &str = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request";

/// A Trojan request with a wrong key is no HTTP: it gets what Go's server answers such bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_password_gets_what_a_web_server_answers() {
    let target = echo_server().await;
    let pair = pair_with(
        r#"{"name": "alice", "password": "password"}"#,
        "not-the-password",
    )
    .await;
    let mut stream = pair.connect(target).await;
    let mut back = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut back))
        .await
        .expect("not closed")
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&back), MALFORMED);
    pair.server.close(&pair._runtime).await;
}

/// What a prober gets back until the server closes, `Date` masked; the close must be
/// close_notify, then FIN.
async fn answer_and_end(mut probe: ours_mod_tls::ClientStream<TcpStream>, case: &str) -> String {
    let mut back = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), probe.read_to_end(&mut back))
        .await
        .unwrap_or_else(|_| panic!("{case}: not closed"));
    read.unwrap_or_else(|error| panic!("{case}: TLS ended without close_notify: {error}"));
    let mut tcp = probe.into_inner();
    let end = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut [0u8; 1]))
        .await
        .unwrap_or_else(|_| panic!("{case}: TCP not closed"));
    assert!(
        matches!(end, Ok(0)),
        "{case}: TCP ended with {end:?}, not FIN"
    );
    let text = String::from_utf8_lossy(&back).into_owned();
    match text.find("Date: ") {
        Some(at) => format!("{}Date: <date>{}", &text[..at], &text[at + 35..]),
        None => text,
    }
}

/// Without fallbacks, a prober gets what Caddy answers on a host it serves no site for, over
/// TLS 1.3 and 1.2 alike, and the connection ends as Go's `tls.Conn.Close` ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prober_gets_what_caddy_answers() {
    let pair = pair().await;
    let get = b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    let ok = "HTTP/1.1 200 OK\r\nServer: Caddy\r\nDate: <date>\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    for version in ["1.3", "1.2"] {
        for (request, expected) in [
            (&get[..], ok),
            (&b"\x16garbage of no protocol\r\n"[..], MALFORMED),
        ] {
            let case = format!("TLS {version}, {:?}", String::from_utf8_lossy(request));
            let mut probe = prober_with(pair.port, &[], version).await;
            assert_eq!(
                probe.cipher_suite().map(|suite| suite >> 8 == 0x13),
                Some(version == "1.3"),
                "{case}: another version agreed on"
            );
            probe.write_all(request).await.unwrap();
            assert_eq!(answer_and_end(probe, &case).await, expected, "{case}");
        }
    }
    pair.server.close(&pair._runtime).await;
}

/// Without fallbacks the server agrees on ALPN as Caddy does, so a prober offering `h2` gets
/// HTTP/2, its SETTINGS first, over TLS 1.3 and 1.2 alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prober_offering_h2_gets_http2() {
    let pair = pair().await;
    for version in ["1.3", "1.2"] {
        for (offer, agreed) in [
            (&["h2", "http/1.1"][..], "h2"),
            (&["http/1.1"][..], "http/1.1"),
        ] {
            let probe = prober_with(pair.port, offer, version).await;
            assert_eq!(
                probe.alpn_protocol(),
                Some(agreed.as_bytes()),
                "TLS {version}, offered {offer:?}"
            );
        }
        let mut probe = prober_with(pair.port, &["h2"], version).await;
        probe
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
            .await
            .unwrap();
        let mut head = [0u8; 9];
        tokio::time::timeout(Duration::from_secs(5), probe.read_exact(&mut head))
            .await
            .expect("no answer")
            .unwrap();
        assert_eq!(
            head[3], 4,
            "TLS {version}: the first frame is SETTINGS: {head:?}"
        );
    }
    pair.server.close(&pair._runtime).await;
}

/// Over gRPC the server closes a connection that agreed on no ALPN without a byte, as grpc-go
/// does; one that agreed on `h2` gets grpc-go's SETTINGS.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_closes_without_alpn_as_grpc_go_does() {
    let transport = r#""transport": {"grpc": {"service_name": "trojan"}},"#;
    let pair = pair_transport(
        &REGISTRY,
        r#"{"name":"alice","password":"password"}"#,
        PASSWORD,
        transport,
    )
    .await;
    for version in ["1.3", "1.2"] {
        for (offer, greeted) in [
            (&["http/1.1"][..], false),
            (&[][..], false),
            (&["h2"][..], true),
        ] {
            let mut probe = prober_with(pair.port, offer, version).await;
            let mut read = Vec::new();
            let reading = async {
                if greeted {
                    read.resize(9, 0);
                    probe.read_exact(&mut read).await.map(|_| ())
                } else {
                    probe.read_to_end(&mut read).await.map(|_| ())
                }
            };
            let answer = tokio::time::timeout(Duration::from_secs(5), reading)
                .await
                .expect("the server neither answers nor closes");
            let expected = if greeted {
                read[3] == 4
            } else {
                read.is_empty()
            };
            assert!(
                answer.is_ok() && expected,
                "TLS {version}, offered {offer:?}: read {read:?} ({answer:?})"
            );
        }
    }
    pair.server.close(&pair._runtime).await;
}

fn context<'a>(
    dns: &'a Arc<ours_api::DnsCell>,
    services: &'a ours_api::Services,
) -> ours_api::Context<'a> {
    ours_api::Context {
        default_mark: 0,
        dns,
        services,
        host: None,
    }
}

fn trojan_inbound(
    options: &ours_api::config::Config,
) -> &ours_mod_trojan::options::TrojanInboundOptions {
    options.inbounds[0].1.protocol().unwrap()
}

fn trojan_outbound(options: &ours_api::config::Config) -> &ours_api::config::Blocks {
    &options.outbounds[0].1
}

/// A TLS client of the server on `port` offering `alpn`, which speaks no Trojan.
async fn prober(port: u16, alpn: &[&str]) -> ours_mod_tls::ClientStream<TcpStream> {
    prober_with(port, alpn, "").await
}

/// The same, with TLS no newer than `max_version`.
async fn prober_with(
    port: u16,
    alpn: &[&str],
    max_version: &str,
) -> ours_mod_tls::ClientStream<TcpStream> {
    let options = ours_tls_options::OutboundTLSOptions {
        server_name: "example.com".to_string(),
        insecure: true,
        alpn: ours_codec::types::Listable(
            alpn.iter().map(|protocol| protocol.to_string()).collect(),
        ),
        max_version: max_version.to_string(),
        ..Default::default()
    };
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let client = ours_mod_tls::Client::new(&options, "", &certificates).unwrap();
    client
        .connect(TcpStream::connect(("127.0.0.1", port)).await.unwrap())
        .await
        .unwrap()
}

/// A server that answers whatever comes first with its `name`.
async fn named_server(name: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    ours_api::task::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            ours_api::task::spawn(async move {
                let mut buf = [0u8; 1024];
                if stream.read(&mut buf).await.is_ok_and(|read| read > 0) {
                    let _ = stream.write_all(name.as_bytes()).await;
                }
            });
        }
    });
    address
}

/// The name of the server that answered `request`.
async fn answered<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, request: &[u8]) -> String {
    stream.write_all(request).await.unwrap();
    let mut back = vec![0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut back))
        .await
        .expect("nothing came back")
        .unwrap();
    String::from_utf8_lossy(&back[..read]).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_not_trojan_falls_back_and_trojan_still_gets_through() {
    let target = echo_server().await;
    let site = echo_server().await;
    let fallbacks = format!(r#""fallbacks": [{{"server": "{site}", "xver": 1}}],"#);
    let pair = pair_with_server(
        &REGISTRY,
        r#"{"name": "alice", "password": "password"}"#,
        PASSWORD,
        "",
        &fallbacks,
    )
    .await;

    let mut stream = pair.connect(target).await;
    round_trip(&mut stream, 100_000).await;

    let mut probe = prober(pair.port, &[]).await;
    let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    probe.write_all(request).await.unwrap();
    let mut header = Vec::new();
    while header.last() != Some(&b'\n') {
        let mut byte = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), probe.read_exact(&mut byte))
            .await
            .expect("nothing came back")
            .unwrap();
        header.push(byte[0]);
    }
    let header = String::from_utf8_lossy(&header);
    let to = format!(" {}\r\n", pair.port);
    assert!(
        header.starts_with("PROXY TCP4 127.0.0.1 127.0.0.1 ") && header.ends_with(&to),
        "no PROXY header before the request: {header:?}"
    );
    let mut back = vec![0u8; request.len()];
    probe.read_exact(&mut back).await.unwrap();
    assert_eq!(back, request);
    pair.server.close(&pair._runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fallback_is_chosen_by_alpn_and_path() {
    let (default, h2, ws) = (
        named_server("default").await,
        named_server("h2").await,
        named_server("ws").await,
    );
    let port = ours_testkit::free_port();
    let server = format!(
        r#"{{"inbounds": {{"in": {{"trojan": {{"listen": "127.0.0.1:{port}", "users": [{{"password": "password"}}],
            "fallbacks": [{{"server": "{default}"}}, {{"alpn": "h2", "server": "{h2}"}}, {{"path": "/ws", "server": "{ws}"}}],
            "tls": {{"certificate": {cert:?}, "key": {key:?}, "alpn": ["h2", "http/1.1"]}}}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
        cert = text("server.pem"),
        key = text("server.key"),
    );
    let instance = Instance::new(&native(&server, &REGISTRY), &REGISTRY).unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    instance.start(&runtime).await.unwrap();
    for (alpn, request, server) in [
        (
            "http/1.1",
            &b"GET /index.html HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            "default",
        ),
        (
            "http/1.1",
            &b"GET /ws?ed=2048 HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            "ws",
        ),
        ("h2", &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..], "h2"),
    ] {
        let mut probe = prober(port, &[alpn]).await;
        assert_eq!(
            answered(&mut probe, request).await,
            server,
            "ALPN {alpn}, request {:?}",
            String::from_utf8_lossy(request)
        );
    }
    instance.close(&runtime).await;
}

#[test]
fn fallbacks_are_checked_and_singbox_fields_are_rules() {
    let config = |fields: &str| {
        ours_testkit::config(
            format!(
                r#"{{"inbounds": {{"in": {{"trojan": {{"listen": "127.0.0.1:1", "users": [{{"password": "password"}}], {fields} "tls": {{"certificate": "x", "key": "y"}}}}}}}}, "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
            ),
            &REGISTRY.decoders(),
        )
    };
    let options = config(r#""fallbacks": [{"server": "127.0.0.1:80", "path": "ws"}],"#);
    let error = ours_mod_trojan::build_inbound(
        "in",
        trojan_inbound(&options),
        &options.inbounds[0].1,
        &inbound_services(),
    )
    .err()
    .unwrap();
    assert_eq!(error, "fallbacks[0]: path: empty or starting with `/`");
    let options = config(r#""fallbacks": [{"server": 8080, "alpn": "h2"}],"#);
    assert_eq!(
        trojan_inbound(&options).fallbacks[0].server,
        ours_config::options::ServerOptions {
            server: "127.0.0.1".to_string(),
            server_port: 8080
        }
    );
    let error = ours_testkit::try_config(
        br#"{"inbounds": {"in": {"trojan": {"listen": "127.0.0.1:1", "users": [{"password": "password"}], "fallback": {"server": "127.0.0.1:80"}}}}}"#,
        &REGISTRY.decoders(),
    )
    .unwrap_err();
    assert!(
        error.contains("`fallback` is a rule of `fallbacks`"),
        "{error}"
    );
}

#[test]
fn tls_is_required_on_both_sides() {
    let options = ours_testkit::config(
        br#"{"inbounds": {"in": {"trojan": {"listen": "127.0.0.1:1", "users": [{"name": "alice", "password": "password"}]}}}, "outbounds": {"direct": {"direct": null}}, "route": {"final": {"outbound": "direct"}}}"#, &REGISTRY.decoders());
    assert_eq!(
        ours_mod_trojan::build_inbound(
            "in",
            trojan_inbound(&options),
            &options.inbounds[0].1,
            &inbound_services(),
        )
        .err()
        .unwrap(),
        "a `tls` block is required"
    );

    let options = ours_testkit::config(
        br#"{"outbounds": {"proxy": {"trojan": {"server": "127.0.0.1:1", "password": "password"}}}, "route": {"final": {"outbound": "proxy"}}}"#, &REGISTRY.decoders());
    let dns = Arc::new(ours_api::DnsCell::new());
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let error = REGISTRY_OUTBOUND(
        "proxy",
        trojan_outbound(&options),
        &context(&dns, &services(&certificates)),
    )
    .err()
    .unwrap();
    assert_eq!(error, "a `tls` block is required");
}

#[test]
fn a_duplicate_password_is_refused() {
    let options = ours_testkit::config(
        br#"{"inbounds": {"in": {"trojan": {"listen": "127.0.0.1:1", "users": [{"name": "alice", "password": "password"}, {"name": "bob", "password": "password"}], "tls": {"certificate": "x", "key": "y"}}}}, "outbounds": {"direct": {"direct": null}}, "route": {"final": {"outbound": "direct"}}}"#, &REGISTRY.decoders());
    let error = ours_mod_trojan::build_inbound(
        "in",
        trojan_inbound(&options),
        &options.inbounds[0].1,
        &inbound_services(),
    )
    .err()
    .expect("a duplicate password was accepted");
    assert!(error.contains("user already exists"), "{error}");

    let options = ours_testkit::config(
        br#"{"inbounds": {"in": {"trojan": {"listen": "127.0.0.1:1", "users": [{"name": "alice", "password": ""}], "tls": {"certificate": "x", "key": "y"}}}}, "outbounds": {"direct": {"direct": null}}, "route": {"final": {"outbound": "direct"}}}"#, &REGISTRY.decoders());
    let error = ours_mod_trojan::build_inbound(
        "in",
        trojan_inbound(&options),
        &options.inbounds[0].1,
        &inbound_services(),
    )
    .err()
    .expect("an empty password was accepted");
    assert_eq!(error, "users[0]: password is required");
}

#[test]
fn the_unsupported_pieces_are_refused() {
    let dns = Arc::new(ours_api::DnsCell::new());
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let mut options;

    let client = br#"{"outbounds": {"proxy": {"trojan": {"server": "127.0.0.1:1", "password": "password", "tls": {"insecure": true}, "transport": {"ws": null}}}}, "route": {"final": {"outbound": "proxy"}}}"#;
    options = native(std::str::from_utf8(client).unwrap(), &REGISTRY);
    let built = services(&certificates);
    let cx = context(&dns, &built);
    let result = REGISTRY_OUTBOUND("proxy", trojan_outbound(&options), &cx);
    assert!(result.is_ok(), "shared WebSocket transport must build");

    let client = br#"{"outbounds": {"proxy": {"trojan": {"server": "127.0.0.1:1", "password": "", "tls": {"insecure": true}}}}, "route": {"final": {"outbound": "proxy"}}}"#;
    options = ours_testkit::config(client, &REGISTRY.decoders());
    let error = REGISTRY_OUTBOUND(
        "proxy",
        trojan_outbound(&options),
        &context(&dns, &services(&certificates)),
    )
    .err()
    .unwrap();
    assert_eq!(error, "password is required");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_multiplexed_client_gets_through() {
    for protocol in ["h2mux", "smux", "yamux"] {
        let client = format!(r#""mux": {{"{protocol}": {{"max_connections": 1}}}},"#);
        tokio::time::timeout(Duration::from_secs(15), async {
            let pair = pair_extra(&REGISTRY, r#"{"name":"alice","password":"password"}"#, PASSWORD, r#""mux": null,"#, &client).await;
            let target = echo_server().await;
            let mut stream = pair.connect(target).await;
            round_trip(&mut stream, 256 * 1024).await;
            let target = udp_echo_server().await;
            let options = native(&format!(r#"{{"outbounds": {{"proxy": {{"trojan": {{"server": "127.0.0.1:{}", "password": "{PASSWORD}", {client} "tls": {{"sni": "example.com", "insecure": true}}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#, pair.port), &REGISTRY);
            let dns = ours_api::DnsCell::new();
            let certificates = ours_mod_tls::Certificates::new(None).unwrap();
            let services = services(&certificates);
            let outbound = REGISTRY_OUTBOUND("proxy", trojan_outbound(&options), &context(&dns, &services)).unwrap();
            assert!(outbound.multiplex());
            let metadata = Metadata::new("test".into(), "test", Network::Udp, "127.0.0.1:9".parse().unwrap(), target.into());
            let mut conn = outbound.connect_packet(&metadata).await.unwrap();
            let payload = vec![0x5a; 9000];
            let mut packet = ours_bufpool::packet_buf(payload.len());
            packet.extend_from_slice(&payload).unwrap();
            std::future::poll_fn(|cx| conn.poll_send_ready(cx)).await.unwrap();
            conn.send(packet, &target.into()).unwrap();
            std::future::poll_fn(|cx| conn.poll_flush(cx)).await.unwrap();
            let (reply, from) = std::future::poll_fn(|cx| conn.poll_recv(cx)).await.unwrap();
            assert_eq!((&reply[..], from), (&payload[..], Destination::from(target)), "{protocol}");
            pair.server.close(&pair._runtime).await;
        })
        .await
        .unwrap_or_else(|_| panic!("{protocol}: timed out"));
    }
}

/// trojan-go's multiplexing: command 0x7f, then smux streams that each start with a command and
/// a destination.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_go_multiplexing_gets_through() {
    let pair = pair().await;
    let target = echo_server().await;
    let tls = ours_mod_tls::Client::new(
        &ours_tls_options::OutboundTLSOptions {
            server_name: "example.com".into(),
            insecure: true,
            ..Default::default()
        },
        "",
        &ours_mod_tls::Certificates::new(None).unwrap(),
    )
    .unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
    let mut conn = tls.connect(tcp).await.unwrap();
    let request = ours_mod_trojan::protocol::Request {
        key: ours_mod_trojan::key(PASSWORD),
        command: 0x7f,
        destination: Destination::Domain("mux.invalid".into(), 0),
    };
    conn.write_all(&request.encode()).await.unwrap();
    let session =
        ours_mod_mux::smux::Session::client(conn, ours_mod_mux::smux::Config::default()).unwrap();
    for _ in 0..2 {
        let mut stream = session.open().await.unwrap();
        let mut head = vec![0x01];
        Destination::Socket(target)
            .write(ours_wire::addr::Variant::SING, &mut head)
            .unwrap();
        stream.write_all(&head).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), round_trip(&mut stream, 64 * 1024))
            .await
            .expect("trojan-go stream timed out");
    }
    pair.server.close(&pair._runtime).await;
}

async fn transport_round_trip(kind: &str) {
    let transport = match kind {
        "grpc" => r#""transport": {"grpc": {"service_name": "trojan"}},"#.to_string(),
        "xhttp" => {
            r#""transport": {"xhttp": {"path": "/trojan", "mode": "stream-one"}},"#.to_string()
        }
        kind => format!(r#""transport": {{"{kind}": {{"path": "/trojan"}}}},"#),
    };
    tokio::time::timeout(Duration::from_secs(15), async {
        let pair = pair_transport(&REGISTRY, r#"{"name":"alice","password":"password"}"#, PASSWORD, &transport).await;
        let target = echo_server().await;
        let mut stream = pair.connect(target).await;
        round_trip(&mut stream, 256 * 1024).await;
        stream.shutdown().await.unwrap();
        let target = udp_echo_server().await;
        let options = native(&format!(r#"{{"outbounds": {{"proxy": {{"trojan": {{"server": "127.0.0.1:{}", "password": "{PASSWORD}", {transport} "tls": {{"sni": "example.com", "insecure": true}}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#, pair.port), &REGISTRY);
        let dns = ours_api::DnsCell::new();
        let certificates = ours_mod_tls::Certificates::new(None).unwrap();
        let services = services(&certificates);
        let cx = context(&dns, &services);
        let outbound = REGISTRY_OUTBOUND("proxy", trojan_outbound(&options), &cx).unwrap();
        let metadata = Metadata::new("test".into(), "test", Network::Udp, "127.0.0.1:9".parse().unwrap(), target.into());
        let mut conn = outbound.connect_packet(&metadata).await.unwrap();
        let payload = vec![0x5a; 9000];
        let mut packet = ours_bufpool::packet_buf(payload.len());
        packet.extend_from_slice(&payload).unwrap();
        std::future::poll_fn(|cx| conn.poll_send_ready(cx)).await.unwrap();
        conn.send(packet, &target.into()).unwrap();
        let (reply, from) = std::future::poll_fn(|cx| conn.poll_recv(cx)).await.unwrap();
        assert_eq!(from, Destination::from(target));
        assert_eq!(&reply[..], &payload, "{kind}: UDP echo differs");
        pair.server.close(&pair._runtime).await;
    }).await.unwrap_or_else(|_| panic!("{kind}: TCP/UDP transport round trip timed out"));
}

macro_rules! transport_test {
    ($kind:literal, $name:ident) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() {
            transport_round_trip($kind).await;
        }
    };
}
transport_test!("ws", shared_ws_transport);
transport_test!("httpupgrade", shared_httpupgrade_transport);
transport_test!("http", shared_http_transport);
transport_test!("grpc", shared_grpc_transport);
transport_test!("xhttp", shared_xhttp_transport);

/// A wrong password through a transport is refused as one without it is: counted, and logged at
/// info at most once a minute, not as an error on each stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_through_a_transport_is_counted() {
    ours_metrics::enable("test", "test");
    let port = ours_testkit::free_port();
    let transport = r#""transport": {"ws": {"path": "/trojan"}},"#;
    let server = format!(
        r#"{{"inbounds": {{"viaws": {{"trojan": {{"listen": "127.0.0.1:{port}", "users": [{{"name": "alice", "password": "password"}}], {transport}
            "tls": {{"certificate": {cert:?}, "key": {key:?}}}}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
        cert = text("server.pem"),
        key = text("server.key"),
    );
    let client = format!(
        r#"{{"outbounds": {{"proxy": {{"trojan": {{"server": "127.0.0.1:{port}", "password": "wrong", {transport}
            "tls": {{"sni": "example.com", "insecure": true}}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#
    );
    let server = Instance::new(&native(&server, &REGISTRY), &REGISTRY).unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    server.start(&runtime).await.unwrap();
    let pair = Pair {
        _runtime: runtime,
        server,
        client: Instance::new(&native(&client, &REGISTRY), &REGISTRY).unwrap(),
        port,
    };
    let target = echo_server().await;
    let mut stream = pair.connect(target).await;
    let _ = stream.write_all(b"hello").await;
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    let counted = r#"ours_inbound_refused_total{inbound="viaws"} 1"#;
    let mut metrics = String::new();
    for _ in 0..100 {
        metrics = ours_metrics::render(0);
        if metrics.contains(counted) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(metrics.contains(counted), "no `{counted}` in:\n{metrics}");
    pair.server.close(&pair._runtime).await;
}

/// Neither way queues more than a bound when its reader stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_peer_is_held_back() {
    let pair = pair().await;
    ours_testkit::transport::held("trojan", async |target| pair.connect(target).await).await;
    pair.server.close(&pair._runtime).await;
}
