//! VLESS end to end on loopback: a server instance with the inbound relaying to targets through
//! `direct`, and a client instance whose outbound reaches it, over plain TCP and REALITY, with
//! and without Vision and kernel TLS.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ours_api::{Destination, Metadata, Network, Stream, unavailable};
use ours_codec::types::Listable;
use ours_tls_options::{InboundTLSOptions, OutboundTLSOptions};
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use x25519_dalek::{PublicKey, StaticSecret};

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn registry_inbound(
    tag: &str,
    blocks: &ours_api::config::Blocks,
    services: &ours_api::Services,
) -> Result<Arc<dyn ours_api::Inbound>, String> {
    match blocks.kind().unwrap_or_default() {
        "vless" => ours_mod_vless::build_inbound(tag, blocks.protocol()?, blocks, services),
        other => Err(unavailable("inbound", other, &["vless"])),
    }
}
const REGISTRY_OUTBOUND: ours_api::module::OutboundFactory =
    |tag, blocks, cx| match blocks.kind().unwrap_or_default() {
        "direct" => ours_mod_direct::build_context(tag, blocks.protocol()?, blocks, cx),
        "vless" => ours_mod_vless::build_outbound(tag, blocks.protocol()?, blocks, cx),
        other => Err(unavailable("outbound", other, &["direct", "vless"])),
    };
static REGISTRY_LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    ours_mod_router::MODULE,
    Module {
        name: "test",
        requires: &[],
        provides: &[
            Provide::Inbound {
                key: "vless",
                decode: ours_mod_vless::decode_inbound,
                build: |tag, blocks, cx| registry_inbound(tag, blocks, cx.services),
            },
            Provide::Outbound {
                key: "direct",
                decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                build: REGISTRY_OUTBOUND,
            },
            Provide::Outbound {
                key: "vless",
                decode: ours_mod_vless::decode_outbound,
                build: REGISTRY_OUTBOUND,
            },
            Provide::Blocks {
                section: "outbounds",
                key: "direct",
                blocks: &["dial"],
            },
            Provide::Blocks {
                section: "inbounds",
                key: "vless",
                blocks: &["tls", "transport", "mux"],
            },
            Provide::Blocks {
                section: "outbounds",
                key: "vless",
                blocks: &["tls", "transport", "mux", "dial"],
            },
        ],
    },
    ours_mod_transport::MODULE,
    ours_mod_mux::MODULE,
];

/// A configuration as the runtime takes it: loaded with the decoders of the test's modules.
fn native(json: &str) -> ours_api::config::Config {
    ours_testkit::config(json, &REGISTRY.decoders())
}
static REGISTRY: LazyLock<Modules> = LazyLock::new(|| Modules::new(REGISTRY_LIST).unwrap());

fn text(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../system/tls/tests/data")
            .join(name),
    )
    .unwrap()
}

fn base64_url(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &byte)| n | (u32::from(byte) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// Echoes every connection, through TLS if `tls` is given.
async fn echo_server(tls: Option<Arc<ours_mod_tls::Server>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    ours_api::task::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = tls.clone();
            ours_api::task::spawn(async move {
                match tls {
                    Some(tls) => {
                        if let Ok(stream) = tls.accept(tcp).await {
                            echo(stream).await;
                        }
                    }
                    None => echo(tcp).await,
                }
            });
        }
    });
    address
}

async fn echo<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) {
    let mut buf = vec![0u8; 65536];
    while let Ok(read) = stream.read(&mut buf).await {
        if read == 0
            || stream.write_all(&buf[..read]).await.is_err()
            || stream.flush().await.is_err()
        {
            break;
        }
    }
    let _ = stream.shutdown().await;
}

fn tls_server() -> Arc<ours_mod_tls::Server> {
    ours_mod_tls::Server::new(&InboundTLSOptions {
        certificate: Listable(vec![text("server.pem")]),
        key: Listable(vec![text("server.key")]),
        ..Default::default()
    })
    .unwrap()
}

#[derive(Clone, Copy, Debug)]
struct Case {
    reality: bool,
    vision: bool,
    kernel: bool,
}

/// A server instance and a client instance whose outbound reaches it.
struct Pair {
    _runtime: Runtime,
    server: Instance,
    client: Instance,
    client_config: String,
    port: u16,
}

async fn pair(case: Case) -> Pair {
    pair_mux(case, None).await
}

async fn pair_mux(case: Case, protocol: Option<&str>) -> Pair {
    let port = ours_testkit::free_port();
    let flow = if case.vision { "xtls-rprx-vision" } else { "" };
    let kernel = if case.kernel {
        r#""ktls": {"tx": true, "rx": true},"#
    } else {
        ""
    };
    let (server_tls, client_tls) = if case.reality {
        let site = echo_server(Some(tls_server())).await;
        let private = StaticSecret::random_from_rng(&mut rand_core::UnwrapErr(getrandom::SysRng));
        let public = base64_url(PublicKey::from(&private).as_bytes());
        (
            format!(
                r#", "tls": {{{kernel} "sni": "example.com", "reality": {{
                    "handshake": {{"server": "127.0.0.1:{}"}}, "private_key": "{}", "short_id": "0123"}}}}"#,
                site.port(),
                base64_url(&private.to_bytes())
            ),
            format!(
                r#", "tls": {{{kernel} "sni": "example.com", "utls": {{"fingerprint": "chrome"}},
                    "reality": {{"public_key": "{public}", "short_id": "0123"}}}}"#
            ),
        )
    } else {
        (String::new(), String::new())
    };
    let mux = protocol.map_or(String::new(), |protocol| {
        format!(r#", "mux": {{"{protocol}": {{"max_connections": 1}}}}"#)
    });
    let server_mux = if protocol.is_some() {
        r#", "mux": null"#
    } else {
        ""
    };
    let server_blocks = format!("{server_tls}{server_mux}");
    let packet_encoding = if cfg!(feature = "mux-cool") {
        ""
    } else {
        r#", "packet_encoding": """#
    };
    let client_blocks = format!("{client_tls}{mux}");
    let server = format!(
        r#"{{"inbounds": {{"in": {{"vless": {{"listen": "127.0.0.1:{port}",
            "users": [{{"name": "alice", "uuid": "{UUID}", "flow": "{flow}"}}] {server_blocks}}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
    );
    let client = format!(
        r#"{{"outbounds": {{"proxy": {{"vless": {{"server": "127.0.0.1:{port}",
            "uuid": "{UUID}", "flow": "{flow}" {packet_encoding} {client_blocks}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#
    );
    let server = Instance::new(&native(&server), &REGISTRY).unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    server.start(&runtime).await.unwrap();
    let client_config = client;
    let client = Instance::new(&native(&client_config), &REGISTRY).unwrap();
    Pair {
        _runtime: runtime,
        server,
        client,
        client_config,
        port,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(feature = "mux-cool")]
async fn a_stalled_udp_mux_session_does_not_block_a_tcp_neighbor() {
    use ours_mod_vless::protocol::{COMMAND_MUX, Request, parse_uuid, write_request};
    struct Stalled;
    impl ours_api::Outbound for Stalled {
        fn tag(&self) -> &str {
            "out"
        }
        fn kind(&self) -> &'static str {
            "test"
        }
        fn connect_stream<'a>(
            &'a self,
            metadata: &'a Metadata,
        ) -> ours_api::BoxFuture<'a, std::io::Result<Stream>> {
            Box::pin(async move {
                let Destination::Socket(address) = metadata.destination else {
                    panic!("test uses a socket destination")
                };
                Ok(Stream::Tcp(TcpStream::connect(address).await?))
            })
        }
        fn connect_packet<'a>(
            &'a self,
            _: &'a Metadata,
        ) -> ours_api::BoxFuture<'a, std::io::Result<Box<dyn ours_api::PacketConn>>> {
            Box::pin(std::future::pending())
        }
    }
    static LIST: &[Module] = &[
        ours_mod_dispatch::MODULE,
        ours_mod_dial::MODULE,
        ours_mod_tls::MODULE,
        ours_mod_cache::MODULE,
        ours_mod_router::MODULE,
        Module {
            name: "test",
            requires: &[],
            provides: &[
                Provide::Inbound {
                    key: "vless",
                    decode: ours_mod_vless::decode_inbound,
                    build: |tag, blocks, cx| registry_inbound(tag, blocks, cx.services),
                },
                Provide::Outbound {
                    key: "direct",
                    decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                    build: |_, _, _| Ok(Arc::new(Stalled)),
                },
            ],
        },
    ];
    let registry = Modules::new(LIST).unwrap();
    let port = ours_testkit::free_port();
    let config = ours_testkit::config(format!(r#"{{"inbounds": {{"vless": {{"vless": {{"listen": "127.0.0.1:{port}", "users": [{{"uuid": "{UUID}"}}]}}}}}}, "outbounds": {{"out": {{"direct": null}}}}, "route": {{"final": {{"outbound": "out"}}}}}}"#).as_bytes(), &REGISTRY.decoders());
    let runtime = Runtime::new(&[]).unwrap();
    let instance = Instance::new(&config, &registry).unwrap();
    instance.start(&runtime).await.unwrap();
    let target = echo_server(None).await;
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut bytes = Vec::new();
    write_request(
        &Request {
            uuid: parse_uuid(UUID),
            command: COMMAND_MUX,
            destination: None,
            flow: String::new(),
        },
        &mut bytes,
    )
    .unwrap();
    for (id, network) in [(1u16, 2u8), (2, 1)] {
        let mut address = Vec::new();
        Destination::from(target)
            .write(ours_wire::addr::Variant::VMESS, &mut address)
            .unwrap();
        bytes.extend_from_slice(&((5 + address.len()) as u16).to_be_bytes());
        bytes.extend_from_slice(&id.to_be_bytes());
        bytes.extend_from_slice(&[1, 0, network]);
        bytes.extend_from_slice(&address);
    }
    for _ in 0..256 {
        bytes.extend_from_slice(&[0, 4, 0, 1, 2, 1, 0, 1, 99]);
    }
    bytes.extend_from_slice(&[0, 4, 0, 2, 2, 1, 0, 4]);
    bytes.extend_from_slice(b"live");
    conn.write_all(&bytes).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        assert_eq!(conn.read_u16().await.unwrap(), 0); // VLESS response
        let length = conn.read_u16().await.unwrap() as usize;
        let mut header = vec![0; length];
        conn.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..4], &[0, 2, 2, 1]);
        assert_eq!(conn.read_u16().await.unwrap(), 4);
        let mut data = [0; 4];
        conn.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"live");
    })
    .await
    .expect("TCP neighbor must progress with UDP's queue full and dial stalled");
    instance.close(&runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(feature = "mux-cool")]
async fn mux_multiple_sessions_and_early_open() {
    use ours_mod_vless::protocol::{COMMAND_MUX, Request, parse_uuid, write_request};
    let tcp_target = echo_server(None).await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_target = udp.local_addr().unwrap();
    ours_api::task::spawn(async move {
        let mut bytes = [0; 2048];
        while let Ok((len, source)) = udp.recv_from(&mut bytes).await {
            let _ = udp.send_to(&bytes[..len], source).await;
        }
    });
    let pair = pair(Case {
        reality: false,
        vision: false,
        kernel: false,
    })
    .await;
    let mut conn = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
    let mut request = Vec::new();
    write_request(
        &Request {
            uuid: parse_uuid(UUID),
            command: COMMAND_MUX,
            destination: None,
            flow: String::new(),
        },
        &mut request,
    )
    .unwrap();
    request.extend_from_slice(&[0, 4, 0, 0, 4, 0]); // keepalive before any session
    for (id, network, target) in [
        (1u16, 1u8, tcp_target),
        (2, 2, udp_target),
        (3, 2, udp_target),
    ] {
        let mut address = Vec::new();
        Destination::from(target)
            .write(ours_wire::addr::Variant::VMESS, &mut address)
            .unwrap();
        request.extend_from_slice(&((5 + address.len()) as u16).to_be_bytes());
        request.extend_from_slice(&id.to_be_bytes());
        request.extend_from_slice(&[1, 0, network]); // early open with no payload
        request.extend_from_slice(&address);
    }
    for id in 1u16..=3 {
        request.extend_from_slice(&[0, 4]);
        request.extend_from_slice(&id.to_be_bytes());
        request.extend_from_slice(&[2, 1, 0, 2, id as u8, 42]);
    }
    conn.write_all(&request).await.unwrap();
    let mut response = [0; 2];
    tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, [0, 0]);
    let mut seen = Vec::new();
    for _ in 0..3 {
        let length = tokio::time::timeout(Duration::from_secs(5), conn.read_u16())
            .await
            .unwrap()
            .unwrap() as usize;
        let mut header = vec![0; length];
        conn.read_exact(&mut header).await.unwrap();
        let id = u16::from_be_bytes([header[0], header[1]]);
        assert_eq!(&header[2..4], &[2, 1]);
        let size = conn.read_u16().await.unwrap() as usize;
        let mut data = vec![0; size];
        conn.read_exact(&mut data).await.unwrap();
        assert_eq!(data, [id as u8, 42]);
        seen.push(id);
    }
    seen.sort_unstable();
    assert_eq!(seen, [1, 2, 3]);
    pair.server.close(&pair._runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(feature = "mux-cool")]
async fn mux_tcp_carries_large_bidirectional_stream() {
    use ours_mod_vless::protocol::{COMMAND_MUX, Request, parse_uuid, write_request};
    let target = echo_server(None).await;
    let pair = pair(Case {
        reality: false,
        vision: false,
        kernel: false,
    })
    .await;
    let conn = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(conn);
    let mut request = Vec::new();
    write_request(
        &Request {
            uuid: parse_uuid(UUID),
            command: COMMAND_MUX,
            destination: None,
            flow: String::new(),
        },
        &mut request,
    )
    .unwrap();
    let mut address = Vec::new();
    Destination::from(target)
        .write(ours_wire::addr::Variant::VMESS, &mut address)
        .unwrap();
    request.extend_from_slice(&((5 + address.len()) as u16).to_be_bytes());
    request.extend_from_slice(&[0, 7, 1, 0, 1]);
    request.extend_from_slice(&address);
    writer.write_all(&request).await.unwrap();
    let data: Vec<u8> = (0..4_000_000u32).map(|n| (n * 17) as u8).collect();
    let exchange = async {
        let send = async {
            for chunk in data.chunks(16384) {
                writer.write_all(&[0, 4, 0, 7, 2, 1]).await.unwrap();
                writer.write_u16(chunk.len() as u16).await.unwrap();
                writer.write_all(chunk).await.unwrap();
            }
        };
        let recv = async {
            let mut response = [0; 2];
            reader.read_exact(&mut response).await.unwrap();
            assert_eq!(response, [0, 0]);
            let mut received = Vec::with_capacity(data.len());
            while received.len() < data.len() {
                let length = reader.read_u16().await.unwrap() as usize;
                let mut header = vec![0; length];
                reader.read_exact(&mut header).await.unwrap();
                assert_eq!(&header[..4], &[0, 7, 2, 1]);
                let length = reader.read_u16().await.unwrap() as usize;
                let offset = received.len();
                received.resize(offset + length, 0);
                reader.read_exact(&mut received[offset..]).await.unwrap();
            }
            assert_eq!(received, data);
        };
        tokio::join!(send, recv);
    };
    tokio::time::timeout(Duration::from_secs(15), exchange)
        .await
        .unwrap();
    pair.server.close(&pair._runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Linux kTLS and rekey support"]
#[cfg(feature = "unstable-ktls")]
async fn server_ktls_key_update_under_load() {
    use ours_mod_vless::protocol::{COMMAND_TCP, Request, parse_uuid, write_request};
    use rustls::pki_types::pem::PemObject;
    assert!(
        std::path::Path::new("/sys/module/tls").exists() && ours_ktls_sys::supports_key_update(),
        "kernel TLS rekey is unavailable"
    );
    let target = echo_server(None).await;
    let port = ours_testkit::free_port();
    let data_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../system/tls/tests/data");
    let config = format!(
        r#"{{"inbounds": {{"in": {{"vless": {{"listen": "127.0.0.1:{port}", "users": [{{"uuid": "{UUID}"}}], "tls": {{"min_version": "1.3", "ktls": {{"tx": true, "rx": true}}, "certificate_path": {:?}, "key_path": {:?}}}}}}}}}, "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
        data_dir.join("server.pem").to_str().unwrap(),
        data_dir.join("server.key").to_str().unwrap()
    );
    let server = Instance::new(
        &ours_testkit::config(config.as_bytes(), &REGISTRY.decoders()),
        &REGISTRY,
    )
    .unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    server.start(&runtime).await.unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from_pem_slice(text("ca.pem").as_bytes()).unwrap())
        .unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(ours_tls13::ring_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect("example.com".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let mut request = Vec::new();
    write_request(
        &Request {
            uuid: parse_uuid(UUID),
            command: COMMAND_TCP,
            destination: Some(target.into()),
            flow: String::new(),
        },
        &mut request,
    )
    .unwrap();
    stream.write_all(&request).await.unwrap();
    stream.write_all(b"x").await.unwrap();
    let mut response = [0; 3];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, [0, 0, b'x']);
    tokio::time::timeout(Duration::from_secs(20), round_trip(&mut stream, 2_000_000))
        .await
        .unwrap();
    stream.get_mut().1.refresh_traffic_keys().unwrap();
    tokio::time::timeout(Duration::from_secs(20), round_trip(&mut stream, 2_000_000))
        .await
        .unwrap();
    server.close(&runtime).await;
}

impl Pair {
    /// The client's outbound, with `packet_encoding` set.
    fn outbound(&self, encoding: &str) -> Arc<dyn ours_api::Outbound> {
        self.outbound_network(encoding, None)
    }

    fn outbound_network(
        &self,
        encoding: &str,
        network: Option<&str>,
    ) -> Arc<dyn ours_api::Outbound> {
        let text = self.client_config.replacen(
            r#""vless": {"#,
            &format!(r#""vless": {{"packet_encoding": "{encoding}","#),
            1,
        );
        let text = match network {
            Some(network) => text.replacen(
                r#""vless": {"#,
                &format!(r#""vless": {{"network": "{network}","#),
                1,
            ),
            None => text,
        };
        let options = native(&text);
        let outbound = &options.outbounds[0].1;
        let certificates = ours_mod_tls::Certificates::new(None).unwrap();
        let cx = ours_api::Context {
            default_mark: 0,
            dns: &ours_api::DnsCell::new(),
            services: &services_for(&certificates),
            host: None,
        };
        REGISTRY_OUTBOUND("proxy", outbound, &cx).unwrap()
    }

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

/// Each way of a multiplexed stream goes on after the other ended, smux included, which has no
/// half-close of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(feature = "mux")]
async fn a_half_closed_multiplexed_stream_carries_on() {
    let case = cases()[0];
    for protocol in ["h2mux", "smux", "yamux"] {
        let pair = pair_mux(case, Some(protocol)).await;
        ours_testkit::transport::half_close(protocol, true, async |target| {
            pair.connect(target).await
        })
        .await;
        pair.server.close(&pair._runtime).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(feature = "mux")]
async fn configured_multiplex_tcp_reaches_target() {
    let target = echo_server(None).await;
    for case in cases() {
        for protocol in ["h2mux", "smux", "yamux"] {
            let pair = pair_mux(case, Some(protocol)).await;
            for _ in 0..2 {
                let mut tasks = tokio::task::JoinSet::new();
                for _ in 0..8 {
                    let stream = pair.connect(target).await;
                    ours_api::task::spawn_in(&mut tasks, async move {
                        let mut stream = stream;
                        tokio::time::timeout(
                            Duration::from_secs(15),
                            round_trip(&mut stream, 250_000),
                        )
                        .await
                        .unwrap();
                    });
                }
                while let Some(result) = tasks.join_next().await {
                    result.unwrap();
                }
            }
            pair.server.close(&pair._runtime).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(feature = "mux")]
async fn configured_multiplex_udp_reaches_multiple_targets() {
    let mut targets = Vec::new();
    for _ in 0..2 {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        targets.push(socket.local_addr().unwrap());
        ours_api::task::spawn(async move {
            let mut buf = vec![0; 65536];
            while let Ok((n, source)) = socket.recv_from(&mut buf).await {
                socket.send_to(&buf[..n], source).await.unwrap();
            }
        });
    }
    for case in cases() {
        for protocol in ["h2mux", "smux", "yamux"] {
            let pair = pair_mux(case, Some(protocol)).await;
            let outbound = pair.outbound_network("xudp", Some("udp"));
            assert!(!outbound.supports(Network::Tcp));
            assert!(outbound.supports(Network::Udp));
            let mut tasks = tokio::task::JoinSet::new();
            for id in 0..8 {
                let outbound = Arc::clone(&outbound);
                let targets = targets.clone();
                ours_api::task::spawn_in(&mut tasks, async move {
                    let metadata = Metadata::new(
                        "test".into(),
                        "test",
                        Network::Udp,
                        format!("127.0.0.1:{}", 10000 + u16::from(id))
                            .parse()
                            .unwrap(),
                        targets[0].into(),
                    );
                    let mut conn = outbound.connect_packet(&metadata).await.unwrap();
                    for size in [0usize, 1, 1200, 9000].repeat(2) {
                        for target in &targets {
                            let mut buf = ours_bufpool::packet_buf(size);
                            let payload = vec![id; size];
                            buf.extend_from_slice(&payload).unwrap();
                            std::future::poll_fn(|cx| conn.poll_send_ready(cx))
                                .await
                                .unwrap();
                            conn.send(buf, &(*target).into()).unwrap();
                            let (back, from) = tokio::time::timeout(Duration::from_secs(10), std::future::poll_fn(|cx| conn.poll_recv(cx))).await.unwrap_or_else(|_| panic!("timeout: {case:?} {protocol} size={size} id={id} target={target}")).unwrap();
                            assert_eq!(
                                (&back[..], from),
                                (&payload[..], Destination::Socket(*target)),
                                "{case:?} {protocol}"
                            );
                        }
                    }
                });
            }
            while let Some(result) = tasks.join_next().await {
                result.unwrap();
            }
            pair.server.close(&pair._runtime).await;
        }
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

fn cases() -> Vec<Case> {
    let mut cases = vec![Case {
        reality: false,
        vision: false,
        kernel: false,
    }];
    for vision in [false, true] {
        for kernel in [false, true]
            .into_iter()
            .filter(|kernel| !*kernel || cfg!(feature = "unstable-ktls"))
        {
            cases.push(Case {
                reality: true,
                vision,
                kernel,
            });
        }
    }
    cases
}

/// Plain VLESS to the inbound served without a socket: what it hands the routing carries the
/// user, the destination and the data both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_gets_through_in_memory() {
    let options = native(&format!(
        r#"{{"inbounds": {{"in": {{"vless": {{"listen": "127.0.0.1:0", "users": [{{"name": "alice", "uuid": "{UUID}"}}]}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
    ));
    let inbound =
        registry_inbound("in", &options.inbounds[0].1, &ours_api::Services::default()).unwrap();
    let mut served = ours_testkit::serve(inbound);
    let source: SocketAddr = "192.0.2.1:1234".parse().unwrap();
    let mut client = served.connect(source).unwrap();
    let destination = Destination::Domain("example.test".into(), 443);
    let mut request = Vec::new();
    ours_mod_vless::protocol::write_request(
        &ours_mod_vless::protocol::Request {
            uuid: ours_mod_vless::protocol::parse_uuid(UUID),
            command: ours_mod_vless::protocol::COMMAND_TCP,
            destination: Some(destination.clone()),
            flow: String::new(),
        },
        &mut request,
    )
    .unwrap();
    request.extend_from_slice(b"hello");
    client.write_all(&request).await.unwrap();

    let (stream, metadata) = served.routed_stream().await;
    assert_eq!(
        (metadata.source, &metadata.destination, metadata.user()),
        (source, &destination, Some("alice"))
    );
    ours_api::task::spawn(echo(stream));
    let mut back = [0u8; 7];
    client.read_exact(&mut back).await.unwrap();
    assert_eq!(
        (&back[..2], &back[2..]),
        (&ours_mod_vless::protocol::RESPONSE[..], &b"hello"[..])
    );
    round_trip(&mut client, 3_000_000).await;
    client.shutdown().await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(rest.is_empty());
}

/// Each case over a socket; plain VLESS is the in-memory test above.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_gets_through() {
    let target = echo_server(None).await;
    for case in cases().into_iter().filter(|case| case.reality) {
        let pair = pair(case).await;
        let mut stream = pair.connect(target).await;
        round_trip(&mut stream, 5).await;
        round_trip(&mut stream, 3_000_000).await;
        stream.shutdown().await.unwrap();
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
            .await
            .unwrap_or_else(|_| panic!("{case:?}: no end"))
            .unwrap();
        assert!(rest.is_empty(), "{case:?}");
        pair.server.close(&pair._runtime).await;
    }
}

/// Each way goes on after the other ended, also when the target ends before it sent anything:
/// the server then has to send its response with the end, or the client takes it for a failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_closed_connection_carries_on() {
    for case in cases() {
        let pair = pair(case).await;
        ours_testkit::transport::half_close(&format!("{case:?}"), true, async |target| {
            pair.connect(target).await
        })
        .await;
        pair.server.close(&pair._runtime).await;
    }
}

/// TLS 1.3 inside: Vision goes direct both ways, and the data still arrives whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_inside_goes_direct() {
    let target = echo_server(Some(tls_server())).await;
    let store = ours_mod_tls::CertificateOptions {
        store: "none".to_string(),
        certificate: Listable(vec![text("ca.pem")]),
        ..Default::default()
    };
    let certificates = ours_mod_tls::Certificates::new(Some(&store)).unwrap();
    let inner = ours_mod_tls::Client::new(
        &OutboundTLSOptions {
            server_name: "example.com".to_string(),
            min_version: "1.3".to_string(),
            ..Default::default()
        },
        "",
        &certificates,
    )
    .unwrap();
    for case in cases() {
        let pair = pair(case).await;
        let tcp = pair.connect(target).await;
        let mut stream = tokio::time::timeout(Duration::from_secs(5), inner.connect(tcp))
            .await
            .unwrap()
            .unwrap();
        round_trip(&mut stream, 10).await;
        round_trip(&mut stream, 4_000_000).await;
        stream.shutdown().await.unwrap();
        pair.server.close(&pair._runtime).await;
    }
}

/// Records in the shape of TLS 1.3 written in chunks that cut records: Vision goes direct at a
/// record boundary inside a chunk, and the outer TLS sends all it holds before TCP takes over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_shaped_bulk_goes_direct_inside_a_chunk() {
    fn record(kind: u8, version: u8, body: &[u8]) -> Vec<u8> {
        let mut record = vec![kind, 3, version];
        record.extend_from_slice(&(body.len() as u16).to_be_bytes());
        record.extend_from_slice(body);
        record
    }
    let mut hello = vec![1, 0, 0, 0x46, 3, 3];
    hello.resize(0x4a, 0x11);
    let mut server_hello = vec![2, 0, 0, 0x4e, 3, 3];
    server_hello.extend_from_slice(&[0x11; 32]);
    server_hello.push(32);
    server_hello.extend_from_slice(&[0x22; 32]);
    server_hello.extend_from_slice(&[0x13, 0x01, 0, 0, 6, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    let handshake = [record(22, 1, &hello), record(22, 3, &server_hello)];
    let mut data = handshake.concat();
    for index in 0..1500u32 {
        data.extend(record(
            23,
            3,
            &vec![index as u8; 16384 - (index as usize % 7)],
        ));
    }
    let target = echo_server(None).await;
    for case in cases().into_iter().filter(|case| case.vision) {
        let pair = pair(case).await;
        let stream = pair.connect(target).await;
        let (mut reader, mut writer) = stream.into_split();
        let sent = data.clone();
        let handshake = handshake.clone();
        let writing = ours_api::task::spawn(async move {
            // Vision reads the handshake off writes of their own, as the messages of a real one.
            for message in &handshake {
                writer.write_all(message).await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            for chunk in sent[handshake.concat().len()..].chunks(100_003) {
                writer.write_all(chunk).await.unwrap();
            }
            writer
        });
        // Reading late fills the sockets on the way, so the outer TLS holds records unsent.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut back = vec![0u8; data.len()];
        tokio::time::timeout(Duration::from_secs(20), reader.read_exact(&mut back))
            .await
            .unwrap_or_else(|_| panic!("{case:?}: stalled"))
            .unwrap();
        assert!(back == data, "{case:?}: echo differs");
        drop(writing.await.unwrap());
        pair.server.close(&pair._runtime).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_gets_through() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_address = target.local_addr().unwrap();
    ours_api::task::spawn(async move {
        let mut buf = [0u8; 65536];
        loop {
            let (read, from) = target.recv_from(&mut buf).await.unwrap();
            target.send_to(&buf[..read], from).await.unwrap();
        }
    });
    for case in cases() {
        for encoding in ["xudp", "", "packetaddr"] {
            if case.vision && encoding != "xudp" {
                continue;
            }
            let pair = pair(case).await;
            let outbound = pair.outbound(encoding);
            let metadata = Metadata::new(
                "test".into(),
                "test",
                Network::Udp,
                "127.0.0.1:9".parse().unwrap(),
                target_address.into(),
            );
            let mut conn = outbound.connect_packet(&metadata).await.unwrap();
            for size in [1usize, 1200, 9000].repeat(4) {
                let packet = vec![size as u8; size];
                std::future::poll_fn(|cx| conn.poll_send_ready(cx))
                    .await
                    .unwrap();
                let mut buf = ours_bufpool::packet_buf(size);
                buf.extend_from_slice(&packet).unwrap();
                conn.send(buf, &Destination::Socket(target_address))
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
                    (&packet[..], Destination::Socket(target_address)),
                    "{case:?}"
                );
            }
            pair.server.close(&pair._runtime).await;
        }
    }
}

/// A burst of datagrams without waiting for replies, as QUIC sends: with Vision and kernel TLS,
/// sending moves to the kernel midway and the burst keeps flowing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(feature = "mux-cool")]
async fn udp_burst_gets_through() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_address = target.local_addr().unwrap();
    ours_api::task::spawn(async move {
        let mut buf = [0u8; 65536];
        loop {
            let (read, from) = target.recv_from(&mut buf).await.unwrap();
            let _ = target.send_to(&buf[..read], from).await;
        }
    });
    for case in [false, true]
        .into_iter()
        .filter(|kernel| !*kernel || cfg!(feature = "unstable-ktls"))
        .map(|kernel| Case {
            reality: true,
            vision: true,
            kernel,
        })
    {
        let pair = pair(case).await;
        let mut conn = pair
            .outbound("xudp")
            .connect_packet(&Metadata::new(
                "test".into(),
                "test",
                Network::Udp,
                "127.0.0.1:9".parse().unwrap(),
                target_address.into(),
            ))
            .await
            .unwrap();
        let count = 3000;
        let mut received = 0;
        let exchange = async {
            for batch in 0..count / 20 {
                for i in 0..20 {
                    std::future::poll_fn(|cx| conn.poll_send_ready(cx))
                        .await
                        .unwrap();
                    let mut buf = ours_bufpool::packet_buf(1200);
                    buf.extend_from_slice(&[(batch * 20 + i) as u8; 1200])
                        .unwrap();
                    conn.send(buf, &Destination::Socket(target_address))
                        .unwrap();
                }
                for _ in 0..20 {
                    match tokio::time::timeout(
                        Duration::from_millis(200),
                        std::future::poll_fn(|cx| conn.poll_recv(cx)),
                    )
                    .await
                    {
                        Ok(packet) => {
                            packet.unwrap();
                            received += 1;
                        }
                        Err(_) => break,
                    }
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(20), exchange)
            .await
            .unwrap_or_else(|_| panic!("{case:?}: stalled"));
        assert!(
            received > count * 9 / 10,
            "{case:?}: {received} of {count} came back"
        );
        pair.server.close(&pair._runtime).await;
    }
}

/// A VLESS outbound detouring through another VLESS outbound: the inner one returns a spliced
/// stream rather than a TCP socket, and the outer one must carry its protocol over it instead of
/// assuming a socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detour_through_another_vless_outbound_carries_the_stream() {
    let port = ours_testkit::free_port();
    let server = format!(
        r#"{{"inbounds": {{"in": {{"vless": {{"listen": "127.0.0.1:{port}", "users": [{{"name": "alice", "uuid": "{UUID}"}}]}}}}}}, "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
    );
    let server = Instance::new(
        &ours_testkit::config(server.as_bytes(), &REGISTRY.decoders()),
        &REGISTRY,
    )
    .unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    server.start(&runtime).await.unwrap();

    // `route.final` names `outer`: without it the first outbound, `inner`, takes the connection
    // and the detour is never entered, so the test would pass with the `unreachable!` back.
    let client = format!(
        r#"{{"outbounds": {{"inner": {{"vless": {{"server": "127.0.0.1:{port}", "uuid": "{UUID}"}}}}, "outer": {{"vless": {{"server": "127.0.0.1:{port}", "uuid": "{UUID}"}}, "dial": {{"detour": "inner"}}}}}}, "route": {{"final": {{"outbound": "outer"}}}}}}"#
    );
    let client = Instance::new(
        &ours_testkit::config(client.as_bytes(), &REGISTRY.decoders()),
        &REGISTRY,
    )
    .unwrap();
    let target = echo_server(None).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (user, accepted) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let (accepted, source) = accepted.unwrap();
    let metadata = Metadata::new("test".into(), "test", Network::Tcp, source, target.into());
    let id = metadata.id;
    client
        .dispatcher()
        .route_stream(Stream::Tcp(accepted), metadata);
    let mut user = user.unwrap();
    round_trip(&mut user, 5).await;
    // The connection went through `outer`, which means `outer` dialed through `inner` and received
    // the spliced stream `inner` gave back rather than a TCP socket. Had it assumed a socket, the
    // old `unreachable!` would have aborted the process here.
    let mut seen = None;
    for _ in 0..1000 {
        client
            .service::<ours_tracker::Tracker>()
            .unwrap()
            .for_each(|connection| {
                if connection.metadata.id == id {
                    seen = Some(connection.outbound.tag().to_string());
                }
            });
        if seen.is_some() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        seen.as_deref(),
        Some("outer"),
        "the detour is never taken, so the test proves nothing"
    );
    round_trip(&mut user, 100_000).await;
    server.close(&runtime).await;
}

#[test]
fn a_direct_outbound_with_a_detour_is_refused() {
    let text = r#"{"outbounds": {"direct": {"direct": null, "dial": {"detour": "proxy"}}, "proxy": {"direct": null}}, "route": {"final": {"outbound": "direct"}}}"#;
    let error = Instance::new(
        &ours_testkit::config(text.as_bytes(), &REGISTRY.decoders()),
        &REGISTRY,
    )
    .err()
    .unwrap();
    assert_eq!(
        error,
        "outbound `direct`: `detour` is not supported in direct context"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(feature = "vlessenc")]
async fn vlessenc_key_reload_keeps_live_streams_and_rejects_invalid_keys() {
    let key1 = StaticSecret::random_from_rng(&mut rand_core::UnwrapErr(getrandom::SysRng));
    let key2 = StaticSecret::random_from_rng(&mut rand_core::UnwrapErr(getrandom::SysRng));
    let port = ours_testkit::free_port();
    let target = echo_server(None).await;
    let config = |key: &StaticSecret| {
        format!(
            r#"{{"inbounds": {{"encrypted": {{"vless": {{"listen": "127.0.0.1:{port}", "decryption": "mlkem768x25519plus.random.60s.100-35-35.{}", "users": [{{"uuid": "{UUID}"}}]}}}}}}, "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
            base64_url(&key.to_bytes())
        )
    };
    let runtime = Runtime::new(&[]).unwrap();
    let mut server = Instance::new(
        &ours_testkit::config(config(&key1).as_bytes(), &REGISTRY.decoders()),
        &REGISTRY,
    )
    .unwrap();
    server.start(&runtime).await.unwrap();
    async fn open(
        key: &StaticSecret,
        port: u16,
        target: SocketAddr,
    ) -> ours_mod_vless::VlessStream {
        let client = ours_vlessenc::Client::new(&format!(
            "mlkem768x25519plus.random.1rtt.100-35-35.{}",
            base64_url(PublicKey::from(key).as_bytes())
        ))
        .unwrap()
        .unwrap();
        let conn = client
            .connect(Stream::Tcp(
                TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
                    .await
                    .unwrap(),
            ))
            .await
            .unwrap();
        let mut header = Vec::new();
        ours_mod_vless::protocol::write_request(
            &ours_mod_vless::protocol::Request {
                uuid: ours_mod_vless::protocol::parse_uuid(UUID),
                command: 1,
                destination: Some(target.into()),
                flow: String::new(),
            },
            &mut header,
        )
        .unwrap();
        ours_mod_vless::VlessStream::client(
            ours_mod_vless::Conn::Encrypted(Box::new(conn)),
            header,
            None,
        )
    }
    let mut old = open(&key1, port, target).await;
    round_trip(&mut old, 9000).await;
    server
        .reload(
            &ours_testkit::config(config(&key2).as_bytes(), &REGISTRY.decoders()),
            &REGISTRY,
            &runtime,
        )
        .await
        .unwrap();
    round_trip(&mut old, 9000).await;
    let mut fresh = open(&key2, port, target).await;
    round_trip(&mut fresh, 9000).await;
    let invalid = config(&key2).replace(&base64_url(&key2.to_bytes()), "invalid-key");
    assert!(
        server
            .reload(
                &ours_testkit::config(invalid.as_bytes(), &REGISTRY.decoders()),
                &REGISTRY,
                &runtime
            )
            .await
            .is_err()
    );
    let mut after_invalid = open(&key2, port, target).await;
    round_trip(&mut after_invalid, 9000).await;
    server.close(&runtime).await;
}

/// A reload applies users and a rotated key in place, so neither rebuilds the inbound; turning
/// encryption on or off does.
#[test]
fn users_and_a_rotated_key_rebuild_nothing() {
    use ours_api::component::{ComponentId, ComponentKind};
    use ours_api::plan::{Change, Plan};
    use ours_kernel::{Graph, PlanBetween};
    let graph = |decryption: &str, users: &str| {
        let decryption = if decryption.is_empty() {
            String::new()
        } else {
            format!(r#""decryption": "{decryption}","#)
        };
        let config = format!(
            r#"{{"inbounds": {{"in": {{"vless": {{"listen": "127.0.0.1:443", {decryption} "users": [{users}]}}}}}},
                "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
        );
        Graph::build(&native(&config))
    };
    let (alice, both) = (
        format!(r#"{{"name": "a", "uuid": "{UUID}"}}"#),
        format!(
            r#"{{"name": "a", "uuid": "{UUID}"}}, {{"name": "b", "uuid": "6f1e5c2e-9a6e-4d1f-9a1b-1c2d3e4f5a6b"}}"#
        ),
    );
    let inbound = ComponentId::new(ComponentKind::Inbound, "in");
    let plan = Plan::between(&graph("", &alice), &graph("", &both));
    assert!(plan.is_empty(), "{plan:?}");
    let (first, rotated) = (
        "mlkem768x25519plus.native.60s.key-a",
        "mlkem768x25519plus.native.60s.key-b",
    );
    assert!(Plan::between(&graph(first, &alice), &graph(rotated, &alice)).is_empty());
    assert_eq!(
        Plan::between(&graph("", &alice), &graph(first, &alice)).change(&inbound),
        Some(&Change::Updated)
    );
    assert_eq!(
        Plan::between(&graph(first, &alice), &graph("", &alice)).change(&inbound),
        Some(&Change::Updated)
    );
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

/// A TLS client of the server on `port` asking for `server_name` and offering `alpn`, which
/// speaks no VLESS.
async fn prober(
    port: u16,
    server_name: &str,
    alpn: &[&str],
) -> ours_mod_tls::ClientStream<TcpStream> {
    let options = OutboundTLSOptions {
        server_name: server_name.to_string(),
        insecure: true,
        alpn: Listable(alpn.iter().map(|protocol| protocol.to_string()).collect()),
        ..Default::default()
    };
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let client = ours_mod_tls::Client::new(&options, "", &certificates).unwrap();
    client
        .connect(TcpStream::connect(("127.0.0.1", port)).await.unwrap())
        .await
        .unwrap()
}

/// Without fallbacks, what is not VLESS gets what Caddy answers on a host it serves no site
/// for, and the connection ends with close_notify and FIN.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_not_vless_gets_what_caddy_answers() {
    let port = ours_testkit::free_port();
    let server = format!(
        r#"{{"inbounds": {{"in": {{"vless": {{"listen": "127.0.0.1:{port}", "users": [{{"name": "alice", "uuid": "{UUID}"}}],
            "tls": {{"certificate": {cert:?}, "key": {key:?}}}}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
        cert = text("server.pem"),
        key = text("server.key"),
    );
    let instance = Instance::new(&native(&server), &REGISTRY).unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    instance.start(&runtime).await.unwrap();
    let malformed = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request";
    let ok = "HTTP/1.1 200 OK\r\nServer: Caddy\r\nDate: <date>\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    for (request, expected) in [
        (
            &b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"[..],
            ok,
        ),
        (&b"\x16garbage\n"[..], malformed),
    ] {
        let case = format!("{:?}", String::from_utf8_lossy(request));
        let mut probe = prober(port, "example.com", &["http/1.1"]).await;
        probe.write_all(request).await.unwrap();
        let mut back = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), probe.read_to_end(&mut back))
            .await
            .expect("not closed");
        read.unwrap_or_else(|error| panic!("{case}: TLS ended without close_notify: {error}"));
        let end = tokio::time::timeout(
            Duration::from_secs(5),
            probe.into_inner().read(&mut [0u8; 1]),
        )
        .await
        .expect("TCP not closed");
        assert!(
            matches!(end, Ok(0)),
            "{case}: TCP ended with {end:?}, not FIN"
        );
        let back = String::from_utf8_lossy(&back).into_owned();
        let back = match back.find("Date: ") {
            Some(at) => format!("{}Date: <date>{}", &back[..at], &back[at + 35..]),
            None => back,
        };
        assert_eq!(back, expected, "{case}");
    }
    instance.close(&runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_not_vless_falls_back_by_name_alpn_and_path() {
    let (default, h2, ws) = (
        named_server("default").await,
        named_server("h2").await,
        named_server("ws").await,
    );
    let site = echo_server(None).await;
    let target = echo_server(None).await;
    let port = ours_testkit::free_port();
    let server = format!(
        r#"{{"inbounds": {{"in": {{"vless": {{"listen": "127.0.0.1:{port}", "users": [{{"name": "alice", "uuid": "{UUID}"}}],
            "fallbacks": [{{"server": "{default}"}}, {{"alpn": "h2", "server": "{h2}"}}, {{"path": "/ws", "server": "{ws}"}},
                {{"name": "site.example", "server": "{site}", "xver": 2}}],
            "tls": {{"certificate": {cert:?}, "key": {key:?}, "alpn": ["h2", "http/1.1"]}}}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
        cert = text("server.pem"),
        key = text("server.key"),
    );
    let instance = Instance::new(&native(&server), &REGISTRY).unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    instance.start(&runtime).await.unwrap();

    for (name, alpn, request, expected) in [
        (
            "a.example",
            "http/1.1",
            &b"GET /index.html HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            "default",
        ),
        (
            "a.example",
            "http/1.1",
            &b"GET /ws?ed=2048 HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            "ws",
        ),
        (
            "a.example",
            "h2",
            &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..],
            "h2",
        ),
        ("a.example", "http/1.1", &b"short"[..], "default"),
    ] {
        let mut probe = prober(port, name, &[alpn]).await;
        probe.write_all(request).await.unwrap();
        let mut back = vec![0u8; 16];
        let read = tokio::time::timeout(Duration::from_secs(5), probe.read(&mut back))
            .await
            .expect("nothing came back")
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&back[..read]),
            expected,
            "name {name}, ALPN {alpn}, request {:?}",
            String::from_utf8_lossy(request)
        );
    }

    // The name's rule writes a PROXY v2 header before what the client sent.
    let mut probe = prober(port, "www.site.example", &["http/1.1"]).await;
    let request = b"GET / HTTP/1.1\r\nHost: www.site.example\r\n\r\n";
    probe.write_all(request).await.unwrap();
    let mut back = vec![0u8; 28 + request.len()];
    tokio::time::timeout(Duration::from_secs(5), probe.read_exact(&mut back))
        .await
        .expect("nothing came back")
        .unwrap();
    assert_eq!(
        &back[..16],
        b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c",
        "no PROXY v2 header: {back:?}"
    );
    assert_eq!(&back[16..24], &[127, 0, 0, 1, 127, 0, 0, 1]);
    assert_eq!(&back[26..28], &port.to_be_bytes());
    assert_eq!(&back[28..], request);

    // VLESS itself still gets through.
    let client = format!(
        r#"{{"outbounds": {{"proxy": {{"vless": {{"server": "127.0.0.1:{port}", "uuid": "{UUID}",
            "tls": {{"sni": "example.com", "insecure": true}}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#
    );
    let client = Instance::new(&native(&client), &REGISTRY).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (user, accepted) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let (accepted, source) = accepted.unwrap();
    client.dispatcher().route_stream(
        Stream::Tcp(accepted),
        Metadata::new("test".into(), "test", Network::Tcp, source, target.into()),
    );
    round_trip(&mut user.unwrap(), 100_000).await;
    instance.close(&runtime).await;
}

#[test]
fn fallbacks_need_plain_vless() {
    let config = native(&format!(
        r#"{{"inbounds": {{"in": {{"vless": {{"listen": "127.0.0.1:1", "decryption": "mlkem768x25519plus.native.60s.key", "users": [{{"uuid": "{UUID}"}}],
            "fallbacks": [{{"server": 80}}]}}}}}}, "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
    ));
    let options = config.inbounds[0]
        .1
        .protocol::<ours_mod_vless::options::VLESSInboundOptions>()
        .unwrap();
    assert_eq!(
        options.fallbacks[0].server,
        ours_config::options::ServerOptions {
            server: "127.0.0.1".to_string(),
            server_port: 80
        }
    );
    let error = ours_mod_vless::build_inbound(
        "in",
        options,
        &config.inbounds[0].1,
        &ours_api::Services::default(),
    )
    .err()
    .unwrap();
    assert!(
        error == "fallbacks: need `decryption: none`" || error.contains("encryption"),
        "{error}"
    );
}

/// The services an outbound is built with: the certificate store and the dialers.
fn services_for(certificates: &std::sync::Arc<ours_mod_tls::Certificates>) -> ours_api::Services {
    let mut services = ours_api::Services::of(std::sync::Arc::clone(certificates));
    ours_tls_options::Tls::new(std::sync::Arc::clone(certificates) as _).publish(&mut services);
    ours_config::dial::publish(&mut services, std::sync::Arc::new(ours_mod_dial::Factory));
    services
}

/// Neither way queues more than a bound when its reader stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(feature = "mux")]
async fn a_stalled_peer_is_held_back_by_the_multiplexed_stream() {
    let case = cases()[0];
    for protocol in ["h2mux", "smux", "yamux"] {
        let pair = pair_mux(case, Some(protocol)).await;
        ours_testkit::transport::held(protocol, async |target| pair.connect(target).await).await;
        pair.server.close(&pair._runtime).await;
    }
}

/// Neither way queues more than a bound when its reader stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_peer_is_held_back() {
    for case in cases() {
        let pair = pair(case).await;
        ours_testkit::transport::held(&format!("{case:?}"), async |target| {
            pair.connect(target).await
        })
        .await;
        pair.server.close(&pair._runtime).await;
    }
}
