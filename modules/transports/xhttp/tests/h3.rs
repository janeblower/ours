//! XHTTP over HTTP/3, and downloads from another server.
use ours_api::{Destination, Stream};
use ours_mod_transport_xhttp::{Client, Config, Server};
use ours_transport_api::{
    ClientTransport, Connector, Connectors, Dial, Leg, QuicConnection, QuicDial, Request,
    ServerTransport, Setup,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn data(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../system/tls/tests/data")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

#[allow(
    deprecated,
    reason = "rustls deprecates its ring provider for lacking post-quantum groups; a test needs none"
)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Echoes every stream of the connections `incoming` gives.
fn echo(incoming: ours_transport_api::Incoming) {
    ours_api::task::spawn(async move {
        // The whole of it: its guard keeps the session.
        let mut incoming = incoming;
        while let Some(Ok(c)) = incoming.receiver.recv().await {
            ours_api::task::spawn(async move {
                let (mut r, mut w) = tokio::io::split(c.stream);
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });
}

/// An HTTP/3 server on QUIC.
fn quic_server(server: Arc<Server>) -> SocketAddr {
    let certificates: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(data("server.pem"))
            .unwrap()
            .map(Result::unwrap)
            .collect();
    let key = PrivateKeyDer::from_pem_file(data("server.key")).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config = ours_quic::server_config(tls, Default::default()).unwrap();
    let endpoint = ours_quic::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let address = endpoint.local_addr().unwrap();
    ours_api::task::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let server = Arc::clone(&server);
            ours_api::task::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                let peer = connection.remote_address();
                echo(server.accept_quic(connection.into(), peer).await.unwrap());
            });
        }
    });
    address
}

/// An HTTP/1.1 and HTTP/2 server on TCP.
async fn tcp_server(server: Arc<Server>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    ours_api::task::spawn(async move {
        loop {
            let (io, peer) = listener.accept().await.unwrap();
            let server = Arc::clone(&server);
            ours_api::task::spawn(async move {
                echo(server.accept_session(Stream::Tcp(io), peer).await.unwrap())
            });
        }
    });
    address
}

/// Dials where it is told, without TLS for streams; QUIC trusts the test CA.
struct Direct {
    own: SocketAddr,
}

fn address(leg: Option<&Leg>, own: SocketAddr) -> SocketAddr {
    match leg.map(|leg| &leg.server) {
        Some(Destination::Socket(address)) => *address,
        Some(other) => panic!("a test leg names {other}"),
        None => own,
    }
}

impl Connector for Direct {
    fn stream(&self, leg: Option<&Leg>, _alpn: &'static [&'static str]) -> Result<Dial, String> {
        let address = address(leg, self.own);
        Ok(Arc::new(move || {
            Box::pin(async move { Ok(Stream::Tcp(tokio::net::TcpStream::connect(address).await?)) })
        }))
    }

    fn quic(&self, leg: Option<&Leg>, alpn: &'static [&'static str]) -> Result<QuicDial, String> {
        let address = address(leg, self.own);
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_file(data("ca.pem")).unwrap())
            .unwrap();
        let mut tls = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = alpn
            .iter()
            .map(|protocol| protocol.as_bytes().to_vec())
            .collect();
        let config = ours_quic::client_config(tls, Default::default()).unwrap();
        Ok(Arc::new(move || {
            let config = config.clone();
            Box::pin(async move {
                let mut endpoint = ours_quic::Endpoint::client("127.0.0.1:0".parse().unwrap())?;
                endpoint.set_default_client_config(config);
                let connection = endpoint
                    .connect(address, "example.com")
                    .map_err(std::io::Error::other)?
                    .await?;
                Ok(QuicConnection {
                    connection,
                    endpoint,
                })
            })
        }))
    }
}

async fn round_trip(client: &Client, own: SocketAddr, case: &str) {
    let request = Request::new(Destination::Socket(own)).with_early(vec![5; 7]);
    let connection = match client.dials() {
        true => client.connect_own(request).await,
        false => {
            let dial = Direct { own }.stream(None, &[]).unwrap();
            client
                .connect_dial(dial().await.unwrap(), request, dial)
                .await
        }
    };
    let (mut r, mut w) = tokio::io::split(
        connection
            .unwrap_or_else(|error| panic!("{case}: {error}"))
            .stream,
    );
    let payload: Vec<u8> = (0..200_000).map(|n| (n % 253) as u8).collect();
    let expected = [vec![5; 7], payload.clone()].concat();
    let got = tokio::time::timeout(Duration::from_secs(15), async {
        let (_, got) = tokio::join!(
            async {
                w.write_all(&payload)
                    .await
                    .unwrap_or_else(|error| panic!("{case}: {error}"))
            },
            async {
                let mut got = vec![0; expected.len()];
                r.read_exact(&mut got)
                    .await
                    .unwrap_or_else(|error| panic!("{case}: {error}"));
                got
            }
        );
        got
    })
    .await
    .unwrap_or_else(|_| panic!("{case}: timeout"));
    assert!(got == expected, "{case}: payload differs");
}

fn setup(h3: bool, own: SocketAddr) -> Setup {
    Setup {
        tls: h3,
        alpn: if h3 { vec!["h3".into()] } else { Vec::new() },
        connector: Some(Connectors(Arc::new(Direct { own }))),
        ..Setup::default()
    }
}

#[tokio::test]
async fn every_mode_over_http3() {
    let options = Config {
        path: "/h3".into(),
        posts: ours_mod_transport_xhttp::Posts {
            min_interval: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let server =
        Arc::new(Server::new(&options, &setup(true, "127.0.0.1:1".parse().unwrap())).unwrap());
    let own = quic_server(server);
    for mode in ["packet-up", "stream-up", "stream-one"] {
        let client = Client::new(
            &Config {
                mode: mode.into(),
                ..options.clone()
            },
            &setup(true, own),
        )
        .unwrap();
        assert!(client.dials() && client.alpn() == ["h3"], "{mode}");
        round_trip(&client, own, mode).await;
    }
}

/// A peer may announce a frame of up to 62 bits. The low half of this length is zero, which a
/// 32-bit `usize` would make a frame that never moves on, and its thread with it.
#[test]
fn a_frame_of_4_gib_does_not_stop_the_server() {
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let options = Config {
                path: "/h3".into(),
                mode: "stream-one".into(),
                ..Default::default()
            };
            let any = "127.0.0.1:1".parse().unwrap();
            let server = Arc::new(Server::new(&options, &setup(true, any)).unwrap());
            let own = quic_server(server);
            let dial = Direct { own }.quic(None, &["h3"]).unwrap();
            let peer = dial().await.unwrap();
            let (mut send, _receive) = peer.connection.open_bi().await.unwrap();
            // A frame of a reserved type, its length in eight bytes, and the start of it.
            send.write_all(&[0x21, 0xc0, 0, 0, 1, 0, 0, 0, 0, b'x'])
                .await
                .unwrap();
            let client = Client::new(&options, &setup(true, own)).unwrap();
            round_trip(&client, own, "after the frame").await;
        });
        done.send(()).unwrap();
    });
    finished
        .recv_timeout(Duration::from_secs(60))
        .expect("the server answers nobody after the frame");
}

#[tokio::test]
async fn downloads_come_from_the_download_server() {
    let tcp = Config {
        path: "/split".into(),
        posts: ours_mod_transport_xhttp::Posts {
            min_interval: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let server = Arc::new(Server::new(&tcp, &Setup::default()).unwrap());
    let up = tcp_server(Arc::clone(&server)).await;
    let down = tcp_server(server).await;
    let leg = format!(
        r#"{{"server": "127.0.0.1", "server_port": {}, "path": "/split", "http_version": "2"}}"#,
        down.port()
    );
    for mode in ["packet-up", "stream-up"] {
        let options = Config {
            mode: mode.into(),
            http_version: "1.1".into(),
            download: ours_codec::types::RawJson(Some(ours_json::parse(leg.as_bytes()).unwrap())),
            ..tcp.clone()
        };
        let client = Client::new(&options, &setup(false, up)).unwrap();
        round_trip(&client, up, &format!("TCP {mode}")).await;
    }
    let h3 = Config {
        path: "/h3".into(),
        posts: ours_mod_transport_xhttp::Posts {
            min_interval: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let server = Arc::new(Server::new(&h3, &setup(true, "127.0.0.1:1".parse().unwrap())).unwrap());
    let own = quic_server(server);
    let leg = format!(
        r#"{{"server": "127.0.0.1", "server_port": {}, "path": "/h3", "tls": {{"sni": "example.com"}}, "http_version": "3"}}"#,
        own.port()
    );
    let options = Config {
        mode: "stream-up".into(),
        download: ours_codec::types::RawJson(Some(ours_json::parse(leg.as_bytes()).unwrap())),
        ..h3
    };
    round_trip(
        &Client::new(&options, &setup(true, own)).unwrap(),
        own,
        "HTTP/3 stream-up",
    )
    .await;
    let refused = Config {
        mode: "stream-one".into(),
        ..options
    };
    assert!(
        Client::new(&refused, &setup(true, own)).is_err(),
        "a download in stream-one"
    );
}

/// Dials as [`Direct`] does, but the download leg only while `down` holds.
struct Flaky {
    own: SocketAddr,
    down: Arc<std::sync::atomic::AtomicBool>,
}

impl Connector for Flaky {
    fn stream(&self, leg: Option<&Leg>, _alpn: &'static [&'static str]) -> Result<Dial, String> {
        let address = address(leg, self.own);
        let down = leg.map(|_| Arc::clone(&self.down));
        Ok(Arc::new(move || {
            let down = down.clone();
            Box::pin(async move {
                if down.is_some_and(|down| !down.load(std::sync::atomic::Ordering::Relaxed)) {
                    return Err(std::io::ErrorKind::ConnectionRefused.into());
                }
                Ok(Stream::Tcp(tokio::net::TcpStream::connect(address).await?))
            })
        }))
    }
}

/// A download leg that cannot be had is no fault of the upload connection: it stays for the
/// next session.
#[tokio::test]
async fn a_failed_download_leg_keeps_the_upload_connection() {
    let tcp = Config {
        path: "/split".into(),
        ..Default::default()
    };
    let server = Arc::new(Server::new(&tcp, &Setup::default()).unwrap());
    let up = tcp_server(Arc::clone(&server)).await;
    let down = tcp_server(server).await;
    // One session per download connection: each session dials the leg anew.
    let leg = format!(
        r#"{{"server": "127.0.0.1", "server_port": {}, "path": "/split", "http_version": "2", "xmux": {{"max_concurrency": 1}}}}"#,
        down.port()
    );
    let options = Config {
        mode: "stream-up".into(),
        http_version: "2".into(),
        download: ours_codec::types::RawJson(Some(ours_json::parse(leg.as_bytes()).unwrap())),
        xmux: ours_mod_transport_xhttp::MuxConfig {
            max_concurrency: 8,
            ..Default::default()
        },
        ..tcp
    };
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let setup = Setup {
        connector: Some(Connectors(Arc::new(Flaky {
            own: up,
            down: Arc::clone(&flag),
        }))),
        ..Setup::default()
    };
    let client = Client::new(&options, &setup).unwrap();
    let request = Request::new(Destination::Socket(up));
    let dial = Direct { own: up }.stream(None, &[]).unwrap();
    let _first = client
        .connect_dial(dial().await.unwrap(), request.clone(), dial)
        .await
        .unwrap();
    flag.store(false, std::sync::atomic::Ordering::Relaxed);
    let failed = client.reuse(request.clone()).await;
    assert!(
        failed.is_err(),
        "the download leg's failure is told: {:?}",
        failed.map(|c| c.is_some())
    );
    flag.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(
        client.reuse(request).await.unwrap().is_some(),
        "the upload connection is still there"
    );
}
