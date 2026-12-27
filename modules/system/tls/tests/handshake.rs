//! Clients and servers built from sing-box options, talking to each other over a pipe.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ours_codec::types::{ByteSlice, Listable};
use ours_mod_tls::CertificateOptions;
use ours_mod_tls::{Certificates, Client, Server};
use ours_tls_options::{
    ClientAuthType, Fragment, InboundTLSOptions, OutboundTLSOptions, OutboundUTLSOptions, Spoof,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

fn text(name: &str) -> String {
    std::fs::read_to_string(data(name)).unwrap()
}

fn server_options() -> InboundTLSOptions {
    InboundTLSOptions {
        certificate: Listable(vec![text("server.pem")]),
        key: Listable(vec![text("server.key")]),
        ..Default::default()
    }
}

fn client_options(server_name: &str) -> OutboundTLSOptions {
    OutboundTLSOptions {
        server_name: server_name.to_string(),
        certificate: Listable(vec![text("ca.pem")]),
        ..Default::default()
    }
}

fn store(options: Option<&CertificateOptions>) -> Arc<Certificates> {
    Certificates::new(options).unwrap()
}

/// Runs a handshake and an echo of one message; returns the protocol both agreed on and the
/// name the server was asked for.
async fn exchange(
    client: &Client,
    server: &Server,
) -> std::io::Result<(Option<Vec<u8>>, Option<String>)> {
    let (near, far) = tokio::io::duplex(64 * 1024);
    let serving = async {
        let mut stream = server.accept(far).await?;
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await?;
        stream.write_all(&buf).await?;
        stream.flush().await?;
        Ok::<_, std::io::Error>(stream.server_name().map(str::to_string))
    };
    let connecting = async {
        let mut stream = client.connect(near).await?;
        stream.write_all(b"hello").await?;
        stream.flush().await?;
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"hello");
        Ok::<_, std::io::Error>(stream.alpn_protocol().map(<[u8]>::to_vec))
    };
    let (served, connected) = tokio::join!(serving, connecting);
    Ok((connected?, served?))
}

#[tokio::test]
async fn verifies_against_own_certificate() {
    let server = Server::new(&server_options()).unwrap();
    let client = Client::new(&client_options("example.com"), "", &store(None)).unwrap();
    let (_, name) = exchange(&client, &server).await.unwrap();
    assert_eq!(name.as_deref(), Some("example.com"));

    let wrong = Client::new(&client_options("example.org"), "", &store(None)).unwrap();
    let error = exchange(&wrong, &server).await.unwrap_err();
    assert!(error.to_string().contains("not valid for name"), "{error}");
}

#[tokio::test]
async fn the_certificate_may_be_for_another_name_than_the_one_asked_for() {
    let server = Server::new(&server_options()).unwrap();
    let options = |names: &[&str]| OutboundTLSOptions {
        verify_names: Listable(names.iter().map(|name| name.to_string()).collect()),
        ..client_options("cdn.example.org")
    };
    let client = Client::new(&options(&["other.test", "example.com"]), "", &store(None)).unwrap();
    let (_, name) = exchange(&client, &server).await.unwrap();
    assert_eq!(name.as_deref(), Some("cdn.example.org"));

    let wrong = Client::new(&options(&["other.test"]), "", &store(None)).unwrap();
    let error = exchange(&wrong, &server).await.unwrap_err();
    assert!(error.to_string().contains("not valid for name"), "{error}");
}

#[tokio::test]
async fn server_address_names_the_server() {
    let server = Server::new(&server_options()).unwrap();
    let client = Client::new(&client_options(""), "127.0.0.1", &store(None)).unwrap();
    let (_, name) = exchange(&client, &server).await.unwrap();
    assert_eq!(name, None, "an address sends no SNI");
    assert_eq!(
        Client::new(
            &OutboundTLSOptions {
                ..Default::default()
            },
            "",
            &store(None)
        )
        .err()
        .unwrap(),
        "missing server_name or insecure=true"
    );
}

#[tokio::test]
async fn store_supplies_roots() {
    let server = Server::new(&server_options()).unwrap();
    let mut options = client_options("example.com");
    options.certificate = Listable(Vec::new());
    let none = CertificateOptions {
        store: "none".to_string(),
        ..Default::default()
    };
    let client = Client::new(&options, "", &store(Some(&none))).unwrap();
    let error = exchange(&client, &server).await.unwrap_err();
    assert!(
        error.to_string().contains("signed by an unknown authority"),
        "{error}"
    );

    let with_ca = CertificateOptions {
        store: "none".to_string(),
        certificate_path: Listable(vec![data("ca.pem").to_string_lossy().into_owned()]),
        ..Default::default()
    };
    let client = Client::new(&options, "", &store(Some(&with_ca))).unwrap();
    exchange(&client, &server).await.unwrap();
}

#[tokio::test]
async fn store_moves_to_a_new_configuration_under_running_clients() {
    let server = Server::new(&server_options()).unwrap();
    let mut options = client_options("example.com");
    options.certificate = Listable(Vec::new());
    let none = CertificateOptions {
        store: "none".to_string(),
        ..Default::default()
    };
    let certificates = store(Some(&none));
    let client = Client::new(&options, "", &certificates).unwrap();
    assert!(exchange(&client, &server).await.is_err());

    let with_ca = CertificateOptions {
        certificate: Listable(vec![text("ca.pem")]),
        ..none
    };
    let prepared = certificates
        .prepare(Some(&with_ca))
        .unwrap()
        .expect("changed");
    certificates.set(prepared);
    exchange(&client, &server).await.unwrap();
}

#[tokio::test]
async fn store_reads_changed_files() {
    let dir = scratch("store");
    let path = dir.join("roots.pem");
    std::fs::write(&path, text("client.pem")).unwrap();
    let options = CertificateOptions {
        store: "none".to_string(),
        certificate_path: Listable(vec![path.to_string_lossy().into_owned()]),
        ..Default::default()
    };
    let certificates = store(Some(&options));
    certificates.watch();
    let server = Server::new(&server_options()).unwrap();
    let mut client_options = client_options("example.com");
    client_options.certificate = Listable(Vec::new());
    let client = Client::new(&client_options, "", &certificates).unwrap();
    assert!(exchange(&client, &server).await.is_err());

    std::fs::write(&path, text("ca.pem")).unwrap();
    eventually(|| async { exchange(&client, &server).await.is_ok() }).await;
}

#[tokio::test]
async fn pinned_keys_replace_the_chain() {
    let server = Server::new(&server_options()).unwrap();
    let mut options = client_options("anything.invalid");
    options.certificate = Listable(Vec::new());
    options.certificate_public_key_sha256 =
        Listable(vec![ByteSlice(Some(spki_sha256("server.pem")))]);
    let none = CertificateOptions {
        store: "none".to_string(),
        ..Default::default()
    };
    let client = Client::new(&options, "", &store(Some(&none))).unwrap();
    exchange(&client, &server).await.unwrap();

    options.certificate_public_key_sha256 = Listable(vec![ByteSlice(Some(vec![0; 32]))]);
    let client = Client::new(&options, "", &store(Some(&none))).unwrap();
    let error = exchange(&client, &server).await.unwrap_err();
    assert!(
        error.to_string().contains(
            "unrecognized remote public key: zXxvh94BAdIfeu65ItOUrD1uYSjQxWRVskWNyekOPQ4="
        ),
        "{error}"
    );

    let mut conflict = client_options("example.com");
    conflict.certificate_public_key_sha256 = Listable(vec![ByteSlice(Some(vec![0; 32]))]);
    assert_eq!(
        Client::new(&conflict, "", &store(None)).err().unwrap(),
        "certificate_public_key_sha256 is conflict with certificate or certificate_path"
    );
}

fn sha256(name: &str) -> String {
    let pem = std::fs::read(data(name)).unwrap();
    let der: rustls::pki_types::CertificateDer =
        rustls::pki_types::pem::PemObject::from_pem_slice(&pem).unwrap();
    ring::digest::digest(&ring::digest::SHA256, der.as_ref())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[tokio::test]
async fn a_pinned_certificate_is_trusted_as_it_is_or_stands_for_the_roots() {
    let none = CertificateOptions {
        store: "none".to_string(),
        ..Default::default()
    };
    let options = |name: &str, pinned: String| OutboundTLSOptions {
        certificate: Listable(Vec::new()),
        certificate_sha256: Listable(vec![pinned]),
        ..client_options(name)
    };
    let server = Server::new(&server_options()).unwrap();
    let leaf = Client::new(
        &options("anything.invalid", sha256("server.pem")),
        "",
        &store(Some(&none)),
    )
    .unwrap();
    exchange(&leaf, &server).await.unwrap();

    let other = Client::new(
        &options("example.com", "00".repeat(32)),
        "",
        &store(Some(&none)),
    )
    .unwrap();
    let error = exchange(&other, &server).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("unrecognized remote certificate"),
        "{error}"
    );

    let mut chained = server_options();
    chained.certificate = Listable(vec![text("server.pem") + &text("ca.pem")]);
    let server = Server::new(&chained).unwrap();
    let issuer = Client::new(
        &options("example.com", sha256("ca.pem")),
        "",
        &store(Some(&none)),
    )
    .unwrap();
    exchange(&issuer, &server).await.unwrap();
    let misnamed = Client::new(
        &options("example.org", sha256("ca.pem")),
        "",
        &store(Some(&none)),
    )
    .unwrap();
    let error = exchange(&misnamed, &server).await.unwrap_err();
    assert!(error.to_string().contains("not valid for name"), "{error}");
    assert!(
        Client::new(&options("example.com", "abc".to_string()), "", &store(None))
            .err()
            .unwrap()
            .contains("certificate_sha256")
    );
}

#[tokio::test]
async fn disable_sni_still_checks_the_name() {
    let server = Server::new(&server_options()).unwrap();
    let mut options = client_options("example.com");
    options.disable_sni = true;
    let client = Client::new(&options, "", &store(None)).unwrap();
    let (_, name) = exchange(&client, &server).await.unwrap();
    assert_eq!(name, None);

    options.server_name = "example.org".to_string();
    let client = Client::new(&options, "", &store(None)).unwrap();
    assert!(exchange(&client, &server).await.is_err());
}

#[tokio::test]
async fn insecure_server_makes_its_own_certificate() {
    let server = Server::new(&InboundTLSOptions {
        insecure: true,
        ..Default::default()
    })
    .unwrap();
    let options = OutboundTLSOptions {
        insecure: true,
        server_name: "example.com".to_string(),
        ..Default::default()
    };
    let client = Client::new(&options, "", &store(None)).unwrap();
    exchange(&client, &server).await.unwrap();

    let anonymous = OutboundTLSOptions {
        insecure: true,
        ..Default::default()
    };
    let client = Client::new(&anonymous, "", &store(None)).unwrap();
    exchange(&client, &server).await.unwrap();

    assert_eq!(
        Server::new(&InboundTLSOptions {
            ..Default::default()
        })
        .err()
        .unwrap(),
        "missing certificate"
    );
}

#[tokio::test]
async fn alpn_is_agreed() {
    let mut server_options = server_options();
    server_options.alpn = Listable(vec!["h2".to_string(), "http/1.1".to_string()]);
    let server = Server::new(&server_options).unwrap();
    let mut options = client_options("example.com");
    options.alpn = Listable(vec!["http/1.1".to_string()]);
    let client = Client::new(&options, "", &store(None)).unwrap();
    let (alpn, _) = exchange(&client, &server).await.unwrap();
    assert_eq!(alpn.as_deref(), Some(&b"http/1.1"[..]));
}

/// The protocol a handshake agrees on, as both ends see it, over a pipe or, for the path
/// protocols take, over TCP; `None` if it fails.
async fn agreed(client: &Client, server: &Server, tcp: bool) -> Option<Option<Vec<u8>>> {
    // Each end keeps its stream until both are done, so the server's tickets are not written
    // to a closed pipe.
    let (served, connected) = if tcp {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let serving = async {
            let (tcp, _) = listener.accept().await?;
            let (stream, _) = server.accept_tcp(tcp, false).await?;
            Ok::<_, std::io::Error>((stream.alpn_protocol().map(<[u8]>::to_vec), stream))
        };
        let connecting = async {
            let tcp = tokio::net::TcpStream::connect(address).await?;
            let stream = client.connect(tcp).await?;
            Ok::<_, std::io::Error>((stream.alpn_protocol().map(<[u8]>::to_vec), stream))
        };
        let (served, connected) = tokio::join!(serving, connecting);
        (served.ok().map(|s| s.0), connected.ok().map(|s| s.0))
    } else {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let serving = async {
            let stream = server.accept(far).await?;
            Ok::<_, std::io::Error>((stream.alpn_protocol().map(<[u8]>::to_vec), stream))
        };
        let connecting = async {
            let stream = client.connect(near).await?;
            Ok::<_, std::io::Error>((stream.alpn_protocol().map(<[u8]>::to_vec), stream))
        };
        let (served, connected) = tokio::join!(serving, connecting);
        (served.ok().map(|s| s.0), connected.ok().map(|s| s.0))
    };
    let served = served?;
    assert_eq!(Some(&served), connected.as_ref(), "both ends agree");
    Some(served)
}

/// ALPN is agreed as Go's `negotiateALPN` does: a client offering `http/1.1` to a server with
/// `h2` and nothing in common gets in without ALPN; any other client with nothing in common
/// is refused.
#[tokio::test]
async fn alpn_falls_back_as_go_does() {
    let cases = [
        (&["h2"][..], &["http/1.1"][..], Some(None)),
        (&["h2"][..], &["h3", "http/1.1"][..], Some(None)),
        (&["h2"][..], &["http/1.1", "h2"][..], Some(Some("h2"))),
        (&["h2"][..], &["h3"][..], None),
        (&["h2"][..], &[][..], Some(None)),
        (&["http/1.1"][..], &["h2"][..], None),
        (
            &["h2", "http/1.1"][..],
            &["http/1.1"][..],
            Some(Some("http/1.1")),
        ),
    ];
    for (ours, theirs, expected) in cases {
        let mut server_options = server_options();
        server_options.alpn = Listable(ours.iter().map(|p| p.to_string()).collect());
        let server = Server::new(&server_options).unwrap();
        for version in ["1.2", "1.3"] {
            let mut options = client_options("example.com");
            options.max_version = version.to_string();
            options.alpn = Listable(theirs.iter().map(|p| p.to_string()).collect());
            let client = Client::new(&options, "", &store(None)).unwrap();
            for tcp in [false, true] {
                assert_eq!(
                    agreed(&client, &server, tcp).await,
                    expected.map(|alpn| alpn.map(|alpn| alpn.as_bytes().to_vec())),
                    "server {ours:?}, client {theirs:?}, TLS {version}, over TCP {tcp}"
                );
            }
        }
    }
}

#[tokio::test]
async fn versions_limit_the_handshake() {
    let mut tls13 = server_options();
    tls13.min_version = "1.3".to_string();
    let server = Server::new(&tls13).unwrap();
    let mut options = client_options("example.com");
    options.max_version = "1.2".to_string();
    let client = Client::new(&options, "", &store(None)).unwrap();
    assert!(exchange(&client, &server).await.is_err());
    options.max_version = "1.3".to_string();
    let client = Client::new(&options, "", &store(None)).unwrap();
    exchange(&client, &server).await.unwrap();
}

#[tokio::test]
async fn client_certificates_are_verified() {
    let mut options = server_options();
    options.client_auth.certificate = Listable(vec![text("ca.pem")]);
    let server = Server::new(&options).unwrap();
    let anonymous = Client::new(&client_options("example.com"), "", &store(None)).unwrap();
    assert!(exchange(&anonymous, &server).await.is_err());

    let mut with_certificate = client_options("example.com");
    with_certificate.client.certificate = Listable(vec![text("client.pem")]);
    with_certificate.client.key = Listable(vec![text("client.key")]);
    let client = Client::new(&with_certificate, "", &store(None)).unwrap();
    exchange(&client, &server).await.unwrap();

    let mut pinned = server_options();
    pinned.client_auth.mode = ClientAuthType::VerifyClientCertIfGiven;
    pinned.client_auth.public_key_sha256 =
        Listable(vec![ByteSlice(Some(spki_sha256("client.pem")))]);
    let server = Server::new(&pinned).unwrap();
    exchange(&anonymous, &server).await.unwrap();
    exchange(&client, &server).await.unwrap();

    let mut half = client_options("example.com");
    half.client.certificate = Listable(vec![text("client.pem")]);
    assert_eq!(
        Client::new(&half, "", &store(None)).err().unwrap(),
        "client certificate and client key must be provided together"
    );
    let mut missing = server_options();
    missing.client_auth.mode = ClientAuthType::RequireAndVerifyClientCert;
    assert!(
        Server::new(&missing)
            .err()
            .unwrap()
            .starts_with("missing client_certificate")
    );
}

#[tokio::test]
async fn server_reads_changed_certificate() {
    let dir = scratch("server");
    let certificate = dir.join("cert.pem");
    let key = dir.join("cert.key");
    std::fs::write(&certificate, text("client.pem")).unwrap();
    std::fs::write(&key, text("client.key")).unwrap();
    let server = Server::new(&InboundTLSOptions {
        certificate_path: certificate.to_string_lossy().into_owned(),
        key_path: key.to_string_lossy().into_owned(),
        ..Default::default()
    })
    .unwrap();
    server.watch();
    let client = Client::new(&client_options("example.com"), "", &store(None)).unwrap();
    assert!(
        exchange(&client, &server).await.is_err(),
        "the client certificate is not for example.com"
    );

    std::fs::write(&key, text("server.key")).unwrap();
    std::fs::write(&certificate, text("server.pem")).unwrap();
    eventually(|| async { exchange(&client, &server).await.is_ok() }).await;
}

/// The handshake of `client` and `server` over memory, as the QUIC configurations have it.
fn quic_handshake(client: &Client, server: &rustls::ServerConfig) -> Result<(), rustls::Error> {
    let (config, name) = client.quic(&["h3"]).unwrap();
    let mut server = server.clone();
    server.max_early_data_size = 0;
    let mut client = rustls::ClientConnection::new(Arc::new(config), name)?;
    let mut server = rustls::ServerConnection::new(Arc::new(server))?;
    while client.is_handshaking() || server.is_handshaking() {
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        server.read_tls(&mut wire.as_slice()).unwrap();
        server.process_new_packets()?;
        wire.clear();
        server.write_tls(&mut wire).unwrap();
        client.read_tls(&mut wire.as_slice()).unwrap();
        client.process_new_packets()?;
    }
    Ok(())
}

#[tokio::test]
async fn quic_server_reads_changed_certificate() {
    let dir = scratch("quic");
    let certificate = dir.join("cert.pem");
    let key = dir.join("cert.key");
    std::fs::write(&certificate, text("client.pem")).unwrap();
    std::fs::write(&key, text("client.key")).unwrap();
    let server = Server::new(&InboundTLSOptions {
        certificate_path: certificate.to_string_lossy().into_owned(),
        key_path: key.to_string_lossy().into_owned(),
        ..Default::default()
    })
    .unwrap()
    .quic(&["h3"])
    .unwrap();
    let client = Client::new(&client_options("example.com"), "", &store(None)).unwrap();
    assert!(
        quic_handshake(&client, &server).is_err(),
        "the client certificate is not for example.com"
    );

    std::fs::write(&key, text("server.key")).unwrap();
    std::fs::write(&certificate, text("server.pem")).unwrap();
    eventually(|| async { quic_handshake(&client, &server).is_ok() }).await;
}

#[test]
fn unimplemented_options_fail() {
    let utls = |fingerprint: &str| OutboundTLSOptions {
        utls: Some(OutboundUTLSOptions {
            fingerprint: fingerprint.to_string(),
        }),
        ..client_options("example.com")
    };
    assert_eq!(
        Client::new(&utls("360"), "", &store(None)).err().unwrap(),
        "uTLS fingerprint 360 offers TLS 1.2 only, which is not supported"
    );
    assert_eq!(
        Client::new(&utls("opera"), "", &store(None)).err().unwrap(),
        "unknown uTLS fingerprint: opera"
    );
    let old = OutboundTLSOptions {
        max_version: "1.2".to_string(),
        ..utls("chrome")
    };
    assert!(Client::new(&old, "", &store(None)).is_err());
    let engine = OutboundTLSOptions {
        engine: "boring".to_string(),
        ..client_options("example.com")
    };
    assert_eq!(
        Client::new(&engine, "", &store(None)).err().unwrap(),
        "unknown tls engine: boring"
    );
}

fn spki_sha256(name: &str) -> Vec<u8> {
    let pem = std::fs::read(data(name)).unwrap();
    let der = rustls::pki_types::pem::PemObject::from_pem_slice(&pem).unwrap();
    let leaf = webpki::EndEntityCert::try_from(&der).unwrap();
    ring::digest::digest(
        &ring::digest::SHA256,
        leaf.subject_public_key_info().as_ref(),
    )
    .as_ref()
    .to_vec()
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ours-tls-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn eventually<F: std::future::Future<Output = bool>>(check: impl Fn() -> F) {
    for _ in 0..200 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never happened");
}

const FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "edge",
    "safari",
    "ios",
    "qq",
    "random",
    "randomized",
];

fn utls_options(fingerprint: &str, server_name: &str) -> OutboundTLSOptions {
    OutboundTLSOptions {
        utls: Some(OutboundUTLSOptions {
            fingerprint: fingerprint.to_string(),
        }),
        ..client_options(server_name)
    }
}

#[tokio::test]
async fn utls_fingerprints_complete_handshakes() {
    let mut options = server_options();
    options.alpn = Listable(vec!["h2".to_string()]);
    let server = Server::new(&options).unwrap();
    for fingerprint in FINGERPRINTS {
        let client =
            Client::new(&utls_options(fingerprint, "example.com"), "", &store(None)).unwrap();
        let (alpn, name) = exchange(&client, &server)
            .await
            .unwrap_or_else(|error| panic!("{fingerprint}: {error}"));
        assert_eq!(
            alpn.as_deref(),
            Some(&b"h2"[..]),
            "{fingerprint}: the preset offers h2"
        );
        assert_eq!(name.as_deref(), Some("example.com"), "{fingerprint}");
    }
}

#[tokio::test]
async fn utls_retries_for_the_group_the_server_wants() {
    let mut options = server_options();
    options.curve_preferences = Listable(vec![ours_tls_options::CurvePreference::P384]);
    let server = Server::new(&options).unwrap();
    for fingerprint in FINGERPRINTS {
        let client =
            Client::new(&utls_options(fingerprint, "example.com"), "", &store(None)).unwrap();
        exchange(&client, &server)
            .await
            .unwrap_or_else(|error| panic!("{fingerprint}: {error}"));
    }
}

#[tokio::test]
async fn utls_checks_the_certificate() {
    let server = Server::new(&server_options()).unwrap();
    let wrong = Client::new(&utls_options("chrome", "example.org"), "", &store(None)).unwrap();
    let error = exchange(&wrong, &server).await.unwrap_err();
    assert!(error.to_string().contains("not valid for name"), "{error}");

    let mut pinned = utls_options("firefox", "anything.invalid");
    pinned.certificate = Listable(Vec::new());
    pinned.certificate_public_key_sha256 =
        Listable(vec![ByteSlice(Some(spki_sha256("server.pem")))]);
    exchange(&Client::new(&pinned, "", &store(None)).unwrap(), &server)
        .await
        .unwrap();

    let mut no_sni = utls_options("edge", "example.com");
    no_sni.disable_sni = true;
    let (_, name) = exchange(&Client::new(&no_sni, "", &store(None)).unwrap(), &server)
        .await
        .unwrap();
    assert_eq!(name, None);
}

#[tokio::test]
async fn utls_sends_client_certificates() {
    let mut options = server_options();
    options.client_auth.certificate = Listable(vec![text("ca.pem")]);
    let server = Server::new(&options).unwrap();
    let mut with_certificate = utls_options("chrome", "example.com");
    with_certificate.client.certificate = Listable(vec![text("client.pem")]);
    with_certificate.client.key = Listable(vec![text("client.key")]);
    exchange(
        &Client::new(&with_certificate, "", &store(None)).unwrap(),
        &server,
    )
    .await
    .unwrap();
    let anonymous = Client::new(&utls_options("chrome", "example.com"), "", &store(None)).unwrap();
    assert!(exchange(&anonymous, &server).await.is_err());
}

#[tokio::test]
async fn utls_streams_large_data_both_ways() {
    let server = Server::new(&server_options()).unwrap();
    let client = Client::new(&utls_options("chrome", "example.com"), "", &store(None)).unwrap();
    let (near, far) = tokio::io::duplex(16 * 1024);
    let data: Vec<u8> = (0..3 * 1024 * 1024)
        .map(|i: u32| (i * 7 + i / 251) as u8)
        .collect();
    let expected = data.clone();
    let serving = async {
        let mut stream = server.accept(far).await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        stream.write_all(&received).await.unwrap();
        stream.shutdown().await.unwrap();
        received.len()
    };
    let connecting = async {
        let stream = client.connect(near).await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let writing = async {
            writer.write_all(&data).await.unwrap();
            writer.shutdown().await.unwrap();
        };
        let reading = async {
            let mut echoed = Vec::new();
            reader.read_to_end(&mut echoed).await.unwrap();
            echoed
        };
        tokio::join!(writing, reading).1
    };
    let (served, echoed) = tokio::join!(serving, connecting);
    assert_eq!(served, expected.len());
    assert!(echoed == expected, "echo differs");
}

#[derive(Debug)]
struct Zstd(std::sync::atomic::AtomicUsize);

impl rustls::compress::CertCompressor for Zstd {
    fn compress(
        &self,
        input: Vec<u8>,
        _: rustls::compress::CompressionLevel,
    ) -> Result<Vec<u8>, rustls::compress::CompressionFailed> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(ruzstd::encoding::compress_to_vec(
            &input[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        ))
    }

    fn algorithm(&self) -> rustls::CertificateCompressionAlgorithm {
        rustls::CertificateCompressionAlgorithm::Zstd
    }
}

/// Neither Go's `crypto/tls` nor rustls compresses by zstd itself, so the server is rustls with
/// libzstd and nothing else to pick.
#[tokio::test]
async fn utls_firefox_inflates_a_zstd_certificate() {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    static ZSTD: Zstd = Zstd(std::sync::atomic::AtomicUsize::new(0));
    let chain = vec![CertificateDer::from_pem_slice(text("server.pem").as_bytes()).unwrap()];
    let key = PrivateKeyDer::from_pem_slice(text("server.key").as_bytes()).unwrap();
    let mut config =
        rustls::ServerConfig::builder_with_provider(Arc::new(ours_tls13::ring_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
    config.cert_compressors = vec![&ZSTD];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let client = Client::new(&utls_options("firefox", "example.com"), "", &store(None)).unwrap();
    let (near, far) = tokio::io::duplex(64 * 1024);
    let serving = async {
        let mut stream = acceptor.accept(far).await?;
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await?;
        stream.write_all(&buf).await?;
        stream.flush().await
    };
    let connecting = async {
        let mut stream = client.connect(near).await?;
        stream.write_all(b"hello").await?;
        stream.flush().await?;
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await?;
        Ok::<_, std::io::Error>(buf)
    };
    let (served, connected) = tokio::join!(serving, connecting);
    served.unwrap();
    assert_eq!(&connected.unwrap(), b"hello");
    assert_eq!(
        ZSTD.0.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the server sent its certificate compressed by zstd"
    );
}

/// Against a TLS server elsewhere, such as Go's `crypto/tls` with `tests/data/server.pem`, which
/// prefers X25519MLKEM768: `OURS_TLS_INTEROP=127.0.0.1:8443 cargo test -- --ignored interop`.
/// With `OURS_TLS_INTEROP_NAME` the server is a public one, checked by the system's roots, and
/// gets an HTTP/1.1 request instead of an echo.
#[tokio::test]
#[ignore = "requires a test server configured through OURS_TLS_INTEROP"]
async fn utls_interop_with_an_outside_server() {
    let address = std::env::var("OURS_TLS_INTEROP").expect("OURS_TLS_INTEROP");
    let public = std::env::var("OURS_TLS_INTEROP_NAME").ok();
    for (fragment, record_fragment) in [(false, false), (true, false), (false, true), (true, true)]
    {
        for fingerprint in ["go", "go12"]
            .into_iter()
            .chain(FINGERPRINTS.iter().copied())
        {
            let name = public.as_deref().unwrap_or("example.com");
            let mut options = if fingerprint.starts_with("go") {
                OutboundTLSOptions {
                    alpn: Listable(vec!["http/1.1".to_string()]),
                    max_version: if fingerprint == "go12" {
                        "1.2".to_string()
                    } else {
                        String::new()
                    },
                    ..client_options(name)
                }
            } else {
                utls_options(fingerprint, name)
            };
            options.fragment.packet = fragment;
            options.fragment.record = record_fragment;
            options.fragment.fallback_delay = ours_codec::types::Duration(1_000_000);
            if public.is_some() {
                options.certificate = Listable(Vec::new());
            }
            let client = Client::new(&options, "", &store(None)).unwrap();
            let tcp = tokio::net::TcpStream::connect(&address).await.unwrap();
            let mut stream = client
                .connect(tcp)
                .await
                .unwrap_or_else(|error| panic!("{fingerprint}: {error}"));
            match &public {
                Some(name) if stream.alpn_protocol() != Some(b"h2") => {
                    let request =
                        format!("HEAD / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n");
                    stream.write_all(request.as_bytes()).await.unwrap();
                    let mut head = [0u8; 12];
                    stream.read_exact(&mut head).await.unwrap();
                    assert!(head.starts_with(b"HTTP/1."), "{fingerprint}: {head:?}");
                }
                Some(_) => {
                    // The HTTP/2 preface; any frame back means the connection carries data.
                    stream
                        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
                        .await
                        .unwrap();
                    let mut frame = [0u8; 9];
                    stream
                        .read_exact(&mut frame)
                        .await
                        .unwrap_or_else(|error| panic!("{fingerprint}: {error}"));
                }
                None => {
                    stream.write_all(b"hello").await.unwrap();
                    let mut buf = [0u8; 5];
                    stream.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"hello", "{fingerprint}");
                }
            }
            assert!(
                stream.alpn_protocol().is_some(),
                "{fingerprint}/{fragment}/{record_fragment}: missing ALPN"
            );
        }
    }
}

#[tokio::test]
async fn fragmentation_preserves_verification_alpn_and_tls12() {
    let mut server_options = server_options();
    server_options.alpn = Listable(vec!["http/1.1".to_string()]);
    let server = Server::new(&server_options).unwrap();
    for fingerprint in [None, Some("chrome"), Some("randomized")] {
        for (fragment, record_fragment) in [(true, false), (false, true), (true, true)] {
            for name in ["example.com", "example.org"] {
                let options = OutboundTLSOptions {
                    fragment: Fragment {
                        packet: fragment,
                        record: record_fragment,
                        fallback_delay: ours_codec::types::Duration(1_000_000),
                    },
                    alpn: Listable(vec!["http/1.1".to_string()]),
                    utls: fingerprint.map(|name| OutboundUTLSOptions {
                        fingerprint: name.to_string(),
                    }),
                    ..client_options(name)
                };
                let client = Client::new(&options, "", &store(None)).unwrap();
                let result = exchange(&client, &server).await;
                if name == "example.org" {
                    assert!(
                        result.is_err(),
                        "wrong-name accepted: {fingerprint:?}/{fragment}/{record_fragment}"
                    );
                } else {
                    let (alpn, name) = result.unwrap_or_else(|error| {
                        panic!("{fingerprint:?}/{fragment}/{record_fragment}: {error}")
                    });
                    assert_eq!(alpn.as_deref(), Some(b"http/1.1".as_slice()));
                    assert_eq!(name.as_deref(), Some("example.com"));
                }
            }
        }
    }
    let options = OutboundTLSOptions {
        max_version: "1.2".to_string(),
        fragment: Fragment {
            record: true,
            ..Default::default()
        },
        ..client_options("example.com")
    };
    exchange(&Client::new(&options, "", &store(None)).unwrap(), &server)
        .await
        .unwrap();
}

#[tokio::test]
async fn fragmentation_delay_is_covered_by_handshake_timeout() {
    let server = Server::new(&server_options()).unwrap();
    for fingerprint in [None, Some("randomized")] {
        let options = OutboundTLSOptions {
            fragment: Fragment {
                packet: true,
                fallback_delay: ours_codec::types::Duration::from_secs(2),
                ..Default::default()
            },
            handshake_timeout: ours_codec::types::Duration(10_000_000),
            utls: fingerprint.map(|name| OutboundUTLSOptions {
                fingerprint: name.to_string(),
            }),
            ..client_options("example.com")
        };
        let client = Client::new(&options, "", &store(None)).unwrap();
        let error = exchange(&client, &server).await.unwrap_err();
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::TimedOut,
            "{fingerprint:?}: {error}"
        );
    }
}

#[test]
fn fragment_options_keep_explicit_rejections() {
    use ours_tls_options::CurvePreference;
    let roots = store(None);
    for options in [
        OutboundTLSOptions {
            fragment: Fragment {
                fallback_delay: ours_codec::types::Duration(-1),
                ..Default::default()
            },
            ..client_options("example.com")
        },
        OutboundTLSOptions {
            curve_preferences: Listable(vec![CurvePreference::X25519, CurvePreference::P521]),
            ..client_options("example.com")
        },
        OutboundTLSOptions {
            spoof: Spoof {
                method: "tcp".to_string(),
                ..Default::default()
            },
            ..client_options("example.com")
        },
    ] {
        assert!(Client::new(&options, "", &roots).is_err());
    }
}

#[tokio::test]
async fn fragment_with_disabled_sni_preserves_identity_check() {
    let server = Server::new(&server_options()).unwrap();
    for fingerprint in [None, Some("randomized")] {
        let options = OutboundTLSOptions {
            fragment: Fragment {
                packet: true,
                record: true,
                ..Default::default()
            },
            disable_sni: true,
            utls: fingerprint.map(|name| OutboundUTLSOptions {
                fingerprint: name.to_string(),
            }),
            ..client_options("example.com")
        };
        let (alpn, name) = exchange(&Client::new(&options, "", &store(None)).unwrap(), &server)
            .await
            .unwrap();
        assert_eq!(name, None);
        let _ = alpn;
        let options = OutboundTLSOptions {
            server_name: "example.org".to_string(),
            ..options
        };
        assert!(
            exchange(&Client::new(&options, "", &store(None)).unwrap(), &server)
                .await
                .is_err()
        );
    }
}

/// QUIC clients take Go's hello, as quic-go's do, unless the options name curves or cipher
/// suites of their own, which rustls' hello shows.
#[test]
fn a_quic_client_takes_go_s_hello_unless_the_options_shape_it() {
    let client = Client::new(&client_options("example.com"), "", &store(None)).unwrap();
    let (config, sni, _) = client.quic_go(&["h3"]).unwrap().expect("Go's hello");
    assert!(sni);
    assert_eq!(config.alpn, [b"h3".to_vec()]);
    for options in [
        OutboundTLSOptions {
            cipher_suites: Listable(vec!["TLS_AES_128_GCM_SHA256".to_string()]),
            ..client_options("example.com")
        },
        OutboundTLSOptions {
            curve_preferences: Listable(vec![ours_tls_options::CurvePreference::X25519]),
            ..client_options("example.com")
        },
    ] {
        let client = Client::new(&options, "", &store(None)).unwrap();
        assert!(client.quic_go(&["h3"]).unwrap().is_none());
    }
}

/// Whether the server took the client's next connection as a resumed one.
async fn resumes(client: &Client, server: &Server) -> std::io::Result<bool> {
    let (near, far) = tokio::io::duplex(64 * 1024);
    let serving = async {
        let mut stream = server.accept(far).await?;
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await?;
        stream.write_all(&buf).await?;
        stream.flush().await?;
        let ours_mod_tls::ServerStream::Rustls(stream) = &stream else {
            panic!("a REALITY server");
        };
        Ok::<_, std::io::Error>(stream.get_ref().1.handshake_kind())
    };
    let connecting = async {
        let mut stream = client.connect(near).await?;
        stream.write_all(b"hello").await?;
        stream.flush().await?;
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await?;
        Ok::<_, std::io::Error>(())
    };
    let (served, connected) = tokio::join!(serving, connecting);
    connected?;
    Ok(served? == Some(rustls::HandshakeKind::Resumed))
}

/// As a browser, the client resumes with a ticket the server gave, a ticket once.
#[tokio::test]
async fn utls_resumes_with_the_server_s_ticket() {
    let mut options = server_options();
    options.alpn = Listable(vec!["h2".to_string()]);
    let server = Server::new(&options).unwrap();
    for fingerprint in FINGERPRINTS {
        let options = utls_options(fingerprint, "example.com");
        let client = Client::new(&options, "", &store(None)).unwrap();
        let mut kinds = Vec::new();
        for _ in 0..4 {
            kinds.push(
                resumes(&client, &server)
                    .await
                    .unwrap_or_else(|error| panic!("{fingerprint}: {error}")),
            );
        }
        // uTLS's Firefox, which `random` may be, offers no psk_key_exchange_modes, so no server
        // resumes it.
        let resumed =
            !ours_mod_tls::browser(&options).is_some_and(|agent| agent.contains("Firefox"));
        assert_eq!(kinds, [false, resumed, resumed, resumed], "{fingerprint}");
    }
    let mut retrying = server_options();
    retrying.curve_preferences = Listable(vec![ours_tls_options::CurvePreference::P384]);
    let server = Server::new(&retrying).unwrap();
    let client = Client::new(&utls_options("chrome", "example.com"), "", &store(None)).unwrap();
    assert!(!resumes(&client, &server).await.unwrap());
    assert!(
        resumes(&client, &server).await.unwrap(),
        "resumed after a HelloRetryRequest"
    );
}
