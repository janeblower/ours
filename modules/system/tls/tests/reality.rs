//! REALITY over TCP on loopback: a REALITY server in front of a TLS site, its clients, and
//! clients that are not its own.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ours_clock::{Clock, ClockOffset};
use ours_codec::types::Listable;
use ours_config::options::ServerOptions;
use ours_mod_tls::CertificateOptions;
use ours_mod_tls::{Certificates, Client, Server};
use ours_tls_options::{
    InboundRealityHandshakeOptions, InboundRealityOptions, InboundTLSOptions,
    OutboundRealityOptions, OutboundTLSOptions, OutboundUTLSOptions,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use x25519_dalek::{PublicKey, StaticSecret};

fn text(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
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

/// An echo server behind `server`; counts the connections it handed over.
async fn serve(server: Arc<Server>) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    ours_api::task::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let server = Arc::clone(&server);
            let counter = Arc::clone(&counter);
            ours_api::task::spawn(async move {
                let Ok(mut stream) = server.accept(tcp).await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                while let Ok(read) = stream.read(&mut buf).await {
                    if read == 0
                        || stream.write_all(&buf[..read]).await.is_err()
                        || stream.flush().await.is_err()
                    {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    (address, accepted)
}

/// A site whose certificate record is as long as a real chain's: uncompressed, ten
/// certificates.
async fn long_chain_site() -> (SocketAddr, Arc<AtomicUsize>) {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let mut chain = vec![CertificateDer::from_pem_slice(text("server.pem").as_bytes()).unwrap()];
    chain.extend(std::iter::repeat_n(
        CertificateDer::from_pem_slice(text("ca.pem").as_bytes()).unwrap(),
        9,
    ));
    let key = PrivateKeyDer::from_pem_slice(text("server.key").as_bytes()).unwrap();
    let mut config =
        rustls::ServerConfig::builder_with_provider(Arc::new(ours_tls13::ring_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
    config.cert_compressors.clear();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    ours_api::task::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (acceptor, counter) = (acceptor.clone(), Arc::clone(&counter));
            ours_api::task::spawn(async move {
                if acceptor.accept(tcp).await.is_ok() {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    (address, accepted)
}

struct Setup {
    reality: SocketAddr,
    site_connections: Arc<AtomicUsize>,
    public_key: String,
}

async fn setup() -> Setup {
    setup_with((false, false)).await
}

async fn setup_with(kernel: (bool, bool)) -> Setup {
    setup_full(kernel, "", 0, Clock::default()).await
}

/// With `mldsa65_seed`: the site then sends a chain long enough for the signed certificate, as
/// real sites do. The server's time is that of `clock`, and a client's may be `max_apart` seconds
/// from it, any if 0.
async fn setup_full(
    kernel: (bool, bool),
    mldsa65_seed: &str,
    max_apart: i64,
    clock: Clock,
) -> Setup {
    let (site_address, site_connections) = if mldsa65_seed.is_empty() {
        let site = Server::new(&InboundTLSOptions {
            certificate: Listable(vec![text("server.pem")]),
            key: Listable(vec![text("server.key")]),
            ..Default::default()
        })
        .unwrap();
        serve(site).await
    } else {
        long_chain_site().await
    };
    let private = StaticSecret::random_from_rng(&mut rand_core::UnwrapErr(getrandom::SysRng));
    let public_key = base64_url(PublicKey::from(&private).as_bytes());
    let options = InboundTLSOptions {
        server_name: "example.com".to_string(),
        reality: Some(InboundRealityOptions {
            handshake: InboundRealityHandshakeOptions {
                server: ServerOptions {
                    server: site_address.ip().to_string(),
                    server_port: site_address.port(),
                },
                ..Default::default()
            },
            private_key: base64_url(&private.to_bytes()),
            short_id: Listable(vec!["0123".to_string(), String::new()]),
            max_time_difference: ours_codec::types::Duration::from_secs(max_apart),
            mldsa65_seed: mldsa65_seed.to_string(),
        }),
        ktls: ours_tls_options::Ktls {
            tx: kernel.0,
            rx: kernel.1,
        },
        ..Default::default()
    };
    let (reality, _) = serve(Server::timed(&options, clock, None).unwrap()).await;
    Setup {
        reality,
        site_connections,
        public_key,
    }
}

fn client(fingerprint: &str, public_key: &str, short_id: &str) -> Client {
    kernel_client(fingerprint, public_key, short_id, (false, false))
}

fn kernel_client(
    fingerprint: &str,
    public_key: &str,
    short_id: &str,
    kernel: (bool, bool),
) -> Client {
    fragmented_client(fingerprint, public_key, short_id, kernel, (false, false))
}

fn fragmented_client(
    fingerprint: &str,
    public_key: &str,
    short_id: &str,
    kernel: (bool, bool),
    fragment: (bool, bool),
) -> Client {
    Client::new(
        &client_options(fingerprint, public_key, short_id, kernel, fragment),
        "",
        &store(),
    )
    .unwrap()
}

fn store() -> Arc<Certificates> {
    let store = CertificateOptions {
        store: "none".to_string(),
        certificate: Listable(vec![text("ca.pem")]),
        ..Default::default()
    };
    Certificates::new(Some(&store)).unwrap()
}

fn client_options(
    fingerprint: &str,
    public_key: &str,
    short_id: &str,
    kernel: (bool, bool),
    fragment: (bool, bool),
) -> OutboundTLSOptions {
    OutboundTLSOptions {
        fragment: ours_tls_options::Fragment {
            packet: fragment.0,
            record: fragment.1,
            fallback_delay: ours_codec::types::Duration(1_000_000),
        },
        ktls: ours_tls_options::Ktls {
            tx: kernel.0,
            rx: kernel.1,
        },
        server_name: "example.com".to_string(),
        utls: Some(OutboundUTLSOptions {
            fingerprint: fingerprint.to_string(),
        }),
        reality: Some(OutboundRealityOptions {
            public_key: public_key.to_string(),
            short_id: short_id.to_string(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn signed_client(public_key: &str, mldsa65_verify: &str) -> Client {
    let mut options = client_options("chrome", public_key, "0123", (false, false), (false, false));
    options.reality.as_mut().unwrap().mldsa65_verify = mldsa65_verify.to_string();
    Client::new(&options, "", &store()).unwrap()
}

#[tokio::test]
async fn an_mldsa65_signed_handshake_is_checked_by_clients_that_know_the_key() {
    let verify = base64_url(&ours_tls13::keypair::mldsa65_public_key(&[0xe8; 32]));
    let seed = base64_url(&[0xe8; 32]);
    let signing = setup_full((false, false), &seed, 0, Clock::default()).await;
    for fingerprint in ["chrome", "firefox", "safari"] {
        let mut options = client_options(
            fingerprint,
            &signing.public_key,
            "0123",
            (false, false),
            (false, false),
        );
        options.reality.as_mut().unwrap().mldsa65_verify = verify.clone();
        let tcp = TcpStream::connect(signing.reality).await.unwrap();
        let mut stream = Client::new(&options, "", &store())
            .unwrap()
            .connect(tcp)
            .await
            .unwrap_or_else(|error| panic!("{fingerprint}: {error}"));
        echo(&mut stream, b"signed").await;
    }
    let tcp = TcpStream::connect(signing.reality).await.unwrap();
    let mut stream = signed_client(&signing.public_key, "")
        .connect(tcp)
        .await
        .expect("the HMAC alone without mldsa65_verify");
    echo(&mut stream, b"unsigned").await;

    let other = base64_url(&ours_tls13::keypair::mldsa65_public_key(&[1; 32]));
    let tcp = TcpStream::connect(signing.reality).await.unwrap();
    let error = signed_client(&signing.public_key, &other)
        .connect(tcp)
        .await
        .err()
        .expect("another key's signature");
    assert!(error.to_string().contains("TLS handshake"), "{error}");

    let unsigned = setup().await;
    let tcp = TcpStream::connect(unsigned.reality).await.unwrap();
    let error = signed_client(&unsigned.public_key, &verify)
        .connect(tcp)
        .await
        .err()
        .expect("a server that does not sign");
    assert!(error.to_string().contains("TLS handshake"), "{error}");
    assert_eq!(signing.site_connections.load(Ordering::SeqCst), 0);
}

async fn echo<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    data: &[u8],
) {
    stream.write_all(data).await.unwrap();
    stream.flush().await.unwrap();
    let mut back = vec![0u8; data.len()];
    stream.read_exact(&mut back).await.unwrap();
    assert_eq!(back, data);
}

#[tokio::test]
async fn clients_of_the_server_get_through() {
    let setup = setup().await;
    for fingerprint in [
        "chrome",
        "firefox",
        "edge",
        "safari",
        "ios",
        "qq",
        "randomized",
    ] {
        for short_id in ["0123", ""] {
            let tcp = TcpStream::connect(setup.reality).await.unwrap();
            let mut stream = client(fingerprint, &setup.public_key, short_id)
                .connect(tcp)
                .await
                .unwrap_or_else(|error| panic!("{fingerprint} {short_id:?}: {error}"));
            echo(&mut stream, b"through REALITY").await;
            let large: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
            echo(&mut stream, &large).await;
        }
    }
    assert_eq!(
        setup.site_connections.load(Ordering::SeqCst),
        0,
        "the site completes no handshake for them"
    );
}

#[tokio::test]
#[cfg(feature = "unstable-ktls")]
async fn kernel_carries_reality_on_both_sides() {
    let setup = setup_with((true, true)).await;
    for kernel in [(true, true), (true, false), (false, true)] {
        let tcp = TcpStream::connect(setup.reality).await.unwrap();
        let mut stream = kernel_client("chrome", &setup.public_key, "0123", kernel)
            .connect(tcp)
            .await
            .unwrap();
        assert_eq!(stream.kernel(), kernel);
        let large: Vec<u8> = (0..1_000_000u32).map(|i| (i % 253) as u8).collect();
        echo(&mut stream, &large).await;
    }
    // A stranger still reaches the site through a server that would use the kernel.
    let tcp = TcpStream::connect(setup.reality).await.unwrap();
    let error = client("chrome", &setup.public_key, "4567")
        .connect(tcp)
        .await
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .starts_with("REALITY: the server did not authenticate: public_key or short_id"),
        "{error}"
    );
}

#[tokio::test]
async fn strangers_reach_the_site() {
    let setup = setup().await;
    let tcp = TcpStream::connect(setup.reality).await.unwrap();
    let error = client("chrome", &setup.public_key, "4567")
        .connect(tcp)
        .await
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .starts_with("REALITY: the server did not authenticate: public_key or short_id"),
        "{error}"
    );

    let other_key = base64_url(
        PublicKey::from(&StaticSecret::random_from_rng(&mut rand_core::UnwrapErr(
            getrandom::SysRng,
        )))
        .as_bytes(),
    );
    let tcp = TcpStream::connect(setup.reality).await.unwrap();
    let error = client("firefox", &other_key, "0123")
        .connect(tcp)
        .await
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .starts_with("REALITY: the server did not authenticate: public_key or short_id"),
        "{error}"
    );

    // A plain TLS client sees the site itself, certificate and all.
    let options = OutboundTLSOptions {
        server_name: "example.com".to_string(),
        certificate: Listable(vec![text("ca.pem")]),
        ..Default::default()
    };
    let plain = Client::new(&options, "", &Certificates::new(None).unwrap()).unwrap();
    let mut stream = plain
        .connect(TcpStream::connect(setup.reality).await.unwrap())
        .await
        .unwrap();
    echo(&mut stream, b"to the site").await;
    assert!(setup.site_connections.load(Ordering::SeqCst) >= 1);
}

/// A hello sent again later, as whoever recorded one would, is a stranger's: `max_time_difference`
/// lets in only clients whose time is near the server's, on either side of it.
#[tokio::test]
async fn a_hello_of_another_time_reaches_the_site() {
    const HOUR: i64 = 3600;
    for (max_apart, ahead, let_in) in [
        (60, 0, true),
        (60, HOUR, false),
        (60, -HOUR, false),
        (2 * HOUR, HOUR, true),
        (0, HOUR, true),
    ] {
        let clock = Clock::default();
        clock.set_offset(ClockOffset::from_nanos(i128::from(ahead) * 1_000_000_000));
        let setup = setup_full((false, false), "", max_apart, clock).await;
        let tcp = TcpStream::connect(setup.reality).await.unwrap();
        let connected = client("chrome", &setup.public_key, "0123")
            .connect(tcp)
            .await;
        let case = format!("{ahead} s apart, {max_apart} s allowed");
        match connected {
            Ok(mut stream) => {
                assert!(let_in, "{case}: let in");
                echo(&mut stream, b"through REALITY").await;
            }
            Err(error) => assert!(
                !let_in && error.to_string().contains("max_time_difference"),
                "{case}: {error}"
            ),
        }
    }
}

#[test]
fn options_follow_sing_box() {
    let store = Certificates::new(None).unwrap();
    let reality = |public_key: &str, short_id: &str| OutboundTLSOptions {
        server_name: "example.com".to_string(),
        utls: Some(OutboundUTLSOptions {
            fingerprint: String::new(),
        }),
        reality: Some(OutboundRealityOptions {
            public_key: public_key.to_string(),
            short_id: short_id.to_string(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let key = base64_url(&[1; 32]);
    let error = |options: &OutboundTLSOptions| Client::new(options, "", &store).err().unwrap();
    assert_eq!(
        error(&OutboundTLSOptions {
            utls: None,
            ..reality(&key, "")
        }),
        "reality needs `utls`, as `utls: {fingerprint: chrome}`"
    );
    assert_eq!(error(&reality("AAAA", "")), "invalid public_key");
    assert_eq!(error(&reality(&key, "012")), "decode short_id: invalid hex");
    assert_eq!(
        error(&reality(&key, "001122334455667788")),
        "invalid short_id"
    );
    assert_eq!(
        error(&OutboundTLSOptions {
            disable_sni: true,
            ..reality(&key, "")
        }),
        "disable_sni is unsupported in reality"
    );
    let mut verify = reality(&key, "");
    verify.reality.as_mut().unwrap().mldsa65_verify = key.clone();
    assert!(
        error(&verify).starts_with("invalid mldsa65_verify"),
        "{}",
        error(&verify)
    );
    verify.reality.as_mut().unwrap().mldsa65_verify = "!".to_string();
    assert_eq!(error(&verify), "decode mldsa65_verify: illegal base64 data");

    let server = |change: &dyn Fn(&mut InboundTLSOptions)| {
        let mut options = InboundTLSOptions {
            reality: Some(InboundRealityOptions {
                private_key: key.clone(),
                ..Default::default()
            }),
            ..Default::default()
        };
        change(&mut options);
        Server::new(&options).err()
    };
    assert_eq!(server(&|_| {}), None);
    assert_eq!(
        server(&|options| options.key_path = "key.pem".to_string()).unwrap(),
        "key is unavailable in reality"
    );
    assert_eq!(
        server(&|options| options.reality.as_mut().unwrap().private_key = "AAAA".to_string())
            .unwrap(),
        "invalid private key"
    );
    assert_eq!(
        server(&|options| options.reality.as_mut().unwrap().short_id =
            Listable(vec!["zz".to_string()]))
        .unwrap(),
        "decode short_id[0]: zz"
    );
    assert_eq!(
        server(&|options| options.reality.as_mut().unwrap().mldsa65_seed = key.clone()).unwrap(),
        "mldsa65_seed and private_key can not be the same value"
    );
    assert_eq!(
        server(&|options| options.reality.as_mut().unwrap().mldsa65_seed = "AAAA".to_string())
            .unwrap(),
        "invalid mldsa65_seed: expected 32 bytes"
    );
    assert_eq!(
        server(&|options| options.reality.as_mut().unwrap().mldsa65_seed = base64_url(&[2; 32])),
        None
    );
}

/// Against a REALITY server elsewhere, serving `example.com` with short ID `0123`:
/// `OURS_REALITY_SERVER=127.0.0.1:8444 OURS_REALITY_PUBLIC_KEY=... cargo test -- --ignored interop_client`.
/// Xray requires hybrid shares: set `OURS_REALITY_FINGERPRINTS=chrome,firefox,randomized`; for a
/// dokodemo-door echo endpoint disable its raw freedom splice (`xray.buf.splice=disable`).
/// `OURS_REALITY_MLDSA65_VERIFY` is the server's `mldsa65Verify`.
#[tokio::test]
#[ignore = "requires an external REALITY server configured through OURS_REALITY_SERVER"]
async fn interop_client() {
    let address = std::env::var("OURS_REALITY_SERVER").expect("OURS_REALITY_SERVER");
    let public_key = std::env::var("OURS_REALITY_PUBLIC_KEY").expect("OURS_REALITY_PUBLIC_KEY");
    let fingerprints = std::env::var("OURS_REALITY_FINGERPRINTS")
        .unwrap_or_else(|_| "chrome,firefox,edge,safari,ios,qq,randomized".to_string());
    for flags in [(false, false), (true, false), (false, true), (true, true)] {
        for fingerprint in fingerprints.split(',') {
            let tcp = TcpStream::connect(&address).await.unwrap();
            let mut options =
                client_options(fingerprint, &public_key, "0123", (false, false), flags);
            options.reality.as_mut().unwrap().mldsa65_verify =
                std::env::var("OURS_REALITY_MLDSA65_VERIFY").unwrap_or_default();
            let mut stream = Client::new(&options, "", &store())
                .unwrap()
                .connect(tcp)
                .await
                .unwrap_or_else(|error| panic!("{fingerprint}/{flags:?}: {error}"));
            let large: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
            echo(&mut stream, &large).await;
        }
    }
}

/// A REALITY server for a client elsewhere, in front of the site at `OURS_REALITY_DEST`, with the
/// private key `OURS_REALITY_PRIVATE_KEY`, short ID `0123` and the ML-DSA-65 seed
/// `OURS_REALITY_MLDSA65_SEED` if set, until `OURS_REALITY_CONNECTIONS` clients got through.
#[tokio::test]
#[ignore = "requires an external REALITY client and settings such as OURS_REALITY_LISTEN"]
async fn interop_server() {
    let listen = std::env::var("OURS_REALITY_LISTEN").expect("OURS_REALITY_LISTEN");
    let dest: SocketAddr = std::env::var("OURS_REALITY_DEST")
        .expect("OURS_REALITY_DEST")
        .parse()
        .unwrap();
    let options = InboundTLSOptions {
        server_name: "example.com".to_string(),
        reality: Some(InboundRealityOptions {
            handshake: InboundRealityHandshakeOptions {
                server: ServerOptions {
                    server: dest.ip().to_string(),
                    server_port: dest.port(),
                },
                ..Default::default()
            },
            private_key: std::env::var("OURS_REALITY_PRIVATE_KEY")
                .expect("OURS_REALITY_PRIVATE_KEY"),
            short_id: Listable(vec!["0123".to_string()]),
            max_time_difference: Default::default(),
            mldsa65_seed: std::env::var("OURS_REALITY_MLDSA65_SEED").unwrap_or_default(),
        }),
        ..Default::default()
    };
    let wanted: usize =
        std::env::var("OURS_REALITY_CONNECTIONS").map_or(4, |count| count.parse().unwrap());
    let server = Server::new(&options).unwrap();
    let listener = TcpListener::bind(&listen).await.unwrap();
    let mut done = 0;
    while done < wanted {
        let (tcp, _) = listener.accept().await.unwrap();
        match server.accept(tcp).await {
            Ok(mut stream) => {
                ours_api::task::spawn(async move {
                    let mut buf = [0u8; 16384];
                    while let Ok(read) = stream.read(&mut buf).await {
                        if read == 0
                            || stream.write_all(&buf[..read]).await.is_err()
                            || stream.flush().await.is_err()
                        {
                            break;
                        }
                    }
                });
                done += 1;
            }
            Err(error) => eprintln!("server: {error}"),
        }
    }
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
}

#[tokio::test]
async fn fragmented_reality_hello_authenticates() {
    let setup = setup().await;
    for fingerprint in ["chrome", "randomized"] {
        for flags in [(true, false), (false, true), (true, true)] {
            let tcp = TcpStream::connect(setup.reality).await.unwrap();
            let mut stream = fragmented_client(
                fingerprint,
                &setup.public_key,
                "0123",
                (false, false),
                flags,
            )
            .connect(tcp)
            .await
            .unwrap_or_else(|error| panic!("{fingerprint}/{flags:?}: {error}"));
            echo(&mut stream, b"fragmented REALITY").await;
        }
    }
}
