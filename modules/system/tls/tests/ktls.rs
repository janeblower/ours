//! Kernel TLS on loopback TCP: either engine handing its keys to the kernel, on either side,
//! the connection spliced like a plain socket, a peer's KeyUpdate, record_size_limit, and the
//! warnings sing-box prints for an offload that costs more than it saves.

use std::path::Path;
use std::sync::Arc;

use ours_codec::types::Listable;
use ours_mod_tls::{Certificates, Client, Server};
use ours_tls_options::{
    Fragment, InboundTLSOptions, Ktls, OutboundTLSOptions, OutboundUTLSOptions,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn text(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(name),
    )
    .unwrap()
}

/// The `tls` module is loaded, or the kernel here has none and the tests that need it are
/// skipped rather than failed: `modprobe tls` needs root, which a test run may not have.
fn kernel() -> bool {
    ours_testkit::skip_unless("ktls", Path::new("/sys/module/tls").exists())
}

/// Whether the kernel re-keys a TLS 1.3 connection, which Linux 6.14 introduced;
/// `OURS_KERNEL_TLS_NO_REKEY` stands in for an older one.
fn rekey() -> bool {
    std::env::var_os("OURS_KERNEL_TLS_NO_REKEY").is_none() && ours_ktls_sys::supports_key_update()
}

fn server_options(kernel: (bool, bool)) -> InboundTLSOptions {
    InboundTLSOptions {
        certificate: Listable(vec![text("server.pem")]),
        key: Listable(vec![text("server.key")]),
        ktls: Ktls {
            tx: kernel.0,
            rx: kernel.1,
        },
        ..Default::default()
    }
}

fn client(utls: bool, kernel: (bool, bool)) -> Client {
    let options = OutboundTLSOptions {
        server_name: "example.com".to_string(),
        certificate: Listable(vec![text("ca.pem")]),
        utls: utls.then(|| OutboundUTLSOptions {
            fingerprint: "chrome".to_string(),
        }),
        ktls: Ktls {
            tx: kernel.0,
            rx: kernel.1,
        },
        ..Default::default()
    };
    Client::new(&options, "", &Certificates::new(None).unwrap()).unwrap()
}

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (accepted, connected) = tokio::join!(
        listener.accept(),
        TcpStream::connect(listener.local_addr().unwrap())
    );
    (accepted.unwrap().0, connected.unwrap())
}

fn data() -> Vec<u8> {
    (0..2 * 1024 * 1024u32)
        .map(|i| (i * 31 + i / 997) as u8)
        .collect()
}

/// The server sends a greeting at once, then echoes everything until the client is done, then
/// closes; the client checks it all, and that the close came with close_notify.
async fn exchange(client: &Client, server: &Server, expect: ((bool, bool), (bool, bool))) {
    let (far, near) = pair().await;
    let serving = async {
        let mut stream = server.accept(far).await.unwrap();
        assert_eq!(stream.kernel(), expect.1, "server");
        stream.write_all(b"greeting").await.unwrap();
        stream.flush().await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        stream.write_all(&received).await.unwrap();
        stream.shutdown().await.unwrap();
        received.len()
    };
    let connecting = async {
        let stream = client.connect(near).await.unwrap();
        assert_eq!(stream.kernel(), expect.0, "client");
        let (mut reader, mut writer) = tokio::io::split(stream);
        let writing = async {
            writer.write_all(&data()).await.unwrap();
            writer.shutdown().await.unwrap();
        };
        let reading = async {
            let mut received = Vec::new();
            reader.read_to_end(&mut received).await.unwrap();
            received
        };
        tokio::join!(writing, reading).1
    };
    let (served, received) = tokio::join!(serving, connecting);
    assert_eq!(served, data().len());
    assert!(
        received[..8] == *b"greeting" && received[8..] == data()[..],
        "echo differs"
    );
}

#[tokio::test]
async fn own_client_hands_both_directions_to_the_kernel() {
    if !kernel() {
        return;
    }
    let server = Server::new(&server_options((false, false))).unwrap();
    exchange(
        &client(true, (true, true)),
        &server,
        ((true, true), (false, false)),
    )
    .await;
    exchange(
        &client(true, (true, false)),
        &server,
        ((true, false), (false, false)),
    )
    .await;
    exchange(
        &client(true, (false, true)),
        &server,
        ((false, true), (false, false)),
    )
    .await;
}

#[tokio::test]
async fn rustls_hands_over_on_both_sides() {
    if !kernel() {
        return;
    }
    let server = Server::new(&server_options((true, true))).unwrap();
    exchange(
        &client(false, (true, true)),
        &server,
        ((true, true), (true, true)),
    )
    .await;
    exchange(
        &client(true, (true, true)),
        &server,
        ((true, true), (true, true)),
    )
    .await;
    let plain = Server::new(&server_options((false, true))).unwrap();
    exchange(
        &client(false, (false, false)),
        &plain,
        ((false, false), (false, true)),
    )
    .await;
}

/// A rustls connection on both sides, both handed to the kernel, with a plain socket on each
/// end spliced into it: the payload moves inside the kernel both ways.
#[tokio::test]
async fn splice_carries_a_rustls_connection_both_ways() {
    if !kernel() {
        return;
    }
    use ours_net_sys::splice::{Side, relay_sides_after};
    let server = Server::new(&server_options((true, true))).unwrap();
    let (far, near) = pair().await;
    let size = 4 * 1024 * 1024;
    let serving = ours_api::task::spawn(async move {
        let stream = server.accept(far).await.unwrap();
        assert_eq!(stream.kernel(), (true, true), "server");
        let mut tls = stream
            .into_kernel()
            .ok()
            .expect("the kernel handles the server's TLS both ways");
        // What rustls decrypted before the handover goes first, as a relay does it.
        let pending = tls.take_pending();
        let (mut user, inbound) = pair().await;
        // The plain end reads what the client sent and echoes it back.
        let echoing = async {
            let mut received = Vec::new();
            user.read_to_end(&mut received).await.unwrap();
            user.write_all(&received).await.unwrap();
            user.shutdown().await.unwrap();
            received.len()
        };
        let (mut a, mut b) = (Side::Tcp(&inbound), Side::Tls(tls.as_mut()));
        let relaying = relay_sides_after(&mut a, &mut b, Vec::new(), pending);
        let (echoed, total) = tokio::join!(echoing, relaying);
        (echoed, total.unwrap())
    });
    let stream = client(false, (true, true)).connect(near).await.unwrap();
    assert_eq!(stream.kernel(), (true, true), "client");
    let mut tls = stream
        .into_kernel()
        .ok()
        .expect("the kernel handles the client's TLS both ways");
    let pending = tls.take_pending();
    let (mut user, inbound) = pair().await;
    let (mut a, mut b) = (Side::Tcp(&inbound), Side::Tls(tls.as_mut()));
    let relaying = relay_sides_after(&mut a, &mut b, Vec::new(), pending);
    let request: Vec<u8> = (0..size as u32).map(|i| (i * 7 + i / 4093) as u8).collect();
    let writing = async {
        user.write_all(&request).await.unwrap();
        user.shutdown().await.unwrap();
        let mut received = Vec::new();
        user.read_to_end(&mut received).await.unwrap();
        received
    };
    let (received, client_total) = tokio::join!(writing, relaying);
    let client_total = client_total.unwrap();
    let (echoed, server_total) = serving.await.unwrap();
    assert_eq!(echoed, request.len());
    assert!(received == request, "the echo differs");
    assert!(
        client_total.0 >= size as u64 && server_total.0 >= size as u64,
        "both directions moved: {client_total:?} {server_total:?}"
    );
}

/// A KeyUpdate under load from the rustls server, while both directions are in the kernel: on
/// 6.14 and later the kernel takes the new keys, before it the connection fails with an error
/// that says why instead of breaking silently.
#[tokio::test]
async fn key_update_under_load() {
    if !kernel() {
        return;
    }
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(ours_tls13::ring_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![
                rustls::pki_types::pem::PemObject::from_pem_slice(text("server.pem").as_bytes())
                    .unwrap(),
            ],
            rustls::pki_types::pem::PemObject::from_pem_slice(text("server.key").as_bytes())
                .unwrap(),
        )
        .unwrap();
    let (far, near) = pair().await;
    let chunk: Vec<u8> = (0..64 * 1024u32).map(|i| (i * 13) as u8).collect();
    let total = 4 * 1024 * 1024;
    let serving = {
        let chunk = chunk.clone();
        ours_api::task::spawn(async move {
            let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(far)
                .await
                .unwrap();
            let mut sent = 0;
            let mut updates = 0;
            while sent < total {
                stream.write_all(&chunk).await.unwrap();
                sent += chunk.len();
                if sent >= total / 2 && updates == 0 {
                    stream.get_mut().1.refresh_traffic_keys().unwrap();
                    updates += 1;
                }
            }
            stream.flush().await.unwrap();
            // The client answers the update and closes; the echo comes back.
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            stream.shutdown().await.unwrap();
            (sent, received.len())
        })
    };
    let stream = client(false, (true, true)).connect(near).await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let read = async {
        let mut received = 0;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(read) => received += read,
                Err(error) => return Err(error),
            }
        }
        Ok::<_, std::io::Error>(received)
    };
    let write = async {
        if rekey() {
            writer.write_all(&chunk).await.unwrap();
            writer.shutdown().await.unwrap();
            Ok::<_, std::io::Error>(())
        } else {
            // The first read that finds the peer's KeyUpdate fails, since the kernel's keys
            // cannot move before 6.14.
            Err(std::io::Error::other("not reached"))
        }
    };
    if rekey() {
        let (received, _) = tokio::join!(read, write);
        assert_eq!(received.unwrap(), total);
        let (sent, echoed) = serving.await.unwrap();
        assert_eq!(sent, total);
        assert_eq!(echoed, chunk.len());
    } else {
        let error = read.await.unwrap_err();
        assert!(error.to_string().contains("Linux 6.14"), "{error}");
    }
}

/// Counts what is read through it.
struct Tap {
    inner: TcpStream,
    read: Arc<std::sync::atomic::AtomicUsize>,
}

impl tokio::io::AsyncRead for Tap {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        let read = buf.filled().len() - before;
        self.read
            .fetch_add(read, std::sync::atomic::Ordering::SeqCst);
        polled
    }
}

impl tokio::io::AsyncWrite for Tap {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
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

/// A connection that only receives, with the kernel reading for it, answers a KeyUpdate the
/// peer asked to be answered.
#[tokio::test]
async fn a_receiving_kernel_connection_answers_a_key_update() {
    if !kernel() || !rekey() {
        return;
    }
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(ours_tls13::ring_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![
                rustls::pki_types::pem::PemObject::from_pem_slice(text("server.pem").as_bytes())
                    .unwrap(),
            ],
            rustls::pki_types::pem::PemObject::from_pem_slice(text("server.key").as_bytes())
                .unwrap(),
        )
        .unwrap();
    let (far, near) = pair().await;
    let read = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let tap = Tap {
        inner: far,
        read: Arc::clone(&read),
    };
    let serving = ours_api::task::spawn(async move {
        let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(config))
            .accept(tap)
            .await
            .unwrap();
        stream.write_all(b"before").await.unwrap();
        stream.flush().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let handshake = read.load(std::sync::atomic::Ordering::SeqCst);
        stream.get_mut().1.refresh_traffic_keys().unwrap();
        stream.write_all(b"after").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 16];
        let _ =
            tokio::time::timeout(std::time::Duration::from_secs(1), stream.read(&mut buf)).await;
        read.load(std::sync::atomic::Ordering::SeqCst) - handshake
    });
    let mut stream = client(false, (false, true)).connect(near).await.unwrap();
    let mut got = [0u8; 11];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"beforeafter");
    let answered = serving.await.unwrap();
    assert!(answered > 0, "the client sent nothing after the KeyUpdate");
    drop(stream);
}

/// A peer's KeyUpdate on a kernel that cannot re-key: the connection fails with an error
/// naming Linux 6.14, rather than going on under keys the peer has left behind. Run with
/// `OURS_KERNEL_TLS_NO_REKEY=1`, which stands in for an older kernel.
#[tokio::test]
async fn an_older_kernel_refuses_a_key_update() {
    if !kernel() || !std::env::var_os("OURS_KERNEL_TLS_NO_REKEY").is_some() {
        return;
    }
    let client = client(false, (true, true));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(ours_tls13::ring_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![
                rustls::pki_types::pem::PemObject::from_pem_slice(text("server.pem").as_bytes())
                    .unwrap(),
            ],
            rustls::pki_types::pem::PemObject::from_pem_slice(text("server.key").as_bytes())
                .unwrap(),
        )
        .unwrap();
    let (far, near) = pair().await;
    let serving = async {
        let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(config))
            .accept(far)
            .await
            .unwrap();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        stream.get_mut().1.refresh_traffic_keys().unwrap();
        stream.write_all(b"after").await.unwrap();
        stream.flush().await.unwrap();
        let _ = stream.read(&mut buf).await;
    };
    let connecting = async {
        let mut stream = client.connect(near).await.unwrap();
        stream.write_all(b"first").await.unwrap();
        let mut buf = [0u8; 5];
        let error = stream.read_exact(&mut buf).await.unwrap_err();
        assert!(error.to_string().contains("Linux 6.14"), "{error}");
    };
    let ((), ()) = tokio::join!(serving, connecting);
}

#[tokio::test]
async fn kernel_needs_tcp() {
    let client = client(true, (true, true));
    let (near, _far) = tokio::io::duplex(1024);
    let error = client.connect(near).await.err().unwrap();
    assert_eq!(
        error.to_string(),
        "initialize kernel TLS: needs a plain TCP connection"
    );
}

thread_local! {
    /// The warnings of the call this thread is collecting, if it is.
    static COLLECTED: std::cell::RefCell<Option<Vec<String>>> = const { std::cell::RefCell::new(None) };
}

/// Collects the warnings a call prints, which sing-box prints for a kTLS offload that costs
/// more than it saves.
struct Captured;

impl tracing::Subscriber for Captured {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() == tracing::Level::WARN
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, _: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push_str(&format!("{value:?}"));
            }
        }
        let mut message = Message(String::new());
        event.record(&mut message);
        COLLECTED.with_borrow_mut(|collected| {
            collected
                .iter_mut()
                .for_each(|messages| messages.push(message.0.clone()))
        });
    }
}

fn warnings(run: impl FnOnce()) -> Vec<String> {
    // The subscriber is the process's, not this thread's: a call site first reached by another
    // test's thread caches whether anyone listens by that thread's subscriber, and with a scoped
    // one here that is nobody, for this thread too.
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        tracing::subscriber::set_global_default(Captured)
            .expect("no other subscriber in this binary")
    });
    COLLECTED.set(Some(Vec::new()));
    run();
    let collected = COLLECTED.take().unwrap_or_default();
    // Every kTLS option warns that kTLS is unstable; the rest is what sing-box warns about.
    collected
        .into_iter()
        .filter(|message| !message.starts_with("kTLS is unstable"))
        .collect()
}

/// Any kTLS direction asked for warns once that kTLS is unstable; none, nothing.
#[test]
fn ktls_is_announced_unstable() {
    let store = Certificates::new(None).unwrap();
    let all = |run: &dyn Fn()| {
        static INSTALLED: std::sync::Once = std::sync::Once::new();
        INSTALLED.call_once(|| {
            let _ = warnings(|| {});
        });
        COLLECTED.set(Some(Vec::new()));
        run();
        COLLECTED.take().unwrap_or_default()
    };
    let outbound = |kernel_tx: bool| OutboundTLSOptions {
        server_name: "example.com".to_string(),
        certificate: Listable(vec![text("ca.pem")]),
        ktls: Ktls {
            tx: kernel_tx,
            ..Default::default()
        },
        ..Default::default()
    };
    let unstable = |messages: Vec<String>| {
        messages
            .iter()
            .filter(|message| message.starts_with("kTLS is unstable"))
            .count()
    };
    assert_eq!(
        unstable(all(&|| {
            Client::new(&outbound(true), "", &store).unwrap();
        })),
        1
    );
    assert_eq!(
        unstable(all(&|| {
            Client::new(&outbound(false), "", &store).unwrap();
        })),
        0
    );
}

/// sing-box warns for kTLS TX when the protocol makes it a loss, and for RX always; the same
/// cases here, and nothing when the offload helps.
#[test]
fn ktls_warnings_follow_sing_box() {
    let store = Certificates::new(None).unwrap();
    let outbound = |kernel_tx: bool, kernel_rx: bool| OutboundTLSOptions {
        server_name: "example.com".to_string(),
        certificate: Listable(vec![text("ca.pem")]),
        ktls: Ktls {
            tx: kernel_tx,
            rx: kernel_rx,
        },
        ..Default::default()
    };
    // A client a protocol splices whole says kTLS TX helps, so only RX is warned about.
    let messages = warnings(|| {
        Client::new(&outbound(true, true), "", &store).unwrap();
    });
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert!(
        messages[0].contains("kTLS RX will definitely reduce performance"),
        "{messages:?}"
    );

    // The HTTP client is not one such protocol, as in sing-box.
    let messages = warnings(|| {
        Client::http(&outbound(true, true), &store).unwrap();
    });
    assert_eq!(messages.len(), 2, "{messages:?}");
    assert!(
        messages[0].contains("kTLS TX in current scenarios"),
        "{messages:?}"
    );
    assert!(
        messages[1].contains("kTLS RX will definitely reduce performance"),
        "{messages:?}"
    );

    let messages = warnings(|| {
        Client::http(&outbound(true, false), &store).unwrap();
    });
    assert!(
        messages.len() == 1 && messages[0].contains("kTLS TX"),
        "{messages:?}"
    );

    let messages = warnings(|| {
        Client::new(&outbound(true, false), "", &store).unwrap();
    });
    assert!(messages.is_empty(), "{messages:?}");

    let inbound = |kernel_tx: bool, kernel_rx: bool| InboundTLSOptions {
        certificate: Listable(vec![text("server.pem")]),
        key: Listable(vec![text("server.key")]),
        ktls: Ktls {
            tx: kernel_tx,
            rx: kernel_rx,
        },
        ..Default::default()
    };
    let messages = warnings(|| {
        Server::with_compatibility(&inbound(true, true), false).unwrap();
    });
    assert_eq!(messages.len(), 2, "{messages:?}");
    assert!(
        messages[0].contains("kTLS TX in current scenarios"),
        "{messages:?}"
    );
    assert!(messages[1].contains("kTLS RX"), "{messages:?}");
    let messages = warnings(|| {
        Server::with_compatibility(&inbound(true, true), true).unwrap();
    });
    assert_eq!(messages.len(), 1, "RX is always a loss: {messages:?}");
    assert!(messages[0].contains("kTLS RX"), "{messages:?}");
    let messages = warnings(|| {
        Server::with_compatibility(&inbound(true, false), true).unwrap();
    });
    assert!(messages.is_empty(), "{messages:?}");
}

/// A client that puts ChaCha20 first gets it, as Go picks one; a preset's own order is what the
/// fingerprint says, so the client keeps sending AES-128-GCM first.
#[tokio::test]
async fn a_client_that_puts_chacha20_first_gets_it() {
    let server = Server::new(&server_options((false, false))).unwrap();
    let (far, near) = pair().await;
    let serving = async {
        let mut stream = server.accept(far).await.unwrap();
        let suite = stream.cipher_suite();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        stream.write_all(&buf).await.unwrap();
        stream.flush().await.unwrap();
        suite
    };
    let connecting = async {
        let mut stream = client(true, (false, false)).connect(near).await.unwrap();
        let suite = stream.cipher_suite();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        suite
    };
    let (from_server, from_client) = tokio::join!(serving, connecting);
    assert_eq!(
        from_client,
        Some(0x1301),
        "the Chrome preset puts AES-128-GCM first"
    );
    assert_eq!(from_server, from_client);

    // A client whose fingerprints leave only ChaCha20 gets it: the server does not overrule
    // the client's order.
    let config = rustls::ClientConfig::builder_with_provider(Arc::new({
        let mut provider = ours_tls13::ring_provider();
        provider.cipher_suites =
            vec![rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256];
        provider
    }))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates({
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(
            rustls::pki_types::pem::PemObject::pem_slice_iter(text("ca.pem").as_bytes())
                .map(Result::unwrap),
        );
        roots
    })
    .with_no_client_auth();
    let (far, near) = pair().await;
    let serving = async {
        let mut stream = server.accept(far).await.unwrap();
        let suite = stream.cipher_suite();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        stream.write_all(&buf).await.unwrap();
        stream.flush().await.unwrap();
        suite
    };
    let connecting = async {
        let name = rustls::pki_types::ServerName::try_from("example.com").unwrap();
        let mut stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, near)
            .await
            .unwrap();
        let suite = stream
            .get_ref()
            .1
            .negotiated_cipher_suite()
            .map(|suite| u16::from(suite.suite()));
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        suite
    };
    let (from_server, from_client) = tokio::join!(serving, connecting);
    assert_eq!(from_client, Some(0x1303));
    assert_eq!(
        from_server, from_client,
        "the server took the client's first choice"
    );
}

/// Reads a ClientHello off a socket, which the client sends before anything the server must
/// answer.
async fn read_hello(tcp: &mut TcpStream) -> Vec<u8> {
    let mut hello = Vec::new();
    // The hello may come in several records; the message header says how long it is.
    loop {
        let mut header = [0u8; 5];
        tcp.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 22, "a handshake record");
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let start = hello.len();
        hello.resize(start + length, 0);
        tcp.read_exact(&mut hello[start..]).await.unwrap();
        if hello.len() >= 4 {
            let total = 4
                + ((usize::from(hello[1]) << 16)
                    | (usize::from(hello[2]) << 8)
                    | usize::from(hello[3]));
            if hello.len() >= total {
                hello.truncate(total);
                return hello;
            }
        }
    }
}

/// The hello that leaves the socket is uTLS's for every preset, with kTLS or without: what the
/// handshake adds to the preset's hello, such as a record_size_limit for kTLS, would set it apart.
#[tokio::test]
async fn a_utls_client_sends_the_hello_of_utls() {
    let mut seen = std::collections::HashSet::new();
    for (name, expected) in ours_tls13::fixtures::utls_hellos() {
        // `chrome_131` is reached only through `randomized`, which picks it or `chrome` per process.
        if !seen.insert(name) || name == "chrome_131" {
            continue;
        }
        for kernel in [(false, false), (true, false), (false, true), (true, true)] {
            let options = OutboundTLSOptions {
                server_name: "example.com".to_string(),
                certificate: Listable(vec![text("ca.pem")]),
                utls: Some(OutboundUTLSOptions {
                    fingerprint: name.to_string(),
                }),
                ktls: Ktls {
                    tx: kernel.0,
                    rx: kernel.1,
                },
                ..Default::default()
            };
            let client = Client::new(&options, "", &Certificates::new(None).unwrap()).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (accepted, connected) =
                tokio::join!(listener.accept(), TcpStream::connect(address));
            let (mut accepted, connected) = (accepted.unwrap().0, connected.unwrap());
            // The hello is only written while the handshake future runs; the server never
            // answers, so it ends at the deadline.
            let connecting = async {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    client.connect(connected),
                )
                .await;
            };
            let ((), hello) = tokio::join!(connecting, read_hello(&mut accepted));
            let case = format!("{name}, kernel (tx, rx) = {kernel:?}");
            ours_tls13::fixtures::assert_matches_utls(&case, name, &hello, &expected);
        }
    }
}

/// Kernel TX with a peer that sends no record_size_limit of its own: the default, 16384, is
/// what kernel TX writes anyway, so the connection goes through and the data round-trips.
/// (A peer that does set a smaller limit is refused; `only_a_peers_limit_stops_kernel_tx`
/// covers that decision.)
#[tokio::test]
async fn kernel_tx_at_the_default_record_size_limit() {
    if !kernel() {
        return;
    }
    let options = OutboundTLSOptions {
        server_name: "example.com".to_string(),
        certificate: Listable(vec![text("ca.pem")]),
        ktls: Ktls { tx: true, rx: true },
        ..Default::default()
    };
    let client = Client::new(&options, "", &Certificates::new(None).unwrap()).unwrap();
    let server = Server::new(&server_options((false, false))).unwrap();
    let (far, near) = pair().await;
    let serving = async {
        let mut stream = server.accept(far).await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        stream.write_all(&received).await.unwrap();
        stream.shutdown().await.unwrap();
        received.len()
    };
    let connecting = async {
        let mut stream = client.connect(near).await.unwrap();
        assert_eq!(stream.kernel(), (true, true));
        let text: Vec<u8> = (0..512 * 1024u32).map(|i| (i % 251) as u8).collect();
        stream.write_all(&text).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, text);
    };
    let (served, ()) = tokio::join!(serving, connecting);
    assert_eq!(served, 512 * 1024);
}

#[tokio::test]
async fn fragmentation_keeps_tcp_handover_and_kernel_directions() {
    if !kernel() {
        return;
    }
    let server = Server::new(&server_options((false, false))).unwrap();
    for fingerprint in [None, Some("chrome")] {
        for flags in [(true, false), (false, true), (true, true)] {
            let options = OutboundTLSOptions {
                fragment: Fragment {
                    packet: flags.0,
                    record: flags.1,
                    fallback_delay: ours_codec::types::Duration(1_000_000),
                },
                server_name: "example.com".to_string(),
                certificate: Listable(vec![text("ca.pem")]),
                utls: fingerprint.map(|name| OutboundUTLSOptions {
                    fingerprint: name.to_string(),
                }),
                ktls: Ktls { tx: true, rx: true },
                ..Default::default()
            };
            let client = Client::new(&options, "", &Certificates::new(None).unwrap()).unwrap();
            exchange(&client, &server, ((true, true), (false, false))).await;
            // connect_tcp is also used by protocols that reach under TLS (e.g. Vision).
            let (far, near) = pair().await;
            near.set_nodelay(false).unwrap();
            let serving = async {
                let mut stream = server.accept(far).await.unwrap();
                let mut received = [0; 5];
                stream.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, b"hello");
            };
            let connecting = async {
                let ours_mod_tls::TcpTls::Own(mut stream) =
                    client.connect_tcp(near, true).await.unwrap()
                else {
                    panic!("TLS 1.3 handover missing")
                };
                assert_eq!(stream.kernel(), (true, true));
                assert!(
                    !stream.get_ref().nodelay().unwrap(),
                    "original TCP_NODELAY not restored"
                );
                stream.write_all(b"hello").await.unwrap();
                stream.flush().await.unwrap();
            };
            tokio::join!(serving, connecting);
        }
    }
}

#[tokio::test]
async fn randomized_fragmentation_hands_aes_keys_to_kernel() {
    if !kernel() {
        return;
    }
    use rustls::pki_types::pem::PemObject;
    let mut provider = ours_tls13::ring_provider();
    // This WSL kernel has AES kTLS but no ChaCha20-Poly1305 module.
    provider
        .cipher_suites
        .retain(|suite| matches!(u16::from(suite.suite()), 0x1301 | 0x1302));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![
                rustls::pki_types::CertificateDer::from_pem_slice(text("server.pem").as_bytes())
                    .unwrap(),
            ],
            rustls::pki_types::PrivateKeyDer::from_pem_slice(text("server.key").as_bytes())
                .unwrap(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    for flags in [(true, false), (false, true), (true, true)] {
        let options = OutboundTLSOptions {
            fragment: Fragment {
                packet: flags.0,
                record: flags.1,
                fallback_delay: ours_codec::types::Duration(1_000_000),
            },
            server_name: "example.com".to_string(),
            certificate: Listable(vec![text("ca.pem")]),
            utls: Some(OutboundUTLSOptions {
                fingerprint: "randomized".to_string(),
            }),
            ktls: Ktls { tx: true, rx: true },
            ..Default::default()
        };
        let client = Client::new(&options, "", &Certificates::new(None).unwrap()).unwrap();
        for tcp_path in [false, true] {
            let (far, near) = pair().await;
            let serving = async {
                let mut stream = acceptor.accept(far).await.unwrap();
                let mut data = [0; 5];
                stream.read_exact(&mut data).await.unwrap();
                stream.write_all(&data).await.unwrap();
                stream.flush().await.unwrap();
            };
            let connecting = async {
                let mut stream: Box<dyn ours_mod_tls::Io> = if tcp_path {
                    let ours_mod_tls::TcpTls::Own(stream) =
                        client.connect_tcp(near, true).await.unwrap()
                    else {
                        panic!("missing handover")
                    };
                    assert_eq!(stream.kernel(), (true, true));
                    stream
                } else {
                    let stream = client.connect(near).await.unwrap();
                    assert_eq!(stream.kernel(), (true, true));
                    Box::new(stream)
                };
                stream.write_all(b"hello").await.unwrap();
                stream.flush().await.unwrap();
                let mut data = [0; 5];
                stream.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"hello");
            };
            tokio::join!(serving, connecting);
        }
    }
}

/// Forwards what `from` sends whole records at a time, each cut two bytes in, with the cut-off
/// start written together with the rest of the record before it. A reader that finishes the
/// handshake at the end of one record then finds the start of the next one already waiting.
async fn cut_records(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
) {
    let mut received = Vec::new();
    let mut carry = Vec::new();
    let mut chunk = [0u8; 65536];
    loop {
        match tokio::time::timeout(std::time::Duration::from_millis(20), from.read(&mut chunk))
            .await
        {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(read)) => received.extend_from_slice(&chunk[..read]),
            Err(_) => {
                to.write_all(&std::mem::take(&mut carry)).await.unwrap();
                continue;
            }
        }
        while received.len() >= 5 {
            let length = 5 + usize::from(u16::from_be_bytes([received[3], received[4]]));
            if received.len() < length {
                break;
            }
            let record: Vec<u8> = received.drain(..length).collect();
            carry.extend_from_slice(&record[..2]);
            to.write_all(&std::mem::take(&mut carry)).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            carry = record[2..].to_vec();
        }
    }
    carry.extend_from_slice(&received);
    let _ = to.write_all(&carry).await;
}

/// The reader rustls finishes the handshake on goes on reading while bytes are there, so the
/// server may take the start of the client's first record; the handover carries that on, not
/// only what rustls decrypted. (A client meets this only if the server's first record comes
/// in the moment between its Finished and its handover, which a relay cannot arrange.)
#[tokio::test]
async fn a_record_begun_before_the_handover_reaches_the_new_stream() {
    let server = Server::new(&server_options((false, false))).unwrap();
    let client = client(false, (false, false));
    let request: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
    for round in 0..3 {
        let (far, server_side) = pair().await;
        let (client_side, near) = pair().await;
        let (client_read, mut client_write) = client_side.into_split();
        let (mut server_read, server_write) = server_side.into_split();
        ours_api::task::spawn(cut_records(client_read, server_write));
        ours_api::task::spawn(
            async move { tokio::io::copy(&mut server_read, &mut client_write).await },
        );
        let serving = async {
            let (ours_mod_tls::TcpTls::Own(mut stream), _) =
                server.accept_tcp(far, false).await.unwrap()
            else {
                panic!("TLS 1.3 handover missing")
            };
            let mut got = vec![0u8; request.len()];
            stream.read_exact(&mut got).await.map(|_| got)
        };
        let connecting = async {
            let ours_mod_tls::TcpTls::Own(mut stream) =
                client.connect_tcp(near, false).await.unwrap()
            else {
                panic!("TLS 1.3 handover missing")
            };
            stream.write_all(&request).await.unwrap();
            stream.flush().await.unwrap();
            stream
        };
        let (served, _stream) = tokio::join!(serving, connecting);
        let got =
            served.unwrap_or_else(|error| panic!("round {round}: server read failed: {error}"));
        assert!(
            got == request,
            "round {round}: request differs after the handover"
        );
    }
}
