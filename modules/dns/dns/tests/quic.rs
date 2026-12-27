//! DNS over QUIC and over HTTP/3 against local quinn servers.
use ours_api::{DnsContext, Outbounds};
use ours_mod_dns::{Message, Name, Question, response};
use ours_quinn_ext::h3;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn data(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../system/tls/tests/data")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn query(id: u16) -> Message {
    Message {
        id,
        ..Message::query(Question::new(
            Name::parse("target.example").unwrap(),
            ours_mod_dns::message::TYPE_A,
        ))
    }
}

fn answer(query: &Message) -> Vec<u8> {
    response::addresses(
        query.id,
        &query.questions[0],
        &[IpAddr::from([192, 0, 2, 9])],
        60,
    )
    .write()
}

#[allow(
    deprecated,
    reason = "rustls deprecates its ring provider for lacking post-quantum groups; a test needs none"
)]
fn server(alpn: &str) -> ours_quic::Endpoint {
    let certificates: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(data("server.pem"))
            .unwrap()
            .map(Result::unwrap)
            .collect();
    let key = PrivateKeyDer::from_pem_file(data("server.key")).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certificates, key)
    .unwrap();
    tls.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    let config = ours_quic::server_config(tls, Default::default()).unwrap();
    ours_quic::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap()
}

/// A DoQ server counting connections; with `close_after`, it closes each connection gracefully
/// once it answered that many queries.
fn doq_server(close_after: Option<usize>) -> (SocketAddr, Arc<AtomicUsize>) {
    let endpoint = server("doq");
    let address = endpoint.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&connections);
    ours_api::task::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            ours_api::task::spawn(async move {
                let connection = incoming.await.unwrap();
                let mut answered = 0;
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let data = recv.read_to_end(65537).await.unwrap();
                    let length = usize::from(u16::from_be_bytes([data[0], data[1]]));
                    assert_eq!(
                        data.len(),
                        2 + length,
                        "one length-prefixed message per stream"
                    );
                    let query = Message::parse(&data[2..]).unwrap();
                    assert_eq!(query.id, 0, "RFC 9250 §4.2.1: the message ID is 0");
                    let reply = answer(&query);
                    send.write_all(&(reply.len() as u16).to_be_bytes())
                        .await
                        .unwrap();
                    send.write_all(&reply).await.unwrap();
                    send.finish().unwrap();
                    let _ = send.stopped().await;
                    answered += 1;
                    if close_after == Some(answered) {
                        connection.close(0u32.into(), b"");
                        break;
                    }
                }
            });
        }
    });
    (address, connections)
}

fn build(server: &str) -> Arc<dyn ours_api::Dns> {
    let text =
        format!(r#"{{"dns":{{"servers":[{server}],"final":"remote","disable_cache":true}}}}"#);
    let options: ours_dns_types::options::DNSOptions =
        ours_codec::section(text.as_bytes(), "dns").unwrap();
    let cell = ours_api::DnsCell::new();
    let context = DnsContext {
        dns: Arc::downgrade(&cell),
        services: dial_services(),
        ..Default::default()
    };
    let direct = ours_mod_direct::build(
        "direct",
        &Default::default(),
        0,
        &cell,
        &ours_mod_dial::Factory,
    )
    .unwrap();
    let tagged = HashMap::from([(
        "out".to_string(),
        ours_mod_direct::build(
            "out",
            &Default::default(),
            0,
            &cell,
            &ours_mod_dial::Factory,
        )
        .unwrap(),
    )]);
    let outbounds = Outbounds {
        tagged: &tagged,
        default: &direct,
    };
    let dns = ours_mod_dns::module::build_with_context(
        &options,
        &outbounds,
        &HashMap::new(),
        None,
        &Default::default(),
        ours_mod_dns::rules::no_rules,
        &context,
    )
    .unwrap();
    cell.set(Arc::clone(&dns), None);
    dns
}

async fn ask(dns: &Arc<dyn ours_api::Dns>, id: u16) -> Result<Message, String> {
    let destination = ours_api::Destination::Socket("127.0.0.1:53".parse().unwrap());
    let metadata = ours_api::Metadata::new(
        "test".into(),
        "test",
        ours_api::Network::Udp,
        "127.0.0.1:1".parse().unwrap(),
        destination,
    );
    let raw = dns.exchange(&query(id).write(), &metadata, false).await?;
    Ok(Message::parse(&raw).unwrap())
}

fn doq_config(address: SocketAddr, server_name: &str) -> String {
    format!(
        r#"{{"type":"quic","tag":"remote","server":"{}","server_port":{},"tls":{{"sni":"{server_name}","certificate_path":"{}"}}}}"#,
        address.ip(),
        address.port(),
        data("ca.pem")
    )
}

#[tokio::test]
async fn doq_keeps_one_connection_and_restores_ids() {
    let (address, connections) = doq_server(None);
    let dns = build(&doq_config(address, "example.com"));
    for id in [7, 8, 9] {
        let response = ask(&dns, id).await.unwrap();
        assert_eq!(
            (response.id, response.addresses()),
            (id, vec![IpAddr::from([192, 0, 2, 9])])
        );
    }
    let tasks: Vec<_> = (100..108)
        .map(|id| {
            let dns = Arc::clone(&dns);
            ours_api::task::spawn(async move { (id, ask(&dns, id).await) })
        })
        .collect();
    for task in tasks {
        let (id, response) = task.await.unwrap();
        assert_eq!(response.unwrap().id, id);
    }
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn doq_redials_once_after_a_graceful_close() {
    let (address, connections) = doq_server(Some(1));
    let dns = build(&doq_config(address, "example.com"));
    for id in 1..=3 {
        let response = ask(&dns, id)
            .await
            .unwrap_or_else(|error| panic!("query {id}: {error}"));
        assert_eq!(response.id, id);
    }
    assert_eq!(connections.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn doq_through_a_detour_outbound() {
    let (address, connections) = doq_server(None);
    let dns = build(&doq_config(address, "example.com").replace(
        r#""tag":"remote","#,
        r#""tag":"remote","dial":{"detour":"out"},"#,
    ));
    for id in [21, 22] {
        let response = ask(&dns, id).await.unwrap();
        assert_eq!(
            (response.id, response.addresses()),
            (id, vec![IpAddr::from([192, 0, 2, 9])])
        );
    }
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn doq_checks_the_certificate_name() {
    let (address, _) = doq_server(None);
    let dns = build(&doq_config(address, "wrong.example"));
    let error = ask(&dns, 1).await.unwrap_err();
    assert!(error.to_lowercase().contains("certificate"), "{error}");
}

#[test]
fn quic_refuses_what_only_tls_over_tcp_has() {
    let utls = r#"{"dns":{"servers":[{"type":"quic","tag":"q","server":"127.0.0.1","tls":{"sni":"a","utls":{"fingerprint":"chrome"}}}]}}"#;
    let options: ours_dns_types::options::DNSOptions =
        ours_codec::section(utls.as_bytes(), "dns").unwrap();
    let cell = ours_api::DnsCell::new();
    let direct = ours_mod_direct::build(
        "direct",
        &Default::default(),
        0,
        &cell,
        &ours_mod_dial::Factory,
    )
    .unwrap();
    let outbounds = Outbounds {
        tagged: &HashMap::new(),
        default: &direct,
    };
    let error = ours_mod_dns::module::build_with_context(
        &options,
        &outbounds,
        &HashMap::new(),
        None,
        &Default::default(),
        ours_mod_dns::rules::no_rules,
        &DnsContext {
            services: dial_services(),
            ..Default::default()
        },
    )
    .err()
    .unwrap();
    assert!(error.contains("not supported over QUIC"), "{error}");
}

/// What the DoH3 server does with each request.
#[derive(Clone, Copy, PartialEq)]
enum Reply {
    Answer,
    /// A 200 response of HEADERS alone.
    HeadersOnly,
    /// 404 with a body.
    NotFound,
    /// A body one byte past the largest DNS message.
    Oversized,
    /// The answer, then GOAWAY; the connection stays open and takes no request.
    GoAway,
    /// The answer to the first request; the next one is met with a close with H3_NO_ERROR.
    NoError,
    /// The answer, then a graceful close of the connection, as AdGuard's dnsproxy does.
    Close,
}

/// What a client sent the DoH3 server.
#[derive(Default)]
struct Seen {
    /// Each unidirectional stream it opened, as far as it got.
    uni: Vec<Vec<u8>>,
    /// The frames of each request stream: type and payload.
    requests: Vec<Vec<(u64, Vec<u8>)>>,
}

fn varint(data: &[u8], at: &mut usize) -> u64 {
    let first = data[*at];
    let length = 1 << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for byte in &data[*at + 1..*at + length] {
        value = (value << 8) | u64::from(*byte);
    }
    *at += length;
    value
}

fn frames(data: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut at = 0;
    let mut frames = Vec::new();
    while at < data.len() {
        let kind = varint(data, &mut at);
        let length = varint(data, &mut at) as usize;
        frames.push((kind, data[at..at + length].to_vec()));
        at += length;
    }
    frames
}

/// A DoH3 server on the mini-h3 of `ours-quinn-ext`, counting connections and keeping what the
/// client sent.
fn doh3_server(reply: Reply) -> (SocketAddr, Arc<AtomicUsize>, Arc<Mutex<Seen>>) {
    let endpoint = server("h3");
    let address = endpoint.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Seen::default()));
    let (counted, noted) = (Arc::clone(&connections), Arc::clone(&seen));
    ours_api::task::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            let seen = Arc::clone(&noted);
            ours_api::task::spawn(async move {
                let connection = incoming.await.unwrap();
                let mut control = h3::open_server_control(&connection).await.unwrap();
                let (uni, uni_seen) = (connection.clone(), Arc::clone(&seen));
                ours_api::task::spawn(async move {
                    while let Ok(mut stream) = uni.accept_uni().await {
                        let index = {
                            let mut seen = uni_seen.lock().unwrap();
                            seen.uni.push(Vec::new());
                            seen.uni.len() - 1
                        };
                        let seen = Arc::clone(&uni_seen);
                        ours_api::task::spawn(async move {
                            let mut buffer = [0u8; 1024];
                            while let Ok(Some(read)) = stream.read(&mut buffer).await {
                                seen.lock().unwrap().uni[index].extend_from_slice(&buffer[..read]);
                            }
                        });
                    }
                });
                let mut answered = false;
                while let Ok((mut send, mut receive)) = connection.accept_bi().await {
                    if answered && reply == Reply::NoError {
                        connection.close(0x100u32.into(), b"");
                        break;
                    }
                    answered = true;
                    let request = frames(&receive.read_to_end(1 << 20).await.unwrap());
                    seen.lock().unwrap().requests.push(request.clone());
                    let (_, body) = request
                        .iter()
                        .find(|(kind, _)| *kind == h3::FRAME_DATA)
                        .expect("a DATA frame");
                    let query = Message::parse(body).unwrap();
                    assert_eq!(query.id, 0);
                    let ok = [
                        (":status", "200"),
                        ("content-type", "application/dns-message"),
                    ];
                    let _ = match reply {
                        Reply::HeadersOnly => h3::respond(&mut send, &ok, &[]).await,
                        Reply::NotFound => {
                            h3::respond(&mut send, &[(":status", "404")], b"not here").await
                        }
                        Reply::Oversized => h3::respond(&mut send, &ok, &[0; 65536]).await,
                        _ => h3::respond(&mut send, &ok, &answer(&query)).await,
                    };
                    let _ = send.stopped().await;
                    match reply {
                        Reply::GoAway => {
                            // No request past the first is taken: the next would be stream 4.
                            let goaway = h3::frame(0x7, &[4]);
                            control.write_all(&goaway).await.unwrap();
                            let _ = control.stopped().await;
                            break;
                        }
                        Reply::Close => {
                            connection.close(0u32.into(), b"");
                            break;
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    (address, connections, seen)
}

fn doh3_config(address: SocketAddr) -> String {
    format!(
        r#"{{"type":"h3","tag":"remote","server":"{}","server_port":{},"path":"/custom","headers":{{"X-Test":"present","Host":"web-host.invalid"}},"tls":{{"sni":"example.com","certificate_path":"{}"}}}}"#,
        address.ip(),
        address.port(),
        data("ca.pem")
    )
}

#[tokio::test]
async fn doh3_posts_to_the_path_with_host_and_headers() {
    let (address, connections, seen) = doh3_server(Reply::Answer);
    let dns = build(&doh3_config(address));
    for id in [3, 4] {
        let response = ask(&dns, id).await.unwrap();
        assert_eq!(
            (response.id, response.addresses()),
            (id, vec![IpAddr::from([192, 0, 2, 9])])
        );
    }
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    let seen = seen.lock().unwrap();
    let authority = format!("web-host.invalid:{}", address.port());
    let expected = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", authority.as_str()),
        (":path", "/custom"),
        ("x-test", "present"),
        ("content-type", "application/dns-message"),
        ("accept", "application/dns-message"),
    ]
    .map(|(name, value)| (name.to_string(), value.to_string()));
    for request in &seen.requests {
        assert_eq!(h3::decode(&request[0].1).unwrap(), expected);
    }
}

/// As quic-go's client: one unidirectional stream, the control stream with only
/// SETTINGS_MAX_FIELD_SECTION_SIZE of 10 MiB, no QPACK streams and no grease; a request is
/// HEADERS, DATA and the end of the stream.
#[tokio::test]
async fn doh3_opens_one_control_stream_without_grease() {
    let (address, _, seen) = doh3_server(Reply::Answer);
    let dns = build(&doh3_config(address));
    for id in [1, 2] {
        ask(&dns, id).await.unwrap();
    }
    let mut control = vec![0x00];
    control.extend(h3::frame(0x4, &[0x06, 0x80, 0xa0, 0x00, 0x00]));
    let arrived = async {
        while seen.lock().unwrap().uni.first() != Some(&control) {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    };
    let arrived = tokio::time::timeout(std::time::Duration::from_secs(5), arrived).await;
    assert!(arrived.is_ok(), "{:?}", seen.lock().unwrap().uni);
    // Any other stream would come by now.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let seen = seen.lock().unwrap();
    assert_eq!(seen.uni, [control]);
    assert_eq!(h3::CLIENT_SETTINGS, [0x06, 0x80, 0xa0, 0x00, 0x00]);
    assert_eq!(seen.requests.len(), 2);
    for request in &seen.requests {
        let kinds: Vec<u64> = request.iter().map(|(kind, _)| *kind).collect();
        assert_eq!(kinds, [h3::FRAME_HEADERS, h3::FRAME_DATA]);
    }
}

async fn doh3_error(reply: Reply) -> String {
    let (address, _, _) = doh3_server(reply);
    let dns = build(&doh3_config(address));
    ask(&dns, 1).await.expect_err("the query fails")
}

#[tokio::test]
async fn doh3_refuses_a_response_without_a_body() {
    let error = doh3_error(Reply::HeadersOnly).await;
    assert!(error.contains("overflow unpacking"), "{error}");
}

#[tokio::test]
async fn doh3_reports_a_status_other_than_200() {
    let error = doh3_error(Reply::NotFound).await;
    assert!(
        error.contains("unexpected status: 404 Not Found"),
        "{error}"
    );
}

#[tokio::test]
async fn doh3_refuses_a_body_over_the_largest_message() {
    let error = doh3_error(Reply::Oversized).await;
    assert!(error.contains("DNS HTTP/3 response too large"), "{error}");
}

#[tokio::test]
async fn doh3_takes_a_new_connection_after_the_server_shuts_down() {
    let (address, connections, _) = doh3_server(Reply::GoAway);
    let dns = build(&doh3_config(address));
    ask(&dns, 1).await.unwrap();
    // A query sent before GOAWAY is read gets no answer, as RFC 9114 lets the server leave it.
    let within = std::time::Duration::from_millis(100);
    let second = async {
        loop {
            if let Ok(response) = tokio::time::timeout(within, ask(&dns, 2)).await {
                return response;
            }
        }
    };
    let response = tokio::time::timeout(std::time::Duration::from_secs(10), second)
        .await
        .expect("queries still go to the connection that is shut down");
    assert_eq!(response.unwrap().id, 2);
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn doh3_asks_again_after_a_close_without_an_error() {
    let (address, connections, _) = doh3_server(Reply::NoError);
    let dns = build(&doh3_config(address));
    for id in [1, 2] {
        assert_eq!(ask(&dns, id).await.unwrap().id, id);
    }
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn doh3_redials_once_after_a_graceful_close() {
    let (address, connections, _) = doh3_server(Reply::Close);
    let dns = build(&doh3_config(address));
    for id in 1..=3 {
        let response = ask(&dns, id)
            .await
            .unwrap_or_else(|error| panic!("query {id}: {error}"));
        assert_eq!(response.id, id);
    }
    assert_eq!(connections.load(Ordering::SeqCst), 3);
}

/// The services a server's own connections are dialed with.
fn dial_services() -> ours_api::Services {
    let mut services = ours_api::Services::new();
    ours_config::dial::publish(&mut services, Arc::new(ours_mod_dial::Factory));
    ours_quic::tls::Factory::new(ours_mod_tls::Certificates::new(None).unwrap())
        .publish(&mut services);
    services
}
