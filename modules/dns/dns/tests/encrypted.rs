//! Real TLS DNS endpoints, domain bootstrap, HTTP/2 reuse and HTTP/1 fallback.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ours_api::{DnsContext, Outbounds};
use ours_kernel::PlanBetween;
use ours_mod_dns::{Message, Name, Question, response, transport};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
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
async fn endpoint(kind: &str) -> (SocketAddr, Arc<AtomicUsize>) {
    endpoint_with_barrier(kind, None).await
}
async fn endpoint_with_barrier(
    kind: &str,
    barrier: Option<Arc<tokio::sync::Barrier>>,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::clone(&count);
    let kind = kind.to_owned();
    let tls = ours_mod_tls::Server::new(&ours_tls_options::InboundTLSOptions {
        certificate_path: data("server.pem"),
        key_path: data("server.key"),
        alpn: ours_codec::types::Listable(vec![
            if kind == "h2" { "h2" } else { "http/1.1" }.into(),
        ]),
        ..Default::default()
    })
    .unwrap();
    ours_api::task::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = Arc::clone(&tls);
            let count = Arc::clone(&accepted);
            let kind = kind.clone();
            let barrier = barrier.clone();
            ours_api::task::spawn(async move {
                let Ok(mut stream) = tls.accept(tcp).await else {
                    return;
                };
                count.fetch_add(1, Ordering::SeqCst);
                if kind == "tls" {
                    while let Ok(q) = transport::read_message(&mut stream).await {
                        if let Some(barrier) = &barrier {
                            barrier.wait().await;
                        }
                        if transport::write_message(&mut stream, &answer(&q))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                } else if kind == "h2" {
                    let mut conn = h2::server::handshake(stream).await.unwrap();
                    while let Some(Ok((request, mut respond))) = conn.accept().await {
                        ours_api::task::spawn(async move {
                            assert_eq!(request.headers()["x-test"], "present");
                            assert!(request.uri().path().starts_with("/custom"));
                            let raw = if request.method() == "GET" {
                                URL_SAFE_NO_PAD
                                    .decode(
                                        request
                                            .uri()
                                            .query()
                                            .unwrap()
                                            .strip_prefix("dns=")
                                            .unwrap(),
                                    )
                                    .unwrap()
                            } else {
                                let mut body = request.into_body();
                                let mut bytes = Vec::new();
                                while let Some(Ok(chunk)) = body.data().await {
                                    bytes.extend_from_slice(&chunk);
                                    body.flow_control().release_capacity(chunk.len()).unwrap();
                                }
                                bytes
                            };
                            let q = Message::parse(&raw).unwrap();
                            assert_eq!(q.id, 0);
                            let mut send = respond
                                .send_response(
                                    http::Response::builder()
                                        .status(200)
                                        .header("content-type", "application/dns-message")
                                        .body(())
                                        .unwrap(),
                                    false,
                                )
                                .unwrap();
                            send.send_data(bytes::Bytes::from(answer(&q)), true)
                                .unwrap();
                        });
                    }
                } else {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        head.push(stream.read_u8().await.unwrap());
                    }
                    let head = String::from_utf8(head).unwrap();
                    assert!(head.to_ascii_lowercase().contains("x-test: present"));
                    let first = head.lines().next().unwrap();
                    let raw = if first.starts_with("GET ") {
                        let target = first.split(' ').nth(1).unwrap();
                        URL_SAFE_NO_PAD
                            .decode(target.split("?dns=").nth(1).unwrap())
                            .unwrap()
                    } else {
                        let length = head
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().unwrap())
                            })
                            .unwrap();
                        let mut raw = vec![0; length];
                        stream.read_exact(&mut raw).await.unwrap();
                        raw
                    };
                    let q = Message::parse(&raw).unwrap();
                    assert_eq!(q.id, 0);
                    let answer = answer(&q);
                    stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",answer.len()).as_bytes()).await.unwrap();
                    stream.write_all(&answer).await.unwrap();
                    stream.shutdown().await.unwrap();
                }
            });
        }
    });
    (address, count)
}
fn config(
    kind: &str,
    address: SocketAddr,
    method: &str,
    domain: bool,
) -> ours_dns_types::options::DNSOptions {
    let mut fields = format!(
        r#""type":"{}","tag":"remote","server":"{}","server_port":{},"tls":{{"sni":"example.com","certificate_path":"{}"}}"#,
        if kind == "tls" { "tls" } else { "https" },
        if domain {
            "resolver.internal.test".into()
        } else {
            address.ip().to_string()
        },
        address.port(),
        data("ca.pem")
    );
    if kind != "tls" {
        fields.push_str(&format!(
            r#", "path":"/custom", "method":"{method}","headers":{{"X-Test":"present","Host":"web-host.invalid"}}"#
        ));
    }
    if domain {
        fields.push_str(
            r#", "dial":{"domain_resolver":{"server":"bootstrap","strategy":"ipv4_only"}}"#,
        );
    }
    let text = format!(
        r#"{{"dns":{{"servers":[{{{fields}}},{{"type":"hosts","tag":"bootstrap","predefined":{{"resolver.internal.test":"127.0.0.1"}}}}],"final":"remote","disable_cache":true}}}}"#
    );
    ours_codec::section(text.as_bytes(), "dns").unwrap()
}
fn build(
    options: &ours_dns_types::options::DNSOptions,
) -> (Arc<dyn ours_api::Dns>, Arc<ours_api::DnsCell>) {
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
    let outbounds = Outbounds {
        tagged: &HashMap::new(),
        default: &direct,
    };
    let dns = ours_mod_dns::module::build_with_context(
        options,
        &outbounds,
        &HashMap::new(),
        None,
        &Default::default(),
        ours_mod_dns::rules::no_rules,
        &context,
    )
    .unwrap();
    cell.set(Arc::clone(&dns), None);
    (dns, cell)
}
#[tokio::test]
async fn dot_reuses_tls_and_bootstraps_a_domain_with_the_configured_resolver() {
    let (addr, count) = endpoint("tls").await;
    let (dns, _cell) = build(&config("tls", addr, "", true));
    for id in 0..3 {
        let q = query(id);
        let meta = ours_api::Metadata::new(
            "test".into(),
            "test",
            ours_api::Network::Udp,
            "127.0.0.1:1".parse().unwrap(),
            ours_api::Destination::Socket(addr),
        );
        let raw = dns.exchange(&q.write(), &meta, false).await.unwrap();
        let a = Message::parse(&raw).unwrap();
        assert_eq!(a.id, id);
        assert_eq!(a.addresses(), [IpAddr::from([192, 0, 2, 9])]);
    }
    assert_eq!(count.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn doh_get_post_h2_and_h1_fallback_with_domain_bootstrap() {
    for kind in ["h2", "h1"] {
        for method in ["GET", "POST"] {
            let (addr, count) = endpoint(kind).await;
            let options = config(kind, addr, method, true);
            let (dns, _cell) = build(&options);
            for id in 0..3 {
                let q = query(id);
                let meta = ours_api::Metadata::new(
                    "test".into(),
                    "test",
                    ours_api::Network::Udp,
                    "127.0.0.1:1".parse().unwrap(),
                    ours_api::Destination::Socket(addr),
                );
                let raw = dns.exchange(&q.write(), &meta, false).await.unwrap();
                assert_eq!(
                    Message::parse(&raw).unwrap().addresses(),
                    [IpAddr::from([192, 0, 2, 9])]
                );
            }
            if kind == "h2" {
                assert_eq!(count.load(Ordering::SeqCst), 1);
            }
        }
    }
}

#[tokio::test]
async fn udp_and_tcp_server_domains_use_bootstrap_without_the_host_resolver() {
    for kind in ["udp", "tcp"] {
        let addr = if kind == "udp" {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            ours_api::task::spawn(async move {
                let mut bytes = [0; 4096];
                while let Ok((n, peer)) = socket.recv_from(&mut bytes).await {
                    let q = Message::parse(&bytes[..n]).unwrap();
                    socket.send_to(&answer(&q), peer).await.unwrap();
                }
            });
            addr
        } else {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            ours_api::task::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    ours_api::task::spawn(async move {
                        while let Ok(q) = transport::read_message(&mut s).await {
                            if transport::write_message(&mut s, &answer(&q)).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            addr
        };
        let options=ours_codec::section(format!(r#"{{"dns":{{"servers":[{{"type":"{kind}","server":"dns.internal.test","server_port":{},"dial":{{"domain_resolver":{{"server":"boot","strategy":"ipv4_only"}}}}}},{{"type":"hosts","tag":"boot","predefined":{{"dns.internal.test":"127.0.0.1"}}}}],"disable_cache":true}}}}"#,addr.port()).as_bytes(), "dns").unwrap();
        let (dns, _cell) = build(&options);
        for id in 0..3 {
            let meta = ours_api::Metadata::new(
                "test".into(),
                "test",
                ours_api::Network::Udp,
                "127.0.0.1:1".parse().unwrap(),
                ours_api::Destination::Socket(addr),
            );
            let raw = dns
                .exchange(&query(id).write(), &meta, false)
                .await
                .unwrap();
            assert_eq!(
                Message::parse(&raw).unwrap().addresses(),
                [IpAddr::from([192, 0, 2, 9])]
            );
        }
    }
}

#[test]
fn bootstrap_cycles_and_missing_servers_fail_before_start() {
    for remote in [
        r#"{"type":"udp","tag":"a","server":"dns.test","dial":{"domain_resolver":"a"}}"#,
        r#"{"type":"udp","tag":"a","server":"dns.test","dial":{"domain_resolver":"missing"}}"#,
        r#"{"type":"udp","tag":"a","server":"dns.test","dial":{"domain_resolver":"b"}},{"type":"tls","tag":"b","server":"dns.test","dial":{"domain_resolver":"a"}}"#,
    ] {
        let options = ours_codec::section(
            format!(r#"{{"dns":{{"servers":[{remote}]}}}}"#).as_bytes(),
            "dns",
        )
        .unwrap();
        let cell = ours_api::DnsCell::new();
        let direct = ours_mod_direct::build(
            "direct",
            &Default::default(),
            0,
            &cell,
            &ours_mod_dial::Factory,
        )
        .unwrap();
        let error = ours_mod_dns::module::build_with_context(
            &options,
            &Outbounds {
                tagged: &HashMap::new(),
                default: &direct,
            },
            &HashMap::new(),
            None,
            &Default::default(),
            ours_mod_dns::rules::no_rules,
            &DnsContext::default(),
        )
        .err()
        .unwrap();
        assert!(error.contains("bootstrap"), "{error}");
    }
}

#[tokio::test]
async fn wrong_tls_name_is_rejected() {
    let (addr, _count) = endpoint("tls").await;
    let mut options = config("tls", addr, "", false);
    if let ours_dns_types::options::DNSTransportOptions::TLS(tls) =
        options.raw.servers[0].options.as_mut().unwrap()
    {
        tls.tls.as_mut().unwrap().server_name = "wrong.invalid".into();
    }
    let (dns, _cell) = build(&options);
    let meta = ours_api::Metadata::new(
        "test".into(),
        "test",
        ours_api::Network::Udp,
        "127.0.0.1:1".parse().unwrap(),
        ours_api::Destination::Socket(addr),
    );
    let error = dns
        .exchange(&query(99).write(), &meta, false)
        .await
        .err()
        .unwrap();
    assert!(error.contains("TLS"), "{error}");
}

#[tokio::test]
async fn unchanged_reload_keeps_dot_pool_and_failed_reload_keeps_bootstrap_live() {
    let (addr, count) = endpoint("tls").await;
    let options = config("tls", addr, "", true);
    let (old, cell) = build(&options);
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
    let tagged = HashMap::new();
    let outbounds = Outbounds {
        tagged: &tagged,
        default: &direct,
    };
    let meta = ours_api::Metadata::new(
        "test".into(),
        "test",
        ours_api::Network::Udp,
        "127.0.0.1:1".parse().unwrap(),
        ours_api::Destination::Socket(addr),
    );
    old.exchange(&query(1).write(), &meta, false).await.unwrap();
    let mut described = ours_api::config::Config::default();
    let mut section = ours_api::config::Decoded::new(options.clone());
    section.parts = ours_mod_dns::syntax::components(&options);
    described.sections.insert("dns", section);
    let graph = ours_kernel::Graph::build(&described);
    let plan = ours_api::Plan::between(&graph, &graph);
    let new = ours_mod_dns::module::build_with_context(
        &options,
        &outbounds,
        &HashMap::new(),
        Some(&old),
        &plan,
        ours_mod_dns::rules::no_rules,
        &context,
    )
    .unwrap();
    cell.set(Arc::clone(&new), None);
    new.exchange(&query(2).write(), &meta, false).await.unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let mut bad = options.clone();
    if let ours_dns_types::options::DNSTransportOptions::TLS(tls) =
        bad.raw.servers[0].options.as_mut().unwrap()
    {
        tls.remote
            .local
            .dialer
            .dialer
            .domain_resolver
            .as_mut()
            .unwrap()
            .server = "missing".into();
    }
    assert!(
        ours_mod_dns::module::build_with_context(
            &bad,
            &outbounds,
            &HashMap::new(),
            Some(&new),
            &Default::default(),
            ours_mod_dns::rules::no_rules,
            &context
        )
        .is_err()
    );
    new.exchange(&query(3).write(), &meta, false).await.unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn bootstrap_weak_link_does_not_keep_the_dns_module_alive() {
    let (addr, _) = endpoint("tls").await;
    let (dns, cell) = build(&config("tls", addr, "", true));
    let weak = Arc::downgrade(&dns);
    drop(dns);
    drop(cell);
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn dot_reuses_all_warmed_connections_at_eight_query_concurrency() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (addr, count) =
            endpoint_with_barrier("tls", Some(Arc::new(tokio::sync::Barrier::new(8)))).await;
        let (dns, _cell) = build(&config("tls", addr, "", true));
        for wave in 0..2 {
            let mut tasks = Vec::new();
            for id in 0..8 {
                let dns = Arc::clone(&dns);
                tasks.push(ours_api::task::spawn(async move {
                    let q = Message::query(Question::new(
                        Name::parse(&format!("wave{wave}-{id}.example")).unwrap(),
                        ours_mod_dns::message::TYPE_A,
                    ));
                    let meta = ours_api::Metadata::new(
                        "test".into(),
                        "test",
                        ours_api::Network::Udp,
                        "127.0.0.1:1".parse().unwrap(),
                        ours_api::Destination::Socket(addr),
                    );
                    dns.exchange(&q.write(), &meta, false).await.unwrap();
                }));
            }
            for task in tasks {
                task.await.unwrap();
            }
        }
        assert_eq!(
            count.load(Ordering::SeqCst),
            8,
            "all eight warm TLS connections must survive between query bursts"
        );
    })
    .await
    .unwrap();
}

/// The services a server's own connections are dialed with.
fn dial_services() -> ours_api::Services {
    let mut services = ours_api::Services::new();
    ours_config::dial::publish(&mut services, Arc::new(ours_mod_dial::Factory));
    ours_tls_options::Tls::new(ours_mod_tls::Certificates::new(None).unwrap())
        .publish(&mut services);
    services
}
