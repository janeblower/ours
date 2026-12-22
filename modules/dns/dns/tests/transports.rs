//! Servers over UDP and TCP against local test servers: answers find their queries by ID, a
//! truncated answer is asked for again over TCP, a TCP connection is kept, and `detour` goes
//! through an outbound.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ours_api::{Outbound, Outbounds};
use ours_mod_dns::message::{TYPE_A, TYPE_AAAA};
use ours_mod_dns::{Message, Name, Question, Transport, response, transport};
use tokio::net::{TcpListener, UdpSocket};

fn answer(query: &Message, last: u8) -> Message {
    response::addresses(
        query.id,
        &query.questions[0],
        &[IpAddr::from([192, 0, 2, last])],
        60,
    )
}

/// Answers each query by the last label of its name: `slow` after the next query, `lost` only
/// the second time, `cut`
/// truncated, `junk` with garbage first, `forged` with an answer to another question under its
/// ID first, `spoofed` with the same answer from another port first; others with
/// 192.0.2.<length of the name>.
async fn udp_server() -> SocketAddr {
    udp_server_on(UdpSocket::bind("127.0.0.1:0").await.unwrap())
}

/// A UDP and a TCP server on one port, `accepted` counting the TCP connections. Both sockets are
/// bound before either serves, so no other socket can take the port in between.
async fn udp_and_tcp_server(accepted: Arc<AtomicUsize>) -> SocketAddr {
    loop {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        if let Ok(socket) = UdpSocket::bind(listener.local_addr().unwrap()).await {
            tcp_server(listener, accepted);
            return udp_server_on(socket);
        }
    }
}

fn udp_server_on(socket: UdpSocket) -> SocketAddr {
    let socket = Arc::new(socket);
    let address = socket.local_addr().unwrap();
    ours_api::task::spawn(async move {
        let mut held: Option<(Vec<u8>, SocketAddr)> = None;
        let mut lost = false;
        let mut buffer = vec![0; 65535];
        loop {
            let (length, from) = socket.recv_from(&mut buffer).await.unwrap();
            let query = Message::parse(&buffer[..length]).unwrap();
            let name = query.questions[0].name.domain();
            let mut reply = answer(&query, name.len() as u8);
            match name.as_str() {
                "slow.example" => {
                    held = Some((reply.write(), from));
                    continue;
                }
                "lost.example" if !std::mem::replace(&mut lost, true) => continue,
                "cut.example" => {
                    reply.answers.clear();
                    reply.set_truncated(true);
                }
                "junk.example" => socket.send_to(b"\x01", from).await.map(drop).unwrap(),
                "forged.example" => {
                    let other = query.questions[0].clone();
                    let other = Question {
                        name: Name::parse("bank.example").unwrap(),
                        ..other
                    };
                    let forged = response::addresses(
                        query.id,
                        &other,
                        &[IpAddr::from([203, 0, 113, 1])],
                        60,
                    );
                    socket.send_to(&forged.write(), from).await.unwrap();
                }
                "spoofed.example" => {
                    let forged = answer(&query, 1).write();
                    let elsewhere = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    elsewhere.send_to(&forged, from).await.unwrap();
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                _ => {}
            }
            socket.send_to(&reply.write(), from).await.unwrap();
            if let Some((held, to)) = held.take() {
                socket.send_to(&held, to).await.unwrap();
            }
        }
    });
    address
}

/// Answers over TCP on `listener`, counting the connections it accepts.
fn tcp_server(listener: TcpListener, accepted: Arc<AtomicUsize>) {
    ours_api::task::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            accepted.fetch_add(1, Ordering::SeqCst);
            ours_api::task::spawn(async move {
                while let Ok(query) = transport::read_message(&mut stream).await {
                    let reply = answer(&query, 99).write();
                    if transport::write_message(&mut stream, &reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
}

fn build(
    json: &str,
    outbounds: &HashMap<String, Arc<dyn Outbound>>,
) -> Result<Arc<dyn Transport>, String> {
    let options: ours_dns_types::options::DNSOptions = ours_codec::section(
        format!(r#"{{"dns": {{"servers": [{json}]}}}}"#).as_bytes(),
        "dns",
    )
    .unwrap();
    let server = &options.raw.servers[0];
    let direct = ours_mod_direct::build(
        "direct",
        &Default::default(),
        0,
        &ours_api::DnsCell::new(),
        &ours_mod_dial::Factory,
    )
    .unwrap();
    transport::build_with_context(
        &server.tag,
        server,
        &Outbounds {
            tagged: outbounds,
            default: &direct,
        },
        &ours_net_sys::netns::Namespaces::default(),
        &dial_context(),
    )
}

/// A DNS context with the dialers a server's own connections are dialed with.
fn dial_context() -> ours_api::DnsContext {
    let mut services = ours_api::Services::new();
    ours_config::dial::publish(&mut services, Arc::new(ours_mod_dial::Factory));
    ours_api::DnsContext {
        services,
        ..Default::default()
    }
}

fn query(name: &str, qtype: u16, id: u16) -> Message {
    Message {
        id,
        ..Message::query(Question::new(Name::parse(name).unwrap(), qtype))
    }
}

#[tokio::test]
async fn udp_answers_find_their_queries() {
    let server = udp_server().await;
    let udp = build(
        &format!(
            r#"{{"type": "udp", "tag": "u", "server": "{}", "server_port": {}}}"#,
            server.ip(),
            server.port()
        ),
        &HashMap::new(),
    )
    .unwrap();
    let (slow, fast) = (
        query("slow.example", TYPE_A, 7),
        query("fast.example", TYPE_A, 8),
    );
    let (slow, fast) = tokio::join!(udp.exchange(&slow), async {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        udp.exchange(&fast).await
    });
    let (slow, fast) = (slow.unwrap(), fast.unwrap());
    assert_eq!(
        (slow.id, slow.addresses()),
        (7, vec![IpAddr::from([192, 0, 2, 12])])
    );
    assert_eq!(
        (fast.id, fast.addresses()),
        (8, vec![IpAddr::from([192, 0, 2, 12])])
    );
    let junk = udp
        .exchange(&query("junk.example", TYPE_A, 9))
        .await
        .unwrap();
    assert_eq!(
        junk.addresses(),
        [IpAddr::from([192, 0, 2, 12])],
        "garbage before the answer is skipped"
    );
}

#[tokio::test]
async fn answers_to_another_question_or_from_another_address_are_ignored() {
    let server = udp_server().await;
    let outbounds = HashMap::from([(
        "out".to_string(),
        ours_mod_direct::build(
            "out",
            &Default::default(),
            0,
            &ours_api::DnsCell::new(),
            &ours_mod_dial::Factory,
        )
        .unwrap(),
    )]);
    for detour in ["", r#", "dial": {"detour": "out"}"#] {
        let json = format!(
            r#"{{"type": "udp", "tag": "u", "server": "{}", "server_port": {}{detour}}}"#,
            server.ip(),
            server.port()
        );
        let udp = build(&json, &outbounds).unwrap();
        for name in ["forged.example", "spoofed.example"] {
            let response = udp.exchange(&query(name, TYPE_A, 5)).await.unwrap();
            let expected = vec![IpAddr::from([192, 0, 2, name.len() as u8])];
            assert_eq!(
                response.addresses(),
                expected,
                "{name} with detour `{detour}`"
            );
        }
    }
}

/// With every query ID taken by a query still waiting, the next one used to spin choosing an ID
/// forever.
#[tokio::test]
async fn a_lost_query_is_sent_again() {
    let server = udp_server().await;
    let udp = build(
        &format!(
            r#"{{"type": "udp", "tag": "u", "server": "{}", "server_port": {}}}"#,
            server.ip(),
            server.port()
        ),
        &HashMap::new(),
    )
    .unwrap();
    let answered = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        udp.exchange(&query("lost.example", TYPE_A, 3)),
    )
    .await;
    assert!(
        matches!(&answered, Ok(Ok(response)) if response.id == 3),
        "the query whose first datagram was lost: {answered:?}"
    );
}

#[tokio::test]
async fn a_socket_nothing_answers_on_is_opened_anew() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = silent.local_addr().unwrap();
    let udp = build(
        &format!(
            r#"{{"type": "udp", "tag": "u", "server": "{}", "server_port": {}}}"#,
            server.ip(),
            server.port()
        ),
        &HashMap::new(),
    )
    .unwrap();
    let (a, b, c) = (
        query("silent.example", TYPE_A, 1),
        query("silent.example", TYPE_A, 2),
        query("silent.example", TYPE_A, 3),
    );
    let lost = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(udp.exchange(&a), udp.exchange(&b), udp.exchange(&c))
    })
    .await
    .expect("the unanswered queries end with the socket");
    assert!(
        lost.0.is_err() && lost.1.is_err() && lost.2.is_err(),
        "{lost:?}"
    );
    let next = query("next.example", TYPE_A, 4);
    let _ = tokio::time::timeout(std::time::Duration::from_millis(200), udp.exchange(&next)).await;
    let mut sources = std::collections::HashSet::new();
    let mut buffer = [0; 512];
    while let Ok(Ok((_, source))) = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        silent.recv_from(&mut buffer),
    )
    .await
    {
        sources.insert(source);
    }
    assert_eq!(
        sources.len(),
        2,
        "sockets the queries came from: {sources:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queries_beyond_the_ones_in_flight_are_refused() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = silent.local_addr().unwrap();
    let udp = build(
        &format!(
            r#"{{"type": "udp", "tag": "u", "server": "{}", "server_port": {}}}"#,
            server.ip(),
            server.port()
        ),
        &HashMap::new(),
    )
    .unwrap();
    let mut waiting = tokio::task::JoinSet::new();
    for id in 0..=u16::MAX {
        let udp = Arc::clone(&udp);
        waiting.spawn(async move { udp.exchange(&query("silent.example", TYPE_A, id)).await });
    }
    let next = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        udp.exchange(&query("next.example", TYPE_A, 1)),
    )
    .await;
    assert!(
        matches!(next, Ok(Err(_))),
        "the query after 65536 waiting ones: {next:?}"
    );
    waiting.abort_all();
    drop(silent);
}

#[tokio::test]
async fn truncated_answers_come_again_over_tcp_on_a_kept_connection() {
    let accepted = Arc::new(AtomicUsize::new(0));
    let server = udp_and_tcp_server(Arc::clone(&accepted)).await;
    let udp = build(
        &format!(
            r#"{{"type": "udp", "tag": "u", "server": "{}", "server_port": {}}}"#,
            server.ip(),
            server.port()
        ),
        &HashMap::new(),
    )
    .unwrap();
    for id in 0..3 {
        let response = udp
            .exchange(&query("cut.example", TYPE_AAAA, id))
            .await
            .unwrap();
        assert_eq!((response.id, response.truncated()), (id, false));
    }
    let tcp = build(
        &format!(
            r#"{{"type": "tcp", "tag": "t", "server": "{}", "server_port": {}}}"#,
            server.ip(),
            server.port()
        ),
        &HashMap::new(),
    )
    .unwrap();
    let response = tcp.exchange(&query("x.example", TYPE_A, 42)).await.unwrap();
    assert_eq!(
        (response.id, response.addresses()),
        (42, vec![IpAddr::from([192, 0, 2, 99])])
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        2,
        "one connection for each server"
    );
}

#[tokio::test]
async fn a_detour_goes_through_its_outbound() {
    let accepted = Arc::new(AtomicUsize::new(0));
    let server = udp_and_tcp_server(Arc::clone(&accepted)).await;
    let outbounds = HashMap::from([(
        "out".to_string(),
        ours_mod_direct::build(
            "out",
            &Default::default(),
            0,
            &ours_api::DnsCell::new(),
            &ours_mod_dial::Factory,
        )
        .unwrap(),
    )]);
    for kind in ["udp", "tcp"] {
        let json = format!(
            r#"{{"type": "{kind}", "tag": "d", "server": "{}", "server_port": {}, "dial": {{"detour": "out"}}}}"#,
            server.ip(),
            server.port()
        );
        let response = build(&json, &outbounds)
            .unwrap()
            .exchange(&query("detour.example", TYPE_A, 1))
            .await
            .unwrap();
        assert_eq!(response.addresses().len(), 1, "{kind}");
    }
    assert_eq!(
        build(
            r#"{"type": "udp", "server": "127.0.0.1", "dial": {"detour": "none"}}"#,
            &outbounds
        )
        .err()
        .unwrap(),
        "outbound detour not found: none"
    );
    assert_eq!(
        build(r#"{"type": "udp", "server": "dns.example"}"#, &outbounds)
            .err()
            .unwrap(),
        "missing domain resolver for domain server address"
    );
    assert_eq!(
        build(r#"{"type": "dhcp"}"#, &outbounds).err().unwrap(),
        "DNS server type `dhcp` is not supported (deferred)"
    );
    assert_eq!(
        build(
            r#"{"type": "local", "neighbor_domain": ["lan"]}"#,
            &outbounds
        )
        .err()
        .unwrap(),
        "neighbor_domain entry must start with '.': lan"
    );
}

/// A kept TCP connection whose path died (sleep, a new network, a NAT entry gone) takes queries
/// and never answers; the query goes on over a new connection instead of waiting out the client's
/// timeout, and the other kept connections are not tried after it.
#[tokio::test]
async fn a_kept_connection_that_went_silent_is_replaced() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let silent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (counted, muted) = (Arc::clone(&accepted), Arc::clone(&silent));
    ours_api::task::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            counted.fetch_add(1, Ordering::SeqCst);
            // Connections open when the path dies stay silent; later ones answer.
            let muted = Arc::clone(&muted);
            let born_silent = muted.load(Ordering::SeqCst);
            ours_api::task::spawn(async move {
                while let Ok(query) = transport::read_message(&mut stream).await {
                    if muted.load(Ordering::SeqCst) && !born_silent {
                        continue;
                    }
                    if transport::write_message(&mut stream, &answer(&query, 99).write())
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    let tcp = build(
        &format!(
            r#"{{"type": "tcp", "tag": "t", "server": "{}", "server_port": {}}}"#,
            server.ip(),
            server.port()
        ),
        &HashMap::new(),
    )
    .unwrap();
    // Two kept connections.
    let (a, b) = (query("a.example", TYPE_A, 1), query("b.example", TYPE_A, 2));
    let (one, two) = tokio::join!(tcp.exchange(&a), tcp.exchange(&b));
    one.unwrap();
    two.unwrap();
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    silent.store(true, Ordering::SeqCst);
    let started = std::time::Instant::now();
    for id in 3..5 {
        let asked = query("c.example", TYPE_A, id);
        let response =
            tokio::time::timeout(std::time::Duration::from_secs(10), tcp.exchange(&asked))
                .await
                .expect("a query waited out the client's timeout on a dead connection")
                .unwrap();
        assert_eq!(response.id, id);
    }
    assert!(
        started.elapsed() < std::time::Duration::from_secs(8),
        "two queries took {:?}",
        started.elapsed()
    );
}

/// A server whose port is closed answers with ICMP; the queries fail with that, not a timeout,
/// however the two families' queries meet the refusal.
#[tokio::test]
async fn a_refused_port_fails_the_queries_with_the_refusal() {
    let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let udp = build(
        &format!(r#"{{"type": "udp", "tag": "u", "server": "127.0.0.1", "server_port": {port}}}"#),
        &HashMap::new(),
    )
    .unwrap();
    for round in 0..3 {
        let (a, aaaa) = (
            query("refused.example", TYPE_A, 1),
            query("refused.example", TYPE_AAAA, 2),
        );
        let answered = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(udp.exchange(&a), async {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                udp.exchange(&aaaa).await
            })
        })
        .await
        .unwrap_or_else(|_| panic!("round {round}: no failure in 2s"));
        for (family, result) in [("A", answered.0), ("AAAA", answered.1)] {
            let error = result.expect_err("a closed port does not answer");
            assert!(
                error.contains("Connection refused"),
                "round {round} {family}: {error}"
            );
        }
    }
}
