//! The `fakeip` label: a client's query is resolved on, and only addresses that exist are
//! answered from the pool; the proxy's own lookups pass it by.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use ours_api::{
    Destination, Dns, Metadata, Network, Outbounds, PacketConn, Plan, RuleSet, Stream, unavailable,
};
use ours_bufpool::{Buf, packet_buf};
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use ours_mod_dns::message::{
    RCODE_NAME_ERROR, RCODE_REFUSED, RCODE_SUCCESS, TYPE_A, TYPE_AAAA, TYPE_HTTPS, TYPE_PTR,
};
use ours_mod_dns::{Message, Name, Question, Record, response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

fn dns(
    sections: &ours_api::config::Blocks,
    outbounds: &Outbounds<'_>,
    rule_sets: &HashMap<String, Arc<dyn RuleSet>>,
    previous: Option<&Arc<dyn Dns>>,
    plan: &Plan,
    context: &ours_api::DnsContext,
) -> Result<Arc<dyn Dns>, String> {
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

const REGISTRY_OUTBOUND: ours_api::module::OutboundFactory =
    |tag, blocks, cx| match blocks.kind().unwrap_or_default() {
        "direct" => ours_mod_direct::build(
            tag,
            blocks.protocol()?,
            cx.default_mark,
            cx.dns,
            &ours_mod_dial::Factory,
        ),
        other => Err(unavailable("outbound", other, &["direct"])),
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
            Provide::Outbound {
                key: "direct",
                decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                build: REGISTRY_OUTBOUND,
            },
            // The inbound the connections come from: a rule names it.
            Provide::Inbound {
                key: "direct",
                decode: ours_config::listener::<ours_config::options::DirectInboundOptions>,
                build: |tag, blocks, cx| {
                    ours_mod_direct::build_inbound(tag, blocks.protocol()?, cx.services)
                },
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

/// `nx.*` does not exist, `local.*` is 127.0.0.1, others are 192.0.2.<length of the name>;
/// IPv4 only. HTTPS is answered with ALPN, ECH and both hints, the address beside it.
async fn upstream() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    ours_api::task::spawn(async move {
        let mut buffer = vec![0; 4096];
        loop {
            let (length, from) = socket.recv_from(&mut buffer).await.unwrap();
            let query = Message::parse(&buffer[..length]).unwrap();
            let question = &query.questions[0];
            let name = question.name.domain();
            let reply = if name.starts_with("nx.") {
                response::status(&query, RCODE_NAME_ERROR)
            } else if question.qtype == TYPE_HTTPS {
                let mut reply = response::status(&query, RCODE_SUCCESS);
                reply.answers.push(Record {
                    name: question.name.clone(),
                    rtype: TYPE_HTTPS,
                    class: 1,
                    ttl: 60,
                    data: https_data(true),
                });
                reply.additionals.extend(
                    response::addresses(
                        query.id,
                        &Question::new(question.name.clone(), TYPE_A),
                        &[IpAddr::from([192, 0, 2, 1])],
                        60,
                    )
                    .answers,
                );
                reply
            } else {
                let ip = if name.starts_with("local.") {
                    IpAddr::from([127, 0, 0, 1])
                } else {
                    IpAddr::from([192, 0, 2, name.len() as u8])
                };
                response::addresses(query.id, question, &[ip], 60)
            };
            socket.send_to(&reply.write(), from).await.unwrap();
        }
    });
    address
}

/// Priority 1, the owner as target, `alpn=h2`, `ipv4hint` when `hints`, `ech`, `ipv6hint`
/// when `hints`.
fn https_data(hints: bool) -> Vec<u8> {
    let mut data = vec![0, 1, 0];
    data.extend_from_slice(&[0, 1, 0, 3, 2, b'h', b'2']);
    if hints {
        data.extend_from_slice(&[0, 4, 0, 4, 192, 0, 2, 1]);
    }
    data.extend_from_slice(&[0, 5, 0, 3, 0xec, 0xec, 0xec]);
    if hints {
        data.extend_from_slice(&[
            0, 6, 0, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]);
    }
    data
}

fn config(upstream: SocketAddr) -> ours_api::config::Config {
    let text = format!(
        r#"{{"inbounds": {{"in": {{"direct": {{"listen": "127.0.0.1:{}"}}}}}},
            "outbounds": {{"real": {{"direct": null}}}},
            "dns": {{"upstreams": {{"up": {{"udp": "{}:{}"}}}}, "fakeip": {{"inet4": "198.18.0.0/15"}},
                     "rules": [{{"match": {{"domain_suffix": "fake.example"}}, "do": "fakeip"}},
                               {{"match": {{"domain": "blocked.fake.example"}}, "to": "block"}}],
                     "final": {{"upstream": "up"}}}},
            "route": {{"rules": [{{"match": {{"port": 53}}, "to": "hijack-dns"}}], "final": {{"outbound": "real"}}}}}}"#,
        ours_testkit::free_port(),
        upstream.ip(),
        upstream.port()
    );
    ours_testkit::config(text.as_bytes(), &REGISTRY.decoders())
}

fn metadata(network: Network, destination: Destination) -> Metadata {
    Metadata::new(
        "in".into(),
        "test",
        network,
        "192.0.2.200:1000".parse().unwrap(),
        destination,
    )
}

struct Flow {
    incoming: mpsc::UnboundedReceiver<(Buf, Destination)>,
    outgoing: mpsc::UnboundedSender<(Vec<u8>, Destination)>,
}

impl PacketConn for Flow {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        self.incoming
            .poll_recv(cx)
            .map(|packet| packet.ok_or_else(|| io::ErrorKind::UnexpectedEof.into()))
    }

    fn poll_send_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        self.outgoing
            .send((packet.to_vec(), destination.clone()))
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

async fn ask(instance: &Instance, name: &str, qtype: u16) -> Message {
    let dns_server = Destination::Socket("10.0.0.1:53".parse().unwrap());
    let (to_proxy, incoming) = mpsc::unbounded_channel();
    let (outgoing, mut from_proxy) = mpsc::unbounded_channel();
    let mut packet = packet_buf(64);
    packet
        .extend_from_slice(
            &Message::query(Question::new(Name::parse(name).unwrap(), qtype)).write(),
        )
        .unwrap();
    to_proxy.send((packet, dns_server.clone())).unwrap();
    instance.dispatcher().route_packet(
        Box::new(Flow { incoming, outgoing }),
        metadata(Network::Udp, dns_server),
        Duration::from_secs(5),
    );
    let (answer, _) = tokio::time::timeout(Duration::from_secs(2), from_proxy.recv())
        .await
        .unwrap()
        .unwrap();
    drop(to_proxy);
    Message::parse(&answer).unwrap()
}

#[tokio::test]
async fn the_label_resolves_on() {
    let upstream = upstream().await;
    let runtime = Runtime::new(&[]).unwrap();
    let instance = Instance::new(&config(upstream), &REGISTRY).unwrap();
    instance.start(&runtime).await.unwrap();

    let pooled = ask(&instance, "a.fake.example", TYPE_A).await;
    assert_eq!(
        (pooled.rcode(), pooled.addresses()),
        (RCODE_SUCCESS, vec![IpAddr::from([198, 18, 0, 2])]),
        "an address that exists comes from the pool"
    );
    let missing = ask(&instance, "nx.fake.example", TYPE_A).await;
    assert_eq!(
        (missing.rcode(), missing.addresses()),
        (RCODE_NAME_ERROR, vec![]),
        "a name that does not exist stays so"
    );
    let no_v6 = ask(&instance, "a.fake.example", TYPE_AAAA).await;
    assert_eq!(
        (no_v6.rcode(), no_v6.answers.len()),
        (RCODE_SUCCESS, 0),
        "no IPv6 address, no fake one"
    );
    let https = ask(&instance, "a.fake.example", TYPE_HTTPS).await;
    let records: Vec<(u16, Vec<u8>)> = https
        .answers
        .iter()
        .chain(&https.additionals)
        .map(|record| (record.rtype, record.data.clone()))
        .collect();
    assert_eq!(
        records,
        [(TYPE_HTTPS, https_data(false))],
        "HTTPS keeps ALPN and ECH, loses what would bypass the pool"
    );
    let plain_https = ask(&instance, "other.example", TYPE_HTTPS).await;
    assert_eq!(
        plain_https.answers[0].data,
        https_data(true),
        "unlabeled HTTPS is untouched"
    );
    let reverse = ask(&instance, "2.0.18.198.in-addr.arpa", TYPE_PTR).await;
    assert_eq!(
        reverse
            .answers
            .iter()
            .map(|record| record.data.clone())
            .collect::<Vec<_>>(),
        [Name::parse("a.fake.example").unwrap().wire().to_vec()],
        "a fake address is named from the pool"
    );
    let unknown = ask(&instance, "9.9.18.198.in-addr.arpa", TYPE_PTR).await;
    assert_eq!(
        unknown.rcode(),
        RCODE_NAME_ERROR,
        "a fake address nobody was given is not asked upstream"
    );
    let blocked = ask(&instance, "blocked.fake.example", TYPE_A).await;
    assert_eq!(
        blocked.rcode(),
        RCODE_REFUSED,
        "a refusal after the label still refuses"
    );
    let plain = ask(&instance, "other.example", TYPE_A).await;
    assert_eq!(plain.addresses(), [IpAddr::from([192, 0, 2, 13])]);

    // The direct outbound's own lookup of a labeled name gets the real address.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (mut client, server) = tokio::io::duplex(64);
    client.write_all(b"ping").await.unwrap();
    instance.dispatcher().route_stream(
        Stream::Boxed(Box::new(server)),
        metadata(
            Network::Tcp,
            Destination::Domain("local.fake.example".into(), port),
        ),
    );
    let (mut accepted, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut ping = [0; 4];
    accepted.read_exact(&mut ping).await.unwrap();
    assert_eq!(&ping, b"ping");
}

#[tokio::test]
async fn auto_nft_answers_for_real_what_goes_to_the_kernel() {
    let upstream = upstream().await;
    let mut options = config(upstream);
    let text = r#"{"rules": [{"inbound": ["in"], "action": "hijack-dns"},
                             {"domain": "refused.fake.example", "action": "reject"},
                             {"domain_suffix": "proxied.fake.example", "outbound": "real", "override_port": 1},
                             {"ip_cidr": "192.0.2.21/32", "action": "reject"}], "final": "real"}"#;
    let written: ours_mod_router::options::RouteRules =
        ours_codec::section(format!(r#"{{"route": {text}}}"#).as_bytes(), "route").unwrap();
    options.sections.insert(
        "route.rules",
        ours_api::config::Decoded::new(written.rules.clone()).whole(ours_api::ComponentKind::Route),
    );
    let runtime = Runtime::new(&[]).unwrap();
    let instance = Instance::new(&options, &REGISTRY).unwrap();
    instance.start(&runtime).await.unwrap();
    let world = ours_mod_router::bypass::World::of(
        options
            .sections
            .get::<ours_config::options::RouteOptions>("route"),
        instance.outbounds(),
        instance.default_outbound().as_ref(),
        instance.service::<ours_api::dns::FakeRanges>().as_deref(),
    );
    let capture = ours_mod_router::bypass::capture(
        &world,
        instance.rules().as_ref(),
        ours_mod_router::bypass::Mode::Rules,
        "tproxy",
    );
    let answers = ours_mod_router::bypass::Answers::new(
        &world,
        Arc::clone(instance.rules()),
        "tproxy",
        &capture,
    )
    .unwrap();
    instance.dns().set_real_answers(Some(Arc::new(answers)));

    let real = ask(&instance, "a.fake.example", TYPE_A).await;
    assert_eq!(
        real.addresses(),
        [IpAddr::from([192, 0, 2, 14])],
        "the rules send it to the kernel"
    );
    assert!(real.answers.iter().all(|record| record.ttl <= 60));
    assert_eq!(
        ask(&instance, "refused.fake.example", TYPE_A).await.rcode(),
        RCODE_REFUSED,
        "every path rejects it"
    );
    let proxied = ask(&instance, "a.proxied.fake.example", TYPE_A).await;
    assert_eq!(
        proxied.addresses(),
        [IpAddr::from([198, 18, 0, 2])],
        "a rule sends it to the process"
    );
    let captured = ask(&instance, "captured.fake.example", TYPE_A).await;
    assert_eq!(
        captured.addresses(),
        [IpAddr::from([198, 18, 0, 3])],
        "its address is captured"
    );

    instance.dns().set_real_answers(None);
    assert_eq!(
        ask(&instance, "b.fake.example", TYPE_A).await.addresses(),
        [IpAddr::from([198, 18, 0, 4])]
    );
}
