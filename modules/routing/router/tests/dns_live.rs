//! DNS in a running configuration: queries hijacked from connections over TCP and UDP, fake
//! addresses routed by their domains, the `resolve` action, and the direct outbound looking up
//! a domain it connects to.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use ours_api::{
    BoxFuture, Destination, Dns, Metadata, Network, Outbound, Outbounds, PacketConn, Plan, RuleSet,
    Stream, unavailable,
};
use ours_bufpool::{Buf, packet_buf};
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use ours_mod_dns::message::TYPE_A;
use ours_mod_dns::{Message, Name, Question, response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

/// Records where each connection it gets was routed to.
struct Capture(String);

static CAPTURED: Mutex<Vec<Metadata>> = Mutex::new(Vec::new());

impl Outbound for Capture {
    fn kind(&self) -> &'static str {
        "capture"
    }

    fn tag(&self) -> &str {
        &self.0
    }

    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        CAPTURED.lock().unwrap().push(metadata.clone());
        let (near, _far) = tokio::io::duplex(64);
        Box::pin(async { Ok(Stream::Boxed(Box::new(near))) })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }
}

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
        "direct" if tag == "real" => ours_mod_direct::build(
            tag,
            blocks.protocol()?,
            cx.default_mark,
            cx.dns,
            &ours_mod_dial::Factory,
        ),
        "direct" => Ok(Arc::new(Capture(tag.to_string()))),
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

/// Answers A queries: `local.example` with 127.0.0.1, others with 192.0.2.<length of the name>.
async fn upstream() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    ours_api::task::spawn(async move {
        let mut buffer = vec![0; 4096];
        loop {
            let (length, from) = socket.recv_from(&mut buffer).await.unwrap();
            let query = Message::parse(&buffer[..length]).unwrap();
            let name = query.questions[0].name.domain();
            let ip = if name == "local.example" {
                IpAddr::from([127, 0, 0, 1])
            } else {
                IpAddr::from([192, 0, 2, name.len() as u8])
            };
            let reply = response::addresses(query.id, &query.questions[0], &[ip], 60);
            socket.send_to(&reply.write(), from).await.unwrap();
        }
    });
    address
}

fn config(upstream: SocketAddr) -> ours_api::config::Config {
    config_with(
        upstream,
        r#"{"match": {"domain_suffix": "fake.example"}, "do": "fakeip"}, {"match": {"domain_suffix": "fake.example"}, "to": {"upstream": "up"}}"#,
    )
}

/// The configuration with `rules` as its DNS rules.
fn config_with(upstream: SocketAddr, rules: &str) -> ours_api::config::Config {
    let text = format!(
        r#"{{"outbounds": {{"capture": {{"direct": null}}, "real": {{"direct": null}}}},
            "dns": {{"upstreams": {{"up": {{"udp": "{}:{}"}}}}, "fakeip": {{"inet4": "198.18.0.0/15"}},
                     "rules": [{rules}], "final": {{"upstream": "up"}}}},
            "route": {{"rules": [{{"match": {{"port": 53}}, "to": "hijack-dns"}},
                                 {{"match": {{"domain_suffix": "fake.example"}}, "to": {{"outbound": "capture"}}}},
                                 {{"match": {{"domain_suffix": "resolve.example"}}, "do": "resolve"}},
                                 {{"match": {{"ip_cidr": "192.0.2.0/24"}}, "to": {{"outbound": "capture"}}}}],
                       "final": {{"outbound": "real"}}}}}}"#,
        upstream.ip(),
        upstream.port()
    );
    ours_testkit::config(text.as_bytes(), &REGISTRY.decoders())
}

fn query(name: &str, id: u16) -> Vec<u8> {
    Message {
        id,
        ..Message::query(Question::new(Name::parse(name).unwrap(), TYPE_A))
    }
    .write()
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

/// A packet flow the test plays the client of.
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

async fn captured(destination: &Destination) -> Option<Metadata> {
    for _ in 0..500 {
        if let Some(found) = CAPTURED.lock().unwrap().iter().find(|metadata| {
            metadata.inbound_destination() == destination
                || metadata.learned().fake.map(Destination::Socket).as_ref() == Some(destination)
        }) {
            return Some(found.clone());
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    None
}

// One test, so the connections it captures are its own.
#[tokio::test]
async fn dns_answers_and_routes() {
    let upstream = upstream().await;
    let runtime = Runtime::new(&[]).unwrap();
    let mut instance = Instance::new(&config(upstream), &REGISTRY).unwrap();
    instance.start(&runtime).await.unwrap();
    let dispatcher = instance.dispatcher();

    // A query over TCP to port 53 is answered by DNS, through the upstream server.
    let (mut client, server) = tokio::io::duplex(4096);
    dispatcher.route_stream(
        Stream::Boxed(Box::new(server)),
        metadata(
            Network::Tcp,
            Destination::Socket("10.0.0.1:53".parse().unwrap()),
        ),
    );
    let asked = query("a.example", 7);
    client
        .write_all(&[&(asked.len() as u16).to_be_bytes()[..], &asked].concat())
        .await
        .unwrap();
    let length = client.read_u16().await.unwrap();
    let mut answer = vec![0; usize::from(length)];
    client.read_exact(&mut answer).await.unwrap();
    let answer = Message::parse(&answer).unwrap();
    assert_eq!(
        (answer.id, answer.addresses()),
        (7, vec![IpAddr::from([192, 0, 2, 9])])
    );

    // Over UDP, a fake domain gets a fake address, sent back as from where the query went.
    let (to_proxy, incoming) = mpsc::unbounded_channel();
    let (outgoing, mut from_proxy) = mpsc::unbounded_channel();
    let dns_server = Destination::Socket("10.0.0.1:53".parse().unwrap());
    let mut packet = packet_buf(64);
    packet
        .extend_from_slice(&query("www.fake.example", 8))
        .unwrap();
    to_proxy.send((packet, dns_server.clone())).unwrap();
    dispatcher.route_packet(
        Box::new(Flow { incoming, outgoing }),
        metadata(Network::Udp, dns_server.clone()),
        Duration::from_secs(5),
    );
    let (answer, from) = tokio::time::timeout(Duration::from_secs(2), from_proxy.recv())
        .await
        .unwrap()
        .unwrap();
    let answer = Message::parse(&answer).unwrap();
    let fake = answer.addresses()[0];
    assert_eq!(
        (answer.id, fake, from),
        (8, IpAddr::from([198, 18, 0, 2]), dns_server.clone())
    );

    // A connection to the fake address is routed by its domain.
    let to_fake = Destination::Socket(SocketAddr::new(fake, 443));
    let (_client, server) = tokio::io::duplex(64);
    dispatcher.route_stream(
        Stream::Boxed(Box::new(server)),
        metadata(Network::Tcp, to_fake.clone()),
    );
    let routed = captured(&to_fake).await.expect("routed to capture");
    assert_eq!(
        routed.destination,
        Destination::Domain("www.fake.example".into(), 443)
    );

    // A fake address nobody was given closes the connection.
    let unknown = Destination::Socket("198.18.0.200:443".parse().unwrap());
    let (mut client, server) = tokio::io::duplex(64);
    dispatcher.route_stream(
        Stream::Boxed(Box::new(server)),
        metadata(Network::Tcp, unknown.clone()),
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), client.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(captured(&unknown).await.is_none());

    // `resolve` looks the domain up for the address rule after it.
    let to_resolve = Destination::Domain("x.resolve.example".into(), 80);
    let (_client, server) = tokio::io::duplex(64);
    dispatcher.route_stream(
        Stream::Boxed(Box::new(server)),
        metadata(Network::Tcp, to_resolve.clone()),
    );
    let routed = captured(&to_resolve)
        .await
        .expect("routed by the resolved address");
    assert_eq!(routed.learned().resolved, [IpAddr::from([192, 0, 2, 17])]);

    // The direct outbound looks up the domain it connects to.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (mut client, server) = tokio::io::duplex(64);
    client.write_all(b"ping").await.unwrap();
    dispatcher.route_stream(
        Stream::Boxed(Box::new(server)),
        metadata(
            Network::Tcp,
            Destination::Domain("local.example".into(), port),
        ),
    );
    let (mut accepted, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut ping = [0; 4];
    accepted.read_exact(&mut ping).await.unwrap();
    assert_eq!(&ping, b"ping");

    // A reload that leaves the fake server as it was keeps its table.
    let changed = config_with(upstream, "");
    instance
        .reload(&changed, &REGISTRY, &runtime)
        .await
        .unwrap();
    let fake_answer = |name: &str, id| {
        let (to_proxy, incoming) = mpsc::unbounded_channel();
        let (outgoing, from_proxy) = mpsc::unbounded_channel();
        let mut packet = packet_buf(64);
        packet.extend_from_slice(&query(name, id)).unwrap();
        to_proxy.send((packet, dns_server.clone())).unwrap();
        instance.dispatcher().route_packet(
            Box::new(Flow { incoming, outgoing }),
            metadata(Network::Udp, dns_server.clone()),
            Duration::from_secs(5),
        );
        (to_proxy, from_proxy)
    };
    let (_keep, mut from_proxy) = fake_answer("www.fake.example", 9);
    let (answer, _) = tokio::time::timeout(Duration::from_secs(2), from_proxy.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::parse(&answer).unwrap().addresses(),
        [IpAddr::from([192, 0, 2, 16])],
        "the new rules ask upstream"
    );
    let routed = captured(&to_fake).await.expect("still routed");
    assert_eq!(
        routed.destination,
        Destination::Domain("www.fake.example".into(), 443)
    );
    let (_client, server) = tokio::io::duplex(64);
    CAPTURED.lock().unwrap().clear();
    instance.dispatcher().route_stream(
        Stream::Boxed(Box::new(server)),
        metadata(Network::Tcp, to_fake.clone()),
    );
    let routed = captured(&to_fake)
        .await
        .expect("the fake address still stands for its domain");
    assert_eq!(
        routed.destination,
        Destination::Domain("www.fake.example".into(), 443)
    );
    instance.close(&runtime).await;
}
