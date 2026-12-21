//! Detour and overrides on real loopback sockets: a chain of outbounds dials the destination
//! through each of them, an unknown tag fails with its name, a bind address pins the source, and
//! an override replaces where the connection goes.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ours_api::{
    BoxFuture, Destination, DialTable, Metadata, Network, Outbound, PacketConn, Stream,
};
use ours_config::dial::DialOptions;
use ours_mod_dial::Dialer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A `direct` outbound over a dialer, as the real one is.
struct Direct {
    tag: String,
    dialer: Dialer,
}

impl Direct {
    fn build(tag: &str, options: DialOptions) -> Arc<Self> {
        Arc::new(Direct {
            tag: tag.to_string(),
            dialer: Dialer::new(tag, options, None),
        })
    }
}

impl Outbound for Direct {
    fn kind(&self) -> &'static str {
        "direct"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        self.dialer.stream(metadata)
    }

    fn connect_packet<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        self.dialer.packet(metadata)
    }
}

fn metadata(destination: SocketAddr) -> Metadata {
    Metadata::new(
        "in".into(),
        "test",
        Network::Tcp,
        "192.0.2.1:1000".parse().unwrap(),
        destination.into(),
    )
}

/// A loopback server that greets each connection with its peer address and counts connections.
async fn server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    ours_api::task::spawn(async move {
        loop {
            let Ok((mut stream, peer)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let _ = stream.write_all(peer.to_string().as_bytes()).await;
        }
    });
    (address, accepted)
}

/// The greeting a connection to `address` gets back.
async fn greeting(stream: &mut Stream) -> String {
    let mut data = vec![0; 64];
    let length = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut data))
        .await
        .unwrap()
        .unwrap();
    data.truncate(length);
    String::from_utf8(data).unwrap()
}

#[tokio::test]
async fn a_detour_chain_reaches_the_destination_through_every_outbound() {
    let (address, accepted) = server().await;
    let table = DialTable::new();
    let second = Direct::build(
        "second",
        DialOptions {
            detour: "third".to_string(),
            ..DialOptions::default()
        },
    );
    let third = Direct::build("third", DialOptions::default());
    table.set(std::collections::HashMap::from([
        (
            "second".to_string(),
            Arc::clone(&second) as Arc<dyn Outbound>,
        ),
        ("third".to_string(), Arc::clone(&third) as Arc<dyn Outbound>),
    ]));
    for outbound in [&second, &third] {
        outbound.dialer.set_table(&table);
    }
    let first = Direct::build(
        "first",
        DialOptions {
            detour: "second".to_string(),
            ..DialOptions::default()
        },
    );
    first.dialer.set_table(&table);

    let mut stream = first.connect_stream(&metadata(address)).await.unwrap();
    let peer: SocketAddr = greeting(&mut stream).await.parse().unwrap();
    assert_eq!(peer.ip(), "127.0.0.1".parse::<std::net::IpAddr>().unwrap());
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_unknown_detour_tag_names_itself() {
    let table = DialTable::new();
    table.set(Default::default());
    let outbound = Direct::build(
        "a",
        DialOptions {
            detour: "missing".to_string(),
            ..DialOptions::default()
        },
    );
    outbound.dialer.set_table(&table);
    let error = outbound
        .connect_stream(&metadata("127.0.0.1:9".parse().unwrap()))
        .await
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "outbound detour not found: missing");
}

#[tokio::test]
async fn a_detour_loop_fails_instead_of_hanging() {
    let table = DialTable::new();
    let a = Direct::build(
        "a",
        DialOptions {
            detour: "b".to_string(),
            ..DialOptions::default()
        },
    );
    let b = Direct::build(
        "b",
        DialOptions {
            detour: "a".to_string(),
            ..DialOptions::default()
        },
    );
    table.set(std::collections::HashMap::from([
        ("a".to_string(), Arc::clone(&a) as Arc<dyn Outbound>),
        ("b".to_string(), Arc::clone(&b) as Arc<dyn Outbound>),
    ]));
    for outbound in [&a, &b] {
        outbound.dialer.set_table(&table);
    }
    let error = tokio::time::timeout(
        Duration::from_secs(5),
        a.connect_stream(&metadata("127.0.0.1:9".parse().unwrap())),
    )
    .await
    .expect("a loop does not hang")
    .err()
    .unwrap();
    assert!(
        error
            .to_string()
            .starts_with("outbound detour loop: a -> b -> a"),
        "{error}"
    );
}

#[tokio::test]
async fn a_bind_address_pins_the_source_of_the_connection() {
    let (address, _) = server().await;
    let options = DialOptions {
        socket: ours_net_sys::SocketOptions {
            inet4_bind_address: Some("127.0.0.2".parse().unwrap()),
            ..Default::default()
        },
        ..DialOptions::default()
    };
    let outbound = Direct::build("bound", options);
    let mut stream = outbound.connect_stream(&metadata(address)).await.unwrap();
    let peer: SocketAddr = greeting(&mut stream).await.parse().unwrap();
    assert_eq!(
        peer.ip(),
        "127.0.0.2".parse::<std::net::IpAddr>().unwrap(),
        "the source address is the one bound"
    );
}

#[tokio::test]
async fn a_bind_address_that_is_not_local_fails_the_dial() {
    let (address, _) = server().await;
    let options = DialOptions {
        socket: ours_net_sys::SocketOptions {
            inet4_bind_address: Some("192.0.2.7".parse().unwrap()),
            ..Default::default()
        },
        ..DialOptions::default()
    };
    let error = Direct::build("bound", options)
        .connect_stream(&metadata(address))
        .await
        .err()
        .unwrap();
    // `DialSerial` joins the per-address errors: the bind failure is in the text.
    assert!(
        error
            .to_string()
            .contains("Cannot assign requested address"),
        "{error}"
    );
}

#[tokio::test]
async fn an_override_replaces_where_the_connection_goes() {
    let (address, accepted) = server().await;
    let mut routed = metadata("198.51.100.1:80".parse().unwrap());
    routed.learn().original_destination = Some(routed.destination.clone());
    routed.override_address = Some(ours_api::Override::Ip(address.ip()));
    routed.override_port = Some(address.port());
    routed.destination = Destination::Socket(address);
    assert_eq!(
        routed.inbound_destination(),
        &Destination::Socket("198.51.100.1:80".parse().unwrap())
    );

    let outbound = Direct::build("out", DialOptions::default());
    let mut stream = outbound.connect_stream(&routed).await.unwrap();
    let peer: SocketAddr = greeting(&mut stream).await.parse().unwrap();
    assert_eq!(peer.ip(), "127.0.0.1".parse::<std::net::IpAddr>().unwrap());
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// A UDP server that echoes each datagram back; returns its address.
async fn udp_echo() -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    ours_api::task::spawn(async move {
        let mut buffer = vec![0; 65535];
        loop {
            let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            let _ = socket.send_to(&buffer[..length], from).await;
        }
    });
    address
}

#[tokio::test]
async fn a_packet_flow_through_a_detour_reaches_the_destination() {
    let target = udp_echo().await;
    let table = DialTable::new();
    let inner = Direct::build("inner", DialOptions::default());
    table.set(std::collections::HashMap::from([(
        "inner".to_string(),
        Arc::clone(&inner) as Arc<dyn Outbound>,
    )]));
    inner.dialer.set_table(&table);
    let outer = Direct::build(
        "outer",
        DialOptions {
            detour: "inner".to_string(),
            ..DialOptions::default()
        },
    );
    outer.dialer.set_table(&table);

    let metadata = Metadata::new(
        "in".into(),
        "test",
        Network::Udp,
        "192.0.2.1:1000".parse().unwrap(),
        target.into(),
    );
    let mut flow = outer.connect_packet(&metadata).await.unwrap();
    let mut packet = ours_bufpool::packet_buf(4);
    packet.extend_from_slice(b"ping").unwrap();
    std::future::poll_fn(|cx| flow.poll_send_ready(cx))
        .await
        .unwrap();
    flow.send(packet, &Destination::Socket(target)).unwrap();
    let (answer, from) = tokio::time::timeout(
        Duration::from_secs(5),
        std::future::poll_fn(|cx| flow.poll_recv(cx)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(answer.to_vec(), b"ping");
    assert_eq!(from, Destination::Socket(target));
}

#[tokio::test]
async fn a_packet_flow_to_ipv6_binds_ipv6_even_with_only_an_ipv4_bind_address() {
    // sing-box keeps a `udpDialer4` and a `udpDialer6` and picks by destination; a flow to an
    // IPv6 destination must not be forced onto the IPv4-bound socket.
    let options = DialOptions {
        socket: ours_net_sys::SocketOptions {
            inet4_bind_address: Some("127.0.0.2".parse().unwrap()),
            ..Default::default()
        },
        ..DialOptions::default()
    };
    let outbound = Direct::build("bound", options);
    let metadata = Metadata::new(
        "in".into(),
        "test",
        Network::Udp,
        "192.0.2.1:1000".parse().unwrap(),
        SocketAddr::new("::1".parse().unwrap(), 9).into(),
    );
    let flow = outbound.connect_packet(&metadata).await;
    // The socket is made in the destination's family; only the unknown address fails a send.
    let flow = flow.expect("an IPv6 socket is bound for an IPv6 destination");
    drop(flow);
}
