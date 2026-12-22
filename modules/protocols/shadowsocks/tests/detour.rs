use ours_api::{BoxFuture, Destination, Metadata, Network, Outbound, PacketConn, Stream};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

struct Hop {
    packets: Arc<AtomicUsize>,
}
impl Outbound for Hop {
    fn kind(&self) -> &'static str {
        "test"
    }
    fn tag(&self) -> &str {
        "hop"
    }
    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            let dialer = ours_mod_dial::Dialer::new("hop", Default::default(), None);
            let stream = dialer.stream(metadata).await?;
            Ok(Stream::Boxed(Box::new(stream)))
        })
    }
    fn connect_packet<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        self.packets.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            ours_mod_dial::Dialer::new("hop", Default::default(), None)
                .packet(metadata)
                .await
        })
    }
}

fn outbound(
    config: &str,
) -> (
    Arc<dyn Outbound>,
    Arc<AtomicUsize>,
    Arc<ours_api::DialTable>,
) {
    let outbounds: Vec<ours_mod_shadowsocks::options::ShadowsocksOutboundOptions> =
        ours_codec::entities(config.as_bytes(), "outbounds").unwrap();
    let dns = ours_api::DnsCell::new();
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let table = ours_api::DialTable::new();
    let mut services = ours_api::Services::of(Arc::clone(&certificates));
    ours_tls_options::Tls::new(certificates).publish(&mut services);
    services.insert(Arc::clone(&table));
    ours_config::dial::publish(&mut services, Arc::new(ours_mod_dial::Factory));
    let cx = ours_api::Context {
        default_mark: 0,
        dns: &dns,
        services: &services,
        host: None,
    };
    let options = &outbounds[0];
    let built = {
        let mut blocks = ours_api::config::Blocks::of(
            "shadowsocks",
            ours_api::config::Decoded::new(options.clone()),
        );
        blocks.insert(
            "dial",
            ours_api::config::Decoded::new(options.dialer.clone()),
        );
        ours_mod_shadowsocks::build_outbound("ss", options, &blocks, &cx)
    }
    .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let hop: Arc<dyn Outbound> = Arc::new(Hop {
        packets: Arc::clone(&calls),
    });
    table.set(std::collections::HashMap::from([("hop".into(), hop)]));

    (built, calls, table)
}
fn metadata() -> Metadata {
    Metadata::new(
        "test".into(),
        "test",
        Network::Udp,
        "127.0.0.1:1".parse().unwrap(),
        Destination::Socket("192.0.2.1:53".parse().unwrap()),
    )
}
async fn echo(mut conn: Box<dyn PacketConn>, meta: &Metadata) {
    std::future::poll_fn(|cx| conn.poll_send_ready(cx))
        .await
        .unwrap();
    let mut packet = ours_bufpool::packet_buf(5);
    packet.extend_from_slice(b"hello").unwrap();
    conn.send(packet, &meta.destination).unwrap();
    std::future::poll_fn(|cx| conn.poll_flush(cx))
        .await
        .unwrap();
    let (reply, source) = tokio::time::timeout(
        Duration::from_secs(2),
        std::future::poll_fn(|cx| conn.poll_recv(cx)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&reply[..], b"hello");
    assert_eq!(source, meta.destination);
}

#[tokio::test]
async fn udp_round_trip_uses_the_detour() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = ours_api::task::spawn(async move {
        let method = ours_mod_shadowsocks::Method::parse("aes-128-gcm", "test").unwrap();
        let sessions = ours_mod_shadowsocks::Sessions::new(Duration::from_secs(60), None);
        let mut data = [0; 2048];
        let (n, peer) = socket.recv_from(&mut data).await.unwrap();
        let request = ours_mod_shadowsocks::Opened::client(
            &method,
            method.client_psk(),
            &data[..n],
            &sessions,
        )
        .unwrap();
        let reply = ours_mod_shadowsocks::seal_server(
            &method,
            method.client_psk(),
            0,
            1,
            0,
            &request.destination,
            &request.payload,
        )
        .unwrap();
        socket.send_to(&reply, peer).await.unwrap();
    });
    let config = format!(
        r#"{{"outbounds":[{{"type":"shadowsocks","tag":"ss","server":"127.0.0.1","server_port":{port},"method":"aes-128-gcm","password":"test","detour":"hop"}}]}}"#
    );
    let (outbound, calls, _table) = outbound(&config);
    let meta = metadata();
    echo(outbound.connect_packet(&meta).await.unwrap(), &meta).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    server.await.unwrap();
}
