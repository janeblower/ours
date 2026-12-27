//! Real socket forwarding, selection interruption, URL probes and persistent choices.
use ours_api::adapter::Group as _;
use ours_api::{
    BoxFuture, Destination, DialTable, Metadata, Network, Outbound, PacketConn, Stream,
};
use ours_atomic64::AtomicU64;
use ours_bufpool::{Buf, packet_buf};
use ours_mod_group::Group;
use ours_mod_group::options::{Automatic, GroupOptions, Manual, Pick, Probe, Rank, Spread, Stable};
use ours_tls_options::Tls;
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream, UdpSocket},
};
/// The three shapes of a group these tests build: chosen by hand, by delay and by order.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
struct SelectorOutboundOptions {
    #[config(always)]
    #[config(reference = "outbound")]
    outbounds: Vec<String>,
    #[config(reference = "outbound")]
    default: String,
    interrupt_exist_connections: bool,
    #[config(skip)]
    allow_empty: bool,
}
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
struct URLTestOutboundOptions {
    #[config(always)]
    #[config(reference = "outbound")]
    outbounds: Vec<String>,
    url: String,
    interval: ours_codec::types::Duration,
    tolerance: u16,
    idle_timeout: ours_codec::types::Duration,
    interrupt_exist_connections: bool,
    #[config(skip)]
    allow_empty: bool,
}
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
struct FallbackOutboundOptions {
    #[config(always)]
    #[config(reference = "outbound")]
    outbounds: Vec<String>,
    url: String,
    interval: ours_codec::types::Duration,
    recovery_successes: u16,
    idle_timeout: ours_codec::types::Duration,
    interrupt_exist_connections: bool,
    #[config(skip)]
    allow_empty: bool,
}
trait Shapes {
    fn selector(
        tag: &str,
        options: &SelectorOutboundOptions,
        tls: &Tls,
    ) -> Result<Arc<Group>, String>;
    fn urltest(
        tag: &str,
        options: &URLTestOutboundOptions,
        tls: &Tls,
    ) -> Result<Arc<Group>, String>;
    fn fallback(
        tag: &str,
        options: &FallbackOutboundOptions,
        tls: &Tls,
    ) -> Result<Arc<Group>, String>;
}
impl Shapes for Group {
    fn selector(
        tag: &str,
        options: &SelectorOutboundOptions,
        tls: &Tls,
    ) -> Result<Arc<Group>, String> {
        let rank = Rank::Manual(Manual {
            default: options.default.clone(),
        });
        Group::new(
            tag,
            &GroupOptions {
                outbounds: options.outbounds.clone(),
                interrupt_exist_connections: options.interrupt_exist_connections,
                rank,
                allow_empty: options.allow_empty,
            },
            tls,
        )
    }
    fn urltest(
        tag: &str,
        options: &URLTestOutboundOptions,
        tls: &Tls,
    ) -> Result<Arc<Group>, String> {
        let probe = Probe {
            url: options.url.clone(),
            interval: options.interval,
            idle_timeout: options.idle_timeout,
            tolerance: options.tolerance,
            recovery: 0,
        };
        let rank = Rank::Delay(Automatic {
            probe: Some(probe),
            ..Default::default()
        });
        Group::new(
            tag,
            &GroupOptions {
                outbounds: options.outbounds.clone(),
                interrupt_exist_connections: options.interrupt_exist_connections,
                rank,
                allow_empty: options.allow_empty,
            },
            tls,
        )
    }
    fn fallback(
        tag: &str,
        options: &FallbackOutboundOptions,
        tls: &Tls,
    ) -> Result<Arc<Group>, String> {
        let probe = Probe {
            url: options.url.clone(),
            interval: options.interval,
            idle_timeout: options.idle_timeout,
            tolerance: 0,
            recovery: options.recovery_successes,
        };
        let rank = Rank::Order(Automatic {
            probe: Some(probe),
            ..Default::default()
        });
        Group::new(
            tag,
            &GroupOptions {
                outbounds: options.outbounds.clone(),
                interrupt_exist_connections: options.interrupt_exist_connections,
                rank,
                allow_empty: options.allow_empty,
            },
            tls,
        )
    }
}
fn tls() -> Tls {
    Tls::new(
        ours_mod_tls::Certificates::new(Some(&ours_mod_tls::CertificateOptions {
            store: "none".into(),
            ..Default::default()
        }))
        .unwrap(),
    )
}
fn metadata(network: Network) -> Metadata {
    Metadata::new(
        "test".into(),
        "test",
        network,
        "127.0.0.1:1".parse().unwrap(),
        Destination::Socket("192.0.2.1:80".parse().unwrap()),
    )
}
struct Backend {
    tag: String,
    tcp: SocketAddr,
    udp: SocketAddr,
    delay: AtomicU64,
    fail: AtomicBool,
    calls: AtomicUsize,
    udp_supported: bool,
}
impl Outbound for Backend {
    fn kind(&self) -> &'static str {
        "test"
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn supports(&self, n: Network) -> bool {
        n == Network::Tcp || self.udp_supported
    }
    fn connect_stream<'a>(&'a self, _metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.fail.load(Ordering::Relaxed) {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            tokio::time::sleep(Duration::from_millis(self.delay.load(Ordering::Relaxed))).await;
            Ok(Stream::Tcp(TcpStream::connect(self.tcp).await?))
        })
    }
    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async move {
            let socket = UdpSocket::bind("127.0.0.1:0").await?;
            socket.connect(self.udp).await?;
            Ok(Box::new(Udp {
                socket,
                target: self.udp,
                buffer: [0; 4096],
            }) as Box<dyn PacketConn>)
        })
    }
}
struct Udp {
    socket: UdpSocket,
    target: SocketAddr,
    buffer: [u8; 4096],
}
impl PacketConn for Udp {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        let mut buf = ReadBuf::new(&mut self.buffer);
        std::task::ready!(self.socket.poll_recv(cx, &mut buf))?;
        let mut packet = packet_buf(buf.filled().len());
        packet.extend_from_slice(buf.filled()).unwrap();
        Poll::Ready(Ok((packet, Destination::Socket(self.target))))
    }
    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.poll_send_ready(cx)
    }
    fn send(&mut self, packet: Buf, _destination: &Destination) -> io::Result<()> {
        self.socket.try_send(&packet).map(drop)
    }
}
async fn backend(tag: &str, http: bool, udp_supported: bool, delay: u64) -> Arc<Backend> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp = listener.local_addr().unwrap();
    let marker = tag.as_bytes()[0];
    ours_api::task::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            ours_api::task::spawn(async move {
                if http {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        let Ok(b) = s.read_u8().await else { return };
                        head.push(b);
                    }
                    assert!(head.starts_with(b"HEAD "));
                    // HEAD advertises GET's length without carrying a body. A zero
                    // probe body limit must not reject this healthy member.
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8388608\r\n\r\n")
                        .await;
                } else {
                    let _ = s.write_all(&[marker]).await;
                    let (mut r, mut w) = tokio::io::split(s);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                }
            });
        }
    });
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp = socket.local_addr().unwrap();
    ours_api::task::spawn(async move {
        let mut buf = [0; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let mut data = vec![marker];
            data.extend_from_slice(&buf[..n]);
            let _ = socket.send_to(&data, from).await;
        }
    });
    Arc::new(Backend {
        tag: tag.into(),
        tcp,
        udp,
        delay: AtomicU64::new(delay),
        fail: AtomicBool::new(false),
        calls: AtomicUsize::new(0),
        udp_supported,
    })
}
fn table(group: &Arc<Group>, backends: &[Arc<Backend>]) -> Arc<DialTable> {
    let table = DialTable::new();
    let mut entries: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
    for b in backends {
        entries.insert(b.tag.clone(), Arc::clone(b) as _);
    }
    entries.insert(group.tag().into(), Arc::clone(group) as _);
    table.set(entries);
    group.set_table(&table);
    table
}
fn selector(interrupt: bool) -> Arc<Group> {
    Group::selector(
        "choice",
        &SelectorOutboundOptions {
            outbounds: vec!["A".into(), "B".into()],
            default: "A".into(),
            interrupt_exist_connections: interrupt,
            ..Default::default()
        },
        &tls(),
    )
    .unwrap()
}
async fn packet(conn: &mut Box<dyn PacketConn>, data: &[u8]) -> Vec<u8> {
    std::future::poll_fn(|cx| conn.poll_send_ready(cx))
        .await
        .unwrap();
    let mut buf = packet_buf(data.len());
    buf.extend_from_slice(data).unwrap();
    conn.send(buf, &Destination::Socket("192.0.2.1:80".parse().unwrap()))
        .unwrap();
    std::future::poll_fn(|cx| conn.poll_recv(cx))
        .await
        .unwrap()
        .0
        .to_vec()
}
#[tokio::test]
async fn a_group_chosen_by_hand_is_probed_on_request_and_keeps_its_choice() {
    let a = backend("A", false, true, 0).await;
    let b = backend("B", false, true, 300).await;
    a.fail.store(true, Ordering::Relaxed);
    let group = selector(false);
    let _table = table(&group, &[Arc::clone(&a), Arc::clone(&b)]);
    group.start();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(a.calls.load(Ordering::Relaxed), 0, "probed unasked");
    assert_eq!((group.pending(), group.probed()), (vec![], None));
    let worker = Arc::clone(&group);
    let probe = ours_api::task::spawn(async move { worker.probe_once().await });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while group.pending() != ["B"] {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{:?}",
            group.pending()
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(
        group.probe_delays(),
        [("A".into(), None)],
        "told as it comes"
    );
    assert_eq!(group.probed(), None);
    // The backends speak no TLS, which the address probed by default takes.
    let delays = probe.await.unwrap().unwrap();
    assert_eq!(delays, [("A".into(), None), ("B".into(), None)].into());
    assert_eq!(b.calls.load(Ordering::Relaxed), 1);
    assert!(group.pending().is_empty() && group.probed().is_some());
    assert_eq!(group.selected().as_deref(), Some("A"));
    group.close();
}
#[tokio::test]
async fn pinned_selection_freezes_the_dial_and_still_observes_interrupts() {
    for interrupt in [false, true] {
        let a = backend("A", false, true, 0).await;
        let b = backend("B", false, true, 0).await;
        let group = selector(interrupt);
        let _table = table(&group, &[Arc::clone(&a), Arc::clone(&b)]);
        let snapshot: HashMap<String, Arc<dyn Outbound>> = HashMap::from([
            ("A".into(), a as Arc<dyn Outbound>),
            ("B".into(), b as Arc<dyn Outbound>),
        ]);
        let pinned = group.resolve_group(&snapshot, &metadata(Network::Tcp));
        group.select("B").unwrap();
        let result = pinned.connect_stream(&metadata(Network::Tcp)).await;
        if interrupt {
            assert!(
                matches!(result,Err(error) if error.kind() == io::ErrorKind::ConnectionAborted)
            );
        } else {
            assert_eq!(result.unwrap().read_u8().await.unwrap(), b'A');
        }
    }
}

#[tokio::test]
async fn selector_switches_new_tcp_udp_flows_and_keeps_existing_ones() {
    let a = backend("A", false, true, 0).await;
    let b = backend("B", false, true, 0).await;
    let group = selector(false);
    let _table = table(&group, &[a, b]);
    let meta = metadata(Network::Tcp);
    let mut old = group.connect_stream(&meta).await.unwrap();
    assert!(matches!(old, Stream::Tcp(_)));
    assert_eq!(old.read_u8().await.unwrap(), b'A');
    let udp = metadata(Network::Udp);
    let mut packets = group.connect_packet(&udp).await.unwrap();
    assert_eq!(packet(&mut packets, b"one").await, b"Aone");
    assert!(group.select("missing").is_err());
    assert_eq!(group.selected().as_deref(), Some("A"));
    group.select("B").unwrap();
    old.write_all(b"old").await.unwrap();
    let mut got = [0; 3];
    old.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"old");
    assert_eq!(packet(&mut packets, b"two").await, b"Atwo");
    let mut new = group.connect_stream(&meta).await.unwrap();
    assert_eq!(new.read_u8().await.unwrap(), b'B');
    let mut new_packets = group.connect_packet(&udp).await.unwrap();
    assert_eq!(packet(&mut new_packets, b"new").await, b"Bnew");
}
#[tokio::test]
async fn selection_interrupts_idle_tcp_udp_and_an_inflight_dial() {
    let a = backend("A", false, true, 0).await;
    let b = backend("B", false, true, 0).await;
    let group = selector(true);
    let _table = table(&group, &[Arc::clone(&a), b]);
    let meta = metadata(Network::Tcp);
    let mut stream = group.connect_stream(&meta).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'A');
    let udp = metadata(Network::Udp);
    let mut packets = group.connect_packet(&udp).await.unwrap();
    assert_eq!(packet(&mut packets, b"old").await, b"Aold");
    group.select("A").unwrap();
    assert_eq!(
        packet(&mut packets, b"same").await,
        b"Asame",
        "the same choice interrupts nothing"
    );
    let blocked =
        ours_api::task::spawn(async move { stream.read_u8().await.err().unwrap().kind() });
    tokio::task::yield_now().await;
    group.select("B").unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), blocked)
            .await
            .unwrap()
            .unwrap(),
        io::ErrorKind::ConnectionAborted
    );
    assert_eq!(
        std::future::poll_fn(|cx| packets.poll_recv(cx))
            .await
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::ConnectionAborted
    );
    group.select("A").unwrap();
    a.delay.store(3_600_000, Ordering::Relaxed);
    let before = a.calls.load(Ordering::Relaxed);
    let worker = Arc::clone(&group);
    let pending = ours_api::task::spawn(async move {
        worker
            .connect_stream(&metadata(Network::Tcp))
            .await
            .err()
            .unwrap()
            .kind()
    });
    while a.calls.load(Ordering::Relaxed) == before {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    group.select("B").unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), pending)
            .await
            .unwrap()
            .unwrap(),
        io::ErrorKind::ConnectionAborted
    );
}
#[tokio::test]
async fn urltest_tolerance_failure_and_separate_udp_selection() {
    let slow = backend("slow", true, true, 100).await;
    let fast = backend("fast", true, false, 70).await;
    let group = Group::urltest(
        "auto",
        &URLTestOutboundOptions {
            outbounds: vec!["slow".into(), "fast".into()],
            url: "http://probe.invalid/".into(),
            ..Default::default()
        },
        &tls(),
    )
    .unwrap();
    let _table = table(&group, &[Arc::clone(&slow), Arc::clone(&fast)]);
    let delays = group.probe_once().await.unwrap();
    // By what was measured: a probe on a busy machine takes longer than its member does.
    let held = delays["slow"].unwrap() <= delays["fast"].unwrap() + 50;
    assert_eq!(
        group.selected().as_deref(),
        Some(if held { "slow" } else { "fast" }),
        "30ms improvement is below default tolerance50: {delays:?}"
    );
    slow.delay.store(1000, Ordering::Relaxed);
    fast.delay.store(5, Ordering::Relaxed);
    group.probe_once().await.unwrap();
    assert_eq!(group.selected().as_deref(), Some("fast"));
    slow.delay.store(1, Ordering::Relaxed);
    assert_eq!(group.selected_for(Network::Udp), "slow");
    let snapshot: HashMap<String, Arc<dyn Outbound>> = HashMap::from([
        ("fast".into(), Arc::clone(&fast) as Arc<dyn Outbound>),
        ("slow".into(), Arc::clone(&slow) as Arc<dyn Outbound>),
    ]);
    let tcp = group.resolve_group(&snapshot, &metadata(Network::Tcp));
    let udp = group.resolve_group(&snapshot, &metadata(Network::Udp));
    assert_eq!(tcp.connection_member().unwrap().tag(), "fast");
    assert_eq!(udp.connection_member().unwrap().tag(), "slow");
    let mut stream = tcp.connect_stream(&metadata(Network::Tcp)).await.unwrap();
    stream
        .write_all(b"HEAD / HTTP/1.1\r\nHost: probe.invalid\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'H');
    let mut packets = udp.connect_packet(&metadata(Network::Udp)).await.unwrap();
    assert_eq!(packet(&mut packets, b"pinned").await, b"spinned");
    fast.fail.store(true, Ordering::Relaxed);
    let delays = group.probe_once().await.unwrap();
    assert_eq!(delays["fast"], None);
    assert_eq!(group.selected().as_deref(), Some("slow"));
    assert!(group.select("fast").is_err());
    slow.fail.store(true, Ordering::Relaxed);
    group.probe_once().await.unwrap();
    assert_eq!(
        group.selected().as_deref(),
        Some("slow"),
        "without history use first supported member"
    );
}
#[tokio::test]
async fn urltest_pauses_when_idle_and_resumes_on_traffic_then_stops() {
    let a = backend("A", true, true, 2).await;
    let b = backend("B", true, true, 2).await;
    let idle_timeout = Duration::from_millis(500);
    let config = URLTestOutboundOptions {
        outbounds: vec!["A".into(), "B".into()],
        url: "http://probe.invalid/".into(),
        interval: ours_codec::types::Duration::parse("20ms").unwrap(),
        idle_timeout: ours_codec::types::Duration(idle_timeout.as_nanos() as i64),
        tolerance: 50,
        ..Default::default()
    };
    let group = Group::urltest("auto", &config, &tls()).unwrap();
    let _table = table(&group, &[Arc::clone(&a), Arc::clone(&b)]);
    let calls = || a.calls.load(Ordering::Relaxed) + b.calls.load(Ordering::Relaxed);
    let wait_for_calls = async |minimum| {
        tokio::time::timeout(Duration::from_secs(1), async {
            while calls() < minimum {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("expected at least {minimum} calls, got {}", calls()));
    };
    // Probes every 20 ms stop, if not at once: none for 80 ms within `deadline`.
    let quiet = async |deadline: tokio::time::Instant, why: &str| loop {
        let count = calls();
        tokio::time::sleep(Duration::from_millis(80)).await;
        if calls() == count {
            return count;
        }
        assert!(tokio::time::Instant::now() < deadline, "{why}");
    };
    group.start();
    let idle = tokio::time::Instant::now() + idle_timeout;
    wait_for_calls(2).await;
    tokio::time::sleep_until(idle).await;
    let count = quiet(
        idle + Duration::from_secs(2),
        "the idle group should stop probing",
    )
    .await;
    drop(group.connect_stream(&metadata(Network::Tcp)).await.unwrap());
    // The connection itself makes one call. A subsequent call must come from a probe.
    wait_for_calls(count + 2).await;
    group.close();
    let closed = tokio::time::Instant::now();
    quiet(
        closed + Duration::from_secs(2),
        "the closed group should stop probing",
    )
    .await;
}
#[test]
fn rejects_bad_members_defaults_and_timing() {
    assert!(Group::selector("x", &Default::default(), &tls()).is_err());
    let open = SelectorOutboundOptions {
        allow_empty: true,
        ..Default::default()
    };
    assert!(
        Group::selector("x", &open, &tls())
            .unwrap()
            .selected()
            .is_some_and(|tag| tag.is_empty())
    );
    assert!(
        Group::selector(
            "x",
            &SelectorOutboundOptions {
                outbounds: vec!["A".into(), "A".into()],
                ..Default::default()
            },
            &tls()
        )
        .is_err()
    );
    assert!(
        Group::selector(
            "x",
            &SelectorOutboundOptions {
                outbounds: vec!["A".into()],
                default: "B".into(),
                ..Default::default()
            },
            &tls()
        )
        .is_err()
    );
}

#[tokio::test]
async fn selector_obeys_the_selected_members_network_capability() {
    let a = backend("A", false, false, 0).await;
    let b = backend("B", false, true, 0).await;
    let group = selector(false);
    let _table = table(&group, &[a, b]);
    let meta = metadata(Network::Udp);
    assert!(!group.supports(Network::Udp));
    assert_eq!(
        group.connect_packet(&meta).await.err().unwrap().kind(),
        io::ErrorKind::Unsupported
    );
    group.select("B").unwrap();
    assert!(group.supports(Network::Udp));
    let mut conn = group.connect_packet(&meta).await.unwrap();
    assert_eq!(packet(&mut conn, b"udp").await, b"Budp");
}

#[test]
fn selector_restores_only_valid_explicit_choices_and_keeps_modes_in_cache() {
    use ours_api::cache::Cache;
    fn published(cache: &std::sync::Arc<ours_mod_cache::CacheFile>) -> ours_api::Services {
        let mut services = ours_api::Services::new();
        ours_api::cache::publish(&mut services, Arc::clone(cache) as _);
        services
    }
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "ours-group-state-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let options = ours_config::options::CacheFileOptions {
        enabled: true,
        path: path.to_string_lossy().into_owned(),
        ..Default::default()
    };
    {
        let cache = ours_mod_cache::CacheFile::open(&options, None).unwrap();
        let fresh = Group::selector(
            "fresh",
            &SelectorOutboundOptions {
                outbounds: vec!["A".into(), "B".into()],
                ..Default::default()
            },
            &tls(),
        )
        .unwrap();
        fresh.attach_services(&published(&cache));
        fresh.select("A").unwrap();
        assert_eq!(
            cache.load_selected("fresh"),
            None,
            "default and no-op selections must not pin a future default"
        );
        drop(fresh);
        cache.store_selected("choice", "B");
        let group = selector(false);
        group.attach_services(&published(&cache));
        assert_eq!(group.selected().as_deref(), Some("B"));
        group.select("A").unwrap();
        cache.flush();
        assert_eq!(cache.load_selected("choice").as_deref(), Some("A"));
    }
    {
        let cache = ours_mod_cache::CacheFile::open(&options, None).unwrap();
        cache.store_selected("choice", "removed-member");
        let group = selector(false);
        group.attach_services(&published(&cache));
        assert_eq!(group.selected().as_deref(), Some("A"));
        cache.store_selected("choice", "B");
        let anonymous = selector(false);
        anonymous.set_persistent_tag(false);
        anonymous.attach_services(&published(&cache));
        assert_eq!(anonymous.selected().as_deref(), Some("A"));
        anonymous.select("A").unwrap();
        assert_eq!(cache.load_selected("choice").as_deref(), Some("B"));
    }
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn separate_groups_share_one_process_prober_and_closing_one_keeps_the_other_live() {
    let a = backend("A", true, true, 1).await;
    let config = URLTestOutboundOptions {
        outbounds: vec!["A".into()],
        url: "http://probe.invalid/".into(),
        ..Default::default()
    };
    let first = Group::urltest("one", &config, &tls()).unwrap();
    let second = Group::urltest("two", &config, &tls()).unwrap();
    let _t1 = table(&first, std::slice::from_ref(&a));
    let _t2 = table(&second, std::slice::from_ref(&a));
    first.probe_once().await.unwrap();
    second.probe_once().await.unwrap();
    first.close();
    assert!(first.probe_once().await.is_err());
    assert!(second.probe_once().await.unwrap()["A"].is_some());
    #[cfg(target_os = "linux")]
    {
        let count = std::fs::read_dir("/proc/self/task")
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok())
            .filter(|name| name.trim() == "outbound-prober")
            .count();
        assert_eq!(count, 1, "all groups must share one probe thread");
    }
}

fn fallback(recovery_successes: u16, interrupt: bool) -> Arc<Group> {
    Group::fallback(
        "failover",
        &FallbackOutboundOptions {
            outbounds: vec!["Z".into(), "B".into(), "A".into()],
            url: "http://probe.invalid/".into(),
            recovery_successes,
            interrupt_exist_connections: interrupt,
            ..Default::default()
        },
        &tls(),
    )
    .unwrap()
}

#[tokio::test]
async fn fallback_priority_recovery_reset_and_all_down() {
    let primary = backend("Z", true, false, 15).await;
    let backup = backend("B", true, true, 1).await;
    let reserve = backend("A", true, true, 2).await;
    let group = fallback(0, false); // Default: three recovery successes.
    let _table = table(
        &group,
        &[
            Arc::clone(&primary),
            Arc::clone(&backup),
            Arc::clone(&reserve),
        ],
    );
    assert_eq!(group.kind(), "order");
    assert!(group.selected().is_none());
    group
        .connect_stream(&metadata(Network::Tcp))
        .await
        .expect("the first member is taken on trust before the first probe");
    group.probe_once().await.unwrap();
    assert_eq!(
        group.selected().as_deref(),
        Some("Z"),
        "priority beats latency and alphabetical order"
    );
    assert_eq!(group.selected_for(Network::Udp), "B");
    assert!(group.select("A").is_err());
    let mut packets = group.connect_packet(&metadata(Network::Udp)).await.unwrap();
    assert_eq!(packet(&mut packets, b"ok").await, b"Bok");

    primary.fail.store(true, Ordering::Relaxed);
    group.probe_once().await.unwrap();
    assert_eq!(group.selected().as_deref(), Some("B"));
    primary.fail.store(false, Ordering::Relaxed);
    for _ in 0..2 {
        group.probe_once().await.unwrap();
        assert_eq!(group.selected().as_deref(), Some("B"));
    }
    primary.fail.store(true, Ordering::Relaxed);
    group.probe_once().await.unwrap(); // Discard the two successes.
    primary.fail.store(false, Ordering::Relaxed);
    backup.fail.store(true, Ordering::Relaxed);
    group.probe_once().await.unwrap();
    assert_eq!(
        group.selected().as_deref(),
        Some("A"),
        "recovering primary cannot replace failed backup yet"
    );
    group.probe_once().await.unwrap();
    assert_eq!(group.selected().as_deref(), Some("A"));
    group.probe_once().await.unwrap();
    assert_eq!(group.selected().as_deref(), Some("Z"));
    assert_eq!(group.selected_for(Network::Udp), "A");
    backup.fail.store(false, Ordering::Relaxed);
    for _ in 0..3 {
        group.probe_once().await.unwrap();
    }
    assert_eq!(group.selected_for(Network::Udp), "B");

    for b in [&primary, &backup, &reserve] {
        b.fail.store(true, Ordering::Relaxed);
    }
    group.probe_once().await.unwrap();
    assert!(group.selected().is_none());
    let before = primary.calls.load(Ordering::Relaxed);
    assert_eq!(
        group
            .connect_stream(&metadata(Network::Tcp))
            .await
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::ConnectionRefused
    );
    assert_eq!(
        primary.calls.load(Ordering::Relaxed),
        before + 1,
        "all down, the first member is tried on trust"
    );
    reserve.fail.store(false, Ordering::Relaxed);
    group.probe_once().await.unwrap();
    assert_eq!(
        group.selected().as_deref(),
        Some("A"),
        "with no member working, one answer is enough"
    );
    primary.fail.store(false, Ordering::Relaxed);
    group.probe_once().await.unwrap();
    assert_eq!(
        group.selected().as_deref(),
        Some("Z"),
        "none is past its streak yet, so the order decides"
    );
    group.close();
    assert!(group.probe_once().await.is_err());
}

#[tokio::test]
async fn fallback_switch_keeps_or_interrupts_existing_tcp_and_udp() {
    for interrupt in [false, true] {
        let primary = backend("Z", true, true, 0).await;
        let backup = backend("B", true, true, 0).await;
        let reserve = backend("A", true, true, 0).await;
        let group = fallback(1, interrupt);
        let _table = table(&group, &[Arc::clone(&primary), backup, reserve]);
        group.probe_once().await.unwrap();
        let mut stream = group.connect_stream(&metadata(Network::Tcp)).await.unwrap();
        let mut packets = group.connect_packet(&metadata(Network::Udp)).await.unwrap();
        primary.fail.store(true, Ordering::Relaxed);
        group.probe_once().await.unwrap();
        assert_eq!(group.selected().as_deref(), Some("B"));
        if interrupt {
            assert_eq!(
                stream.read_u8().await.err().unwrap().kind(),
                io::ErrorKind::ConnectionAborted
            );
            assert_eq!(
                std::future::poll_fn(|cx| packets.poll_recv(cx))
                    .await
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::ConnectionAborted
            );
        } else {
            stream
                .write_all(b"HEAD / HTTP/1.1\r\nHost: probe.invalid\r\n\r\n")
                .await
                .unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'H');
            assert_eq!(packet(&mut packets, b"held").await, b"Zheld");
        }
        primary.fail.store(false, Ordering::Relaxed);
        group.probe_once().await.unwrap();
        assert_eq!(
            group.selected().as_deref(),
            Some("Z"),
            "configured recovery_successes=1"
        );
    }
}

#[tokio::test]
async fn fallback_comes_back_at_once_after_an_outage() {
    let primary = backend("Z", true, true, 0).await;
    let backup = backend("B", true, true, 0).await;
    let config = ours_codec::section::<Vec<FallbackOutboundOptions>>(br#"{"outbounds":[{"outbounds":["Z","B"],"url":"http://probe.invalid/","interval":"1h","idle_timeout":"2h"}]}"#, "outbounds").unwrap();
    let group = Group::fallback("outage", &config[0], &tls()).unwrap();
    let _table = table(&group, &[Arc::clone(&primary), Arc::clone(&backup)]);
    group
        .connect_stream(&metadata(Network::Tcp))
        .await
        .expect("before the first probe the first member is taken on trust");
    group.start();
    group.probe_once().await.unwrap();

    // A probe during an outage finds every member down.
    for b in [&primary, &backup] {
        b.fail.store(true, Ordering::Relaxed);
    }
    group.probe_once().await.unwrap();
    assert!(group.selected().is_none());
    for b in [&primary, &backup] {
        b.fail.store(false, Ordering::Relaxed);
    }
    // Nothing better to wait for: no recovery streak, no hour-long interval.
    group
        .connect_stream(&metadata(Network::Tcp))
        .await
        .expect("with every member down the first is tried on trust");
    for _ in 0..100 {
        if group.selected().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        group.selected().as_deref(),
        Some("Z"),
        "an empty group probes again soon"
    );
    group.close();
}

#[tokio::test]
async fn fallback_idle_discards_partial_recovery() {
    let primary = backend("Z", true, true, 0).await;
    let backup = backend("B", true, true, 0).await;
    let reserve = backend("A", true, true, 0).await;
    let config = ours_codec::section::<Vec<FallbackOutboundOptions>>(br#"{"outbounds":[{"outbounds":["Z","B","A"],"url":"http://probe.invalid/","interval":"10ms","idle_timeout":"1s","recovery_successes":3}]}"#, "outbounds").unwrap();
    let options = &config[0];
    let group = Group::fallback("idle", options, &tls()).unwrap();
    let _table = table(&group, &[Arc::clone(&primary), backup, reserve]);
    primary.fail.store(true, Ordering::Relaxed);
    group.probe_once().await.unwrap();
    primary.fail.store(false, Ordering::Relaxed);
    group.probe_once().await.unwrap();
    group.probe_once().await.unwrap();
    assert_eq!(group.selected().as_deref(), Some("B"));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    for _ in 0..2 {
        group.probe_once().await.unwrap();
        assert_eq!(group.selected().as_deref(), Some("B"));
    }
    group.probe_once().await.unwrap();
    assert_eq!(group.selected().as_deref(), Some("Z"));
}

#[test]
fn a_selector_names_its_members_and_its_default() {
    use ours_codec::References;
    let selector = SelectorOutboundOptions {
        outbounds: vec!["proxy".into(), "direct".into()],
        default: "proxy".into(),
        ..Default::default()
    };
    let mut refs = Vec::new();
    selector.references(&mut refs);
    assert_eq!(
        refs.iter().map(|r| r.tag.as_str()).collect::<Vec<_>>(),
        vec!["proxy", "direct", "proxy"]
    );
}

#[test]
fn fallback_config_roundtrip_references_and_validation() {
    use ours_codec::References;
    let config = ours_codec::section::<Vec<FallbackOutboundOptions>>(br#"{"outbounds":[{"outbounds":["Z","B"],"url":"http://probe.invalid/","interval":"1s","idle_timeout":"1m","recovery_successes":5,"interrupt_exist_connections":true}]}"#, "outbounds").unwrap();
    let mut refs = Vec::new();
    config[0].references(&mut refs);
    assert_eq!(
        refs.iter().map(|r| r.tag.as_str()).collect::<Vec<_>>(),
        vec!["Z", "B"]
    );
    let options = &config[0];
    assert_eq!(options.recovery_successes, 5);
    assert!(Group::fallback("x", options, &tls()).is_ok());
    for members in [vec![], vec![String::new()], vec!["A".into(), "A".into()]] {
        assert!(
            Group::fallback(
                "x",
                &FallbackOutboundOptions {
                    outbounds: members,
                    ..Default::default()
                },
                &tls()
            )
            .is_err()
        );
    }
    let mut invalid = options.clone();
    invalid.url = "not a URL".into();
    assert!(Group::fallback("x", &invalid, &tls()).is_err());
    invalid = options.clone();
    invalid.interval = options.idle_timeout;
    invalid.idle_timeout = options.interval;
    assert!(Group::fallback("x", &invalid, &tls()).is_err());
    for value in ["-1", "65536", "\"3\""] {
        assert!(
            ours_codec::section::<Vec<FallbackOutboundOptions>>(
                format!(r#"{{"outbounds":[{{"outbounds":["A"],"recovery_successes":{value}}}]}}"#)
                    .as_bytes(),
                "outbounds"
            )
            .is_err()
        );
    }
}

fn ranked(rank: Rank) -> Arc<Group> {
    Group::new(
        "auto",
        &GroupOptions {
            outbounds: vec!["A".into(), "B".into(), "C".into()],
            rank,
            ..Default::default()
        },
        &tls(),
    )
    .unwrap()
}

fn probed(pick: Pick, spread: Spread) -> Automatic {
    Automatic {
        pick,
        spread,
        probe: Some(Probe {
            url: "http://probe.invalid/".into(),
            tolerance: 1,
            ..Default::default()
        }),
    }
}

fn to(site: &str) -> Metadata {
    Metadata::new(
        "test".into(),
        "test",
        Network::Tcp,
        "127.0.0.1:1".parse().unwrap(),
        Destination::Domain(site.into(), 443),
    )
}

/// The member a connection to `site` is given.
fn member(group: &Arc<Group>, backends: &[Arc<Backend>], site: &str) -> String {
    let snapshot: HashMap<String, Arc<dyn Outbound>> = backends
        .iter()
        .map(|backend| {
            (
                backend.tag.clone(),
                Arc::clone(backend) as Arc<dyn Outbound>,
            )
        })
        .collect();
    let pinned = group.resolve_group(&snapshot, &to(site));
    pinned.connection_member().unwrap().tag().to_string()
}

#[tokio::test]
async fn the_best_members_share_the_connections() {
    let backends = [
        backend("A", true, true, 1).await,
        backend("B", true, true, 20).await,
        backend("C", true, true, 80).await,
    ];
    let group = ranked(Rank::Delay(probed(Pick::Count(2), Spread::RoundRobin)));
    let _table = table(&group, &backends);
    let mut delays = group.probe_once().await.unwrap();
    let chosen = group.chosen_for(Network::Tcp);
    assert_eq!(chosen.len(), 2);
    // The best by what was measured, give or take the tolerance: a probe on a busy machine
    // takes longer than its member does.
    let slowest = chosen.iter().map(|tag| delays.remove(tag).unwrap()).max();
    let left = delays.into_values().next().unwrap().unwrap();
    assert!(
        slowest.unwrap().unwrap() <= left + 1,
        "{chosen:?}: {slowest:?}, the one left out {left}"
    );
    let given: Vec<String> = (0..4)
        .map(|_| member(&group, &backends, "site.test"))
        .collect();
    for tag in &chosen {
        assert_eq!(given.iter().filter(|given| *given == tag).count(), 2);
    }

    backends[0].fail.store(true, Ordering::Relaxed);
    group.probe_once().await.unwrap();
    let mut chosen = group.chosen_for(Network::Tcp);
    chosen.sort();
    assert_eq!(chosen, ["B", "C"]);
    assert_eq!(group.kind(), "delay");
    assert!(group.select("C").unwrap_err().contains("chooses by delay"));
}

#[tokio::test]
async fn a_site_keeps_its_member_and_sites_are_spread() {
    let backends = [
        backend("A", true, true, 1).await,
        backend("B", true, true, 1).await,
        backend("C", true, true, 1).await,
    ];
    for spread in [Spread::Hash, Spread::Sticky(Default::default())] {
        let group = ranked(Rank::Order(probed(Pick::All, spread)));
        let _table = table(&group, &backends);
        assert!(
            group.chosen_for(Network::Tcp).is_empty(),
            "no member answered yet"
        );
        group.probe_once().await.unwrap();
        assert_eq!(group.chosen_for(Network::Tcp), ["A", "B", "C"]);
        let first = member(&group, &backends, "www.site.test");
        for _ in 0..8 {
            assert_eq!(
                member(&group, &backends, "www.site.test"),
                first,
                "{spread:?}"
            );
        }
        if spread == Spread::Hash {
            assert_eq!(
                member(&group, &backends, "login.site.test"),
                first,
                "hosts of one site go one way"
            );
        }
        let used: std::collections::HashSet<String> = (0..40)
            .map(|index| member(&group, &backends, &format!("site{index}.test")))
            .collect();
        assert!(used.len() > 1, "{spread:?}: {used:?}");
    }
}

#[tokio::test]
async fn one_member_is_picked_whatever_the_spread() {
    let backends = [
        backend("A", true, true, 1).await,
        backend("B", true, true, 20).await,
        backend("C", true, true, 40).await,
    ];
    let group = ranked(Rank::Delay(probed(Pick::Count(1), Spread::Random)));
    let _table = table(&group, &backends);
    group.probe_once().await.unwrap();
    let chosen = group.chosen_for(Network::Tcp);
    assert_eq!(chosen.len(), 1);
    for index in 0..8 {
        let given = member(&group, &backends, &format!("site{index}.test"));
        assert_eq!(given, chosen[0]);
    }
}

#[tokio::test]
async fn a_steady_member_outranks_one_that_is_sooner_by_fits() {
    let backends = [
        backend("A", true, true, 1).await,
        backend("B", true, true, 30).await,
        backend("C", true, true, 30).await,
    ];
    let group = ranked(Rank::Stable(Stable {
        samples: 4,
        max_failures: Some(25),
        automatic: probed(Pick::Count(1), Spread::Hash),
    }));
    let _table = table(&group, &backends);
    for round in 0..4 {
        backends[0]
            .delay
            .store(if round % 2 == 0 { 1 } else { 1000 }, Ordering::Relaxed);
        backends[2].fail.store(round % 2 == 1, Ordering::Relaxed);
        group.probe_once().await.unwrap();
    }
    assert_eq!(
        group.chosen_for(Network::Tcp),
        ["B"],
        "A answers by fits, C fails half the probes"
    );
    assert_eq!(group.kind(), "stable");
}

#[test]
fn a_rank_is_written_alone_or_with_its_members() {
    let groups = ours_codec::section::<Vec<GroupOptions>>(
        br#"{"groups": [{"members": ["A"]}, {"members": ["A"], "rank": "delay"},
            {"members": ["A", "B"], "rank": {"stable": {"samples": 5, "pick": "all", "spread": {"sticky": {"ttl": "5m"}}, "probe": {"interval": "1m"}}}},
            {"members": ["A", "B"], "rank": {"manual": {"default": "B"}}}]}"#,
        "groups",
    )
    .unwrap();
    assert_eq!(groups[0].rank, Rank::default());
    assert_eq!(groups[1].rank, Rank::Delay(Automatic::default()));
    let Rank::Stable(stable) = &groups[2].rank else {
        panic!("{:?}", groups[2].rank)
    };
    assert_eq!((stable.samples, stable.automatic.pick), (5, Pick::All));
    assert!(matches!(stable.automatic.spread, Spread::Sticky(_)));
    use ours_codec::{Encode, References};
    let mut refs = Vec::new();
    groups[3].references(&mut refs);
    assert_eq!(
        refs.iter().map(|r| r.tag.as_str()).collect::<Vec<_>>(),
        vec!["A", "B", "B"]
    );
    for group in &groups {
        let written = ours_json::to_string_pretty(&group.encode());
        let again: GroupOptions = ours_codec::decode_new(
            &ours_json::parse(written.as_bytes()).unwrap(),
            &mut ours_codec::Cx::new(),
        )
        .unwrap();
        assert_eq!(&again, group, "{written}");
    }
    for wrong in [
        r#""best""#,
        r#"{"delay": {"pick": 0}}"#,
        r#"{"delay": {"spread": {"hash": {"ttl": "1m"}}}}"#,
        r#"{"delay": {}, "order": {}}"#,
    ] {
        let text = format!(r#"{{"groups": [{{"members": ["A"], "rank": {wrong}}}]}}"#);
        let error = ours_codec::section::<Vec<GroupOptions>>(text.as_bytes(), "groups")
            .unwrap_err()
            .to_string();
        assert!(error.contains("rank"), "{wrong}: {error}");
    }
}
