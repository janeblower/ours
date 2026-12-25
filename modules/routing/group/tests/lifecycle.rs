//! Groups start only after commit and keep explicit choices across failed reloads/restarts.
use ours_api::{BoxFuture, Dispatch, Inbound, ShardInfo};
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
struct Broken;
impl Inbound for Broken {
    fn start(
        &self,
        _dispatcher: Arc<dyn Dispatch>,
        _shard: &ShardInfo,
        _sockets: &ours_api::shard::Handover,
    ) -> io::Result<()> {
        Err(io::Error::other("intentional listener failure"))
    }
    fn close(&self) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }
}
const REGISTRY_OUTBOUND: ours_api::module::OutboundFactory =
    |tag, blocks, cx| match blocks.kind().unwrap_or_default() {
        "group" => Ok(ours_mod_group::Group::new(
            tag,
            blocks.protocol()?,
            &ours_tls_options::Tls::of(cx.services)?,
        )?),
        "direct" => ours_mod_direct::build_context(tag, blocks.protocol()?, blocks, cx),
        _ => Err("unexpected outbound".into()),
    };
static REGISTRY_LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    Module {
        name: "test",
        requires: &[],
        provides: &[
            Provide::Inbound {
                key: "direct",
                decode: ours_config::listener::<ours_config::options::DirectInboundOptions>,
                build: |_, _, _| Ok(Arc::new(Broken)),
            },
            Provide::Outbound {
                key: "group",
                decode: ours_mod_group::decode,
                build: REGISTRY_OUTBOUND,
            },
            Provide::Outbound {
                key: "direct",
                decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                build: REGISTRY_OUTBOUND,
            },
        ],
    },
];
static REGISTRY: LazyLock<Modules> = LazyLock::new(|| Modules::new(REGISTRY_LIST).unwrap());
fn options(text: &str) -> ours_api::config::Config {
    ours_testkit::config(text.as_bytes(), &REGISTRY.decoders())
}
#[tokio::test]
async fn failed_reload_never_starts_a_new_prober_or_changes_the_active_choice() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let probes = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&probes);
    ours_api::task::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            ours_api::task::spawn(async move {
                let mut b = [0; 2048];
                let _ = stream.read(&mut b).await;
                let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
            });
        }
    });
    let root = std::env::temp_dir().join(format!("ours-group-lifecycle-{}", std::process::id()));
    let cache = format!(r#""cache": {{"path": "{}"}}"#, root.display());
    let original = options(&format!(
        r#"{{{cache}, "outbounds": {{"A": {{"direct": null}}, "B": {{"direct": null}}}}, "groups": {{"choice": {{"members": ["A", "B"], "rank": {{"manual": {{"default": "A"}}}}}}}}, "route": {{"final": {{"group": "choice"}}}}}}"#
    ));
    let runtime = Runtime::new(&[]).unwrap();
    let mut instance = Instance::new(&original, &REGISTRY).unwrap();
    instance.start(&runtime).await.unwrap();
    let choice = instance.dial_table().get("choice").unwrap();
    choice.as_group().unwrap().select("B").unwrap();
    for kind in ["delay", "order"] {
        let broken = options(&format!(
            r#"{{{cache}, "inbounds": {{"broken": {{"direct": {{"listen": ":12345"}}}}}}, "outbounds": {{"A": {{"direct": null}}, "B": {{"direct": null}}}}, "groups": {{"choice": {{"members": ["A", "B"], "rank": {{"{kind}": {{"probe": {{"url": "http://{address}/"}}}}}}}}}}, "route": {{"final": {{"group": "choice"}}}}}}"#
        ));
        assert!(
            instance
                .reload(&broken, &REGISTRY, &runtime)
                .await
                .err()
                .unwrap()
                .contains("intentional listener failure")
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            probes.load(Ordering::SeqCst),
            0,
            "uncommitted URL tests must never open a connection"
        );
        assert_eq!(choice.as_group().unwrap().selected().as_deref(), Some("B"));
    }
    instance
        .reload(&original, &REGISTRY, &runtime)
        .await
        .unwrap();
    assert_eq!(
        instance
            .dial_table()
            .get("choice")
            .unwrap()
            .as_group()
            .unwrap()
            .selected()
            .as_deref(),
        Some("B")
    );
    instance.close(&runtime).await;
    drop(choice);
    drop(instance);
    drop(runtime);
    let restarted = Instance::new(&original, &REGISTRY).unwrap();
    assert_eq!(
        restarted
            .dial_table()
            .get("choice")
            .unwrap()
            .as_group()
            .unwrap()
            .selected()
            .as_deref(),
        Some("B")
    );
    drop(restarted);
    // A restart without the chosen member waits for it too, and does not write another over it.
    let without = options(&format!(
        r#"{{{cache}, "outbounds": {{"A": {{"direct": null}}}}, "groups": {{"choice": {{"members": ["A"], "rank": {{"manual": {{"default": "A"}}}}}}}}, "route": {{"final": {{"group": "choice"}}}}}}"#
    ));
    for (config, selected, gone) in [
        (&without, "A", Some("B")),
        (&without, "A", Some("B")),
        (&original, "B", None),
    ] {
        let restarted = Instance::new(config, &REGISTRY).unwrap();
        let choice = restarted.dial_table().get("choice").unwrap();
        let group = choice.as_group().unwrap();
        assert_eq!(group.selected().as_deref(), Some(selected));
        assert_eq!(group.gone().as_deref(), gone);
    }
    let _ = std::fs::remove_dir_all(root);
}
#[tokio::test]
async fn a_choice_that_left_the_group_is_remembered_until_it_is_back_or_replaced() {
    let of = |members: &str| {
        options(&format!(
            r#"{{"outbounds": {{"A": {{"direct": null}}, "B": {{"direct": null}}, "C": {{"direct": null}}}}, "groups": {{"choice": {{"members": {members}}}}}, "route": {{"final": {{"group": "choice"}}}}}}"#
        ))
    };
    let runtime = Runtime::new(&[]).unwrap();
    let mut instance = Instance::new(&of(r#"["A","B","C"]"#), &REGISTRY).unwrap();
    instance.start(&runtime).await.unwrap();
    let state = |instance: &Instance| {
        let choice = instance.dial_table().get("choice").unwrap();
        let group = choice.as_group().unwrap();
        (group.selected().unwrap(), group.gone())
    };
    let choice = instance.dial_table().get("choice").unwrap();
    choice.as_group().unwrap().select("B").unwrap();
    choice.as_group().unwrap().select("A").unwrap();
    // The first member is the choice when it goes, and stays the one once it is back.
    for (members, selected, gone) in [
        (r#"["B","C"]"#, "B", Some("A")),
        (r#"["C","B"]"#, "C", Some("A")),
        (r#"["C","A"]"#, "A", None),
        (r#"["C","B"]"#, "C", Some("A")),
    ] {
        instance
            .reload(&of(members), &REGISTRY, &runtime)
            .await
            .unwrap();
        let expected = (selected.to_string(), gone.map(str::to_string));
        assert_eq!(state(&instance), expected, "{members}");
    }
    // The member that works in its place is chosen: the old one is no longer waited for.
    let choice = instance.dial_table().get("choice").unwrap();
    choice.as_group().unwrap().select("C").unwrap();
    assert_eq!(state(&instance), ("C".into(), None));
    instance
        .reload(&of(r#"["A","C"]"#), &REGISTRY, &runtime)
        .await
        .unwrap();
    assert_eq!(state(&instance), ("C".into(), None));
    instance.close(&runtime).await;
}
#[test]
fn missing_members_and_group_cycles_fail_during_build() {
    for kind in ["manual", "delay", "order"] {
        for members in [r#"["missing"]"#, r#"["choice"]"#] {
            let text = format!(
                r#"{{"groups": {{"choice": {{"members": {members}, "rank": "{kind}"}}}}, "route": {{"final": {{"group": "choice"}}}}}}"#
            );
            // The loader refuses both where they are written; what gets past it, the build does.
            let built = ours_testkit::try_config(text.as_bytes(), &REGISTRY.decoders())
                .and_then(|config| Instance::new(&config, &REGISTRY).map(drop));
            assert!(built.is_err(), "{kind} with {members}");
        }
    }
}

fn grouped(
    selected: &str,
    members: &str,
    leaf_policy: &str,
    inner_policy: &str,
) -> ours_api::config::Config {
    options(&format!(
        r#"{{"reload": {{"connections": "reroute_changed"}},
        "outbounds": {{"A": {{"direct": null{leaf_policy}}}, "B": {{"direct": null{leaf_policy}}}, "C": {{"direct": null}}}},
        "groups": {{"outer": {{"members": ["inner"], "reload": "close"}},
            "inner": {{"members": {members}, "rank": {{"manual": {{"default": "{selected}"}}}}{inner_policy}}}}},
        "route": {{"final": {{"group": "outer"}}}}}}"#
    ))
}

async fn echo_target() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    ours_api::task::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            ours_api::task::spawn(async move {
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    address
}

async fn held(instance: &Instance, address: std::net::SocketAddr) -> ours_api::Connected {
    instance
        .dispatcher()
        .connect(ours_api::Metadata::new(
            "in".into(),
            "test",
            ours_api::Network::Tcp,
            "127.0.0.1:1".parse().unwrap(),
            address.into(),
        ))
        .await
        .unwrap()
}

#[tokio::test]
async fn list_changes_keep_held_tcp_and_a_changed_leaf_closes_it_under_load() {
    let target = echo_target().await;
    let runtime = Runtime::new(&[]).unwrap();
    let mut instance = Instance::new(
        &grouped("A", r#"["A","B"]"#, "", r#", "reload":"reroute_changed""#),
        &REGISTRY,
    )
    .unwrap();
    instance.start(&runtime).await.unwrap();
    let mut clients = Vec::new();
    // route_stream attaches cancellation; connect() exposes a tracked stream to its caller.
    for _ in 0..32 {
        let (client, server) = tokio::io::duplex(128);
        instance.dispatcher().route_stream(
            ours_api::Stream::Boxed(Box::new(server)),
            ours_api::Metadata::new(
                "in".into(),
                "test",
                ours_api::Network::Tcp,
                "127.0.0.1:1".parse().unwrap(),
                target.into(),
            ),
        );
        clients.push(client);
    }
    for cycle in 0u8..8 {
        for client in &mut clients {
            client.write_all(&[cycle]).await.unwrap();
            let mut byte = [0];
            client.read_exact(&mut byte).await.unwrap();
            assert_eq!(byte, [cycle]);
        }
        let members = if cycle % 2 == 0 {
            r#"["A","B","C"]"#
        } else {
            r#"["A","B"]"#
        };
        let result = instance
            .reload(
                &grouped("A", members, "", r#", "reload":"reroute_changed""#),
                &REGISTRY,
                &runtime,
            )
            .await
            .unwrap();
        assert_eq!((result.closed, result.kept), (0, 32));
    }
    let result = instance
        .reload(
            &grouped("B", r#"["A","B"]"#, "", r#", "reload":"reroute_changed""#),
            &REGISTRY,
            &runtime,
        )
        .await
        .unwrap();
    assert_eq!((result.closed, result.kept), (32, 0));
    for client in &mut clients {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), client.read_u8())
                .await
                .unwrap()
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
    instance.close(&runtime).await;
}

#[tokio::test]
async fn leaf_policy_overrides_both_groups_and_manual_choice_survives_list_changes() {
    let target = echo_target().await;
    let runtime = Runtime::new(&[]).unwrap();
    let mut instance = Instance::new(
        &grouped(
            "A",
            r#"["A","B"]"#,
            r#", "reload":"keep""#,
            r#", "reload":"close""#,
        ),
        &REGISTRY,
    )
    .unwrap();
    instance.start(&runtime).await.unwrap();
    instance
        .dial_table()
        .get("inner")
        .unwrap()
        .as_group()
        .unwrap()
        .select("B")
        .unwrap();
    let mut client = held(&instance, target).await;
    let result = instance
        .reload(
            &grouped(
                "A",
                r#"["A","B","C"]"#,
                r#", "reload":"keep""#,
                r#", "reload":"close""#,
            ),
            &REGISTRY,
            &runtime,
        )
        .await
        .unwrap();
    assert_eq!((result.closed, result.kept), (0, 1));
    assert_eq!(
        instance
            .dial_table()
            .get("inner")
            .unwrap()
            .as_group()
            .unwrap()
            .selected()
            .as_deref(),
        Some("B")
    );
    client.stream.write_all(b"kept").await.unwrap();
    let mut bytes = [0; 4];
    client.stream.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"kept");
    // Removing the explicit choice falls back to the configured default.
    instance
        .reload(
            &grouped(
                "A",
                r#"["A","C"]"#,
                r#", "reload":"keep""#,
                r#", "reload":"close""#,
            ),
            &REGISTRY,
            &runtime,
        )
        .await
        .unwrap();
    assert_eq!(
        instance
            .dial_table()
            .get("inner")
            .unwrap()
            .as_group()
            .unwrap()
            .selected()
            .as_deref(),
        Some("A")
    );
    drop(client);
    instance.close(&runtime).await;
}

#[tokio::test]
async fn udp_keeps_forwarding_during_a_slow_move_and_latest_reload_wins() {
    use ours_api::{Destination, Metadata, Network, Outbound, PacketConn};
    use ours_bufpool::Buf;
    use std::task::{Context, Poll, Waker};
    struct Pipe {
        input: tokio::sync::mpsc::UnboundedReceiver<(Buf, Destination)>,
        output: tokio::sync::mpsc::UnboundedSender<(Buf, Destination)>,
    }
    impl PacketConn for Pipe {
        fn poll_send_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
            self.input
                .poll_recv(cx)
                .map(|item| item.ok_or_else(|| io::ErrorKind::BrokenPipe.into()))
        }
        fn send(&mut self, packet: Buf, to: &Destination) -> io::Result<()> {
            self.output
                .send((packet, to.clone()))
                .map_err(|_| io::ErrorKind::BrokenPipe.into())
        }
    }
    struct Marked {
        tag: String,
        pending: Option<(Buf, Destination)>,
        wake: Option<Waker>,
    }
    impl PacketConn for Marked {
        fn poll_send_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
            if let Some(item) = self.pending.take() {
                Poll::Ready(Ok(item))
            } else {
                self.wake = Some(cx.waker().clone());
                Poll::Pending
            }
        }
        fn send(&mut self, packet: Buf, to: &Destination) -> io::Result<()> {
            let mut reply = Buf::new(packet.len() + 1, 0);
            reply.extend_from_slice(self.tag.as_bytes()).unwrap();
            reply.extend_from_slice(&packet).unwrap();
            self.pending = Some((reply, to.clone()));
            if let Some(waker) = self.wake.take() {
                waker.wake();
            }
            Ok(())
        }
    }
    struct Target(String);
    impl Outbound for Target {
        fn tag(&self) -> &str {
            &self.0
        }
        fn kind(&self) -> &'static str {
            "test"
        }
        fn connect_stream<'a>(
            &'a self,
            _: &'a Metadata,
        ) -> BoxFuture<'a, io::Result<ours_api::Stream>> {
            unreachable!()
        }
        fn connect_packet<'a>(
            &'a self,
            _: &'a Metadata,
        ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
            Box::pin(async move {
                if self.0 == "B" {
                    std::future::pending::<()>().await;
                }
                Ok(Box::new(Marked {
                    tag: self.0.clone(),
                    pending: None,
                    wake: None,
                }) as Box<dyn PacketConn>)
            })
        }
    }
    static LIST: &[Module] = &[
        ours_mod_dispatch::MODULE,
        ours_mod_dial::MODULE,
        ours_mod_tls::MODULE,
        ours_mod_cache::MODULE,
        Module {
            name: "test",
            requires: &[],
            provides: &[
                Provide::Inbound {
                    key: "direct",
                    decode: ours_config::listener::<ours_config::options::DirectInboundOptions>,
                    build: |_, _, _| Ok(Arc::new(Broken)),
                },
                Provide::Outbound {
                    key: "group",
                    decode: ours_mod_group::decode,
                    build: REGISTRY_OUTBOUND,
                },
                Provide::Outbound {
                    key: "direct",
                    decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                    build: |tag, _, _| Ok(Arc::new(Target(tag.into()))),
                },
            ],
        },
    ];
    let registry = Modules::new(LIST).unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    let config = |choice: &str| {
        grouped(
            choice,
            r#"["A","B","C"]"#,
            "",
            r#", "reload":"reroute_changed""#,
        )
    };
    let mut instance = Instance::new(&config("A"), &registry).unwrap();
    instance.start(&runtime).await.unwrap();
    let (input, received) = tokio::sync::mpsc::unbounded_channel();
    let (output, mut replies) = tokio::sync::mpsc::unbounded_channel();
    let to: Destination = "127.0.0.1:9000"
        .parse::<std::net::SocketAddr>()
        .unwrap()
        .into();
    instance.dispatcher().route_packet(
        Box::new(Pipe {
            input: received,
            output,
        }),
        Metadata::new(
            "in".into(),
            "test",
            Network::Udp,
            "127.0.0.1:1".parse().unwrap(),
            to.clone(),
        ),
        Duration::from_secs(5),
    );
    for (index, choice, expected) in [
        (0, "A", b'A'),
        (1, "B", b'A'),
        (2, "A", b'A'),
        (3, "C", b'C'),
    ] {
        if index > 0 {
            let result = instance
                .reload(&config(choice), &registry, &runtime)
                .await
                .unwrap();
            assert_eq!((result.closed, result.kept), (0, 1));
        }
        // Allow the relay to consume the redirect, including the never-completing B dial.
        tokio::task::yield_now().await;
        for seq in 0..100u8 {
            let mut packet = Buf::new(1, 0);
            packet.extend_from_slice(&[seq]).unwrap();
            input.send((packet, to.clone())).unwrap();
            let (reply, _) = tokio::time::timeout(Duration::from_secs(1), replies.recv())
                .await
                .expect("live UDP flow stopped while a new dial was pending")
                .unwrap();
            assert_eq!(&*reply, &[expected, seq], "choice={choice}");
        }
    }
    instance.close(&runtime).await;
}
