//! The conditions and strategies that need the host: the process behind a connection, its
//! neighbour, the default interface's kind and the interface a strategy binds.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use ours_api::host::{Host, HostOptions};
use ours_api::options::{InterfaceType, NetworkStrategy};
use ours_api::{BoxFuture, Metadata, NetworkOptions, Outbound, PacketConn, Stream};
use ours_net_info::{Link, Snapshot};
use ours_runtime::host::SystemHost;

fn snapshot(links: &[(u32, &str)], default: Option<u32>) -> Snapshot {
    Snapshot {
        links: links
            .iter()
            .map(|(index, name)| Link {
                index: *index,
                name: (*name).to_string(),
                up: true,
            })
            .collect(),
        default_index: default,
        addresses: Vec::new(),
    }
}

fn with_host(snapshot: Snapshot, options: HostOptions) -> Arc<SystemHost> {
    Arc::new(SystemHost::with_network(
        Some(ours_net_info::Network::from_snapshot(snapshot)),
        options,
    ))
}

struct Named;

impl Outbound for Named {
    fn kind(&self) -> &'static str {
        "test"
    }
    fn tag(&self) -> &str {
        "out"
    }
    fn connect_stream<'a>(&'a self, _metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }
    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }
}

#[test]
fn a_strategy_dials_by_the_default_interface() {
    let options = HostOptions {
        auto_detect_interface: true,
        network: NetworkOptions {
            strategy: Some(NetworkStrategy::Default),
            ..NetworkOptions::default()
        },
        ..HostOptions::default()
    };
    let host = with_host(snapshot(&[(2, "eth0"), (3, "wlan0")], Some(3)), options);
    assert_eq!(host.bind_interface().as_deref(), Some("wlan0"));
    // Without `auto_detect_interface` nothing is bound: the routing table decides.
    let host = with_host(snapshot(&[(2, "eth0")], Some(2)), HostOptions::default());
    assert_eq!(host.bind_interface(), None);
    // `default_interface` binds the one it names, detected or not.
    let host = with_host(
        snapshot(&[(2, "eth0"), (3, "wlan0")], Some(3)),
        HostOptions {
            default_interface: Some("eth0".into()),
            ..HostOptions::default()
        },
    );
    assert_eq!(host.bind_interface().as_deref(), Some("eth0"));
}

#[test]
fn a_fallback_strategy_takes_the_named_kinds_first() {
    let options = NetworkOptions {
        strategy: Some(NetworkStrategy::Fallback),
        network_type: vec![InterfaceType::WIFI],
        ..NetworkOptions::default()
    };
    let selection = ours_runtime::host::select(
        &options,
        &NetworkOptions::default(),
        Some(&ours_net_info::Network::from_snapshot(snapshot(
            &[(2, "eth0"), (3, "wlan0")],
            Some(2),
        ))),
    )
    .unwrap();
    // No interface of this host is wireless, so only the fallback set is left — and it is the
    // primary one that was named.
    assert_eq!(
        selection,
        ours_api::Selection::Interfaces {
            primary: Vec::new(),
            fallback: vec!["eth0".to_string(), "wlan0".to_string()]
        }
    );
}

#[test]
fn a_strategy_without_a_host_is_an_error() {
    let options = NetworkOptions {
        strategy: Some(NetworkStrategy::Hybrid),
        ..NetworkOptions::default()
    };
    assert!(ours_runtime::host::select(&options, &NetworkOptions::default(), None).is_err());
    assert_eq!(
        ours_runtime::host::select(&NetworkOptions::default(), &NetworkOptions::default(), None),
        Ok(ours_api::Selection::Default)
    );
}

#[test]
fn the_host_reports_the_default_interface_kind() {
    let base = std::env::temp_dir().join(format!("ours-net-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("sys/wlan0/wireless")).unwrap();
    std::fs::create_dir_all(base.join("sys/eth0")).unwrap();
    let network = ours_net_info::Network::from_parts(
        base.join("proc"),
        base.join("sys"),
        snapshot(&[(2, "eth0"), (3, "wlan0")], Some(3)),
    );
    let host = SystemHost::with_network(Some(network), HostOptions::default());
    assert_eq!(
        host.default_interface_type().unwrap(),
        Some(InterfaceType::WIFI)
    );
    assert_eq!(
        host.interface_kind("eth0").unwrap(),
        Some(InterfaceType::Ethernet)
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn the_default_host_answers_none_for_a_flow_with_no_socket() {
    let host = SystemHost::detect(HostOptions::default());
    let found = host.process(
        ours_api::Network::Tcp,
        "127.0.0.1:1".parse().unwrap(),
        Some("127.0.0.1:2".parse().unwrap()),
    );
    if let Ok(found) = found {
        assert!(found.is_none(), "{found:?}");
    }
    let source: IpAddr = "192.0.2.1".parse().unwrap();
    if let Ok(found) = host.neighbour(source) {
        assert!(found.is_none(), "{found:?}");
    }
}

#[test]
fn an_outbound_that_a_host_cannot_back_says_so() {
    // The host is `None` where a build reads no interfaces; a strategy then fails its dial
    // instead of quietly leaving by the routing table.
    let host = SystemHost::with_network(
        None,
        HostOptions {
            network: NetworkOptions {
                strategy: Some(NetworkStrategy::Hybrid),
                ..NetworkOptions::default()
            },
            ..HostOptions::default()
        },
    );
    assert!(host.select(&NetworkOptions::default()).is_err());
    assert_eq!(Named.tag(), "out");
}
