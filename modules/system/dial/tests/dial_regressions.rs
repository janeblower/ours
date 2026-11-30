use std::sync::Arc;

async fn connect_with_interfaces(strategy: ours_api::options::NetworkStrategy) {
    use ours_api::host::HostOptions;
    use ours_net_info::{Link, Snapshot};
    use ours_runtime::host::SystemHost;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let network = ours_net_info::Network::from_snapshot(Snapshot {
        links: vec![
            Link {
                index: 1,
                name: "ours-missing".into(),
                up: true,
            },
            Link {
                index: 2,
                name: "lo".into(),
                up: true,
            },
        ],
        default_index: Some(1),
        addresses: vec![],
    });
    let host = SystemHost::with_network(
        Some(network),
        HostOptions {
            network: ours_api::NetworkOptions {
                strategy: Some(strategy),
                fallback_delay: Some(std::time::Duration::from_secs(60)),
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let dialer = ours_mod_dial::Dialer::new("test", Default::default(), None);
    dialer.host_cell().set(Some(Arc::new(host)));
    let meta = ours_api::Metadata::new(
        "test".into(),
        "test",
        ours_api::Network::Tcp,
        "127.0.0.1:1".parse().unwrap(),
        listener.local_addr().unwrap().into(),
    );
    let stream = tokio::time::timeout(std::time::Duration::from_secs(2), dialer.stream(&meta))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(stream, ours_api::Stream::Tcp(_)));
}

#[tokio::test]
async fn hybrid_tries_all_interfaces() {
    connect_with_interfaces(ours_api::options::NetworkStrategy::Hybrid).await;
}

#[tokio::test]
async fn fallback_uses_the_backup_when_the_primary_interface_fails() {
    connect_with_interfaces(ours_api::options::NetworkStrategy::Fallback).await;
}
#[tokio::test]
async fn raw_udp_does_not_bypass_detour() {
    let dialer = ours_mod_dial::Dialer::new(
        "test",
        ours_config::dial::DialOptions {
            detour: "missing-must-error".into(),
            ..Default::default()
        },
        None,
    );
    let result = dialer.udp_socket("127.0.0.1:53".parse().unwrap()).await;
    assert!(
        result.is_err(),
        "a UDP socket was opened directly despite an unresolved detour"
    );
}

#[tokio::test]
async fn dialer_uses_its_own_network_selection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dialer = ours_mod_dial::Dialer::new(
        "probe",
        ours_config::dial::DialOptions {
            network: ours_api::NetworkOptions {
                strategy: Some(ours_api::options::NetworkStrategy::Hybrid),
                ..Default::default()
            },
            ..Default::default()
        },
        None,
    );
    dialer.host_cell().set(Some(Arc::new(
        ours_runtime::host::SystemHost::with_network(None, Default::default()),
    )));
    let meta = ours_api::Metadata::new(
        "probe".into(),
        "test",
        ours_api::Network::Tcp,
        "127.0.0.1:40000".parse().unwrap(),
        listener.local_addr().unwrap().into(),
    );
    assert!(
        dialer.stream(&meta).await.is_err(),
        "dialer-specific network_strategy was silently ignored despite no available interface table"
    );
}
