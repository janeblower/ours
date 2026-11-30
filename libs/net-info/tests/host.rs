//! The host as this process sees it, on whatever machine the tests run: what the kernel reports
//! must parse into the same shape the unit fixtures assume, and a lookup that cannot work here
//! (no privileges for another process's socket, no lease file) must be an answer, not a panic.
//! Tests that need a table this kernel does not have skip themselves.

use std::net::SocketAddr;

use ours_net_info::{Network, Protocol, Snapshot};

#[test]
fn the_host_has_links_and_a_loopback() {
    let Ok(links) = ours_net_info::netlink::links() else {
        return;
    };
    assert!(!links.is_empty(), "a host with no interface has no network");
    for link in &links {
        assert!(!link.name.is_empty());
        assert!(link.index > 0);
    }
    assert!(
        links.iter().any(|link| link.name == "lo"),
        "every Linux host has a loopback"
    );
}

#[test]
fn the_default_route_names_an_interface_the_link_table_has() {
    let Ok(snapshot) = Snapshot::read() else {
        return;
    };
    let Some(index) = snapshot.default_index else {
        return;
    };
    assert!(
        snapshot.links.iter().any(|link| link.index == index),
        "the default route leaves by a known link"
    );
    let default = snapshot.default_interface().unwrap();
    assert!(!default.name.is_empty());
    assert_eq!(
        snapshot.interface(&default.name).map(|link| link.index),
        Some(index)
    );
}

#[test]
fn the_address_table_lists_the_loopback() {
    let Ok(addresses) = ours_net_info::netlink::addresses_of("lo") else {
        return;
    };
    assert!(
        addresses.iter().any(|address| address.is_loopback()),
        "loopback has 127.0.0.1 or ::1"
    );
}

#[test]
fn a_snapshot_reads_the_same_tables_twice() {
    let Ok(snapshot) = Snapshot::read() else {
        return;
    };
    // The kernel's dumps are ordered; two reads of an unchanged table agree on the default
    // interface at least, which is what a strategy chooses by.
    let Ok(again) = Snapshot::read() else { return };
    assert_eq!(snapshot.default_index, again.default_index);
}

/// The uid the test runs as, from the id of the process.
fn unsafe_uid() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| ours_net_info::proc::parse_uid(&status))
        .unwrap_or(0)
}

#[tokio::test]
async fn a_local_connection_has_a_process_that_is_this_test() {
    use tokio::net::TcpListener;
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        return;
    };
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = listener.accept().await;
    });
    let stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let source = stream.local_addr().unwrap();
    // The connection is ours: a test binary run by the user. Without permission to read the
    // process (`hidepid`, another user) the lookup answers nothing; on a host where the socket
    // table cannot be read at all it answers this process, when the test does have permission.
    let Ok(network) = Network::new() else { return };
    let found = network.process(Protocol::Tcp, source, Some(address));
    let Ok(process) = found else { return };
    let Some(process) = process else { return };
    assert_eq!(process.uid, unsafe_uid());
    let this = std::env::current_exe().unwrap();
    assert!(
        process
            .paths
            .iter()
            .any(|path| std::path::Path::new(path) == this),
        "the process the socket belongs to is this test {this:?}: {:?}",
        process.paths
    );
    drop(stream);
}

#[test]
fn a_neighbour_lookup_for_a_remote_address_is_an_answer() {
    let Ok(network) = Network::new() else { return };
    // Nothing outside the local network is in a neighbour table, so this is `None` or the
    // resolver's answer; either way it must not be an error.
    let address: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let _ = network
        .neighbour(address, &[])
        .expect("a neighbour lookup does not fail on a missing address");
}

#[test]
fn a_flow_without_a_socket_is_no_process() {
    let Ok(network) = Network::new() else { return };
    // No socket is bound to this port: a loopback address and a port nothing listens on.
    let source: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let destination: SocketAddr = "127.0.0.1:2".parse().unwrap();
    let Ok(found) = network.process(Protocol::Tcp, source, Some(destination)) else {
        return;
    };
    assert!(found.is_none(), "{found:?}");
}

#[test]
fn generic_netlink_resolves_its_own_controller() {
    let Ok(family) = ours_net_info::genl::family("nlctrl") else {
        return;
    };
    assert_eq!(
        family.map(|family| family.id),
        Some(0x10),
        "nlctrl is the family every other is asked from"
    );
    let missing = ours_net_info::genl::family("ours-nofamily");
    assert!(
        matches!(missing, Ok(None)),
        "an unknown family is none, not {missing:?}"
    );
}
