//! The host as this process sees it, on whatever machine the tests run: what the kernel reports
//! must parse into the same shape the unit fixtures assume, and a lookup that cannot work here
//! (no privileges for another process's socket, no lease file) must be an answer, not a panic.

use std::io;
use std::net::SocketAddr;

use ours_net_info::{Network, Protocol, Snapshot};

/// What the kernel answered. qemu-user, which the big-endian tests run under, lacks the netlink
/// families asked here: only there may a table be missing.
fn answer<T>(result: io::Result<T>) -> Option<T> {
    match result {
        Err(error) if cfg!(target_endian = "big") => {
            eprintln!("skipped: {error}");
            None
        }
        result => Some(result.expect("the kernel answers without privileges")),
    }
}

#[test]
fn the_host_has_links_and_a_loopback() {
    let Some(links) = answer(ours_net_info::netlink::links()) else {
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
    let Some(snapshot) = answer(Snapshot::read()) else {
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
    let Some(addresses) = answer(ours_net_info::netlink::addresses_of("lo")) else {
        return;
    };
    assert!(
        addresses.iter().any(|address| address.is_loopback()),
        "loopback has 127.0.0.1 or ::1"
    );
}

#[test]
fn a_snapshot_reads_the_same_tables_twice() {
    let Some(snapshot) = answer(Snapshot::read()) else {
        return;
    };
    // The kernel's dumps are ordered; two reads of an unchanged table agree on the default
    // interface at least, which is what a strategy chooses by.
    let Some(again) = answer(Snapshot::read()) else {
        return;
    };
    assert_eq!(snapshot.default_index, again.default_index);
}

/// The uid the test runs as, from the id of the process.
fn own_uid() -> u32 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    ours_net_info::proc::parse_uid(&status).expect("a process has a uid")
}

#[tokio::test]
async fn a_local_connection_has_a_process_that_is_this_test() {
    use tokio::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    // Held open to the end: the lookup of a socket that is closing finds nothing.
    let (accepted, stream) =
        tokio::join!(listener.accept(), tokio::net::TcpStream::connect(address));
    let (_accepted, stream) = (accepted.unwrap(), stream.unwrap());
    let source = stream.local_addr().unwrap();
    // A process may always read its own entry of `/proc`.
    let network = Network::new().unwrap();
    let Some(found) = answer(network.process(Protocol::Tcp, source, Some(address))) else {
        return;
    };
    let process = found.expect("the socket has a process");
    assert_eq!(process.uid, own_uid());
    let this = std::env::current_exe().unwrap();
    assert!(
        process
            .paths
            .iter()
            .any(|path| std::path::Path::new(path) == this),
        "the process the socket belongs to is this test {this:?}: {:?}",
        process.paths
    );
}

#[test]
fn a_neighbour_lookup_for_a_remote_address_is_an_answer() {
    let network = Network::new().unwrap();
    // Nothing outside the local network is in a neighbour table, so this is `None` or the
    // resolver's answer; either way it must not be an error.
    let address: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let _ = network
        .neighbour(address, &[])
        .expect("a neighbour lookup does not fail on a missing address");
}

#[test]
fn a_flow_without_a_socket_is_no_process() {
    let network = Network::new().unwrap();
    // No socket is bound to this port: a loopback address and a port nothing listens on.
    let source: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let destination: SocketAddr = "127.0.0.1:2".parse().unwrap();
    let Some(found) = answer(network.process(Protocol::Tcp, source, Some(destination))) else {
        return;
    };
    assert!(found.is_none(), "{found:?}");
}

#[test]
fn generic_netlink_resolves_its_own_controller() {
    let Some(family) = answer(ours_net_info::genl::family("nlctrl")) else {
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

/// A dump the kernel refuses is its error, not an empty table.
#[test]
fn a_refused_dump_is_an_error() {
    let result = ours_net_info::netlink::dump(0x7fff, &[0; 16]);
    let error = result.expect_err("no such message type").raw_os_error();
    assert!(
        cfg!(target_endian = "big") || error == Some(95),
        "EOPNOTSUPP, not {error:?}"
    );
}
