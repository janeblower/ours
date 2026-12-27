//! The kernel, rather than the decoded config, must observe the fragmentation policy.
use ours_net_sys::{Family, SocketOptions};
use rustix::net::sockopt::{
    Ipv4PathMtuDiscovery as V4, Ipv6PathMtuDiscovery as V6, ip_mtu_discover, ipv6_mtu_discover,
};

#[tokio::test]
async fn udp_fragment_sets_both_families_and_dual_stack() {
    for fragment in [false, true] {
        let options = SocketOptions {
            udp_fragment: fragment,
            ..Default::default()
        };
        for family in [Some(Family::V4), Some(Family::V6), None] {
            let (socket, dual) = ours_net_sys::bind_udp_in(&options, None, family).unwrap();
            assert_eq!(
                ip_mtu_discover(&socket).unwrap(),
                if fragment { V4::DONT } else { V4::DO }
            );
            if socket.local_addr().unwrap().is_ipv6() {
                assert_eq!(
                    ipv6_mtu_discover(&socket).unwrap(),
                    if fragment { V6::DONT } else { V6::DO }
                );
            }
            if family.is_none() {
                assert!(dual);
            }
        }
    }
}

#[tokio::test]
async fn tcp_ignores_udp_fragment() {
    let mut observed = Vec::new();
    for fragment in [false, true] {
        let options = SocketOptions {
            udp_fragment: fragment,
            ..Default::default()
        };
        let socket = ours_net_sys::tcp_listener("127.0.0.1:0".parse().unwrap(), &options).unwrap();
        observed.push(ip_mtu_discover(&socket).unwrap());
    }
    assert_eq!(observed[0], observed[1]);
}

/// A mark the process may not set names the capabilities it needs.
#[test]
fn refused_mark_names_its_capabilities() {
    // Capabilities are a thread's own.
    let error = std::thread::spawn(|| {
        use rustix::thread::{CapabilitySet, capabilities, set_capabilities};
        let mut sets = capabilities(None).unwrap();
        sets.effective = CapabilitySet::empty();
        set_capabilities(None, sets).unwrap();
        let options = SocketOptions {
            routing_mark: 5,
            ..Default::default()
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        ours_net_sys::bind_udp_in(&options, None, Some(Family::V4)).unwrap_err()
    })
    .join()
    .unwrap();
    assert!(
        error.kind() == std::io::ErrorKind::PermissionDenied
            && error
                .to_string()
                .ends_with("; requires CAP_NET_ADMIN or CAP_NET_RAW"),
        "{error}"
    );
}

/// A socket carries the own mark its options share with the instance, as it is when the socket
/// opens.
#[tokio::test]
async fn sockets_carry_the_own_mark_of_their_options() {
    let own_mark = ours_net_sys::OwnMark::default();
    let options = SocketOptions {
        routing_mark: 0x1,
        own_mark: own_mark.clone(),
        ..Default::default()
    };
    let other = SocketOptions {
        routing_mark: 0x1,
        ..Default::default()
    };
    own_mark.set(0x40);
    let mark = |options: &SocketOptions| {
        ours_net_sys::bind_udp_in(options, None, Some(Family::V4))
            .map(|(socket, _)| socket2::SockRef::from(&socket).mark().unwrap_or_default())
    };
    match (mark(&options), mark(&other)) {
        (Ok(marked), Ok(plain)) => assert_eq!((marked, plain), (0x41, 0x1)),
        (Err(marked), Err(plain)) => {
            assert!(marked.to_string().contains("set fwmark 65:"), "{marked}");
            assert!(plain.to_string().contains("set fwmark 1:"), "{plain}");
        }
        (marked, plain) => panic!("marked {marked:?}, plain {plain:?}"),
    }
}
