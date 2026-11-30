//! Peer filtering, connected destinations and domain reply addresses over actual UDP sockets.
use ours_api::{Destination, Metadata, Network, PacketConn};
use ours_bufpool::Buf;
use ours_config::dial::DialOptions;
use ours_mod_dial::Dialer;
use std::{future::poll_fn, net::SocketAddr, time::Duration};
use tokio::net::UdpSocket;

fn packet(data: &[u8]) -> Buf {
    let mut buf = ours_bufpool::packet_buf(data.len());
    buf.extend_from_slice(data).unwrap();
    buf
}
async fn send(conn: &mut dyn PacketConn, destination: &Destination, data: &[u8]) {
    poll_fn(|cx| conn.poll_send_ready(cx)).await.unwrap();
    conn.send(packet(data), destination).unwrap();
    poll_fn(|cx| conn.poll_flush(cx)).await.unwrap();
}
async fn recv(conn: &mut dyn PacketConn) -> (Buf, Destination) {
    tokio::time::timeout(Duration::from_secs(2), poll_fn(|cx| conn.poll_recv(cx)))
        .await
        .unwrap()
        .unwrap()
}
fn metadata(destination: Destination) -> Metadata {
    Metadata::new(
        "in".into(),
        "test",
        Network::Udp,
        "127.0.0.1:1234".parse().unwrap(),
        destination,
    )
}

#[tokio::test]
async fn connected_udp_filters_foreign_peer_and_keeps_original_target_with_batching() {
    for ip in ["127.0.0.1", "::1"] {
        for connected in [false, true] {
            let target = UdpSocket::bind(format!("{ip}:0")).await.unwrap();
            let other = UdpSocket::bind(format!("{ip}:0")).await.unwrap();
            let destination: Destination = target.local_addr().unwrap().into();
            let mut meta = metadata(destination.clone());
            meta.udp_connect = connected;
            let dialer = Dialer::new("test", DialOptions::default(), None);
            let mut conn = dialer.packet(&meta).await.unwrap();
            conn.enable_batching();
            send(conn.as_mut(), &destination, b"request").await;
            let mut data = [0; 128];
            let (_, source) = target.recv_from(&mut data).await.unwrap();
            other.send_to(b"foreign", source).await.unwrap();
            target.send_to(b"reply", source).await.unwrap();
            let (data, _) = recv(conn.as_mut()).await;
            if connected {
                assert_eq!(&*data, b"reply");
            } else {
                assert_eq!(&*data, b"foreign");
                assert_eq!(&*recv(conn.as_mut()).await.0, b"reply");
            }
            let alternative = other.local_addr().unwrap().into();
            send(conn.as_mut(), &alternative, b"second").await;
            let receiver = if connected { &target } else { &other };
            let (len, _) =
                tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut [0; 128]))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(len, 6);
        }
    }
}

#[tokio::test]
async fn domain_unmapping_can_be_disabled_except_for_fakeip() {
    for connected in [false, true] {
        for disabled in [false, true] {
            for fake in [false, true] {
                let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let addr = target.local_addr().unwrap();
                let destination = Destination::Domain("echo.example".into(), addr.port());
                let mut meta = metadata(destination.clone());
                meta.udp_connect = connected;
                meta.udp_disable_domain_unmapping = disabled;
                meta.learn().resolved.push(addr.ip());
                if fake {
                    meta.learn().fake = Some(SocketAddr::from(([198, 18, 0, 1], addr.port())));
                }
                let dialer = Dialer::new("test", DialOptions::default(), None);
                let mut conn = dialer.packet(&meta).await.unwrap();
                send(conn.as_mut(), &destination, b"hello").await;
                let (_, peer) = target.recv_from(&mut [0; 128]).await.unwrap();
                target.send_to(b"answer", peer).await.unwrap();
                let (data, from) = recv(conn.as_mut()).await;
                assert_eq!(&*data, b"answer");
                assert_eq!(
                    from,
                    if disabled && !fake {
                        addr.into()
                    } else {
                        destination
                    }
                );
            }
        }
    }
}
