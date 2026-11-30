//! Real sockets exercise the shared receiver/sender, including empty packets and bad neighbours.
use ours_bufpool::{Buf, packet_buf};
use ours_net_sys::batch::{Receiver, Sender};
use std::{io, task::Poll};
use tokio::net::UdpSocket;
fn packet(bytes: &[u8]) -> Buf {
    let mut packet = if bytes.len() > 65535 {
        Buf::new(bytes.len(), 0)
    } else {
        packet_buf(bytes.len())
    };
    packet.extend_from_slice(bytes).unwrap();
    packet
}
#[tokio::test]
async fn batch_receiver_restores_gro_empty_and_short_datagrams_in_order() {
    let source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // The receiver must configure GRO before a GSO send to exercise actual coalescing.
    ours_net_sys::udp::configure(&sink);
    let mut sender = Sender::batched();
    let mut receiver = Receiver::default();
    let mut expected: Vec<Vec<u8>> = (0..8).map(|i| vec![i; 1200]).collect();
    expected.extend([vec![99; 17], vec![], vec![71; 60000]]);
    for data in &expected {
        std::future::poll_fn(|cx| sender.poll_ready(&source, cx))
            .await
            .unwrap();
        sender
            .send(&source, packet(data), sink.local_addr().unwrap())
            .unwrap();
    }
    std::future::poll_fn(|cx| sender.poll_flush(&source, cx))
        .await
        .unwrap();
    for data in expected {
        let (received, meta) =
            tokio::time::timeout(std::time::Duration::from_secs(2), receiver.recv(&sink))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&*received, data);
        assert_eq!(meta.source, source.local_addr().unwrap());
    }
}
#[tokio::test]
async fn sendmmsg_short_prefix_drops_only_the_unsendable_packet() {
    let source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut sender = Sender::batched();
    for data in [&b"first"[..], &vec![0; 65536], b"last"] {
        std::future::poll_fn(|cx| sender.poll_ready(&source, cx))
            .await
            .unwrap();
        sender
            .send(&source, packet(data), sink.local_addr().unwrap())
            .unwrap();
    }
    std::future::poll_fn(|cx| sender.poll_flush(&source, cx))
        .await
        .unwrap();
    let mut buffer = [0; 16];
    for expected in [&b"first"[..], b"last"] {
        let len = tokio::time::timeout(std::time::Duration::from_secs(2), sink.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..len], expected);
    }
    assert_eq!(
        sink.try_recv(&mut buffer).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}
#[tokio::test]
async fn standalone_sender_is_scalar_until_relay_opt_in() {
    let source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut sender = Sender::default();
    std::future::poll_fn(|cx| sender.poll_ready(&source, cx))
        .await
        .unwrap();
    sender
        .send(&source, packet(b"immediate"), sink.local_addr().unwrap())
        .unwrap();
    let mut buffer = [0; 16];
    let len = tokio::time::timeout(std::time::Duration::from_secs(2), sink.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..len], b"immediate");
    std::future::poll_fn(|cx| match sender.poll_flush(&source, cx) {
        Poll::Ready(result) => Poll::Ready(result),
        Poll::Pending => panic!("empty sender should not wait"),
    })
    .await
    .unwrap();
}
