//! Datagram boundaries, ancillary addresses, GRO/GSO and scalar syscall fallback.
use ours_net_sys::udp::{self, MAX_DATAGRAM};
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
};
use tokio::net::UdpSocket;

async fn receive(
    socket: &UdpSocket,
    count: usize,
    batch: &mut bool,
) -> Vec<(Vec<u8>, udp::Received)> {
    let mut data = vec![vec![0; MAX_DATAGRAM]; count];
    loop {
        socket.readable().await.unwrap();
        let mut buffers: Vec<_> = data.iter_mut().map(|p| IoSliceMut::new(p)).collect();
        match udp::receive(socket, &mut buffers, batch) {
            Ok(messages) => {
                return messages
                    .into_iter()
                    .enumerate()
                    .map(|(i, result)| {
                        let meta = result.unwrap();
                        (data[i][..meta.len].to_vec(), meta)
                    })
                    .collect();
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => panic!("{e}"),
        }
    }
}
#[tokio::test]
async fn multi_message_batches_keep_empty_jumbo_and_mixed_destinations() {
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let sender = UdpSocket::bind(bind).await.unwrap();
        let a = UdpSocket::bind(bind).await.unwrap();
        let b = UdpSocket::bind(bind).await.unwrap();
        let dest_a = a.local_addr().unwrap();
        let dest_b = b.local_addr().unwrap();
        let jumbo = vec![42; 60000];
        let packets: Vec<(&[u8], SocketAddr)> = vec![
            (b"", dest_a),
            (b"one", dest_b),
            (&jumbo, dest_a),
            (b"last", dest_b),
        ];
        sender.writable().await.unwrap();
        assert_eq!(
            udp::send(&sender, &packets, &mut true, &mut false).unwrap(),
            4
        );
        let received_a = receive(&a, 16, &mut true).await;
        assert_eq!(received_a.len(), 2);
        assert!(received_a[0].0.is_empty());
        assert_eq!(received_a[1].0, jumbo);
        assert!(
            received_a
                .iter()
                .all(|(_, m)| m.source == sender.local_addr().unwrap())
        );
        let received_b = receive(&b, 16, &mut true).await;
        assert_eq!(
            received_b
                .iter()
                .map(|(p, _)| p.as_slice())
                .collect::<Vec<_>>(),
            vec![&b"one"[..], b"last"]
        );
        // Exercise fresh headers after short messages and with IPv6 source lengths.
        sender.send_to(b"again", dest_a).await.unwrap();
        assert_eq!(receive(&a, 16, &mut true).await[0].0, b"again");
    }
}
#[tokio::test]
async fn gro_gso_and_original_destination_control_messages_preserve_boundaries() {
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let sender = UdpSocket::bind(bind).await.unwrap();
        let receiver = UdpSocket::bind(bind).await.unwrap();
        let destination = receiver.local_addr().unwrap();
        udp::configure(&receiver);
        let (level, name) = if destination.is_ipv4() {
            (libc::IPPROTO_IP, libc::IP_RECVORIGDSTADDR)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVORIGDSTADDR)
        };
        ours_sys::set_int(&receiver, level, name, 1).unwrap();
        let data: Vec<Vec<u8>> = (0..16).map(|i| vec![i; 1200]).collect();
        let packets: Vec<_> = data.iter().map(|p| (p.as_slice(), destination)).collect();
        sender.writable().await.unwrap();
        assert_eq!(
            udp::send(&sender, &packets, &mut true, &mut true).unwrap(),
            16
        );
        let mut all = Vec::new();
        while all.len() < 16 {
            for (bytes, meta) in receive(&receiver, 16, &mut true).await {
                assert_eq!(meta.original_destination, Some(destination));
                assert_eq!(meta.local_ip, Some(destination.ip()));
                assert_eq!(meta.source, sender.local_addr().unwrap());
                let size = if meta.segment_size == 0 {
                    bytes.len()
                } else {
                    meta.segment_size
                };
                all.extend(bytes.chunks(size).map(<[u8]>::to_vec));
            }
        }
        assert_eq!(all, data);
    }
}
#[tokio::test]
async fn scalar_fallback_and_truncation_are_explicit() {
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = receiver.local_addr().unwrap();
    sender.writable().await.unwrap();
    let packets: &[(&[u8], SocketAddr)] = &[(b"one", destination), (b"two", destination)];
    assert_eq!(
        udp::send(&sender, packets, &mut false, &mut false).unwrap(),
        1
    );
    assert_eq!(receive(&receiver, 16, &mut false).await[0].0, b"one");
    sender.send_to(b"too large", destination).await.unwrap();
    receiver.readable().await.unwrap();
    let mut byte = [0];
    let messages = udp::receive(&receiver, &mut [IoSliceMut::new(&mut byte)], &mut false).unwrap();
    assert_eq!(
        messages.into_iter().next().unwrap().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

/// A datagram too large for its buffer is reported in its own place: its neighbours in the batch
/// come through.
#[tokio::test]
async fn a_cut_datagram_leaves_its_neighbours_in_a_batch() {
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for data in [&b"one"[..], b"too large", b"two"] {
        sender
            .send_to(data, receiver.local_addr().unwrap())
            .await
            .unwrap();
    }
    receiver.readable().await.unwrap();
    let mut data = [[0; 3]; 4];
    let mut buffers: Vec<_> = data.iter_mut().map(|data| IoSliceMut::new(data)).collect();
    let messages = udp::receive(&receiver, &mut buffers, &mut true).unwrap();
    let lens: Vec<_> = messages
        .into_iter()
        .map(|message| message.map(|meta| meta.len).map_err(|error| error.kind()))
        .collect();
    assert_eq!(lens, [Ok(3), Err(io::ErrorKind::InvalidData), Ok(3)]);
    assert_eq!((&data[0], &data[2]), (b"one", b"two"));
}
