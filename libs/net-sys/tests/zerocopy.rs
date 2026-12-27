//! Owned MSG_ZEROCOPY + UDP_SEGMENT and automatic copying-route fallback.
use ours_net_sys::{udp, zerocopy, zerocopy::Cache};
use std::{io, time::Duration};
use tokio::net::UdpSocket;
#[tokio::test]
async fn owned_zerocopy_buffers_complete_and_copying_routes_disable_it() {
    let source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cache = Cache::default();
    let expected: Vec<u8> = (0..16).flat_map(|i| vec![i; 1200]).collect();
    let mut data = Some(expected.clone().into_boxed_slice());
    source.writable().await.unwrap();
    match cache.send(&source, &mut data, destination.local_addr().unwrap(), 1200) {
        Ok(()) => assert!(
            data.is_none(),
            "kernel-pinned buffer moved to the completion owner"
        ),
        Err(e)
            if e.kind() == io::ErrorKind::Unsupported
                || matches!(e.raw_os_error(), Some(92 | 95 | 105)) =>
        {
            assert_eq!(data.as_deref(), Some(expected.as_slice()));
            eprintln!("MSG_ZEROCOPY unavailable: {e}; copying fallback retained ownership");
            return;
        }
        Err(e) => panic!("unexpected zerocopy error: {e}"),
    }
    let cookie = zerocopy::cookie(&source).unwrap();
    let mut bytes = [0; 1200];
    for chunk in expected.chunks(1200) {
        let len = tokio::time::timeout(Duration::from_secs(2), destination.recv(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes[..len], chunk);
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while zerocopy::stats(cookie).unwrap().pending != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let stats = zerocopy::stats(cookie).unwrap();
    assert_eq!(stats.sent, 1);
    assert_eq!(stats.completed, 1);
    eprintln!("zerocopy completion: {stats:?}");
    if stats.copied {
        // A new flow on the same socket must not forget the kernel's ID sequence
        // or re-enable a known copying route.
        let mut other = Cache::default();
        let mut next = Some(expected.clone().into_boxed_slice());
        assert_eq!(
            other
                .send(&source, &mut next, destination.local_addr().unwrap(), 1200)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        assert!(next.is_some());
    }
    // Ordinary datagrams remain usable on the same socket after the zerocopy probe.
    source.writable().await.unwrap();
    assert_eq!(
        udp::send(
            &source,
            &[(b"fallback", destination.local_addr().unwrap())],
            &mut false,
            &mut false
        )
        .unwrap(),
        1
    );
    let len = destination.recv(&mut bytes).await.unwrap();
    assert_eq!(&bytes[..len], b"fallback");
}

#[tokio::test]
async fn partial_tcp_write_keeps_immutable_owner_across_sender_cancellation() {
    use std::sync::Arc;
    use tokio::{
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (connected, accepted) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let source = connected.unwrap();
    let (mut peer, _) = accepted.unwrap();
    socket2::SockRef::from(&source)
        .set_send_buffer_size(4096)
        .unwrap();
    let owner = Arc::new((0..512_000usize).map(|n| n as u8).collect::<Vec<_>>());
    let expected = owner.as_ref().clone();
    let mut cache = Cache::default();
    source.writable().await.unwrap();
    let written = match source.try_io(tokio::io::Interest::WRITABLE, || {
        cache.send_tcp_owned(&source, Arc::clone(&owner))
    }) {
        Ok(written) => written,
        Err(e)
            if e.kind() == io::ErrorKind::Unsupported
                || matches!(e.raw_os_error(), Some(92 | 95 | 105)) =>
        {
            eprintln!("TCP MSG_ZEROCOPY unavailable: {e}");
            return;
        }
        Err(e) => panic!("unexpected TCP zerocopy error: {e}"),
    };
    assert!(written > 0 && written <= owner.len());
    drop(owner);
    drop(cache); // The completion collector now owns the in-flight buffer and a duplicate fd.
    drop(source);
    let mut received = vec![0; written];
    tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, expected[..written]);
    eprintln!(
        "TCP zerocopy accepted prefix {written}/{} bytes, survived owner/fd drop",
        expected.len()
    );
}
/// Waits until the runtime saw the completion notice of a send, as write-closed.
async fn notice_seen(socket: &tokio::net::TcpStream) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !(socket.ready(tokio::io::Interest::WRITABLE).await.unwrap()).is_write_closed() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the notice was not seen as write-closed");
}

/// After a completion notice tokio reports a full socket as writable; `Writable` must wait for
/// room instead of spinning through the task's budget.
#[tokio::test(flavor = "current_thread")]
async fn a_full_socket_waits_after_a_completion_notice() {
    use ours_net_sys::zerocopy::Writable;
    use std::task::Poll;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (_peer, _) = listener.accept().unwrap();
    if ours_sys::set_int(&socket, libc::SOL_SOCKET, libc::SO_ZEROCOPY, 1).is_err() {
        return;
    }
    socket.writable().await.unwrap();
    // Not through `Cache`: its collector may take the notice before the runtime sees it.
    let data = vec![1u8; 4096];
    let sent = socket2::SockRef::from(&socket)
        .send_with_flags(&data, libc::MSG_DONTWAIT | libc::MSG_ZEROCOPY)
        .unwrap();
    assert_eq!(sent, data.len());
    // Lets the runtime poll the notice's EPOLLERR, as it does between a relay's writes.
    notice_seen(&socket).await;
    ours_sys::recvmsg(
        &socket,
        &mut [0],
        &mut ours_sys::Control::<128>::default(),
        libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT,
    )
    .unwrap();

    let mut writable = Writable::default();
    let chunk = vec![2u8; 64 * 1024];
    let budget_left = std::future::poll_fn(|cx| {
        loop {
            match writable.poll_writev(cx, &socket, &[io::IoSlice::new(&chunk)]) {
                Poll::Ready(written) => assert!(written.unwrap() > 0),
                Poll::Pending => return Poll::Ready(tokio::task::coop::has_budget_remaining()),
            }
        }
    })
    .await;
    assert!(budget_left, "waiting for room spent the whole budget");
}

/// A notice still queued when the socket fills marks every new registration write-closed too;
/// a full socket must still be waited for, not retried until the budget runs out.
#[tokio::test(flavor = "current_thread")]
async fn a_full_socket_waits_with_a_notice_queued() {
    use ours_net_sys::zerocopy::Writable;
    use std::task::Poll;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    if ours_sys::set_int(&socket, libc::SOL_SOCKET, libc::SO_ZEROCOPY, 1).is_err() {
        return;
    }
    // Nobody drains the error queue of this socket: the notice of this send stays queued.
    let data = vec![1u8; 4096];
    let sent = socket2::SockRef::from(&socket)
        .send_with_flags(&data, libc::MSG_DONTWAIT | libc::MSG_ZEROCOPY)
        .unwrap();
    assert_eq!(sent, data.len());
    std::io::Read::read_exact(&mut peer, &mut vec![0; data.len()]).unwrap();
    notice_seen(&socket).await;
    let filler = vec![2u8; 64 * 1024];
    let mut writable = Writable::default();
    // The second round sees what the runtime learned meanwhile of the registration it waits on.
    for _ in 0..2 {
        while socket.try_write(&filler).is_ok() {}
        let budget_left = std::future::poll_fn(|cx| {
            match writable.poll_writev(cx, &socket, &[io::IoSlice::new(&filler)]) {
                Poll::Ready(written) => panic!("a full socket took {written:?}"),
                Poll::Pending => Poll::Ready(tokio::task::coop::has_budget_remaining()),
            }
        })
        .await;
        assert!(budget_left, "waiting for room spent the whole budget");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(data);
}
