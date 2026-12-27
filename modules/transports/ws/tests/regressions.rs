use std::{pin::Pin, task::Context};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

#[tokio::test(start_paused = true)]
async fn ws_split_ping_retains_header() {
    let (io, mut peer) = tokio::io::duplex(1024);
    let mut ws = ours_mod_transport_ws::Conn::new(
        ours_api::Stream::Boxed(Box::new(io)),
        vec![],
        ours_mod_transport_ws::Side::Client,
    );
    peer.write_all(&[0x89, 1]).await.unwrap();
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut bytes = [0u8; 8];
    assert!(
        Pin::new(&mut ws)
            .poll_read(&mut cx, &mut ReadBuf::new(&mut bytes))
            .is_pending()
    );
    // The rest of the ping, followed by one complete binary frame.
    peer.write_all(&[b'x', 0x82, 1, b'Z']).await.unwrap();
    let result =
        tokio::time::timeout(std::time::Duration::from_millis(100), ws.read(&mut bytes)).await;
    assert!(
        matches!(result, Ok(Ok(1))) && bytes[0] == b'Z',
        "split control frame lost: {result:?}, bytes={bytes:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn ws_pong_does_not_interrupt_data_frame() {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let (io, mut peer) = tokio::io::duplex(3);
    let mut ws = ours_mod_transport_ws::Conn::new(
        ours_api::Stream::Boxed(Box::new(io)),
        vec![0x89, 0x80, 0, 0, 0, 0],
        ours_mod_transport_ws::Side::Server,
    );
    assert!(
        matches!(
            Pin::new(&mut ws).poll_write(&mut cx, b"abcd"),
            std::task::Poll::Ready(Ok(4))
        ),
        "the frame is the write's once built"
    );
    let mut first = [0; 3];
    peer.read_exact(&mut first).await.unwrap();
    assert_eq!(first, [0x82, 4, b'a']);
    let mut tmp = [0; 1];
    let _ = Pin::new(&mut ws).poll_read(&mut cx, &mut ReadBuf::new(&mut tmp));
    // Reading the ping must finish the pending data frame before its pong.
    let mut next = [0; 3];
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        peer.read_exact(&mut next),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&next, b"bcd", "control bytes injected into a data frame");
    let _ = Pin::new(&mut ws).poll_read(&mut cx, &mut ReadBuf::new(&mut tmp));
    let mut pong = [0; 2];
    peer.read_exact(&mut pong).await.unwrap();
    assert_eq!(pong, [0x8a, 0]);
    ws.flush().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn control_ws_whole_ping_and_binary_work() {
    let (io, mut peer) = tokio::io::duplex(1024);
    let mut ws = ours_mod_transport_ws::Conn::new(
        ours_api::Stream::Boxed(Box::new(io)),
        vec![0x89, 1, b'x', 0x82, 1, b'Z'],
        ours_mod_transport_ws::Side::Client,
    );
    let mut byte = [0];
    ws.read_exact(&mut byte).await.unwrap();
    assert_eq!(byte, [b'Z']);
    let mut pong = [0; 7];
    peer.read_exact(&mut pong).await.unwrap();
    assert_eq!(pong[0], 0x8a);
}
