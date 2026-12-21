use std::io::{Read, Write};
use std::time::Duration;

use ours_api::stream::Stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A TCP side that has stopped reading must not hold up the other direction: an echo server
/// writes back only as long as its replies are read.
#[tokio::test(flavor = "current_thread")]
async fn a_full_tcp_side_does_not_stall_the_other_direction() {
    // A stall depends on how the runtime polls the socket's events against other threads.
    for round in 0..3 {
        relay_against_a_late_reader(round).await;
    }
}

async fn relay_against_a_late_reader(round: usize) {
    const UP: usize = 32 << 20;
    // Both more than loopback sockets buffer.
    const DOWN: usize = 32 << 20;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    // Once data comes, sends everything before reading on, so the relay's writes to it fill the
    // socket long before its own data is through.
    let peer = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut first = vec![0u8; 1 << 20];
        socket.read_exact(&mut first).unwrap();
        let chunk = vec![7u8; 64 * 1024];
        for _ in 0..DOWN / chunk.len() {
            socket.write_all(&chunk).unwrap();
        }
        let mut sink = Vec::new();
        socket.read_to_end(&mut sink).unwrap();
        first.len() + sink.len()
    });

    let outbound = tokio::net::TcpStream::connect(target).await.unwrap();
    let (client, inbound) = tokio::io::duplex(256 * 1024);
    let relay = ours_api::task::spawn(ours_relay::relay_stream(
        Stream::Boxed(Box::new(inbound)),
        Stream::Tcp(outbound),
    ));

    let (mut reader, mut writer) = tokio::io::split(client);
    let upload = ours_api::task::spawn(async move {
        let chunk = vec![1u8; 64 * 1024];
        // One relay write, then long enough for the runtime to poll the socket's events.
        writer.write_all(&chunk[..16 * 1024]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        writer.write_all(&chunk[16 * 1024..]).await.unwrap();
        for _ in 1..UP / chunk.len() {
            writer.write_all(&chunk).await.unwrap();
        }
        writer.shutdown().await.unwrap();
    });
    let mut down = vec![0u8; DOWN];
    let read = tokio::time::timeout(Duration::from_secs(20), reader.read_exact(&mut down)).await;
    assert!(
        read.is_ok(),
        "round {round}: the {DOWN} bytes from the TCP side did not arrive while it was not reading"
    );
    assert!(down.iter().all(|&b| b == 7));

    upload.await.unwrap();
    drop(reader);
    let (up, _) = tokio::time::timeout(Duration::from_secs(20), relay)
        .await
        .expect("relay finished")
        .unwrap()
        .unwrap();
    assert_eq!(up, UP as u64);
    assert_eq!(peer.join().unwrap(), UP);
}
