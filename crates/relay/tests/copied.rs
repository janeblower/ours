//! Zerocopy on a route the kernel copies for (loopback), left to itself: the first notice that
//! the kernel copied turns it off for the socket, and the relay goes on by ordinary writes.

use std::time::Duration;

use ours_api::Stream;
use ours_net_sys::zerocopy;
use ours_testkit::forms::{self, Reads, Writes};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (accepted, connected) = tokio::join!(
        listener.accept(),
        TcpStream::connect(listener.local_addr().unwrap())
    );
    (accepted.unwrap().0, connected.unwrap())
}

#[tokio::test]
async fn a_route_that_copies_falls_back_to_writes() {
    if std::env::var_os("OURS_ZEROCOPY").is_some() {
        eprintln!("skipped: OURS_ZEROCOPY is set");
        return;
    }
    let (near, mut far) = tcp_pair().await;
    if !zerocopy::Cache::default().prepare(&near) {
        eprintln!("skipped: the kernel takes no MSG_ZEROCOPY on TCP");
        return;
    }
    let cookie = zerocopy::cookie(&near).unwrap();
    let (inbound, client, _) = forms::stream(Reads::Copy, Writes::Copy, 64 * 1024);
    let relay = tokio::spawn(ours_relay::relay_stream(inbound, Stream::Tcp(near)));
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let data: Vec<u8> = (0..8 * 1024 * 1024)
        .map(|i: usize| (i * 7 / 3) as u8)
        .collect();
    let mut received = vec![0; data.len()];
    let moved = tokio::time::timeout(Duration::from_secs(30), async {
        let (written, read) =
            tokio::join!(client_write.write_all(&data), far.read_exact(&mut received));
        written.and(read.map(drop))
    })
    .await;
    moved.expect("the data arrives").unwrap();
    if let Some(at) = received.iter().zip(&data).position(|(a, b)| a != b) {
        panic!("{} bytes sent, first changed at {at}", data.len());
    }
    let stats = zerocopy::stats(cookie).expect("the relay keeps the socket's zerocopy state");
    // 8 MiB in buffers of 16 KiB are 512 writes: a handful went by zerocopy before the notice.
    assert!(
        stats.copied && (1..=16).contains(&stats.sent),
        "zerocopy did not stop once the kernel copied: {stats:?}"
    );
    client_write.shutdown().await.unwrap();
    far.shutdown().await.unwrap();
    client_read.read_to_end(&mut Vec::new()).await.unwrap();
    relay.await.unwrap().unwrap();
}
