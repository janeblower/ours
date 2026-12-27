#[tokio::test]
async fn socks_associate_rejects_foreign_sender() {
    use ours_api::PacketConn;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (_keep_control, _) = listener.accept().await.unwrap();
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let legitimate = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let foreign = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut flow = ours_proto::socks::Associate::server(
        server,
        Some(legitimate.local_addr().unwrap()),
        ours_api::Stream::Tcp(control),
        false,
    );
    let mut packet = vec![];
    ours_proto::socks::socks5::write_datagram(
        &mut packet,
        &"127.0.0.1:53"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into(),
    )
    .unwrap();
    packet.extend_from_slice(b"attacker");
    foreign.send_to(&packet, addr).await.unwrap();
    packet.truncate(packet.len() - b"attacker".len());
    packet.extend_from_slice(b"client");
    legitimate.send_to(&packet, addr).await.unwrap();
    let (received, _) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        std::future::poll_fn(|cx| flow.poll_recv(cx)),
    )
    .await
    .expect("the client's own packet came through")
    .unwrap();
    assert_eq!(
        &received[..],
        b"client",
        "foreign packet accepted; client changed to {:?}",
        flow.client_addr()
    );
}
