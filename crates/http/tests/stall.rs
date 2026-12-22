//! A download from a server that stops sending fails instead of waiting forever.
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Serves one connection: reads the request, writes `reply` and then sends nothing more.
async fn stalling_server(reply: &'static [u8]) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    ours_api::task::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.unwrap());
        }
        stream.write_all(reply).await.unwrap();
        std::future::pending::<()>().await;
        drop(stream);
    });
    address
}

async fn get(address: std::net::SocketAddr) -> Result<ours_http::FullResponse, String> {
    let cell = ours_api::DnsCell::new();
    let outbound = ours_mod_direct::build(
        "direct",
        &Default::default(),
        0,
        &cell,
        &ours_mod_dial::Factory,
    )
    .unwrap();
    let tls = ours_tls_options::Tls::new(ours_mod_tls::Certificates::new(None).unwrap());
    let client = ours_http::Client::with_outbound(
        ours_http::Options {
            version: ours_http::Version::Http1,
            ..Default::default()
        },
        &tls,
        Arc::clone(&outbound),
    )
    .unwrap();
    // Far past any stall limit; the paused clock gets there at once.
    tokio::time::timeout(
        Duration::from_secs(3600),
        client.get(outbound.as_ref(), &format!("http://{address}/rules"), &[]),
    )
    .await
    .expect("the download waited for an hour")
}

#[tokio::test(start_paused = true)]
async fn a_server_that_never_answers_fails_the_download() {
    let address = stalling_server(b"").await;
    let error = get(address).await.unwrap_err();
    assert!(error.contains("timed out"), "{error}");
}

#[tokio::test(start_paused = true)]
async fn a_body_that_stops_midway_fails_the_download() {
    let address = stalling_server(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc").await;
    let error = get(address).await.unwrap_err();
    assert!(error.contains("timed out"), "{error}");
}
