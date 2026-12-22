//! Plain HTTP remains usable when the TLS implementation is omitted.
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn plain_download_needs_no_tls_handshake_or_certificate_store() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = ours_api::task::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        loop {
            request.push(stream.read_u8().await.unwrap());
            if request.ends_with(b"\r\n\r\n") {
                break;
            }
            assert!(
                request.len() < 8192,
                "HTTP request header exceeds test limit"
            );
        }
        assert!(request.starts_with(b"GET /plain HTTP/1.1\r\n"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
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
    let request = ours_http::RequestHead::get(&format!("http://{address}/plain")).unwrap();
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), client.send(&request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.read_all().await.unwrap().body, b"ok");
    server.await.unwrap();
}
