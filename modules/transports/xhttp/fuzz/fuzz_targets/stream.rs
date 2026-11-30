//! A stream-one request, or a stream-up pair of upload and download, whose upload body is cut
//! into chunks where the input says. The connection reads the body whole, and what it writes
//! comes back as the download's chunked body.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_api::Stream;
use ours_mod_transport_xhttp::{Config, Server};
use ours_transport_api::{ServerTransport, Setup};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

#[derive(Arbitrary, Debug)]
struct Input {
    up: bool,
    chunks: Vec<Vec<u8>>,
    reply: Vec<Vec<u8>>,
}

fn head(line: &str, extra: &str) -> Vec<u8> {
    format!(
        "{line} HTTP/1.1\r\nHost: h\r\nReferer: http://h/x/?x_padding={}\r\n{extra}\r\n",
        "X".repeat(100)
    )
    .into_bytes()
}

fn unchunk(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let end = body
            .windows(2)
            .position(|w| w == b"\r\n")
            .expect("a chunk size line");
        let size = usize::from_str_radix(std::str::from_utf8(&body[..end]).unwrap(), 16).unwrap();
        if size == 0 {
            return out;
        }
        out.extend_from_slice(&body[end + 2..end + 2 + size]);
        body = &body[end + 2 + size + 2..];
    }
}

fuzz_target!(|input: Input| {
    let server = Server::new(
        &Config {
            path: "/x".into(),
            mode: if input.up { "stream-up" } else { "stream-one" }.into(),
            ..Config::default()
        },
        &Setup::default(),
    )
    .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let peer = "127.0.0.1:1".parse().unwrap();
        let mut body = Vec::new();
        for chunk in input.chunks.iter().filter(|c| !c.is_empty()) {
            body.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            body.extend_from_slice(chunk);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(b"0\r\n\r\n");
        let uplink = if input.up { "/x/abc" } else { "/x/" };
        let mut wire = head(
            &format!("POST {uplink}"),
            "Content-Type: application/grpc\r\nTransfer-Encoding: chunked\r\n",
        );
        wire.extend_from_slice(&body);

        let (down_near, mut down_far) = duplex(1 << 20);
        let (up_near, mut up_far) = duplex(1 << 20);
        let mut down = server
            .accept_session(Stream::Boxed(Box::new(down_near)), peer)
            .await
            .unwrap();
        let mut up = server
            .accept_session(Stream::Boxed(Box::new(up_near)), peer)
            .await
            .unwrap();
        if input.up {
            down_far.write_all(&head("GET /x/abc", "")).await.unwrap();
            up_far.write_all(&wire).await.unwrap();
        } else {
            down_far = up_far;
            down_far.write_all(&wire).await.unwrap();
            std::mem::swap(&mut down, &mut up);
        }
        let mut connection = tokio::time::timeout(Duration::from_secs(60), down.receiver.recv())
            .await
            .expect("no connection")
            .expect("the request opens a connection")
            .unwrap();
        let mut got = Vec::new();
        let mut want = Vec::new();
        for chunk in &input.chunks {
            want.extend_from_slice(chunk);
        }
        let mut buf = vec![0; want.len()];
        tokio::time::timeout(
            Duration::from_secs(60),
            connection.stream.read_exact(&mut buf),
        )
        .await
        .expect("the body was not delivered")
        .unwrap();
        got.extend_from_slice(&buf);
        assert_eq!(got, want);
        let mut sent = Vec::new();
        for piece in &input.reply {
            connection.stream.write_all(piece).await.unwrap();
            connection.stream.flush().await.unwrap();
            sent.extend_from_slice(piece);
        }
        connection.stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(60), async {
            let mut chunk = [0; 4096];
            loop {
                let n = down_far.read(&mut chunk).await.unwrap();
                response.extend_from_slice(&chunk[..n]);
                if n == 0 || response.ends_with(b"0\r\n\r\n") {
                    break;
                }
            }
        })
        .await
        .expect("the response did not end");
        let split = response
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("a response head")
            + 4;
        assert!(response.starts_with(b"HTTP/1.1 200"));
        assert_eq!(unchunk(&response[split..]), sent);
    });
});
