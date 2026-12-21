//! Feeds arbitrary bytes to the server as one client connection: HTTP/1.1 requests or, when they
//! start with the HTTP/2 preface, frames. The first two bytes choose the mode and where the
//! session ID, sequence number, padding and packet data are looked for. Time is paused, so the
//! server's timeouts run out at once and a connection that waits for nothing shows as a hang.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_api::Stream;
use ours_mod_transport_xhttp::{Config, Server};
use ours_transport_api::{ServerTransport, Setup};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

fn config(a: u8, b: u8) -> Config {
    let place = |n: u8| ["path", "query", "header", "cookie"][usize::from(n & 3)].to_string();
    Config {
        path: "/x".into(),
        mode: ["", "packet-up", "stream-up", "stream-one"][usize::from(a & 3)].into(),
        no_grpc_header: b & 16 != 0,
        padding_obfs: ours_mod_transport_xhttp::PaddingObfs {
            on: a & 4 != 0,
            method: if a & 8 != 0 {
                "tokenish".into()
            } else {
                String::new()
            },
            placement: ["", "header", "cookie", "query"][usize::from(a >> 4 & 3)].into(),
            ..Default::default()
        },
        uplink: ours_mod_transport_xhttp::Uplink {
            data_placement: ["", "body", "header", "cookie"][usize::from(a >> 6)].into(),
            ..Default::default()
        },
        session: ours_mod_transport_xhttp::Session {
            placement: place(b),
            ..Default::default()
        },
        seq: ours_mod_transport_xhttp::Seq {
            placement: place(b >> 2),
            ..Default::default()
        },
        posts: ours_mod_transport_xhttp::Posts {
            max_buffered: if b & 32 != 0 { 2 } else { 0 },
            max_bytes: if b & 64 != 0 { 64 } else { 0 },
            ..Default::default()
        },
        ..Config::default()
    }
}

fuzz_target!(|data: &[u8]| {
    let [a, b, request @ ..] = data else {
        return;
    };
    let setup = Setup {
        tls: true,
        ..Setup::default()
    };
    let Ok(server) = Server::new(&config(*a, *b), &setup) else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (near, mut far) = duplex(1 << 20);
        let mut incoming = server
            .accept_session(
                Stream::Boxed(Box::new(near)),
                "127.0.0.1:1".parse().unwrap(),
            )
            .await
            .unwrap();
        far.write_all(request).await.unwrap();
        far.shutdown().await.unwrap();
        let drain = async {
            while let Some(connection) = incoming.receiver.recv().await {
                if let Ok(mut connection) = connection {
                    let mut sink = Vec::new();
                    let _ = tokio::time::timeout(
                        Duration::from_secs(120),
                        connection.stream.read_to_end(&mut sink),
                    )
                    .await;
                }
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(300), drain).await;
        drop(incoming);
        let mut response = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(60), far.read_to_end(&mut response)).await;
    });
});
