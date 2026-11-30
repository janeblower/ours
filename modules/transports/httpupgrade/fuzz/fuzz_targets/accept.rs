//! Runs the server half of the transport over a request taken from the input, with and without
//! a configured host. An upgrade answers 101 last and nothing else does.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_api::Stream;
use ours_mod_transport_httpupgrade::{Config, Options, Server};
use ours_transport_api::{ServerTransport, Setup};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, request)) = data.split_first() else {
        return;
    };
    let config = Config {
        host: if mode & 1 != 0 {
            "cdn.test".into()
        } else {
            String::new()
        },
        path: if mode & 2 != 0 {
            "up".into()
        } else {
            "/up".into()
        },
        ..Config::default()
    };
    let server = Server::new(Options::new(&config).unwrap(), Setup::default());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (near, mut far) = duplex(1 << 20);
        far.write_all(request).await.unwrap();
        far.shutdown().await.unwrap();
        let accepted = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server.accept(
                Stream::Boxed(Box::new(near)),
                "127.0.0.1:1".parse().unwrap(),
            ),
        )
        .await
        .expect("accept hung");
        let upgraded = match accepted {
            Ok(mut connection) => {
                let mut sink = Vec::new();
                let _ = connection.stream.read_to_end(&mut sink).await;
                true
            }
            Err(_) => false,
        };
        let mut response = Vec::new();
        far.read_to_end(&mut response).await.unwrap();
        // Refused requests are answered on a kept connection before a later one may upgrade,
        // so the 101 is the only one and the last response.
        let switch = response.windows(13).position(|w| w == b"HTTP/1.1 101 ");
        assert_eq!(upgraded, switch.is_some());
        if let Some(at) = switch {
            assert!(!response[at + 1..].windows(7).any(|w| w == b"HTTP/1."));
        }
    });
});
