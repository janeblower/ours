//! Runs the server half of the transport over a request taken from the input, with early data
//! in the path, in a header or off. An upgrade answers 101 and nothing else does.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_api::Stream;
use ours_mod_transport_ws::Server;
use ours_mod_transport_ws::options::{Config, Options};
use ours_transport_api::{ServerTransport, Setup};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, request)) = data.split_first() else {
        return;
    };
    let config = Config {
        path: ["", "/ws", "/ws/"][usize::from(mode % 3)].into(),
        max_early_data: if mode & 4 != 0 { 2048 } else { 0 },
        early_data_header_name: if mode & 8 != 0 {
            "Sec-WebSocket-Protocol".into()
        } else {
            String::new()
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
        assert_eq!(upgraded, response.starts_with(b"HTTP/1.1 101 "));
    });
});
