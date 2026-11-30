//! Runs the client half of the transport against a server answer taken from the input. Only a
//! 101 can connect.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_api::{Destination, Stream};
use ours_mod_transport_httpupgrade::{Client, Config, Options};
use ours_transport_api::{ClientTransport, Request, Setup};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

fuzz_target!(|data: &[u8]| {
    let client = Client::new(
        Options::new(&Config {
            path: "/up".into(),
            ..Config::default()
        })
        .unwrap(),
        Setup::default(),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (near, mut far) = duplex(1 << 20);
        far.write_all(data).await.unwrap();
        far.shutdown().await.unwrap();
        let request = Request::new(Destination::Socket("127.0.0.1:9".parse().unwrap()))
            .with_early(b"early".to_vec());
        let connected = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.connect(Stream::Boxed(Box::new(near)), request),
        )
        .await
        .expect("connect hung");
        if let Ok(mut connection) = connected {
            assert!(data.starts_with(b"HTTP/") && data.windows(3).any(|w| w == b"101"));
            let mut sink = Vec::new();
            let _ = connection.stream.read_to_end(&mut sink).await;
        }
        let mut sent = Vec::new();
        far.read_to_end(&mut sent).await.unwrap();
        assert!(sent.starts_with(b"GET /up HTTP/1.1\r\n"));
    });
});
