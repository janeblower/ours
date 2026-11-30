//! A client and a server of the same options, over an in-memory stream: when the client's
//! request goes out, the server accepts it, and the early bytes and later ones arrive whole.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_api::{Destination, Stream};
use ours_mod_transport_httpupgrade::{Client, Config, Options, Server};
use ours_transport_api::{ClientTransport, Request, ServerTransport, Setup};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

#[derive(Arbitrary, Debug)]
struct Input {
    host: String,
    path: String,
    early: Vec<u8>,
    later: Vec<u8>,
}

fuzz_target!(|input: Input| {
    let config = Config {
        host: input.host,
        path: input.path,
        ..Config::default()
    };
    let Ok(options) = Options::new(&config) else {
        return;
    };
    let client = Client::new(options.clone(), Setup::default());
    let server = Server::new(options, Setup::default());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let (near, far) = duplex(1 << 20);
            let request = Request::new(Destination::Socket("127.0.0.1:9".parse().unwrap()))
                .with_early(input.early.clone());
            let serving = async {
                let connection = server
                    .accept(Stream::Boxed(Box::new(far)), "127.0.0.1:1".parse().unwrap())
                    .await;
                let mut stream = connection
                    .unwrap_or_else(|error| {
                        panic!("the server refused what the client sent: {error} for {config:?}")
                    })
                    .stream;
                let mut got = Vec::new();
                stream.read_to_end(&mut got).await.unwrap();
                got
            };
            let dialing = async {
                let Ok(mut connection) =
                    client.connect(Stream::Boxed(Box::new(near)), request).await
                else {
                    return false;
                };
                connection.stream.write_all(&input.later).await.unwrap();
                connection.stream.shutdown().await.unwrap();
                true
            };
            let (got, connected) = tokio::join!(serving, dialing);
            if connected {
                let mut want = input.early.clone();
                want.extend_from_slice(&input.later);
                assert_eq!(got, want);
            }
        })
        .await
        .expect("pair hung");
    });
});
