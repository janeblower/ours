//! A client and a server of the same options, over an in-memory stream: when the client's
//! handshake goes out, the server accepts it, and the bytes written first (early data in the
//! path, in a header or after the 101) and later arrive whole and in order.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_api::{Destination, Stream};
use ours_mod_transport_ws::options::{Config, Options};
use ours_mod_transport_ws::{Client, Server};
use ours_transport_api::{ClientTransport, Request, ServerTransport, Setup};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

#[derive(Arbitrary, Debug)]
struct Input {
    path: String,
    max_early_data: u8,
    header: bool,
    early: Vec<u8>,
    later: Vec<u8>,
}

fuzz_target!(|input: Input| {
    let config = Config {
        path: input.path,
        max_early_data: u32::from(input.max_early_data),
        early_data_header_name: if input.header {
            "X-Early".into()
        } else {
            String::new()
        },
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
                let mut stream = server
                    .accept(Stream::Boxed(Box::new(far)), "127.0.0.1:1".parse().unwrap())
                    .await?
                    .stream;
                let mut got = Vec::new();
                stream
                    .read_to_end(&mut got)
                    .await
                    .expect("a clean close reads as end of stream");
                Ok::<_, std::io::Error>(got)
            };
            let dialing = async {
                let mut connection = client
                    .connect(Stream::Boxed(Box::new(near)), request)
                    .await?;
                connection.stream.write_all(&input.later).await.unwrap();
                connection.stream.shutdown().await.unwrap();
                Ok::<_, std::io::Error>(connection)
            };
            let (got, connected) = tokio::join!(serving, dialing);
            // A target over the client's limit is refused before anything is sent.
            if let Err(error) = &connected
                && error.kind() == std::io::ErrorKind::InvalidInput
            {
                return;
            }
            let got = got.expect("the server refused what the client sent");
            if connected.is_ok() {
                let mut want = input.early.clone();
                want.extend_from_slice(&input.later);
                assert_eq!(got, want);
            }
        })
        .await
        .expect("pair hung");
    });
});
