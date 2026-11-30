//! An h2c server for h2spec: `cargo run --example h2spec_server -- 127.0.0.1:8080`, then
//! `h2spec -h 127.0.0.1 -p 8080`. Every request is answered with 200 and a short body.
use bytes::Bytes;
use ours_h2::{Config, Fields, Stream, server};
use std::future::poll_fn;
use tokio::net::TcpListener;

async fn respond(mut stream: Stream) {
    if stream
        .send_response(
            &Fields::new()
                .with(":status", "200")
                .with("content-type", "text/plain"),
            false,
        )
        .is_err()
    {
        return;
    }
    if poll_fn(|cx| stream.poll_ready_send(cx)).await.is_err() {
        return;
    }
    stream.start_send(Bytes::from_static(b"hello from ours-h2\n"));
    if poll_fn(|cx| stream.poll_finish(cx)).await.is_err() {
        return;
    }
    while let Ok(Some(_)) = poll_fn(|cx| stream.poll_chunk(cx, usize::MAX)).await {}
}

#[tokio::main]
async fn main() {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:8080".into());
    let listener = TcpListener::bind(&addr).await.unwrap();
    eprintln!("listening on {addr}");
    loop {
        let (io, _) = listener.accept().await.unwrap();
        tokio::spawn(async move {
            let mut connection = server::handshake(
                io,
                Config {
                    max_frame_size: ours_h2::frame::DEFAULT_MAX_FRAME_SIZE,
                    ..Config::default()
                },
            );
            while let Some(accepted) = connection.accept().await {
                match accepted {
                    Ok((_, stream)) => {
                        tokio::spawn(respond(stream));
                    }
                    Err(error) => eprintln!("{error}"),
                }
            }
        });
    }
}
