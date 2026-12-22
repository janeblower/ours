//! What a TLS inbound answers a stranger: whatever the stranger sends, over HTTP/1 or HTTP/2, the
//! answer ends, and it is HTTP/1 answers or HTTP/2 frames from the first byte.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_api::Stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fuzz_target!(|data: &[u8]| {
    let [mode, split, data @ ..] = data else {
        return;
    };
    let h2 = mode & 1 != 0;
    let (read, sent) = data.split_at(usize::from(*split).min(data.len()));
    let (read, sent) = (read.to_vec(), sent.to_vec());
    // Paused time runs the listener's deadlines out at once when nothing else can go on.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    let answer = runtime.block_on(async move {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let clock = ours_clock::Clock::default();
        let alpn = if h2 { "h2" } else { "" };
        let serving = tokio::spawn(async move {
            ours_proto::decoy::answer(Stream::Boxed(Box::new(server)), read, alpn, &clock).await;
        });
        let (mut reader, mut writer) = tokio::io::split(&mut client);
        let writing = async {
            let _ = writer.write_all(&sent).await;
            let _ = writer.shutdown().await;
        };
        let mut answer = Vec::new();
        let (_, read) = tokio::join!(writing, reader.read_to_end(&mut answer));
        read.expect("the answer ends");
        serving.await.unwrap();
        answer
    });
    if answer.is_empty() {
        return;
    }
    if h2 {
        // A server's preface: a SETTINGS frame.
        assert!(
            answer.len() >= 9 && answer[3] == 4,
            "{:02x?}",
            &answer[..answer.len().min(16)]
        );
    } else {
        assert!(
            answer.starts_with(b"HTTP/1.1 ") || answer.starts_with(b"HTTP/1.0 "),
            "{:?}",
            String::from_utf8_lossy(&answer[..answer.len().min(64)])
        );
    }
});
