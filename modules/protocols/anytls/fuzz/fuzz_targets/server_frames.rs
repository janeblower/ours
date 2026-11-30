//! Feeds a server session the frames a client sends after it authenticated, then a stream
//! that ends: the session closes, no stream opens before the client's settings, a stream
//! carries no more than its peer sent, and the server answers each frame with no more than a
//! frame or two of well-formed output, the alert for a refused stream last.

#![no_main]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use arbitrary::Arbitrary;
use arc_swap::ArcSwap;
use libfuzzer_sys::fuzz_target;
use ours_mod_anytls::padding::Padding;
use ours_mod_anytls::session::{Session, Stream};
use ours_wire::anytls::{
    self, ALERT, FIN, HEADER, HEART_RESPONSE, PSH, SERVER_SETTINGS, SETTINGS, SYN,
    UPDATE_PADDING_SCHEME, WASTE,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Arbitrary, Debug)]
struct Frame {
    command: u8,
    stream: u8,
    payload: Vec<u8>,
}

#[derive(Arbitrary, Debug)]
struct Input {
    frames: Vec<Frame>,
    tail: Vec<u8>,
}

thread_local! {
    static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
}

/// Frames as the session reads them: only these commands have a payload to read.
fn reads_payload(command: u8) -> bool {
    matches!(command, 0 | 2 | 4 | 5 | 6 | 7 | 10)
}

struct Seen {
    frames: usize,
    syns: usize,
    syn_before_settings: bool,
    pushed: usize,
}

fn survey(bytes: &[u8]) -> Seen {
    let mut seen = Seen {
        frames: 0,
        syns: 0,
        syn_before_settings: false,
        pushed: 0,
    };
    let mut settled = false;
    let mut at = 0;
    while let Some(header) = bytes.get(at..at + HEADER) {
        let header = anytls::decode(header.try_into().unwrap());
        at += HEADER;
        seen.frames += 1;
        let payload = if reads_payload(header.command) {
            usize::from(header.length).min(bytes.len() - at)
        } else {
            0
        };
        match header.command {
            SYN => {
                seen.syn_before_settings |= seen.syns == 0 && !settled;
                seen.syns += 1;
            }
            SETTINGS if payload > 0 => settled = true,
            PSH => seen.pushed += payload,
            _ => {}
        }
        at += payload;
    }
    seen
}

fuzz_target!(|input: Input| {
    let mut bytes = Vec::new();
    for frame in &input.frames {
        let command = frame.command % 11;
        let payload = if reads_payload(command) {
            &frame.payload[..]
        } else {
            &[]
        };
        anytls::put(&mut bytes, command, u32::from(frame.stream % 4), payload);
    }
    bytes.extend_from_slice(&input.tail);
    let seen = survey(&bytes);
    RUNTIME.with(|runtime| {
        runtime.block_on(async {
            let (near, far) = tokio::io::duplex(1 << 20);
            let (mut far_read, mut far_write) = tokio::io::split(far);
            let streams: Arc<Mutex<Vec<Stream>>> = Arc::default();
            let accepted = Arc::clone(&streams);
            let session = Session::server(
                Box::new(near),
                Arc::new(ArcSwap::from_pointee(Padding::default_scheme())),
                move |stream| accepted.lock().unwrap().push(stream),
            );
            let output = tokio::spawn(async move {
                let mut output = Vec::new();
                far_read.read_to_end(&mut output).await.unwrap();
                output
            });
            far_write.write_all(&bytes).await.unwrap();
            far_write.shutdown().await.unwrap();
            let output = tokio::time::timeout(Duration::from_secs(60), output)
                .await
                .expect("the session never closed")
                .unwrap();
            assert!(session.is_closed());

            let streams = std::mem::take(&mut *streams.lock().unwrap());
            assert!(streams.len() <= seen.syns);
            if seen.syn_before_settings {
                assert!(streams.is_empty(), "a stream opened before the settings");
            }
            let mut received = 0;
            for mut stream in streams {
                let mut data = Vec::new();
                let _ =
                    tokio::time::timeout(Duration::from_secs(60), stream.read_to_end(&mut data))
                        .await
                        .expect("a stream of a closed session never ended");
                received += data.len();
            }
            assert!(received <= seen.pushed);

            let mut at = 0;
            let (mut frames, mut updates, mut alerts) = (0, 0, 0);
            let mut last = None;
            while at < output.len() {
                let header = output
                    .get(at..at + HEADER)
                    .expect("output cut inside a header");
                let header = anytls::decode(header.try_into().unwrap());
                at += HEADER + usize::from(header.length);
                assert!(at <= output.len(), "output cut inside a frame");
                assert_ne!(header.command, WASTE, "a server does not pad");
                assert!(
                    matches!(
                        header.command,
                        ALERT | UPDATE_PADDING_SCHEME | SERVER_SETTINGS | HEART_RESPONSE | FIN
                    ),
                    "unexpected command {}",
                    header.command
                );
                updates += usize::from(header.command == UPDATE_PADDING_SCHEME);
                alerts += usize::from(header.command == ALERT);
                frames += 1;
                last = Some(header.command);
            }
            assert!(updates <= bytes.len() / HEADER);
            assert!(alerts <= 1);
            assert!(frames <= 2 * seen.frames + 2);
            if alerts == 1 {
                assert_eq!(last, Some(ALERT));
            }
        });
    });
});
