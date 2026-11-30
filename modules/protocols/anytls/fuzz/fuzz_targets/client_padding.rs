//! A client session writes a stream under any padding scheme, the server's included: every
//! frame on the wire covers what follows it (a record a frame length cannot hold must not put
//! the stream out of step), only the frames of the stream and its padding appear, and the
//! stream's bytes come out in the order they went in, whole.

#![no_main]

use std::sync::Arc;
use std::time::Duration;

use arbitrary::Arbitrary;
use arc_swap::ArcSwap;
use libfuzzer_sys::fuzz_target;
use ours_mod_anytls::padding::Padding;
use ours_mod_anytls::session::{Hooks, Session};
use ours_wire::anytls::{self, HEADER, PSH, SETTINGS, SYN, WASTE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Arbitrary, Debug)]
enum Range {
    Check,
    Between(i32, i32),
}

#[derive(Arbitrary, Debug)]
struct Input {
    stop: i8,
    packets: Vec<(u8, Vec<Range>)>,
    first: Vec<u8>,
    writes: Vec<Vec<u8>>,
}

thread_local! {
    static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
}

fn scheme(input: &Input) -> String {
    let mut text = format!("stop={}\n", input.stop);
    for (packet, ranges) in input.packets.iter().take(16) {
        let ranges: Vec<_> = ranges
            .iter()
            .take(16)
            .map(|range| match range {
                Range::Check => "c".to_string(),
                Range::Between(low, high) => format!("{low}-{high}"),
            })
            .collect();
        text.push_str(&format!("{}={}\n", packet % 12, ranges.join(",")));
    }
    text
}

fuzz_target!(|input: Input| {
    if input.writes.len() > 16 || input.first.len() > 4096 {
        return;
    }
    let text = scheme(&input);
    let Some(padding) = Padding::new(text.as_bytes()) else {
        return;
    };
    let mut expected = input.first.clone();
    let mut pushes = 1;
    for write in &input.writes {
        expected.extend_from_slice(write);
        pushes += usize::from(!write.is_empty());
    }

    RUNTIME.with(|runtime| {
        runtime.block_on(async {
            let (near, mut far) = tokio::io::duplex(1 << 16);
            let session = Session::client(
                Box::new(near),
                Arc::new(ArcSwap::from_pointee(padding)),
                Hooks::default(),
            );
            let mut stream = session.open(&input.first, "fuzz").unwrap();
            let writes = input.writes.clone();
            let writer = tokio::spawn(async move {
                for write in writes {
                    stream.write_all(&write).await.unwrap();
                }
                stream
            });

            let mut wire = Vec::new();
            let (mut at, mut seen, mut pushed, mut data) = (0, 0, 0, Vec::new());
            let mut chunk = [0; 4096];
            let done = async {
                loop {
                    let n = far.read(&mut chunk).await.unwrap();
                    assert!(n > 0, "the session ended before its stream was written");
                    wire.extend_from_slice(&chunk[..n]);
                    while let Some(header) = wire.get(at..at + HEADER) {
                        let header = anytls::decode(header.try_into().unwrap());
                        let end = at + HEADER + usize::from(header.length);
                        if end > wire.len() {
                            break;
                        }
                        assert!(
                            match header.command {
                                SETTINGS | WASTE => header.stream == 0,
                                SYN | PSH => header.stream == 1,
                                _ => false,
                            },
                            "stray frame {header:?}"
                        );
                        if header.command == PSH {
                            pushed += 1;
                            data.extend_from_slice(&wire[at + HEADER..end]);
                        }
                        seen += 1;
                        at = end;
                    }
                    if pushed >= pushes && data.len() >= expected.len() {
                        return;
                    }
                }
            };
            tokio::time::timeout(Duration::from_secs(60), done)
                .await
                .expect("the stream was never written out");
            assert_eq!(data, expected);
            assert!(seen >= 2 + pushes);
            let _stream = writer.await.unwrap();
            session.close();
        });
    });
});
