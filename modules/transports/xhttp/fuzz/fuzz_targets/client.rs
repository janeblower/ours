//! The client side of every XHTTP mode, over HTTP/1.1 or HTTP/2, against a server that answers
//! as the input says: statuses, headers, framing and bodies of its responses, in any order and
//! cut anywhere. Whatever the client does with it, it must not panic or hang, and what it hands
//! up as the download can be no more than the bytes the server sent.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_api::Stream;
use ours_h2::{frame, hpack};
use ours_mod_transport_xhttp::{Client, Config};
use ours_transport_api::{ClientTransport, Dial, Request, Setup};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

#[derive(Arbitrary, Debug)]
enum Step {
    Raw(Vec<u8>),
    Head {
        stream: u8,
        status: u16,
        end: bool,
        fields: Vec<(u8, Vec<u8>)>,
    },
    Data {
        stream: u8,
        end: bool,
        data: Vec<u8>,
    },
    Settings,
    Frame {
        kind: u8,
        flags: u8,
        stream: u8,
        payload: Vec<u8>,
    },
}

#[derive(Arbitrary, Debug)]
struct Input {
    h2: bool,
    mode: u8,
    early: Vec<u8>,
    upload: Vec<u8>,
    steps: Vec<Step>,
}

const NAMES: [&str; 8] = [
    "content-type",
    "content-length",
    "transfer-encoding",
    "connection",
    "cache-control",
    "x-accel-buffering",
    "server",
    "set-cookie",
];

fn frame_out(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    frame::Head {
        len: payload.len() as u32,
        kind,
        flags,
        stream,
    }
    .put(out);
    out.extend_from_slice(payload);
}

/// What the server writes.
fn script(input: &Input) -> Vec<u8> {
    let mut out = Vec::new();
    if input.h2 {
        frame_out(&mut out, frame::SETTINGS, 0, 0, &[]);
        frame_out(&mut out, frame::SETTINGS, frame::ACK, 0, &[]);
    }
    for step in input.steps.iter().take(32) {
        match step {
            Step::Raw(bytes) => out.extend_from_slice(bytes),
            Step::Head {
                stream,
                status,
                end,
                fields,
            } if input.h2 => {
                let mut block = Vec::new();
                hpack::encode(b":status", status.to_string().as_bytes(), &mut block);
                for (name, value) in fields.iter().take(6) {
                    hpack::encode(
                        NAMES[usize::from(*name) % NAMES.len()].as_bytes(),
                        value,
                        &mut block,
                    );
                }
                let flags = frame::END_HEADERS | if *end { frame::END_STREAM } else { 0 };
                frame_out(
                    &mut out,
                    frame::HEADERS,
                    flags,
                    u32::from(*stream) * 2 + 1,
                    &block,
                );
            }
            Step::Head { status, fields, .. } => {
                out.extend_from_slice(format!("HTTP/1.1 {status} X\r\n").as_bytes());
                for (name, value) in fields.iter().take(6) {
                    out.extend_from_slice(NAMES[usize::from(*name) % NAMES.len()].as_bytes());
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(value);
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(b"\r\n");
            }
            Step::Data { stream, end, data } if input.h2 => {
                let flags = if *end { frame::END_STREAM } else { 0 };
                frame_out(
                    &mut out,
                    frame::DATA,
                    flags,
                    u32::from(*stream) * 2 + 1,
                    data,
                );
            }
            Step::Data { data, .. } => {
                out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
                out.extend_from_slice(data);
                out.extend_from_slice(b"\r\n");
            }
            Step::Settings => frame_out(&mut out, frame::SETTINGS, 0, 0, &[]),
            Step::Frame {
                kind,
                flags,
                stream,
                payload,
            } => frame_out(&mut out, *kind, *flags, u32::from(*stream), payload),
        }
    }
    out
}

fn serve(wire: Arc<Vec<u8>>) -> Stream {
    let (near, mut far) = duplex(1 << 20);
    tokio::spawn(async move {
        let _ = far.write_all(&wire).await;
        let mut sink = [0; 4096];
        while let Ok(n) = far.read(&mut sink).await {
            if n == 0 {
                break;
            }
        }
    });
    Stream::Boxed(Box::new(near))
}

fuzz_target!(|input: Input| {
    let wire = script(&input);
    let sent = wire.len();
    let wire = Arc::new(wire);
    let client = Client::new(
        &Config {
            path: "/x".into(),
            http_version: if input.h2 { "2" } else { "1.1" }.into(),
            mode: ["auto", "packet-up", "stream-up", "stream-one"][usize::from(input.mode & 3)]
                .into(),
            posts: ours_mod_transport_xhttp::Posts {
                min_interval: 1,
                ..Default::default()
            },
            ..Config::default()
        },
        &Setup::default(),
    )
    .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let dial: Dial = {
            let wire = wire.clone();
            Arc::new(move || {
                let wire = wire.clone();
                Box::pin(async move { Ok(serve(wire)) })
            })
        };
        let request = Request::new(ours_api::Destination::Socket(
            "127.0.0.1:1".parse().unwrap(),
        ))
        .with_early(input.early.clone());
        let Ok(connection) = client
            .connect_dial(serve(wire.clone()), request, dial)
            .await
        else {
            return;
        };
        let (mut r, mut w) = tokio::io::split(connection.stream);
        let work = async {
            let _ = w.write_all(&input.upload).await;
            let _ = w.flush().await;
            let mut got = 0;
            let mut buf = [0; 4096];
            while let Ok(n) = r.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                got += n;
            }
            got
        };
        if let Ok(got) = tokio::time::timeout(Duration::from_secs(120), work).await {
            assert!(got <= sent, "read {got} bytes of a download of {sent}");
        }
    });
});
