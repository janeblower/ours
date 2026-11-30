//! Reads well-formed frames: messages in any number of fragments, text messages, and pings and
//! pongs between fragments. Exactly the binary payloads come out, in order, however the reader's
//! buffer is sized.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_api::Stream;
use ours_mod_transport_ws::{Conn, Side};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

#[derive(Arbitrary, Debug)]
struct Frame {
    wide: u8,
    mask: [u8; 4],
    payload: Vec<u8>,
}

#[derive(Arbitrary, Debug)]
struct Message {
    text: bool,
    parts: Vec<Frame>,
    between: Vec<Option<(bool, Frame)>>,
}

#[derive(Arbitrary, Debug)]
struct Input {
    server: bool,
    small: u8,
    close: Option<(u16, Vec<u8>)>,
    messages: Vec<Message>,
}

fn frame(out: &mut Vec<u8>, side_masks: bool, fin: bool, opcode: u8, f: &Frame, control: bool) {
    let payload = if control {
        &f.payload[..f.payload.len().min(125)]
    } else {
        &f.payload[..]
    };
    let len = payload.len();
    out.push(if fin { 0x80 } else { 0 } | opcode);
    let mask = if side_masks { 0x80 } else { 0 };
    match if control { 0 } else { f.wide % 3 } {
        1 if len <= 0xffff => {
            out.push(mask | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        2 => {
            out.push(mask | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        _ if len < 126 => out.push(mask | len as u8),
        _ if len <= 0xffff => {
            out.push(mask | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        _ => {
            out.push(mask | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    if side_masks {
        out.extend_from_slice(&f.mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ f.mask[i % 4]));
    } else {
        out.extend_from_slice(payload);
    }
}

async fn read_all(side: Side, wire: &[u8], size: usize) -> Vec<u8> {
    let (near, mut far) = duplex(1 << 20);
    far.write_all(wire).await.unwrap();
    far.shutdown().await.unwrap();
    let mut conn = Conn::new(Stream::Boxed(Box::new(near)), Vec::new(), side);
    let mut out = Vec::new();
    let mut buf = vec![0u8; size];
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(5), conn.read(&mut buf)).await {
            Err(_) => panic!("read hung"),
            Ok(Ok(0)) | Ok(Err(_)) => return out,
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
        }
    }
}

fuzz_target!(|input: Input| {
    let side = if input.server {
        Side::Server
    } else {
        Side::Client
    };
    let masks = input.server;
    let mut wire = Vec::new();
    let mut expected = Vec::new();
    for message in &input.messages {
        let last = message.parts.len().saturating_sub(1);
        for (i, part) in message.parts.iter().enumerate() {
            let opcode = match (i, message.text) {
                (0, true) => 1,
                (0, false) => 2,
                _ => 0,
            };
            frame(&mut wire, masks, i == last, opcode, part, false);
            if !message.text {
                expected.extend_from_slice(&part.payload);
            }
            if i != last
                && let Some(Some((ping, control))) = message.between.get(i)
            {
                frame(
                    &mut wire,
                    masks,
                    true,
                    if *ping { 9 } else { 10 },
                    control,
                    true,
                );
            }
        }
        if message.parts.is_empty() {
            frame(
                &mut wire,
                masks,
                true,
                if message.text { 1 } else { 2 },
                &Frame {
                    wide: 0,
                    mask: [0; 4],
                    payload: Vec::new(),
                },
                false,
            );
        }
    }
    if let Some((code, reason)) = &input.close {
        let mut payload = code.to_be_bytes().to_vec();
        payload.extend_from_slice(&reason[..reason.len().min(100)]);
        frame(
            &mut wire,
            masks,
            true,
            8,
            &Frame {
                wide: 0,
                mask: [1, 2, 3, 4],
                payload,
            },
            true,
        );
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for size in [4096, 1 + usize::from(input.small % 13)] {
        let got = runtime.block_on(read_all(side, &wire, size));
        assert_eq!(got, expected, "read size {size}");
    }
});
