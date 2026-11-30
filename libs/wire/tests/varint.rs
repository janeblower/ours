//! The varint vectors sing-mux and the QUIC helpers pinned before their codecs moved here.

#[allow(dead_code, reason = "only the text vectors are read here")]
#[path = "vectors/harness.rs"]
mod harness;

use ours_wire::varint::{leb128, quic};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A stream reader takes a byte at a time.
fn leb128_read(data: &[u8]) -> String {
    let mut reader = leb128::Reader::default();
    for (at, &byte) in data.iter().enumerate() {
        match reader.push(byte) {
            Ok(Some(value)) => return format!("{value} {}", at + 1),
            Ok(None) => {}
            Err(leb128::Overflow) => return "invalid too-long".into(),
        }
    }
    "incomplete".into()
}

#[test]
fn sing_mux() {
    harness::check_text("leb128-mux.txt", &|input| {
        if let Some(data) = input.strip_prefix("read ") {
            let data = harness::unhex_text(data);
            let whole = match leb128::get(&data) {
                Ok(Some((value, used))) => format!("{value} {used}"),
                Ok(None) => "incomplete".into(),
                Err(leb128::Overflow) => "invalid too-long".into(),
            };
            let answer = harness::with_cuts(&data, &leb128_read);
            assert!(
                answer.starts_with(&whole),
                "{input}: {whole} against {answer}"
            );
            answer
        } else if let Some(value) = input.strip_prefix("put ") {
            let mut out = Vec::new();
            leb128::put(&mut out, value.parse().unwrap());
            hex(&out)
        } else {
            panic!("neither read nor put: `{input}`")
        }
    });
}

#[test]
fn quic() {
    harness::check_text("quic-varint.txt", &|input| {
        if let Some(data) = input
            .strip_prefix("get ")
            .or_else(|| input.strip_prefix("read "))
        {
            harness::with_cuts(&harness::unhex_text(data), &|data| match quic::get(data) {
                Some((value, used)) => {
                    assert_eq!(used, quic::len(data[0]));
                    format!("{value} {used}")
                }
                None => "incomplete".into(),
            })
        } else if let Some(value) = input.strip_prefix("put ") {
            let mut out = Vec::new();
            quic::put(&mut out, value.parse().unwrap());
            hex(&out)
        } else {
            panic!("neither get, read nor put: `{input}`")
        }
    });
}
