//! QUIC's variable-length integers (RFC 9000 §16).

use std::io;

use ours_wire::varint::quic;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Reads a varint off `reader`, a byte at a time past the first, which tells the length.
pub async fn read<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<u64> {
    let first = reader.read_u8().await?;
    let mut value = u64::from(first & 0x3f);
    for _ in 1..quic::len(first) {
        value = (value << 8) | u64::from(reader.read_u8().await?);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    mod vectors {
        use super::*;

        #[allow(dead_code, reason = "only the text vectors are read here")]
        mod harness {
            include!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../wire/tests/vectors/harness.rs"
            ));
        }

        fn read_slice(data: &[u8]) -> String {
            let mut rest = data;
            let result = {
                let future = std::pin::pin!(read(&mut rest));
                let mut context = std::task::Context::from_waker(std::task::Waker::noop());
                let std::task::Poll::Ready(result) = future.poll(&mut context) else {
                    panic!("a slice is always ready");
                };
                result
            };
            match result {
                Ok(value) => format!("{value} {}", data.len() - rest.len()),
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{error}");
                    "incomplete".into()
                }
            }
        }

        #[test]
        fn varints_are_pinned() {
            harness::check_text("quic-varint.txt", &|input| {
                if let Some(hex) = input.strip_prefix("get ") {
                    harness::with_cuts(&harness::unhex_text(hex), &|data| match quic::get(data) {
                        Some((value, used)) => format!("{value} {used}"),
                        None => "incomplete".into(),
                    })
                } else if let Some(hex) = input.strip_prefix("read ") {
                    harness::with_cuts(&harness::unhex_text(hex), &read_slice)
                } else if let Some(value) = input.strip_prefix("put ") {
                    let mut out = Vec::new();
                    quic::put(&mut out, value.parse().unwrap());
                    out.iter().map(|byte| format!("{byte:02x}")).collect()
                } else {
                    panic!("neither get, read nor put: `{input}`")
                }
            });
        }
    }
}
