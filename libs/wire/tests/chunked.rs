use ours_wire::chunked::{Chunked, Next};

/// The data of `wire` read in pieces of `step` bytes, and what is left past the body's end.
fn decode(wire: &[u8], step: usize) -> Result<(Vec<u8>, usize), &'static str> {
    let (mut chunked, mut data, mut at) = (Chunked::default(), Vec::new(), 0);
    for piece in wire.chunks(step) {
        let mut piece = piece;
        loop {
            let used = match chunked.next() {
                Next::End => return Ok((data, wire.len() - at)),
                Next::Data(n) => {
                    let n = piece.len().min(usize::try_from(n).unwrap_or(usize::MAX));
                    data.extend_from_slice(&piece[..n]);
                    chunked.took(n as u64);
                    n
                }
                Next::Framing => chunked.feed(piece)?,
            };
            at += used;
            piece = &piece[used..];
            if piece.is_empty() {
                break;
            }
        }
    }
    match chunked.next() {
        Next::End => Ok((data, wire.len() - at)),
        _ => Err("unexpected EOF"),
    }
}

#[test]
fn bodies_are_read_whatever_the_reads_cut() {
    let long = format!("1;{}\r\nx\r\n0\r\n\r\n", "e".repeat(4092));
    for (case, wire, data, rest) in [
        ("empty", &b"0\r\n\r\n"[..], &b""[..], 0),
        (
            "chunks",
            b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
            b"hello world",
            0,
        ),
        (
            "hex",
            b"A\r\n0123456789\r\na\r\n0123456789\r\n0\r\n\r\n",
            b"01234567890123456789",
            0,
        ),
        (
            "extension",
            b"5;a=\"b;c\"\r\nhello\r\n0;z\r\n\r\n",
            b"hello",
            0,
        ),
        (
            "space at the end",
            b"5 \t\r\nhello\r\n0\r\n\r\n",
            b"hello",
            0,
        ),
        (
            "leading zeros",
            b"0000000000000005\r\nhello\r\n000\r\n\r\n",
            b"hello",
            0,
        ),
        ("trailers", b"1\r\nx\r\n0\r\nA: b\r\nC:\r\n\r\n", b"x", 0),
        ("next message", b"1\r\nx\r\n0\r\n\r\nGET /", b"x", 5),
        ("longest line", long.as_bytes(), b"x", 0),
    ] {
        for step in 1..=wire.len().min(64) {
            assert_eq!(
                decode(wire, step),
                Ok((data.to_vec(), rest)),
                "{case}, step {step}"
            );
        }
    }
}

#[test]
fn what_two_readers_could_frame_differently_is_refused() {
    let line = format!("1;{}\r\nx\r\n0\r\n\r\n", "e".repeat(4093));
    let trailers = format!("0\r\n{}\r\n", "A: b\r\n".repeat(683));
    let padded = format!("1;{}\r\nx\r\n", "e".repeat(2000)).repeat(9) + "0\r\n\r\n";
    for (case, wire, error) in [
        ("no size", &b"\r\n"[..], "invalid byte in chunk length"),
        (
            "only an extension",
            b";a\r\n",
            "invalid byte in chunk length",
        ),
        (
            "sign",
            b"+5\r\nhello\r\n0\r\n\r\n",
            "invalid byte in chunk length",
        ),
        (
            "prefix",
            b"0x5\r\nhello\r\n0\r\n\r\n",
            "invalid byte in chunk length",
        ),
        (
            "space before",
            b" 5\r\nhello\r\n0\r\n\r\n",
            "invalid byte in chunk length",
        ),
        (
            "space inside",
            b"5 ;a\r\nhello\r\n0\r\n\r\n",
            "invalid byte in chunk length",
        ),
        (
            "not UTF-8",
            b"5\xff\r\nhello\r\n0\r\n\r\n",
            "invalid byte in chunk length",
        ),
        (
            "17 digits",
            b"00000000000000005\r\n",
            "http chunk length too large",
        ),
        (
            "LF after a size",
            b"5\nhello\r\n0\r\n\r\n",
            "invalid byte in chunk length",
        ),
        (
            "LF in an extension",
            b"5;a\nhello\r\n0\r\n\r\n",
            "chunked line ends with bare LF",
        ),
        (
            "CR in a line",
            b"5;a\rb\r\nhello\r\n0\r\n\r\n",
            "invalid CR in chunked line",
        ),
        (
            "LF after data",
            b"5\r\nhello\n0\r\n\r\n",
            "malformed chunked encoding",
        ),
        (
            "CR alone after data",
            b"5\r\nhello\r0\r\n\r\n",
            "malformed chunked encoding",
        ),
        (
            "longer data",
            b"5\r\nhelloX\r\n0\r\n\r\n",
            "malformed chunked encoding",
        ),
        ("LF for the end", b"0\r\n\n", "malformed trailer"),
        ("LF in a trailer", b"0\r\nA: b\n\r\n", "malformed trailer"),
        (
            "trailer without a colon",
            b"0\r\nGET / HTTP/1.1\r\n\r\n",
            "malformed trailer",
        ),
        (
            "trailer without a name",
            b"0\r\n: b\r\n\r\n",
            "malformed trailer",
        ),
        ("long line", line.as_bytes(), "chunked line too long"),
        (
            "long trailers",
            trailers.as_bytes(),
            "chunked line too long",
        ),
        (
            "mostly extensions",
            padded.as_bytes(),
            "chunked encoding contains too much non-data",
        ),
        ("cut size", b"5", "unexpected EOF"),
        ("cut data", b"5\r\nhel", "unexpected EOF"),
        ("cut trailers", b"0\r\nA: b\r\n", "unexpected EOF"),
    ] {
        for step in 1..=wire.len().min(64) {
            assert_eq!(decode(wire, step), Err(error), "{case}, step {step}");
        }
    }
}
