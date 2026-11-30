//! The ClientHello parser sing-box fingerprints QUIC clients with (`common/ja3`): looser than a
//! TLS stack in some places, stricter in others, so it is kept as it is.

/// GREASE values all have this pattern in both bytes.
pub(crate) const GREASE_MASK: u16 = 0x0f0f;

#[derive(Debug, Default)]
pub(crate) struct ClientHello {
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub elliptic_curves: Vec<u16>,
    pub versions: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub server_name: String,
}

/// Why the record does not hold a whole ClientHello; any of these may only mean more is to come.
#[derive(Debug)]
pub(crate) struct ParseError;

fn supported(version: u16) -> bool {
    version & 0xfffc == 0x0300 || version == 0x0304
}

/// Parses a handshake record holding a ClientHello.
pub(crate) fn parse(segment: &[u8]) -> Result<ClientHello, ParseError> {
    if segment.len() < 5
        || segment[0] != 22
        || !supported(u16::from_be_bytes([segment[1], segment[2]]))
    {
        return Err(ParseError);
    }
    let length = usize::from(u16::from_be_bytes([segment[3], segment[4]]));
    let handshake = segment.get(5..5 + length).ok_or(ParseError)?;
    parse_handshake(handshake)
}

fn parse_handshake(hs: &[u8]) -> Result<ClientHello, ParseError> {
    if hs.len() < 6 + 32 + 1 || hs[0] != 1 {
        return Err(ParseError);
    }
    let length = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
    if hs.len() - 4 != length || !supported(u16::from_be_bytes([hs[4], hs[5]])) {
        return Err(ParseError);
    }
    let session_id = usize::from(hs[38]);
    let cs = hs.get(39 + session_id..).ok_or(ParseError)?;
    if cs.len() < 2 {
        return Err(ParseError);
    }
    let cs_len = usize::from(u16::from_be_bytes([cs[0], cs[1]]));
    if cs.len() < 2 + cs_len + 1 {
        return Err(ParseError);
    }
    let mut hello = ClientHello {
        cipher_suites: cs[2..2 + cs_len / 2 * 2]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect(),
        ..ClientHello::default()
    };
    let compression = usize::from(cs[2 + cs_len]);
    let exs = cs.get(2 + cs_len + 1 + compression..).ok_or(ParseError)?;
    parse_extensions(exs, &mut hello)?;
    Ok(hello)
}

fn u16_list(data: &[u8], count: usize) -> Vec<u16> {
    data[..count * 2]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect()
}

fn parse_extensions(exs: &[u8], hello: &mut ClientHello) -> Result<(), ParseError> {
    if exs.is_empty() {
        return Ok(());
    }
    if exs.len() < 2 {
        return Err(ParseError);
    }
    let total = usize::from(u16::from_be_bytes([exs[0], exs[1]]));
    let mut exs = &exs[2..];
    if exs.len() < total {
        return Err(ParseError);
    }
    // Like sing-box, everything after the header is walked, not just `total` bytes of it.
    while !exs.is_empty() {
        if exs.len() < 4 {
            return Err(ParseError);
        }
        let kind = u16::from_be_bytes([exs[0], exs[1]]);
        let len = usize::from(u16::from_be_bytes([exs[2], exs[3]]));
        hello.extensions.push(kind);
        let mut ex = exs.get(4..4 + len).ok_or(ParseError)?;
        match kind {
            0 => {
                if ex.len() < 5 {
                    return Err(ParseError);
                }
                let (name_type, name_len) =
                    (ex[2], usize::from(u16::from_be_bytes([ex[3], ex[4]])));
                ex = &ex[5..];
                if ex.len() != name_len || name_type != 0 {
                    return Err(ParseError);
                }
                hello.server_name = String::from_utf8_lossy(ex).into_owned();
            }
            10 => {
                if ex.len() < 2 {
                    return Err(ParseError);
                }
                let len = usize::from(u16::from_be_bytes([ex[0], ex[1]]));
                if ex.len() - 2 != len {
                    return Err(ParseError);
                }
                hello.elliptic_curves = u16_list(&ex[2..], len / 2);
            }
            11 => {
                let (&len, rest) = ex.split_first().ok_or(ParseError)?;
                if rest.len() != usize::from(len) {
                    return Err(ParseError);
                }
            }
            43 => {
                let (&len, rest) = ex.split_first().ok_or(ParseError)?;
                if rest.len() < usize::from(len) {
                    return Err(ParseError);
                }
                hello.versions.extend(u16_list(rest, usize::from(len) / 2));
            }
            13 => {
                if ex.len() < 2 {
                    return Err(ParseError);
                }
                let len = usize::from(u16::from_be_bytes([ex[0], ex[1]]));
                if ex.len() - 2 < len {
                    return Err(ParseError);
                }
                hello
                    .signature_algorithms
                    .extend(u16_list(&ex[2..], len / 2));
            }
            _ => {}
        }
        exs = &exs[4 + len..];
    }
    Ok(())
}
