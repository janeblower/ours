//! A TLS ClientHello at the start of a stream. sing-box runs Go's TLS server over the data until
//! it has parsed the ClientHello, so this follows Go's record layer and `clientHelloMsg`
//! parsing for what decides between a hello, more data and garbage.

use std::borrow::Cow;
use std::collections::HashSet;

use crate::{Error, Reader, Sniffed, domain_of};

const RECORD_HANDSHAKE: u8 = 22;
const RECORD_ALERT: u8 = 21;
/// Go's `maxCiphertext`: the largest record it reads.
const MAX_RECORD: usize = 16384 + 2048;
/// Go's `maxHandshake`.
const MAX_HANDSHAKE: usize = 65536;

pub(crate) fn sniff(data: &[u8], sniffed: &mut Sniffed) -> Result<(), Error> {
    let message = handshake_message(data)?;
    let server_name = client_hello_server_name(&message)
        .ok_or_else(|| Error::invalid("tls: invalid ClientHello"))?;
    sniffed.protocol = Some("tls");
    sniffed.domain = domain_of(&server_name);
    Ok(())
}

/// The first handshake message, reassembled from as many records as it takes.
fn handshake_message(mut data: &[u8]) -> Result<Cow<'_, [u8]>, Error> {
    let mut message = Vec::new();
    loop {
        if data.len() < 5 {
            return Err(Error::NeedMoreData);
        }
        let (kind, version, length) = (
            data[0],
            u16::from_be_bytes([data[1], data[2]]),
            usize::from(u16::from_be_bytes([data[3], data[4]])),
        );
        if message.is_empty()
            && ((kind != RECORD_HANDSHAKE && kind != RECORD_ALERT) || version >= 0x1000)
        {
            return Err(Error::invalid(
                "tls: first record does not look like a TLS handshake",
            ));
        }
        if length > MAX_RECORD {
            return Err(Error::invalid("tls: oversized record received"));
        }
        if kind != RECORD_HANDSHAKE {
            return Err(Error::invalid("tls: unexpected record"));
        }
        let body = data.get(5..5 + length).ok_or(Error::NeedMoreData)?;
        data = &data[5 + length..];
        if message.is_empty()
            && let Some(size) = complete(body)?
        {
            return Ok(Cow::Borrowed(&body[..size]));
        }
        message.extend_from_slice(body);
        if let Some(size) = complete(&message)? {
            message.truncate(size);
            return Ok(Cow::Owned(message));
        }
    }
}

/// The length of the handshake message `message` starts with, once it holds all of it.
fn complete(message: &[u8]) -> Result<Option<usize>, Error> {
    if message.len() < 4 {
        return Ok(None);
    }
    let size = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
    if size > MAX_HANDSHAKE {
        return Err(Error::invalid("tls: handshake message too large"));
    }
    Ok((message.len() >= 4 + size).then_some(4 + size))
}

/// The server name of a ClientHello as Go's `clientHelloMsg.unmarshal` reads it: `None` for a
/// message it rejects, an empty name for a hello without one.
fn client_hello_server_name(message: &[u8]) -> Option<Cow<'_, str>> {
    let mut reader = Reader::new(message);
    if reader.u8()? != 1 {
        return None;
    }
    reader.u24()?;
    reader.u16()?;
    reader.bytes(32)?;
    let session_id = reader.u8_prefixed()?;
    if session_id.len() > 32 {
        return None;
    }
    let suites = reader.u16_prefixed()?;
    if suites.len() % 2 != 0 {
        return None;
    }
    reader.u8_prefixed()?;
    if reader.is_empty() {
        return Some(Cow::Borrowed(""));
    }
    let mut extensions = Reader::new(reader.u16_prefixed()?);
    if !reader.is_empty() {
        return None;
    }
    // Hellos carry a few dozen extensions; only a crafted one spills into the set.
    let (mut seen, mut count, mut more) = ([0u16; 64], 0, HashSet::new());
    let mut server_name = Cow::Borrowed("");
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let mut data = Reader::new(extensions.u16_prefixed()?);
        if seen[..count].contains(&kind) {
            return None;
        }
        if count < seen.len() {
            seen[count] = kind;
            count += 1;
        } else if !more.insert(kind) {
            return None;
        }
        if kind != 0 {
            continue;
        }
        let mut names = Reader::new(data.u16_prefixed()?);
        if names.is_empty() {
            return None;
        }
        while !names.is_empty() {
            let name_type = names.u8()?;
            let name = names.u16_prefixed()?;
            if name.is_empty() {
                return None;
            }
            if name_type != 0 {
                continue;
            }
            if !server_name.is_empty() {
                return None;
            }
            server_name = String::from_utf8_lossy(name);
            if server_name.ends_with('.') {
                return None;
            }
        }
        if !data.is_empty() {
            return None;
        }
    }
    Some(server_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ClientHello record with the given server name extension data, split into records of at
    /// most `record` bytes.
    fn hello(server_name: Option<&[u8]>, record: usize) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
        let mut extensions = Vec::new();
        if let Some(name) = server_name {
            let mut list = vec![0];
            list.extend_from_slice(&(name.len() as u16).to_be_bytes());
            list.extend_from_slice(name);
            let mut ext = (list.len() as u16).to_be_bytes().to_vec();
            ext.extend_from_slice(&list);
            extensions.extend_from_slice(&[0, 0]);
            extensions.extend_from_slice(&(ext.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&ext);
        }
        extensions.extend_from_slice(&[0, 43, 0, 3, 2, 3, 4]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut message = vec![1, 0];
        message.extend_from_slice(&(body.len() as u16).to_be_bytes());
        message.extend_from_slice(&body);
        message
            .chunks(record)
            .flat_map(|chunk| {
                let mut out = vec![22, 3, 1];
                out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                out.extend_from_slice(chunk);
                out
            })
            .collect()
    }

    fn run(data: &[u8]) -> Result<Sniffed, Error> {
        let mut sniffed = Sniffed::default();
        sniff(data, &mut sniffed).map(|()| sniffed)
    }

    #[test]
    fn the_server_name_of_a_client_hello() {
        let sniffed = run(&hello(Some(b"www.example.com"), 16384)).unwrap();
        assert_eq!(
            (sniffed.protocol, sniffed.domain.as_deref()),
            (Some("tls"), Some("www.example.com"))
        );
        let split = hello(Some(b"split.example.com"), 20);
        assert_eq!(
            run(&split).unwrap().domain.as_deref(),
            Some("split.example.com"),
            "spread over records"
        );
        assert_eq!(run(&split[..split.len() - 1]), Err(Error::NeedMoreData));
        assert_eq!(run(&split[..3]), Err(Error::NeedMoreData));
    }

    #[test]
    fn a_hello_without_a_domain_is_still_tls() {
        assert_eq!(
            run(&hello(None, 16384)).unwrap(),
            Sniffed {
                protocol: Some("tls"),
                ..Sniffed::default()
            }
        );
        assert_eq!(
            run(&hello(Some(b"192.0.2.1"), 16384)).unwrap().domain,
            None,
            "an address is no domain"
        );
    }

    #[test]
    fn a_repeated_extension_is_no_hello_however_many_come_first() {
        let with = |kinds: &[u16]| {
            let mut message = vec![1, 0, 0, 0, 3, 3];
            message.extend_from_slice(&[7; 32]);
            message.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
            message.extend_from_slice(&((kinds.len() * 4) as u16).to_be_bytes());
            for kind in kinds {
                message.extend_from_slice(&kind.to_be_bytes());
                message.extend_from_slice(&[0, 0]);
            }
            client_hello_server_name(&message).map(String::from)
        };
        let kinds: Vec<u16> = (1..=100).collect();
        assert_eq!(with(&kinds).as_deref(), Some(""));
        for repeated in [5, 70, 100] {
            let mut kinds = kinds.clone();
            kinds.push(repeated);
            assert_eq!(with(&kinds), None, "{repeated} twice");
        }
    }

    #[test]
    fn what_go_rejects_is_no_hello() {
        assert!(matches!(
            run(&hello(Some(b"trailing.dot."), 16384)),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(run(b"GET / HTTP/1.1\r\n"), Err(Error::Invalid(_))));
        let mut alert_first = hello(Some(b"a.example"), 16384);
        alert_first[0] = 23;
        assert!(matches!(run(&alert_first), Err(Error::Invalid(_))));
    }
}
