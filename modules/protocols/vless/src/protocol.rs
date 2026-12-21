//! The VLESS request and response (`vless/protocol.go` in sing-vmess), and addresses as VMess
//! writes them: the port first, then the address.

use std::io;

use ours_api::Destination;
use ours_wire::addr::{Error, Variant};

pub const VERSION: u8 = 0;
pub const FLOW_VISION: &str = "xtls-rprx-vision";

pub const COMMAND_TCP: u8 = 1;
pub const COMMAND_UDP: u8 = 2;
pub const COMMAND_MUX: u8 = 3;

/// The protobuf tags of the flow and the seed among the addons.
const ADDONS_FLOW: u8 = (1 << 3) | 2;
const ADDONS_SEED: u8 = (2 << 3) | 2;

/// gofrs `uuid.FromString`, else a version 5 UUID of the text in the nil namespace, as sing-vmess
/// takes a user's `uuid`.
pub fn parse_uuid(text: &str) -> [u8; 16] {
    ours_wire::uuid::parse(text).unwrap_or_else(|| {
        let digest = ring::digest::digest(
            &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
            &[&[0u8; 16][..], text.as_bytes()].concat(),
        );
        let mut uuid: [u8; 16] = digest.as_ref()[..16].try_into().expect("16 bytes");
        uuid[6] = uuid[6] & 0x0f | 0x50;
        uuid[8] = uuid[8] & 0x3f | 0x80;
        uuid
    })
}

/// `parse_uuid` of a configured `uuid`, with a warning when the text is not a UUID: a mistyped one
/// is not an error, only a different user, and the server refuses it without saying why.
pub fn configured_uuid(text: &str, what: &str) -> [u8; 16] {
    if ours_wire::uuid::parse(text).is_none() {
        tracing::warn!(
            "{what}: uuid `{text}` is not a UUID; it is taken as the name-based UUID {}",
            ours_wire::uuid::format(&parse_uuid(text))
        );
    }
    parse_uuid(text)
}

/// What an address that cannot be one is to VLESS.
pub fn address_error(error: Error) -> String {
    match error {
        Error::UnknownType(family) => format!("unknown address family: {family}"),
        error => error.to_string(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub uuid: [u8; 16],
    pub command: u8,
    /// None for a mux command, which carries its destinations in its frames.
    pub destination: Option<Destination>,
    pub flow: String,
}

pub fn write_request(request: &Request, out: &mut Vec<u8>) -> io::Result<()> {
    out.push(VERSION);
    out.extend_from_slice(&request.uuid);
    if request.flow.is_empty() {
        out.push(0);
    } else {
        // A flow name is far shorter than 128 bytes, so its length is a one-byte varint.
        out.push(2 + request.flow.len() as u8);
        out.push(ADDONS_FLOW);
        out.push(request.flow.len() as u8);
        out.extend_from_slice(request.flow.as_bytes());
    }
    out.push(request.command);
    if let Some(destination) = &request.destination {
        destination.write(Variant::VMESS, out)?;
    }
    Ok(())
}

/// A request at the start of `data`, and how many bytes it took; `Ok(None)` if `data` ends
/// before it does.
pub fn read_request(data: &[u8]) -> Result<Option<(Request, usize)>, String> {
    let Some(&version) = data.first() else {
        return Ok(None);
    };
    if version != VERSION {
        return Err(format!("unknown version: {version}"));
    }
    if data.len() < 18 {
        return Ok(None);
    }
    let uuid: [u8; 16] = data[1..17].try_into().expect("16 bytes");
    let addons_len = usize::from(data[17]);
    let Some(addons) = data.get(18..18 + addons_len) else {
        return Ok(None);
    };
    let flow = read_addons(addons)?;
    let mut at = 18 + addons_len;
    let Some(&command) = data.get(at) else {
        return Ok(None);
    };
    at += 1;
    let destination = if command == COMMAND_MUX {
        None
    } else {
        let Some((destination, len)) =
            Destination::read(Variant::VMESS, &data[at..]).map_err(address_error)?
        else {
            return Ok(None);
        };
        at += len;
        Some(destination)
    };
    Ok(Some((
        Request {
            uuid,
            command,
            destination,
            flow,
        },
        at,
    )))
}

/// The flow among the addons; the seed is read past.
fn read_addons(mut addons: &[u8]) -> Result<String, String> {
    let mut flow = String::new();
    while let Some((&tag, rest)) = addons.split_first() {
        let (length, rest) = read_uvarint(rest).ok_or("unexpected EOF")?;
        let value = rest.get(..length).ok_or("unexpected EOF")?;
        match tag {
            ADDONS_FLOW => flow = String::from_utf8_lossy(value).into_owned(),
            ADDONS_SEED => {}
            _ => return Err(format!("unknown protobuf message header: {tag}")),
        }
        addons = &rest[length..];
    }
    Ok(flow)
}

fn read_uvarint(data: &[u8]) -> Option<(usize, &[u8])> {
    let mut value = 0usize;
    for (i, &byte) in data.iter().enumerate().take(9) {
        value |= usize::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((value, &data[i + 1..]));
        }
    }
    None
}

/// The response a server sends before its first data: the version and no addons.
pub const RESPONSE: [u8; 2] = [VERSION, 0];

/// Reads a response off the front of what a client receives.
#[derive(Debug, Default)]
pub struct ResponseReader {
    have: usize,
    /// The length of the addons once known.
    addons: Option<usize>,
}

impl ResponseReader {
    /// Takes in the start of `data`; tells how much of it the response took, and whether the
    /// response is over.
    pub fn feed(&mut self, data: &[u8]) -> Result<(usize, bool), String> {
        let mut used = 0;
        while used < data.len() && !self.is_done() {
            match self.addons {
                None if self.have == 0 => {
                    if data[used] != VERSION {
                        return Err(format!("unknown version: {}", data[used]));
                    }
                    self.have = 1;
                    used += 1;
                }
                None => {
                    self.addons = Some(usize::from(data[used]));
                    self.have = 2;
                    used += 1;
                }
                Some(addons) => {
                    let take = (addons + 2 - self.have).min(data.len() - used);
                    self.have += take;
                    used += take;
                }
            }
        }
        Ok((used, self.is_done()))
    }

    pub fn is_done(&self) -> bool {
        self.addons.is_some_and(|addons| self.have == addons + 2)
    }

    /// Whether any of the response came.
    pub fn started(&self) -> bool {
        self.have > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A truncated or garbled request or response is an error or wants more, not a panic.
    #[test]
    fn hostile_requests_and_responses_are_errors() {
        let request = Request {
            uuid: [7; 16],
            command: COMMAND_TCP,
            destination: Some(Destination::Domain("example.com".into(), 443)),
            flow: "xtls-rprx-vision".into(),
        };
        let mut bytes = Vec::new();
        write_request(&request, &mut bytes).unwrap();
        ours_testkit::hostile_inputs(&bytes, |bytes| {
            let _ = read_request(bytes);
        });
        ours_testkit::hostile_inputs(&[VERSION, 3, 1, 2, 3, 0xaa], |bytes| {
            let mut reader = ResponseReader::default();
            for byte in bytes.chunks(2) {
                if reader.feed(byte).is_err() {
                    break;
                }
            }
        });
    }

    #[test]
    fn a_domain_that_is_not_utf8_is_refused() {
        let data = [0, 80, 2, 2, 0xff, 0xfe];
        let error = Destination::read(Variant::VMESS, &data).unwrap_err();
        assert_eq!(address_error(error), "domain is not UTF-8");
    }

    #[test]
    fn a_domain_longer_than_its_length_byte_is_refused() {
        let mut out = Vec::new();
        let long = Destination::Domain("a".repeat(256).into(), 80);
        let error = io::Error::from(long.write(Variant::VMESS, &mut out).unwrap_err());
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(out.is_empty());
    }

    #[test]
    fn uuids_as_gofrs() {
        let canonical = parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811");
        assert_eq!(
            ours_wire::uuid::format(&canonical),
            "b831381d-6324-4d53-ad4f-8cda48b30811"
        );
        assert_eq!(
            parse_uuid("{b831381d-6324-4d53-ad4f-8cda48b30811}"),
            canonical
        );
        assert_eq!(
            parse_uuid("urn:uuid:b831381d-6324-4d53-ad4f-8cda48b30811"),
            canonical
        );
        assert_eq!(parse_uuid("b831381d63244d53ad4f8cda48b30811"), canonical);
        // `uuid.NewV5(uuid.Nil, "example")` in Go.
        assert_eq!(
            ours_wire::uuid::format(&parse_uuid("example")),
            "feb54431-301b-52bb-a6dd-e1e93e81bb9e"
        );
    }

    #[test]
    fn requests_round_trip() {
        let request = Request {
            uuid: parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811"),
            command: COMMAND_TCP,
            destination: Some(Destination::Domain("example.com".into(), 443)),
            flow: FLOW_VISION.to_string(),
        };
        let mut encoded = Vec::new();
        write_request(&request, &mut encoded).unwrap();
        encoded.extend_from_slice(b"data");
        for cut in 0..encoded.len() - 4 {
            assert_eq!(read_request(&encoded[..cut]).unwrap(), None, "cut at {cut}");
        }
        assert_eq!(
            read_request(&encoded).unwrap(),
            Some((request, encoded.len() - 4))
        );
        let mux = Request {
            uuid: [7; 16],
            command: COMMAND_MUX,
            destination: None,
            flow: String::new(),
        };
        let mut encoded = Vec::new();
        write_request(&mux, &mut encoded).unwrap();
        assert_eq!(encoded.len(), 1 + 16 + 1 + 1);
        assert_eq!(read_request(&encoded).unwrap(), Some((mux, encoded.len())));
    }

    #[test]
    fn addresses_put_the_port_first() {
        let mut out = Vec::new();
        Destination::Socket("1.2.3.4:80".parse().unwrap())
            .write(Variant::VMESS, &mut out)
            .unwrap();
        assert_eq!(out, [0, 80, 1, 1, 2, 3, 4]);
        let (domain, len) = Destination::read(
            Variant::VMESS,
            &[1, 187, 2, 7, b'1', b'.', b'2', b'.', b'3', b'.', b'4'],
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            (domain, len),
            (Destination::Socket("1.2.3.4:443".parse().unwrap()), 11)
        );
        let error = Destination::read(Variant::VMESS, &[0, 1, 9]).unwrap_err();
        assert_eq!(address_error(error), "unknown address family: 9");
    }

    #[test]
    fn responses_skip_addons() {
        let mut reader = ResponseReader::default();
        assert_eq!(reader.feed(&[0]).unwrap(), (1, false));
        assert_eq!(reader.feed(&[2, 9]).unwrap(), (2, false));
        assert_eq!(reader.feed(&[9, b'x']).unwrap(), (1, true));
        assert!(ResponseReader::default().feed(&[1, 0]).is_err());
        assert_eq!(
            ResponseReader::default().feed(&[0, 0, b'x']).unwrap(),
            (2, true)
        );
    }
}
