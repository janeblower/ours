//! The multiplexer frame vectors smux, yamux, mux.cool, sing-mux and AnyTLS pinned before their
//! codecs moved here.

#[allow(dead_code, reason = "only the text vectors are read here")]
#[path = "vectors/harness.rs"]
mod harness;

use std::net::SocketAddr;

use harness::{Host as TargetHost, Target};
use ours_wire::addr::{Address, Host};
use ours_wire::sing_mux::{
    Request, RequestError, Response, ResponseError, ResponseReader, StreamRequest,
};
use ours_wire::{anytls, cool, sing_mux, smux, yamux};

fn numbers<T: std::str::FromStr>(fields: &str) -> Vec<T>
where
    T::Err: std::fmt::Debug,
{
    fields
        .split(' ')
        .map(|field| field.parse().unwrap())
        .collect()
}

fn target(address: &Address<'_>) -> Target {
    Target {
        host: match address.host {
            Host::Ip(ip) => TargetHost::Ip(ip),
            Host::Domain(name) => TargetHost::Domain(name.as_bytes().to_vec()),
        },
        port: address.port,
    }
}

/// The address a line names, kept as the owned parts an [`Address`] borrows.
fn parts(text: &str) -> (Option<String>, SocketAddr) {
    let target = harness::target_text(text);
    match target.host {
        TargetHost::Ip(ip) => (None, SocketAddr::new(ip, target.port)),
        TargetHost::Domain(name) => (
            Some(String::from_utf8(name).unwrap()),
            SocketAddr::from(([0, 0, 0, 0], target.port)),
        ),
        TargetHost::None => unreachable!("no multiplexer writes no address"),
    }
}

fn address<'a>((name, socket): &'a (Option<String>, SocketAddr)) -> Address<'a> {
    Address {
        host: match name {
            Some(name) => Host::Domain(name),
            None => Host::Ip(socket.ip()),
        },
        port: socket.port(),
    }
}

fn fixed<const N: usize>(input: &str, answer: &dyn Fn(&[u8; N]) -> String) -> String {
    harness::with_cuts(
        &harness::unhex_text(input),
        &|data| match <&[u8; N]>::try_from(data) {
            Ok(header) => answer(header),
            Err(_) => "incomplete".into(),
        },
    )
}

#[test]
fn smux() {
    harness::check_text("smux.txt", &|input| {
        if let Some(fields) = input.strip_prefix("encode ") {
            let [command, stream, length] = numbers::<u64>(fields)[..] else {
                panic!("not `<command> <stream> <length>`: `{input}`");
            };
            harness::hex_text(&smux::encode(command as u8, stream as u32, length as usize))
        } else if let Some(data) = input.strip_prefix("decode ") {
            fixed(data, &|header| match smux::decode(header) {
                Ok(header) => format!(
                    "command {} length {} stream {}",
                    header.command, header.length, header.stream
                ),
                Err(smux::UnknownVersion(_)) => "invalid version".into(),
            })
        } else {
            panic!("neither encode nor decode: `{input}`")
        }
    });
}

#[test]
fn yamux() {
    harness::check_text("yamux.txt", &|input| {
        if let Some(fields) = input.strip_prefix("encode ") {
            let [kind, flags, stream, length] = numbers::<u32>(fields)[..] else {
                panic!("not `<type> <flags> <stream> <length>`: `{input}`");
            };
            harness::hex_text(&yamux::encode(kind as u8, flags as u16, stream, length))
        } else if let Some(data) = input.strip_prefix("decode ") {
            fixed(data, &|header| match yamux::decode(header) {
                Ok(header) => format!(
                    "type {} flags {} stream {} length {}",
                    header.kind, header.flags, header.stream, header.length
                ),
                Err(yamux::UnknownVersion(_)) => "invalid version".into(),
            })
        } else {
            panic!("neither encode nor decode: `{input}`")
        }
    });
}

#[test]
fn anytls() {
    harness::check_text("anytls.txt", &|input| {
        if let Some(fields) = input.strip_prefix("encode ") {
            let [command, stream, length] = numbers::<u32>(fields)[..] else {
                panic!("not `<command> <stream> <length>`: `{input}`");
            };
            let data: Vec<u8> = (0..length).map(|at| at as u8).collect();
            let mut out = vec![0xee];
            anytls::put(&mut out, command as u8, stream, &data);
            assert_eq!(out[0], 0xee, "{input}");
            assert_eq!(out[1 + anytls::HEADER..], data, "{input}");
            let header = anytls::encode(command as u8, stream, data.len());
            assert_eq!(out[1..1 + anytls::HEADER], header, "{input}");
            format!("{} +{}", harness::hex_text(&header), data.len())
        } else if let Some(data) = input.strip_prefix("decode ") {
            fixed(data, &|header| {
                let header = anytls::decode(header);
                format!(
                    "command {} stream {} length {}",
                    header.command, header.stream, header.length
                )
            })
        } else {
            panic!("neither encode nor decode: `{input}`")
        }
    });
}

fn cool_encode(input: &str) -> String {
    let fields: Vec<&str> = input.splitn(4, ' ').collect();
    let number = |at: usize| fields[at].parse::<u16>().unwrap();
    let open = fields.get(3).map(|open| {
        let (network, target) = open.split_once(' ').unwrap();
        (network.parse::<u8>().unwrap(), parts(target))
    });
    let open = open
        .as_ref()
        .map(|(network, parts)| (*network, address(parts)));
    let mut out = Vec::new();
    let written = cool::put_header(
        &mut out,
        number(0),
        number(1) as u8,
        number(2) as u8,
        open.as_ref().map(|(network, address)| (*network, address)),
    );
    match written {
        Ok(()) => harness::hex_text(&out),
        Err(_) => format!("invalid too-long after {}", harness::hex_text(&out)),
    }
}

fn cool_decode(data: &[u8]) -> String {
    match cool::Frame::parse(data) {
        Ok(Some(frame)) => {
            let mut shown = format!(
                "session {} status {} option {}",
                frame.session, frame.status, frame.option
            );
            if let Some((network, address)) = &frame.open {
                let target = harness::show_target_text(&target(address));
                shown += &format!(" open {network} {target}");
            }
            if let Some(range) = &frame.data {
                shown += &format!(" data {}..{}", range.start, range.end);
            }
            shown + &format!(" len {}", frame.len)
        }
        Ok(None) => "incomplete".into(),
        Err(cool::Error::Length(length)) => format!("invalid length {length}"),
        Err(cool::Error::ShortAddress) => "invalid short-address".into(),
        Err(cool::Error::Address(ours_wire::addr::Error::UnknownType(kind))) => {
            format!("invalid unknown {kind}")
        }
        Err(cool::Error::Address(ours_wire::addr::Error::DomainNotUtf8)) => "invalid utf8".into(),
        Err(error) => panic!("unexpected error `{error}`"),
    }
}

#[test]
fn mux_cool() {
    harness::check_text("cool-frame.txt", &|input| {
        if let Some(fields) = input.strip_prefix("encode ") {
            cool_encode(fields)
        } else if let Some(data) = input.strip_prefix("decode ") {
            harness::with_cuts(&harness::unhex_text(data), &cool_decode)
        } else {
            panic!("neither encode nor decode: `{input}`")
        }
    });
}

fn request(data: &[u8]) -> String {
    match Request::decode(data) {
        Ok((request, used)) => format!(
            "version {} protocol {} padding {} {} used {used}",
            request.version, request.protocol, request.padding, request.padding_len
        ),
        Err(RequestError::TooShort) => "invalid too-short".into(),
        Err(RequestError::UnknownVersion(version)) => format!("invalid version {version}"),
    }
}

fn put_request(fields: &str) -> String {
    let (head, payload) = fields.rsplit_once(' ').unwrap();
    let [version, protocol, padding, padding_len] = numbers::<u16>(head)[..] else {
        panic!("not `<version> <protocol> <padding> <length> <payload>`: `{fields}`");
    };
    let request = Request {
        version: version as u8,
        protocol: protocol as u8,
        padding: padding != 0,
        padding_len,
    };
    harness::hex_text(&request.encode(&harness::unhex_text(payload)))
}

fn stream(data: &[u8]) -> String {
    match StreamRequest::decode(data) {
        Ok(Some((request, used))) => format!(
            "udp {} packet-addr {} {} used {used}",
            request.udp,
            request.packet_addr,
            harness::show_target_text(&target(&request.destination)),
        ),
        Ok(None) => "incomplete".into(),
        Err(ours_wire::addr::Error::UnknownType(0xff)) => "invalid empty".into(),
        Err(ours_wire::addr::Error::UnknownType(kind)) => format!("invalid unknown {kind}"),
        Err(ours_wire::addr::Error::DomainNotUtf8) => "invalid utf8".into(),
        Err(error) => panic!("unexpected error `{error}`"),
    }
}

fn put_stream(fields: &str) -> String {
    let mut fields = fields.splitn(3, ' ');
    let mut flag = || fields.next().unwrap() == "1";
    let (udp, packet_addr) = (flag(), flag());
    let parts = parts(fields.next().unwrap());
    let request = StreamRequest {
        udp,
        packet_addr,
        destination: address(&parts),
    };
    let mut out = Vec::new();
    match request.encode(&mut out) {
        Ok(()) => harness::hex_text(&out),
        Err(_) => "invalid too-long".into(),
    }
}

fn put_error(message: &str) -> String {
    let mut out = Vec::new();
    sing_mux::put_error(&mut out, &harness::unhex_text(message));
    harness::hex_text(&out)
}

fn remote(message: &[u8]) -> String {
    let message = String::from_utf8_lossy(message);
    format!("remote {}", harness::hex_text(message.as_bytes()))
}

fn invalid(error: ResponseError) -> String {
    match error {
        ResponseError::VarintTooLong => "invalid too-long".into(),
        ResponseError::MessageTooLong => "invalid message-too-long".into(),
    }
}

/// The response and where its message ends, or why there is none.
fn response_head(data: &[u8]) -> Result<Option<(Response, usize)>, ResponseError> {
    let mut reader = ResponseReader::default();
    for (at, &byte) in data.iter().enumerate() {
        if let Some(response) = reader.push(byte)? {
            return Ok(Some((response, at + 1)));
        }
    }
    Ok(None)
}

/// As `read_response` reads a response off a stream, which ends after it.
fn response(data: &[u8]) -> String {
    match response_head(data) {
        Ok(Some((Response::Success, used))) => format!("ok used {used}"),
        Ok(Some((Response::Error(len), at))) => match data.get(at..at + len) {
            Some(message) => remote(message),
            None => "incomplete".into(),
        },
        Ok(None) => "incomplete".into(),
        Err(error) => invalid(error),
    }
}

/// As a client stream reads: the data after a successful response, or its error; a response
/// cut short reads as the end of the stream.
fn response_client(data: &[u8]) -> String {
    match response_head(data) {
        Ok(Some((Response::Success, at))) => format!("data {}", harness::hex_text(&data[at..])),
        Ok(Some((Response::Error(len), at))) => match data.get(at..at + len) {
            Some(message) => remote(message),
            None => "data -".into(),
        },
        Ok(None) => "data -".into(),
        Err(error) => invalid(error),
    }
}

#[test]
fn sing_mux() {
    harness::check_text("sing-mux.txt", &|input| {
        let (kind, rest) = input.split_once(' ').unwrap();
        match kind {
            "request" => harness::with_cuts(&harness::unhex_text(rest), &request),
            "put-request" => put_request(rest),
            "stream" => harness::with_cuts(&harness::unhex_text(rest), &stream),
            "put-stream" => put_stream(rest),
            "put-error" => put_error(rest),
            "response" => harness::with_cuts(&harness::unhex_text(rest), &response),
            "response-client" => harness::with_cuts(&harness::unhex_text(rest), &response_client),
            other => panic!("unknown line kind `{other}`"),
        }
    });
}
