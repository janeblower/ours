//! Conntrack entries over ctnetlink: listed, and deleted one by one by their original tuple.
//!
//! A flow the kernel forwards past the proxy keeps going that way while its entry lives, and a
//! flowtable may have taken it out of the chains altogether. Deleting the entry makes its next
//! packet a first one, which the table classifies again.

use crate::request::ENOENT;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::netlink::attributes;
use crate::request::{Attributes, Message, NLA_F_NESTED, NLM_F_ACK, Socket};
use nix::sys::socket::SockProtocol;

const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_NEW: u16 = 0;
const IPCTNL_MSG_CT_GET: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u16 = 2;

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_MARK: u16 = 8;
const CTA_ZONE: u16 = 18;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_DST_PORT: u16 = 3;

/// A conntrack entry, by its original direction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flow {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub port: u16,
    pub mark: u32,
    family: u8,
    /// The original tuple as the kernel wrote it, which deletes the entry.
    tuple: Vec<u8>,
    zone: Option<Vec<u8>>,
}

fn kind(message: u16) -> u16 {
    (NFNL_SUBSYS_CTNETLINK << 8) | message
}

fn nested(payload: &[u8]) -> Vec<(u16, &[u8])> {
    attributes(payload)
        .into_iter()
        .map(|(kind, value)| (kind & !NLA_F_NESTED, value))
        .collect()
}

fn address(value: &[u8]) -> Option<IpAddr> {
    match value.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(
            value[0], value[1], value[2], value[3],
        ))),
        16 => <[u8; 16]>::try_from(value)
            .ok()
            .map(|bytes| IpAddr::V6(Ipv6Addr::from(bytes))),
        _ => None,
    }
}

/// An entry of a dump: `nfgenmsg` and its attributes.
fn parse(payload: &[u8]) -> Option<Flow> {
    let family = *payload.first()?;
    let attributes = nested(payload.get(4..)?);
    let tuple = attributes
        .iter()
        .find(|(kind, _)| *kind == CTA_TUPLE_ORIG)?
        .1;
    let mark = attributes
        .iter()
        .find(|(kind, _)| *kind == CTA_MARK)
        .and_then(|(_, value)| <[u8; 4]>::try_from(*value).ok())
        .map_or(0, u32::from_be_bytes);
    let zone = attributes
        .iter()
        .find(|(kind, _)| *kind == CTA_ZONE)
        .map(|(_, value)| value.to_vec());
    let (mut source, mut destination, mut protocol, mut port) = (None, None, None, 0);
    for (kind, value) in nested(tuple) {
        match kind {
            CTA_TUPLE_IP => {
                for (kind, value) in nested(value) {
                    match kind {
                        CTA_IP_V4_SRC | CTA_IP_V6_SRC => source = address(value),
                        CTA_IP_V4_DST | CTA_IP_V6_DST => destination = address(value),
                        _ => {}
                    }
                }
            }
            CTA_TUPLE_PROTO => {
                for (kind, value) in nested(value) {
                    match kind {
                        CTA_PROTO_NUM => protocol = value.first().copied(),
                        CTA_PROTO_DST_PORT => {
                            port = <[u8; 2]>::try_from(value).map_or(0, u16::from_be_bytes)
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Some(Flow {
        source: source?,
        destination: destination?,
        protocol: protocol?,
        port,
        mark,
        family,
        tuple: tuple.to_vec(),
        zone,
    })
}

/// Every entry, of both families.
pub fn flows() -> io::Result<Vec<Flow>> {
    let socket = Socket::open(SockProtocol::NetlinkNetFilter)?;
    let messages = socket.dump(kind(IPCTNL_MSG_CT_GET), &[0, 0, 0, 0])?;
    Ok(messages
        .iter()
        .filter(|message| message.kind == kind(IPCTNL_MSG_CT_NEW))
        .filter_map(|message| parse(&message.payload))
        .collect())
}

fn deletion(flow: &Flow) -> Message {
    let mut attributes = Attributes::after(&[flow.family, 0, 0, 0]);
    attributes.bytes(CTA_TUPLE_ORIG | NLA_F_NESTED, &flow.tuple);
    if let Some(zone) = &flow.zone {
        attributes.bytes(CTA_ZONE, zone);
    }
    Message {
        kind: kind(IPCTNL_MSG_CT_DELETE),
        flags: NLM_F_ACK,
        payload: attributes.into_bytes(),
    }
}

/// Deletes the entries; one already gone is not an error. How many were deleted.
pub fn delete(flows: &[Flow]) -> io::Result<usize> {
    let socket = Socket::open(SockProtocol::NetlinkNetFilter)?;
    let mut deleted = 0;
    for flow in flows {
        match socket.transact(&[deletion(flow)]) {
            Ok(()) => deleted += 1,
            Err(error) if is_enoent(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(deleted)
}

fn is_enoent(error: &io::Error) -> bool {
    crate::request::errno(error) == Some(ENOENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_is_read_by_its_original_tuple() {
        let mut tuple = Attributes::new();
        tuple
            .nest(CTA_TUPLE_IP, |ip| {
                ip.bytes(CTA_IP_V4_SRC, &[10, 0, 0, 2])
                    .bytes(CTA_IP_V4_DST, &[203, 0, 113, 10]);
            })
            .nest(CTA_TUPLE_PROTO, |proto| {
                proto
                    .bytes(CTA_PROTO_NUM, &[6])
                    .bytes(2, &40000u16.to_be_bytes())
                    .bytes(CTA_PROTO_DST_PORT, &443u16.to_be_bytes());
            });
        let tuple = tuple.into_bytes();
        let mut payload = Attributes::after(&[2, 0, 0, 0]);
        payload
            .bytes(CTA_TUPLE_ORIG | NLA_F_NESTED, &tuple)
            .be32(CTA_MARK, 0x100_0000);
        let flow = parse(&payload.into_bytes()).unwrap();
        assert_eq!(flow.source, IpAddr::from([10, 0, 0, 2]));
        assert_eq!(flow.destination, IpAddr::from([203, 0, 113, 10]));
        assert_eq!((flow.protocol, flow.port, flow.mark), (6, 443, 0x100_0000));
        let message = deletion(&flow);
        assert_eq!(message.kind, (1 << 8) | 2);
        assert_eq!(&message.payload[8..], &tuple[..]);
    }
}
