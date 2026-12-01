//! Generic netlink: resolving a family by name and the `genlmsghdr` its messages start with.
//!
//! Numbers are the kernel's (`include/uapi/linux/genetlink.h`).

use crate::request::ENOENT;
use std::io;

use crate::request::{Attributes, Message, Socket};

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_VERSION: u16 = 3;
/// The bits of an attribute's kind that are flags, not the kind.
pub const NLA_TYPE_MASK: u16 = 0x3fff;

/// A resolved family: the message kind its requests are sent as, and its version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Family {
    pub id: u16,
    pub version: u8,
}

/// `genlmsghdr` followed by the attributes.
pub fn header(command: u8, version: u8) -> Attributes {
    Attributes::after(&[command, version, 0, 0])
}

pub fn open() -> io::Result<Socket> {
    Socket::open(crate::request::GENERIC)
}

fn family_request(name: &str) -> Message {
    let mut attributes = header(CTRL_CMD_GETFAMILY, 1);
    attributes.string(CTRL_ATTR_FAMILY_NAME, name);
    Message {
        kind: GENL_ID_CTRL,
        flags: 0,
        payload: attributes.into_bytes(),
    }
}

fn parse_family(payload: &[u8]) -> Option<Family> {
    let attributes = crate::netlink::attributes(payload.get(4..)?);
    let id = attributes
        .iter()
        .find(|(kind, value)| kind & NLA_TYPE_MASK == CTRL_ATTR_FAMILY_ID && value.len() >= 2)?
        .1;
    let version = attributes
        .iter()
        .find(|(kind, value)| kind & NLA_TYPE_MASK == CTRL_ATTR_VERSION && value.len() >= 4)
        .map_or(1, |(_, value)| crate::netlink::native_u32(value));
    Some(Family {
        id: u16::from_ne_bytes([id[0], id[1]]),
        version: u8::try_from(version).unwrap_or(u8::MAX),
    })
}

/// The family `name`, `None` if the kernel has none of that name. Asking for an unknown family
/// makes the kernel try to load the module that registers it.
pub fn family(name: &str) -> io::Result<Option<Family>> {
    match open()?.call(&family_request(name)) {
        Ok(replies) => Ok(replies
            .iter()
            .find_map(|reply| parse_family(&reply.payload))),
        Err(error) if error.raw_os_error() == Some(ENOENT) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_family_is_asked_for_by_name() {
        let request = family_request("wireguard");
        assert_eq!(request.kind, GENL_ID_CTRL);
        assert_eq!(
            request.payload,
            [
                &[3, 1, 0, 0][..],
                &14u16.to_ne_bytes(),
                &2u16.to_ne_bytes(),
                b"wireguard\0\0\0"
            ]
            .concat()
        );
    }

    #[test]
    fn the_reply_names_the_id_and_version() {
        // CTRL_CMD_NEWFAMILY: name, id 0x15, version 1, as the kernel writes them.
        let mut reply = Attributes::after(&[1, 2, 0, 0]);
        reply
            .string(CTRL_ATTR_FAMILY_NAME, "wireguard")
            .bytes(CTRL_ATTR_FAMILY_ID, &0x15u16.to_ne_bytes())
            .u32(CTRL_ATTR_VERSION, 1);
        assert_eq!(
            parse_family(&reply.into_bytes()),
            Some(Family {
                id: 0x15,
                version: 1
            })
        );
    }
}
