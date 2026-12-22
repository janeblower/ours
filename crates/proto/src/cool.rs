//! mux.cool (Xray `common/mux`, sing-vmess `mux.go`): frames of sessions over one connection.
//!
//! A frame is its metadata length, the metadata (session id, status, option and, opening a
//! session, network and address), then, with the data option, a length and the data. Addresses
//! are written as VMess writes them: the port first, then the type.

use std::io;

use ours_api::Destination;
use ours_wire::addr::Error;
use ours_wire::cool;

/// The destination a mux.cool client asks its outbound for.
pub const DESTINATION: &str = cool::DESTINATION;

/// A frame's header, as its sender writes it: `open` names the network and address of a new
/// session or of a UDP packet.
pub fn frame_header(
    out: &mut Vec<u8>,
    session: u16,
    status: u8,
    option: u8,
    open: Option<(u8, &Destination)>,
) -> io::Result<()> {
    let open = open.map(|(network, destination)| (network, destination.address()));
    cool::put_header(
        out,
        session,
        status,
        option,
        open.as_ref().map(|(network, address)| (*network, address)),
    )
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mux: domain too long"))
}

/// A frame as read: where its parts lie in the buffer it was parsed from. It owns its address,
/// so the buffer can change while it is handled.
#[derive(Debug)]
pub struct Frame {
    pub session: u16,
    pub status: u8,
    pub option: u8,
    /// Network and address, when the metadata names them.
    pub open: Option<(u8, Destination)>,
    pub data: Option<std::ops::Range<usize>>,
    /// The whole frame.
    pub len: usize,
}

impl Frame {
    /// Parses the frame at the front of `data`; `None` until it is all there.
    pub fn parse(data: &[u8]) -> io::Result<Option<Frame>> {
        let frame = match cool::Frame::parse(data) {
            Ok(Some(frame)) => frame,
            Ok(None) => return Ok(None),
            Err(cool::Error::Address(Error::UnknownType(kind))) => {
                return Err(invalid(&format!("mux: unknown address type {kind}")));
            }
            Err(error) => return Err(invalid(&format!("mux: {error}"))),
        };
        Ok(Some(Frame {
            session: frame.session,
            status: frame.status,
            option: frame.option,
            open: frame
                .open
                .map(|(network, address)| (network, Destination::from(address))),
            data: frame.data,
            len: frame.len,
        }))
    }

    pub fn destination(&self) -> Option<Destination> {
        self.open
            .as_ref()
            .map(|(_, destination)| destination.clone())
    }

    pub fn payload<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        self.data.clone().map(|range| &data[range])
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_wire::cool::{NETWORK_TCP, OPTION_DATA, STATUS_NEW};

    #[test]
    fn frames_are_written_as_sing_vmess_writes_them() {
        let mut out = Vec::new();
        let destination = Destination::Domain(DESTINATION.into(), 666);
        frame_header(
            &mut out,
            0,
            STATUS_NEW,
            OPTION_DATA,
            Some((NETWORK_TCP, &destination)),
        )
        .unwrap();
        assert_eq!(&out[..10], &[0, 20, 0, 0, 1, 1, 1, 2, 154, 2]);
        assert_eq!(out[10], 11);
        assert_eq!(&out[11..], b"v1.mux.cool");
        let frame = Frame::parse(&[out.clone(), vec![0, 1, b'x']].concat())
            .unwrap()
            .unwrap();
        assert_eq!(
            (frame.status, frame.open),
            (STATUS_NEW, Some((NETWORK_TCP, destination)))
        );
        assert_eq!(frame.data, Some(out.len() + 2..out.len() + 3));
    }
}
