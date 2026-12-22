//! Netlink requests that change kernel state: one datagram of messages, each acknowledged.
//!
//! nfnetlink takes a batch in one datagram and applies it as a whole, so a request is sent in
//! one `send` and its acknowledgements are read until every message that asked for one has it
//! or the kernel reports an error. Attributes are written with [`Attributes`], nested ones
//! through [`Attributes::nest`].

use std::io;
use std::os::fd::OwnedFd;
use std::time::Duration;

use rustix::io::Errno;
use rustix::net::netlink::{self as protocol, SocketAddrNetlink};
use rustix::net::sockopt::{self, Timeout};
use rustix::net::{
    AddressFamily, Protocol, RecvFlags, SendFlags, SocketFlags, SocketType, bind, recv, send,
};

use crate::netlink::NLM_F_DUMP;
use crate::netlink::{self, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR, OwnedMessage};

pub const NLM_F_ACK: u16 = 4;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
const NLM_F_DUMP_INTR: u16 = 0x10;
/// Set on the kind of an attribute that holds attributes.
pub const NLA_F_NESTED: u16 = 0x8000;

/// A large set is written in one batch; the kernel takes no more than the send buffer.
pub(crate) const ENOENT: i32 = 2;
pub(crate) const ESRCH: i32 = 3;
pub(crate) const EEXIST: i32 = 17;
const TIMEOUT: Duration = Duration::from_secs(5);
/// `NETLINK_ROUTE` is protocol 0, which rustix spells as no protocol.
pub const ROUTE: Option<Protocol> = None;
pub const NETFILTER: Option<Protocol> = Some(protocol::NETFILTER);
pub const GENERIC: Option<Protocol> = Some(protocol::GENERIC);
/// An error acknowledgement carries the request it answers, up to an attribute's 64 KiB.
const READ_SIZE: usize = 256 * 1024;

/// One message of a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub kind: u16,
    /// Besides `NLM_F_REQUEST`, which every message has. With `NLM_F_ACK` the request waits for
    /// the message's acknowledgement.
    pub flags: u16,
    pub payload: Vec<u8>,
}

/// Netlink attributes being written, padded to four bytes each.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attributes {
    buffer: Vec<u8>,
}

impl Attributes {
    pub fn new() -> Attributes {
        Attributes::default()
    }

    /// The written attributes behind a fixed header, such as `nfgenmsg` or `rtmsg`.
    pub fn after(header: &[u8]) -> Attributes {
        Attributes {
            buffer: header.to_vec(),
        }
    }

    pub fn bytes(&mut self, kind: u16, value: &[u8]) -> &mut Attributes {
        let length = u16::try_from(4 + value.len()).expect("an attribute under 64 KiB");
        self.buffer.extend_from_slice(&length.to_ne_bytes());
        self.buffer.extend_from_slice(&kind.to_ne_bytes());
        self.buffer.extend_from_slice(value);
        self.buffer.resize(self.buffer.len().next_multiple_of(4), 0);
        self
    }

    /// A NUL-terminated string.
    pub fn string(&mut self, kind: u16, value: &str) -> &mut Attributes {
        let mut bytes = value.as_bytes().to_vec();
        bytes.push(0);
        self.bytes(kind, &bytes)
    }

    pub fn u32(&mut self, kind: u16, value: u32) -> &mut Attributes {
        self.bytes(kind, &value.to_ne_bytes())
    }

    pub fn be32(&mut self, kind: u16, value: u32) -> &mut Attributes {
        self.bytes(kind, &value.to_be_bytes())
    }

    pub fn be64(&mut self, kind: u16, value: u64) -> &mut Attributes {
        self.bytes(kind, &value.to_be_bytes())
    }

    /// An attribute holding the attributes `write` puts in it.
    pub fn nest(&mut self, kind: u16, write: impl FnOnce(&mut Attributes)) -> &mut Attributes {
        let mut inner = Attributes::new();
        write(&mut inner);
        self.bytes(kind | NLA_F_NESTED, &inner.buffer)
    }

    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buffer
    }
}

/// Sends one `NETLINK_ROUTE` message and waits for what it asks.
pub(crate) fn transact(message: Message) -> io::Result<()> {
    Socket::open(ROUTE)?.transact(&[message])
}

/// A netlink socket of one protocol, for requests that change something.
pub struct Socket {
    fd: OwnedFd,
}

impl Socket {
    pub fn open(protocol: Option<Protocol>) -> io::Result<Socket> {
        let fd = rustix::net::socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            protocol,
        )?;
        sockopt::set_socket_timeout(&fd, Timeout::Recv, Some(TIMEOUT))?;
        sockopt::set_socket_timeout(&fd, Timeout::Send, Some(TIMEOUT))?;
        bind(&fd, &SocketAddrNetlink::new(0, 0))?;
        Ok(Socket { fd })
    }

    /// Sends the messages in one datagram and waits for the acknowledgement of each that asks
    /// for one. The first error the kernel reports is returned with the index of its message.
    pub fn transact(&self, messages: &[Message]) -> io::Result<()> {
        let mut datagram = Vec::new();
        let mut waiting = Vec::new();
        for (index, message) in messages.iter().enumerate() {
            let seq = u32::try_from(index + 1)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many messages"))?;
            datagram.extend(netlink::pack_message(
                message.kind,
                message.flags | NLM_F_REQUEST,
                seq,
                &message.payload,
            )?);
            datagram.resize(datagram.len().next_multiple_of(4), 0);
            if message.flags & NLM_F_ACK != 0 {
                waiting.push(seq);
            }
        }
        self.fit(datagram.len())?;
        send(&self.fd, &datagram, SendFlags::empty())?;
        let mut buffer = vec![0u8; READ_SIZE];
        while !waiting.is_empty() {
            for (seq, errno) in self.receive(&mut buffer)?.acks {
                if errno != 0 {
                    let index = usize::try_from(seq).unwrap_or(0).saturating_sub(1);
                    let error = io::Error::from_raw_os_error(-errno);
                    return Err(io::Error::new(error.kind(), MessageError { index, error }));
                }
                waiting.retain(|&waited| waited != seq);
            }
        }
        Ok(())
    }

    /// Sends one message and returns what the kernel answers before acknowledging it.
    pub fn call(&self, message: &Message) -> io::Result<Vec<OwnedMessage>> {
        let datagram = netlink::pack_message(
            message.kind,
            message.flags | NLM_F_REQUEST | NLM_F_ACK,
            1,
            &message.payload,
        )?;
        self.fit(datagram.len())?;
        send(&self.fd, &datagram, SendFlags::empty())?;
        let mut buffer = vec![0u8; READ_SIZE];
        let mut collected = Vec::new();
        loop {
            let received = self.receive(&mut buffer)?;
            collected.extend(received.messages);
            if let Some(&(_, errno)) = received.acks.iter().find(|(seq, _)| *seq == 1) {
                return if errno == 0 {
                    Ok(collected)
                } else {
                    Err(io::Error::from_raw_os_error(-errno))
                };
            }
        }
    }

    /// The messages a dump request answers with. A dump the kernel marks as changed while it
    /// ran is taken again: it may have missed or repeated entries.
    pub fn dump(&self, kind: u16, payload: &[u8]) -> io::Result<Vec<OwnedMessage>> {
        const TRIES: usize = 4;
        let mut buffer = vec![0u8; READ_SIZE];
        for _ in 0..TRIES {
            send(
                &self.fd,
                &netlink::pack_message(kind, NLM_F_REQUEST | NLM_F_DUMP, 1, payload)?,
                SendFlags::empty(),
            )?;
            let mut collected = Vec::new();
            let mut interrupted = false;
            loop {
                let received = self.receive(&mut buffer)?;
                if let Some(&(_, errno)) = received.acks.iter().find(|(_, errno)| *errno != 0) {
                    return Err(io::Error::from_raw_os_error(-errno));
                }
                interrupted |= received.interrupted;
                collected.extend(received.messages);
                if received.done {
                    break;
                }
            }
            if !interrupted {
                return Ok(collected);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "the table kept changing while it was read",
        ))
    }

    /// Grows the send buffer to take a datagram: the kernel refuses one larger than it.
    fn fit(&self, length: usize) -> io::Result<()> {
        let wanted = length.saturating_add(4096);
        if sockopt::socket_send_buffer_size(&self.fd).is_ok_and(|size| size >= wanted) {
            return Ok(());
        }
        if sockopt::set_socket_send_buffer_size_force(&self.fd, wanted).is_err() {
            sockopt::set_socket_send_buffer_size(&self.fd, wanted)?;
        }
        Ok(())
    }

    fn receive(&self, buffer: &mut [u8]) -> io::Result<Received> {
        let length = loop {
            match recv(&self.fd, &mut *buffer, RecvFlags::empty()) {
                Ok((length, _)) => break length,
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "no answer from the kernel",
                    ));
                }
                Err(error) => return Err(error.into()),
            }
        };
        let mut received = Received::default();
        for message in netlink::messages(&buffer[..length])? {
            received.interrupted |= message.flags & NLM_F_DUMP_INTR != 0;
            match message.kind {
                NLMSG_ERROR => received
                    .acks
                    .push((message.seq, netlink::errno_of(message.payload).unwrap_or(0))),
                NLMSG_DONE => received.done = true,
                _ => received.messages.push(OwnedMessage::from(message)),
            }
        }
        Ok(received)
    }
}

#[derive(Default)]
struct Received {
    acks: Vec<(u32, i32)>,
    messages: Vec<OwnedMessage>,
    done: bool,
    /// `NLM_F_DUMP_INTR`: the dump is not consistent.
    interrupted: bool,
}

/// The error the kernel answered one message of a request with.
#[derive(Debug)]
pub struct MessageError {
    /// The message's place in the request.
    pub index: usize,
    pub error: io::Error,
}

impl std::fmt::Display for MessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "message {}: {}", self.index, self.error)
    }
}

impl std::error::Error for MessageError {}

/// The errno of an error from [`Socket::transact`], whether a message or the socket failed.
pub fn errno(error: &io::Error) -> Option<i32> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<MessageError>())
        .and_then(|failed| failed.error.raw_os_error())
        .or(error.raw_os_error())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_are_padded_and_nested() {
        let mut attributes = Attributes::after(&[1, 0, 0, 0]);
        attributes.string(1, "lo").nest(2, |inner| {
            inner.be32(1, 7);
        });
        let ne = |halves: &[u16]| {
            halves
                .iter()
                .flat_map(|half| half.to_ne_bytes())
                .collect::<Vec<_>>()
        };
        let want = [
            &[1, 0, 0, 0][..],
            &ne(&[7, 1]),
            b"lo\0\0",
            &ne(&[12, 0x8002, 8, 1]),
            &[0, 0, 0, 7],
        ]
        .concat();
        assert_eq!(attributes.into_bytes(), want);
    }

    #[test]
    fn an_error_names_its_message() {
        let error = io::Error::new(
            io::ErrorKind::NotFound,
            MessageError {
                index: 3,
                error: io::Error::from_raw_os_error(2),
            },
        );
        assert_eq!(errno(&error), Some(2));
        assert!(error.to_string().starts_with("message 3: "));
    }
}
