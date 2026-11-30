//! Where the extensions of plain WireGuard plug in: how messages look on the wire (AmneziaWG
//! obfuscation) and which transport AEAD a session uses (cipher negotiation). Plain WireGuard is
//! the defaults of both traits.

use ring::aead::{Algorithm, CHACHA20_POLY1305};

/// The four messages of the protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Initiation = 1,
    Response = 2,
    Cookie = 3,
    Transport = 4,
}

pub const INITIATION_LEN: usize = 148;
pub const RESPONSE_LEN: usize = 92;
pub const COOKIE_LEN: usize = 64;
pub const TRANSPORT_HEADER_LEN: usize = 16;
/// A transport message carrying nothing: a keepalive.
pub const TRANSPORT_MIN_LEN: usize = TRANSPORT_HEADER_LEN + crate::crypto::TAG_LEN;

/// The shape of messages on the wire. Every method has the plain WireGuard answer; MAC1 and MAC2
/// are computed over the message as `header` writes it, so a different type field stays covered.
pub trait Wire: Send + Sync {
    /// The first four bytes of a message of `kind`: its type and three reserved bytes.
    fn header(&self, kind: Kind) -> [u8; 4] {
        [kind as u8, 0, 0, 0]
    }

    /// How many bytes go before a message of `kind`, which `finish` fills.
    fn prefix_len(&self, _kind: Kind) -> usize {
        0
    }

    /// Finishes a handshake datagram of `kind`: its prefix, then the message with its MACs.
    /// `window` is what the peer is known to receive, for a trailer.
    fn finish(&self, _kind: Kind, _datagram: &mut Vec<u8>, _window: u32) {}

    /// The zeros after a transport packet of `len` bytes; `None` pads to a multiple of 16.
    fn transport_padding(&self, _len: usize, _window: u32) -> Option<usize> {
        None
    }

    /// Whether transport messages vary in length beyond the padding to 16, and the window
    /// they vary within must be kept.
    fn varies(&self) -> bool {
        false
    }

    /// Finishes a sealed transport datagram: its prefix, then the message.
    fn finish_transport(&self, _datagram: &mut [u8]) {}

    /// `finish_transport` for each datagram of a batch: the datagrams lie `stride` bytes apart
    /// in `out` and are `lens` long.
    fn finish_transports(&self, out: &mut [u8], stride: usize, lens: &[usize]) {
        for (index, len) in lens.iter().enumerate() {
            self.finish_transport(&mut out[index * stride..index * stride + len]);
        }
    }

    /// What a received datagram carries and where its message starts; `None` drops it. The
    /// message's header is restored in place if the wire protects it.
    fn classify(&self, datagram: &mut [u8]) -> Option<(Kind, usize)> {
        classify_plain(datagram)
    }

    /// `classify` for each datagram of a received batch, `step` bytes apart but the last, into
    /// `out`.
    fn classify_batch(&self, batch: &mut [u8], step: usize, out: &mut Vec<Option<(Kind, usize)>>) {
        out.clear();
        out.extend(
            batch
                .chunks_mut(step)
                .map(|datagram| self.classify(datagram)),
        );
    }

    /// Datagrams sent to the peer before each handshake initiation.
    fn before_initiation(&self, _out: &mut Vec<Vec<u8>>) {}

    /// Whether cookie replies are sent under load.
    fn cookies(&self) -> bool {
        true
    }

    /// Whether this is plain WireGuard: the data path then skips the calls above per packet.
    fn plain(&self) -> bool {
        true
    }
}

/// Plain WireGuard on the wire.
pub struct Plain;

impl Wire for Plain {}

/// The kind of a plain WireGuard datagram by its type byte and length. The reserved bytes are
/// not looked at: sing-box peers may carry their `reserved` value there.
pub fn classify_plain(datagram: &[u8]) -> Option<(Kind, usize)> {
    let kind = match *datagram.first()? {
        1 if datagram.len() == INITIATION_LEN => Kind::Initiation,
        2 if datagram.len() == RESPONSE_LEN => Kind::Response,
        3 if datagram.len() == COOKIE_LEN => Kind::Cookie,
        4 if datagram.len() >= TRANSPORT_MIN_LEN => Kind::Transport,
        _ => return None,
    };
    Some((kind, 0))
}

/// The transport AEAD a handshake agreed on, and what agreeing on it changed in the handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub algorithm: &'static Algorithm,
    /// Mixed into the handshake hash before the responder seals its empty payload.
    pub mix: Vec<u8>,
    /// The bits of the responder's sender index that carry the choice, and their value.
    pub index_mask: u32,
    pub index_bits: u32,
}

/// A responder's refusal of an initiation: nothing it offers is acceptable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

/// How a handshake agrees on the transport AEAD. The defaults agree on nothing, which is
/// ChaCha20-Poly1305 and byte-for-byte plain WireGuard.
pub trait Negotiation: Send + Sync {
    /// The initiator writes what it offers into its TAI64N timestamp before sealing it.
    fn stamp(&self, _timestamp: &mut [u8; 12]) {}

    /// The responder chooses from what the initiator's timestamp offers; `tau` is the second
    /// output of the KDF that keys the response. `None` answers as plain WireGuard.
    fn choose(&self, _timestamp: &[u8; 12], _tau: &[u8; 32]) -> Result<Option<Choice>, Refused> {
        Ok(None)
    }

    /// The initiator reads the responder's choice from its sender index; the response is then
    /// checked against it first and against plain WireGuard second.
    fn recognize(&self, _sender: u32, _tau: &[u8; 32]) -> Option<Choice> {
        None
    }

    /// Whether a response that agreed on nothing, as plain WireGuard's, is taken.
    fn accepts_plain(&self) -> bool {
        true
    }
}

pub struct Vanilla;

impl Negotiation for Vanilla {}

/// The AEAD of a session without a choice.
pub fn default_algorithm() -> &'static Algorithm {
    &CHACHA20_POLY1305
}
