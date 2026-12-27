//! Shadowsocks datagrams: one sealed envelope per packet, with the destination inside.
//!
//! Legacy AEAD seals `address || payload` under a fresh random salt per packet, with the nonce
//! fixed at zero: the salt is the only nonce material. 2022 seals the same under a session key
//! that a session id names, and adds a header type, a timestamp, a padding length and, on a
//! server's reply, the client's session id. The AES forms hide the first 16 bytes — session id,
//! packet id, and on a multi-user packet the identity header — with a block cipher; the chacha
//! form prefixes a random 24-byte nonce instead.

use ours_api::lock;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ours_api::Destination;
use ours_wire::addr::Variant;
use tokio::net::UdpSocket;

use crate::crypto::{self, BLOCK, Block, Cipher, TAG};
use crate::method::Method;
use crate::stream::{
    HEADER_CLIENT, HEADER_SERVER, address_error, check_header, fill_random, invalid,
};
use crate::window::Window;

/// A 2022 datagram is under this size at least: header, timestamp, padding length and address.
pub const MIN_DATAGRAM: usize = 32;

/// The most padding a datagram to port 53 gets, as sing-shadowsocks pads DNS queries.
pub const MAX_PADDING: usize = 900;

/// A 2022 UDP session a server keeps for a client's session id.
pub struct ServerSession {
    pub cipher: Cipher,
    pub block: Option<crypto::Block>,
    pub window: Window,
    pub reply_id: u64,
    pub next_packet: u64,
    pub reply_block: Option<crypto::Block>,
    pub reply_cipher: Option<Cipher>,
    pub seen: Instant,
}

/// The sessions a 2022 server has open, by client session id; they expire like a flow does.
pub struct Sessions {
    entries: Mutex<Table>,
    timeout: Duration,
    /// The identity block, which opens every client's header.
    block: Option<crypto::Block>,
    /// A fresh session id, from a BLAKE3 stream the way sing-shadowsocks draws it for chacha.
    next_id: Mutex<u64>,
}

#[derive(Default)]
struct Table {
    sessions: HashMap<u64, ServerSession>,
    swept: Option<Instant>,
}

/// Sessions a table holds at most. Past it those idle longest make room, so a client opening
/// sessions without end costs others theirs only once this many are live at once.
const MAX_SESSIONS: usize = 65536;

impl Sessions {
    pub fn new(timeout: Duration, block: Option<Rc<Block>>) -> Sessions {
        Sessions {
            entries: Mutex::default(),
            timeout,
            block: block.map(|block| Block::clone(&block)),
            next_id: Mutex::new(0),
        }
    }

    /// Runs `f` on the session of `id`, making it with `make` when there is none.
    pub fn with<R>(
        &self,
        id: u64,
        make: impl FnOnce() -> io::Result<ServerSession>,
        f: impl FnOnce(&mut ServerSession) -> R,
    ) -> io::Result<R> {
        let now = Instant::now();
        let mut table = lock(&self.entries);
        if let Some(session) = table.sessions.get_mut(&id)
            && now.duration_since(session.seen) < self.timeout
        {
            session.seen = now;
            return Ok(f(session));
        }
        let mut session = make()?;
        session.seen = now;
        let result = f(&mut session);
        let table = &mut *table;
        // Expired sessions go at most once a second: a walk per packet would cost every packet.
        if table
            .swept
            .is_none_or(|at| now.duration_since(at) >= Duration::from_secs(1))
        {
            table
                .sessions
                .retain(|_, session| now.duration_since(session.seen) < self.timeout);
            table.swept = Some(now);
        }
        // A sixteenth goes at once, so that a walk of the table is paid once per thousands of
        // new sessions, not by each one.
        if table.sessions.len() >= MAX_SESSIONS && !table.sessions.contains_key(&id) {
            let mut seen: Vec<Instant> = table
                .sessions
                .values()
                .map(|session| session.seen)
                .collect();
            let (_, &mut cut, _) = seen.select_nth_unstable(MAX_SESSIONS / 16);
            table.sessions.retain(|_, session| session.seen > cut);
        }
        table.sessions.insert(id, session);
        Ok(result)
    }

    /// The block every client header is made with.
    pub fn block(&self) -> Option<&crypto::Block> {
        self.block.as_ref()
    }

    /// A session id no client is using, which a server's reply is sealed under.
    pub fn next_id(&self) -> io::Result<u64> {
        let mut counter = lock(&self.next_id);
        if *counter == 0 {
            let mut bytes = [0u8; 8];
            fill_random(&mut bytes)?;
            *counter = u64::from_be_bytes(bytes) | 1;
        } else {
            *counter = counter.wrapping_add(1);
        }
        Ok(*counter)
    }
}

/// Seals one client datagram: `address || payload`.
pub fn seal_client(
    method: &Method,
    psk: &[u8],
    session_id: u64,
    packet_id: u64,
    destination: &Destination,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    match method {
        Method::Legacy { .. } => {
            let salt_len = method.salt_len();
            let mut salt = vec![0u8; salt_len];
            fill_random(&mut salt)?;
            let cipher = method.stream_cipher(&[], &salt);
            let mut plain =
                Vec::with_capacity(destination.written_len(Variant::SHADOWSOCKS) + payload.len());
            destination.write(Variant::SHADOWSOCKS, &mut plain)?;
            plain.extend_from_slice(payload);
            let mut out = salt;
            out.extend_from_slice(&cipher.seal(&vec![0u8; cipher.nonce_len()], &plain));
            Ok(out)
        }
        Method::S2022 { .. } => {
            let padding = padding_for(destination, payload.len())?;
            let mut plain = Vec::with_capacity(
                1 + 8 + 2 + padding + destination.written_len(Variant::SHADOWSOCKS) + payload.len(),
            );
            plain.push(HEADER_CLIENT);
            plain.extend_from_slice(&method.timestamp().to_be_bytes());
            plain.extend_from_slice(&(padding as u16).to_be_bytes());
            plain.resize(plain.len() + padding, 0);
            destination.write(Variant::SHADOWSOCKS, &mut plain)?;
            plain.extend_from_slice(payload);
            seal_2022(method, psk, session_id, packet_id, &plain, true)
        }
    }
}

/// The identity headers a multi-user datagram carries, one per PSK before the last: the next
/// PSK's hash, XORed with the plain header and sealed under the previous PSK's block, as
/// `shadowaead_2022`'s `WritePacket` does it. The server opens the first with its own PSK.
fn identity_headers(
    method: &Method,
    psks: &[Vec<u8>],
    header: &[u8; BLOCK],
) -> io::Result<Vec<u8>> {
    if method.method_2022().is_none() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity((psks.len() - 1) * BLOCK);
    for pair in psks.windows(2) {
        let Some(block) = method.udp_block(&pair[0]) else {
            return Err(invalid("identity headers need an AES method"));
        };
        let mut header = xor(&crypto::psk_hash(&pair[1]), header);
        block.encrypt(&mut header);
        out.extend_from_slice(&header);
    }
    Ok(out)
}

fn xor(a: &[u8; BLOCK], b: &[u8; BLOCK]) -> [u8; BLOCK] {
    let mut out = [0u8; BLOCK];
    for index in 0..BLOCK {
        out[index] = a[index] ^ b[index];
    }
    out
}

/// Seals one server datagram: the same body shape with the client's session id, under a session
/// id of the server's own.
pub fn seal_server(
    method: &Method,
    psk: &[u8],
    session_id: u64,
    packet_id: u64,
    client_session: u64,
    destination: &Destination,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    match method {
        Method::Legacy { .. } => {
            let salt_len = method.salt_len();
            let mut salt = vec![0u8; salt_len];
            fill_random(&mut salt)?;
            let cipher = method.stream_cipher(&[], &salt);
            let mut plain =
                Vec::with_capacity(destination.written_len(Variant::SHADOWSOCKS) + payload.len());
            destination.write(Variant::SHADOWSOCKS, &mut plain)?;
            plain.extend_from_slice(payload);
            let mut out = salt;
            out.extend_from_slice(&cipher.seal(&vec![0u8; cipher.nonce_len()], &plain));
            Ok(out)
        }
        Method::S2022 { .. } => {
            let padding = padding_for(destination, payload.len())?;
            let mut plain = Vec::with_capacity(
                1 + 8
                    + 8
                    + 2
                    + padding
                    + destination.written_len(Variant::SHADOWSOCKS)
                    + payload.len(),
            );
            plain.push(HEADER_SERVER);
            plain.extend_from_slice(&method.timestamp().to_be_bytes());
            plain.extend_from_slice(&client_session.to_be_bytes());
            plain.extend_from_slice(&(padding as u16).to_be_bytes());
            plain.resize(plain.len() + padding, 0);
            destination.write(Variant::SHADOWSOCKS, &mut plain)?;
            plain.extend_from_slice(payload);
            seal_2022(method, psk, session_id, packet_id, &plain, true)
        }
    }
}

/// The 2022 envelope: the 16-byte header the cipher hides, then the sealed body.
fn seal_2022(
    method: &Method,
    psk: &[u8],
    session_id: u64,
    packet_id: u64,
    plain: &[u8],
    _client: bool,
) -> io::Result<Vec<u8>> {
    let Some(m) = method.method_2022() else {
        return Err(invalid("not a 2022 method"));
    };
    let mut out = Vec::with_capacity(16 + plain.len() + TAG + 24);
    if m == crypto::Method::ChaCha {
        // The chacha form has no block cipher: a random 24-byte nonce prefixes the packet and
        // seals everything after it under the PSK itself.
        let cipher = method
            .udp_cipher(psk, session_id)
            .ok_or_else(|| invalid("no udp cipher"))?;
        let mut nonce = vec![0u8; 24];
        fill_random(&mut nonce)?;
        // The header is inside the seal here: there is no block cipher to hide it separately.
        let mut message = Vec::with_capacity(16 + plain.len());
        message.extend_from_slice(&session_id.to_be_bytes());
        message.extend_from_slice(&packet_id.to_be_bytes());
        message.extend_from_slice(plain);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&cipher.seal(&nonce, &message));
        return Ok(out);
    }
    let cipher = method
        .udp_cipher(psk, session_id)
        .ok_or_else(|| invalid("no udp cipher"))?;
    let mut header = [0u8; BLOCK];
    header[..8].copy_from_slice(&session_id.to_be_bytes());
    header[8..].copy_from_slice(&packet_id.to_be_bytes());
    // The body is sealed under a nonce taken from the plain header, before the header is hidden.
    let nonce: Vec<u8> = header[4..16].to_vec();
    let sealed = cipher.seal(&nonce, plain);
    // The layout is the header, then one identity block per PSK before the last, then the body.
    // The body is sealed first, because the identity blocks are XORed with the header while it is
    // still plain; the header is hidden last.
    let identities = identity_headers(method, method.psks(), &header)?;
    // The header is hidden under the *first* PSK, the server's: a multi-user client sends it as
    // `server:user`, and the server opens the header before it knows the user.
    let server_psk = method.psks().first().map(Vec::as_slice).unwrap_or(psk);
    let Some(block) = method.udp_block(server_psk) else {
        return Err(invalid("no udp block"));
    };
    block.encrypt(&mut header);
    out.extend_from_slice(&header);
    out.extend_from_slice(&identities);
    out.extend_from_slice(&sealed);
    Ok(out)
}

fn padding_for(destination: &Destination, payload_len: usize) -> io::Result<usize> {
    if destination.port() != 53 || payload_len >= MAX_PADDING {
        return Ok(0);
    }
    let mut bytes = [0u8; 2];
    fill_random(&mut bytes)?;
    Ok(usize::from(u16::from_be_bytes(bytes)) % (MAX_PADDING - payload_len) + 1)
}

/// A datagram opened from a client, with what a server needs to answer it.
#[derive(Debug)]
pub struct Opened {
    pub destination: Destination,
    pub payload: Vec<u8>,
    pub session_id: u64,
    pub packet_id: u64,
}

impl Opened {
    /// Opens a client datagram with a single-key server.
    pub fn client(
        method: &Method,
        psk: &[u8],
        datagram: &[u8],
        sessions: &Sessions,
    ) -> io::Result<Opened> {
        match method {
            Method::Legacy { .. } => open_legacy(method, datagram),
            Method::S2022 { .. } => open_2022(method, psk, datagram, sessions, 0),
        }
    }

    /// Opens a client datagram against a user's PSK, once the identity header has named the user.
    /// `identities` is how many blocks precede the body: one per PSK before the user's, which the
    /// server knows from the user list, not from its own single key.
    pub fn multi(
        method: &Method,
        psk: &[u8],
        identities: usize,
        datagram: &[u8],
        sessions: &Sessions,
    ) -> io::Result<Opened> {
        open_2022(method, psk, datagram, sessions, identities)
    }
}

fn open_legacy(method: &Method, datagram: &[u8]) -> io::Result<Opened> {
    let salt_len = method.salt_len();
    if datagram.len() < salt_len + TAG {
        return Err(invalid("packet too short"));
    }
    let cipher = method.stream_cipher(&[], &datagram[..salt_len]);
    let plain = cipher
        .open(&vec![0u8; cipher.nonce_len()], &datagram[salt_len..])
        .ok_or_else(crate::crypto::bad_chunk)?;
    let (destination, used) = Destination::read(Variant::SHADOWSOCKS, &plain)
        .map_err(address_error)?
        .ok_or_else(|| invalid("truncated packet"))?;
    Ok(Opened {
        destination,
        payload: plain[used..].to_vec(),
        session_id: 0,
        packet_id: 0,
    })
}

fn open_2022(
    method: &Method,
    psk: &[u8],
    datagram: &[u8],
    sessions: &Sessions,
    identity_blocks: usize,
) -> io::Result<Opened> {
    if datagram.len() < MIN_DATAGRAM {
        return Err(invalid("packet too short"));
    }
    let Some(m) = method.method_2022() else {
        return Err(invalid("not a 2022 method"));
    };
    let (session_id, packet_id, plain, _) = if m == crypto::Method::ChaCha {
        let cipher = method
            .udp_cipher(psk, 0)
            .ok_or_else(|| invalid("no udp cipher"))?;
        if datagram.len() < 24 + MIN_DATAGRAM {
            return Err(invalid("packet too short"));
        }
        let nonce = &datagram[..24];
        let body = &datagram[24..];
        let plain = cipher
            .open(nonce, body)
            .ok_or_else(crate::crypto::bad_chunk)?;
        let session_id = u64::from_be_bytes(plain[..8].try_into().expect("eight bytes"));
        let packet_id = u64::from_be_bytes(plain[8..16].try_into().expect("eight bytes"));
        (session_id, packet_id, plain[16..].to_vec(), ())
    } else {
        let Some(block) = sessions.block() else {
            return Err(invalid("no udp block"));
        };
        // A multi-user datagram carries one identity block per PSK before the last; the server
        // opened the first already and the rest belong to the chain, so they are skipped here.
        let identities = identity_blocks * BLOCK;
        if datagram.len() < BLOCK + identities + TAG {
            return Err(invalid("packet too short"));
        }
        let mut header = [0u8; BLOCK];
        header.copy_from_slice(&datagram[..BLOCK]);
        block.decrypt(&mut header);
        let session_id = u64::from_be_bytes(header[..8].try_into().expect("eight bytes"));
        let packet_id = u64::from_be_bytes(header[8..].try_into().expect("eight bytes"));
        let cipher = method
            .udp_cipher(psk, session_id)
            .ok_or_else(|| invalid("no udp cipher"))?;
        let nonce = &header[4..16];
        // The identity blocks precede the body; the first of them is the one the server opened.
        let body = &datagram[BLOCK + identities..];
        let plain = cipher
            .open(nonce, body)
            .ok_or_else(crate::crypto::bad_chunk)?;
        (session_id, packet_id, plain, ())
    };
    // The header is checked before the id is recorded: a stale or forged packet must not take a
    // place in the window that a real one could have used.
    check_header(&plain, HEADER_CLIENT, method.timestamp())?;
    // The packet id must be new: a repeat is a replay, and sing-shadowsocks drops it.
    sessions.with(
        session_id,
        || fresh_session(method, psk, session_id),
        |session| {
            if !session.window.check(packet_id) {
                return Err(invalid("packet id not unique"));
            }
            session.window.add(packet_id);
            Ok(())
        },
    )??;
    let mut at = 1 + 8;
    let Some(&[high, low]) = plain.get(at..at + 2) else {
        return Err(invalid("packet too short"));
    };
    let padding_len = usize::from(u16::from_be_bytes([high, low]));
    at += 2;
    if plain.len() < at + padding_len {
        return Err(invalid("packet too short"));
    }
    at += padding_len;
    let (destination, used) = Destination::read(Variant::SHADOWSOCKS, &plain[at..])
        .map_err(address_error)?
        .ok_or_else(|| invalid("truncated packet"))?;
    Ok(Opened {
        destination,
        payload: plain[at + used..].to_vec(),
        session_id,
        packet_id,
    })
}

fn fresh_session(method: &Method, psk: &[u8], session_id: u64) -> io::Result<ServerSession> {
    let block = method.udp_block(psk).map(|block| Block::clone(&block));
    let cipher = method
        .udp_cipher(psk, session_id)
        .ok_or_else(|| invalid("no udp cipher"))?;
    Ok(ServerSession {
        cipher: Cipher::clone(&cipher),
        block,
        window: Window::default(),
        reply_id: 0,
        next_packet: 0,
        reply_block: None,
        reply_cipher: None,
        seen: Instant::now(),
    })
}
/// Opens a server's reply on a client: the address the packet came from, and its payload.
pub fn open_reply(
    method: &Method,
    psk: &[u8],
    datagram: &[u8],
    session: &mut ClientSession,
) -> io::Result<(Destination, Vec<u8>)> {
    match method {
        Method::Legacy { .. } => {
            let opened = open_legacy(method, datagram)?;
            Ok((opened.destination, opened.payload))
        }
        Method::S2022 { .. } => open_server_2022(method, psk, datagram, session),
    }
}

/// What a client remembers of the server's side of its flow: the session it reads and the one it
/// read before, with a window each, so a repeated or reordered packet is caught.
#[derive(Clone, Default)]
pub struct ClientSession {
    pub session_id: u64,
    pub last_session_id: u64,
    pub window: Window,
    pub last_window: Window,
    /// When the previous session was last seen, in seconds since the epoch.
    pub last_seen: u64,
    /// The client's own session id, which a server echoes back.
    pub local_id: u64,
}

fn open_server_2022(
    method: &Method,
    psk: &[u8],
    datagram: &[u8],
    session: &mut ClientSession,
) -> io::Result<(Destination, Vec<u8>)> {
    let Some(m) = method.method_2022() else {
        return Err(invalid("not a 2022 method"));
    };
    let (session_id, packet_id, plain) = if m == crypto::Method::ChaCha {
        let cipher = method
            .udp_cipher(psk, 0)
            .ok_or_else(|| invalid("no udp cipher"))?;
        if datagram.len() < 24 + MIN_DATAGRAM {
            return Err(invalid("packet too short"));
        }
        let plain = cipher
            .open(&datagram[..24], &datagram[24..])
            .ok_or_else(crate::crypto::bad_chunk)?;
        let session_id = u64::from_be_bytes(plain[..8].try_into().expect("eight bytes"));
        let packet_id = u64::from_be_bytes(plain[8..16].try_into().expect("eight bytes"));
        (session_id, packet_id, plain[16..].to_vec())
    } else {
        let Some(block) = method.udp_block(psk) else {
            return Err(invalid("no udp block"));
        };
        if datagram.len() < BLOCK + TAG {
            return Err(invalid("packet too short"));
        }
        let mut header = [0u8; BLOCK];
        header.copy_from_slice(&datagram[..BLOCK]);
        block.decrypt(&mut header);
        let session_id = u64::from_be_bytes(header[..8].try_into().expect("eight bytes"));
        let packet_id = u64::from_be_bytes(header[8..].try_into().expect("eight bytes"));
        let cipher = method
            .udp_cipher(psk, session_id)
            .ok_or_else(|| invalid("no udp cipher"))?;
        let nonce = &header[4..16];
        let plain = cipher
            .open(nonce, &datagram[BLOCK..])
            .ok_or_else(crate::crypto::bad_chunk)?;
        (session_id, packet_id, plain)
    };
    // The server's session may change once, and not again within a minute: a client that sees
    // more is being replayed to.
    let now = method.timestamp();
    if session_id == session.session_id {
        if !session.window.check(packet_id) {
            return Err(invalid("packet id not unique"));
        }
    } else if session_id == session.last_session_id && !session.last_window.check(packet_id) {
        return Err(invalid("packet id not unique"));
    }
    check_header(&plain, HEADER_SERVER, now)?;
    if plain.len() < 1 + 8 + 8 + 2 {
        return Err(invalid("packet too short"));
    }
    if session_id == session.session_id {
        session.window.add(packet_id);
    } else if session_id == session.last_session_id {
        session.last_window.add(packet_id);
        session.last_seen = now;
    } else {
        if session.session_id != 0 {
            if now.saturating_sub(session.last_seen) < 60 {
                return Err(invalid(
                    "server session changed more than once during the last minute",
                ));
            }
            session.last_session_id = session.session_id;
            session.last_window = std::mem::take(&mut session.window);
            session.last_seen = now;
        }
        session.session_id = session_id;
        session.window = Window::default();
        session.window.add(packet_id);
    }
    let mut at = 1 + 8;
    let client_session = u64::from_be_bytes(plain[at..at + 8].try_into().expect("eight bytes"));
    at += 8;
    if client_session != session.local_id {
        return Err(invalid("bad client session id"));
    }
    let padding_len = usize::from(u16::from_be_bytes([plain[at], plain[at + 1]]));
    at += 2;
    if plain.len() < at + padding_len {
        return Err(invalid("packet too short"));
    }
    at += padding_len;
    let (destination, used) = Destination::read(Variant::SHADOWSOCKS, &plain[at..])
        .map_err(address_error)?
        .ok_or_else(|| invalid("truncated packet"))?;
    Ok((destination, plain[at + used..].to_vec()))
}

/// A client's UDP flow: a connected socket to the server and the session state its packets need.
pub struct ClientPacketConn {
    socket: UdpSocket,
    method: Method,
    psk: Vec<u8>,
    destination: Destination,
    flow: Mutex<ClientFlow>,
}

struct ClientFlow {
    session_id: u64,
    packet_id: u64,
    server: ClientSession,
}

impl ClientPacketConn {
    pub fn new(
        socket: UdpSocket,
        method: Method,
        destination: Destination,
    ) -> io::Result<ClientPacketConn> {
        let psk = method.client_psk().to_vec();
        let mut bytes = [0u8; 8];
        fill_random(&mut bytes)?;
        let id = u64::from_be_bytes(bytes);
        let server = ClientSession {
            local_id: id,
            ..ClientSession::default()
        };
        Ok(ClientPacketConn {
            socket,
            method,
            psk,
            destination,
            flow: Mutex::new(ClientFlow {
                session_id: id,
                packet_id: 0,
                server,
            }),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// Seals one packet to the server, carrying `destination`. A flow may carry several: the
    /// relay hands each packet the destination the inbound saw, not the one the flow was opened
    /// for.
    pub fn seal_to(&self, payload: &[u8], destination: &Destination) -> io::Result<Vec<u8>> {
        let (id, packet_id) = {
            let mut flow = lock(&self.flow);
            flow.packet_id = flow.packet_id.wrapping_add(1);
            (flow.session_id, flow.packet_id)
        };
        seal_client(&self.method, &self.psk, id, packet_id, destination, payload)
    }

    /// Seals one packet to the flow's own destination.
    pub fn seal(&self, payload: &[u8]) -> io::Result<Vec<u8>> {
        self.seal_to(payload, &self.destination)
    }

    /// The session a reply's destination is attributed to when its envelope does not carry one.
    pub fn destination(&self) -> &Destination {
        &self.destination
    }

    /// Opens a reply, which carries the destination it came from.
    pub fn open(&self, datagram: &[u8]) -> io::Result<(Destination, Vec<u8>)> {
        let mut flow = lock(&self.flow);
        let ClientFlow { server, .. } = &mut *flow;
        open_reply(&self.method, &self.psk, datagram, server)
    }
}

/// The packets a 2022 server sends back: one session per client session id, with its own id.
pub struct ServerWriter {
    sessions: std::sync::Arc<Sessions>,
    id: u64,
    packet_id: u64,
}

impl ServerWriter {
    pub fn new(sessions: std::sync::Arc<Sessions>) -> ServerWriter {
        ServerWriter {
            sessions,
            id: 0,
            packet_id: 0,
        }
    }

    pub fn seal(
        &mut self,
        method: &Method,
        psk: &[u8],
        client_session: u64,
        destination: &Destination,
        payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        if self.id == 0 {
            self.id = self.sessions.next_id()?;
        }
        self.packet_id = self.packet_id.wrapping_add(1);
        seal_server(
            method,
            psk,
            self.id,
            self.packet_id,
            client_session,
            destination,
            payload,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn psk_128() -> String {
        base64::engine::general_purpose::STANDARD.encode([7u8; 16])
    }

    fn sessions(method: &Method) -> Sessions {
        let psk = method.client_psk().to_vec();
        Sessions::new(Duration::from_secs(60), method.udp_block(&psk))
    }

    /// A peer holding the key can seal any plaintext: each prefix of a valid one, and each with a
    /// byte garbled, opens to an error or a packet on either side, for every kind of method.
    #[test]
    fn hostile_plaintexts_are_errors() {
        let chacha = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        let methods = [
            Method::parse("aes-256-gcm", "password").unwrap(),
            Method::parse("2022-blake3-aes-128-gcm", &psk_128()).unwrap(),
            Method::parse("2022-blake3-chacha20-poly1305", &chacha).unwrap(),
        ];
        let destination = Destination::Domain("example.com".into(), 53);
        let mut address = Vec::new();
        destination
            .write(Variant::SHADOWSOCKS, &mut address)
            .unwrap();
        for method in methods {
            let psk = method.client_psk().to_vec();
            let sessions = sessions(&method);
            let mut packet_id = 0;
            for header in [HEADER_CLIENT, HEADER_SERVER] {
                let mut plain = Vec::new();
                if method.method_2022().is_some() {
                    plain.push(header);
                    plain.extend_from_slice(
                        &ours_clock::Clock::default().unix_seconds().to_be_bytes(),
                    );
                    if header == HEADER_SERVER {
                        plain.extend_from_slice(&42u64.to_be_bytes());
                    }
                    plain.extend_from_slice(&[0, 3, 0, 0, 0]);
                }
                plain.extend_from_slice(&address);
                plain.extend_from_slice(b"query");
                let seal = |plain: &[u8], packet_id: u64| match method {
                    Method::Legacy { .. } => {
                        let salt = vec![3u8; method.salt_len()];
                        let cipher = method.stream_cipher(&[], &salt);
                        [salt, cipher.seal(&vec![0u8; cipher.nonce_len()], plain)].concat()
                    }
                    Method::S2022 { .. } => {
                        seal_2022(&method, &psk, 7, packet_id, plain, true).unwrap()
                    }
                };
                packet_id += 1;
                let valid = match header {
                    HEADER_CLIENT => {
                        Opened::client(&method, &psk, &seal(&plain, packet_id), &sessions)
                            .map(|opened| opened.payload)
                    }
                    _ => open_reply(
                        &method,
                        &psk,
                        &seal(&plain, packet_id),
                        &mut ClientSession {
                            local_id: 42,
                            ..ClientSession::default()
                        },
                    )
                    .map(|(_, payload)| payload),
                };
                assert_eq!(valid.unwrap(), b"query");
                ours_testkit::hostile_inputs(&plain, |plain| {
                    packet_id += 1;
                    let datagram = seal(plain, packet_id);
                    let _ = Opened::client(&method, &psk, &datagram, &sessions);
                    let _ = open_reply(
                        &method,
                        &psk,
                        &datagram,
                        &mut ClientSession {
                            local_id: 42,
                            ..ClientSession::default()
                        },
                    );
                });
            }
        }
    }

    /// A session keeps its replay window while more than the old 1024 others are live: one
    /// client opening sessions does not reset everybody else's.
    #[test]
    fn many_live_sessions_keep_each_one_s_window() {
        let method = Method::parse("2022-blake3-aes-128-gcm", &psk_128()).unwrap();
        let psk = method.client_psk().to_vec();
        let sessions = sessions(&method);
        let make = |id| {
            let (method, psk) = (&method, &psk);
            move || fresh_session(method, psk, id)
        };
        sessions
            .with(1, make(1), |session| session.window.add(5))
            .unwrap();
        for id in 2..=4096 {
            sessions.with(id, make(id), |_| ()).unwrap();
        }
        let repeat = sessions
            .with(1, make(1), |session| session.window.check(5))
            .unwrap();
        assert!(!repeat, "the first session lost its window to 4095 others");
    }

    /// A full table lets the sessions idle longest go, never the one just used.
    #[test]
    fn a_full_table_keeps_the_sessions_in_use() {
        let method = Method::parse("2022-blake3-aes-128-gcm", &psk_128()).unwrap();
        let psk = method.client_psk().to_vec();
        let sessions = sessions(&method);
        for id in 1..=MAX_SESSIONS as u64 {
            sessions
                .with(id, || fresh_session(&method, &psk, id), |_| ())
                .unwrap();
        }
        sessions
            .with(1, || unreachable!(), |session| session.window.add(5))
            .unwrap();
        let next = MAX_SESSIONS as u64 + 1;
        sessions
            .with(next, || fresh_session(&method, &psk, next), |_| ())
            .unwrap();
        let table = lock(&sessions.entries);
        assert!(
            table.sessions.len() <= MAX_SESSIONS,
            "{}",
            table.sessions.len()
        );
        assert!(
            table.sessions.contains_key(&next),
            "the new session is kept"
        );
        assert!(
            !table.sessions[&1].window.check(5),
            "the session used last lost its window"
        );
        assert!(
            !table.sessions.contains_key(&2),
            "the session idle longest is let go"
        );
    }

    #[test]
    fn a_legacy_datagram_round_trips() {
        let method = Method::parse("aes-256-gcm", "password").unwrap();
        let destination = Destination::Domain("example.com".into(), 53);
        let datagram = seal_client(&method, &[], 0, 0, &destination, b"query").unwrap();
        let opened = Opened::client(&method, &[], &datagram, &sessions(&method)).unwrap();
        assert_eq!(
            (opened.destination, opened.payload),
            (destination, b"query".to_vec())
        );
    }

    #[test]
    fn a_2022_aes_datagram_round_trips_and_checks_its_packet_id() {
        let method = Method::parse("2022-blake3-aes-128-gcm", &psk_128()).unwrap();
        let psk = method.client_psk().to_vec();
        let sessions = sessions(&method);
        let destination = Destination::Socket("192.0.2.1:53".parse().unwrap());
        let datagram = seal_client(&method, &psk, 42, 1, &destination, b"query").unwrap();
        let opened = Opened::client(&method, &psk, &datagram, &sessions).unwrap();
        assert_eq!(opened.destination, destination);
        assert_eq!(opened.payload, b"query");
        assert_eq!((opened.session_id, opened.packet_id), (42, 1));
        let replay = Opened::client(&method, &psk, &datagram, &sessions);
        assert!(replay.is_err(), "a repeated packet id is refused");
    }

    #[test]
    fn a_2022_chacha_datagram_round_trips() {
        let psk = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        let method = Method::parse("2022-blake3-chacha20-poly1305", &psk).unwrap();
        let key = method.client_psk().to_vec();
        let sessions = sessions(&method);
        let destination = Destination::Domain("example.com".into(), 443);
        let datagram = seal_client(&method, &key, 7, 1, &destination, b"payload").unwrap();
        let opened = Opened::client(&method, &key, &datagram, &sessions).unwrap();
        assert_eq!(
            (opened.destination, opened.payload),
            (destination, b"payload".to_vec())
        );
    }

    #[test]
    fn a_2022_server_reply_round_trips() {
        let method = Method::parse("2022-blake3-aes-128-gcm", &psk_128()).unwrap();
        let psk = method.client_psk().to_vec();
        let destination = Destination::Socket("192.0.2.1:53".parse().unwrap());
        let datagram = seal_server(&method, &psk, 99, 5, 42, &destination, b"answer").unwrap();
        let mut session = ClientSession {
            local_id: 42,
            ..ClientSession::default()
        };
        let (from, payload) = open_reply(&method, &psk, &datagram, &mut session).unwrap();
        assert_eq!((from, payload), (destination, b"answer".to_vec()));
    }

    /// A reply is taken once, for the client session it names, and from a server that changes its
    /// session no more than once a minute.
    #[test]
    fn a_replayed_or_foreign_reply_is_refused() {
        let method = Method::parse("2022-blake3-aes-128-gcm", &psk_128()).unwrap();
        let psk = method.client_psk().to_vec();
        let from = Destination::Socket("192.0.2.1:53".parse().unwrap());
        let reply = |server, packet, client| {
            seal_server(&method, &psk, server, packet, client, &from, b"answer").unwrap()
        };
        let mut session = ClientSession {
            local_id: 42,
            ..ClientSession::default()
        };
        let mut open = |datagram: Vec<u8>| {
            open_reply(&method, &psk, &datagram, &mut session)
                .map(drop)
                .map_err(|error| error.to_string())
        };
        let repeated = Err("packet id not unique".to_string());
        assert_eq!(open(reply(1, 2, 42)), Ok(()));
        assert_eq!(open(reply(1, 1, 42)), Ok(()), "a late packet");
        assert_eq!(open(reply(1, 2, 42)), repeated);
        assert!(open(reply(1, 3, 43)).is_err(), "another client's reply");
        assert_eq!(open(reply(2, 1, 42)), Ok(()), "the server restarted");
        assert_eq!(open(reply(1, 4, 42)), Ok(()), "the session before it");
        assert_eq!(open(reply(1, 4, 42)), repeated);
        assert_eq!(open(reply(2, 1, 42)), repeated);
        assert!(
            open(reply(3, 1, 42))
                .unwrap_err()
                .contains("more than once")
        );
        let request = seal_client(&method, &psk, 2, 9, &from, b"answer").unwrap();
        assert!(open(request).is_err(), "a client's packet is no reply");
    }

    /// A stale packet is refused on either side, and takes no place in the window.
    #[test]
    fn a_datagram_from_another_time_is_refused() {
        let method = Method::parse("2022-blake3-aes-128-gcm", &psk_128()).unwrap();
        let psk = method.client_psk().to_vec();
        let clock = ours_clock::Clock::default();
        clock.set_offset(ours_clock::ClockOffset::from_nanos(-60_000_000_000));
        let late = method.clone().with_clock(clock);
        let to = Destination::Socket("192.0.2.1:53".parse().unwrap());
        let sessions = sessions(&method);
        let open = |sealer: &Method| {
            let datagram = seal_client(sealer, &psk, 7, 1, &to, b"query").unwrap();
            Opened::client(&method, &psk, &datagram, &sessions).map(drop)
        };
        assert_eq!(open(&late).unwrap_err().to_string(), "bad timestamp");
        open(&method).expect("the id of the stale packet is still free");
        let reply = seal_server(&late, &psk, 1, 1, 0, &to, b"answer").unwrap();
        let error = open_reply(&method, &psk, &reply, &mut ClientSession::default());
        assert_eq!(error.unwrap_err().to_string(), "bad timestamp");
    }

    #[test]
    fn a_datagram_to_port_53_is_padded_and_one_elsewhere_is_not() {
        let method = Method::parse(
            "2022-blake3-aes-256-gcm",
            &base64::engine::general_purpose::STANDARD.encode([2u8; 32]),
        )
        .unwrap();
        let psk = method.client_psk().to_vec();
        let sessions = sessions(&method);
        let dns = Destination::Socket("192.0.2.1:53".parse().unwrap());
        let web = Destination::Socket("192.0.2.1:443".parse().unwrap());
        let padded = seal_client(&method, &psk, 1, 1, &dns, b"q").unwrap();
        let plain = seal_client(&method, &psk, 1, 2, &web, b"q").unwrap();
        assert!(padded.len() > plain.len(), "a DNS query is padded");
        assert_eq!(
            Opened::client(&method, &psk, &padded, &sessions)
                .unwrap()
                .payload,
            b"q"
        );
        assert_eq!(
            Opened::client(&method, &psk, &plain, &sessions)
                .unwrap()
                .payload,
            b"q"
        );
    }

    #[test]
    fn a_2022_datagram_too_short_for_its_header_is_refused() {
        let aes = Method::parse("2022-blake3-aes-128-gcm", &psk_128()).unwrap();
        let chacha = Method::parse(
            "2022-blake3-chacha20-poly1305",
            &base64::engine::general_purpose::STANDARD.encode([9u8; 32]),
        )
        .unwrap();
        for (name, method) in [("aes", aes), ("chacha", chacha)] {
            let psk = method.client_psk().to_vec();
            for (kind, extra) in [(HEADER_CLIENT, 0), (HEADER_SERVER, 8)] {
                let mut header = vec![kind];
                header
                    .extend_from_slice(&ours_clock::Clock::default().unix_seconds().to_be_bytes());
                for len in 1..header.len() + extra + 2 {
                    let mut plain = header.clone();
                    plain.resize(len, 0);
                    let datagram = seal_2022(&method, &psk, 1, len as u64, &plain, true).unwrap();
                    let opened = if kind == HEADER_CLIENT {
                        Opened::client(&method, &psk, &datagram, &sessions(&method)).map(drop)
                    } else {
                        open_reply(&method, &psk, &datagram, &mut ClientSession::default())
                            .map(drop)
                    };
                    assert!(
                        opened.is_err(),
                        "{name}, header {kind}, {len} bytes of plaintext"
                    );
                }
            }
        }
    }
}
