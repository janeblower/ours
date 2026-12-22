//! A client QUIC connection that starts as Chrome's does (sing-box 1.14.4's ChromeParrot over
//! `sagernet/quic-go`): Chrome's TLS hello from `ours-tls13`, its transport parameters encoded as
//! Chrome encodes them, and the connection IDs, packet numbers, sizes and Initial packets of its
//! first flight.

use std::any::Any;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::BytesMut;
use getrandom::SysRng;
use ours_tls13::quic::{Client, PacketKeys, Secrets};
use quinn::crypto::{
    self, CryptoError, ExportKeyingMaterialError, KeyPair, Keys, UnsupportedVersion,
};
use quinn::{
    ConnectError, ConnectionId, EndpointConfig, Side, TransportConfig, TransportErrorCode,
};
use quinn_proto::TransportError;
use quinn_proto::transport_parameters::TransportParameters;
use rand_core::{Rng, UnwrapErr};
use ring::aead;
use rustls::pki_types::ServerName;

const VERSION_1: u32 = 1;

/// The datagram size Chrome sends, and with an IPv6 socket the 20 bytes less that its header
/// takes over IPv4's.
const PACKET_SIZE: u16 = 1250;
const PACKET_SIZE_IPV6: u16 = PACKET_SIZE - 20;
/// What Chrome is willing to receive, which is not what it sends.
const MAX_UDP_PAYLOAD_SIZE: u16 = 1472;
const INITIAL_DST_CID_LEN: usize = 8;
/// Chrome's initial congestion window, in packets, which it sizes packet numbers by.
const WINDOW_PACKETS: u64 = 32;

const STREAM_WINDOW: u32 = 6 << 20;
const WINDOW: u32 = 15 << 20;
const BIDI_STREAMS: u32 = 100;
const UNI_STREAMS: u32 = 103;
const MAX_DATAGRAM_FRAME_SIZE: u64 = 65536;

/// Parameters Chrome sends that quinn does not: RFC 9368's version_information and Google's
/// connection options.
const VERSION_INFORMATION: u64 = 0x11;
const GOOGLE_CONNECTION_OPTIONS: u64 = 0x3128;
/// quinn's parameters that Chrome sends too; it leaves the others at their defaults.
const KEPT: [u64; 10] = [0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0f, 0x20];
const MAX_DATAGRAM_FRAME_SIZE_ID: u64 = 0x20;

/// The endpoint a Chrome-like client runs on: connection IDs of its own are empty, so it carries
/// one connection, as each of a protocol's sockets does.
pub fn endpoint_config() -> EndpointConfig {
    let mut config = EndpointConfig::default();
    config.cid_generator(|| Box::new(quinn_proto::RandomConnectionIdGenerator::new(0)));
    config
        .max_udp_payload_size(MAX_UDP_PAYLOAD_SIZE)
        .expect("in range");
    config.grease_quic_bit(false);
    config
}

/// Chrome's values over what `config` holds: its flow control windows, stream limits, idle
/// timeout and datagram size for a server at `remote`, and the shape of its first flight.
pub fn transport(config: &mut TransportConfig, remote: SocketAddr) {
    let size = if remote.ip().to_canonical().is_ipv6() {
        PACKET_SIZE_IPV6
    } else {
        PACKET_SIZE
    };
    config.initial_stream_receive_window(Some(STREAM_WINDOW.into()));
    config.initial_receive_window(Some(WINDOW.into()));
    config.max_concurrent_bidi_streams(BIDI_STREAMS.into());
    config.max_concurrent_uni_streams(UNI_STREAMS.into());
    config.max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(
        30_000,
    ))));
    config.initial_mtu(size);
    config.min_mtu(size);
    config.initial_packet_number(1);
    config.chaos_protection(true);
    config.coalesce_packets(false);
    config.handshake_acks_alone(true);
    config.packet_number_window(Some(WINDOW_PACKETS * u64::from(size)));
    config.quic_go(false);
}

/// A client's configuration with Chrome's TLS, sending `sni` in its hello if any.
pub fn client_config(
    tls: Arc<ours_tls13::Config>,
    sni: bool,
    transport: Arc<TransportConfig>,
) -> quinn::ClientConfig {
    let mut config = quinn::ClientConfig::new(Arc::new(OwnTls {
        tls,
        sni,
        parameters: chrome_parameters,
    }));
    config.transport_config(transport);
    config.initial_dst_cid_provider(Arc::new(|| {
        let mut id = [0; INITIAL_DST_CID_LEN];
        UnwrapErr(SysRng).fill_bytes(&mut id);
        ConnectionId::new(&id)
    }));
    config
}

/// A client whose hello is `ours-tls13`'s, carrying quinn's transport parameters as
/// `parameters` encodes them.
pub(crate) struct OwnTls {
    pub(crate) tls: Arc<ours_tls13::Config>,
    pub(crate) sni: bool,
    pub(crate) parameters: fn(&[u8]) -> Vec<u8>,
}

impl crypto::ClientConfig for OwnTls {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        if version != VERSION_1 {
            return Err(UnsupportedVersion.into());
        }
        let name = ServerName::try_from(server_name.to_string())
            .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?;
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        let sni = self.sni.then_some(server_name);
        let client = Client::new(
            Arc::clone(&self.tls),
            sni,
            name,
            (self.parameters)(&encoded),
        );
        Ok(Box::new(Session { client, next: None }))
    }
}

struct Session {
    client: Client,
    /// The 1-RTT secrets of the next key update.
    next: Option<Secrets>,
}

/// What [`quinn::Connection::handshake_data`] holds.
pub struct HandshakeData {
    pub protocol: Option<Vec<u8>>,
}

impl crypto::Session for Session {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        keys(&Secrets::initial(dst_cid), side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.client.transport_parameters()?;
        Some(Box::new(HandshakeData {
            protocol: self.client.alpn().map(<[u8]>::to_vec),
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        let chain = self.client.peer_certificates();
        (!chain.is_empty()).then(|| Box::new(chain.to_vec()) as Box<dyn Any>)
    }

    fn early_crypto(&self) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        self.client.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.client.read(buf).map_err(|error| TransportError {
            code: TransportErrorCode::crypto(error.alert),
            frame: None,
            reason: error.message,
        })
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        match self.client.transport_parameters() {
            Some(mut encoded) => Ok(Some(TransportParameters::read(Side::Client, &mut encoded)?)),
            None => Ok(None),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let secrets = self.client.write(buf)?;
        if !self.client.is_handshaking() && self.next.is_none() {
            self.next = Some(secrets.updated());
        }
        Some(keys(&secrets, Side::Client))
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn crypto::PacketKey>>> {
        let secrets = self.next.as_mut()?;
        let pair = KeyPair {
            local: packet_key(secrets, &secrets.client),
            remote: packet_key(secrets, &secrets.server),
        };
        *secrets = secrets.updated();
        Some(pair)
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        const KEY: [u8; 16] = [
            0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68,
            0xc8, 0x4e,
        ];
        const NONCE: [u8; 12] = [
            0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
        ];
        let Some(tag_start) = payload.len().checked_sub(16) else {
            return false;
        };
        let mut pseudo = Vec::with_capacity(1 + orig_dst_cid.len() + header.len() + payload.len());
        pseudo.push(orig_dst_cid.len() as u8);
        pseudo.extend_from_slice(orig_dst_cid);
        pseudo.extend_from_slice(header);
        let tag_start = tag_start + pseudo.len();
        pseudo.extend_from_slice(payload);
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_128_GCM, &KEY).expect("16 bytes"),
        );
        let (aad, tag) = pseudo.split_at_mut(tag_start);
        key.open_in_place(
            aead::Nonce::assume_unique_for_key(NONCE),
            aead::Aad::from(aad),
            tag,
        )
        .is_ok()
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.client
            .export(output, label, context)
            .then_some(())
            .ok_or(ExportKeyingMaterialError)
    }
}

/// quinn's transport parameters, `encoded`, as Chrome encodes them (`marshalChrome`): the ones
/// it sends of quinn's, with version_information, google_connection_options and a GREASE one
/// of a long ID added, in a random order.
fn chrome_parameters(encoded: &[u8]) -> Vec<u8> {
    let mut parameters: Vec<Vec<u8>> = Vec::with_capacity(14);
    let mut reader = encoded;
    while let (Some(id), Some(length)) = (varint(&mut reader), varint(&mut reader)) {
        let Some(value) = reader.get(..length as usize) else {
            break;
        };
        reader = &reader[length as usize..];
        if !KEPT.contains(&id) {
            continue;
        }
        if id == MAX_DATAGRAM_FRAME_SIZE_ID {
            // Chrome's limit is one past quinn's ceiling; a frame that size could not arrive in
            // a datagram anyway.
            parameters.push(parameter(id, &encode_varint(MAX_DATAGRAM_FRAME_SIZE)));
            continue;
        }
        parameters.push(parameter(id, value));
    }

    let mut grease_version = [0u8; 4];
    UnwrapErr(SysRng).fill_bytes(&mut grease_version);
    let grease_version = grease_version.map(|byte| byte & 0xf0 | 0x0a);
    let mut available = [VERSION_1.to_be_bytes(), grease_version];
    if UnwrapErr(SysRng).next_u32() & 1 == 1 {
        available.swap(0, 1);
    }
    let mut versions = VERSION_1.to_be_bytes().to_vec();
    available
        .iter()
        .for_each(|version| versions.extend_from_slice(version));
    parameters.push(parameter(VERSION_INFORMATION, &versions));
    parameters.push(parameter(GOOGLE_CONNECTION_OPTIONS, b"ORIG"));

    // A reserved ID, 31 * N + 27, large enough to take a varint's full eight bytes.
    const N_MIN: u64 = ((1u64 << 30) - 27).div_ceil(31);
    const N_MAX: u64 = ((1 << 62) - 1 - 27) / 31;
    let id = 31 * (N_MIN + UnwrapErr(SysRng).next_u64() % (N_MAX - N_MIN)) + 27;
    let mut value = vec![0; (UnwrapErr(SysRng).next_u32() % 16) as usize];
    UnwrapErr(SysRng).fill_bytes(&mut value);
    parameters.push(parameter(id, &value));

    for i in (1..parameters.len()).rev() {
        parameters.swap(i, (UnwrapErr(SysRng).next_u64() % (i as u64 + 1)) as usize);
    }
    parameters.concat()
}

fn parameter(id: u64, value: &[u8]) -> Vec<u8> {
    let mut out = encode_varint(id);
    out.extend_from_slice(&encode_varint(value.len() as u64));
    out.extend_from_slice(value);
    out
}

fn varint(reader: &mut &[u8]) -> Option<u64> {
    let first = *reader.first()?;
    let length = 1 << (first >> 6);
    let bytes = reader.get(..length)?;
    let value = bytes[1..]
        .iter()
        .fold(u64::from(first & 0x3f), |value, &byte| {
            (value << 8) | u64::from(byte)
        });
    *reader = &reader[length..];
    Some(value)
}

fn encode_varint(value: u64) -> Vec<u8> {
    match value {
        0..0x40 => vec![value as u8],
        0x40..0x4000 => (value as u16 | 0x4000).to_be_bytes().to_vec(),
        0x4000..0x4000_0000 => (value as u32 | 0x8000_0000).to_be_bytes().to_vec(),
        _ => (value | 0xc000_0000_0000_0000).to_be_bytes().to_vec(),
    }
}

fn keys(secrets: &Secrets, side: Side) -> Keys {
    let (local, remote) = match side {
        Side::Client => (&secrets.client, &secrets.server),
        Side::Server => (&secrets.server, &secrets.client),
    };
    let (local, remote) = (secrets.keys(local), secrets.keys(remote));
    Keys {
        header: KeyPair {
            local: header_key(secrets, &local),
            remote: header_key(secrets, &remote),
        },
        packet: KeyPair {
            local: PacketKey::boxed(secrets, &local),
            remote: PacketKey::boxed(secrets, &remote),
        },
    }
}

fn packet_key(secrets: &Secrets, secret: &[u8]) -> Box<dyn crypto::PacketKey> {
    PacketKey::boxed(secrets, &secrets.keys(secret))
}

fn header_key(secrets: &Secrets, keys: &PacketKeys) -> Box<dyn crypto::HeaderKey> {
    let algorithm = if std::ptr::eq(secrets.suite.aead, &aead::CHACHA20_POLY1305) {
        &aead::quic::CHACHA20
    } else if secrets.suite.aead.key_len() == 32 {
        &aead::quic::AES_256
    } else {
        &aead::quic::AES_128
    };
    Box::new(HeaderKey(
        aead::quic::HeaderProtectionKey::new(algorithm, &keys.header)
            .expect("key of the suite's length"),
    ))
}

struct PacketKey {
    key: aead::LessSafeKey,
    iv: [u8; 12],
    chacha: bool,
}

impl PacketKey {
    fn boxed(secrets: &Secrets, keys: &PacketKeys) -> Box<dyn crypto::PacketKey> {
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(secrets.suite.aead, &keys.key)
                .expect("key of the suite's length"),
        );
        Box::new(PacketKey {
            key,
            iv: keys.iv,
            chacha: std::ptr::eq(secrets.suite.aead, &aead::CHACHA20_POLY1305),
        })
    }

    fn nonce(&self, packet: u64) -> aead::Nonce {
        let mut nonce = self.iv;
        for (byte, number) in nonce[4..].iter_mut().zip(packet.to_be_bytes()) {
            *byte ^= number;
        }
        aead::Nonce::assume_unique_for_key(nonce)
    }
}

impl crypto::PacketKey for PacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload) = buf.split_at_mut(header_len);
        let (plain, tag) = payload.split_at_mut(payload.len() - self.tag_len());
        let sealed = self
            .key
            .seal_in_place_separate_tag(self.nonce(packet), aead::Aad::from(header), plain)
            .expect("in limits");
        tag.copy_from_slice(sealed.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let length = self
            .key
            .open_in_place(
                self.nonce(packet),
                aead::Aad::from(header),
                payload.as_mut(),
            )
            .map_err(|_| CryptoError)?
            .len();
        payload.truncate(length);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        16
    }

    // RFC 9001, section 6.6.
    fn confidentiality_limit(&self) -> u64 {
        if self.chacha { u64::MAX } else { 1 << 23 }
    }

    fn integrity_limit(&self) -> u64 {
        if self.chacha { 1 << 36 } else { 1 << 52 }
    }
}

struct HeaderKey(aead::quic::HeaderProtectionKey);

impl HeaderKey {
    fn mask(&self, pn_offset: usize, packet: &mut [u8], encrypt: bool) {
        let sample = &packet[pn_offset + 4..pn_offset + 4 + self.0.algorithm().sample_len()];
        let mask = self.0.new_mask(sample).expect("sample of the right size");
        let bits = if packet[0] & 0x80 != 0 { 0x0f } else { 0x1f };
        let length = if encrypt {
            packet[0] & 0x03
        } else {
            (packet[0] ^ mask[0] & bits) & 0x03
        } as usize
            + 1;
        packet[0] ^= mask[0] & bits;
        for (byte, mask) in packet[pn_offset..pn_offset + length]
            .iter_mut()
            .zip(&mask[1..])
        {
            *byte ^= mask;
        }
    }
}

impl crypto::HeaderKey for HeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.mask(pn_offset, packet, false);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.mask(pn_offset, packet, true);
    }

    fn sample_size(&self) -> usize {
        self.0.algorithm().sample_len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_are_chromes() {
        let mut quinns = Vec::new();
        for (id, value) in [
            (0x01u64, &[0x80, 0, 0x75, 0x30][..]),
            (0x0a, &[2]),
            (0x20, &[0x80, 0, 0xff, 0xff]),
            (0x2ab2, &[]),
            (0x0f, &[]),
        ] {
            quinns.extend(parameter(id, value));
        }
        let mut orders = std::collections::HashSet::new();
        for _ in 0..16 {
            let encoded = chrome_parameters(&quinns);
            let mut reader = &encoded[..];
            let mut seen = Vec::new();
            while let (Some(id), Some(length)) = (varint(&mut reader), varint(&mut reader)) {
                let value = &reader[..length as usize];
                reader = &reader[length as usize..];
                match id {
                    0x20 => assert_eq!(value, encode_varint(65536)),
                    0x11 => {
                        assert_eq!(value.len(), 12);
                        assert_eq!(value[..4], [0, 0, 0, 1]);
                        assert!(value[4..8] == [0, 0, 0, 1] || value[8..] == [0, 0, 0, 1]);
                    }
                    0x3128 => assert_eq!(value, b"ORIG"),
                    id if id % 31 == 27 => {
                        assert!(id >= 1 << 30, "an eight-byte ID");
                        assert!(value.len() < 16);
                    }
                    _ => {}
                }
                seen.push(if id % 31 == 27 && id > 0x3128 { 27 } else { id });
            }
            assert!(reader.is_empty());
            orders.insert(seen.clone());
            seen.sort();
            assert_eq!(seen, [0x01, 0x0f, 0x11, 0x1b, 0x20, 0x3128]);
        }
        assert!(orders.len() > 1, "the order is random");
    }

    #[test]
    fn varints_round_trip() {
        for value in [
            0,
            63,
            64,
            16383,
            16384,
            (1 << 30) - 1,
            1 << 30,
            (1 << 62) - 1,
        ] {
            let encoded = encode_varint(value);
            assert_eq!(varint(&mut &encoded[..]), Some(value));
        }
    }
}
