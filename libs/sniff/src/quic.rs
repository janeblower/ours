//! The QUIC Initial packet: decrypted with keys derived from its destination connection ID,
//! its CRYPTO frames hold the ClientHello, possibly spread over several packets.

use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};

use crate::ja3::{self, GREASE_MASK};
use crate::{Error, Reader, Sniffed};

const VERSION_DRAFT29: u32 = 0xff00001d;
const VERSION_1: u32 = 0x1;
const VERSION_2: u32 = 0x6b3343cf;

const SALT_OLD: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

const FRAME_PADDING: u8 = 0x00;
const FRAME_PING: u8 = 0x01;
const FRAME_ACK: u8 = 0x02;
const FRAME_ACK_ECN: u8 = 0x03;
const FRAME_CRYPTO: u8 = 0x06;
const FRAME_CONNECTION_CLOSE: u8 = 0x1c;

/// Signs of Go's crypto/tls, which quic-go uses and Chromium does not.
const X25519_KYBER768_DRAFT00: u16 = 0x11ec;
const EXTENSION_RENEGOTIATION_INFO: u16 = 0xff01;

/// A piece of the ClientHello from one CRYPTO frame.
#[derive(Clone, Debug)]
pub(crate) struct Fragment {
    offset: u64,
    payload: Vec<u8>,
}

struct Len(usize);

impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// TLS 1.3 `HKDF-Expand-Label` with an empty context.
fn expand_label<const N: usize>(secret: &Prk, label: &str) -> [u8; N] {
    let header = [(N >> 8) as u8, N as u8, (6 + label.len()) as u8];
    let info = [&header[..], b"tls13 ", label.as_bytes(), &[0u8]];
    let mut out = [0; N];
    secret
        .expand(&info, Len(N))
        .and_then(|okm| okm.fill(&mut out))
        .expect("lengths fit HKDF-SHA256");
    out
}

fn invalid(message: &str) -> Error {
    Error::invalid(message)
}

fn eof() -> Error {
    invalid("EOF")
}

pub(crate) fn sniff(
    packet: &[u8],
    carried: &mut Vec<Fragment>,
    sniffed: &mut Sniffed,
) -> Result<(), Error> {
    let mut reader = Reader::new(packet);
    let type_byte = reader.u8().ok_or_else(eof)?;
    if type_byte & 0x40 == 0 {
        return Err(invalid("bad type byte"));
    }
    let version = reader.u32().ok_or_else(eof)?;
    if !matches!(version, VERSION_DRAFT29 | VERSION_1 | VERSION_2) {
        return Err(invalid("bad version"));
    }
    let packet_type = (type_byte & 0x30) >> 4;
    if packet_type == 0 && version == VERSION_2
        || packet_type == 2 && version != VERSION_2
        || packet_type > 2
    {
        return Err(invalid("bad packet type"));
    }
    let dcid_len = reader.u8().ok_or_else(eof)?;
    if dcid_len == 0 || dcid_len > 20 {
        return Err(invalid("bad destination connection id length"));
    }
    let dcid = reader.bytes(usize::from(dcid_len)).ok_or_else(eof)?;
    reader.u8_prefixed().ok_or_else(eof)?;
    let token_len = reader.varint().ok_or_else(eof)?;
    reader
        .bytes(usize::try_from(token_len).map_err(|_| eof())?)
        .ok_or_else(eof)?;
    let packet_len = usize::try_from(reader.varint().ok_or_else(eof)?)
        .map_err(|_| invalid("invalid argument"))?;
    let header_len = packet.len() - reader.len();
    if header_len
        .checked_add(packet_len)
        .is_none_or(|end| end > packet.len())
    {
        return Err(invalid("invalid argument"));
    }
    reader.bytes(4).ok_or_else(eof)?;
    let sample = reader.bytes(16).ok_or_else(eof)?;

    let (salt, labels) = match version {
        VERSION_1 => (&SALT_V1, ["quic hp", "quic key", "quic iv"]),
        VERSION_2 => (&SALT_V2, ["quicv2 hp", "quicv2 key", "quicv2 iv"]),
        _ => (&SALT_OLD, ["quic hp", "quic key", "quic iv"]),
    };
    let initial = Salt::new(HKDF_SHA256, salt).extract(dcid);
    let secret = Prk::new_less_safe(HKDF_SHA256, &expand_label::<32>(&initial, "client in"));
    let hp = HeaderProtectionKey::new(&AES_128, &expand_label::<16>(&secret, labels[0]))
        .expect("16-byte key");
    let mask = hp
        .new_mask(sample)
        .map_err(|_| invalid("header protection"))?;

    // Unprotected in one copy: the header is the AEAD's associated data, the rest its input.
    let mut unprotected = packet[..header_len + packet_len].to_vec();
    unprotected[0] ^= mask[0] & 0x0f;
    let pn_len = usize::from(unprotected[0] & 0x3) + 1;
    if pn_len > packet_len {
        return Err(invalid("invalid argument"));
    }
    let mut packet_number = 0u64;
    for i in 0..pn_len {
        unprotected[header_len + i] ^= mask[1 + i];
        packet_number = (packet_number << 8) | u64::from(unprotected[header_len + i]);
    }
    let (header, payload) = unprotected.split_at_mut(header_len + pn_len);

    let key = UnboundKey::new(&AES_128_GCM, &expand_label::<16>(&secret, labels[1]))
        .expect("16-byte key");
    let mut nonce = expand_label::<12>(&secret, labels[2]);
    for (byte, pn) in nonce[4..].iter_mut().zip(packet_number.to_be_bytes()) {
        *byte ^= pn;
    }
    let decrypted = LessSafeKey::new(key)
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&*header),
            payload,
        )
        .map_err(|_| invalid("cipher: message authentication failed"))?;

    // A frame takes a byte at least.
    let mut frames = Vec::with_capacity(decrypted.len());
    let mut fragments = Vec::new();
    let mut reader = Reader::new(decrypted);
    while let Some(frame) = reader.u8() {
        frames.push(frame);
        match frame {
            FRAME_PADDING | FRAME_PING => {}
            FRAME_ACK | FRAME_ACK_ECN => {
                let mut varint = || reader.varint().ok_or_else(eof);
                varint()?;
                varint()?;
                let ranges = varint()?;
                varint()?;
                for _ in 0..ranges {
                    varint()?;
                    varint()?;
                }
                if frame == FRAME_ACK_ECN {
                    varint()?;
                    varint()?;
                    varint()?;
                }
            }
            FRAME_CRYPTO => {
                let offset = reader.varint().ok_or_else(eof)?;
                let length = reader.varint().ok_or_else(eof)?;
                if length > reader.len() as u64 {
                    return Err(invalid("invalid argument"));
                }
                let payload = reader.bytes(length as usize).expect("checked above");
                fragments.push((offset, payload));
            }
            FRAME_CONNECTION_CLOSE => {
                reader.varint().ok_or_else(eof)?;
                reader.varint().ok_or_else(eof)?;
                let reason = reader.varint().ok_or_else(eof)?;
                // A bytes.Reader seek past the end in sing-box: the next read ends the loop.
                let skip = usize::try_from(reason)
                    .unwrap_or(usize::MAX)
                    .min(reader.len());
                reader.bytes(skip);
            }
            _ => return Err(invalid("invalid argument")),
        }
    }
    // This packet's fragments first, then those carried from earlier ones.
    let all = || {
        fragments.iter().copied().chain(
            carried
                .iter()
                .map(|fragment| (fragment.offset, &fragment.payload[..])),
        )
    };

    // A TLS record of the fragments that follow one another from offset 0; its length counts
    // them all, so a gap leaves it short and the parser asks for more.
    let total: usize = all().map(|(_, payload)| payload.len()).sum();
    let mut record = Vec::with_capacity(5 + total);
    record.extend_from_slice(&[0x16, 0x03, 0x03]);
    record.extend_from_slice(&(total as u16).to_be_bytes());
    let mut index = 0u64;
    while let Some((offset, payload)) =
        all().find(|&(offset, payload)| offset == index && !payload.is_empty())
    {
        record.extend_from_slice(payload);
        index = offset + payload.len() as u64;
    }

    sniffed.protocol = Some("quic");
    let Ok(hello) = ja3::parse(&record) else {
        carried.splice(
            0..0,
            fragments.into_iter().map(|(offset, payload)| Fragment {
                offset,
                payload: payload.to_vec(),
            }),
        );
        return Err(Error::NeedMoreData);
    };
    carried.clear();
    if sniffed.client.is_none() {
        sniffed.client = Some(client(&frames, &hello).to_string());
    }
    sniffed.domain = Some(hello.server_name).filter(|name| !name.is_empty());
    Ok(())
}

/// Which client sent the Initial, from the frames around its CRYPTO frames and its ClientHello.
fn client(frames: &[u8], hello: &ja3::ClientHello) -> &'static str {
    if frames.len() == 1 {
        return "firefox";
    }
    let zero = |frames: &[u8]| frames.iter().all(|&frame| frame == 0);
    if frames[0] == FRAME_CRYPTO && zero(&frames[1..]) {
        let grease = |values: &[u16]| {
            values
                .first()
                .is_some_and(|value| value & GREASE_MASK == 0x0a0a)
        };
        if hello.versions.len() == 2
            && grease(&hello.versions)
            && hello.elliptic_curves.len() == 5
            && grease(&hello.elliptic_curves)
        {
            return "safari";
        }
        const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
        const X25519: u16 = 29;
        const ECDSA_WITH_P256_AND_SHA256: u16 = 0x0403;
        if hello.cipher_suites == [TLS_AES_256_GCM_SHA384]
            && hello.elliptic_curves == [X25519]
            && hello.signature_algorithms == [ECDSA_WITH_P256_AND_SHA256]
        {
            return "safari";
        }
    }
    if frames.last() == Some(&FRAME_CRYPTO) && zero(&frames[..frames.len() - 1]) {
        return "quic-go";
    }
    let count = |kind: u8| frames.iter().filter(|&&frame| frame == kind).count();
    if count(FRAME_CRYPTO) > 1 || count(FRAME_PING) > 0 {
        let quic_go = hello.elliptic_curves.contains(&X25519_KYBER768_DRAFT00)
            || hello.extensions.contains(&EXTENSION_RENEGOTIATION_INFO);
        return if quic_go { "quic-go" } else { "chromium" };
    }
    "unknown"
}
