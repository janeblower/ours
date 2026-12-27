//! XTLS Vision (`vless/vision.go` in sing-vmess): the first packets of the connection go in
//! padded frames, so their sizes do not show the TLS handshake inside. Once that inner TLS 1.3
//! sends application data, the side writing it says so (command direct) and from then on writes
//! the inner records as they are, to the TCP connection under the outer TLS: the outer TLS no
//! longer encrypts what is already encrypted.
//!
//! This is the framing alone; the stream that reads and writes through it is in `conn`.

use rand_core::Rng;

const COMMAND_CONTINUE: u8 = 0;
const COMMAND_END: u8 = 1;
const COMMAND_DIRECT: u8 = 2;

const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
const TLS_CLIENT_HANDSHAKE_START: [u8; 2] = [0x16, 0x03];
const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
/// TLS 1.3 suites whose records Vision passes on directly; `TLS_AES_128_CCM_8_SHA256` is not
/// one.
const DIRECT_SUITES: [u16; 4] = [0x1301, 0x1302, 0x1303, 0x1304];
/// Xray reads the stream in chunks of this size, and splits writes below it.
pub const CHUNK: usize = 8192;

pub struct Vision {
    uuid: [u8; 16],
    filter: Filter,
    // Writing.
    is_padding: bool,
    write_uuid: bool,
    direct_write: bool,
    // Reading.
    within_padding: bool,
    remaining_content: i32,
    remaining_padding: i32,
    command: u8,
    header: [u8; 5],
    header_len: usize,
    direct_read: bool,
    /// For padding lengths, which only need to vary: drawn per frame, they need no syscall each.
    random: u64,
}

/// What the first packets either way tell about the TLS inside.
struct Filter {
    packets: i32,
    is_tls: bool,
    is_tls12_or_above: bool,
    remaining_server_hello: i32,
    cipher: u16,
    enable_xtls: bool,
}

impl Vision {
    pub fn new(uuid: [u8; 16]) -> Vision {
        Vision {
            uuid,
            filter: Filter {
                packets: 8,
                is_tls: false,
                is_tls12_or_above: false,
                remaining_server_hello: -1,
                cipher: 0,
                enable_xtls: false,
            },
            is_padding: true,
            write_uuid: true,
            direct_write: false,
            within_padding: true,
            remaining_content: -1,
            remaining_padding: -1,
            command: 0,
            header: [0; 5],
            header_len: 0,
            direct_read: false,
            random: rand_core::UnwrapErr(getrandom::SysRng).next_u64() | 1,
        }
    }

    pub fn direct_write(&self) -> bool {
        self.direct_write
    }

    pub fn direct_read(&self) -> bool {
        self.direct_read
    }

    /// Whether writes still go through `write`; once not, they go on as they are, to the TLS
    /// or, if direct, to TCP.
    pub fn is_padding(&self) -> bool {
        self.is_padding
    }

    /// Whether writing ended padding without going direct: from now on it is plain records of
    /// the outer TLS, which the kernel can take over.
    pub fn write_ended(&self) -> bool {
        !self.is_padding && !self.direct_write
    }

    /// As `write_ended`, for reading.
    pub fn read_ended(&self) -> bool {
        !self.direct_read && !self.is_unpadding()
    }

    /// Whether reads still go through `read`.
    pub fn is_unpadding(&self) -> bool {
        !self.direct_read && (self.within_padding || self.filter.packets > 0)
    }

    /// Frames `data` as one write while padding (`VisionConn.Write`), appending it to `out` for
    /// the outer TLS. Returns how much of `data` it took: application data goes direct from a
    /// record boundary, so the write stops at the last one and the rest comes in the next.
    pub fn write(&mut self, data: &[u8], out: &mut Vec<u8>) -> usize {
        debug_assert!(self.is_padding);
        let taken =
            match self.filter.is_tls && data.len() > 6 && data[..3] == TLS_APPLICATION_DATA_START {
                true => Some(complete_prefix(data))
                    .filter(|&whole| whole > 0)
                    .unwrap_or(data.len()),
                false => data.len(),
            };
        let data = &data[..taken];
        if self.filter.packets > 0 {
            self.filter.filter(data);
        }
        let chunks = reshape(data);
        // The direct boundary must be between complete inner TLS records. In
        // random vlessenc mode the remaining wrapper still masks record headers.
        // Splitting a record here would make its ciphertext look like a header.
        let complete = complete_records(data);
        let application = self.filter.is_tls
            && data.len() > 6
            && data[..3] == TLS_APPLICATION_DATA_START
            && complete;
        if application {
            self.direct_write = self.filter.enable_xtls;
            self.is_padding = false;
            for (index, chunk) in chunks.iter().enumerate() {
                let command = if index + 1 < chunks.len() {
                    COMMAND_CONTINUE
                } else if self.direct_write {
                    COMMAND_DIRECT
                } else {
                    COMMAND_END
                };
                self.pad(chunk, command, out);
            }
            return taken;
        }
        let mut framed = 0;
        for chunk in &chunks {
            framed += 1;
            if !self.filter.is_tls12_or_above && self.filter.packets <= 1 {
                self.is_padding = false;
                self.pad(chunk, COMMAND_END, out);
                break;
            }
            self.pad(chunk, COMMAND_CONTINUE, out);
        }
        for chunk in &chunks[framed..] {
            out.extend_from_slice(chunk);
        }
        taken
    }

    /// `VisionConn.padding`.
    fn pad(&mut self, content: &[u8], command: u8, out: &mut Vec<u8>) {
        // xorshift64*
        self.random ^= self.random >> 12;
        self.random ^= self.random << 25;
        self.random ^= self.random >> 27;
        let random = (self.random.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 48) as usize;
        let padding = if content.len() < 900 && self.filter.is_tls {
            random % 500 + 900 - content.len()
        } else {
            random % 256
        };
        if self.write_uuid {
            out.extend_from_slice(&self.uuid);
            self.write_uuid = false;
        }
        let content_len = content.len() as u16;
        out.reserve(5 + content.len() + padding);
        out.push(command);
        out.extend_from_slice(&content_len.to_be_bytes());
        out.extend_from_slice(&(padding as u16).to_be_bytes());
        out.extend_from_slice(content);
        out.resize(out.len() + padding, 0);
    }

    /// Takes in a chunk read from the outer TLS: `VisionConn.Read` while unpadding. The content
    /// goes to `out`; once it returns true, the peer writes to TCP directly and what the outer
    /// TLS has left over, decrypted or not, follows.
    pub fn read(&mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<bool, String> {
        let start = out.len();
        if !self.within_padding {
            out.extend_from_slice(chunk);
            if self.filter.packets > 0 {
                self.filter.filter(chunk);
            }
            return Ok(false);
        }
        self.unpad(chunk, out);
        let mut direct = false;
        if self.remaining_content == 0 && self.remaining_padding == 0 {
            match self.command {
                COMMAND_END => {
                    self.within_padding = false;
                    self.remaining_content = -1;
                    self.remaining_padding = -1;
                }
                COMMAND_DIRECT => {
                    self.within_padding = false;
                    self.direct_read = true;
                    direct = true;
                }
                COMMAND_CONTINUE => self.within_padding = true,
                command => return Err(format!("unknown command {command}")),
            }
        } else {
            self.within_padding = self.remaining_content > 0 || self.remaining_padding > 0;
        }
        if self.filter.packets > 0 {
            let content = out[start..].to_vec();
            self.filter.filter(&content);
        }
        Ok(direct)
    }

    /// `VisionConn.unPadding`.
    fn unpad(&mut self, buffer: &[u8], out: &mut Vec<u8>) {
        let mut index = 0;
        if self.remaining_content == -1 && self.remaining_padding == -1 {
            if buffer.len() >= 21 && buffer[..16] == self.uuid {
                index = 16;
                self.remaining_content = 0;
                self.remaining_padding = 0;
                self.command = 0;
            } else {
                out.extend_from_slice(buffer);
                return;
            }
        }
        while index < buffer.len() {
            if self.remaining_content <= 0 && self.remaining_padding <= 0 {
                if self.command == COMMAND_END {
                    out.extend_from_slice(&buffer[index..]);
                    break;
                }
                let take = (self.header.len() - self.header_len).min(buffer.len() - index);
                self.header[self.header_len..self.header_len + take]
                    .copy_from_slice(&buffer[index..index + take]);
                self.header_len += take;
                index += take;
                if self.header_len < self.header.len() {
                    break;
                }
                self.header_len = 0;
                self.command = self.header[0];
                self.remaining_content =
                    i32::from(u16::from_be_bytes([self.header[1], self.header[2]]));
                self.remaining_padding =
                    i32::from(u16::from_be_bytes([self.header[3], self.header[4]]));
            } else if self.remaining_content > 0 {
                let end = (self.remaining_content as usize).min(buffer.len() - index);
                out.extend_from_slice(&buffer[index..index + end]);
                self.remaining_content -= end as i32;
                index += end;
            } else {
                let end = (self.remaining_padding as usize).min(buffer.len() - index);
                self.remaining_padding -= end as i32;
                index += end;
            }
        }
    }
}

impl Filter {
    /// `VisionConn.filterTLS` for one buffer.
    fn filter(&mut self, buffer: &[u8]) {
        self.packets -= 1;
        if buffer.len() > 6 {
            if buffer[..3] == [22, 3, 3] {
                self.is_tls = true;
                if buffer[5] == 2 {
                    self.is_tls12_or_above = true;
                    self.remaining_server_hello =
                        ((i32::from(buffer[3]) << 8) | i32::from(buffer[4])) + 5;
                    if buffer.len() >= 79 && self.remaining_server_hello >= 79 {
                        let session_id_len = usize::from(buffer[43]);
                        if buffer.len() >= 43 + session_id_len + 3 {
                            let at = 43 + session_id_len + 1;
                            self.cipher = u16::from_be_bytes([buffer[at], buffer[at + 1]]);
                        }
                    }
                }
            } else if buffer[..2] == TLS_CLIENT_HANDSHAKE_START && buffer[5] == 1 {
                self.is_tls = true;
            }
        }
        if self.remaining_server_hello > 0 {
            let end = (self.remaining_server_hello as usize).min(buffer.len());
            self.remaining_server_hello -= end as i32;
            if buffer[..end]
                .windows(TLS13_SUPPORTED_VERSIONS.len())
                .any(|window| window == TLS13_SUPPORTED_VERSIONS)
            {
                self.enable_xtls = DIRECT_SUITES.contains(&self.cipher);
                self.packets = 0;
            } else if self.remaining_server_hello == 0 {
                self.packets = 0;
            }
        }
    }
}

/// `reshapeBuffer`: a write of a chunk or more is split, at the last TLS record start where that
/// falls well inside a chunk, else in half chunks.
fn reshape(data: &[u8]) -> Vec<&[u8]> {
    const LIMIT: usize = CHUNK - 21;
    if data.len() < LIMIT {
        return vec![data];
    }
    let mut chunks = Vec::new();
    let mut rest = data;
    while rest.len() >= LIMIT {
        // Xray looks in the one buffer of a chunk it reads, not in all that follows.
        let index = match memchr::memmem::rfind(
            &rest[..CHUNK.min(rest.len())],
            &TLS_APPLICATION_DATA_START,
        ) {
            Some(index) if (32..=LIMIT).contains(&index) => index,
            _ => CHUNK / 2,
        };
        chunks.push(&rest[..index]);
        rest = &rest[index..];
    }
    chunks.push(rest);
    chunks
}

fn complete_records(data: &[u8]) -> bool {
    !data.is_empty() && complete_prefix(data) == data.len()
}

/// The length of the whole TLS records `data` starts with.
fn complete_prefix(data: &[u8]) -> usize {
    let mut at = 0;
    while let Some(header) = data.get(at..at + 5) {
        if ![20, 21, 22, 23].contains(&header[0]) || header[1] != 3 || header[2] != 3 {
            break;
        }
        let end = at + 5 + usize::from(u16::from_be_bytes([header[3], header[4]]));
        if end > data.len() {
            break;
        }
        at = end;
    }
    at
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a write while padding sends, and how much of `data` it took.
    fn frame(vision: &mut Vision, data: &[u8]) -> (Vec<u8>, usize) {
        let mut out = Vec::new();
        let taken = vision.write(data, &mut out);
        (out, taken)
    }

    /// A TLS 1.3 ServerHello record with `TLS_AES_128_GCM_SHA256`.
    fn server_hello() -> Vec<u8> {
        let mut body = vec![2, 0, 0, 0, 3, 3];
        body.extend_from_slice(&[0x11; 32]);
        body.push(32);
        body.extend_from_slice(&[0x22; 32]);
        body.extend_from_slice(&[0x13, 0x01, 0]);
        let extensions = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let length = (body.len() - 4) as u32;
        body[1..4].copy_from_slice(&length.to_be_bytes()[1..]);
        let mut record = vec![22, 3, 3];
        record.extend_from_slice(&(body.len() as u16).to_be_bytes());
        record.extend(body);
        record
    }

    fn client_hello() -> Vec<u8> {
        let mut record = vec![22, 3, 1, 0, 200, 1];
        record.resize(205, 0x33);
        record
    }

    /// A client and a server Vision go through an inner TLS 1.3 handshake: both pad it, then go
    /// direct at the first application data, and each reads what the other wrote.
    #[test]
    fn pads_the_handshake_then_goes_direct() {
        let uuid = [9; 16];
        let mut client = Vision::new(uuid);
        let mut server = Vision::new(uuid);
        let hello = client_hello();
        let (written, _) = frame(&mut client, &hello);
        assert!(written.len() >= 900 + 16 + 5);
        let mut read = Vec::new();
        assert!(!server.read(&written, &mut read).unwrap());
        assert_eq!(read, hello);

        let mut flight = server_hello();
        flight.extend_from_slice(&[0x17, 3, 3, 0, 40]);
        flight.resize(flight.len() + 40, 0x44);
        let (written, _) = frame(&mut server, &flight);
        assert!(
            server.is_padding(),
            "the server's first flight is padded, not the end of it"
        );
        let mut read = Vec::new();
        assert!(!client.read(&written, &mut read).unwrap());
        assert_eq!(read, flight);

        let mut data = vec![0x17, 3, 3, 0, 100];
        data.resize(105, 0x55);
        let (written, _) = frame(&mut client, &data);
        assert!(client.direct_write() && !client.is_padding());
        let mut read = Vec::new();
        assert!(server.read(&written, &mut read).unwrap(), "direct");
        assert_eq!(read, data);
        assert!(server.direct_read() && !server.is_unpadding());
    }

    /// What the peer pads, truncated or garbled, is read as content, padding or an error, whole
    /// or in pieces, and the TLS filter looks into it without panicking.
    #[test]
    fn hostile_padded_reads_are_errors() {
        let uuid = [5; 16];
        let mut client = Vision::new(uuid);
        let mut server = Vision::new(uuid);
        let (hello, _) = frame(&mut client, &client_hello());
        let mut flight = server_hello();
        flight.extend_from_slice(&[0x17, 3, 3, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
        let (flight, _) = frame(&mut server, &flight);
        for written in [hello, flight] {
            ours_testkit::hostile_inputs(&written, |bytes| {
                for size in [bytes.len().max(1), 7] {
                    let mut vision = Vision::new(uuid);
                    let mut out = Vec::new();
                    for chunk in bytes.chunks(size) {
                        if vision.read(chunk, &mut out).is_err() {
                            break;
                        }
                    }
                }
            });
        }
        ours_testkit::hostile_inputs(&server_hello(), |bytes| {
            let mut vision = Vision::new(uuid);
            vision.filter.filter(bytes);
            vision.filter.filter(bytes);
        });
    }

    #[test]
    fn partial_inner_record_never_starts_direct_copy() {
        let mut vision = Vision::new([3; 16]);
        vision.filter.is_tls = true;
        vision.filter.is_tls12_or_above = true;
        vision.filter.enable_xtls = true;
        vision.filter.packets = 0;
        let mut record = vec![23, 3, 3, 0x20, 0];
        record.resize(8197, 0x55);
        let mut peer = Vision::new([3; 16]);
        let mut received = Vec::new();
        let (written, _) = frame(&mut vision, &record[..4096]);
        assert!(!vision.direct_write());
        assert!(!peer.read(&written, &mut received).unwrap());
        let (written, _) = frame(&mut vision, &record[4096..]);
        assert!(!vision.direct_write());
        assert!(!peer.read(&written, &mut received).unwrap());
        assert_eq!(received, record);
        received.clear();
        let (written, _) = frame(&mut vision, &record);
        assert!(vision.direct_write());
        assert!(peer.read(&written, &mut received).unwrap());
        assert_eq!(received, record);
    }

    /// A write that ends inside a record goes direct at the record boundary before that.
    #[test]
    fn direct_copy_starts_at_the_last_whole_record() {
        let mut vision = Vision::new([4; 16]);
        vision.filter.is_tls = true;
        vision.filter.is_tls12_or_above = true;
        vision.filter.enable_xtls = true;
        vision.filter.packets = 0;
        let mut data = Vec::new();
        for _ in 0..3 {
            data.extend_from_slice(&[23, 3, 3, 0x40, 0]);
            data.resize(data.len() + 0x4000, 0x66);
        }
        let cut = data.len() - 100;
        let mut peer = Vision::new([4; 16]);
        let mut received = Vec::new();
        let (written, taken) = frame(&mut vision, &data[..cut]);
        assert_eq!(taken, 2 * (5 + 0x4000));
        assert!(vision.direct_write());
        assert!(peer.read(&written, &mut received).unwrap(), "direct");
        assert_eq!(received, data[..taken]);
    }

    /// Plain data inside: padding ends after the filter gives up, and data goes on through TLS.
    #[test]
    fn ends_padding_for_other_protocols() {
        let mut client = Vision::new([1; 16]);
        let mut server = Vision::new([1; 16]);
        let mut sent = Vec::new();
        let mut received = Vec::new();
        for i in 0..10u8 {
            let data = vec![i; 100];
            sent.extend_from_slice(&data);
            let written = if client.is_padding() {
                frame(&mut client, &data).0
            } else {
                data
            };
            server.read(&written, &mut received).unwrap();
        }
        assert!(!client.is_padding() && !server.is_unpadding());
        assert_eq!(received, sent);
    }

    #[test]
    fn reshapes_long_writes() {
        let mut data: Vec<u8> = (0..20000u32).map(|i| (i % 251) as u8 | 0x80).collect();
        data[5000..5003].copy_from_slice(&TLS_APPLICATION_DATA_START);
        let chunks = reshape(&data);
        assert!(chunks.iter().all(|chunk| chunk.len() < CHUNK - 21));
        assert_eq!(chunks[0].len(), 5000, "cut where a record starts");
        assert_eq!(chunks[1].len(), CHUNK / 2, "cut in half chunks elsewhere");
        assert_eq!(chunks.concat(), data);
    }
}
