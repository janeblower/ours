//! HPACK (RFC 7541). Decoding is complete, as peers may use all of it; a connection encodes as
//! Go's `hpack.Encoder` does, which the servers and clients ours stands in for use.
pub mod huffman;
mod huffman_table;

use std::collections::VecDeque;

/// A header block that cannot be decoded: a connection error of type COMPRESSION_ERROR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Truncated,
    Integer,
    Index,
    Huffman,
    TableSize,
    /// The decoded list exceeds the limit given to [`Decoder::decode`].
    ListSize,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HPACK: {self:?}")
    }
}

impl std::error::Error for Error {}

const STATIC: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

/// The default and the most a peer may use without our SETTINGS_HEADER_TABLE_SIZE saying more.
pub const DEFAULT_TABLE_SIZE: usize = 4096;

struct Entry {
    field: Box<[u8]>,
    name: usize,
}

impl Entry {
    fn size(&self) -> usize {
        self.field.len() + 32
    }
}

/// The receiving side of a connection's header compression.
pub struct Decoder {
    entries: VecDeque<Entry>,
    size: usize,
    /// What the peer set with its last size update.
    max: usize,
    /// What we allow, as SETTINGS_HEADER_TABLE_SIZE.
    limit: usize,
    name: Vec<u8>,
    value: Vec<u8>,
}

impl Default for Decoder {
    fn default() -> Self {
        Decoder::new(DEFAULT_TABLE_SIZE)
    }
}

impl Decoder {
    pub fn new(limit: usize) -> Self {
        Decoder {
            entries: VecDeque::new(),
            size: 0,
            max: limit,
            limit,
            name: Vec::new(),
            value: Vec::new(),
        }
    }

    /// Decodes one complete header block, giving each field to `field` in order. The list may
    /// hold at most `max_list` octets as SETTINGS_MAX_HEADER_LIST_SIZE counts them.
    pub fn decode<E: From<Error>>(
        &mut self,
        mut block: &[u8],
        max_list: usize,
        mut field: impl FnMut(&[u8], &[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut list = 0usize;
        let mut started = false;
        while let Some(&first) = block.first() {
            if first & 0x80 != 0 {
                let index = integer(&mut block, 7)?;
                let (name, value) = self.get(index)?;
                list += name.len() + value.len() + 32;
                if list > max_list {
                    return Err(Error::ListSize.into());
                }
                field(name, value)?;
                started = true;
                continue;
            }
            if first & 0xe0 == 0x20 {
                // A size update belongs before the first field of a block.
                if started {
                    return Err(Error::TableSize.into());
                }
                let max = integer(&mut block, 5)?;
                if max > self.limit {
                    return Err(Error::TableSize.into());
                }
                self.max = max;
                self.evict(0);
                continue;
            }
            let (prefix, add) = if first & 0xc0 == 0x40 {
                (6, true)
            } else {
                (4, false)
            };
            let index = integer(&mut block, prefix)?;
            let mut name = std::mem::take(&mut self.name);
            let mut value = std::mem::take(&mut self.value);
            name.clear();
            value.clear();
            let decoded = (|| {
                if index == 0 {
                    string(&mut block, &mut name)?;
                } else {
                    name.extend_from_slice(self.get(index)?.0);
                }
                string(&mut block, &mut value)
            })();
            if let Err(error) = decoded {
                self.name = name;
                self.value = value;
                return Err(error.into());
            }
            list += name.len() + value.len() + 32;
            let result = if list > max_list {
                Err(Error::ListSize.into())
            } else {
                field(&name, &value)
            };
            if result.is_ok() && add {
                self.insert(&name, &value);
            }
            self.name = name;
            self.value = value;
            result?;
            started = true;
        }
        Ok(())
    }

    fn get(&self, index: usize) -> Result<(&[u8], &[u8]), Error> {
        match index {
            0 => Err(Error::Index),
            1..=61 => Ok(STATIC[index - 1]),
            _ => {
                let entry = self.entries.get(index - 62).ok_or(Error::Index)?;
                Ok(entry.field.split_at(entry.name))
            }
        }
    }

    fn insert(&mut self, name: &[u8], value: &[u8]) {
        let size = name.len() + value.len() + 32;
        if size > self.max {
            self.entries.clear();
            self.size = 0;
            return;
        }
        self.evict(size);
        let mut field = Vec::with_capacity(name.len() + value.len());
        field.extend_from_slice(name);
        field.extend_from_slice(value);
        self.entries.push_front(Entry {
            field: field.into_boxed_slice(),
            name: name.len(),
        });
        self.size += size;
    }

    /// Evicts the oldest entries until `room` more octets fit.
    fn evict(&mut self, room: usize) {
        while self.size + room > self.max {
            let Some(entry) = self.entries.pop_back() else {
                break;
            };
            self.size -= entry.size();
        }
    }
}

fn integer(block: &mut &[u8], prefix: u8) -> Result<usize, Error> {
    let mask = (1u8 << prefix) - 1;
    let (&first, rest) = block.split_first().ok_or(Error::Truncated)?;
    *block = rest;
    let mut value = usize::from(first & mask);
    if value < usize::from(mask) {
        return Ok(value);
    }
    let mut shift = 0;
    loop {
        let (&byte, rest) = block.split_first().ok_or(Error::Truncated)?;
        *block = rest;
        // Four continuation bytes reach 2^28 and more: more than any length or index here.
        if shift > 21 {
            return Err(Error::Integer);
        }
        value += usize::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
}

fn string(block: &mut &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    let huffman = block.first().ok_or(Error::Truncated)? & 0x80 != 0;
    let len = integer(block, 7)?;
    if len > block.len() {
        return Err(Error::Truncated);
    }
    let (data, rest) = block.split_at(len);
    *block = rest;
    if huffman {
        huffman::decode(data, out)
    } else {
        out.extend_from_slice(data);
        Ok(())
    }
}

/// The encoder of one connection, as Go's: a field in either table is sent as its index; any
/// other is a literal added to the dynamic table, under the name's index when a table has the
/// name (the last such entry of the static table, the newest of the dynamic one), and its
/// strings are Huffman-coded when that is shorter.
#[derive(Debug)]
pub struct Encoder {
    /// Newest last.
    entries: VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    max: usize,
    /// The smallest size set since the last block and the size to announce, once the peer's
    /// SETTINGS_HEADER_TABLE_SIZE arrived.
    update: Option<(usize, usize)>,
}

/// The table size this side allows itself, Go's `initialHeaderTableSize`.
const TABLE_SIZE: usize = 4096;

impl Default for Encoder {
    fn default() -> Self {
        Encoder {
            entries: VecDeque::new(),
            size: 0,
            max: TABLE_SIZE,
            update: None,
        }
    }
}

impl Encoder {
    /// The peer's SETTINGS_HEADER_TABLE_SIZE: announced in the next block even if unchanged, as
    /// Go does.
    pub fn set_max_table_size(&mut self, size: u32) {
        let size = (size as usize).min(TABLE_SIZE);
        let least = self.update.map_or(size, |(least, _)| least.min(size));
        self.update = Some((least, size));
        self.max = size;
        self.evict();
    }

    pub fn encode(&mut self, name: &[u8], value: &[u8], out: &mut Vec<u8>) {
        if let Some((least, size)) = self.update.take() {
            if least < size {
                put_integer(least, 5, 0x20, out);
            }
            put_integer(size, 5, 0x20, out);
        }
        let mut name_index = 0;
        for (at, (static_name, static_value)) in STATIC.iter().enumerate() {
            if *static_name == name {
                if *static_value == value {
                    put_integer(at + 1, 7, 0x80, out);
                    return;
                }
                name_index = at + 1;
            }
        }
        let newest = |value: Option<&[u8]>| {
            self.entries
                .iter()
                .rev()
                .position(|(n, v)| n == name && value.is_none_or(|value| v == value))
                .map(|from_newest| STATIC.len() + 1 + from_newest)
        };
        if let Some(index) = newest(Some(value)) {
            put_integer(index, 7, 0x80, out);
            return;
        }
        if name_index == 0 {
            name_index = newest(None).unwrap_or(0);
        }
        let entry = name.len() + value.len() + 32;
        let indexing = entry <= self.max;
        match indexing {
            true => put_integer(name_index, 6, 0x40, out),
            false => put_integer(name_index, 4, 0x00, out),
        }
        if name_index == 0 {
            put_huffman(name, out);
        }
        put_huffman(value, out);
        if indexing {
            self.entries.push_back((name.to_vec(), value.to_vec()));
            self.size += entry;
            self.evict();
        }
    }

    fn evict(&mut self) {
        while self.size > self.max {
            let Some((name, value)) = self.entries.pop_front() else {
                break;
            };
            self.size -= name.len() + value.len() + 32;
        }
    }
}

fn put_huffman(data: &[u8], out: &mut Vec<u8>) {
    let coded = huffman::encoded_len(data);
    if coded < data.len() {
        let first = out.len();
        put_integer(coded, 7, 0x00, out);
        out[first] |= 0x80;
        huffman::encode(data, out);
    } else {
        put_string(data, out);
    }
}

/// Appends one field to a header block, as a literal no table keeps.
pub fn encode(name: &[u8], value: &[u8], out: &mut Vec<u8>) {
    let mut name_index = 0;
    for (at, (static_name, static_value)) in STATIC.iter().enumerate() {
        if *static_name == name {
            if *static_value == value {
                put_integer(at + 1, 7, 0x80, out);
                return;
            }
            if name_index == 0 {
                name_index = at + 1;
            }
        }
    }
    // Literal without indexing.
    put_integer(name_index, 4, 0x00, out);
    if name_index == 0 {
        put_string(name, out);
    }
    put_string(value, out);
}

fn put_integer(mut value: usize, prefix: u8, first: u8, out: &mut Vec<u8>) {
    let mask = (1usize << prefix) - 1;
    if value < mask {
        out.push(first | value as u8);
        return;
    }
    out.push(first | mask as u8);
    value -= mask;
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn put_string(data: &[u8], out: &mut Vec<u8>) {
    put_integer(data.len(), 7, 0x00, out);
    out.extend_from_slice(data);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Blocks as Go's `hpack.Encoder` (x/net v0.58) wrote them for the same fields.
    #[test]
    fn blocks_are_encoded_as_go_encodes_them() {
        let grpc = |path: &'static str| {
            [
                (":method", "PUT"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", path),
                ("content-type", "application/grpc"),
                ("user-agent", "grpc-go/1.48.0"),
                ("te", "trailers"),
            ]
        };
        let mut encoder = Encoder::default();
        let block = |fields: &[(&str, &str)], encoder: &mut Encoder| {
            let mut out = Vec::new();
            for (name, value) in fields {
                encoder.encode(name.as_bytes(), value.as_bytes(), &mut out);
            }
            out
        };
        assert_eq!(
            hex(&block(&grpc("/path"), &mut encoder)),
            concat!(
                "43035055548741882f91d35d055c87a7458462b1a67f5f8b1d75d0620d263d4c",
                "4d65647a8a9acac8b4c7602bb4f2e040027465864d833505b11f"
            )
        );
        assert_eq!(
            hex(&block(&grpc("/other"), &mut encoder)),
            "c387c2458560e99cb67fc1c0bf"
        );
        encoder.set_max_table_size(1024);
        encoder.set_max_table_size(2048);
        let big = "a".repeat(5000);
        let third = hex(&block(&[("x-big", &big), ("x-big", "b")], &mut encoder));
        assert_eq!(third.len(), 2 * 3148);
        assert!(
            third.starts_with("3fe1073fe10f0084f2b4669bffb61718c6318c63"),
            "{third:.60}"
        );
        assert!(third.ends_with("8c6318c6318c6318c6318c634084f2b4669b0162"));
    }

    pub(crate) fn hex_bytes(hex: &str) -> Vec<u8> {
        let hex: String = hex.split_whitespace().collect();
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect()
    }

    fn fields(decoder: &mut Decoder, hex: &str) -> Result<Vec<(String, String)>, Error> {
        let mut out = Vec::new();
        decoder.decode(&hex_bytes(hex), usize::MAX, |name, value| {
            out.push((
                String::from_utf8(name.to_vec()).unwrap(),
                String::from_utf8(value.to_vec()).unwrap(),
            ));
            Ok::<_, Error>(())
        })?;
        Ok(out)
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    fn requests(blocks: [&str; 3]) {
        let mut decoder = Decoder::default();
        let first = [
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
        ];
        assert_eq!(fields(&mut decoder, blocks[0]).unwrap(), pairs(&first));
        assert_eq!(decoder.size, 57);
        let mut second = first.to_vec();
        second.push(("cache-control", "no-cache"));
        assert_eq!(fields(&mut decoder, blocks[1]).unwrap(), pairs(&second));
        assert_eq!(decoder.size, 110);
        let third = [
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/index.html"),
            (":authority", "www.example.com"),
            ("custom-key", "custom-value"),
        ];
        assert_eq!(fields(&mut decoder, blocks[2]).unwrap(), pairs(&third));
        assert_eq!(decoder.size, 164);
    }

    #[test]
    fn rfc_7541_c3_requests_without_huffman() {
        requests([
            "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
            "8286 84be 5808 6e6f 2d63 6163 6865",
            "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
        ]);
    }

    #[test]
    fn rfc_7541_c4_requests_with_huffman() {
        requests([
            "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
            "8286 84be 5886 a8eb 1064 9cbf",
            "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
        ]);
    }

    #[test]
    fn rfc_7541_c6_responses_with_eviction() {
        let mut decoder = Decoder::new(256);
        let first = [
            (":status", "302"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("location", "https://www.example.com"),
        ];
        let block = "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3";
        assert_eq!(fields(&mut decoder, block).unwrap(), pairs(&first));
        assert_eq!(decoder.size, 222);
        let mut second = first;
        second[0] = (":status", "307");
        assert_eq!(
            fields(&mut decoder, "4883 640e ffc1 c0bf").unwrap(),
            pairs(&second)
        );
        assert_eq!(decoder.size, 222);
        let third = [
            (":status", "200"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
            ("location", "https://www.example.com"),
            ("content-encoding", "gzip"),
            (
                "set-cookie",
                "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
            ),
        ];
        let block = "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07";
        assert_eq!(fields(&mut decoder, block).unwrap(), pairs(&third));
        assert_eq!(decoder.size, 215);
        assert_eq!(decoder.entries.len(), 3);
    }

    #[test]
    fn encoded_fields_decode_back() {
        let list = [
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/TunService/Tun"),
            (":authority", "example.com"),
            ("content-type", "application/grpc"),
            ("te", "trailers"),
            ("x-long", &"v".repeat(300)),
        ];
        let mut block = Vec::new();
        for (name, value) in list {
            encode(name.as_bytes(), value.as_bytes(), &mut block);
        }
        assert_eq!(&block[..2], [0x83, 0x87], "full static matches are indexed");
        let mut decoder = Decoder::default();
        assert_eq!(
            fields(
                &mut decoder,
                &block.iter().map(|b| format!("{b:02x}")).collect::<String>()
            )
            .unwrap(),
            pairs(&list)
        );
        assert_eq!(decoder.size, 0, "nothing is added to the peer's table");
    }

    #[test]
    fn malformed_blocks_are_errors() {
        let mut decoder = Decoder::default();
        assert_eq!(fields(&mut decoder, "80"), Err(Error::Index));
        assert_eq!(fields(&mut decoder, "be"), Err(Error::Index));
        assert_eq!(fields(&mut decoder, "400a 6375"), Err(Error::Truncated));
        assert_eq!(
            fields(&mut decoder, "ff ff ff ff ff 0f"),
            Err(Error::Integer)
        );
        assert_eq!(
            fields(&mut decoder, "3fe2 1f"),
            Err(Error::TableSize),
            "above our limit of 4096"
        );
        assert_eq!(
            fields(&mut decoder, "82 20"),
            Err(Error::TableSize),
            "an update after a field"
        );
        let mut out = 0;
        let limited = decoder.decode(&hex_bytes("8286"), 45, |_, _| {
            out += 1;
            Ok::<_, Error>(())
        });
        assert_eq!(limited, Err(Error::ListSize));
        assert_eq!(out, 1);
    }

    #[test]
    fn a_size_update_evicts_and_zero_empties() {
        let mut decoder = Decoder::default();
        fields(
            &mut decoder,
            "400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
        )
        .unwrap();
        assert_eq!(decoder.entries.len(), 1);
        fields(&mut decoder, "20").unwrap();
        assert_eq!((decoder.entries.len(), decoder.size), (0, 0));
        assert_eq!(fields(&mut decoder, "be"), Err(Error::Index));
    }
}
