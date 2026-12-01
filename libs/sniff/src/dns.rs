//! A DNS query, in a packet or behind its length in a stream. sing-box unpacks it with
//! miekg/dns; this follows that unpacker's structure checks, but skips record data by its length
//! instead of parsing it by type.

use crate::{Error, Reader, Sniffed};

pub(crate) fn sniff_stream(data: &[u8], sniffed: &mut Sniffed) -> Result<(), Error> {
    let mut reader = Reader::new(data);
    let length = usize::from(reader.u16().ok_or(Error::NeedMoreData)?);
    if length < 12 {
        return Err(Error::invalid("invalid argument"));
    }
    let available = &reader.data[..reader.len().min(length)];
    let n = available.len();
    // What arrived so far already shows a response or something other than one question.
    if (n > 2 && available[2] & 0x80 != 0) || (n > 5 && available[4] == 0 && available[5] == 0) {
        return Err(Error::invalid("invalid argument"));
    }
    if (6..10).any(|i| n > i && available[i] != 0) {
        return Err(Error::invalid("invalid argument"));
    }
    if n < length {
        return Err(Error::NeedMoreData);
    }
    sniff_packet(available, sniffed)
}

/// sing-box treats a packet that unpacks, but is no query, as sniffed without a protocol: the
/// search ends there.
pub(crate) fn sniff_packet(packet: &[u8], sniffed: &mut Sniffed) -> Result<(), Error> {
    let message = unpack(packet).map_err(Error::invalid)?;
    if message.response || message.questions == 0 || message.answers > 0 || message.authorities > 0
    {
        return Ok(());
    }
    sniffed.protocol = Some("dns");
    Ok(())
}

struct Message {
    response: bool,
    questions: usize,
    answers: usize,
    authorities: usize,
}

const MAX_POINTERS: usize = 126;
const MAX_NAME_OCTETS: usize = 255;

/// miekg/dns `Msg.Unpack`, counting what each section holds. Counts in the header that the
/// data does not bear out are cut down to what is there, as miekg does.
fn unpack(msg: &[u8]) -> Result<Message, &'static str> {
    if msg.len() < 12 {
        return Err("dns: overflow unpacking uint16");
    }
    let count = |at: usize| usize::from(u16::from_be_bytes([msg[at], msg[at + 1]]));
    let mut message = Message {
        response: msg[2] & 0x80 != 0,
        questions: 0,
        answers: 0,
        authorities: 0,
    };
    let mut off = 12;
    if off == msg.len() {
        return Ok(message);
    }
    for _ in 0..count(4) {
        let start = off;
        off = question(msg, off)?;
        if off == start {
            break;
        }
        message.questions += 1;
    }
    let (answers, next) = records(msg, off, count(6));
    message.answers = answers;
    let next = next?;
    let (authorities, next) = records(msg, next, count(8));
    message.authorities = authorities;
    records(msg, next?, count(10)).1?;
    Ok(message)
}

fn question(msg: &[u8], off: usize) -> Result<usize, &'static str> {
    let mut off = name(msg, off)?;
    for _ in 0..2 {
        if off == msg.len() {
            return Ok(off);
        }
        if off + 2 > msg.len() {
            return Err("dns: overflow unpacking uint16");
        }
        off += 2;
    }
    Ok(off)
}

/// Up to `count` records; how many there were, and where the next section starts.
fn records(msg: &[u8], mut off: usize, count: usize) -> (usize, Result<usize, &'static str>) {
    let mut found = 0;
    for _ in 0..count {
        let start = off;
        match record(msg, off) {
            Ok(next) => off = next,
            Err(error) => return (0, Err(error)),
        }
        if off == start {
            break;
        }
        found += 1;
    }
    (found, Ok(off))
}

fn record(msg: &[u8], off: usize) -> Result<usize, &'static str> {
    if off == msg.len() {
        return Ok(off);
    }
    let off = name(msg, off)?;
    let mut reader = Reader::new(msg.get(off..).unwrap_or_default());
    reader.u16().ok_or("dns: overflow unpacking uint16")?;
    reader.u16().ok_or("dns: overflow unpacking uint16")?;
    reader.u32().ok_or("dns: overflow unpacking uint32")?;
    let rdlength = usize::from(reader.u16().ok_or("dns: overflow unpacking uint16")?);
    let rdata = off + 10;
    if rdata + rdlength > msg.len() {
        return Err("dns: overflowing header size");
    }
    Ok(rdata + rdlength)
}

/// Skips a possibly compressed domain name; returns the offset after it where it starts.
fn name(msg: &[u8], mut off: usize) -> Result<usize, &'static str> {
    let mut end = None;
    let mut pointers = 0;
    let mut octets = 1;
    loop {
        let &c = msg.get(off).ok_or("dns: buffer size too small")?;
        off += 1;
        match c & 0xc0 {
            0x00 => {
                if c == 0 {
                    return Ok(end.unwrap_or(off));
                }
                let len = usize::from(c);
                if off + len > msg.len() {
                    return Err("dns: buffer size too small");
                }
                octets += len + 1;
                if octets > MAX_NAME_OCTETS {
                    return Err("dns: domain name exceeded 255 wire-format octets");
                }
                off += len;
            }
            0xc0 => {
                let &low = msg.get(off).ok_or("dns: buffer size too small")?;
                if end.is_none() {
                    end = Some(off + 1);
                }
                pointers += 1;
                if pointers > MAX_POINTERS {
                    return Err("dns: too many compression pointers");
                }
                off = (usize::from(c & 0x3f) << 8) | usize::from(low);
            }
            _ => return Err("dns: bad rdata"),
        }
    }
}
