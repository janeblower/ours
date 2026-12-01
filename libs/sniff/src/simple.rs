//! Protocols told apart by a fixed header: SSH, RDP, BitTorrent, STUN, DTLS and NTP.

#[cfg(any(feature = "bittorrent", feature = "ntp"))]
use crate::Reader;
use crate::{Error, Sniffed};

fn invalid() -> Error {
    Error::invalid("invalid argument")
}

#[cfg(feature = "ssh")]
pub(crate) fn ssh(data: &[u8], sniffed: &mut Sniffed) -> Result<(), Error> {
    const PREFIX: &[u8] = b"SSH-2.0-";
    let seen = &data[..data.len().min(PREFIX.len())];
    if seen != &PREFIX[..seen.len()] {
        return Err(invalid());
    }
    if seen.len() < PREFIX.len() {
        return Err(Error::NeedMoreData);
    }
    // Go's bufio.Reader.ReadLine: at most its 4096-byte buffer, without the line ending.
    let window = &data[..data.len().min(4096)];
    let line = match window.iter().position(|&b| b == b'\n') {
        Some(end) => window[..end].strip_suffix(b"\r").unwrap_or(&window[..end]),
        None => window,
    };
    sniffed.protocol = Some("ssh");
    sniffed.client = Some(String::from_utf8_lossy(&line[PREFIX.len()..]).into_owned());
    Ok(())
}

#[cfg(feature = "rdp")]
pub(crate) fn rdp(data: &[u8], sniffed: &mut Sniffed) -> Result<(), Error> {
    // TPKT version and reserved byte, TPKT length, COTP length, COTP connection request, five
    // bytes skipped, then an RDP negotiation request with its length.
    let checks: [(usize, Option<u8>); 10] = [
        (0, Some(0x03)),
        (1, Some(0x00)),
        (2, Some(0x00)),
        (3, Some(19)),
        (4, Some(14)),
        (5, Some(0xe0)),
        (10, None),
        (11, Some(0x01)),
        (12, None),
        (13, Some(8)),
    ];
    for (offset, want) in checks {
        let Some(&byte) = data.get(offset) else {
            return Err(Error::NeedMoreData);
        };
        if want.is_some_and(|want| want != byte) {
            return Err(invalid());
        }
    }
    sniffed.protocol = Some("rdp");
    Ok(())
}

#[cfg(feature = "bittorrent")]
pub(crate) fn bittorrent(data: &[u8], sniffed: &mut Sniffed) -> Result<(), Error> {
    const HEADER: &[u8] = b"BitTorrent protocol";
    let Some((&first, rest)) = data.split_first() else {
        return Err(Error::NeedMoreData);
    };
    if first != 19 {
        return Err(invalid());
    }
    let seen = &rest[..rest.len().min(HEADER.len())];
    if seen != &HEADER[..seen.len()] {
        return Err(invalid());
    }
    if seen.len() < HEADER.len() {
        return Err(Error::NeedMoreData);
    }
    sniffed.protocol = Some("bittorrent");
    Ok(())
}

#[cfg(feature = "bittorrent")]
pub(crate) fn utp(packet: &[u8], sniffed: &mut Sniffed) -> Result<(), Error> {
    if packet.len() < 20 {
        return Err(invalid());
    }
    let (version, kind) = (packet[0] & 0x0f, packet[0] >> 4);
    if version != 1 || kind > 4 {
        return Err(invalid());
    }
    let mut extension = packet[1];
    // sing-box walks the extensions with a bytes.Reader, whose Seek goes past the end without
    // an error; only the next read fails.
    let mut offset = 20usize;
    while extension != 0 {
        extension = *packet.get(offset).ok_or_else(|| Error::invalid("EOF"))?;
        if extension > 0x04 {
            return Err(invalid());
        }
        let length = *packet
            .get(offset + 1)
            .ok_or_else(|| Error::invalid("EOF"))?;
        offset += 2 + usize::from(length);
    }
    sniffed.protocol = Some("bittorrent");
    Ok(())
}

#[cfg(feature = "bittorrent")]
pub(crate) fn udp_tracker(packet: &[u8], sniffed: &mut Sniffed) -> Result<(), Error> {
    const PROTOCOL_ID: u64 = 0x41727101980;
    if packet.len() < 16 {
        return Err(invalid());
    }
    let mut reader = Reader::new(packet);
    let id = (u64::from(reader.u32().unwrap()) << 32) | u64::from(reader.u32().unwrap());
    if id != PROTOCOL_ID || reader.u32() != Some(0) {
        return Err(invalid());
    }
    sniffed.protocol = Some("bittorrent");
    Ok(())
}

#[cfg(feature = "stun")]
pub(crate) fn stun(packet: &[u8], sniffed: &mut Sniffed) -> Result<(), Error> {
    if packet.len() < 20 || packet[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        return Err(invalid());
    }
    if packet.len() < 20 + usize::from(u16::from_be_bytes([packet[2], packet[3]])) {
        return Err(invalid());
    }
    sniffed.protocol = Some("stun");
    Ok(())
}

#[cfg(feature = "dtls")]
pub(crate) fn dtls(packet: &[u8], sniffed: &mut Sniffed) -> Result<(), Error> {
    if packet.len() < 13
        || !matches!(packet[0], 20..=23 | 25)
        || packet[1] != 0xfe
        || !matches!(packet[2], 0xff | 0xfd)
    {
        return Err(invalid());
    }
    sniffed.protocol = Some("dtls");
    Ok(())
}

#[cfg(feature = "ntp")]
pub(crate) fn ntp(packet: &[u8], sniffed: &mut Sniffed) -> Result<(), Error> {
    if packet.len() < 48 {
        return Err(invalid());
    }
    let (version, mode) = ((packet[0] >> 3) & 0x07, packet[0] & 0x07);
    if !matches!(version, 3 | 4) || mode != 3 {
        return Err(invalid());
    }
    // Root delay and dispersion, in 1/65536 s, at most 16 s.
    let mut reader = Reader::new(&packet[4..12]);
    if [reader.u32().unwrap(), reader.u32().unwrap()]
        .iter()
        .any(|&value| value > 16 << 16)
    {
        return Err(invalid());
    }
    sniffed.protocol = Some("ntp");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(f: fn(&[u8], &mut Sniffed) -> Result<(), Error>, data: &[u8]) -> Result<Sniffed, Error> {
        let mut sniffed = Sniffed::default();
        f(data, &mut sniffed).map(|()| sniffed)
    }

    #[test]
    fn ssh_reports_the_client_and_waits_for_the_whole_prefix() {
        let sniffed = run(ssh, b"SSH-2.0-OpenSSH_for_Windows_8.1\r\nrest").unwrap();
        assert_eq!(sniffed.protocol, Some("ssh"));
        assert_eq!(sniffed.client.as_deref(), Some("OpenSSH_for_Windows_8.1"));
        assert_eq!(run(ssh, b"SSH-2."), Err(Error::NeedMoreData));
        assert!(matches!(run(ssh, b"SSH-1.99-x"), Err(Error::Invalid(_))));
    }

    #[test]
    fn ntp_takes_only_client_requests() {
        let mut request = vec![0x23];
        request.resize(48, 0);
        assert_eq!(run(ntp, &request).unwrap().protocol, Some("ntp"));
        request[0] = 0x24;
        assert!(run(ntp, &request).is_err(), "mode 4 is a server reply");
    }
}
