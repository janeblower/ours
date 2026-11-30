//! Reads what a SOCKS client sends (the SOCKS4 and 4a request, the SOCKS5 greeting, credentials,
//! request and UDP datagram) and what a server answers, under the reader the first byte picks:
//! what was read must be no more than given and must read the same once written back.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_proto::socks::{socks4, socks5};
use std::fmt::Debug;

fn again<T: PartialEq + Debug, E: Debug>(
    data: &[u8],
    read: impl Fn(&[u8]) -> Result<Option<(T, usize)>, E>,
    write: impl Fn(&T) -> Option<Vec<u8>>,
) {
    let Ok(Some((value, used))) = read(data) else {
        return;
    };
    assert!(used <= data.len());
    assert!(matches!(read(&data[..used]), Ok(Some((_, n))) if n == used));
    if let Some(out) = write(&value) {
        let (second, length) = read(&out).unwrap().unwrap();
        assert_eq!((&second, length), (&value, out.len()));
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, data)) = data.split_first() else {
        return;
    };
    match which % 8 {
        0 => again(data, socks4::read_request, |r| {
            socks4::write_request(r).ok()
        }),
        1 => again(data, socks5::read_auth_request, |r| {
            socks5::write_auth_request(r).ok()
        }),
        2 => again(data, socks5::read_auth, |r| socks5::write_auth(r).ok()),
        3 => again(data, socks5::read_request, |r| {
            socks5::write_request(r).ok()
        }),
        4 => again(data, socks5::read_response, |r| {
            Some(socks5::write_response(r))
        }),
        5 => again(data, socks4::read_response, |r| {
            Some(socks4::write_response(r))
        }),
        6 => {
            let _ = socks5::read_auth_response(data);
            let _ = socks5::read_auth_status(data);
        }
        _ => again(data, socks5::read_datagram, |d| {
            let mut out = Vec::new();
            socks5::write_datagram(&mut out, d).ok()?;
            Some(out)
        }),
    }
});
