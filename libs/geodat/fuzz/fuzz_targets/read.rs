//! Reads a geosite/geoip file of arbitrary bytes. What the file lists must be findable, an entry
//! holds only what its kind allows (prefixes within the address width), attributes only narrow
//! an entry and `!` only flips it, and nothing allocates for a length the input does not carry.
//! Read an entry at a time, the file lists the same codes, and fails where it fails whole.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

use ours_geodat::{Entry, Reader, Selector, codes, find};

fn streamed(data: &[u8], take: bool) -> Result<Vec<String>, String> {
    let mut reader = Reader::new(Cursor::new(data))?;
    let mut codes = Vec::new();
    while let Some((code, _)) = reader.next(|_| take)? {
        codes.push(code.to_string());
    }
    Ok(codes)
}

fuzz_target!(|data: &[u8]| {
    let whole = codes(data);
    assert_eq!(streamed(data, true).ok(), whole.clone().ok());
    assert_eq!(streamed(data, false).is_ok(), whole.is_ok());
    let Ok(listed) = codes(data) else {
        let _ = find(data, &Selector::parse("cn").unwrap());
        return;
    };
    for code in listed.iter().take(8) {
        let Ok(plain) = Selector::parse(code) else {
            continue;
        };
        if plain.code != code.to_ascii_uppercase() {
            continue;
        }
        let found = find(data, &plain);
        if let Err(error) = &found {
            assert!(
                !error.starts_with("no code"),
                "{code}: listed but not found"
            );
        }
        match found {
            Ok(Entry::Site(domains)) => {
                let narrowed = Selector::parse(&format!("{code}@cn@ads")).unwrap();
                if let Ok(Entry::Site(few)) = find(data, &narrowed) {
                    assert!(few.iter().all(|domain| domains.contains(domain)));
                }
                assert!(find(data, &Selector::parse(&format!("!{code}")).unwrap()).is_err());
            }
            Ok(Entry::Ip { cidrs, reverse }) => {
                for cidr in &cidrs {
                    let width = if cidr.ip.is_ipv4() { 32 } else { 128 };
                    assert!(cidr.prefix <= width);
                }
                let flipped = Selector::parse(&format!("!{code}")).unwrap();
                match find(data, &flipped) {
                    Ok(Entry::Ip {
                        cidrs: other,
                        reverse: other_reverse,
                    }) => assert!(other == cidrs && other_reverse != reverse),
                    other => panic!("{code}: flipped {other:?}"),
                }
                assert!(find(data, &Selector::parse(&format!("{code}@cn")).unwrap()).is_err());
            }
            Err(_) => {}
        }
    }
});
