//! Reads an address under a layout and variant the first byte picks, then checks what reading
//! promises: no more taken than given, the size a stream reader would compute, and an address
//! that writes back and reads again.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::net::IpAddr;

use ours_wire::addr::{Host, Layout, Variant};

fuzz_target!(|data: &[u8]| {
    let Some((&flags, data)) = data.split_first() else {
        return;
    };
    let variant = Variant {
        layout: [Layout::SOCKS, Layout::VMESS, Layout::TUIC][usize::from(flags >> 6) % 3],
        unmap_write: flags & 2 != 0,
        empty_domain: flags & 4 != 0,
        utf8_before_port: flags & 16 != 0,
    };
    let Ok(Some((address, used))) = variant.read_optional(data) else {
        return;
    };
    assert!(used <= data.len());
    assert_eq!(variant.size(data), Ok(Some(used)));
    let mut out = Vec::new();
    variant
        .write_optional(address.as_ref(), &mut out)
        .expect("what was read fits");
    assert_eq!(out.len(), variant.written_len_optional(address.as_ref()));
    let (again, length) = variant
        .read_optional(&out)
        .expect("what was written reads")
        .expect("whole");
    assert_eq!(length, out.len());
    let mapped = matches!(
        address.map(|address| address.host),
        Some(Host::Ip(IpAddr::V6(ip))) if ip.to_ipv4_mapped().is_some()
    );
    if !mapped {
        assert_eq!(again, address);
    }
});
