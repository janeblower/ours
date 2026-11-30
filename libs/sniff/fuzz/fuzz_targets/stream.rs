//! Sniffs the first bytes of a stream with each stream sniffer alone and with all together.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_sniff::{STREAM_DEFAULT, Sniffed};

fuzz_target!(|data: &[u8]| {
    for sniffer in STREAM_DEFAULT {
        let mut sniffed = Sniffed::default();
        let _ = ours_sniff::stream(data, &[*sniffer], &mut sniffed);
    }
    let mut sniffed = Sniffed::default();
    let _ = ours_sniff::stream(data, STREAM_DEFAULT, &mut sniffed);
});
