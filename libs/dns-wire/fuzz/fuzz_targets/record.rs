//! Reads one record from arbitrary bytes. What was read packs and reads back as the same
//! record, its option list and address views do not panic, and records that equal each other
//! compare as the same.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_dns_wire::Record;

fuzz_target!(|data: &[u8]| {
    let Ok(record) = Record::unpack(data) else {
        return;
    };
    let packed = record.pack();
    assert_eq!(Record::unpack(&packed).as_ref(), Ok(&record));
    assert!(record.same_as(&record));
    record.address();
    record.udp_size();
    record.dnssec_ok();
    record.edns_version();
    let options = record.options();
    let mut copy = record.clone();
    let options: Vec<(u16, Vec<u8>)> = options
        .into_iter()
        .map(|(code, value)| (code, value.to_vec()))
        .collect();
    let borrowed: Vec<(u16, &[u8])> = options.iter().map(|(c, v)| (*c, &v[..])).collect();
    copy.set_options(&borrowed);
    assert_eq!(copy.options(), borrowed);
});
