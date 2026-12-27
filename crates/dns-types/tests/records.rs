//! Records as miekg/dns v1.1.72 reads and prints them: `UnpackRR` of the wire form, then
//! `RR.String()`. Each line of `data/miekg.txt` is a record in hex and its text as a quoted
//! string, or `error` where miekg refuses it.
#![cfg(feature = "records")]

use ours_dns_types::options::DNSRecord;

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}

#[test]
fn records_read_and_print_as_miekg_does() {
    let vectors = include_str!("data/miekg.txt");
    let mut wrong = Vec::new();
    for line in vectors.lines() {
        let (record, expected) = line.split_once(' ').unwrap();
        let got = DNSRecord::unpack(&bytes(record)).map_or("error".to_string(), |record| {
            format!("{:?}", record.to_string())
        });
        if got != expected {
            wrong.push(format!("{record}:\n  want {expected}\n  got  {got}"));
        }
    }
    assert!(vectors.lines().count() > 100, "the vectors are missing");
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(20)].join("\n")
    );
}
