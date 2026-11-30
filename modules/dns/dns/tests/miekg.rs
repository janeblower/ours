//! Messages miekg/dns v1.1.72 packed with compression, as sing-box 1.14.4 sends them: they read
//! as sing-box reads them and write back to the same bytes.

use std::net::IpAddr;

use ours_mod_dns::message::{self, Message, Name};

fn read(bytes: &[u8]) -> Message {
    let message = Message::parse(bytes).unwrap();
    assert_eq!(message.write(), bytes, "written back as miekg packs it");
    message
}

#[test]
fn a_query_with_edns() {
    let query = read(include_bytes!("data/query.bin"));
    assert_eq!(query.id, 0x4242);
    assert!(query.recursion_desired() && !query.response());
    assert_eq!(query.questions[0].name.to_string(), "www.example.com.");
    let opt = query.edns().unwrap();
    assert_eq!(
        (opt.udp_size(), opt.dnssec_ok(), opt.edns_version()),
        (1232, true, 0)
    );
}

#[test]
fn a_cname_chain_with_authorities_and_additionals() {
    let response = read(include_bytes!("data/cname.bin"));
    assert_eq!(response.questions[0].name.domain(), "www.Example.com");
    let addresses: Vec<IpAddr> = vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()];
    assert_eq!(response.addresses(), addresses);
    assert_eq!(
        response.answers[0].data,
        Name::parse("cdn.example.net").unwrap().wire()
    );
    assert_eq!(response.authorities.len(), 2);
    assert_eq!(
        response.additionals[0].address(),
        Some("2001:db8::1".parse().unwrap())
    );
}

#[test]
fn a_name_error_with_its_soa() {
    let response = read(include_bytes!("data/nxdomain.bin"));
    assert_eq!(response.rcode(), message::RCODE_NAME_ERROR);
    assert!(response.addresses().is_empty());
    let soa = &response.authorities[0];
    assert_eq!(soa.rtype, message::TYPE_SOA);
    assert_eq!(&soa.data[soa.data.len() - 4..], &300u32.to_be_bytes());
}

#[test]
fn https_hints_count_as_addresses() {
    let response = read(include_bytes!("data/https.bin"));
    let addresses: Vec<IpAddr> = ["192.0.2.7", "192.0.2.8", "2001:db8::7"]
        .iter()
        .map(|ip| ip.parse().unwrap())
        .collect();
    assert_eq!(response.addresses(), addresses);
}

#[test]
fn types_with_names_in_their_data() {
    let response = read(include_bytes!("data/mixed.bin"));
    let types: Vec<u16> = response.answers.iter().map(|record| record.rtype).collect();
    assert_eq!(types, [15, 16, 33, 35, 12, 257]);
    let subnet = response.edns().unwrap().options();
    assert_eq!(
        subnet,
        [(
            message::OPTION_CLIENT_SUBNET,
            &[0, 1, 24, 0, 198, 51, 100][..]
        )]
    );
}
