//! Reads a rule-set whose compressed part is the input, so the fuzzer works on the rules
//! rather than on zlib, and matches with whatever reads.

#![no_main]

use std::io::Write;

use libfuzzer_sys::fuzz_target;
use ours_srs::Rule;

const HOSTS: &[&str] = &["exact.example", "a.root.example", "ads.example", "", "."];

fn exercise(rules: &[Rule]) {
    for rule in rules {
        match rule {
            Rule::Default(rule) => {
                for host in HOSTS {
                    rule.domain.as_ref().map(|matcher| matcher.matches(host));
                    rule.adguard_domain
                        .as_ref()
                        .map(|matcher| matcher.matches(host));
                }
                rule.domain.as_ref().map(|matcher| matcher.dump());
                rule.adguard_domain.as_ref().map(|matcher| matcher.dump());
                rule.ip_cidr
                    .as_ref()
                    .map(|set| set.contains("198.51.100.1".parse().unwrap()));
            }
            Rule::Logical(rule) => exercise(&rule.rules),
        }
    }
}

fuzz_target!(|body: &[u8]| {
    let mut file = b"SRS\x05".to_vec();
    let mut encoder = flate2::write::ZlibEncoder::new(&mut file, flate2::Compression::fast());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap();
    if let Ok(set) = ours_srs::read(&file[..]) {
        exercise(&set.rules);
    }
});
