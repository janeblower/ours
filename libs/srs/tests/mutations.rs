//! Reading damaged rule-sets: the files sing-box wrote, their contents mutated at random but
//! reproducibly, must read as an error or as rules that match without panicking. `fuzz/` runs
//! the same over inputs a fuzzer finds.

use std::io::{Read, Write};

use ours_srs::Rule;

const SEEDS: &[&[u8]] = &[
    include_bytes!("data/all.srs"),
    include_bytes!("data/adguard.srs"),
    include_bytes!("data/domains-v1.srs"),
    include_bytes!("data/big.srs"),
];

const HOSTS: &[&str] = &[
    "exact.example",
    "a.root.example",
    "x.dotted.example",
    "ads.example",
    "d7.example",
    "",
    ".",
];

/// xorshift64*: reproducible without a dependency.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

fn body(file: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    flate2::read::ZlibDecoder::new(&file[4..])
        .read_to_end(&mut body)
        .unwrap();
    body
}

fn file(version: u8, body: &[u8]) -> Vec<u8> {
    let mut file = vec![b'S', b'R', b'S', version];
    let mut encoder = flate2::write::ZlibEncoder::new(&mut file, flate2::Compression::fast());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap();
    file
}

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

fn mutate(random: &mut Random, data: &mut Vec<u8>) {
    for _ in 0..1 + random.below(4) {
        let at = random.below(data.len().max(1));
        match random.below(6) {
            0 if !data.is_empty() => data[at] ^= 1 << random.below(8),
            1 if !data.is_empty() => data[at] = random.next() as u8,
            2 if !data.is_empty() => {
                data.remove(at);
            }
            3 => data.insert(at.min(data.len()), random.next() as u8),
            4 if !data.is_empty() => data.truncate(at),
            _ => {
                let interesting = [0x00, 0x01, 0x7f, 0x80, 0xff];
                if !data.is_empty() {
                    data[at] = interesting[random.below(interesting.len())];
                }
            }
        }
    }
}

#[test]
fn mutated_files_read_or_fail_without_panicking() {
    let mut random = Random(0x5eed_0f5b_5b0c_5e75);
    let mut read = 0;
    for round in 0..4_000 {
        let seed = SEEDS[round % SEEDS.len()];
        let mut data = body(seed);
        mutate(&mut random, &mut data);
        if let Ok(set) = ours_srs::read(&file(seed[3], &data)[..]) {
            exercise(&set.rules);
            read += 1;
        }
    }
    assert!(
        read > 100,
        "mutations should leave some files readable, {read} were"
    );
}
