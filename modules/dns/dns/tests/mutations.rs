//! Reading damaged messages: miekg's, mutated at random but reproducibly, must read as an error
//! or as a message that writes back to one reading the same. `fuzz/` runs the same over inputs
//! a fuzzer finds.

use ours_mod_dns::Message;

const SEEDS: &[&[u8]] = &[
    include_bytes!("data/query.bin"),
    include_bytes!("data/cname.bin"),
    include_bytes!("data/nxdomain.bin"),
    include_bytes!("data/https.bin"),
    include_bytes!("data/mixed.bin"),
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
                let interesting = [0x00, 0x01, 0x3f, 0x40, 0xc0, 0xff];
                if !data.is_empty() {
                    data[at] = interesting[random.below(interesting.len())];
                }
            }
        }
    }
}

#[test]
fn mutated_messages_read_or_fail_without_panicking() {
    let mut random = Random(0x5eed_0f5b_5b0c_5e75);
    let mut read = 0;
    for round in 0..20_000 {
        let mut data = SEEDS[round % SEEDS.len()].to_vec();
        mutate(&mut random, &mut data);
        if let Ok(message) = Message::parse(&data) {
            assert_eq!(
                Message::parse(&message.write()).as_ref(),
                Ok(&message),
                "{data:02x?}"
            );
            message.addresses();
            message.rcode();
            read += 1;
        }
    }
    assert!(
        read > 1_000,
        "mutations should leave some messages readable, {read} were"
    );
}
