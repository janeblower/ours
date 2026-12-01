//! Name compression against the plainest writer: every suffix of every name written so far in a
//! map, a pointer to the first place each was written at while that is below 0x4000. Messages
//! the input spells, with names sharing suffixes, write to the same bytes, read back as they
//! were and take no more room than uncompressed. `fuzz/` runs the same check over inputs a
//! fuzzer finds.

use std::collections::HashMap;

use ours_dns_wire::{Message, Name, Question, Record};

/// Labels that make suffixes shared, in two cases, and one with bytes that look like a pointer.
const LABELS: [&str; 8] = [
    "a",
    "bb",
    "www",
    "example",
    "Example",
    "com",
    "org",
    "\\192\\001",
];

/// Record data: `fixed` bytes, then names compressed when `compressed`, then `rest`.
struct Data {
    fixed: Vec<u8>,
    names: Vec<Name>,
    compressed: bool,
    rest: Vec<u8>,
}

struct Reference {
    out: Vec<u8>,
    names: HashMap<Vec<u8>, u16>,
}

impl Reference {
    fn u16(&mut self, value: u16) {
        self.out.extend_from_slice(&value.to_be_bytes());
    }

    fn name(&mut self, wire: &[u8], compress: bool) {
        let mut at = 0;
        while wire[at] != 0 {
            let suffix = &wire[at..];
            if compress {
                if let Some(&offset) = self.names.get(suffix) {
                    self.u16(0xc000 | offset);
                    return;
                }
                if self.out.len() < 0x4000 {
                    self.names.insert(suffix.to_vec(), self.out.len() as u16);
                }
            }
            let length = usize::from(wire[at]);
            self.out.extend_from_slice(&wire[at..=at + length]);
            at += 1 + length;
        }
        self.out.push(0);
    }
}

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let (&first, rest) = self.0.split_first().unwrap_or((&0, &[]));
        self.0 = rest;
        first
    }

    fn name(&mut self) -> Name {
        let labels: Vec<&str> = (0..self.byte() % 6)
            .map(|_| LABELS[usize::from(self.byte()) % LABELS.len()])
            .collect();
        Name::parse(&labels.join(".")).unwrap()
    }
}

/// The first two bytes are the message ID; then each byte picks a question or a record type
/// and the bytes after it its names, or how long its data is.
pub fn check(input: &[u8]) {
    let mut input = Input(input);
    let mut message = Message {
        id: u16::from_be_bytes([input.byte(), input.byte()]),
        ..Message::default()
    };
    let mut entries = Vec::new();
    while !input.0.is_empty() && entries.len() < 400 {
        let pick = input.byte();
        if pick % 10 == 9 {
            let name = input.name();
            message.questions.push(Question::new(name, 1));
            continue;
        }
        let owner = input.name();
        let (rtype, data) = match pick % 10 {
            0 => (1, raw(vec![192, 0, 2, 1])),
            1 => (2, compressed(vec![], vec![input.name()], vec![])),
            2 => (5, compressed(vec![], vec![input.name()], vec![])),
            3 => (12, compressed(vec![], vec![input.name()], vec![])),
            4 => (15, compressed(vec![0, 10], vec![input.name()], vec![])),
            5 => (
                6,
                compressed(vec![], vec![input.name(), input.name()], vec![7; 20]),
            ),
            // Not a type RFC 1035 defines: its name stays as it is.
            6 => (
                33,
                Data {
                    fixed: vec![0, 1, 0, 2, 0, 80],
                    names: vec![input.name()],
                    compressed: false,
                    rest: vec![],
                },
            ),
            // Long data, so that names come past where pointers reach.
            7 => (16, raw(vec![0x2a; usize::from(input.byte()) * 64])),
            _ => (28, raw(vec![0; 16])),
        };
        let mut bytes = data.fixed.clone();
        for name in &data.names {
            bytes.extend_from_slice(name.wire());
        }
        bytes.extend_from_slice(&data.rest);
        let record = Record {
            name: owner,
            rtype,
            class: 1,
            ttl: 60,
            data: bytes,
        };
        entries.push((pick / 10 % 3, record, data));
    }
    let section = |index| -> Vec<Record> {
        entries
            .iter()
            .filter(|entry| entry.0 == index)
            .map(|entry| entry.1.clone())
            .collect()
    };
    message.answers = section(0);
    message.authorities = section(1);
    message.additionals = section(2);

    let mut reference = Reference {
        out: Vec::new(),
        names: HashMap::new(),
    };
    reference.u16(message.id);
    reference.u16(message.flags);
    reference.u16(message.questions.len() as u16);
    for index in 0..3 {
        reference.u16(entries.iter().filter(|entry| entry.0 == index).count() as u16);
    }
    for question in &message.questions {
        reference.name(question.name.wire(), true);
        reference.u16(question.qtype);
        reference.u16(question.qclass);
    }
    for index in 0..3 {
        for (_, record, data) in entries.iter().filter(|entry| entry.0 == index) {
            reference.name(record.name.wire(), true);
            reference.u16(record.rtype);
            reference.u16(record.class);
            reference.out.extend_from_slice(&record.ttl.to_be_bytes());
            let length_at = reference.out.len();
            reference.u16(0);
            reference.out.extend_from_slice(&data.fixed);
            for name in &data.names {
                reference.name(name.wire(), data.compressed);
            }
            reference.out.extend_from_slice(&data.rest);
            let length = (reference.out.len() - length_at - 2) as u16;
            reference.out[length_at..length_at + 2].copy_from_slice(&length.to_be_bytes());
        }
    }

    let wire = message.write();
    assert_eq!(wire, reference.out);
    assert_eq!(Message::parse(&wire).as_ref(), Ok(&message));
    let uncompressed = 12
        + message
            .questions
            .iter()
            .map(|question| question.name.wire().len() + 4)
            .sum::<usize>()
        + message
            .records()
            .map(|record| record.pack().len())
            .sum::<usize>();
    assert!(
        wire.len() <= uncompressed,
        "{} > {uncompressed}",
        wire.len()
    );
}

fn raw(bytes: Vec<u8>) -> Data {
    Data {
        fixed: bytes,
        names: vec![],
        compressed: false,
        rest: vec![],
    }
}

fn compressed(fixed: Vec<u8>, names: Vec<Name>, rest: Vec<u8>) -> Data {
    Data {
        fixed,
        names,
        compressed: true,
        rest,
    }
}

#[test]
fn names_compress_as_the_plainest_writer_does() {
    // xorshift64*: reproducible without a dependency.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    for _ in 0..2_000 {
        let length = next() % 400;
        let input: Vec<u8> = (0..length).map(|_| next() as u8).collect();
        check(&input);
    }
}
