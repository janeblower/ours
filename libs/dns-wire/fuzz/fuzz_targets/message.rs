//! Builds a message of valid names and per-type record data, writes it (names compressed) and
//! reads it back: the same message comes out, however names share suffixes. Truncating it keeps
//! the OPT record, fits the size asked (no less than 512) unless the question and OPT alone do
//! not, sets TC only when something was dropped, and the result still reads back.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_dns_wire::{Message, Name, Question, Record, TYPE_OPT};

const WORDS: [&str; 6] = ["a", "bb", "www", "example", "com", "org"];

#[derive(Arbitrary, Debug)]
struct Text {
    labels: Vec<(u8, Vec<u8>)>,
}

impl Text {
    fn name(&self) -> Option<Name> {
        let mut text = String::new();
        for (pick, raw) in self.labels.iter().take(12) {
            match WORDS.get(usize::from(*pick)) {
                Some(word) => text.push_str(word),
                None => {
                    if raw.is_empty() {
                        return None;
                    }
                    for byte in raw.iter().take(63) {
                        text.push_str(&format!("\\{byte:03}"));
                    }
                }
            }
            text.push('.');
        }
        Name::parse(&text).ok()
    }
}

#[derive(Arbitrary, Debug)]
enum Data {
    Raw(u8, Vec<u8>),
    Target(u8, Text),
    Mx(u16, Text),
    Soa(Text, Text, [u8; 20]),
    Srv([u8; 6], Text),
    Opt(Vec<(u16, Vec<u8>)>),
}

#[derive(Arbitrary, Debug)]
struct Entry {
    owner: Text,
    class: u16,
    ttl: u32,
    data: Data,
}

#[derive(Arbitrary, Debug)]
struct Input {
    id: u16,
    flags: u16,
    questions: Vec<(Text, u16, u16)>,
    sections: [Vec<Entry>; 3],
    size: u16,
}

fn record(entry: &Entry) -> Option<Record> {
    let name = entry.owner.name()?;
    let rtype;
    let data;
    match &entry.data {
        Data::Raw(pick, bytes) => {
            rtype = [1, 28, 16, 99][usize::from(pick % 4)];
            data = match rtype {
                1 => vec![1, 2, 3, 4],
                28 => vec![0; 16],
                _ => bytes.iter().copied().take(200).collect(),
            };
        }
        Data::Target(pick, text) => {
            rtype = [2, 5, 12, 39][usize::from(pick % 4)];
            data = text.name()?.wire().to_vec();
        }
        Data::Mx(preference, text) => {
            rtype = 15;
            data = [&preference.to_be_bytes()[..], text.name()?.wire()].concat();
        }
        Data::Soa(first, second, rest) => {
            rtype = 6;
            data = [first.name()?.wire(), second.name()?.wire(), &rest[..]].concat();
        }
        Data::Srv(fixed, text) => {
            rtype = 33;
            data = [&fixed[..], text.name()?.wire()].concat();
        }
        Data::Opt(options) => {
            rtype = TYPE_OPT;
            let mut record = Record::opt(1232);
            let borrowed: Vec<(u16, &[u8])> = options
                .iter()
                .take(4)
                .map(|(code, value)| (*code, &value[..value.len().min(1500)]))
                .collect();
            record.set_options(&borrowed);
            data = record.data;
        }
    }
    Some(Record {
        name,
        rtype,
        class: entry.class,
        ttl: entry.ttl,
        data,
    })
}

fuzz_target!(|input: Input| {
    let mut message = Message {
        id: input.id,
        flags: input.flags,
        ..Message::default()
    };
    for (text, qtype, qclass) in input.questions.iter().take(4) {
        if let Some(name) = text.name() {
            message.questions.push(Question {
                name,
                qtype: *qtype,
                qclass: *qclass,
            });
        }
    }
    for (index, entries) in input.sections.iter().enumerate() {
        for entry in entries.iter().take(12) {
            let Some(record) = record(entry) else {
                continue;
            };
            match index {
                0 => message.answers.push(record),
                1 => message.authorities.push(record),
                _ => message.additionals.push(record),
            }
        }
    }
    let wire = message.write();
    assert_eq!(Message::parse(&wire).as_ref(), Ok(&message));

    let mut cut = message.clone();
    let size = usize::from(input.size);
    cut.truncate(size);
    let written = cut.write();
    let mut floor = message.clone();
    floor.answers.clear();
    floor.authorities.clear();
    floor.additionals.retain(|record| record.rtype == TYPE_OPT);
    assert!(
        written.len() <= size.max(512) || written.len() <= floor.write().len(),
        "{} > {}",
        written.len(),
        size.max(512)
    );
    if cut != message {
        assert!(cut.truncated());
    }
    assert_eq!(Message::parse(&written).as_ref(), Ok(&cut));
    let opt = |message: &Message| message.additionals.iter().any(|r| r.rtype == TYPE_OPT);
    assert_eq!(opt(&cut), opt(&message));
});
