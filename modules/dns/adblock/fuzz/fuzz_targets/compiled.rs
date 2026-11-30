//! Reads a compiled list as the cache of a downloaded one is read from disk. A refused one
//! stays refused; an accepted one answers names without a panic, and what it writes reads back
//! as the same bytes again.

#![no_main]

use std::collections::HashSet;

use libfuzzer_sys::fuzz_target;
use ours_mod_adblock::list::{Compiled, Found, Lookup};
use ours_mod_adblock::rules::Client;

fuzz_target!(|data: &[u8]| {
    let Some((flag, body)) = data.split_first() else {
        return;
    };
    let allow_list = flag & 1 != 0;
    let Ok(list) = Compiled::read(body, allow_list) else {
        return;
    };
    let client = Client {
        address: None,
        name: None,
    };
    for domain in [
        "ads.example",
        "a.b.c.example",
        "",
        "x",
        "track12.example.org",
    ] {
        let reversed: Vec<u8> = domain.bytes().rev().collect();
        let name = Lookup {
            domain,
            reversed: &reversed,
            qtype: 28,
            client: &client,
        };
        list.lookup(0, &name, &HashSet::new(), &mut Found::default());
    }
    list.heap_bytes();
    let mut first = Vec::new();
    list.write(&mut first).unwrap();
    let again = Compiled::read(&first, allow_list).expect("what was written reads");
    let mut second = Vec::new();
    again.write(&mut second).unwrap();
    assert_eq!(first, second);
});
