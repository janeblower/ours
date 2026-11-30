//! The replay window against the whitepaper's rule over a set of every counter seen: a counter is
//! new unless it was seen, is older than the window below the highest, or is past the limit.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_wireguard::replay::{REJECT_AFTER_MESSAGES, Window};
use std::collections::BTreeSet;

const WINDOW: u64 = 127 * 64;

fuzz_target!(|data: &[u8]| {
    let mut window = Window::default();
    let mut seen = BTreeSet::new();
    let mut highest = 0u64;
    for op in data.as_chunks::<5>().0 {
        let value = u64::from(u32::from_le_bytes([op[1], op[2], op[3], op[4]]));
        let counter = match op[0] % 7 {
            0 => value % 512,
            1 => highest.saturating_add(value % 300),
            2 => highest.saturating_sub(value % 9000),
            3 => highest.saturating_sub(WINDOW + value % 4).saturating_add(2),
            4 => REJECT_AFTER_MESSAGES - 3 + value % 6,
            5 => value << 32 | value,
            _ => highest.saturating_add(value << 12),
        };
        let expected = counter < REJECT_AFTER_MESSAGES
            && !seen.contains(&counter)
            && highest.saturating_sub(counter) <= WINDOW;
        assert_eq!(window.accept(counter), expected, "counter {counter}");
        if expected {
            seen.insert(counter);
            highest = highest.max(counter);
        }
    }
});
