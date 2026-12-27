//! The sliding window of received counters (RFC 6479), as wireguard-go and the kernel keep it.

const BLOCK_BITS: u64 = 64;
const RING_BLOCKS: u64 = 128;
const WINDOW: u64 = (RING_BLOCKS - 1) * BLOCK_BITS;

/// Transport counters at or past this are refused: `RejectAfterMessages` of the whitepaper.
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

pub struct Window {
    last: u64,
    ring: [u64; RING_BLOCKS as usize],
}

impl Default for Window {
    fn default() -> Self {
        Window {
            last: 0,
            ring: [0; RING_BLOCKS as usize],
        }
    }
}

impl Window {
    /// Whether `counter` is new; marks it seen.
    pub fn accept(&mut self, counter: u64) -> bool {
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        let mut block = counter / BLOCK_BITS;
        if counter > self.last {
            let current = self.last / BLOCK_BITS;
            let diff = (block - current).min(RING_BLOCKS);
            for step in 1..=diff {
                self.ring[((current + step) % RING_BLOCKS) as usize] = 0;
            }
            self.last = counter;
        } else if self.last - counter > WINDOW {
            return false;
        }
        block %= RING_BLOCKS;
        let bit = 1u64 << (counter % BLOCK_BITS);
        let old = self.ring[block as usize];
        self.ring[block as usize] = old | bit;
        old & bit == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn duplicates_and_stale_counters_are_refused() {
        let mut window = Window::default();
        assert!(window.accept(0));
        assert!(!window.accept(0));
        assert!(window.accept(2));
        assert!(window.accept(1));
        assert!(!window.accept(1));
        assert!(window.accept(10_000));
        assert!(!window.accept(10_000 - WINDOW - 1));
        assert!(window.accept(10_000 - WINDOW + 1));
        assert!(window.accept(20_000_000));
        assert!(!window.accept(10_000));
        assert!(!window.accept(REJECT_AFTER_MESSAGES));
    }

    /// Against the counters themselves: one is taken once, and not from further back than the
    /// window reaches, whatever order they come in.
    #[test]
    fn counters_are_taken_as_a_set_of_them_would_be() {
        // xorshift64*: reproducible without a dependency.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut below = |bound: u64| {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d) % bound
        };
        for start in [0, REJECT_AFTER_MESSAGES - 200_000] {
            let (mut window, mut seen, mut last) = (Window::default(), HashSet::new(), 0);
            if start > 0 {
                assert!(window.accept(start) && seen.insert(start));
                last = start;
            }
            for step in 0..200_000 {
                let counter = match below(20) {
                    0 => last.saturating_add(below(3 * WINDOW)),
                    1 => last.saturating_sub(WINDOW - 2 + below(5)),
                    2 => last.saturating_sub(below(2 * WINDOW)),
                    3..=9 => last.saturating_sub(below(200)),
                    _ => last + below(4),
                };
                let new = counter < REJECT_AFTER_MESSAGES
                    && last.saturating_sub(counter) <= WINDOW
                    && seen.insert(counter);
                assert_eq!(
                    window.accept(counter),
                    new,
                    "step {step}: {counter} after {last}"
                );
                if new {
                    last = last.max(counter);
                }
            }
        }
    }
}
