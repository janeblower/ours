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
}
