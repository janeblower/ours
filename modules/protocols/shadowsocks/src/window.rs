//! The sliding window of received packet ids of a 2022 session. The file stands alone: `formal/lean`
//! translates it to prove it.

/// The sliding window's shape, as `shadowaead_2022` defines it.
const WINDOW_BITS: u32 = 6;
const WINDOW_SIZE: u64 = (WINDOW_RING - 1) * (1 << WINDOW_BITS);
const WINDOW_RING: u64 = 1 << 7;
const WINDOW_MASK: u64 = WINDOW_RING - 1;

/// Rejects a packet id that was seen before, within the window.
#[derive(Clone)]
pub struct Window {
    last: u64,
    ring: [u64; WINDOW_RING as usize],
}

impl Default for Window {
    fn default() -> Self {
        Window {
            last: 0,
            ring: [0; WINDOW_RING as usize],
        }
    }
}

impl Window {
    /// Whether `counter` is new: ahead of the window, or in it and unset.
    pub fn check(&self, counter: u64) -> bool {
        if counter > self.last {
            return true;
        }
        if self.last - counter > WINDOW_SIZE {
            return false;
        }
        let block = (counter >> WINDOW_BITS) & WINDOW_MASK;
        let bit = counter & ((1 << WINDOW_BITS) - 1);
        (self.ring[block as usize] >> bit) & 1 == 0
    }

    pub fn add(&mut self, counter: u64) {
        let block = counter >> WINDOW_BITS;
        if counter > self.last {
            let last_block = self.last >> WINDOW_BITS;
            let diff = block.saturating_sub(last_block).min(WINDOW_RING);
            let mut index = last_block;
            for _ in 0..diff {
                index = (index + 1) & WINDOW_MASK;
                self.ring[index as usize] = 0;
            }
            self.last = counter;
        }
        let block = (block & WINDOW_MASK) as usize;
        let bit = counter & ((1 << WINDOW_BITS) - 1);
        self.ring[block] |= 1 << bit;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_rejects_a_repeat_and_accepts_later_ids() {
        let mut window = Window::default();
        assert!(window.check(1));
        window.add(1);
        assert!(!window.check(1));
        assert!(window.check(2));
        window.add(2);
        assert!(window.check(100));
        window.add(100);
        assert!(!window.check(100));
        assert!(window.check(101));
    }

    #[test]
    fn a_window_forgets_ids_behind_it() {
        let mut window = Window::default();
        window.add(1);
        window.add(WINDOW_SIZE + 1000);
        assert!(!window.check(1), "an id far behind the window is refused");
        assert!(!window.check(999), "just past the window");
        assert!(window.check(1000), "the oldest id of the window");
    }

    /// Against a set of every id taken: late ids are taken once, none twice, however far the
    /// window jumps.
    #[test]
    fn a_window_takes_each_id_once_in_any_order() {
        let mut window = Window::default();
        let (mut taken, mut last) = (std::collections::HashSet::new(), 0);
        let mut random = 1u64;
        for step in 0..200_000 {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let id = match random % 64 {
                0 => last + random % (3 * WINDOW_SIZE),
                1..16 => last + random % 100,
                _ => last.saturating_sub(random % (WINDOW_SIZE + 200)),
            };
            let new = last.saturating_sub(id) <= WINDOW_SIZE && !taken.contains(&id);
            assert_eq!(
                window.check(id),
                new,
                "step {step}: id {id}, the last {last}"
            );
            if new {
                window.add(id);
                taken.insert(id);
                last = last.max(id);
            }
        }
    }
}
