//! The domains of a list's plain rules as 56-bit hashes, one Elias–Fano set per tag: about five
//! bytes a rule however long its domain is, where a trie of the names takes 12 to 21.
//!
//! A hash stands for its domain, so a name the list does not hold matches when its hash equals
//! one the list does: for n rules, a chance of n / 2^56 for each suffix of a name looked up. The
//! usage docs (`docs/usage/config/adblock.md`) give the odds and what to do about such a block.
//! Compiled lists keep the hashes on disk: the hash function must not change.

/// Tags are the bytes below this one, which no domain holds.
pub const TAG_LIMIT: u8 = 0x20;

const BITS: u32 = 56;
/// Zeros of the high bits between two select samples.
const SAMPLE: usize = 256;

pub struct Names {
    sets: Vec<(u8, EliasFano)>,
}

/// wyhash's mixing with fixed constants: fast on short keys, and stable across builds.
fn hash(bytes: &[u8]) -> u64 {
    fn mum(a: u64, b: u64) -> u64 {
        let product = u128::from(a) * u128::from(b);
        product as u64 ^ (product >> 64) as u64
    }
    let mut hash = 0xa076_1d64_78bd_642f ^ bytes.len() as u64;
    let (words, rest) = bytes.as_chunks::<8>();
    for word in words {
        hash = mum(hash ^ u64::from_le_bytes(*word), 0xe703_7ed1_a0b4_28db);
    }
    let mut tail = [0; 8];
    tail[..rest.len()].copy_from_slice(rest);
    hash = mum(
        hash ^ u64::from_le_bytes(tail) ^ 0x8ebc_6af0_9c88_c6e3,
        0xe703_7ed1_a0b4_28db,
    );
    mum(hash, 0x5899_65cc_7537_4cc3)
}

impl Names {
    /// `keys`: each a domain reversed and then its tag, one after another.
    pub fn build(keys: &[u8]) -> Names {
        let count = keys.iter().filter(|byte| **byte < TAG_LIMIT).count();
        let mut values = Vec::with_capacity(count);
        for key in keys.split_inclusive(|byte| *byte < TAG_LIMIT) {
            let (tag, name) = key.split_last().expect("a key ends in its tag");
            values.push((u64::from(*tag) << BITS) | (hash(name) >> (64 - BITS)));
        }
        Names::from_values(values)
    }

    /// The tag of each value is its top byte, the hash the rest.
    fn from_values(mut values: Vec<u64>) -> Names {
        values.sort_unstable();
        values.dedup();
        let sets = values
            .chunk_by_mut(|a, b| a >> BITS == b >> BITS)
            .map(|run| {
                let tag = (run[0] >> BITS) as u8;
                run.iter_mut().for_each(|value| *value &= (1 << BITS) - 1);
                (tag, EliasFano::new(run))
            })
            .collect();
        Names { sets }
    }

    /// Calls `found(length, tag)` for each tag of `key[..length]`, where `length` is the end of
    /// `key` or the position of a `stop` byte, shortest first.
    pub fn walk(&self, key: &[u8], stop: u8, mut found: impl FnMut(usize, u8)) {
        let stops = key.iter().enumerate().filter(|(_, byte)| **byte == stop);
        for at in stops.map(|(at, _)| at).chain([key.len()]) {
            let hash = hash(&key[..at]) >> (64 - BITS);
            for (tag, set) in &self.sets {
                if set.contains(hash) {
                    found(at, *tag);
                }
            }
        }
    }

    fn len(&self) -> usize {
        self.sets.iter().map(|(_, set)| set.len).sum()
    }

    pub fn heap_bytes(&self) -> usize {
        self.sets
            .iter()
            .map(|(_, set)| set.heap_bytes())
            .sum::<usize>()
            + self.sets.capacity() * std::mem::size_of::<(u8, EliasFano)>()
    }

    /// The values, tag and hash, as [`Names::read`] reads them.
    pub fn write(&self, out: &mut impl std::io::Write) -> std::io::Result<()> {
        out.write_all(&(self.len() as u32).to_le_bytes())?;
        for (tag, set) in &self.sets {
            for value in set.values() {
                out.write_all(&((u64::from(*tag) << BITS) | value).to_le_bytes())?;
            }
        }
        Ok(())
    }

    pub fn read(bytes: &mut &[u8]) -> Result<Names, String> {
        let truncated = || "compiled list: truncated".to_string();
        let (count, rest) = bytes.split_first_chunk::<4>().ok_or_else(truncated)?;
        let count = u32::from_le_bytes(*count) as usize;
        let length = count.checked_mul(8).filter(|length| *length <= rest.len());
        let (values, rest) = rest.split_at(length.ok_or_else(truncated)?);
        *bytes = rest;
        let values: Vec<u64> = values
            .as_chunks::<8>()
            .0
            .iter()
            .map(|value| u64::from_le_bytes(*value))
            .collect();
        // A zero tag would wrap in `rules::bits`.
        let tags = 1..u64::from(TAG_LIMIT);
        if values.iter().any(|value| !tags.contains(&(value >> BITS))) {
            return Err("compiled list: a hash without its tag".into());
        }
        Ok(Names::from_values(values))
    }
}

/// Sorted distinct values below 2^56: the low bits of each packed, the high bits as a unary
/// bitmap, and where every SAMPLEth zero of that bitmap is.
struct EliasFano {
    len: usize,
    low_bits: u32,
    low: Vec<u64>,
    high: Vec<u64>,
    samples: Vec<u32>,
}

impl EliasFano {
    fn new(values: &[u64]) -> EliasFano {
        let len = values.len();
        let n = len.max(1);
        // log2 of the count high bits, rounded whichever way takes fewer bits in all.
        let floor = n.ilog2().min(BITS);
        let cost = |high: u32| n as u64 * u64::from(BITS - high) + (1 << high);
        let high_bits = if floor < BITS && cost(floor + 1) < cost(floor) {
            floor + 1
        } else {
            floor
        };
        let low_bits = BITS - high_bits;
        let positions = len + (1 << high_bits);
        let mut high = vec![0u64; positions / 64 + 2];
        let mut low = vec![0u64; len * low_bits as usize / 64 + 2];
        let mask = (1u64 << low_bits) - 1;
        for (index, value) in values.iter().enumerate() {
            let at = (value >> low_bits) as usize + index;
            high[at / 64] |= 1 << (at % 64);
            let bit = index * low_bits as usize;
            low[bit / 64] |= (value & mask) << (bit % 64);
            if bit % 64 + low_bits as usize > 64 {
                low[bit / 64 + 1] |= (value & mask) >> (64 - bit % 64);
            }
        }
        let mut samples = Vec::with_capacity((1usize << high_bits).div_ceil(SAMPLE));
        let mut zeros = 0;
        for at in 0..positions {
            if (high[at / 64] >> (at % 64)) & 1 == 0 {
                if zeros % SAMPLE == 0 {
                    samples.push(at as u32);
                }
                zeros += 1;
            }
        }
        EliasFano {
            len,
            low_bits,
            low,
            high,
            samples,
        }
    }

    fn low(&self, index: usize) -> u64 {
        let bit = index * self.low_bits as usize;
        let (word, shift) = (bit / 64, (bit % 64) as u32);
        let value = self.low[word + 1].funnel_shr(self.low[word], shift);
        value & ((1 << self.low_bits) - 1)
    }

    fn one(&self, at: usize) -> bool {
        (self.high[at / 64] >> (at % 64)) & 1 != 0
    }

    /// The position of zero number `rank`.
    fn select_zero(&self, rank: usize) -> usize {
        let start = self.samples[rank / SAMPLE] as usize;
        let mut left = (rank % SAMPLE) as u32;
        let mut word = start / 64;
        let mut zeros = !self.high[word] & (!0 << (start % 64));
        while zeros.count_ones() <= left {
            left -= zeros.count_ones();
            word += 1;
            zeros = !self.high[word];
        }
        for _ in 0..left {
            zeros &= zeros - 1;
        }
        word * 64 + zeros.trailing_zeros() as usize
    }

    fn contains(&self, value: u64) -> bool {
        let bucket = (value >> self.low_bits) as usize;
        let low = value & ((1 << self.low_bits) - 1);
        let mut at = match bucket {
            0 => 0,
            _ => self.select_zero(bucket - 1) + 1,
        };
        while self.one(at) {
            let stored = self.low(at - bucket);
            if stored >= low {
                return stored == low;
            }
            at += 1;
        }
        false
    }

    fn values(&self) -> impl Iterator<Item = u64> + '_ {
        let (mut zeros, mut index) = (0u64, 0);
        (0..self.high.len() * 64).filter_map(move |at| {
            if index == self.len {
                return None;
            }
            if !self.one(at) {
                zeros += 1;
                return None;
            }
            index += 1;
            Some((zeros << self.low_bits) | self.low(index - 1))
        })
    }

    fn heap_bytes(&self) -> usize {
        (self.low.capacity() + self.high.capacity()) * 8 + self.samples.capacity() * 4
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(names: &[(&str, u8)]) -> Vec<u8> {
        let mut keys = Vec::new();
        for (name, tag) in names {
            keys.extend(name.bytes().rev());
            keys.push(*tag);
        }
        keys
    }

    fn walked(names: &Names, domain: &str) -> Vec<(usize, u8)> {
        let reversed: Vec<u8> = domain.bytes().rev().collect();
        let mut found = Vec::new();
        names.walk(&reversed, b'.', |at, tag| found.push((at, tag)));
        found
    }

    #[test]
    fn a_name_finds_the_tags_of_itself_and_its_parents() {
        let names = Names::build(&keys(&[
            ("example.org", 2),
            ("ads.example.org", 1),
            ("ads.example.org", 4),
            ("ads.example.org", 1),
            ("other.net", 2),
        ]));
        assert_eq!(names.len(), 4);
        assert_eq!(
            walked(&names, "x.ads.example.org"),
            [(11, 2), (15, 1), (15, 4)]
        );
        assert_eq!(walked(&names, "example.org"), [(11, 2)]);
        assert_eq!(walked(&names, "example.com"), []);
        assert_eq!(walked(&names, "org"), []);
    }

    /// The lists compiled before hold these: with another function they would match nothing.
    #[test]
    fn hashes_stay_as_they_are_on_disk() {
        for (name, want) in [
            ("", 0x8d5d_8afd_2e4f_7ba4),
            ("a", 0xda55_cbbf_c444_f781),
            ("example", 0xd487_5401_b012_c6aa),
            ("gro.elpm", 0x2137_eaf4_2444_1ecc),
            ("gro.elpmaxe", 0x5ea1_6388_18e5_4227),
            ("gro.elpmaxe.sdaxx", 0x25a4_37c6_03d8_1b3f),
        ] {
            assert_eq!(hash(name.as_bytes()), want, "{name:?}");
        }
    }

    #[test]
    fn many_names_are_all_found_and_others_are_not() {
        let listed: Vec<String> = (0..20_000).map(|i| format!("host{i}.example")).collect();
        let pairs: Vec<(&str, u8)> = listed.iter().map(|name| (name.as_str(), 2)).collect();
        let names = Names::build(&keys(&pairs));
        for name in &listed {
            assert_eq!(walked(&names, name), [(name.len(), 2)], "{name}");
        }
        for i in 0..20_000 {
            let name = format!("other{i}.example");
            assert_eq!(walked(&names, &name), [], "{name}");
        }
    }

    #[test]
    fn names_read_back_as_written() {
        let names = Names::build(&keys(&[
            ("a.example", 1),
            ("b.example", 2),
            ("a.example", 5),
        ]));
        let mut written = Vec::new();
        names.write(&mut written).unwrap();
        let mut bytes = &written[..];
        let read = Names::read(&mut bytes).unwrap();
        assert!(bytes.is_empty());
        assert_eq!(read.len(), 3);
        for name in ["a.example", "b.example", "c.example"] {
            assert_eq!(walked(&read, name), walked(&names, name), "{name}");
        }
        assert!(Names::read(&mut &written[..written.len() - 1]).is_err());
        let mut zero_tag = 1u32.to_le_bytes().to_vec();
        zero_tag.extend(7u64.to_le_bytes());
        assert!(Names::read(&mut &zero_tag[..]).is_err());
    }
}
