//! Cryptokey routing: the peer whose `allowed_ips` hold an address by the longest prefix.

use std::net::IpAddr;

#[derive(Clone)]
struct Node<T> {
    children: [u32; 2],
    value: Option<T>,
}

/// A binary trie over the bits of an address; nodes live in one vector, 0 is the root and stands
/// for "no child" in `children`.
#[derive(Clone)]
struct Trie<T> {
    nodes: Vec<Node<T>>,
}

impl<T: Clone> Trie<T> {
    fn new() -> Self {
        Trie {
            nodes: vec![Node {
                children: [0, 0],
                value: None,
            }],
        }
    }

    fn insert(&mut self, bits: u128, len: u8, value: T) {
        let mut node = 0usize;
        for depth in 0..len {
            let bit = ((bits >> (127 - depth)) & 1) as usize;
            let next = self.nodes[node].children[bit];
            node = if next == 0 {
                self.nodes.push(Node {
                    children: [0, 0],
                    value: None,
                });
                let index = self.nodes.len() - 1;
                self.nodes[node].children[bit] = index as u32;
                index
            } else {
                next as usize
            };
        }
        self.nodes[node].value = Some(value);
    }

    fn lookup(&self, bits: u128, max: u8) -> Option<&T> {
        let mut node = 0usize;
        let mut found = self.nodes[0].value.as_ref();
        for depth in 0..max {
            let bit = ((bits >> (127 - depth)) & 1) as usize;
            let next = self.nodes[node].children[bit];
            if next == 0 {
                break;
            }
            node = next as usize;
            if let Some(value) = &self.nodes[node].value {
                found = Some(value);
            }
        }
        found
    }
}

/// Prefixes of both families, each naming a `T`.
#[derive(Clone)]
pub struct AllowedIps<T> {
    v4: Trie<T>,
    v6: Trie<T>,
}

impl<T: Clone> Default for AllowedIps<T> {
    fn default() -> Self {
        AllowedIps {
            v4: Trie::new(),
            v6: Trie::new(),
        }
    }
}

impl<T: Clone> AllowedIps<T> {
    /// Adds `address/len`; a later insert of the same prefix replaces the earlier one, as
    /// WireGuard moves an allowed IP to the peer configured last.
    pub fn insert(&mut self, address: IpAddr, len: u8, value: T) {
        match address {
            IpAddr::V4(v4) => self
                .v4
                .insert(u128::from(u32::from(v4)) << 96, len.min(32), value),
            IpAddr::V6(v6) => self.v6.insert(u128::from(v6), len.min(128), value),
        }
    }

    pub fn lookup(&self, address: IpAddr) -> Option<&T> {
        match address {
            IpAddr::V4(v4) => self.lookup_v4(u32::from(v4)),
            IpAddr::V6(v6) => self.v6.lookup(u128::from(v6), 128),
        }
    }

    pub fn lookup_v4(&self, address: u32) -> Option<&T> {
        self.v4.lookup(u128::from(address) << 96, 32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_longest_prefix_wins() {
        let mut ips = AllowedIps::default();
        ips.insert("0.0.0.0".parse().unwrap(), 0, 1);
        ips.insert("10.0.0.0".parse().unwrap(), 8, 2);
        ips.insert("10.1.2.3".parse().unwrap(), 32, 3);
        ips.insert("fd00::".parse().unwrap(), 64, 4);
        let at = |s: &str| ips.lookup(s.parse().unwrap()).copied();
        assert_eq!(at("1.2.3.4"), Some(1));
        assert_eq!(at("10.9.9.9"), Some(2));
        assert_eq!(at("10.1.2.3"), Some(3));
        assert_eq!(at("10.1.2.4"), Some(2));
        assert_eq!(at("fd00::1"), Some(4));
        assert_eq!(at("fd01::1"), None);
        let mut ips = ips.clone();
        ips.insert("10.0.0.0".parse().unwrap(), 8, 5);
        assert_eq!(ips.lookup("10.9.9.9".parse().unwrap()).copied(), Some(5));
    }
}
