//! The TCP table of the system stack: each connection through the device gets a port, its
//! packets reach the listener from the address after the device's own on that port, and the
//! listener's replies are rewritten back to the connection's ends by it.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const FIRST_PORT: u16 = 1024;
/// How long a closed connection keeps its port for the packets still on their way, as in
/// sing-tun.
const CLOSING: Duration = Duration::from_secs(10);

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;

/// The original ends of a connection the listener took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

struct Entry {
    session: Session,
    used: Instant,
    fin_forward: bool,
    fin_reverse: bool,
    closed: bool,
}

impl Entry {
    /// Notes a packet with `flags` on the connection, `reverse` when the listener sent it. False
    /// for a new connection's SYN on the ends of a closed one, which then needs a port of its own.
    fn observe(&mut self, flags: u8, reverse: bool, now: Instant) -> bool {
        if self.closed && !reverse && flags & (SYN | ACK) == SYN {
            return false;
        }
        if flags & RST != 0 {
            self.closed = true;
        } else if flags & FIN != 0 {
            if reverse {
                self.fin_reverse = true;
            } else {
                self.fin_forward = true;
            }
            self.closed = self.fin_forward && self.fin_reverse;
        }
        self.used = now;
        true
    }
}

#[derive(Default)]
struct Table {
    ports: HashMap<u16, Entry>,
    sessions: HashMap<(SocketAddr, SocketAddr), u16>,
    next: u16,
}

#[derive(Default)]
pub struct TcpNat {
    table: Mutex<Table>,
}

impl TcpNat {
    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The port of the connection from `source` to `destination` a packet with `flags` belongs
    /// to, given one if it is new; none when every port is taken.
    pub fn lookup(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        flags: u8,
        now: Instant,
    ) -> Option<u16> {
        let mut table = self.table();
        let table = &mut *table;
        if let Some(&port) = table.sessions.get(&(source, destination)) {
            if table
                .ports
                .get_mut(&port)
                .is_some_and(|entry| entry.observe(flags, false, now))
            {
                return Some(port);
            }
            table.ports.remove(&port);
        }
        let start = table.next.max(FIRST_PORT);
        let mut candidate = start;
        while table.ports.contains_key(&candidate) {
            candidate = if candidate == u16::MAX {
                FIRST_PORT
            } else {
                candidate + 1
            };
            if candidate == start {
                table.sessions.remove(&(source, destination));
                return None;
            }
        }
        table.next = if candidate == u16::MAX {
            FIRST_PORT
        } else {
            candidate + 1
        };
        let entry = Entry {
            session: Session {
                source,
                destination,
            },
            used: now,
            fin_forward: false,
            fin_reverse: false,
            closed: false,
        };
        table.ports.insert(candidate, entry);
        table.sessions.insert((source, destination), candidate);
        Some(candidate)
    }

    /// The connection a port was given to, noting the listener's packet with its flags if one
    /// is passing.
    pub fn back(&self, port: u16, packet: Option<(u8, Instant)>) -> Option<Session> {
        let mut table = self.table();
        let entry = table.ports.get_mut(&port)?;
        if let Some((flags, now)) = packet {
            entry.observe(flags, true, now);
        }
        Some(entry.session)
    }

    /// Forgets connections closed for longer than `CLOSING` and the others idle for longer than
    /// `idle`.
    pub fn expire(&self, now: Instant, idle: Duration) {
        let mut table = self.table();
        let mut gone = Vec::new();
        table.ports.retain(|_, entry| {
            let keep = now.saturating_duration_since(entry.used)
                < if entry.closed { CLOSING } else { idle };
            if !keep {
                gone.push(entry.session);
            }
            keep
        });
        for session in gone {
            table
                .sessions
                .remove(&(session.source, session.destination));
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.table().ports.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_keeps_its_port_until_it_idles() {
        let nat = TcpNat::default();
        let now = Instant::now();
        let (a, b, c) = (
            "10.0.0.2:5000".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
            "1.1.1.1:80".parse().unwrap(),
        );
        let first = nat.lookup(a, b, SYN, now).unwrap();
        assert_eq!(nat.lookup(a, b, ACK, now), Some(first));
        let second = nat.lookup(a, c, SYN, now).unwrap();
        assert_ne!(first, second);
        assert_eq!(
            nat.back(first, None),
            Some(Session {
                source: a,
                destination: b
            })
        );
        nat.lookup(a, c, ACK, now + Duration::from_secs(5));
        nat.expire(now + Duration::from_secs(10), Duration::from_secs(8));
        assert_eq!(nat.back(first, None), None);
        assert_eq!(
            nat.back(second, None).map(|session| session.destination),
            Some(c)
        );
        assert_eq!(nat.len(), 1);
    }

    #[test]
    fn a_new_connection_on_the_ends_of_a_closed_one_gets_another_port() {
        let nat = TcpNat::default();
        let now = Instant::now();
        let (a, b) = (
            "10.0.0.2:5000".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
        );
        let first = nat.lookup(a, b, SYN, now).unwrap();
        nat.lookup(a, b, RST, now).unwrap();
        let second = nat.lookup(a, b, SYN, now).unwrap();
        assert_ne!(first, second);
        assert_eq!(nat.back(first, None), None);
        assert_eq!(nat.len(), 1);
    }
}
