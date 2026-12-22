//! TLS 1.3 tickets servers gave, for resuming with them (RFC 8446, section 4.6.1): browsers
//! resume, and a client that makes every connection a full handshake is told apart by that.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::codec::{Reader, Truncated};
use super::lock;
use super::schedule::Suite;
use zeroize::Zeroizing;

/// Tickets kept per server and servers kept; past them the oldest go.
const PER_SERVER: usize = 4;
const SERVERS: usize = 256;
/// RFC 8446, section 4.6.1: no ticket lives longer.
const MAX_LIFETIME: Duration = Duration::from_secs(7 * 24 * 3600);

/// A ticket and the resumption secret it stands for.
pub(crate) struct Ticket {
    pub suite: Suite,
    pub psk: Zeroizing<Vec<u8>>,
    pub identity: Vec<u8>,
    age_add: u32,
    received: Instant,
    lifetime: Duration,
}

impl Ticket {
    /// The ticket's age as the hello carries it.
    pub fn obfuscated_age(&self) -> u32 {
        let millis = u32::try_from(self.received.elapsed().as_millis()).unwrap_or(u32::MAX);
        millis.wrapping_add(self.age_add)
    }
}

/// The tickets of one client, by the name of the server that gave them.
#[derive(Default)]
pub struct Sessions(Mutex<HashMap<String, VecDeque<Ticket>>>);

impl Sessions {
    /// The newest ticket of `server` still alive, taken: a ticket is used once, as BoringSSL
    /// uses it.
    pub(crate) fn take(&self, server: &str) -> Option<Ticket> {
        let mut servers = lock(&self.0);
        let tickets = servers.get_mut(server)?;
        let ticket = std::iter::from_fn(|| tickets.pop_back())
            .find(|ticket| ticket.received.elapsed() < ticket.lifetime);
        if tickets.is_empty() {
            servers.remove(server);
        }
        ticket
    }

    fn put(&self, server: &str, ticket: Ticket) {
        let mut servers = lock(&self.0);
        if !servers.contains_key(server) && servers.len() >= SERVERS {
            let oldest = servers
                .iter()
                .min_by_key(|(_, tickets)| tickets.back().map(|ticket| ticket.received))
                .map(|(name, _)| name.clone());
            if let Some(oldest) = oldest {
                servers.remove(&oldest);
            }
        }
        let tickets = servers.entry(server.to_string()).or_default();
        if tickets.len() >= PER_SERVER {
            tickets.pop_front();
        }
        tickets.push_back(ticket);
    }
}

/// What a connection keeps to turn the tickets its server sends into ones to resume with.
pub(crate) struct Resumption {
    pub sessions: Arc<Sessions>,
    pub server: String,
    pub suite: Suite,
    /// `resumption_master_secret`.
    pub secret: Zeroizing<Vec<u8>>,
}

impl Resumption {
    /// Keeps the ticket a NewSessionTicket `body` carries; one of no lifetime is not kept.
    pub fn ticket(&self, body: &[u8]) -> Result<(), Truncated> {
        let mut r = Reader::new(body);
        let lifetime = Duration::from_secs(u64::from(r.u32()?)).min(MAX_LIFETIME);
        let age_add = r.u32()?;
        let nonce = r.u8_prefixed()?;
        let identity = r.u16_prefixed()?;
        r.u16_prefixed()?;
        if lifetime.is_zero() || identity.is_empty() {
            return Ok(());
        }
        let hash = self.suite.hash;
        let psk = Zeroizing::new(hash.expand_label(&self.secret, "resumption", nonce, hash.len()));
        self.sessions.put(
            &self.server,
            Ticket {
                suite: self.suite,
                psk,
                identity: identity.to_vec(),
                age_add,
                received: Instant::now(),
                lifetime,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticket(lifetime: u32, identity: &[u8]) -> Vec<u8> {
        let mut body = lifetime.to_be_bytes().to_vec();
        body.extend_from_slice(&7u32.to_be_bytes());
        body.extend_from_slice(&[1, 9]);
        body.extend_from_slice(&(identity.len() as u16).to_be_bytes());
        body.extend_from_slice(identity);
        body.extend_from_slice(&[0, 0]);
        body
    }

    #[test]
    fn tickets_are_used_once_newest_first_and_bounded() {
        let sessions = Arc::new(Sessions::default());
        let resumption = Resumption {
            sessions: Arc::clone(&sessions),
            server: "example.com".into(),
            suite: Suite::by_id(0x1301).unwrap(),
            secret: Zeroizing::new(vec![3; 32]),
        };
        for n in 0..=PER_SERVER as u8 {
            resumption.ticket(&ticket(3600, &[n])).unwrap();
        }
        resumption.ticket(&ticket(0, b"no lifetime")).unwrap();
        let taken: Vec<u8> = std::iter::from_fn(|| sessions.take("example.com"))
            .map(|ticket| ticket.identity[0])
            .collect();
        assert_eq!(
            taken,
            [4, 3, 2, 1],
            "the newest first, the oldest dropped, each once"
        );
        assert!(sessions.take("other.example").is_none());
        assert!(resumption.ticket(&[0, 0]).is_err());
    }
}
