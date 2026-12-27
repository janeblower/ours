//! MAC1, MAC2 and cookie replies (whitepaper section 5.4.7): what makes a responder under load
//! answer only initiators that prove they own their address.

use crate::lock;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::crypto::{TAG_LEN, mac, random, xopen, xseal};
use crate::ext::{COOKIE_LEN, Kind, Wire};

pub const COOKIE_REFRESH: Duration = Duration::from_secs(120);
/// A cookie is used for a little less than its secret lives, as wireguard-go does.
const COOKIE_LIFETIME: Duration = Duration::from_secs(120 - 5);

/// Writes MAC1 and MAC2 at the end of a handshake message; MAC2 stays zero without a cookie.
pub fn seal_macs(message: &mut [u8], mac1_key: &[u8; 32], cookie: Option<&[u8; 16]>) {
    let len = message.len();
    let mac1 = mac(mac1_key, &[&message[..len - 32]]);
    message[len - 32..len - 16].copy_from_slice(&mac1);
    let mac2 = cookie
        .map(|cookie| mac(cookie, &[&message[..len - 16]]))
        .unwrap_or_default();
    message[len - 16..].copy_from_slice(&mac2);
}

/// Compares without branching on the bytes, so the time taken says nothing of where they differ.
fn equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

pub fn mac1_of(message: &[u8]) -> [u8; 16] {
    let len = message.len();
    message[len - 32..len - 16].try_into().expect("16 bytes")
}

fn address_bytes(source: SocketAddr, out: &mut [u8; 18]) -> &[u8] {
    match source {
        SocketAddr::V4(v4) => {
            out[..4].copy_from_slice(&v4.ip().octets());
            out[4..6].copy_from_slice(&v4.port().to_le_bytes());
            &out[..6]
        }
        SocketAddr::V6(v6) => {
            out[..16].copy_from_slice(&v6.ip().octets());
            out[16..18].copy_from_slice(&v6.port().to_le_bytes());
            &out[..18]
        }
    }
}

/// The responder's side: checks MACs of messages addressed to us and makes cookie replies.
pub struct Checker {
    mac1_key: [u8; 32],
    cookie_key: [u8; 32],
    secret: Mutex<(Instant, [u8; 32])>,
}

impl Checker {
    pub fn new(mac1_key: [u8; 32], cookie_key: [u8; 32]) -> Checker {
        Checker {
            mac1_key,
            cookie_key,
            secret: Mutex::new((Instant::now(), random())),
        }
    }

    pub fn mac1_valid(&self, message: &[u8]) -> bool {
        let len = message.len();
        equal(
            &mac(&self.mac1_key, &[&message[..len - 32]]),
            &message[len - 32..len - 16],
        )
    }

    fn cookie(&self, source: SocketAddr) -> [u8; 16] {
        let mut secret = lock(&self.secret);
        if secret.0.elapsed() >= COOKIE_REFRESH {
            *secret = (Instant::now(), random());
        }
        let mut bytes = [0u8; 18];
        mac(&secret.1, &[address_bytes(source, &mut bytes)])
    }

    pub fn mac2_valid(&self, message: &[u8], source: SocketAddr) -> bool {
        let len = message.len();
        let cookie = self.cookie(source);
        equal(&mac(&cookie, &[&message[..len - 16]]), &message[len - 16..])
    }

    /// The cookie reply to `message`, which came from `source` with sender index `receiver`.
    pub fn reply(
        &self,
        wire: &dyn Wire,
        message: &[u8],
        receiver: u32,
        source: SocketAddr,
    ) -> [u8; COOKIE_LEN] {
        let mut out = [0u8; COOKIE_LEN];
        out[..4].copy_from_slice(&wire.header(Kind::Cookie));
        out[4..8].copy_from_slice(&receiver.to_le_bytes());
        let nonce: [u8; 24] = random();
        out[8..32].copy_from_slice(&nonce);
        out[32..48].copy_from_slice(&self.cookie(source));
        xseal(
            &self.cookie_key,
            &nonce,
            &mac1_of(message),
            &mut out[32..48 + TAG_LEN],
        );
        out
    }
}

/// The initiator's side, per peer: the MAC1 it last sent and the cookie the peer gave it.
#[derive(Default)]
pub struct Jar {
    last_mac1: Option<[u8; 16]>,
    cookie: Option<(Instant, [u8; 16])>,
}

impl Jar {
    /// Seals the MACs of a message for the peer and remembers MAC1 for a cookie reply.
    pub fn seal(&mut self, message: &mut [u8], mac1_key: &[u8; 32]) {
        let cookie = self
            .cookie
            .filter(|(at, _)| at.elapsed() < COOKIE_LIFETIME)
            .map(|(_, cookie)| cookie);
        seal_macs(message, mac1_key, cookie.as_ref());
        self.last_mac1 = Some(mac1_of(message));
    }

    /// Takes the cookie of a reply sealed with the peer's `cookie_key`.
    pub fn consume(&mut self, reply: &[u8; COOKIE_LEN], cookie_key: &[u8; 32]) -> bool {
        let Some(last) = self.last_mac1 else {
            return false;
        };
        let nonce: [u8; 24] = reply[8..32].try_into().expect("24 bytes");
        let mut sealed: [u8; 32] = reply[32..64].try_into().expect("32 bytes");
        if !xopen(cookie_key, &nonce, &last, &mut sealed) {
            return false;
        }
        self.cookie = Some((Instant::now(), sealed[..16].try_into().expect("16 bytes")));
        true
    }
}

pub fn cookie_receiver(reply: &[u8; COOKIE_LEN]) -> u32 {
    u32::from_le_bytes(reply[4..8].try_into().expect("four bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext::Plain;

    #[test]
    fn a_cookie_reply_makes_the_next_mac2_valid() {
        let mac1_key = random();
        let cookie_key = random();
        let checker = Checker::new(mac1_key, cookie_key);
        let source: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let mut jar = Jar::default();
        let mut message = [5u8; 148];
        jar.seal(&mut message, &mac1_key);
        assert!(checker.mac1_valid(&message));
        assert!(!checker.mac2_valid(&message, source));
        let reply = checker.reply(&Plain, &message, 3, source);
        assert_eq!(cookie_receiver(&reply), 3);
        assert!(jar.consume(&reply, &cookie_key));
        jar.seal(&mut message, &mac1_key);
        assert!(checker.mac2_valid(&message, source));
        assert!(!checker.mac2_valid(&message, "192.0.2.2:51820".parse().unwrap()));
    }

    /// The responder forgets the secret of a cookie after two minutes; the initiator stops using
    /// the cookie a little before.
    #[test]
    fn a_cookie_expires_on_both_sides() {
        let mac1_key = random();
        let cookie_key = random();
        let checker = Checker::new(mac1_key, cookie_key);
        let source: SocketAddr = "[2001:db8::1]:51820".parse().unwrap();
        let mut jar = Jar::default();
        let mut message = [5u8; 148];
        jar.seal(&mut message, &mac1_key);
        assert!(jar.consume(&checker.reply(&Plain, &message, 3, source), &cookie_key));
        jar.seal(&mut message, &mac1_key);
        assert!(checker.mac2_valid(&message, source));

        lock(&checker.secret).0 -= COOKIE_REFRESH;
        assert!(!checker.mac2_valid(&message, source), "the secret is new");

        jar.cookie.as_mut().unwrap().0 -= COOKIE_LIFETIME;
        jar.seal(&mut message, &mac1_key);
        assert_eq!(message[132..], [0; 16], "no MAC2 without a cookie");
    }

    #[test]
    fn a_reply_to_another_message_or_garbled_gives_no_cookie() {
        let (mac1_key, cookie_key) = (random(), random());
        let checker = Checker::new(mac1_key, cookie_key);
        let source: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let mut jar = Jar::default();
        let mut message = [5u8; 148];
        assert!(
            !jar.consume(&[0; COOKIE_LEN], &cookie_key),
            "nothing was sent"
        );
        jar.seal(&mut message, &mac1_key);
        let mut reply = checker.reply(&Plain, &message, 3, source);
        assert!(!jar.consume(&reply, &random()), "another peer's key");
        reply[40] ^= 1;
        assert!(!jar.consume(&reply, &cookie_key));
        reply[40] ^= 1;
        message[0] ^= 1;
        jar.seal(&mut message, &mac1_key);
        assert!(!jar.consume(&reply, &cookie_key), "a later message is out");
    }
}
