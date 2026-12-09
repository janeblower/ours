//! Peers given by domain: the configuration is read once, but the domain's address may move, so
//! it is looked up again whenever a handshake starts.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tracing::{info, warn};

/// A peer's endpoint as a domain, and the address it was last found at.
pub struct Name {
    pub host: String,
    pub port: u16,
    last: Mutex<SocketAddr>,
    busy: AtomicBool,
}

impl Name {
    /// `None` when the peer is given by address: there is nothing to look up again.
    pub fn of(host: &str, found: SocketAddr) -> Option<Arc<Name>> {
        host.parse::<IpAddr>().is_err().then(|| {
            Arc::new(Name {
                host: host.to_string(),
                port: found.port(),
                last: Mutex::new(found),
                busy: AtomicBool::new(false),
            })
        })
    }

    /// Looks the domain up in the background and passes `apply` the new address if it moved.
    /// One lookup at a time; a failed one keeps the address as it was.
    pub fn refresh(self: &Arc<Self>, tag: &str, apply: impl FnOnce(SocketAddr) + Send + 'static) {
        if self.busy.swap(true, Ordering::Acquire) {
            return;
        }
        let name = Arc::clone(self);
        let tag = tag.to_string();
        ours_api::task::spawn(async move {
            let found = tokio::net::lookup_host((name.host.as_str(), name.port)).await;
            name.busy.store(false, Ordering::Release);
            let found: Vec<SocketAddr> = match found {
                Ok(found) => found.collect(),
                Err(error) => {
                    warn!("endpoint/wireguard[{tag}]: look up {}: {error}", name.host);
                    return;
                }
            };
            let moved = {
                let mut last = name
                    .last
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let moved = pick(*last, &found);
                if let Some(next) = moved {
                    *last = next;
                }
                moved
            };
            if let Some(next) = moved {
                info!("endpoint/wireguard[{tag}]: {} moved to {next}", name.host);
                apply(next);
            }
        });
    }
}

/// The address to move to, `None` while `last` is still among those `found`: comparing with what
/// the domain gave before, not with the peer's endpoint, keeps a peer that roamed where it went.
fn pick(last: SocketAddr, found: &[SocketAddr]) -> Option<SocketAddr> {
    if found.contains(&last) {
        return None;
    }
    found
        .iter()
        .find(|address| address.is_ipv6() == last.is_ipv6())
        .or(found.first())
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(address: &str) -> SocketAddr {
        address.parse().unwrap()
    }

    #[test]
    fn moves_only_when_the_old_address_is_gone() {
        let last = at("192.0.2.1:51820");
        assert_eq!(pick(last, &[at("192.0.2.2:51820"), last]), None);
        assert_eq!(pick(last, &[]), None);
        assert_eq!(
            pick(last, &[at("[2001:db8::1]:51820"), at("192.0.2.2:51820")]),
            Some(at("192.0.2.2:51820")),
            "the same family first"
        );
        assert_eq!(
            pick(last, &[at("[2001:db8::1]:51820")]),
            Some(at("[2001:db8::1]:51820"))
        );
    }

    #[tokio::test]
    async fn a_moved_name_is_applied() {
        let name = Name::of("localhost", at("192.0.2.1:51820")).unwrap();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        name.refresh("test", move |next| {
            let _ = sender.send(next);
        });
        let next = tokio::time::timeout(std::time::Duration::from_secs(5), receiver)
            .await
            .expect("no address within 5 s")
            .unwrap();
        assert!(next.ip().is_loopback(), "{next}");
        assert_eq!(next.port(), 51820);
        assert_eq!(*name.last.lock().unwrap(), next);
    }

    #[test]
    fn an_address_is_no_name() {
        assert!(Name::of("192.0.2.1", at("192.0.2.1:51820")).is_none());
        assert!(Name::of("2001:db8::1", at("[2001:db8::1]:51820")).is_none());
        assert!(Name::of("vpn.example", at("192.0.2.1:51820")).is_some());
    }
}
