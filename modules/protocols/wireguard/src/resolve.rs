//! Peers given by domain: the domain is looked up through the configuration's DNS once the
//! endpoint runs, and again whenever a handshake starts, as the address may move.

use ours_api::{DnsCell, Lookup, Resolver, lock};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tracing::{info, warn};

/// A peer's endpoint as a domain, and the address it was last found at.
pub struct Name {
    pub host: String,
    pub port: u16,
    last: Mutex<Option<SocketAddr>>,
    busy: AtomicBool,
    dns: Arc<DnsCell>,
    /// The endpoint's `dial.domain_resolver`.
    resolver: Option<Resolver>,
}

impl Name {
    /// `None` when the peer is given by address: there is nothing to look up.
    pub fn of(
        host: &str,
        port: u16,
        dns: &Arc<DnsCell>,
        resolver: Option<Resolver>,
    ) -> Option<Arc<Name>> {
        host.parse::<IpAddr>().is_err().then(|| {
            Arc::new(Name {
                host: host.to_string(),
                port,
                last: Mutex::new(None),
                busy: AtomicBool::new(false),
                dns: Arc::clone(dns),
                resolver,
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
            let lookup = Lookup {
                outbound: Some(&tag),
                resolver: name.resolver.as_ref(),
                ..Lookup::default()
            };
            let found = name.dns.lookup(&name.host, lookup).await;
            name.busy.store(false, Ordering::Release);
            let found: Vec<SocketAddr> = match found {
                Ok(found) => found
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, name.port))
                    .collect(),
                Err(error) => {
                    warn!("endpoint/wireguard[{tag}]: look up {}: {error}", name.host);
                    return;
                }
            };
            let moved = {
                let mut last = lock(&name.last);
                let moved = pick(*last, &found);
                if let Some(next) = moved {
                    *last = Some(next);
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
fn pick(last: Option<SocketAddr>, found: &[SocketAddr]) -> Option<SocketAddr> {
    let Some(last) = last else {
        return found.first().copied();
    };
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

    /// A DNS that knows one name, `vpn.test`, at 192.0.2.7.
    fn dns() -> Arc<DnsCell> {
        struct One;
        impl ours_api::Dns for One {
            fn as_any(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
                self
            }
            fn lookup<'a>(
                &'a self,
                domain: &'a str,
                _lookup: Lookup<'a>,
            ) -> ours_api::BoxFuture<'a, Result<Vec<IpAddr>, String>> {
                Box::pin(async move {
                    match domain {
                        "vpn.test" => Ok(vec![[192, 0, 2, 7].into()]),
                        _ => Err(format!("no such name: {domain}")),
                    }
                })
            }
            fn exchange<'a>(
                &'a self,
                _query: &'a [u8],
                _metadata: &'a ours_api::Metadata,
                _udp: bool,
            ) -> ours_api::BoxFuture<'a, Result<Vec<u8>, String>> {
                Box::pin(async { Err("no wire transport".into()) })
            }
        }
        let cell = DnsCell::new();
        cell.set(Arc::new(One), None);
        cell
    }

    #[test]
    fn moves_only_when_the_old_address_is_gone() {
        let last = at("192.0.2.1:51820");
        assert_eq!(pick(Some(last), &[at("192.0.2.2:51820"), last]), None);
        assert_eq!(pick(Some(last), &[]), None);
        assert_eq!(
            pick(
                Some(last),
                &[at("[2001:db8::1]:51820"), at("192.0.2.2:51820")]
            ),
            Some(at("192.0.2.2:51820")),
            "the same family first"
        );
        assert_eq!(
            pick(Some(last), &[at("[2001:db8::1]:51820")]),
            Some(at("[2001:db8::1]:51820"))
        );
        assert_eq!(
            pick(None, &[at("[2001:db8::1]:51820"), at("192.0.2.2:51820")]),
            Some(at("[2001:db8::1]:51820")),
            "the first the DNS gave"
        );
    }

    /// The peer's name goes to the configuration's DNS, not the system resolver, which knows no
    /// `.test` names.
    #[tokio::test]
    async fn a_name_is_looked_up_through_the_configured_dns() {
        let name = Name::of("vpn.test", 51820, &dns(), None).unwrap();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        name.refresh("test", move |next| {
            let _ = sender.send(next);
        });
        let next = tokio::time::timeout(std::time::Duration::from_secs(5), receiver)
            .await
            .expect("no address within 5 s")
            .unwrap();
        assert_eq!(next, at("192.0.2.7:51820"));
        assert_eq!(*name.last.lock().unwrap(), Some(next));
    }

    #[test]
    fn an_address_is_no_name() {
        let dns = dns();
        assert!(Name::of("192.0.2.1", 51820, &dns, None).is_none());
        assert!(Name::of("2001:db8::1", 51820, &dns, None).is_none());
        assert!(Name::of("vpn.example", 51820, &dns, None).is_some());
    }
}
