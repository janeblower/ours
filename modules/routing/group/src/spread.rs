//! How the connections of a group are shared among the members it picked.

use ours_api::lock;
use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ours_api::{Destination, Metadata};

use crate::options::Spread;

/// What is remembered of who went where, at most.
const REMEMBERED: usize = 4096;

pub(crate) struct Spreader(Kind);

enum Kind {
    /// One member is picked: nothing to share and nothing kept.
    First,
    Hash,
    RoundRobin(AtomicUsize),
    Random(AtomicUsize),
    Sticky {
        ttl: Duration,
        remembered: Mutex<HashMap<u64, (String, Instant)>>,
    },
}

/// The site a connection goes to: the last two labels of its domain, or its address. Hosts of
/// one site share the sessions that make a site see one client.
fn site(metadata: &Metadata) -> String {
    let domain = metadata.domain().or(match &metadata.destination {
        Destination::Domain(domain, _) => Some(domain.as_ref()),
        Destination::Socket(_) => None,
    });
    match (domain, &metadata.destination) {
        (Some(domain), _) => {
            let domain = domain.trim_end_matches('.');
            let cut = domain
                .rmatch_indices('.')
                .nth(1)
                .map_or(0, |(at, _)| at + 1);
            domain[cut..].to_ascii_lowercase()
        }
        (None, Destination::Socket(address)) => address.ip().to_string(),
        (None, Destination::Domain(domain, _)) => domain.to_string(),
    }
}

fn hash(value: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

impl Spreader {
    pub fn first() -> Spreader {
        Spreader(Kind::First)
    }

    /// `pick` members at most are shared among; one needs no sharing whatever `spread` says.
    #[cfg_attr(
        not(feature = "probe"),
        allow(
            dead_code,
            reason = "only groups that probe share among several members"
        )
    )]
    pub fn new(spread: Spread, pick: usize) -> Spreader {
        if pick <= 1 {
            return Spreader::first();
        }
        Spreader(match spread {
            Spread::Hash => Kind::Hash,
            Spread::RoundRobin => Kind::RoundRobin(AtomicUsize::new(0)),
            Spread::Random => Kind::Random(AtomicUsize::new(hash(Instant::now()) as usize)),
            Spread::Sticky(ttl) => {
                let ttl = u64::try_from(ttl.as_nanos())
                    .ok()
                    .filter(|nanos| *nanos > 0)
                    .map_or(
                        Duration::from_secs(ours_config::defaults::GROUP_STICKY_TTL_SECS),
                        Duration::from_nanos,
                    );
                Kind::Sticky {
                    ttl,
                    remembered: Mutex::new(HashMap::new()),
                }
            }
        })
    }

    /// The member of `chosen` this connection goes to; the best one when nothing is known of
    /// the connection.
    pub fn choose<'a>(
        &self,
        chosen: &'a [String],
        metadata: Option<&Metadata>,
    ) -> Option<&'a String> {
        let (Some(metadata), true) = (metadata, chosen.len() > 1) else {
            return chosen.first();
        };
        match &self.0 {
            Kind::First => chosen.first(),
            // The member whose name hashes highest with the site: when the picked members
            // change, only the sites of the member that left move.
            Kind::Hash => {
                let site = site(metadata);
                chosen.iter().max_by_key(|member| hash((&site, member)))
            }
            Kind::RoundRobin(next) => {
                chosen.get(next.fetch_add(1, Ordering::Relaxed) % chosen.len())
            }
            Kind::Random(state) => chosen.get(random(state) % chosen.len()),
            Kind::Sticky { ttl, remembered } => {
                let key = hash((metadata.source.ip(), site(metadata)));
                let now = Instant::now();
                let mut remembered = lock(remembered);
                if let Some((member, since)) = remembered.get(&key)
                    && now.duration_since(*since) < *ttl
                    && let Some(member) = chosen.iter().find(|candidate| *candidate == member)
                {
                    return Some(member);
                }
                if remembered.len() >= REMEMBERED {
                    remembered.retain(|_, (_, since)| now.duration_since(*since) < *ttl);
                    // Only the oldest goes: the other clients keep their members.
                    if remembered.len() >= REMEMBERED
                        && let Some(oldest) = (remembered.iter())
                            .min_by_key(|(_, (_, since))| *since)
                            .map(|(key, _)| *key)
                    {
                        remembered.remove(&oldest);
                    }
                }
                let member = chosen.get(hash((&key, &now)) as usize % chosen.len())?;
                remembered.insert(key, (member.clone(), now));
                Some(member)
            }
        }
    }
}

/// SplitMix64 over a counter: no state to lock, and good enough to share connections out.
fn random(state: &AtomicUsize) -> usize {
    let mut value = state.fetch_add(0x9E37_79B9, Ordering::Relaxed) as u64;
    value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (value ^ (value >> 31)) as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn a_full_sticky_table_forgets_only_the_oldest() {
        let spreader = Spreader::new(
            Spread::Sticky(ours_codec::types::Duration::from_secs(600)),
            2,
        );
        let members = ["A".to_string(), "B".to_string()];
        for n in 0..=REMEMBERED as u32 {
            let source = SocketAddr::from((std::net::Ipv4Addr::from(n), 1));
            let metadata = Metadata::new(
                "in".into(),
                "test",
                ours_api::Network::Tcp,
                source,
                Destination::Socket("192.0.2.1:443".parse().unwrap()),
            );
            spreader.choose(&members, Some(&metadata));
        }
        let Kind::Sticky { remembered, .. } = &spreader.0 else {
            unreachable!()
        };
        assert_eq!(lock(remembered).len(), REMEMBERED);
    }
}
