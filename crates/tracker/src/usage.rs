//! What each client moved since the process started, by inbound and name: the traffic of its
//! connections that ended, or for a WireGuard peer what the device counts, over every device the
//! endpoint had.

use crate::observe::Sample;
use ours_api::lock;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, atomic::Ordering};
use std::time::Instant;

#[derive(Clone, Copy, Debug, Default)]
pub struct Total {
    pub up: u64,
    pub down: u64,
    /// When a connection of the client last ended.
    pub ended: Option<Instant>,
    /// The peer's last handshake, Unix milliseconds.
    pub handshake_ms: Option<u64>,
    /// What the device said last; it counts from zero when the endpoint is built anew.
    device: (u64, u64),
}

/// An inbound and the name of a client of it.
type Who = (Arc<str>, Arc<str>);

#[derive(Default)]
pub struct Usage {
    totals: Mutex<HashMap<Who, Total>>,
}

impl Usage {
    /// Adds a connection that ended to its user's total, if the inbound knows one.
    pub fn finish(&self, record: &Sample) {
        let metadata = &record.metadata;
        let Some(user) = metadata.user().filter(|user| !user.is_empty()) else {
            return;
        };
        let mut totals = lock(&self.totals);
        let total = totals
            .entry((Arc::clone(&metadata.inbound), user.into()))
            .or_default();
        total.up += record.up.up.load(Ordering::Relaxed);
        total.down += record.up.down.load(Ordering::Relaxed);
        total.ended = Some(Instant::now());
    }

    /// Takes what the device of the endpoint `tag` counts for the peer `who` now.
    pub fn device(&self, tag: &str, who: &str, (up, down): (u64, u64), handshake_ms: Option<u64>) {
        let mut totals = lock(&self.totals);
        let total = totals.entry((tag.into(), who.into())).or_default();
        let anew = up < total.device.0 || down < total.device.1;
        let before = if anew { (0, 0) } else { total.device };
        total.up += up - before.0;
        total.down += down - before.1;
        total.device = (up, down);
        total.handshake_ms = total.handshake_ms.max(handshake_ms);
    }

    pub fn get(&self, tag: &str, who: &str) -> Total {
        lock(&self.totals)
            .get(&(tag.into(), who.into()))
            .copied()
            .unwrap_or_default()
    }

    /// Forgets a client that was removed, so another of the same name starts from nothing.
    pub fn forget(&self, tag: &str, who: &str) {
        lock(&self.totals).remove(&(tag.into(), who.into()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe::Monitor;
    use ours_api::{Metadata, Network};

    #[test]
    fn a_user_s_connections_add_up_by_inbound() {
        let monitor = Monitor::default();
        for (id, inbound, user) in [
            (1, "a", Some("alice")),
            (2, "a", Some("alice")),
            (3, "b", Some("alice")),
            (4, "a", Some("")),
            (5, "a", None),
        ] {
            let address = "127.0.0.1:1".parse().unwrap();
            let mut metadata = Metadata::new(
                inbound.into(),
                "test",
                Network::Tcp,
                address,
                address.into(),
            );
            metadata.id = id;
            metadata.learn().user = user.map(Into::into);
            monitor.register(Arc::new(metadata));
            monitor.counters(id).unwrap().set(10, 100);
            monitor.finish(id);
        }
        let total = |inbound, user| {
            let total = monitor.usage.get(inbound, user);
            (total.up, total.down, total.ended.is_some())
        };
        assert_eq!(total("a", "alice"), (20, 200, true));
        assert_eq!(total("b", "alice"), (10, 100, true));
        assert_eq!(total("a", ""), (0, 0, false));
        monitor.usage.forget("a", "alice");
        assert_eq!(total("a", "alice"), (0, 0, false));
    }

    #[test]
    fn a_device_built_anew_keeps_the_total() {
        let usage = Usage::default();
        let read = |up, down, handshake| {
            usage.device("wg", "phone", (up, down), handshake);
            let total = usage.get("wg", "phone");
            (total.up, total.down, total.handshake_ms)
        };
        assert_eq!(read(10, 100, Some(5)), (10, 100, Some(5)));
        assert_eq!(read(15, 100, Some(6)), (15, 100, Some(6)));
        assert_eq!(read(0, 0, None), (15, 100, Some(6)));
        assert_eq!(read(3, 40, Some(9)), (18, 140, Some(9)));
        // One way alone going back is a new device too.
        assert_eq!(read(4, 1, Some(9)), (22, 141, Some(9)));
    }
}
