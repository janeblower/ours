//! What a tracked connection costs: its entry, which carries the stop handle made before the
//! connection is routed, and one hash table slot.

use std::mem::size_of;
use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ours_api::{BoxFuture, Metadata, Network, Outbound, PacketConn, Stream};
use ours_tracker::{Connection, Tracker};
use tokio::task::AbortHandle;

struct Unused;

impl Outbound for Unused {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn tag(&self) -> &str {
        "unused"
    }

    fn connect_stream<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Stream>> {
        unreachable!()
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Box<dyn PacketConn>>> {
        unreachable!()
    }
}

fn metadata(index: usize) -> Arc<Metadata> {
    // Every connection needs its own metadata, as a real one has; only the id differs here.
    let source: SocketAddr = "192.0.2.1:1000".parse().unwrap();
    let mut metadata = Metadata::new("in".into(), "test", Network::Tcp, source, source.into());
    metadata.id = index;
    Arc::new(metadata)
}

/// Registers and routes `count` connections, keeping their guards so they stay live.
fn track(tracker: &Arc<Tracker>, count: usize) -> Vec<ours_tracker::Tracked> {
    let mut kept = Vec::with_capacity(count);
    for index in 0..count {
        let metadata = metadata(index);
        let tracked = tracker.register(Arc::clone(&metadata), None);
        tracker
            .routed(&tracked, metadata, Arc::new(Unused), || true)
            .unwrap();
        kept.push(tracked);
    }
    kept
}

/// The closer the tracker no longer has: the state, and what an `Arc` around it allocated.
type Closer = Mutex<(bool, Option<AbortHandle>)>;

/// The allocation behind an `Arc<T>`: two counters, then the value.
#[repr(C)]
struct ArcInner<T> {
    strong: AtomicUsize,
    weak: AtomicUsize,
    data: T,
}

#[test]
#[cfg_attr(
    not(target_pointer_width = "64"),
    ignore = "the sizes are of a 64-bit target"
)]
fn a_connection_costs_its_entry_and_no_separate_closer() {
    let entry = size_of::<Connection>();
    // The old entry held the closer's pointer, and the closer was its own allocation.
    let old_entry = entry + size_of::<Arc<Closer>>() - size_of::<Option<AbortHandle>>();
    let closer_allocation = size_of::<ArcInner<Closer>>();
    // A malloc of this size rounds to 16 bytes on the allocators Linux uses.
    let closer_allocation = closer_allocation.div_ceil(16) * 16;
    let old_total = old_entry + closer_allocation;
    println!(
        "entry: {entry} B; old design: {old_entry} B entry + {closer_allocation} B closer allocation = {old_total} B per connection"
    );
    println!(
        "saved per connection: {} B plus one allocation",
        old_total - entry
    );
    assert!(
        old_total - entry >= 48,
        "the closer cost at least one allocation and its pointer"
    );
    assert!(entry <= 64, "the entry stays small: {entry} B");
}

#[test]
fn ten_thousand_connections_cost_their_entries() {
    for count in [1_000, 10_000] {
        let tracker = Tracker::new();
        let started = Instant::now();
        let kept = track(&tracker, count);
        let elapsed = started.elapsed();
        assert_eq!(tracker.len(), count);
        println!("{count} connections tracked in {elapsed:?}");
        drop(kept);
        assert!(tracker.is_empty(), "the guards remove every entry");
    }
}
