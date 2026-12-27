use std::sync::{Arc, mpsc};
use std::time::Duration;

use std::time::Instant;

use ours_config::options::{CpuAffinity, StreamPlacement};
use ours_kernel::{Layout, Runtime};
use tokio::net::TcpListener;

/// Connections a single shard accepts in a burst end up served by both, half each.
#[test]
fn accepted_connections_spread_over_the_shards() {
    let cpu = ours_net_sys::allowed_cpus().unwrap()[0];
    let runtime = Runtime::new(&[cpu, cpu]).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let (served, serving) = mpsc::channel();
    runtime.shards()[0].enter(|| {
        let listener = TcpListener::from_std(listener).unwrap();
        ours_api::task::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let served = served.clone();
                ours_runtime::balance::spawn_accepted(stream, move |stream| async move {
                    let shard = std::thread::current()
                        .name()
                        .unwrap_or_default()
                        .to_string();
                    served.send(shard).unwrap();
                    // Held until the test ends, as a live connection would be.
                    std::future::pending::<()>().await;
                    drop(stream);
                });
            }
        });
    });
    let clients: Vec<_> = (0..4)
        .map(|_| std::net::TcpStream::connect(address).unwrap())
        .collect();
    let mut shards: Vec<String> = (0..4)
        .map(|_| serving.recv_timeout(Duration::from_secs(5)).unwrap())
        .collect();
    shards.sort();
    assert_eq!(shards, ["shard-0", "shard-0", "shard-1", "shard-1"]);
    drop(clients);
}

/// A connection handed over is registered with the reactor of the shard that takes it: data still
/// flows both ways.
#[test]
fn a_handed_connection_still_carries_data() {
    let cpu = ours_net_sys::allowed_cpus().unwrap()[0];
    let runtime = Runtime::new(&[cpu, cpu]).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    runtime.shards()[0].enter(|| {
        let listener = TcpListener::from_std(listener).unwrap();
        ours_api::task::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                ours_runtime::balance::spawn_accepted(stream, |mut stream| async move {
                    let (mut reader, mut writer) = stream.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
    });
    use std::io::{Read, Write};
    for _ in 0..3 {
        let mut client = std::net::TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.write_all(b"ping").unwrap();
        let mut echoed = [0; 4];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"ping");
    }
}

/// A movable task that takes half of a saturated shard moves to the idle one, unless tasks are
/// kept where they started.
#[test]
fn a_heavy_movable_task_leaves_a_saturated_shard() {
    for placement in [StreamPlacement::Spread, StreamPlacement::Local] {
        // Unpinned, the load of a shard is its thread's own CPU time, apart from the other's.
        let layout = Layout {
            cpus: Vec::new(),
            affinity: CpuAffinity::None,
            shards: 2,
            streams: placement,
            zerocopy: Default::default(),
        };
        let runtime = Runtime::start(&layout).unwrap();
        let (seen, where_now) = mpsc::channel();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let spin = |stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
                    seen: Option<mpsc::Sender<String>>| async move {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let until = Instant::now() + Duration::from_millis(1);
                while Instant::now() < until {}
                if let Some(seen) = &seen {
                    let _ = seen.send(
                        std::thread::current()
                            .name()
                            .unwrap_or_default()
                            .to_string(),
                    );
                }
                tokio::task::yield_now().await;
            }
        };
        runtime.shards()[0].enter(|| {
            ours_api::task::spawn(spin(Arc::clone(&stop), None));
            ours_runtime::balance::spawn_movable(spin(Arc::clone(&stop), Some(seen)));
        });
        // The shard counts as saturated once it had a CPU nearly to itself, which on a machine
        // busy with other tests takes a while; that nothing moves is seen in a few samples.
        let limit = match placement {
            StreamPlacement::Local => Duration::from_secs(4),
            _ => Duration::from_secs(60),
        };
        let deadline = Instant::now() + limit;
        let mut last = String::new();
        while Instant::now() < deadline && last != "shard-1" {
            last = where_now.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let expected = if placement == StreamPlacement::Spread {
            "shard-1"
        } else {
            "shard-0"
        };
        assert_eq!(last, expected, "{placement:?}");
    }
}
