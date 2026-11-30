//! The accept loop out of descriptors: it waits instead of spinning or flooding the log, and
//! serves the waiting connection once descriptors are back. Alone in its binary: it lowers the
//! process's descriptor limit.

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use tokio::io::AsyncWriteExt;

#[derive(Clone)]
struct Errors(Arc<AtomicUsize>);

impl Write for Errors {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if String::from_utf8_lossy(buf).contains("accept:") {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// User and system CPU time of the process, in clock ticks, from `/proc/self/stat` opened while
/// descriptors were still there.
fn cpu_ticks(file: &std::fs::File) -> u64 {
    use std::os::unix::fs::FileExt;
    let mut buf = [0; 1024];
    let len = file.read_at(&mut buf, 0).unwrap();
    let stat = String::from_utf8_lossy(&buf[..len]);
    let fields: Vec<&str> = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .collect();
    fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()
}

#[test]
fn accept_out_of_descriptors_waits_quietly_and_recovers() {
    let errors = Errors(Arc::new(AtomicUsize::new(0)));
    let writer = errors.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let address = listener.local_addr().unwrap();
    let _guard = runtime.enter();
    runtime.spawn(ours_runtime::listen::accept(
        listener,
        "test".into(),
        Default::default(),
        |mut stream, _| async move {
            let _ = stream.write_all(b"ok").await;
        },
    ));

    let stat = std::fs::File::open("/proc/self/stat").unwrap();
    let limit = getrlimit(Resource::Nofile);
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(512),
            maximum: limit.maximum,
        },
    )
    .unwrap();
    let mut held = Vec::new();
    while let Ok(fd) = rustix::io::dup(io::stderr()) {
        held.push(fd);
    }
    // One slot for the client: the connection then waits in the backlog for one more.
    held.pop();
    let mut client = std::net::TcpStream::connect(address).unwrap();

    let (ticks, window) = (cpu_ticks(&stat), Duration::from_secs(2));
    std::thread::sleep(window);
    let spent = cpu_ticks(&stat) - ticks;
    let logged = errors.0.load(Ordering::Relaxed);
    // Clock ticks are 10 ms: a spinning loop spends all of the window.
    assert!(
        spent < 20,
        "{spent} ticks of CPU in {window:?} out of descriptors"
    );
    assert!(
        (1..=2).contains(&logged),
        "{logged} accept errors logged in {window:?}, want 1..=2"
    );

    drop(held);
    setrlimit(Resource::Nofile, limit).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut reply = [0; 2];
    client
        .read_exact(&mut reply)
        .expect("the waiting connection is served once descriptors are back");
    assert_eq!(&reply, b"ok");
}
