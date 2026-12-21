//! Exercise the production registry, scheduler and HTTP inbound with fallback.
#![cfg(all(
    feature = "direct-outbound",
    feature = "http-inbound",
    feature = "http-outbound",
    feature = "group-probe"
))]
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
struct Running {
    child: Child,
    config: PathBuf,
}
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.config);
    }
}
#[test]
fn fallback_forwards_through_the_first_healthy_member_in_the_real_binary() {
    let endpoint = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = endpoint.local_addr().unwrap();
    endpoint.set_nonblocking(true).unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopping = std::sync::Arc::clone(&stop);
    let server = std::thread::spawn(move || {
        while !stopping.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((mut stream, _)) = endpoint.accept() {
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut head = Vec::new();
                let mut b = [0];
                while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                    if stream.read_exact(&mut b).is_err() {
                        break;
                    }
                    head.push(b[0]);
                }
                let response = if head.starts_with(b"HEAD ") {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n".as_slice()
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nfallback-ok"
                        .as_slice()
                };
                let _ = stream.write_all(response);
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    });
    let inbound = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = inbound.local_addr().unwrap();
    drop(inbound);
    // Pick an unused port so the first candidate fails on connection refusal.
    let refused = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad = refused.local_addr().unwrap();
    drop(refused);
    let config =
        std::env::temp_dir().join(format!("ours-fallback-cli-{}.yaml", std::process::id()));
    std::fs::write(
        &config,
        format!(
            "\
inbounds:
  http-in:
    http:
      listen: 127.0.0.1:{}
outbounds:
  bad:
    http:
      server: 127.0.0.1:{}
  good:
    direct:
groups:
  auto:
    members: [bad, good]
    rank:
      order:
        probe:
          url: http://{target}/
          interval: 20ms
          idle_timeout: 1m
          recovery: 3
route:
  final:
    group: auto
",
            proxy.port(),
            bad.port()
        ),
    )
    .unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_ours"))
        .args(["run", "-c"])
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut running = Running { child, config };
    let deadline = Instant::now() + Duration::from_secs(5);
    let result = loop {
        if let Some(status) = running.child.try_wait().unwrap() {
            break Err(format!("proxy exited: {status}"));
        }
        if let Ok(mut stream) = TcpStream::connect_timeout(&proxy, Duration::from_millis(100)) {
            stream
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let _ = write!(
                stream,
                "GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
            );
            let mut response = String::new();
            if stream.read_to_string(&mut response).is_ok() && response.ends_with("fallback-ok") {
                break Ok(());
            }
        }
        if Instant::now() >= deadline {
            break Err("fallback never forwarded a request".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    drop(running);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    server.join().unwrap();
    result.unwrap();
}
