//! A REALITY server reaches its handshake server as the instance dials: through its DNS.
#![cfg(all(feature = "vless-inbound", feature = "tls", feature = "dns-hosts"))]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn the_handshake_server_is_named_through_the_configured_dns() {
    let site = TcpListener::bind("127.0.0.1:0").unwrap();
    let site_port = site.local_addr().unwrap().port();
    let port = ours_testkit::free_port();
    let dir = std::env::temp_dir().join(format!("ours-reality-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.yaml");
    std::fs::write(
        &path,
        format!(
            "\
dns:
  upstreams:
    names:
      hosts:
        predefined:
          reality-site.test: 127.0.0.1
  final:
    upstream: names
inbounds:
  vless-in:
    vless:
      listen: 127.0.0.1:{port}
      users:
        - name: alice
          uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      tls:
        sni: example.com
        reality:
          handshake:
            server: reality-site.test:{site_port}
          private_key: SMkVrSRF6CvVY1u3-jJrWkFMgHZuqvzh4Ha4jl5S1UE
          short_id: ['0123456789abcdef']
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
"
        ),
    )
    .unwrap();
    let running = Running(
        Command::new(env!("CARGO_BIN_EXE_ours"))
            .args(["run", "-c"])
            .arg(&path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    site.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut relayed = Vec::new();
    while relayed.is_empty() && Instant::now() < deadline {
        relayed = stranger_reaches(port, &site);
    }
    drop(running);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        relayed, b"GET /",
        "what the handshake server got from a stranger"
    );
}

/// What the handshake server reads of a stranger's request to the inbound at `port`.
fn stranger_reaches(port: u16, site: &TcpListener) -> Vec<u8> {
    let Ok(mut stranger) = TcpStream::connect(("127.0.0.1", port)) else {
        std::thread::sleep(Duration::from_millis(100));
        return Vec::new();
    };
    let _ = stranger.write_all(b"GET / HTTP/1.1\r\n\r\n");
    let wait = Instant::now() + Duration::from_secs(2);
    while Instant::now() < wait {
        if let Ok((mut stream, _)) = site.accept() {
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut first = [0; 5];
            return match stream.read_exact(&mut first) {
                Ok(()) => first.to_vec(),
                Err(_) => Vec::new(),
            };
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Vec::new()
}
