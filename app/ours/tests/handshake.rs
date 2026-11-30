//! A connection that does not send its first request within `listener.first_request.timeout` is
//! closed, by every inbound that waits for one, whether it sent nothing or only part of it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// An inbound's name, port and a part of the first request its clients send.
type Inbound = (&'static str, u16, &'static [u8]);

/// The configuration of the inbounds, and each of them.
fn inbounds(ports: &[u16]) -> (String, Vec<Inbound>) {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../modules/system/tls/tests/data");
    let tls = format!(
        "      tls:\n        certificate_path: {}\n        key_path: {}\n",
        data.join("server.pem").display(),
        data.join("server.key").display()
    );
    let listen = |index: usize| format!("      listen: 127.0.0.1:{}\n", ports[index]);
    let listener = "    listener:\n      first_request:\n        timeout: 500ms\n";
    let users = "      users:\n        - name: alice\n          password: secret\n";
    let uuid = "      users:\n        - name: alice\n          uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n";
    let config = [
        format!("  socks-in:\n    socks:\n{}", listen(0)),
        format!("  http-in:\n    http:\n{}", listen(1)),
        format!("  mixed-in:\n    mixed:\n{}", listen(2)),
        format!("  ss-in:\n    shadowsocks:\n{}      method: 2022-blake3-aes-128-gcm\n      password: dPbOJ32Gm1iOmcGttUzeBQ==\n", listen(3)),
        format!("  vless-in:\n    vless:\n{}{uuid}", listen(4)),
        format!("  trojan-in:\n    trojan:\n{}{users}{tls}", listen(5)),
        format!("  shadowtls-in:\n    shadowtls:\n{}      version: 3\n{users}      handshake:\n        server: 127.0.0.1:9\n", listen(6)),
        format!("  anytls-in:\n    anytls:\n{}{users}{tls}", listen(7)),
        format!("  mtproto-in:\n    mtproto:\n{}      users:\n        - secret: 0123456789abcdef0123456789abcdef\n", listen(8)),
    ]
    .into_iter()
    .fold("inbounds:\n".to_string(), |config, inbound| config + &inbound + listener)
        + "outbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n";
    let firsts: Vec<(&str, &[u8])> = vec![
        ("socks", b"\x05\x01"),
        ("http", b"CONNECT example.com:443 HTTP/1.1\r\n"),
        ("mixed", b"\x05"),
        ("shadowsocks", b"\x00\x01\x02\x03"),
        ("vless", b"\x00\xb8\x31"),
        ("trojan over TLS", b"\x16\x03\x01\x00"),
        ("shadowtls", b"\x16\x03\x01\x00"),
        ("anytls", b"\x16\x03\x01\x00"),
        ("mtproto", b"\x16\x03\x01\x00"),
    ];
    let named = firsts
        .into_iter()
        .enumerate()
        .map(|(index, (name, first))| (name, ports[index], first))
        .collect();
    (config, named)
}

struct Running {
    child: Child,
    log: Arc<Mutex<Vec<String>>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// How long the server took to close a connection the client sent `first` on, if it did
/// within `limit`.
fn closed_after(port: u16, first: &[u8], limit: Duration) -> Option<Duration> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let start = Instant::now();
    stream.write_all(first).unwrap();
    stream.set_read_timeout(Some(limit)).unwrap();
    let mut buffer = [0u8; 4096];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => return Some(start.elapsed()),
            Ok(_) => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return None;
            }
            Err(_) => return Some(start.elapsed()),
        }
    }
}

#[test]
fn a_silent_or_slow_first_request_is_closed() {
    let ports: Vec<u16> = (0..9).map(|_| ours_testkit::free_port()).collect();
    let dir = std::env::temp_dir().join(format!("ours-handshake-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.yaml");
    let (config, inbounds) = inbounds(&ports);
    std::fs::write(&path, config).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ours"))
        .args(["run", "-c"])
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let lines = BufReader::new(child.stderr.take().unwrap());
    let kept = Arc::clone(&log);
    std::thread::spawn(move || {
        lines
            .lines()
            .map_while(Result::ok)
            .for_each(|line| kept.lock().unwrap().push(line))
    });
    let running = Running { child, log };
    let deadline = Instant::now() + Duration::from_secs(20);
    while running
        .log
        .lock()
        .unwrap()
        .iter()
        .filter(|line| line.contains("server started"))
        .count()
        < inbounds.len()
    {
        assert!(
            Instant::now() < deadline,
            "the inbounds did not start:\n{}",
            running.log.lock().unwrap().join("\n")
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let limit = Duration::from_secs(5);
    let mut failures = Vec::new();
    for (name, port, first) in &inbounds {
        for (what, sent) in [("nothing", &b""[..]), ("part of a request", first)] {
            if what != "nothing" && sent.is_empty() {
                continue;
            }
            match closed_after(*port, sent, limit) {
                Some(after) if after >= Duration::from_millis(400) => {}
                Some(after) => failures.push(format!(
                    "{name}, {what}: closed after {after:?}, before the timeout"
                )),
                None => failures.push(format!("{name}, {what}: still open after {limit:?}")),
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        failures.is_empty(),
        "{}\n{}",
        failures.join("\n"),
        running.log.lock().unwrap().join("\n")
    );
}
