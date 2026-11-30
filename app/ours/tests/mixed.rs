//! The `mixed` inbound serves SOCKS and HTTP on one port, with one list of users for both.

use std::io::{BufRead, BufReader, Read, Write};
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

fn echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().map_while(Result::ok) {
            std::thread::spawn(move || {
                let mut buffer = [0; 1024];
                while let Ok(read) = stream.read(&mut buffer) {
                    if read == 0 || stream.write_all(&buffer[..read]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

fn start(port: u16) -> Running {
    let dir = std::env::temp_dir().join(format!("ours-mixed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.yaml");
    std::fs::write(
        &path,
        format!(
            "inbounds:\n  in:\n    mixed:\n      listen: 127.0.0.1:{port}\n      users:\n        - username: alice\n          password: secret\noutbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n"
        ),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ours"))
        .args(["run", "-c"])
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let line = lines.next().expect("the process ended").unwrap();
        if line.contains("tcp server started") {
            break;
        }
        assert!(Instant::now() < deadline, "the inbound did not start");
    }
    std::thread::spawn(move || lines.for_each(drop));
    Running(child)
}

fn exchange(mut stream: TcpStream) {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(b"ping").unwrap();
    let mut answer = [0; 4];
    stream.read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"ping");
}

#[test]
fn mixed_serves_socks_and_http_with_the_same_users() {
    let target = echo();
    let port = ours_testkit::free_port();
    let _running = start(port);

    let mut socks = TcpStream::connect(("127.0.0.1", port)).unwrap();
    socks
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socks.write_all(&[5, 1, 2]).unwrap();
    let mut method = [0; 2];
    socks.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 2], "SOCKS5 asks for a username and password");
    socks.write_all(&[1, 5]).unwrap();
    socks.write_all(b"alice").unwrap();
    socks.write_all(&[6]).unwrap();
    socks.write_all(b"secret").unwrap();
    let mut status = [0; 2];
    socks.read_exact(&mut status).unwrap();
    assert_eq!(status, [1, 0], "the user of the mixed inbound is accepted");
    socks.write_all(&[5, 1, 0, 1, 127, 0, 0, 1]).unwrap();
    socks.write_all(&target.to_be_bytes()).unwrap();
    let mut reply = [0; 10];
    socks.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 0, "CONNECT succeeds: {reply:?}");
    exchange(socks);

    let mut http = TcpStream::connect(("127.0.0.1", port)).unwrap();
    http.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        http,
        "CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\nProxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n"
    )
    .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0; 1];
        http.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    exchange(http);
}
