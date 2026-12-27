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
    // The server may accept, and start counting, before `connect` returns here.
    let start = Instant::now();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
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

/// Runs `ours` on `config` until it started, all its inbounds with it.
fn run(name: &str, config: &str) -> Running {
    let dir = std::env::temp_dir().join(format!("ours-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.yaml");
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
        .all(|line| !line.contains("ours started"))
    {
        assert!(
            Instant::now() < deadline,
            "it did not start:\n{}",
            running.log.lock().unwrap().join("\n")
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = std::fs::remove_dir_all(&dir);
    running
}

#[test]
fn a_silent_or_slow_first_request_is_closed() {
    let ports: Vec<u16> = (0..9).map(|_| ours_testkit::free_port()).collect();
    let (config, inbounds) = inbounds(&ports);
    let running = run("handshake", &config);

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
    assert!(
        failures.is_empty(),
        "{}\n{}",
        failures.join("\n"),
        running.log.lock().unwrap().join("\n")
    );
}

/// A TLS record that carries no hello a server could name.
const NAMELESS_HELLO: &[u8] = b"\x16\x03\x01\x00\x04\x01\x00\x00\x00";

/// A handshake server that answers nothing and hands back what it read, until the client closed.
fn handshake_server() -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut read = vec![0u8; 4096];
            let length = stream.read(&mut read).unwrap_or(0);
            read.truncate(length);
            let _ = send.send(read);
            let _ = stream.read_to_end(&mut Vec::new());
        }
    });
    (port, receive)
}

/// A ShadowTLS v2 client that has not proven itself sees the handshake server close when it
/// does, whether or not that answered first, and not when a timer of ours runs out.
#[test]
fn shadowtls_v2_closes_a_client_the_handshake_server_left() {
    for answer in [&b""[..], b"\x15\x03\x01\x00\x02\x02\x28"] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let _ = stream.read(&mut [0u8; 4096]);
                let _ = stream.write_all(answer);
            }
        });
        let port = ours_testkit::free_port();
        let config = format!(
            "inbounds:\n  shadowtls-in:\n    shadowtls:\n      listen: 127.0.0.1:{port}\n      version: 2\n      password: secret\n      handshake:\n        server: 127.0.0.1:{server}\noutbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n"
        );
        let running = run("shadowtls-v2", &config);
        let closed = closed_after(port, NAMELESS_HELLO, Duration::from_secs(5));
        assert!(
            closed.is_some(),
            "still open after 5 s, the handshake server answered {answer:?}\n{}",
            running.log.lock().unwrap().join("\n")
        );
    }
}

/// A ShadowTLS v2 stranger the handshake server answered is that server's client from then on:
/// its quiet keep-alive is not cut off when the handshake time runs out.
#[test]
fn shadowtls_v2_keeps_a_stranger_the_handshake_server_answered() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let server = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut hello = [0u8; 4096];
            let _ = stream.read(&mut hello);
            let _ = stream.write_all(b"\x16\x03\x03\x00\x01\x02");
            let _ = stream.read_to_end(&mut Vec::new());
        }
    });
    let port = ours_testkit::free_port();
    let config = format!(
        "inbounds:\n  shadowtls-in:\n    shadowtls:\n      listen: 127.0.0.1:{port}\n      version: 2\n      password: secret\n      handshake:\n        server: 127.0.0.1:{server}\n    listener:\n      first_request:\n        timeout: 500ms\noutbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n"
    );
    let running = run("shadowtls-v2-answered", &config);
    let closed = closed_after(port, NAMELESS_HELLO, Duration::from_secs(2));
    assert!(
        closed.is_none(),
        "closed after {closed:?}, though the handshake server answered\n{}",
        running.log.lock().unwrap().join("\n")
    );
}

/// A ShadowTLS v3 hello that names no server goes to the default handshake server, as anything
/// else that is not a client's does, instead of being cut off.
#[test]
fn shadowtls_v3_gives_a_nameless_hello_to_the_handshake_server() {
    let (server, received) = handshake_server();
    let port = ours_testkit::free_port();
    let config = format!(
        "inbounds:\n  shadowtls-in:\n    shadowtls:\n      listen: 127.0.0.1:{port}\n      version: 3\n      users:\n        - name: alice\n          password: secret\n      handshake:\n        server: 127.0.0.1:{server}\noutbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n"
    );
    let running = run("shadowtls-v3", &config);
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.write_all(NAMELESS_HELLO).unwrap();
    let got = received.recv_timeout(Duration::from_secs(5));
    assert_eq!(
        got.as_deref().ok(),
        Some(NAMELESS_HELLO),
        "{}",
        running.log.lock().unwrap().join("\n")
    );
}

/// The TLS engines of an outbound, as lines of its `tls` block.
const ENGINES: [&str; 2] = ["", "        utls:\n          fingerprint: chrome\n"];

/// What the other side says next: from its first byte until it has been quiet for a while.
fn turn(stream: &mut TcpStream) -> Vec<u8> {
    let mut said = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let mut patience = Duration::from_secs(10);
    loop {
        stream.set_read_timeout(Some(patience)).unwrap();
        match stream.read(&mut chunk) {
            Ok(0) => panic!("closed after {} bytes", said.len()),
            Ok(read) => said.extend_from_slice(&chunk[..read]),
            Err(error) if said.is_empty() => panic!("said nothing: {error}"),
            Err(_) => return said,
        }
        patience = Duration::from_millis(300);
    }
}

/// A listener on loopback and its port.
fn listener() -> (std::net::TcpListener, u16) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// The next connection to `listener`; panics if none comes within twenty seconds.
pub(crate) fn accept(listener: &std::net::TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                return stream;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "nobody connected");
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("accept: {error}"),
        }
    }
}

fn local(port: u16) -> TcpStream {
    TcpStream::connect(("127.0.0.1", port)).unwrap()
}

/// Inbounds `entry`, whose connections go into a ShadowTLS v2 outbound to `server`, and `site`, a
/// TLS server, `tunnel`, which goes out directly, then `more` of them. A site that asks for a certificate sends its session ticket
/// after the client's Finished, others with their first flight.
fn shadowtls_v2(
    entry: u16,
    server: u16,
    site: u16,
    asks: bool,
    engine: &str,
    more: &str,
) -> String {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../modules/system/tls/tests/data");
    let ask = if asks {
        "        client_auth:\n          mode: request\n"
    } else {
        ""
    };
    format!(
        "inbounds:\n  entry:\n    direct:\n      listen: 127.0.0.1:{entry}\n      override: 192.0.2.1:80\n  site:\n    http:\n      listen: 127.0.0.1:{site}\n      tls:\n        certificate_path: {}\n        key_path: {}\n{ask}  tunnel:\n    vless:\n      listen: 127.0.0.1:0\n      users:\n        - name: alice\n          uuid: 01010101-0101-0101-0101-010101010101\n{more}outbounds:\n  direct:\n    direct:\n  shadowtls:\n    shadowtls:\n      server: 127.0.0.1:{server}\n      version: 2\n      password: secret\n      tls:\n        insecure: true\n{engine}route:\n  rules:\n    - match:\n        inbound: [tunnel]\n      to:\n        outbound: direct\n  final:\n    outbound: shadowtls\n",
        data.join("server.pem").display(),
        data.join("server.key").display()
    )
}

/// What the handshake server sends once the handshake is over, a session ticket here, is none of
/// a ShadowTLS v2 client's data, with either TLS engine of the outbound. The ticket is kept, and
/// the next connection resumes with it, as a browser's does.
#[test]
fn shadowtls_v2_takes_no_ticket_for_data() {
    for engine in ENGINES {
        let (entry, site) = (ours_testkit::free_port(), ours_testkit::free_port());
        let (outbound, server) = listener();
        let config = shadowtls_v2(entry, server, site, true, engine, "");
        let running = run("shadowtls-v2-ticket", &config);
        let mut flights = Vec::new();
        for _ in 0..2 {
            let mut stream = local(entry);
            let (mut client, mut site) = (accept(&outbound), local(site));
            site.write_all(&turn(&mut client)).unwrap();
            let flight = turn(&mut site);
            client.write_all(&flight).unwrap();
            flights.push(flight.len());
            site.write_all(&turn(&mut client)).unwrap();
            if flights.len() == 1 {
                client.write_all(&turn(&mut site)).unwrap();
            }
            client.write_all(b"\x17\x03\x03\x00\x06banner").unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut got = [0u8; 6];
            let read = stream.read_exact(&mut got);
            assert!(
                read.is_ok() && &got == b"banner",
                "engine {engine:?}: {read:?}, {:?}\n{}",
                String::from_utf8_lossy(&got),
                running.log.lock().unwrap().join("\n")
            );
        }
        assert!(
            flights[1] + 400 < flights[0],
            "engine {engine:?}: the second connection got a certificate, flights {flights:?}"
        );
    }
}

/// The end of a record the handshake ended in is waited for no longer than the handshake.
#[test]
fn shadowtls_v2_gives_up_on_a_record_cut_short() {
    let (entry, site) = (ours_testkit::free_port(), ours_testkit::free_port());
    let (outbound, server) = listener();
    let limit = "        handshake_timeout: 2s\n";
    let config = shadowtls_v2(entry, server, site, false, limit, "");
    let running = run("shadowtls-v2-cut", &config);
    let started = Instant::now();
    let mut stream = local(entry);
    let (mut client, mut site) = (accept(&outbound), local(site));
    site.write_all(&turn(&mut client)).unwrap();
    let flight = turn(&mut site);
    client.write_all(&flight[..flight.len() - 100]).unwrap();
    turn(&mut client);
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let read = stream.read(&mut [0u8; 1]);
    let took = started.elapsed();
    let silent = matches!(&read, Err(error) if error.kind() == std::io::ErrorKind::WouldBlock);
    assert!(
        !silent && took >= Duration::from_secs(2),
        "{read:?} after {took:?}\n{}",
        running.log.lock().unwrap().join("\n")
    );
}

/// A ShadowTLS v2 client is known by what it had read when its handshake ended, though the
/// handshake server sent more by the time of its first data, or the network cut that short.
#[test]
fn shadowtls_v2_knows_a_client_by_where_its_handshake_ended() {
    let (target, port) = listener();
    std::thread::spawn(move || {
        let answer = |stream: std::io::Result<TcpStream>| {
            let mut stream = stream.unwrap();
            stream.write_all(b"banner").unwrap();
            stream
        };
        target.incoming().map(answer).collect::<Vec<_>>()
    });
    // A VLESS client's: version, UUID, no addons, TCP, the target.
    let request = [
        &[0][..],
        &[1; 16],
        &[0, 1],
        &port.to_be_bytes(),
        &[1, 127, 0, 0, 1],
    ]
    .concat();
    for engine in ENGINES {
        for late in [true, false] {
            let [entry, site, server] = std::array::from_fn(|_| ours_testkit::free_port());
            let ((outbound, front), (inbound, back)) = (listener(), listener());
            let more = format!(
                "  shadowtls-in:\n    shadowtls:\n      listen: 127.0.0.1:{server}\n      version: 2\n      password: secret\n      handshake:\n        server: 127.0.0.1:{back}\n      detour: tunnel\n"
            );
            let config = shadowtls_v2(entry, front, site, late, engine, &more);
            let running = run("shadowtls-v2-ended", &config);
            let mut stream = local(entry);
            let (mut client, mut server) = (accept(&outbound), local(server));
            server.write_all(&turn(&mut client)).unwrap();
            let (mut relay, mut site) = (accept(&inbound), local(site));
            site.write_all(&turn(&mut relay)).unwrap();
            relay.write_all(&turn(&mut site)).unwrap();
            let flight = turn(&mut server);
            if late {
                // The ticket reaches the inbound in three pieces, the last after the client's
                // data, and the client after that.
                client.write_all(&flight).unwrap();
                server.write_all(&turn(&mut client)).unwrap();
                site.write_all(&turn(&mut relay)).unwrap();
                let ticket = turn(&mut site);
                let (sent, last) = ticket.split_at(ticket.len() - 10);
                let mut held = Vec::new();
                for piece in sent.chunks(sent.len().div_ceil(2)) {
                    relay.write_all(piece).unwrap();
                    held.extend(turn(&mut server));
                }
                stream.write_all(&request).unwrap();
                server.write_all(&turn(&mut client)).unwrap();
                let _ = relay.write_all(last);
                client.write_all(&held).unwrap();
            } else {
                // The client's handshake ends with a part of the ticket read.
                let (sent, last) = flight.split_at(flight.len() - 100);
                client.write_all(sent).unwrap();
                stream.write_all(&request).unwrap();
                server.write_all(&turn(&mut client)).unwrap();
                client.write_all(last).unwrap();
            }
            for (from, to) in [(&client, &server), (&server, &client)] {
                from.set_read_timeout(None).unwrap();
                let (mut from, mut to) = (from.try_clone().unwrap(), to.try_clone().unwrap());
                std::thread::spawn(move || std::io::copy(&mut from, &mut to));
            }
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut got = [0u8; 8];
            let read = stream.read_exact(&mut got);
            assert!(
                read.is_ok() && &got == b"\0\0banner",
                "engine {engine:?}, late {late}: {read:?}, {:?}\n{}",
                String::from_utf8_lossy(&got),
                running.log.lock().unwrap().join("\n")
            );
        }
    }
}
