//! A reload that only changes an inbound's users keeps the inbound running: connections opened
//! after it authenticate against the new users.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Running {
    child: Child,
    log: Arc<Mutex<Vec<String>>>,
}

impl Running {
    fn start(path: &Path) -> Running {
        Running::spawn(
            Command::new(env!("CARGO_BIN_EXE_ours"))
                .args(["run", "-c"])
                .arg(path),
        )
    }

    fn spawn(command: &mut Command) -> Running {
        let mut child = command
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let lines = BufReader::new(child.stderr.take().unwrap());
        let kept = Arc::clone(&log);
        std::thread::spawn(move || {
            for line in lines.lines().map_while(Result::ok) {
                kept.lock().unwrap().push(line);
            }
        });
        Running { child, log }
    }

    fn count(&self, what: &str) -> usize {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line.contains(what))
            .count()
    }

    fn wait(&self, what: &str, times: usize) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.count(what) < times {
            let log = self.log.lock().unwrap().join("\n");
            assert!(!log.contains("reload: "), "a reload failed:\n{log}");
            assert!(Instant::now() < deadline, "no `{what}` ×{times}:\n{log}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn config(port: u16, user: &str) -> String {
    format!(
        "inbounds:\n  in:\n    socks:\n      listen: 127.0.0.1:{port}\n      users:\n        - username: {user}\n          password: secret\noutbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n"
    )
}

/// Whether SOCKS5 accepts `user` with the password `secret`.
fn accepted(port: u16, user: &str) -> bool {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(&[5, 1, 2]).unwrap();
    let mut method = [0; 2];
    stream.read_exact(&mut method).unwrap();
    let mut auth = vec![1, user.len() as u8];
    auth.extend_from_slice(user.as_bytes());
    auth.push(6);
    auth.extend_from_slice(b"secret");
    stream.write_all(&auth).unwrap();
    let mut status = [0; 2];
    stream.read_exact(&mut status).is_ok() && status == [1, 0]
}

#[test]
fn a_users_change_reaches_the_running_inbound() {
    let port = ours_testkit::free_port();
    let dir = std::env::temp_dir().join(format!("ours-users-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.yaml");
    std::fs::write(&path, config(port, "alice")).unwrap();
    let running = Running::start(&path);
    running.wait("tcp server started", 1);
    assert!(accepted(port, "alice"));

    std::fs::write(&path, config(port, "bob")).unwrap();
    let status = Command::new("kill")
        .args(["-HUP", &running.child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    running.wait("reloaded", 1);
    assert_eq!(
        running.count("tcp server started"),
        1,
        "the inbound was not rebuilt:\n{}",
        running.log.lock().unwrap().join("\n")
    );
    assert!(accepted(port, "bob"), "the new user is accepted");
    assert!(!accepted(port, "alice"), "the old user is not");

    std::fs::write(&path, config(port, "alice")).unwrap();
    let status = Command::new("kill")
        .args(["-HUP", &running.child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    running.wait("reloaded", 2);
    assert!(accepted(port, "alice"), "reverting restores the old user");
    assert!(!accepted(port, "bob"), "reverting drops the new user");
}

/// The clients the Admin API adds, disables, gives new keys and removes.
#[cfg(all(
    feature = "dashboard",
    feature = "clients",
    feature = "socks-inbound",
    feature = "vless-inbound",
    feature = "vless-outbound",
    feature = "hysteria2-inbound",
    feature = "hysteria2-outbound",
    feature = "tuic-inbound",
    feature = "tuic-outbound"
))]
mod clients {
    use super::*;

    fn dashboard(path: &Path) -> Running {
        Running::spawn(
            Command::new(env!("CARGO_BIN_EXE_ours"))
                .args(["run", "--dashboard", "127.0.0.1:0", "-c"])
                .arg(path)
                // Under systemd (a CI runner is a service) ours keeps the token out of the journal.
                .env_remove("JOURNAL_STREAM"),
        )
    }

    /// What the Admin API of `running` answers: whether it is 200, and the body.
    fn api(running: &Running, method: &str, path: &str, body: &str) -> (bool, String) {
        running.wait("#token=", 1);
        let line = running
            .log
            .lock()
            .unwrap()
            .iter()
            .find_map(|line| line.split_once("http://").map(|(_, url)| url.to_string()))
            .unwrap();
        let (address, token) = line.split_once("/#token=").unwrap();
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        write!(
        stream,
        "{method} /api/v1/{path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        token.trim(),
        body.len()
    )
    .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        (head.contains(" 200 "), body.to_string())
    }

    fn post(running: &Running, path: &str, body: &str) -> String {
        let (ok, answer) = api(running, "POST", path, body);
        assert!(ok, "POST {path} {body}: {answer}");
        answer
    }

    /// The value of the first `"key":` after `from` in a JSON answer.
    fn field(json: &str, from: &str, key: &str) -> String {
        let start = json
            .find(from)
            .unwrap_or_else(|| panic!("no {from} in {json}"));
        let (_, rest) = json[start..]
            .split_once(&format!("\"{key}\": "))
            .unwrap_or_else(|| panic!("no {key} after {from} in {json}"));
        match rest.strip_prefix('"') {
            Some(quoted) => quoted[..quoted.find('"').unwrap()].to_string(),
            None => rest[..rest.find([',', '\n']).unwrap()].to_string(),
        }
    }

    fn directory(name: &str) -> std::path::PathBuf {
        let directory = std::env::temp_dir().join(format!("ours-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    /// A connection through the SOCKS inbound on `port` to the echo `target`, if what is sent
    /// comes back.
    fn echoed(port: u16, target: u16) -> Option<TcpStream> {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut answer = [0; 2];
        stream.write_all(&[5, 1, 0]).unwrap();
        stream.read_exact(&mut answer).unwrap();
        let [high, low] = target.to_be_bytes();
        stream
            .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, high, low])
            .unwrap();
        let mut answer = [0; 10];
        if stream.read_exact(&mut answer).is_err() || answer[1] != 0 {
            return None;
        }
        let mut back = [0; 4];
        stream.write_all(b"ping").ok()?;
        stream.read_exact(&mut back).ok()?;
        (back == *b"ping").then_some(stream)
    }

    #[test]
    fn a_client_signs_in_with_its_link_while_it_is_enabled() {
        let directory = directory("clients");
        let echo = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = echo.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in echo.incoming() {
                let mut stream = stream.unwrap();
                std::thread::spawn(move || {
                    std::io::copy(&mut stream.try_clone().unwrap(), &mut stream)
                });
            }
        });
        let data =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../modules/system/tls/tests/data");
        let tls = format!(
            "      tls:\n        sni: example.com\n        certificate_path: {}\n        key_path: {}\n",
            data.join("server.pem").display(),
            data.join("server.key").display()
        );
        let kinds = ["vless", "hysteria2", "tuic"];
        let listen: Vec<u16> = kinds.iter().map(|_| ours_testkit::free_port()).collect();
        let mut source = String::from("# mine\ninbounds:\n");
        for (kind, port) in kinds.iter().zip(&listen) {
            let tls = if *kind == "vless" {
                "      mux: {}\n"
            } else {
                &tls
            };
            source.push_str(&format!(
                "  in-{kind}:\n    {kind}:\n      listen: 127.0.0.1:{port}\n      users: []\n{tls}"
            ));
        }
        source.push_str(
            "outbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n",
        );
        let path = directory.join("config.yaml");
        std::fs::write(&path, &source).unwrap();
        let server = dashboard(&path);

        // A process of its own for each try, so a session opened before does not decide it.
        let connect = |links: &[String]| -> (Running, Vec<u16>, Vec<Option<TcpStream>>) {
            let mut client = String::from("inbounds:\n");
            let socks: Vec<u16> = kinds.iter().map(|_| ours_testkit::free_port()).collect();
            for (kind, port) in kinds.iter().zip(&socks) {
                client.push_str(&format!(
                    "  {kind}-in:\n    socks:\n      listen: 127.0.0.1:{port}\n"
                ));
            }
            client.push_str("outbounds:\n");
            for ((kind, link), port) in kinds.iter().zip(links).zip(&listen) {
                let (user, _) = link
                    .strip_prefix(&format!("{kind}://"))
                    .and_then(|rest| rest.split_once('@'))
                    .unwrap_or_else(|| panic!("a {kind} link: {link}"));
                let user = match (*kind, user.split_once(':')) {
                    ("hysteria2", _) => format!("password: \"{user}\""),
                    (_, Some((uuid, password))) => {
                        format!("uuid: {uuid}\n      password: \"{password}\"")
                    }
                    _ => format!("uuid: {user}"),
                };
                let tls = match *kind {
                    "vless" => "      mux: {smux: {max_connections: 1}}\n",
                    _ => "      tls:\n        sni: example.com\n        insecure: true\n",
                };
                client.push_str(&format!(
                "  {kind}-out:\n    {kind}:\n      server: 127.0.0.1:{port}\n      {user}\n{tls}"
            ));
            }
            client.push_str("route:\n  rules:\n");
            for kind in kinds {
                client.push_str(&format!(
                    "    - match:\n        inbound: {kind}-in\n      to:\n        outbound: {kind}-out\n"
                ));
            }
            client.push_str("  final:\n    outbound: vless-out\n");
            let path = directory.join("client.yaml");
            std::fs::write(&path, client).unwrap();
            let running = Running::start(&path);
            running.wait("tcp server started", kinds.len());
            let mut tried = Vec::new();
            for port in socks.clone() {
                tried.push(std::thread::spawn(move || echoed(port, target)));
            }
            let tried = tried.into_iter().map(|one| one.join().unwrap()).collect();
            (running, socks, tried)
        };
        let tries = |links: &[String]| -> Vec<bool> {
            let (_client, _, tried) = connect(links);
            tried.iter().map(Option::is_some).collect()
        };
        let each = |action: &str, more: &str| -> Vec<String> {
            kinds
                .iter()
                .map(|kind| {
                    let body = format!("{{\"tag\": \"in-{kind}\", {more}}}");
                    let answer = post(&server, &format!("clients/{action}"), &body);
                    assert_eq!(field(&answer, "", "saved"), "true", "{answer}");
                    answer
                })
                .collect()
        };
        let links = |answers: Vec<String>| -> Vec<String> {
            answers
                .iter()
                .map(|answer| field(answer, "", "link"))
                .collect()
        };

        let first = links(each("add", "\"name\": \"guest\", \"host\": \"127.0.0.1\""));
        let (client, socks, mut open) = connect(&first);
        assert!(open.iter().all(Option::is_some), "with the links given");
        let listed = api(&server, "GET", "clients", "").1;
        for kind in kinds {
            let from = format!("\"tag\": \"in-{kind}\"");
            assert_eq!(field(&listed, &from, "online"), "true", "{listed}");
            assert_ne!(field(&listed, &from, "seen_ms"), "null", "{listed}");
            for way in ["up", "down"] {
                assert_eq!(field(&listed, &from, way), "4", "{kind} {way}: {listed}");
            }
        }

        for answer in each("enable", "\"client\": \"guest\", \"enabled\": false") {
            assert_eq!(field(&answer, "", "sessions"), "1", "{answer}");
            assert_eq!(field(&answer, "", "closed"), "1", "{answer}");
        }
        for ((kind, port), stream) in kinds.iter().zip(socks).zip(&mut open) {
            let ended = stream.as_mut().unwrap().read(&mut [0; 1]);
            assert!(
                !matches!(&ended, Ok(1..))
                    && !matches!(&ended, Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
                "{kind}: the open connection stays: {ended:?}"
            );
            assert!(echoed(port, target).is_none(), "{kind}: the old session");
        }
        drop((client, open));
        assert_eq!(tries(&first), [false; 3], "disabled");
        let listed = api(&server, "GET", "clients", "").1;
        assert_eq!(listed.matches("\"online\": false").count(), 3, "{listed}");
        let kept = std::fs::read_to_string(&path).unwrap();
        assert_eq!(kept.matches("enabled: false").count(), 3, "{kept}");
        each("enable", "\"client\": \"guest\", \"enabled\": true");
        assert_eq!(tries(&first), [true; 3], "enabled again");

        let second = links(each(
            "rekey",
            "\"client\": \"guest\", \"host\": \"127.0.0.1\"",
        ));
        assert_eq!(tries(&first), [false; 3], "with the old links");
        assert_eq!(tries(&second), [true; 3], "with the new ones");

        each("remove", "\"client\": \"guest\"");
        assert_eq!(tries(&second), [false; 3], "nobody is let in by no users");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            source,
            "the rest of the file is as it was"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_client_without_a_name_is_not_taken_for_the_next_one() {
        let directory = directory("unnamed");
        let path = directory.join("config.yaml");
        let port = ours_testkit::free_port();
        std::fs::write(&path, format!("inbounds:\n  in:\n    vless:\n      listen: 127.0.0.1:{port}\n      users:\n        - uuid: 6f1e0000-6324-4d53-ad4f-8cda48b30811\n        - uuid: b8310000-6324-4d53-ad4f-8cda48b30811\n        - uuid: 0f5a0000-6324-4d53-ad4f-8cda48b30811\n        - name: bob\n          uuid: c0de0000-6324-4d53-ad4f-8cda48b30811\noutbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n")).unwrap();
        let server = dashboard(&path);
        let status = api(&server, "GET", "status", "").1;
        let seen = field(&status, "", "revision");
        let change = |action: &str, client: &str, more: &str| {
            let body = format!(
                "{{\"revision\": \"{seen}\", \"tag\": \"in\", \"client\": \"{client}\"{more}}}"
            );
            api(&server, "POST", &format!("clients/{action}"), &body)
        };
        assert!(change("remove", "user1", "").0);
        for (action, more) in [
            ("remove", ""),
            ("enable", ", \"enabled\": false"),
            ("rekey", ", \"host\": \"192.0.2.1\""),
        ] {
            let (ok, answer) = change(action, "user1", more);
            assert!(
                !ok && answer.contains("conflict: "),
                "{action} of the one who took the place: {answer}"
            );
        }
        let left = std::fs::read_to_string(&path).unwrap();
        assert!(!left.contains("6f1e") && left.contains("b831"), "{left}");
        assert!(
            change("remove", "bob", "").0,
            "a name stays with its client"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// Runs the test `name` again in a network namespace of its own, where it may make interfaces;
    /// `true` there.
    fn in_a_namespace(name: &str) -> bool {
        if std::env::var_os("OURS_USERS_NETNS").is_some() {
            return true;
        }
        let unshare = |command: &[&str]| {
            Command::new("unshare")
                .args(["--user", "--map-root-user", "--net"])
                .args(command)
                .env("OURS_USERS_NETNS", "1")
                .output()
        };
        let able = unshare(&["sh", "-c", "ip link set lo up && : < /dev/net/tun"])
            .is_ok_and(|output| output.status.success());
        if ours_testkit::skip_unless("userns-tun", able) {
            let binary = std::env::current_exe().unwrap();
            let script = "ip link set lo up && exec \"$0\" --exact \"$1\" --nocapture";
            let output = unshare(&["sh", "-c", script, binary.to_str().unwrap(), name]).unwrap();
            assert!(
                output.status.success(),
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        false
    }

    #[test]
    fn peers_are_counted_across_changes_and_a_refused_one_leaves_the_file() {
        if !in_a_namespace(
            "users::clients::peers_are_counted_across_changes_and_a_refused_one_leaves_the_file",
        ) {
            return;
        }
        const KEY: &str = "YFsKGxxS1VBXFikmJUj5Mfq8BALT2DfVqqvlaB9yp34=";
        let directory = directory("peers");
        let (port, file) = (ours_testkit::free_port(), directory.join("wg0.conf"));
        let interface = format!(
            "# mine\n[Interface]\nPrivateKey = {KEY}\nListenPort = {port}\nAddress = 10.8.0.1/24\n"
        );
        std::fs::write(&file, &interface).unwrap();
        let path = directory.join("config.yaml");
        std::fs::write(&path, format!("endpoints:\n  wg:\n    wireguard:\n      config_file: {}\n      mode: userspace\n      listen: all\n      public_endpoint: 127.0.0.1\noutbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n", file.display())).unwrap();
        let server = dashboard(&path);

        let added = post(
            &server,
            "clients/add",
            "{\"tag\": \"wg\", \"name\": \"phone\"}",
        );
        let public = field(&added, "", "public_key");
        let conf = field(&added, "", "wg").replace("\\n", "\n");
        let of = |key: &str| {
            conf.lines()
                .find_map(|line| line.strip_prefix(&format!("{key} = ")))
                .unwrap_or_else(|| panic!("no {key} in {conf}"))
                .to_string()
        };
        let client = directory.join("client.yaml");
        let socks = ours_testkit::free_port();
        std::fs::write(&client, format!("inbounds:\n  in:\n    socks:\n      listen: 127.0.0.1:{socks}\nendpoints:\n  tunnel:\n    wireguard:\n      mode: userspace\n      private_key: {}\n      address: [10.8.0.2/32]\n      peers:\n        - address: 127.0.0.1\n          port: {port}\n          public_key: {}\n          pre_shared_key: {}\n          allowed_ips: [10.9.0.0/24]\n          persistent_keepalive_interval: 1\nroute:\n  final:\n    outbound: tunnel\n", of("PrivateKey"), of("PublicKey"), of("PresharedKey"))).unwrap();
        let running = Running::start(&client);
        let phone = |key: &str| {
            let listed = api(&server, "GET", "clients", "").1;
            field(&listed, "\"phone\"", key)
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        while phone("online") != "true" || phone("up") == "0" {
            assert!(
                Instant::now() < deadline,
                "no handshake: {}",
                running.log.lock().unwrap().join("\n")
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        let mut through = TcpStream::connect(("127.0.0.1", socks)).unwrap();
        through
            .write_all(&[5, 1, 0, 5, 1, 0, 1, 10, 9, 0, 1, 0, 80])
            .unwrap();
        while !api(&server, "GET", "connections", "")
            .1
            .contains("10.9.0.1:80")
        {
            assert!(Instant::now() < deadline, "nothing came through the tunnel");
            std::thread::sleep(Duration::from_millis(100));
        }
        let connections = api(&server, "GET", "connections", "").1;
        let whose = field(&connections, "\"inbound\": \"wg\"", "user");
        assert_eq!(whose, "phone", "{connections}");
        drop(through);

        // Another client is added: the tunnel goes on, sooner than a device that heard nothing
        // for fifteen seconds starts it again.
        post(
            &server,
            "clients/add",
            "{\"tag\": \"wg\", \"name\": \"desktop\"}",
        );
        let (changed, open) = (Instant::now(), api(&server, "GET", "connections", "").1);
        assert!(!open.contains("10.9.0.2:80"), "{open}");
        let mut through = TcpStream::connect(("127.0.0.1", socks)).unwrap();
        through
            .write_all(&[5, 1, 0, 5, 1, 0, 1, 10, 9, 0, 2, 0, 80])
            .unwrap();
        while !api(&server, "GET", "connections", "")
            .1
            .contains("10.9.0.2:80")
        {
            assert!(
                changed.elapsed() < Duration::from_secs(5),
                "adding a client cut the tunnel of another"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(through);

        // Its keepalives are counted by the device alone until the endpoint is built anew.
        let polled: u64 = phone("up").parse().unwrap();
        std::thread::sleep(Duration::from_millis(2500));
        drop(running);
        std::fs::write(
            &file,
            std::fs::read_to_string(&file)
                .unwrap()
                .replace("[Interface]\n", "[Interface]\nMTU = 1380\n"),
        )
        .unwrap();
        let status = Command::new("kill")
            .args(["-HUP", &server.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        server.wait("reloaded", 1);
        assert!(phone("up").parse::<u64>().unwrap() > polled);
        let status = api(&server, "GET", "status", "").1;
        assert_eq!(field(&status, &public, "name"), "phone", "{status}");
        assert_eq!(field(&status, &public, "client"), "true", "{status}");

        let (up, seen) = (phone("up"), phone("seen_ms"));
        post(
            &server,
            "clients/add",
            "{\"tag\": \"wg\", \"name\": \"laptop\"}",
        );
        assert_eq!(phone("up"), up, "what the endpoint before counted is kept");
        assert_eq!(phone("seen_ms"), seen);

        let turn = |enabled: bool| {
            let body =
                format!("{{\"tag\": \"wg\", \"client\": \"phone\", \"enabled\": {enabled}}}");
            post(&server, "clients/enable", &body);
        };
        turn(false);
        let running = Running::start(&client);
        running.wait("ours started", 1);
        // Long enough for a second handshake.
        std::thread::sleep(Duration::from_secs(7));
        assert_eq!(phone("up"), up, "a disabled peer is let in");
        turn(true);
        let deadline = Instant::now() + Duration::from_secs(20);
        while phone("online") != "true" {
            assert!(Instant::now() < deadline, "enabled again, it stays out");
            std::thread::sleep(Duration::from_millis(100));
        }
        drop(running);
        let up = phone("up");
        post(
            &server,
            "clients/rekey",
            "{\"tag\": \"wg\", \"client\": \"phone\"}",
        );
        assert_eq!(phone("up"), up, "the name keeps it, whatever its key");
        assert_eq!(phone("online"), "false");

        let laptop = || api(&server, "GET", "clients", "").1.contains("\"laptop\"");
        post(
            &server,
            "clients/remove",
            "{\"tag\": \"wg\", \"client\": \"laptop\"}",
        );
        assert!(!laptop());
        let status = api(&server, "GET", "status", "").1;
        let body = format!("{{\"revision\": \"{}\"}}", field(&status, "", "revision"));
        post(&server, "rollback", &body);
        assert!(
            laptop(),
            "a rollback undoes a change made in the config_file"
        );

        // Written by hand since: the endpoint's own key as a peer's, which reads and does not build.
        let written = std::fs::read_to_string(&file).unwrap()
            + &format!(
                "\n[Peer]\nPublicKey = {}\nAllowedIPs = 10.8.0.9/32",
                of("PublicKey")
            );
        std::fs::write(&file, &written).unwrap();
        for (action, more) in [
            ("add", "\"name\": \"tablet\""),
            ("remove", "\"client\": \"phone\""),
            ("enable", "\"client\": \"phone\", \"enabled\": false"),
        ] {
            let body = format!("{{\"tag\": \"wg\", {more}}}");
            let (ok, answer) = api(&server, "POST", &format!("clients/{action}"), &body);
            assert!(
                !ok && answer.contains("own public key"),
                "{action}: {answer}"
            );
            assert_eq!(
                std::fs::read_to_string(&file).unwrap(),
                written,
                "{action}: a change that does not run is not left in the file"
            );
        }
        let _ = std::fs::remove_dir_all(&directory);
    }
}
