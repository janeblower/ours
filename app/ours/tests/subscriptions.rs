//! A subscription served over HTTP to the real binary: its servers become outbounds of a group,
//! a change to it reloads the configuration and keeps the connections of servers that stayed,
//! and a restart without the server starts from the cache file.
#![cfg(all(
    feature = "direct-outbound",
    feature = "mixed",
    feature = "http-outbound",
    feature = "group",
    feature = "api",
    feature = "sub-links",
    feature = "cache"
))]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(10);

/// A server on a loopback port that answers each connection on a thread of its own until it
/// is dropped.
struct Server {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    accepted: Arc<AtomicUsize>,
    accepting: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    fn start(handle: impl Fn(TcpStream) + Send + Sync + 'static) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let accepted = Arc::new(AtomicUsize::new(0));
        let handle = Arc::new(handle);
        let (stopping, counting) = (Arc::clone(&stop), Arc::clone(&accepted));
        let accepting = std::thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        counting.fetch_add(1, Ordering::Relaxed);
                        let handle = Arc::clone(&handle);
                        std::thread::spawn(move || handle(stream));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Server {
            address,
            stop,
            accepted,
            accepting: Some(accepting),
        }
    }
}

impl Drop for Server {
    /// Nobody listens on the port once this returns.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(accepting) = self.accepting.take() {
            let _ = accepting.join();
        }
    }
}

fn echo() -> Server {
    Server::start(|mut stream| {
        let mut buffer = [0; 1024];
        while let Ok(count @ 1..) = stream.read(&mut buffer) {
            if stream.write_all(&buffer[..count]).is_err() {
                return;
            }
        }
    })
}

fn head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") && stream.read_exact(&mut byte).is_ok() {
        head.push(byte[0]);
    }
    String::from_utf8_lossy(&head).into_owned()
}

/// An HTTP proxy that only speaks CONNECT: a server of the subscription.
fn connect_proxy() -> Server {
    Server::start(|mut client| {
        let head = head(&mut client);
        let Some(target) = head
            .strip_prefix("CONNECT ")
            .and_then(|rest| rest.split_whitespace().next())
        else {
            return;
        };
        let Ok(mut upstream) = TcpStream::connect(target) else {
            return;
        };
        client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .unwrap();
        let (mut client_read, mut upstream_write) =
            (client.try_clone().unwrap(), upstream.try_clone().unwrap());
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut client_read, &mut upstream_write);
        });
        let _ = std::io::copy(&mut upstream, &mut client);
    })
}

/// The subscription's panel: the content and an ETag of it, and traffic in a header.
fn panel(content: Arc<Mutex<String>>) -> Server {
    Server::start(move |mut stream| {
        let head = head(&mut stream);
        let body = content.lock().unwrap().clone();
        let etag = format!("\"{}\"", body.len());
        let response = if head
            .to_ascii_lowercase()
            .contains(&format!("if-none-match: {etag}"))
        {
            "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n".to_string()
        } else {
            format!(
                "HTTP/1.1 200 OK\r\nETag: {etag}\r\nsubscription-userinfo: upload=1; download=2; total=1000; expire=2000000000\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let _ = stream.write_all(response.as_bytes());
    })
}

struct Running {
    child: Child,
    token: String,
    api: SocketAddr,
    log: Arc<Mutex<Vec<String>>>,
}

impl Running {
    fn start(config: &PathBuf, api: SocketAddr) -> Running {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ours"))
            .args(["run", "-c"])
            .arg(config)
            .args(["--dashboard", &api.to_string()])
            // Under systemd (a CI runner is a service) ours keeps the token out of the journal.
            .env_remove("JOURNAL_STREAM")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let (sender, receiver) = std::sync::mpsc::channel();
        let lines = BufReader::new(child.stderr.take().unwrap());
        let kept = Arc::clone(&log);
        std::thread::spawn(move || {
            for line in lines.lines().map_while(Result::ok) {
                if let Some((_, token)) = line.split_once("#token=") {
                    let _ = sender.send(token.trim().to_string());
                }
                kept.lock().unwrap().push(line);
            }
        });
        let token = receiver
            .recv_timeout(TIMEOUT)
            .unwrap_or_else(|_| panic!("no dashboard token: {:?}", log.lock().unwrap()));
        Running {
            child,
            token,
            api,
            log,
        }
    }

    fn request(&self, method: &str, path: &str, body: &str) -> String {
        let mut stream = TcpStream::connect(self.api).unwrap();
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.api,
            self.token,
            body.len()
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
            .split_once("\r\n\r\n")
            .map_or(response.clone(), |(_, body)| body.to_string())
    }

    /// Waits until the subscriptions the Admin API lists satisfy `done`.
    fn wait(&self, what: &str, done: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let listed = self.request("GET", "/api/v1/subscriptions", "");
            if done(&listed) {
                return listed;
            }
            assert!(
                Instant::now() < deadline,
                "{what}: {listed}\n{}",
                self.log.lock().unwrap().join("\n")
            );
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

/// A connection through the mixed inbound to `target`, checked to carry data both ways.
fn tunnel(inbound: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(inbound).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    write!(
        stream,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
    )
    .unwrap();
    let response = head(&mut stream);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_alive(&mut stream);
    stream
}

fn assert_alive(stream: &mut TcpStream) {
    stream.write_all(b"ping").unwrap();
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"ping");
}

#[test]
fn subscription_servers_follow_the_panel_and_survive_a_restart_from_the_cache() {
    let target = echo();
    let (first, second) = (connect_proxy(), connect_proxy());
    let content = Arc::new(Mutex::new(format!("http://{}#A\n", first.address)));
    let mut panel = Some(panel(Arc::clone(&content)));
    let directory = std::env::temp_dir().join(format!("ours-subscriptions-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let inbound: SocketAddr = format!("127.0.0.1:{}", ours_testkit::free_port())
        .parse()
        .unwrap();
    let config = directory.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "inbounds:
  in:
    mixed:
      listen: {inbound}
outbounds:
  direct:
    direct:
subscriptions:
  panel:
    remote: http://{}/sub
groups:
  main:
    members:
      match: \"panel/*\"
route:
  final:
    group: main
cache:
  path: {}
",
            panel.as_ref().unwrap().address,
            directory.join("cache").display()
        ),
    )
    .unwrap();

    let api: SocketAddr = format!("127.0.0.1:{}", ours_testkit::free_port())
        .parse()
        .unwrap();
    let running = Running::start(&config, api);
    let listed = running.wait("the first download", |listed| {
        listed.contains("\"panel/A\"")
    });
    assert!(listed.contains("\"total\": 1000"), "{listed}");
    let mut kept = tunnel(inbound, target.address);
    assert_eq!(first.accepted.load(Ordering::Relaxed), 1);

    // A server joins; the one in use stays as it was, and so does its connection.
    content
        .lock()
        .unwrap()
        .push_str(&format!("http://{}#B\n", second.address));
    running.request("POST", "/api/v1/subscriptions/update", "{}");
    let listed = running.wait("the second server", |listed| listed.contains("\"panel/B\""));
    assert!(
        listed.contains("\"added\": 1") && listed.contains("\"removed\": 0"),
        "{listed}"
    );
    assert_alive(&mut kept);
    assert_eq!(first.accepted.load(Ordering::Relaxed), 1);

    // A download that is asked for again while it runs is not started twice.
    let fetched = &panel.as_ref().unwrap().accepted;
    let before = fetched.load(Ordering::Relaxed);
    let slow = content.lock().unwrap();
    for _ in 0..3 {
        running.request("POST", "/api/v1/subscriptions/update", "{}");
        let listed = running.request("GET", "/api/v1/subscriptions", "");
        assert!(listed.contains("\"updating\": true"), "{listed}");
    }
    drop(slow);
    running.wait("the end of the download", |listed| {
        listed.contains("\"updating\": false") && listed.contains("\"added\": 0")
    });
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(fetched.load(Ordering::Relaxed), before + 1);

    // Unchanged content is not taken in again.
    let before = fetched.load(Ordering::Relaxed);
    running.request(
        "POST",
        "/api/v1/subscriptions/update",
        r#"{"name":"panel"}"#,
    );
    let deadline = Instant::now() + TIMEOUT;
    while fetched.load(Ordering::Relaxed) == before {
        assert!(Instant::now() < deadline, "the update did not download");
        std::thread::sleep(Duration::from_millis(10));
    }
    // Long enough for a reload that should not come to close the connection.
    std::thread::sleep(Duration::from_millis(200));
    assert_alive(&mut kept);
    drop(kept);
    drop(running);

    // Without the panel, the servers come from the cache file.
    panel.take();
    let running = Running::start(&config, api);
    let listed = running.wait("the servers from the cache", |listed| {
        listed.contains("\"panel/B\"") && listed.contains("\"error\"")
    });
    assert!(listed.contains("\"panel/A\""), "{listed}");
    assert!(listed.contains("\"updated\""), "{listed}");
    let mut fresh = tunnel(inbound, target.address);
    assert_alive(&mut fresh);

    // The commands beside it read its cache and leave it as it was.
    let files = || {
        let mut files = Vec::new();
        let mut next = vec![directory.join("cache")];
        while let Some(path) = next.pop() {
            match std::fs::read_dir(&path) {
                Ok(entries) => next.extend(entries.map(|entry| entry.unwrap().path())),
                Err(_) => files.push((path.clone(), std::fs::read(&path).unwrap())),
            }
        }
        files.sort();
        files
    };
    let before = files();
    let fetch = ["tools", "fetch", &format!("http://{api}/api/v1/status")];
    for (command, expected) in [
        (&["explain", "--dns", "example.com"][..], "no rule decided"),
        (
            &["explain", "--inbound", "in", "--destination", "a.example:1"],
            "=> outbound main",
        ),
        (&fetch, "401 Unauthorized"),
        (&["check", "--fetch"], "1 of 1 subscriptions failed"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_ours"))
            .args(command)
            .arg("-c")
            .arg(&config)
            .output()
            .unwrap();
        let said =
            String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
        assert!(said.contains(expected), "{command:?}: {said}");
    }
    assert!(files() == before, "a command wrote to the cache");
    drop(running);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn a_file_subscription_is_read_again_when_it_changes() {
    let directory =
        std::env::temp_dir().join(format!("ours-subscriptions-file-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let servers = directory.join("servers.txt");
    std::fs::write(&servers, "http://127.0.0.1:1#one\n").unwrap();
    let config = directory.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "outbounds:
  direct:
    direct:
subscriptions:
  local:
    file: {}
groups:
  main:
    members:
      - direct
      - match: \"local/*\"
route:
  final:
    group: main
",
            servers.display()
        ),
    )
    .unwrap();
    let running = Running::start(
        &config,
        format!("127.0.0.1:{}", ours_testkit::free_port())
            .parse()
            .unwrap(),
    );
    running.wait("the file", |listed| listed.contains("\"local/one\""));
    std::fs::write(&servers, "http://127.0.0.1:1#one\nhttp://127.0.0.1:2#two\n").unwrap();
    running.wait("the changed file", |listed| {
        listed.contains("\"local/two\"")
    });
    drop(running);
    let _ = std::fs::remove_dir_all(&directory);
}

/// A server that does not build is left out with its reason; the servers that came with it are
/// taken, and the next start reads them from the cache file.
#[cfg(feature = "tuic-outbound")]
#[test]
fn a_server_that_would_not_load_is_left_out() {
    let target = echo();
    let first = connect_proxy();
    let content = Arc::new(Mutex::new(format!("http://{}#A\n", first.address)));
    let mut panel = Some(panel(Arc::clone(&content)));
    let directory =
        std::env::temp_dir().join(format!("ours-subscriptions-bad-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let inbound: SocketAddr = format!("127.0.0.1:{}", ours_testkit::free_port())
        .parse()
        .unwrap();
    let config = directory.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "inbounds:
  in:
    mixed:
      listen: {inbound}
outbounds:
  direct:
    direct:
subscriptions:
  panel:
    remote: http://{}/sub
groups:
  main:
    members:
      match: \"panel/*\"
route:
  final:
    group: main
cache:
  path: {}
",
            panel.as_ref().unwrap().address,
            directory.join("cache").display()
        ),
    )
    .unwrap();
    let api: SocketAddr = format!("127.0.0.1:{}", ours_testkit::free_port())
        .parse()
        .unwrap();
    let running = Running::start(&config, api);
    running.wait("the first download", |listed| {
        listed.contains("\"panel/A\"")
    });

    content.lock().unwrap().push_str(&format!(
        "tuic://b831a48b30811:p@t.example:443#T\nhttp://{}#B\n",
        first.address
    ));
    running.request("POST", "/api/v1/subscriptions/update", "{}");
    let listed = running.wait("the update without the bad server", |listed| {
        listed.contains("\"panel/B\"")
    });
    assert!(
        listed.contains("\"panel/A\"")
            && listed.contains("invalid uuid")
            && !listed.contains("\"error\""),
        "{listed}"
    );
    assert_alive(&mut tunnel(inbound, target.address));
    drop(running);

    panel.take();
    let running = Running::start(&config, api);
    running.wait("the servers from the cache", |listed| {
        listed.contains("\"panel/A\"") && listed.contains("\"panel/B\"")
    });
    assert_alive(&mut tunnel(inbound, target.address));
    drop(running);
    let _ = std::fs::remove_dir_all(&directory);
}
