//! A reload that rebuilds an inbound without moving its address hands the listening socket to the
//! successor, and the successor keeps it for the reload after: two reloads in a row keep every
//! inbound served.

use std::io::{BufRead, BufReader};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(20);

/// Every inbound that listens on TCP and runs without privileges, with `tcp.keep_alive` as the one
/// option a reload changes: it is not about the socket, so the inbound is rebuilt on the socket of
/// the one it replaces.
fn config(ports: &[u16], keep_alive: &str) -> String {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../modules/system/tls/tests/data");
    let tls = format!(
        "      tls:\n        certificate_path: {}\n        key_path: {}\n",
        data.join("server.pem").display(),
        data.join("server.key").display()
    );
    let listen = |index: usize| format!("      listen: 127.0.0.1:{}\n", ports[index]);
    let listener =
        format!("    listener:\n      tcp:\n        keep_alive:\n          idle: {keep_alive}\n");
    let users = "      users:\n        - name: alice\n          password: secret\n";
    [
        format!("  socks-in:\n    socks:\n{}", listen(0)),
        format!("  http-in:\n    http:\n{}", listen(1)),
        format!("  mixed-in:\n    mixed:\n{}", listen(2)),
        format!(
            "  ss-in:\n    shadowsocks:\n{}      method: 2022-blake3-aes-128-gcm\n      password: dPbOJ32Gm1iOmcGttUzeBQ==\n",
            listen(3)
        ),
        format!(
            "  vless-in:\n    vless:\n{}      users:\n        - name: alice\n          uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n",
            listen(4)
        ),
        format!("  direct-in:\n    direct:\n{}      override: 127.0.0.1:9\n", listen(5)),
        format!("  trojan-in:\n    trojan:\n{}{users}{tls}", listen(6)),
        format!("  anytls-in:\n    anytls:\n{}{users}{tls}", listen(7)),
    ]
    .into_iter()
    .fold("inbounds:\n".to_string(), |config, inbound| config + &inbound + &listener)
        + "outbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n"
}

struct Running {
    child: Child,
    log: Arc<Mutex<Vec<String>>>,
}

impl Running {
    fn start(path: &Path) -> Running {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ours"))
            .args(["run", "-c"])
            .arg(path)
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

    /// Waits for `what` to have been logged `times` times; a failed reload ends the wait.
    fn wait(&self, what: &str, times: usize) {
        let deadline = Instant::now() + TIMEOUT;
        while self.count(what) < times {
            let log = self.log.lock().unwrap().join("\n");
            assert!(!log.contains("reload: "), "a reload failed:\n{log}");
            assert!(Instant::now() < deadline, "no `{what}` ×{times}:\n{log}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn reload(&self) {
        let status = Command::new("kill")
            .args(["-HUP", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn served(ports: &[u16], log: &Running) {
    for port in ports {
        assert!(
            TcpStream::connect(("127.0.0.1", *port)).is_ok(),
            "port {port} is not served:\n{}",
            log.log.lock().unwrap().join("\n")
        );
    }
}

#[test]
fn inbounds_keep_their_sockets_across_two_reloads() {
    let ports: Vec<u16> = (0..8).map(|_| ours_testkit::free_port()).collect();
    let dir = tempdir();
    let path = dir.join("config.yaml");
    std::fs::write(&path, config(&ports, "30s")).unwrap();
    let running = Running::start(&path);
    running.wait("tcp server started", 1);
    let deadline = Instant::now() + TIMEOUT;
    while Instant::now() < deadline
        && !ports
            .iter()
            .all(|port| TcpStream::connect(("127.0.0.1", *port)).is_ok())
    {
        std::thread::sleep(Duration::from_millis(50));
    }
    served(&ports, &running);

    for (round, keep_alive) in ["45s", "60s"].into_iter().enumerate() {
        std::fs::write(&path, config(&ports, keep_alive)).unwrap();
        running.reload();
        running.wait("reloaded", round + 1);
        served(&ports, &running);
    }
}

fn tempdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ours-handover-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
