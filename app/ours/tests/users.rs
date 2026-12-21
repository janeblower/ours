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
