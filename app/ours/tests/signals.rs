//! A stop signal ends ours while it starts or reloads, not after.

use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn sigterm_stops_a_start_that_waits_for_a_rule_set() {
    // Accepts the download and never answers it: the start waits for the first rule-set.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let dir = std::env::temp_dir().join(format!("ours-signals-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.yaml");
    std::fs::write(
        &path,
        format!(
            "outbounds:\n  direct:\n    direct:\nrule_sets:\n  slow:\n    remote:\n      url: http://127.0.0.1:{port}/slow.srs\nroute:\n  rules:\n    - match:\n        rule_set: slow\n      to:\n        outbound: direct\n  final:\n    outbound: direct\n"
        ),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ours"))
        .args(["run", "-c"])
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _download = crate::handshake::accept(&silent);
    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let sent = Instant::now();
    let exited = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if sent.elapsed() > Duration::from_secs(5) {
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(exited.is_some(), "still running 5s after SIGTERM");
}
