//! What a running instance does about its own memory.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn a_running_instance_takes_no_transparent_huge_pages() {
    let dir = std::env::temp_dir().join(format!("ours-memory-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.yaml");
    let port = ours_testkit::free_port();
    std::fs::write(&path, format!("inbounds:\n  in:\n    mixed:\n      listen: 127.0.0.1:{port}\noutbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ours"))
        .args(["run", "-c"])
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !lines
        .next()
        .expect("the process ended")
        .unwrap()
        .contains("tcp server started")
    {
        assert!(Instant::now() < deadline, "the inbound did not start");
    }
    let status = std::fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    let line = status
        .lines()
        .find(|line| line.starts_with("THP_enabled:"))
        .expect("THP_enabled in /proc/<pid>/status");
    assert_eq!(line.split_whitespace().nth(1), Some("0"), "{line}");
}
