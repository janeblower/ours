//! What a running instance does about its descriptor limit.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn limits(line: &str) -> (String, String) {
    let mut fields = line.trim_start_matches("Max open files").split_whitespace();
    (
        fields.next().unwrap().to_string(),
        fields.next().unwrap().to_string(),
    )
}

#[test]
fn a_running_instance_raises_its_soft_descriptor_limit_to_the_hard_one() {
    let dir = std::env::temp_dir().join(format!("ours-descriptors-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.yaml");
    let port = ours_testkit::free_port();
    std::fs::write(&path, format!("inbounds:\n  in:\n    mixed:\n      listen: 127.0.0.1:{port}\noutbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n")).unwrap();
    // A shell's usual soft limit, under whatever hard limit the test runs with.
    let mut child = Command::new("sh")
        .args(["-c", "ulimit -Sn 256 && exec \"$0\" run -c \"$1\""])
        .arg(env!("CARGO_BIN_EXE_ours"))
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
    let proc_limits = std::fs::read_to_string(format!("/proc/{}/limits", child.id())).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    let line = proc_limits
        .lines()
        .find(|line| line.starts_with("Max open files"))
        .expect("Max open files in /proc/<pid>/limits");
    let (soft, hard) = limits(line);
    assert_eq!(soft, hard, "{line}");
}
