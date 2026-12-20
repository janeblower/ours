//! A panic in a connection closes only it; anywhere else it stops the process through its
//! usual exit. Both are logged where the log goes, with the build. The panics are asked for by
//! `OURS_TEST_PANIC`, which only debug builds read.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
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

fn directory(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ours-panic-{case}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn start(dir: &Path, panic: &str, boom: u16, fine: u16) -> Running {
    let log = dir.join("ours.log");
    let _ = std::fs::remove_file(&log);
    let path = dir.join("config.yaml");
    std::fs::write(
        &path,
        format!(
            "log:\n  output: {}\ninbounds:\n  boom:\n    socks:\n      listen: 127.0.0.1:{boom}\n  fine:\n    socks:\n      listen: 127.0.0.1:{fine}\noutbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n",
            log.display()
        ),
    )
    .unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_ours"))
        .args(["run", "-c"])
        .arg(&path)
        .env("OURS_TEST_PANIC", panic)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for(&log, "ours started");
    Running(child)
}

/// The log once it holds `text`.
fn wait_for(log: &Path, text: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let written = std::fs::read_to_string(log).unwrap_or_default();
        if written.contains(text) {
            return written;
        }
        assert!(
            Instant::now() < deadline,
            "the log has no `{text}`:\n{written}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Echoes through the SOCKS inbound on `port`, or says how it failed.
fn through(port: u16, target: u16) -> Result<(), String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).map_err(|error| error.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut request = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1];
    request.extend(target.to_be_bytes());
    request.extend(b"ping");
    stream
        .write_all(&request)
        .map_err(|error| error.to_string())?;
    let mut answer = [0; 2 + 10 + 4];
    stream
        .read_exact(&mut answer)
        .map_err(|error| error.to_string())?;
    match &answer[12..] {
        b"ping" => Ok(()),
        other => Err(format!("echoed {other:?}")),
    }
}

#[test]
fn a_panic_in_a_connection_closes_only_it() {
    let target = echo();
    let (boom, fine) = (ours_testkit::free_port(), ours_testkit::free_port());
    let dir = directory("connection");
    let mut running = start(&dir, "inbound/socks[boom]", boom, fine);

    assert!(
        through(boom, target).is_err(),
        "the connection that panicked was served"
    );
    let log = wait_for(&dir.join("ours.log"), "the connection is closed");
    let line = log
        .lines()
        .find(|line| line.contains("panic in thread"))
        .unwrap_or_default();
    for expected in [
        "OURS_TEST_PANIC",
        "crates/runtime/src/listen.rs",
        &format!("ours {} (", env!("CARGO_PKG_VERSION")),
        "please report it",
    ] {
        assert!(
            line.contains(expected),
            "the panic's line has no `{expected}`: {line}"
        );
    }
    // The inbound still accepts, and the other one serves.
    assert!(
        through(boom, target).is_err(),
        "the second connection that panicked was served"
    );
    through(fine, target).expect("the other inbound after a panic");
    assert!(running.0.try_wait().unwrap().is_none(), "the process ended");
}

#[test]
fn a_panic_elsewhere_stops_the_process() {
    let dir = directory("core");
    let (boom, fine) = (ours_testkit::free_port(), ours_testkit::free_port());
    let mut running = start(&dir, "core", boom, fine);
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = running.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "the process goes on after a panic outside a connection"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(1), "exit status after a panic");
    let log = std::fs::read_to_string(dir.join("ours.log")).unwrap();
    assert!(
        log.contains("ours stops") && log.contains("backtrace:"),
        "the panic is not in the log:\n{log}"
    );
}

#[test]
fn a_reader_that_leaves_early_is_no_panic() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = Command::new(env!("CARGO_BIN_EXE_ours"))
        .arg("version")
        .stdout(writer)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stderr.is_empty(),
        "{:?}: {stderr}",
        out.status
    );
}
