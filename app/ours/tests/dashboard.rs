//! The dashboard's configuration actions against the real binary: revisions of one run are not
//! taken by another, a saved file is not loaded again under `--watch`, and `saved` follows the
//! file.
#![cfg(all(feature = "direct-outbound", feature = "dashboard"))]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(10);
const CONFIG: &str = "outbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n";
const CHANGED: &str = "outbounds:\n  direct:\n    direct:\n  other:\n    direct:\nroute:\n  final:\n    outbound: other\n";

pub(crate) struct Running {
    pub(crate) child: Child,
    token: String,
    api: SocketAddr,
    pub(crate) log: Arc<Mutex<Vec<String>>>,
}

impl Running {
    pub(crate) fn start(config: &Path, watch: bool) -> Running {
        Running::start_with(config, watch, &[])
    }

    fn start_with(config: &Path, watch: bool, environment: &[(&str, &str)]) -> Running {
        let api: SocketAddr = format!("127.0.0.1:{}", ours_testkit::free_port())
            .parse()
            .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_ours"));
        command.args(["run", "-c"]).arg(config);
        if watch {
            command.arg("--watch");
        }
        command.envs(environment.iter().copied());
        let mut child = command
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

    /// The status line and the body of the answer.
    pub(crate) fn request(&self, method: &str, path: &str, body: &str) -> (String, String) {
        let mut stream = TcpStream::connect(self.api).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        write!(
            stream,
            "{method} /api/v1/{path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.api,
            self.token,
            body.len()
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap_or((&response, ""));
        (
            head.lines().next().unwrap_or_default().to_string(),
            body.to_string(),
        )
    }

    fn post(&self, path: &str, body: &str) -> String {
        let (status, answer) = self.request("POST", path, body);
        assert!(
            status.contains(" 200 "),
            "POST {path}: {status} {answer}\n{}",
            self.log.lock().unwrap().join("\n")
        );
        answer
    }

    fn status(&self) -> String {
        self.request("GET", "status", "").1
    }

    fn revision(&self) -> String {
        field(&self.status(), "revision")
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The string or literal after `"name":` in a JSON answer.
fn field(json: &str, name: &str) -> String {
    let key = format!("\"{name}\":");
    let start = json
        .find(&key)
        .unwrap_or_else(|| panic!("no {name} in {json}"))
        + key.len();
    let rest = json[start..].trim_start();
    match rest.strip_prefix('"') {
        Some(quoted) => quoted[..quoted.find('"').unwrap()].to_string(),
        None => rest[..rest.find([',', '}']).unwrap()].to_string(),
    }
}

fn quote(text: &str) -> String {
    format!(
        "\"{}\"",
        text.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    )
}

pub(crate) fn apply(running: &Running, source: &str) {
    let body = format!(
        "{{\"revision\":{},\"source\":{}}}",
        quote(&running.revision()),
        quote(source)
    );
    running.post("apply", &body);
}

pub(crate) fn directory(name: &str) -> PathBuf {
    let directory =
        std::env::temp_dir().join(format!("ours-dashboard-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

#[test]
fn a_revision_of_one_run_is_stale_in_the_next() {
    let directory = directory("restart");
    let config = directory.join("config.yaml");
    std::fs::write(&config, CONFIG).unwrap();
    let first = Running::start(&config, false);
    let old = first.revision();
    drop(first);
    let second = Running::start(&config, false);
    let new = second.revision();
    assert_ne!(old, new, "both runs start at the same revision");
    let body = format!(
        "{{\"revision\":{},\"source\":{}}}",
        quote(&old),
        quote(CHANGED)
    );
    let (status, answer) = second.request("POST", "apply", &body);
    assert!(
        status.contains(" 409 "),
        "apply with the last run's revision {old} (now {new}): {status} {answer}"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn saved_follows_what_the_file_holds() {
    let directory = directory("saved");
    let config = directory.join("config.yaml");
    std::fs::write(&config, CONFIG).unwrap();
    let running = Running::start(&config, false);
    assert_eq!(field(&running.status(), "saved"), "true");
    apply(&running, CHANGED);
    assert_eq!(field(&running.status(), "saved"), "false", "after apply");
    let body = format!("{{\"revision\":{}}}", quote(&running.revision()));
    running.post("rollback", &body);
    assert_eq!(
        field(&running.status(), "saved"),
        "true",
        "after a rollback to the text in the file"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
#[cfg(feature = "trojan-outbound")]
fn a_refused_reload_keeps_the_line_out_of_the_log() {
    let directory = directory("secret");
    let config = directory.join("config.yaml");
    std::fs::write(&config, CONFIG).unwrap();
    let running = Running::start(&config, false);
    // One is refused when it is built, the other when it is read.
    for (times, wrong) in ["certificate_path: /nonexistent.pem", "nonsense: 1"]
        .iter()
        .enumerate()
    {
        let outbound = format!(
            "  o: {{trojan: {{server: 192.0.2.1:443, password: not-to-be-told, tls: {{sni: a.example, {wrong}}}}}}}\n"
        );
        std::fs::write(
            &config,
            CONFIG.replace("outbounds:\n", &format!("outbounds:\n{outbound}")),
        )
        .unwrap();
        let sent = Command::new("kill")
            .args(["-HUP", &running.child.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
        let deadline = std::time::Instant::now() + TIMEOUT;
        let told = || {
            let log = running.log.lock().unwrap();
            log.iter().filter(|line| line.contains("reload: ")).count()
        };
        while told() <= times {
            assert!(std::time::Instant::now() < deadline, "{wrong}: not refused");
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(field(&running.status(), "line"), "2", "{wrong}");
        let events = running.request("GET", "events", "").1;
        let log = running.log.lock().unwrap().join("\n");
        assert!(
            !log.contains("not-to-be-told") && !events.contains("not-to-be-told"),
            "{log}"
        );
    }
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn a_save_under_watch_does_not_reload() {
    let directory = directory("watch");
    let config = directory.join("config.yaml");
    std::fs::write(&config, CONFIG).unwrap();
    let running = Running::start(&config, true);
    apply(&running, CHANGED);
    let applied = running.revision();
    let body = format!("{{\"revision\":{}}}", quote(&applied));
    running.post("save", &body);
    assert_eq!(std::fs::read_to_string(&config).unwrap(), CHANGED);
    // The watcher reports a change within a few milliseconds; a reload would follow it.
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(
        running.revision(),
        applied,
        "the saved file was loaded again: {}",
        running.log.lock().unwrap().join("\n")
    );
    running.post("rollback", &body);
    let (_, config_now) = running.request("GET", "config", "");
    assert_eq!(
        field(&config_now, "source"),
        CONFIG.replace('\n', "\\n"),
        "rollback after save"
    );
    // A change made outside still reloads.
    let before = running.revision();
    std::fs::write(
        &config,
        CONFIG.replace("direct:\nroute", "direct:\n  third:\n    direct:\nroute"),
    )
    .unwrap();
    let deadline = std::time::Instant::now() + TIMEOUT;
    while running.revision() == before {
        assert!(
            std::time::Instant::now() < deadline,
            "an edit of the file was not loaded"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn the_dashboard_applies_through_the_reload_of_a_signal() {
    let directory = directory("layout");
    let config = directory.join("config.yaml");
    std::fs::write(&config, CONFIG).unwrap();
    let running = Running::start(&config, false);
    let before = running.revision();
    let body = format!(
        "{{\"revision\":{},\"source\":{}}}",
        quote(&before),
        quote(&format!("{CHANGED}runtime:\n  cpus: [100000]\n"))
    );
    let (status, answer) = running.request("POST", "apply", &body);
    assert!(
        status.contains(" 400 ") && answer.contains("runtime.cpus"),
        "a layout no CPU of the host runs: {status} {answer}"
    );
    assert_eq!(running.revision(), before, "applied anyway");
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn the_dashboard_takes_only_the_variables_the_running_configuration_uses() {
    let directory = directory("environment");
    let config = directory.join("config.yaml");
    let source = CONFIG.replace("outbound: direct", "outbound: ${OURS_TEST_FINAL}");
    std::fs::write(&config, &source).unwrap();
    let running = Running::start_with(
        &config,
        false,
        &[
            ("OURS_TEST_FINAL", "direct"),
            ("OURS_TEST_SECRET", "s3cr3t-of-another"),
        ],
    );
    apply(&running, &source);
    for route in ["preview", "apply"] {
        let body = format!(
            "{{\"revision\":{},\"source\":{}}}",
            quote(&running.revision()),
            quote(&source.replace("${OURS_TEST_FINAL}", "${OURS_TEST_SECRET}"))
        );
        let (status, answer) = running.request("POST", route, &body);
        assert!(
            status.contains(" 400 ")
                && answer.contains("OURS_TEST_SECRET")
                && !answer.contains("s3cr3t"),
            "{route} with a variable the file does not use: {status} {answer}"
        );
    }
    let _ = std::fs::remove_dir_all(&directory);
}
