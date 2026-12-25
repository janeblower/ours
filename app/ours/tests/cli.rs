//! The commands beside `run`: help, `version`, `generate`, `rule-set`, `format` and `tools`, as
//! the binary answers them.

use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn ours(args: &[&str], dir: &Path, stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ours"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

fn ok(args: &[&str], dir: &Path) -> String {
    let output = ours(args, dir, b"");
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn failure(args: &[&str], dir: &Path) -> String {
    let output = ours(args, dir, b"");
    assert!(
        !output.status.success(),
        "{args:?} succeeded: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    String::from_utf8(output.stderr).unwrap()
}

/// An empty directory of its own for each test.
fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ours-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn repository(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

#[test]
fn a_dashboard_address_is_checked_before_anything_starts() {
    let dir = dir("dashboard");
    for address in ["9090", "localhost:9090", "0.0.0.0:9090"] {
        let error = failure(&["run", "--dashboard", address], &dir);
        assert!(
            error.contains(&format!("--dashboard: `{address}` is not a loopback address and port; for example --dashboard 127.0.0.1:9090")),
            "{error}"
        );
    }
}

#[test]
fn help_names_every_command_and_describes_each() {
    let dir = dir("help");
    let help = ok(&["--help"], &dir);
    for command in [
        "run", "check", "format", "generate", "rule-set", "tools", "version",
    ] {
        assert!(
            help.contains(&format!("  {command} ")),
            "{command} in\n{help}"
        );
    }
    assert_eq!(
        ok(&["help", "rule-set"], &dir),
        ok(&["rule-set", "--help"], &dir)
    );
    assert!(ok(&["tools", "-h"], &dir).contains("--outbound"));
    assert!(failure(&["help", "nothing"], &dir).contains("unknown command: nothing"));
    assert!(failure(&[], &dir).contains("usage: ours <command>"));
    assert_eq!(
        ok(&["version", "-n"], &dir).trim(),
        env!("CARGO_PKG_VERSION")
    );
    let version = ok(&["version"], &dir);
    assert!(version.contains("Features: "), "{version}");
    let line = |name: &str| {
        version
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap_or_else(|| panic!("no {name:?} in\n{version}"))
    };
    let commit = line("Commit: ");
    let hash = commit.strip_suffix("-dirty").unwrap_or(commit);
    assert!(
        hash == "unknown" || (hash.len() == 12 && hash.bytes().all(|b| b.is_ascii_hexdigit())),
        "commit {commit:?}"
    );
    let date = line("Build date: ");
    assert!(
        date.len() == 10 && date.as_bytes()[4] == b'-' && date.as_bytes()[7] == b'-',
        "build date {date:?}"
    );
    assert!(
        line("Target: ").starts_with(std::env::consts::ARCH),
        "{version}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The command and its flags are checked before any configuration is read, and the
/// configuration may be named the way most commands take a file.
#[test]
fn arguments_are_checked_before_the_configuration() {
    let dir = dir("arguments");
    std::fs::write(
        dir.join("ok.yaml"),
        "outbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n",
    )
    .unwrap();
    for (args, expected) in [
        (&["bogus"][..], "unknown command: bogus"),
        (
            &["check", "--watch", "-c", "ok.yaml"],
            "unknown flag: --watch\nCheck the configuration.",
        ),
        (
            &["check", "-c", "ok.yaml", "--destination", "x"],
            "unknown flag: --destination",
        ),
        (
            &["check", "-c", "ok.yaml", "extra"],
            "`extra`: the configuration is given once",
        ),
        (
            &["check", "ok.yaml", "extra"],
            "`extra`: check takes one configuration",
        ),
        (&["run", "--disable-color"], "unknown flag: --disable-color"),
        (
            &["generate", "rand", "16", "--base64", "--hex"],
            "give `--base64` or `--hex`, not both",
        ),
        (
            &["check", "ok.yaml", "--view", "--fetch"],
            "--view and --fetch",
        ),
        (
            &["check", "ok.yaml", "--view", "--diff", "ok.yaml"],
            "--view and --diff",
        ),
        (&["check", "-", "--diff", "-"], "stdin is read once"),
        (&["check", "/dev/zero"], "larger than 64 MiB"),
    ] {
        let error = failure(args, &dir);
        assert!(
            error.contains(expected) && !error.contains("config.yaml: No such file"),
            "{args:?}: expected {expected:?} in\n{error}"
        );
    }
    assert!(ok(&["--version"], &dir).starts_with("ours version "));
    assert_eq!(ok(&["-V", "-n"], &dir).trim(), env!("CARGO_PKG_VERSION"));
    ok(&["check", "ok.yaml"], &dir);
    let source = std::fs::read(dir.join("ok.yaml")).unwrap();
    let output = ours(&["check", "-c", "-"], &dir, &source);
    assert!(
        output.status.success(),
        "-c -: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::create_dir(dir.join("d.yaml")).unwrap();
    assert!(
        failure(&["check", "-c", "d.yaml"], &dir).contains(
            "d.yaml is a directory: a directory of configuration files is given with `-C`"
        )
    );
    ok(&["check", "--", "ok.yaml"], &dir);
    let output = ours(&["generate", "rand"], &dir, b"");
    assert_eq!(
        output.status.code(),
        Some(1),
        "generate rand without a length"
    );
    let output = ours(&[], &dir, b"");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).starts_with("usage: ours <command>"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn generated_values_have_their_forms() {
    let dir = dir("generate");
    let uuid = ok(&["generate", "uuid"], &dir);
    let uuid = uuid.trim();
    assert!(
        uuid.len() == 36
            && uuid.as_bytes()[14] == b'4'
            && uuid.split('-').map(str::len).eq([8, 4, 4, 4, 12]),
        "{uuid}"
    );
    assert_eq!(
        ok(&["generate", "rand", "16", "--hex"], &dir).trim().len(),
        32
    );
    assert_eq!(ours(&["generate", "rand", "5"], &dir, b"").stdout.len(), 5);
    let reality = ok(&["generate", "reality-keypair"], &dir);
    let lines: Vec<&str> = reality.lines().collect();
    assert!(
        lines.len() == 2
            && lines[0].starts_with("PrivateKey: ")
            && lines[1].starts_with("PublicKey: "),
        "{reality}"
    );
    assert_eq!(lines[1].len(), "PublicKey: ".len() + 43, "{reality}");
    assert!(
        ok(&["generate", "wg-keypair"], &dir)
            .lines()
            .all(|line| line.ends_with('='))
    );
    assert!(failure(&["generate", "uuid", "--hex"], &dir).contains("generate rand"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The pair `generate tls-keypair` prints is one a TLS inbound loads.
#[test]
fn a_generated_tls_keypair_serves_an_inbound() {
    let dir = dir("tls-keypair");
    let printed = ok(
        &["generate", "tls-keypair", "example.com", "--months", "2"],
        &dir,
    );
    let (key, certificate) = printed
        .split_once("-----END PRIVATE KEY-----\n")
        .unwrap_or_else(|| panic!("no private key first: {printed}"));
    assert!(
        key.starts_with("-----BEGIN PRIVATE KEY-----\n")
            && certificate.starts_with("\n-----BEGIN CERTIFICATE-----\n"),
        "{printed}"
    );
    std::fs::write(
        dir.join("key.pem"),
        format!("{key}-----END PRIVATE KEY-----\n"),
    )
    .unwrap();
    std::fs::write(dir.join("cert.pem"), certificate.trim_start()).unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        "inbounds:\n  t:\n    trojan:\n      listen: 127.0.0.1:21443\n      users:\n        - name: a\n          password: x\n      tls:\n        certificate_path: cert.pem\n        key_path: key.pem\noutbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n",
    )
    .unwrap();
    ok(&["check", "-c", "config.yaml"], &dir);
    assert!(
        failure(
            &["generate", "tls-keypair", "example.com", "--months", "0"],
            &dir
        )
        .contains("expected 1 to 1200")
    );
    assert!(failure(&["generate", "uuid", "--months", "2"], &dir).contains("tls-keypair"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rule_set_files_go_through_every_conversion() {
    let dir = dir("rule-set");
    let data = repository("modules/routing/router/tests/data");
    std::fs::copy(data.join("source.json"), dir.join("rules.json")).unwrap();
    std::fs::copy(data.join("adguard.txt"), dir.join("filter.txt")).unwrap();
    std::fs::copy(
        repository("libs/geodat/tests/data/geosite.dat"),
        dir.join("geosite.dat"),
    )
    .unwrap();

    ok(&["rule-set", "compile", "rules.json"], &dir);
    ok(
        &["rule-set", "decompile", "-o", "back.json", "rules.srs"],
        &dir,
    );
    let back = std::fs::read_to_string(dir.join("back.json")).unwrap();
    assert!(
        back.contains("\"version\": 3") && back.contains("root.example"),
        "{back}"
    );
    let matched = ok(&["rule-set", "match", "rules.srs", "re7.example"], &dir);
    assert!(matched.starts_with("match rules.[0]: "), "{matched}");

    let output = ours(
        &["rule-set", "convert", "--type", "adguard", "filter.txt"],
        &dir,
        b"",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim(),
        "parsed rules: 8/10"
    );
    assert!(
        ok(&["rule-set", "match", "filter.srs", "a.ads.example"], &dir).contains("match rules.[0]")
    );
    assert!(
        ok(
            &["rule-set", "match", "filter.srs", "good.ads.example"],
            &dir
        )
        .is_empty()
    );
    assert!(failure(&["rule-set", "decompile", "filter.srs"], &dir).contains("AdGuard"));

    ok(
        &[
            "rule-set",
            "convert",
            "-t",
            "dat",
            "--category",
            "google@cn",
            "geosite.dat",
        ],
        &dir,
    );
    assert!(
        ok(
            &["rule-set", "match", "geosite-google@cn.srs", "google.cn"],
            &dir
        )
        .contains("match rules.[0]")
    );
    assert!(
        ok(
            &[
                "rule-set",
                "match",
                "--category",
                "google@cn",
                "geosite.dat",
                "google.com"
            ],
            &dir
        )
        .is_empty()
    );
    assert!(
        failure(&["rule-set", "convert", "-t", "dat", "geosite.dat"], &dir).contains("--category")
    );
    assert!(
        failure(
            &["rule-set", "compile", "-t", "adguard", "rules.json"],
            &dir
        )
        .contains("no --type")
    );

    let output = ours(
        &["rule-set", "compile", "-o", "piped.srs", "stdin"],
        &dir,
        br#"{"version": 2, "rules": [{"domain": "a.example"}]}"#,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        ok(&["rule-set", "match", "piped.srs", "a.example"], &dir)
            .contains("domain/domain_suffix=<binary>")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn format_tidies_whitespace_and_keeps_comments() {
    let dir = dir("format");
    let written = "outbounds:   \r\n  direct:\r\n    direct:  # here\r\n\r\n\r\n# then\r\nroute:\r\n  final:\r\n    outbound: direct\r\n";
    let tidied = "outbounds:\n  direct:\n    direct:  # here\n\n# then\nroute:\n  final:\n    outbound: direct\n";
    std::fs::write(dir.join("config.yaml"), written).unwrap();
    std::fs::set_permissions(
        dir.join("config.yaml"),
        std::os::unix::fs::PermissionsExt::from_mode(0o640),
    )
    .unwrap();
    assert_eq!(ok(&["format"], &dir), tidied);
    assert_eq!(
        std::fs::read_to_string(dir.join("config.yaml")).unwrap(),
        written
    );
    let output = ours(&["format", "-w"], &dir, b"");
    assert!(output.status.success() && output.stdout.is_empty());
    assert_eq!(
        std::fs::read_to_string(dir.join("config.yaml")).unwrap(),
        tidied
    );
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(dir.join("config.yaml"))
            .unwrap()
            .permissions(),
    );
    assert_eq!(mode & 0o7777, 0o640, "mode after format -w: {mode:o}");
    let output = ours(&["format", "-w", "-"], &dir, written.as_bytes());
    assert!(!output.status.success(), "format -w - wrote somewhere");
    assert!(
        !dir.join("-").exists(),
        "format -w - created a file named -"
    );
    std::fs::write(
        dir.join("config.yaml"),
        "outbounds:\n  direct:\n    nothing:\n",
    )
    .unwrap();
    failure(&["format"], &dir);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A directory of configuration files formats them all but runs only when it holds one.
#[test]
fn a_directory_runs_only_with_one_configuration() {
    let dir = dir("directory");
    let config = "outbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n";
    std::fs::create_dir(dir.join("conf")).unwrap();
    std::fs::write(dir.join("conf/a.yaml"), config).unwrap();
    ok(&["check", "-C", "conf"], &dir);
    std::fs::write(dir.join("conf/b.yaml"), config).unwrap();
    let error = failure(&["check", "-C", "conf"], &dir);
    assert!(
        error.contains("holds 2 YAML files; the runtime takes one"),
        "{error}"
    );
    ok(&["format", "-C", "conf"], &dir);
}

#[test]
fn tools_reach_servers_through_an_outbound() {
    let dir = dir("tools");
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = http.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = http.accept().unwrap();
            let mut request = [0; 1024];
            let read = stream.read(&mut request).unwrap();
            assert!(String::from_utf8_lossy(&request[..read]).starts_with("GET /page HTTP/1.1"));
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfetched",
                )
                .unwrap();
        }
    });
    let url = format!("http://127.0.0.1:{http_port}/page");
    assert_eq!(ok(&["tools", "fetch", &url], &dir), "fetched");
    std::fs::write(
        dir.join("proxy.yaml"),
        "outbounds:\n  out:\n    direct:\nroute:\n  final:\n    outbound: out\n",
    )
    .unwrap();
    assert_eq!(
        ok(
            &[
                "tools",
                "fetch",
                "-c",
                "proxy.yaml",
                "-o",
                "out",
                &format!("127.0.0.1:{http_port}/page")
            ],
            &dir
        ),
        "fetched"
    );
    server.join().unwrap();
    assert!(
        failure(
            &["tools", "fetch", "-c", "proxy.yaml", "-o", "missing", &url],
            &dir
        )
        .contains("outbound not found: missing")
    );

    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = echo.accept().unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).unwrap();
        stream.write_all(&received.to_ascii_uppercase()).unwrap();
    });
    let output = ours(
        &["tools", "connect", &format!("127.0.0.1:{echo_port}")],
        &dir,
        b"over tcp",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"OVER TCP");
    server.join().unwrap();

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_port = socket.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let mut packet = [0; 64];
        let (read, from) = socket.recv_from(&mut packet).unwrap();
        socket
            .send_to(&packet[..read].to_ascii_uppercase(), from)
            .unwrap();
    });
    let output = ours(
        &[
            "tools",
            "connect",
            "-n",
            "udp",
            &format!("127.0.0.1:{udp_port}"),
        ],
        &dir,
        b"over udp",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"OVER UDP");
    server.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn explain_takes_the_user_and_what_resolve_would_find() {
    let dir = dir("explain");
    std::fs::write(
        dir.join("config.yaml"),
        "version: 1
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:0
outbounds:
  direct:
    direct: {}
route:
  rules:
    - match:
        auth_user: alice
      to: block
    - do: resolve
    - match:
        ip_cidr: 127.0.0.0/8
      to: block
  final:
    outbound: direct
",
    )
    .unwrap();
    let explain = |extra: &[&str]| {
        let mut args = vec![
            "explain",
            "-c",
            "config.yaml",
            "--inbound",
            "local",
            "--destination",
            "localhost:80",
        ];
        args.extend_from_slice(extra);
        ok(&args, &dir)
    };
    let alice = explain(&["--user", "alice"]);
    assert!(alice.ends_with("=> reject (rule[0])\n"), "{alice}");
    let unresolved = explain(&[]);
    assert!(
        unresolved.contains("not resolved: explain asks no server"),
        "{unresolved}"
    );
    let resolved = explain(&["--resolved", "127.0.0.1"]);
    assert!(resolved.ends_with("=> reject (rule[2])\n"), "{resolved}");
}

#[test]
fn output_that_cannot_be_written_ends_one_way() {
    let dir = dir("output");
    for args in [&["version"][..], &["schema"], &["generate", "uuid"]] {
        let run = |stdout: Stdio| {
            Command::new(env!("CARGO_BIN_EXE_ours"))
                .args(args)
                .current_dir(&dir)
                .stdin(Stdio::null())
                .stdout(stdout)
                .stderr(Stdio::piped())
                .output()
                .unwrap()
        };
        let full = run(std::fs::File::create("/dev/full").unwrap().into());
        let stderr = String::from_utf8_lossy(&full.stderr);
        assert_eq!(
            full.status.code(),
            Some(1),
            "{args:?} > /dev/full: {stderr}"
        );
        assert!(
            stderr.starts_with("FATAL write output"),
            "{args:?} > /dev/full: {stderr}"
        );
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let closed = run(writer.into());
        assert_eq!(
            (
                closed.status.code(),
                String::from_utf8_lossy(&closed.stderr)
            ),
            (Some(0), "".into()),
            "{args:?} to a pipe nobody reads"
        );
    }
}
