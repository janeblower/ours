//! `check` reads a configuration and builds it without touching what running it would: the cache
//! file is not created, nor its directory.

use std::process::Command;

#[test]
fn check_leaves_the_cache_file_alone() {
    let dir = std::env::temp_dir().join(format!("ours-check-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cache = dir.join("state").join("cache.db");
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "cache:\n  path: {}\noutbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n",
            cache.display()
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ours"))
        .args(["check", "-c"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !dir.join("state").exists(),
        "check created the cache file's directory"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn check(args: &[&str], config: &str) -> (bool, String) {
    ours("check", args, config)
}

fn ours(command: &str, args: &[&str], config: &str) -> (bool, String) {
    static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let call = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ours-check-args-{}-{call}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.yaml");
    std::fs::write(&path, config).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ours"))
        .arg(command)
        .args(
            args.iter()
                .map(|arg| arg.replace("{}", &path.display().to_string())),
        )
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

const DIRECT: &str = "outbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n";

/// An outbound bound to an interface the host does not have is a warning, not an error: ours or
/// the system may bring it up before the first connection.
#[test]
fn check_warns_of_an_interface_the_host_lacks() {
    let (ok, stderr) = check(
        &["-c", "{}"],
        "outbounds:\n  o:\n    direct:\n    dial:\n      interface: nosuchif0\ndns:\n  upstreams:\n    u:\n      udp: 192.0.2.1\n      dial:\n        interface: nosuchif1\n  final:\n    upstream: u\nroute:\n  final:\n    outbound: o\n  dial:\n    interface: nosuchif2\n",
    );
    assert!(ok, "{stderr}");
    for expected in [
        "outbound/direct[o]: dial.interface nosuchif0 is not on this host",
        "dns upstream `u`: dial.interface nosuchif1 is not on this host",
        "route: dial.interface nosuchif2 is not on this host",
    ] {
        assert!(stderr.contains(expected), "expected {expected:?}: {stderr}");
    }
}

/// Options do nothing for a refusal, and the rule is told by its place in the file: `dns.listen`
/// puts rules of its own before it.
#[test]
fn check_explains_options_right_before_a_refusal() {
    let rules = "dns:\n  listen: 127.0.0.1:5353\n  upstreams:\n    u:\n      udp: 192.0.2.1\n  final:\n    upstream: u\noutbounds:\n  direct:\n    direct:\nroute:\n  rules:\n    - do: sniff\n    - match:\n        domain: a.example\n      do:\n        options:\n          udp:\n            timeout: 5m\n    - match:\n        domain: a.example\n      to: block\n  final:\n    outbound: direct\n";
    let (ok, error) = check(&["-c", "{}"], rules);
    assert!(
        !ok && error.contains("config.yaml: 22:11: rule 2: `do: options` right before `to: block` changes nothing: connection options do not apply to a refusal; put `do: sniff` between the two rules"),
        "{error}"
    );
    let apart = rules.replacen(
        "    - match:\n        domain: a.example\n      to",
        "    - do: sniff\n    - match:\n        domain: a.example\n      to",
        1,
    );
    let (ok, error) = check(&["-c", "{}"], &apart);
    assert!(ok, "{error}");
}

/// What `run` would refuse, `check` refuses: the log level, and a second configuration.
#[test]
fn check_refuses_what_run_would() {
    let (ok, error) = check(&["-c", "{}"], &format!("log:\n  level: loud\n{DIRECT}"));
    assert!(
        !ok && error
            .contains("config.yaml: 2:3: log.level: unknown level `loud`, expected one of: trace,"),
        "{error}"
    );
    let (ok, error) = check(&["-c", "{}", "-c", "{}"], DIRECT);
    assert!(!ok && error.contains("give `-c` or `-C` once"), "{error}");
}

/// Off a terminal the output is kept: the journal, the log of a container or of CI.
#[test]
fn an_error_keeps_the_line_of_the_file_out_of_logs() {
    let inline = |more: &str| {
        format!(
            "inbounds:\n  s: {{socks: {{listen: 127.0.0.1:1, users: [{{username: a, password: hunter2{more}}}]}}}}\n{DIRECT}"
        )
    };
    for (config, told) in [
        // Refused while it is read, and only when it is built.
        (inline(", no_such: 1"), "unknown field `no_such`"),
        (
            inline("").replace("127.0.0.1:1,", "127.0.0.1:1, detour: none,"),
            "`none`",
        ),
    ] {
        for command in ["run", "check"] {
            let (ok, error) = ours(command, &["-c", "{}"], &config);
            assert!(!ok && error.contains(told), "{command}: {error}");
            assert!(!error.contains("hunter2"), "{command}: {error}");
        }
    }
}

#[test]
fn check_validates_the_log_format() {
    for format in ["text", "json"] {
        let (ok, error) = check(
            &["-c", "{}"],
            &format!("log:\n  format: {format}\n{DIRECT}"),
        );
        assert!(ok, "{error}");
    }
    let (ok, error) = check(&["-c", "{}"], &format!("log:\n  format: csv\n{DIRECT}"));
    assert!(
        !ok && error.contains("config.yaml: 2:3: log.format: unknown format `csv`"),
        "{error}"
    );
}

#[test]
fn check_points_to_direct_detour() {
    refused(
        "direct detour",
        "outbounds:\n  direct:\n    direct:\n    dial:\n      detour: direct\nroute:\n  final:\n    outbound: direct\n",
        "5:7: outbound `direct`: `detour` is not supported in direct context",
    );
}

#[test]
fn check_lists_only_writable_outbound_types() {
    let (ok, error) = check(&["-c", "{}"], "outbounds:\n  proxy:\n    typo:\n");
    assert!(!ok, "unknown outbound passed check");
    let (_, available) = error
        .trim()
        .split_once("available: ")
        .unwrap_or_else(|| panic!("missing available types: {error}"));
    let types: Vec<_> = available.split(", ").collect();
    assert!(types.contains(&"direct"), "{error}");
    assert!(
        !types.contains(&"group") && !types.contains(&"block"),
        "{error}"
    );
}

const UUID: &str = "0b2e3f60-4b4f-4d5e-9c1a-2f3e4d5c6b7a";

fn refused(name: &str, config: &str, expected: &str) {
    let (ok, error) = check(&["-c", "{}"], config);
    assert!(
        !ok && error.contains(expected),
        "{name}: expected an error with {expected:?}, got ok={ok}: {error}"
    );
}

fn accepted(name: &str, config: &str) {
    let (ok, error) = check(&["-c", "{}"], config);
    assert!(ok, "{name}: expected the configuration to pass: {error}");
}

/// An inbound or outbound that cannot work without a field fails `check`, at the field.
#[test]
fn check_refuses_what_an_entity_cannot_do_without() {
    let to_o = "route:\n  final:\n    outbound: o\n";
    let inbound =
        |block: &str| format!("inbounds:\n  l:\n{block}outbounds:\n  o:\n    direct:\n{to_o}");
    refused(
        "vless without server",
        &format!("outbounds:\n  o:\n    vless:\n{to_o}"),
        "3:10: outbound: `server` is required",
    );
    refused(
        "http without server",
        &format!("outbounds:\n  o:\n    http:\n{to_o}"),
        "`server` is required",
    );
    refused(
        "vless without uuid",
        &format!("outbounds:\n  o:\n    vless:\n      server: de.example.com:443\n{to_o}"),
        "4:7: outbound: `uuid` is required",
    );
    refused(
        "server without port",
        &format!(
            "outbounds:\n  o:\n    vless:\n      server: de.example.com\n      uuid: {UUID}\n{to_o}"
        ),
        "4:15: server: `de.example.com` has no port",
    );
    refused(
        "inbound without listen",
        &inbound("    mixed:\n      users: []\n"),
        "4:7: inbound: `listen` is required",
    );
    refused(
        "listen without port",
        &inbound("    mixed:\n      listen: 127.0.0.1\n"),
        "4:15: listen: `127.0.0.1` has no port",
    );
    refused(
        "vless inbound without users",
        &inbound("    vless:\n      listen: 127.0.0.1:21080\n"),
        "`users` is required",
    );
    refused(
        "anytls inbound without users",
        &inbound("    anytls:\n      listen: 127.0.0.1:21080\n"),
        "`users` is required",
    );
    accepted(
        "a port the system picks",
        &inbound("    mixed:\n      listen: 127.0.0.1:0\n"),
    );
    accepted(
        "every address",
        &inbound("    mixed:\n      listen: :21080\n"),
    );
    let through = "    dial:\n      detour: st\n  st:\n    shadowtls:\n      server: st.example.com:443\n      version: 3\n      password: p\n      tls:\n        sni: www.example.com\n        utls:\n          fingerprint: chrome\n";
    let shadowsocks = "  o:\n    shadowsocks:\n      method: 2022-blake3-aes-128-gcm\n      password: dPbOJ32Gm1iOmcGttUzeBQ==\n";
    accepted(
        "no server through a detour",
        &format!("outbounds:\n{shadowsocks}{through}{to_o}"),
    );
    refused(
        "a server without port through a detour",
        &format!("outbounds:\n{shadowsocks}      server: ss.example.com\n{through}{to_o}"),
        "has no port",
    );
}

/// A `uuid` that is not one loads, as a name-based UUID, and says so without the secret: the
/// text and the UUID made of it both sign in.
#[test]
fn check_warns_of_a_uuid_that_is_not_one() {
    let (ok, error) = check(
        &["-c", "{}"],
        "outbounds:\n  o:\n    vless:\n      server: de.example.com:443\n      uuid: not-a-uuid\nroute:\n  final:\n    outbound: o\n",
    );
    assert!(
        ok && error.contains("outbound/vless[o]: uuid is not a UUID")
            && !error.contains("not-a-uuid"),
        "ok={ok}: {error}"
    );
    let (ok, error) = check(
        &["-c", "{}"],
        "inbounds:\n  i:\n    vless:\n      listen: 127.0.0.1:1\n      users:\n        - uuid: not-a-uuid\nroute:\n  final:\n    outbound: direct\noutbounds:\n  direct:\n    direct:\n",
    );
    assert!(
        ok && error.contains("inbound/vless[i]: users[0]: uuid is not a UUID")
            && !error.contains("not-a-uuid"),
        "inbound, ok={ok}: {error}"
    );
}

/// The HTTP/2 session flags of older configurations still load, with a warning that they do nothing.
#[test]
fn check_warns_of_the_deprecated_session_flags() {
    for (transport, flag) in [
        ("http", "session_per_shard"),
        ("http", "share_session"),
        ("grpc", "session_per_shard"),
        ("grpc", "share_session"),
    ] {
        let (ok, error) = check(
            &["-c", "{}"],
            &format!(
                "outbounds:\n  o:\n    vless:\n      server: de.example.com:443\n      uuid: {UUID}\n      transport:\n        {transport}:\n          {flag}: true\nroute:\n  final:\n    outbound: o\n"
            ),
        );
        assert!(
            ok && error.contains(&format!(
                "{flag} is deprecated and no longer has any effect"
            )),
            "{transport}.{flag}: ok={ok}: {error}"
        );
    }
}

/// A configuration with nothing to warn of builds without a warning, a `dns` section among it.
#[test]
fn check_of_a_plain_dns_section_says_nothing() {
    let (ok, error) = check(
        &["-c", "{}"],
        &format!(
            "dns:\n  upstreams:\n    local:\n      udp: 127.0.0.1\n  final:\n    upstream: local\n{DIRECT}"
        ),
    );
    assert!(ok && error.is_empty(), "ok={ok}: {error}");
}

/// Two inbounds on one address would both open, each shard sharing it with `SO_REUSEPORT`.
#[test]
fn check_refuses_two_inbounds_on_one_address() {
    let config =
        |first: &str, second: &str| format!("inbounds:\n  a:\n{first}  b:\n{second}{DIRECT}");
    let mixed = |listen: &str| format!("    mixed:\n      listen: {listen}\n");
    let udp = |listen: &str| {
        format!(
            "    direct:\n      listen: {listen}\n      network: udp\n      override: 192.0.2.1:53\n"
        )
    };
    refused(
        "tcp",
        &config(
            &mixed("127.0.0.1:21080"),
            "    socks:\n      listen: 127.0.0.1:21080\n",
        ),
        "5:3: inbound `b` listens on port 21080 (tcp) as inbound `a` does",
    );
    refused(
        "wildcard",
        &config(&mixed("0.0.0.0:21080"), &mixed("127.0.0.1:21080")),
        "inbound `b` listens on port 21080",
    );
    refused(
        "every address",
        &config(&mixed(":21080"), &mixed("'[::1]:21080'")),
        "inbound `b` listens on port 21080",
    );
    refused(
        "udp",
        &config(&udp("127.0.0.1:21080"), &udp("127.0.0.1:21080")),
        "(udp) as inbound `a` does",
    );
    accepted(
        "tcp and udp",
        &config(&mixed("127.0.0.1:21080"), &udp("127.0.0.1:21080")),
    );
    accepted(
        "other addresses",
        &config(&mixed("127.0.0.1:21080"), &mixed("127.0.0.2:21080")),
    );
    accepted(
        "ports the system picks",
        &config(&mixed("127.0.0.1:0"), &mixed("127.0.0.1:0")),
    );
    // XHTTP over HTTP/3 takes UDP only, whatever the protocol of the inbound.
    let data = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../modules/system/tls/tests/data");
    let h3 = format!(
        "    vless:\n      listen: 127.0.0.1:21080\n      users:\n        - uuid: {UUID}\n      tls:\n        certificate_path: {}\n        key_path: {}\n        alpn: [h3]\n      transport:\n        xhttp:\n          path: /x\n",
        data.join("server.pem").display(),
        data.join("server.key").display()
    );
    accepted(
        "tcp and xhttp over h3",
        &config(&mixed("127.0.0.1:21080"), &h3),
    );
    refused(
        "udp and xhttp over h3",
        &config(&udp("127.0.0.1:21080"), &h3),
        "inbound `b` listens on port 21080 (udp) as inbound `a` does",
    );
}

/// A configuration in another format, or its constructs, point to the migration page.
#[test]
fn check_points_another_format_to_the_migration_page() {
    let json = r#"{"inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 21080}], "outbounds": [{"type": "direct", "tag": "direct"}], "route": {"final": "direct"}}"#;
    let to_o = "route:\n  final:\n    outbound: o\n";
    let cases = [
        ("another format", json.to_string(), "this is a configuration in another format"),
        ("a list of outbounds", format!("outbounds:\n  - type: direct\n    tag: o\n{to_o}"), "outbounds: expected a mapping of names, not a list"),
        ("type", format!("outbounds:\n  o:\n    type: direct\n{to_o}"), "3:5: `type` is a field of another configuration format: the protocol is the key of its block, as `o: {direct: …}`"),
        ("tag", format!("outbounds:\n  o:\n    direct:\n      tag: o\n{to_o}"), "4:7: `tag` is a field of another configuration format"),
        ("action", "outbounds:\n  o:\n    direct:\nroute:\n  rules:\n    - domain_suffix: example.org\n      action: route\n      outbound: o\n  final:\n    outbound: o\n".to_string(), "7:7: `action` is a field of another configuration format"),
        ("outbound", "outbounds:\n  o:\n    direct:\nroute:\n  rules:\n    - match:\n        domain_suffix: example.org\n      outbound: o\n  final:\n    outbound: o\n".to_string(), "`outbound` is a field of another configuration format: the outbound is `to: <name>`"),
        ("condition", "outbounds:\n  o:\n    direct:\nroute:\n  rules:\n    - domain_suffix: example.org\n      to: o\n  final:\n    outbound: o\n".to_string(), "`domain_suffix` is a condition: it goes in the rule's `match`"),
    ];
    for (name, config, expected) in cases {
        let (ok, error) = check(&["-c", "{}"], &config);
        assert!(
            !ok && error.contains(expected),
            "{name}: expected an error with {expected:?}, got ok={ok}: {error}"
        );
        if name != "condition" {
            assert!(
                error.contains("docs/usage/migration.md"),
                "{name}: no link to the migration page: {error}"
            );
        }
    }
    let dir = std::env::temp_dir().join(format!("ours-check-json-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.json");
    std::fs::write(&path, json).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ours"))
        .args(["check", "-c"])
        .arg(&path)
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && error.contains("docs/usage/migration.md"),
        "a .json file: {error}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

const PROXY: &str = "outbounds:\n  proxy:\n    vless:\n      server: de.example.com:443\n      uuid: 0b2e3f60-4b4f-4d5e-9c1a-2f3e4d5c6b7a\n      tls:\n        sni: de.example.com\n";
const TO_PROXY: &str = "route:\n  final:\n    outbound: proxy\n";

/// A rule of `route` with the condition `condition`, written under `match`.
fn rule(condition: &str) -> String {
    format!(
        "inbounds:\n  in:\n    mixed:\n      listen: 127.0.0.1:21080\n{PROXY}{TO_PROXY}  rules:\n    - match:\n        {condition}\n      to:\n        outbound: proxy\n"
    )
}

/// What only building a component finds is told at the entity, rule or field it is about.
#[test]
fn check_places_what_the_build_refuses() {
    let to_o = "route:\n  final:\n    outbound: o\n";
    let outbound = |block: &str| format!("outbounds:\n  o:\n{block}{to_o}");
    refused(
        "shadowsocks without method",
        &outbound("    shadowsocks:\n      server: 192.0.2.1:8388\n      password: p\n"),
        "config.yaml: 2:3: outbound `o`: `method` is required",
    );
    refused(
        "anytls without tls",
        &outbound("    anytls:\n      server: 192.0.2.1:443\n      password: p\n"),
        "2:3: outbound `o`: a `tls` block is required",
    );
    refused(
        "trojan without tls",
        &outbound("    trojan:\n      server: 192.0.2.1:443\n      password: p\n"),
        "2:3: outbound `o`: a `tls` block is required",
    );
    refused(
        "a short key",
        &outbound(
            "    shadowsocks:\n      server: 192.0.2.1:8388\n      method: 2022-blake3-aes-128-gcm\n      password: abc\n",
        ),
        "outbound `o`: password: a 2022-blake3-aes-128-gcm key is 16 bytes in base64",
    );
    let versions = PROXY.replace(
        "sni: de.example.com",
        "sni: de.example.com\n        min_version: '1.3'\n        max_version: '1.2'",
    );
    refused(
        "versions upside down",
        &format!("{versions}{TO_PROXY}"),
        "2:3: outbound `proxy`: min_version is above max_version",
    );
    refused(
        "an empty group",
        &format!("{PROXY}groups:\n  g1:\n    members: []\n{TO_PROXY}"),
        "9:3: group `g1`: `members` is empty",
    );
    refused(
        "a prefix too long",
        &rule("ip_cidr: 10.0.0.0/33"),
        "16:7: rule: ip_cidr: `10.0.0.0/33` is not an IP address or prefix",
    );
    refused(
        "a bad regex",
        &rule("domain_regex: '('"),
        "16:7: rule: domain_regex: `(` is not a regular expression",
    );
    refused(
        "an inbound not there",
        &rule("inbound: typo"),
        "17:18: route names inbound `typo`",
    );
}

/// Values are told of in the configuration's words, not in those of another language's library.
#[test]
fn check_tells_values_in_its_own_words() {
    let dial = |field: &str| format!("{PROXY}    dial:\n      {field}\n{TO_PROXY}");
    let tls = |field: &str| {
        format!(
            "{}{TO_PROXY}",
            PROXY.replace(
                "sni: de.example.com",
                &format!("sni: de.example.com\n        {field}")
            )
        )
    };
    let cases = [
        (
            "a mark not a number",
            dial("fwmark: abc"),
            "`abc` is not a number",
        ),
        (
            "a mark out of range",
            dial("fwmark: -1"),
            "a mark is 0 to 4294967295",
        ),
        (
            "a duration's unit",
            dial("connect_timeout: 5sec"),
            "\"5sec\": unknown unit \"sec\"; the units are ns, us, ms, s, m, h and d",
        ),
        (
            "not a duration",
            dial("connect_timeout: soon"),
            "\"soon\" is not a duration: write it as 30s, 5m or 1h30m",
        ),
        (
            "a number for a duration",
            dial("connect_timeout: 5"),
            "expected a duration, found a number",
        ),
        (
            "a number for a list",
            tls("alpn: 2"),
            "expected a string or a list of them, found a number",
        ),
        (
            "a port out of range",
            rule("port: 70000"),
            "70000 is out of range: 0 to 65535",
        ),
        (
            "a name to listen on",
            format!(
                "inbounds:\n  in:\n    mixed:\n      listen: localhost:21080\n{PROXY}{TO_PROXY}"
            ),
            "listen: `localhost` is not an IP address",
        ),
    ];
    for (name, config, expected) in cases {
        let (ok, error) = check(&["-c", "{}"], &config);
        assert!(
            !ok && error.contains(expected),
            "{name}: expected an error with {expected:?}, got ok={ok}: {error}"
        );
        for go in ["strconv", "ParseAddr", "time:", "slice", "uint", "sing-box"] {
            assert!(!error.contains(go), "{name}: `{go}` in {error}");
        }
    }
}

/// A value that would be accepted and do nothing, or not what is written, is refused or warned of.
#[test]
fn check_refuses_values_that_would_do_nothing() {
    refused(
        "a network",
        &rule("network: tpc"),
        "network: unknown network `tpc`, did you mean `tcp`? expected one of: tcp, udp",
    );
    refused(
        "a protocol",
        &rule("protocol: foo"),
        "protocol: unknown protocol `foo`, expected one of: tls, http,",
    );
    let tls = PROXY.replace(
        "sni: de.example.com",
        "sni: de.example.com\n        min_version: '1.0'",
    );
    refused(
        "TLS 1.0",
        &format!("{tls}{TO_PROXY}"),
        "outbound `proxy`: min_version: TLS before 1.2 is not supported",
    );
    refused(
        "a negative duration",
        &format!("{PROXY}    dial:\n      connect_timeout: -5s\n{TO_PROXY}"),
        "\"-5s\" is negative",
    );
    refused(
        "a log file nowhere",
        &format!("log:\n  output: /nonexistent/dir/x.log\n{PROXY}{TO_PROXY}"),
        "2:3: log.output: `/nonexistent/dir` is not a directory",
    );
    let users = |list: &str| {
        format!(
            "inbounds:\n  in:\n    mixed:\n      listen: 127.0.0.1:21080\n      users:\n{list}{PROXY}{TO_PROXY}"
        )
    };
    refused(
        "a user twice",
        &users(
            "        - username: a\n          password: x\n        - username: a\n          password: y\n",
        ),
        "8:21: users: `a` is listed twice",
    );
    accepted(
        "a user without password, as SOCKS4 has them",
        &users("        - username: a\n"),
    );
    let (ok, error) = check(
        &["-c", "{}"],
        &format!("dns:\n  cache:\n    capacity: 10\n{PROXY}{TO_PROXY}"),
    );
    assert!(
        ok && error
            .contains("WARN dns.cache.capacity: 10 is below the least the cache holds, 1024"),
        "ok={ok}: {error}"
    );
    let (ok, error) = check(
        &["-c", "{}"],
        &format!(
            "dns:\n  upstreams:\n    l:\n      local:\n        prefer_go: true\n  final:\n    upstream: l\n{PROXY}route:\n  override_android_vpn: true\n  final:\n    outbound: proxy\n"
        ),
    );
    assert!(
        ok && error.contains("WARN upstream `l`: `prefer_go` changes nothing")
            && error.contains("WARN route.override_android_vpn:"),
        "ok={ok}: {error}"
    );
}

/// A syntax error is told by what is left open and where it opens; an empty file is called that.
#[test]
fn check_tells_syntax_errors_by_what_is_open() {
    let to_o = "route:\n  final:\n    outbound: o\n";
    refused(
        "an unclosed brace",
        &format!("outbounds: {{o: {{direct: {{}}}}\n{to_o}"),
        "1:12: unclosed `{`: no `}` closes it",
    );
    refused(
        "an unclosed quote",
        &format!(
            "outbounds:\n  o:\n    vless:\n      server: \"de.example.com:443\n      uuid: {UUID}\n{to_o}"
        ),
        "4:15: unclosed quote `\"`",
    );
    refused(
        "a doubled comma",
        &format!("outbounds: {{o: {{direct: {{}}}},,}}\n{to_o}"),
        "expected a value: an empty item, or a doubled `,`?",
    );
    for (name, config) in [
        ("an empty file", ""),
        ("only a comment", "# nothing\n"),
        ("a null", "~\n"),
    ] {
        refused(name, config, "the configuration is empty");
    }
}

#[test]
fn check_view_leaves_the_secrets_out_unless_asked() {
    let dir = std::env::temp_dir().join(format!("ours-check-view-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.yaml");
    let secrets = [
        "goodpass-7f3a",
        "b831381d-6324-4d53-ad4f-8cda48b30811",
        "WOmdL6BqBzE3Wvxv2UGJs46oooZ6xqEGH07IaW_T9mM",
        "0123456789abcdef",
        "8JCsPssfgS8tiRwiMlhARg==",
        "tail-41d2",
        "TOKEN-9c1e",
    ];
    std::fs::write(
        &path,
        format!(
            "inbounds:\n  trojan-in:\n    trojan:\n      listen: 127.0.0.1:28443\n      users:\n        - name: alice\n          password: {}\n  vless-in:\n    vless:\n      listen: 127.0.0.1:28446\n      users:\n        - name: bob\n          uuid: {}\n      tls:\n        sni: example.com\n        reality:\n          handshake:\n            server: 127.0.0.1:28447\n          private_key: {}\n          short_id: [\"{}\"]\n  ss-in:\n    shadowsocks:\n      listen: 127.0.0.1:28388\n      method: 2022-blake3-aes-128-gcm\n      password: {}\n  socks-in:\n    socks:\n      listen: 127.0.0.1:28389\n      users: [{{username: u, password: \"head,{}\"}}]\nsubscriptions:\n  work:\n    remote: https://panel.example.com/sub/{}\n{DIRECT}",
            secrets[0], secrets[1], secrets[2], secrets[3], secrets[4], secrets[5], secrets[6]
        ),
    )
    .unwrap();
    let view = |extra: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_ours"))
            .args(["check", "--view"])
            .args(extra)
            .arg("-c")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    let redacted = view(&[]);
    for secret in secrets {
        assert!(
            !redacted.contains(secret),
            "`{secret}` is in check --view:\n{redacted}"
        );
    }
    assert!(
        redacted.contains("alice") && redacted.contains("127.0.0.1:28443"),
        "check --view lost what is not secret:\n{redacted}"
    );
    let shown = view(&["--secrets"]);
    for secret in secrets {
        assert!(
            shown.contains(secret),
            "`{secret}` is not in check --view --secrets"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn effective_capabilities() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let hex = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .unwrap();
    u64::from_str_radix(hex.trim(), 16).unwrap()
}

/// What needs a capability the process lacks is warned of; `check` still succeeds.
#[test]
fn check_warns_of_missing_capabilities() {
    if effective_capabilities() != 0 {
        return;
    }
    let config = "inbounds:\n  t:\n    tun:\n      interface_name: tun9\n      address: [172.19.0.1/30]\n  p:\n    tproxy:\n      listen: 127.0.0.1:21099\n      auto_nft:\n        interfaces: lo\noutbounds:\n  direct:\n    direct:\n    dial:\n      fwmark: 5\nendpoints:\n  wg:\n    wireguard:\n      address: [10.0.0.2/32]\n      private_key: YNXtAzepDqRv9H52osJVDQnznT5AL11eOtVOgxhOkWQ=\n      peers:\n        - address: 192.0.2.1\n          port: 51820\n          public_key: Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=\n          allowed_ips: [0.0.0.0/0]\ndns:\n  upstreams:\n    u:\n      udp: 192.0.2.1\n      dial:\n        fwmark: 6\n  final:\n    upstream: u\nroute:\n  final:\n    outbound: direct\n";
    let (ok, error) = check(&["-c", "{}"], config);
    for expected in [
        "inbound/tun[t]: creating the TUN device needs CAP_NET_ADMIN",
        "inbound/tproxy[p]: auto_nft needs CAP_NET_ADMIN",
        "outbound/direct[direct]: dial.fwmark needs CAP_NET_ADMIN or CAP_NET_RAW",
        "endpoint/wireguard[wg]: creating the interface needs CAP_NET_ADMIN",
        "dns upstream `u`: dial.fwmark needs CAP_NET_ADMIN or CAP_NET_RAW",
    ] {
        assert!(
            ok && error.contains(expected),
            "expected {expected:?}; ok={ok}: {error}"
        );
    }
}

/// A subscription server the configuration does not build with is left out with a warning; the
/// rest of the subscription loads.
#[cfg(all(
    feature = "sub-links",
    feature = "tuic-outbound",
    feature = "http-outbound"
))]
#[test]
fn a_subscription_server_that_does_not_build_is_left_out() {
    let dir = std::env::temp_dir().join(format!("ours-check-sub-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let servers = dir.join("servers.txt");
    std::fs::write(
        &servers,
        "http://127.0.0.1:1#good\ntuic://b831a48b30811:p@t.example:443#bad\n",
    )
    .unwrap();
    let config = format!(
        "subscriptions:\n  work:\n    file: {}\n{DIRECT}",
        servers.display()
    );
    let (ok, stderr) = check(&["-c", "{}"], &config);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(ok, "{stderr}");
    assert!(
        stderr.contains("`work/bad` is left out") && stderr.contains("invalid uuid"),
        "{stderr}"
    );
}
