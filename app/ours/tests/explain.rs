//! `explain` on a table of connections: each ends where the rules send it, through the rule that
//! decided.
#![cfg(all(
    feature = "mixed",
    feature = "direct-outbound",
    feature = "router",
    feature = "dns",
    feature = "sniff"
))]

use std::process::Command;

const CONFIG: &str = "inbounds:
  in:
    mixed:
      listen: 127.0.0.1:1
outbounds:
  direct:
    direct:
  other:
    direct:
route:
  rules:
    - do: sniff
    - match:
        domain_suffix: blocked.example
      to: block
    - match:
        protocol: bittorrent
      to:
        block: drop
    - match:
        network: udp
        port: 53
      to: hijack-dns
    - match:
        ip_cidr: 198.51.100.0/24
      to:
        outbound: other
    - match:
        port: 9999
      do:
        options:
          override: \":8080\"
  final:
    outbound: direct
";

fn explain(flags: &[&str]) -> String {
    let dir = std::env::temp_dir().join(format!("ours-explain-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.yaml");
    std::fs::write(&path, CONFIG).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ours"))
        .arg("explain")
        .arg("-c")
        .arg(&path)
        .args(["--inbound", "in"])
        .args(flags)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{flags:?}: {}{stdout}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

/// The decision line and the line after it, if it says where the connection goes instead.
fn verdict(stdout: &str) -> String {
    let at = stdout.find("\n=> ").expect("a decision");
    stdout[at + 1..].trim_end().to_string()
}

#[test]
fn connections_end_where_the_rules_send_them() {
    let table: &[(&[&str], &str)] = &[
        (
            &["--destination", "example.com:443"],
            "=> outbound direct (route.final: no rule decided)",
        ),
        (
            &["--destination", "blocked.example:443"],
            "=> reject (rule[1])",
        ),
        (
            &["--destination", "a.blocked.example:443"],
            "=> reject (rule[1])",
        ),
        (
            &[
                "--destination",
                "203.0.113.1:443",
                "--domain",
                "x.blocked.example",
            ],
            "=> reject (rule[1])",
        ),
        (
            &["--destination", "notblocked.example:443"],
            "=> outbound direct (route.final: no rule decided)",
        ),
        (
            &[
                "--destination",
                "203.0.113.1:6881",
                "--protocol",
                "bittorrent",
            ],
            "=> reject (drop) (rule[2])",
        ),
        (
            &["--destination", "203.0.113.1:53", "--network", "udp"],
            "=> hijack-dns (rule[3])",
        ),
        (
            &["--destination", "203.0.113.1:53"],
            "=> outbound direct (route.final: no rule decided)",
        ),
        (
            &["--destination", "198.51.100.7:80"],
            "=> outbound other (rule[4])",
        ),
        (
            &["--destination", "203.0.113.1:9999"],
            "=> outbound direct (route.final: no rule decided)\n   to 203.0.113.1:8080",
        ),
    ];
    let mut wrong = Vec::new();
    for (flags, want) in table {
        let got = verdict(&explain(flags));
        if got != *want {
            wrong.push(format!("{flags:?}:\n  want {want:?}\n  got  {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
