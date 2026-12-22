//! Subscription fixtures adapted from `sing-box-forkop/parser/testdata` with addresses and
//! credentials replaced. What each reads as is kept next to it in
//! `<fixture>.expected.json`; `UPDATE_EXPECTED=1` writes those files anew.
#![cfg_attr(
    not(feature = "links"),
    allow(dead_code, reason = "most helpers serve the link tests")
)]

use std::path::PathBuf;

use ours_json::{Member, Node, Value};
use ours_mod_subscriptions::{Error, Parsed};

fn data(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

fn parse(content: &[u8]) -> Result<Parsed, Error> {
    ours_mod_subscriptions::parse(content, &|_| true)
}

fn render(parsed: &Parsed) -> String {
    let text = |value: &str| Node::new(Value::String(value.to_string()));
    let servers = parsed
        .servers
        .iter()
        .map(|server| {
            let mut members = vec![Member::new("name", text(&server.name))];
            if let Some(detour) = server.detour {
                members.push(Member::new("detour", text(&parsed.servers[detour].name)));
            }
            members.push(Member::new("outbound", server.outbound.clone()));
            Node::new(Value::Object(members))
        })
        .collect();
    let skipped = parsed
        .skipped
        .iter()
        .map(|skipped| {
            Node::new(Value::Object(vec![
                Member::new("label", text(&skipped.label)),
                Member::new("reason", text(&skipped.reason)),
            ]))
        })
        .collect();
    let groups: Vec<Node> = parsed
        .groups
        .iter()
        .map(|group| {
            let members = group
                .members
                .iter()
                .map(|member| match member {
                    ours_mod_subscriptions::Grouped::Server(index) => {
                        text(&parsed.servers[*index].name)
                    }
                    ours_mod_subscriptions::Grouped::Group(index) => {
                        text(&format!("group {}", parsed.groups[*index].name))
                    }
                })
                .collect();
            Node::new(Value::Object(vec![
                Member::new("name", text(&group.name)),
                Member::new("members", Value::Array(members)),
                Member::new("rank", group.rank.clone()),
            ]))
        })
        .collect();
    let mut document = vec![
        Member::new("format", text(parsed.format)),
        Member::new("servers", Value::Array(servers)),
    ];
    if !groups.is_empty() {
        document.push(Member::new("groups", Value::Array(groups)));
    }
    document.push(Member::new("skipped", Value::Array(skipped)));
    let document = Value::Object(document);
    ours_json::to_string_pretty(&document) + "\n"
}

/// Reads a fixture and compares what it reads as with the expected file.
fn fixture(name: &str) -> Parsed {
    let parsed = parse(&std::fs::read(data(name)).unwrap())
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    let rendered = render(&parsed);
    let expected = data(&format!("{name}.expected.json"));
    if std::env::var_os("UPDATE_EXPECTED").is_some() {
        std::fs::write(&expected, &rendered).unwrap();
    } else {
        let want = std::fs::read_to_string(&expected).unwrap_or_default();
        assert!(
            want == rendered,
            "{name} differs from {}; UPDATE_EXPECTED=1 writes it\n{rendered}",
            expected.display()
        );
    }
    parsed
}

fn names(parsed: &Parsed) -> Vec<&str> {
    parsed
        .servers
        .iter()
        .map(|server| server.name.as_str())
        .collect()
}

fn server(parsed: &Parsed, name: &str) -> String {
    let server = parsed
        .servers
        .iter()
        .find(|server| server.name == name)
        .unwrap_or_else(|| panic!("no server {name} in {:?}", names(parsed)));
    ours_json::to_string_pretty(&server.outbound)
        .split_whitespace()
        .collect()
}

fn skipped<'a>(parsed: &'a Parsed, label: &str) -> &'a str {
    parsed
        .skipped
        .iter()
        .find(|skipped| skipped.label.contains(label))
        .map_or("", |skipped| skipped.reason.as_str())
}

#[cfg(feature = "links")]
#[test]
fn share_links() {
    let parsed = fixture("links.txt");
    // XHTTP whose extra places the session and the padding elsewhere keeps its placements;
    // VMess is not implemented.
    assert_eq!(
        names(&parsed),
        [
            "🇹🇭Thailand",
            "sip002",
            "🇪🇪 Estonia",
            "🇷🇺XHTTP",
            "grpc",
            "websocket",
            "🇪🇺 Europe"
        ]
    );
    // The original Shadowsocks link encodes the whole of method:password@host:port.
    let legacy = server(&parsed, "🇹🇭Thailand");
    assert!(
        legacy.contains(r#""server":"ss1.example.test:21123""#)
            && legacy.contains(r#""method":"chacha20-ietf-poly1305""#),
        "{legacy}"
    );
    assert!(
        legacy.contains(r#""password":"00000000-0000-4000-8000-000000000001""#),
        "{legacy}"
    );
    let websocket = server(&parsed, "websocket");
    assert!(
        websocket.contains(r#""path":"/lovelive""#)
            && websocket.contains(r#""max_early_data":2048"#),
        "{websocket}"
    );
    assert!(server(&parsed, "🇷🇺XHTTP").contains(r#""session":{"placement":"query","key":"sid"}"#));
    assert!(
        skipped(&parsed, "vmess").contains("not supported"),
        "{:?}",
        parsed.skipped
    );
    assert!(
        skipped(&parsed, "juicity").contains("unsupported scheme"),
        "{:?}",
        parsed.skipped
    );
    assert!(
        skipped(&parsed, "ssr").contains("ShadowsocksR"),
        "{:?}",
        parsed.skipped
    );
}

#[test]
fn unrecognized_content_is_said_to_be() {
    assert_eq!(parse(b"just some text\n"), Err(Error::Unrecognized));
}

#[test]
fn an_empty_subscription_is_not_a_broken_one() {
    for content in ["[]", "{}", "  \n "] {
        assert!(
            matches!(parse(content.as_bytes()), Err(Error::Empty { .. })),
            "{content}"
        );
    }
}

#[cfg(feature = "links")]
#[test]
fn links_in_base64() {
    use base64::Engine as _;
    let content = std::fs::read(data("links.txt")).unwrap();
    let encoded = base64::engine::general_purpose::STANDARD.encode(&content);
    assert_eq!(parse(encoded.as_bytes()).unwrap(), parse(&content).unwrap());
}

#[cfg(feature = "links")]
#[test]
fn a_subscription_of_refused_servers_says_why() {
    match parse(b"vmess://e30=\nssr://abc\n") {
        Err(Error::NoneImported { skipped, .. }) => assert_eq!(skipped.len(), 2),
        other => panic!("{other:?}"),
    }
}

#[cfg(feature = "links")]
#[test]
fn a_protocol_this_build_lacks_is_left_out() {
    let parsed = ours_mod_subscriptions::parse(
        b"trojan://p@t.example:443#t\nss://YWVzLTI1Ni1nY206cGFzcw@s.example:8388#s\n",
        &|protocol| protocol != "trojan",
    )
    .unwrap();
    assert_eq!(names(&parsed), ["s"]);
    assert_eq!(parsed.skipped[0].reason, "protocol trojan is not built in");
}

#[cfg(feature = "xray")]
mod xray {
    use super::*;

    fn read(outbounds: &str) -> Parsed {
        parse(format!(r#"{{"outbounds": [{outbounds}]}}"#).as_bytes()).unwrap()
    }

    #[test]
    fn fixture_documents() {
        // One server per document, named by the remarks, beside a freedom and a blackhole; the
        // last document carries alternates for its routing rules, and only the first is dialed.
        // The first document's XHTTP pads in obfuscation mode and uploads with GET.
        let parsed = fixture("xray-documents.json");
        assert_eq!(
            names(&parsed),
            [
                "🇸🇪SWE-xhttp",
                "🇳🇱Neth-tcp",
                "🇫🇮 Finland",
                "🇫🇮 Finland YOUTUBE",
                "🇫🇮 Finland YOUTUBE-2"
            ]
        );
        assert!(server(&parsed, "🇫🇮 Finland").contains(r#""server":"fi.example.test:"#));
        let plain = server(&parsed, "🇳🇱Neth-tcp");
        assert!(
            !plain.contains("transport") && plain.contains(r#""alpn":["http/1.1"]"#),
            "{plain}"
        );
        assert!(server(&parsed, "🇸🇪SWE-xhttp").contains(r#""uplink":{"method":"GET"}"#));
    }

    #[test]
    fn only_the_stream_s_network_counts() {
        let parsed = read(
            r#"{"protocol": "vless", "tag": "template",
              "settings": {"vnext": [{"address": "ws.example.test", "port": 443, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]}]},
              "streamSettings": {"network": "ws", "security": "tls", "tlsSettings": {"serverName": "ws.example.test"},
                "wsSettings": {"host": "cdn.example.test", "path": "/ws"}, "tcpSettings": {"header": {"type": "none"}},
                "grpcSettings": {"serviceName": "leftover"}, "httpSettings": {"host": ["leftover.example.test"], "path": "/leftover"}}}"#,
        );
        let template = server(&parsed, "template");
        assert!(
            template.contains(r#""ws":{"path":"/ws","headers":{"Host":"cdn.example.test"}}"#),
            "{template}"
        );
    }

    #[test]
    fn security_decides_whether_there_is_tls() {
        let parsed = read(
            r#"{"protocol": "vless", "tag": "plaintext",
                "settings": {"vnext": [{"address": "plain.example.test", "port": 80, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]}]},
                "streamSettings": {"network": "tcp", "security": "none", "tlsSettings": {"serverName": "plain.example.test"}}},
               {"protocol": "vless", "tag": "reality",
                "settings": {"vnext": [{"address": "reality.example.test", "port": 443, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "flow": "xtls-rprx-vision"}]}]},
                "streamSettings": {"network": "raw", "security": "reality", "rawSettings": {"header": {"type": "none"}},
                  "realitySettings": {"serverName": "www.example.com", "publicKey": "public-key", "shortId": "abcd", "fingerprint": "firefox", "mldsa65Verify": "verify-key"}}}"#,
        );
        assert!(!server(&parsed, "plaintext").contains("tls"));
        let reality = server(&parsed, "reality");
        assert!(
            reality.contains(r#""public_key":"public-key""#)
                && reality.contains(r#""mldsa65_verify":"verify-key""#)
                && reality.contains(r#""sni":"www.example.com""#)
                && reality.contains("firefox"),
            "{reality}"
        );
    }

    #[test]
    fn chains_either_way_and_through_freedom() {
        let parsed = read(
            r#"{"protocol": "socks", "tag": "hop", "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}},
               {"protocol": "socks", "tag": "protocol-layer", "settings": {"servers": [{"address": "127.0.0.1", "port": 1081}]}, "proxySettings": {"tag": "hop"}},
               {"protocol": "socks", "tag": "transport-layer", "settings": {"servers": [{"address": "127.0.0.1", "port": 1082}]}, "proxySettings": {"tag": "hop", "transportLayer": true}},
               {"protocol": "freedom", "tag": "direct"},
               {"protocol": "socks", "tag": "through-freedom", "settings": {"servers": [{"address": "127.0.0.1", "port": 1083}]}, "streamSettings": {"sockopt": {"dialerProxy": "direct"}}},
               {"protocol": "socks", "tag": "external", "settings": {"servers": [{"address": "127.0.0.1", "port": 1084}]}, "streamSettings": {"sockopt": {"dialerProxy": "user-configured"}}}"#,
        );
        // A detour outside the subscription has nothing to reach here: the configuration's own
        // outbounds are not the subscription's to name.
        assert_eq!(
            names(&parsed),
            [
                "hop",
                "protocol-layer",
                "transport-layer",
                "through-freedom"
            ]
        );
        let detour = |name: &str| {
            parsed
                .servers
                .iter()
                .find(|server| server.name == name)
                .unwrap()
                .detour
                .map(|index| parsed.servers[index].name.as_str())
        };
        assert_eq!(detour("protocol-layer"), Some("hop"));
        assert_eq!(detour("transport-layer"), Some("hop"));
        assert_eq!(detour("through-freedom"), None);
    }

    #[test]
    fn plumbing_is_not_a_server() {
        let parsed = read(
            r#"{"protocol": "vless", "tag": "proxy", "settings": {"vnext": [{"address": "a.example.test", "port": 443, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]}]}},
               {"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}, {"protocol": "dns", "tag": "dns-out"},
               {"protocol": "socks", "tag": "through-blackhole", "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}, "proxySettings": {"tag": "block"}}"#,
        );
        assert_eq!(names(&parsed), ["proxy"]);
        assert_eq!(parsed.skipped.len(), 1);
        assert!(parsed.skipped[0].label.contains("through-blackhole"));
    }

    #[test]
    fn documents_are_named_by_their_remarks() {
        let server = |host: &str| {
            format!(
                r#"{{"protocol": "vless", "tag": "proxy", "settings": {{"vnext": [{{"address": "{host}", "port": 443, "users": [{{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}}]}}]}}}}"#
            )
        };
        let content = format!(
            r#"[{{"remarks": "Sweden", "outbounds": [{}]}}, {{"remarks": "Germany", "outbounds": [{}]}}, {{"outbounds": [{}]}}]"#,
            server("se.example.test"),
            server("de.example.test"),
            server("unnamed.example.test")
        );
        assert_eq!(
            names(&parse(content.as_bytes()).unwrap()),
            ["Sweden", "Germany", "proxy"]
        );
    }

    #[test]
    fn the_names_a_certificate_may_be_for_are_kept() {
        let parsed = read(
            r#"{"protocol": "vless", "tag": "proxy", "settings": {"vnext": [{"address": "a.example.test", "port": 443, "users": [{"id": "u"}]}]},
                "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "cdn.example", "verifyPeerCertByName": "real.example,other.example"}}}"#,
        );
        let proxy = server(&parsed, "proxy");
        assert!(
            proxy.contains(r#""sni":"cdn.example""#)
                && proxy.contains(r#""verify_names":["real.example","other.example"]"#),
            "{proxy}"
        );
    }

    #[test]
    fn what_cannot_be_represented_is_refused() {
        for outbound in [
            r#"{"protocol": "wireguard", "tag": "wg", "settings": {}}"#,
            r#"{"protocol": "vless", "tag": "masked", "settings": {"vnext": [{"address": "a.example.test", "port": 443, "users": [{"id": "u"}]}]}, "streamSettings": {"network": "tcp", "tcpSettings": {"header": {"type": "http"}}}}"#,
            r#"{"protocol": "vless", "tag": "flow", "settings": {"vnext": [{"address": "a.example.test", "port": 443, "users": [{"id": "u", "flow": "xtls-rprx-direct"}]}]}}"#,
            r#"{"protocol": "vless", "tag": "vision-ws", "settings": {"vnext": [{"address": "a.example.test", "port": 443, "users": [{"id": "u", "flow": "xtls-rprx-vision"}]}]}, "streamSettings": {"network": "ws", "security": "tls"}}"#,
            r#"{"protocol": "vless", "tag": "pair", "settings": {"vnext": [{"address": "a.example.test", "port": 443, "users": [{"id": "u"}]}, {"address": "b.example.test", "port": 443, "users": [{"id": "u"}]}]}}"#,
        ] {
            let parsed = read(&format!(
                r#"{outbound}, {{"protocol": "socks", "tag": "valid", "settings": {{"servers": [{{"address": "127.0.0.1", "port": 1080}}]}}}}"#
            ));
            assert_eq!(names(&parsed), ["valid"], "{outbound}");
            assert_eq!(parsed.skipped.len(), 1, "{outbound}: {:?}", parsed.skipped);
        }
    }

    #[test]
    fn hysteria_leaves_the_fingerprint_out() {
        let parsed = read(
            r#"{"protocol": "hysteria", "tag": "proxy", "settings": {"address": "hy2.example.test", "port": 9999, "version": 2},
                "streamSettings": {"network": "hysteria", "security": "tls", "hysteriaSettings": {"version": 2, "auth": "secret"},
                  "tlsSettings": {"serverName": "hy2.example.test", "fingerprint": "firefox", "alpn": ["h3"]}}}"#,
        );
        let proxy = server(&parsed, "proxy");
        assert!(
            proxy.contains(r#""password":"secret""#)
                && proxy.contains(r#""alpn":["h3"]"#)
                && !proxy.contains("utls"),
            "{proxy}"
        );
    }

    #[test]
    fn hysteria_salamander_with_a_packet_size_is_gecko() {
        let parsed = read(
            r#"{"protocol": "hysteria", "tag": "proxy", "settings": {"address": "hy2.example.test", "port": 9999, "version": 2},
                "streamSettings": {"network": "hysteria", "security": "tls", "hysteriaSettings": {"version": 2, "auth": "secret"},
                  "tlsSettings": {"serverName": "hy2.example.test"},
                  "finalmask": {"udp": [{"type": "salamander", "settings": {"password": "mask", "packetSize": "600-1100"}}]}}}"#,
        );
        let proxy = server(&parsed, "proxy");
        assert!(proxy.contains(r#""obfs":{"gecko":{"password":"mask","min_packet_size":600,"max_packet_size":1100}}"#), "{proxy}");
    }

    #[test]
    fn fingerprints_as_xray_reads_them() {
        let server_with = |tag: &str, stream: &str| {
            format!(
                r#"{{"protocol": "vless", "tag": "{tag}", "settings": {{"vnext": [{{"address": "a.example.test", "port": 443, "users": [{{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}}]}}]}}, "streamSettings": {stream}}}"#
            )
        };
        let parsed = read(
            &[
                server_with("none", r#"{"security": "tls", "tlsSettings": {"serverName": "a.example.test"}}"#),
                server_with("xray-name", r#"{"security": "tls", "tlsSettings": {"fingerprint": "HelloChrome_131"}}"#),
                server_with("unsafe", r#"{"security": "tls", "tlsSettings": {"fingerprint": "unsafe"}}"#),
                server_with("unknown", r#"{"security": "tls", "tlsSettings": {"fingerprint": "netscape"}}"#),
                server_with("ech", r#"{"security": "tls", "tlsSettings": {"echConfigList": "cloudflare-ech.com+https://1.1.1.1/dns-query"}}"#),
                server_with("reality-unknown", r#"{"security": "reality", "realitySettings": {"publicKey": "k", "fingerprint": "netscape"}}"#),
            ]
            .join(","),
        );
        assert_eq!(
            names(&parsed),
            ["none", "xray-name", "unsafe", "unknown", "ech"]
        );
        for (name, chrome) in [
            ("none", true),
            ("xray-name", true),
            ("unsafe", false),
            ("unknown", false),
            ("ech", true),
        ] {
            assert_eq!(
                server(&parsed, name).contains(r#""fingerprint":"chrome""#),
                chrome,
                "{name}"
            );
        }
        assert!(server(&parsed, "ech").contains(r#""query_server_name":"cloudflare-ech.com""#));
    }

    #[test]
    fn other_formats_are_not_xray() {
        assert_eq!(parse(br#"{"outbounds": [{"type": "socks", "tag": "box", "server": "127.0.0.1", "server_port": 1080}]}"#), Err(Error::Unrecognized));
        assert!(matches!(parse(br#"{"outbounds": [{"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}]}"#), Err(Error::Empty { format: "Xray" })));
    }
}

#[cfg(feature = "clash")]
mod clash {
    use super::*;

    #[test]
    fn fixture_proxies() {
        let parsed = fixture("clash-proxies.yaml");
        // VMess is not implemented; the rest are what the Go fork imports.
        assert_eq!(
            names(&parsed),
            [
                "🇪🇪 Estonia #1",
                "🇸🇬 Singapore",
                "🇺🇸 Los Angeles",
                "🇩🇪 Frankfurt hop",
                "🇳🇱 Amsterdam relay",
                "Direct chain"
            ]
        );
        // A key the protocol does not define changes nothing, and Clash ignores it as well.
        assert!(server(&parsed, "🇪🇪 Estonia #1").contains(r#""short_id":"f4350eccd241d607""#));
        let singapore = server(&parsed, "🇸🇬 Singapore");
        assert!(
            singapore.contains(r#""server":"sg.example.test:8388""#)
                && singapore.contains(r#""method":"chacha20-ietf-poly1305""#),
            "{singapore}"
        );
        assert!(!server(&parsed, "🇺🇸 Los Angeles").contains("transport"));
        // Clash counts the hop interval in seconds and writes the speeds with a unit.
        let hop = server(&parsed, "🇩🇪 Frankfurt hop");
        assert!(
            hop.contains(r#""interval":"30s""#)
                && hop.contains(r#""up_mbps":50"#)
                && hop.contains(r#""down_mbps":200"#),
            "{hop}"
        );
        assert!(hop.contains(r#""hop":{"ports":["20000:30000"]"#), "{hop}");
        // A chain keeps its base; through the entry that stands for a plain connection is no
        // detour at all.
        let detour = |name: &str| {
            parsed
                .servers
                .iter()
                .find(|server| server.name == name)
                .unwrap()
                .detour
                .map(|index| parsed.servers[index].name.as_str())
        };
        assert_eq!(detour("🇳🇱 Amsterdam relay"), Some("🇪🇪 Estonia #1"));
        assert_eq!(detour("Direct chain"), None);
        for (name, reason) in [
            ("TUIC v4 node", "TUIC v4"),
            ("SOCKS over TLS", "SOCKS over TLS"),
            ("ShadowTLS node", "shadow-tls-opts"),
            ("HTTP masquerade", "vmess"),
            ("Tokyo ws", "vmess"),
        ] {
            assert!(
                skipped(&parsed, name).contains(reason),
                "{name}: {:?}",
                parsed.skipped
            );
        }
    }

    #[test]
    fn chains_without_their_base_are_left_out() {
        let parsed = parse(
            b"proxies:
  - { name: base, type: socks5, server: 127.0.0.1, port: 1080, tls: true }
  - { name: chained, type: socks5, server: 127.0.0.1, port: 1081, dialer-proxy: base }
  - { name: chained-twice, type: socks5, server: 127.0.0.1, port: 1082, dialer-proxy: chained }
  - { name: leaf, type: socks5, server: 127.0.0.1, port: 1084 }
",
        )
        .unwrap();
        assert_eq!(names(&parsed), ["leaf"]);
        for name in ["chained", "chained-twice"] {
            assert!(
                !skipped(&parsed, name).is_empty(),
                "{name}: {:?}",
                parsed.skipped
            );
        }
    }

    #[test]
    fn hysteria2_gecko() {
        let parsed = parse(
            b"proxies:
  - name: gecko
    type: hysteria2
    server: g.example
    port: 443
    password: secret
    obfs: gecko
    obfs-password: mask
",
        )
        .unwrap();
        let gecko = server(&parsed, "gecko");
        assert!(
            gecko.contains(r#""obfs":{"gecko":{"password":"mask"}}"#),
            "{gecko}"
        );
    }

    #[test]
    fn shadowsocks_plugins_the_outbound_builds_in_are_kept() {
        let parsed = parse(
            b"proxies:
  - { name: obfs, type: ss, server: 127.0.0.1, port: 1, cipher: aes-256-gcm, password: p, plugin: obfs, plugin-opts: { mode: tls, host: bing.com } }
  - { name: v2ray, type: ss, server: 127.0.0.1, port: 2, cipher: aes-256-gcm, password: p, plugin: v2ray-plugin, plugin-opts: { mode: websocket, host: a.example, tls: true, mux: true } }
  - { name: quic, type: ss, server: 127.0.0.1, port: 3, cipher: aes-256-gcm, password: p, plugin: v2ray-plugin, plugin-opts: { mode: quic } }
",
        )
        .unwrap();
        assert_eq!(names(&parsed), ["obfs", "v2ray"]);
        assert!(
            server(&parsed, "obfs")
                .contains(r#""plugin":{"obfs-local":"obfs=tls;obfs-host=bing.com"}"#),
            "{}",
            server(&parsed, "obfs")
        );
        assert!(
            skipped(&parsed, "quic").contains("unsupported v2ray-plugin mode: quic"),
            "{:?}",
            parsed.skipped
        );
    }

    #[test]
    fn anchors_and_merge_keys_are_read() {
        let parsed = parse(
            b"common: &common
  type: trojan
  port: 443
  password: secret
proxies:
  - <<: *common
    name: one
    server: one.example
  - <<: *common
    name: two
    server: two.example
    port: 8443
",
        )
        .unwrap();
        assert_eq!(names(&parsed), ["one", "two"]);
        assert!(server(&parsed, "two").contains(r#""server":"two.example:8443""#));
    }

    #[test]
    fn host_settings_are_not_taken_from_a_subscription() {
        let text = "proxies:\n  - {name: a, type: trojan, server: a.test, port: 443, password: p, interface-name: eth9, routing-mark: 4660, ca: /etc/ca.pem, certificate: /etc/c.pem, private-key: /etc/k.pem}\n";
        let parsed = parse(text.as_bytes()).unwrap();
        let server = server(&parsed, "a");
        for local in ["eth9", "4660", "/etc/"] {
            assert!(!server.contains(local), "{local} in {server}");
        }
    }

    #[test]
    fn address_that_is_no_host_is_left_out() {
        let text = "proxies:\n  - {name: a, type: ss, server: 'a.test:b', port: 443, cipher: aes-256-gcm, password: p}\n  - {name: b, type: ss, server: '::1', port: 443, cipher: aes-256-gcm, password: p}\n";
        let parsed = parse(text.as_bytes()).unwrap();
        assert_eq!(names(&parsed), ["b"]);
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn chain_that_loops_is_left_out() {
        let text = "proxies:\n  - {name: a, type: ss, server: a.test, port: 443, cipher: aes-256-gcm, password: p, dialer-proxy: b}\n  - {name: b, type: ss, server: b.test, port: 443, cipher: aes-256-gcm, password: p, dialer-proxy: a}\n  - {name: c, type: ss, server: c.test, port: 443, cipher: aes-256-gcm, password: p, dialer-proxy: c}\n  - {name: d, type: ss, server: d.test, port: 443, cipher: aes-256-gcm, password: p}\n";
        let parsed = parse(text.as_bytes()).unwrap();
        assert_eq!(names(&parsed), ["d"]);
        assert_eq!(parsed.skipped.len(), 3);
    }

    #[test]
    fn in_base64_and_empty() {
        use base64::Engine as _;
        let content = std::fs::read(data("clash-proxies.yaml")).unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(&content);
        assert_eq!(parse(encoded.as_bytes()).unwrap().servers.len(), 6);
        assert!(matches!(
            parse(b"proxies: []\nrules: []\n"),
            Err(Error::Empty { format: "Clash" })
        ));
        match parse(b"proxies:\n  - {name: v4, type: tuic, server: a.example.test, port: 443, token: legacy}\n") {
            Err(Error::NoneImported { skipped, .. }) => assert!(skipped[0].reason.contains("TUIC v4"), "{skipped:?}"),
            other => panic!("{other:?}"),
        }
    }
}
