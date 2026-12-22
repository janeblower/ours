use std::path::{Path, PathBuf};

use ours_native_config::load;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

use crate::common;
use common::decoders;

fn load_text(source: &str) -> Result<ours_api::config::Config, String> {
    load(source, &decoders()).map_err(|error| error.located(source.as_bytes()))
}

#[test]
fn a_value_written_as_a_variable_is_taken_from_the_environment() {
    let path = std::env::var("PATH").unwrap();
    let config = load_text(
        "outbounds:\n  s:\n    shadowsocks:\n      server: 192.0.2.1:8388\n      method: chacha20-ietf-poly1305\n      password: ${PATH}\nroute:\n  final:\n    outbound: s\n",
    )
    .unwrap();
    let Some(ours_json::Value::Object(fields)) = config.outbounds[0].1.canonical_of("shadowsocks")
    else {
        panic!("no shadowsocks block");
    };
    let password = fields.iter().find(|field| field.key == "password").unwrap();
    assert_eq!(
        password.value.value,
        ours_json::Value::String(path),
        "the password is not $PATH"
    );
    let error = load_text(
        "outbounds:\n  d:\n    direct:\n    dial:\n      interface: ${OURS_NO_SUCH_VARIABLE}\nroute:\n  final:\n    outbound: d\n",
    )
    .unwrap_err();
    assert!(
        error.contains("5:18")
            && error.contains("`${OURS_NO_SUCH_VARIABLE}`: the environment has no such variable"),
        "{error}"
    );
}

/// Configurations of every shape sing-box 1.14.4 accepts, written natively: each one loads.
#[test]
fn the_corpus_loads() {
    let mut paths: Vec<PathBuf> =
        std::fs::read_dir(root().join("crates/native-config/tests/corpus"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
    paths.sort();
    assert!(
        paths.len() > 200,
        "the corpus is missing: {} files",
        paths.len()
    );
    let failures: Vec<String> = paths
        .iter()
        .filter_map(|path| {
            let text = std::fs::read_to_string(path).unwrap();
            load_text(&text)
                .err()
                .map(|error| format!("{}: {error}", path.file_name().unwrap().to_string_lossy()))
        })
        .collect();
    assert!(
        failures.is_empty(),
        "{} of the corpus failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn vless_ws(extra: &str) -> String {
    format!(
        "outbounds:
  proxy:
    vless:
      server: a.example:443
      uuid: bf000d23-0752-40b4-affe-68f7707a9661
      transport:
        ws:
          path: /x
{extra}route:
  final:
    outbound: proxy
"
    )
}

/// The transport block goes to its module, not into the sing-box options; what the module
/// refuses, or a kind left out of the build, is an error at its place in the file.
#[test]
fn a_transport_is_decoded_by_its_module() {
    let options = load_text(&vless_ws("")).unwrap();
    let (_, blocks) = &options.outbounds[0];
    let transport = ours_json::to_string_pretty(blocks.canonical_of("transport").unwrap());
    assert!(
        transport
            .split_whitespace()
            .collect::<String>()
            .starts_with(r#"{"ws":{"path":"/x""#),
        "{transport}"
    );

    let error = load_text(&vless_ws("          paths: /y\n")).unwrap_err();
    assert!(
        error.starts_with("9:") && error.contains("unknown field `paths`, did you mean `path`?"),
        "{error}"
    );

    let vless = (
        "outbounds",
        "vless",
        ours_config::dialer::<common::option::VLESSOutboundOptions>
            as ours_api::config::BlockDecoder,
    );
    let unbuilt =
        ours_native_config::Decoders::new(vec![vless], vec![("transport", "ws", "transport-ws")]);
    let source = vless_ws("");
    let error = load(&source, &unbuilt)
        .unwrap_err()
        .located(source.as_bytes());
    assert!(
        error
            .contains("transport `ws` is not built in (feature `transport-ws`); available: (none)"),
        "{error}"
    );
}

/// A block the type does not take is refused where it is written.
#[test]
fn a_block_the_type_does_not_take_is_refused() {
    let source = "outbounds:
  proxy:
    shadowsocks:
      server: a.example:443
      method: aes-128-gcm
      password: x
      transport:
        ws:
route:
  final:
    outbound: proxy
";
    let decoders = decoders().with_takes(vec![
        ("outbounds", "shadowsocks", &[]),
        ("outbounds", "vless", &["transport"]),
    ]);
    let error = load(source, &decoders)
        .unwrap_err()
        .located(source.as_bytes());
    assert!(
        error.starts_with("7:7:")
            && error.contains("outbound `proxy`: `shadowsocks` takes no `transport` block"),
        "{error}"
    );
    let vless = vless_ws("");
    assert!(load(&vless, &decoders).is_ok());
}

/// `mux` goes to its module: an outbound names the protocol by key, an inbound takes it plain.
#[test]
fn mux_is_decoded_by_its_module() {
    let source = "inbounds:
  in:
    vless:
      listen: 127.0.0.1:443
      users:
        - uuid: bf000d23-0752-40b4-affe-68f7707a9661
      mux:
        padding: true
outbounds:
  proxy:
    vless:
      server: a.example:443
      uuid: bf000d23-0752-40b4-affe-68f7707a9661
      mux:
        smux:
          max_streams: 8
route:
  final:
    outbound: proxy
";
    let options = load_text(source).unwrap();
    let outbound = options.outbounds[0]
        .1
        .get::<ours_api::mux::Client>("mux")
        .unwrap();
    assert!(!outbound.0.cool());
    let inbound = &options.inbounds[0].1;
    assert!(
        inbound
            .get::<ours_api::mux::Server>("mux")
            .unwrap()
            .0
            .is_ok()
    );
    let Some(ours_json::Value::Object(mux)) = inbound.canonical_of("mux") else {
        panic!("an inbound `mux` block")
    };
    assert!(mux.iter().any(
        |member| member.key == "padding" && member.value.value == ours_json::Value::Bool(true)
    ));
    let view = common::view::sing_box(&options);
    let Some(common::view::OutboundOptions::VLESS(vless)) = &view.outbounds[0].options else {
        panic!("a vless outbound")
    };
    let multiplex = vless.multiplex.as_ref().unwrap();
    assert!(multiplex.enabled && multiplex.protocol == "smux" && multiplex.max_streams == 8);

    let vless = (
        "inbounds",
        "vless",
        ours_config::listener::<common::option::VLESSInboundOptions>
            as ours_api::config::BlockDecoder,
    );
    let unbuilt = ours_native_config::Decoders::new(
        vec![vless],
        vec![("mux", "inbound", "mux"), ("mux", "smux", "mux")],
    );
    let error = load(source, &unbuilt)
        .unwrap_err()
        .located(source.as_bytes());
    assert!(
        error.contains("`mux` is not built in (feature `mux`); available: (none)"),
        "{error}"
    );
}

/// `tls` goes to its module, as the side of the entity takes it.
#[test]
fn tls_is_decoded_by_its_module() {
    let source = vless_ws("").replace(
        "      transport:\n        ws:\n          path: /x\n",
        "      tls:\n        sni: example.com\n        utls:\n          fingerprint: chrome\n",
    );
    let options = load_text(&source).unwrap();
    let tls = options.outbounds[0]
        .1
        .get::<ours_tls_options::OutboundTLSOptions>("tls")
        .unwrap();
    assert!(tls.server_name == "example.com" && tls.utls.is_some());

    let error = load_text(&source.replace("sni:", "server_name:")).unwrap_err();
    assert!(error.contains("tls: the server name is `sni`"), "{error}");
}

/// Route rules are read by the module of the rules; a build without it says so where they are.
#[test]
fn route_rules_are_read_by_their_module() {
    let source = "outbounds:\n  direct:\n    direct:\nroute:\n  rules:\n    - match:\n        port: 53\n      to: hijack-dns\n  final:\n    outbound: direct\n";
    let options = load_text(source).unwrap();
    assert_eq!(
        options
            .sections
            .get::<Vec<ours_mod_router::options::Rule>>("route.rules")
            .unwrap()
            .len(),
        1
    );

    let direct = (
        "outbounds",
        "direct",
        ours_config::dialer::<ours_config::options::DirectOutboundOptions>
            as ours_api::config::BlockDecoder,
    );
    let unbuilt = ours_native_config::Decoders::new(
        vec![direct],
        vec![("sections", "route.rules", "router")],
    );
    let error = load(source, &unbuilt)
        .unwrap_err()
        .located(source.as_bytes());
    assert!(
        error.starts_with("5:")
            && error.contains("`route.rules` is not built in (feature `router`)"),
        "{error}"
    );
}

#[test]
fn a_condition_of_another_module_is_read_by_it() {
    let source = "outbounds:
  direct:
    direct:
dns:
  upstreams:
    local:
      local:
  rules:
    - match:
        user_id: [1000, 1001]
      to:
        upstream: local
  final:
    upstream: local
route:
  rules:
    - match:
        port: 443
        process_name: [curl, wget]
      to:
        outbound: direct
    - match:
        any:
          - process_path_regex: ^/opt/
          - user: alice
      to: block
  final:
    outbound: direct
";
    let options = load_text(source).unwrap();
    let rules = options
        .sections
        .get::<Vec<ours_mod_router::options::Rule>>("route.rules")
        .unwrap();
    let compiled = ours_mod_router::compile(rules, &Default::default()).unwrap();
    assert_eq!(compiled.describe(0), "port=443 process_name=[curl wget]");
    assert_eq!(
        compiled.describe(1),
        "process_path_regex=^/opt/ || user=alice"
    );
    let dns = options
        .sections
        .get::<ours_dns_types::options::DNSOptions>("dns")
        .unwrap();
    ours_mod_router::compile_dns(&dns.raw.rules, &Default::default()).unwrap();

    // A change of the condition's value is a change of the rules.
    let other = load_text(&source.replace("[curl, wget]", "[curl]")).unwrap();
    assert_ne!(
        options.sections.canonical_of("route.rules"),
        other.sections.canonical_of("route.rules")
    );

    let error = load_text(&source.replace("^/opt/", "(")).unwrap_err();
    assert!(
        error.starts_with("24:") && error.contains("process_path_regex: parse expression 0"),
        "{error}"
    );
    let error = load_text(&source.replace("user_id: [1000, 1001]", "package_name: com.example"))
        .unwrap_err();
    assert!(
        error.starts_with("10:") && error.contains("package_name: only supported on Android"),
        "{error}"
    );

    let error = load(source, &common::decoders_of(false))
        .unwrap_err()
        .located(source.as_bytes());
    assert!(
        error.starts_with("10:")
            && error.contains("condition `user_id` is not built in (feature `rule-process`)"),
        "{error}"
    );
}

/// What only one source of a rule-set has is written inside that source's block.
#[test]
fn rule_set_fields_belong_to_their_source() {
    let with = |rule_set: &str| {
        format!(
            "outbounds:\n  direct:\n    direct:\nrule_sets:\n  s:\n{rule_set}route:\n  final:\n    outbound: direct\n"
        )
    };
    load_text(&with(
        "    remote:\n      url: https://a.example/s.srs\n      update: 1h\n      via: direct\n",
    ))
    .unwrap();
    load_text(&with(
        "    file:\n      path: s.list\n      format: source\n",
    ))
    .unwrap();
    let error = load_text(&with(
        "    remote: https://a.example/s.srs\n    update: 1h\n",
    ))
    .unwrap_err();
    assert!(
        error.contains("`update` belongs inside the `remote` block"),
        "{error}"
    );
    let error = load_text(&with("    file: s.list\n    format: source\n")).unwrap_err();
    assert!(
        error.contains("`format` belongs inside the `file` block"),
        "{error}"
    );
    let error = load_text(&with("    file:\n      path: s.srs\n      via: direct\n")).unwrap_err();
    assert!(error.contains("file: unknown field `via`"), "{error}");
    load_text(&with(
        "    file:\n      path: geosite.dat\n      category: [cn, google@cn]\n",
    ))
    .unwrap();
    load_text(&with("    remote:\n      url: https://a.example/geoip\n      format: dat\n      category: \"!cn\"\n")).unwrap();
    let error = load_text(&with("    file: geosite.dat\n")).unwrap_err();
    assert!(error.contains("a dat rule-set needs `category`"), "{error}");
    let error = load_text(&with("    file:\n      path: s.srs\n      category: cn\n")).unwrap_err();
    assert!(
        error.contains("`category` is for the dat format"),
        "{error}"
    );
}

/// Protocol fields that only mean something together are a block; sing-box's flat names say
/// where they went.
#[test]
fn protocol_fields_that_go_together_are_blocks() {
    let with = |outbound: &str| {
        format!("outbounds:\n  proxy:\n{outbound}route:\n  final:\n    outbound: proxy\n")
    };
    let hysteria2 = "    hysteria2:\n      server: a.example:443\n      password: p\n";
    load_text(&with(&format!("{hysteria2}      hop:\n        ports: [\"20000:30000\"]\n        interval: 30s\n      obfs:\n        salamander:\n          password: o\n"))).unwrap();
    let error = load_text(&with(&format!("{hysteria2}      hop_interval: 30s\n"))).unwrap_err();
    assert!(
        error.contains("`hop_interval` is `hop.interval`"),
        "{error}"
    );
    let error = load_text(&with(&format!(
        "{hysteria2}      obfs:\n        type: salamander\n"
    )))
    .unwrap_err();
    assert!(
        error.contains("obfs: the kind is the key, no `type`"),
        "{error}"
    );
    let error = load_text(&with(&format!(
        "{hysteria2}      obfs:\n        salamander:\n          password: o\n          pasword: o\n"
    )))
    .unwrap_err();
    assert!(error.contains("pasword"), "{error}");

    let shadowsocks = "    shadowsocks:\n      server: a.example:8388\n      method: aes-128-gcm\n      password: p\n";
    load_text(&with(&format!(
        "{shadowsocks}      plugin:\n        obfs-local: obfs=http\n"
    )))
    .unwrap();
    let error = load_text(&with(&format!(
        "{shadowsocks}      plugin:\n        obfs-local:\n      plugin_opts: obfs=http\n"
    )))
    .unwrap_err();
    assert!(
        error.contains("`plugin_opts` is the value in `plugin: {<name>: <options>}`"),
        "{error}"
    );

    let vless = "    vless:\n      server: a.example:443\n      uuid: bf000d23-0752-40b4-affe-68f7707a9661\n";
    let key = "mlkem768x25519plus.native.0rtt.dr0bPBjsO6yJD8rsajizkW11-PpxIprDIXSCf5r5t2A";
    load_text(&with(&format!("{vless}      encryption: {key}\n"))).unwrap();
    load_text(&with(&format!(
        "{vless}      encryption:\n        key: {key}\n        cipher: chacha20-poly1305\n"
    )))
    .unwrap();
    let error = load_text(&with(&format!(
        "{vless}      encryption: {key}\n      encryption_cipher: auto\n"
    )))
    .unwrap_err();
    assert!(
        error.contains("`encryption_cipher` is `encryption.cipher`"),
        "{error}"
    );
}

/// Dial fields that only mean something together are a block; an inbound's socket options are
/// its `listener` block, with the same `tcp` and `udp` blocks.
#[test]
fn dial_fields_that_go_together_are_blocks() {
    let with = |dial: &str, route: &str| {
        format!(
            "inbounds:\n  in:\n    socks:\n      listen: 127.0.0.1:1080\n    listener:\n      interface: lo\n      tcp:\n        keep_alive: false\n      udp:\n        timeout: 1m\noutbounds:\n  direct:\n    direct:\n    dial:\n{dial}route:\n{route}  final:\n    outbound: direct\n"
        )
    };
    let dial = "      interfaces:\n        strategy: fallback\n        type: [wifi]\n        fallback: [cellular]\n      bind:\n        inet4: 192.0.2.1\n        no_port: true\n      tcp:\n        fast_open: false\n        keep_alive:\n          idle: 5m\n          interval: 15s\n      udp:\n        fragment: true\n";
    load_text(&with(dial, "  auto_detect_interface: true\n  dial:\n    interface: eth0\n    interfaces:\n      strategy: default\n")).unwrap();
    for (flat, hint) in [
        (
            "      network_strategy: default\n",
            "`network_strategy` is `interfaces.strategy`",
        ),
        (
            "      inet4_bind_address: 192.0.2.1\n",
            "`inet4_bind_address` is `bind.inet4`",
        ),
        (
            "      tcp_keep_alive: 5m\n",
            "`tcp_keep_alive` is `tcp.keep_alive.idle`",
        ),
        (
            "      disable_tcp_keep_alive: true\n",
            "`disable_tcp_keep_alive` is `tcp.keep_alive: false`",
        ),
        (
            "      keep_alive: false\n",
            "`keep_alive` is `tcp.keep_alive`",
        ),
        (
            "      udp_fragment: true\n",
            "`udp_fragment` is `udp.fragment`",
        ),
        (
            "      tcp:\n        keep_alive: true\n",
            "keep_alive: `false`, or the block `{idle, interval}`",
        ),
    ] {
        let error = load_text(&with(flat, "")).unwrap_err();
        assert!(error.contains(hint), "{flat}: {error}");
    }
    let error = load_text(&with(
        "      connect_timeout: 1s\n",
        "  default_network_strategy: default\n",
    ))
    .unwrap_err();
    assert!(
        error.contains("`default_network_strategy` is `dial.interfaces.strategy`"),
        "{error}"
    );
    let error = load_text(&with(
        "      connect_timeout: 1s\n",
        "  default_interface: eth0\n",
    ))
    .unwrap_err();
    assert!(
        error.contains("`default_interface` is `dial.interface`"),
        "{error}"
    );

    let inbound = |protocol: &str, listener: &str| {
        format!(
            "inbounds:\n  in:\n    socks:\n      listen: 127.0.0.1:1080\n{protocol}{listener}outbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n"
        )
    };
    let error = load_text(&inbound("      interface: lo\n", "")).unwrap_err();
    assert!(
        error.contains("`interface` belongs in the inbound's `listener` block"),
        "{error}"
    );
    let error = load_text(&inbound("      udp_timeout: 1m\n", "")).unwrap_err();
    assert!(
        error.contains("`udp_timeout` belongs in the inbound's `listener` block"),
        "{error}"
    );
    let error = load_text(&inbound("", "    listener:\n      users: []\n")).unwrap_err();
    assert!(error.contains("listener: unknown field `users`"), "{error}");
}

/// `tcp.congestion` is one block member on every side: listener, dial and `route.dial`.
#[test]
fn congestion_control_is_a_tcp_block_member() {
    let with = |dial: &str, route: &str| {
        format!(
            "inbounds:\n  in:\n    socks:\n      listen: 127.0.0.1:1080\n    listener:\n      tcp:\n        congestion: cubic\noutbounds:\n  direct:\n    direct:\n    dial:\n{dial}route:\n{route}  final:\n    outbound: direct\n"
        )
    };
    let loaded = load_text(&with(
        "      tcp:\n        congestion: reno\n",
        "  dial:\n    tcp:\n      congestion: bbr\n",
    ))
    .unwrap();
    let json: String = ours_json::to_string_pretty(&ours_codec::Encode::encode(
        &common::view::sing_box(&loaded),
    ))
    .split_whitespace()
    .collect();
    for expected in [
        r#""listener":{"tcp":{"congestion":"cubic"}}"#,
        r#""tcp":{"congestion":"reno"}"#,
        r#""dial":{"tcp":{"congestion":"bbr"}}"#,
    ] {
        assert!(json.contains(expected), "{expected}: {json}");
    }
    let error = load_text(&with("      tcp_congestion: reno\n", "")).unwrap_err();
    assert!(
        error.contains("`tcp_congestion` is `tcp.congestion`"),
        "{error}"
    );
    let error = load_text(&with(
        "      connect_timeout: 1s\n",
        "  default_tcp_congestion: bbr\n",
    ))
    .unwrap_err();
    assert!(
        error.contains("`default_tcp_congestion` is `dial.tcp.congestion`"),
        "{error}"
    );
}

#[test]
fn the_half_close_timeout_is_a_route_member() {
    let loaded = load_text("outbounds:\n  direct:\n    direct:\nroute:\n  tcp_half_close_timeout: 1h\n  final:\n    outbound: direct\n").unwrap();
    let json: String = ours_json::to_string_pretty(&ours_codec::Encode::encode(
        &common::view::sing_box(&loaded),
    ))
    .split_whitespace()
    .collect();
    assert!(
        json.contains(r#""tcp_half_close_timeout":"1h0m0s""#),
        "{json}"
    );
}

/// A rule's `options` are written as the outbound's `dial` and `tls` are: `override: host:port`,
/// `interfaces`, `udp` and `tls` blocks, `fallback_delay` a duration.
#[test]
fn rule_options_are_blocks() {
    let with = |options: &str| {
        format!(
            "outbounds:\n  direct:\n    direct:\nroute:\n  rules:\n    - match:\n        port: 53\n      do:\n        options:\n{options}    - match:\n        port: 53\n      to:\n        outbound: direct\n  final:\n    outbound: direct\n"
        )
    };
    let options = "          override: 1.1.1.1:53\n          interfaces:\n            strategy: hybrid\n          fallback_delay: 300ms\n          udp:\n            timeout: 1m\n            connect: true\n";
    let json: String = ours_json::to_string_pretty(&ours_codec::Encode::encode(
        &common::view::sing_box(&load_text(&with(options)).unwrap()),
    ))
    .split_whitespace()
    .collect();
    for expected in [
        r#""override_address":"1.1.1.1""#,
        r#""override_port":53"#,
        r#""interfaces":{"strategy":"hybrid"}"#,
        r#""fallback_delay":300"#,
        r#""udp":{"connect":true,"timeout":"1m0s"}"#,
    ] {
        assert!(json.contains(expected), "{expected}: {json}");
    }
    load_text(&with("          override: \":53\"\n")).unwrap();
    for (flat, hint) in [
        (
            "          override_port: 53\n",
            "`override_port` is `override: host:port`",
        ),
        (
            "          udp_timeout: 1m\n",
            "`udp_timeout` is `udp.timeout`",
        ),
        (
            "          network_type: [wifi]\n",
            "`network_type` is `interfaces.type`",
        ),
        (
            "          tls_spoof: a.example\n",
            "`tls_spoof` is `tls.spoof.sni`",
        ),
        (
            "          fallback_delay: 300\n",
            "fallback_delay: a duration, as `300ms`",
        ),
    ] {
        let error = load_text(&with(flat)).unwrap_err();
        assert!(error.contains(hint), "{flat}: {error}");
    }
}

/// A DNS upstream's `dial` is the outbound's.
#[test]
fn a_dns_upstream_dials_as_an_outbound() {
    let with = |dial: &str| {
        format!(
            "outbounds:\n  direct:\n    direct:\ndns:\n  upstreams:\n    router:\n      udp: 192.168.1.1\n      dial:\n{dial}  final:\n    upstream: router\nroute:\n  final:\n    outbound: direct\n"
        )
    };
    load_text(&with("        interface: eth0\n        tcp:\n          keep_alive: false\n        bind:\n          inet4: 192.0.2.1\n")).unwrap();
    let error = load_text(&with("        inet4_bind_address: 192.0.2.1\n")).unwrap_err();
    assert!(
        error.contains("`inet4_bind_address` is `bind.inet4`"),
        "{error}"
    );
    let error = load_text(&with("        bind_interface: eth0\n")).unwrap_err();
    assert!(
        error.contains("`bind_interface` is `interface` here"),
        "{error}"
    );
    let beside = |member: &str| {
        format!(
            "outbounds:\n  direct:\n    direct:\ndns:\n  upstreams:\n    router:\n      udp: 192.168.1.1\n      {member}\n  final:\n    upstream: router\nroute:\n  final:\n    outbound: direct\n"
        )
    };
    for (member, hint) in [
        ("detour: direct", "`detour` is `via`"),
        ("interface: eth0", "`interface` belongs in the `dial` block"),
    ] {
        let error = load_text(&beside(member)).unwrap_err();
        assert!(error.contains(hint), "{member}: {error}");
    }
}

/// An HTTP client dials only through `detour`: other dial options are refused when loaded.
#[test]
fn an_http_client_takes_only_a_detour() {
    let with = |client: &str| {
        format!(
            "outbounds:\n  direct:\n    direct:\nhttp_clients:\n  lists:\n    {client}\nroute:\n  final:\n    outbound: direct\n"
        )
    };
    load_text(&with("detour: direct")).unwrap();
    let error = load_text(&with("interface: eth0")).unwrap_err();
    assert!(error.contains("unknown field `interface`"), "{error}");
}

/// What only one protocol has stays in its block under its own name, without sing-box's or
/// Xray's prefixes; the shared `quic` block is the same for every protocol over QUIC.
#[test]
fn protocol_settings_lose_their_prefixes() {
    let with = |inbound: &str, outbound: &str| {
        format!(
            "inbounds:\n  in:\n{inbound}outbounds:\n  proxy:\n{outbound}  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n"
        )
    };
    let socks = "    socks:\n      listen: 127.0.0.1:1080\n";
    let direct = "    direct:\n";
    let accepted = [
        (
            "    direct:\n      listen: 127.0.0.1:5353\n      override: 1.1.1.1:53\n",
            direct,
        ),
        (
            "    trojan:\n      listen: 127.0.0.1:443\n      fallbacks:\n        - server: 127.0.0.1:80\n        - alpn: h2\n          server: 81\n",
            direct,
        ),
        (
            "    shadowtls:\n      listen: 127.0.0.1:443\n      version: 3\n      users:\n        - name: a\n          password: p\n      handshake:\n        server: a.example:443\n        by_sni:\n          b.example:\n            server: b.example:443\n",
            direct,
        ),
        (
            "    tproxy:\n      listen: 127.0.0.1:7895\n      nat:\n        max_flows: 16\n",
            direct,
        ),
        (
            socks,
            "    tuic:\n      server: a.example:443\n      uuid: bf000d23-0752-40b4-affe-68f7707a9661\n      relay: stream\n      quic:\n        idle_timeout: 30s\n",
        ),
        (
            socks,
            "    hysteria:\n      server: a.example:443\n      up_mbps: 10\n      down_mbps: 10\n      obfs:\n        xplus:\n          password: o\n",
        ),
        (
            socks,
            "    anytls:\n      server: a.example:443\n      password: p\n      idle_session:\n        timeout: 30s\n        min: 1\n",
        ),
        (
            socks,
            "    hysteria2:\n      server: a.example\n      password: p\n      hop:\n        ports: ['1000:2000']\n        interval: 30s\n      obfs:\n        salamander:\n          password: o\n",
        ),
        (
            socks,
            "    vless:\n      server: a.example:443\n      uuid: bf000d23-0752-40b4-affe-68f7707a9661\n      transport:\n        xhttp:\n          padding: 100\n          posts:\n            max_bytes: 1000000\n            min_interval: 30ms\n          xmux:\n            max_connections: 2\n            max_reusable: 30m\n",
        ),
    ];
    for (inbound, outbound) in accepted {
        if let Err(error) = load_text(&with(inbound, outbound)) {
            panic!("{inbound}{outbound}: {error}");
        }
    }
    let refused = [
        (
            "    direct:\n      listen: 127.0.0.1:5353\n      override_port: 53\n",
            direct,
            "`override_port` is `override: host:port`",
        ),
        (
            "    trojan:\n      listen: 127.0.0.1:443\n      fallback_for_alpn: {}\n",
            direct,
            "`fallback_for_alpn` is a rule of `fallbacks`",
        ),
        (
            "    tproxy:\n      listen: 127.0.0.1:7895\n      udp_nat: {}\n",
            direct,
            "`udp_nat` is `nat`",
        ),
        (
            socks,
            "    tuic:\n      server: a.example:443\n      uuid: bf000d23-0752-40b4-affe-68f7707a9661\n      udp_relay_mode: quic\n",
            "`udp_relay_mode` is `relay: native | quic | stream`",
        ),
        (
            socks,
            "    tuic:\n      server: a.example:443\n      uuid: bf000d23-0752-40b4-affe-68f7707a9661\n      idle_timeout: 30s\n",
            "`idle_timeout` is `quic.idle_timeout`",
        ),
        (
            socks,
            "    anytls:\n      server: a.example:443\n      password: p\n      idle_session_timeout: 30s\n",
            "`idle_session_timeout` is `idle_session.timeout`",
        ),
        (
            socks,
            "    hysteria2:\n      server: a.example:443\n      password: p\n      server_ports: ['1000:2000']\n",
            "`server_ports` is `hop.ports`",
        ),
        (
            socks,
            "    hysteria2:\n      server: a.example:443\n      password: p\n      obfs:\n        type: salamander\n        password: o\n",
            "obfs: the kind is the key, no `type`",
        ),
        (
            socks,
            "    vless:\n      server: a.example:443\n      uuid: bf000d23-0752-40b4-affe-68f7707a9661\n      transport:\n        xhttp:\n          sc_max_buffered_posts: 1\n",
            "`sc_max_buffered_posts` is `posts.max_buffered`",
        ),
    ];
    for (inbound, outbound, hint) in refused {
        let error = load_text(&with(inbound, outbound)).unwrap_err();
        assert!(error.contains(hint), "{hint}: {error}");
    }
}

/// The cache of a DNS lookup is `cache`, what the cache file keeps is `store`.
#[test]
fn cache_flags_are_one_member() {
    let with = |resolve: &str, cache: &str| {
        format!(
            "outbounds:\n  direct:\n    direct:\nroute:\n  rules:\n    - match:\n        port: 53\n      do:\n        resolve:\n{resolve}  final:\n    outbound: direct\n{cache}"
        )
    };
    load_text(&with(
        "          cache: false\n",
        "cache:\n  store: [fakeip, dns]\n",
    ))
    .unwrap();
    load_text(&with(
        "          cache:\n            optimistic: false\n",
        "",
    ))
    .unwrap();
    let error = load_text(&with("          disable_cache: true\n", "")).unwrap_err();
    assert!(
        error.contains("`disable_cache` is `cache: false`"),
        "{error}"
    );
    let error = load_text(&with(
        "          cache: false\n",
        "cache:\n  store_fakeip: true\n",
    ))
    .unwrap_err();
    assert!(
        error.contains("`store_fakeip` is `store: [fakeip]`"),
        "{error}"
    );
    let error =
        load_text(&with("          cache: false\n", "cache:\n  store: [ip]\n")).unwrap_err();
    assert!(
        error.contains("store: `ip`, expected fakeip, rdrc or dns"),
        "{error}"
    );
}

const MINIMAL: &str =
    "outbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n";

/// `version` names the format: none or the current one loads as it is, a later one is refused
/// before the rest is read, since its sections may mean something else.
#[test]
fn the_format_has_a_version() {
    load_text(MINIMAL).unwrap();
    load_text(&format!("version: 1\n{MINIMAL}")).unwrap();
    let error = load_text(&format!("version: 2\n{MINIMAL}future_section: {{}}\n")).unwrap_err();
    assert!(
        error.starts_with("1:10: ")
            && error.contains("format version 2 is newer than this build reads (1)"),
        "{error}"
    );
    for (version, expected) in [
        ("0", "version: expected 1"),
        ("one", "version: expected a whole number"),
        ("1.5", "version: expected a whole number"),
    ] {
        let error = load_text(&format!("version: {version}\n{MINIMAL}")).unwrap_err();
        assert!(error.contains(expected), "version {version}: {error}");
    }
}

/// The cache file is the section `cache`, on by its presence; `experimental.cache_file`, the name
/// it had, still loads, with a warning that names the new one.
#[test]
fn the_cache_section_has_its_own_name() {
    let decoders = decoders();
    let cache = ours_native_config::load_with(
        &format!("cache:\n  path: c\n  store: [fakeip]\n{MINIMAL}"),
        &decoders,
    )
    .unwrap();
    assert!(cache.warnings.is_empty(), "{:?}", cache.warnings);
    let old = ours_native_config::load_with(
        &format!("experimental:\n  cache_file:\n    path: c\n    store: [fakeip]\n{MINIMAL}"),
        &decoders,
    )
    .unwrap();
    assert!(
        old.warnings
            .iter()
            .any(|warning| warning.contains("`experimental.cache_file` is the section `cache`")),
        "{:?}",
        old.warnings
    );
    let view = |config: &ours_api::config::Config| {
        ours_json::to_string_pretty(&ours_native_config::runtime(config))
    };
    assert_eq!(view(&old.config), view(&cache.config));
    assert!(
        view(&cache.config).contains(r#""cache""#),
        "{}",
        view(&cache.config)
    );
    let error = load_text(&format!(
        "cache:\n  path: a\nexperimental:\n  cache_file:\n    path: b\n{MINIMAL}"
    ))
    .unwrap_err();
    assert!(
        error.contains("`experimental.cache_file` and `cache` are one section"),
        "{error}"
    );
    let error = load_text(&format!("experimental:\n  clash_api: {{}}\n{MINIMAL}")).unwrap_err();
    assert!(error.contains("`clash_api` is not supported"), "{error}");
    let error = load_text(&format!("cache:\n  enabled: true\n{MINIMAL}")).unwrap_err();
    assert!(error.contains("enabled"), "{error}");
}

/// With several rule sets named wrongly, the first of them in the text is the one reported.
#[test]
fn the_first_bad_rule_set_name_is_reported() {
    let source = "rule_sets:\n  a/b: {}\n  c/d: {}\n  e/f: {}\n  g/h: {}\n";
    for _ in 0..32 {
        let error = load_text(source).unwrap_err();
        assert!(error.contains("`a/b`"), "{error}");
    }
}

fn warnings(source: &str) -> Vec<String> {
    ours_native_config::load_with(source, &decoders())
        .unwrap_or_else(|error| panic!("{}", error.located(source.as_bytes())))
        .warnings
}

/// A rule without `match` takes every connection: what follows it, `final` included, is dead.
#[test]
fn a_rule_that_takes_every_connection_is_told() {
    let rules = |rules: &str| {
        format!(
            "outbounds:\n  direct:\n    direct:\nroute:\n  rules:\n{rules}  final:\n    outbound: direct\n"
        )
    };
    let last = warnings(&rules("    - to: block\n"));
    assert!(
        last.iter().any(|warning| warning.contains("route.rules[0]")
            && warning.contains("`route.final` never applies")),
        "{last:?}"
    );
    let before = warnings(&rules(
        "    - match: {}\n      to: block\n    - match: {port: 80}\n      to: {outbound: direct}\n",
    ));
    assert!(
        before
            .iter()
            .any(|warning| warning.contains("the rules after it")),
        "{before:?}"
    );
    let matched = warnings(&rules(
        "    - match: {port: 80}\n      to: block\n    - do: sniff\n",
    ));
    assert!(matched.is_empty(), "{matched:?}");
}

/// `defaults` is not an outbound, and a reference to it says so.
#[test]
fn a_reference_to_defaults_names_what_it_is() {
    let error = load_text(
        "outbounds:\n  defaults:\n    dial: {}\n  direct:\n    direct:\nroute:\n  final:\n    outbound: defaults\n",
    )
    .unwrap_err();
    assert!(error.contains("blocks every outbound shares"), "{error}");
}

/// A duration has its unit everywhere, the UDP timeout of an inbound too.
#[test]
fn the_udp_timeout_takes_its_unit() {
    let inbound = |timeout: &str| {
        format!(
            "inbounds:\n  in:\n    socks:\n      listen: 127.0.0.1:1080\n    listener:\n      udp:\n        timeout: {timeout}\n{MINIMAL}"
        )
    };
    load_text(&inbound("30s")).unwrap();
    let error = load_text(&inbound("30")).unwrap_err();
    assert!(error.contains("write `30s`"), "{error}");
    assert!(load_text(&inbound("-5")).is_err());
}

/// A bare `5` in YAML is a number: the SOCKS version takes it as well as `"5"`.
#[test]
fn the_socks_version_is_a_number_or_a_string() {
    for version in ["5", "\"5\"", "4", "\"4a\""] {
        load_text(&format!(
            "outbounds:\n  p:\n    socks:\n      server: 127.0.0.1:1080\n      version: {version}\nroute:\n  final:\n    outbound: p\n"
        ))
        .unwrap_or_else(|error| panic!("version {version}: {error}"));
    }
}
