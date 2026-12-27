use super::*;

const SERVER_KEY: &str = "YFsKGxxS1VBXFikmJUj5Mfq8BALT2DfVqqvlaB9yp34=";
const PEER: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn modules() -> &'static ours_kernel::Modules {
    static MODULES: std::sync::OnceLock<ours_kernel::Modules> = std::sync::OnceLock::new();
    static LIST: &[ours_api::Module] = &[
        ours_mod_dispatch::MODULE,
        ours_mod_dial::MODULE,
        ours_mod_direct::OUTBOUND,
        ours_mod_tls::MODULE,
        ours_mod_tproxy::MODULE,
        ours_mod_transport::MODULE,
        ours_mod_transport_ws::MODULE,
        // `vless` requires it whenever the workspace's features turn its `mux` on.
        ours_mod_mux::MODULE,
        ours_mod_vless::INBOUND,
        ours_mod_vless::OUTBOUND,
        ours_mod_hysteria2::INBOUND,
        ours_mod_hysteria2::OUTBOUND,
        ours_mod_tuic::INBOUND,
        ours_mod_tuic::OUTBOUND,
        ours_mod_wireguard::MODULE,
        MODULE,
    ];
    MODULES.get_or_init(|| ours_kernel::Modules::new(LIST).unwrap())
}

fn config(text: &str) -> Config {
    let decoders = modules().decoders();
    ours_native_config::load(text, &decoders)
        .unwrap_or_else(|error| panic!("{}", error.located(text.as_bytes())))
}

fn yaml(peers: &str) -> String {
    format!(
        "route:
  final:
    outbound: wg
endpoints:
  wg:
    wireguard:
      address: [10.8.0.1/24, fd00::1/64]
      private_key: {SERVER_KEY}
      listen_port: 51820
      public_endpoint: vpn.example.com
      peers:
{peers}
inbounds:
  reality:
    vless:
      listen: \":443\"
      users:
        - name: alice
          uuid: {UUID}
          flow: xtls-rprx-vision
      tls:
        sni: www.example.com
        reality:
          handshake:
            server: www.example.com:443
          private_key: SNfL-4rkF6mCzsOtOyo5-4k9mPbc1ASydCIK69G5vXU
          short_id: [0123456789abcdef]
  ws:
    vless:
      listen: \":8443\"
      users:
        - uuid: {UUID}
      tls:
        sni: cdn.example.com
        certificate_path: /c.pem
        key_path: /k.pem
      transport:
        ws:
          path: /ws?ed=2048
          headers: {{Host: cdn.example.com}}
  hy2:
    hysteria2:
      listen: \":443\"
      obfs: {{salamander: {{password: ob fs}}}}
      users:
        - name: bob
          password: p@ss word
      tls:
        sni: h.example.com
        certificate_path: /c.pem
        key_path: /k.pem
  tuic:
    tuic:
      listen: \":8443\"
      congestion_control: bbr
      users:
        - name: carol
          uuid: {UUID}
          password: secret
      tls:
        sni: t.example.com
        certificate_path: /c.pem
        key_path: /k.pem
        alpn: [h3]
"
    )
}

const ONE_PEER: &str = "        # the phone
        - name: phone
          public_key: xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
          allowed_ips: [10.8.0.2/32]";

fn golden(name: &str, actual: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    if std::env::var_os("OURS_BLESS").is_some() {
        std::fs::write(&path, actual).unwrap();
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error} (OURS_BLESS=1 writes it)", path.display()));
    assert_eq!(
        actual, expected,
        "{name} differs from its golden file (OURS_BLESS=1 rewrites it)"
    );
}

fn text(value: &Value, key: &str) -> String {
    match value {
        Value::Object(members) => match members
            .iter()
            .find(|member| member.key == key)
            .map(|member| &member.value.value)
        {
            Some(Value::String(text)) => text.clone(),
            Some(other) => ours_json::to_string_pretty(other),
            None => String::new(),
        },
        _ => String::new(),
    }
}

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    let Value::Object(members) = value else {
        panic!("not an object")
    };
    &members
        .iter()
        .find(|member| member.key == key)
        .unwrap_or_else(|| panic!("no {key}"))
        .value
        .value
}

fn fixed_server(awg: bool) -> Server {
    let awg = awg.then(|| ours_mod_wireguard::options::AwgOptions {
        jc: 4,
        jmin: 40,
        jmax: 70,
        s1: 15,
        s2: 18,
        h1: ours_mod_wireguard::options::Range("1000-1100".into()),
        i1: "<b 0xc0ffee><r 16>".into(),
        ..Default::default()
    });
    let ciphers = if awg.is_some() {
        vec!["aes-gcm-256".into(), "chacha20-poly1305".into()]
    } else {
        Vec::new()
    };
    Server {
        public_key: PEER.into(),
        endpoint: "vpn.example.com:51820".into(),
        mtu: 1420,
        awg,
        ciphers,
        dns: Vec::new(),
    }
}

fn fixed_client() -> Client {
    Client {
        name: "laptop".into(),
        private_key: Some(SERVER_KEY.into()),
        public_key: PEER.into(),
        pre_shared_key: SERVER_KEY.into(),
        addresses: vec!["10.8.0.3/32".into(), "fd00::3/128".into()],
    }
}

#[test]
fn each_wireguard_format_matches_its_golden_file() {
    let (plain, awg) = (fixed_server(false), fixed_server(true));
    let client = fixed_client();
    golden("client.wg.conf", &wg::conf(&plain, &client, false).unwrap());
    golden("client.awg.conf", &wg::conf(&awg, &client, true).unwrap());
    golden(
        "client.sing-box.json",
        &ours_json::to_string_pretty(&wg::sing_box(&plain, &client).unwrap()),
    );
    golden(
        "client.xray.json",
        &ours_json::to_string_pretty(&wg::xray(&plain, &client).unwrap()),
    );
    assert!(
        wg::conf(&awg, &client, false)
            .unwrap_err()
            .contains("AmneziaWG")
    );
    assert!(wg::sing_box(&awg, &client).is_err() && wg::xray(&awg, &client).is_err());
    // The exported awg file is one the endpoint reads back.
    let back = conf::parse("client.awg.conf", &wg::conf(&awg, &client, true).unwrap()).unwrap();
    assert_eq!(
        (back.awg, back.ciphers.0, back.mtu),
        (awg.awg.clone(), awg.ciphers, 1420)
    );
    assert_eq!(back.peers[0].public_key, PEER);
}

#[test]
fn awg_keys_awg_tools_rejects_become_a_comment() {
    let mut server = fixed_server(true);
    let options = server.awg.as_mut().unwrap();
    options.random_trailers = true;
    options.disable_cookies = true;
    let text = wg::conf(&server, &fixed_client(), true).unwrap();
    assert!(
        !text
            .lines()
            .any(|line| line.starts_with("RandomTrailers") || line.starts_with("DisableCookies")),
        "{text}"
    );
    assert!(
        text.contains("# The server also sets RandomTrailers = 1, DisableCookies = 1;"),
        "{text}"
    );
    assert!(
        !conf::parse("client.awg.conf", &text)
            .unwrap()
            .awg
            .unwrap()
            .random_trailers
    );
}

#[test]
fn a_client_added_to_the_yaml_gets_the_next_address_and_keeps_the_rest() {
    let source = yaml(ONE_PEER);
    let reply = add(&config(&source), &source, "wg", "laptop", None, &[]).unwrap();
    let Some(Change::Source(next)) = &reply.change else {
        panic!("a YAML change")
    };
    assert!(next.contains("# the phone"), "comments stay");
    let options = endpoint(&config(next), "wg").unwrap().clone();
    let added = &options.peers[1];
    assert_eq!(added.name, "laptop");
    assert_eq!(
        added
            .allowed_ips
            .0
            .iter()
            .map(|prefix| prefix.0.to_string())
            .collect::<Vec<_>>(),
        ["10.8.0.3/32", "fd00::2/128"]
    );
    assert_eq!(text(&reply.value, "public_key"), added.public_key);
    let wg = text(field(&reply.value, "formats"), "wg");
    assert!(
        wg.contains("Endpoint = vpn.example.com:51820")
            && wg.contains("Address = 10.8.0.3/32, fd00::2/128"),
        "{wg}"
    );
    assert!(
        !next.contains(
            wg.lines()
                .find(|line| line.starts_with("PrivateKey"))
                .unwrap()
                .trim_start_matches("PrivateKey = ")
        ),
        "the private key is not kept"
    );
    assert!(text(field(&reply.value, "formats"), "qr").starts_with("<svg"));
    assert!(
        add(&config(next), next, "wg", "laptop", None, &[])
            .unwrap_err()
            .contains("exists")
    );

    let removed = remove(&config(next), next, "wg", "phone").unwrap();
    let Some(Change::Source(after)) = removed.change else {
        panic!("a YAML change")
    };
    let options = endpoint(&config(&after), "wg").unwrap().clone();
    assert_eq!(
        options
            .peers
            .iter()
            .map(|peer| peer.name.as_str())
            .collect::<Vec<_>>(),
        ["laptop"]
    );
    let none = remove(&config(&after), &after, "wg", "laptop").unwrap();
    let Some(Change::Source(empty)) = none.change else {
        panic!("a YAML change")
    };
    assert!(endpoint(&config(&empty), "wg").unwrap().peers.is_empty());
    // An endpoint written without peers gets the list.
    let again = add(&config(&empty), &empty, "wg", "", None, &[]).unwrap();
    let Some(Change::Source(again)) = again.change else {
        panic!("a YAML change")
    };
    assert_eq!(endpoint(&config(&again), "wg").unwrap().peers.len(), 1);
}

#[test]
fn an_added_name_reads_back_as_written() {
    let source = yaml(ONE_PEER);
    for name in ["true", "NULL", "0x1F", "1e3", "a \"b\" \\c", "~"] {
        let reply = add(&config(&source), &source, "wg", name, None, &[]).unwrap();
        let Some(Change::Source(next)) = &reply.change else {
            panic!("a YAML change")
        };
        assert_eq!(endpoint(&config(next), "wg").unwrap().peers[1].name, name);
    }
    let error = add(&config(&source), &source, "wg", "x\n[Peer]", None, &[]).unwrap_err();
    assert!(error.contains("control"), "{error}");
}

#[test]
fn an_endpoint_without_peers_gets_a_list() {
    let source = yaml("        []").replace("      peers:\n        []\n", "");
    let reply = add(&config(&source), &source, "wg", "first", None, &[]).unwrap();
    let Some(Change::Source(next)) = reply.change else {
        panic!("a YAML change")
    };
    assert_eq!(
        endpoint(&config(&next), "wg").unwrap().peers[0].name,
        "first"
    );
}

fn temp(name: &str) -> PathBuf {
    let directory =
        std::env::temp_dir().join(format!("ours-clients-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

#[test]
fn a_client_added_to_a_config_file_is_appended_to_it() {
    let directory = temp("file");
    let file = directory.join("awg0.conf");
    let original = format!(
        "# the server\n[Interface]\nPrivateKey = {SERVER_KEY}\nListenPort = 51820\nAddress = 10.8.0.1/24\nJc = 4\nJmin = 40\nJmax = 70\nPostUp = echo never\n\n[Peer]\n# Name = phone\nPublicKey = {PEER}\nAllowedIPs = 10.8.0.2/32\n"
    );
    std::fs::write(&file, &original).unwrap();
    let source = format!(
        "route:\n  final:\n    outbound: wg\nendpoints:\n  wg:\n    wireguard:\n      config_file: {}\n      public_endpoint: 203.0.113.1\n",
        file.display()
    );
    let loaded = config(&source);
    let reply = add(&loaded, &source, "wg", "laptop", None, &[]).unwrap();
    let Some(change @ Change::File { .. }) = &reply.change else {
        panic!("a file change")
    };
    persist(change, None).unwrap();
    let written = std::fs::read_to_string(&file).unwrap();
    assert!(written.starts_with(&original), "the file is appended to");
    let options = endpoint(&config(&source), "wg").unwrap().clone();
    assert_eq!(options.peers[1].name, "laptop");
    assert_eq!(
        options.peers[1].allowed_ips.0[0].0.to_string(),
        "10.8.0.3/32"
    );
    let formats = field(&reply.value, "formats");
    assert!(text(formats, "awg").contains("Jc = 4\nJmin = 40\nJmax = 70\n"));
    assert!(text(field(&reply.value, "unavailable"), "wg").contains("AmneziaWG"));
    assert!(text(formats, "awg").contains("Endpoint = 203.0.113.1:51820"));
    let leftovers: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(leftovers.len(), 1, "no temporary file stays: {leftovers:?}");

    let removed = remove(&config(&source), &source, "wg", "phone").unwrap();
    persist(removed.change.as_ref().unwrap(), None).unwrap();
    let names: Vec<String> = endpoint(&config(&source), "wg")
        .unwrap()
        .peers
        .iter()
        .map(|peer| peer.name.clone())
        .collect();
    assert_eq!(names, ["laptop"]);
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .starts_with("# the server\n[Interface]\n")
    );

    let mut permissions = std::fs::metadata(&file).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o444);
    std::fs::set_permissions(&file, permissions).unwrap();
    // Root writes regardless of the mode; there the refusal cannot be seen.
    if std::fs::OpenOptions::new()
        .append(true)
        .open(&file)
        .is_err()
    {
        let error = add(&config(&source), &source, "wg", "tablet", None, &[]).unwrap_err();
        assert!(
            error.contains("not writable") && error.contains("disabled"),
            "{error}"
        );
    }
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn links_match_their_golden_file_and_read_back() {
    let source = yaml(ONE_PEER);
    let loaded = config(&source);
    let reply = export(&loaded, "", None, Some("proxy.example.com"), None, &[]).unwrap();
    let Value::Array(entries) = field(&reply.value, "links") else {
        panic!("links")
    };
    let links: Vec<String> = entries
        .iter()
        .map(|entry| text(&entry.value, "link"))
        .collect();
    golden("links.txt", &(links.join("\n") + "\n"));
    let subscription = text(&reply.value, "subscription");
    let parsed = ours_mod_subscriptions::parse(subscription.as_bytes(), &|_| true).unwrap();
    assert_eq!(parsed.servers.len(), 4, "skipped: {:?}", parsed.skipped);
    let outbound = |index: usize| ours_json::to_string_pretty(&parsed.servers[index].outbound);
    let reality = outbound(0);
    assert!(
        reality.contains("\"public_key\": \"zEb3mQCQL9TQiNCyIDDPXYyJt1_ksA_WqsVztEINyV0\""),
        "{reality}"
    );
    assert!(
        reality.contains("xtls-rprx-vision") && reality.contains("0123456789abcdef"),
        "{reality}"
    );
    assert!(
        outbound(1).contains("/ws?ed=2048") || outbound(1).contains("\"path\": \"/ws\""),
        "{}",
        outbound(1)
    );
    assert!(
        outbound(2).contains("p@ss word") && outbound(2).contains("ob fs"),
        "{}",
        outbound(2)
    );
    assert!(
        outbound(3).contains("\"congestion_control\": \"bbr\"")
            && outbound(3).contains("t.example.com"),
        "{}",
        outbound(3)
    );
    // Without a host: the certificate's name, except REALITY's borrowed one.
    let named = export(&loaded, "ws", None, None, None, &[]).unwrap();
    assert!(text(&named.value, "links").contains("@cdn.example.com:8443"));
    assert!(
        export(&loaded, "reality", None, None, None, &[])
            .unwrap_err()
            .contains("WAN")
    );
    assert!(export(&loaded, "hy2", Some("bob"), None, None, &[]).is_ok());
    assert!(export(&loaded, "hy2", Some("nobody"), None, None, &[]).is_err());
}

#[test]
fn an_existing_peer_is_exported_without_its_private_key() {
    let source = yaml(ONE_PEER);
    let reply = export(&config(&source), "wg", Some("phone"), None, None, &[]).unwrap();
    let conf = text(field(&reply.value, "formats"), "wg");
    assert!(conf.contains("PrivateKey = <PRIVATE_KEY>\n"), "{conf}");
    assert_eq!(field(&reply.value, "has_key"), &Value::Bool(false));
    assert!(
        !ours_json::to_string_pretty(&reply.value).contains("<svg"),
        "a code without the key connects nothing"
    );
    assert!(
        conf.contains("Address = 10.8.0.2/32\n") && conf.contains("AllowedIPs = 0.0.0.0/0\n"),
        "{conf}"
    );
}

#[test]
fn the_list_names_every_client() {
    let listed = ours_json::to_string_pretty(&list(&config(&yaml(ONE_PEER))));
    for expected in [
        "\"phone\"",
        "\"alice\"",
        "\"user1\"",
        "\"bob\"",
        "\"carol\"",
        PEER,
    ] {
        assert!(listed.contains(expected), "{expected} in {listed}");
    }
}

#[test]
fn an_empty_inline_list_of_peers_takes_a_client() {
    for written in ["      peers: []\n", "      peers: []   # none yet\n"] {
        let source = yaml("        []").replace("      peers:\n        []\n", written);
        let reply = add(&config(&source), &source, "wg", "first", None, &[])
            .unwrap_or_else(|error| panic!("{written:?}: {error}"));
        let Some(Change::Source(next)) = reply.change else {
            panic!("a YAML change")
        };
        assert_eq!(
            endpoint(&config(&next), "wg").unwrap().peers[0].name,
            "first",
            "{written:?}"
        );
    }
}

#[test]
fn a_comment_in_the_peers_keeps_every_peer() {
    let source = yaml(&format!(
        "        - name: phone  # the first
          public_key: {PEER}
          allowed_ips: [10.8.0.2/32]
        - name: tablet
          public_key: {SERVER_KEY}
          allowed_ips: [10.8.0.3/32]"
    ));
    let reply = add(&config(&source), &source, "wg", "laptop", None, &[]).unwrap();
    let Some(Change::Source(next)) = reply.change else {
        panic!("a YAML change")
    };
    let peers = endpoint(&config(&next), "wg").unwrap().peers.clone();
    assert_eq!(
        peers
            .iter()
            .map(|peer| (peer.name.as_str(), peer.public_key.clone()))
            .collect::<Vec<_>>()[..2],
        [
            ("phone", PEER.to_owned()),
            ("tablet", SERVER_KEY.to_owned())
        ],
        "{next}"
    );
    assert_eq!(peers.len(), 3, "{next}");
}

const LAPTOP: &str = "l8YkWkz9U1xGSu3a8nNYzYV9u4iMZcZ0b6ZlmP3n7Ew=";

/// The peers of a source by name, as its endpoint loads.
fn names(source: &str) -> Vec<String> {
    endpoint(&config(source), "wg")
        .unwrap()
        .peers
        .iter()
        .map(|peer| peer.name.clone())
        .collect()
}

fn source_of(reply: Result<Reply, String>, case: &str) -> String {
    match reply
        .unwrap_or_else(|error| panic!("{case}: {error}"))
        .change
    {
        Some(Change::Source(next)) => next,
        change => panic!("{case}: {change:?}"),
    }
}

#[test]
fn peers_are_edited_however_their_list_is_written() {
    let peers = [
        ("phone", PEER, 2),
        ("tablet", SERVER_KEY, 3),
        ("laptop", LAPTOP, 4),
    ];
    type Item = fn(&str, &str, u8) -> String;
    let plain: Item = |name, key, host| {
        format!("- name: {name}\n  public_key: {key}\n  allowed_ips: [10.8.0.{host}/32]\n")
    };
    let commented: Item = |name, key, host| {
        format!(
            "# above {name}\n- # in {name}\n  name: {name}\n  # inside {name}\n  public_key: {key}\n  allowed_ips: [\n    10.8.0.{host}/32 # ]\n  ]\n\n"
        )
    };
    let bare: Item = |name, key, host| {
        format!("-\n  name: {name}\n  public_key: {key}\n  allowed_ips: [10.8.0.{host}/32]\n")
    };
    for (style, item) in [("plain", plain), ("commented", commented), ("bare", bare)] {
        for column in [6, 8] {
            for count in 1..=peers.len() {
                for crlf in [false, true] {
                    let case = format!("{style}, column {column}, {count} peers, crlf {crlf}");
                    let written: String = peers[..count]
                        .iter()
                        .map(|(name, key, host)| item(name, key, *host))
                        .collect();
                    let pad = " ".repeat(column);
                    let written: Vec<String> = written
                        .trim_end()
                        .lines()
                        .map(|line| format!("{pad}{line}").trim_end().to_string())
                        .collect();
                    let mut source = yaml(&written.join("\n"));
                    if crlf {
                        source = source.replace('\n', "\r\n");
                    }
                    let before: Vec<&str> = peers[..count].iter().map(|(name, ..)| *name).collect();
                    assert_eq!(names(&source), before, "{case}");

                    let next = source_of(
                        add(&config(&source), &source, "wg", "new", None, &[]),
                        &case,
                    );
                    assert_eq!(
                        names(&next),
                        [&before[..], &["new"]].concat(),
                        "{case}\n{next}"
                    );
                    let comments = |text: &str| text.matches('#').count();
                    assert_eq!(comments(&next), comments(&source), "{case}\n{next}");
                    let bare_breaks = |text: &str| text.replace("\r\n", "").contains('\n');
                    assert_eq!(bare_breaks(&next), !crlf, "{case}\n{next:?}");

                    for name in &before {
                        let set = |source: &str, on: bool| {
                            source_of(enable(&config(source), source, "wg", name, on), &case)
                        };
                        let off = set(&source, false);
                        let enabled: Vec<&str> = endpoint(&config(&off), "wg")
                            .unwrap()
                            .peers
                            .iter()
                            .zip(&before)
                            .filter_map(|(peer, name)| peer.enabled().then_some(*name))
                            .collect();
                        let left: Vec<&str> =
                            before.iter().copied().filter(|one| one != name).collect();
                        assert_eq!(enabled, left, "{case}, {name} disabled\n{off}");
                        assert_eq!(set(&off, true), source, "{case}, {name}");
                    }
                    for gone in &before {
                        let next = source_of(remove(&config(&source), &source, "wg", gone), &case);
                        let left: Vec<&str> =
                            before.iter().copied().filter(|name| name != gone).collect();
                        assert_eq!(names(&next), left, "{case}, without {gone}\n{next}");
                        for name in &left {
                            assert_eq!(
                                next.matches(&format!(" {name}")).count(),
                                source.matches(&format!(" {name}")).count(),
                                "{case}, without {gone}: what is written of {name}\n{next}"
                            );
                        }
                        assert_eq!(bare_breaks(&next), !crlf, "{case}, without {gone}");
                    }
                }
            }
        }
    }
}

#[test]
fn inline_peers_are_refused_or_emptied() {
    let peer = |name: &str, key: &str| {
        format!("{{name: {name}, public_key: {key}, allowed_ips: [10.8.0.2/32]}}")
    };
    let items = yaml(&format!(
        "        - {}  # }} first\n        - {}",
        peer("phone", PEER),
        peer("'a, b: c'", SERVER_KEY)
    ));
    for who in ["phone", "a, b: c"] {
        let off = source_of(enable(&config(&items), &items, "wg", who, false), who);
        for peer in &endpoint(&config(&off), "wg").unwrap().peers {
            assert_eq!(peer.enabled(), peer.name != who, "{off}");
            assert_eq!(peer.allowed_ips.0.len(), 1, "{off}");
        }
        assert_eq!(names(&off), ["phone", "a, b: c"], "{off}");
        assert!(off.contains("# } first"), "{off}");
    }
    let one = yaml(&format!("        [{}]", peer("phone", PEER)));
    let next = source_of(remove(&config(&one), &one, "wg", "phone"), "one");
    assert!(names(&next).is_empty(), "{next}");
    let two = yaml(&format!(
        "        [{}, {}]",
        peer("phone", PEER),
        peer("tablet", SERVER_KEY)
    ));
    let error = remove(&config(&two), &two, "wg", "phone").unwrap_err();
    assert!(error.contains("block list"), "{error}");
}

#[test]
fn a_config_file_that_does_not_read_is_not_written() {
    let path = temp("unreadable").join("wg.conf");
    std::fs::write(&path, "kept").unwrap();
    let change = Change::File {
        path: path.clone(),
        text: "[Interface]\nnonsense\n".into(),
        previous: "kept".into(),
    };
    assert!(persist(&change, None).unwrap_err().contains("not saved"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "kept");
}

/// `config` with the wireguard endpoint in a `config_file` at `file`.
fn with_file(file: &Path) -> String {
    format!(
        "route:\n  final:\n    outbound: wg\nendpoints:\n  wg:\n    wireguard:\n      config_file: {}\n      public_endpoint: 203.0.113.1\n",
        file.display()
    )
}

#[test]
fn a_user_is_added_to_and_removed_from_each_protocol() {
    let source = yaml(ONE_PEER).replace("# the phone", "# the phone: ${NAME}\n        # kept");
    let loaded = config(&source);
    for (tag, first, secrets) in [
        ("reality", "alice", &["uuid"][..]),
        ("ws", "user1", &["uuid"]),
        ("hy2", "bob", &["password"]),
        ("tuic", "carol", &["uuid", "password"]),
    ] {
        let reply = add(
            &loaded,
            &source,
            tag,
            " mom phone ",
            Some("vpn.example.com"),
            &[],
        )
        .unwrap_or_else(|error| panic!("{tag}: {error}"));
        let given = text(&reply.value, "links");
        let next = source_of(Ok(reply), tag);
        let users = |source: &str| match place(&config(source), tag).unwrap() {
            Place::Inbound(inbound) => links::users(&inbound),
            Place::Endpoint(_) => panic!("{tag} is an inbound"),
        };
        let names = |source: &str| -> Vec<String> {
            users(source).into_iter().map(|user| user.name).collect()
        };
        assert_eq!(names(&next), [first, "mom phone"], "{tag}\n{next}");
        let added = users(&next).pop().unwrap();
        for secret in secrets {
            let secret = text(&added.value, secret);
            assert!(
                !secret.is_empty() && given.contains(&secret),
                "{tag}: {given}"
            );
        }
        // REALITY hides no TLS in TLS by itself; a transport cannot carry Vision.
        assert_eq!(
            text(&added.value, "flow"),
            if tag == "reality" {
                "xtls-rprx-vision"
            } else {
                ""
            }
        );
        assert!(given.contains("@vpn.example.com:"), "{given}");

        let error = add(&config(&next), &next, tag, "mom phone", None, &[]).unwrap_err();
        assert_eq!(error, "a client named `mom phone` exists");
        let back = source_of(remove(&config(&next), &next, tag, "mom phone"), tag);
        assert_eq!(back, source, "{tag}: the rest of the YAML is as it was");
        let empty = source_of(remove(&loaded, &source, tag, first), tag);
        assert!(users(&empty).is_empty(), "{tag}\n{empty}");
        let again = source_of(
            add(&config(&empty), &empty, tag, "new", Some("192.0.2.1"), &[]),
            tag,
        );
        assert_eq!(names(&again), ["new"], "{tag}\n{again}");
    }
}

#[test]
fn names_are_checked_the_same_for_every_client() {
    let source = yaml(ONE_PEER);
    let loaded = config(&source);
    for tag in ["wg", "hy2"] {
        let refused = |name: &str| add(&loaded, &source, tag, name, None, &[]).unwrap_err();
        assert_eq!(refused(&"я".repeat(65)), "name: at most 64 characters");
        assert_eq!(
            refused("x\n[Peer]"),
            "name: control characters are not allowed"
        );
        assert_eq!(refused("${HOME}"), "name: `${HOME}` is read as a variable");
        assert!(add(&loaded, &source, tag, &"я".repeat(64), None, &[]).is_ok());
    }
    for name in ["", "  "] {
        assert_eq!(
            add(&loaded, &source, "hy2", name, None, &[]).unwrap_err(),
            "name: expected a name"
        );
    }
    let twice = source.replace(
        "        - name: bob",
        "        - name: bob\n          password: x\n        - name: bob",
    );
    assert_eq!(
        remove(&config(&twice), &twice, "hy2", "bob").unwrap_err(),
        "several clients are named `bob`: edit the YAML"
    );
    assert_eq!(
        remove(&loaded, &source, "wg", "nobody").unwrap_err(),
        "no client `nobody`"
    );
}

#[test]
fn a_client_is_disabled_and_enabled_as_it_was() {
    let source = yaml(ONE_PEER);
    for (tag, who) in [
        ("wg", "phone"),
        ("wg", PEER),
        ("ws", "user1"),
        ("tuic", "carol"),
    ] {
        let set = |source: &str, on: bool| enable(&config(source), source, tag, who, on).unwrap();
        assert_eq!(set(&source, true).change, None, "{tag}: it is on already");
        let off = source_of(Ok(set(&source, false)), tag);
        let listed = ours_json::to_string_pretty(&list(&config(&off)));
        assert_eq!(listed.matches("\"enabled\": false").count(), 1, "{listed}");
        assert_eq!(set(&off, false).change, None, "{tag}: it is off already");
        assert!(
            add(&config(&off), &off, tag, who, None, &[]).is_err() || who == PEER,
            "{tag}: the name stays taken"
        );
        assert_eq!(source_of(Ok(set(&off, true)), tag), source, "{tag}");
    }
}

#[test]
fn new_keys_replace_the_old_ones_only() {
    let source = yaml(ONE_PEER).replace(
        "          allowed_ips: [10.8.0.2/32]",
        &format!("          pre_shared_key: {SERVER_KEY}\n          allowed_ips: [10.8.0.2/32]"),
    );
    let reply = rekey(&config(&source), &source, "wg", "phone", None, &[]).unwrap();
    let (key, public) = (
        text(&reply.value, "private_key"),
        text(&reply.value, "public_key"),
    );
    let next = source_of(Ok(reply), "wg");
    let peer = endpoint(&config(&next), "wg").unwrap().peers[0].clone();
    assert_eq!(peer.public_key, public);
    assert!(public != PEER && peer.pre_shared_key != SERVER_KEY);
    assert_eq!(
        next.replace(&public, PEER)
            .replace(&peer.pre_shared_key, SERVER_KEY),
        source
    );
    // The key just given makes the configuration for another host, and no other key does.
    let exported = |key: &str| {
        export(
            &config(&next),
            "wg",
            Some("phone"),
            Some("other.example.com"),
            Some(key),
            &[],
        )
    };
    let conf = text(field(&exported(&key).unwrap().value, "formats"), "wg");
    assert!(conf.contains(&format!("PrivateKey = {key}\n")), "{conf}");
    assert!(
        conf.contains("Endpoint = other.example.com:51820\n"),
        "{conf}"
    );
    for wrong in [SERVER_KEY, "x"] {
        assert_eq!(
            exported(wrong).unwrap_err(),
            "private_key: not the key of this client"
        );
    }

    for (tag, who, old) in [
        ("reality", "alice", &[UUID][..]),
        ("hy2", "bob", &["p@ss word"]),
        ("tuic", "carol", &[UUID, "password: secret"]),
    ] {
        let reply = rekey(&config(&source), &source, tag, who, Some("192.0.2.1"), &[]).unwrap();
        let link = text(&reply.value, "links");
        let next = source_of(Ok(reply), tag);
        for old in old {
            assert_eq!(
                next.matches(old).count(),
                source.matches(old).count() - 1,
                "{tag}\n{next}"
            );
        }
        let again = export(&config(&next), tag, Some(who), Some("192.0.2.1"), None, &[]).unwrap();
        assert_eq!(text(&again.value, "links"), link, "{tag}");
    }
}

#[test]
fn a_host_is_a_domain_or_an_address() {
    let loaded = config(&yaml(ONE_PEER));
    let given =
        |tag: &str, who: &str, host: &str| export(&loaded, tag, Some(who), Some(host), None, &[]);
    for host in ["vpn.example.com", "192.0.2.1", "2001:db8::1", "пример.рф"] {
        let peer = given("wg", "phone", host).unwrap();
        assert_eq!(text(&peer.value, "host"), host);
        assert!(peer.warnings.is_empty());
        assert_eq!(
            text(&given("hy2", "bob", host).unwrap().value, "host"),
            host
        );
    }
    for host in [
        "vpn.example.com:443",
        "https://vpn.example.com",
        "[2001:db8::1]",
        "vpn.example.com\nPostUp = x",
        "a b",
        "a..b",
        "300.1.1.1",
        "-a.example",
        &"a.".repeat(127),
        &format!("{}com", "a.".repeat(126)),
    ] {
        for (tag, who) in [("wg", "phone"), ("hy2", "bob")] {
            assert_eq!(
                given(tag, who, host).unwrap_err(),
                "host: expected a domain or an IP address",
                "{host:?}"
            );
        }
    }
    let wans = [Wan {
        v6: false,
        index: 2,
        name: "eth0".into(),
        addresses: vec!["100.64.3.4".parse().unwrap()],
    }];
    let cgnat = export(&loaded, "reality", None, None, None, &wans).unwrap();
    let private = given("wg", "phone", "10.0.0.1").unwrap();
    for (reply, host) in [(cgnat, "100.64.3.4"), (private, "10.0.0.1")] {
        let expected = format!("host took {host}, a private or CGNAT address");
        assert!(
            reply.warnings.len() == 1 && reply.warnings[0].starts_with(&expected),
            "{:?}",
            reply.warnings
        );
    }
}

#[test]
fn clients_are_told_the_resolvers_of_the_endpoint() {
    let source = yaml(ONE_PEER);
    let next =
        |source: &str, dns: &str| source_of(set_dns(&config(source), source, "wg", dns), dns);
    let one = next(&source, "10.8.0.1");
    let two = next(&one, "10.8.0.1, fd00::1");
    for (source, line) in [
        (&one, "DNS = 10.8.0.1\n"),
        (&two, "DNS = 10.8.0.1, fd00::1\n"),
    ] {
        let reply = export(&config(source), "wg", Some("phone"), None, None, &[]).unwrap();
        for format in ["wg", "awg"] {
            let conf = text(field(&reply.value, "formats"), format);
            assert!(conf.contains(line), "{format}: {conf}");
        }
    }
    let same = set_dns(&config(&two), &two, "wg", "10.8.0.1,fd00::1").unwrap();
    assert_eq!(same.change, None);
    assert_eq!(text(&same.value, "dns"), "10.8.0.1, fd00::1");
    assert_eq!(next(&two, ""), source);
    assert_eq!(
        set_dns(&config(&source), &source, "wg", "10.8.0.1, dns.example").unwrap_err(),
        "dns: `dns.example` is not an IP address"
    );
    // The tunnels stay up: the endpoint itself does nothing with them.
    let graph = |source: &str| ours_kernel::Graph::build(&config(source));
    use ours_kernel::PlanBetween;
    assert!(ours_api::plan::Plan::between(&graph(&source), &graph(&two)).is_empty());
}

#[test]
fn a_person_gets_the_links_of_every_inbound_that_knows_them() {
    let source = yaml(ONE_PEER)
        .replace("name: carol", "name: alice")
        .replace("        - uuid:", "        - name: alice\n          uuid:")
        .replace(
            "  ws:\n    vless:\n",
            "  ws:\n    vless:\n      decryption: mlkem768x25519plus.native.60s.key\n",
        );
    let loaded = config(&source);
    let reply = export(
        &loaded,
        "",
        Some("alice"),
        Some("vpn.example.com"),
        None,
        &[],
    )
    .unwrap();
    let links = text(&reply.value, "text");
    let kinds: Vec<&str> = links
        .lines()
        .filter_map(|link| link.split_once("://"))
        .map(|(kind, _)| kind)
        .collect();
    assert_eq!(kinds, ["vless", "tuic"], "hy2 does not know her");
    assert!(
        reply.warnings.len() == 1 && reply.warnings[0].starts_with("inbound `ws`: "),
        "{:?}",
        reply.warnings
    );
    assert!(text(&reply.value, "qr").starts_with("<svg"));
    assert_eq!(
        export(&loaded, "", Some("nobody"), Some("192.0.2.1"), None, &[]).unwrap_err(),
        "no client `nobody`"
    );
    let error = add(&loaded, &source, "ws", "new", Some("192.0.2.1"), &[]).unwrap_err();
    assert!(error.contains("VLESS Encryption"), "{error}");
}

#[test]
fn a_config_file_is_read_again_before_a_change() {
    let directory = temp("fresh");
    let file = directory.join("wg0.conf");
    let original = format!(
        "[Interface]\nPrivateKey = {SERVER_KEY}\nListenPort = 51820\nAddress = 10.8.0.1/24\n\n[Peer]\n# Name = phone\nPublicKey = {PEER}\nAllowedIPs = 10.8.0.2/32\n"
    );
    std::fs::write(&file, &original).unwrap();
    let source = with_file(&file);
    let running = config(&source);
    let outside = format!(
        "{original}\n[Peer]\n# Name = tablet\nPublicKey = {LAPTOP}\nAllowedIPs = 10.8.0.3/32\n"
    );
    std::fs::write(&file, &outside).unwrap();
    assert_eq!(
        add(&running, &source, "wg", "tablet", None, &[]).unwrap_err(),
        "a client named `tablet` exists"
    );
    let reply = add(&running, &source, "wg", "laptop", None, &[]).unwrap();
    assert!(text(&reply.value, "addresses").contains("10.8.0.4/32"));
    let Some(Change::File { previous, .. }) = &reply.change else {
        panic!("a file change")
    };
    assert_eq!(previous, &outside);
    let write = |reply: Reply| {
        persist(reply.change.as_ref().unwrap(), None).unwrap();
        let options = endpoint(&config(&source), "wg").unwrap().clone();
        (options, std::fs::read_to_string(&file).unwrap())
    };
    let (options, off) = write(enable(&running, &source, "wg", "tablet", false).unwrap());
    let enabled: Vec<bool> = options.peers.iter().map(WireGuardPeer::enabled).collect();
    assert_eq!(enabled, [true, false], "{off}");
    let (_, on) = write(enable(&running, &source, "wg", "tablet", true).unwrap());
    assert_eq!(on, outside);
    let by_hand = original.replace("# Name = phone", "# Name = phone\n# Enabled = false");
    std::fs::write(&file, &by_hand).unwrap();
    let (options, _) = write(enable(&running, &source, "wg", "phone", false).unwrap());
    assert!(
        !options.peers[0].enabled(),
        "what runs lets it in: the file is to be applied"
    );
    std::fs::write(&file, &outside).unwrap();
    let reply = rekey(&running, &source, "wg", "tablet", None, &[]).unwrap();
    let public = text(&reply.value, "public_key");
    let (options, _) = write(reply);
    assert_eq!(options.peers[1].public_key, public);
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn listing_writes_nothing_beside_a_config_file() {
    let directory = temp("list");
    let file = directory.join("wg0.conf");
    std::fs::write(
        &file,
        format!("[Interface]\nPrivateKey = {SERVER_KEY}\nAddress = 10.8.0.1/24\n"),
    )
    .unwrap();
    let loaded = config(&with_file(&file));
    let before = std::fs::metadata(&directory).unwrap().modified().unwrap();
    let listed = list(&loaded);
    assert!(ours_json::to_string_pretty(&listed).contains("\"writable\": true"));
    assert_eq!(
        std::fs::metadata(&directory).unwrap().modified().unwrap(),
        before
    );
    std::fs::remove_dir_all(&directory).unwrap();
    let Value::String(why) = list_writable(&loaded, "wg").unwrap() else {
        panic!("a reason")
    };
    assert!(why.contains("not writable"), "{why}");
}

#[test]
fn a_disabled_peer_is_unknown_to_the_device() {
    let source = yaml(&format!(
        "{ONE_PEER}\n        - public_key: {LAPTOP}\n          address: 192.0.2.7\n          port: 51820\n          allowed_ips: [10.9.0.0/24]"
    ))
    .replace("      peers:", "      mode: userspace\n      peers:");
    // The rest of the inbounds would want certificates.
    let source = &source[..source.find("inbounds:").unwrap()];
    let peers = |source: &str| {
        let instance = ours_kernel::Instance::new(&config(source), modules()).unwrap();
        let status = instance.dial_table().get("wg").unwrap().status().unwrap();
        let Value::Array(peers) = field(&status, "peers").clone() else {
            panic!("peers")
        };
        peers
            .iter()
            .map(|peer| {
                (
                    text(&peer.value, "name"),
                    field(&peer.value, "client") == &Value::Bool(true),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        peers(source),
        [("phone".to_string(), true), (String::new(), false)]
    );
    let off = source_of(enable(&config(source), source, "wg", "phone", false), "off");
    assert_eq!(peers(&off), [(String::new(), false)]);
}

#[test]
fn reality_starts_from_a_working_pair() {
    let keys = reality().unwrap();
    let source = yaml(ONE_PEER)
        .replace(
            "SNfL-4rkF6mCzsOtOyo5-4k9mPbc1ASydCIK69G5vXU",
            &text(&keys, "private_key"),
        )
        // Quoted: one of digits alone would read as a number.
        .replace(
            "0123456789abcdef",
            &format!("'{}'", text(&keys, "short_id")),
        )
        .replacen(UUID, &text(&keys, "uuid"), 1);
    let reply = export(
        &config(&source),
        "reality",
        None,
        Some("192.0.2.1"),
        None,
        &[],
    )
    .unwrap();
    let link = text(&reply.value, "links");
    for key in ["public_key", "short_id", "uuid"] {
        assert!(link.contains(&text(&keys, key)), "{key}: {link}");
    }
    assert_eq!(text(&keys, "short_id").len(), 16);
}
