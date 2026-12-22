use super::*;

const SERVER_KEY: &str = "YFsKGxxS1VBXFikmJUj5Mfq8BALT2DfVqqvlaB9yp34=";
const PEER: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn config(text: &str) -> Config {
    static LIST: &[ours_api::Module] = &[
        ours_mod_dispatch::MODULE,
        ours_mod_dial::MODULE,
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
    let decoders = ours_kernel::Modules::new(LIST).unwrap().decoders();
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
    let reply = add(&config(&source), &source, "wg", "laptop", &[]).unwrap();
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
        add(&config(next), next, "wg", "laptop", &[])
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
    let again = add(&config(&empty), &empty, "wg", "", &[]).unwrap();
    let Some(Change::Source(again)) = again.change else {
        panic!("a YAML change")
    };
    assert_eq!(endpoint(&config(&again), "wg").unwrap().peers.len(), 1);
}

#[test]
fn an_added_name_reads_back_as_written() {
    let source = yaml(ONE_PEER);
    for name in ["true", "NULL", "0x1F", "1e3", "a \"b\" \\c", "~"] {
        let reply = add(&config(&source), &source, "wg", name, &[]).unwrap();
        let Some(Change::Source(next)) = &reply.change else {
            panic!("a YAML change")
        };
        assert_eq!(endpoint(&config(next), "wg").unwrap().peers[1].name, name);
    }
    let error = add(&config(&source), &source, "wg", "x\n[Peer]", &[]).unwrap_err();
    assert!(error.contains("control"), "{error}");
}

#[test]
fn an_endpoint_without_peers_gets_a_list() {
    let source = yaml("        []").replace("      peers:\n        []\n", "");
    let reply = add(&config(&source), &source, "wg", "first", &[]).unwrap();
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
    let reply = add(&loaded, &source, "wg", "laptop", &[]).unwrap();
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
        let error = add(&config(&source), &source, "wg", "tablet", &[]).unwrap_err();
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
    let reply = export(&loaded, "", None, Some("proxy.example.com"), &[]).unwrap();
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
    let named = export(&loaded, "ws", None, None, &[]).unwrap();
    assert!(text(&named.value, "links").contains("@cdn.example.com:8443"));
    assert!(
        export(&loaded, "reality", None, None, &[])
            .unwrap_err()
            .contains("WAN")
    );
    assert!(export(&loaded, "hy2", Some("bob"), None, &[]).is_ok());
    assert!(export(&loaded, "hy2", Some("nobody"), None, &[]).is_err());
}

#[test]
fn an_existing_peer_is_exported_without_its_private_key() {
    let source = yaml(ONE_PEER);
    let reply = export(&config(&source), "wg", Some("phone"), None, &[]).unwrap();
    let conf = text(field(&reply.value, "formats"), "wg");
    assert!(
        conf.contains("PrivateKey = <the client's private key"),
        "{conf}"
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
        let reply = add(&config(&source), &source, "wg", "first", &[])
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
    let reply = add(&config(&source), &source, "wg", "laptop", &[]).unwrap();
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

                    let next = source_of(add(&config(&source), &source, "wg", "new", &[]), &case);
                    assert_eq!(
                        names(&next),
                        [&before[..], &["new"]].concat(),
                        "{case}\n{next}"
                    );
                    let comments = |text: &str| text.matches('#').count();
                    assert_eq!(comments(&next), comments(&source), "{case}\n{next}");
                    let bare_breaks = |text: &str| text.replace("\r\n", "").contains('\n');
                    assert_eq!(bare_breaks(&next), !crlf, "{case}\n{next:?}");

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
    };
    assert!(persist(&change, None).unwrap_err().contains("not saved"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "kept");
}
