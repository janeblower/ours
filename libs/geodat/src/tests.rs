use super::*;

/// Both written by Xray's `geodat.pb.go` through `proto.Marshal`:
/// geosite `CN` {domain:cn, full:www.example.cn, keyword:baidu, regexp:^ads\d+\.example\.org$},
/// `GOOGLE` {domain:google.com, domain:google.cn @cn, full:ads.google.cn @cn @ads}, `EMPTY` {};
/// geoip `PRIVATE` {10.0.0.0/8, 192.168.0.0/16, fc00::/7}, `CN` {1.0.1.0/24, 0.0.0.0/0},
/// `NOTCN` {1.0.1.0/24, reverse_match}.
const SITES: &[u8] = include_bytes!("../tests/data/geosite.dat");
const IPS: &[u8] = include_bytes!("../tests/data/geoip.dat");

fn site(selector: &str) -> Result<Vec<(DomainType, String)>, String> {
    match find(SITES, &Selector::parse(selector)?)? {
        Entry::Site(domains) => Ok(domains
            .into_iter()
            .map(|domain| (domain.kind, domain.value))
            .collect()),
        other => Err(format!("{selector}: {other:?}")),
    }
}

fn ip(selector: &str) -> Result<(Vec<String>, bool), String> {
    match find(IPS, &Selector::parse(selector)?)? {
        Entry::Ip { cidrs, reverse } => Ok((
            cidrs
                .iter()
                .map(|cidr| format!("{}/{}", cidr.ip, cidr.prefix))
                .collect(),
            reverse,
        )),
        other => Err(format!("{selector}: {other:?}")),
    }
}

#[test]
fn selectors_as_xray_parses_them() {
    assert_eq!(
        Selector::parse("google@cn@ADS").unwrap(),
        Selector {
            code: "GOOGLE".into(),
            attrs: vec!["cn".into(), "ads".into()],
            reverse: false
        }
    );
    assert_eq!(
        Selector::parse("!!!cn").unwrap(),
        Selector {
            code: "CN".into(),
            attrs: vec![],
            reverse: true
        }
    );
    assert!(Selector::parse("").is_err());
    assert!(Selector::parse("@cn").is_err());
    assert!(Selector::parse("google@").is_err());
    assert!(Selector::parse("google@@cn").is_err());
}

#[test]
fn site_entries_by_code_and_type() {
    use DomainType::*;
    let cn = vec![
        (Suffix, "cn".to_string()),
        (Full, "www.example.cn".into()),
        (Keyword, "baidu".into()),
        (Regex, r"^ads\d+\.example\.org$".into()),
    ];
    assert_eq!(site("cn").unwrap(), cn);
    assert_eq!(site("Cn").unwrap(), cn);
    assert_eq!(site("empty").unwrap(), vec![]);
    assert_eq!(codes(SITES).unwrap(), ["CN", "GOOGLE", "EMPTY"]);
    assert_eq!(codes(IPS).unwrap(), ["PRIVATE", "CN", "NOTCN"]);
}

#[test]
fn attributes_keep_domains_that_have_them_all() {
    use DomainType::*;
    assert_eq!(site("google").unwrap().len(), 3);
    assert_eq!(
        site("google@cn").unwrap(),
        vec![
            (Suffix, "google.cn".to_string()),
            (Full, "ads.google.cn".into())
        ]
    );
    assert_eq!(
        site("google@cn@ads").unwrap(),
        vec![(Full, "ads.google.cn".to_string())]
    );
    assert_eq!(
        site("google@ads@cn").unwrap(),
        vec![(Full, "ads.google.cn".to_string())]
    );
    assert_eq!(site("google@gfw").unwrap(), vec![]);
}

#[test]
fn ip_entries_with_their_inversion() {
    assert_eq!(
        ip("private").unwrap(),
        (
            vec![
                "10.0.0.0/8".to_string(),
                "192.168.0.0/16".into(),
                "fc00::/7".into()
            ],
            false
        )
    );
    assert_eq!(
        ip("cn").unwrap(),
        (vec!["1.0.1.0/24".to_string(), "0.0.0.0/0".into()], false)
    );
    assert!(ip("!cn").unwrap().1);
    assert!(ip("notcn").unwrap().1);
    assert!(!ip("!notcn").unwrap().1);
}

#[test]
fn refusals_name_the_code() {
    let error = site("missing").unwrap_err();
    assert!(error.contains("MISSING"), "{error}");
    let error = site("!cn").unwrap_err();
    assert!(error.contains("`!`"), "{error}");
    let error = ip("cn@ads").unwrap_err();
    assert!(error.contains("attributes"), "{error}");
    assert!(
        find(
            &SITES[..SITES.len() - 3],
            &Selector::parse("empty").unwrap()
        )
        .unwrap_err()
        .contains("truncated")
    );
    assert!(find(b"not protobuf at all", &Selector::parse("cn").unwrap()).is_err());
}

fn read_codes(data: &[u8], wanted: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut reader = Reader::new(std::io::Cursor::new(data))?;
    let mut taken = Vec::new();
    while let Some((code, entry)) = reader.next(|code| code.eq_ignore_ascii_case(wanted))? {
        taken.push((code.to_string(), entry.to_vec()));
    }
    Ok(taken)
}

#[test]
fn the_reader_takes_only_wanted_entries() {
    let taken = read_codes(SITES, "google").unwrap();
    assert_eq!(taken.len(), 1);
    let mut domains = Vec::new();
    let selector = Selector::parse("google@cn").unwrap();
    decode(&taken[0].1, &selector, |record| {
        domains.push(format!("{record:?}"));
        Ok(())
    })
    .unwrap();
    assert_eq!(domains.len(), 2, "{domains:?}");
    assert!(read_codes(SITES, "missing").unwrap().is_empty());
    let error = read_codes(&SITES[..SITES.len() - 3], "empty").unwrap_err();
    assert!(error.contains("truncated"), "{error}");
}

/// A field `number` of `bytes`.
fn field(number: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![(number << 3) | 2];
    let mut length = bytes.len();
    while length >= 0x80 {
        out.push(length as u8 | 0x80);
        length >>= 7;
    }
    out.push(length as u8);
    out.extend(bytes);
    out
}

/// Entries longer than the head the reader looks at, as nearly all of a real file's are: passed
/// over or taken whole, the next one is found where they end.
#[test]
fn the_reader_takes_and_skips_long_entries_whole() {
    let entry = |code: &[u8], fill: u8| {
        [
            field(1, code),
            field(2, &field(2, &vec![fill; 3 * HEAD as usize])),
        ]
        .concat()
    };
    let (first, second) = (entry(b"xx", b'a'), entry(b"yy", b'b'));
    let file = [field(1, &first), field(1, &second)].concat();
    assert_eq!(
        read_codes(&file, "xx").unwrap(),
        [("xx".to_string(), first)]
    );
    assert_eq!(
        read_codes(&file, "yy").unwrap(),
        [("yy".to_string(), second)]
    );
}

#[test]
fn records_no_rule_can_hold_are_refused() {
    let cidr = |ip: &[u8], prefix: &[u8]| [&field(1, ip), &[0x10][..], prefix].concat();
    let domain = |kind: u8| [vec![0x08, kind], field(2, b"a.example")].concat();
    let decoded = |item: &[u8]| {
        let entry = [field(1, b"xx"), field(2, item)].concat();
        find(&field(1, &entry), &Selector::parse("xx").unwrap())
    };
    assert!(decoded(&cidr(&[10, 0, 0, 0], &[32])).is_ok());
    assert!(decoded(&domain(3)).is_ok());
    for (item, refusal) in [
        (cidr(&[10, 0, 0, 0], &[33]), "longer than the address"),
        (cidr(&[0; 16], &[0x81, 1]), "longer than the address"),
        (cidr(&[10, 0, 0], &[8]), "an address of 3 bytes"),
        (domain(4), "unknown domain type 4"),
    ] {
        let error = decoded(&item).unwrap_err();
        assert!(error.contains(refusal), "{error}");
    }
}

#[test]
fn the_reader_finds_a_code_after_other_fields() {
    // A domain longer than the head the reader looks at first, then the code.
    let mut item = vec![0x12, 200, 2];
    item.extend([b'a'; 328]);
    let mut entry = vec![0x12];
    entry.extend([0xcb, 2]);
    entry.extend(&item);
    entry.extend(b"\x0a\x02xx");
    let mut file = vec![0x0a, 0xd2, 2];
    file.extend(&entry);
    file.extend(b"\x0a\x04\x0a\x02yy");
    assert_eq!(entry.len(), 0x152);
    let taken = read_codes(&file, "xx").unwrap();
    assert_eq!(taken, [("xx".to_string(), entry)]);
    assert_eq!(read_codes(&file, "yy").unwrap()[0].0, "yy");
}
