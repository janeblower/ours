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
