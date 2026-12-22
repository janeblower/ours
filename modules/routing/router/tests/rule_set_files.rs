//! The `rule-set` command's conversions against what sing-box writes: `data/` holds sources and
//! the files `sing-box rule-set compile`, `decompile` and `convert --type adguard` made of them.

use std::io::Read;

use ours_mod_router::files;

fn data(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// What a binary rule-set holds before compression: zlib streams of the same data differ
/// between implementations.
fn body(file: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    flate2::read::ZlibDecoder::new(&file[4..])
        .read_to_end(&mut body)
        .unwrap();
    body
}

fn same_file(ours: &[u8], theirs: &[u8], case: &str) {
    assert_eq!(ours[..4], theirs[..4], "{case}: header");
    assert!(
        body(ours) == body(theirs),
        "{case}: {} bytes before compression, sing-box has {}",
        body(ours).len(),
        body(theirs).len()
    );
}

#[test]
fn sources_compile_as_sing_box_compiles_them() {
    same_file(
        &files::compile(&data("source.json")).unwrap(),
        &data("source.srs"),
        "source.json",
    );
    same_file(
        &files::compile(&data("legacy.json")).unwrap(),
        &data("legacy.srs"),
        "legacy.json",
    );
    let error =
        files::compile(br#"{"version": 2, "rules": [{"network_type": "wifi"}]}"#).unwrap_err();
    assert!(
        error.contains("network_type") && error.contains("version 3"),
        "{error}"
    );
}

#[test]
fn binaries_decompile_as_sing_box_decompiles_them() {
    let ours = files::decompile(&data("source.srs")).unwrap();
    let theirs = String::from_utf8(data("source.decompiled.json")).unwrap();
    assert_eq!(
        ours_json::parse(ours.as_bytes()).unwrap(),
        ours_json::parse(theirs.as_bytes()).unwrap(),
        "ours:\n{ours}"
    );
    let error = files::decompile(&data("adguard.srs")).unwrap_err();
    assert!(error.contains("AdGuard"), "{error}");
}

#[test]
fn adguard_filters_convert_as_sing_box_converts_them() {
    let text = String::from_utf8(data("adguard.txt")).unwrap();
    let (ours, ignored, parsed) = files::convert_adguard(&text).unwrap();
    assert_eq!((ignored, parsed), (2, 8));
    same_file(&ours, &data("adguard.srs"), "adguard.txt");
}

static PROCESS: ours_api::Module = ours_mod_rule_process::MODULE;

/// As `sing-box rule-set match` reports `source.srs`: rules 0 and 1 for `re12.example`, the
/// inverted rule 1 for addresses. Rule 2 is left out: sing-box matches its `network_type` branch
/// with no network monitor to ask.
#[test]
fn matching_rules_are_named_by_index() {
    let source = data("source.srs");
    let extensions = || Some(std::sync::Arc::new(ours_api::Extensions::new(&[&PROCESS])));
    let indexes = |matched: Vec<(usize, String)>| {
        matched
            .into_iter()
            .map(|(index, _)| index)
            .collect::<Vec<_>>()
    };
    let matched = files::matching(&source, "binary", &[], "re12.example", extensions()).unwrap();
    assert!(matched[0].1.contains("domain_regex"), "{}", matched[0].1);
    assert_eq!(indexes(matched), [0, 1]);
    assert_eq!(
        indexes(files::matching(&source, "binary", &[], "8.8.8.8", extensions()).unwrap()),
        [1]
    );
    assert_eq!(
        indexes(files::matching(&source, "binary", &[], "10.1.2.3", extensions()).unwrap()),
        [1]
    );
    assert_eq!(
        indexes(
            files::matching(
                &data("source.json"),
                "source",
                &[],
                "a.root.example",
                extensions()
            )
            .unwrap()
        ),
        [0, 1]
    );
    let described = |file: &str, format: &str| {
        files::matching(&data(file), format, &[], "a.root.example", extensions()).unwrap()[0]
            .1
            .clone()
    };
    assert_eq!(
        described("source.json", "source"),
        "domain=[exact.example mixed.example root.example] domain_suffix=[root.example .dotted.example co] \
         domain_keyword=kw domain_regex=^re\\d+\\.example$"
    );
    assert_eq!(
        described("source.srs", "binary"),
        "domain/domain_suffix=<binary> domain_keyword=kw domain_regex=^re\\d+\\.example$"
    );
    let error = files::matching(&source, "binary", &[], "a.example", None).unwrap_err();
    assert!(error.contains("process_name"), "{error}");
    assert!(files::matching(&source, "yaml", &[], "a.example", None).is_err());
}

#[cfg(feature = "rule-set-dat")]
#[test]
fn dat_categories_convert_to_binary_rule_sets() {
    let geodata = |name: &str| {
        std::fs::read(format!(
            "{}/../../../libs/geodat/tests/data/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    };
    let site = files::convert_dat(
        &geodata("geosite.dat"),
        &["cn".to_string(), "google@ads".to_string()],
    )
    .unwrap();
    assert_eq!(site[3], 2, "version");
    let source = files::decompile(&site).unwrap();
    for expected in ["\"cn\"", "ads.google.cn", "baidu", "^ads\\\\d+"] {
        assert!(source.contains(expected), "{expected} in\n{source}");
    }
    assert_eq!(
        files::matching(&site, "binary", &[], "ads.google.cn", None)
            .unwrap()
            .len(),
        1
    );
    let ip = files::convert_dat(
        &geodata("geoip.dat"),
        &["private".to_string(), "!cn".to_string()],
    )
    .unwrap();
    let source = files::decompile(&ip).unwrap();
    assert!(
        source.contains("10.0.0.0/8")
            && source.contains("fc00::/7")
            && source.contains("\"invert\": true"),
        "{source}"
    );
    assert_eq!(
        files::matching(
            &geodata("geoip.dat"),
            "dat",
            &["private".to_string()],
            "192.168.1.1",
            None
        )
        .unwrap()
        .len(),
        1
    );
}
