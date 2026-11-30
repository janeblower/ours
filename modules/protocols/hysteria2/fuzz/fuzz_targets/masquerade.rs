//! The HTTP/3 masquerade a peer reaches before it has authenticated: whatever path and headers it
//! sends, the answer is made from inside the configured directory (a secret beside it is never
//! read or listed) and a served range lies within the file.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_hysteria2::masquerade::{self, Reply};
use ours_quinn_ext::h3::Fields;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::SystemTime;

const SECRET: &[u8] = b"OUTSIDE-THE-ROOT-SECRET";

fn root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let outer = std::env::temp_dir().join(format!("hy2-masq-fuzz-{}", std::process::id()));
        let root = outer.join("www");
        std::fs::create_dir_all(root.join("sub/deep")).unwrap();
        std::fs::create_dir_all(root.join("home")).unwrap();
        std::fs::write(outer.join("outside.txt"), SECRET).unwrap();
        std::fs::write(root.join("a.txt"), b"hello masquerade, a plain file").unwrap();
        std::fs::write(root.join("blob"), [0x89, b'P', b'N', b'G', 0, 1, 2, 3]).unwrap();
        std::fs::write(root.join("empty"), b"").unwrap();
        std::fs::write(root.join("sub/b.html"), b"<html>b</html>").unwrap();
        std::fs::write(root.join("home/index.html"), b"<html>home</html>").unwrap();
        std::fs::write(root.join("weird name:1%.txt"), b"x").unwrap();
        root
    })
}

fn line(text: &str) -> String {
    text.replace(['\r', '\n'], "")
}

fn serve(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let mut lines = text.split('\n').map(line);
    let mut next = || lines.next().unwrap_or_default();
    let (path, range, since, method, none_match) = (next(), next(), next(), next(), next());
    let method = if method.is_empty() { "GET" } else { &method };
    let mut fields: Fields = vec![
        (":method".to_string(), method.to_string()),
        (":path".to_string(), path.clone()),
    ];
    for (name, value) in [
        ("range", &range),
        ("if-modified-since", &since),
        ("if-none-match", &none_match),
    ] {
        if !value.is_empty() {
            fields.push((name.to_string(), value.clone()));
        }
    }

    let (decoded, _) = masquerade::split_target(&path);
    let url = if decoded.starts_with('/') {
        decoded
    } else {
        format!("/{decoded}")
    };
    assert!(
        masquerade::clean(&url)
            .split('/')
            .all(|part| part != ".." && part != "."),
        "cleaned path keeps a dot segment for {path:?}"
    );

    match masquerade::answer(root(), &fields) {
        Reply::File {
            head,
            file,
            start,
            length,
        } => {
            let size = file.metadata().unwrap().len();
            assert!(start + length <= size, "{start}+{length} > {size}");
            let mut body = vec![0u8; length as usize];
            let read = file.read_at(&mut body, start).unwrap();
            assert!(
                !body[..read].windows(SECRET.len()).any(|w| w == SECRET),
                "served the file outside the root for {path:?}"
            );
            let status = &head.iter().find(|(n, _)| n == ":status").unwrap().1;
            assert!(status == "200" && length == size || status == "206" && length > 0);
        }
        Reply::Whole { head, body } => {
            let hidden = |bytes: &[u8]| {
                ["outside.txt", "OUTSIDE-THE-ROOT"]
                    .iter()
                    .any(|needle| bytes.windows(needle.len()).any(|w| w == needle.as_bytes()))
            };
            assert!(!hidden(&body), "listed or read outside the root for {path:?}");
            for (name, value) in &head {
                if name == "location" {
                    let path = value.split('?').next().unwrap();
                    assert!(!path.starts_with("//") && !path.contains("://"), "{value}");
                }
            }
        }
    }
}

fn pure(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    masquerade::percent_decode(&text);
    let encoded = masquerade::escape_path(&text);
    if !text.contains(['\\']) {
        let back = masquerade::percent_decode(&encoded);
        let back = back.strip_prefix("./").unwrap_or(&back);
        assert_eq!(back, text.strip_prefix("./").unwrap_or(&text));
    }
    if let Some(seconds) = masquerade::parse_http_date(&text)
        && seconds < 253_402_300_800
    {
        let time = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds);
        assert_eq!(
            masquerade::parse_http_date(&masquerade::http_date(time)),
            Some(seconds)
        );
    }
}

fuzz_target!(|data: &[u8]| {
    match data.split_first() {
        Some((0, rest)) => pure(rest),
        Some((_, rest)) => serve(rest),
        None => {}
    }
});
