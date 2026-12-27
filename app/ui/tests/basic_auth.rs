//! The Admin API with `admin.users`: the dashboard's files are open and its API asks for a name and
//! password, or the session opened with them; a metrics scraper reads the metrics only, and the
//! token is no longer taken.
#![cfg(feature = "api")]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
use base64::Engine;
use ui::options::{AdminRole, AdminUser};

fn user(name: &str, password: &str, role: AdminRole) -> AdminUser {
    // The least cost there is: under emulation a hash of the default one takes seconds.
    let cost = Params::new(8, 1, 1, None).unwrap();
    let hash = Argon2::new(Algorithm::Argon2id, Version::V0x13, cost)
        .hash_password_with_salt(password.as_bytes(), b"0123456789abcdef")
        .unwrap()
        .to_string();
    AdminUser {
        username: name.into(),
        password_hash: hash,
        role,
    }
}

/// The answer to a request with `headers`, each ending in CRLF.
fn ask(address: &str, request: &str, headers: &str) -> (String, String) {
    let mut client = TcpStream::connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let body = if request.starts_with("POST") {
        "{}"
    } else {
        ""
    };
    client
        .write_all(
            format!(
                "{request} HTTP/1.1\r\nHost: {address}\r\nContent-Length: {}\r\n{headers}\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    let reply = String::from_utf8_lossy(&reply);
    let (head, body) = reply.split_once("\r\n\r\n").unwrap_or_default();
    (head.to_string(), body.to_string())
}

fn basic(credentials: &str) -> String {
    format!(
        "Authorization: Basic {}\r\n",
        base64::engine::general_purpose::STANDARD.encode(credentials)
    )
}

fn status(head: &str) -> &str {
    head.split(' ').nth(1).unwrap_or_default()
}

/// Serves `users` on a free port; every request let through is answered `503`.
fn start(users: Vec<AdminUser>) -> String {
    let address = format!("127.0.0.1:{}", ours_testkit::free_port());
    let (started, listening) = std::sync::mpsc::channel();
    let server = address.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut requests = ui::listen(&server, &users).await.unwrap();
            started.send(()).unwrap();
            while requests.next().await.is_some() {}
        })
    });
    listening.recv().unwrap();
    address
}

const LET_IN: &str = "503";
const BASIC: &str = "\r\nWWW-Authenticate: Basic realm=\"ours\", charset=\"UTF-8\"\r\n";
const BEARER: &str = "\r\nWWW-Authenticate: Bearer realm=\"ours\"\r\n";
const PAGE: &str = "X-Ours-Page: 1\r\n";

#[test]
fn users_sign_in_with_basic_authentication() {
    let address = start(vec![
        user("admin", "secret", AdminRole::Admin),
        user("prom", "scrape", AdminRole::Metrics),
    ]);
    let files = if cfg!(feature = "dashboard") {
        "200"
    } else {
        "404"
    };
    let (head, _) = ask(&address, "GET /", "");
    assert_eq!(status(&head), files, "the page before a sign-in: {head}");
    // The window of the browser is for those who have no form of their own.
    for (headers, challenge) in [
        (String::new(), BASIC),
        (basic("admin:wrong"), BASIC),
        (PAGE.to_string(), BEARER),
        (PAGE.to_string() + &basic("admin:wrong"), BEARER),
        ("Authorization: Bearer 00\r\n".to_string(), BEARER),
    ] {
        let (head, body) = ask(&address, "GET /api/v1/status", &headers);
        assert_eq!(status(&head), "401", "{headers:?}: {head}");
        assert!(head.contains(challenge), "{headers:?}: {head}");
        assert!(body.contains("\"sign_in\": \"users\""), "{body}");
    }
    for (request, credentials, expected) in [
        ("GET /api/v1/status", "admin:secret", LET_IN),
        ("GET /api/v1/metrics", "prom:scrape", LET_IN),
        ("GET /api/v1/status", "prom:scrape", "403"),
        ("POST /api/v1/metrics", "prom:scrape", "403"),
    ] {
        let (head, _) = ask(&address, request, &basic(credentials));
        assert_eq!(
            status(&head),
            expected,
            "{request} as {credentials}: {head}"
        );
    }
}

#[test]
fn a_session_stands_for_the_name_and_password() {
    let address = start(vec![
        user("admin", "secret", AdminRole::Admin),
        user("prom", "scrape", AdminRole::Metrics),
    ]);
    let open = |headers: &str| {
        ask(
            &address,
            "POST /api/v1/session",
            &format!("{PAGE}{headers}"),
        )
    };
    for wrong in ["admin:wrong", "nobody:secret"] {
        let (head, body) = open(&basic(wrong));
        assert_eq!(status(&head), "401", "{wrong}: {head}");
        assert!(body.contains("wrong name or password"), "{wrong}: {body}");
    }
    let (head, body) = open(&basic("prom:scrape"));
    assert_eq!(
        status(&head),
        "403",
        "a session of the metrics role: {head}"
    );
    assert!(
        body.contains("the metrics role reads GET /api/v1/metrics only"),
        "{body}"
    );
    let (head, body) = open(&basic("admin:secret"));
    assert_eq!(status(&head), "200", "{head} {body}");
    assert!(
        body.contains("\"name\": \"admin\"") && body.contains("\"role\": \"admin\""),
        "{body}"
    );
    let token = body
        .split("\"token\": \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    assert_eq!(token.len(), 64, "{body}");
    let session = format!("Authorization: Bearer {token}\r\n");
    let state = || status(&ask(&address, "GET /api/v1/status", &session).0).to_string();
    assert_eq!(state(), LET_IN);
    // Otherwise a session would go on past its own end.
    assert_eq!(status(&open(&session).0), "401", "a session from a session");
    let (_, body) = ask(&address, "POST /api/v1/session/close", &session);
    assert!(body.contains("\"closed\": true"), "{body}");
    assert_eq!(state(), "401", "after the session is closed");
}

#[test]
fn without_users_the_token_signs_in() {
    let address = start(Vec::new());
    let (head, body) = ask(&address, "GET /api/v1/status", "");
    assert_eq!(status(&head), "401", "{head}");
    assert!(
        !head.contains("WWW-Authenticate") && body.contains("\"sign_in\": \"token\""),
        "{head} {body}"
    );
    let (head, body) = ask(&address, "POST /api/v1/session", &basic("admin:secret"));
    assert_eq!(status(&head), "400", "{head}");
    assert!(
        body.contains("sign in with the token of this run"),
        "{body}"
    );
}

#[test]
fn a_foreign_name_is_told_how_to_reach_the_page() {
    let address = start(Vec::new());
    let mut client = TcpStream::connect(&address).unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: <b>router.lan\r\n\r\n")
        .unwrap();
    let mut page = String::new();
    client.read_to_string(&mut page).unwrap();
    assert!(page.starts_with("HTTP/1.1 403 "), "{page}");
    let port = address.rsplit(':').next().unwrap();
    let command = format!("ssh -L {port}:{address} router");
    assert_eq!(
        page.matches(&command).count(),
        2,
        "in both languages: {page}"
    );
    assert!(
        page.contains("lang=\"en\"") && !page.contains("<b>") && !page.contains("href"),
        "{page}"
    );
}
