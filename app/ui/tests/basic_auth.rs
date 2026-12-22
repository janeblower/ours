//! The Admin API with `admin.users`: the browser is asked for credentials on every path, a
//! metrics scraper reads the metrics only, and the token is no longer taken.
#![cfg(feature = "api")]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use argon2::{Argon2, PasswordHasher};
use base64::Engine;
use ui::options::{AdminRole, AdminUser};

fn user(name: &str, password: &str, role: AdminRole) -> AdminUser {
    let hash = Argon2::default()
        .hash_password_with_salt(password.as_bytes(), b"0123456789abcdef")
        .unwrap()
        .to_string();
    AdminUser {
        username: name.into(),
        password_hash: hash,
        role,
    }
}

/// The status line and headers of the answer to `GET path`.
fn get(address: &str, path: &str, credentials: Option<&str>) -> String {
    get_as(address, path, credentials, "")
}

/// The same, with headers of the client's own, each ending in CRLF.
fn get_as(address: &str, path: &str, credentials: Option<&str>, headers: &str) -> String {
    let mut client = TcpStream::connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let authorization = credentials.map_or(String::new(), |credentials| {
        format!(
            "Authorization: Basic {}\r\n",
            base64::engine::general_purpose::STANDARD.encode(credentials)
        )
    });
    client
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: {address}\r\n{authorization}{headers}\r\n")
                .as_bytes(),
        )
        .unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    let reply = String::from_utf8_lossy(&reply).into_owned();
    reply
        .split("\r\n\r\n")
        .next()
        .unwrap_or_default()
        .to_string()
}

#[test]
fn users_sign_in_with_basic_authentication() {
    let address = format!("127.0.0.1:{}", ours_testkit::free_port());
    let (started, listening) = std::sync::mpsc::channel();
    let server = address.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let users = [
                user("admin", "secret", AdminRole::Admin),
                user("prom", "scrape", AdminRole::Metrics),
            ];
            let mut requests = ui::listen(&server, &users).await.unwrap();
            started.send(()).unwrap();
            // Taken and dropped: the answer is a 503, but it was let through.
            while requests.next().await.is_some() {}
        })
    });
    listening.recv().unwrap();
    let status = |head: &str| head.split(' ').nth(1).unwrap_or_default().to_string();

    for path in ["/", "/api/v1/status"] {
        let head = get(&address, path, None);
        assert_eq!(status(&head), "401", "{path} without credentials: {head}");
        assert!(
            head.contains("\r\nWWW-Authenticate: Basic realm=\"ours\", charset=\"UTF-8\"\r\n"),
            "{path}: {head}"
        );
    }
    let head = get(&address, "/", Some("admin:wrong"));
    assert_eq!(status(&head), "401", "wrong password: {head}");
    let head = get(&address, "/", Some("admin:secret"));
    // Without the dashboard there is no page at `/`, but the sign-in let the request through.
    let page = if cfg!(feature = "dashboard") {
        "200"
    } else {
        "404"
    };
    assert_eq!(status(&head), page, "admin on /: {head}");
    let head = get(&address, "/api/v1/status", Some("admin:secret"));
    assert_eq!(
        status(&head),
        "503",
        "admin on the API, past the sign-in: {head}"
    );
    for path in ["/", "/api/v1/status"] {
        let head = get(&address, path, Some("prom:scrape"));
        assert_eq!(status(&head), "403", "metrics on {path}: {head}");
    }
    // A browser that is refused the page is told why on a page, and still asked to sign in.
    let browser = "Accept: text/html,application/xhtml+xml\r\n";
    let head = get_as(&address, "/", None, browser);
    assert_eq!(
        status(&head),
        "401",
        "a browser without credentials: {head}"
    );
    assert!(
        head.contains("Content-Type: text/html") && head.contains("WWW-Authenticate: Basic"),
        "a browser without credentials: {head}"
    );
    let head = get_as(&address, "/", Some("prom:scrape"), browser);
    assert_eq!(status(&head), "403", "metrics in a browser: {head}");
    assert!(
        head.contains("Content-Type: text/html"),
        "metrics in a browser: {head}"
    );
    let head = get(&address, "/api/v1/metrics", Some("prom:scrape"));
    assert_eq!(
        status(&head),
        "503",
        "metrics on the metrics, past the sign-in: {head}"
    );
}
