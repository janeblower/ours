//! Reads an admin HTTP request from raw bytes, as the listener does. What comes out as an API
//! request has a head within the limit, a body of the length the head declared and within the
//! limit, a method and path the API serves, and was let in only by the token of the run (no users)
//! or by the Basic credentials of a configured user; the metrics role reaches nothing but the
//! metrics. Reading the same bytes twice gives the same answer.

#![no_main]

use std::sync::LazyLock;

use arbitrary::Arbitrary;
use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
use base64::Engine;
use libfuzzer_sys::fuzz_target;
use ui::fuzz::{MAX_BODY, MAX_HEAD, Read, Server};
use ui::options::{AdminRole, AdminUser};

const AUTHORITY: &str = "127.0.0.1:9";
const TOKEN: &str = "t0k";
const USERS: [(&str, &str, AdminRole); 2] = [
    ("alice", "secret", AdminRole::Admin),
    ("bob", "hunter2", AdminRole::Metrics),
];

struct Servers {
    runtime: tokio::runtime::Runtime,
    token: Server,
    basic: Server,
}

static SERVERS: LazyLock<Servers> = LazyLock::new(|| {
    let cheap = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(8, 1, 1, None).unwrap(),
    );
    let users: Vec<AdminUser> = USERS
        .iter()
        .map(|(name, password, role)| AdminUser {
            username: name.to_string(),
            password_hash: cheap
                .hash_password_with_salt(password.as_bytes(), b"0123456789abcdef")
                .unwrap()
                .to_string(),
            role: *role,
        })
        .collect();
    Servers {
        runtime: tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap(),
        token: Server::new(TOKEN, AUTHORITY, &[]),
        basic: Server::new(TOKEN, AUTHORITY, &users),
    }
});

#[derive(Arbitrary, Debug)]
enum Auth {
    None,
    Token,
    Basic(u8, bool),
    Wrong(String),
}

#[derive(Arbitrary, Debug)]
struct Request {
    raw: Option<Vec<u8>>,
    basic: bool,
    method: u8,
    path: String,
    version_ok: bool,
    host: u8,
    headers: Vec<(String, String)>,
    auth: Auth,
    accept_encoding: Option<String>,
    length: Option<u32>,
    body: Vec<u8>,
}

impl Request {
    fn bytes(&self) -> Vec<u8> {
        if let Some(raw) = &self.raw {
            return raw.clone();
        }
        let method = ["GET", "POST", "PUT", "get", "G ET"][self.method as usize % 5];
        let path = match self.path.as_str() {
            "" => "/api/v1/metrics",
            path => path,
        };
        let version = if self.version_ok { "HTTP/1.1" } else { "HTTP/1.0" };
        let mut head = format!("{method} {path} {version}\r\n");
        let host = match self.host % 4 {
            0 => AUTHORITY,
            1 => "localhost:1234",
            2 => "evil.example",
            _ => "",
        };
        head.push_str(&format!("Host: {host}\r\n"));
        match &self.auth {
            Auth::None => {}
            Auth::Token => head.push_str(&format!("Authorization: Bearer {TOKEN}\r\n")),
            Auth::Basic(user, upper) => {
                let (name, password, _) = USERS[*user as usize % 2];
                let credentials = base64::engine::general_purpose::STANDARD
                    .encode(format!("{name}:{password}"));
                let scheme = if *upper { "BASIC" } else { "Basic" };
                head.push_str(&format!("Authorization: {scheme} {credentials}\r\n"));
            }
            Auth::Wrong(value) => head.push_str(&format!("Authorization: {value}\r\n")),
        }
        if let Some(accept) = &self.accept_encoding {
            head.push_str(&format!("Accept-Encoding: {accept}\r\n"));
        }
        if let Some(length) = self.length {
            head.push_str(&format!("Content-Length: {length}\r\n"));
        }
        for (key, value) in &self.headers {
            head.push_str(&format!("{key}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn basic_role(value: &str) -> Option<AdminRole> {
    let scheme = value.get(..6)?;
    if !scheme.eq_ignore_ascii_case("basic ") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(value[6..].trim())
        .ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (name, password) = decoded.split_once(':')?;
    USERS
        .iter()
        .find(|user| user.0 == name && user.1 == password)
        .map(|user| user.2)
}

fuzz_target!(|request: Request| {
    let servers = &*SERVERS;
    let bytes = request.bytes();
    let server = if request.basic { &servers.basic } else { &servers.token };
    let outcome = servers.runtime.block_on(server.read(&bytes, AUTHORITY));
    if !request.basic {
        let again = servers.runtime.block_on(server.read(&bytes, AUTHORITY));
        assert_eq!(format!("{outcome:?}"), format!("{again:?}"));
    }
    let Ok(read) = outcome else {
        return;
    };
    let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4) else {
        panic!("a request was read from bytes without an end of head");
    };
    assert!(end <= MAX_HEAD);
    let head = std::str::from_utf8(&bytes[..end]).expect("a head that is not text was read");
    let authorization = header(head, "authorization");
    let role = match (request.basic, authorization) {
        (false, Some(value)) => (value == format!("Bearer {TOKEN}")).then_some(AdminRole::Admin),
        (true, Some(value)) => basic_role(value),
        (_, None) => None,
    };
    match read {
        Read::Static(_) => {}
        Read::Asset => {
            if request.basic {
                assert_eq!(role.is_some() && role != Some(AdminRole::Metrics), true);
            }
        }
        Read::Api(method, path, body) => {
            assert!(method == "GET" || method == "POST");
            assert!(path.starts_with("/api/"));
            assert!(body.len() <= MAX_BODY);
            let length = header(head, "content-length").map_or(0, |n| n.parse::<usize>().unwrap());
            assert_eq!(body.len(), length);
            assert_eq!(&bytes[end..end + length], body.as_slice());
            let role = role.expect("an API request was let in without credentials");
            if role == AdminRole::Metrics {
                assert!(method == "GET" && path.split('?').next() == Some("/api/v1/metrics"));
            }
        }
    }
});
