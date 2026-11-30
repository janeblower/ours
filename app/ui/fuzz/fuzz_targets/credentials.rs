//! Checks an `Authorization` header against the configured users, or against the token of the run
//! when there are none: the header is let in exactly when it is `Basic` and its base64 decodes to
//! the name and password of a user (with the role of that user), or exactly `Bearer <token>`.

#![no_main]

use std::sync::LazyLock;

use arbitrary::Arbitrary;
use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
use base64::Engine;
use libfuzzer_sys::fuzz_target;
use ui::fuzz::Server;
use ui::options::{AdminRole, AdminUser};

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
        token: Server::new(TOKEN, "127.0.0.1:9", &[]),
        basic: Server::new(TOKEN, "127.0.0.1:9", &users),
    }
});

#[derive(Arbitrary, Debug)]
enum Header {
    Absent,
    Raw(String),
    Encoded {
        scheme: String,
        name: String,
        password: String,
        pad: u8,
    },
    Known {
        user: u8,
        password_suffix: String,
        scheme_case: u8,
        spaces: u8,
    },
}

fn expected(value: &str) -> Option<AdminRole> {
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

fuzz_target!(|header: Header| {
    let servers = &*SERVERS;
    let encode = |text: String| base64::engine::general_purpose::STANDARD.encode(text);
    let value = match header {
        Header::Absent => None,
        Header::Raw(value) => Some(value),
        Header::Encoded { scheme, name, password, pad } => Some(format!(
            "{scheme} {}{}",
            " ".repeat(pad as usize % 3),
            encode(format!("{name}:{password}"))
        )),
        Header::Known { user, password_suffix, scheme_case, spaces } => {
            let (name, password, _) = USERS[user as usize % 2];
            let scheme = match scheme_case % 3 {
                0 => "Basic",
                1 => "basic",
                _ => "BASIC",
            };
            Some(format!(
                "{scheme} {}{}",
                " ".repeat(spaces as usize % 3),
                encode(format!("{name}:{password}{password_suffix}"))
            ))
        }
    };
    let value = value.as_deref();
    let basic = servers.runtime.block_on(servers.basic.check(value));
    assert_eq!(basic, value.and_then(expected), "header {value:?}");
    let token = servers.runtime.block_on(servers.token.check(value));
    let bearer = value == Some(format!("Bearer {TOKEN}").as_str());
    assert_eq!(token, bearer.then_some(AdminRole::Admin), "header {value:?}");
});
