//! Who may use the Admin API and the dashboard, and where they are served. Not in sing-box: an
//! extension of this implementation.

use std::net::SocketAddr;

use ours_json::{Node, Value};

use ours_codec::{Cx, Decode, Encode, Options, Result, decode_struct};

/// The weakest argon2id cost a hash may carry: OWASP's recommendation, which
/// `ours generate password-hash` writes.
pub const MIN_MEMORY_KIB: u32 = 19456;
pub const MIN_ITERATIONS: u32 = 2;

const GENERATE: &str = "make one with `ours generate password-hash`";

/// The top-level `admin` section.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode)]
pub struct AdminOptions {
    /// The loopback address of the Admin API, as `run --dashboard` gives it.
    pub listen: String,
    /// Without users the API takes the random token printed at start.
    pub users: Vec<AdminUser>,
}

impl Decode for AdminOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        decode_struct(self, node, cx)?;
        if let Value::Object(members) = &node.value {
            for member in members {
                match member.key.as_str() {
                    "listen" => check_listen(&self.listen).map_err(|error| {
                        cx.with_key("listen", |cx| cx.error(&member.value, error))
                    })?,
                    "users" => {
                        let Value::Array(items) = &member.value.value else {
                            continue;
                        };
                        for (index, item) in items.iter().enumerate().skip(1) {
                            let name = &self.users[index].username;
                            if self.users[..index]
                                .iter()
                                .any(|user| user.username == *name)
                            {
                                return Err(cx.with_key("users", |cx| {
                                    cx.with_index(index, |cx| {
                                        cx.error(
                                            item,
                                            format_args!("user `{name}` is listed twice"),
                                        )
                                    })
                                }));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

/// Where the Admin API may listen: a loopback `IP:port`, since Basic credentials and the token
/// travel in clear text.
pub fn check_listen(listen: &str) -> std::result::Result<(), String> {
    let address: SocketAddr = listen
        .parse()
        .map_err(|_| format!("expected a loopback IP:port, not `{listen}`"))?;
    if !address.ip().is_loopback() {
        return Err("the Admin API listens on a loopback address only: reach it from elsewhere through an SSH tunnel (`ssh -L`)".into());
    }
    Ok(())
}

/// One who signs in to the Admin API with HTTP Basic authentication.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode)]
pub struct AdminUser {
    pub username: String,
    /// The PHC string of an argon2id hash of the password.
    pub password_hash: String,
    pub role: AdminRole,
}

impl Decode for AdminUser {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        if let Value::Object(members) = &node.value
            && let Some(member) = members.iter().find(|member| member.key == "password")
        {
            return Err(cx.with_key("password", |cx| cx.error(&member.value, format_args!("a password is not kept in the configuration: write `password_hash`, its argon2id hash; {GENERATE}"))));
        }
        decode_struct(self, node, cx)?;
        let Value::Object(members) = &node.value else {
            return Ok(());
        };
        let at = |key: &str| {
            members
                .iter()
                .find(|member| member.key == key)
                .map(|member| &member.value)
        };
        let whole = node;
        match at("username") {
            None => return Err(cx.error(whole, "`username` is required")),
            Some(value) => {
                if let Err(error) = check_username(&self.username) {
                    return Err(cx.with_key("username", |cx| cx.error(value, error)));
                }
            }
        }
        match at("password_hash") {
            None => {
                return Err(cx.error(
                    whole,
                    format_args!("`password_hash` is required: {GENERATE}"),
                ));
            }
            Some(value) => {
                if let Err(error) = check_password_hash(&self.password_hash) {
                    return Err(cx.with_key("password_hash", |cx| cx.error(value, error)));
                }
            }
        }
        Ok(())
    }
}

fn check_username(name: &str) -> std::result::Result<(), String> {
    if name.is_empty() {
        return Err("expected a name".into());
    }
    // Basic authentication ends the name at the first colon.
    if name.contains(':') || name.chars().any(char::is_control) {
        return Err(format!(
            "`{name}`: a name has no colon or control characters"
        ));
    }
    Ok(())
}

/// The cost an argon2id hash was made with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashCost {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

/// Checks that `hash` is the PHC string of an argon2id hash, version 19, at least as costly as
/// [`MIN_MEMORY_KIB`] and [`MIN_ITERATIONS`]. Whether it is well formed in every detail is
/// left to the verifier.
pub fn check_password_hash(hash: &str) -> std::result::Result<HashCost, String> {
    let fields: Vec<&str> = hash.split('$').collect();
    let algorithm = fields.get(1).copied().unwrap_or_default();
    if !hash.starts_with('$') || algorithm != "argon2id" {
        let what = match algorithm {
            "" => "not a PHC hash string".to_string(),
            "argon2i" | "argon2d" => format!("{algorithm} is not accepted, only argon2id"),
            other if hash.starts_with('$') => {
                format!("`{other}` hashes are not accepted, only argon2id")
            }
            _ => "not a PHC hash string".to_string(),
        };
        return Err(format!("{what}: {GENERATE}"));
    }
    let [_, _, version, params, salt, digest] = fields.as_slice() else {
        return Err(format!(
            "expected `$argon2id$v=19$m=…,t=…,p=…$salt$hash`: {GENERATE}"
        ));
    };
    if *version != "v=19" {
        return Err(format!(
            "argon2id version `{version}` is not accepted, only v=19: {GENERATE}"
        ));
    }
    let mut cost = HashCost {
        memory_kib: 0,
        iterations: 0,
        parallelism: 0,
    };
    for param in params.split(',') {
        let (key, value) = param.split_once('=').unwrap_or((param, ""));
        let value: u32 = value
            .parse()
            .map_err(|_| format!("argon2id parameter `{param}` is not a number"))?;
        match key {
            "m" => cost.memory_kib = value,
            "t" => cost.iterations = value,
            "p" => cost.parallelism = value,
            _ => {
                return Err(format!(
                    "argon2id parameter `{key}` is not accepted: expected m, t and p"
                ));
            }
        }
    }
    if cost.memory_kib == 0 || cost.iterations == 0 || cost.parallelism == 0 {
        return Err("argon2id parameters m, t and p are all required".into());
    }
    if cost.memory_kib < MIN_MEMORY_KIB || cost.iterations < MIN_ITERATIONS {
        return Err(format!(
            "argon2id cost m={},t={} is too weak: at least m={MIN_MEMORY_KIB},t={MIN_ITERATIONS}; {GENERATE}",
            cost.memory_kib, cost.iterations
        ));
    }
    let b64 = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/')
    };
    if !b64(salt) || !b64(digest) {
        return Err(format!(
            "the salt and hash of an argon2id hash are unpadded base64: {GENERATE}"
        ));
    }
    Ok(cost)
}

/// What a user may do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AdminRole {
    /// Everything: the dashboard and the whole API.
    #[default]
    Admin,
    /// `GET /api/v1/metrics` only, for a Prometheus scraper.
    Metrics,
}

impl AdminRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            AdminRole::Admin => "admin",
            AdminRole::Metrics => "metrics",
        }
    }
}

impl Decode for AdminRole {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let mut text = String::new();
        text.decode(node, cx)?;
        *self = match text.as_str() {
            "" | "admin" => AdminRole::Admin,
            "metrics" => AdminRole::Metrics,
            _ => {
                return Err(cx.error(
                    node,
                    format_args!("unknown role `{text}`: expected admin or metrics"),
                ));
            }
        };
        Ok(())
    }
}

impl Encode for AdminRole {
    fn encode(&self) -> Value {
        Value::String(self.as_str().to_string())
    }

    fn is_empty_value(&self) -> bool {
        *self == AdminRole::default()
    }
}

impl ours_codec::References for AdminRole {}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$4p2ZHXpTjQ7bYH5ZB0w1ul2zP8dEXbu4p8bBxi9Fvqc";

    fn decode(json: &str) -> std::result::Result<AdminOptions, String> {
        let node = ours_json::parse(json.as_bytes()).map_err(|error| error.to_string())?;
        let mut cx = Cx::new();
        ours_codec::decode_new::<AdminOptions>(&node, &mut cx).map_err(|error| error.to_string())
    }

    fn user(fields: &str) -> String {
        format!(r#"{{"users": [{{"username": "admin", "password_hash": "{GOOD}"{fields}}}]}}"#)
    }

    #[test]
    fn users_with_argon2id_hashes_are_read() {
        let options = decode(&format!(
            r#"{{"listen": "127.0.0.1:9090", "users": [{{"username": "admin", "password_hash": "{GOOD}"}}, {{"username": "prom", "password_hash": "{GOOD}", "role": "metrics"}}]}}"#
        ))
        .unwrap();
        assert_eq!(options.users.len(), 2);
        assert_eq!(
            (options.users[0].role, options.users[1].role),
            (AdminRole::Admin, AdminRole::Metrics)
        );
    }

    #[test]
    fn a_plain_password_is_refused_with_the_command_that_hashes_it() {
        let error =
            decode(r#"{"users": [{"username": "admin", "password": "hunter2"}]}"#).unwrap_err();
        assert!(
            error.contains("users[0].password") && error.contains("ours generate password-hash"),
            "{error}"
        );
    }

    #[test]
    fn hashes_other_than_argon2id_are_refused() {
        for (hash, expected) in [
            ("hunter2", "not a PHC hash string"),
            (
                "$2b$12$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyzABCDE",
                "`2b` hashes are not accepted",
            ),
            (
                "$argon2i$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
                "argon2i is not accepted",
            ),
            (
                "$argon2id$v=16$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
                "only v=19",
            ),
        ] {
            let error = check_password_hash(hash).unwrap_err();
            assert!(
                error.contains(expected),
                "{hash}: expected `{expected}` in {error}"
            );
        }
    }

    #[test]
    fn weak_costs_are_refused() {
        for hash in [
            "$argon2id$v=19$m=4096,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
            "$argon2id$v=19$m=65536,t=1,p=4$c2FsdHNhbHQ$aGFzaGhhc2g",
        ] {
            let error = check_password_hash(hash).unwrap_err();
            assert!(
                error.contains("too weak") && error.contains("m=19456,t=2"),
                "{hash}: {error}"
            );
        }
        assert_eq!(
            check_password_hash(GOOD),
            Ok(HashCost {
                memory_kib: 19456,
                iterations: 2,
                parallelism: 1
            })
        );
    }

    #[test]
    fn the_listener_stays_on_loopback() {
        let error = decode(r#"{"listen": "0.0.0.0:9090"}"#).unwrap_err();
        assert!(
            error.contains("listen") && error.contains("ssh -L"),
            "{error}"
        );
        assert!(decode(r#"{"listen": "[::1]:9090"}"#).is_ok());
    }

    #[test]
    fn names_are_unique_and_colon_free() {
        let twice = format!(
            r#"{{"users": [{{"username": "a", "password_hash": "{GOOD}"}}, {{"username": "a", "password_hash": "{GOOD}"}}]}}"#
        );
        let error = decode(&twice).unwrap_err();
        assert!(
            error.contains("users[1]") && error.contains("listed twice"),
            "{error}"
        );
        let error = decode(&user("").replace("\"admin\"", "\"a:b\"")).unwrap_err();
        assert!(error.contains("colon"), "{error}");
        let error = decode(r#"{"users": [{"username": "a", "pasword_hash": "x"}]}"#).unwrap_err();
        assert!(error.contains("pasword_hash"), "{error}");
    }

    #[test]
    fn roles_are_admin_or_metrics() {
        let error = decode(&user(r#", "role": "root""#)).unwrap_err();
        assert!(error.contains("unknown role `root`"), "{error}");
    }
}
