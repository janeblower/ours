//! Basic authentication for the inbound, as sing's `auth.Authenticator` and `net/http`'s
//! `parseBasicAuth` have it.

use std::sync::Arc;
use subtle::ConstantTimeEq;

use ours_api::Access;
use ours_api::access::InboundAccess;
use ours_codec::types::User;

#[derive(Debug)]
struct Entry {
    name: String,
    password: String,
    access: Access,
}

/// The users an inbound accepts, by name.
///
/// A later user with the same name takes it over. sing's `auth.Authenticator` accepts the
/// password of either; the configuration refuses a repeated name, so the two do not differ.
#[derive(Clone, Debug, Default)]
pub struct Authenticator {
    users: Arc<[Entry]>,
}

impl Authenticator {
    pub fn new(users: &[User]) -> Authenticator {
        Authenticator::build(users, |_| Access::default())
    }

    /// The users of an inbound, each with the access its reloads keep.
    pub fn of(users: &[User], access: &InboundAccess) -> Authenticator {
        Authenticator::build(users, |user| access.of(user))
    }

    fn build(users: &[User], access: impl Fn(&User) -> Access) -> Authenticator {
        let mut entries: Vec<Entry> = Vec::with_capacity(users.len());
        for user in users {
            let new = Entry {
                name: user.username.clone(),
                password: user.password.clone(),
                access: access(user),
            };
            match entries.iter_mut().find(|entry| entry.name == new.name) {
                Some(entry) => *entry = new,
                None => entries.push(new),
            }
        }
        Authenticator {
            users: entries.into(),
        }
    }

    /// Whether any user is configured: an inbound without users asks for no authentication.
    pub fn required(&self) -> bool {
        !self.users.is_empty()
    }

    pub fn len(&self) -> usize {
        self.users.len()
    }

    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }

    /// Whether `username` with `password` is a configured user.
    pub fn verify(&self, username: &str, password: &str) -> bool {
        self.find(username, password).is_some()
    }

    /// Checks a `Proxy-Authorization` value; gives the user it names.
    ///
    /// The scheme is matched case-insensitively as Go's `parseBasicAuth` does with
    /// `strings.EqualFold`, and the credentials are base64 of `username:password`, split at the
    /// first colon so a password may contain one.
    pub fn check(&self, authorization: &str) -> Option<&str> {
        self.authenticate(authorization).map(|(name, _)| name)
    }

    /// As [`check`](Self::check), with the user's access.
    pub fn authenticate(&self, authorization: &str) -> Option<(&str, &Access)> {
        let (username, password) = parse_basic(authorization)?;
        let user = self.find(&username, &password)?;
        Some((&user.name, &user.access))
    }

    fn find(&self, username: &str, password: &str) -> Option<&Entry> {
        let user = self.users.iter().find(|entry| entry.name == username)?;
        bool::from(user.password.as_bytes().ct_eq(password.as_bytes())).then_some(user)
    }
}

/// The username and password of a `Basic` authorization value.
pub fn parse_basic(authorization: &str) -> Option<(String, String)> {
    let (scheme, encoded) = authorization.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = crate::http::base64::decode(encoded.trim())?;
    let text = String::from_utf8(decoded).ok()?;
    let (username, password) = text.split_once(':')?;
    Some((username.to_string(), password.to_string()))
}

/// The `Proxy-Authorization` value for `username` and `password`.
pub fn basic(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        crate::http::base64::encode(format!("{username}:{password}").as_bytes())
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(name: &str, password: &str) -> User {
        User {
            username: name.to_string(),
            password: password.to_string(),
        }
    }

    #[test]
    fn parses_what_go_parses() {
        assert_eq!(
            parse_basic("Basic dXNlcjpwYXNz"),
            Some(("user".to_string(), "pass".to_string()))
        );
        assert_eq!(
            parse_basic("basic dXNlcjpwYXNz"),
            Some(("user".to_string(), "pass".to_string()))
        );
        assert_eq!(
            parse_basic("BASIC dXNlcjpwYXNz"),
            Some(("user".to_string(), "pass".to_string()))
        );
        // A password may contain a colon; the split is at the first one.
        assert_eq!(
            parse_basic(&basic("user", "p:a:ss")),
            Some(("user".to_string(), "p:a:ss".to_string()))
        );
        // An empty password is one.
        assert_eq!(
            parse_basic(&basic("user", "")),
            Some(("user".to_string(), String::new()))
        );
        assert_eq!(parse_basic("Bearer dXNlcjpwYXNz"), None);
        assert_eq!(parse_basic("Basic"), None);
        assert_eq!(parse_basic("Basic !!!"), None);
        // `parseBasicAuth` needs the colon, even with empty parts.
        assert_eq!(
            parse_basic(&format!("Basic {}", crate::http::base64::encode(b"user"))),
            None
        );
    }

    #[test]
    fn no_users_means_no_authentication() {
        let authenticator = Authenticator::new(&[]);
        assert!(!authenticator.required());
        assert!(authenticator.check("Basic dXNlcjpwYXNz").is_none());
    }

    #[test]
    fn checks_against_the_configured_users() {
        let authenticator =
            Authenticator::new(&[user("alice", "secret-1"), user("bob", "secret-2")]);
        assert_eq!(
            authenticator.check(&basic("alice", "secret-1")),
            Some("alice")
        );
        assert_eq!(authenticator.check(&basic("bob", "secret-2")), Some("bob"));
        assert_eq!(authenticator.check(&basic("alice", "secret-2")), None);
        assert_eq!(authenticator.check(&basic("carol", "secret-1")), None);
        assert_eq!(authenticator.check(""), None);
        assert!(authenticator.required());
    }

    #[test]
    fn a_later_user_of_the_same_name_takes_over() {
        let authenticator = Authenticator::new(&[user("alice", "old"), user("alice", "new")]);
        assert_eq!(authenticator.len(), 1);
        assert_eq!(authenticator.check(&basic("alice", "new")), Some("alice"));
        assert_eq!(authenticator.check(&basic("alice", "old")), None);
    }
}
