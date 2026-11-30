//! Who a request comes from: the random token of this run, or, once `admin.users` lists anyone,
//! HTTP Basic credentials checked against their argon2id hashes.
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

use crate::options::{AdminRole, AdminUser};
use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tokio::sync::Semaphore;

/// How long a checked `Authorization` value is taken without hashing it again.
const REMEMBERED: Duration = Duration::from_secs(600);
const REMEMBERED_MAX: usize = 64;
/// What a refused attempt waits before its answer: guesses come no faster than this per
/// connection.
const REFUSED_DELAY: Duration = Duration::from_millis(if cfg!(any(test, feature = "fuzzing")) {
    10
} else {
    1000
});
pub(crate) const CHALLENGE: &str = "WWW-Authenticate: Basic realm=\"ours\", charset=\"UTF-8\"\r\n";

/// Why a request is not let in.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Denied {
    /// No valid credentials: the status `401`, with a Basic challenge when users sign in.
    Unauthorized { basic: bool },
}

struct User {
    name: String,
    hash: String,
    role: AdminRole,
}

struct Remembered {
    role: AdminRole,
    until: Instant,
}

struct Users {
    list: std::sync::Arc<[User]>,
    /// Bumped by each change of the users: a check that started before it remembers nothing.
    generation: u64,
    remembered: HashMap<[u8; 32], Remembered>,
}

pub(crate) struct Auth {
    token: String,
    authority: String,
    /// Keys what is remembered, so that no credentials are kept, only a MAC of them.
    key: [u8; 32],
    users: Mutex<Users>,
    /// One argon2 check at a time: each takes 19 MiB and tens of milliseconds of a CPU.
    hashing: Semaphore,
}

impl Auth {
    pub(crate) fn new(
        token: String,
        key: [u8; 32],
        authority: String,
        users: &[AdminUser],
    ) -> Self {
        let auth = Auth {
            token,
            authority,
            key,
            users: Mutex::new(Users {
                list: Vec::new().into(),
                generation: 0,
                remembered: HashMap::new(),
            }),
            hashing: Semaphore::new(1),
        };
        auth.set(users);
        auth
    }

    /// Whether users sign in with a name and password rather than the token.
    pub(crate) fn basic(&self) -> bool {
        !self.lock().list.is_empty()
    }

    fn url(&self, show_token: bool) -> String {
        if self.basic() {
            format!("http://{}/ (sign in as one of admin.users)", self.authority)
        } else if show_token {
            format!("http://{}/#token={}", self.authority, self.token)
        } else {
            format!(
                "http://{}/ (configure admin.users to sign in)",
                self.authority
            )
        }
    }

    pub(crate) fn print_url(&self, label: &str) {
        // Keep the bearer token out of the systemd journal, including on hot reload.
        let show_token = std::env::var_os("JOURNAL_STREAM").is_none();
        eprintln!("{label}: {}", self.url(show_token));
    }

    fn set(&self, users: &[AdminUser]) {
        let mut state = self.lock();
        state.list = users
            .iter()
            .map(|user| User {
                name: user.username.clone(),
                hash: user.password_hash.clone(),
                role: user.role,
            })
            .collect();
        state.generation += 1;
        state.remembered.clear();
    }

    /// Takes the users of a configuration that now runs; what was remembered is forgotten.
    pub(crate) fn configure(&self, users: &[AdminUser]) {
        let was = self.basic();
        self.set(users);
        match (was, self.basic()) {
            (false, true) => tracing::info!(
                "admin: users sign in with their passwords; the token of this run is no longer taken"
            ),
            (true, false) => {
                tracing::info!("admin: no users configured; the API takes the token of this run");
                self.print_url("Dashboard");
            }
            _ => {}
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Users> {
        self.users
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn mac(&self, value: &str) -> [u8; 32] {
        let mut mac =
            <Hmac<Sha256> as KeyInit>::new_from_slice(&self.key).expect("HMAC takes any key");
        mac.update(value.as_bytes());
        mac.finalize().into_bytes().into()
    }

    /// The role `authorization`, the value of the header, grants.
    pub(crate) async fn check(
        &self,
        authorization: Option<&str>,
        source: SocketAddr,
    ) -> Result<AdminRole, Denied> {
        let (list, generation, mac) = {
            let mut state = self.lock();
            if state.list.is_empty() {
                let expected = format!("Bearer {}", self.token);
                return match authorization
                    .is_some_and(|value| bool::from(value.as_bytes().ct_eq(expected.as_bytes())))
                {
                    true => Ok(AdminRole::Admin),
                    false => Err(Denied::Unauthorized { basic: false }),
                };
            }
            let Some(value) = authorization.filter(|value| {
                value
                    .get(..6)
                    .is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic "))
            }) else {
                return Err(Denied::Unauthorized { basic: true });
            };
            let mac = self.mac(value);
            let now = Instant::now();
            match state.remembered.get(&mac) {
                Some(remembered) if remembered.until > now => return Ok(remembered.role),
                Some(_) => drop(state.remembered.remove(&mac)),
                None => {}
            }
            (state.list.clone(), state.generation, mac)
        };
        let value = authorization.unwrap_or_default();
        let credentials = base64::engine::general_purpose::STANDARD
            .decode(value[6..].trim())
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok());
        let (name, password) = credentials
            .as_deref()
            .and_then(|text| text.split_once(':'))
            .unwrap_or(("", ""));
        // Every name is compared, and an unknown one is checked against a hash all the same:
        // the time an answer takes does not tell which names exist.
        let mut found = None;
        for user in list.iter() {
            if bool::from(user.name.as_bytes().ct_eq(name.as_bytes())) {
                found = Some(user);
            }
        }
        let hash = found.map_or_else(|| DECOY.as_str(), |user| user.hash.as_str());
        let verified = {
            let _permit = self
                .hashing
                .acquire()
                .await
                .map_err(|_| Denied::Unauthorized { basic: true })?;
            let (hash, password) = (hash.to_string(), password.to_string());
            tokio::task::spawn_blocking(move || {
                Argon2::default()
                    .verify_password(password.as_bytes(), hash.as_str())
                    .is_ok()
            })
            .await
            .unwrap_or(false)
        };
        match found {
            Some(user) if verified => {
                let mut state = self.lock();
                if state.generation == generation {
                    let now = Instant::now();
                    if state.remembered.len() >= REMEMBERED_MAX {
                        state
                            .remembered
                            .retain(|_, remembered| remembered.until > now);
                    }
                    if state.remembered.len() >= REMEMBERED_MAX
                        && let Some(oldest) = state
                            .remembered
                            .iter()
                            .min_by_key(|(_, remembered)| remembered.until)
                            .map(|(mac, _)| *mac)
                    {
                        state.remembered.remove(&oldest);
                    }
                    state.remembered.insert(
                        mac,
                        Remembered {
                            role: user.role,
                            until: now + REMEMBERED,
                        },
                    );
                }
                Ok(user.role)
            }
            _ => {
                let reason = match found {
                    Some(user) => format!("wrong password for `{}`", user.name),
                    None => "unknown user name".to_string(),
                };
                refused(source, &reason);
                tokio::time::sleep(REFUSED_DELAY).await;
                Err(Denied::Unauthorized { basic: true })
            }
        }
    }

    #[cfg(test)]
    fn remembered(&self) -> usize {
        self.lock().remembered.len()
    }
}

/// A hash of no one's password, as costly as the weakest a user may have.
static DECOY: LazyLock<String> = LazyLock::new(|| {
    Argon2::default()
        .hash_password_with_salt(b"", b"ours-admin-decoy")
        .map(|hash| hash.to_string())
        .unwrap_or_default()
});

/// Logs a refused sign-in: each at debug, and at info the first of each minute with how many
/// came since the last such line.
fn refused(source: SocketAddr, reason: &str) {
    const EVERY: Duration = Duration::from_secs(60);
    static LAST: Mutex<Option<(Instant, u64)>> = Mutex::new(None);
    tracing::debug!("admin: refused sign-in from {source}: {reason}");
    let mut last = LAST.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let since = match *last {
        Some((logged, ref mut since)) if logged.elapsed() < EVERY => return *since += 1,
        Some((_, since)) => since,
        None => 0,
    };
    *last = Some((Instant::now(), 0));
    drop(last);
    match since {
        0 => tracing::info!("admin: refused sign-in from {source}: {reason}"),
        _ => tracing::info!(
            "admin: refused sign-in from {source}: {reason} ({since} more refused since the last such line; debug logs each)"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn basic(credentials: &str) -> String {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(credentials)
        )
    }

    const SOURCE: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::LOCALHOST,
        1,
    ));

    fn auth(users: &[AdminUser]) -> Auth {
        Auth::new("t0ken".into(), [7; 32], "127.0.0.1:9090".into(), users)
    }

    #[tokio::test]
    async fn without_users_the_token_is_taken() {
        let auth = auth(&[]);
        assert_eq!(
            auth.check(Some("Bearer t0ken"), SOURCE).await,
            Ok(AdminRole::Admin)
        );
        assert_eq!(
            auth.check(Some("Bearer t0ke"), SOURCE).await,
            Err(Denied::Unauthorized { basic: false })
        );
        assert_eq!(
            auth.check(None, SOURCE).await,
            Err(Denied::Unauthorized { basic: false })
        );
        assert!(
            auth.url(true).ends_with("#token=t0ken"),
            "{}",
            auth.url(true)
        );
        assert!(!auth.url(false).contains("t0ken"));
    }

    #[tokio::test]
    async fn users_sign_in_with_their_passwords_and_the_token_is_refused() {
        let auth = auth(&[
            user("admin", "secret", AdminRole::Admin),
            user("prom", "scrape", AdminRole::Metrics),
        ]);
        assert_eq!(
            auth.check(Some(&basic("admin:secret")), SOURCE).await,
            Ok(AdminRole::Admin)
        );
        assert_eq!(
            auth.check(Some(&basic("prom:scrape")), SOURCE).await,
            Ok(AdminRole::Metrics)
        );
        assert_eq!(
            auth.check(Some("Bearer t0ken"), SOURCE).await,
            Err(Denied::Unauthorized { basic: true })
        );
        assert_eq!(
            auth.check(None, SOURCE).await,
            Err(Denied::Unauthorized { basic: true })
        );
        for wrong in ["admin:secreT", "nobody:secret", "admin", ""] {
            assert_eq!(
                auth.check(Some(&basic(wrong)), SOURCE).await,
                Err(Denied::Unauthorized { basic: true }),
                "{wrong:?}"
            );
        }
        assert!(!auth.url(true).contains("token"), "{}", auth.url(true));
    }

    #[tokio::test]
    async fn a_checked_value_is_remembered_until_the_users_change() {
        let auth = auth(&[user("admin", "secret", AdminRole::Admin)]);
        let header = basic("admin:secret");
        assert_eq!(
            auth.check(Some(&header), SOURCE).await,
            Ok(AdminRole::Admin)
        );
        assert_eq!(auth.remembered(), 1);
        // Remembered: answered without waiting for the hash, which another check holds.
        let held = auth.hashing.acquire().await.unwrap();
        let again = tokio::time::timeout(
            Duration::from_millis(100),
            auth.check(Some(&header), SOURCE),
        )
        .await;
        assert_eq!(again.ok(), Some(Ok(AdminRole::Admin)));
        drop(held);
        auth.configure(&[user("admin", "other", AdminRole::Metrics)]);
        assert_eq!(auth.remembered(), 0);
        assert_eq!(
            auth.check(Some(&header), SOURCE).await,
            Err(Denied::Unauthorized { basic: true })
        );
        assert_eq!(
            auth.check(Some(&basic("admin:other")), SOURCE).await,
            Ok(AdminRole::Metrics)
        );
    }

    #[test]
    fn comparison_covers_every_byte() {
        assert!(bool::from(b"abc".ct_eq(b"abc")) && bool::from(b"".ct_eq(b"")));
        for (a, b) in [
            (&b"abc"[..], &b"abd"[..]),
            (b"xbc", b"abc"),
            (b"abc", b"ab"),
            (b"ab", b"abc"),
            (b"", b"a"),
        ] {
            assert!(!bool::from(a.ct_eq(b)), "{a:?} {b:?}");
        }
    }

    #[test]
    fn the_decoy_is_as_costly_as_the_weakest_hash() {
        let cost = crate::options::check_password_hash(&DECOY).unwrap();
        assert_eq!(
            (cost.memory_kib, cost.iterations),
            (
                crate::options::MIN_MEMORY_KIB,
                crate::options::MIN_ITERATIONS
            )
        );
    }
}
