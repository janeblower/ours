//! Share links split as Go's `net/url` splits them, as far as share links need.

/// A share link's parts, the user and the fragment unescaped.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Link {
    pub scheme: String,
    /// The user and, after a `:`, the password.
    pub user: Option<(String, Option<String>)>,
    /// Without the brackets of an IPv6 address.
    pub host: String,
    pub port: String,
    /// As written, still escaped.
    pub path: String,
    pub query: String,
    pub fragment: String,
}

impl Link {
    pub fn username(&self) -> &str {
        self.user.as_ref().map_or("", |(user, _)| user.as_str())
    }

    pub fn password(&self) -> Option<&str> {
        self.user
            .as_ref()
            .and_then(|(_, password)| password.as_deref())
    }

    /// The parameters by their names in lower case: clients differ in the case they write
    /// (`allowInsecure`, `allowinsecure`), and a link copied out of HTML has `&amp;` between
    /// them.
    pub fn query(&self) -> Query {
        let mut values: Vec<(String, String)> = Vec::new();
        for pair in self.query.split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let (Some(name), Some(value)) = (query_unescape(name), query_unescape(value)) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let name = name.to_lowercase();
            let name = name.strip_prefix("amp;").unwrap_or(&name).to_string();
            values.push((name, value));
        }
        Query(values)
    }
}

/// Parses a link. The user may hold a `/`, as a Trojan password in base64 often does unescaped:
/// the user is everything up to the last `@` before the parameters.
pub fn parse(link: &str) -> Result<Link, String> {
    let (scheme, rest) = link.split_once("://").ok_or("not a share link")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return Err("parse: invalid scheme".to_string());
    }
    let (rest, fragment) = match rest.split_once('#') {
        Some((rest, fragment)) => (
            rest,
            unescape(fragment).ok_or("parse: invalid fragment escape")?,
        ),
        None => (rest, String::new()),
    };
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let host_start = rest.rfind('@').map_or(0, |at| at + 1);
    let end = rest[host_start..]
        .find('/')
        .map_or(rest.len(), |slash| host_start + slash);
    let (authority, path) = rest.split_at(end);
    let (user, host_port) = match authority.rfind('@') {
        Some(at) => {
            let userinfo = &authority[..at];
            let (name, password) = match userinfo.split_once(':') {
                Some((name, password)) => (name, Some(password)),
                None => (userinfo, None),
            };
            let name = unescape(name).ok_or("parse: invalid userinfo escape")?;
            let password = password
                .map(|password| unescape(password).ok_or("parse: invalid userinfo escape"))
                .transpose()?;
            (Some((name, password)), &authority[at + 1..])
        }
        None => (None, authority),
    };
    let (host, port) = split_host_port(host_port)?;
    Ok(Link {
        scheme: scheme.to_lowercase(),
        user,
        host,
        port,
        path: path.to_string(),
        query: query.to_string(),
        fragment,
    })
}

fn split_host_port(text: &str) -> Result<(String, String), String> {
    if let Some(rest) = text.strip_prefix('[') {
        let (host, rest) = rest.split_once(']').ok_or("parse: missing ']' in host")?;
        let port = match rest {
            "" => "",
            _ => rest
                .strip_prefix(':')
                .ok_or("parse: invalid port after host")?,
        };
        check_port(port)?;
        return Ok((host.to_string(), port.to_string()));
    }
    match text.rsplit_once(':') {
        Some((host, port)) => {
            check_port(port)?;
            Ok((
                unescape(host).ok_or("parse: invalid host escape")?,
                port.to_string(),
            ))
        }
        None => Ok((
            unescape(text).ok_or("parse: invalid host escape")?,
            String::new(),
        )),
    }
}

fn check_port(port: &str) -> Result<(), String> {
    if port.bytes().all(|byte| byte.is_ascii_digit()) {
        Ok(())
    } else {
        Err(format!("parse: invalid port \":{port}\" after host"))
    }
}

/// `%XX` escapes decoded; `None` for a broken escape.
pub fn unescape(text: &str) -> Option<String> {
    decode(text, false)
}

/// The same, with `+` read as a space, as in a query.
pub fn query_unescape(text: &str) -> Option<String> {
    decode(text, true)
}

fn decode(text: &str, plus: bool) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let hex = text.get(index + 1..index + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                index += 3;
            }
            b'+' if plus => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// A link's parameters.
pub struct Query(Vec<(String, String)>);

impl Query {
    /// The first of the named spellings the link carries with a value.
    pub fn get(&self, names: &[&str]) -> String {
        for name in names {
            let name = name.to_lowercase();
            if let Some((_, value)) = self.0.iter().find(|(key, _)| *key == name) {
                let value = value.trim();
                if !value.is_empty() {
                    return value.to_string();
                }
            }
        }
        String::new()
    }

    /// A parameter that turns something on: `1`, `true`, or the bare key.
    pub fn flag(&self, names: &[&str]) -> bool {
        names.iter().any(|name| {
            let name = name.to_lowercase();
            self.0
                .iter()
                .find(|(key, _)| *key == name)
                .is_some_and(|(_, value)| {
                    matches!(
                        value.trim().to_lowercase().as_str(),
                        "" | "1" | "true" | "yes" | "on"
                    )
                })
        })
    }

    pub fn list(&self, names: &[&str]) -> Vec<String> {
        self.get(names)
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::to_string)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_links() {
        let link = parse("vless://uuid@[2001:db8::1]:443/p?a=1&amp;B=x+y#name%20one").unwrap();
        assert_eq!(
            (
                link.scheme.as_str(),
                link.username(),
                link.host.as_str(),
                link.port.as_str()
            ),
            ("vless", "uuid", "2001:db8::1", "443")
        );
        assert_eq!(
            (link.path.as_str(), link.fragment.as_str()),
            ("/p", "name one")
        );
        let query = link.query();
        assert_eq!(query.get(&["b"]), "x y");
        assert!(query.flag(&["A"]));
        let link = parse("trojan://pa/ss@host:443?security=tls").unwrap();
        assert_eq!((link.username(), link.host.as_str()), ("pa/ss", "host"));
        let link = parse("socks5://user:pass@host:1080").unwrap();
        assert_eq!(link.password(), Some("pass"));
        assert!(parse("vless://u@host:44x").is_err());
        assert!(parse("no link").is_err());
    }
}
