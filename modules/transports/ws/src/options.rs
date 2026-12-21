//! The `transport.ws` block and what this transport makes of it.

use std::collections::BTreeMap;

use ours_codec::types::{HttpHeader, Listable, Prefixable};
use ours_transport_api::Setup;

/// The `transport.ws` block as configured.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
pub struct Config {
    pub path: String,
    pub headers: HttpHeader,
    pub max_early_data: u32,
    pub early_data_header_name: String,
    pub trusted_proxies: Listable<Prefixable>,
}

/// The options one WebSocket transport is built from, with the configuration-time checks
/// sing-box does not make but a bad value would only fail later as a wire error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The request path, always beginning with `/`; sing-box adds the slash itself when the
    /// configuration omits it.
    pub path: String,
    /// Headers the client sends after its own. The client's `Host` is taken from here when one
    /// is present; on the server they are ignored, as `v2raywebsocket/server.go` builds an
    /// upgrader from them and never uses it.
    pub headers: BTreeMap<String, Listable<String>>,
    /// How many bytes of the first payload may ride in the handshake.
    pub max_early_data: u32,
    /// The header early data rides in, when it does not ride in the path.
    pub early_data_header_name: String,
    /// The peers whose `X-Forwarded-For` names the client; loopback when empty.
    pub trusted_proxies: Vec<Prefixable>,
}

impl Options {
    /// Reads the configuration, refusing header names and values the request writer would refuse
    /// anyway so the error names the option instead of the connection.
    pub fn new(options: &Config) -> Result<Options, String> {
        for (name, values) in &options.headers {
            if !is_header_name(name) {
                return Err(format!("websocket header name `{name}` is not a token"));
            }
            if name.eq_ignore_ascii_case("host")
                && let Some(host) = values.first()
                && !ours_proto::http1::valid_host(host.as_bytes())
            {
                return Err(format!("websocket Host `{host}` is not a valid host"));
            }
            for value in values.iter() {
                if value.contains(['\r', '\n', '\0']) {
                    return Err(format!("websocket header `{name}` carries a line break"));
                }
            }
        }
        if !options.early_data_header_name.is_empty()
            && !is_header_name(&options.early_data_header_name)
        {
            return Err(format!(
                "early_data_header_name `{}` is not a token",
                options.early_data_header_name
            ));
        }
        Ok(Options {
            path: normalize_path(&options.path),
            headers: options.headers.clone(),
            max_early_data: options.max_early_data,
            early_data_header_name: options.early_data_header_name.clone(),
            trusted_proxies: options.trusted_proxies.to_vec(),
        })
    }

    /// The path the server compares against, as configured with a leading slash.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Whether early data can ride in the request path: sing-box's condition for a prefix path
    /// check instead of an exact one.
    pub fn early_data_in_path(&self) -> bool {
        self.max_early_data > 0 && self.early_data_header_name.is_empty()
    }
}

/// sing-box prefixes `/` when the configured path has none.
pub fn normalize_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

fn is_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// The `Host` the client sends: the configured `Host` header, else the server as the caller
/// named it.
pub fn host_for(
    server: &ours_api::Destination,
    headers: &BTreeMap<String, Listable<String>>,
) -> String {
    if let Some(values) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("Host"))
        .map(|(_, values)| values)
        && let Some(value) = values.first()
    {
        return value.clone();
    }
    server.to_string()
}

/// Builds the client from a configuration object, for one outbound.
pub fn client(options: &Config, setup: &Setup) -> Result<crate::Client, String> {
    Ok(crate::Client::new(Options::new(options)?, setup.clone()))
}

/// Builds the server from a configuration object, for one inbound.
pub fn server(options: &Config, setup: &Setup) -> Result<crate::Server, String> {
    Ok(crate::Server::new(Options::new(options)?, setup.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_gain_a_leading_slash() {
        assert_eq!(normalize_path(""), "/");
        assert_eq!(normalize_path("ws"), "/ws");
        assert_eq!(normalize_path("/ws"), "/ws");
    }

    #[test]
    fn early_data_rides_in_the_path_only_without_a_header_name() {
        let mut options = Options {
            path: "/ws".into(),
            headers: BTreeMap::new(),
            max_early_data: 0,
            early_data_header_name: String::new(),
            trusted_proxies: Vec::new(),
        };
        assert!(!options.early_data_in_path());
        options.max_early_data = 16;
        assert!(options.early_data_in_path());
        options.early_data_header_name = "X-Data".into();
        assert!(!options.early_data_in_path());
    }

    #[test]
    fn host_comes_from_the_headers_first() {
        let server = ours_api::Destination::Domain("example.com".into(), 443);
        assert_eq!(host_for(&server, &BTreeMap::new()), "example.com:443");
        let mut headers = BTreeMap::new();
        headers.insert(
            "host".to_string(),
            Listable(vec!["cdn.example".to_string()]),
        );
        assert_eq!(host_for(&server, &headers), "cdn.example");
    }

    #[test]
    fn broken_header_names_are_refused() {
        let mut options = Config {
            path: "/ws".into(),
            ..Default::default()
        };
        options
            .headers
            .insert("Bad Name".into(), Listable(vec!["v".into()]));
        assert!(Options::new(&options).is_err());

        let mut options = Config {
            path: "/ws".into(),
            ..Default::default()
        };
        options
            .headers
            .insert("X-Ok".into(), Listable(vec!["a\r\nb".into()]));
        assert!(Options::new(&options).is_err());

        let mut options = Config {
            path: "/ws".into(),
            ..Default::default()
        };
        options.early_data_header_name = "Bad Header".into();
        assert!(Options::new(&options).is_err());
    }

    #[test]
    fn hosts_the_server_would_refuse_are_refused() {
        for (host, ok) in [("cdn.example:443", true), ("a b", false), ("a@b", false)] {
            let mut options = Config::default();
            options
                .headers
                .insert("Host".into(), Listable(vec![host.into()]));
            assert_eq!(Options::new(&options).is_ok(), ok, "{host:?}");
        }
    }
}
