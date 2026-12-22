//! The options of an HTTP client, as `http_client` and `http_clients` write them
//! (`option/http.go` in sing-box 1.14.4): which HTTP version a request speaks and how, how its
//! connection is found and secured, and the headers it carries.

use ours_codec::types::{HttpHeader, MemoryBytes};
use ours_config::options::{DialerOptions, HTTP2Options};
use ours_tls_options::OutboundTLSOptions;

/// The largest response body a request accepts. sing-box sets no limit, but this crate reads
/// bodies in full for rule-sets and DoH, so a hostile server must not be able to choose the
/// allocation; `Options::max_body_size` raises or lowers it.
pub const MAX_BODY_SIZE: u64 = 512 << 20;

/// `http_client.version`, and its default when the version is left to the client: the version a
/// client without a `path` or a `Host` header speaks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Version {
    /// HTTP/1.1, and only it.
    Http1,
    /// HTTP/2, unless the fallback is disabled and the server does not speak it.
    #[default]
    Http2,
}

impl Version {
    /// `http_client.version`, where `0` is HTTP/2 unconditionally
    /// (`common/httpclient/client.go:90-93` in sing-box 1.14.4); `http_client` has no `path` or
    /// `Host` option to lower it.
    pub fn from_client(version: i64) -> Result<Version, String> {
        match version {
            0 | 2 => Ok(Version::Http2),
            1 => Ok(Version::Http1),
            // sing-box's QUIC client is not here: refused when the configuration loads, not on
            // each request.
            3 => Err("http_client: version 3 (HTTP/3) is not supported".to_string()),
            other => Err(format!("unknown HTTP version: {other}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Version::Http1 => "HTTP/1.1",
            Version::Http2 => "HTTP/2",
        }
    }
}

/// What a client needs of its options to build its connections. Kept apart from
/// [`ours_http_config::HTTPClient`] so a caller that is not a configuration can describe a
/// client too.
#[derive(Clone, Debug)]
pub struct Options {
    pub version: Version,
    /// An explicitly chosen version is kept: a server that does not speak it fails the request
    /// instead of being spoken to in HTTP/1.1.
    pub disable_version_fallback: bool,
    /// Sent with every request; a `Host` header among them names the server.
    pub headers: HttpHeader,
    pub http2: HTTP2Options,
    pub tls: OutboundTLSOptions,
    pub dialer: DialerOptions,
    /// The largest response body accepted, [`MAX_BODY_SIZE`] unless the caller says otherwise.
    pub max_body_size: u64,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            version: Version::Http2,
            disable_version_fallback: false,
            headers: HttpHeader::default(),
            // The HTTP/2 options of the client; the others are singular in sing-box.
            http2: HTTP2Options::default(),
            tls: OutboundTLSOptions::default(),
            dialer: DialerOptions::default(),
            max_body_size: MAX_BODY_SIZE,
        }
    }
}

impl Options {
    /// The options of a configured `http_client`, with the defaults sing-box gives them: TLS is
    /// on, and an empty version is HTTP/2.
    pub fn from_client(client: &ours_http_config::HTTPClient) -> Result<Options, String> {
        Ok(Options {
            version: Version::from_client(client.version)?,
            disable_version_fallback: client.disable_version_fallback,
            headers: client.headers.clone(),
            http2: client.http2_options.clone(),
            tls: client.tls.clone().unwrap_or_default(),
            dialer: DialerOptions {
                detour: client.detour.clone(),
                ..DialerOptions::default()
            },
            ..Options::default()
        })
    }

    /// The `Host` header of the client, which names the server in place of the URL's host.
    pub fn host(&self) -> Option<String> {
        self.headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("host"))
            .and_then(|(_, values)| values.iter().next().cloned())
    }

    /// Every header of the client but `Host`, which is carried by the request's authority.
    pub fn request_headers(&self) -> Vec<(String, String)> {
        self.headers
            .iter()
            .filter(|(name, _)| !name.eq_ignore_ascii_case("host"))
            .flat_map(|(name, values)| {
                values
                    .iter()
                    .map(move |value| (name.clone(), value.clone()))
            })
            .collect()
    }

    /// `stream_receive_window` and `connection_receive_window`, in the bounds the HTTP/2 protocol
    /// keeps: sing-box passes whatever the user wrote, h2 `assert!`s on one out of range and the
    /// release profile aborts on a panic, so an out-of-range window is refused while the client
    /// is built instead. A zero is the protocol default, as x/net reads it.
    /// What the HTTP/2 pool of these options sets its connections up with.
    pub fn pool_settings(&self) -> ours_http_client::pool::Settings {
        ours_http_client::pool::Settings {
            windows: self.windows(),
            max_concurrent_streams: self.max_concurrent_streams(),
            keep_alive_period: self.keep_alive_period(),
            idle_timeout: self.idle_timeout(),
        }
    }

    pub fn windows(&self) -> Result<(Option<u32>, Option<u32>), String> {
        Ok((
            window(&self.http2.stream_receive_window, "stream_receive_window")?,
            window(
                &self.http2.connection_receive_window,
                "connection_receive_window",
            )?,
        ))
    }

    /// `max_concurrent_streams`, as an HTTP/2 setting.
    pub fn max_concurrent_streams(&self) -> Result<Option<u32>, String> {
        match self.http2.max_concurrent_streams {
            0 => Ok(None),
            value => u32::try_from(value)
                .map(Some)
                .map_err(|_| format!("max_concurrent_streams: {value} is out of range")),
        }
    }

    /// `idle_timeout`, used twice as sing-box does: as the `PingTimeout` a read-idle PING waits
    /// for its pong, and — unlike sing-box, whose `http2.Transport` never closes an idle
    /// connection — as how long a connection may sit without a stream. The caller picks the
    /// default when the options name none.
    pub fn idle_timeout(&self) -> Option<std::time::Duration> {
        u64::try_from(self.http2.idle_timeout.as_nanos())
            .ok()
            .filter(|&nanos| nanos > 0)
            .map(std::time::Duration::from_nanos)
    }

    /// `keep_alive_period`, as sing-box hands it to `ReadIdleTimeout`: a PING goes out after
    /// this much read idleness, not on a blind timer.
    pub fn keep_alive_period(&self) -> Option<std::time::Duration> {
        u64::try_from(self.http2.keep_alive_period.as_nanos())
            .ok()
            .filter(|&nanos| nanos > 0)
            .map(std::time::Duration::from_nanos)
    }

    /// The largest response body a request accepts.
    pub fn max_body_size(&self) -> u64 {
        self.max_body_size
    }
}

/// The `h2` protocol maximum for a receive window (`proto::MAX_WINDOW_SIZE`); `Builder` and
/// `Connection::set_target_window_size` assert it, and the release profile aborts on a panic.
const MAX_WINDOW_SIZE: u64 = (1 << 31) - 1;

fn window(value: &Option<MemoryBytes>, name: &str) -> Result<Option<u32>, String> {
    let Some(value) = value else { return Ok(None) };
    let value = value.value();
    if value == 0 {
        return Ok(None);
    }
    if value > MAX_WINDOW_SIZE {
        return Err(format!("{name}: {value} is out of range"));
    }
    Ok(Some(value as u32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_codec::types::Listable;

    #[test]
    fn versions_resolve_as_sing_box_does() {
        // `http_client`: `0` is HTTP/2, whatever the request's path or Host.
        assert_eq!(Version::from_client(0).unwrap(), Version::Http2);
        assert_eq!(Version::from_client(1).unwrap(), Version::Http1);
        assert_eq!(Version::from_client(2).unwrap(), Version::Http2);
        assert_eq!(
            Version::from_client(3).unwrap_err(),
            "http_client: version 3 (HTTP/3) is not supported"
        );
        assert_eq!(
            Version::from_client(4).unwrap_err(),
            "unknown HTTP version: 4"
        );
    }

    #[test]
    fn configured_clients_take_sing_box_defaults() {
        let client = ours_http_config::HTTPClient::default();
        let options = Options::from_client(&client).unwrap();
        assert_eq!(options.version, Version::Http2);
        let mut explicit = client;
        explicit.version = 1;
        assert_eq!(
            Options::from_client(&explicit).unwrap().version,
            Version::Http1
        );
    }

    #[test]
    fn the_host_header_names_the_server() {
        let mut options = Options::default();
        options.headers.insert(
            "Host".to_string(),
            Listable(vec!["example.com".to_string()]),
        );
        options
            .headers
            .insert("User-Agent".to_string(), Listable(vec!["test".to_string()]));
        assert_eq!(options.host().as_deref(), Some("example.com"));
        assert_eq!(
            options.request_headers(),
            vec![("User-Agent".to_string(), "test".to_string())]
        );
    }

    #[test]
    fn windows_are_bounded_by_the_protocol() {
        let mut options = Options::default();
        assert_eq!(options.windows().unwrap(), (None, None));
        // The bound is h2's `MAX_WINDOW_SIZE`, not `u32::MAX`: both of these would be accepted
        // by a `u32` check and then aborted by h2's assertion.
        for value in [(1u64 << 31), u64::from(u32::MAX), u64::from(u32::MAX) + 1] {
            let too_large = |()| ours_codec::types::RawBytes {
                value,
                ..Default::default()
            };
            options.http2.stream_receive_window =
                Some(ours_codec::types::MemoryBytes(too_large(())));
            assert!(options.windows().is_err(), "{value} should be refused");
            options.http2.stream_receive_window = None;
            options.http2.connection_receive_window =
                Some(ours_codec::types::MemoryBytes(too_large(())));
            assert!(options.windows().is_err(), "{value} should be refused");
            options.http2.connection_receive_window = None;
        }
        let largest = ours_codec::types::RawBytes {
            value: (1u64 << 31) - 1,
            ..Default::default()
        };
        options.http2.stream_receive_window = Some(ours_codec::types::MemoryBytes(largest));
        assert_eq!(options.windows().unwrap(), (Some((1 << 31) - 1), None));
        // A zero is the protocol default, as x/net reads it.
        options.http2.stream_receive_window = Some(ours_codec::types::MemoryBytes(
            ours_codec::types::RawBytes::default(),
        ));
        assert_eq!(options.windows().unwrap(), (None, None));
        options.http2.max_concurrent_streams = -1;
        assert!(options.max_concurrent_streams().is_err());
    }
}
