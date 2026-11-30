//! Responses the inbound writes to a client, as Go's `http.Response.Write` writes them for
//! `sing-box`'s status codes.

/// The realm a 407 names.
pub const REALM: &str = "proxy";

/// The reason phrase for the status codes the inbound answers with, as Go's `StatusText` has it.
pub fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        407 => "Proxy Authentication Required",
        413 => "Request Entity Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        505 => "HTTP Version Not Supported",
        _ => "",
    }
}

/// A response head with no body, already serialized: `Content-Length: 0`, and the connection
/// kept or closed as `keep_alive` says, in the version the request came in.
///
/// HTTP/1.0 keeps a connection only when asked: the reference then writes both `Connection:
/// keep-alive` and `Proxy-Connection: keep-alive` (`writeReject` in `transport/http`).
pub fn head(
    major: u8,
    minor: u8,
    status: u16,
    headers: &[(&str, &str)],
    keep_alive: bool,
) -> Vec<u8> {
    let mut text = format!("HTTP/{major}.{minor} {status} {}\r\n", reason(status));
    for (name, value) in headers {
        text.push_str(name);
        text.push_str(": ");
        text.push_str(value);
        text.push_str("\r\n");
    }
    if !keep_alive {
        text.push_str("Connection: close\r\n");
    } else if (major, minor) == (1, 0) {
        text.push_str("Connection: keep-alive\r\nProxy-Connection: keep-alive\r\n");
    }
    text.push_str("Content-Length: 0\r\n\r\n");
    text.into_bytes()
}

/// The same for a head that could not be read, so its version is unknown: HTTP/1.1, closing.
pub fn unframed(status: u16) -> Vec<u8> {
    head(1, 1, status, &[], false)
}

/// The `200` a `CONNECT` is answered with before the tunnel takes over, in the version the
/// request came in, as sing's `HandleConnectionEx` writes it.
pub fn established(major: u8, minor: u8) -> Vec<u8> {
    format!("HTTP/{major}.{minor} 200 Connection established\r\n\r\n").into_bytes()
}

/// A `407` asking for `Proxy-Authorization`, as `writeReject` writes it.
pub fn proxy_auth_required(major: u8, minor: u8, keep_alive: bool) -> Vec<u8> {
    let challenge = format!("Basic realm=\"{REALM}\", charset=\"UTF-8\"");
    head(
        major,
        minor,
        407,
        &[("Proxy-Authenticate", challenge.as_str())],
        keep_alive,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reject_has_no_body_and_says_whether_it_closes() {
        assert_eq!(
            head(1, 1, 400, &[], false),
            b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );
        assert_eq!(
            head(1, 1, 502, &[], true),
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
        );
        assert_eq!(
            head(1, 0, 407, &[], true),
            b"HTTP/1.0 407 Proxy Authentication Required\r\nConnection: keep-alive\r\nProxy-Connection: keep-alive\r\nContent-Length: 0\r\n\r\n"
        );
    }

    #[test]
    fn the_auth_challenge_names_the_realm() {
        let text = String::from_utf8(proxy_auth_required(1, 1, true)).unwrap();
        assert!(text.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"));
        assert!(text.contains("Proxy-Authenticate: Basic realm=\"proxy\", charset=\"UTF-8\"\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
        assert!(!text.contains("Connection: close"));
        assert!(
            String::from_utf8(proxy_auth_required(1, 1, false))
                .unwrap()
                .contains("Connection: close\r\n")
        );
    }

    #[test]
    fn connect_is_answered_in_the_requests_version() {
        assert_eq!(
            established(1, 1),
            b"HTTP/1.1 200 Connection established\r\n\r\n"
        );
        assert_eq!(
            established(1, 0),
            b"HTTP/1.0 200 Connection established\r\n\r\n"
        );
    }
}
