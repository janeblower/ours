//! What an inbound answers a connection that is no client of its own: Caddy's answers, as
//! Caddy 2.11 gives them on a host it serves no site for.

use std::time::Duration;

use ours_api::Stream;
use ours_clock::{Clock, ClockOffset};
use ours_proto::{decoy, http1};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const MALFORMED: &str = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request";

/// The decoy serving one end of a pipe, of which `read` was taken already; the other end.
fn serve(read: &[u8], alpn: &'static str) -> DuplexStream {
    serve_by(read, alpn, Clock::default())
}

/// The same, the decoy dating its answers by `clock`.
fn serve_by(read: &[u8], alpn: &'static str, clock: Clock) -> DuplexStream {
    let (client, server) = tokio::io::duplex(1 << 16);
    let read = read.to_vec();
    ours_api::task::spawn(async move {
        decoy::answer(Stream::Boxed(Box::new(server)), read, alpn, &clock).await;
    });
    client
}

/// What comes back until the server ends the stream, `Date` masked; `None` if it stays open.
async fn until_end(client: &mut DuplexStream) -> Option<String> {
    let mut back = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut back))
        .await
        .ok()?
        .unwrap();
    Some(mask(&back))
}

/// One answer head, `Date` masked; the stream stays open after it.
async fn head(client: &mut DuplexStream) -> String {
    let mut back = Vec::new();
    while !back.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut byte))
            .await
            .expect("no answer")
            .unwrap();
        back.push(byte[0]);
    }
    mask(&back)
}

fn mask(data: &[u8]) -> String {
    let text = String::from_utf8_lossy(data);
    match text.find("Date: ") {
        Some(at) => format!("{}Date: <date>{}", &text[..at], &text[at + 35..]),
        None => text.into_owned(),
    }
}

#[tokio::test]
async fn a_request_gets_caddys_empty_answer_and_the_connection_stays() {
    let mut client = serve(b"GET / HTTP/1.1\r\nHo", "");
    client
        .write_all(b"st: example.com\r\nUser-Agent: curl/8.5.0\r\n\r\n")
        .await
        .unwrap();
    let expected = "HTTP/1.1 200 OK\r\nServer: Caddy\r\nDate: <date>\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(head(&mut client).await, expected, "first request");
    client.write_all(b"POST /\xe9 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\n\r\nabcHEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n").await.unwrap();
    assert_eq!(head(&mut client).await, expected, "request with a body");
    // Go sets no length on an answer to HEAD whose handler wrote nothing.
    let closing = "HTTP/1.1 200 OK\r\nServer: Caddy\r\nDate: <date>\r\nConnection: close\r\n\r\n";
    assert_eq!(
        until_end(&mut client).await.as_deref(),
        Some(closing),
        "request asking to close"
    );
}

#[tokio::test]
async fn the_date_is_the_instance_clocks() {
    let clock = Clock::default();
    clock.set_offset(ClockOffset::from_nanos(400 * 86_400 * 1_000_000_000));
    let before = http1::date(&clock);
    let mut client = serve_by(b"GET / HTTP/1.0\r\n\r\n", "", clock.clone());
    let mut back = Vec::new();
    client.read_to_end(&mut back).await.unwrap();
    let after = http1::date(&clock);
    let back = String::from_utf8(back).unwrap();
    let date = back
        .lines()
        .find_map(|line| line.strip_prefix("Date: "))
        .unwrap();
    assert!(
        date == before || date == after,
        "{date}, the instance's {before}"
    );
    assert_ne!(date, http1::date(&Clock::default()), "the system's time");
}

#[tokio::test]
async fn an_old_request_is_answered_in_its_version_and_closed() {
    let mut client = serve(b"GET / HTTP/1.0\r\n\r\n", "");
    let expected = "HTTP/1.0 200 OK\r\nServer: Caddy\r\nDate: <date>\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(until_end(&mut client).await.as_deref(), Some(expected));
}

#[tokio::test]
async fn a_connect_gets_no_length_and_ends_the_connection() {
    for version in ["1.1", "1.0"] {
        let request = format!(
            "CONNECT a:443 HTTP/{version}\r\nHost: a:443\r\nConnection: keep-alive\r\n\r\n"
        );
        let mut client = serve(request.as_bytes(), "");
        let expected = format!("HTTP/{version} 200 OK\r\nServer: Caddy\r\nDate: <date>\r\n\r\n");
        assert_eq!(
            until_end(&mut client).await.as_deref(),
            Some(&*expected),
            "HTTP/{version}"
        );
    }
}

#[tokio::test]
async fn what_go_cannot_parse_gets_its_400_once_a_line_ends() {
    let cases: [(&str, &[u8], &str); 4] = [
        ("garbage line", b"\x00\x01binary garbage\n", MALFORMED),
        (
            "trojan key of no user",
            b"0123456789abcdef0123456789abcdef0123456789abcdef01234567\r\n\x01\x01",
            MALFORMED,
        ),
        (
            "bad header",
            b"GET / HTTP/1.1\r\nHost example.com\r\n\r\n",
            MALFORMED,
        ),
        (
            "no Host",
            b"GET / HTTP/1.1\r\n\r\n",
            "HTTP/1.1 400 Bad Request: missing required Host header\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request: missing required Host header",
        ),
    ];
    for (name, read, expected) in cases {
        let mut client = serve(read, "");
        assert_eq!(
            until_end(&mut client).await.as_deref(),
            Some(expected),
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_head_past_the_limit_gets_431() {
    let mut client = serve(b"GET / HTTP/1.1\r\n", "");
    let header = format!("X-Long: {}\r\n", "a".repeat(70 * 1024));
    let _ = client.write_all(header.as_bytes()).await;
    let expected = "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n431 Request Header Fields Too Large";
    assert_eq!(until_end(&mut client).await.as_deref(), Some(expected));
}

/// Go's reader takes a first line cut short by the deadline as whole: garbage gets the `400`
/// then, and what could be a request is closed unanswered, as Caddy does after its minute.
#[tokio::test(start_paused = true)]
async fn a_line_unended_is_waited_for_until_the_time_runs_out() {
    for (name, read, expected) in [
        ("garbage", &b"xxxxxxxx"[..], MALFORMED),
        (
            "a request unfinished",
            &b"GET / HTTP/1.1\r\nHost: exa"[..],
            "",
        ),
    ] {
        let mut client = serve(read, "");
        let mut byte = [0u8; 1];
        let early = tokio::time::timeout(Duration::from_secs(30), client.read(&mut byte)).await;
        assert!(
            early.is_err(),
            "{name}: answered before the time for a request ran out: {early:?}"
        );
        let mut back = Vec::new();
        tokio::time::timeout(Duration::from_secs(60), client.read_to_end(&mut back))
            .await
            .expect("not closed once the time ran out")
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&back), expected, "{name}");
    }
}

/// A peer that sends requests and reads none is closed once the time runs out, though the
/// answers fill its buffer.
#[tokio::test(start_paused = true)]
async fn a_peer_that_does_not_read_is_closed_in_time() {
    let (mut client, server) = tokio::io::duplex(4096);
    let task = ours_api::task::spawn(async move {
        let read = Vec::new();
        decoy::answer(Stream::Boxed(Box::new(server)), read, "", &Clock::default()).await;
    });
    for _ in 0..100 {
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        tokio::task::yield_now().await;
    }
    tokio::time::timeout(Duration::from_secs(120), task)
        .await
        .expect("the decoy still holds the connection")
        .unwrap();
}

/// A peer that ends the connection with a request unfinished gets the `400`, as from Caddy; one
/// that sent nothing gets nothing.
#[tokio::test]
async fn an_end_is_answered_only_after_bytes() {
    for (name, read, expected) in [
        ("garbage", &b"xxxx"[..], MALFORMED),
        ("a request unfinished", &b"GET / HT"[..], MALFORMED),
        ("nothing", &b""[..], ""),
    ] {
        let mut client = serve(read, "");
        client.shutdown().await.unwrap();
        assert_eq!(
            until_end(&mut client).await.as_deref(),
            Some(expected),
            "{name}"
        );
    }
}

/// Whatever is left of a body the client still sends is skipped, not read as the next request.
#[tokio::test]
async fn a_body_that_comes_in_parts_is_skipped() {
    let mut client = serve(
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9000\r\n\r\nabc",
        "",
    );
    assert!(head(&mut client).await.starts_with("HTTP/1.1 200 OK\r\n"));
    client.write_all(&[b'\n'; 5000]).await.unwrap();
    client.write_all(&[b'\n'; 3997]).await.unwrap();
    client.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
    let next = until_end(&mut client).await.unwrap();
    assert!(next.starts_with("HTTP/1.0 200 OK\r\n"), "{next}");
}

/// The limits golang.org/x/net/http2's server announces by default.
#[tokio::test]
async fn h2_announces_the_settings_of_gos_server() {
    let mut client = serve(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "h2");
    let mut header = [0u8; 9];
    client.read_exact(&mut header).await.unwrap();
    assert_eq!(header[3], 4, "SETTINGS first");
    let mut settings = vec![0u8; usize::from(header[2])];
    client.read_exact(&mut settings).await.unwrap();
    let value = |id: u8| {
        let entry = settings.chunks(6).find(|entry| entry[..2] == [0, id])?;
        Some(u32::from_be_bytes(entry[2..].try_into().unwrap()))
    };
    assert_eq!(
        [3, 4, 5, 6].map(value),
        [
            Some(250),
            Some(1 << 20),
            Some(1 << 20),
            Some((1 << 20) + 320)
        ],
        "streams, window, frame and header list"
    );
}

#[test]
fn a_site_of_its_own_or_loopback_needs_no_decoy() {
    use ours_tls_options::InboundTLSOptions;
    let (public, loopback) = (
        "[::]:443".parse().unwrap(),
        "[::ffff:127.0.0.1]:443".parse().unwrap(),
    );
    let plain = InboundTLSOptions::default();
    let reality = InboundTLSOptions {
        reality: Some(Default::default()),
        ..Default::default()
    };
    for (tls, fallbacks, answers) in [
        (&plain, false, true),
        (&plain, true, false),
        (&reality, false, false),
        (&reality, true, false),
    ] {
        let case = format!("REALITY {}, fallbacks {fallbacks}", tls.reality.is_some());
        assert_eq!(decoy::exposed(public, tls, fallbacks), answers, "{case}");
        assert!(!decoy::exposed(loopback, tls, fallbacks), "{case}");
        let mut offered = tls.clone();
        decoy::offer_alpn(&mut offered, fallbacks);
        let expected: &[&str] = if answers { &["h2", "http/1.1"] } else { &[] };
        assert_eq!(offered.alpn.0, expected, "{case}");
    }
    let mut named = InboundTLSOptions::default();
    named.alpn.0 = vec!["h3".to_string()];
    decoy::offer_alpn(&mut named, false);
    assert_eq!(named.alpn.0, ["h3"], "the options name a protocol");
    for (kind, tls, enforced) in [
        (Some("grpc"), &plain, true),
        (Some("grpc"), &reality, false),
        (Some("ws"), &plain, false),
        (None, &plain, false),
    ] {
        assert_eq!(decoy::enforces_alpn(kind, tls), enforced, "{kind:?}");
    }
}

#[tokio::test]
async fn h2_gets_caddys_empty_answer() {
    let client = serve(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "h2");
    // The preface went with the bytes the inbound read; the h2 crate sends it again, so it
    // talks to the decoy through a pipe that drops it.
    let (ours, theirs) = tokio::io::duplex(1 << 16);
    ours_api::task::spawn(async move {
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let (mut their_read, mut their_write) = tokio::io::split(theirs);
        let mut preface = [0u8; 24];
        their_read.read_exact(&mut preface).await.unwrap();
        tokio::join!(
            tokio::io::copy(&mut their_read, &mut client_write),
            tokio::io::copy(&mut client_read, &mut their_write)
        )
    });
    let (mut sender, connection) = h2::client::handshake(ours).await.unwrap();
    ours_api::task::spawn(connection);
    let request = http::Request::get("https://example.com/").body(()).unwrap();
    let (response, _) = sender.send_request(request, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), response)
        .await
        .expect("no answer")
        .unwrap();
    assert_eq!(response.status(), 200);
    let headers: Vec<_> = response
        .headers()
        .iter()
        .map(|(name, value)| {
            format!(
                "{name}: {}",
                if name == "date" {
                    "<date>"
                } else {
                    value.to_str().unwrap()
                }
            )
        })
        .collect();
    assert_eq!(
        headers,
        ["server: Caddy", "content-length: 0", "date: <date>"]
    );
    assert!(
        response.into_body().is_end_stream(),
        "the answer has a body"
    );
}
