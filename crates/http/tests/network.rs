//! Requests to servers on the public internet. Ignored by default so the test run needs no
//! network and is not slowed by it; run them with
//!
//! ```text
//! cargo test -p ours-http --test network -- --ignored
//! ```

use std::sync::Arc;

use ours_api::{Destination, Stream};
use ours_http::{Client, Options, RequestHead, Version};
use tokio::net::TcpStream;

struct Direct;

impl ours_http::Dialer for Direct {
    fn dial(&self, destination: Destination) -> ours_http::BoxFuture<std::io::Result<Stream>> {
        Box::pin(async move {
            let address = match destination {
                Destination::Socket(address) => address,
                Destination::Domain(host, port) => tokio::net::lookup_host((host.as_ref(), port))
                    .await?
                    .next()
                    .ok_or_else(|| std::io::Error::other("no address"))?,
            };
            Ok(Stream::Tcp(TcpStream::connect(address).await?))
        })
    }
}

fn client(version: Version) -> Client {
    let tls = ours_tls_options::Tls::new(ours_mod_tls::Certificates::new(None).unwrap());
    Client::with_dialer(
        Options {
            version,
            ..Options::default()
        },
        &tls,
        Arc::new(Direct),
    )
    .unwrap()
}

#[tokio::test]
#[ignore = "reaches the network; run with --ignored"]
async fn google_answers_over_http2_and_http1() {
    for version in [Version::Http1, Version::Http2] {
        let request = RequestHead::get("https://www.google.com/").unwrap();
        let response = client(version).send(&request).await.unwrap();
        assert_eq!(response.status, 200);
        // A body that never arrives, or a broken authority/header, would pass a status-only
        // check.
        let response = response.read_all().await.unwrap();
        assert_eq!(response.status, 200);
        assert!(!response.body.is_empty());
    }
}

#[tokio::test]
#[ignore = "reaches the network; run with --ignored"]
async fn cloudflare_answers_over_http2() {
    let request = RequestHead::get("https://www.cloudflare.com/").unwrap();
    let response = client(Version::Http2).send(&request).await.unwrap();
    assert_eq!(response.status, 200);
    assert!(!response.read_all().await.unwrap().body.is_empty());
}

/// A client that speaks HTTP/2 only, so a pass cannot come from the HTTP/1.1 fallback.
fn http2_only() -> Client {
    let tls = ours_tls_options::Tls::new(ours_mod_tls::Certificates::new(None).unwrap());
    let options = Options {
        version: Version::Http2,
        disable_version_fallback: true,
        ..Options::default()
    };
    Client::with_dialer(options, &tls, Arc::new(Direct)).unwrap()
}

/// `example.com IN A` with id 0x1234, recursion desired.
const QUERY: &[u8] =
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";

#[tokio::test]
#[ignore = "reaches the network; run with --ignored"]
async fn public_doh_servers_answer_over_http2() {
    let client = http2_only();
    for url in [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/dns-query",
    ] {
        let request = RequestHead::post(url, QUERY.to_vec())
            .unwrap()
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message");
        let response = client
            .send(&request)
            .await
            .unwrap()
            .read_all()
            .await
            .unwrap();
        assert_eq!(response.status, 200, "{url}");
        let answer = &response.body;
        assert!(
            answer.len() > 12 && answer[..2] == QUERY[..2],
            "{url}: answer of {} bytes",
            answer.len()
        );
        assert_eq!(answer[3] & 0x0f, 0, "{url}: rcode");
    }
}

/// A rule-set download as the router makes it: a body past half a stream window, so that window
/// is given back while it arrives, and several requests on one connection at once.
#[tokio::test]
#[ignore = "reaches the network; run with --ignored"]
async fn a_rule_set_downloads_over_http2() {
    let client = http2_only();
    let url = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs";
    let downloads = (0..4).map(|_| {
        let client = &client;
        async move {
            client
                .send(&RequestHead::get(url).unwrap())
                .await
                .unwrap()
                .read_all()
                .await
                .unwrap()
        }
    });
    let mut bodies = Vec::new();
    for response in futures_join(downloads).await {
        assert_eq!(response.status, 200);
        bodies.push(response.body);
    }
    assert!(bodies[0].len() > 128 * 1024, "{} bytes", bodies[0].len());
    assert!(bodies[0].starts_with(b"SRS"), "not a rule-set");
    assert!(bodies.iter().all(|body| *body == bodies[0]));
}

async fn futures_join<F: std::future::Future>(futures: impl Iterator<Item = F>) -> Vec<F::Output> {
    let handles: Vec<_> = futures.map(Box::pin).collect();
    let mut outputs = Vec::new();
    let mut pending: Vec<_> = handles.into_iter().map(Some).collect();
    let mut results: Vec<Option<F::Output>> = pending.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut waiting = false;
        for (slot, result) in pending.iter_mut().zip(results.iter_mut()) {
            if let Some(future) = slot {
                match future.as_mut().poll(cx) {
                    std::task::Poll::Ready(output) => {
                        *result = Some(output);
                        *slot = None;
                    }
                    std::task::Poll::Pending => waiting = true,
                }
            }
        }
        if waiting {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    outputs.extend(results.into_iter().map(Option::unwrap));
    outputs
}
