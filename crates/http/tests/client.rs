//! Requests through the direct outbound to a local server, over plain HTTP and TLS. The server
//! answers each path with a canned response; `data/` holds its certificate and the CA that
//! signed it, valid until 2126.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use ours_api::Outbound;
use ours_http::Client;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

const CA: &[u8] = include_bytes!("data/ca.pem");
const CERTIFICATE: &[u8] = include_bytes!("data/server.pem");
const KEY: &[u8] = include_bytes!("data/server.key");

fn response(path: &str, port: u16) -> String {
    match path {
        "/length" => "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"v1\"\r\n\r\nhello".to_string(),
        "/chunked" => {
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nTrailer: x\r\n\r\n".to_string()
        }
        "/close" => "HTTP/1.0 200 OK\r\n\r\nuntil the end".to_string(),
        "/not-modified" => "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n".to_string(),
        "/missing" => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
        "/moved" => "HTTP/1.1 302 Found\r\nLocation: dir/next\r\nContent-Length: 0\r\n\r\n".to_string(),
        "/dir/next" => format!("HTTP/1.1 301 Moved Permanently\r\nLocation: http://127.0.0.1:{port}/length\r\n\r\n"),
        "/elsewhere" => format!("HTTP/1.1 302 Found\r\nLocation: http://localhost:{port}/length\r\nContent-Length: 0\r\n\r\n"),
        "/loop" => "HTTP/1.1 307 Temporary Redirect\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n".to_string(),
        "/short" => "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort".to_string(),
        "/huge" => "HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\n".to_string(),
        _ => "garbage\r\n\r\n".to_string(),
    }
}

/// Serves canned responses, over TLS when given a configuration; returns its address and the
/// requests it got, each as its head.
async fn serve(tls: Option<Arc<rustls::ServerConfig>>) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    ours_api::task::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let seen = Arc::clone(&seen);
            let tls = tls.clone();
            ours_api::task::spawn(async move {
                match tls {
                    Some(tls) => {
                        if let Ok(stream) =
                            tokio_rustls::TlsAcceptor::from(tls).accept(stream).await
                        {
                            answer(stream, address.port(), &seen).await;
                        }
                    }
                    None => answer(stream, address.port(), &seen).await,
                }
            });
        }
    });
    (address, requests)
}

async fn answer(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    port: u16,
    seen: &Mutex<Vec<String>>,
) {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.unwrap_or(0) == 0 {
            return;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    let path = head.split(' ').nth(1).unwrap_or_default().to_string();
    seen.lock().unwrap().push(head);
    let _ = stream.write_all(response(&path, port).as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// The direct outbound, looking up `localhost` by a hosts server of its own.
fn direct() -> Arc<dyn Outbound> {
    struct Localhost;
    impl ours_api::Dns for Localhost {
        fn as_any(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
            self
        }
        fn lookup<'a>(
            &'a self,
            domain: &'a str,
            _lookup: ours_api::Lookup<'a>,
        ) -> ours_api::BoxFuture<'a, Result<Vec<std::net::IpAddr>, String>> {
            Box::pin(async move {
                if domain == "localhost" {
                    Ok(vec![std::net::Ipv4Addr::LOCALHOST.into()])
                } else {
                    Err(format!("unexpected test domain: {domain}"))
                }
            })
        }
        fn exchange<'a>(
            &'a self,
            _query: &'a [u8],
            _metadata: &'a ours_api::Metadata,
            _udp: bool,
        ) -> ours_api::BoxFuture<'a, Result<Vec<u8>, String>> {
            Box::pin(async { Err("test DNS has no wire transport".into()) })
        }
    }
    let dns: Arc<dyn ours_api::Dns> = Arc::new(Localhost);
    let cell = ours_api::DnsCell::new();
    cell.set(dns, None);
    ours_mod_direct::build(
        "direct",
        &Default::default(),
        0,
        &cell,
        &ours_mod_dial::Factory,
    )
    .unwrap()
}

fn trusting(certificate: &[u8]) -> Client {
    let options = ours_tls_options::OutboundTLSOptions {
        certificate: ours_codec::types::Listable(vec![
            String::from_utf8(certificate.to_vec()).unwrap(),
        ]),
        ..Default::default()
    };
    let tls = ours_tls_options::Tls::new(ours_mod_tls::Certificates::new(None).unwrap());
    Client::new(tls.http(&options).unwrap(), Vec::new())
}

fn trusting_test_ca() -> Client {
    trusting(CA)
}

#[tokio::test]
async fn bodies_arrive_however_they_are_framed() {
    let (address, requests) = serve(None).await;
    let client = trusting_test_ca();
    let get = |path: &str| format!("http://{address}{path}");
    let response = client
        .get(
            direct().as_ref(),
            &get("/length"),
            &[("If-None-Match", "\"v0\"")],
        )
        .await
        .unwrap();
    assert_eq!(
        (response.status, &*response.body, response.header("etag")),
        (200, &b"hello"[..], Some("\"v1\""))
    );
    let head = requests.lock().unwrap()[0].clone();
    assert!(head.starts_with("GET /length HTTP/1.1\r\n"), "{head}");
    assert!(head.contains(&format!("\r\nHost: {address}\r\n")), "{head}");
    assert!(head.contains("\r\nIf-None-Match: \"v0\"\r\n"), "{head}");

    assert_eq!(
        client
            .get(direct().as_ref(), &get("/chunked"), &[])
            .await
            .unwrap()
            .body,
        b"hello world"
    );
    assert_eq!(
        client
            .get(direct().as_ref(), &get("/close"), &[])
            .await
            .unwrap()
            .body,
        b"until the end"
    );
    let response = client
        .get(direct().as_ref(), &get("/not-modified"), &[])
        .await
        .unwrap();
    assert_eq!((response.status, response.body.len()), (304, 0));
    let response = client
        .get(direct().as_ref(), &get("/missing"), &[])
        .await
        .unwrap();
    assert_eq!(
        (response.status, response.status_text.as_str()),
        (404, "404 Not Found")
    );
}

#[tokio::test]
async fn redirects_are_followed_but_not_forever() {
    let (address, requests) = serve(None).await;
    let client = trusting_test_ca();
    let response = client
        .get(direct().as_ref(), &format!("http://{address}/moved"), &[])
        .await
        .unwrap();
    assert_eq!(response.body, b"hello");
    let paths: Vec<String> = requests
        .lock()
        .unwrap()
        .iter()
        .map(|head| head.split(' ').nth(1).unwrap().to_string())
        .collect();
    assert_eq!(paths, ["/moved", "/dir/next", "/length"]);

    let error = client
        .get(direct().as_ref(), &format!("http://{address}/loop"), &[])
        .await
        .unwrap_err();
    assert_eq!(
        error,
        format!("Get \"http://{address}/…\": stopped after 10 redirects")
    );
}

/// Another host gets only the `User-Agent` of the caller's headers, not a token or device id.
#[tokio::test]
async fn a_redirect_elsewhere_carries_only_the_user_agent() {
    let (address, requests) = serve(None).await;
    let headers = [("User-Agent", "test"), ("X-HWID", "device")];
    let response = trusting_test_ca()
        .get(
            direct().as_ref(),
            &format!("http://{address}/elsewhere"),
            &headers,
        )
        .await
        .unwrap();
    assert_eq!(response.body, b"hello");
    let heads = requests.lock().unwrap().clone();
    assert_eq!(heads.len(), 2, "{heads:?}");
    assert!(heads[0].contains("X-HWID: device"), "{}", heads[0]);
    assert!(heads[1].contains("User-Agent: test"), "{}", heads[1]);
    assert!(!heads[1].contains("X-HWID"), "{}", heads[1]);
}

#[tokio::test]
async fn broken_responses_fail() {
    let (address, _) = serve(None).await;
    let client = trusting_test_ca();
    let error = client
        .get(direct().as_ref(), &format!("http://{address}/short"), &[])
        .await
        .unwrap_err();
    assert_eq!(error, format!("Get \"http://{address}/…\": unexpected EOF"));
    let error = client
        .get(direct().as_ref(), &format!("http://{address}/other"), &[])
        .await
        .unwrap_err();
    assert_eq!(
        error,
        format!("Get \"http://{address}/…\": malformed HTTP response \"garbage\"")
    );
}

#[tokio::test]
async fn a_header_that_would_break_the_request_is_refused() {
    let (address, _) = serve(None).await;
    let client = trusting_test_ca();
    let url = format!("http://{address}/length");
    let error = client
        .get(direct().as_ref(), &url, &[("X-Test", "a\r\nX-Injected: 1")])
        .await
        .unwrap_err();
    assert!(error.contains("header X-Test"), "{error}");
}

/// The `Host` a client override or a request names is interpolated by the HTTP/1.1 writers; a
/// line break there would inject a header of its own.
#[tokio::test]
async fn a_host_that_would_break_the_request_is_refused() {
    let (address, requests) = serve(None).await;
    let injected = "virtual.example\r\nX-Injected: 1";
    let http1 = |headers| {
        let options = ours_http::Options {
            version: ours_http::Version::Http1,
            headers,
            ..Default::default()
        };
        Client::with_outbound(
            options,
            &ours_tls_options::Tls::new(ours_mod_tls::Certificates::new(None).unwrap()),
            direct(),
        )
        .unwrap()
    };
    let mut headers = ours_codec::types::HttpHeader::default();
    headers.insert(
        "Host".to_string(),
        ours_codec::types::Listable(vec![injected.to_string()]),
    );
    let client = http1(headers);
    let error = client
        .get(direct().as_ref(), &format!("http://{address}/length"), &[])
        .await
        .unwrap_err();
    assert!(error.contains("Host"), "{error}");

    // The same through the request's own override.
    let client = http1(ours_codec::types::HttpHeader::default());
    let url = ours_http::Url::parse(&format!("http://{address}/length")).unwrap();
    let mut request = ours_http::RequestHead::get(&url.to_string()).unwrap();
    request.host = Some(injected.to_string());
    match client.send(&request).await {
        Ok(_) => panic!("a Host with a line break was written"),
        Err(error) => assert!(error.to_string().contains("Host"), "{error}"),
    }
    assert!(
        requests.lock().unwrap().is_empty(),
        "{:?}",
        requests.lock().unwrap()
    );
}

#[tokio::test]
async fn a_body_beyond_the_limit_is_refused() {
    let (address, _) = serve(None).await;
    let client = trusting_test_ca();
    let error = client
        .get(direct().as_ref(), &format!("http://{address}/huge"), &[])
        .await
        .unwrap_err();
    assert!(error.contains("exceeds the"), "{error}");
}

#[tokio::test]
async fn a_download_can_choose_a_smaller_body_limit() {
    let (address, _) = serve(None).await;
    let client = trusting_test_ca();
    let outbound = direct();
    let url = format!("http://{address}/chunked");

    let body = client
        .get_limited(outbound.as_ref(), &url, &[], 11)
        .await
        .unwrap()
        .body;
    assert_eq!(body, b"hello world");
    let error = client
        .get_limited(outbound.as_ref(), &url, &[], 10)
        .await
        .unwrap_err();
    assert!(error.contains("exceeds the 10-byte limit"), "{error}");
}

#[tokio::test]
#[allow(
    deprecated,
    reason = "rustls deprecates its ring provider for lacking post-quantum groups; a test needs none"
)]
async fn tls_checks_the_server_certificate() {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(CERTIFICATE).unwrap()],
            PrivateKeyDer::from_pem_slice(KEY).unwrap(),
        )
        .unwrap();
    let (address, _) = serve(Some(Arc::new(tls))).await;
    let url = format!("https://localhost:{}/chunked", address.port());
    assert_eq!(
        trusting_test_ca()
            .get(direct().as_ref(), &url, &[])
            .await
            .unwrap()
            .body,
        b"hello world"
    );
    let url = format!("https://127.0.0.1:{}/length", address.port());
    assert_eq!(
        trusting_test_ca()
            .get(direct().as_ref(), &url, &[])
            .await
            .unwrap()
            .body,
        b"hello"
    );

    let error = trusting(CERTIFICATE)
        .get(direct().as_ref(), &url, &[])
        .await
        .unwrap_err();
    assert!(error.contains("invalid peer certificate"), "{error}");
}
