//! DNS-over-HTTPS over the shared HTTP/1.1 and pooled HTTP/2 client.
use super::{Address, Message, Transport};
use crate::dialer::Dialer;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ours_api::{BoxFuture, Destination, DnsContext, Outbounds, Stream};
use ours_dns_types::options::RemoteHTTPSDNSServerOptions;
use std::{io, sync::Arc};
struct HttpDialer {
    address: Address,
    dialer: Arc<Dialer>,
}
impl ours_http::Dialer for HttpDialer {
    fn dial(&self, _destination: Destination) -> ours_http::BoxFuture<io::Result<Stream>> {
        let address = self.address.clone();
        let dialer = self.dialer.clone();
        // The HTTP Host/SNI can differ; the configured DNS endpoint always owns the socket.
        Box::pin(async move { address.stream(&dialer).await })
    }
}
pub(super) struct Https {
    tag: String,
    url: String,
    method: http::Method,
    client: ours_http::Client,
}
pub(super) fn build(
    tag: &str,
    options: &RemoteHTTPSDNSServerOptions,
    outbounds: &Outbounds<'_>,
    namespaces: &ours_net_sys::netns::Namespaces,
    context: &DnsContext,
) -> Result<Https, String> {
    let remote = &options.remote.remote;
    let address = Address::new(remote, 443, context)?;
    let dialer = Arc::new(Dialer::new(
        &remote.local.dialer,
        outbounds,
        namespaces,
        &context.services,
    )?);
    let mut tls = options.remote.tls.tls.clone().unwrap_or_default();
    tls.enabled = true;
    if tls.server_name.is_empty() {
        tls.server_name = remote
            .address
            .server
            .trim_start_matches('[')
            .trim_end_matches(']')
            .into();
    }
    let host = options
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .and_then(|(_, v)| v.first())
        .cloned()
        .unwrap_or_else(|| tls.server_name.clone());
    let port = if remote.address.server_port == 0 {
        443
    } else {
        remote.address.server_port
    };
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let url = format!("https://{authority}{}", target(&options.path)?);
    ours_http::Url::parse(&url).map_err(|e| e.to_string())?;
    let method = match options.method.as_str() {
        "" | "POST" => http::Method::POST,
        "GET" => http::Method::GET,
        _ => return Err("DNS HTTPS method must be GET or POST".into()),
    };
    let version = if !tls.alpn.is_empty() && !tls.alpn.iter().any(|v| v == "h2") {
        ours_http::Version::Http1
    } else {
        ours_http::Version::Http2
    };
    if !tls.alpn.is_empty() && !tls.alpn.iter().any(|v| v == "h2" || v == "http/1.1") {
        return Err("DNS HTTPS ALPN must include h2 or http/1.1".into());
    }
    let no_fallback = !tls.alpn.is_empty() && !tls.alpn.iter().any(|v| v == "http/1.1");
    let config = ours_http::Options {
        tls,
        version,
        headers: options.headers.clone(),
        max_body_size: 65535,
        disable_version_fallback: no_fallback,
        ..Default::default()
    };
    let client = ours_http::Client::with_dialer(
        config,
        &ours_tls_options::Tls::of(&context.services)?,
        Arc::new(HttpDialer { address, dialer }),
    )
    .map_err(|e| e.to_string())?;
    Ok(Https {
        tag: tag.into(),
        url,
        method,
        client,
    })
}
/// The request target of `path`, `/dns-query` when empty, escaped as Go's `url.URL` writes it.
use super::http_target as target;

impl Transport for Https {
    fn kind(&self) -> &'static str {
        "https"
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>> {
        Box::pin(async move {
            let mut request = query.clone();
            request.id = 0;
            let wire = request.write();
            let mut head = if self.method == http::Method::GET {
                ours_http::RequestHead::get(&format!(
                    "{}?dns={}",
                    self.url,
                    URL_SAFE_NO_PAD.encode(wire)
                ))
            } else {
                ours_http::RequestHead::post(&self.url, wire)
            }
            .map_err(|e| e.to_string())?;
            head.headers
                .push(("Accept".into(), "application/dns-message".into()));
            if self.method == http::Method::POST {
                head.headers
                    .push(("Content-Type".into(), "application/dns-message".into()));
            }
            let response = self.client.send(&head).await.map_err(|e| e.to_string())?;
            if response.status != 200 {
                return Err(format!("unexpected DNS HTTPS status: {}", response.status));
            }
            let body = response.read_all().await.map_err(|e| e.to_string())?.body;
            let mut response = Message::parse(&body).map_err(|e| e.to_string())?;
            response.id = query.id;
            Ok(response)
        })
    }
}
